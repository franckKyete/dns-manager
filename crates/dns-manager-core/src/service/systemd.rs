//! systemd implementation of the unit controller over D-Bus.

use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use futures::stream::{self, BoxStream};
use zbus::fdo::PropertiesProxy;
use zbus::names::InterfaceName;
use zbus::proxy;
use zbus::proxy::CacheProperties;
use zbus::zvariant::{ObjectPath, OwnedObjectPath};

use super::traits::{UnitAction, UnitController, UnitState, UnitStateChange, timeout_error};
use super::units;
use crate::error::{DaemonError, ErrorCode, Result};

const SYSTEMD: &str = "org.freedesktop.systemd1";
const UNIT_INTERFACE: InterfaceName<'static> =
    InterfaceName::from_static_str_unchecked("org.freedesktop.systemd1.Unit");
/// Jobs replace conflicting queued ones, as with `systemctl`.
const JOB_MODE: &str = "replace";
pub(super) const TIMEOUT_SETTING: &str = "lifecycle.apply_timeout";

/// Controls units through systemd on the system bus.
///
/// Every operation opens its own connection. Operations are rare, and this way a restarted bus
/// needs no recovery, and a watcher that is slow to read cannot stall a job.
#[derive(Debug, Clone)]
pub struct SystemdUnits {
    bus: Bus,
    timeout: Duration,
    /// The key that sets the timeout, for the hint.
    timeout_setting: Option<&'static str>,
}

#[derive(Debug, Clone)]
enum Bus {
    System,
    /// A peer that speaks for systemd, without a message bus in between.
    #[cfg(test)]
    Peer(String),
}

#[proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait Manager {
    fn subscribe(&self) -> zbus::Result<()>;
    fn load_unit(&self, name: &str) -> zbus::Result<OwnedObjectPath>;
    fn start_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn reload_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn restart_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn reload_or_restart_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    #[allow(clippy::type_complexity)]
    fn enable_unit_files(
        &self,
        files: &[&str],
        runtime: bool,
        force: bool,
    ) -> zbus::Result<(bool, Vec<(String, String, String)>)>;
    fn disable_unit_files(
        &self,
        files: &[&str],
        runtime: bool,
    ) -> zbus::Result<Vec<(String, String, String)>>;
    fn reload(&self) -> zbus::Result<()>;

    #[zbus(signal)]
    fn job_removed(
        &self,
        id: u32,
        job: ObjectPath<'_>,
        unit: &str,
        result: &str,
    ) -> zbus::Result<()>;
}

impl SystemdUnits {
    /// For the daemon. Connects only when used. `apply_timeout`, which is `lifecycle.apply_timeout`,
    /// bounds each operation as a whole.
    pub fn new(apply_timeout: Duration) -> Self {
        Self {
            timeout_setting: Some(TIMEOUT_SETTING),
            ..Self::with_fixed_timeout(apply_timeout)
        }
    }

    /// Like [`new`](Self::new), with a timeout that no setting changes.
    pub fn with_fixed_timeout(timeout: Duration) -> Self {
        Self {
            bus: Bus::System,
            timeout,
            timeout_setting: None,
        }
    }

    async fn connect(&self) -> zbus::Result<ManagerProxy<'static>> {
        let builder = match &self.bus {
            Bus::System => zbus::connection::Builder::system()?,
            #[cfg(test)]
            Bus::Peer(address) => zbus::connection::Builder::address(address.as_str())?.p2p(),
        };
        let connection = builder.build().await?;
        ManagerProxy::builder(&connection)
            .cache_properties(CacheProperties::No)
            .build()
            .await
    }

    async fn within<T>(
        &self,
        operation: &str,
        unit: &str,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        tokio::time::timeout(self.timeout, work)
            .await
            .unwrap_or_else(|_| Err(timeout_error(operation, unit, self.timeout_setting)))
    }

    async fn act(&self, action: UnitAction, unit: &str) -> Result<()> {
        let work = async {
            match action {
                UnitAction::Enable | UnitAction::Disable => self.change_files(action, unit).await,
                _ => self.run_job(action, unit).await,
            }
        };
        self.within(&action.to_string(), unit, work).await
    }

    async fn run_job(&self, action: UnitAction, unit: &str) -> Result<()> {
        let bus_error = |error| bus_error(Some(action), unit, &error);
        let manager = self.connect().await.map_err(bus_error)?;
        // A fast job can end before the call that queued it returns, so listen first.
        let mut removals = manager.receive_job_removed().await.map_err(bus_error)?;
        manager.subscribe().await.map_err(bus_error)?;

        let queue = async {
            match action {
                UnitAction::Start => manager.start_unit(unit, JOB_MODE).await,
                UnitAction::Stop => manager.stop_unit(unit, JOB_MODE).await,
                UnitAction::Reload => manager.reload_unit(unit, JOB_MODE).await,
                UnitAction::Restart => manager.restart_unit(unit, JOB_MODE).await,
                UnitAction::ReloadOrRestart => manager.reload_or_restart_unit(unit, JOB_MODE).await,
                UnitAction::Enable | UnitAction::Disable => Err(zbus::Error::Unsupported),
            }
        };
        tokio::pin!(queue);

        // Signals must be drained while the reply is pending: once the queue of a connection is
        // full, zbus stops reading from the socket and the reply would never arrive.
        let mut early = Vec::new();
        let job = loop {
            tokio::select! {
                biased;
                reply = &mut queue => break reply.map_err(bus_error)?,
                Some(removal) = removals.next() => early.push(removal),
            }
        };

        let mut removals = stream::iter(early).chain(removals);
        while let Some(removal) = removals.next().await {
            let removal = removal.args().map_err(bus_error)?;
            if removal.job.as_str() == job.as_str() {
                return match removal.result {
                    "done" => Ok(()),
                    result => Err(action.job_error(unit, result)),
                };
            }
        }
        Err(unreachable(
            &format!("{action} {unit}"),
            "the connection closed before the job ended",
        ))
    }

    async fn change_files(&self, action: UnitAction, unit: &str) -> Result<()> {
        let bus_error = |error| bus_error(Some(action), unit, &error);
        let manager = self.connect().await.map_err(bus_error)?;
        if action == UnitAction::Enable {
            let (installable, _) = manager
                .enable_unit_files(&[unit], false, false)
                .await
                .map_err(bus_error)?;
            if !installable {
                return Err(DaemonError::new(
                    ErrorCode::ApplyFailed,
                    format!("cannot enable {unit}: it has no [Install] section"),
                ));
            }
        } else {
            manager
                .disable_unit_files(&[unit], false)
                .await
                .map_err(bus_error)?;
        }
        // systemd keeps reporting the old enablement until it rereads the unit files.
        manager.reload().await.map_err(bus_error)
    }

    async fn query_state(&self, unit: &str) -> zbus::Result<UnitState> {
        let manager = self.connect().await?;
        let mut properties = unit_properties(&manager, unit)
            .await?
            .get_all(UNIT_INTERFACE)
            .await?;
        let mut text = |name: &str| -> zbus::Result<String> {
            let value = properties.remove(name).ok_or(zbus::Error::InvalidReply)?;
            Ok(String::try_from(value)?)
        };
        Ok(UnitState {
            load: text("LoadState")?,
            active: text("ActiveState")?,
            enabled: text("UnitFileState")? == "enabled",
        })
    }

    async fn open_watch(&self) -> zbus::Result<BoxStream<'static, UnitStateChange>> {
        let manager = self.connect().await?;
        manager.subscribe().await?;
        let mut changes = Vec::new();
        for unit in units::MANAGED {
            let signals = unit_properties(&manager, unit)
                .await?
                .receive_properties_changed_with_args(&[(0, UNIT_INTERFACE.as_str())])
                .await?;
            // Read after listening, so that no change is missed. The first signal may only repeat it.
            let mut last = Some(self.query_state(unit).await?.active);
            changes.push(
                signals
                    .filter_map(move |signal| {
                        let active = signal.args().ok().and_then(|args| {
                            let value = args.changed_properties.get("ActiveState")?;
                            value.downcast_ref::<String>().ok()
                        });
                        // systemd repeats the state whenever another property changes.
                        let change = active.filter(|active| last.as_ref() != Some(active));
                        if change.is_some() {
                            last.clone_from(&change);
                        }
                        std::future::ready(change.map(|active| UnitStateChange {
                            unit: unit.to_owned(),
                            active,
                        }))
                    })
                    .boxed(),
            );
        }
        Ok(stream::select_all(changes).boxed())
    }
}

async fn unit_properties(
    manager: &ManagerProxy<'static>,
    unit: &str,
) -> zbus::Result<PropertiesProxy<'static>> {
    let path = manager.load_unit(unit).await?;
    PropertiesProxy::builder(manager.inner().connection())
        .destination(SYSTEMD)?
        .path(path)?
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

/// Translates a D-Bus failure. `action` is `None` for a query.
fn bus_error(action: Option<UnitAction>, unit: &str, error: &zbus::Error) -> DaemonError {
    let operation = action.map_or_else(
        || format!("query {unit}"),
        |action| format!("{action} {unit}"),
    );
    let (name, detail) = match error {
        zbus::Error::MethodError(name, detail, _) => (
            name.as_str().to_owned(),
            detail.clone().unwrap_or_else(|| name.to_string()),
        ),
        zbus::Error::FDO(error) => (
            zbus::DBusError::name(&**error).to_string(),
            error.to_string(),
        ),
        other => return unreachable(&operation, &other.to_string()),
    };

    let hint = match name.as_str() {
        "org.freedesktop.DBus.Error.AccessDenied"
        | "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired" => match action {
            Some(
                UnitAction::Start | UnitAction::Stop | UnitAction::Enable | UnitAction::Disable,
            ) => "run this as root".to_owned(),
            _ => "polkit refused: check that `50-dns-manager.rules` is in \
                  `/usr/share/polkit-1/rules.d`, that `polkit.service` runs, and that the daemon \
                  runs as user `dns-manager`"
                .to_owned(),
        },
        "org.freedesktop.systemd1.NoSuchUnit" | "org.freedesktop.DBus.Error.FileNotFound" => {
            format!("install the package that provides {unit}")
        }
        "org.freedesktop.systemd1.UnitMasked" => format!("run `sudo systemctl unmask {unit}`"),
        "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NameHasNoOwner"
        | "org.freedesktop.DBus.Error.NoReply"
        | "org.freedesktop.DBus.Error.Disconnected" => return unreachable(&operation, &detail),
        _ => format!("see `systemctl status {unit}`"),
    };
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("cannot {operation}: {detail}"),
    )
    .with_hint(hint)
}

fn unreachable(operation: &str, detail: &str) -> DaemonError {
    DaemonError::new(
        ErrorCode::DaemonUnreachable,
        format!("cannot {operation}: systemd is unreachable: {detail}"),
    )
    .with_hint("check that systemd is running and that `/run/dbus/system_bus_socket` exists")
}

#[async_trait]
impl UnitController for SystemdUnits {
    async fn unit_state(&self, unit: &str) -> Result<UnitState> {
        let work = async {
            self.query_state(unit)
                .await
                .map_err(|error| bus_error(None, unit, &error))
        };
        self.within("query", unit, work).await
    }

    async fn start(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Start, unit).await
    }

    async fn reload(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Reload, unit).await
    }

    async fn restart(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Restart, unit).await
    }

    async fn reload_or_restart(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::ReloadOrRestart, unit).await
    }

    async fn watch(&self) -> Result<BoxStream<'static, UnitStateChange>> {
        let work = async {
            self.open_watch()
                .await
                .map_err(|error| bus_error(None, "the managed units", &error))
        };
        self.within("watch", "the managed units", work).await
    }

    async fn stop(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Stop, unit).await
    }

    async fn enable(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Enable, unit).await
    }

    async fn disable(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Disable, unit).await
    }
}

#[cfg(test)]
mod tests;
