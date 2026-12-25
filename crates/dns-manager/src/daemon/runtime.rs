//! Startup, main loop, and shutdown.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use dns_manager_core::config::{self, Config};
use dns_manager_core::diagnostics::doctor::Doctor;
use dns_manager_core::dns::apply::DnsManager;
use dns_manager_core::dns::validate::SyntaxCheck;
use dns_manager_core::dns::verify::Verifier;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::events::EventBus;
use dns_manager_core::paths::Paths;
use dns_manager_core::proxy::adapt::CaddyAdapt;
use dns_manager_core::proxy::apply::ProxyManager;
use dns_manager_core::proxy::proof::Proof;
use dns_manager_core::reconcile::{KernelNetwork, Reconciler, Setup};
use dns_manager_core::service::systemd::SystemdUnits;
use dns_manager_core::state::{InstanceLock, StateError, StateStore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::access::Access;
use super::control::{Api, ControlSocket};
use super::doctor::SharedDoctor;
use super::logging::{self, LogHandle};
use super::notify;
use super::reload::Reloader;
use super::signals::{Received, Signals};

/// The Reconciler gives a run in progress 20 s. The unit is stopped by force after 30 s.
const STOP_TIMEOUT: Duration = Duration::from_secs(25);
/// Little happens at once, and less memory is used this way.
const WORKERS: usize = 2;

/// Runs the daemon until it is told to stop.
pub fn run(paths: Paths) -> Result<()> {
    // Set before any other thread exists. It keeps the new control socket closed to others until
    // its owner and mode are right; files that others may read set their mode themselves.
    rustix::process::umask(rustix::fs::Mode::RWXG | rustix::fs::Mode::RWXO);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_all()
        .build()
        .map_err(|error| DaemonError::io("cannot start the async runtime", &error))?;
    let result = runtime.block_on(start(paths));
    // Whatever is still stuck in the kernel must not keep the process alive.
    runtime.shutdown_background();
    result
}

async fn start(paths: Paths) -> Result<()> {
    // First of all. A hangup would end the process, and systemd takes that for a clean exit, after
    // which it does not start the daemon again. A signal that comes early is acted on later.
    let signals = Signals::install()?;
    let config = config::load(&paths.config_file).map_err(|error| {
        DaemonError::from(error).with_hint(format!("correct {}", paths.config_file.display()))
    })?;
    let log = logging::init(config.daemon.log_level).map_err(|error| {
        DaemonError::new(
            ErrorCode::Internal,
            format!("cannot start logging: {error}"),
        )
    })?;
    require_owner(&paths.state_dir)?;
    let _lock = InstanceLock::acquire(&paths.lock_file)?;
    serve(paths, config, signals, &log).await
}

/// Any other user, root included, would leave files behind that the real daemon cannot use.
fn require_owner(state_dir: &Path) -> Result<()> {
    let owner = std::fs::metadata(state_dir)
        .map_err(|error| {
            DaemonError::io(format_args!("cannot use {}", state_dir.display()), &error)
        })?
        .uid();
    if rustix::process::geteuid().as_raw() == owner {
        return Ok(());
    }
    Err(DaemonError::new(
        ErrorCode::Forbidden,
        format!(
            "the daemon has to run as the user who owns {} (uid {owner})",
            state_dir.display()
        ),
    )
    .with_hint("start it with `sudo systemctl start dns-manager`"))
}

async fn serve(paths: Paths, config: Config, mut signals: Signals, log: &LogHandle) -> Result<()> {
    let store = StateStore::new(&paths.state_dir);
    let loaded = store.load(&host_name()).map_err(unusable_state)?;
    let socket = ControlSocket::bind(&paths.control_socket, &config.access.socket_group).await?;

    let limit = config.lifecycle.apply_timeout;
    let socket_group = config.access.socket_group.clone();
    let units = Arc::new(SystemdUnits::new(limit));
    let dns = DnsManager::new(
        paths.clone(),
        units.clone(),
        SyntaxCheck::new(limit),
        Verifier::new(limit),
    );
    let proxy = ProxyManager::new(
        paths.clone(),
        units.clone(),
        Arc::new(CaddyAdapt::new(limit)),
        Proof::new(limit),
    );
    let network = Arc::new(KernelNetwork);
    let reconciler = Reconciler::new(Setup {
        version: env!("CARGO_PKG_VERSION").into(),
        config,
        store,
        loaded,
        subsystems: vec![Arc::new(dns), Arc::new(proxy)],
        units: units.clone(),
        network: network.clone(),
        events: EventBus::default(),
    });
    let handle = reconciler.handle();
    let doctor = SharedDoctor::new(Doctor {
        paths: paths.clone(),
        units,
        network,
        status: handle.status(),
        config: handle.config(),
        verifier: Verifier::new(Doctor::ANSWER_TIMEOUT),
        routes: handle.routes(),
        proof: Proof::new(Doctor::ANSWER_TIMEOUT),
    });
    let reloader = Reloader::new(paths.clone(), handle.clone());
    let api = Api {
        access: Access::new(socket_group, handle.config()),
        status: handle.status(),
        doctor,
        reloader: reloader.clone(),
        reconciler: handle.clone(),
    };
    let mut status = handle.status();
    let mut config = handle.config();

    let stop = CancellationToken::new();
    let mut tasks = JoinSet::new();
    tasks.spawn(socket.serve(api.router(), stop.clone()));
    notify::ready();
    notify::status(&status.borrow_and_update());
    tasks.spawn(reconciler.run(stop.clone().cancelled_owned()));
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "started");

    let result = loop {
        tokio::select! {
            received = signals.next() => match received {
                Received::Stop => break Ok(()),
                Received::Reload => {
                    let reloader = reloader.clone();
                    // The Reconciler logs what comes of it.
                    tokio::spawn(async move { reloader.reload().await });
                }
            },
            Some(_) = tasks.join_next() => break Err(DaemonError::new(
                ErrorCode::Internal,
                "a part of the daemon ended unexpectedly, see the log above",
            )),
            Ok(()) = status.changed() => notify::status(&status.borrow_and_update()),
            Ok(()) = config.changed() => {
                let level = config.borrow_and_update().daemon.log_level;
                if let Err(error) = log.set_level(level) {
                    tracing::warn!(%error, "cannot change the log level");
                }
            }
        }
    };

    tracing::info!("stopping");
    notify::stopping();
    stop.cancel();
    let ended = async { while tasks.join_next().await.is_some() {} };
    if timeout(STOP_TIMEOUT, ended).await.is_err() {
        tracing::warn!("stopping although some work has not finished");
    }
    result
}

/// Without its state the daemon does not know which node this is or what it managed, and must not
/// save anything in its place. So it stops, and systemd starts it again until the state is there.
/// dnsmasq keeps answering with the last applied configuration meanwhile.
fn unusable_state(error: StateError) -> DaemonError {
    let is_io = matches!(error, StateError::Io { .. });
    let error = DaemonError::from(error);
    if is_io {
        error.with_hint("nothing was changed; check that the state directory is there and readable")
    } else {
        error
    }
}

fn host_name() -> String {
    let name = rustix::system::uname();
    name.nodename().to_string_lossy().into_owned()
}
