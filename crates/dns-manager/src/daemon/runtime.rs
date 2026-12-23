//! Startup, main loop, and shutdown.

use std::sync::Arc;
use std::time::Duration;

use dns_manager_core::config::{self, Config};
use dns_manager_core::dns::apply::DnsManager;
use dns_manager_core::dns::validate::SyntaxCheck;
use dns_manager_core::dns::verify::Verifier;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::events::EventBus;
use dns_manager_core::paths::Paths;
use dns_manager_core::reconcile::{KernelNetwork, Reconciler, Setup};
use dns_manager_core::service::systemd::SystemdUnits;
use dns_manager_core::state::{InstanceLock, StateError, StateStore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::access::Access;
use super::control::{Api, ControlSocket};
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
    let config = config::load(&paths.config_file).map_err(|error| {
        DaemonError::from(error).with_hint(format!("correct {}", paths.config_file.display()))
    })?;
    // Set before any other thread exists. It keeps the new control socket closed to others until
    // its owner and mode are right; files that others may read set their mode themselves.
    rustix::process::umask(rustix::fs::Mode::RWXG | rustix::fs::Mode::RWXO);
    let log = logging::init(config.daemon.log_level).map_err(|error| {
        DaemonError::new(
            ErrorCode::Internal,
            format!("cannot start logging: {error}"),
        )
    })?;
    let _lock = InstanceLock::acquire(&paths.lock_file)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_all()
        .build()
        .map_err(|error| DaemonError::io("cannot start the async runtime", &error))?;
    let result = runtime.block_on(serve(paths, config, &log));
    // Whatever is still stuck in the kernel must not keep the process alive.
    runtime.shutdown_background();
    result
}

async fn serve(paths: Paths, config: Config, log: &LogHandle) -> Result<()> {
    let mut signals = Signals::install()?;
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
    let reconciler = Reconciler::new(Setup {
        version: env!("CARGO_PKG_VERSION").into(),
        config,
        store,
        loaded,
        subsystems: vec![Arc::new(dns)],
        units,
        network: Arc::new(KernelNetwork),
        events: EventBus::default(),
    });
    let handle = reconciler.handle();
    let reloader = Reloader::new(paths.config_file, handle.clone());
    let api = Api {
        access: Access::new(socket_group, handle.config()),
        status: handle.status(),
        reloader: reloader.clone(),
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
