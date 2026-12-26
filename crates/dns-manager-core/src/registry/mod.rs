//! The rules for changing what is registered. Nothing here does I/O: a request and the Desired
//! State give a new state or an error, and the Reconciler saves it.

mod ports;
mod routes;
#[cfg(test)]
mod tests;
pub mod upstream;
mod zones;

use std::collections::BTreeSet;

use crate::config::Config;
use crate::domain::hostname::Hostname;
use crate::domain::upstream::Upstream;
use crate::domain::zone::TlsMode;
use crate::error::Result;
pub use crate::proxy::collisions::UserSites;
use crate::state::State;
use crate::time::Timestamp;

/// The label of an Owner that gives none.
pub const DEFAULT_LABEL: &str = "default";

pub use ports::release_unused;

/// Who asks. The uid comes from the socket, never from the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    pub uid: u32,
    pub admin: bool,
}

/// What a caller can ask to change.
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    Register(Registration),
    /// The hostname, as given.
    Unregister(String),
    /// Adds a Zone at runtime, or changes how one that was added so is served. For administrators.
    AddZone {
        /// As given.
        name: String,
        tls: TlsMode,
    },
    /// Removes a Zone that was added at runtime, by its name as given. For administrators.
    RemoveZone(String),
    /// Reserve a port, for the hostname if one is given.
    AllocatePort {
        hostname: Option<String>,
        /// [`DEFAULT_LABEL`] if `None`.
        label: Option<String>,
    },
    ReleasePort(u16),
}

impl Request {
    /// Whether it changes what is served, and not only which ports are reserved.
    pub fn is_about_what_is_served(&self) -> bool {
        !matches!(self, Self::AllocatePort { .. } | Self::ReleasePort(_))
    }

    /// Whether the answer depends on which ports something listens on.
    pub fn needs_listening_ports(&self) -> bool {
        match self {
            Self::Register(registration) => registration.allocate_port,
            Self::AllocatePort { .. } => true,
            Self::Unregister(_)
            | Self::ReleasePort(_)
            | Self::AddZone { .. }
            | Self::RemoveZone(_) => false,
        }
    }
}

/// Everything that `register` is asked for. Nothing in it is checked yet.
#[derive(Debug, Clone, PartialEq)]
pub struct Registration {
    pub hostname: String,
    /// [`DEFAULT_LABEL`] if `None`.
    pub label: Option<String>,
    pub upstream: Upstream,
    /// Reserve a port and use it instead of the one of `upstream`.
    pub allocate_port: bool,
    pub wildcard: bool,
    pub insecure_upstream_tls: bool,
    pub host_header: Option<String>,
    /// Only an admin may ask for it.
    pub allow_remote_upstream: bool,
    /// Take the hostname from another Owner.
    pub override_owner: bool,
    /// A lease, a PID, or a path binding was asked for. Refused until Bindings are enforced.
    pub bindings: bool,
    /// Refused for as long as `bindings` is.
    pub pinned: bool,
}

impl Registration {
    /// A registration without any option.
    pub fn new(hostname: impl Into<String>, upstream: Upstream) -> Self {
        Self {
            hostname: hostname.into(),
            label: None,
            upstream,
            allocate_port: false,
            wildcard: false,
            insecure_upstream_tls: false,
            host_header: None,
            allow_remote_upstream: false,
            override_owner: false,
            bindings: false,
            pinned: false,
        }
    }
}

/// What the rules need besides the state and the request.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// The running configuration.
    pub config: &'a Config,
    pub caller: Caller,
    pub user_sites: &'a UserSites,
    /// The revision that the state gets if the request changes it.
    pub revision: u64,
    pub now: Timestamp,
    /// The TCP ports that something on this host listens on. Only needed if
    /// [`Request::needs_listening_ports`].
    pub listening: &'a BTreeSet<u16>,
}

/// The result of a request that is allowed.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// The hostname of the request, or the name of its Zone, parsed, if it has one.
    pub hostname: Option<Hostname>,
    /// The port that was reserved or released, or that a registration had reserved.
    pub port: Option<u16>,
    /// The new state. `None` if the request asks for what is already so.
    pub state: Option<State>,
}

/// Checks `request` and makes the change it asks for, without touching `state`.
pub fn apply(state: &State, context: &Context<'_>, request: &Request) -> Result<Outcome> {
    match request {
        Request::Register(registration) => routes::register(state, context, registration),
        Request::Unregister(hostname) => routes::unregister(state, context, hostname),
        Request::AddZone { name, tls } => zones::add(state, context, name, *tls),
        Request::RemoveZone(name) => zones::remove(state, context, name),
        Request::AllocatePort { hostname, label } => {
            ports::allocate(state, context, hostname.as_deref(), label.as_deref())
        }
        Request::ReleasePort(port) => ports::release(state, context, *port),
    }
}
