//! The rules for changing what is registered. Nothing here does I/O: a request and the Desired
//! State give a new state or an error, and the Reconciler saves it.

mod routes;
#[cfg(test)]
mod tests;
pub mod upstream;

use std::collections::BTreeSet;

use crate::config::Config;
use crate::domain::hostname::Hostname;
use crate::domain::upstream::Upstream;
use crate::error::Result;
use crate::state::State;
use crate::time::Timestamp;

/// The label of an Owner that gives none.
pub const DEFAULT_LABEL: &str = "default";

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
}

/// Everything that `register` is asked for. Nothing in it is checked yet.
#[derive(Debug, Clone, PartialEq)]
pub struct Registration {
    pub hostname: String,
    /// [`DEFAULT_LABEL`] if `None`.
    pub label: Option<String>,
    pub upstream: Upstream,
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

/// The names that the user's own configuration of the proxy serves, each with its port.
///
/// Empty as long as nothing has read that configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserSites(BTreeSet<(String, u16)>);

impl UserSites {
    /// Whether the user's configuration serves `host`, which may start with `*.`, on `port`.
    pub fn serves(&self, host: &str, port: u16) -> bool {
        self.0.contains(&(host.to_ascii_lowercase(), port))
    }
}

impl<H: AsRef<str>> FromIterator<(H, u16)> for UserSites {
    fn from_iter<I: IntoIterator<Item = (H, u16)>>(sites: I) -> Self {
        let lowercase = |(host, port): (H, u16)| (host.as_ref().to_ascii_lowercase(), port);
        Self(sites.into_iter().map(lowercase).collect())
    }
}

impl Extend<(String, u16)> for UserSites {
    fn extend<I: IntoIterator<Item = (String, u16)>>(&mut self, sites: I) {
        self.0.extend(sites);
    }
}

impl IntoIterator for UserSites {
    type Item = (String, u16);
    type IntoIter = std::collections::btree_set::IntoIter<(String, u16)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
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
}

/// The result of a request that is allowed.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// The hostname of the request, parsed.
    pub hostname: Hostname,
    /// The new state. `None` if the request asks for what is already so.
    pub state: Option<State>,
}

/// Checks `request` and makes the change it asks for, without touching `state`.
pub fn apply(state: &State, context: &Context<'_>, request: &Request) -> Result<Outcome> {
    match request {
        Request::Register(registration) => routes::register(state, context, registration),
        Request::Unregister(hostname) => routes::unregister(state, context, hostname),
    }
}
