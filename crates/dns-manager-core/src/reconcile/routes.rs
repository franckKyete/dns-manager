//! What became of the stored Routes: a read model next to the status (ADR-0011).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::pipeline::LeftOut;
use crate::diagnostics::status::RouteCounts;
use crate::domain::hostname::Hostname;
use crate::domain::route::Route;
use crate::error::DaemonError;

/// The Routes at one moment.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Routes {
    /// One entry for every stored Route.
    pub routes: BTreeMap<Hostname, RouteStatus>,
    /// The stored Routes themselves, with the same keys.
    pub stored: BTreeMap<Hostname, Route>,
    /// The hostnames that the proxy may serve, whether or not they are still stored: those of the
    /// last run that succeeded, and those it was never seen to drop since. After a restart of the
    /// daemon, first those of the files on disk. A name that is not in here is not served.
    pub may_serve: BTreeSet<Hostname>,
    /// The last run of the proxy that finished, since the daemon started. A removed Route has no
    /// entry, so this is how to tell whether its removal is applied.
    pub last_run: Option<LastRun>,
}

impl Routes {
    /// How many Routes are in each state.
    pub fn counts(&self) -> RouteCounts {
        let mut counts = RouteCounts::default();
        for status in self.routes.values() {
            match status.state {
                RouteState::Pending => counts.pending += 1,
                RouteState::Failed => counts.failed += 1,
                RouteState::Unknown => {}
            }
        }
        counts
    }
}

/// Whether the proxy serves a stored Route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStatus {
    /// The revision of the stored Route that this is about.
    pub revision: u64,
    /// The proxy serves the stored version. `false` also if it serves an older one.
    pub applied: bool,
    pub state: RouteState,
    /// Set exactly when `state` is [`Failed`](RouteState::Failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<DaemonError>,
}

/// Separate from [`RouteStatus::applied`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteState {
    /// The health is not known.
    Pending,
    /// The Route was left out, or the last attempt to apply it failed.
    Failed,
    /// A value from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
}

/// How a run of the proxy ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastRun {
    /// Counts the runs of the proxy that finished since the daemon started.
    pub number: u64,
    /// The revision of the Desired State that the run was for.
    pub revision: u64,
    /// `None` if it succeeded, whether or not it left Routes out.
    pub error: Option<DaemonError>,
    /// The service was seen not to run after a failed run, so it serves no Route at all.
    pub stopped: bool,
}

/// How a run that failed left the service.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Left {
    /// The service does not run.
    pub(super) stopped: bool,
    /// Nothing is known to be served.
    pub(super) unserved: bool,
    /// The previous configuration could not be put back, so the new one may be in use.
    pub(super) in_doubt: bool,
}

/// Keeps the facts that [`Routes`] follows from. The Reconciler owns it.
///
/// A Route is compared as a whole, so a changed one is neither applied nor failed until a run has
/// seen it.
#[derive(Debug, Default)]
pub(super) struct RouteBook {
    stored: BTreeMap<Hostname, Route>,
    /// The versions that the proxy serves. Not known after a restart of the daemon until a run
    /// succeeds.
    live: BTreeMap<Hostname, Route>,
    /// See [`Routes::may_serve`].
    may_serve: BTreeSet<Hostname>,
    /// The versions that could not be applied, and why.
    failed: BTreeMap<Hostname, (Route, DaemonError)>,
    last_run: Option<LastRun>,
    sender: watch::Sender<Arc<Routes>>,
}

impl RouteBook {
    /// `may_serve` is what the proxy was told to serve before the daemon started.
    pub(super) fn new(stored: &BTreeMap<Hostname, Route>, may_serve: BTreeSet<Hostname>) -> Self {
        let mut book = Self {
            may_serve,
            ..Self::default()
        };
        book.set_desired(stored);
        book
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Arc<Routes>> {
        self.sender.subscribe()
    }

    pub(super) fn counts(&self) -> RouteCounts {
        self.sender.borrow().counts()
    }

    pub(super) fn set_desired(&mut self, stored: &BTreeMap<Hostname, Route>) {
        self.stored.clone_from(stored);
        self.publish();
    }

    /// A run for `revision` succeeded: the proxy serves `routes` except for those `left_out`.
    pub(super) fn applied(
        &mut self,
        revision: u64,
        mut routes: BTreeMap<Hostname, Route>,
        left_out: LeftOut,
    ) {
        self.failed.clear();
        for (hostname, error) in left_out {
            if let Some(route) = routes.remove(&hostname) {
                self.failed.insert(hostname, (route, error));
            }
        }
        self.may_serve = routes.keys().cloned().collect();
        self.live = routes;
        self.finish_run(revision, None, false);
    }

    /// A run for `revision` found nothing to do, because the host is not set up for the proxy and
    /// no Route is stored. Unless it is `stopped`, it may still serve what it did.
    pub(super) fn not_set_up(&mut self, revision: u64, stopped: bool) {
        self.failed.clear();
        self.live.clear();
        if stopped {
            self.may_serve.clear();
        }
        self.finish_run(revision, None, stopped);
    }

    /// A run for `revision`, which was given `routes`, failed with `error`. The proxy serves what
    /// it served before, unless `left` says otherwise.
    pub(super) fn failed(
        &mut self,
        revision: u64,
        routes: BTreeMap<Hostname, Route>,
        mut left_out: LeftOut,
        error: &DaemonError,
        left: Left,
    ) {
        if left.stopped || left.unserved {
            self.live.clear();
        }
        if left.stopped {
            self.may_serve.clear();
        } else if left.in_doubt {
            let new = routes.keys().filter(|name| !left_out.contains_key(name));
            self.may_serve.extend(new.cloned());
        }
        self.failed.clear();
        for (hostname, route) in routes {
            let own = left_out.remove(&hostname);
            // A version that is live did not have to be applied.
            if own.is_none() && self.live.get(&hostname) == Some(&route) {
                continue;
            }
            let error = own.unwrap_or_else(|| error.clone());
            self.failed.insert(hostname, (route, error));
        }
        self.finish_run(revision, Some(error.clone()), left.stopped);
    }

    /// How many runs have finished.
    pub(super) fn runs(&self) -> u64 {
        self.last_run.as_ref().map_or(0, |run| run.number)
    }

    /// Whether the last attempt to apply the stored Route of `hostname` failed.
    pub(super) fn is_failed(&self, hostname: &Hostname) -> bool {
        let failed = self.failed.get(hostname);
        failed.is_some_and(|(tried, _)| self.stored.get(hostname) == Some(tried))
    }

    fn finish_run(&mut self, revision: u64, error: Option<DaemonError>, stopped: bool) {
        let number = self.runs() + 1;
        self.last_run = Some(LastRun {
            number,
            revision,
            error,
            stopped,
        });
        self.publish();
    }

    fn publish(&self) {
        let status = |(hostname, route): (&Hostname, &Route)| {
            let failed = self.failed.get(hostname);
            let error = failed
                .filter(|(tried, _)| tried == route)
                .map(|(_, error)| error.clone());
            let status = RouteStatus {
                revision: route.revision,
                applied: self.live.get(hostname) == Some(route),
                state: if error.is_some() {
                    RouteState::Failed
                } else {
                    RouteState::Pending
                },
                error,
            };
            (hostname.clone(), status)
        };
        let next = Routes {
            routes: self.stored.iter().map(status).collect(),
            stored: self.stored.clone(),
            may_serve: self.may_serve.clone(),
            last_run: self.last_run.clone(),
        };
        self.sender.send_if_modified(|current| {
            let changed = **current != next;
            if changed {
                *current = Arc::new(next);
            }
            changed
        });
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::error::ErrorCode;

    fn name(name: &str) -> Hostname {
        name.parse().unwrap()
    }

    fn routes(versions: &[(&str, u64)]) -> BTreeMap<Hostname, Route> {
        let route = |revision| -> Route {
            let value: Value = json!({
                "id": "00000000-0000-0000-0000-000000000000",
                "owner_node": "00000000-0000-0000-0000-000000000000",
                "owner": { "uid": 1000, "label": "default" },
                "upstream": { "scheme": "http", "host": "localhost", "port": 3000 },
                "options": {
                    "wildcard": false, "insecure_upstream_tls": false,
                    "host_header": null, "allow_remote_upstream": false
                },
                "pinned": false, "bindings": [], "revision": revision,
                "created_at": "2026-12-23T15:00:00Z", "updated_at": "2026-12-23T15:00:00Z"
            });
            serde_json::from_value(value).unwrap()
        };
        let versions = versions.iter();
        versions.map(|(n, v)| (name(n), route(*v))).collect()
    }

    fn error(message: &str) -> DaemonError {
        DaemonError::new(ErrorCode::ApplyFailed, message)
    }

    /// `applied` and the error message of one Route.
    fn seen(book: &RouteBook, hostname: &str) -> (bool, Option<String>) {
        let routes = book.subscribe().borrow().clone();
        let status = &routes.routes[&name(hostname)];
        assert_eq!(status.state == RouteState::Failed, status.error.is_some());
        let message = status.error.as_ref().map(|e| e.message.clone());
        (status.applied, message)
    }

    #[test]
    fn a_changed_route_is_neither_applied_nor_failed_until_a_run() {
        let stored = routes(&[("a.test", 1), ("b.test", 1)]);
        let mut book = RouteBook::new(&stored, BTreeSet::new());
        assert_eq!(seen(&book, "a.test"), (false, None));
        let left_out = [(name("b.test"), error("site-conflict"))].into();
        book.applied(1, stored, left_out);
        assert_eq!(seen(&book, "a.test"), (true, None));
        assert_eq!(seen(&book, "b.test"), (false, Some("site-conflict".into())));

        book.set_desired(&routes(&[("a.test", 2), ("b.test", 2)]));
        assert_eq!(seen(&book, "a.test"), (false, None));
        assert_eq!(seen(&book, "b.test"), (false, None));
    }

    #[test]
    fn a_failed_run_fails_only_what_it_had_to_apply() {
        let first = routes(&[("a.test", 1), ("b.test", 1)]);
        let mut book = RouteBook::new(&first, BTreeSet::new());
        book.applied(1, first, LeftOut::new());

        let second = routes(&[("a.test", 1), ("b.test", 2), ("c.test", 2)]);
        book.set_desired(&second);
        let left_out = [(name("c.test"), error("bad route"))].into();
        book.failed(
            2,
            second.clone(),
            left_out,
            &error("reload"),
            Left::default(),
        );
        assert_eq!(seen(&book, "a.test"), (true, None));
        assert_eq!(seen(&book, "b.test"), (false, Some("reload".into())));
        assert_eq!(seen(&book, "c.test"), (false, Some("bad route".into())));
        let last_run = book.subscribe().borrow().last_run.clone().unwrap();
        assert_eq!(last_run.revision, 2);
        assert_eq!(last_run.error, Some(error("reload")));

        // A proxy that is down serves nothing.
        let unserved = Left {
            unserved: true,
            ..Left::default()
        };
        book.failed(2, second.clone(), LeftOut::new(), &error("down"), unserved);
        assert_eq!(seen(&book, "a.test"), (false, Some("down".into())));
        // Not known to serve them, but not seen to drop them either.
        assert_eq!(may_serve(&book), ["a.test", "b.test"]);
        let stopped = Left {
            stopped: true,
            ..Left::default()
        };
        book.failed(2, second, LeftOut::new(), &error("down"), stopped);
        assert!(may_serve(&book).is_empty());
    }

    fn may_serve(book: &RouteBook) -> Vec<String> {
        let routes = book.subscribe().borrow().clone();
        routes.may_serve.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn what_was_served_before_the_start_is_only_forgotten_once_it_is_seen_to_be_gone() {
        let old: BTreeSet<_> = [name("old.test")].into();
        let mut book = RouteBook::new(&BTreeMap::new(), old.clone());
        book.failed(
            1,
            BTreeMap::new(),
            LeftOut::new(),
            &error("x"),
            Left::default(),
        );
        book.not_set_up(1, false);
        assert_eq!(may_serve(&book), ["old.test"]);
        book.applied(2, BTreeMap::new(), LeftOut::new());
        assert!(may_serve(&book).is_empty());

        // A new version that could not be taken back may be in use.
        let new = routes(&[("new.test", 3)]);
        let in_doubt = Left {
            in_doubt: true,
            ..Left::default()
        };
        book.failed(3, new, LeftOut::new(), &error("x"), in_doubt);
        assert_eq!(may_serve(&book), ["new.test"]);
    }
}
