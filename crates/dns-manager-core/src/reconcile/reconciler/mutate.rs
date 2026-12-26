//! Changes of the Desired State that callers ask for. The rules are in `registry`; this is where
//! their result is saved.

use std::collections::BTreeSet;

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::{Input, Reconciler, ReconcilerHandle, stopped};
use crate::domain::hostname::Hostname;
use crate::domain::route::Route;
use crate::error::Result;
use crate::events::SubsystemId;
use crate::registry::{self, Caller, Context, Request};
use crate::state::State;
use crate::time::Timestamp;

/// A request on its way to the single writer.
pub(super) struct Mutation {
    caller: Caller,
    request: Request,
    reply: oneshot::Sender<Result<Mutated>>,
}

/// What a request came to. Everything in it is saved.
#[derive(Debug, Clone, PartialEq)]
pub struct Mutated {
    /// Of the Desired State after the request.
    pub revision: u64,
    /// `false` if the request asked for what is already so. Nothing is saved then, unless an
    /// earlier save had failed.
    pub changed: bool,
    /// Of the request, if it names one: of a Route, or the name of a Zone.
    pub hostname: Option<Hostname>,
    /// The port that was reserved or released, or that a registration had reserved.
    pub port: Option<u16>,
    /// The stored Route of `hostname`. `None` after it was unregistered.
    pub route: Option<Route>,
    /// Set if the request asked again for a Route that had failed: only what a run of the proxy
    /// with a higher [`number`](crate::reconcile::LastRun::number) than this finds counts.
    pub after_run: Option<u64>,
}

impl ReconcilerHandle {
    /// Changes the Desired State as `caller` asks, and returns once that is saved, without waiting
    /// for it to be applied. [`routes`](Self::routes) tells when it is. After an error the Desired
    /// State is as it was.
    ///
    /// `caller` has to come from the socket, never from the request.
    pub async fn mutate(&self, caller: Caller, request: Request) -> Result<Mutated> {
        let (reply, answer) = oneshot::channel();
        let mutation = Mutation {
            caller,
            request,
            reply,
        };
        let input = Input::Mutate(Box::new(mutation));
        self.inputs.send(input).await.map_err(|_| stopped())?;
        answer.await.unwrap_or_else(|_| Err(stopped()))
    }
}

impl Reconciler {
    pub(super) async fn answer(&mut self, mutation: Mutation) {
        let Mutation {
            caller,
            request,
            reply,
        } = mutation;
        let result = self.mutate(caller, &request).await;
        // The caller may have gone away.
        let _ = reply.send(result);
    }

    async fn mutate(&mut self, caller: Caller, request: &Request) -> Result<Mutated> {
        let config = self.config.borrow().clone();
        // Only the proxy has any.
        let user_sites = self
            .lanes
            .iter()
            .find_map(|lane| lane.subsystem.user_sites());
        let user_sites = user_sites.unwrap_or_default();
        let listening = if request.needs_listening_ports() {
            self.network.listening_ports().await?
        } else {
            BTreeSet::new()
        };
        let context = Context {
            config: &config,
            caller,
            user_sites: &user_sites,
            // The one that `change` gives the state.
            revision: self.issued + 1,
            now: Timestamp::now(),
            listening: &listening,
        };
        let outcome = registry::apply(&self.state, &context, request)?;
        let changed = outcome.state.is_some();
        let mut after_run = None;
        if let Some(state) = outcome.state {
            // Before the change, so that the run it asks for knows.
            if request.is_about_what_is_served() {
                self.lanes.requested_by_user();
            }
            self.change(state).await?;
        } else if self.unsaved {
            // Nothing is acknowledged before it is saved, and the file may be behind.
            self.accept(self.state.clone()).await?;
            self.publish_desired();
        }
        // What made it fail may be gone, and only a run can tell (ADR-0011).
        if let (false, Request::Register(_), Some(name)) = (changed, request, &outcome.hostname)
            && self.routes.is_failed(name)
        {
            let running = self.lanes.request_again(SubsystemId::Proxy, Instant::now());
            after_run = Some(self.routes.runs() + u64::from(running));
        }
        Ok(Mutated {
            after_run,
            revision: self.state.revision,
            changed,
            route: outcome
                .hostname
                .as_ref()
                .and_then(|name| self.state.routes.get(name))
                .cloned(),
            hostname: outcome.hostname,
            port: outcome.port,
        })
    }

    /// The part of the audit that releases the port reservations no Route ever used.
    pub(super) async fn release_unused_ports(&mut self) {
        let now = Timestamp::now();
        // Most audits have nothing to release, and then need not look at the ports.
        if registry::release_unused(&self.state, now, &BTreeSet::new()).is_none() {
            return;
        }
        let listening = match self.network.listening_ports().await {
            Ok(listening) => listening,
            Err(error) => {
                tracing::warn!(%error, "port reservations are kept");
                return;
            }
        };
        let Some(state) = registry::release_unused(&self.state, now, &listening) else {
            return;
        };
        let ports = |state: &State| {
            state
                .port_allocations
                .keys()
                .copied()
                .collect::<BTreeSet<_>>()
        };
        let released: Vec<u16> = ports(&self.state)
            .difference(&ports(&state))
            .copied()
            .collect();
        // A failed save is logged there, and the next audit tries again.
        if self.change(state).await.is_ok() {
            tracing::info!(?released, "released port reservations that were never used");
        }
    }
}
