//! Changes of the Desired State that callers ask for. The rules are in `registry`; this is where
//! their result is saved.

use tokio::sync::oneshot;

use super::{Input, Reconciler, ReconcilerHandle, stopped};
use crate::domain::hostname::Hostname;
use crate::domain::route::Route;
use crate::error::Result;
use crate::registry::{self, Caller, Context, Request};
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
    /// The name of the Zone, for a request about one.
    pub hostname: Hostname,
    /// The stored Route. `None` after it was unregistered.
    pub route: Option<Route>,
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
        let context = Context {
            config: &config,
            caller,
            user_sites: &user_sites,
            // The one that `change` gives the state.
            revision: self.issued + 1,
            now: Timestamp::now(),
        };
        let outcome = registry::apply(&self.state, &context, request)?;
        let changed = outcome.state.is_some();
        if let Some(state) = outcome.state {
            self.change(state).await?;
        } else if self.unsaved {
            // Nothing is acknowledged before it is saved, and the file may be behind.
            self.accept(self.state.clone()).await?;
            self.publish_desired();
        }
        Ok(Mutated {
            revision: self.state.revision,
            changed,
            route: self.state.routes.get(&outcome.hostname).cloned(),
            hostname: outcome.hostname,
        })
    }
}
