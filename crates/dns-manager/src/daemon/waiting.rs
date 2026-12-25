//! Waiting for a saved change to be applied, outside the single writer: a slow service holds up
//! only those who wait for it (plan §3.3).

use std::time::Duration;

use dns_manager_core::error::{DaemonError, ErrorCode};
use serde_json::{Map, Value};
use tokio::sync::watch;
use tokio::time::timeout;

/// Waits until `check` finds in a read model that the change is applied, or has failed.
///
/// The value there is at once is checked too. Fails with `timeout` after `limit`, and if the
/// daemon stops.
pub async fn until<T, R>(
    model: &mut watch::Receiver<T>,
    limit: Duration,
    mut check: impl FnMut(&T) -> Option<R>,
) -> Result<R, DaemonError> {
    let found = async {
        loop {
            let found = check(&model.borrow_and_update());
            if let Some(found) = found {
                return Ok(found);
            }
            model.changed().await.map_err(|_| {
                DaemonError::new(ErrorCode::DaemonUnreachable, "the daemon is stopping")
            })?;
        }
    };
    timeout(limit, found).await.unwrap_or_else(|_| {
        let message = format!("it was not applied within {}", seconds(limit));
        Err(DaemonError::new(ErrorCode::Timeout, message))
    })
}

fn seconds(duration: Duration) -> String {
    format!("{} s", duration.as_secs_f64())
}

/// The failure of a request whose change is saved all the same (ADR-0011): `what` says so in
/// words, and the details say so to programs.
pub fn saved_but(what: &str, revision: u64, mut error: DaemonError) -> DaemonError {
    error.message = format!("{what}: {}", error.message);
    let mut details = error.details.take().map_or_else(Map::new, |map| *map);
    details.insert("stored".into(), Value::Bool(true));
    details.insert("revision".into(), revision.into());
    error.with_details(details)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_present_value_counts_and_so_does_a_later_one() {
        let sender = watch::Sender::new(1);
        let mut model = sender.subscribe();
        let limit = Duration::from_secs(1);
        let at_least = |wanted: u32| move |seen: &u32| (*seen >= wanted).then_some(*seen);
        assert_eq!(until(&mut model, limit, at_least(1)).await, Ok(1));

        let waiting = tokio::spawn({
            let mut model = sender.subscribe();
            async move { until(&mut model, limit, at_least(2)).await }
        });
        tokio::task::yield_now().await;
        sender.send_replace(2);
        assert_eq!(waiting.await.unwrap(), Ok(2));

        let late = until(&mut model, limit, at_least(3)).await.unwrap_err();
        assert_eq!(late.code, ErrorCode::Timeout);
        assert_eq!(late.message, "it was not applied within 1 s");

        drop(sender);
        let gone = until(&mut model, limit, at_least(3)).await.unwrap_err();
        assert_eq!(gone.code, ErrorCode::DaemonUnreachable);
    }

    #[test]
    fn a_saved_change_is_named_in_the_message_and_the_details() {
        let cause = DaemonError::new(ErrorCode::ApplyFailed, "no Caddy").with_hint("install it");
        let error = saved_but("`a.test` is stored, but not served", 7, cause);
        assert_eq!(
            error.message,
            "`a.test` is stored, but not served: no Caddy"
        );
        assert_eq!(error.hint.as_deref(), Some("install it"));
        let details = Value::Object(*error.details.unwrap());
        assert_eq!(
            details,
            serde_json::json!({ "stored": true, "revision": 7 })
        );
    }
}
