//! The fake unit controller behaves like the real one, as seen through the trait.

use std::sync::Arc;

use dns_manager_core::error::ErrorCode;
use dns_manager_core::service::testing::{FakeUnits, job_failed, timed_out};
use dns_manager_core::service::traits::{UnitAction, UnitController};
use dns_manager_core::service::units::{CADDY, DNSMASQ};
use futures::StreamExt;

#[tokio::test]
async fn successful_actions_change_the_state_and_are_recorded() {
    let fake = Arc::new(FakeUnits::installed(&[DNSMASQ]));
    let units: Arc<dyn UnitController> = fake.clone();
    let mut changes = units.watch().await.unwrap();

    units.enable(DNSMASQ).await.unwrap();
    units.start(DNSMASQ).await.unwrap();
    units.restart(DNSMASQ).await.unwrap();
    let state = units.unit_state(DNSMASQ).await.unwrap();
    assert!(state.is_installed() && state.is_active() && state.enabled);

    units.stop(DNSMASQ).await.unwrap();
    assert!(!units.unit_state(DNSMASQ).await.unwrap().is_active());

    assert_eq!(changes.next().await.unwrap().active, "active");
    assert_eq!(changes.next().await.unwrap().active, "inactive");
    assert_eq!(
        fake.actions(),
        [
            UnitAction::Enable,
            UnitAction::Start,
            UnitAction::Restart,
            UnitAction::Stop
        ]
        .map(|action| (action, DNSMASQ.to_owned()))
    );
}

#[tokio::test]
async fn scripted_failures_apply_once_per_action_and_unit() {
    let units = FakeUnits::running(&[DNSMASQ, CADDY]);
    units.fail_next(
        UnitAction::Restart,
        DNSMASQ,
        job_failed(UnitAction::Restart, DNSMASQ),
    );
    units.fail_next(
        UnitAction::Restart,
        DNSMASQ,
        timed_out(UnitAction::Restart, DNSMASQ),
    );

    units.restart(CADDY).await.unwrap();
    units.reload(DNSMASQ).await.unwrap();
    let failed = units.restart(DNSMASQ).await.unwrap_err();
    assert_eq!(failed.code, ErrorCode::ApplyFailed);
    assert!(failed.hint.unwrap().contains("5 times in 10 seconds"));
    assert_eq!(units.unit_state(DNSMASQ).await.unwrap().active, "failed");
    let late = units.restart(DNSMASQ).await.unwrap_err();
    assert_eq!(late.code, ErrorCode::Timeout);
    units.restart(DNSMASQ).await.unwrap();

    let caddy = job_failed(UnitAction::ReloadOrRestart, CADDY);
    let hint = caddy.hint.unwrap();
    assert!(hint.contains("10 times in 4 hours"), "{hint}");
    assert!(!hint.contains("10 seconds"), "{hint}");

    units.fail_next_query(DNSMASQ, timed_out(UnitAction::Restart, DNSMASQ));
    units.unit_state(DNSMASQ).await.unwrap_err();
    units.unit_state(DNSMASQ).await.unwrap();
}

#[tokio::test]
async fn units_that_are_missing_or_down_refuse_as_systemd_would() {
    let units = FakeUnits::installed(&[DNSMASQ]);
    assert!(!units.unit_state(CADDY).await.unwrap().is_installed());
    for error in [
        units.start(CADDY).await.unwrap_err(),
        units.reload(DNSMASQ).await.unwrap_err(),
    ] {
        assert_eq!(error.code, ErrorCode::ApplyFailed);
    }
}
