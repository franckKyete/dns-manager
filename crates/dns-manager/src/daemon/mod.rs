//! Daemon process lifecycle.

pub mod control;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the daemon command does not start the runtime yet"
    )
)]
pub mod logging;
pub mod notify;
pub mod runtime;
pub mod signals;
