//! The instance lock against real processes.
//!
//! One test on purpose: a process forked by a test running in parallel would briefly share the
//! lock's descriptor and make the checks after a release unreliable.

use std::path::Path;
use std::process::{Command, Stdio};

use dns_manager_core::error::ErrorCode;
use dns_manager_core::state::InstanceLock;

const LOCK_PATH: &str = "DNS_MANAGER_TEST_LOCK";

/// Not a test of its own: the other test runs it as a second daemon.
#[test]
#[ignore = "run as a child process by `one_instance_at_a_time`"]
fn second_instance() {
    let Some(path) = std::env::var_os(LOCK_PATH) else {
        return;
    };
    let code = match InstanceLock::acquire(Path::new(&path)) {
        Ok(_) => 0,
        Err(error) => {
            eprintln!("{error}");
            error.code.exit_category().code()
        }
    };
    std::process::exit(code.into());
}

fn run_second_instance(path: &Path) -> (Option<i32>, String) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "second_instance", "--ignored", "--nocapture"])
        .env(LOCK_PATH, path)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn one_instance_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("daemon.lock");
    let lock = InstanceLock::acquire(&path).unwrap();

    let (code, stderr) = run_second_instance(&path);
    assert_eq!(code, Some(3), "{stderr}");
    assert!(stderr.contains(path.to_str().unwrap()), "{stderr}");

    let error = InstanceLock::acquire(&path).unwrap_err();
    assert_eq!(error.code, ErrorCode::AlreadyRunning);

    // A child that outlives the daemon must not keep the lock.
    let mut child = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    drop(lock);
    let (code, stderr) = run_second_instance(&path);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(child.try_wait().unwrap().is_none());
    drop(child.stdin.take());
    child.wait().unwrap();

    let error = InstanceLock::acquire(&dir.path().join("absent/daemon.lock")).unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
}
