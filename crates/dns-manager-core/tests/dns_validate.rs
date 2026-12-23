//! Staging a drop-in and checking it with the real dnsmasq.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dns_manager_core::dns::DropInFiles;
use dns_manager_core::dns::validate::SyntaxCheck;
use dns_manager_core::error::ErrorCode;
use dns_manager_core::paths::Paths;
use rustix::fs::{CWD, FileType, Mode};

const VALID: &str = "local=/a.test/\naddress=/a.test/192.168.1.42\n";

struct Managed {
    root: tempfile::TempDir,
    paths: Paths,
    files: DropInFiles,
}

fn managed() -> Managed {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(root.path());
    fs::create_dir_all(&paths.dnsmasq_dir).unwrap();
    Managed {
        files: DropInFiles::new(&paths),
        root,
        paths,
    }
}

impl Managed {
    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.root.path().join(name);
        fs::write(&path, contents).unwrap();
        path
    }
}

fn check() -> SyntaxCheck {
    SyntaxCheck::new(Duration::from_secs(30))
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn staged_files_are_readable_by_dnsmasq_despite_the_umask() {
    // Process-wide, but the other tests here do not depend on it.
    rustix::process::umask(Mode::from_raw_mode(0o077));
    let managed = managed();
    let staged = managed.files.stage(VALID).unwrap();
    assert_eq!(fs::read_to_string(&staged).unwrap(), VALID);
    assert_eq!(mode(&staged), 0o644);
    assert_eq!(mode(staged.parent().unwrap()), 0o755);
    assert_eq!(mode(managed.files.previous().parent().unwrap()), 0o755);
    assert!(!managed.files.live().exists());
}

#[test]
fn staging_replaces_what_an_earlier_run_left() {
    let managed = managed();
    let first = managed.files.stage("old").unwrap();
    let second = managed.files.stage(VALID).unwrap();
    assert_ne!(first, second);
    let staged: Vec<_> = fs::read_dir(second.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(staged, [second]);
}

#[test]
fn a_missing_managed_directory_points_to_bootstrap() {
    let managed = managed();
    fs::remove_dir(&managed.paths.dnsmasq_dir).unwrap();
    let error = managed.files.stage(VALID).unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed);
    assert!(error.hint.unwrap().contains("dns-manager bootstrap"));
}

#[tokio::test]
async fn a_rejected_file_reports_what_dnsmasq_said() {
    let managed = managed();
    let staged = managed.files.stage(VALID).unwrap();
    check().run(&staged).await.unwrap();

    let staged = managed
        .files
        .stage("bind-dynamic\nno-such-option\n")
        .unwrap();
    let error = check().run(&staged).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed);
    assert!(error.message.contains("bad option at line 2"), "{error}");
    assert!(error.message.contains(staged.to_str().unwrap()), "{error}");
}

/// The main configuration includes the live file and must not see the other generations.
#[tokio::test]
async fn the_main_configuration_is_checked_with_the_live_file_only() {
    let managed = managed();
    let main = managed.write(
        "dnsmasq.conf",
        &format!("conf-dir={},*.conf\n", managed.paths.dnsmasq_dir.display()),
    );
    managed.files.stage("staged-nonsense\n").unwrap();
    fs::write(managed.files.previous(), "previous-nonsense\n").unwrap();
    fs::write(managed.files.live(), VALID).unwrap();
    check().run(&main).await.unwrap();

    fs::write(managed.files.live(), "live-nonsense\n").unwrap();
    let error = check().run(&main).await.unwrap_err();
    assert!(error.message.contains("bad option at line 1"), "{error}");
}

/// dnsmasq would not even start here, since the directory is missing too. The check cannot tell, so
/// `Forwarding::resolve` has to make sure that the file exists.
#[tokio::test]
async fn the_check_does_not_notice_a_missing_resolv_file() {
    let managed = managed();
    let file = managed.write("inherit.conf", "resolv-file=/nonexistent/resolv.conf\n");
    check().run(&file).await.unwrap();
}

#[tokio::test]
async fn a_missing_dnsmasq_is_named_with_a_hint() {
    let managed = managed();
    let file = managed.write("valid.conf", VALID);
    let check = SyntaxCheck::with_program("/nonexistent/dnsmasq", Duration::from_secs(30));
    let error = check.run(&file).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed);
    assert!(error.message.contains("/nonexistent/dnsmasq"), "{error}");
    assert_eq!(error.hint.unwrap(), "install the `dnsmasq` package");
}

/// dnsmasq blocks on opening a pipe that nobody writes to.
#[tokio::test(start_paused = true)]
async fn a_check_that_hangs_times_out_and_is_killed() {
    let managed = managed();
    let pipe = managed.root.path().join("pipe.conf");
    let mode = Mode::from_raw_mode(0o600);
    rustix::fs::mknodat(CWD, &pipe, FileType::Fifo, mode, 0).unwrap();

    let error = check().run(&pipe).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Timeout);

    let deadline = Instant::now() + Duration::from_secs(30);
    while runs_with(&pipe) {
        assert!(Instant::now() < deadline, "dnsmasq is still running");
        std::thread::yield_now();
    }
}

/// Whether a process has `path` in its arguments. A killed one has none left.
fn runs_with(path: &Path) -> bool {
    let path = path.to_str().unwrap();
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| fs::read(entry.ok()?.path().join("cmdline")).ok())
        .any(|arguments| String::from_utf8_lossy(&arguments).contains(path))
}
