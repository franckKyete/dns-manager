//! Bootstrap and teardown on a temporary root, with fake units and a fake `dnsmasq --test`.
//!
//! The tests own the files, so this user stands in for both root and the daemon's user.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dns_manager_core::accounts::Account;
use dns_manager_core::bootstrap::{
    Change, Host, Plan, TeardownPlan, Undo, apply, inspect, plan, plan_teardown, teardown,
};
use dns_manager_core::dns::validate::SyntaxCheck;
use dns_manager_core::error::{ErrorCode, Result};
use dns_manager_core::paths::Paths;
use dns_manager_core::service::testing::{FakeUnits, job_failed};
use dns_manager_core::service::traits::{UnitAction, UnitController, UnitState};
use dns_manager_core::service::units::{DAEMON, DNSMASQ};

const CONF: &str = "etc/dnsmasq.conf";
const DROP_IN: &str = "etc/dnsmasq.d/dns-manager/dns-manager.conf";
const MANIFEST: &str = "var/lib/dns-manager/bootstrap/manifest.json";
const LINE: &str = "conf-dir=/etc/dnsmasq.d/dns-manager,*.conf # managed by dns-manager\n";
const ORIGINAL: &str = "# Configuration file for dnsmasq.\n#port=5353\ncache-size=500\n";

struct Fixture {
    root: tempfile::TempDir,
    units: Arc<FakeUnits>,
    host: Host,
}

/// Every path below the root, with its mode and contents.
type Tree = BTreeMap<PathBuf, (u32, Vec<u8>)>;

impl Fixture {
    fn new(units: FakeUnits) -> Self {
        let root = tempfile::tempdir().unwrap();
        for dir in ["etc", "var/lib", "proc/net"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        for table in ["udp", "tcp"] {
            fs::write(root.path().join("proc/net").join(table), "").unwrap();
        }
        fs::write(root.path().join(CONF), ORIGINAL).unwrap();
        fs::set_permissions(root.path().join(CONF), fs::Permissions::from_mode(0o640)).unwrap();
        let me = Account {
            name: "me".into(),
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        };
        let units = Arc::new(units);
        let host = Host {
            paths: Paths::with_root(root.path()),
            units: Arc::clone(&units) as Arc<dyn UnitController>,
            service_user: Some(me.clone()),
            admin: me,
            syntax_check: check("true"),
        };
        Self { root, units, host }
    }

    fn stopped() -> Self {
        Self::new(FakeUnits::installed(&[DNSMASQ]))
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path)
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.path(path)).unwrap()
    }

    fn write(&self, path: &str, text: &str) {
        fs::create_dir_all(self.path(path).parent().unwrap()).unwrap();
        fs::write(self.path(path), text).unwrap();
    }

    fn tree(&self) -> Tree {
        fn walk(root: &Path, dir: &Path, tree: &mut Tree) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let metadata = fs::symlink_metadata(&path).unwrap();
                let contents = if metadata.is_file() {
                    fs::read(&path).unwrap()
                } else {
                    Vec::new()
                };
                let name = path.strip_prefix(root).unwrap().to_owned();
                tree.insert(name, (metadata.mode() & 0o7777, contents));
                if metadata.is_dir() {
                    walk(root, &path, tree);
                }
            }
        }
        let mut tree = Tree::new();
        walk(self.root.path(), self.root.path(), &mut tree);
        tree
    }

    async fn plan(&self) -> Plan {
        plan(&self.host, &inspect(&self.host).await.unwrap()).unwrap()
    }

    async fn bootstrap(&self) -> Result<()> {
        apply(&self.host, &self.plan().await).await
    }

    async fn plan_teardown(&self) -> TeardownPlan {
        plan_teardown(&self.host).await.unwrap()
    }

    async fn teardown(&self) -> TeardownPlan {
        let plan = self.plan_teardown().await;
        teardown(&self.host, &plan).await.unwrap();
        plan
    }

    async fn dnsmasq(&self) -> UnitState {
        self.units.unit_state(DNSMASQ).await.unwrap()
    }

    fn actions(&self) -> Vec<UnitAction> {
        self.units.actions().into_iter().map(|(a, _)| a).collect()
    }

    fn manifest(&self) -> serde_json::Value {
        serde_json::from_str(&self.read(MANIFEST)).unwrap()
    }
}

fn check(program: &str) -> SyntaxCheck {
    SyntaxCheck::with_program(program, Duration::from_secs(10))
}

fn active(daemon_enabled: bool) -> UnitState {
    UnitState {
        load: "loaded".into(),
        active: "active".into(),
        enabled: daemon_enabled,
    }
}

#[tokio::test]
async fn planning_writes_nothing_and_shows_exact_diffs() {
    let fixture = Fixture::stopped();
    let before = fixture.tree();
    let plan = fixture.plan().await;
    assert_eq!(fixture.tree(), before);
    assert!(fixture.actions().is_empty());
    assert_eq!(plan.blockers, []);

    let steps: Vec<_> = plan.changes.iter().map(ToString::to_string).collect();
    assert_eq!(
        steps,
        [
            "directory /var/lib/dns-manager, owner me, mode 0751",
            "directory /etc/dnsmasq.d, owner me, mode 0755",
            "directory /etc/dnsmasq.d/dns-manager, owner me, mode 0755",
            "new file /etc/dnsmasq.d/dns-manager/dns-manager.conf, owner me, mode 0644",
            "add one line to /etc/dnsmasq.conf, after a backup",
            "enable dnsmasq.service, so that it starts at boot",
            "start dnsmasq.service",
        ]
    );
    let diffs: Vec<_> = plan.changes.iter().filter_map(Change::diff).collect();
    assert_eq!(
        diffs,
        [
            "--- /dev/null\n\
             +++ /etc/dnsmasq.d/dns-manager/dns-manager.conf\n\
             @@ -0,0 +1,3 @@\n\
             +# Generated by dns-manager. Do not edit.\n\
             +bind-dynamic\n\
             +local-service\n"
                .to_owned(),
            format!(
                "--- /etc/dnsmasq.conf\n\
                 +++ /etc/dnsmasq.conf\n\
                 @@ -1,3 +1,4 @@\n \
                 # Configuration file for dnsmasq.\n \
                 #port=5353\n \
                 cache-size=500\n\
                 +{LINE}"
            ),
        ]
    );
}

#[tokio::test]
async fn bootstrap_prepares_the_host_and_a_second_run_does_nothing() {
    let fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();

    assert_eq!(fixture.read(CONF), format!("{ORIGINAL}{LINE}"));
    let mode = |path| fs::metadata(fixture.path(path)).unwrap().mode() & 0o7777;
    assert_eq!(mode(CONF), 0o640);
    assert_eq!(mode("etc/dnsmasq.d/dns-manager"), 0o755);
    assert_eq!(mode(DROP_IN), 0o644);
    assert_eq!(mode("var/lib/dns-manager"), 0o751);
    assert_eq!(fixture.actions(), [UnitAction::Enable, UnitAction::Start]);

    let manifest = fixture.manifest();
    assert_eq!(manifest["version"], 1);
    assert_eq!(manifest["complete"], true);
    let kinds: Vec<_> = manifest["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|change| change["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "ensure-dir",
            "ensure-dir",
            "ensure-dir",
            "create-file",
            "append-line",
            "unit-enable",
            "unit-start"
        ]
    );
    let backup = manifest["changes"][4]["backup"].as_str().unwrap();
    let backup = format!("var/lib/dns-manager/bootstrap/{backup}");
    assert_eq!(fixture.read(&backup), ORIGINAL);
    assert_eq!(mode(&backup), 0o640);

    let tree = fixture.tree();
    assert_eq!(fixture.plan().await.changes, []);
    fixture.bootstrap().await.unwrap();
    assert_eq!(fixture.tree(), tree);
    assert_eq!(fixture.actions().len(), 2);
}

#[tokio::test]
async fn no_caddy_file_is_touched() {
    let fixture = Fixture::stopped();
    fixture.write("etc/caddy/Caddyfile", "{\n admin :2019\n}\n");
    fixture.bootstrap().await.unwrap();
    let caddy: Vec<_> = fixture
        .tree()
        .into_iter()
        .filter(|(path, _)| path.to_string_lossy().contains("addy"))
        .collect();
    assert_eq!(caddy.len(), 2);
    assert_eq!(caddy[1].1.1, b"{\n admin :2019\n}\n");
    let admin = inspect(&fixture.host).await.unwrap().caddy_admin.unwrap();
    assert_eq!((&*admin.address, admin.local), (":2019", false));
}

#[tokio::test]
async fn teardown_restores_every_byte_and_is_a_no_op_afterwards() {
    for original in ["", "no newline at the end", "caf\u{e9}\r\n\n\n", ORIGINAL] {
        let fixture = Fixture::stopped();
        fs::write(fixture.path(CONF), original).unwrap();
        let before = fixture.tree();
        fixture.bootstrap().await.unwrap();
        // The daemon has worked since.
        fixture.write(DROP_IN, "address=/myapp.test/192.0.2.1\n");
        fixture.write("etc/dnsmasq.d/dns-manager/.prev/dns-manager.conf", "x");
        fixture.write("etc/dnsmasq.d/dns-manager/.unproven", "");
        fixture.write("etc/dnsmasq.d/dns-manager/.staging/dns-manager.conf.1", "");

        let plan = fixture.teardown().await;
        assert_eq!(plan.warnings, [""; 0]);
        assert_eq!(fixture.tree(), before, "{original:?}");
        let dnsmasq = fixture.dnsmasq().await;
        assert!(!dnsmasq.is_active() && !dnsmasq.enabled);

        let actions = fixture.actions().len();
        assert_eq!(fixture.teardown().await.steps, []);
        assert_eq!(fixture.tree(), before);
        assert_eq!(fixture.actions().len(), actions);
    }
}

#[tokio::test]
async fn a_missing_configuration_is_created_and_removed_again() {
    let fixture = Fixture::stopped();
    fs::remove_file(fixture.path(CONF)).unwrap();
    let before = fixture.tree();
    fixture.bootstrap().await.unwrap();
    assert_eq!(fixture.read(CONF), LINE);
    fixture.teardown().await;
    assert_eq!(fixture.tree(), before);
}

#[tokio::test]
async fn state_and_existing_directories_survive_teardown() {
    let fixture = Fixture::stopped();
    fixture.write("var/lib/dns-manager/state.json", "{}");
    let managed_dir = fixture.path("etc/dnsmasq.d/dns-manager");
    fs::create_dir_all(&managed_dir).unwrap();
    fs::set_permissions(&managed_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let before = fixture.tree();
    fixture.bootstrap().await.unwrap();
    assert_eq!(fs::metadata(&managed_dir).unwrap().mode() & 0o777, 0o755);
    fixture.teardown().await;
    assert_eq!(fixture.tree(), before);
}

#[tokio::test]
async fn state_written_after_bootstrap_survives_teardown() {
    let fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();
    fixture.write("var/lib/dns-manager/state.json", "{}");
    fixture.teardown().await;
    assert_eq!(fixture.read("var/lib/dns-manager/state.json"), "{}");
    assert!(!fixture.path("var/lib/dns-manager/bootstrap").exists());
}

#[tokio::test]
async fn a_running_dnsmasq_is_restarted_and_left_running() {
    let fixture = Fixture::new(FakeUnits::running(&[DNSMASQ]));
    fixture.bootstrap().await.unwrap();
    assert_eq!(fixture.actions(), [UnitAction::Restart]);
    fixture.bootstrap().await.unwrap();
    assert_eq!(fixture.actions().len(), 1);

    let plan = fixture.teardown().await;
    assert_eq!(
        plan.steps.last(),
        Some(&Undo::RestartUnit { unit: DNSMASQ })
    );
    assert_eq!(fixture.actions(), [UnitAction::Restart; 2]);
    assert_eq!(fixture.dnsmasq().await, active(true));
}

#[tokio::test]
async fn edits_after_bootstrap_are_kept() {
    let fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();
    fixture.write(CONF, &format!("# mine\n{ORIGINAL}{LINE}port=54\n"));
    assert_eq!(fixture.plan().await.changes, []);

    let plan = fixture.teardown().await;
    assert_eq!(fixture.read(CONF), format!("# mine\n{ORIGINAL}port=54\n"));
    assert_eq!(plan.warnings.len(), 1);
    assert!(plan.warnings[0].contains("was edited"), "{plan:?}");
    let backup = plan.warnings[0].rsplit(' ').next().unwrap();
    assert_eq!(fs::read_to_string(backup).unwrap(), ORIGINAL);
    assert_eq!(fixture.teardown().await.steps, []);
}

#[tokio::test]
async fn a_replaced_configuration_gets_the_line_again_and_its_own_backup() {
    let fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();
    let first = fixture.manifest()["changes"][4]["backup"].clone();
    fixture.write(CONF, "cache-size=1\n");
    fixture.bootstrap().await.unwrap();
    assert_eq!(fixture.read(CONF), format!("cache-size=1\n{LINE}"));
    assert_eq!(fixture.actions().last(), Some(&UnitAction::Restart));
    let first = format!("var/lib/dns-manager/bootstrap/{}", first.as_str().unwrap());
    assert_eq!(fixture.read(&first), ORIGINAL);

    fixture.teardown().await;
    assert_eq!(fixture.read(CONF), "cache-size=1\n");
    assert_eq!(fixture.read(&first), ORIGINAL);
    assert!(
        !fixture.dnsmasq().await.is_active(),
        "it was stopped at first"
    );
}

#[tokio::test]
async fn an_include_of_the_administrator_is_used_and_never_removed() {
    let fixture = Fixture::stopped();
    let conf = "conf-dir=/etc/dnsmasq.d/dns-manager\n";
    fixture.write(CONF, conf);
    let before = fixture.tree();
    fixture.bootstrap().await.unwrap();
    assert_eq!(fixture.read(CONF), conf);
    fixture.teardown().await;
    assert_eq!(fixture.tree(), before);
}

#[tokio::test]
async fn an_existing_drop_in_is_never_overwritten() {
    let fixture = Fixture::stopped();
    fixture.write(DROP_IN, "from the daemon");
    fixture.bootstrap().await.unwrap();
    assert_eq!(fixture.read(DROP_IN), "from the daemon");
}

#[tokio::test]
async fn a_rejected_configuration_is_never_live() {
    let mut fixture = Fixture::stopped();
    fixture.host.syntax_check = check("false");
    let before = fixture.tree();
    let error = fixture.bootstrap().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed);
    assert!(error.message.contains("/etc/dnsmasq.conf"), "{error}");
    assert!(error.hint.unwrap().contains("already invalid"));
    assert_eq!(fixture.read(CONF), ORIGINAL);
    assert_eq!(fixture.actions(), []);
    fixture.teardown().await;
    assert_eq!(fixture.tree(), before);
}

#[tokio::test]
async fn a_failed_run_can_be_reversed_or_finished() {
    for finish in [false, true] {
        let fixture = Fixture::new(FakeUnits::running(&[DNSMASQ]));
        let before = fixture.tree();
        let failure = job_failed(UnitAction::Restart, DNSMASQ);
        fixture
            .units
            .fail_next(UnitAction::Restart, DNSMASQ, failure);
        let error = fixture.bootstrap().await.unwrap_err();
        assert!(error.hint.unwrap().contains("teardown"));
        assert_eq!(fixture.manifest()["complete"], false);
        if finish {
            fixture.bootstrap().await.unwrap();
            assert_eq!(fixture.manifest()["complete"], true);
            assert_eq!(fixture.plan().await.changes, []);
        }
        fixture.teardown().await;
        assert_eq!(fixture.tree(), before);
        assert!(fixture.dnsmasq().await.is_active());
    }
}

#[tokio::test]
async fn an_interrupted_run_still_restarts_dnsmasq() {
    let fixture = Fixture::new(FakeUnits::running(&[DNSMASQ]));
    fixture.bootstrap().await.unwrap();
    // As if the process had died just before the restart.
    let manifest = fixture.read(MANIFEST);
    fixture.write(
        MANIFEST,
        &manifest.replace("\"complete\": true", "\"complete\": false"),
    );
    let plan = fixture.plan().await;
    assert_eq!(plan.changes, [Change::RestartUnit { unit: DNSMASQ }]);
    apply(&fixture.host, &plan).await.unwrap();
    assert_eq!(fixture.plan().await.changes, []);
}

#[tokio::test]
async fn a_failed_restart_does_not_keep_the_files_from_being_restored() {
    let fixture = Fixture::new(FakeUnits::running(&[DNSMASQ]));
    let before = fixture.tree();
    fixture.bootstrap().await.unwrap();
    let failure = job_failed(UnitAction::Restart, DNSMASQ);
    fixture
        .units
        .fail_next(UnitAction::Restart, DNSMASQ, failure);
    let plan = fixture.plan_teardown().await;
    assert!(teardown(&fixture.host, &plan).await.is_err());
    assert_eq!(fixture.tree(), before);
}

#[tokio::test]
async fn files_that_change_after_planning_are_not_written() {
    let fixture = Fixture::stopped();
    let plan = fixture.plan().await;
    fixture.write(CONF, "new\n");
    let error = apply(&fixture.host, &plan).await.unwrap_err();
    assert!(error.message.contains("changed after"), "{error}");
    assert_eq!(fixture.read(CONF), "new\n");

    fixture.bootstrap().await.unwrap();
    let plan = fixture.plan_teardown().await;
    fixture.write(CONF, "newer\n");
    assert!(teardown(&fixture.host, &plan).await.is_err());
    assert_eq!(fixture.read(CONF), "newer\n");
}

#[tokio::test]
async fn teardown_stops_the_daemon_first() {
    let fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();
    fixture.units.set_state(DAEMON, active(true));
    let plan = fixture.plan_teardown().await;
    assert_eq!(plan.steps[0], Undo::StopUnit { unit: DAEMON });
    assert!(plan.warnings[0].contains("systemctl disable dns-manager.service"));
    teardown(&fixture.host, &plan).await.unwrap();
    assert!(!fixture.path("etc/dnsmasq.d").exists());
}

#[tokio::test]
async fn teardown_works_without_a_manifest() {
    let fixture = Fixture::new(FakeUnits::running(&[DNSMASQ]));
    fixture.bootstrap().await.unwrap();
    // The daemon's user can rename the record, because it owns the directory around it.
    let state_dir = fixture.path("var/lib/dns-manager");
    fs::rename(state_dir.join("bootstrap"), state_dir.join("hidden")).unwrap();
    fixture.teardown().await;
    assert_eq!(fixture.read(CONF), ORIGINAL);
    assert!(!fixture.path(DROP_IN).exists());
    assert_eq!(fixture.teardown().await.steps, []);
}

#[tokio::test]
async fn a_damaged_backup_is_not_restored() {
    let fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();
    let backup = fixture.manifest()["changes"][4]["backup"].clone();
    let backup = format!("var/lib/dns-manager/bootstrap/{}", backup.as_str().unwrap());
    fixture.write(&backup, "evil");
    let plan = fixture.teardown().await;
    assert!(plan.warnings[0].contains("damaged"), "{plan:?}");
    assert_eq!(fixture.read(CONF), ORIGINAL);
}

#[tokio::test]
async fn a_manifest_cannot_name_other_locations() {
    let fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();
    let good = fixture.read(MANIFEST);
    let before = fixture.tree();
    for (from, to) in [
        ("\"/etc/dnsmasq.conf\"", "\"/etc/shadow\""),
        ("\"/etc/dnsmasq.conf\"", "\"/etc/dnsmasq.d\""),
        ("\"/etc/dnsmasq.d\"", "\"/etc\""),
        ("\"dnsmasq.service\"", "\"sshd.service\""),
        ("\"backups/", "\"backups/../../"),
        ("\"backups/", "\"/etc/"),
        ("\"version\": 1", "\"version\": 2"),
    ] {
        let bad = good.replace(from, to);
        assert_ne!(bad, good, "{from}");
        fixture.write(MANIFEST, &bad);
        assert!(plan_teardown(&fixture.host).await.is_err(), "{to}");
        let inspection = inspect(&fixture.host).await.unwrap();
        assert!(plan(&fixture.host, &inspection).is_err(), "{to}");
    }
    fixture.write(MANIFEST, &good);
    assert_eq!(fixture.tree(), before);
}

#[tokio::test]
async fn a_record_others_could_have_written_is_refused() {
    let fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();
    let record = fixture.path("var/lib/dns-manager/bootstrap");
    let refused = async || {
        assert!(plan_teardown(&fixture.host).await.is_err());
        assert_eq!(fixture.plan().await.blockers.len(), 1);
    };

    fs::set_permissions(&record, fs::Permissions::from_mode(0o777)).unwrap();
    refused().await;
    fs::set_permissions(&record, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(plan_teardown(&fixture.host).await.is_ok());

    let moved = fixture.path("var/lib/dns-manager/moved");
    fs::rename(&record, &moved).unwrap();
    symlink(&moved, &record).unwrap();
    refused().await;
    fs::remove_file(&record).unwrap();
    fs::rename(&moved, &record).unwrap();

    // Only root can give files away.
    if rustix::process::geteuid().is_root() {
        chown(&record, Some(65534), None).unwrap();
        refused().await;
        chown(&record, Some(0), None).unwrap();
        chown(fixture.path(MANIFEST), Some(65534), None).unwrap();
        assert!(plan_teardown(&fixture.host).await.is_err());
    }
}

#[tokio::test]
async fn links_in_the_managed_directory_are_not_followed() {
    let fixture = Fixture::stopped();
    fixture.write("srv/precious", "x");
    fixture.write("etc/dnsmasq.d/dns-manager/keep", "");
    symlink(fixture.path("srv/precious"), fixture.path(DROP_IN)).unwrap();
    symlink(
        fixture.path("srv"),
        fixture.path("etc/dnsmasq.d/dns-manager/.prev"),
    )
    .unwrap();
    fixture.bootstrap().await.unwrap();
    fixture.teardown().await;
    assert_eq!(fixture.read("srv/precious"), "x");
    let left = fs::read_dir(fixture.path("etc/dnsmasq.d/dns-manager")).unwrap();
    assert_eq!(left.count(), 0);
}

#[tokio::test]
async fn planted_directories_stop_neither_bootstrap_nor_teardown() {
    let fixture = Fixture::stopped();
    let before = fixture.tree();
    let deep = "x/".repeat(40);
    let managed_dir = "etc/dnsmasq.d/dns-manager";
    fixture.bootstrap().await.unwrap();
    fs::remove_file(fixture.path(DROP_IN)).unwrap();
    fixture.write(&format!("{DROP_IN}.d/{deep}file"), "");
    let temporary = format!("{managed_dir}/.dns-manager.conf.dns-manager-new");
    fixture.write(&format!("{temporary}/{deep}file"), "");
    fixture.bootstrap().await.unwrap();
    assert!(fixture.read(DROP_IN).contains("bind-dynamic"));
    assert!(!fixture.path(&temporary).exists());
    fixture.teardown().await;
    assert_eq!(fixture.tree(), before);
}

#[tokio::test]
async fn teardown_removes_what_a_killed_run_left_behind() {
    let fixture = Fixture::stopped();
    let before = fixture.tree();
    fixture.bootstrap().await.unwrap();
    // As if the process had been killed while it checked the new configuration.
    fixture.write(CONF, ORIGINAL);
    fixture.write("etc/.dnsmasq.conf.dns-manager-new", ORIGINAL);
    fixture.write(
        "var/lib/dns-manager/bootstrap/.manifest.json.dns-manager-new",
        "{",
    );
    fixture.teardown().await;
    assert_eq!(fixture.tree(), before);
}

#[tokio::test]
async fn files_of_others_in_the_managed_directory_stay() {
    let mut fixture = Fixture::stopped();
    fixture.bootstrap().await.unwrap();
    if let Some(user) = &mut fixture.host.service_user {
        user.uid += 1;
    }
    let plan = fixture.teardown().await;
    assert!(fixture.path(DROP_IN).exists());
    assert!(plan.warnings[0].contains("dns-manager.conf"), "{plan:?}");
    assert_eq!(fixture.read(CONF), ORIGINAL);
}

#[tokio::test]
async fn a_linked_configuration_is_not_edited() {
    let fixture = Fixture::stopped();
    fs::rename(fixture.path(CONF), fixture.path("etc/real.conf")).unwrap();
    symlink("real.conf", fixture.path(CONF)).unwrap();
    let blockers = fixture.plan().await.blockers;
    assert!(blockers[0].message.contains("symbolic link"));
    assert!(blockers[0].hint.as_ref().unwrap().contains(LINE.trim()));

    // The advice in the hint works.
    fixture.write("etc/real.conf", &format!("{ORIGINAL}{LINE}"));
    fixture.bootstrap().await.unwrap();
    let plan = fixture.teardown().await;
    assert!(plan.warnings[0].contains("symbolic link"), "{plan:?}");
    assert_eq!(fixture.read("etc/real.conf"), format!("{ORIGINAL}{LINE}"));
}

#[tokio::test]
async fn unusable_hosts_are_reported_and_left_alone() {
    let missing_unit = Fixture::new(FakeUnits::default());
    let masked = Fixture::stopped();
    let state = UnitState {
        load: "masked".into(),
        active: "inactive".into(),
        enabled: false,
    };
    masked.units.set_state(DNSMASQ, state);
    let mut no_user = Fixture::stopped();
    no_user.host.service_user = None;
    let not_a_dir = Fixture::stopped();
    not_a_dir.write("etc/dnsmasq.d/dns-manager", "");
    let conflict = Fixture::stopped();
    conflict.write(CONF, "conf-file=/etc/more.conf\n");
    conflict.write("etc/more.conf", "\nbind-interfaces\n");

    for (fixture, problem, hint) in [
        (missing_unit, "does not exist", "pacman -S dnsmasq"),
        (masked, "is masked", "unmask"),
        (no_user, "`dns-manager` does not exist", "sysusers"),
        (not_a_dir, "not a directory", "move it"),
        (
            conflict,
            "/etc/more.conf:2 sets `bind-interfaces`",
            "remove",
        ),
    ] {
        let before = fixture.tree();
        let plan = fixture.plan().await;
        assert_eq!(plan.blockers.len(), 1, "{plan:?}");
        let error = apply(&fixture.host, &plan).await.unwrap_err();
        assert!(error.message.contains(problem), "{error}");
        assert!(error.hint.as_ref().unwrap().contains(hint), "{error:?}");
        assert_eq!(fixture.tree(), before);
        assert_eq!(fixture.actions(), []);
    }
}

#[tokio::test]
async fn options_dnsmasq_takes_only_once_are_conflicts() {
    let fixture = Fixture::stopped();
    fixture.write(CONF, "local-service=net\n#local-ttl=1\n local-ttl = 5\n");
    let conflicts = inspect(&fixture.host).await.unwrap().conflicts;
    let found: Vec<_> = conflicts.iter().map(|c| (c.option, c.line)).collect();
    assert_eq!(found, [("local-service", 1), ("local-ttl", 3)]);
}

#[tokio::test]
async fn configuration_findings_do_not_block() {
    let fixture = Fixture::stopped();
    fixture.write(
        "etc/dns-manager/config.toml",
        "[dns]\nupstreams = \"inherit\"\n[[zones]]\nname = \"myapp.test\"\n",
    );
    fixture.write(CONF, "no-resolv\naddress=/myapp.test/192.0.2.1\n");
    let inspection = inspect(&fixture.host).await.unwrap();
    let warning = "/etc/dnsmasq.conf:1 sets `no-resolv`";
    assert!(inspection.warnings[0].contains(warning), "{inspection:?}");
    assert_eq!(inspection.mentions[0].line, 2);
    assert!(
        plan(&fixture.host, &inspection)
            .unwrap()
            .blockers
            .is_empty()
    );
}

#[tokio::test]
async fn a_foreign_holder_of_port_53_is_warned_about_before_any_change() {
    let fixture = Fixture::stopped();
    let warnings = async || {
        let inspection = inspect(&fixture.host).await.unwrap();
        let port = |text: &String| text.starts_with("port 53 is held by ");
        inspection.warnings.into_iter().find(port)
    };
    let listen = |address: &str| {
        let line = format!("1: {address}:0035 00000000:0000 07 0:0 0:0 0 0 0 7 2\n");
        fixture.write("proc/net/udp", &format!("header\n{line}"));
    };
    let hold_as = |name: &str| {
        fixture.write("proc/12/comm", name);
        fs::create_dir_all(fixture.path("proc/12/fd")).unwrap();
        let _ = symlink("socket:[7]", fixture.path("proc/12/fd/3"));
    };
    // The stub of systemd-resolved is no problem.
    listen("3500007F");
    assert_eq!(warnings().await, None);

    listen("00000000");
    let unseen = warnings().await.unwrap();
    assert!(unseen.contains("sudo ss -lunp"), "{unseen}");
    hold_as("unbound");
    let warning = warnings().await.unwrap();
    assert!(
        warning.contains("unbound (pid 12) on udp 0.0.0.0:53"),
        "{warning}"
    );
    assert!(warning.contains("stop that service"), "{warning}");
    assert!(!warning.contains("except-interface"), "{warning}");
    assert_eq!(fixture.plan().await.blockers, []);

    // The dnsmasq of virtual machines, on their bridge.
    hold_as("dnsmasq");
    listen("017AA8C0");
    let warning = warnings().await.unwrap();
    assert!(warning.contains("except-interface="), "{warning}");
    // Once ours runs, the two cannot be told apart.
    fixture.units.set_state(DNSMASQ, active(true));
    assert_eq!(warnings().await, None);
    hold_as("unbound");
    let warning = warnings().await.unwrap();
    assert!(warning.contains("may keep dnsmasq from restarting"));
}

#[tokio::test]
async fn an_include_in_another_spelling_or_file_is_used() {
    for line in [
        "conf-dir=/etc/dnsmasq.d//dns-manager,*.conf\n",
        "conf-file=/etc/dnsmasq.d/dns-manager//dns-manager.conf\n",
        "conf-file=/etc/more.conf\n",
    ] {
        let fixture = Fixture::stopped();
        fixture.write(CONF, line);
        fixture.write("etc/more.conf", "conf-dir=/etc/dnsmasq.d/./dns-manager\n");
        fixture.write(DROP_IN, "local-service\nlocal-ttl=30\n");
        let plan = fixture.plan().await;
        assert_eq!(plan.blockers, [], "{line}");
        let appends = |change: &Change| matches!(change, Change::AppendLine { .. });
        assert!(!plan.changes.iter().any(appends), "{line}");
        fixture.bootstrap().await.unwrap();
        assert_eq!(fixture.read(CONF), line);
    }
}

#[tokio::test]
async fn only_the_administrator_can_apply() {
    let mut fixture = Fixture::stopped();
    let plan = fixture.plan().await;
    let undo = fixture.plan_teardown().await;
    fixture.host.admin.uid += 1;
    for result in [
        apply(&fixture.host, &plan).await,
        teardown(&fixture.host, &undo).await,
    ] {
        assert_eq!(result.unwrap_err().code, ErrorCode::Forbidden);
    }
}
