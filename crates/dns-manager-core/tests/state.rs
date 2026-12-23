//! The state store against a real directory.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use dns_manager_core::domain::binding::Binding;
use dns_manager_core::error::{DaemonError, ExitCategory};
use dns_manager_core::state::{Loaded, Origin, Recovery, StateError, StateStore};
use serde_json::{Value, json};
use tempfile::TempDir;

/// The example of ADR-0008.
const EXAMPLE: &str = include_str!("fixtures/state-v1.json");

struct Fixture {
    dir: TempDir,
    store: StateStore,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        Self { dir, store }
    }

    /// Revisions 1 to `revisions`, the last one live.
    fn with_revisions(revisions: u64) -> Self {
        let fixture = Self::new();
        let mut state = fixture.load().state;
        for revision in 1..=revisions {
            state.revision = revision;
            fixture.store.save(&mut state).unwrap();
        }
        fixture
    }

    fn load(&self) -> Loaded {
        self.store.load("workstation").unwrap()
    }

    fn recover(&self) -> (Loaded, Recovery) {
        let loaded = self.load();
        let Origin::Recovered(recovery) = loaded.origin.clone() else {
            panic!("expected a recovery, got {:?}", loaded.origin);
        };
        (loaded, recovery)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, content: impl AsRef<[u8]>) {
        fs::write(self.path(name), content).unwrap();
    }

    fn json(&self, name: &str) -> Value {
        read_json(&self.path(name))
    }

    fn backup_revisions(&self) -> [u64; 5] {
        [1, 2, 3, 4, 5].map(|generation| {
            self.json(&format!("state.json.bak.{generation}"))["revision"]
                .as_u64()
                .unwrap()
        })
    }

    /// Puts a directory where the store creates its temporary file.
    fn block_writes(&self) -> PathBuf {
        let path = self.path(&format!("state.json.tmp.{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        path
    }

    /// Every file with its content, to prove that nothing was touched.
    fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files: Vec<_> = fs::read_dir(self.dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), fs::read(path).unwrap()))
            .collect();
        files.sort();
        files
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn a_new_store_creates_an_identity_that_survives_reloads_and_saves() {
    let fixture = Fixture::new();
    let created = fixture.load();
    assert_eq!(created.origin, Origin::Created);
    assert_eq!(created.state.node.name, "workstation");
    let stored = fixture.json("state.json");
    assert_eq!(stored["schema_version"], 1);
    assert_eq!(stored["revision"], 0);
    assert_eq!(stored["node"]["advertised_address"], Value::Null);
    assert_eq!(stored["node"]["status"], "starting");
    for collection in ["zones", "routes", "port_allocations"] {
        assert_eq!(stored[collection], json!({}));
    }

    let mut reloaded = fixture.store.load("renamed").unwrap();
    assert_eq!(reloaded.origin, Origin::Live);
    assert_eq!(reloaded.state, created.state);
    fixture.store.save(&mut reloaded.state).unwrap();
    assert_eq!(fixture.load().state.node, created.state.node);
}

#[test]
fn five_backups_are_kept_and_the_first_is_the_newest() {
    let fixture = Fixture::with_revisions(8);
    assert_eq!(fixture.json("state.json")["revision"], 8);
    for (generation, revision) in [(1, 7), (2, 6), (3, 5), (4, 4), (5, 3)] {
        let name = format!("state.json.bak.{generation}");
        assert_eq!(fixture.json(&name)["revision"], revision, "{name}");
    }
    let files = fixture.files();
    assert_eq!(files.len(), 6, "{files:?}");
    for (path, _) in files {
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", path.display());
    }
}

#[test]
fn a_damaged_live_file_is_quarantined_and_the_newest_backup_restored() {
    let mut unknown_binding: Value = serde_json::from_str(EXAMPLE).unwrap();
    unknown_binding["routes"]["api.myapp.test"]["bindings"][0]["type"] = "moon-phase".into();
    let unknown_binding = unknown_binding.to_string();
    for damage in [
        b"".as_slice(),
        b"{\"schema_version\": 1, \"revi",
        b"\xff\xfe\x00",
        b"{}",
        b"{\"schema_version\": 1}",
        unknown_binding.as_bytes(),
    ] {
        let fixture = Fixture::with_revisions(3);
        fixture.write("state.json", damage);

        let (loaded, recovery) = fixture.recover();
        assert_eq!(loaded.state.revision, 2);
        assert_eq!(
            recovery.restored_from,
            Some(fixture.path("state.json.bak.1"))
        );
        assert_eq!(recovery.rejected.len(), 1);
        assert_eq!(recovery.rejected[0].path, fixture.path("state.json"));

        let quarantined = recovery.rejected[0].quarantined.clone().unwrap();
        let name = quarantined.file_name().unwrap().to_str().unwrap();
        let timestamp = name.strip_prefix("state.json.corrupt.").unwrap();
        assert!(timestamp.parse::<u64>().is_ok(), "{name}");
        assert_eq!(fs::read(&quarantined).unwrap(), damage);

        // The live file is repaired, so the next start is normal.
        let again = fixture.load();
        assert_eq!(again.origin, Origin::Live);
        assert_eq!(again.state, loaded.state);
    }
}

#[test]
fn damaged_backups_are_skipped_in_order_and_never_displace_good_ones() {
    let fixture = Fixture::with_revisions(5);
    for name in ["state.json", "state.json.bak.1", "state.json.bak.2"] {
        fixture.write(name, "garbage");
    }
    let (mut loaded, recovery) = fixture.recover();
    assert_eq!(loaded.state.revision, 2);
    assert_eq!(
        recovery.restored_from,
        Some(fixture.path("state.json.bak.3"))
    );
    let damaged: Vec<_> = recovery.rejected.iter().map(|file| &file.path).collect();
    assert_eq!(
        damaged,
        [
            &fixture.path("state.json"),
            &fixture.path("state.json.bak.1"),
            &fixture.path("state.json.bak.2")
        ]
    );
    for file in &recovery.rejected {
        let quarantined = file.quarantined.as_ref().unwrap();
        assert_eq!(fs::read_to_string(quarantined).unwrap(), "garbage");
    }

    // Revisions 2, 1, and 0 were still good, and none of them is lost.
    for revision in [6, 7] {
        loaded.state.revision = revision;
        fixture.store.save(&mut loaded.state).unwrap();
    }
    assert_eq!(fixture.backup_revisions(), [6, 2, 2, 1, 0]);
}

#[test]
fn files_damaged_while_running_are_quarantined_by_the_next_save() {
    let fixture = Fixture::with_revisions(5);
    let mut state = fixture.load().state;
    fixture.write("state.json", "garbage");
    fixture.write("state.json.bak.2", "garbage");
    for revision in [6, 7] {
        state.revision = revision;
        fixture.store.save(&mut state).unwrap();
    }
    assert_eq!(fixture.json("state.json")["revision"], 7);
    assert_eq!(fixture.backup_revisions(), [6, 4, 2, 1, 0]);
    let quarantined = fixture
        .files()
        .into_iter()
        .filter(|(path, content)| {
            path.to_str().unwrap().contains(".corrupt.") && content == b"garbage"
        })
        .count();
    assert_eq!(quarantined, 2);
}

#[test]
fn a_repair_that_cannot_be_written_still_yields_the_state() {
    let fixture = Fixture::with_revisions(3);
    let node = fixture.load().state.node;
    fixture.write("state.json", "garbage");
    let blocker = fixture.block_writes();

    let (mut loaded, recovery) = fixture.recover();
    assert_eq!(loaded.state.revision, 2);
    assert_eq!(loaded.state.node, node);
    assert!(matches!(loaded.not_persisted, Some(StateError::Io { .. })));
    assert_eq!(recovery.rejected[0].quarantined, None);
    assert_eq!(fs::read(fixture.path("state.json")).unwrap(), b"garbage");

    // Once writing works again, the damaged file must not become a backup.
    fs::remove_dir(blocker).unwrap();
    loaded.state.revision = 4;
    fixture.store.save(&mut loaded.state).unwrap();
    assert_eq!(fixture.load().state, loaded.state);
    assert_eq!(fixture.json("state.json.bak.1")["revision"], 2);
}

#[test]
fn a_new_state_that_cannot_be_written_is_usable_and_reported() {
    let fixture = Fixture::new();
    let blocker = fixture.block_writes();
    let mut loaded = fixture.load();
    assert_eq!(loaded.origin, Origin::Created);
    assert!(loaded.not_persisted.is_some());

    fs::remove_dir(blocker).unwrap();
    fixture.store.save(&mut loaded.state).unwrap();
    assert_eq!(fixture.load().state, loaded.state);
}

#[test]
fn an_unreadable_backup_is_skipped_but_kept() {
    let fixture = Fixture::with_revisions(3);
    fixture.write("state.json", "garbage");
    fs::remove_file(fixture.path("state.json.bak.1")).unwrap();
    fs::create_dir(fixture.path("state.json.bak.1")).unwrap();

    let (loaded, recovery) = fixture.recover();
    assert_eq!(loaded.state.revision, 1);
    assert_eq!(
        recovery.restored_from,
        Some(fixture.path("state.json.bak.2"))
    );
    assert_eq!(recovery.rejected[1].path, fixture.path("state.json.bak.1"));
    assert_eq!(recovery.rejected[1].quarantined, None);
    assert!(fixture.path("state.json.bak.1").is_dir());
}

#[test]
fn an_unreadable_backup_prevents_a_new_identity() {
    let fixture = Fixture::new();
    fixture.write("state.json", "garbage");
    fs::create_dir(fixture.path("state.json.bak.2")).unwrap();
    let error = fixture.store.load("workstation").unwrap_err();
    assert!(
        matches!(&error, StateError::Io { path, .. } if *path == fixture.path("state.json.bak.2")),
        "{error}"
    );
    assert_eq!(fs::read(fixture.path("state.json")).unwrap(), b"garbage");
}

#[test]
fn a_missing_live_file_is_restored_from_the_backups() {
    let fixture = Fixture::with_revisions(3);
    let node = fixture.load().state.node;
    fs::remove_file(fixture.path("state.json")).unwrap();
    let (loaded, recovery) = fixture.recover();
    assert_eq!(loaded.state.revision, 2);
    assert_eq!(loaded.state.node, node);
    assert_eq!(recovery.rejected, []);
}

#[test]
fn losing_every_copy_starts_empty_and_says_that_the_identity_changed() {
    let fixture = Fixture::with_revisions(1);
    let node = fixture.load().state.node;
    for name in ["state.json", "state.json.bak.1"] {
        fixture.write(name, "garbage");
    }
    let (loaded, recovery) = fixture.recover();
    assert_eq!(loaded.state.revision, 0);
    assert_ne!(loaded.state.node.id, node.id);
    assert_eq!(recovery.restored_from, None);
    assert!(
        recovery
            .rejected
            .iter()
            .all(|file| file.quarantined.is_some())
    );
    assert!(recovery.to_string().contains("new node id"), "{recovery}");
    assert_eq!(fixture.load().state, loaded.state);
}

#[test]
fn a_newer_schema_is_refused_and_nothing_is_touched() {
    let newer = r#"{ "schema_version": 2, "anything": [] }"#;

    let live = Fixture::with_revisions(2);
    live.write("state.json", newer);
    let backup = Fixture::with_revisions(2);
    backup.write("state.json", "garbage");
    backup.write("state.json.bak.1", newer);

    for (fixture, refused) in [(live, "state.json"), (backup, "state.json.bak.1")] {
        let before = fixture.files();
        let error = fixture.store.load("workstation").unwrap_err();
        assert!(
            matches!(&error, StateError::NewerSchema { path, found: 2 }
                if *path == fixture.path(refused)),
            "{error}"
        );
        assert_eq!(fixture.files(), before);
        let error = DaemonError::from(error);
        assert_eq!(error.code.exit_category(), ExitCategory::Internal);
        assert!(error.hint.is_some());
    }
}

#[test]
fn a_file_that_cannot_be_read_is_an_error_and_not_damage() {
    // A directory fails to read for any user, unlike a mode of 000, which root ignores.
    let fixture = Fixture::with_revisions(2);
    fs::remove_file(fixture.path("state.json")).unwrap();
    fs::create_dir(fixture.path("state.json")).unwrap();
    let error = fixture.store.load("workstation").unwrap_err();
    assert!(
        matches!(&error, StateError::Io { path, .. } if *path == fixture.path("state.json")),
        "{error}"
    );
    assert!(fixture.path("state.json").is_dir());
    let names: Vec<_> = fs::read_dir(fixture.dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
}

#[test]
fn a_missing_directory_is_an_error() {
    let fixture = Fixture::new();
    let store = StateStore::new(fixture.path("absent"));
    assert!(matches!(
        store.load("workstation"),
        Err(StateError::Io { .. })
    ));
}

#[test]
fn a_failed_save_keeps_the_stored_state() {
    let fixture = Fixture::with_revisions(1);
    let mut state = fixture.load().state;
    let before = fixture.json("state.json");
    // A backup cannot be moved over a directory with files in it.
    fs::remove_file(fixture.path("state.json.bak.1")).unwrap();
    for generation in 1..=5 {
        let name = format!("state.json.bak.{generation}");
        fs::create_dir(fixture.path(&name)).unwrap();
        fixture.write(&format!("{name}/file"), "");
    }
    state.revision = 2;
    assert!(fixture.store.save(&mut state).is_err());
    assert_eq!(fixture.json("state.json"), before);
    assert!(
        !fixture
            .path(&format!("state.json.tmp.{}", std::process::id()))
            .exists()
    );
}

#[test]
fn the_documented_example_round_trips() {
    let fixture = Fixture::new();
    fixture.write("state.json", EXAMPLE);
    let mut loaded = fixture.load();
    assert_eq!(loaded.origin, Origin::Live);

    let route = &loaded.state.routes[&"api.myapp.test".parse().unwrap()];
    assert_eq!(route.owner_node, loaded.state.node.id);
    assert!(matches!(
        route.bindings[..],
        [Binding::Lease(_), Binding::Pid(_), Binding::Path(_)]
    ));
    assert!(loaded.state.port_allocations.contains_key(&3000));

    fixture.store.save(&mut loaded.state).unwrap();
    let mut expected: Value = serde_json::from_str(EXAMPLE).unwrap();
    let saved = fixture.json("state.json");
    expected["updated_at"] = saved["updated_at"].clone();
    assert_eq!(saved, expected);
}

#[test]
fn unknown_fields_survive_a_rewrite_at_every_level() {
    let mut document: Value = serde_json::from_str(EXAMPLE).unwrap();
    let route = "/routes/api.myapp.test";
    let objects = [
        "".to_owned(),
        "/node".to_owned(),
        "/zones/myapp.test".to_owned(),
        "/zones/myapp.test/settings".to_owned(),
        route.to_owned(),
        format!("{route}/owner"),
        format!("{route}/upstream"),
        format!("{route}/options"),
        format!("{route}/bindings/0"),
        format!("{route}/bindings/1"),
        format!("{route}/bindings/2"),
        "/port_allocations/3000".to_owned(),
        "/port_allocations/3000/owner".to_owned(),
    ];
    for pointer in &objects {
        document.pointer_mut(pointer).unwrap()["x_future"] =
            json!({ "at": pointer, "list": [1, null, 2.5, u64::MAX] });
    }
    let fixture = Fixture::new();
    fixture.write("state.json", document.to_string());
    let mut loaded = fixture.load();
    assert_eq!(loaded.origin, Origin::Live);
    fixture.store.save(&mut loaded.state).unwrap();

    let saved = fixture.json("state.json");
    document["updated_at"] = saved["updated_at"].clone();
    assert_eq!(saved, document);
}
