//! Who may use the control socket, and what it refuses.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use crate::host::{Host, SOCKET, User, ZONE, text};
use crate::lan::HOST;
use crate::sandbox::isolated;

/// The user and group that the daemon runs as.
const SERVICE_ID: u32 = 801;

#[test]
fn only_members_of_the_group_reach_the_socket() {
    isolated(|host| {
        host.set_up();
        let runtime_dir = Path::new(SOCKET).parent().unwrap();
        for (path, mode) in [(runtime_dir, 0o750), (Path::new(SOCKET), 0o660)] {
            let found = fs::metadata(path).unwrap();
            assert_eq!(
                (found.mode() & 0o7777, found.uid(), found.gid()),
                (mode, SERVICE_ID, SERVICE_ID),
                "[control socket: {}] mode, owner, and group",
                path.display()
            );
        }
        for user in [User::Root, User::Operator, User::Admin] {
            host.data(user, &["status", "--json"]);
        }
        assert_forbidden(host, User::Stranger, &["status", "--json"]);
    });
}

#[test]
fn only_administrators_may_reload() {
    isolated(|host| {
        host.set_up();
        host.configure(&[ZONE, "other.test"]);
        for user in [User::Operator, User::Stranger] {
            assert_forbidden(host, user, &["reload", "--json"]);
        }
        let zones = |host: &Host| host.status()["zones"].as_array().unwrap().len();
        assert_eq!(zones(host), 1, "[control socket: reload] took effect");

        let report = host.data(User::Admin, &["reload", "--json"]);
        assert_eq!(report["changed"], true, "[control socket: reload]");
        host.wait_for_status("both zones applied", |status| {
            status["zones"][1]["dns"] == "applied"
        });
        host.assert_serves("other.test", HOST);
        // An operator only asks for what is there.
        assert_eq!(zones(host), 2);
    });
}

#[test]
fn an_oversized_request_is_refused_and_changes_nothing() {
    isolated(|host| {
        host.set_up();
        let before = host.status();
        host.configure(&[ZONE, "other.test"]);
        let body = "x".repeat(64 * 1024 + 1);
        let chunk = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
        for (header, body) in [
            (format!("Content-Length: {}", body.len()), &body),
            ("Transfer-Encoding: chunked".to_owned(), &chunk),
        ] {
            let request = format!("POST /v1/reload HTTP/1.1\r\nHost: x\r\n{header}\r\n\r\n{body}");
            let (status, envelope) = send(request.as_bytes());
            let subject = format!("[control socket: {SOCKET}] {header}");
            assert_eq!(status, 413, "{subject}: {envelope}");
            assert_eq!(envelope["ok"], false, "{subject}");
            assert_eq!(envelope["error"]["code"], "invalid-request", "{subject}");
        }
        let after = host.status();
        assert_eq!(after["zones"], before["zones"], "[control socket] reloaded");
        assert_eq!(after["daemon"], before["daemon"], "[control socket]");
    });
}

fn assert_forbidden(host: &Host, user: User, args: &[&str]) {
    let output = host.cli(user, args);
    let subject = format!("[control socket: {SOCKET}] {args:?} as {user:?}");
    assert_eq!(
        output.status.code(),
        Some(3),
        "{subject}: {}",
        text(&output)
    );
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error"]["code"], "forbidden", "{subject}");
}

/// Sends bytes to the socket as root, and returns the HTTP status and the body.
fn send(request: &[u8]) -> (u16, Value) {
    let mut stream = UnixStream::connect(SOCKET).unwrap();
    let limit = Duration::from_secs(10);
    stream.set_read_timeout(Some(limit)).unwrap();
    // The daemon may answer before it has read everything.
    let _ = stream.write_all(request);
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap())
}
