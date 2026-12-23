//! Lookup of users and groups through the system's name service, whatever its sources are.

use std::process::Stdio;

use tokio::process::Command;

use crate::error::{DaemonError, ErrorCode, Result};

/// The unprivileged user, and its group, that the daemon runs as.
pub const SERVICE_USER: &str = "dns-manager";

/// A user account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    /// The primary group.
    pub gid: u32,
}

/// Looks up a user by name. `None` means that it does not exist.
pub async fn user(name: &str) -> Result<Option<Account>> {
    let entry = getent("passwd", name).await?;
    // `getent` takes a number for an id, but a name was asked for.
    Ok(entry
        .and_then(|entry| parse_account(&entry))
        .filter(|account| account.name == name))
}

/// Whether the user with this id belongs to the group, be it as its primary group or as a listed
/// member. False if either does not exist.
pub async fn is_member(uid: u32, group: &str) -> Result<bool> {
    let Some(entry) = getent("group", group).await? else {
        return Ok(false);
    };
    let Some(group) = parse_group(&entry).filter(|found| found.name == group) else {
        return Ok(false);
    };
    let Some(entry) = getent("passwd", &uid.to_string()).await? else {
        return Ok(false);
    };
    Ok(parse_account(&entry).is_some_and(|account| {
        account.uid == uid && (account.gid == group.gid || group.members.contains(&account.name))
    }))
}

#[derive(Debug, PartialEq, Eq)]
struct Group {
    name: String,
    gid: u32,
    members: Vec<String>,
}

/// The first entry for `key`, without its line end.
async fn getent(database: &str, key: &str) -> Result<Option<String>> {
    const NOT_FOUND: i32 = 2;
    let output = Command::new("getent")
        .args(["--", database, key])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|error| DaemonError::io("cannot run getent", &error))?;
    if output.status.code() == Some(NOT_FOUND) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(DaemonError::new(
            ErrorCode::Internal,
            format!(
                "cannot look up `{key}` in the {database} database: getent ended with {}",
                output.status
            ),
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.lines().next().map(str::to_owned))
}

/// Parses a line of `passwd(5)`.
fn parse_account(line: &str) -> Option<Account> {
    let mut fields = line.split(':');
    let name = fields.next()?.to_owned();
    let uid = fields.nth(1)?.parse().ok()?;
    let gid = fields.next()?.parse().ok()?;
    Some(Account { name, uid, gid })
}

/// Parses a line of `group(5)`.
fn parse_group(line: &str) -> Option<Group> {
    let mut fields = line.split(':');
    let name = fields.next()?.to_owned();
    let gid = fields.nth(1)?.parse().ok()?;
    let members = fields.next().unwrap_or_default().split(',');
    Some(Group {
        name,
        gid,
        members: members
            .filter(|member| !member.is_empty())
            .map(str::to_owned)
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_parsed() {
        let account = parse_account("dns-manager:x:994:993:daemon:/var/lib/dns-manager:/bin/false");
        assert_eq!(
            account,
            Some(Account {
                name: "dns-manager".into(),
                uid: 994,
                gid: 993,
            })
        );
        let group = |members: &[&str]| {
            Some(Group {
                name: "wheel".into(),
                gid: 998,
                members: members.iter().map(ToString::to_string).collect(),
            })
        };
        assert_eq!(parse_group("wheel:x:998:ana,bo"), group(&["ana", "bo"]));
        assert_eq!(parse_group("wheel:x:998:"), group(&[]));
        assert_eq!(parse_account("broken:x:many:1"), None);
        assert_eq!(parse_group("broken"), None);
    }

    #[tokio::test]
    async fn existing_accounts_are_found_by_name_only() {
        let root = user("root").await.unwrap().unwrap();
        assert_eq!((root.uid, root.gid), (0, 0));
        assert_eq!(user("0").await.unwrap(), None);
        assert_eq!(user("no-such-user").await.unwrap(), None);
        assert_eq!(user("--help").await.unwrap(), None);
    }

    #[tokio::test]
    async fn the_primary_group_counts_as_membership() {
        assert!(is_member(0, "root").await.unwrap());
        assert!(!is_member(0, "no-such-group").await.unwrap());
        assert!(!is_member(0, "0").await.unwrap());
        assert!(!is_member(4_000_000_000, "root").await.unwrap());
    }
}
