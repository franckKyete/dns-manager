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

/// The id of a group. `None` means that it does not exist.
pub async fn group_id(name: &str) -> Result<Option<u32>> {
    Ok(group(name).await?.map(|group| group.gid))
}

/// Whether a process with these ids belongs to the group: it runs with the group, or its user has
/// it as the primary group or is a listed member. False if the group does not exist.
pub async fn is_member(uid: u32, gid: u32, name: &str) -> Result<bool> {
    let Some(group) = group(name).await? else {
        return Ok(false);
    };
    if gid == group.gid {
        return Ok(true);
    }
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

async fn group(name: &str) -> Result<Option<Group>> {
    let entry = getent("group", name).await?;
    Ok(entry
        .and_then(|entry| parse_group(&entry))
        .filter(|group| group.name == name))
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
    async fn the_groups_of_the_user_and_of_the_process_count() {
        const NOBODY: u32 = 4_000_000_000;
        assert_eq!(group_id("root").await.unwrap(), Some(0));
        assert_eq!(group_id("no-such-group").await.unwrap(), None);
        assert!(is_member(0, NOBODY, "root").await.unwrap());
        assert!(is_member(NOBODY, 0, "root").await.unwrap());
        assert!(!is_member(NOBODY, NOBODY, "root").await.unwrap());
        assert!(!is_member(0, 0, "no-such-group").await.unwrap());
        assert!(!is_member(0, 0, "0").await.unwrap());
    }
}
