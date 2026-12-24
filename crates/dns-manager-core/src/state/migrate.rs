//! Schema upgrades for `state.json`.

use serde_json::Value;

/// Rewrites a document from one schema version to the next.
#[derive(Debug)]
pub(super) struct Migration {
    pub from_version: u64,
    /// Fails with the reason why the document is not a valid one of `from_version`.
    pub apply: fn(&mut Value) -> Result<(), String>,
}

/// One entry for every version older than the current one.
pub(super) const MIGRATIONS: &[Migration] = &[];

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MigrateError {
    /// Written by a later release. Its data must be neither guessed at nor discarded.
    Newer(u64),
    Malformed(String),
}

/// Brings `document` to version `current`. Returns whether anything had to be migrated.
pub(super) fn upgrade(
    document: &mut Value,
    migrations: &[Migration],
    current: u64,
) -> Result<bool, MigrateError> {
    let stored = document
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| MigrateError::Malformed("schema_version is missing or invalid".into()))?;
    if stored > current {
        return Err(MigrateError::Newer(stored));
    }
    for version in stored..current {
        let migration = migrations
            .iter()
            .find(|migration| migration.from_version == version)
            .ok_or_else(|| MigrateError::Malformed(format!("unknown schema version {version}")))?;
        (migration.apply)(document).map_err(MigrateError::Malformed)?;
        document["schema_version"] = (version + 1).into();
    }
    Ok(stored < current)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const STEPS: &[Migration] = &[
        Migration {
            from_version: 1,
            apply: |document| {
                document["trail"] = json!("a");
                Ok(())
            },
        },
        Migration {
            from_version: 2,
            apply: |document| match document["trail"].as_str() {
                Some(trail) => {
                    document["trail"] = format!("{trail}b").into();
                    Ok(())
                }
                None => Err("no trail".into()),
            },
        },
    ];

    #[test]
    fn migrations_run_in_order_up_to_the_current_version() {
        let mut document = json!({ "schema_version": 1 });
        assert_eq!(upgrade(&mut document, STEPS, 3), Ok(true));
        assert_eq!(document, json!({ "schema_version": 3, "trail": "ab" }));
        assert_eq!(upgrade(&mut document, STEPS, 3), Ok(false));
    }

    #[test]
    fn a_failed_migration_reports_a_malformed_document() {
        let mut document = json!({ "schema_version": 2 });
        assert_eq!(
            upgrade(&mut document, STEPS, 3),
            Err(MigrateError::Malformed("no trail".into()))
        );
    }

    #[test]
    fn only_a_later_version_counts_as_newer() {
        assert_eq!(
            upgrade(&mut json!({ "schema_version": 2 }), MIGRATIONS, 1),
            Err(MigrateError::Newer(2))
        );
        for document in [
            json!({}),
            json!([]),
            json!({ "schema_version": 0 }),
            json!({ "schema_version": -1 }),
            json!({ "schema_version": "2" }),
        ] {
            assert!(
                matches!(
                    upgrade(&mut document.clone(), MIGRATIONS, 1),
                    Err(MigrateError::Malformed(_))
                ),
                "{document}"
            );
        }
    }
}
