//! The list of tables against the database that all migrations make.

use std::collections::BTreeSet;

use cortexkit_store::repair::{check_rules, check_rules_since};

use super::{
    super::tables::{Group, TABLES},
    *,
};

/// A `CHECK` keeps these to one row, so they fit in one page and no page can lead to
/// others.
const AT_MOST_ONE_ROW: &[&str] = &[
    "backup_plane_wipe_pending",
    "backup_wipe_journal",
    "ceremony_scrub_pending",
    "cloud_state",
    "fragment_seeded_hub",
    "generation_seq_watermark",
    "journal_chain",
    "pending_purge",
    "pending_recovery_confirm",
    "root_store",
    "rotation_wal",
];

#[test]
fn every_table_has_a_rule_and_every_promise_a_full_index() {
    let (dir, store) = crate::tests::store();
    store
        .inner
        .with_conn(|conn| {
            let mut gaps = check_rules(conn, &Rules(Circumstances::default())).unwrap();
            gaps.promises_without_full_index.sort();
            assert!(gaps.is_empty(), "{gaps:?}");
            assert_eq!(gaps.promises_without_full_index, AT_MOST_ONE_ROW);
            let sql: String = conn.query_row(
                "SELECT group_concat(name) FROM sqlite_schema WHERE type='table' AND
                     name IN (SELECT value FROM json_each(?1)) AND
                     NOT (replace(sql,' ','') LIKE '%CHECK(id=1)%' OR replace(sql,' ','') LIKE '%CHECK(singleton=1)%')",
                [serde_json::to_string(AT_MOST_ONE_ROW).unwrap()],
                |row| Ok(row.get::<_, Option<String>>(0)?.unwrap_or_default()),
            )?;
            assert_eq!(sql, "", "tables that can have more than one row");
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

/// The repair names the doubtful rows of a judged table by their row numbers.
#[test]
fn every_judged_table_has_row_numbers() {
    let (dir, store) = crate::tests::store();
    store
        .inner
        .with_conn(|conn| {
            for (table, group) in TABLES {
                if matches!(group, Group::History | Group::Upload) {
                    conn.prepare(&format!("SELECT rowid FROM \"{table}\""))?;
                }
            }
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

/// 92 is the database of the first public versions that step 97 gave their proofs.
#[test]
fn the_rules_fit_the_databases_of_older_public_versions() {
    let rules = Rules(Circumstances::default());
    let since = check_rules_since(&rules, crate::NS, 92).unwrap();
    assert_eq!(
        since.iter().map(|(step, _)| *step).collect::<Vec<_>>(),
        [92, 93, 94, 95, 96, 97, 98, 99, 100]
    );
    for (step, gaps) in since {
        assert!(!gaps.no_steps);
        if step >= OLDEST_JUDGED {
            assert!(gaps.is_empty(), "step {step}: {gaps:?}");
        }
    }
}

#[test]
fn the_upload_state_of_chats_is_what_a_clear_of_the_cloud_records_deletes() {
    let (dir, store) = crate::tests::store();
    let cleared: BTreeSet<String> = store
        .inner
        .with_conn(crate::hub_cuts::cloud_session_tables)
        .unwrap()
        .into_iter()
        .collect();
    let of = |group: Group| -> BTreeSet<String> {
        TABLES
            .iter()
            .filter(|(_, other)| *other == group)
            .map(|(name, _)| (*name).to_owned())
            .collect()
    };
    let mut expected = cleared;
    assert!(expected.remove(crate::container_replacement::TABLE));
    let rebuilt = of(Group::Rebuilt);
    expected.retain(|table| !rebuilt.contains(table));
    assert_eq!(of(Group::Upload), expected);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
