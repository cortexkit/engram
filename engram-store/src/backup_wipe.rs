use super::{
    fixed_bytes, get_unsigned, hub_cuts, resolve_history, restored_authors, retention, sql_u64,
    wipe_backup_plane_rows, wipe_backup_rows, EngramStore, EngramStoreError, HistoryScope,
    HistoryTables, Migration,
};
use rusqlite::{params, OptionalExtension};

pub(super) fn restart_generation_numbers(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE generation_seq_watermark SET reserved_through=0, captured_through=0 WHERE id=1",
        [],
    )?;
    conn.execute("DELETE FROM sqlite_sequence WHERE name='generations'", [])?;
    // No backup of any computer is left under this one's entry.
    super::newest_backup::end_copied_state(conn)
}

/// Backup wipe leaves enrollment, restore recovery, and verification state
/// intact. The generation allocator is reset, not removed; the transaction
/// separately removes the pending-wipe marker once the wipe lands.
pub(super) const KEPT_TABLES: [&str; 26] = [
    "backup_join_consent_cursor",
    "backup_join_offers",
    "backup_jobs",
    "backup_pause",
    "backup_plane_wipe_pending",
    "backup_wipe_journal",
    "capture_attempt_latch",
    "ceremony_scrub_pending",
    "cloud_state",
    "enrollment_challenges",
    "enrollment_intents",
    "generation_seq_watermark",
    "pending_enrollment",
    "pending_purge",
    "pending_recovery_confirm",
    "recovery_code_record",
    "request_keys",
    "restore_journal",
    "restore_run_details",
    "restore_unit_runs",
    restored_authors::AUTHORS,
    restored_authors::LOST,
    "revoke_journal",
    "rotation_wal",
    "scheduled_verify_runs",
    "session_hub_outstanding_deletes",
];

pub(super) const CREDIT_WIPE_MIGRATION: Migration = Migration {
    version: 79,
    statements: "
        ALTER TABLE generation_seq_watermark ADD COLUMN adopted_credit_wipe_account BLOB
            CHECK(length(adopted_credit_wipe_account) = 16);
        ALTER TABLE generation_seq_watermark ADD COLUMN adopted_credit_wipe_at_ms INTEGER
            CHECK(adopted_credit_wipe_at_ms >= 0 AND
                (adopted_credit_wipe_at_ms IS NULL) = (adopted_credit_wipe_account IS NULL));
    ",
};

pub(super) fn advance_credit_marker(
    conn: &rusqlite::Connection,
    account_id: [u8; 16],
    deleted_at_ms: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE generation_seq_watermark SET adopted_credit_wipe_account=?1,adopted_credit_wipe_at_ms=?2
         WHERE id=1 AND NOT EXISTS(SELECT 1 FROM backup_wipe_journal WHERE phase<>'complete')
         AND (adopted_credit_wipe_account IS NOT ?1 OR adopted_credit_wipe_at_ms<?2)",
        params![account_id, deleted_at_ms],
    )
}

/// What this computer's records say about one conversation in the cloud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCloudRecord {
    pub session: [u8; 16],
    /// The id and number of the newest head the cloud confirmed.
    pub confirmed: Option<([u8; 16], u64)>,
    /// The encoded request for a newer head whose reply is still missing.
    pub sending: Option<Vec<u8>>,
    pub lease_term: Option<u64>,
    /// Also compare replacements with no uploaded head, so a newer attempt
    /// cannot be cleared based on a wipe observation of an older one.
    pub replacement: Option<Vec<u8>>,
}

/// A conversation whose records in this store describe a copy that a backup
/// wipe removed from the cloud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WipedSession {
    pub record: SessionCloudRecord,
    /// False if another computer has bound the conversation in the cloud.
    pub held_here: bool,
}

fn session_cloud_record(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<SessionCloudRecord> {
    let confirmed = conn
        .query_row(
            "SELECT token_object_id,token_seq FROM session_protected_unions WHERE session_ref=?1",
            [session],
            |row| {
                Ok((
                    fixed_bytes(row.get(0)?, "invalid confirmed session token")?,
                    get_unsigned(row, 1)?,
                ))
            },
        )
        .optional()?;
    let sending = conn
        .query_row(
            "SELECT request FROM session_cas_intents_v3 WHERE session_ref=?1",
            [session],
            |row| row.get(0),
        )
        .optional()?;
    let lease_term = conn
        .query_row(
            "SELECT classification_term FROM lease_state
             WHERE session_ref=?1 AND classification_term IS NOT NULL",
            [session],
            |row| get_unsigned(row, 0),
        )
        .optional()?;
    Ok(SessionCloudRecord {
        session,
        confirmed,
        sending,
        lease_term,
        replacement: crate::container_replacement::replacement_data(conn, session)?,
    })
}

impl EngramStore {
    pub fn session_cloud_records(&self) -> Result<Vec<SessionCloudRecord>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                hub_cuts::sessions_with_cloud_records(conn)?
                    .into_iter()
                    .map(|session| session_cloud_record(conn, session))
                    .collect()
            })
            .map_err(Into::into)
    }

    /// What this computer's records say about one conversation in the cloud.
    pub fn session_cloud_record(
        &self,
        session: [u8; 16],
    ) -> Result<SessionCloudRecord, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| session_cloud_record(conn, session))
            .map_err(Into::into)
    }

    /// The cloud has no head for a conversation although one is recorded here.
    /// Clear its cloud records as a wipe does, so that everything held here is
    /// uploaded again. This computer holds the conversation's empty container.
    ///
    /// Returns how many bytes are gone for good: they were dropped here after
    /// their upload, and no module discarded or trimmed them. Returns None,
    /// changing nothing, if the records changed since they were read or never
    /// described a head. `record` can lack one that a takeover has begun to bring
    /// in: only the signed state is stored until all of its records are here.
    pub fn forget_missing_cloud_copy(
        &self,
        record: &SessionCloudRecord,
    ) -> Result<Option<u64>, EngramStoreError> {
        let session = record.session;
        self.with_session_change(Some(session), |conn| {
            let HistoryTables { floors, .. } = resolve_history(conn, HistoryScope::Live(session))?;
            let described =
                record.confirmed.is_some() || retention::confirmed_state(conn, session)?.is_some();
            if !described || session_cloud_record(conn, session)? != *record {
                return Ok(None);
            }
            let floors = |conn: &rusqlite::Connection| {
                conn.prepare(&format!(
                    "SELECT stream,floor FROM {floors} WHERE session_ref=?1"
                ))?
                .query_map([session], |row| Ok((row.get(0)?, get_unsigned(row, 1)?)))?
                .collect::<rusqlite::Result<std::collections::BTreeMap<String, u64>>>()
            };
            let before = floors(conn)?;
            crate::container_replacement::archive_restore::consume_observed(conn, Some(session))?;
            hub_cuts::clear_cloud_records_of(conn, session, true)?;
            // A lease that another computer once took is left out above, but
            // this one has been granted again.
            hub_cuts::grant_or_defer_local_authority(conn, "SELECT ?1 AS session_ref", [session])?;
            let mut lost = 0;
            for (stream, floor) in floors(conn)? {
                if hub_cuts::lost::lost_through(conn, session, &stream)? == Some(floor) {
                    lost += floor.saturating_sub(before.get(&stream).copied().unwrap_or(0));
                }
            }
            Ok(Some(lost))
        })
    }

    /// Record a verified signed wipe and clear only what it removed: the
    /// records of `sessions`, and those of every backup if `backups` is set.
    /// Fails, changing nothing, if a conversation's records changed since they
    /// were read. Returns false, changing nothing, while a wipe that this
    /// computer started is unfinished.
    pub fn adopt_backup_wipe(
        &self,
        account_id: [u8; 16],
        record_wire: &[u8],
        result_json: &str,
        backups: bool,
        sessions: &[WipedSession],
    ) -> Result<bool, EngramStoreError> {
        if record_wire.is_empty() {
            return Err(EngramStoreError::InvalidData(
                "an adopted backup wipe needs its signed act".into(),
            ));
        }
        self.with_session_change(None, |conn| {
            let unfinished: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM backup_wipe_journal WHERE phase<>'complete')",
                [],
                |row| row.get(0),
            )?;
            if unfinished {
                return Ok(false);
            }
            conn.execute(
                "INSERT INTO backup_wipe_journal(id,account_id,record_wire,phase,result_json)
                 VALUES(1,?1,?2,'complete',?3)
                 ON CONFLICT(id) DO UPDATE SET account_id=excluded.account_id,
                     record_wire=excluded.record_wire,result_json=excluded.result_json
                 WHERE backup_wipe_journal.record_wire<>excluded.record_wire",
                params![account_id, record_wire, result_json],
            )?;
            if backups {
                wipe_backup_rows(conn)?;
            }
            for wiped in sessions {
                let session = wiped.record.session;
                if session_cloud_record(conn, session)? != wiped.record {
                    return Err(super::store_conflict("session records changed"));
                }
                crate::container_replacement::archive_restore::consume_observed(
                    conn,
                    Some(session),
                )?;
                hub_cuts::clear_cloud_records_of(conn, session, wiped.held_here)?;
                crate::container_replacement::clear_replacements(
                    conn,
                    Some(session),
                    wiped.held_here,
                )?;
                hub_cuts::old_container::reset_gone(conn, account_id, Some(session))?;
            }
            Ok(true)
        })
    }

    /// Replace the signed act of a wipe that can no longer land, because another
    /// record of the account's history has its place. `journal` is the wipe as it
    /// was read. Fails, changing nothing, if the saved one is no longer the same
    /// or if the cloud's part of it is already over. What is known about earlier
    /// deletions for lack of credit goes on to the new act.
    pub fn replace_prepared_backup_wipe(
        &self,
        journal: &super::BackupWipeJournal,
        record_wire: &[u8],
    ) -> Result<(), EngramStoreError> {
        if record_wire.is_empty() {
            return Err(EngramStoreError::InvalidData(
                "a prepared backup wipe needs its signed act".into(),
            ));
        }
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE backup_wipe_journal SET record_wire=?1,
                     credit_noted_act=CASE WHEN credit_noted_act=record_wire THEN ?1 END
                 WHERE id=1 AND account_id=?2 AND record_wire=?3 AND phase='prepared'",
                params![record_wire, journal.account_id, journal.record_wire],
            )?;
            if changed != 1 {
                return Err(super::store_conflict("backup_wipe_journal_changed"));
            }
            Ok(())
        })
    }

    pub fn adopted_credit_wipe_at(
        &self,
        account_id: [u8; 16],
    ) -> Result<Option<u64>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn
                .query_row(
                    "SELECT adopted_credit_wipe_at_ms FROM generation_seq_watermark WHERE id=1 AND adopted_credit_wipe_account=?",
                    [account_id],
                    |row| get_unsigned(row, 0),
                )
                .optional()
        })
    }

    /// Adopt authenticated credit-deletion evidence without putting it into the
    /// signed-act journal. Clear only when advancing this account's marker.
    pub fn adopt_credit_wipe(
        &self,
        account_id: [u8; 16],
        deleted_at_ms: u64,
    ) -> Result<bool, EngramStoreError> {
        let deleted_at_ms = sql_u64(deleted_at_ms)?;
        self.with_session_change(None, |conn| {
            let changed = advance_credit_marker(conn, account_id, deleted_at_ms)? == 1;
            if changed {
                wipe_backup_plane_rows(conn)?;
                hub_cuts::old_container::reset_gone(conn, account_id, None)?;
            }
            Ok(changed)
        })
    }

    /// End a wipe that was recorded here but never deleted anything, because the
    /// cloud has deleted the backups for lack of credit since. `journal` is the
    /// wipe as it was read. `clear` says whether that deletion removed what this
    /// computer's records describe. Fails, changing nothing, if the saved wipe is
    /// no longer the same or if the cloud's part of it is already over.
    ///
    /// A recorded act stays with `result_json` as the answer for a repeated call.
    /// A record that only waited for a running wipe has no act to keep, so it
    /// goes.
    pub fn close_backup_wipe_after_credit_deletion(
        &self,
        journal: &super::BackupWipeJournal,
        result_json: &str,
        deleted_at_ms: u64,
        clear: bool,
    ) -> Result<(), EngramStoreError> {
        let deleted_at_ms = sql_u64(deleted_at_ms)?;
        self.with_session_change(None, |conn| {
            let changed = if journal.phase == "joining" {
                conn.execute(
                    "DELETE FROM backup_wipe_journal
                     WHERE id=1 AND account_id=?1 AND phase='joining'",
                    params![journal.account_id],
                )?
            } else {
                conn.execute(
                    "UPDATE backup_wipe_journal SET phase='complete',result_json=?1
                     WHERE id=1 AND account_id=?2 AND record_wire=?3 AND phase='prepared'",
                    params![result_json, journal.account_id, journal.record_wire],
                )?
            };
            if changed != 1 {
                return Err(super::store_conflict("backup_wipe_journal_changed"));
            }
            advance_credit_marker(conn, journal.account_id, deleted_at_ms)?;
            if clear {
                wipe_backup_plane_rows(conn)?;
                hub_cuts::old_container::reset_gone(conn, journal.account_id, None)?;
            }
            Ok(())
        })
    }

    /// Record a credit deletion that removed nothing of this computer's, so it
    /// is never adopted. Clears nothing. Returns whether the marker advanced.
    pub fn skip_credit_wipe(
        &self,
        account_id: [u8; 16],
        deleted_at_ms: u64,
    ) -> Result<bool, EngramStoreError> {
        let deleted_at_ms = sql_u64(deleted_at_ms)?;
        self.with_conn_fenced(|conn| {
            Ok(advance_credit_marker(conn, account_id, deleted_at_ms)? == 1)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A conversation can upload between the comparison with the cloud and the
    /// clear. Its new records describe a copy that the wipe did not remove.
    #[test]
    fn adopting_a_wipe_clears_nothing_if_a_conversation_uploaded_meanwhile() {
        let directory = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&directory)).unwrap();
        // The second one changes, after the first one's turn to be cleared.
        let (first, second) = ([1; 16], [2; 16]);
        let upload = |session, token, seq| {
            store
                .complete_session_cas_v3(session, b"request", [token; 16], seq, &[], b"{}")
                .unwrap();
        };
        let compare = || -> Vec<WipedSession> {
            store
                .session_cloud_records()
                .unwrap()
                .into_iter()
                .map(|record| WipedSession {
                    record,
                    held_here: true,
                })
                .collect()
        };
        upload(first, 1, 4);
        upload(second, 2, 5);
        let generation = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [3; 16],
                [4; 32],
                [5; 16],
                0,
                crate::ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        let compared = compare();
        assert_eq!(
            compared
                .iter()
                .map(|wiped| (wiped.record.session, wiped.record.confirmed))
                .collect::<Vec<_>>(),
            [(first, Some(([1; 16], 4))), (second, Some(([2; 16], 5)))]
        );

        upload(second, 6, 6);
        let changed = compare();
        assert_eq!(changed[1].record.confirmed, Some(([6; 16], 6)));
        assert!(store
            .adopt_backup_wipe([9; 16], b"act", "{}", true, &compared)
            .is_err());
        assert_eq!(compare(), changed);
        assert!(store.generation(Some(generation)).unwrap().is_some());
        assert_eq!(store.backup_wipe_journal().unwrap(), None);

        assert!(store
            .adopt_backup_wipe([9; 16], b"act", "{}", true, &changed)
            .unwrap());
        assert_eq!(compare(), []);
        assert!(store.generation(Some(generation)).unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn only_the_unsent_act_that_was_read_can_be_replaced() {
        let directory = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&directory)).unwrap();
        let account = [9; 16];
        store.prepare_backup_wipe(account, b"first", false).unwrap();
        let first = store.backup_wipe_journal().unwrap().unwrap();
        store
            .replace_prepared_backup_wipe(&first, b"second")
            .unwrap();
        let second = store.backup_wipe_journal().unwrap().unwrap();
        assert_eq!(second.record_wire, b"second");
        assert_eq!(second.phase, "prepared");
        assert!(first.credit_noted && second.credit_noted);

        assert!(store
            .replace_prepared_backup_wipe(&first, b"third")
            .is_err());
        assert!(store.replace_prepared_backup_wipe(&second, b"").is_err());
        assert_eq!(store.backup_wipe_journal().unwrap().unwrap(), second);

        store.advance_backup_wipe(&second, None).unwrap();
        let over = store.backup_wipe_journal().unwrap().unwrap();
        assert_eq!(over.phase, "cloud_complete");
        assert!(store
            .replace_prepared_backup_wipe(&second, b"third")
            .is_err());
        assert!(store.replace_prepared_backup_wipe(&over, b"third").is_err());
        assert_eq!(store.backup_wipe_journal().unwrap().unwrap(), over);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// The version before this one can replace a finished wipe, or sign an unsent
    /// one again, without having noted the deletions for lack of credit.
    #[test]
    fn a_wipe_of_the_previous_version_does_not_count_as_recorded_after_deletions() {
        let directory = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&directory)).unwrap();
        let account = [9; 16];
        let noted = || store.backup_wipe_journal().unwrap().unwrap().credit_noted;
        let older = |sql: &str| {
            store
                .with_conn_fenced(|conn| conn.execute(sql, params![b"older"]))
                .unwrap()
        };
        for phase in ["prepared", "complete"] {
            store.prepare_backup_wipe(account, b"act", false).unwrap();
            assert!(noted());
            if phase == "complete" {
                let recorded = store.backup_wipe_journal().unwrap().unwrap();
                store
                    .close_backup_wipe_after_credit_deletion(&recorded, "{}", 7_000, false)
                    .unwrap();
            }
            assert_eq!(
                older(
                    "UPDATE backup_wipe_journal
                     SET record_wire=?1,phase='prepared',result_json=NULL"
                ),
                1
            );
            assert!(!noted(), "{phase}");
            let recorded = store.backup_wipe_journal().unwrap().unwrap();
            store
                .replace_prepared_backup_wipe(&recorded, b"signed again")
                .unwrap();
            assert!(!noted(), "signing it again tells nothing new");
            older("DELETE FROM backup_wipe_journal WHERE ?1 IS NOT NULL");
        }
        // A call that joins a running wipe has noted nothing either.
        store.prepare_backup_wipe(account, b"", false).unwrap();
        assert!(!noted());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_deletion_for_lack_of_credit_ends_only_a_wipe_that_deleted_nothing() {
        let account = [9; 16];
        for (act, clear) in [(&b"act"[..], true), (&b"act"[..], false), (&b""[..], true)] {
            let directory = crate::tests::store_dir();
            let store = EngramStore::open(&crate::tests::descriptor_at(&directory)).unwrap();
            let generation = store
                .record_generation_full(
                    store.reserve_generation().unwrap(),
                    [3; 16],
                    [4; 32],
                    [5; 16],
                    0,
                    crate::ChunkPolicy::ContentDefined,
                    1,
                    1,
                    &[],
                    None,
                )
                .unwrap();
            store.prepare_backup_wipe(account, act, false).unwrap();
            let recorded = store.backup_wipe_journal().unwrap().unwrap();
            store
                .close_backup_wipe_after_credit_deletion(&recorded, "{}", 7_000, clear)
                .unwrap();
            assert!(!store.backup_wipe_unfinished().unwrap());
            assert_eq!(store.adopted_credit_wipe_at(account).unwrap(), Some(7_000));
            assert_eq!(
                store.generation(Some(generation)).unwrap().is_none(),
                clear,
                "only a deletion that removed them clears the records of backups"
            );
            let kept = store.backup_wipe_journal().unwrap();
            assert_eq!(
                kept.map(|kept| kept.record_wire),
                (!act.is_empty()).then(|| act.to_vec())
            );

            // A wipe that the cloud has carried out still has to clear the
            // records here, whatever was deleted for lack of credit.
            store.prepare_backup_wipe(account, b"next", true).unwrap();
            let sent = store.backup_wipe_journal().unwrap().unwrap();
            store.advance_backup_wipe(&sent, None).unwrap();
            assert!(store
                .close_backup_wipe_after_credit_deletion(&sent, "{}", 8_000, true)
                .is_err());
            assert_eq!(store.adopted_credit_wipe_at(account).unwrap(), Some(7_000));
            drop(store);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    /// The computer that took a conversation over has the newer history.
    #[test]
    fn a_wipe_gives_no_right_to_write_what_another_computer_took_over() {
        let directory = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&directory)).unwrap();
        let (lapsed, taken) = ([1; 16], [2; 16]);
        store
            .with_conn_fenced(|conn| {
                for (session, cause) in [(lapsed, "expired"), (taken, "foreign_holder")] {
                    conn.execute(
                        "INSERT INTO lease_state(session_ref,state,classification_term,loss_cause,updated_at)
                         VALUES(?1,'local_only',1,?2,0)",
                        params![session, cause],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let sessions: Vec<_> = store
            .session_cloud_records()
            .unwrap()
            .into_iter()
            .map(|record| WipedSession {
                record,
                held_here: true,
            })
            .collect();
        assert_eq!(sessions.len(), 2);
        assert!(store
            .adopt_backup_wipe([9; 16], b"act", "{}", false, &sessions)
            .unwrap());
        assert_eq!(store.locally_held_containers().unwrap(), [lapsed]);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn credit_wipe_marker_is_idempotent_and_previous_store_still_opens() {
        let directory = crate::tests::store_dir();
        let descriptor = crate::tests::descriptor_at(&directory);
        let account = [3; 16];
        let store = EngramStore::open(&descriptor).unwrap();
        assert!(store
            .adopt_backup_wipe(account, b"signed-record", "{}", true, &[])
            .unwrap());
        assert!(store.adopt_credit_wipe(account, 7_000).unwrap());
        assert!(!store.adopt_credit_wipe(account, 7_000).unwrap());
        assert!(!store.adopt_credit_wipe(account, 6_999).unwrap());
        assert_eq!(store.adopted_credit_wipe_at(account).unwrap(), Some(7_000));
        drop(store);

        let prior_chain = &crate::MIGRATIONS[..crate::MIGRATIONS
            .iter()
            .position(|migration| migration.version == CREDIT_WIPE_MIGRATION.version)
            .unwrap()];
        let old = EngramStore::open_with_chain(&descriptor, prior_chain).unwrap();
        let journal = old.backup_wipe_journal().unwrap().unwrap();
        assert_eq!(journal.record_wire, b"signed-record");
        assert_eq!(journal.phase, "complete");
        assert_eq!(old.generation_stats().unwrap().last_publish_unix, None);
        assert!(old
            .adopt_backup_wipe(account, b"next-signed-record", "{}", true, &[])
            .unwrap());
        drop(old);
        let current = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            current.adopted_credit_wipe_at(account).unwrap(),
            Some(7_000)
        );
        drop(current);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
