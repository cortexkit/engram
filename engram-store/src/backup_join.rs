use super::{
    get_optional_unsigned, get_unsigned, sql_u64, EngramStore, EngramStoreError, Migration,
};
use rusqlite::{params, OptionalExtension};

pub(super) const MIGRATION: Migration = Migration {
    version: 83,
    statements: "
        CREATE TABLE backup_join_offers (
            request TEXT PRIMARY KEY NOT NULL,
            computer TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            request_blob TEXT NOT NULL,
            approver_name TEXT NOT NULL,
            requester_name TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            card_id TEXT,
            answer_id TEXT,
            phase TEXT NOT NULL CHECK(phase IN
                ('pending','authorized','approving','approved','declined','timed_out','withdrawn','failed')),
            challenge_id TEXT,
            attempts INTEGER NOT NULL DEFAULT 0,
            code TEXT,
            finished_at_ms INTEGER
        );
        CREATE UNIQUE INDEX backup_join_pending_computer ON backup_join_offers(computer)
            WHERE phase IN ('pending','authorized');
        CREATE INDEX backup_join_card ON backup_join_offers(card_id);
        CREATE INDEX backup_join_rate ON backup_join_offers(computer,created_at_ms);
        CREATE TABLE backup_join_consent_cursor (
            id INTEGER PRIMARY KEY CHECK(id=1),
            cursor INTEGER NOT NULL CHECK(cursor>=0)
        );
    ",
};

/// The column can be empty, and an older program names the columns that it
/// writes and reads. So it goes on working with the changed table.
pub(super) const PAIRED_THROUGH_MIGRATION: Migration = Migration {
    version: 87,
    statements: "ALTER TABLE backup_join_offers ADD COLUMN paired_through TEXT;",
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BackupJoinPhase {
    Pending,
    Authorized,
    Approving,
    Approved,
    Declined,
    TimedOut,
    Withdrawn,
    Failed,
}

impl BackupJoinPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Authorized => "authorized",
            Self::Approving => "approving",
            Self::Approved => "approved",
            Self::Declined => "declined",
            Self::TimedOut => "timed_out",
            Self::Withdrawn => "withdrawn",
            Self::Failed => "failed",
        }
    }

    fn parse(value: &str) -> rusqlite::Result<Self> {
        Ok(match value {
            "pending" => Self::Pending,
            "authorized" => Self::Authorized,
            "approving" => Self::Approving,
            "approved" => Self::Approved,
            "declined" => Self::Declined,
            "timed_out" => Self::TimedOut,
            "withdrawn" => Self::Withdrawn,
            "failed" => Self::Failed,
            _ => return Err(super::invalid_fold_data("invalid backup join phase")),
        })
    }
}

pub struct BackupJoinOffer {
    pub request: String,
    pub computer: String,
    pub fingerprint: String,
    // The enrollment request contains public material only. Private ceremony
    // keys and the sealed answer remain in the enrollment ceremony's storage.
    pub request_blob: String,
    pub approver_name: String,
    pub requester_name: String,
    /// The name of the computer that introduced the requester, if a person
    /// didn't compare codes with it here. Kept with the other two names, so
    /// that a card that is filed again has the same content after a rename.
    pub paired_through: Option<String>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub card_id: Option<String>,
    pub answer_id: Option<String>,
    pub phase: BackupJoinPhase,
    pub challenge_id: Option<String>,
    pub attempts: u64,
    pub code: Option<String>,
    // For Authorized and Approving this is the time the person said yes,
    // which bounds when the ceremony can start or retry. Otherwise it is the
    // terminal time used for retention.
    pub finished_at_ms: Option<u64>,
}

const COLUMNS: &str = "request,computer,fingerprint,request_blob,approver_name,requester_name,created_at_ms,expires_at_ms,\
    card_id,answer_id,phase,challenge_id,attempts,code,finished_at_ms,paired_through";
const OFFER_LIMIT: u64 = 1024;

fn decode(row: &rusqlite::Row<'_>) -> rusqlite::Result<BackupJoinOffer> {
    Ok(BackupJoinOffer {
        request: row.get(0)?,
        computer: row.get(1)?,
        fingerprint: row.get(2)?,
        request_blob: row.get(3)?,
        approver_name: row.get(4)?,
        requester_name: row.get(5)?,
        created_at_ms: get_unsigned(row, 6)?,
        expires_at_ms: get_unsigned(row, 7)?,
        card_id: row.get(8)?,
        answer_id: row.get(9)?,
        phase: BackupJoinPhase::parse(&row.get::<_, String>(10)?)?,
        challenge_id: row.get(11)?,
        attempts: get_unsigned(row, 12)?,
        code: row.get(13)?,
        finished_at_ms: get_optional_unsigned(row, 14)?,
        paired_through: row.get(15)?,
    })
}

impl EngramStore {
    pub fn backup_join_offer_for_card(
        &self,
        card_id: &str,
    ) -> Result<Option<BackupJoinOffer>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.query_row(
                &format!("SELECT {COLUMNS} FROM backup_join_offers WHERE card_id=?1"),
                [card_id],
                decode,
            )
            .optional()
        })
    }

    pub fn backup_join_offer(
        &self,
        request: &str,
    ) -> Result<Option<BackupJoinOffer>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.query_row(
                &format!("SELECT {COLUMNS} FROM backup_join_offers WHERE request=?1"),
                [request],
                decode,
            )
            .optional()
        })
    }

    pub fn pending_backup_join_offer(
        &self,
        computer: &str,
    ) -> Result<Option<BackupJoinOffer>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.query_row(
                &format!("SELECT {COLUMNS} FROM backup_join_offers WHERE computer=?1 AND phase IN ('pending','authorized')"),
                [computer],
                decode,
            ).optional()
        })
    }

    pub fn unsettled_backup_join_offers(&self) -> Result<Vec<BackupJoinOffer>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.prepare(&format!(
                 "SELECT {COLUMNS} FROM backup_join_offers WHERE phase IN ('pending','authorized','approving')
                 OR (answer_id IS NOT NULL AND card_id IS NOT NULL AND answer_id<>card_id)
                 ORDER BY created_at_ms,request"
            ))?
            .query_map([], decode)?
            .collect()
        })
    }

    /// When the third-newest request of `computer` in `(since_ms, now_ms]` came, if there
    /// are that many. One that a person allowed doesn't count: this keeps a
    /// computer from flooding a person with cards, and that one was welcome.
    /// `failed` also comes only after a yes.
    pub fn backup_join_rate_start(
        &self,
        computer: &str,
        since_ms: u64,
        now_ms: u64,
    ) -> Result<Option<u64>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.query_row(
                "SELECT created_at_ms FROM backup_join_offers WHERE computer=?1 AND created_at_ms>?2
                   AND created_at_ms<=?3
                   AND phase NOT IN ('authorized','approving','approved','failed')
                 ORDER BY created_at_ms DESC LIMIT 1 OFFSET 2",
                params![computer, sql_u64(since_ms)?, sql_u64(now_ms)?],
                |row| get_unsigned(row, 0),
            ).optional()
        })
    }

    pub fn insert_backup_join_offer(
        &self,
        offer: &BackupJoinOffer,
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let count: u64 = conn.query_row("SELECT count(*) FROM backup_join_offers", [], |row| get_unsigned(row, 0))?;
            if count >= OFFER_LIMIT {
                return Ok(false);
            }
            conn.execute(
                "INSERT INTO backup_join_offers(request,computer,fingerprint,request_blob,approver_name,requester_name,created_at_ms,expires_at_ms,paired_through,phase)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'pending')",
                params![offer.request, offer.computer, offer.fingerprint, offer.request_blob,
                    offer.approver_name, offer.requester_name, sql_u64(offer.created_at_ms)?, sql_u64(offer.expires_at_ms)?,
                    offer.paired_through],
            )?;
            Ok(true)
        })
    }

    pub fn update_backup_join_offer(
        &self,
        offer: &BackupJoinOffer,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let updated = conn.execute(
                "UPDATE backup_join_offers SET expires_at_ms=?2,card_id=?3,answer_id=?4,phase=?5,
                   challenge_id=?6,attempts=?7,code=?8,finished_at_ms=?9 WHERE request=?1",
                params![
                    offer.request,
                    sql_u64(offer.expires_at_ms)?,
                    offer.card_id,
                    offer.answer_id,
                    offer.phase.as_str(),
                    offer.challenge_id,
                    sql_u64(offer.attempts)?,
                    offer.code,
                    offer.finished_at_ms.map(sql_u64).transpose()?
                ],
            )?;
            if updated != 1 {
                return Err(super::store_conflict(
                    "backup join request no longer exists",
                ));
            }
            Ok(())
        })
    }

    /// The joins for which this computer began to change the account's list and that
    /// were never handed their answer: running ones, and those that ended with the
    /// other computer still on the list. A failed join loses its challenge once
    /// nothing of it is left there.
    pub fn unanswered_backup_join_offers(&self) -> Result<Vec<BackupJoinOffer>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.prepare(&format!(
                "SELECT {COLUMNS} FROM backup_join_offers
                 WHERE phase IN ('approving','failed') AND challenge_id IS NOT NULL
                 ORDER BY created_at_ms,request"
            ))?
            .query_map([], decode)?
            .collect()
        })
    }

    pub fn prune_backup_join_offers(&self, before_ms: u64) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM backup_join_offers WHERE phase NOT IN ('authorized','approving') AND finished_at_ms<=?1
                   AND NOT (phase='failed' AND challenge_id IS NOT NULL)",
                [sql_u64(before_ms)?],
            )?;
            Ok(())
        })
    }

    pub fn backup_join_consent_cursor(&self) -> Result<u64, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            Ok(conn
                .query_row(
                    "SELECT cursor FROM backup_join_consent_cursor WHERE id=1",
                    [],
                    |row| get_unsigned(row, 0),
                )
                .optional()?
                .unwrap_or(0))
        })
    }

    /// Read the answers of Approvals from the beginning again, because its
    /// numbers started over. `save_backup_join_consent_cursor` never goes back.
    pub fn restart_backup_join_consent_cursor(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM backup_join_consent_cursor", [])?;
            Ok(())
        })
    }

    pub fn save_backup_join_consent_cursor(&self, cursor: u64) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO backup_join_consent_cursor(id,cursor) VALUES(1,?1)
                 ON CONFLICT(id) DO UPDATE SET cursor=MAX(cursor,excluded.cursor)",
                [sql_u64(cursor)?],
            )?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MIGRATIONS;

    fn offer(request: &str, computer: &str, paired_through: Option<&str>) -> BackupJoinOffer {
        BackupJoinOffer {
            request: request.into(),
            computer: computer.into(),
            fingerprint: "fingerprint".into(),
            request_blob: "public request".into(),
            approver_name: "Approver".into(),
            requester_name: "Requester".into(),
            paired_through: paired_through.map(Into::into),
            created_at_ms: 10,
            expires_at_ms: 100,
            card_id: None,
            answer_id: None,
            phase: BackupJoinPhase::Pending,
            challenge_id: None,
            attempts: 0,
            code: None,
            finished_at_ms: None,
        }
    }

    #[test]
    fn the_previous_program_goes_on_with_backup_join_requests_after_a_rollback() {
        let previous = &MIGRATIONS
            [..MIGRATIONS.partition_point(|m| m.version < PAIRED_THROUGH_MIGRATION.version)];
        // The statements of the program before the column, word for word.
        let insert = |store: &EngramStore, request: &str, computer: &str| {
            store
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "INSERT INTO backup_join_offers(request,computer,fingerprint,request_blob,approver_name,requester_name,created_at_ms,expires_at_ms,phase)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'pending')",
                        params![request, computer, "fingerprint", "public request", "Approver", "Requester", 10, 100],
                    )
                })
                .unwrap();
        };
        let read = |store: &EngramStore| -> Vec<(String, String, Option<String>)> {
            store
                .with_conn_fenced(|conn| {
                    conn.prepare(
                        "SELECT request,computer,fingerprint,request_blob,approver_name,requester_name,created_at_ms,expires_at_ms,\
                        card_id,answer_id,phase,challenge_id,attempts,code,finished_at_ms FROM backup_join_offers ORDER BY request",
                    )?
                    .query_map([], |row| {
                        assert_eq!(row.get::<_, String>(5)?, "Requester");
                        assert_eq!(row.get::<_, Option<i64>>(14)?, None);
                        Ok((row.get(0)?, row.get(10)?, row.get(8)?))
                    })?
                    .collect()
                })
                .unwrap()
        };
        let pending = |request: &str, card: Option<&str>| {
            (
                request.to_owned(),
                "pending".to_owned(),
                card.map(str::to_owned),
            )
        };
        let directory = crate::tests::store_dir();
        let descriptor = crate::tests::descriptor_at(&directory);
        let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
        insert(&old, "a", "computer a");
        drop(old);

        let store = EngramStore::open(&descriptor).unwrap();
        assert!(store
            .insert_backup_join_offer(&offer("b", "computer b", Some("Desk")))
            .unwrap());
        drop(store);

        let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
        insert(&old, "c", "computer c");
        old.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE backup_join_offers SET expires_at_ms=?2,card_id=?3,answer_id=?4,phase=?5,
                   challenge_id=?6,attempts=?7,code=?8,finished_at_ms=?9 WHERE request=?1",
                params![
                    "b",
                    200,
                    "el_1",
                    None::<String>,
                    "pending",
                    None::<String>,
                    0,
                    None::<String>,
                    None::<i64>
                ],
            )
        })
        .unwrap();
        assert_eq!(
            read(&old),
            [
                pending("a", None),
                pending("b", Some("el_1")),
                pending("c", None)
            ]
        );
        drop(old);

        let store = EngramStore::open(&descriptor).unwrap();
        let through: Vec<_> = store
            .unsettled_backup_join_offers()
            .unwrap()
            .into_iter()
            .map(|offer| (offer.request, offer.paired_through))
            .collect();
        assert_eq!(
            through,
            [
                ("a".into(), None),
                ("b".into(), Some("Desk".into())),
                ("c".into(), None)
            ]
        );
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn backup_join_rows_are_kept_by_backup_wipe_but_removed_by_unenroll() {
        let directory = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&directory)).unwrap();
        let offer = offer("request", "computer", None);
        assert!(store.insert_backup_join_offer(&offer).unwrap());
        store.save_backup_join_consent_cursor(3).unwrap();
        store.wipe_backup_plane().unwrap();
        assert!(store.backup_join_offer("request").unwrap().is_some());
        assert_eq!(store.backup_join_consent_cursor().unwrap(), 3);
        store.restart_backup_join_consent_cursor().unwrap();
        assert_eq!(store.backup_join_consent_cursor().unwrap(), 0);
        store.save_backup_join_consent_cursor(2).unwrap();
        store.save_backup_join_consent_cursor(1).unwrap();
        assert_eq!(store.backup_join_consent_cursor().unwrap(), 2);
        store.clear_for_unenroll().unwrap();
        assert!(store.backup_join_offer("request").unwrap().is_none());
        assert_eq!(store.backup_join_consent_cursor().unwrap(), 0);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
