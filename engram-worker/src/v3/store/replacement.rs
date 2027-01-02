use super::*;
use engram_core::cloud::v3::{
    decide::{self, DropCopy, REPLACEMENT_IDLE_MS},
    session::{SessionReply, SessionRequest},
};
use serde::Serialize;

/// A separate SQL keyspace from the sixteen-byte logical session references.
/// The payload and chunk owners always retain the original session reference.
pub(in crate::v3) fn set_aside_key(session: Id) -> [u8; 17] {
    let mut key = [0; 17];
    key[..16].copy_from_slice(&session);
    key
}

pub(in crate::v3) const EXPIRY_PAGE: usize = 16;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const RECEIPT_KEEP_MS: u64 = 30 * DAY_MS;

#[derive(Clone, Copy)]
pub(in crate::v3) enum ReplacementOp {
    Start = 0,
    Finish = 1,
}

impl ReplacementOp {
    fn receipt_key(self, session: Id, attempt: Id) -> [u8; 33] {
        let mut key = [self as u8; 33];
        key[1..17].copy_from_slice(&session);
        key[17..].copy_from_slice(&attempt);
        key
    }
}

#[derive(Deserialize, Serialize)]
pub(in crate::v3) struct ReplacementReceipt {
    pub device: Hex<16>,
    pub request: SessionRequest,
    pub reply: SessionReply,
}

fn deadline(now: u64) -> Result<SqlParam> {
    number(
        now.checked_add(REPLACEMENT_IDLE_MS)
            .ok_or(Refusal::InvalidInput)?,
    )
}

impl<B: SqlBackend> SqlStore<'_, B> {
    pub(in crate::v3) fn replacement_attempt(&self, session: Id) -> Result<Option<Id>> {
        self.query_replacement_attempt(session, None)
    }

    pub(in crate::v3) fn replacement_attempt_for(
        &self,
        session: Id,
        device: Id,
    ) -> Result<Option<Id>> {
        self.query_replacement_attempt(session, Some(device))
    }

    fn query_replacement_attempt(&self, session: Id, device: Option<Id>) -> Result<Option<Id>> {
        #[derive(Deserialize)]
        struct Row {
            #[serde(with = "serde_bytes")]
            replacement_attempt: Vec<u8>,
        }
        self.query::<Row>(
            "SELECT replacement_attempt FROM v3_containers WHERE session_ref=? AND replacement_attempt IS NOT NULL AND (? IS NULL OR holder_device=?)",
            &[blob(set_aside_key(session)), device.map_or(SqlParam::Null, blob), device.map_or(SqlParam::Null, blob)],
        )?
        .pop()
        .map(|r| r.replacement_attempt.try_into().map_err(storage_error))
        .transpose()
    }

    pub(in crate::v3) fn visible_container(
        &self,
        session: Id,
        requester: Id,
    ) -> Result<Option<(Container, bool)>> {
        let saved = self.one::<ContainerRecord>(
            "SELECT payload FROM v3_containers WHERE session_ref=? AND holder_device<>?",
            &[blob(set_aside_key(session)), blob(requester)],
        )?;
        if let Some(saved) = saved {
            return self.container_set(saved).map(|c| Some((c, true)));
        }
        if let Some(current) = self.container(session)? {
            return Ok(Some((current, false)));
        }
        self.set_aside(session).map(|c| c.map(|c| (c, true)))
    }

    pub(in crate::v3) fn begin_replacement(
        &self,
        new: Container,
        attempt: Id,
        now: u64,
    ) -> Result<()> {
        let session = new.session_ref;
        let saved = set_aside_key(session);
        self.exec(
            "UPDATE v3_containers SET session_ref=?,replacement_deadline=?,replacement_attempt=? WHERE session_ref=?",
            &[blob(saved), deadline(now)?, blob(attempt), blob(session)],
        )?;
        self.exec(
            "UPDATE v3_session_headers SET session_ref=? WHERE session_ref=?",
            &[blob(saved), blob(session)],
        )?;
        self.move_chat_tail(&session, &saved)?;
        self.create_chat_tail(session)?;
        self.apply(&[Effect::Container(new)])
    }

    pub(in crate::v3) fn restart_replacement(
        &self,
        new: Container,
        attempt: Id,
        now: u64,
    ) -> Result<()> {
        self.exec(
            "UPDATE v3_containers SET replacement_deadline=?,replacement_attempt=? WHERE session_ref=?",
            &[deadline(now)?, blob(attempt), blob(set_aside_key(new.session_ref))],
        )?;
        self.create_chat_tail(new.session_ref)?;
        self.apply(&[Effect::Container(new)])
    }

    pub(in crate::v3) fn touch_replacement(&self, session: Id, now: u64) -> Result<()> {
        self.exec(
            "UPDATE v3_containers SET replacement_deadline=? WHERE session_ref=?",
            &[deadline(now)?, blob(set_aside_key(session))],
        )
    }

    pub(in crate::v3) fn drop_copy(&self, session: Id, saved: bool, drop: &DropCopy) -> Result<()> {
        let set = SetStore::prepared(self.rows);
        set.delete_set(OwnerKey::container(session, drop.set_version))?;
        let key = if saved {
            blob(set_aside_key(session))
        } else {
            blob(session)
        };
        if saved {
            self.delete_chat_tail(&set_aside_key(session))?;
        } else {
            self.delete_chat_tail(&session)?;
        }
        self.exec(
            "DELETE FROM v3_containers WHERE session_ref=?",
            std::slice::from_ref(&key),
        )?;
        self.exec("DELETE FROM v3_session_headers WHERE session_ref=?", &[key])?;
        for id in &drop.indexes {
            super::super::sessions::remove_index(self.rows, *id)?;
        }
        Ok(())
    }

    pub(in crate::v3) fn return_copy(
        &self,
        restored: Container,
        drop: Option<&DropCopy>,
    ) -> Result<()> {
        let session = restored.session_ref;
        if let Some(drop) = drop {
            self.drop_copy(session, false, drop)?;
        }
        let saved = set_aside_key(session);
        self.exec(
            "UPDATE v3_containers SET session_ref=?,replacement_deadline=NULL,replacement_attempt=NULL WHERE session_ref=?",
            &[blob(session), blob(saved)],
        )?;
        self.exec(
            "UPDATE v3_session_headers SET session_ref=? WHERE session_ref=?",
            &[blob(session), blob(saved)],
        )?;
        self.move_chat_tail(&saved, &session)?;
        self.apply(&[Effect::Container(restored)])
    }

    pub(in crate::v3) fn expire_replacements(&self, now: u64) -> Result<bool> {
        #[derive(Deserialize)]
        struct Row {
            #[serde(with = "serde_bytes")]
            session_ref: Vec<u8>,
        }
        self.transaction(|| {
            let due = self.query::<Row>(
                "SELECT session_ref FROM v3_containers WHERE replacement_deadline<=? ORDER BY replacement_deadline,session_ref LIMIT ?",
                &[number(now)?, number((EXPIRY_PAGE + 1) as u64)?],
            )?;
            for row in due.iter().take(EXPIRY_PAGE) {
                let [session @ .., 0]: [u8; 17] = row.session_ref.as_slice().try_into().map_err(storage_error)? else {
                    return Err(Refusal::SetCorrupt);
                };
                let old = self.set_aside(session)?.ok_or(Refusal::SetCorrupt)?;
                let current = self.container(session)?;
                let (restored, drop) = decide::restore_set_aside(self, old, current.as_ref(), None)?;
                self.return_copy(restored, drop.as_ref())?;
            }
            Ok(due.len() > EXPIRY_PAGE)
        })
    }

    pub(in crate::v3) fn replacement_expiry_pending(&self, now: u64) -> Result<bool> {
        Ok(!self
            .query::<serde::de::IgnoredAny>(
                "SELECT session_ref FROM v3_containers WHERE replacement_deadline<=? LIMIT 1",
                &[number(now)?],
            )?
            .is_empty())
    }

    // Non-session-length keys share the header table's wipe and purge lifetime.
    // A replay of an old successful request never acts on a later binding.
    pub(in crate::v3) fn replacement_receipt(
        &self,
        op: ReplacementOp,
        session: Id,
        attempt: Id,
    ) -> Result<Option<ReplacementReceipt>> {
        self.query::<PayloadRow>(
            "SELECT payload FROM v3_session_headers WHERE session_ref=?",
            &[blob(op.receipt_key(session, attempt))],
        )?
        .pop()
        .map(|r| serde_json::from_slice(&r.payload).map_err(storage_error))
        .transpose()
    }

    pub(in crate::v3) fn save_replacement_receipt(
        &self,
        op: ReplacementOp,
        session: Id,
        attempt: Id,
        receipt: &ReplacementReceipt,
        now: u64,
    ) -> Result<()> {
        self.exec(
            "INSERT INTO v3_session_headers(session_ref,payload,replacement_receipt_due) VALUES(?,?,?)",
            &[
                blob(op.receipt_key(session, attempt)),
                blob(serde_json::to_vec(receipt).map_err(storage_error)?),
                number(now.checked_add(RECEIPT_KEEP_MS + 1).ok_or(Refusal::InvalidInput)?)?,
            ],
        )
    }

    pub(in crate::v3) fn prune_replacement_receipts(&self, now: u64) -> Result<bool> {
        #[derive(Deserialize)]
        struct Row {
            #[serde(with = "serde_bytes")]
            session_ref: Vec<u8>,
        }
        self.transaction(|| {
            let due = self.query::<Row>(
                "SELECT session_ref FROM v3_session_headers WHERE replacement_receipt_due<=? ORDER BY replacement_receipt_due,session_ref LIMIT ?",
                &[number(now)?, number((EXPIRY_PAGE + 1) as u64)?],
            )?;
            for row in due.iter().take(EXPIRY_PAGE) {
                let [0 | 1, rest @ ..]: [u8; 33] = row.session_ref.as_slice().try_into().map_err(storage_error)? else {
                    return Err(Refusal::SetCorrupt);
                };
                let session = rest[..16].try_into().map_err(storage_error)?;
                let key = blob(&row.session_ref);
                // A receipt stays usable while its session has a saved copy.
                // Defer this indexed entry so it can't block other due receipts.
                if self.replacement_attempt(session)?.is_some() {
                    self.exec(
                        "UPDATE v3_session_headers SET replacement_receipt_due=? WHERE session_ref=?",
                        &[number(now.checked_add(DAY_MS).ok_or(Refusal::InvalidInput)?)?, key],
                    )?;
                } else {
                    self.exec("DELETE FROM v3_session_headers WHERE session_ref=?", &[key])?;
                }
            }
            Ok(due.len() > EXPIRY_PAGE)
        })
    }

    pub(in crate::v3) fn replacement_receipts_due(&self, now: u64) -> Result<bool> {
        Ok(!self.query::<serde::de::IgnoredAny>(
            "SELECT session_ref FROM v3_session_headers WHERE replacement_receipt_due<=? LIMIT 1",
            &[number(now)?],
        )?.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        rows_sql::{CountingSql, InstanceGauge, RequestCounters},
        test_sqlite::Sqlite,
    };
    use std::sync::Arc;

    #[test]
    fn replacement_expiry_pages_are_bounded_and_reset_only_on_commit() {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("replacement".into()))),
        ));
        let store = SqlStore::new(&rows).unwrap();
        for n in 0..=EXPIRY_PAGE + 1 {
            let session = (n as u128 + 1).to_be_bytes();
            let old = Container {
                session_ref: session,
                holder_device: [42; 16],
                holder_term: 1,
                released: false,
                bind_gen: 4,
                head: decide::empty_head(),
                set: vec![],
                set_version: 12,
                closure_digest: engram_core::cloud::v3::idset::content_digest(&[]),
                handoff_to: None,
            };
            store.apply(&[Effect::Container(old.clone())]).unwrap();
            if n == 0 {
                // Both the set-aside and the return must move only the row.
                let owner = crate::hex(&OwnerKey::container(session, old.set_version).encode());
                for (event, column) in [("DELETE", "OLD"), ("INSERT", "NEW"), ("UPDATE", "OLD")] {
                    store.exec(&format!(
                        "CREATE TRIGGER saved_set_{event} BEFORE {event} ON v3_set_chunks \
                         WHEN {column}.owner_key=x'{owner}' BEGIN SELECT RAISE(ABORT,'saved set rewritten'); END"
                    ), &[]).unwrap();
                }
            }
            store
                .transaction(|| {
                    store.begin_replacement(
                        Container {
                            bind_gen: 5,
                            set_version: 13,
                            ..old
                        },
                        [23; 16],
                        1,
                    )
                })
                .unwrap();
        }
        let refreshed = 1u128.to_be_bytes();
        store.touch_replacement(refreshed, 100).unwrap();
        assert!(!store.expire_replacements(REPLACEMENT_IDLE_MS).unwrap());
        assert_eq!(store.containers().unwrap().len(), 2 * (EXPIRY_PAGE + 2));
        assert!(store.expire_replacements(REPLACEMENT_IDLE_MS + 1).unwrap());
        assert_eq!(store.containers().unwrap().len(), EXPIRY_PAGE + 4);
        assert!(!store.expire_replacements(REPLACEMENT_IDLE_MS + 1).unwrap());
        let still_writing = store.container(refreshed).unwrap().unwrap();
        assert_eq!(still_writing.set_version, 13);
        assert!(!still_writing.released);
        assert_eq!(store.containers().unwrap().len(), EXPIRY_PAGE + 3);
        assert!(!store
            .expire_replacements(REPLACEMENT_IDLE_MS + 100)
            .unwrap());
        let returned = store.container(refreshed).unwrap().unwrap();
        assert_eq!(returned.set_version, 12);
        assert!(returned.released);
        assert_eq!(returned.bind_gen, 6);
        assert_eq!(store.containers().unwrap().len(), EXPIRY_PAGE + 2);
    }

    #[test]
    fn replacement_receipt_pruning_pages_past_open_sessions() {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("replacement receipts".into()))),
        ));
        // The rollback-compatible Worker has no receipt deadline column.
        let legacy = SqlStore::existing(&rows);
        legacy.exec(
            "CREATE TABLE v3_session_headers (session_ref BLOB PRIMARY KEY,payload BLOB NOT NULL) WITHOUT ROWID",
            &[],
        ).unwrap();
        let header_key = [0xff; 16];
        legacy
            .exec(
                "INSERT INTO v3_session_headers(session_ref,payload) VALUES(?,x'7b7d')",
                &[blob(header_key)],
            )
            .unwrap();
        let store = SqlStore::new(&rows).unwrap();
        let key = [29; 16];
        let session = [0; 16];
        let old = Container {
            session_ref: session,
            holder_device: [42; 16],
            holder_term: 1,
            released: false,
            bind_gen: 1,
            head: decide::empty_head(),
            set: vec![],
            set_version: 0,
            closure_digest: engram_core::cloud::v3::idset::content_digest(&[]),
            handoff_to: None,
        };
        store.apply(&[Effect::Container(old.clone())]).unwrap();
        store
            .begin_replacement(
                Container {
                    bind_gen: 2,
                    set_version: 1,
                    ..old
                },
                key,
                0,
            )
            .unwrap();
        for n in 0..EXPIRY_PAGE + 2 {
            let session = (n as u128).to_be_bytes();
            let receipt = ReplacementReceipt {
                device: Hex([42; 16]),
                request: SessionRequest::ContainerReplace {
                    session_ref: Hex(session),
                    term: 1,
                    instance_id: Hex([7; 16]),
                    expected_head: decide::empty_head(),
                    expected_bind_gen: 1,
                    attempt_id: Hex(key),
                    previous_attempt: None,
                },
                reply: SessionReply::ContainerReplacing {
                    head: decide::empty_head(),
                    bind_gen: 2,
                },
            };
            store
                .save_replacement_receipt(ReplacementOp::Start, session, key, &receipt, 0)
                .unwrap();
        }
        let at = RECEIPT_KEEP_MS + 1;
        assert!(!store.replacement_receipts_due(at - 1).unwrap());
        assert!(store.prune_replacement_receipts(at).unwrap());
        let left = |session| {
            store
                .replacement_receipt(ReplacementOp::Start, session, key)
                .unwrap()
                .is_some()
        };
        assert!(left(session));
        assert!(!left(1u128.to_be_bytes()));
        assert!(left((EXPIRY_PAGE as u128).to_be_bytes()));
        assert!(!store.prune_replacement_receipts(at).unwrap());
        assert!(!left((EXPIRY_PAGE as u128).to_be_bytes()));
        assert!(!store.replacement_receipts_due(at).unwrap());
        assert!(left(session));
        store.expire_replacements(at).unwrap();
        assert!(!store.prune_replacement_receipts(at + DAY_MS).unwrap());
        assert!(!left(session));
        assert_eq!(
            store
                .query::<PayloadRow>(
                    "SELECT payload FROM v3_session_headers WHERE session_ref=?",
                    &[blob(header_key)]
                )
                .unwrap()[0]
                .payload,
            b"{}"
        );
    }
}
