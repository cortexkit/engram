use super::*;

pub(super) const APPROVAL_RETENTION_MIGRATION: Migration = Migration {
    version: 68,
    statements: r#"
    ALTER TABLE enrollment_intents ADD COLUMN committed_at INTEGER;
    ALTER TABLE enrollment_intents ADD COLUMN approve_key_epoch INTEGER CHECK(approve_key_epoch >= 0);
    ALTER TABLE enrollment_intents ADD COLUMN approve_blob BLOB
        CHECK((approve_blob IS NULL) = (approve_key_epoch IS NULL)
              AND (approve_blob IS NULL OR committed_at IS NOT NULL));
    "#,
};

pub(super) const INTENT_RECONCILIATION_MIGRATION: Migration = Migration {
    version: 72,
    statements: r#"
    CREATE INDEX enrollment_intents_unobserved_expiry ON enrollment_intents(expires_at)
        WHERE committed_at IS NULL;
    CREATE INDEX enrollment_intents_unobserved_slot ON enrollment_intents(account_id, expected_seq)
        WHERE committed_at IS NULL;
    CREATE INDEX enrollment_intents_retention ON enrollment_intents(committed_at)
        WHERE committed_at IS NOT NULL;
    "#,
};

// Bound outstanding enrollment challenges while allowing concurrent ceremonies.
const MAX_ACTIVE_ENROLLMENT_CHALLENGES: i64 = 4;
const APPROVAL_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1_000;
pub const ENROLLMENT_INTENT_RECONCILIATION_LIMIT: usize = 64;

fn retire_ended_approvals(
    conn: &rusqlite::Connection,
    now_ms: i64,
    id: Option<[u8; 32]>,
) -> rusqlite::Result<usize> {
    let mut expired = conn.prepare(if id.is_some() {
        "DELETE FROM enrollment_intents WHERE challenge_id=?2 AND committed_at<=?1
         RETURNING challenge_id"
    } else {
        "DELETE FROM enrollment_intents WHERE challenge_id IN (
             SELECT challenge_id FROM enrollment_intents WHERE committed_at<=?1
             ORDER BY committed_at LIMIT ?2
         ) RETURNING challenge_id"
    })?;
    let cutoff = now_ms.saturating_sub(APPROVAL_RETENTION_MS);
    let mut ids = match id {
        Some(id) => expired.query(params![cutoff, id])?,
        None => expired.query(params![
            cutoff,
            sql_u64(ENROLLMENT_INTENT_RECONCILIATION_LIMIT)?
        ])?,
    };
    let mut retired = 0;
    while let Some(row) = ids.next()? {
        conn.execute(
            "DELETE FROM enrollment_challenges WHERE challenge_id=?1",
            [row.get::<_, Vec<u8>>(0)?],
        )?;
        retired += 1;
    }
    Ok(retired)
}

/// What stays when a new enrollment takes the place of the old one.
struct Replacing {
    shared: bool,
}

/// Public transcript of the current request. Its secrets live in the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEnrollmentRow {
    pub account_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub request_blob: Vec<u8>,
}

/// Durable public challenge data before the approver confirms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentChallengeRow {
    pub challenge_id: [u8; 32],
    pub account_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub request_blob: Vec<u8>,
    pub challenge_blob: Vec<u8>,
    pub transcript_hash: [u8; 32],
    pub responder_signing_public: [u8; 32],
    pub created_at: i64,
    pub expires_at: i64,
}

/// Confirmed enrollment intent. Roster membership alone is not a resume signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentIntentRow {
    pub challenge_id: [u8; 32],
    pub account_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub request_blob: Vec<u8>,
    pub challenge_blob: Vec<u8>,
    pub transcript_hash: [u8; 32],
    pub responder_signing_public: [u8; 32],
    pub initiator_signing_public: [u8; 32],
    pub initiator_ephemeral_public: [u8; 32],
    pub expected_head: [u8; 32],
    pub expected_seq: u64,
    pub new_pseudonym: [u8; 16],
    pub record_wire: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
}

pub struct EnrollmentIntentWitness {
    pub challenge_id: [u8; 32],
    pub sequence: u64,
    pub record_wire: Vec<u8>,
}

fn empty_root_set_bytes() -> Vec<u8> {
    engram_core::roots::RootSet::default()
        .canonical_bytes()
        .expect("the empty root set is always canonical")
}

impl EngramStore {
    /// Remove every row whose meaning is bound to the enrolled account.
    ///
    /// A fresh genesis must not inherit sequence numbers, ciphertext caches,
    /// ceremony witnesses, session state, or GC progress from the purged account.
    /// The fenced transaction keeps the old account state intact unless every
    /// table is cleared and the generation allocator is reset together.
    /// Forget every row that belongs to the account this device was enrolled
    /// to, keeping only what belongs to the DEVICE or to the store itself.
    ///
    /// Restores that are finished stay: they name files on this computer.
    ///
    /// The table list is derived from `sqlite_master` rather than written out
    /// here. A hand-written list is checked against nothing: migration 36
    /// dropped six tables and left their names in this function, so unenroll
    /// failed outright with `no such table: gc_plan_wal` -- and the opposite
    /// error is worse, because a table added later would simply never be
    /// cleared and account state would survive an unenrolment silently.
    /// Deriving the list inverts that failure direction: a new table is
    /// forgotten by default, which is what unenroll means. Store-owned tables
    /// and the named local-session exceptions survive; the prefix is not
    /// widened to cover module data.
    pub fn clear_for_unenroll(&self) -> Result<(), EngramStoreError> {
        self.clear_enrollment(None, None)
    }

    /// The same clearing for a computer whose account is gone, while it is being
    /// set up again. Its requests to set up backup stay: they belong to
    /// `setup_scope` and not to the account, and one of them is running.
    pub fn clear_for_new_setup(
        &self,
        setup_scope: Option<[u8; 16]>,
    ) -> Result<(), EngramStoreError> {
        self.clear_enrollment(setup_scope, None)
    }

    /// The same clearing for a computer that takes a new place in the account
    /// it belonged to, before its new enrollment is installed. Two things stay
    /// because they are about the replacement itself: the requests to set up
    /// backup, which belong to `setup_scope` and not to the account, and the
    /// signed records of a recovery that still has a step to go. The pause stays
    /// because the person asked for it, and nobody has ended it.
    ///
    /// The conversations go on under the new enrollment. This computer asks for
    /// them by itself, except for those that another computer has taken over.
    /// If the old identity is `shared`, another computer has the same ones
    /// open. Then it asks only for those with something that isn't uploaded
    /// yet, and for any other when somebody writes to it here.
    pub fn clear_for_replacement(
        &self,
        setup_scope: Option<[u8; 16]>,
        shared: bool,
    ) -> Result<(), EngramStoreError> {
        self.clear_enrollment(setup_scope, Some(Replacing { shared }))
    }

    fn clear_enrollment(
        &self,
        setup_scope: Option<[u8; 16]>,
        replacing: Option<Replacing>,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(None, |conn| {
            let generation: i64 = conn.query_row(
                "SELECT enrollment_generation FROM generation_seq_watermark WHERE id=1",
                [],
                |row| row.get(0),
            )?;
            let next_generation = generation.checked_add(1)
                .ok_or_else(|| store_conflict("enrollment_generation_exhausted"))?;
            let mut tables = Vec::new();
            {
                let mut statement = conn.prepare(
                    "SELECT name FROM sqlite_master WHERE type='table' \
                     AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )?;
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
                    tables.push(row.get::<_, String>(0)?);
                }
            }
            if let Some(replacing) = &replacing {
                conn.execute(
                    "DELETE FROM lease_state WHERE loss_cause IS 'foreign_holder' OR (?1 AND
                         COALESCE((SELECT MAX(w.seq) FROM session_wal_records w
                             WHERE w.session_ref=lease_state.session_ref),0)
                         <= COALESCE((SELECT u.uploaded_through FROM writer_upload_watermarks u
                             WHERE u.session_ref=lease_state.session_ref),0))",
                    [replacing.shared],
                )?;
            }
            hub_cuts::preserve_local_session_state(conn)?;
            hub_cuts::clear_cloud_cut_coordination(conn)?;
            for table in tables {
                if table.starts_with(STORE_OWNED_TABLE_PREFIX)
                    || hub_cuts::is_kept_local_session_table(&table)
                    || hub_cuts::is_route_cleared_cut_table(&table)
                    || project_files::LOCAL_TABLES.contains(&table.as_str())
                {
                    continue;
                }
                match (table.as_str(), &replacing) {
                    // Without a scope to keep, this is every row.
                    ("request_keys", _) => conn.execute(
                        "DELETE FROM request_keys WHERE account_id IS NOT ?1",
                        params![setup_scope],
                    )?,
                    ("pending_recovery_confirm", Some(_)) => conn.execute(
                        "DELETE FROM pending_recovery_confirm
                         WHERE reset_record IS NULL AND rekey_record IS NULL",
                        [],
                    )?,
                    ("backup_pause", Some(_)) => 0,
                    // A finished restore keeps the files it replaced for a week.
                    // Without its rows, nothing would ever delete that copy.
                    ("restore_journal", _) => conn.execute(
                        "DELETE FROM restore_journal WHERE restore_id IN (
                             SELECT restore_id FROM restore_journal
                             WHERE state NOT IN ('committed','rolled_back'))",
                        [],
                    )?,
                    // In the order of names, this comes after `restore_journal`.
                    ("restore_run_details", _) => conn.execute(
                        "DELETE FROM restore_run_details
                         WHERE restore_id NOT IN (SELECT restore_id FROM restore_journal)",
                        [],
                    )?,
                    (restored_authors::AUTHORS | restored_authors::LOST, Some(_)) => 0,
                    _ => conn.execute(&format!("DELETE FROM \"{table}\""), [])?,
                };
            }
            // The generation allocator is a floor rather than a row set: a
            // fresh enrolment starts a new account at sequence 1, and leaving
            // the previous account's high-water mark behind would make the
            // first generation's signed identity depend on a history the new
            // account does not have.
            conn.execute(
                &format!(
                    "INSERT INTO {UNENROLL_FLOORED_TABLE}(id,reserved_through,enrollment_generation) VALUES(1,0,?1)
                     ON CONFLICT(id) DO UPDATE SET reserved_through=0,enrollment_generation=excluded.enrollment_generation"
                ),
                params![next_generation],
            )?;
            conn.execute("DELETE FROM sqlite_sequence WHERE name='generations'", [])?;
            Ok(())
        })?;
        Ok(())
    }

    /// Remove the matching superseded reset only if no rekey is pending.
    pub fn retire_pending_recovery_reset(
        &self,
        account_id: [u8; 16],
        reset: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "DELETE FROM pending_recovery_confirm
                 WHERE id=1 AND account_id=?1 AND reset_record=?2 AND rekey_record IS NULL",
                params![account_id, reset],
            )?;
            if changed != 1 {
                return Err(store_conflict("recovery witness changed before retirement"));
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Replace only the exact witness that recovery has ruled out on the verified chain.
    pub fn replace_pending_recovery_rekey_record(
        &self,
        reset: &[u8],
        old_record: &[u8],
        new_record: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE pending_recovery_confirm SET rekey_record=?1
                 WHERE id=1 AND reset_record=?2 AND rekey_record=?3",
                params![new_record, reset, old_record],
            )?;
            if changed != 1 {
                return Err(store_conflict(
                    "recovery witnesses changed before rekey replacement",
                ));
            }
            Ok(())
        })?;
        Ok(())
    }

    /// A read must not install an empty fallback while enrollment is pending,
    /// or overwrite roots installed after the read.
    pub fn cache_empty_root_set(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO root_store(id, roots_blob, updated_at)
                 SELECT 1, ?1, unixepoch()
                 WHERE NOT EXISTS (SELECT 1 FROM pending_enrollment WHERE id=1)
                 ON CONFLICT(id) DO NOTHING",
                params![empty_root_set_bytes()],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Replace a missing set or a legacy empty fallback, but preserve a
    /// non-empty set installed or advanced since the keystore was promoted.
    pub fn resume_enrollment_roots(&self, roots: &[u8]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO root_store(id, roots_blob, updated_at) VALUES(1, ?1, unixepoch())
                 ON CONFLICT(id) DO UPDATE
                   SET roots_blob=excluded.roots_blob, updated_at=excluded.updated_at
                   WHERE root_store.roots_blob=?2 AND root_store.roots_blob<>excluded.roots_blob",
                params![roots, empty_root_set_bytes()],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    // ---- lifecycle ceremony state ---------------------------------------

    pub fn put_pending_enrollment(
        &self,
        row: &PendingEnrollmentRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let existing: Option<Vec<u8>> = conn
                .query_row("SELECT request_digest FROM pending_enrollment WHERE id = 1", [], |r| r.get(0))
                .optional()?;
            if existing.is_some() {
                return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                    std::io::Error::other("an enrollment request is already active"),
                )));
            }
            conn.execute(
                "INSERT INTO pending_enrollment(id,account_id,request_digest,request_blob,created_at)
                 VALUES(1,?1,?2,?3,unixepoch())",
                params![row.account_id, row.request_digest, row.request_blob],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn pending_enrollment(&self) -> Result<Option<PendingEnrollmentRow>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let row = conn.query_row(
                "SELECT account_id,request_digest,request_blob FROM pending_enrollment WHERE id = 1",
                [],
                |r| Ok((
                    r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?,
                )),
            ).optional()?;
            row.map(|(account, digest, blob)| {
                Ok(PendingEnrollmentRow {
                    account_id: fixed_bytes(account, "invalid pending account")?,
                    request_digest: fixed_bytes(digest, "invalid pending digest")?,
                    request_blob: blob,
                })
            }).transpose()
        }).map_err(Into::into)
    }

    pub fn clear_pending_enrollment(
        &self,
        request_digest: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM pending_enrollment WHERE request_digest = ?1",
                params![request_digest],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Clear expired challenges and up to one batch of ended approvals. Return
    /// the number of intent slots used so chain reconciliation shares the limit.
    pub fn clear_expired_enrollment_ceremonies(
        &self,
        now_ms: i64,
    ) -> Result<usize, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM enrollment_challenges
                 WHERE expires_at <= ?1 AND NOT EXISTS (
                    SELECT 1 FROM enrollment_intents WHERE challenge_id=enrollment_challenges.challenge_id
                 )",
                [now_ms / 1_000],
            )?;
            retire_ended_approvals(conn, now_ms, None)
        })
    }

    pub fn has_expired_unobserved_enrollment_intents(
        &self,
        now_ms: i64,
    ) -> Result<bool, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM enrollment_intents
                     WHERE committed_at IS NULL AND expires_at<=?1)",
                [now_ms / 1_000],
                |row| row.get(0),
            )
        })?)
    }

    /// Select only intents whose next-record slot is occupied on the verified
    /// chain, so an arbitrarily long ambiguous backlog cannot block progress.
    pub fn expired_enrollment_intent_witnesses(
        &self,
        account_id: [u8; 16],
        now_ms: i64,
        head_seq: u64,
        limit: usize,
    ) -> Result<Vec<EnrollmentIntentWitness>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT challenge_id, expected_seq, record_wire FROM enrollment_intents
                 WHERE account_id=?1 AND committed_at IS NULL AND expected_seq<?2 AND expires_at<=?3
                 ORDER BY expected_seq LIMIT ?4",
            )?;
            let mut rows = stmt.query(params![
                account_id,
                sql_u64(head_seq)?,
                now_ms / 1_000,
                sql_u64(limit.min(ENROLLMENT_INTENT_RECONCILIATION_LIMIT))?
            ])?;
            let mut witnesses = Vec::new();
            while let Some(row) = rows.next()? {
                let expected_seq = get_unsigned::<u64>(row, 1)?;
                witnesses.push(EnrollmentIntentWitness {
                    challenge_id: fixed_bytes(row.get(0)?, "intent challenge id")?,
                    sequence: expected_seq + 1,
                    record_wire: row.get(2)?,
                });
            }
            Ok(witnesses)
        })?)
    }

    pub fn retire_ended_enrollment_intent(
        &self,
        id: [u8; 32],
        now_ms: i64,
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| Ok(retire_ended_approvals(conn, now_ms, Some(id))? != 0))
    }

    pub fn retire_enrollment_intent(&self, id: [u8; 32]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM enrollment_challenges WHERE challenge_id=?1",
                [id],
            )?;
            conn.execute("DELETE FROM enrollment_intents WHERE challenge_id=?1", [id])?;
            Ok(())
        })
    }

    /// Store the first verified observation in Unix milliseconds. Never
    /// recreate a row, even when its exact record is still on the chain.
    pub fn observe_enrollment_add(
        &self,
        id: [u8; 32],
        now_ms: i64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE enrollment_intents SET committed_at=?2
                 WHERE challenge_id=?1 AND committed_at IS NULL",
                params![id, now_ms],
            )?;
            Ok(())
        })
    }

    pub fn enrollment_add_observed(&self, id: [u8; 32]) -> Result<bool, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM enrollment_intents WHERE challenge_id=?1 AND committed_at IS NOT NULL)",
                [id],
                |row| row.get(0),
            )
        })?)
    }

    pub fn enrollment_approval(
        &self,
        id: [u8; 32],
        key_epoch: u32,
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT approve_blob FROM enrollment_intents WHERE challenge_id=?1 AND approve_key_epoch=?2",
                params![id, key_epoch],
                |row| row.get(0),
            ).optional()
        })?)
    }

    pub fn put_enrollment_approval(
        &self,
        id: [u8; 32],
        key_epoch: u32,
        ciphertext: &[u8],
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            Ok(conn.execute(
                "UPDATE enrollment_intents SET approve_key_epoch=?2,approve_blob=?3
                 WHERE challenge_id=?1 AND committed_at IS NOT NULL",
                params![id, key_epoch, ciphertext],
            )? == 1)
        })
    }

    pub fn has_approval_ceremony(&self, id: [u8; 32]) -> Result<bool, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM enrollment_challenges WHERE challenge_id=?1)
                     OR EXISTS(SELECT 1 FROM enrollment_intents WHERE challenge_id=?1)",
                params![id],
                |row| row.get(0),
            )
        })?)
    }

    pub fn put_enrollment_challenge(
        &self,
        row: &EnrollmentChallengeRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let active: i64 = conn.query_row(
                "SELECT COUNT(*) FROM enrollment_challenges WHERE expires_at > unixepoch()",
                [],
                |r| r.get(0),
            )?;
            if active >= MAX_ACTIVE_ENROLLMENT_CHALLENGES {
                return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                    std::io::Error::other("too many enrollment ceremonies are active"),
                )));
            }
            conn.execute(
                "INSERT INTO enrollment_challenges(
                    challenge_id,account_id,request_digest,request_blob,challenge_blob,
                    transcript_hash,responder_signing_public,
                    created_at,expires_at
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    row.challenge_id,
                    row.account_id,
                    row.request_digest,
                    row.request_blob,
                    row.challenge_blob,
                    row.transcript_hash,
                    row.responder_signing_public,
                    row.created_at,
                    row.expires_at,
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn enrollment_challenge_for_request(
        &self,
        request_digest: [u8; 32],
    ) -> Result<Option<EnrollmentChallengeRow>, EngramStoreError> {
        let now = unix_now();
        let challenge_id = self
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT challenge_id FROM enrollment_challenges
                     WHERE request_digest=?1 AND expires_at > ?2
                     ORDER BY created_at DESC LIMIT 1",
                    params![request_digest, now],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
            })?
            .map(|value| fixed_bytes(value, "challenge id"))
            .transpose()?;
        challenge_id
            .map(|id| self.enrollment_challenge(id))
            .transpose()
            .map(|value| value.flatten())
    }

    pub fn enrollment_challenge(
        &self,
        challenge_id: [u8; 32],
    ) -> Result<Option<EnrollmentChallengeRow>, EngramStoreError> {
        let now = unix_now();
        self.inner
            .with_conn(|conn| {
                let row = conn
                    .query_row(
                        "SELECT challenge_id,account_id,request_digest,request_blob,challenge_blob,
                                transcript_hash,responder_signing_public,
                                created_at,expires_at
                         FROM enrollment_challenges
                         WHERE challenge_id=?1 AND expires_at > ?2",
                        params![challenge_id, now],
                        |r| {
                            Ok((
                                r.get::<_, Vec<u8>>(0)?,
                                r.get::<_, Vec<u8>>(1)?,
                                r.get::<_, Vec<u8>>(2)?,
                                r.get::<_, Vec<u8>>(3)?,
                                r.get::<_, Vec<u8>>(4)?,
                                r.get::<_, Vec<u8>>(5)?,
                                r.get::<_, Vec<u8>>(6)?,
                                r.get::<_, i64>(7)?,
                                r.get::<_, i64>(8)?,
                            ))
                        },
                    )
                    .optional()?;
                row.map(
                    |(
                        challenge_id,
                        account_id,
                        request_digest,
                        request_blob,
                        challenge_blob,
                        transcript_hash,
                        responder_signing_public,
                        created_at,
                        expires_at,
                    )| {
                        Ok(EnrollmentChallengeRow {
                            challenge_id: fixed_bytes(challenge_id, "challenge id")?,
                            account_id: fixed_bytes(account_id, "challenge account")?,
                            request_digest: fixed_bytes(
                                request_digest,
                                "challenge request digest",
                            )?,
                            request_blob,
                            challenge_blob,
                            transcript_hash: fixed_bytes(transcript_hash, "challenge transcript")?,
                            responder_signing_public: fixed_bytes(
                                responder_signing_public,
                                "challenge responder key",
                            )?,
                            created_at,
                            expires_at,
                        })
                    },
                )
                .transpose()
            })
            .map_err(Into::into)
    }

    /// Persist one ceremony and consume its matching challenge atomically.
    /// Retries must preserve every intent field, not merely its signed record.
    pub fn put_enrollment_intent(&self, row: &EnrollmentIntentRow) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let values = params![row.challenge_id, row.account_id, row.request_digest, row.request_blob,
                row.challenge_blob, row.transcript_hash,
                row.responder_signing_public, row.initiator_signing_public, row.initiator_ephemeral_public,
                row.expected_head, sql_u64(row.expected_seq)?, row.new_pseudonym, row.record_wire,
                row.created_at, row.expires_at];
            let exists = conn.query_row("SELECT EXISTS(SELECT 1 FROM enrollment_intents WHERE challenge_id=?1)", params![row.challenge_id], |r| r.get::<_, bool>(0))?;
            if exists {
                let identical = conn.query_row("SELECT EXISTS(SELECT 1 FROM enrollment_intents WHERE
                    challenge_id=?1 AND account_id=?2 AND request_digest=?3 AND request_blob=?4
                    AND challenge_blob=?5 AND transcript_hash=?6
                    AND responder_signing_public=?7 AND initiator_signing_public=?8 AND initiator_ephemeral_public=?9
                    AND expected_head=?10 AND expected_seq=?11 AND new_pseudonym=?12 AND record_wire=?13
                    AND created_at=?14 AND expires_at=?15)", values, |r| r.get::<_, bool>(0))?;
                return if identical { Ok(()) } else { Err(store_conflict("enrollment intent ceremony changed")) };
            }
            let consumed = conn.execute("DELETE FROM enrollment_challenges WHERE challenge_id=?1
                AND account_id=?2 AND request_digest=?3 AND request_blob=?4 AND challenge_blob=?5
                AND transcript_hash=?6 AND responder_signing_public=?7",
                params![row.challenge_id, row.account_id, row.request_digest, row.request_blob, row.challenge_blob,
                    row.transcript_hash, row.responder_signing_public])?;
            if consumed != 1 { return Err(store_conflict("enrollment challenge absent or ceremony changed")); }
            conn.execute("INSERT INTO enrollment_intents(challenge_id,account_id,request_digest,request_blob,
                challenge_blob,transcript_hash,responder_signing_public,
                initiator_signing_public,initiator_ephemeral_public,expected_head,expected_seq,new_pseudonym,
                record_wire,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)", values)?;
            Ok(())
        })?;
        Ok(())
    }

    /// The approval of this request that is signed already, if there is one.
    pub fn enrollment_intent_for_request(
        &self,
        request_digest: [u8; 32],
    ) -> Result<Option<EnrollmentIntentRow>, EngramStoreError> {
        let id = self
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT challenge_id FROM enrollment_intents
                     WHERE request_digest=?1 ORDER BY created_at DESC LIMIT 1",
                    params![request_digest],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
            })?
            .map(|id| fixed_bytes(id, "intent challenge id"))
            .transpose()?;
        id.map_or(Ok(None), |id| self.enrollment_intent(id))
    }

    pub fn enrollment_intent(
        &self,
        challenge_id: [u8; 32],
    ) -> Result<Option<EnrollmentIntentRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let row = conn
                    .query_row(
                        "SELECT challenge_id,account_id,request_digest,request_blob,challenge_blob,
                                transcript_hash,responder_signing_public,
                                initiator_signing_public,initiator_ephemeral_public,expected_head,
                                expected_seq,new_pseudonym,record_wire,created_at,expires_at
                         FROM enrollment_intents
                         WHERE challenge_id=?1",
                        params![challenge_id],
                        |r| {
                            Ok((
                                r.get::<_, Vec<u8>>(0)?,
                                r.get::<_, Vec<u8>>(1)?,
                                r.get::<_, Vec<u8>>(2)?,
                                r.get::<_, Vec<u8>>(3)?,
                                r.get::<_, Vec<u8>>(4)?,
                                r.get::<_, Vec<u8>>(5)?,
                                r.get::<_, Vec<u8>>(6)?,
                                r.get::<_, Vec<u8>>(7)?,
                                r.get::<_, Vec<u8>>(8)?,
                                r.get::<_, Vec<u8>>(9)?,
                                r.get::<_, i64>(10)?,
                                r.get::<_, Vec<u8>>(11)?,
                                r.get::<_, Vec<u8>>(12)?,
                                r.get::<_, i64>(13)?,
                                r.get::<_, i64>(14)?,
                            ))
                        },
                    )
                    .optional()?;
                row.map(
                    |(
                        challenge_id,
                        account_id,
                        request_digest,
                        request_blob,
                        challenge_blob,
                        transcript_hash,
                        responder_signing_public,
                        initiator_signing_public,
                        initiator_ephemeral_public,
                        expected_head,
                        expected_seq,
                        new_pseudonym,
                        record_wire,
                        created_at,
                        expires_at,
                    )| {
                        Ok(EnrollmentIntentRow {
                            challenge_id: fixed_bytes(challenge_id, "intent challenge id")?,
                            account_id: fixed_bytes(account_id, "intent account")?,
                            request_digest: fixed_bytes(request_digest, "intent request digest")?,
                            request_blob,
                            challenge_blob,
                            transcript_hash: fixed_bytes(transcript_hash, "intent transcript")?,
                            responder_signing_public: fixed_bytes(
                                responder_signing_public,
                                "intent responder key",
                            )?,
                            initiator_signing_public: fixed_bytes(
                                initiator_signing_public,
                                "intent initiator key",
                            )?,
                            initiator_ephemeral_public: fixed_bytes(
                                initiator_ephemeral_public,
                                "intent initiator ephemeral",
                            )?,
                            expected_head: fixed_bytes(expected_head, "intent expected head")?,
                            expected_seq: expected_seq as u64,
                            new_pseudonym: fixed_bytes(new_pseudonym, "intent pseudonym")?,
                            record_wire,
                            created_at,
                            expires_at,
                        })
                    },
                )
                .transpose()
            })
            .map_err(Into::into)
    }

    pub fn mark_cloud_purged(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO cloud_state(id,purged) VALUES(1,1) ON CONFLICT(id) DO UPDATE SET purged=1", [])?;
            conn.execute("DELETE FROM publication_upload_receipts", [])?;
            conn.execute("DELETE FROM publication_sources", [])?;
            conn.execute("DELETE FROM backup_wipe_journal", [])?;
            conn.execute("DELETE FROM session_upload_receipts_v3", [])?;
            conn.execute("DELETE FROM session_activity_v3", [])?;
            conn.execute("DELETE FROM session_cas_intents_v3", [])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn cloud_purged(&self) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                Ok(conn
                    .query_row("SELECT purged FROM cloud_state WHERE id = 1", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()?
                    .unwrap_or(0)
                    != 0)
            })
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod replacement_tests {
    use super::*;

    const ACCOUNT: [u8; 16] = [1; 16];
    const SETUP: [u8; 16] = [2; 16];

    fn requests(store: &EngramStore) -> [bool; 2] {
        [ACCOUNT, SETUP].map(|scope| {
            store
                .backup_request_pending(scope, "engram.backup_join", "key", 10)
                .unwrap()
                .is_some()
        })
    }

    fn filled(reset: Option<Vec<u8>>) -> (std::path::PathBuf, EngramStore) {
        let directory = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&directory)).unwrap();
        for scope in [ACCOUNT, SETUP] {
            store
                .with_backup_app_write(scope, |write| {
                    let pending = BackupRequestPending {
                        params_hash: [3; 32],
                        journal: b"{}".to_vec(),
                    };
                    write.record_request_pending("engram.backup_join", "key", &pending, 10)
                })
                .unwrap();
        }
        store
            .put_pending_recovery_confirm(&PendingRecoveryConfirm {
                account_id: ACCOUNT,
                code_hash: [0; 32],
                key_epoch: 0,
                derivation_seed: None,
                reset_record: reset,
                rekey_record: None,
            })
            .unwrap();
        store.save_backup_join_consent_cursor(3).unwrap();
        assert_eq!(requests(&store), [true, true]);
        (directory, store)
    }

    /// A conversation with one record. Returns its name in the list of those
    /// that this computer asks for by itself.
    fn conversation(store: &EngramStore, id: u8, uploaded: bool, foreign: bool) -> [u8; 16] {
        let session = [id; 16];
        store.append_session_wal(session, b"record").unwrap();
        store
            .put_lease_state(&crate::LeaseRow {
                session_ref: session,
                state: crate::LeaseState::LocalOnly,
                classification_term: Some(1),
                classification_token_hash: None,
                classification_cloud_durable: None,
                last_token_hash: None,
                acquire_id: None,
                pub_ok: crate::LeasePubOk::Ok,
                renewal_deadline_unix_ms: None,
                ack_through_seq: 0,
            })
            .unwrap();
        if uploaded {
            store.put_writer_uploaded_through(session, 1).unwrap();
        }
        if foreign {
            let cause = crate::LeaseLossCause::ForeignHolder;
            store.put_lease_loss_cause(session, Some(cause)).unwrap();
        }
        session
    }

    #[test]
    fn a_replacement_leaves_conversations_to_the_computer_that_has_them() {
        for (shared, expected) in [(false, vec![1, 2]), (true, vec![2])] {
            let (directory, store) = filled(None);
            conversation(&store, 1, true, false);
            conversation(&store, 2, false, false);
            let taken = conversation(&store, 3, false, true);
            store.clear_for_replacement(None, shared).unwrap();
            // A crash repeats the step.
            store.clear_for_replacement(None, shared).unwrap();
            let expected: Vec<_> = expected.into_iter().map(|id| [id; 16]).collect();
            assert_eq!(store.locally_held_containers().unwrap(), expected);
            assert!(store.lease_states().unwrap().is_empty());
            assert_eq!(store.session_wal_watermark(taken).unwrap(), 1, "it stays");
            drop(store);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn a_new_setup_keeps_its_own_requests_and_nothing_else_of_the_old_one() {
        let (directory, store) = filled(Some(vec![7]));
        let own = conversation(&store, 1, false, false);
        for _ in 0..2 {
            // A crash repeats the step.
            store.clear_for_new_setup(Some(SETUP)).unwrap();
            assert_eq!(requests(&store), [false, true], "the attempt goes on");
            assert!(store.pending_recovery_confirm().unwrap().is_none());
            assert_eq!(store.backup_join_consent_cursor().unwrap(), 0);
            assert_eq!(store.session_wal_watermark(own).unwrap(), 1, "it stays");
        }
        store.clear_for_unenroll().unwrap();
        assert_eq!(requests(&store), [false, false]);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_replacement_keeps_only_what_is_about_the_replacement_itself() {
        let (directory, store) = filled(Some(vec![7]));
        store.clear_for_replacement(Some(SETUP), false).unwrap();
        assert_eq!(requests(&store), [false, true], "the attempt goes on");
        assert!(store.pending_recovery_confirm().unwrap().is_some());
        assert_eq!(store.backup_join_consent_cursor().unwrap(), 0);
        // A crash repeats the step.
        store.clear_for_replacement(Some(SETUP), false).unwrap();
        assert_eq!(requests(&store), [false, true]);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();

        let (directory, store) = filled(None);
        store.clear_for_replacement(None, false).unwrap();
        assert_eq!(requests(&store), [false, false]);
        assert!(store.pending_recovery_confirm().unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();

        let (directory, store) = filled(Some(vec![7]));
        store.clear_for_unenroll().unwrap();
        assert_eq!(requests(&store), [false, false]);
        assert!(store.pending_recovery_confirm().unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
