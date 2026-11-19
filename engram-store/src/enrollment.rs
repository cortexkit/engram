use super::*;

impl EngramStore {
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
                "INSERT INTO pending_enrollment(id,account_id,request_digest,request_blob,ephemeral_secret,device_seed,created_at)
                 VALUES(1,?1,?2,?3,?4,?5,unixepoch())",
                params![row.account_id, row.request_digest, row.request_blob, row.ephemeral_secret, row.device_seed],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn pending_enrollment(&self) -> Result<Option<PendingEnrollmentRow>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let row = conn.query_row(
                "SELECT account_id,request_digest,request_blob,ephemeral_secret,device_seed FROM pending_enrollment WHERE id = 1",
                [],
                |r| Ok((
                    r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?, r.get::<_, Vec<u8>>(4)?,
                )),
            ).optional()?;
            row.map(|(account, digest, blob, ephemeral, device)| {
                fn fixed<const N: usize>(value: Vec<u8>, label: &str) -> Result<[u8; N], rusqlite::Error> {
                    value.try_into().map_err(|_| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(label))))
                }
                Ok(PendingEnrollmentRow {
                    account_id: fixed(account, "invalid pending account")?,
                    request_digest: fixed(digest, "invalid pending digest")?,
                    request_blob: blob,
                    ephemeral_secret: fixed(ephemeral, "invalid pending ephemeral secret")?,
                    device_seed: fixed(device, "invalid pending device seed")?,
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

    pub fn put_enrollment_challenge(
        &self,
        row: &EnrollmentChallengeRow,
    ) -> Result<(), EngramStoreError> {
        let now = unix_now();
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM enrollment_challenges WHERE expires_at <= ?1",
                params![now],
            )?;
            conn.execute(
                "DELETE FROM enrollment_intents WHERE expires_at <= ?1",
                params![now],
            )?;
            let active: i64 =
                conn.query_row("SELECT COUNT(*) FROM enrollment_challenges", [], |r| {
                    r.get(0)
                })?;
            if active >= MAX_ACTIVE_ENROLLMENT_CHALLENGES {
                return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                    std::io::Error::other("too many enrollment ceremonies are active"),
                )));
            }
            conn.execute(
                "INSERT INTO enrollment_challenges(
                    challenge_id,account_id,request_digest,request_blob,challenge_blob,
                    responder_ephemeral_secret,transcript_hash,responder_signing_public,
                    created_at,expires_at
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    row.challenge_id,
                    row.account_id,
                    row.request_digest,
                    row.request_blob,
                    row.challenge_blob,
                    row.responder_ephemeral_secret,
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
                                responder_ephemeral_secret,transcript_hash,responder_signing_public,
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
                                r.get::<_, Vec<u8>>(7)?,
                                r.get::<_, i64>(8)?,
                                r.get::<_, i64>(9)?,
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
                        responder_ephemeral_secret,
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
                            responder_ephemeral_secret: fixed_bytes(
                                responder_ephemeral_secret,
                                "challenge ephemeral secret",
                            )?,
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
                row.challenge_blob, row.responder_ephemeral_secret, row.transcript_hash,
                row.responder_signing_public, row.initiator_signing_public, row.initiator_ephemeral_public,
                row.expected_head, sql_u64(row.expected_seq)?, row.new_pseudonym, row.record_wire,
                row.created_at, row.expires_at];
            let exists = conn.query_row("SELECT EXISTS(SELECT 1 FROM enrollment_intents WHERE challenge_id=?1)", params![row.challenge_id], |r| r.get::<_, bool>(0))?;
            if exists {
                let identical = conn.query_row("SELECT EXISTS(SELECT 1 FROM enrollment_intents WHERE
                    challenge_id=?1 AND account_id=?2 AND request_digest=?3 AND request_blob=?4
                    AND challenge_blob=?5 AND responder_ephemeral_secret=?6 AND transcript_hash=?7
                    AND responder_signing_public=?8 AND initiator_signing_public=?9 AND initiator_ephemeral_public=?10
                    AND expected_head=?11 AND expected_seq=?12 AND new_pseudonym=?13 AND record_wire=?14
                    AND created_at=?15 AND expires_at=?16)", values, |r| r.get::<_, bool>(0))?;
                return if identical { Ok(()) } else { Err(store_conflict("enrollment intent ceremony changed")) };
            }
            let consumed = conn.execute("DELETE FROM enrollment_challenges WHERE challenge_id=?1
                AND account_id=?2 AND request_digest=?3 AND request_blob=?4 AND challenge_blob=?5
                AND responder_ephemeral_secret=?6 AND transcript_hash=?7 AND responder_signing_public=?8",
                params![row.challenge_id, row.account_id, row.request_digest, row.request_blob, row.challenge_blob,
                    row.responder_ephemeral_secret, row.transcript_hash, row.responder_signing_public])?;
            if consumed != 1 { return Err(store_conflict("enrollment challenge absent or ceremony changed")); }
            conn.execute("INSERT INTO enrollment_intents(challenge_id,account_id,request_digest,request_blob,
                challenge_blob,responder_ephemeral_secret,transcript_hash,responder_signing_public,
                initiator_signing_public,initiator_ephemeral_public,expected_head,expected_seq,new_pseudonym,
                record_wire,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)", values)?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn enrollment_intent(
        &self,
        challenge_id: [u8; 32],
    ) -> Result<Option<EnrollmentIntentRow>, EngramStoreError> {
        let now = unix_now();
        self.inner
            .with_conn(|conn| {
                let row = conn
                    .query_row(
                        "SELECT challenge_id,account_id,request_digest,request_blob,challenge_blob,
                                responder_ephemeral_secret,transcript_hash,responder_signing_public,
                                initiator_signing_public,initiator_ephemeral_public,expected_head,
                                expected_seq,new_pseudonym,record_wire,created_at,expires_at
                         FROM enrollment_intents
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
                                r.get::<_, Vec<u8>>(7)?,
                                r.get::<_, Vec<u8>>(8)?,
                                r.get::<_, Vec<u8>>(9)?,
                                r.get::<_, Vec<u8>>(10)?,
                                r.get::<_, i64>(11)?,
                                r.get::<_, Vec<u8>>(12)?,
                                r.get::<_, Vec<u8>>(13)?,
                                r.get::<_, i64>(14)?,
                                r.get::<_, i64>(15)?,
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
                        responder_ephemeral_secret,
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
                            responder_ephemeral_secret: fixed_bytes(
                                responder_ephemeral_secret,
                                "intent ephemeral secret",
                            )?,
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
