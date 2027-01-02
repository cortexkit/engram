//! Claim batch directory updates and receipt expiry tracking.
use super::*;

impl<B: SqlBackend> SqlStore<'_, B> {
    #[cfg(feature = "test-hooks")]
    pub(in crate::v3) fn check_active_directory(&self) -> Result<usize> {
        #[derive(Deserialize)]
        struct Key {
            domain: i64,
            #[serde(with = "serde_bytes")]
            owner: Vec<u8>,
            #[serde(with = "serde_bytes")]
            seq_key: Vec<u8>,
        }
        let rows: BTreeSet<_> = self
            .query::<Key>(
                "SELECT domain,owner,seq_key FROM v3_claim_batches
                 INDEXED BY v3_claim_batches_state_domain_expires_at WHERE state IN (0,2)",
                &[],
            )?
            .into_iter()
            .map(|row| (row.domain, row.owner, row.seq_key))
            .collect();
        let directory: BTreeSet<_> = self
            .open_batches()?
            .into_iter()
            .map(|key| {
                (
                    match key.domain {
                        Domain::Publish => 0,
                        Domain::Session => 1,
                        Domain::Journal => 2,
                    },
                    key.owner.to_vec(),
                    seq_key(key.seq_key),
                )
            })
            .collect();
        if rows != directory {
            return Err(Refusal::SetCorrupt);
        }
        Ok(rows.len())
    }

    pub(super) fn apply_batches(
        &self,
        put: &[Batch],
        remove: &[BatchKey],
        open: &BTreeSet<BatchKey>,
        expiry_in_registers: bool,
    ) -> Result<()> {
        let mut expected = self.open_batches()?;
        let mut issued_until = 0;
        for b in put {
            let was_active = expected.contains(&b.key);
            let active = matches!(b.state, BatchState::Open | BatchState::Resolving);
            if was_active {
                let old = self.batch_snapshot(b.key)?.ok_or(Refusal::SetCorrupt)?;
                // The state and settlement vector can change, but the receipt
                // still names the same claims until the whole batch is retired.
                if old.claims != b.claims {
                    return Err(Refusal::SetCorrupt);
                }
            }
            match (was_active, active) {
                (false, true) => {
                    expected.insert(b.key);
                    issued_until = issued_until.max(b.expires_at);
                }
                (true, false) => {
                    expected.remove(&b.key);
                }
                _ => {}
            }
            let mut params = batch_params(b.key);
            let bytes = b.claims.iter().try_fold(0u64, |n, c| {
                n.checked_add(c.wire_len).ok_or(Refusal::SetCorrupt)
            })?;
            let state = match b.state {
                BatchState::Open => 0,
                BatchState::Committed => 1,
                BatchState::Resolving => 2,
                BatchState::Resolved => 3,
            };
            params.extend([
                blob(b.batch_id),
                blob(b.device),
                number(b.named_seq)?,
                number(b.expires_at)?,
                SqlParam::Integer(state),
                blob(self.encode_record(owner(17, b.batch_id), b, false)?),
                blob(encode(&b.settlements)),
                number(bytes)?,
            ]);
            self.exec("INSERT INTO v3_claim_batches(domain,owner,seq_key,batch_id,device,named_seq,expires_at,state,claims,states,bytes) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(domain,owner,seq_key) DO UPDATE SET batch_id=excluded.batch_id,device=excluded.device,named_seq=excluded.named_seq,expires_at=excluded.expires_at,state=excluded.state,claims=excluded.claims,states=excluded.states,bytes=excluded.bytes", &params)?;
        }
        for keys in remove.chunks(SQL_BIND_PARAM_CAP / 3) {
            for key in keys {
                if expected.remove(key) && self.batch_snapshot(*key)?.is_none() {
                    return Err(Refusal::SetCorrupt);
                }
            }
            let params = keys
                .iter()
                .flat_map(|key| batch_params(*key))
                .collect::<Vec<_>>();
            self.exec(
                &format!(
                    "DELETE FROM v3_claim_batches WHERE {}",
                    vec!["(domain=? AND owner=? AND seq_key=?)"; keys.len()].join(" OR ")
                ),
                &params,
            )?;
        }
        if &expected != open {
            return Err(Refusal::SetCorrupt);
        }
        if issued_until != 0 && !expiry_in_registers {
            self.exec("UPDATE v2_registers SET claim_expiry_high_water=?1 WHERE id=1 AND claim_expiry_high_water<?1", &[number(issued_until)?])?;
        }
        let payload = self.encode_record(owner(20, [0; 16]), open, false)?;
        self.exec("INSERT INTO v3_open_batches(id,payload) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", &[blob(payload)])
    }

    pub(crate) fn latest_claim_expiry(&self) -> Result<Option<u64>> {
        #[derive(Deserialize)]
        struct Expiry {
            expires_at: Option<u64>,
        }
        // Activation adds and seeds the column in one transaction. Zero is
        // already authoritative on a new account with no issued receipts.
        let sql =
            "SELECT NULLIF(claim_expiry_high_water,0) AS expires_at FROM v2_registers WHERE id=1";
        let before = read_count(self.rows);
        let expiry = self.rows.counting().query_typed::<Expiry>(sql, &[]);
        note_reads(self.rows, sql, before);
        match expiry {
            Ok(rows) => Ok(rows.first().and_then(|row| row.expires_at)),
            Err(error) if error.contains("no such column: claim_expiry_high_water") => {
                let sql =
                    "SELECT NULLIF((SELECT MAX(expires_at) FROM v3_claim_batches),0) AS expires_at
                           FROM v2_registers WHERE id=1";
                let before = read_count(self.rows);
                let expiry = self.rows.counting().query_typed::<Expiry>(sql, &[]);
                note_reads(self.rows, sql, before);
                match expiry {
                    Ok(rows) => Ok(rows.first().and_then(|row| row.expires_at)),
                    // A legacy account erased before its first v3 activation
                    // has no v3 claim table and could not have issued receipts.
                    Err(error) if error.contains("no such table: v3_claim_batches") => Ok(None),
                    Err(error) => Err(storage_error(error)),
                }
            }
            Err(error) => Err(storage_error(error)),
        }
    }

    /// `audit_step` advances the audit sequence in this same row write (see
    /// `ADVANCE_AUDIT_SEQUENCE`), so a batch that already writes the registers
    /// pays no extra row for it.
    pub(super) fn apply_registers(
        &self,
        r: &Registers,
        issued_until: u64,
        audit_step: bool,
    ) -> Result<()> {
        let mut args = vec![
            number(r.used_bytes)?,
            number(r.quota_bytes)?,
            number(r.wrapper_bytes)?,
            number(r.event_seq)?,
            number(r.watermark)?,
            SqlParam::Integer(i64::from(r.halted)),
            number(r.unspent_allotment)?,
            number(r.claimed_bytes)?,
            number(r.claimed_objects)?,
            number(r.pending_claim_bytes)?,
            number(r.pending_claim_objects)?,
            number(r.abandoned_kept_bytes)?,
            number(r.abandoned_kept_objects)?,
            number(r.deleting_bytes)?,
            number(r.deleting_objects)?,
            number(r.uploaded_bytes)?,
            number(r.pending_claim_objects)?,
            number(r.deleting_objects)?,
        ];
        let (column, value, update) = if issued_until == 0 {
            ("", "", "")
        } else {
            args.push(number(issued_until)?);
            (
                ",claim_expiry_high_water",
                ",?",
                ",claim_expiry_high_water=MAX(claim_expiry_high_water,excluded.claim_expiry_high_water)",
            )
        };
        let (audit_column, audit_value, audit_update) = if audit_step {
            (
                ",audit_mutation_seq",
                ",1",
                ",audit_mutation_seq=audit_mutation_seq+1",
            )
        } else {
            ("", "", "")
        };
        self.exec(
            &format!("INSERT INTO v2_registers(id,used_bytes,quota_bytes,current_rank,account_generation,
                delete_episode_seq,purging,retention_keep_generations,retention_keep_days,wrapper_bytes,
                event_seq,watermark,halted,unspent_allotment,claimed_bytes,claimed_objects,pending_claim_bytes,
                pending_claim_objects,abandoned_kept_bytes,abandoned_kept_objects,deleting_bytes,
                deleting_objects,uploaded_bytes,open_claim_count,in_flight_deletion_count{column}{audit_column})
                VALUES(1,?,?,0,0,0,0,0,NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?{value}{audit_value}) ON CONFLICT(id) DO UPDATE SET
                used_bytes=excluded.used_bytes,quota_bytes=excluded.quota_bytes,wrapper_bytes=excluded.wrapper_bytes,
                event_seq=excluded.event_seq,watermark=excluded.watermark,halted=excluded.halted,
                unspent_allotment=excluded.unspent_allotment,claimed_bytes=excluded.claimed_bytes,
                claimed_objects=excluded.claimed_objects,pending_claim_bytes=excluded.pending_claim_bytes,
                pending_claim_objects=excluded.pending_claim_objects,abandoned_kept_bytes=excluded.abandoned_kept_bytes,
                abandoned_kept_objects=excluded.abandoned_kept_objects,deleting_bytes=excluded.deleting_bytes,
                deleting_objects=excluded.deleting_objects,uploaded_bytes=excluded.uploaded_bytes,
                open_claim_count=excluded.open_claim_count,in_flight_deletion_count=excluded.in_flight_deletion_count{update}{audit_update}"),
            &args,
        )
    }
}
