//! Indexed admission and the durable lifetime of claim membership.
use super::*;

impl<B: SqlBackend> SqlStore<'_, B> {
    pub(super) fn check_open_claim_capacity(&self, key: BatchKey) -> Result<()> {
        const ACCOUNT_SQL: &str = "SELECT COUNT(*) AS n FROM (
            SELECT 1 FROM v3_claim_batches INDEXED BY v3_claim_batches_state_domain_expires_at
            WHERE state=0 LIMIT ?)";
        const RESERVATION_SQL: &str = "SELECT COUNT(*) AS n FROM (
            SELECT 1 FROM v3_claim_batches INDEXED BY v3_claim_batches_state_domain_owner
            WHERE state=0 AND domain=0 AND owner=? LIMIT ?)";
        #[derive(Deserialize)]
        struct Count {
            n: usize,
        }
        let count = |sql, args: &[SqlParam]| {
            self.query::<Count>(sql, args)?
                .pop()
                .map(|row| row.n)
                .ok_or(Refusal::SetCorrupt)
        };
        if (key.domain == Domain::Publish
            && count(
                RESERVATION_SQL,
                &[
                    blob(key.owner),
                    ((OPEN_CLAIM_RESERVATION_CAP + 1) as i64).into(),
                ],
            )? >= OPEN_CLAIM_RESERVATION_CAP)
            || count(ACCOUNT_SQL, &[((OPEN_CLAIM_ACCOUNT_CAP + 1) as i64).into()])?
                >= OPEN_CLAIM_ACCOUNT_CAP
        {
            return Err(Refusal::TooManyOpenClaims);
        }
        Ok(())
    }

    pub(super) fn apply_batches(
        &self,
        put: &[Batch],
        remove: &[BatchKey],
        open: &BTreeSet<BatchKey>,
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
                    self.insert_open_claims(&b.claims)?;
                    expected.insert(b.key);
                    issued_until = issued_until.max(b.expires_at);
                }
                (true, false) => {
                    self.remove_open_claims(&b.claims)?;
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
                if expected.remove(key) {
                    let batch = self.batch_snapshot(*key)?.ok_or(Refusal::SetCorrupt)?;
                    self.remove_open_claims(&batch.claims)?;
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
        if issued_until != 0 {
            self.exec("UPDATE v2_registers SET claim_expiry_high_water=?1 WHERE id=1 AND claim_expiry_high_water<?1", &[number(issued_until)?])?;
        }
        let payload = self.encode_record(owner(20, [0; 16]), open, false)?;
        self.exec("INSERT INTO v3_open_batches(id,payload) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", &[blob(payload)])
    }

    pub(super) fn insert_open_claims(&self, claims: &[PublishClaim]) -> Result<()> {
        for claims in claims.chunks(SQL_BIND_PARAM_CAP) {
            let params: Vec<_> = claims.iter().map(|claim| blob(claim.object_id)).collect();
            self.exec(
                &format!(
                    "INSERT INTO v3_open_claims(object_id) VALUES {}",
                    vec!["(?)"; params.len()].join(",")
                ),
                &params,
            )?;
        }
        Ok(())
    }

    fn remove_open_claims(&self, claims: &[PublishClaim]) -> Result<()> {
        for claims in claims.chunks(SQL_BIND_PARAM_CAP) {
            let params: Vec<_> = claims.iter().map(|claim| blob(claim.object_id)).collect();
            self.exec(
                &format!(
                    "DELETE FROM v3_open_claims WHERE object_id IN ({})",
                    vec!["?"; params.len()].join(",")
                ),
                &params,
            )?;
        }
        Ok(())
    }

    pub(crate) fn latest_claim_expiry(&self) -> Result<Option<u64>> {
        #[derive(Deserialize)]
        struct Expiry {
            expires_at: Option<u64>,
        }
        Ok(self.query::<Expiry>("SELECT NULLIF(MAX(claim_expiry_high_water, COALESCE((SELECT MAX(expires_at) FROM v3_claim_batches),0)),0) AS expires_at FROM v2_registers WHERE id=1", &[])?
            .pop().and_then(|row| row.expires_at))
    }
}
