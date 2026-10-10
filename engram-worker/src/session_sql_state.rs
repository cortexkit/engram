//! Row authority for the session Durable Object.

use crate::account_do::rows_sql::{SqlBackend, SqlParam};
use engram_core::cloud::gateway::SESSION_ATTEST_DEVICE_CAP;
use engram_core::cloud::token::{
    HEADER_INTERVAL_LIMIT, MAX_CUMULATIVE_ARCHIVES, MAX_PROTECTED_UNION,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

// Short leases bound stale-holder authority; active writers renew once a minute.
pub use engram_core::cloud::session_lease::LEASE_TTL_MS;

// Session-local v2 rows are the source of truth for session routing; account
// records are updated only by SessionClaimBatch in the account Durable Object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLeaseRow {
    pub acquire_id: [u8; 16],
    pub holder: [u8; 16],
    pub term: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTokenHeadRow {
    pub object_id: [u8; 16],
    pub seq: u64,
    pub blob_b3: [u8; 32],
    pub header_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRootsRow {
    pub device: [u8; 16],
    pub roots: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOutboxRow {
    pub seq: u64,
    pub payload: Vec<u8>,
    #[serde(default)]
    pub account_incarnation: [u8; 16],
    #[serde(default)]
    pub blob_b3: [u8; 32],
}

impl SessionOutboxRow {
    fn decode(seq: u64, bytes: Vec<u8>) -> Self {
        const PREFIX: &[u8; 16] = b"ENGRAM_OUTBOX_V1";
        if bytes.len() >= 64 && bytes.starts_with(PREFIX) {
            return Self {
                seq,
                account_incarnation: bytes[16..32].try_into().unwrap(),
                blob_b3: bytes[32..64].try_into().unwrap(),
                payload: bytes[64..].to_vec(),
            };
        }
        Self {
            seq,
            payload: bytes,
            account_incarnation: [0; 16],
            blob_b3: [0; 32],
        }
    }

    fn encode(&self) -> Vec<u8> {
        [
            b"ENGRAM_OUTBOX_V1".as_slice(),
            &self.account_incarnation,
            &self.blob_b3,
            &self.payload,
        ]
        .concat()
    }
}

fn outbox_decision_matches(
    rows: &impl SessionRows,
    seq: u64,
    incarnation: [u8; 16],
    blob_b3: [u8; 32],
) -> std::result::Result<bool, SessionRowsError> {
    Ok(rows
        .outbox(seq)?
        .is_some_and(|row| row.account_incarnation == incarnation && row.blob_b3 == blob_b3))
}

/// True for the account's refusal of an entry whose exact token update no
/// current settlement hold covers, when this session's head has already moved
/// past the entry's sequence. Such an entry can never be delivered
/// successfully: holds are only ever placed for the token a CAS is about to
/// install, and that sequence is behind the head for good. Whatever the newer
/// head still names is protected by its own hold and settled by its own entry.
/// The entry is therefore deleted instead of being kept as a refused entry,
/// which would otherwise accumulate, payload included, until purge. The
/// shipped writer does not read the refused entries a lease read lists
/// (`SESSION_WRITER_CONTRACT.md`, "Settlement refusals"), so nothing it relies
/// on is lost.
fn superseded_candidate_refusal(
    rows: &impl SessionRows,
    seq: u64,
    refusals: &[OutboxRefusal],
) -> std::result::Result<bool, SessionRowsError> {
    let [OutboxRefusal {
        object_id: None,
        code,
    }] = refusals
    else {
        return Ok(false);
    };
    Ok(code == "session_settle_candidate_mismatch"
        && rows.token_head()?.is_some_and(|head| head.seq > seq))
}

/// Which account and session this object serves. A Durable Object cannot
/// read back the name it was addressed by, and the alarm that delivers the
/// outbox has no request to learn it from, so the first request that writes
/// an outbox row records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdentity {
    /// The account id exactly as the request path spelled it: the account
    /// Durable Object is addressed by that string, so the alarm must use
    /// the same one to reach the same object.
    pub account: String,
    pub session_ref: [u8; 16],
}

/// Why an outbox entry will never settle, kept beside the entry so the lease
/// readers can show it and the alarm stops delivering it. `object_id` is
/// absent when the entry itself was unusable rather than one of its claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxRefusal {
    pub object_id: Option<[u8; 16]>,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOutboxRefusalRow {
    pub seq: u64,
    pub refusals: Vec<OutboxRefusal>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEffect {
    CancelCandidate {
        candidate_generation: u64,
    },
    SetCasTime(u64),
    PruneIndexMembership(Vec<[u8; 16]>),
    SetIndexMembership {
        index_id: [u8; 16],
        finalized: bool,
    },
    SetLease(Option<SessionLeaseRow>),
    SetTokenHead(SessionTokenHeadRow),
    AppendHeader {
        seq: u64,
        bytes: Vec<u8>,
    },
    ClearHeaderInterval,
    AppendArchiveHeader {
        archive_id: [u8; 16],
        ordinal: u32,
        bytes: Vec<u8>,
    },
    RemoveArchive([u8; 16]),
    SetFoldRegisters {
        last_cas_was_fold: bool,
        archive_ids: Vec<[u8; 16]>,
    },
    SetRoots(SessionRootsRow),
    SetAttestedSeq {
        device: [u8; 16],
        seq: u64,
    },
    SetOutbox(SessionOutboxRow),
    DecideOutbox {
        seq: u64,
        account_incarnation: [u8; 16],
        blob_b3: [u8; 32],
        refusals: Vec<OutboxRefusal>,
    },
    RemoveOutbox(u64),
    SetIdentity(SessionIdentity),
    /// Mark an outbox entry as terminally refused; the entry is kept.
    SetOutboxRefusal(SessionOutboxRefusalRow),
    /// Consecutive transient delivery failures, which set the retry delay.
    /// Zero clears the count.
    SetDeliveryFailures(u32),
    /// Record how far the delivery alarm's walk over pending entries has
    /// reached. The default value clears it.
    SetOutboxSweep(OutboxSweep),
    /// Record that the outbox sweep numbered `epoch` has blocked `holder`
    /// (see `OutboxSweep`).
    BlockOutboxHolder {
        epoch: u64,
        holder: [u8; 16],
    },
    /// Delete up to `OUTBOX_BLOCKED_PRUNE_ROWS` blocked-holder records of
    /// sweeps numbered below `before_epoch`, oldest first.
    PruneOutboxBlocked {
        before_epoch: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRowsError {
    BatchFloor { retry_after_do_ms: u64 },
    NotFound(&'static str),
    Conflict(&'static str),
    Storage(String),
}

impl std::fmt::Display for SessionRowsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BatchFloor { retry_after_do_ms } => {
                write!(formatter, "batch_floor: retry in {retry_after_do_ms}ms")
            }
            Self::NotFound(code) => write!(formatter, "not found: {code}"),
            Self::Conflict(code) => write!(formatter, "conflict: {code}"),
            Self::Storage(message) => write!(formatter, "storage error: {message}"),
        }
    }
}

impl std::error::Error for SessionRowsError {}

#[allow(dead_code)]
pub trait SessionRows {
    fn cancelled_through(&self) -> std::result::Result<u64, SessionRowsError>;
    fn last_cas_time(&self) -> std::result::Result<Option<u64>, SessionRowsError>;
    fn index_membership(
        &self,
        index_id: &[u8; 16],
    ) -> std::result::Result<Option<bool>, SessionRowsError>;
    fn index_memberships(
        &self,
        ids: &[[u8; 16]],
    ) -> std::result::Result<Vec<Option<bool>>, SessionRowsError> {
        ids.iter().map(|id| self.index_membership(id)).collect()
    }
    fn lease(&self) -> std::result::Result<Option<SessionLeaseRow>, SessionRowsError>;
    fn token_head(&self) -> std::result::Result<Option<SessionTokenHeadRow>, SessionRowsError>;
    fn attested_seq(&self, device: &[u8; 16])
        -> std::result::Result<Option<u64>, SessionRowsError>;
    fn header_interval(&self) -> std::result::Result<Vec<Vec<u8>>, SessionRowsError>;
    fn fold_registers(&self) -> std::result::Result<(bool, Vec<[u8; 16]>), SessionRowsError>;
    fn roots(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<SessionRootsRow>, SessionRowsError>;
    fn outbox(&self, seq: u64) -> std::result::Result<Option<SessionOutboxRow>, SessionRowsError>;
    /// The oldest outbox entries not yet refused, at most `limit` of them:
    /// the entries the alarm still has to deliver.
    fn pending_outbox(
        &self,
        limit: usize,
    ) -> std::result::Result<Vec<SessionOutboxRow>, SessionRowsError> {
        self.pending_outbox_after(None, limit)
    }
    /// Like `pending_outbox`, but only entries with a sequence greater than
    /// `after` when it is set.
    fn pending_outbox_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> std::result::Result<Vec<SessionOutboxRow>, SessionRowsError>;
    /// Where the delivery alarm's walk over the pending entries has reached.
    fn outbox_sweep(&self) -> std::result::Result<OutboxSweep, SessionRowsError>;
    /// Whether the outbox sweep numbered `epoch` has blocked `holder`.
    fn outbox_holder_blocked(
        &self,
        epoch: u64,
        holder: &[u8; 16],
    ) -> std::result::Result<bool, SessionRowsError>;
    /// Whether the outbox sweep numbered `epoch` has blocked any holder.
    fn outbox_any_holder_blocked(&self, epoch: u64) -> std::result::Result<bool, SessionRowsError>;
    /// The oldest terminally refused outbox entries, at most `limit`.
    fn outbox_refusals(
        &self,
        limit: usize,
    ) -> std::result::Result<Vec<SessionOutboxRefusalRow>, SessionRowsError>;
    fn identity(&self) -> std::result::Result<Option<SessionIdentity>, SessionRowsError>;
    fn delivery_failures(&self) -> std::result::Result<u32, SessionRowsError>;
    fn last_settled_token_seq(&self) -> std::result::Result<Option<u64>, SessionRowsError>;
    /// Number of devices that have a stored root set. Bounded by
    /// `SESSION_ATTEST_DEVICE_CAP`, which `SessionRootsAttest` enforces.
    fn attested_device_count(&self) -> std::result::Result<usize, SessionRowsError>;
    fn apply(&mut self, effects: &[SessionEffect]) -> std::result::Result<(), SessionRowsError>;
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct MemSessionRows {
    pub cancelled_through: u64,
    pub last_cas_time: Option<u64>,
    pub index_membership: std::collections::BTreeMap<[u8; 16], bool>,
    pub lease: Option<SessionLeaseRow>,
    pub token_head: Option<SessionTokenHeadRow>,
    pub headers: std::collections::BTreeMap<u64, Vec<u8>>,
    pub archives: std::collections::BTreeMap<([u8; 16], u32), Vec<u8>>,
    pub last_cas_was_fold: bool,
    pub archive_ids: Vec<[u8; 16]>,
    pub roots: std::collections::BTreeMap<[u8; 16], SessionRootsRow>,
    pub attested_seqs: std::collections::BTreeMap<[u8; 16], u64>,
    pub outbox: std::collections::BTreeMap<u64, SessionOutboxRow>,
    pub outbox_refusals: std::collections::BTreeMap<u64, SessionOutboxRefusalRow>,
    pub identity: Option<SessionIdentity>,
    pub delivery_failures: u32,
    pub last_settled_token_seq: Option<u64>,
    pub outbox_sweep: OutboxSweep,
    /// Blocked holders of outbox sweeps, as (sweep epoch, holder).
    pub outbox_blocked: std::collections::BTreeSet<(u64, [u8; 16])>,
}

impl SessionRows for MemSessionRows {
    fn cancelled_through(&self) -> std::result::Result<u64, SessionRowsError> {
        Ok(self.cancelled_through)
    }
    fn attested_seq(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<u64>, SessionRowsError> {
        Ok(self.attested_seqs.get(device).copied())
    }
    fn last_cas_time(&self) -> std::result::Result<Option<u64>, SessionRowsError> {
        Ok(self.last_cas_time)
    }
    fn index_membership(
        &self,
        index_id: &[u8; 16],
    ) -> std::result::Result<Option<bool>, SessionRowsError> {
        Ok(self.index_membership.get(index_id).copied())
    }
    fn header_interval(&self) -> std::result::Result<Vec<Vec<u8>>, SessionRowsError> {
        Ok(self.headers.values().cloned().collect())
    }
    fn fold_registers(&self) -> std::result::Result<(bool, Vec<[u8; 16]>), SessionRowsError> {
        Ok((self.last_cas_was_fold, self.archive_ids.clone()))
    }
    fn lease(&self) -> std::result::Result<Option<SessionLeaseRow>, SessionRowsError> {
        Ok(self.lease.clone())
    }

    fn token_head(&self) -> std::result::Result<Option<SessionTokenHeadRow>, SessionRowsError> {
        Ok(self.token_head.clone())
    }

    fn roots(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<SessionRootsRow>, SessionRowsError> {
        Ok(self.roots.get(device).cloned())
    }

    fn outbox(&self, seq: u64) -> std::result::Result<Option<SessionOutboxRow>, SessionRowsError> {
        Ok(self.outbox.get(&seq).cloned())
    }

    fn pending_outbox_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> std::result::Result<Vec<SessionOutboxRow>, SessionRowsError> {
        Ok(self
            .outbox
            .values()
            .filter(|row| after.is_none_or(|after| row.seq > after))
            .filter(|row| !self.outbox_refusals.contains_key(&row.seq))
            .take(limit)
            .cloned()
            .collect())
    }

    fn outbox_refusals(
        &self,
        limit: usize,
    ) -> std::result::Result<Vec<SessionOutboxRefusalRow>, SessionRowsError> {
        Ok(self.outbox_refusals.values().take(limit).cloned().collect())
    }

    fn identity(&self) -> std::result::Result<Option<SessionIdentity>, SessionRowsError> {
        Ok(self.identity.clone())
    }

    fn outbox_sweep(&self) -> std::result::Result<OutboxSweep, SessionRowsError> {
        Ok(self.outbox_sweep.clone())
    }

    fn outbox_holder_blocked(
        &self,
        epoch: u64,
        holder: &[u8; 16],
    ) -> std::result::Result<bool, SessionRowsError> {
        Ok(self.outbox_blocked.contains(&(epoch, *holder)))
    }

    fn outbox_any_holder_blocked(&self, epoch: u64) -> std::result::Result<bool, SessionRowsError> {
        Ok(self
            .outbox_blocked
            .range((epoch, [0; 16])..=(epoch, [0xFF; 16]))
            .next()
            .is_some())
    }

    fn delivery_failures(&self) -> std::result::Result<u32, SessionRowsError> {
        Ok(self.delivery_failures)
    }
    fn last_settled_token_seq(&self) -> std::result::Result<Option<u64>, SessionRowsError> {
        Ok(self.last_settled_token_seq)
    }

    fn attested_device_count(&self) -> std::result::Result<usize, SessionRowsError> {
        Ok(self.roots.len())
    }

    fn apply(&mut self, effects: &[SessionEffect]) -> std::result::Result<(), SessionRowsError> {
        for effect in effects {
            match effect {
                SessionEffect::CancelCandidate {
                    candidate_generation,
                } => {
                    self.cancelled_through = self.cancelled_through.max(*candidate_generation);
                }
                SessionEffect::SetCasTime(now) => self.last_cas_time = Some(*now),
                SessionEffect::PruneIndexMembership(keep) => {
                    self.index_membership.retain(|id, _| keep.contains(id))
                }
                SessionEffect::SetIndexMembership {
                    index_id,
                    finalized,
                } => {
                    self.index_membership.insert(*index_id, *finalized);
                }
                SessionEffect::SetLease(lease) => self.lease = lease.clone(),
                SessionEffect::SetTokenHead(head) => {
                    self.token_head = Some(head.clone());
                }
                SessionEffect::AppendHeader { seq, bytes } => {
                    self.headers.insert(*seq, bytes.clone());
                }
                SessionEffect::ClearHeaderInterval => self.headers.clear(),
                SessionEffect::AppendArchiveHeader {
                    archive_id,
                    ordinal,
                    bytes,
                } => {
                    self.archives.insert((*archive_id, *ordinal), bytes.clone());
                }
                SessionEffect::RemoveArchive(id) => {
                    self.archives.retain(|(archive_id, _), _| archive_id != id)
                }
                SessionEffect::SetFoldRegisters {
                    last_cas_was_fold,
                    archive_ids,
                } => {
                    self.last_cas_was_fold = *last_cas_was_fold;
                    self.archive_ids = archive_ids.clone();
                }
                SessionEffect::SetRoots(roots) => {
                    self.roots.insert(roots.device, roots.clone());
                }
                SessionEffect::SetAttestedSeq { device, seq } => {
                    self.attested_seqs.insert(*device, *seq);
                }
                SessionEffect::SetOutbox(row) => {
                    self.outbox.insert(row.seq, row.clone());
                }
                SessionEffect::DecideOutbox {
                    seq,
                    account_incarnation,
                    blob_b3,
                    refusals,
                } => {
                    if !outbox_decision_matches(self, *seq, *account_incarnation, *blob_b3)? {
                        return Ok(());
                    }
                    if superseded_candidate_refusal(self, *seq, refusals)? {
                        // Dropped without a refusal record, and without
                        // counting as settled.
                        self.outbox.remove(seq);
                        self.outbox_refusals.remove(seq);
                        continue;
                    }
                    let effect = if refusals.is_empty() {
                        SessionEffect::RemoveOutbox(*seq)
                    } else {
                        SessionEffect::SetOutboxRefusal(SessionOutboxRefusalRow {
                            seq: *seq,
                            refusals: refusals.clone(),
                        })
                    };
                    self.apply(&[effect])?;
                }
                SessionEffect::RemoveOutbox(seq) => {
                    self.outbox.remove(seq);
                    self.outbox_refusals.remove(seq);
                    self.last_settled_token_seq = Some(
                        self.last_settled_token_seq
                            .map_or(*seq, |current| current.max(*seq)),
                    );
                }
                SessionEffect::SetIdentity(identity) => self.identity = Some(identity.clone()),
                SessionEffect::SetOutboxRefusal(row) => {
                    self.outbox_refusals.insert(row.seq, row.clone());
                }
                SessionEffect::SetDeliveryFailures(count) => self.delivery_failures = *count,
                SessionEffect::SetOutboxSweep(sweep) => self.outbox_sweep = sweep.clone(),
                SessionEffect::BlockOutboxHolder { epoch, holder } => {
                    self.outbox_blocked.insert((*epoch, *holder));
                }
                SessionEffect::PruneOutboxBlocked { before_epoch } => {
                    let stale: Vec<_> = self
                        .outbox_blocked
                        .range(..(*before_epoch, [0; 16]))
                        .take(OUTBOX_BLOCKED_PRUNE_ROWS)
                        .copied()
                        .collect();
                    for key in stale {
                        self.outbox_blocked.remove(&key);
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum SessionRequest {
    CancelCandidate {
        seq: u64,
        blob_b3: [u8; 32],
        candidate_generation: u64,
    },
    IndexMembership {
        index_id: [u8; 16],
        finalized: bool,
    },
    LeaseAcquire {
        acquire_id: [u8; 16],
        holder: [u8; 16],
        expires_at: u64,
        force: bool,
    },
    LeaseRead {
        device: Option<[u8; 16]>,
    },
    LeaseRenew {
        holder: [u8; 16],
        term: u64,
        expires_at: u64,
    },
    LeaseRelease {
        holder: [u8; 16],
        term: u64,
    },
    TokenHeadCas {
        #[serde(default)]
        account_incarnation: [u8; 16],
        #[serde(default)]
        candidate_generation: u64,
        object_id: [u8; 16],
        holder: [u8; 16],
        term: u64,
        expected_seq: Option<u64>,
        seq: u64,
        blob_b3: [u8; 32],
        header_hash: [u8; 32],
        outbox_payload: Vec<u8>,
    },
    SessionRootsAttest {
        device: [u8; 16],
        roots: Vec<[u8; 16]>,
        token_seq: u64,
    },
    /// Read the lease status together with the settlement outbox's oldest
    /// undelivered entries. A plain lease read does not include them, so its
    /// cost stays independent of the outbox.
    OutboxRead,
}

fn token_header_effects(
    rows: &impl SessionRows,
    payload: &[u8],
    seq: u64,
    term: u64,
    holder: [u8; 16],
    header_hash: [u8; 32],
    blob_b3: [u8; 32],
) -> std::result::Result<Vec<SessionEffect>, SessionRowsError> {
    use engram_core::cloud::session_gateway::TokenCasRequest;
    let (request, index_ids) = TokenCasRequest::decode_with_indexes_and_optional_ack(payload)
        .map_err(|_| SessionRowsError::Conflict("invalid_token_header"))?;
    if index_ids
        .iter()
        .any(|id| !request.protected_union.contains(id))
    {
        return Err(SessionRowsError::Conflict("index_not_in_protected_union"));
    }
    let mut membership_ids = request.protected_union.clone();
    membership_ids.extend(index_ids.iter());
    membership_ids.sort_unstable();
    membership_ids.dedup();
    let membership = membership_ids
        .iter()
        .copied()
        .zip(rows.index_memberships(&membership_ids)?)
        .collect::<std::collections::BTreeMap<_, _>>();
    for id in &request.protected_union {
        if membership.get(id).copied().flatten() == Some(false) {
            return Err(SessionRowsError::Conflict("index_membership_unrecorded"));
        }
    }
    for id in index_ids {
        match membership.get(&id).copied().flatten() {
            None => return Err(SessionRowsError::Conflict("index_membership_unknown")),
            Some(false) => return Err(SessionRowsError::Conflict("index_membership_unrecorded")),
            Some(true) => {}
        }
    }
    let header = &request.ancestry_header;
    if header.body.token_seq != seq
        || header.body.term != term
        || header.body.holder != holder
        || header.hash().ok() != Some(header_hash)
        || request.new_blob.wire_b3() != blob_b3
    {
        return Err(SessionRowsError::Conflict("token_header_binding_mismatch"));
    }
    let interval = rows.header_interval()?;
    if interval.len() >= HEADER_INTERVAL_LIMIT && request.fold_marker.is_none() {
        return Err(SessionRowsError::Conflict("header_interval_requires_fold"));
    }
    let (_, mut archive_ids) = rows.fold_registers()?;
    let mut effects = vec![SessionEffect::PruneIndexMembership(
        request.protected_union.clone(),
    )];
    if let Some(marker) = &request.fold_marker {
        if marker.cumulative_index.len() > MAX_CUMULATIVE_ARCHIVES
            || !marker
                .cumulative_index
                .iter()
                .any(|reference| reference.object_id == marker.archive.object_id)
            || archive_ids.contains(&marker.archive.object_id)
        {
            return Err(SessionRowsError::Conflict("invalid_fold"));
        }
        let retained: Vec<_> = marker
            .cumulative_index
            .iter()
            .map(|reference| reference.object_id)
            .collect();
        for id in archive_ids.iter().filter(|id| !retained.contains(id)) {
            effects.push(SessionEffect::RemoveArchive(*id));
        }
        for (ordinal, bytes) in interval.into_iter().enumerate() {
            effects.push(SessionEffect::AppendArchiveHeader {
                archive_id: marker.archive.object_id,
                ordinal: ordinal as u32,
                bytes,
            });
        }
        archive_ids = retained;
        effects.push(SessionEffect::ClearHeaderInterval);
    }
    effects.push(SessionEffect::AppendHeader {
        seq,
        bytes: header
            .canonical_bytes()
            .map_err(|_| SessionRowsError::Conflict("invalid_token_header"))?,
    });
    effects.push(SessionEffect::SetFoldRegisters {
        last_cas_was_fold: request.fold_marker.is_some(),
        archive_ids,
    });
    Ok(effects)
}

pub fn cancel_outcome(
    rows: &impl SessionRows,
    seq: u64,
    blob_b3: [u8; 32],
) -> std::result::Result<&'static str, SessionRowsError> {
    Ok(match rows.token_head()? {
        Some(head) if head.seq == seq && head.blob_b3 == blob_b3 => "committed",
        Some(head) if head.seq >= seq => "superseded",
        _ => "cancelled",
    })
}

pub fn process_session_request(
    rows: &impl SessionRows,
    request: SessionRequest,
    now: u64,
) -> std::result::Result<Vec<SessionEffect>, SessionRowsError> {
    match request {
        SessionRequest::CancelCandidate {
            seq,
            blob_b3,
            candidate_generation,
        } => {
            if cancel_outcome(rows, seq, blob_b3)? != "cancelled" {
                return Ok(vec![]);
            }
            Ok(vec![SessionEffect::CancelCandidate {
                candidate_generation,
            }])
        }
        SessionRequest::IndexMembership {
            index_id,
            finalized,
        } => {
            // Ignore later membership updates once finalized so a delayed `finalized: false` push cannot revoke completion.
            if rows.index_membership(&index_id)? == Some(true) {
                return Ok(vec![]);
            }
            Ok(vec![SessionEffect::SetIndexMembership {
                index_id,
                finalized,
            }])
        }
        SessionRequest::LeaseAcquire {
            acquire_id,
            holder,
            expires_at,
            force,
        } => {
            if expires_at <= now {
                return Err(SessionRowsError::Conflict("lease_expired"));
            }
            if expires_at.saturating_sub(now) > LEASE_TTL_MS {
                return Err(SessionRowsError::Conflict("lease_ttl_exceeded"));
            }
            let term = match rows.lease()? {
                Some(existing) if existing.acquire_id == acquire_id => {
                    if existing.holder != holder || existing.expires_at != expires_at {
                        return Err(SessionRowsError::Conflict("acquire_id_conflict"));
                    }
                    return Ok(Vec::new());
                }
                Some(existing)
                    if existing.expires_at > now && existing.holder != holder && !force =>
                {
                    return Err(SessionRowsError::Conflict("lease_held"));
                }
                Some(existing) => existing.term.saturating_add(1),
                None => 1,
            };
            Ok(vec![SessionEffect::SetLease(Some(SessionLeaseRow {
                acquire_id,
                holder,
                term,
                expires_at,
            }))])
        }
        SessionRequest::LeaseRead { .. } | SessionRequest::OutboxRead => Ok(Vec::new()),
        SessionRequest::LeaseRenew {
            holder,
            term,
            expires_at,
        } => {
            let mut lease = rows.lease()?.ok_or(SessionRowsError::NotFound("lease"))?;
            if lease.holder != holder || lease.term != term || lease.expires_at <= now {
                return Err(SessionRowsError::Conflict("lease_mismatch"));
            }
            if expires_at <= lease.expires_at {
                return Err(SessionRowsError::Conflict("lease_expiry_not_advanced"));
            }
            if expires_at.saturating_sub(now) > LEASE_TTL_MS {
                return Err(SessionRowsError::Conflict("lease_ttl_exceeded"));
            }
            lease.expires_at = expires_at;
            Ok(vec![SessionEffect::SetLease(Some(lease))])
        }
        SessionRequest::LeaseRelease { holder, term } => {
            let lease = rows.lease()?.ok_or(SessionRowsError::NotFound("lease"))?;
            if lease.holder != holder || lease.term != term {
                return Err(SessionRowsError::Conflict("lease_mismatch"));
            }
            // Keep the term after release so a successor cannot reuse an old
            // fencing term when it acquires this session.
            let mut released = lease;
            released.holder = [0; 16];
            released.expires_at = 0;
            Ok(vec![SessionEffect::SetLease(Some(released))])
        }
        SessionRequest::TokenHeadCas {
            account_incarnation,
            candidate_generation,
            object_id,
            holder,
            term,
            expected_seq,
            seq,
            blob_b3,
            header_hash,
            outbox_payload,
        } => {
            let head = rows.token_head()?;
            if head.as_ref().is_some_and(|head| {
                head.object_id == object_id
                    && head.seq == seq
                    && head.blob_b3 == blob_b3
                    && head.header_hash == header_hash
            }) {
                return Ok(Vec::new());
            }
            // A committed replay repairs a lost reply even after its lease
            // expires. Cancellation fences only candidates that never committed.
            if candidate_generation <= rows.cancelled_through()? {
                return Err(SessionRowsError::Conflict("token_candidate_cancelled"));
            }
            let lease = rows.lease()?.ok_or(SessionRowsError::NotFound("lease"))?;
            if lease.holder != holder || lease.term != term || lease.expires_at <= now {
                return Err(SessionRowsError::Conflict("lease_mismatch"));
            }
            if head.as_ref().map(|head| head.seq) != expected_seq {
                return Err(SessionRowsError::Conflict("token_head_mismatch"));
            }
            if expected_seq.map_or(seq > 1, |expected| seq != expected.saturating_add(1)) {
                return Err(SessionRowsError::Conflict("token_sequence_gap"));
            }
            let mut effects = token_header_effects(
                rows,
                &outbox_payload,
                seq,
                term,
                holder,
                header_hash,
                blob_b3,
            )?;
            // Persist pacing in the same transaction as the head and outbox;
            // reconstruction of a DO must not grant another burst of writes.
            if let Some(last) = rows.last_cas_time()? {
                let next = last.saturating_add(250);
                if now < next {
                    return Err(SessionRowsError::BatchFloor {
                        retry_after_do_ms: next - now,
                    });
                }
            }
            effects.push(SessionEffect::SetCasTime(now));
            effects.extend([
                SessionEffect::SetTokenHead(SessionTokenHeadRow {
                    object_id,
                    seq,
                    blob_b3,
                    header_hash,
                }),
                SessionEffect::SetOutbox(SessionOutboxRow {
                    seq,
                    payload: outbox_payload,
                    account_incarnation,
                    blob_b3,
                }),
            ]);
            Ok(effects)
        }
        SessionRequest::SessionRootsAttest {
            device,
            mut roots,
            token_seq,
        } => {
            if token_seq > engram_core::cloud::rows::MAX_SQL_INTEGER {
                return Err(SessionRowsError::Conflict("token_sequence_out_of_range"));
            }
            roots.sort_unstable();
            roots.dedup();

            // A device attests its token's protected union, which the session
            // writer already caps at MAX_PROTECTED_UNION ids. Anything larger
            // is not a valid attestation, and refusing it bounds the size of
            // one device's root row.
            if roots.len() > MAX_PROTECTED_UNION {
                return Err(SessionRowsError::Conflict(
                    "session_attest_roots_cap_exceeded",
                ));
            }
            if token_seq < rows.attested_seq(&device)?.unwrap_or(0) {
                return Err(SessionRowsError::Conflict("session_attestation_stale"));
            }
            for membership in rows.index_memberships(&roots)? {
                if membership == Some(false) {
                    return Err(SessionRowsError::Conflict("index_membership_unrecorded"));
                }
            }
            // Replacing an existing device's set never adds a row; only a new
            // device counts against the per-session device cap.
            if rows.roots(&device)?.is_none()
                && rows.attested_device_count()? >= SESSION_ATTEST_DEVICE_CAP
            {
                return Err(SessionRowsError::Conflict(
                    "session_attest_device_cap_exceeded",
                ));
            }
            Ok(vec![
                SessionEffect::SetAttestedSeq {
                    device,
                    seq: token_seq,
                },
                SessionEffect::SetRoots(SessionRootsRow { device, roots }),
            ])
        }
    }
}

/// How many refused outbox entries a lease read shows, and how many pending
/// entries an outbox read shows. Both are the oldest first.
pub const OUTBOX_STATUS_ROWS: usize = 16;

/// One outbox entry as the account object receives it for settlement: the
/// token CAS's protected union, which is every tail, archive and folded
/// commit the token references, plus the lease holder whose root set the
/// settled tails join. The account object decides each id on its own row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleDelivery {
    pub account_incarnation: [u8; 16],
    pub blob_b3: [u8; 32],
    pub session_ref: [u8; 16],
    pub seq: u64,
    pub holder: [u8; 16],
    pub object_ids: Vec<[u8; 16]>,
    #[serde(default)]
    pub index_ids: Vec<[u8; 16]>,
}

/// What one delivery attempt came back with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// The account object committed its decision for every id.
    Settled(engram_core::cloud::rows::SessionSettleReport),
    Refused(String),
    /// Nothing was decided (unreachable account object, R2 error, a full
    /// root set, ...). The entry is delivered again later.
    Transient(String),
}

/// Outbox entries delivered per alarm run. Each is one account request with
/// up to one R2 head per protected id, so a page stays well inside one
/// invocation's subrequest budget.
pub const OUTBOX_DELIVERY_PAGE: usize = 4;
/// Outbox entries one alarm run reads. More than it delivers: entries of a
/// holder whose earlier entry failed transiently are skipped without asking
/// the account object, and the run goes on to other holders' entries.
pub const OUTBOX_SCAN_ROWS: usize = 4 * OUTBOX_DELIVERY_PAGE;
/// How many blocked-holder rows of earlier sweeps one alarm run deletes.
/// Rows of an earlier sweep are never read again, so they only need to go
/// eventually, and a bounded delete keeps each run's work bounded.
pub const OUTBOX_BLOCKED_PRUNE_ROWS: usize = 90;
const DELIVERY_RETRY_BASE_MS: u64 = 1_000;
const DELIVERY_RETRY_MAX_MS: u64 = 5 * 60 * 1_000;

/// The delay before retrying after `failures` consecutive transient
/// failures: doubling from one second, capped at five minutes.
pub fn delivery_retry_delay(failures: u32) -> u64 {
    DELIVERY_RETRY_BASE_MS
        .saturating_mul(1u64 << failures.saturating_sub(1).min(20))
        .min(DELIVERY_RETRY_MAX_MS)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedEntry {
    Deliver(SettleDelivery),
    /// An entry that can never be delivered, refused without asking the
    /// account object.
    Refuse {
        seq: u64,
        account_incarnation: [u8; 16],
        blob_b3: [u8; 32],
        refusal: OutboxRefusal,
    },
}

/// The delivery alarm's position in its walk over the pending outbox, kept
/// between runs.
///
/// A run reads at most `OUTBOX_SCAN_ROWS` pending entries. If it always read
/// the oldest ones, a holder with that many pending entries whose oldest
/// entry keeps failing would fill every window, and no other holder's entry
/// would ever be reached. So each run continues after `after`, the last
/// entry an earlier run of this sweep looked at, and the sweep starts over
/// from the oldest entry once it has passed the newest one.
///
/// Each holder's entries must still settle in sequence order. `blocked`
/// holders are those with an entry at or before `after` still pending: an
/// entry whose delivery failed transiently, or that was skipped because the
/// holder was already blocked. Every other holder has no pending entry at or
/// before `after`, so its first entry after `after` is its oldest and may be
/// delivered. Settling or refusing entries only removes pending entries, and
/// a token CAS only adds entries with a higher sequence than any stored one,
/// so neither can break that rule between runs.
///
/// The blocked holders are stored one row each, keyed by `epoch` and the
/// holder (`SessionEffect::BlockOutboxHolder`), not in this value, so their
/// number is not capped: however many holders keep failing, the sweep still
/// moves past their entries, and every holder's oldest pending entry is
/// offered once per sweep. A sweep looks at every entry it passes, and a run
/// passes at least `OUTBOX_DELIVERY_PAGE` entries unless it reaches the
/// end, so a sweep over `n` pending entries takes at most
/// `ceil(n / OUTBOX_DELIVERY_PAGE)` runs. Starting over takes the next
/// `epoch`, which empties the blocked set without deleting anything; the
/// earlier sweeps' rows are deleted a bounded page per run.
///
/// `account_incarnation` is the incarnation of the last entry the sweep
/// looked at (zero for entries written before entries carried one). A purge
/// erases the session store, but an alarm run that was awaiting the account
/// can still write its sweep afterwards. Entries written after a new genesis
/// carry a new incarnation, so a stored sweep that does not match the
/// entries it reads is from an erased store and is discarded. A zero
/// incarnation is compared like any other: an entry written after a genesis
/// never carries zero, so a sweep that last looked at a legacy entry does
/// not match a new enrollment's entries either.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxSweep {
    pub after: Option<u64>,
    /// Only ever read: earlier versions kept a sweep's blocked holders here,
    /// at most 256 of them. A stored sweep that still has some is started
    /// over, since its blocked holders have no rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<[u8; 16]>,
    pub account_incarnation: [u8; 16],
    /// Which sweep this is; the blocked-holder rows of this sweep carry it.
    #[serde(default)]
    pub epoch: u64,
}

impl OutboxSweep {
    /// A sweep that starts over from the oldest entry, with no blocked
    /// holders: the next epoch, whose rows nothing has written yet.
    fn start_over(&self) -> Self {
        Self {
            epoch: self.epoch.wrapping_add(1),
            ..Self::default()
        }
    }
}

/// The entries one alarm run reads, oldest first, the consecutive transient
/// failures so far, the sweep they continue, and whether they are the last
/// pending entries after the sweep's position. `blocked` lists the holders
/// of these entries that the sweep has already blocked, and `any_blocked`
/// says whether the sweep has blocked any holder at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxPlan {
    pub entries: Vec<PreparedEntry>,
    pub failures: u32,
    pub sweep: OutboxSweep,
    pub reaches_end: bool,
    pub blocked: Vec<[u8; 16]>,
    pub any_blocked: bool,
}

pub fn outbox_plan(
    rows: &impl SessionRows,
    identity: &SessionIdentity,
) -> std::result::Result<OutboxPlan, SessionRowsError> {
    use engram_core::cloud::session_gateway::TokenCasRequest;
    let mut sweep = rows.outbox_sweep()?;
    let mut pending = rows.pending_outbox_after(sweep.after, OUTBOX_SCAN_ROWS)?;
    // Starting over is always safe for per-holder order, so any doubt about
    // where the stored sweep came from resolves to starting over.
    let from_erased_store = pending
        .iter()
        .any(|row| row.account_incarnation != sweep.account_incarnation);
    // Nothing is pending past the sweep's position, or the stored sweep does
    // not belong to these entries, or it was written by an earlier version
    // that kept blocked holders in it: start over from the oldest entry.
    if sweep.after.is_some() && (pending.is_empty() || from_erased_store)
        || !sweep.blocked.is_empty()
    {
        sweep = sweep.start_over();
        pending = rows.pending_outbox_after(None, OUTBOX_SCAN_ROWS)?;
    }
    let reaches_end = pending.len() < OUTBOX_SCAN_ROWS;
    let entries: Vec<PreparedEntry> = pending
        .into_iter()
        .map(|row| {
            let refuse = |code: &str| PreparedEntry::Refuse {
                seq: row.seq,
                account_incarnation: row.account_incarnation,
                blob_b3: row.blob_b3,
                refusal: OutboxRefusal {
                    object_id: None,
                    code: code.into(),
                },
            };
            // An entry written before entries carried an incarnation. The
            // account refuses every such delivery as terminal
            // (`validate_session_settlement`: a zero incarnation never
            // matches), so refuse it here with the same code instead of
            // asking. It then never blocks its holder or holds the sweep.
            if row.account_incarnation == [0; 16] {
                return refuse("session_settle_incarnation_mismatch");
            }
            // The payload is stored as the writer sent it; this is the first
            // time anything decodes it.
            let Ok(request) = TokenCasRequest::decode_with_optional_ack(&row.payload) else {
                return refuse("outbox_payload_malformed");
            };
            let header = &request.ancestry_header.body;
            if header.session_ref != identity.session_ref {
                return refuse("outbox_session_mismatch");
            }
            let Ok(index_ids) = TokenCasRequest::index_ids_with_optional_ack(&row.payload) else {
                return refuse("outbox_payload_malformed");
            };
            PreparedEntry::Deliver(SettleDelivery {
                account_incarnation: row.account_incarnation,
                blob_b3: row.blob_b3,
                session_ref: identity.session_ref,
                seq: row.seq,
                holder: header.holder,
                object_ids: request.protected_union,
                index_ids,
            })
        })
        .collect();
    // At most one keyed read per distinct holder in the window.
    let mut blocked = Vec::new();
    for entry in &entries {
        if let PreparedEntry::Deliver(delivery) = entry {
            if !blocked.contains(&delivery.holder)
                && rows.outbox_holder_blocked(sweep.epoch, &delivery.holder)?
            {
                blocked.push(delivery.holder);
            }
        }
    }
    let any_blocked = !blocked.is_empty() || rows.outbox_any_holder_blocked(sweep.epoch)?;
    Ok(OutboxPlan {
        entries,
        failures: rows.delivery_failures()?,
        sweep,
        reaches_end,
        blocked,
        any_blocked,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleAcknowledgement {
    pub account_incarnation: [u8; 16],
    pub seq: u64,
    pub blob_b3: [u8; 32],
    pub report: engram_core::cloud::rows::SessionSettleReport,
}

/// What the alarm does after a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmNext {
    /// Every entry of the page was decided; deliver the next page, if any.
    PageDone,
    /// A delivery failed transiently; try again after this many ms.
    RetryAfter(u64),
}

/// Deliver a page of outbox entries in order. The outbox row is removed
/// (acknowledged) only after the account object answered with its committed
/// decision, and in a transaction of this object's own; until then the row
/// stays and is delivered again, which the account side answers as a no-op
/// for whatever it already settled. A terminal refusal is recorded beside
/// the row, which takes it out of the pending set.
///
/// A transient failure holds back only that holder's later entries, so each
/// holder's entries still settle in sequence order, while other holders'
/// entries are delivered. One holder whose entry can never settle (for
/// example a full root set it never attests away) therefore does not stop
/// the rest of the session, however many entries it has pending: the run
/// continues the sweep described at `OutboxSweep`, so successive runs reach
/// every pending entry, and a blocked holder is retried when the sweep
/// starts over. Any transient failure ends the run with a retry whose delay
/// doubles with every run that has one, so a failing account object is
/// never called in a loop. At most `OUTBOX_DELIVERY_PAGE` entries are
/// delivered per run.
pub async fn drain_outbox<D, A>(
    plan: OutboxPlan,
    mut deliver: D,
    mut apply: A,
) -> std::result::Result<AlarmNext, SessionRowsError>
where
    D: AsyncFnMut(&SettleDelivery) -> DeliveryOutcome,
    A: AsyncFnMut(Vec<SessionEffect>) -> std::result::Result<(), SessionRowsError>,
{
    let mut failures = plan.failures;
    let mut sweep = plan.sweep.clone();
    // Holders whose later entries this run skips: those the sweep blocked in
    // earlier runs (as far as this window names them), and those that fail
    // now. Only the ones that fail now are new and stored at the end.
    let mut blocked: std::collections::BTreeSet<[u8; 16]> = plan.blocked.iter().copied().collect();
    let mut newly_blocked = Vec::new();
    let mut failed_now = false;
    let mut looked_at_all = true;
    let mut delivered = 0;
    for entry in plan.entries {
        let (seq, incarnation) = match &entry {
            PreparedEntry::Refuse {
                seq,
                account_incarnation,
                ..
            } => (*seq, *account_incarnation),
            PreparedEntry::Deliver(delivery) => (delivery.seq, delivery.account_incarnation),
        };
        match entry {
            PreparedEntry::Refuse {
                seq,
                account_incarnation,
                blob_b3,
                refusal,
            } => {
                apply(vec![SessionEffect::DecideOutbox {
                    seq,
                    account_incarnation,
                    blob_b3,
                    refusals: vec![refusal],
                }])
                .await?;
            }
            // An earlier entry of this holder is still pending: skip it.
            PreparedEntry::Deliver(delivery) if blocked.contains(&delivery.holder) => {}
            PreparedEntry::Deliver(delivery) => {
                if delivered == OUTBOX_DELIVERY_PAGE {
                    // Not looked at: the next run continues from here.
                    looked_at_all = false;
                    break;
                }
                delivered += 1;
                match deliver(&delivery).await {
                    DeliveryOutcome::Settled(report) => {
                        let decided = SessionEffect::DecideOutbox {
                            seq: delivery.seq,
                            account_incarnation: delivery.account_incarnation,
                            blob_b3: delivery.blob_b3,
                            refusals: report
                                .refused
                                .into_iter()
                                .map(|refusal| OutboxRefusal {
                                    object_id: Some(refusal.object_id),
                                    code: refusal.code,
                                })
                                .collect(),
                        };
                        let mut effects = vec![decided];
                        // The count stays while another holder is still
                        // blocked in this sweep, so its retries keep backing
                        // off.
                        if failures != 0 && !plan.any_blocked && blocked.is_empty() {
                            failures = 0;
                            effects.push(SessionEffect::SetDeliveryFailures(0));
                        }
                        apply(effects).await?;
                    }
                    DeliveryOutcome::Refused(code) => {
                        apply(vec![SessionEffect::DecideOutbox {
                            seq: delivery.seq,
                            account_incarnation: delivery.account_incarnation,
                            blob_b3: delivery.blob_b3,
                            refusals: vec![OutboxRefusal {
                                object_id: None,
                                code,
                            }],
                        }])
                        .await?;
                    }
                    DeliveryOutcome::Transient(_) => {
                        failed_now = true;
                        if blocked.insert(delivery.holder) {
                            newly_blocked.push(delivery.holder);
                        }
                    }
                }
            }
        }
        sweep.after = Some(seq);
        sweep.account_incarnation = incarnation;
    }
    let restart = plan.reaches_end && looked_at_all;
    // Written every run, also when unchanged from the plan, so a stored sweep
    // the plan discarded is replaced.
    let mut effects = Vec::new();
    if restart {
        effects.push(SessionEffect::SetOutboxSweep(sweep.start_over()));
    } else {
        effects.extend(
            newly_blocked
                .into_iter()
                .map(|holder| SessionEffect::BlockOutboxHolder {
                    epoch: sweep.epoch,
                    holder,
                }),
        );
        effects.push(SessionEffect::SetOutboxSweep(sweep.clone()));
    }
    effects.push(SessionEffect::PruneOutboxBlocked {
        before_epoch: if restart {
            sweep.start_over().epoch
        } else {
            sweep.epoch
        },
    });
    if failed_now {
        failures = failures.saturating_add(1);
        effects.push(SessionEffect::SetDeliveryFailures(failures));
    }
    apply(effects).await?;
    if failed_now {
        return Ok(AlarmNext::RetryAfter(delivery_retry_delay(failures)));
    }
    Ok(AlarmNext::PageDone)
}

pub fn lease_status(
    rows: &impl SessionRows,
    now: u64,
    roots_device: Option<[u8; 16]>,
    include_pending_outbox: bool,
) -> std::result::Result<serde_json::Value, SessionRowsError> {
    let lease = rows.lease()?;
    let token = rows.token_head()?;
    let headers = rows.header_interval()?;
    let (last_cas_was_fold, archive_ids) = rows.fold_registers()?;
    let attested_roots = roots_device
        .map(|device| rows.roots(&device))
        .transpose()?
        .flatten()
        .map(|row| row.roots);
    // Terminal settlement refusals are shown on every lease read: a refused
    // entry is never retried, so this is where a writer or operator learns
    // that some of the session's tails will not become Live.
    let refused = rows
        .outbox_refusals(OUTBOX_STATUS_ROWS)?
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "seq": row.seq,
                "refusals": row.refusals.iter().map(|refusal| serde_json::json!({
                    "objectId": refusal.object_id.as_ref().map(|id| hex(id)),
                    "code": refusal.code,
                })).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    let mut status = serde_json::json!({
        "currentAcquireId": lease.as_ref().map(|row| hex(&row.acquire_id)),
        "holder": lease.as_ref().filter(|row| row.holder != [0; 16]).map(|row| hex(&row.holder)),
        "nowDoMs": now,
        "term": lease.as_ref().map(|row| row.term),
        "expiryDoMs": lease.as_ref().map(|row| row.expires_at),
        "unexpired": lease.as_ref().is_some_and(|row| row.expires_at > now),
        "tokenSeq": token.as_ref().map_or(0, |row| row.seq),
        "currentObjectId": token.as_ref().map(|row| hex(&row.object_id)),
        "currentBlobB3": token.as_ref().map(|row| hex(&row.blob_b3)),
        "currentHeaderHash": token.as_ref().map(|row| hex(&row.header_hash)),
        "headerInterval": headers.iter().map(|header| hex(header)).collect::<Vec<_>>(),
        "cumulativeArchiveIndex": archive_ids.iter().map(|id| hex(id)).collect::<Vec<_>>(),
        "lastCasWasFold": last_cas_was_fold,
        "attestedRoots": attested_roots,
        "outboxRefused": refused,
    });
    if let Some(seq) = rows.last_settled_token_seq()? {
        status["lastSettledTokenSeq"] = seq.into();
    }
    if include_pending_outbox {
        status["outboxPending"] = rows
            .pending_outbox(OUTBOX_STATUS_ROWS)?
            .iter()
            .map(|row| row.seq)
            .collect::<Vec<_>>()
            .into();
    }
    Ok(status)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// One row per session fact, keyed so every read is a primary-key lookup:
//   kind `lease`,      row_key [0]            -> the lease, as JSON;
//   kind `token_head`, row_key [0]            -> the token head, as JSON;
//   kind `roots`,      row_key device (16 B)  -> that device's sorted roots,
//                                               as concatenated 16-byte ids;
//   kind `outbox`,     row_key seq (8 B, BE)  -> the raw outbox payload;
//   kind `outbox_refused`, row_key seq         -> why that entry will never
//                                               settle, as JSON;
//   kind `header`,     row_key seq (8 B, BE)  -> one signed ancestry header;
//   kind `archive_header`, archive id + ordinal -> one archived ancestry header;
//   kind `fold`,       row_key [0]            -> fold flag and cumulative archive ids;
//   kind `index_membership`, index id         -> completion evidence for the committed union;
//   kind `identity`,   row_key [0]            -> account and session_ref;
//   kind `delivery`,   row_key [0]            -> consecutive transient
//                                               delivery failures, as JSON;
//   kind `outbox_sweep`, row_key [0]          -> where the delivery alarm's
//                                               walk over pending entries
//                                               has reached, as JSON.
//   kind `outbox_blocked`, sweep epoch (8 B, BE) + holder (16 B)
//                                            -> empty: that sweep has
//                                               blocked that holder;
//   kind `outbox_pending`, row_key seq         -> empty: that outbox entry
//                                               is stored and not refused;
//   kind `outbox_pending_backfill`, row_key [0] -> bounded pending-index
//                                               rebuild progress, as JSON;
//   kind `outbox_pending_generation`, row_key [0] -> persistent trigger version.
// The non-point reads are the count of `roots` rows, which the device cap
// bounds, and the oldest-first pages of `outbox_pending` (each joined to its
// `outbox` row), `outbox` and `outbox_refused` rows (from the start, or
// after a sequence), which a LIMIT bounds, and the
// one-row probe and bounded delete of an epoch's `outbox_blocked` range.
// Sequence and epoch keys are big-endian, so key order is
// sequence order. A root row holds at most MAX_PROTECTED_UNION ids (8 KiB), so no
// single value approaches the 2 MB Durable Object value limit.
const V2_SESSION_FACTS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v2_session_facts (kind TEXT NOT NULL, row_key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(kind,row_key))";

// Rolling back the Worker can run code that writes outbox and refusal facts
// without updating outbox_pending. These SQL triggers remain in the store and
// maintain that index for either version. Probes use the changed sequence keys,
// including both keys when an UPDATE moves a fact.
const PENDING_INDEX_TRIGGERS: &[&str] = &[
    "CREATE TRIGGER IF NOT EXISTS session_pending_insert AFTER INSERT ON v2_session_facts WHEN NEW.kind IN ('outbox','outbox_refused') BEGIN DELETE FROM v2_session_facts WHERE kind='outbox_pending' AND row_key=NEW.row_key AND NEW.kind='outbox_refused'; INSERT OR IGNORE INTO v2_session_facts(kind,row_key,value) SELECT 'outbox_pending',NEW.row_key,X'' WHERE NEW.kind='outbox' AND NOT EXISTS (SELECT 1 FROM v2_session_facts WHERE kind='outbox_refused' AND row_key=NEW.row_key); END",
    "CREATE TRIGGER IF NOT EXISTS session_pending_delete AFTER DELETE ON v2_session_facts WHEN OLD.kind IN ('outbox','outbox_refused') BEGIN DELETE FROM v2_session_facts WHERE kind='outbox_pending' AND row_key=OLD.row_key AND OLD.kind='outbox'; INSERT OR IGNORE INTO v2_session_facts(kind,row_key,value) SELECT 'outbox_pending',OLD.row_key,X'' WHERE OLD.kind='outbox_refused' AND EXISTS (SELECT 1 FROM v2_session_facts WHERE kind='outbox' AND row_key=OLD.row_key) AND NOT EXISTS (SELECT 1 FROM v2_session_facts WHERE kind='outbox_refused' AND row_key=OLD.row_key); END",
    "CREATE TRIGGER IF NOT EXISTS session_pending_update AFTER UPDATE ON v2_session_facts WHEN OLD.kind IN ('outbox','outbox_refused') OR NEW.kind IN ('outbox','outbox_refused') BEGIN DELETE FROM v2_session_facts WHERE kind='outbox_pending' AND row_key IN (OLD.row_key,NEW.row_key); INSERT OR IGNORE INTO v2_session_facts(kind,row_key,value) SELECT 'outbox_pending',o.row_key,X'' FROM v2_session_facts o WHERE o.kind='outbox' AND o.row_key IN (OLD.row_key,NEW.row_key) AND NOT EXISTS (SELECT 1 FROM v2_session_facts r WHERE r.kind='outbox_refused' AND r.row_key=o.row_key); END",
];

const KIND_INDEX_MEMBERSHIP: &str = "index_membership";
const KIND_LEASE: &str = "lease";
const KIND_TOKEN_HEAD: &str = "token_head";
const KIND_HEADER: &str = "header";
const KIND_ARCHIVE_HEADER: &str = "archive_header";
const KIND_FOLD: &str = "fold";
const KIND_ROOTS: &str = "roots";
const KIND_OUTBOX: &str = "outbox";
const KIND_OUTBOX_REFUSED: &str = "outbox_refused";
const KIND_IDENTITY: &str = "identity";
const KIND_DELIVERY: &str = "delivery";
const KIND_OUTBOX_SWEEP: &str = "outbox_sweep";
const KIND_OUTBOX_BLOCKED: &str = "outbox_blocked";
const KIND_OUTBOX_PENDING: &str = "outbox_pending";
const KIND_OUTBOX_PENDING_BACKFILL: &str = "outbox_pending_backfill";
const KIND_PENDING_INDEX_GENERATION: &str = "outbox_pending_generation";
const KIND_SETTLED: &str = "last_settled_token_seq";
const SINGLETON_KEY: [u8; 1] = [0];

fn outbox_blocked_key(epoch: u64, holder: &[u8; 16]) -> Vec<u8> {
    [epoch.to_be_bytes().as_slice(), holder].concat()
}

#[derive(Debug, Deserialize)]
struct V2SessionValue {
    #[serde(with = "serde_bytes")]
    value: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct V2SessionKeyedValue {
    #[serde(with = "serde_bytes")]
    row_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    value: Vec<u8>,
}

fn seq_from_key(key: &[u8]) -> std::result::Result<u64, SessionRowsError> {
    <[u8; 8]>::try_from(key)
        .map(u64::from_be_bytes)
        .map_err(|_| SessionRowsError::Storage("session outbox key is not 8 bytes".into()))
}

#[derive(Debug, Deserialize)]
struct V2SessionCount {
    count: Option<i64>,
}

fn storage_error(error: impl std::fmt::Display) -> SessionRowsError {
    SessionRowsError::Storage(error.to_string())
}

pub struct SqlSessionRows<B: SqlBackend> {
    sql: Arc<B>,
    /// Whether every pending outbox entry has its `outbox_pending` row, so
    /// pending reads can use that index instead of filtering refusals.
    pending_indexed: bool,
}

/// Progress rebuilding the outbox_pending rows used by indexed outbox reads.
#[derive(Debug, Default, Serialize, Deserialize)]
struct PendingBackfill {
    after: Option<u64>,
    done: bool,
    #[serde(default)]
    clearing: bool,
}

/// Outbox entries one `SqlSessionRows::new` indexes while the backfill runs.
const PENDING_BACKFILL_ROWS: usize = 90;

#[derive(Debug, Deserialize)]
struct V2SessionBackfillRow {
    #[serde(with = "serde_bytes")]
    row_key: Vec<u8>,
    refused: i64,
}

impl<B: SqlBackend> SqlSessionRows<B> {
    pub fn new(sql: Arc<B>) -> std::result::Result<Self, SessionRowsError> {
        // Existing fact tables need only a zero-row probe, not DDL on every request.
        match sql.query_typed::<V2SessionValue>("SELECT value FROM v2_session_facts LIMIT 0", &[]) {
            Ok(_) => {}
            Err(error) if error.contains("no such table: v2_session_facts") => {
                sql.execute(V2_SESSION_FACTS_SCHEMA, &[])
                    .map_err(storage_error)?;
            }
            Err(error) => return Err(storage_error(error)),
        }
        // Generation-zero forwards from before the fence are refused, so old
        // per-blob cancellation evidence is inert. Drain it a bounded page at
        // a time instead of making the next head advance do an unbounded delete.
        sql.execute("DELETE FROM v2_session_facts WHERE kind='cancelled_candidate' AND row_key IN (SELECT row_key FROM v2_session_facts WHERE kind='cancelled_candidate' ORDER BY row_key LIMIT 90)", &[]).map_err(storage_error)?;
        let mut rows = Self {
            sql,
            pending_indexed: false,
        };
        rows.install_pending_index()?;
        rows.pending_indexed = rows.backfill_pending_index()?;
        Ok(rows)
    }

    fn install_pending_index(&self) -> std::result::Result<(), SessionRowsError> {
        if self.read_json::<u32>(KIND_PENDING_INDEX_GENERATION)? == Some(1) {
            return Ok(());
        }
        self.sql
            .atomic(|| {
                for trigger in PENDING_INDEX_TRIGGERS {
                    self.sql.execute(trigger, &[]).map_err(storage_error)?;
                }
                // Before triggers were installed, an older Worker could change
                // outbox facts without maintaining outbox_pending. Clear the
                // possibly stale index in bounded pages before rebuilding it.
                self.write_json(
                    KIND_OUTBOX_PENDING_BACKFILL,
                    &PendingBackfill {
                        clearing: true,
                        ..Default::default()
                    },
                )?;
                self.write_json(KIND_PENDING_INDEX_GENERATION, &1u32)
            })
            .map_err(storage_error)?
    }

    /// Clear or rebuild one bounded page of outbox_pending rows. Until complete,
    /// pending reads filter the outbox and refusal facts directly. Triggers keep
    /// changes on either side of the cursor indexed, even from older Workers
    /// whose code does not maintain outbox_pending.
    fn backfill_pending_index(&self) -> std::result::Result<bool, SessionRowsError> {
        let mut state: PendingBackfill = self
            .read_json(KIND_OUTBOX_PENDING_BACKFILL)?
            .unwrap_or_default();
        if state.done {
            return Ok(true);
        }
        self.sql
            .atomic(|| {
                if state.clearing {
                    let deleted = self.sql.execute("DELETE FROM v2_session_facts WHERE kind='outbox_pending' AND row_key IN (SELECT row_key FROM v2_session_facts WHERE kind='outbox_pending' ORDER BY row_key LIMIT 90)", &[]).map_err(storage_error)?;
                    if deleted >= PENDING_BACKFILL_ROWS as u64 {
                        return Ok(false);
                    }
                    state.clearing = false;
                }
                let (page, _) = self
                    .sql
                    .query_typed::<V2SessionBackfillRow>(
                        "SELECT o.row_key AS row_key, EXISTS (SELECT 1 FROM v2_session_facts r WHERE r.kind=? AND r.row_key=o.row_key) AS refused FROM v2_session_facts o WHERE o.kind=? AND o.row_key>? ORDER BY o.row_key LIMIT ?",
                        &[
                            SqlParam::Text(KIND_OUTBOX_REFUSED.into()),
                            SqlParam::Text(KIND_OUTBOX.into()),
                            SqlParam::Blob(state.after.map_or_else(Vec::new, |seq| seq.to_be_bytes().to_vec())),
                            SqlParam::Integer(PENDING_BACKFILL_ROWS as i64),
                        ],
                    )
                    .map_err(storage_error)?;
                for row in &page {
                    if row.refused == 0 {
                        self.write_value(KIND_OUTBOX_PENDING, &row.row_key, Vec::new())?;
                    }
                }
                let next = PendingBackfill {
                    after: match page.last() {
                        Some(row) => Some(seq_from_key(&row.row_key)?),
                        None => state.after,
                    },
                    done: page.len() < PENDING_BACKFILL_ROWS,
                    clearing: false,
                };
                self.write_json(KIND_OUTBOX_PENDING_BACKFILL, &next)?;
                Ok(next.done)
            })
            .map_err(storage_error)?
    }

    fn read_value(
        &self,
        kind: &str,
        key: &[u8],
    ) -> std::result::Result<Option<Vec<u8>>, SessionRowsError> {
        let (rows, _) = self
            .sql
            .query_typed::<V2SessionValue>(
                "SELECT value FROM v2_session_facts WHERE kind=? AND row_key=?",
                &[SqlParam::Text(kind.into()), SqlParam::Blob(key.to_vec())],
            )
            .map_err(storage_error)?;
        Ok(rows.into_iter().next().map(|row| row.value))
    }

    fn write_value(
        &self,
        kind: &str,
        key: &[u8],
        value: Vec<u8>,
    ) -> std::result::Result<(), SessionRowsError> {
        self.sql
            .execute(
                "INSERT OR REPLACE INTO v2_session_facts(kind,row_key,value) VALUES(?,?,?)",
                &[
                    SqlParam::Text(kind.into()),
                    SqlParam::Blob(key.to_vec()),
                    SqlParam::Blob(value),
                ],
            )
            .map(|_| ())
            .map_err(storage_error)
    }

    fn delete_value(&self, kind: &str, key: &[u8]) -> std::result::Result<(), SessionRowsError> {
        self.sql
            .execute(
                "DELETE FROM v2_session_facts WHERE kind=? AND row_key=?",
                &[SqlParam::Text(kind.into()), SqlParam::Blob(key.to_vec())],
            )
            .map(|_| ())
            .map_err(storage_error)
    }

    fn read_json<T: for<'de> Deserialize<'de>>(
        &self,
        kind: &str,
    ) -> std::result::Result<Option<T>, SessionRowsError> {
        self.read_value(kind, &SINGLETON_KEY)?
            .map(|value| serde_json::from_slice(&value).map_err(storage_error))
            .transpose()
    }

    fn write_json<T: Serialize>(
        &self,
        kind: &str,
        value: &T,
    ) -> std::result::Result<(), SessionRowsError> {
        let value = serde_json::to_vec(value).map_err(storage_error)?;
        self.write_value(kind, &SINGLETON_KEY, value)
    }
}

impl<B: SqlBackend> SessionRows for SqlSessionRows<B> {
    fn cancelled_through(&self) -> std::result::Result<u64, SessionRowsError> {
        Ok(self.read_json("cancelled_through")?.unwrap_or(0))
    }
    fn attested_seq(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<u64>, SessionRowsError> {
        self.read_value("attested_seq", device)?
            .map(|bytes| {
                let value: [u8; 8] = bytes.try_into().map_err(|_| {
                    SessionRowsError::Storage("invalid attestation sequence".into())
                })?;
                Ok(u64::from_le_bytes(value))
            })
            .transpose()
    }
    fn last_cas_time(&self) -> std::result::Result<Option<u64>, SessionRowsError> {
        self.read_json("last_cas_time")
    }
    fn index_membership(
        &self,
        index_id: &[u8; 16],
    ) -> std::result::Result<Option<bool>, SessionRowsError> {
        self.read_value(KIND_INDEX_MEMBERSHIP, index_id)?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(storage_error))
            .transpose()
    }
    fn index_memberships(
        &self,
        ids: &[[u8; 16]],
    ) -> std::result::Result<Vec<Option<bool>>, SessionRowsError> {
        let mut found = std::collections::BTreeMap::new();
        for chunk in ids.chunks(crate::account_do::rows_sql::SQL_BIND_PARAM_CAP - 1) {
            let mut params = vec![SqlParam::Text(KIND_INDEX_MEMBERSHIP.into())];
            params.extend(chunk.iter().map(|id| SqlParam::Blob(id.to_vec())));
            let sql = format!(
                "SELECT row_key,value FROM v2_session_facts WHERE kind=? AND row_key IN ({})",
                vec!["?"; chunk.len()].join(",")
            );
            let (rows, _) = self
                .sql
                .query_typed::<V2SessionKeyedValue>(&sql, &params)
                .map_err(storage_error)?;
            for row in rows {
                let id = <[u8; 16]>::try_from(row.row_key)
                    .map_err(|_| storage_error("index membership key is not 16 bytes"))?;
                found.insert(
                    id,
                    serde_json::from_slice::<bool>(&row.value).map_err(storage_error)?,
                );
            }
        }
        Ok(ids.iter().map(|id| found.get(id).copied()).collect())
    }
    fn lease(&self) -> std::result::Result<Option<SessionLeaseRow>, SessionRowsError> {
        self.read_json(KIND_LEASE)
    }

    fn token_head(&self) -> std::result::Result<Option<SessionTokenHeadRow>, SessionRowsError> {
        self.read_json(KIND_TOKEN_HEAD)
    }
    fn header_interval(&self) -> std::result::Result<Vec<Vec<u8>>, SessionRowsError> {
        let (rows, _) = self
            .sql
            .query_typed::<V2SessionValue>(
                "SELECT value FROM v2_session_facts WHERE kind=? ORDER BY row_key LIMIT ?",
                &[
                    SqlParam::Text(KIND_HEADER.into()),
                    SqlParam::Integer(HEADER_INTERVAL_LIMIT as i64),
                ],
            )
            .map_err(storage_error)?;
        Ok(rows.into_iter().map(|row| row.value).collect())
    }
    fn fold_registers(&self) -> std::result::Result<(bool, Vec<[u8; 16]>), SessionRowsError> {
        Ok(self.read_json(KIND_FOLD)?.unwrap_or_default())
    }

    fn roots(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<SessionRootsRow>, SessionRowsError> {
        let Some(value) = self.read_value(KIND_ROOTS, device)? else {
            return Ok(None);
        };
        let (ids, remainder) = value.as_chunks::<16>();
        if !remainder.is_empty() {
            return Err(SessionRowsError::Storage(
                "session roots row is not a whole number of ids".into(),
            ));
        }
        let roots = ids.to_vec();
        Ok(Some(SessionRootsRow {
            device: *device,
            roots,
        }))
    }

    fn outbox(&self, seq: u64) -> std::result::Result<Option<SessionOutboxRow>, SessionRowsError> {
        Ok(self
            .read_value(KIND_OUTBOX, &seq.to_be_bytes())?
            .map(|payload| SessionOutboxRow::decode(seq, payload)))
    }

    fn pending_outbox_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> std::result::Result<Vec<SessionOutboxRow>, SessionRowsError> {
        let limit = SqlParam::Integer(i64::try_from(limit).map_err(storage_error)?);
        // Sequence keys are big-endian, so a key comparison is a sequence
        // comparison and the primary key serves the range. An empty key
        // sorts below every sequence.
        let after = SqlParam::Blob(after.map_or_else(Vec::new, |seq| seq.to_be_bytes().to_vec()));
        let (rows, _) = if self.pending_indexed {
            // Walks only pending entries, each joined to its stored entry by
            // key, so the work is bounded by `limit` however many refused
            // entries are kept. CROSS JOIN keeps the index as the outer loop.
            self.sql.query_typed::<V2SessionKeyedValue>(
                "SELECT o.row_key AS row_key, o.value AS value FROM v2_session_facts p CROSS JOIN v2_session_facts o ON o.kind=? AND o.row_key=p.row_key WHERE p.kind=? AND p.row_key>? ORDER BY p.row_key LIMIT ?",
                &[
                    SqlParam::Text(KIND_OUTBOX.into()),
                    SqlParam::Text(KIND_OUTBOX_PENDING.into()),
                    after,
                    limit,
                ],
            )
        } else {
            // Until the index covers every entry: skip refused entries one
            // by one, which passes over every refused entry before `limit`.
            self.sql.query_typed::<V2SessionKeyedValue>(
                "SELECT o.row_key AS row_key, o.value AS value FROM v2_session_facts o WHERE o.kind=? AND o.row_key>? AND NOT EXISTS (SELECT 1 FROM v2_session_facts r WHERE r.kind=? AND r.row_key=o.row_key) ORDER BY o.row_key LIMIT ?",
                &[
                    SqlParam::Text(KIND_OUTBOX.into()),
                    after,
                    SqlParam::Text(KIND_OUTBOX_REFUSED.into()),
                    limit,
                ],
            )
        }
        .map_err(storage_error)?;
        rows.into_iter()
            .map(|row| {
                Ok(SessionOutboxRow::decode(
                    seq_from_key(&row.row_key)?,
                    row.value,
                ))
            })
            .collect()
    }

    fn outbox_refusals(
        &self,
        limit: usize,
    ) -> std::result::Result<Vec<SessionOutboxRefusalRow>, SessionRowsError> {
        let (rows, _) = self
            .sql
            .query_typed::<V2SessionKeyedValue>(
                "SELECT row_key, value FROM v2_session_facts WHERE kind=? ORDER BY row_key LIMIT ?",
                &[
                    SqlParam::Text(KIND_OUTBOX_REFUSED.into()),
                    SqlParam::Integer(i64::try_from(limit).map_err(storage_error)?),
                ],
            )
            .map_err(storage_error)?;
        rows.into_iter()
            .map(|row| {
                Ok(SessionOutboxRefusalRow {
                    seq: seq_from_key(&row.row_key)?,
                    refusals: serde_json::from_slice(&row.value).map_err(storage_error)?,
                })
            })
            .collect()
    }

    fn identity(&self) -> std::result::Result<Option<SessionIdentity>, SessionRowsError> {
        self.read_json(KIND_IDENTITY)
    }

    fn outbox_sweep(&self) -> std::result::Result<OutboxSweep, SessionRowsError> {
        Ok(self.read_json(KIND_OUTBOX_SWEEP)?.unwrap_or_default())
    }

    fn outbox_holder_blocked(
        &self,
        epoch: u64,
        holder: &[u8; 16],
    ) -> std::result::Result<bool, SessionRowsError> {
        Ok(self
            .read_value(KIND_OUTBOX_BLOCKED, &outbox_blocked_key(epoch, holder))?
            .is_some())
    }

    fn outbox_any_holder_blocked(&self, epoch: u64) -> std::result::Result<bool, SessionRowsError> {
        let (rows, _) = self
            .sql
            .query_typed::<V2SessionValue>(
                "SELECT value FROM v2_session_facts WHERE kind=? AND row_key>=? AND row_key<=? LIMIT 1",
                &[
                    SqlParam::Text(KIND_OUTBOX_BLOCKED.into()),
                    SqlParam::Blob(outbox_blocked_key(epoch, &[0; 16])),
                    SqlParam::Blob(outbox_blocked_key(epoch, &[0xFF; 16])),
                ],
            )
            .map_err(storage_error)?;
        Ok(!rows.is_empty())
    }

    fn delivery_failures(&self) -> std::result::Result<u32, SessionRowsError> {
        Ok(self.read_json(KIND_DELIVERY)?.unwrap_or(0))
    }
    fn last_settled_token_seq(&self) -> std::result::Result<Option<u64>, SessionRowsError> {
        self.read_json(KIND_SETTLED)
    }

    fn attested_device_count(&self) -> std::result::Result<usize, SessionRowsError> {
        let (rows, _) = self
            .sql
            .query_typed::<V2SessionCount>(
                "SELECT COUNT(*) AS count FROM v2_session_facts WHERE kind=?",
                &[SqlParam::Text(KIND_ROOTS.into())],
            )
            .map_err(storage_error)?;
        let count = rows.first().and_then(|row| row.count).unwrap_or(0);
        usize::try_from(count).map_err(storage_error)
    }

    fn apply(&mut self, effects: &[SessionEffect]) -> std::result::Result<(), SessionRowsError> {
        let sql = Arc::clone(&self.sql);
        sql.atomic(|| {
        for effect in effects {
            match effect {
                SessionEffect::CancelCandidate { candidate_generation } => {
                    self.write_json("cancelled_through", &self.cancelled_through()?.max(*candidate_generation))?;
                }
                SessionEffect::PruneIndexMembership(keep) => {
                    // Completion evidence is retained only while the committed union can name it.
                    let keep = keep.iter().map(|id| hex(id)).collect::<Vec<_>>();
                    self.sql.execute("DELETE FROM v2_session_facts WHERE kind=? AND lower(hex(row_key)) NOT IN (SELECT value FROM json_each(?))", &[SqlParam::Text(KIND_INDEX_MEMBERSHIP.into()), SqlParam::Text(serde_json::to_string(&keep).map_err(storage_error)?)]).map_err(storage_error)?;
                }
                SessionEffect::SetIndexMembership {
                    index_id,
                    finalized,
                } => self.write_value(
                    KIND_INDEX_MEMBERSHIP,
                    index_id,
                    serde_json::to_vec(finalized).map_err(storage_error)?,
                )?,
                SessionEffect::SetLease(Some(row)) => self.write_json(KIND_LEASE, row)?,
                SessionEffect::SetLease(None) => self.delete_value(KIND_LEASE, &SINGLETON_KEY)?,
                SessionEffect::SetTokenHead(row) => {
                    self.write_json(KIND_TOKEN_HEAD, row)?;
                }
                SessionEffect::SetCasTime(now) => self.write_json("last_cas_time", now)?,
                SessionEffect::AppendHeader { seq, bytes } => {
                    self.write_value(KIND_HEADER, &seq.to_be_bytes(), bytes.clone())?
                }
                SessionEffect::AppendArchiveHeader {
                    archive_id,
                    ordinal,
                    bytes,
                } => {
                    let mut key = archive_id.to_vec();
                    key.extend_from_slice(&ordinal.to_be_bytes());
                    self.write_value(KIND_ARCHIVE_HEADER, &key, bytes.clone())?;
                }
                SessionEffect::RemoveArchive(id) => {
                    let mut start = id.to_vec();
                    start.extend_from_slice(&0u32.to_be_bytes());
                    let mut end = id.to_vec();
                    end.extend_from_slice(&u32::MAX.to_be_bytes());
                    self.sql.execute("DELETE FROM v2_session_facts WHERE kind=? AND row_key>=? AND row_key<=?", &[SqlParam::Text(KIND_ARCHIVE_HEADER.into()), SqlParam::Blob(start), SqlParam::Blob(end)]).map_err(storage_error)?;
                }
                SessionEffect::ClearHeaderInterval => {
                    self.sql
                        .execute(
                            "DELETE FROM v2_session_facts WHERE kind=?",
                            &[SqlParam::Text(KIND_HEADER.into())],
                        )
                        .map_err(storage_error)?;
                }
                SessionEffect::SetFoldRegisters {
                    last_cas_was_fold,
                    archive_ids,
                } => self.write_json(KIND_FOLD, &(*last_cas_was_fold, archive_ids))?,
                SessionEffect::SetRoots(row) => {
                    self.write_value(KIND_ROOTS, &row.device, row.roots.concat())?
                }
                SessionEffect::SetAttestedSeq { device, seq } => self.write_value("attested_seq", device, seq.to_le_bytes().to_vec())?,
                SessionEffect::SetOutbox(row) => {
                    let key = row.seq.to_be_bytes();
                    self.write_value(KIND_OUTBOX, &key, row.encode())?;
                }
                SessionEffect::DecideOutbox { seq, account_incarnation, blob_b3, refusals } => {
                    // An alarm can resume after purge and another enrollment has
                    // reused the sequence. Never acknowledge that newer entry.
                    if !outbox_decision_matches(self, *seq, *account_incarnation, *blob_b3)? {
                        return Ok(());
                    }
                    if superseded_candidate_refusal(self, *seq, refusals)? {
                        // Dropped without a refusal record, and without
                        // counting as settled.
                        self.delete_value(KIND_OUTBOX, &seq.to_be_bytes())?;
                        self.delete_value(KIND_OUTBOX_REFUSED, &seq.to_be_bytes())?;
                    } else if refusals.is_empty() {
                        self.delete_value(KIND_OUTBOX, &seq.to_be_bytes())?;
                        self.delete_value(KIND_OUTBOX_REFUSED, &seq.to_be_bytes())?;
                        let settled = self.last_settled_token_seq()?.map_or(*seq, |current| current.max(*seq));
                        self.write_json(KIND_SETTLED, &settled)?;
                    } else {
                        self.write_value(KIND_OUTBOX_REFUSED, &seq.to_be_bytes(), serde_json::to_vec(refusals).map_err(storage_error)?)?;
                    }
                }
                SessionEffect::RemoveOutbox(seq) => {
                    self.delete_value(KIND_OUTBOX, &seq.to_be_bytes())?;
                    self.delete_value(KIND_OUTBOX_REFUSED, &seq.to_be_bytes())?;
                    // The alarm applies this effect in its outbox transaction.
                    // A refusal keeps the entry and never reaches this branch.
                    let settled = self
                        .last_settled_token_seq()?
                        .map_or(*seq, |current| current.max(*seq));
                    self.write_json(KIND_SETTLED, &settled)?;
                }
                SessionEffect::SetIdentity(identity) => self.write_json(KIND_IDENTITY, identity)?,
                SessionEffect::SetOutboxRefusal(row) => {
                    self.write_value(
                        KIND_OUTBOX_REFUSED,
                        &row.seq.to_be_bytes(),
                        serde_json::to_vec(&row.refusals).map_err(storage_error)?,
                    )?;
                }
                SessionEffect::SetDeliveryFailures(0) => {
                    self.delete_value(KIND_DELIVERY, &SINGLETON_KEY)?
                }
                SessionEffect::SetDeliveryFailures(count) => {
                    self.write_json(KIND_DELIVERY, count)?
                }
                SessionEffect::SetOutboxSweep(sweep) if *sweep == OutboxSweep::default() => {
                    self.delete_value(KIND_OUTBOX_SWEEP, &SINGLETON_KEY)?
                }
                SessionEffect::SetOutboxSweep(sweep) => self.write_json(KIND_OUTBOX_SWEEP, sweep)?,
                SessionEffect::BlockOutboxHolder { epoch, holder } => self.write_value(
                    KIND_OUTBOX_BLOCKED,
                    &outbox_blocked_key(*epoch, holder),
                    Vec::new(),
                )?,
                SessionEffect::PruneOutboxBlocked { before_epoch } => {
                    // An 8-byte epoch sorts below every 24-byte key of that
                    // epoch and above every key of a lower one.
                    self.sql
                        .execute(
                            "DELETE FROM v2_session_facts WHERE kind=? AND row_key IN (SELECT row_key FROM v2_session_facts WHERE kind=? AND row_key<? ORDER BY row_key LIMIT ?)",
                            &[
                                SqlParam::Text(KIND_OUTBOX_BLOCKED.into()),
                                SqlParam::Text(KIND_OUTBOX_BLOCKED.into()),
                                SqlParam::Blob(before_epoch.to_be_bytes().to_vec()),
                                SqlParam::Integer(OUTBOX_BLOCKED_PRUNE_ROWS as i64),
                            ],
                        )
                        .map_err(storage_error)?;
                }
            }
        }
        Ok(())
        }).map_err(storage_error)?
    }
}

#[cfg(test)]
fn test_cas_request(
    holder: [u8; 16],
    term: u64,
    seq: u64,
    expected_seq: Option<u64>,
) -> SessionRequest {
    use engram_core::cloud::session_gateway::TokenCasRequest;
    use engram_core::cloud::token::{AncestryHeader, TokenBlob, TokenBody, TokenHints, TOKEN_FMT};
    use engram_core::envelope::{Encoding, ObjectContext, ObjectType};
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let body = TokenBody {
        fmt: TOKEN_FMT,
        account_id: [1; 16],
        session_ref: [2; 16],
        term,
        account_generation: 1,
        holder,
        token_seq: seq,
        predecessor_token_hash: [0; 32],
        control_head: [0; 32],
        lineage_id: [2; 16],
        last_seq: 0,
        fence_epoch: term,
        folded_commit: None,
        tails: vec![],
        hints: TokenHints {
            segment_id: [0; 16],
            end_offset: 0,
            end_hash: [0; 32],
        },
    };
    let mut object_id = [1; 16];
    object_id[8..].copy_from_slice(&seq.to_le_bytes());
    let blob = TokenBlob::seal(
        object_id,
        &[8; 32],
        &ObjectContext {
            account_id: [1; 16],
            keyset_id: [3; 16],
            object_id,
            object_type: ObjectType::Token,
            key_epoch: 0,
            encoding: Encoding::Raw,
        },
        &[9; 24],
        &body.sign(&key).unwrap(),
    )
    .unwrap();
    let header = AncestryHeader::sign(
        body.header_body_with_predecessor_hash([0; 32]).unwrap(),
        blob.wire_b3(),
        None,
        &key,
    )
    .unwrap();
    let blob_b3 = blob.wire_b3();
    let header_hash = header.hash().unwrap();
    let outbox_payload = TokenCasRequest {
        expected_term: term,
        expected_blob_b3: [0; 32],
        new_blob: blob,
        ancestry_header: header,
        fold_marker: None,
        protected_union: vec![],
    }
    .encode()
    .unwrap();
    SessionRequest::TokenHeadCas {
        account_incarnation: [1; 16],
        candidate_generation: seq + 1,
        object_id,
        holder,
        term,
        expected_seq,
        seq,
        blob_b3,
        header_hash,
        outbox_payload,
    }
}

#[cfg(test)]
mod v2_row_tests {
    use super::{
        process_session_request, MemSessionRows, SessionRequest, SessionRows, SessionRowsError,
    };

    #[test]
    fn device_attestation_sequence_refuses_an_older_root_set() {
        let mut rows = MemSessionRows::default();
        for (seq, root) in [(1, [1; 16]), (2, [2; 16])] {
            let effects = process_session_request(
                &rows,
                SessionRequest::SessionRootsAttest {
                    device: [3; 16],
                    roots: vec![root],
                    token_seq: seq,
                },
                1,
            )
            .unwrap();
            rows.apply(&effects).unwrap();
        }
        assert_eq!(
            process_session_request(
                &rows,
                SessionRequest::SessionRootsAttest {
                    device: [3; 16],
                    roots: vec![[1; 16]],
                    token_seq: 1
                },
                1
            ),
            Err(SessionRowsError::Conflict("session_attestation_stale"))
        );
        assert_eq!(rows.roots(&[3; 16]).unwrap().unwrap().roots, vec![[2; 16]]);
    }

    #[test]
    fn released_lease_keeps_fencing_term_for_readback_and_successor() {
        let mut rows = MemSessionRows::default();
        for request in [
            SessionRequest::LeaseAcquire {
                acquire_id: [1; 16],
                holder: [2; 16],
                force: false,
                expires_at: 60_001,
            },
            SessionRequest::LeaseRelease {
                holder: [2; 16],
                term: 1,
            },
        ] {
            let effects = process_session_request(&rows, request, 1).unwrap();
            rows.apply(&effects).unwrap();
        }
        let read = super::lease_status(&rows, 1, None, false).unwrap();
        assert_eq!(
            read["term"], 1,
            "release readback must identify the released term"
        );
        assert_eq!(read["unexpired"], false);
        let effects = process_session_request(
            &rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [3; 16],
                holder: [4; 16],
                force: false,
                expires_at: 60_002,
            },
            2,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(
            super::lease_status(&rows, 2, None, false).unwrap()["term"],
            2
        );
    }

    #[test]
    fn empty_session_exposes_fold_registers() {
        let rows = MemSessionRows::default();
        let status = super::lease_status(&rows, 1, None, false).unwrap();
        assert_eq!(status["headerInterval"], serde_json::json!([]));
        assert_eq!(status["cumulativeArchiveIndex"], serde_json::json!([]));
        assert_eq!(status["lastCasWasFold"], serde_json::json!(false));
    }

    #[test]
    fn session_rows_apply_lease_token_roots_and_outbox_atomically() {
        let mut rows = MemSessionRows::default();
        let effects = process_session_request(
            &rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [9; 16],
                holder: [1; 16],
                expires_at: 100,
                force: false,
            },
            1,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        let effects =
            process_session_request(&rows, super::test_cas_request([1; 16], 1, 0, None), 2)
                .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.token_head().unwrap().unwrap().seq, 0);
        let SessionRequest::TokenHeadCas { outbox_payload, .. } =
            super::test_cas_request([1; 16], 1, 0, None)
        else {
            unreachable!()
        };
        assert_eq!(rows.outbox(0).unwrap().unwrap().payload, outbox_payload);

        let effects = process_session_request(
            &rows,
            SessionRequest::SessionRootsAttest {
                token_seq: 0,
                device: [5; 16],
                roots: vec![[7; 16], [6; 16], [7; 16]],
            },
            2,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(
            rows.roots(&[5; 16]).unwrap().unwrap().roots,
            vec![[6; 16], [7; 16]]
        );
        assert_eq!(
            process_session_request(
                &rows,
                SessionRequest::TokenHeadCas {
                    account_incarnation: [1; 16],
                    candidate_generation: 1,
                    object_id: [10; 16],
                    holder: [1; 16],
                    term: 1,
                    expected_seq: None,
                    seq: 0,
                    blob_b3: [8; 32],
                    header_hash: [9; 32],
                    outbox_payload: vec![],
                },
                3,
            ),
            Err(SessionRowsError::Conflict("token_head_mismatch"))
        );
    }
}

/// The SQL rows are checked against the in-memory oracle over a real SQLite
/// database, and the per-fact layout is checked for its caps, its largest
/// stored value, and the independence of a lease read from the outbox.
#[cfg(test)]
pub(crate) mod sql_fact_row_tests {
    use super::{
        delivery_retry_delay, drain_outbox, lease_status, outbox_plan, process_session_request,
        AlarmNext, DeliveryOutcome, MemSessionRows, OutboxRefusal, OutboxSweep, PreparedEntry,
        SessionEffect, SessionIdentity, SessionOutboxRefusalRow, SessionOutboxRow, SessionRequest,
        SessionRows, SessionRowsError, SessionTokenHeadRow, SettleDelivery, SqlSessionRows,
        OUTBOX_DELIVERY_PAGE, OUTBOX_SCAN_ROWS,
    };
    use crate::account_do::rows_sql::{SqlBackend, SqlParam};
    use engram_core::cloud::gateway::SESSION_ATTEST_DEVICE_CAP;
    use engram_core::cloud::token::{MAX_PROTECTED_UNION, MAX_TOKEN_BLOB_BYTES};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    #[test]
    fn token_update_floor_survives_sql_row_reconstruction() {
        let (backend, mut rows) = sql_rows();
        step(
            &mut rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [1; 16],
                holder: [2; 16],
                expires_at: 60_000,
                force: false,
            },
            0,
        )
        .unwrap();
        step(
            &mut rows,
            super::test_cas_request([2; 16], 1, 1, None),
            1_000,
        )
        .unwrap();
        let mut restored = SqlSessionRows::new(backend).unwrap();
        let next = super::test_cas_request([2; 16], 1, 2, Some(1));
        let result = step(&mut restored, next.clone(), 1_001);
        assert_eq!(
            result,
            Err(SessionRowsError::BatchFloor {
                retry_after_do_ms: 249
            })
        );
        assert_eq!(restored.token_head().unwrap().unwrap().seq, 1);
        assert!(step(&mut restored, next, 1_250).is_ok());
    }

    /// SQLite backend that also reports how much work each query did: the
    /// virtual-machine steps SQLite ran and the bytes it returned.
    pub(crate) struct Sqlite {
        connection: Mutex<rusqlite::Connection>,
        vm_steps: AtomicU64,
        bytes_returned: AtomicU64,
    }

    impl Sqlite {
        fn open() -> Arc<Self> {
            Arc::new(Self {
                connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
                vm_steps: AtomicU64::new(0),
                bytes_returned: AtomicU64::new(0),
            })
        }

        fn work(&self) -> (u64, u64) {
            (
                self.vm_steps.load(Ordering::SeqCst),
                self.bytes_returned.load(Ordering::SeqCst),
            )
        }

        fn largest_value(&self, kind: Option<&str>) -> i64 {
            let connection = self.connection.lock().unwrap();
            match kind {
                Some(kind) => connection.query_row(
                    "SELECT MAX(LENGTH(value)) FROM v2_session_facts WHERE kind=?",
                    [kind],
                    |row| row.get(0),
                ),
                None => connection.query_row(
                    "SELECT MAX(LENGTH(value)) FROM v2_session_facts",
                    [],
                    |row| row.get(0),
                ),
            }
            .unwrap()
        }
    }

    fn sql_value(value: &SqlParam) -> rusqlite::types::Value {
        match value {
            SqlParam::Integer(value) => (*value).into(),
            SqlParam::Text(value) => value.clone().into(),
            SqlParam::Blob(value) => value.clone().into(),
            SqlParam::Boolean(value) => i64::from(*value).into(),
            SqlParam::Null => rusqlite::types::Value::Null,
        }
    }

    impl SqlBackend for Sqlite {
        fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
            self.connection
                .lock()
                .unwrap()
                .execute(
                    sql,
                    rusqlite::params_from_iter(params.iter().map(sql_value)),
                )
                .map(|count| count as u64)
                .map_err(|error| error.to_string())
        }

        fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
            let connection = self.connection.lock().unwrap();
            let mut statement = connection.prepare(sql).map_err(|error| error.to_string())?;
            let names = statement
                .column_names()
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>();
            let mut returned = 0u64;
            let rows = statement
                .query_map(
                    rusqlite::params_from_iter(params.iter().map(sql_value)),
                    |row| {
                        let mut object = serde_json::Map::new();
                        let mut bytes = 0u64;
                        for (index, name) in names.iter().enumerate() {
                            let value = match row.get_ref(index)? {
                                rusqlite::types::ValueRef::Null => serde_json::Value::Null,
                                rusqlite::types::ValueRef::Integer(value) => value.into(),
                                rusqlite::types::ValueRef::Real(value) => {
                                    serde_json::json!(value)
                                }
                                rusqlite::types::ValueRef::Text(value) => {
                                    bytes += value.len() as u64;
                                    String::from_utf8_lossy(value).into_owned().into()
                                }
                                rusqlite::types::ValueRef::Blob(value) => {
                                    bytes += value.len() as u64;
                                    serde_json::json!(value)
                                }
                            };
                            object.insert(name.clone(), value);
                        }
                        Ok((serde_json::to_vec(&object).unwrap(), bytes))
                    },
                )
                .map_err(|error| error.to_string())?
                .map(|row| {
                    row.map(|(encoded, bytes)| {
                        returned += bytes;
                        encoded
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            let steps = statement.get_status(rusqlite::StatementStatus::VmStep);
            self.vm_steps.fetch_add(steps as u64, Ordering::SeqCst);
            self.bytes_returned.fetch_add(returned, Ordering::SeqCst);
            Ok(rows)
        }

        fn query_typed<T: for<'de> serde::Deserialize<'de>>(
            &self,
            sql: &str,
            params: &[SqlParam],
        ) -> Result<(Vec<T>, usize), String> {
            let raw = self.query_rows(sql, params)?;
            let count = raw.len();
            let decoded = raw
                .iter()
                .map(|row| serde_json::from_slice(row).map_err(|error| error.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((decoded, count))
        }
    }

    pub(crate) fn sql_rows() -> (Arc<Sqlite>, SqlSessionRows<Sqlite>) {
        let backend = Sqlite::open();
        let rows = SqlSessionRows::new(Arc::clone(&backend)).unwrap();
        (backend, rows)
    }

    fn step(
        rows: &mut impl SessionRows,
        request: SessionRequest,
        now: u64,
    ) -> Result<(), SessionRowsError> {
        let effects = process_session_request(rows, request, now)?;
        rows.apply(&effects)
    }

    fn device(index: usize) -> [u8; 16] {
        let mut id = [0xD0; 16];
        id[..8].copy_from_slice(&(index as u64).to_be_bytes());
        id
    }

    fn root(index: usize) -> [u8; 16] {
        let mut id = [0x70; 16];
        id[8..].copy_from_slice(&(index as u64).to_be_bytes());
        id
    }

    fn attest(device: [u8; 16], roots: usize) -> SessionRequest {
        SessionRequest::SessionRootsAttest {
            token_seq: 0,
            device,
            roots: (0..roots).map(root).collect(),
        }
    }

    /// A small deterministic generator, so a failing trace replays exactly.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    /// Draw a request over a small domain of holders, devices and sequence
    /// numbers. Half of the lease and CAS draws reuse the current lease and
    /// head, so successful transitions are common rather than accidental.
    fn draw(rng: &mut Lcg, rows: &MemSessionRows, now: u64) -> SessionRequest {
        let lease = rows.lease.clone();
        let head_seq = rows.token_head.as_ref().map(|head| head.seq);
        let holder = |rng: &mut Lcg| [rng.below(3) as u8; 16];
        let current = rng.below(2) == 0;
        match rng.below(7) {
            0 => SessionRequest::LeaseAcquire {
                acquire_id: [rng.below(4) as u8; 16],
                holder: holder(rng),
                expires_at: now + rng.below(40),
                force: rng.below(3) == 0,
            },
            1 => SessionRequest::LeaseRead {
                device: Some([rng.below(4) as u8; 16]),
            },
            2 => SessionRequest::LeaseRenew {
                holder: lease
                    .as_ref()
                    .filter(|_| current)
                    .map_or_else(|| holder(rng), |lease| lease.holder),
                term: lease
                    .as_ref()
                    .filter(|_| current)
                    .map_or_else(|| rng.below(4), |lease| lease.term),
                expires_at: now + rng.below(60),
            },
            3 => SessionRequest::LeaseRelease {
                holder: lease
                    .as_ref()
                    .filter(|_| current)
                    .map_or_else(|| holder(rng), |lease| lease.holder),
                term: lease
                    .as_ref()
                    .filter(|_| current)
                    .map_or_else(|| rng.below(4), |lease| lease.term),
            },
            4 => {
                let expected_seq = if current {
                    head_seq
                } else {
                    [None, Some(rng.below(5))][rng.below(2) as usize]
                };
                let seq = if current {
                    expected_seq.map_or(0, |seq| seq + 1)
                } else {
                    rng.below(6)
                };
                super::test_cas_request(
                    lease
                        .as_ref()
                        .filter(|_| current)
                        .map_or_else(|| holder(rng), |lease| lease.holder),
                    lease
                        .as_ref()
                        .filter(|_| current)
                        .map_or_else(|| rng.below(4), |lease| lease.term),
                    seq,
                    expected_seq,
                )
            }
            5 => SessionRequest::SessionRootsAttest {
                token_seq: 0,
                device: [rng.below(4) as u8; 16],
                roots: (0..rng.below(5))
                    .map(|_| [rng.below(6) as u8; 16])
                    .collect(),
            },
            _ => SessionRequest::OutboxRead,
        }
    }

    #[test]
    fn membership_facts_persist_and_delayed_declaration_cannot_unfinalize() {
        let (_, mut rows) = sql_rows();
        let index_id = [93; 16];
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id,
                finalized: false,
            },
            1,
        )
        .unwrap();
        assert_eq!(rows.index_membership(&index_id).unwrap(), Some(false));
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id,
                finalized: true,
            },
            2,
        )
        .unwrap();
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id,
                finalized: false,
            },
            3,
        )
        .unwrap();
        assert_eq!(rows.index_membership(&index_id).unwrap(), Some(true));
        assert_eq!(rows.index_membership(&[94; 16]).unwrap(), None);
    }

    #[test]
    fn interrupted_membership_refuses_omitted_index_cas_then_retry_finalizes() {
        use engram_core::cloud::session_gateway::TokenCasRequest;
        let (_, mut rows) = sql_rows();
        let holder = [5; 16];
        let index_id = [93; 16];
        step(
            &mut rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [1; 16],
                holder,
                expires_at: 100,
                force: false,
            },
            1,
        )
        .unwrap();
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id,
                finalized: false,
            },
            1,
        )
        .unwrap();
        let mut cas = super::test_cas_request(holder, 1, 1, None);
        if let SessionRequest::TokenHeadCas { outbox_payload, .. } = &mut cas {
            let mut payload = TokenCasRequest::decode_with_optional_ack(outbox_payload).unwrap();
            payload.protected_union.push(index_id);
            *outbox_payload = payload.encode().unwrap();
        }
        assert_eq!(
            step(&mut rows, cas.clone(), 2),
            Err(SessionRowsError::Conflict("index_membership_unrecorded"))
        );
        assert!(rows.token_head().unwrap().is_none());
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id,
                finalized: false,
            },
            2,
        )
        .unwrap();
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id,
                finalized: true,
            },
            2,
        )
        .unwrap();
        step(&mut rows, cas, 3).unwrap();
        assert_eq!(rows.token_head().unwrap().unwrap().seq, 1);
    }

    #[test]
    fn cas_explicit_index_list_must_be_in_the_protected_union() {
        use engram_core::cloud::session_gateway::TokenCasRequest;
        let (_, mut rows) = sql_rows();
        let holder = [5; 16];
        step(
            &mut rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [1; 16],
                holder,
                expires_at: 100,
                force: false,
            },
            1,
        )
        .unwrap();
        let mut cas = super::test_cas_request(holder, 1, 1, None);
        if let SessionRequest::TokenHeadCas { outbox_payload, .. } = &mut cas {
            let payload = TokenCasRequest::decode_with_optional_ack(outbox_payload).unwrap();
            *outbox_payload = payload.encode_with_index_ids(&[[93; 16]]).unwrap();
        }
        assert_eq!(
            step(&mut rows, cas.clone(), 2),
            Err(SessionRowsError::Conflict("index_not_in_protected_union"))
        );
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id: [93; 16],
                finalized: true,
            },
            2,
        )
        .unwrap();
        assert_eq!(
            step(&mut rows, cas.clone(), 3),
            Err(SessionRowsError::Conflict("index_not_in_protected_union"))
        );
        assert!(rows.token_head().unwrap().is_none());
        if let SessionRequest::TokenHeadCas { outbox_payload, .. } = &mut cas {
            let mut payload = TokenCasRequest::decode_with_optional_ack(outbox_payload).unwrap();
            payload.protected_union.push([93; 16]);
            *outbox_payload = payload.encode_with_index_ids(&[[93; 16]]).unwrap();
        }
        step(&mut rows, cas, 4).unwrap();
        let plan = super::outbox_plan(
            &rows,
            &super::SessionIdentity {
                account: "11".repeat(16),
                session_ref: [2; 16],
            },
        )
        .unwrap();
        assert!(
            matches!(&plan.entries[0], super::PreparedEntry::Deliver(delivery) if delivery.index_ids == vec![[93; 16]])
        );
    }

    #[test]
    fn oversized_roots_are_refused_before_any_membership_read() {
        let (backend, mut rows) = sql_rows();
        let before = backend.work();
        assert_eq!(
            step(&mut rows, attest(device(0), MAX_PROTECTED_UNION + 1), 1),
            Err(SessionRowsError::Conflict(
                "session_attest_roots_cap_exceeded"
            ))
        );
        assert_eq!(
            backend.work(),
            before,
            "oversized roots must cause no SQL reads"
        );
    }

    #[test]
    fn committed_union_prunes_membership_and_repush_restores_reuse() {
        use engram_core::cloud::session_gateway::TokenCasRequest;
        let (_, mut rows) = sql_rows();
        rows.apply(&[SessionEffect::SetLease(Some(super::SessionLeaseRow {
            acquire_id: [1; 16],
            holder: [5; 16],
            term: 1,
            expires_at: 1_000,
        }))])
        .unwrap();
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id: [93; 16],
                finalized: true,
            },
            1,
        )
        .unwrap();
        step(&mut rows, super::test_cas_request([5; 16], 1, 1, None), 2).unwrap();
        assert_eq!(rows.index_membership(&[93; 16]).unwrap(), None);
        let mut cas = super::test_cas_request([5; 16], 1, 2, Some(1));
        if let SessionRequest::TokenHeadCas { outbox_payload, .. } = &mut cas {
            let mut request = TokenCasRequest::decode_with_optional_ack(outbox_payload).unwrap();
            request.protected_union = vec![[93; 16]];
            *outbox_payload = request.encode_with_index_ids(&[[93; 16]]).unwrap();
        }
        assert_eq!(
            step(&mut rows, cas.clone(), 3),
            Err(SessionRowsError::Conflict("index_membership_unknown"))
        );
        step(
            &mut rows,
            SessionRequest::IndexMembership {
                index_id: [93; 16],
                finalized: true,
            },
            3,
        )
        .unwrap();
        step(&mut rows, cas, 252).unwrap();
        assert_eq!(rows.index_membership(&[93; 16]).unwrap(), Some(true));
    }

    #[test]
    fn sql_fact_rows_follow_the_in_memory_oracle_on_every_trace() {
        // Per request kind: how many were accepted and how many refused, so the
        // traces are shown to reach both outcomes rather than only refusals.
        let mut outcomes = std::collections::BTreeMap::<String, (u32, u32)>::new();
        for seed in 0..40u64 {
            let mut rng = Lcg(seed);
            let mut mem = MemSessionRows::default();
            let (_backend, mut sql) = sql_rows();
            let mut now = 1;
            for index in 0..200 {
                now += rng.below(10);
                let request = draw(&mut rng, &mem, now);
                let expected = step(&mut mem, request.clone(), now);
                let observed = step(&mut sql, request.clone(), now);
                assert_eq!(observed, expected, "seed {seed} step {index}: {request:?}");
                let kind = format!("{request:?}");
                let kind = kind.split([' ', '{']).next().unwrap_or_default().to_owned();
                let tally = outcomes.entry(kind).or_default();
                if observed.is_ok() {
                    tally.0 += 1;
                } else {
                    tally.1 += 1;
                }
                for probe in 0..4u8 {
                    assert_eq!(
                        lease_status(&sql, now, Some([probe; 16]), true),
                        lease_status(&mem, now, Some([probe; 16]), true),
                        "seed {seed} step {index}: status for device {probe}"
                    );
                }
                for seq in 0..8 {
                    assert_eq!(sql.outbox(seq), mem.outbox(seq), "seed {seed} step {index}");
                }
                assert_eq!(
                    sql.attested_device_count(),
                    mem.attested_device_count(),
                    "seed {seed} step {index}"
                );
            }
        }
        for kind in ["LeaseAcquire", "LeaseRenew", "LeaseRelease", "TokenHeadCas"] {
            let (accepted, refused) = outcomes.get(kind).copied().unwrap_or_default();
            assert!(
                accepted > 0 && refused > 0,
                "{kind}: {accepted} accepted, {refused} refused"
            );
        }
        assert!(outcomes["SessionRootsAttest"].0 > 0);
        assert!(outcomes["LeaseRead"].0 > 0);
        assert!(outcomes["OutboxRead"].0 > 0);
    }

    fn device_cap_refuses_the_next_new_device(rows: &mut impl SessionRows) {
        for index in 0..SESSION_ATTEST_DEVICE_CAP {
            step(rows, attest(device(index), 1), 1).unwrap();
        }
        assert_eq!(
            step(rows, attest(device(SESSION_ATTEST_DEVICE_CAP), 1), 1),
            Err(SessionRowsError::Conflict(
                "session_attest_device_cap_exceeded"
            ))
        );
        assert_eq!(rows.roots(&device(SESSION_ATTEST_DEVICE_CAP)), Ok(None));
        // A device already counted may still replace its own set at the cap.
        step(rows, attest(device(0), 3), 1).unwrap();
        assert_eq!(rows.roots(&device(0)).unwrap().unwrap().roots.len(), 3);
        assert_eq!(rows.attested_device_count(), Ok(SESSION_ATTEST_DEVICE_CAP));
    }

    #[test]
    fn attest_device_cap_refuses_the_next_new_device_by_name() {
        device_cap_refuses_the_next_new_device(&mut MemSessionRows::default());
        device_cap_refuses_the_next_new_device(&mut sql_rows().1);
    }

    fn roots_cap_refuses_one_root_over(rows: &mut impl SessionRows) {
        step(rows, attest(device(0), MAX_PROTECTED_UNION), 1).unwrap();
        assert_eq!(
            step(rows, attest(device(0), MAX_PROTECTED_UNION + 1), 1),
            Err(SessionRowsError::Conflict(
                "session_attest_roots_cap_exceeded"
            ))
        );
        assert_eq!(
            step(rows, attest(device(1), MAX_PROTECTED_UNION + 1), 1),
            Err(SessionRowsError::Conflict(
                "session_attest_roots_cap_exceeded"
            ))
        );
        assert_eq!(
            rows.roots(&device(0)).unwrap().unwrap().roots.len(),
            MAX_PROTECTED_UNION
        );
        assert_eq!(rows.roots(&device(1)), Ok(None));
        // Duplicates collapse before the cap is applied.
        let mut roots: Vec<[u8; 16]> = (0..MAX_PROTECTED_UNION).map(root).collect();
        roots.push(root(0));
        step(
            rows,
            SessionRequest::SessionRootsAttest {
                token_seq: 0,
                device: device(2),
                roots,
            },
            1,
        )
        .unwrap();
    }

    #[test]
    fn sql_and_memory_fold_registers_match_past_513_folds() {
        use engram_core::cloud::session_gateway::TokenCasRequest;
        use engram_core::cloud::token::{AncestryHeader, FoldMarker, ObjRef};
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let mut memory = MemSessionRows::default();
        let (_, mut sql) = sql_rows();
        for rows in [
            &mut memory as &mut dyn SessionRows,
            &mut sql as &mut dyn SessionRows,
        ] {
            rows.apply(&[SessionEffect::SetLease(Some(super::SessionLeaseRow {
                acquire_id: [8; 16],
                holder: [1; 16],
                term: 1,
                expires_at: 5_000_000,
            }))])
            .unwrap();
        }
        let mut predecessor_blob = [0; 32];
        let mut predecessor_header = [0; 32];
        for seq in 1..=600u64 {
            let SessionRequest::TokenHeadCas {
                object_id,
                blob_b3,
                outbox_payload,
                ..
            } = super::test_cas_request([1; 16], 1, seq, (seq > 1).then_some(seq - 1))
            else {
                unreachable!()
            };
            let mut request = TokenCasRequest::decode_with_optional_ack(&outbox_payload).unwrap();
            request.expected_blob_b3 = predecessor_blob;
            request.ancestry_header.body.predecessor_header_hash = predecessor_header;
            let mut archive_id = [0xA0; 16];
            archive_id[8..].copy_from_slice(&seq.to_le_bytes());
            if seq > 1 {
                let archive = ObjRef {
                    object_id: archive_id,
                    digest: [1; 32],
                    encoding_id: 0,
                    key_epoch: 0,
                    raw_len: 1,
                    wire_len: 1,
                    wire_b3: [1; 32],
                };
                request.fold_marker =
                    Some(FoldMarker::new(archive.clone(), vec![archive]).unwrap());
                request.protected_union = vec![archive_id];
            }
            request.ancestry_header = AncestryHeader::sign(
                request.ancestry_header.body.clone(),
                blob_b3,
                request.fold_marker.as_ref(),
                &key,
            )
            .unwrap();
            let payload = request.encode().unwrap();
            predecessor_blob = blob_b3;
            predecessor_header = request.ancestry_header.hash().unwrap();
            let row_request = SessionRequest::TokenHeadCas {
                account_incarnation: [1; 16],
                candidate_generation: seq + 1,
                object_id,
                holder: [1; 16],
                term: 1,
                expected_seq: (seq > 1).then_some(seq - 1),
                seq,
                blob_b3,
                header_hash: predecessor_header,
                outbox_payload: payload,
            };
            // An unrelated finalized fact must not accumulate after each committed union replaces it.
            let stale = root(seq as usize);
            for rows in [
                &mut memory as &mut dyn SessionRows,
                &mut sql as &mut dyn SessionRows,
            ] {
                rows.apply(&[SessionEffect::SetIndexMembership {
                    index_id: stale,
                    finalized: true,
                }])
                .unwrap();
            }
            step(&mut memory, row_request.clone(), seq * 2500).unwrap();
            step(&mut sql, row_request, seq * 2500).unwrap();
            assert_eq!(memory.index_membership(&stale).unwrap(), None);
            assert_eq!(
                sql.index_membership(&stale).unwrap(),
                None,
                "membership facts remain bounded across folds"
            );
            assert!(memory.index_membership.len() <= 1);
            let (stored, _) = sql
                .sql
                .query_typed::<super::V2SessionValue>(
                    "SELECT value FROM v2_session_facts WHERE kind=?",
                    &[SqlParam::Text(super::KIND_INDEX_MEMBERSHIP.into())],
                )
                .unwrap();
            assert!(stored.len() <= 1);
            let memory_status = lease_status(&memory, seq * 2500, None, false).unwrap();
            let sql_status = lease_status(&sql, seq * 2500, None, false).unwrap();
            assert_eq!(sql_status, memory_status);
            assert_eq!(sql_status["lastCasWasFold"], seq > 1);
            assert_eq!(
                sql_status["cumulativeArchiveIndex"],
                if seq > 1 {
                    serde_json::json!([super::hex(&archive_id)])
                } else {
                    serde_json::json!([])
                }
            );
            // Each fold replaces, rather than appends to, the interval. This
            // remains true after hundreds of rollovers and bounds storage.
            assert!(sql_status["headerInterval"].as_array().unwrap().len() <= 1);
            assert!(memory.archives.len() <= 1);
        }
    }

    #[test]
    fn attest_roots_cap_refuses_one_root_over_by_name() {
        roots_cap_refuses_one_root_over(&mut MemSessionRows::default());
        roots_cap_refuses_one_root_over(&mut sql_rows().1);
    }

    /// The largest outbox payload a real writer sends: an encoded token CAS
    /// request carrying a maximal token blob and a maximal protected union,
    /// plus headroom for its fixed fields.
    const LARGE_OUTBOX_PAYLOAD: usize = MAX_TOKEN_BLOB_BYTES + MAX_PROTECTED_UNION * 16 + 1024;

    #[test]
    fn a_session_at_the_caps_keeps_every_stored_value_far_below_two_megabytes() {
        let (backend, mut rows) = sql_rows();
        step(
            &mut rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [1; 16],
                holder: [2; 16],
                expires_at: 60_000,
                force: false,
            },
            1,
        )
        .unwrap();
        for seq in 0..32u64 {
            step(
                &mut rows,
                super::test_cas_request([2; 16], 1, seq, seq.checked_sub(1)),
                2 + seq * 250,
            )
            .unwrap();
            // Payload size is a storage-layout probe, independent of the
            // valid header used to exercise the CAS transition above.
            rows.apply(&[SessionEffect::SetOutbox(SessionOutboxRow {
                account_incarnation: [1; 16],
                blob_b3: [2; 32],
                seq,
                payload: vec![0xAB; LARGE_OUTBOX_PAYLOAD],
            })])
            .unwrap();
        }
        for index in 0..SESSION_ATTEST_DEVICE_CAP {
            step(&mut rows, attest(device(index), MAX_PROTECTED_UNION), 2).unwrap();
        }
        // One device's root row is its ids and nothing else: 8 KiB at the cap.
        assert_eq!(
            backend.largest_value(Some("roots")),
            (MAX_PROTECTED_UNION * 16) as i64
        );
        // Every outbox entry is its own row, so thirty-two of them never add up
        // into one value; the largest value is one payload and its fixed-size
        // enrollment/candidate binding envelope.
        assert_eq!(
            backend.largest_value(None),
            (LARGE_OUTBOX_PAYLOAD + 64) as i64
        );
        assert!(backend.largest_value(None) < 2_000_000 / 16);
    }

    #[test]
    fn a_lease_read_does_the_same_work_however_many_outbox_rows_exist() {
        let (backend, mut rows) = sql_rows();
        step(
            &mut rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [1; 16],
                holder: [2; 16],
                expires_at: 1_000,
                force: false,
            },
            1,
        )
        .unwrap();
        step(&mut rows, attest(device(0), 4), 1).unwrap();
        let read = |rows: &SqlSessionRows<Sqlite>| {
            let before = backend.work();
            let effects = process_session_request(
                rows,
                SessionRequest::LeaseRead {
                    device: Some(device(0)),
                },
                2,
            )
            .unwrap();
            assert!(effects.is_empty());
            let status = lease_status(rows, 2, Some(device(0)), false).unwrap();
            let after = backend.work();
            (status, after.0 - before.0, after.1 - before.1)
        };
        let (status_without_outbox, steps_without_outbox, bytes_without_outbox) = read(&rows);

        let effects: Vec<SessionEffect> = (0..1_000u64)
            .map(|seq| {
                SessionEffect::SetOutbox(SessionOutboxRow {
                    account_incarnation: [1; 16],
                    blob_b3: [2; 32],
                    seq,
                    payload: vec![0xCD; 4096],
                })
            })
            .collect();
        rows.apply(&effects).unwrap();
        let (status_with_outbox, steps_with_outbox, bytes_with_outbox) = read(&rows);

        assert_eq!(status_with_outbox, status_without_outbox);
        assert_eq!(steps_with_outbox, steps_without_outbox);
        assert_eq!(bytes_with_outbox, bytes_without_outbox);
    }

    /// A token CAS body as the writer stores it in the outbox: the encoded
    /// request plus its acknowledgement trailer.
    fn token_payload(session_ref: [u8; 16], holder: [u8; 16], union: Vec<[u8; 16]>) -> Vec<u8> {
        use engram_core::cloud::session_gateway::TokenCasRequest;
        use engram_core::cloud::token::{
            AncestryHeader, TokenBlob, TokenBody, TokenHints, TOKEN_FMT,
        };
        use engram_core::envelope::{Encoding, ObjectContext, ObjectType};
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let body = TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref,
            term: 1,
            account_generation: 1,
            holder,
            token_seq: 1,
            predecessor_token_hash: [0; 32],
            control_head: [4; 32],
            lineage_id: [5; 16],
            last_seq: 10,
            fence_epoch: 1,
            folded_commit: None,
            tails: Vec::new(),
            hints: TokenHints {
                segment_id: [6; 16],
                end_offset: 10,
                end_hash: [7; 32],
            },
        };
        let signed = body.sign(&key).unwrap();
        let object_id = [9; 16];
        let context = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 1,
            object_type: ObjectType::Token,
            object_id,
            encoding: Encoding::Raw,
        };
        let blob = TokenBlob::seal(object_id, &[0; 32], &context, &[8; 24], &signed).unwrap();
        let header = AncestryHeader::sign(
            body.header_body_with_predecessor_hash([0; 32]).unwrap(),
            blob.wire_b3(),
            None,
            &key,
        )
        .unwrap();
        TokenCasRequest {
            expected_term: 1,
            expected_blob_b3: [0; 32],
            new_blob: blob,
            ancestry_header: header,
            fold_marker: None,
            protected_union: union,
        }
        .encode()
        .unwrap()
    }

    const SESSION: [u8; 16] = [0x5E; 16];
    const HOLDER: [u8; 16] = [0x40; 16];
    const TAIL: [u8; 16] = [0x7A; 16];

    fn identity() -> SessionIdentity {
        SessionIdentity {
            account: "81".repeat(16),
            session_ref: SESSION,
        }
    }

    fn with_outbox<R: SessionRows>(mut rows: R, seqs: &[u64]) -> R {
        let mut effects = vec![SessionEffect::SetIdentity(identity())];
        for seq in seqs {
            effects.push(SessionEffect::SetOutbox(SessionOutboxRow {
                account_incarnation: [1; 16],
                blob_b3: [2; 32],
                seq: *seq,
                payload: token_payload(SESSION, HOLDER, vec![TAIL]),
            }));
        }
        rows.apply(&effects).unwrap();
        rows
    }

    /// Run one alarm page against `rows`, answering every delivery with
    /// `answer`. The delivery callback also checks the rule the whole outbox
    /// rests on: while the account object is being asked, the entry is still
    /// stored, so a failure there loses nothing.
    fn run_page<R: SessionRows>(
        rows: &std::cell::RefCell<R>,
        answer: impl Fn(&SettleDelivery) -> DeliveryOutcome,
    ) -> AlarmNext {
        let identity = rows.borrow().identity().unwrap().unwrap();
        let plan = outbox_plan(&*rows.borrow(), &identity).unwrap();
        futures_executor::block_on(drain_outbox(
            plan,
            async |delivery: &SettleDelivery| {
                assert!(
                    rows.borrow().outbox(delivery.seq).unwrap().is_some(),
                    "outbox entry {} was acknowledged before the account decided",
                    delivery.seq
                );
                answer(delivery)
            },
            async |effects: Vec<SessionEffect>| rows.borrow_mut().apply(&effects),
        ))
        .unwrap()
    }

    fn settled() -> DeliveryOutcome {
        DeliveryOutcome::Settled(engram_core::cloud::rows::SessionSettleReport {
            settled: vec![TAIL],
            ..Default::default()
        })
    }

    fn a_transient_failure_keeps_the_entry_and_backs_off(rows: impl SessionRows) {
        let rows = std::cell::RefCell::new(with_outbox(rows, &[0, 1]));
        let transient = |_: &SettleDelivery| DeliveryOutcome::Transient("503".into());
        assert_eq!(run_page(&rows, transient), AlarmNext::RetryAfter(1_000));
        assert_eq!(run_page(&rows, transient), AlarmNext::RetryAfter(2_000));
        assert_eq!(rows.borrow().delivery_failures(), Ok(2));
        assert!(rows.borrow().outbox(0).unwrap().is_some());
        assert_eq!(rows.borrow().pending_outbox(8).unwrap().len(), 2);

        let delivered = std::cell::RefCell::new(Vec::new());
        let next = run_page(&rows, |delivery| {
            delivered.borrow_mut().push(delivery.clone());
            settled()
        });
        assert_eq!(next, AlarmNext::PageDone);
        let delivered = delivered.into_inner();
        assert_eq!(
            delivered
                .iter()
                .map(|delivery| delivery.seq)
                .collect::<Vec<_>>(),
            vec![0, 1],
            "oldest first"
        );
        assert_eq!(delivered[0].holder, HOLDER);
        assert_eq!(delivered[0].object_ids, vec![TAIL]);
        assert_eq!(delivered[0].session_ref, SESSION);
        let rows = rows.into_inner();
        assert!(rows.pending_outbox(8).unwrap().is_empty());
        assert_eq!(rows.outbox(0), Ok(None));
        assert_eq!(rows.delivery_failures(), Ok(0));
    }

    #[test]
    fn a_transient_delivery_failure_keeps_the_outbox_entry_and_backs_off() {
        a_transient_failure_keeps_the_entry_and_backs_off(MemSessionRows::default());
        a_transient_failure_keeps_the_entry_and_backs_off(sql_rows().1);
    }

    fn a_stalled_holder_does_not_block_others(rows: impl SessionRows) {
        const OTHER: [u8; 16] = [0x45; 16];
        let mut rows = with_outbox(rows, &[]);
        for (seq, holder) in [(0, HOLDER), (1, HOLDER), (2, OTHER), (3, OTHER)] {
            rows.apply(&[SessionEffect::SetOutbox(SessionOutboxRow {
                account_incarnation: [1; 16],
                blob_b3: [2; 32],
                seq,
                payload: token_payload(SESSION, holder, vec![TAIL]),
            })])
            .unwrap();
        }
        let rows = std::cell::RefCell::new(rows);
        let delivered = std::cell::RefCell::new(Vec::new());
        let answer = |delivery: &SettleDelivery| {
            delivered.borrow_mut().push(delivery.seq);
            if delivery.holder == HOLDER {
                DeliveryOutcome::Transient("roots full".into())
            } else {
                settled()
            }
        };
        assert_eq!(run_page(&rows, answer), AlarmNext::RetryAfter(1_000));
        assert_eq!(
            delivered.take(),
            vec![0, 2, 3],
            "another holder's entries must be delivered past a failing holder, in order"
        );
        fn pending<R: SessionRows>(rows: &std::cell::RefCell<R>) -> Vec<u64> {
            rows.borrow()
                .pending_outbox(8)
                .unwrap()
                .iter()
                .map(|row| row.seq)
                .collect()
        }
        assert_eq!(pending(&rows), vec![0, 1]);
        assert_eq!(rows.borrow().last_settled_token_seq(), Ok(Some(3)));
        // The failing holder keeps backing off; it is not retried in a loop.
        assert_eq!(run_page(&rows, answer), AlarmNext::RetryAfter(2_000));
        assert_eq!(delivered.take(), vec![0]);
        assert_eq!(rows.borrow().delivery_failures(), Ok(2));
        // A run delivers at most one page even when nothing fails.
        for seq in 4..10 {
            rows.borrow_mut()
                .apply(&[SessionEffect::SetOutbox(SessionOutboxRow {
                    account_incarnation: [1; 16],
                    blob_b3: [2; 32],
                    seq,
                    payload: token_payload(SESSION, OTHER, vec![TAIL]),
                })])
                .unwrap();
        }
        assert_eq!(
            run_page(&rows, |delivery| {
                delivered.borrow_mut().push(delivery.seq);
                settled()
            }),
            AlarmNext::PageDone
        );
        assert_eq!(delivered.take(), vec![0, 1, 4, 5]);
        assert_eq!(rows.borrow().delivery_failures(), Ok(0));
        assert_eq!(pending(&rows), vec![6, 7, 8, 9]);
    }

    #[test]
    fn a_transiently_failing_holder_does_not_block_other_holders() {
        a_stalled_holder_does_not_block_others(MemSessionRows::default());
        a_stalled_holder_does_not_block_others(sql_rows().1);
    }

    fn outbox_entry(seq: u64, holder: [u8; 16], incarnation: [u8; 16]) -> SessionEffect {
        SessionEffect::SetOutbox(SessionOutboxRow {
            account_incarnation: incarnation,
            blob_b3: [2; 32],
            seq,
            payload: token_payload(SESSION, holder, vec![TAIL]),
        })
    }

    fn many_stalled_entries_do_not_starve_another_holder(rows: impl SessionRows) {
        const OTHER: [u8; 16] = [0x45; 16];
        // More stalled entries than one run reads, so a run that always read
        // the oldest entries would never see the other holder's entry.
        let stalled: Vec<u64> = (0..20).collect();
        assert!(stalled.len() > OUTBOX_SCAN_ROWS);
        let mut rows = with_outbox(rows, &stalled);
        rows.apply(&[outbox_entry(20, OTHER, [1; 16])]).unwrap();
        let rows = std::cell::RefCell::new(rows);
        let delivered = std::cell::RefCell::new(Vec::new());
        let answer = |delivery: &SettleDelivery| {
            delivered.borrow_mut().push(delivery.seq);
            if delivery.holder == HOLDER {
                DeliveryOutcome::Transient("roots full".into())
            } else {
                settled()
            }
        };
        let mut runs = Vec::new();
        while rows.borrow().outbox(20).unwrap().is_some() {
            assert!(
                runs.len() < 3,
                "the other holder's entry was not reached within three runs"
            );
            runs.push(run_page(&rows, answer));
        }
        assert_eq!(
            runs,
            vec![AlarmNext::RetryAfter(1_000), AlarmNext::PageDone]
        );
        assert_eq!(
            delivered.take(),
            vec![0, 20],
            "the stalled holder is offered only its oldest entry"
        );
        assert_eq!(rows.borrow().pending_outbox(32).unwrap().len(), 20);
        // The sweep starts over and retries the stalled holder. Its failure
        // count was kept while the other holder settled, so it keeps backing
        // off instead of starting again from one second.
        assert_eq!(run_page(&rows, answer), AlarmNext::RetryAfter(2_000));
        assert_eq!(delivered.take(), vec![0]);
    }

    #[test]
    fn a_holder_with_more_stalled_entries_than_a_run_reads_does_not_starve_others() {
        many_stalled_entries_do_not_starve_another_holder(MemSessionRows::default());
        many_stalled_entries_do_not_starve_another_holder(sql_rows().1);
    }

    fn a_sweep_left_by_an_erased_store_is_discarded(rows: impl SessionRows) {
        // A sweep written by an alarm run that outlived a purge: it names a
        // position and a blocked holder of entries that no longer exist.
        let mut rows = with_outbox(rows, &[]);
        rows.apply(&[
            outbox_entry(0, HOLDER, [1; 16]),
            outbox_entry(51, HOLDER, [1; 16]),
            SessionEffect::BlockOutboxHolder {
                epoch: 3,
                holder: HOLDER,
            },
            SessionEffect::SetOutboxSweep(OutboxSweep {
                after: Some(50),
                account_incarnation: [9; 16],
                epoch: 3,
                ..OutboxSweep::default()
            }),
        ])
        .unwrap();
        let plan = outbox_plan(&rows, &identity()).unwrap();
        assert_eq!(
            plan.sweep,
            OutboxSweep {
                epoch: 4,
                ..OutboxSweep::default()
            },
            "a discarded sweep starts over in a new epoch, without its blocked holders"
        );
        assert!(plan.blocked.is_empty() && !plan.any_blocked);
        let seqs: Vec<u64> = plan
            .entries
            .iter()
            .map(|entry| match entry {
                PreparedEntry::Deliver(delivery) => delivery.seq,
                PreparedEntry::Refuse { seq, .. } => *seq,
            })
            .collect();
        assert_eq!(
            seqs,
            vec![0, 51],
            "the walk starts over at the oldest entry"
        );
    }

    #[test]
    fn a_sweep_whose_incarnation_does_not_match_the_entries_is_discarded() {
        a_sweep_left_by_an_erased_store_is_discarded(MemSessionRows::default());
        a_sweep_left_by_an_erased_store_is_discarded(sql_rows().1);
    }

    fn a_legacy_sweep_cannot_reorder_a_new_enrollment(rows: impl SessionRows) {
        const NEW: [u8; 16] = [7; 16];
        // The erased store's last run looked at a legacy entry (zero
        // incarnation) at sequence 50 and wrote its sweep after the purge.
        // The new enrollment's store then holds entries 0, 1 and 51.
        let mut rows = with_outbox(rows, &[]);
        rows.apply(&[
            outbox_entry(0, HOLDER, NEW),
            outbox_entry(1, HOLDER, NEW),
            outbox_entry(51, HOLDER, NEW),
            SessionEffect::SetOutboxSweep(OutboxSweep {
                after: Some(50),
                account_incarnation: [0; 16],
                ..OutboxSweep::default()
            }),
        ])
        .unwrap();
        let rows = std::cell::RefCell::new(rows);
        let delivered = std::cell::RefCell::new(Vec::new());
        run_page(&rows, |delivery| {
            delivered.borrow_mut().push(delivery.seq);
            settled()
        });
        assert_eq!(
            delivered.take(),
            vec![0, 1, 51],
            "a holder's entries settle in sequence order after purge and a new genesis"
        );
    }

    #[test]
    fn a_sweep_left_on_a_legacy_entry_is_discarded_by_a_new_enrollment() {
        a_legacy_sweep_cannot_reorder_a_new_enrollment(MemSessionRows::default());
        a_legacy_sweep_cannot_reorder_a_new_enrollment(sql_rows().1);
    }

    fn legacy_entries_are_refused_locally(rows: impl SessionRows) {
        let mut rows = with_outbox(rows, &[]);
        rows.apply(&[
            outbox_entry(0, HOLDER, [0; 16]),
            outbox_entry(1, HOLDER, [1; 16]),
        ])
        .unwrap();
        let rows = std::cell::RefCell::new(rows);
        let delivered = std::cell::RefCell::new(Vec::new());
        assert_eq!(
            run_page(&rows, |delivery| {
                delivered.borrow_mut().push(delivery.seq);
                settled()
            }),
            AlarmNext::PageDone
        );
        assert_eq!(
            delivered.take(),
            vec![1],
            "a zero-incarnation entry is refused without asking the account"
        );
        assert_eq!(
            rows.borrow().outbox_refusals(8).unwrap(),
            vec![SessionOutboxRefusalRow {
                seq: 0,
                refusals: vec![OutboxRefusal {
                    object_id: None,
                    code: "session_settle_incarnation_mismatch".into(),
                }],
            }]
        );
    }

    #[test]
    fn a_zero_incarnation_entry_is_refused_with_the_accounts_code() {
        legacy_entries_are_refused_locally(MemSessionRows::default());
        legacy_entries_are_refused_locally(sql_rows().1);
    }

    fn failing_holder(index: usize) -> [u8; 16] {
        let mut holder = [0xB0; 16];
        holder[..8].copy_from_slice(&(index as u64).to_be_bytes());
        holder
    }

    fn many_failing_holders_do_not_starve_a_later_holder(rows: impl SessionRows) {
        const OTHER: [u8; 16] = [0x45; 16];
        // 300 holders fail at once: more than the 256 blocked holders an
        // earlier version kept in the sweep value before starting over.
        // Holder 0 also has a second entry after the healthy holder's, which
        // must not be delivered while holder 0's first entry is pending.
        const FAILING: usize = 300;
        let mut rows = with_outbox(rows, &[]);
        let mut effects: Vec<_> = (0..FAILING)
            .map(|index| outbox_entry(index as u64, failing_holder(index), [1; 16]))
            .collect();
        effects.push(outbox_entry(FAILING as u64, OTHER, [1; 16]));
        effects.push(outbox_entry(FAILING as u64 + 1, failing_holder(0), [1; 16]));
        rows.apply(&effects).unwrap();
        let rows = std::cell::RefCell::new(rows);
        let delivered = std::cell::RefCell::new(Vec::new());
        let answer = |delivery: &SettleDelivery| {
            delivered.borrow_mut().push(delivery.seq);
            if delivery.holder == OTHER {
                settled()
            } else {
                DeliveryOutcome::Transient("roots full".into())
            }
        };
        // One sweep offers every holder's oldest entry, a page per run.
        let bound = (FAILING + 2).div_ceil(OUTBOX_DELIVERY_PAGE);
        let mut runs = 0;
        while rows.borrow().outbox(FAILING as u64).unwrap().is_some() {
            assert!(
                runs < bound,
                "the healthy holder's entry was not reached within {bound} runs"
            );
            run_page(&rows, answer);
            runs += 1;
        }
        assert_eq!(
            delivered.take(),
            (0..=FAILING as u64).collect::<Vec<_>>(),
            "each holder is offered its oldest entry once, in order"
        );
        // The sweep then starts over: holder 0 is offered its first entry
        // again before its second.
        while delivered.borrow().is_empty() {
            run_page(&rows, answer);
        }
        assert_eq!(delivered.borrow()[0], 0);
        assert!(rows.borrow().outbox_sweep().unwrap().epoch >= 1);
        // The earlier sweep's blocked holders are deleted a page per run:
        // two runs above already deleted some, and four more pages of 90
        // cover all 300.
        for _ in 0..4 {
            run_page(&rows, answer);
        }
        assert!(
            (0..FAILING).all(|index| !rows
                .borrow()
                .outbox_holder_blocked(0, &failing_holder(index))
                .unwrap()),
            "an earlier sweep's blocked holders are deleted"
        );
    }

    #[test]
    fn more_failing_holders_than_a_sweep_once_remembered_do_not_starve_a_later_holder() {
        many_failing_holders_do_not_starve_a_later_holder(MemSessionRows::default());
        many_failing_holders_do_not_starve_a_later_holder(sql_rows().1);
    }

    fn a_sweep_with_blocked_holders_in_its_value_starts_over(rows: impl SessionRows) {
        // Written by an earlier version, which kept blocked holders in the
        // sweep itself: HOLDER's entry 0 is still pending behind `after`.
        let mut rows = with_outbox(rows, &[0, 1]);
        rows.apply(&[SessionEffect::SetOutboxSweep(OutboxSweep {
            after: Some(0),
            blocked: vec![HOLDER],
            account_incarnation: [1; 16],
            epoch: 0,
        })])
        .unwrap();
        let rows = std::cell::RefCell::new(rows);
        let delivered = std::cell::RefCell::new(Vec::new());
        run_page(&rows, |delivery| {
            delivered.borrow_mut().push(delivery.seq);
            DeliveryOutcome::Transient("503".into())
        });
        assert_eq!(
            delivered.take(),
            vec![0],
            "a holder blocked by an earlier version's sweep must not be passed over"
        );
    }

    #[test]
    fn a_sweep_written_with_blocked_holders_in_it_starts_over() {
        a_sweep_with_blocked_holders_in_its_value_starts_over(MemSessionRows::default());
        a_sweep_with_blocked_holders_in_its_value_starts_over(sql_rows().1);
    }

    fn superseded_candidate_refusals_are_dropped(rows: impl SessionRows) {
        let mut rows = with_outbox(rows, &[1, 2, 3]);
        rows.apply(&[SessionEffect::SetTokenHead(SessionTokenHeadRow {
            object_id: [1; 16],
            seq: 3,
            blob_b3: [3; 32],
            header_hash: [4; 32],
        })])
        .unwrap();
        let rows = std::cell::RefCell::new(rows);
        let next = run_page(&rows, |delivery| {
            DeliveryOutcome::Refused(
                if delivery.seq == 2 {
                    "session_settle_incarnation_mismatch"
                } else {
                    "session_settle_candidate_mismatch"
                }
                .into(),
            )
        });
        assert_eq!(next, AlarmNext::PageDone);
        let rows = rows.into_inner();
        assert_eq!(
            rows.outbox(1),
            Ok(None),
            "a superseded candidate refusal must not keep its entry"
        );
        assert!(
            rows.outbox(2).unwrap().is_some(),
            "other terminal refusals keep their entry"
        );
        assert!(
            rows.outbox(3).unwrap().is_some(),
            "a refusal for the current head keeps its entry"
        );
        assert_eq!(
            rows.outbox_refusals(8)
                .unwrap()
                .iter()
                .map(|row| row.seq)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(
            rows.last_settled_token_seq(),
            Ok(None),
            "a dropped refusal never counts as settled"
        );
        assert!(rows.pending_outbox(8).unwrap().is_empty());
        let status = lease_status(&rows, 1, None, true).unwrap();
        assert_eq!(status["outboxRefused"][0]["seq"], 2);
        assert_eq!(status["outboxRefused"][1]["seq"], 3);
    }

    #[test]
    fn a_superseded_candidate_refusal_is_dropped_not_kept() {
        superseded_candidate_refusals_are_dropped(MemSessionRows::default());
        superseded_candidate_refusals_are_dropped(sql_rows().1);
    }

    #[test]
    fn settlement_register_advances_only_with_successful_outbox_delete() {
        fn check(rows: impl SessionRows) {
            let rows = std::cell::RefCell::new(with_outbox(rows, &[1]));
            assert_eq!(rows.borrow().last_settled_token_seq().unwrap(), None);
            assert!(lease_status(&*rows.borrow(), 0, None, false)
                .unwrap()
                .get("lastSettledTokenSeq")
                .is_none());
            run_page(&rows, |_| {
                DeliveryOutcome::Transient("held delivery".into())
            });
            assert_eq!(rows.borrow().last_settled_token_seq().unwrap(), None);
            run_page(&rows, |_| settled());
            assert_eq!(rows.borrow().last_settled_token_seq().unwrap(), Some(1));
            assert!(rows.borrow().outbox(1).unwrap().is_none());
            rows.borrow_mut()
                .apply(&[SessionEffect::SetOutbox(SessionOutboxRow {
                    account_incarnation: [1; 16],
                    blob_b3: [2; 32],
                    seq: 2,
                    payload: token_payload(SESSION, HOLDER, vec![TAIL]),
                })])
                .unwrap();
            run_page(&rows, |_| {
                DeliveryOutcome::Settled(engram_core::cloud::rows::SessionSettleReport {
                    refused: vec![engram_core::cloud::rows::SessionSettleRefusal {
                        object_id: TAIL,
                        code: "claim_expired".into(),
                    }],
                    ..Default::default()
                })
            });
            assert_eq!(
                rows.borrow().last_settled_token_seq().unwrap(),
                Some(1),
                "a terminal refusal never confirms settlement"
            );
            assert!(rows.borrow().outbox(2).unwrap().is_some());
            rows.borrow_mut()
                .apply(&[SessionEffect::RemoveOutbox(0)])
                .unwrap();
            assert_eq!(
                rows.borrow().last_settled_token_seq().unwrap(),
                Some(1),
                "late delivery cannot regress the register"
            );
        }
        check(MemSessionRows::default());
        check(sql_rows().1);
    }

    fn a_refusal_is_recorded_and_not_delivered_again(rows: impl SessionRows) {
        let rows = std::cell::RefCell::new(with_outbox(rows, &[0, 1]));
        rows.borrow_mut()
            .apply(&[SessionEffect::SetOutbox(SessionOutboxRow {
                account_incarnation: [1; 16],
                blob_b3: [2; 32],
                seq: 2,
                payload: vec![0xFF; 12],
            })])
            .unwrap();
        let next = run_page(&rows, |delivery| {
            if delivery.seq == 0 {
                DeliveryOutcome::Settled(engram_core::cloud::rows::SessionSettleReport {
                    refused: vec![engram_core::cloud::rows::SessionSettleRefusal {
                        object_id: TAIL,
                        code: "claim_expired".into(),
                    }],
                    ..Default::default()
                })
            } else {
                settled()
            }
        });
        assert_eq!(next, AlarmNext::PageDone);
        let rows = rows.into_inner();
        assert!(
            rows.pending_outbox(8).unwrap().is_empty(),
            "nothing left to spin on"
        );
        assert!(rows.outbox(0).unwrap().is_some(), "a refused entry is kept");
        assert_eq!(rows.outbox(1), Ok(None));
        assert_eq!(
            rows.outbox_refusals(8).unwrap(),
            vec![
                SessionOutboxRefusalRow {
                    seq: 0,
                    refusals: vec![OutboxRefusal {
                        object_id: Some(TAIL),
                        code: "claim_expired".into(),
                    }],
                },
                SessionOutboxRefusalRow {
                    seq: 2,
                    refusals: vec![OutboxRefusal {
                        object_id: None,
                        code: "outbox_payload_malformed".into(),
                    }],
                },
            ]
        );
        let status = lease_status(&rows, 1, None, true).unwrap();
        assert_eq!(status["outboxRefused"][0]["seq"], 0);
        assert_eq!(
            status["outboxRefused"][0]["refusals"][0]["code"],
            "claim_expired"
        );
        assert_eq!(
            status["outboxRefused"][1]["refusals"][0]["objectId"],
            serde_json::Value::Null
        );
        assert_eq!(status["outboxPending"], serde_json::json!([]));
    }

    #[test]
    fn a_refused_entry_is_recorded_shown_and_not_delivered_again() {
        a_refusal_is_recorded_and_not_delivered_again(MemSessionRows::default());
        a_refusal_is_recorded_and_not_delivered_again(sql_rows().1);
    }

    #[test]
    fn an_entry_for_another_session_is_refused_without_asking_the_account() {
        let mut rows = with_outbox(MemSessionRows::default(), &[]);
        rows.apply(&[SessionEffect::SetOutbox(SessionOutboxRow {
            account_incarnation: [1; 16],
            blob_b3: [2; 32],
            seq: 4,
            payload: token_payload([0x11; 16], HOLDER, vec![TAIL]),
        })])
        .unwrap();
        let plan = outbox_plan(&rows, &identity()).unwrap();
        assert_eq!(
            plan.entries,
            vec![PreparedEntry::Refuse {
                account_incarnation: [1; 16],
                blob_b3: [2; 32],
                seq: 4,
                refusal: OutboxRefusal {
                    object_id: None,
                    code: "outbox_session_mismatch".into(),
                },
            }]
        );
    }

    #[test]
    fn the_retry_delay_doubles_from_one_second_and_stops_at_five_minutes() {
        assert_eq!(
            (1..=10).map(delivery_retry_delay).collect::<Vec<_>>(),
            vec![1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000, 300_000]
        );
        assert_eq!(delivery_retry_delay(u32::MAX), 300_000);
    }

    #[test]
    fn a_page_is_bounded_and_pending_reads_follow_the_oracle() {
        let seqs: Vec<u64> = (0..20).collect();
        let mem = with_outbox(MemSessionRows::default(), &seqs);
        let sql = with_outbox(sql_rows().1, &seqs);
        let refuse = SessionEffect::SetOutboxRefusal(SessionOutboxRefusalRow {
            seq: 1,
            refusals: vec![OutboxRefusal {
                object_id: None,
                code: "x".into(),
            }],
        });
        let (mut mem, mut sql) = (mem, sql);
        mem.apply(std::slice::from_ref(&refuse)).unwrap();
        sql.apply(std::slice::from_ref(&refuse)).unwrap();
        assert_eq!(
            sql.pending_outbox(OUTBOX_DELIVERY_PAGE),
            mem.pending_outbox(OUTBOX_DELIVERY_PAGE),
            "pending reads must match the in-memory rows"
        );
        assert_eq!(
            mem.pending_outbox(OUTBOX_DELIVERY_PAGE)
                .unwrap()
                .iter()
                .map(|row| row.seq)
                .collect::<Vec<_>>(),
            vec![0, 2, 3, 4]
        );
        assert_eq!(sql.outbox_refusals(8), mem.outbox_refusals(8));
        assert_eq!(sql.identity(), mem.identity());
        // A run reads a bounded window, wider than the page it delivers, so
        // it can pass over the entries of a holder that is failing.
        assert_eq!(
            outbox_plan(&sql, &identity()).unwrap().entries.len(),
            OUTBOX_SCAN_ROWS
        );
        // Removing a refused entry removes its refusal with it.
        for rows in [&mut mem as &mut dyn SessionRows, &mut sql] {
            rows.apply(&[SessionEffect::RemoveOutbox(1)]).unwrap();
            assert_eq!(rows.outbox_refusals(8), Ok(Vec::new()));
        }
    }

    #[test]
    fn pending_reads_do_not_scan_refused_entries() {
        // SQLite steps spent reading the oldest pending entry, in a store
        // whose `refused` oldest entries are all refused, so the pending one
        // comes after them.
        fn work(refused: u64) -> u64 {
            let (backend, mut rows) = sql_rows();
            let mut effects = vec![SessionEffect::SetIdentity(identity())];
            for seq in 0..=refused {
                effects.push(SessionEffect::SetOutbox(SessionOutboxRow {
                    account_incarnation: [1; 16],
                    blob_b3: [2; 32],
                    seq,
                    payload: vec![0xAB; 8],
                }));
            }
            for seq in 0..refused {
                effects.push(SessionEffect::SetOutboxRefusal(SessionOutboxRefusalRow {
                    seq,
                    refusals: vec![OutboxRefusal {
                        object_id: None,
                        code: "claim_expired".into(),
                    }],
                }));
            }
            rows.apply(&effects).unwrap();
            // Read through a newly constructed handle, the way each request
            // and alarm run reads.
            let rows = SqlSessionRows::new(Arc::clone(&backend)).unwrap();
            let before = backend.work().0;
            let pending = rows.pending_outbox(1).unwrap();
            assert_eq!(
                pending.iter().map(|row| row.seq).collect::<Vec<_>>(),
                vec![refused]
            );
            backend.work().0 - before
        }
        let alone = work(0);
        let behind = work(2_000);
        assert!(
            behind <= alone + 50,
            "pending reads must not scan refused entries: {alone} steps alone, {behind} behind 2000 refused entries"
        );
    }

    #[test]
    fn rollback_outbox_writes_repair_and_keep_pending_index_in_bounded_pages() {
        let (backend, mut rows) = sql_rows();
        let row = |seq| SessionOutboxRow {
            seq,
            payload: vec![0xab; 8],
            account_incarnation: [1; 16],
            blob_b3: [2; 32],
        };
        let mut mem = MemSessionRows::default();
        let effects = (0..200)
            .map(|seq| SessionEffect::SetOutbox(row(seq)))
            .collect::<Vec<_>>();
        rows.apply(&effects).unwrap();
        mem.apply(&effects).unwrap();
        // Model an index completed before SQL triggers were installed, then
        // changed by an older Worker that writes outbox/refusal facts only.
        for trigger in [
            "session_pending_insert",
            "session_pending_delete",
            "session_pending_update",
        ] {
            backend
                .execute(&format!("DROP TRIGGER {trigger}"), &[])
                .unwrap();
        }
        backend
            .execute(
                "DELETE FROM v2_session_facts WHERE kind='outbox_pending_generation'",
                &[],
            )
            .unwrap();
        let legacy_write = |seq: u64, refused: u64, removed: u64, moved: u64| {
            backend.execute("INSERT OR REPLACE INTO v2_session_facts(kind,row_key,value) VALUES('outbox',?,?)", &[SqlParam::Blob(seq.to_be_bytes().to_vec()), SqlParam::Blob(row(seq).encode())]).unwrap();
            let refusals = vec![OutboxRefusal {
                object_id: None,
                code: "claim_expired".into(),
            }];
            backend.execute("INSERT OR REPLACE INTO v2_session_facts(kind,row_key,value) VALUES('outbox_refused',?,?)", &[SqlParam::Blob(refused.to_be_bytes().to_vec()), SqlParam::Blob(serde_json::to_vec(&refusals).unwrap())]).unwrap();
            backend
                .execute(
                    "DELETE FROM v2_session_facts WHERE kind='outbox' AND row_key=?",
                    &[SqlParam::Blob(removed.to_be_bytes().to_vec())],
                )
                .unwrap();
            backend.execute("UPDATE v2_session_facts SET row_key=?,value=? WHERE kind='outbox' AND row_key=?", &[SqlParam::Blob((moved + 300).to_be_bytes().to_vec()), SqlParam::Blob(row(moved + 300).encode()), SqlParam::Blob(moved.to_be_bytes().to_vec())]).unwrap();
            vec![
                SessionEffect::SetOutbox(row(seq)),
                SessionEffect::SetOutboxRefusal(SessionOutboxRefusalRow {
                    seq: refused,
                    refusals,
                }),
                SessionEffect::RemoveOutbox(removed),
                SessionEffect::RemoveOutbox(moved),
                SessionEffect::SetOutbox(row(moved + 300)),
            ]
        };
        mem.apply(&legacy_write(200u64, 1u64, 2u64, 3u64)).unwrap();
        let mut constructions = 0;
        loop {
            let before = backend.work().1;
            let reopened = SqlSessionRows::new(Arc::clone(&backend)).unwrap();
            assert!(
                backend.work().1 - before < 2_000,
                "roll-forward rebuild reads only one bounded key page"
            );
            constructions += 1;
            for after in [None, Some(100)] {
                assert_eq!(
                    reopened.pending_outbox_after(after, 20),
                    mem.pending_outbox_after(after, 20),
                    "rollback writes must keep pending reads equal to the memory oracle"
                );
            }
            if reopened.pending_indexed {
                break;
            }
            assert!(
                constructions < 5,
                "clearing and backfill must finish in bounded pages"
            );
        }
        // Rolling back application code leaves the installed SQL triggers intact.
        // They must index fact-only writes from the older Worker without rebuilding.
        mem.apply(&legacy_write(400u64, 4u64, 5u64, 6u64)).unwrap();
        backend
            .execute(
                "DELETE FROM v2_session_facts WHERE kind='outbox_refused' AND row_key=?",
                &[SqlParam::Blob(1u64.to_be_bytes().to_vec())],
            )
            .unwrap();
        mem.outbox_refusals.remove(&1);
        let reopened = SqlSessionRows::new(backend).unwrap();
        assert!(reopened.pending_indexed);
        assert_eq!(
            reopened.pending_outbox(300),
            mem.pending_outbox(300),
            "rollback writes must keep pending reads equal to the memory oracle"
        );
        assert_eq!(constructions, 5);
    }

    #[test]
    fn outbox_entries_stored_before_the_pending_index_are_indexed_in_bounded_pages() {
        let (backend, _) = sql_rows();
        // Entries and refusals as an earlier version stored them: no
        // `outbox_pending` rows and no record of indexing them.
        let mut mem = MemSessionRows::default();
        for seq in 0..200u64 {
            let row = SessionOutboxRow {
                seq,
                payload: vec![seq as u8; 8],
                account_incarnation: [1; 16],
                blob_b3: [2; 32],
            };
            backend
                .execute(
                    "INSERT INTO v2_session_facts(kind,row_key,value) VALUES('outbox',?,?)",
                    &[
                        SqlParam::Blob(seq.to_be_bytes().to_vec()),
                        SqlParam::Blob(row.encode()),
                    ],
                )
                .unwrap();
            mem.apply(&[SessionEffect::SetOutbox(row)]).unwrap();
            if seq % 3 == 0 {
                let refusals = vec![OutboxRefusal {
                    object_id: None,
                    code: "claim_expired".into(),
                }];
                backend
                    .execute(
                        "INSERT INTO v2_session_facts(kind,row_key,value) VALUES('outbox_refused',?,?)",
                        &[
                            SqlParam::Blob(seq.to_be_bytes().to_vec()),
                            SqlParam::Blob(serde_json::to_vec(&refusals).unwrap()),
                        ],
                    )
                    .unwrap();
                mem.apply(&[SessionEffect::SetOutboxRefusal(SessionOutboxRefusalRow {
                    seq,
                    refusals,
                })])
                .unwrap();
            }
        }
        backend
            .execute(
                "DELETE FROM v2_session_facts WHERE kind IN ('outbox_pending','outbox_pending_backfill')",
                &[],
            )
            .unwrap();
        // Each construction indexes one page of 90; pending reads are right
        // before, during and after.
        let mut constructions = 0;
        let rows = loop {
            let rows = SqlSessionRows::new(Arc::clone(&backend)).unwrap();
            constructions += 1;
            for after in [None, Some(100)] {
                assert_eq!(
                    rows.pending_outbox_after(after, 300),
                    mem.pending_outbox_after(after, 300),
                    "entries stored before the index must stay pending"
                );
            }
            if rows.pending_indexed {
                break rows;
            }
            assert!(constructions < 3, "200 entries take three pages");
        };
        assert_eq!(constructions, 3);
        let mut rows = rows;
        // Refusing and removing entries after the index is complete update
        // it, so pending reads still match the in-memory rows.
        let refuse = SessionEffect::SetOutboxRefusal(SessionOutboxRefusalRow {
            seq: 1,
            refusals: vec![OutboxRefusal {
                object_id: None,
                code: "claim_expired".into(),
            }],
        });
        for effects in [vec![refuse], vec![SessionEffect::RemoveOutbox(2)]] {
            rows.apply(&effects).unwrap();
            mem.apply(&effects).unwrap();
            assert_eq!(
                rows.pending_outbox(300),
                mem.pending_outbox(300),
                "entries stored before the index must stay pending"
            );
        }
    }
}

#[cfg(test)]
mod lease_ttl_tests {
    use super::*;
    #[test]
    fn lease_acquire_cannot_exceed_server_ttl() {
        let rows = MemSessionRows::default();
        assert_eq!(
            process_session_request(
                &rows,
                SessionRequest::LeaseAcquire {
                    acquire_id: [1; 16],
                    holder: [2; 16],
                    expires_at: 60_002,
                    force: true
                },
                1
            ),
            Err(SessionRowsError::Conflict("lease_ttl_exceeded"))
        );
    }
    #[test]
    fn lease_renew_cannot_exceed_server_ttl() {
        let rows = MemSessionRows {
            lease: Some(SessionLeaseRow {
                acquire_id: [1; 16],
                holder: [2; 16],
                term: 1,
                expires_at: 100,
            }),
            ..MemSessionRows::default()
        };
        assert_eq!(
            process_session_request(
                &rows,
                SessionRequest::LeaseRenew {
                    holder: [2; 16],
                    term: 1,
                    expires_at: 60_002
                },
                1
            ),
            Err(SessionRowsError::Conflict("lease_ttl_exceeded"))
        );
    }
}
#[cfg(test)]
mod cancellation_tests {
    use super::sql_fact_row_tests::sql_rows;
    use super::*;
    #[test]
    fn committed_replay_succeeds_after_lease_expiry_in_both_adapters() {
        fn check(rows: &mut impl SessionRows) {
            rows.apply(&[SessionEffect::SetLease(Some(SessionLeaseRow {
                acquire_id: [1; 16],
                holder: [2; 16],
                term: 1,
                expires_at: 1000,
            }))])
            .unwrap();
            let request = test_cas_request([2; 16], 1, 1, None);
            let effects = process_session_request(rows, request.clone(), 1).unwrap();
            rows.apply(&effects).unwrap();
            assert_eq!(
                process_session_request(rows, request, 1001),
                Ok(vec![]),
                "committed replay must precede lease refusal"
            );
        }
        check(&mut MemSessionRows::default());
        check(&mut sql_rows().1);
    }

    #[test]
    fn cancelled_candidate_generation_fences_late_delivery_with_constant_storage() {
        fn check(rows: &mut impl SessionRows) {
            rows.apply(&[SessionEffect::SetLease(Some(SessionLeaseRow {
                acquire_id: [1; 16],
                holder: [2; 16],
                term: 1,
                expires_at: 10000,
            }))])
            .unwrap();
            let mut request = test_cas_request([2; 16], 1, 1, None);
            let SessionRequest::TokenHeadCas { seq, blob_b3, .. } = request.clone() else {
                unreachable!()
            };
            for generation in 1u64..=10_000 {
                let mut cancelled_blob = [0; 32];
                cancelled_blob[..8].copy_from_slice(&generation.to_be_bytes());
                if generation == 2 {
                    cancelled_blob = blob_b3;
                }
                let effects = process_session_request(
                    rows,
                    SessionRequest::CancelCandidate {
                        seq,
                        blob_b3: cancelled_blob,
                        candidate_generation: generation,
                    },
                    1,
                )
                .unwrap();
                rows.apply(&effects).unwrap();
            }
            assert_eq!(rows.cancelled_through().unwrap(), 10_000);
            assert_eq!(
                process_session_request(rows, request.clone(), 300),
                Err(SessionRowsError::Conflict("token_candidate_cancelled")),
                "cancelled candidate must refuse late delivery"
            );
            request = test_cas_request([2; 16], 1, 1, None);
            let SessionRequest::TokenHeadCas {
                candidate_generation,
                ..
            } = &mut request
            else {
                unreachable!()
            };
            *candidate_generation = 10_001;
            let effects = process_session_request(rows, request.clone(), 300).unwrap();
            rows.apply(&effects).unwrap();
            // A committed replay remains valid even when a later cancellation fences its generation.
            rows.apply(&[SessionEffect::CancelCandidate {
                candidate_generation: 10_002,
            }])
            .unwrap();
            assert_eq!(process_session_request(rows, request, 10001), Ok(vec![]));
            rows.apply(&[SessionEffect::CancelCandidate {
                candidate_generation: 2,
            }])
            .unwrap();
            assert_eq!(rows.cancelled_through().unwrap(), 10_002);
        }
        let mut mem = MemSessionRows::default();
        check(&mut mem);
        let (sql, mut rows) = sql_rows();
        check(&mut rows);
        let (count, _) = sql.query_typed::<super::V2SessionCount>(
        "SELECT count(*) AS count FROM v2_session_facts WHERE kind IN ('cancelled_candidate','cancelled_through')", &[]).unwrap();
        assert_eq!(
            count[0].count,
            Some(1),
            "ten thousand cancellations must use one register"
        );
        let rows = SqlSessionRows::new(sql).unwrap();
        assert_eq!(
            rows.cancelled_through().unwrap(),
            10_002,
            "cancellation must survive session reconstruction"
        );
    }
}

#[cfg(test)]
mod incarnation_tests {
    use super::*;
    use crate::account_do::rows_sql::{self as account, AccountRows};

    const SESSION: [u8; 16] = [2; 16];
    const HOLDER: [u8; 16] = [4; 16];
    const X: [u8; 16] = [10; 16];
    const Y: [u8; 16] = [11; 16];

    fn accept(
        rows: &mut impl SessionRows,
        incarnation: [u8; 16],
        term: u64,
        union: Vec<[u8; 16]>,
    ) -> [u8; 32] {
        rows.apply(&[SessionEffect::SetLease(Some(SessionLeaseRow {
            acquire_id: [5; 16],
            holder: HOLDER,
            term,
            expires_at: 1000,
        }))])
        .unwrap();
        let mut request = super::test_cas_request(HOLDER, term, 1, None);
        let SessionRequest::TokenHeadCas {
            account_incarnation,
            blob_b3,
            outbox_payload,
            ..
        } = &mut request
        else {
            unreachable!()
        };
        *account_incarnation = incarnation;
        let digest = *blob_b3;
        let mut payload =
            engram_core::cloud::session_gateway::TokenCasRequest::decode_with_optional_ack(
                outbox_payload,
            )
            .unwrap();
        payload.protected_union = union;
        *outbox_payload = payload.encode().unwrap();
        let effects = process_session_request(rows, request, 1).unwrap();
        rows.apply(&effects).unwrap();
        digest
    }

    fn enroll(rows: &mut impl AccountRows, incarnation: [u8; 16], ids: &[[u8; 16]]) {
        rows.apply(&[account::Effect::UpdateRegisters(account::Registers {
            account_incarnation: incarnation,
            account_generation: 1,
            quota_bytes: 10000,
            ..Default::default()
        })])
        .unwrap();
        for (index, id) in ids.iter().enumerate() {
            let object = account::ObjectRow {
                object_id: *id,
                object_type: 1,
                wire_len: 1,
                wire_b3: [7; 32],
                state: account::ObjectState::Claimed,
                refcount: 0,
                unreferenced_since: None,
                claim_expiry: Some(100),
                upload_seq: 1,
                session_provenance: Some(account::SessionProvenance {
                    session_ref: SESSION,
                    claim_seq: index as u64 + 1,
                    first_seq: 1,
                    last_seq: 1,
                    account_generation: 1,
                    key_epoch: 1,
                }),
            };
            rows.apply(&account::session_claim_batch_member(rows, object, 1).unwrap())
                .unwrap();
        }
    }

    fn settle(
        rows: &mut impl AccountRows,
        delivery: &SettleDelivery,
    ) -> Result<(), account::RowsError> {
        account::validate_session_settlement(
            rows,
            delivery.account_incarnation,
            &delivery.session_ref,
            &delivery.holder,
            (delivery.seq, delivery.blob_b3),
        )?;
        let heads = account::session_settle_heads_needed(rows, &SESSION, &delivery.object_ids, 1)?
            .into_iter()
            .map(|binding| account::SessionSettleHead {
                binding,
                matched: true,
            })
            .collect::<Vec<_>>();
        let (mut effects, report) =
            account::session_settle(rows, &SESSION, &HOLDER, &delivery.object_ids, &heads, 1)?;
        assert!(report.refused.is_empty());
        effects.extend(account::clear_settled_session_hold(
            rows,
            &SESSION,
            &HOLDER,
            (delivery.seq, delivery.blob_b3),
        )?);
        rows.apply(&effects)
    }

    fn parked_delivery_regression<A: AccountRows, S: SessionRows>(
        rows: &mut A,
        sessions: &mut S,
        mut purge: impl FnMut(&mut A, &mut S),
        exact_candidate: bool,
    ) {
        enroll(rows, [1; 16], &[X]);
        let old_digest = accept(sessions, [1; 16], 1, vec![X]);
        rows.apply(
            &account::prepare_session_settle_hold(rows, SESSION, HOLDER, 1, old_digest, &[X])
                .unwrap(),
        )
        .unwrap();
        let identity = SessionIdentity {
            account: "01".into(),
            session_ref: SESSION,
        };
        let PreparedEntry::Deliver(mut old) =
            outbox_plan(sessions, &identity).unwrap().entries.remove(0)
        else {
            panic!("accepted CAS must create delivery")
        };
        purge(rows, sessions);
        enroll(rows, [2; 16], &[X, Y]);
        let new_digest = accept(sessions, [2; 16], 2, vec![X, Y]);
        rows.apply(
            &account::prepare_session_settle_hold(rows, SESSION, HOLDER, 1, new_digest, &[X, Y])
                .unwrap(),
        )
        .unwrap();
        let mut hold = rows
            .session_settle_hold(&SESSION, &HOLDER)
            .unwrap()
            .unwrap();
        hold.resolve(&SESSION, Some((1, new_digest))).unwrap();
        rows.apply(&[account::Effect::SetSessionSettleHold(hold.clone())])
            .unwrap();
        assert!(
            settle(rows, &old).is_err(),
            "parked delivery must be refused without changing rows"
        );
        if exact_candidate {
            old.account_incarnation = [2; 16];
            assert!(
                matches!(settle(rows, &old), Err(account::RowsError::Conflict(code)) if code == "session_settle_candidate_mismatch"),
                "same sequence must not authorize another token"
            );
            assert!(
                account::clear_settled_session_hold(rows, &SESSION, &HOLDER, (1, old_digest))
                    .is_err()
            );
        } else {
            // Reusing even an identical candidate does not authorize an earlier enrollment.
            old.blob_b3 = new_digest;
            assert!(
                matches!(settle(rows, &old), Err(account::RowsError::Conflict(code)) if code == "session_settle_incarnation_mismatch"),
                "earlier enrollment must not clear a new hold"
            );
        }
        assert_eq!(
            rows.session_settle_hold(&SESSION, &HOLDER).unwrap(),
            Some(hold)
        );
        let effects = account::sweep_expired_session_claims(rows, 200)
            .unwrap()
            .unwrap_or_default();
        rows.apply(&effects).unwrap();
        assert!(rows.session_hold_protected(&Y).unwrap());
        assert_eq!(
            rows.object(&Y).unwrap().unwrap().state,
            account::ObjectState::Claimed
        );
        assert!(
            engram_core::cloud::reclamation::claim_delete(rows, Y, 200).is_err(),
            "row state must leave Y intact"
        );
    }

    fn run_both(exact_candidate: bool) {
        parked_delivery_regression(
            &mut account::MemRows::default(),
            &mut MemSessionRows::default(),
            |rows, sessions| {
                *rows = account::MemRows::default();
                *sessions = MemSessionRows::default();
            },
            exact_candidate,
        );
        let (backend, _) = super::sql_fact_row_tests::sql_rows();
        let counters = account::RequestCounters::new(Arc::new(account::InstanceGauge::new(
            "incarnation".into(),
        )));
        let mut rows = account::SqlRows::new(account::CountingSql::new(backend, counters));
        rows.prepare_publish_schema().unwrap();
        let (session_backend, mut sessions) = super::sql_fact_row_tests::sql_rows();
        parked_delivery_regression(
            &mut rows,
            &mut sessions,
            |rows, _| {
                let mut progress = account::purge_rows::WipeProgress::default();
                while !progress.sql_done {
                    account::purge_rows::wipe_sql_page(rows, &mut progress).unwrap();
                }
                session_backend
                    .execute("DELETE FROM v2_session_facts", &[])
                    .unwrap();
            },
            exact_candidate,
        );
    }

    #[test]
    fn stale_settlement_across_purge_preserves_new_head_hold() {
        run_both(false);
    }

    #[test]
    fn settlement_requires_exact_candidate_not_only_sequence() {
        run_both(true);
    }

    #[test]
    fn stale_acknowledgement_cannot_remove_reenrolled_outbox() {
        fn check(rows: &mut impl SessionRows) {
            let new = SessionOutboxRow {
                seq: 1,
                payload: vec![1],
                account_incarnation: [2; 16],
                blob_b3: [3; 32],
            };
            rows.apply(&[SessionEffect::SetOutbox(new.clone())])
                .unwrap();
            for (incarnation, digest) in [([1; 16], [3; 32]), ([2; 16], [4; 32])] {
                for refusals in [
                    vec![],
                    vec![OutboxRefusal {
                        object_id: None,
                        code: "stale".into(),
                    }],
                ] {
                    rows.apply(&[SessionEffect::DecideOutbox {
                        seq: 1,
                        account_incarnation: incarnation,
                        blob_b3: digest,
                        refusals,
                    }])
                    .unwrap();
                    assert_eq!(
                        rows.outbox(1).unwrap(),
                        Some(new.clone()),
                        "stale acknowledgement must preserve current outbox"
                    );
                    assert!(rows.outbox_refusals(1).unwrap().is_empty());
                    assert_eq!(rows.last_settled_token_seq().unwrap(), None);
                }
            }
            rows.apply(&[SessionEffect::DecideOutbox {
                seq: 1,
                account_incarnation: [2; 16],
                blob_b3: [3; 32],
                refusals: vec![],
            }])
            .unwrap();
            assert_eq!(rows.outbox(1).unwrap(), None);
            assert_eq!(rows.last_settled_token_seq().unwrap(), Some(1));
        }
        check(&mut MemSessionRows::default());
        check(&mut super::sql_fact_row_tests::sql_rows().1);
    }
}
