//! Row-backed device stream decisions. The shell supplies the verified token's
//! pseudonym and resolves signer keys inside the transaction that applies effects.
//! No decision decrypts an envelope or interprets a fenced record's wire.

use std::collections::BTreeSet;

use super::rows::{
    effective_quota, AccountRows, Effect, Pseudonym, RowsError, StreamEntryRow, MAX_SQL_INTEGER,
    STORAGE_CEILING_EXCEEDED,
};
use crate::device_stream::{
    StreamAppendRequest, StreamEnvelope, StreamHeadsRequest, StreamHeadsResponse, StreamPage,
    STREAM_COUNT_CAP, STREAM_HEADS_CAP,
};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamRefusal {
    InvalidRequest {
        field: &'static str,
        head: Option<u64>,
    },
    SeqReused,
    SeqMoved {
        head: u64,
    },
    NotMember,
    VerifyFailed,
    ControlHeadStale,
    FenceStale {
        version: u64,
    },
    StorageCeilingExceeded,
}

impl StreamRefusal {
    pub fn status(&self) -> u16 {
        match self {
            Self::NotMember => 403,
            Self::InvalidRequest { .. } | Self::VerifyFailed => 422,
            _ => 409,
        }
    }

    pub fn body(&self) -> Value {
        match self {
            Self::InvalidRequest { field, head } => {
                let mut body = json!({"error":"invalid_request","field":field});
                if let Some(head) = head {
                    body["head"] = json!(head);
                }
                body
            }
            Self::SeqReused => json!({"error":"seq_reused"}),
            Self::SeqMoved { head } => json!({"error":"seq_moved","head":head}),
            Self::NotMember => json!({"error":"not_member"}),
            Self::VerifyFailed => json!({"error":"verify_failed"}),
            Self::ControlHeadStale => json!({"error":"control_head_stale"}),
            Self::FenceStale { version } => json!({"error":"fence_stale","version":version}),
            Self::StorageCeilingExceeded => json!({"error":STORAGE_CEILING_EXCEEDED}),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StreamAppendSuccess {
    pub seq_end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamDecision<T> {
    pub result: Result<T, StreamRefusal>,
    pub effects: Vec<Effect>,
}

impl<T> StreamDecision<T> {
    fn accept(value: T, effects: Vec<Effect>) -> Self {
        Self {
            result: Ok(value),
            effects,
        }
    }

    fn refuse(error: StreamRefusal) -> Self {
        Self {
            result: Err(error),
            effects: Vec::new(),
        }
    }
}

fn invalid<T>(field: &'static str) -> StreamDecision<T> {
    StreamDecision::refuse(StreamRefusal::InvalidRequest { field, head: None })
}

/// `writer` must come from the verified device token, never from the body.
/// `authorized_signer` resolves a current roster key to its pseudonym. It is
/// deliberately called only after the digest replay and sequence checks.
/// The caller must hold one storage transaction across this decision and apply.
pub fn append<S: AccountRows>(
    rows: &S,
    account: [u8; 16],
    writer: Pseudonym,
    request: &StreamAppendRequest,
    mut authorized_signer: impl FnMut(&[u8; 32]) -> Result<Option<Pseudonym>, RowsError>,
) -> Result<StreamDecision<StreamAppendSuccess>, RowsError> {
    if request.encode().is_err() {
        return Ok(invalid("body"));
    }
    let envelopes = match request
        .entries
        .iter()
        .map(|wire| StreamEnvelope::decode(wire))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(envelopes) => envelopes,
        Err(_) => return Ok(invalid("body")),
    };
    let seq_end = request.seq + envelopes.len() as u64 - 1;
    let head = rows.stream_head(&writer, &request.module_tag)?;
    let mut stored_count = 0;
    if request.seq <= head {
        let through = seq_end.min(head);
        for (seq, digest) in
            rows.stream_digests(&writer, &request.module_tag, request.seq, through)?
        {
            if digest != envelopes[(seq - request.seq) as usize].header.entry_digest {
                return Ok(StreamDecision::refuse(StreamRefusal::SeqReused));
            }
            stored_count += 1;
        }
    }
    // The plaintext digest is stable even if a retry uses a new nonce, signer or
    // control-chain head, or the record version required by its fence has advanced.
    if seq_end <= head && stored_count == envelopes.len() {
        return Ok(StreamDecision::accept(
            StreamAppendSuccess { seq_end },
            Vec::new(),
        ));
    }
    if head.checked_add(1) != Some(request.seq) {
        return Ok(StreamDecision::refuse(StreamRefusal::SeqMoved { head }));
    }

    if !rows.roster()?.devices.contains(&writer) {
        return Ok(StreamDecision::refuse(StreamRefusal::NotMember));
    }
    for envelope in &envelopes {
        if authorized_signer(&envelope.header.common.signer)? != Some(writer) {
            return Ok(StreamDecision::refuse(StreamRefusal::NotMember));
        }
    }
    for (index, envelope) in envelopes.iter().enumerate() {
        let header = &envelope.header;
        if header.common.account_id != account
            || header.writer != writer
            || header.module_tag != request.module_tag
            || header.seq != request.seq + index as u64
            || header.common.control_seq > MAX_SQL_INTEGER
            || envelope.verify_signature().is_err()
        {
            return Ok(StreamDecision::refuse(StreamRefusal::VerifyFailed));
        }
    }
    let control_head = rows.control_head()?;
    // Every admitted envelope names the current head, so a valid batch shares one
    // control seq; read the chain tip once per distinct seq, not once per entry.
    let mut confirmed_tips = BTreeSet::new();
    for envelope in &envelopes {
        let common = &envelope.header.common;
        if common.control_head != control_head {
            return Ok(StreamDecision::refuse(StreamRefusal::ControlHeadStale));
        }
        if confirmed_tips.contains(&common.control_seq) {
            continue;
        }
        let tip = rows.chain_page(common.control_seq, None)?;
        if tip.rows.len() != 1 || tip.next.is_some() || tip.rows[0].seq != common.control_seq {
            return Ok(StreamDecision::refuse(StreamRefusal::ControlHeadStale));
        }
        confirmed_tips.insert(common.control_seq);
    }
    if let Some(fence) = &request.fence {
        let current = rows.agent_record(&fence.row_key)?;
        let version = current.as_ref().map_or(0, |row| row.version);
        if current.is_none() || version != fence.version {
            return Ok(StreamDecision::refuse(StreamRefusal::FenceStale {
                version,
            }));
        }
    }
    let mut registers = rows.registers()?;
    let projected = request
        .entries
        .iter()
        .try_fold(registers.used_bytes, |bytes, wire| {
            bytes.checked_add(wire.len() as u64)
        });
    let Some(projected) = projected.filter(|bytes| {
        *bytes <= effective_quota(registers.quota_bytes) && *bytes <= MAX_SQL_INTEGER
    }) else {
        return Ok(StreamDecision::refuse(
            StreamRefusal::StorageCeilingExceeded,
        ));
    };
    registers.stream_bytes += projected - registers.used_bytes;
    registers.used_bytes = projected;
    let mut effects = Vec::with_capacity(envelopes.len() + 2);
    for (envelope, wire) in envelopes.iter().zip(&request.entries) {
        effects.push(Effect::InsertStreamEntry(StreamEntryRow {
            writer,
            module_tag: request.module_tag,
            seq: envelope.header.seq,
            digest: envelope.header.entry_digest,
            wire: wire.clone(),
        }));
    }
    effects.push(Effect::SetStreamHead {
        writer,
        module_tag: request.module_tag,
        head: seq_end,
    });
    effects.push(Effect::UpdateRegisters(registers));
    Ok(StreamDecision::accept(
        StreamAppendSuccess { seq_end },
        effects,
    ))
}

pub fn page<S: AccountRows>(
    rows: &S,
    writer: &Pseudonym,
    module_tag: &[u8; 32],
    after: u64,
    limit: usize,
) -> Result<StreamDecision<StreamPage>, RowsError> {
    if after > MAX_SQL_INTEGER {
        return Ok(invalid("after"));
    }
    if !(1..=STREAM_COUNT_CAP).contains(&limit) {
        return Ok(invalid("limit"));
    }
    let head = rows.stream_head(writer, module_tag)?;
    if after > head {
        return Ok(StreamDecision::refuse(StreamRefusal::InvalidRequest {
            field: "after",
            head: Some(head),
        }));
    }
    let through = after.saturating_add(limit as u64).min(head);
    let entries = if after == head {
        Vec::new()
    } else {
        rows.stream_entries(writer, module_tag, after + 1, through, limit)?
    };
    Ok(StreamDecision::accept(
        StreamPage { head, entries },
        Vec::new(),
    ))
}

pub fn heads<S: AccountRows>(
    rows: &S,
    request: &StreamHeadsRequest,
) -> Result<StreamDecision<StreamHeadsResponse>, RowsError> {
    if request.writers.is_empty()
        || request.writers.len() > STREAM_HEADS_CAP
        || request.writers.iter().collect::<BTreeSet<_>>().len() != request.writers.len()
    {
        return Ok(invalid("writers"));
    }
    Ok(StreamDecision::accept(
        StreamHeadsResponse {
            heads: rows.stream_heads(&request.module_tag, &request.writers)?,
        },
        Vec::new(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::rows::{AgentRecordRow, MemRows, Registers, RosterState};
    use crate::device_stream::{
        seal_stream, CommonHeader, KeyId, StreamFence, StreamHead, StreamHeader, StreamStableKeys,
    };
    use ed25519_dalek::{Signer, SigningKey};

    const ACCOUNT: [u8; 16] = [1; 16];
    const WRITER: Pseudonym = [2; 16];
    const OTHER: Pseudonym = [3; 16];
    const TAG: [u8; 32] = [4; 32];
    const FENCE: [u8; 32] = [5; 32];
    const CONTROL: [u8; 32] = [6; 32];

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn fixture() -> MemRows {
        let mut rows = MemRows {
            reg: Registers {
                account_incarnation: ACCOUNT,
                ..Default::default()
            },
            control_head: CONTROL,
            roster_state: RosterState {
                devices: vec![WRITER, OTHER],
            },
            ..Default::default()
        };
        rows.control_chain.insert(1, vec![1]);
        rows
    }

    fn request(seq: u64, entries: &[&[u8]]) -> StreamAppendRequest {
        let stable = StreamStableKeys::from_epoch_zero(Some(&[8; 32])).unwrap();
        StreamAppendRequest {
            module_tag: TAG,
            seq,
            fence: None,
            entries: entries
                .iter()
                .enumerate()
                .map(|(i, bytes)| {
                    let seq = seq + i as u64;
                    seal_stream(
                        StreamHeader {
                            common: CommonHeader {
                                envelope_version: 1,
                                account_id: ACCOUNT,
                                signer: signer().verifying_key().to_bytes(),
                                control_head: CONTROL,
                                control_seq: 1,
                                key_id: KeyId { epoch: 0 },
                                nonce: [9; 24],
                            },
                            writer: WRITER,
                            module_tag: TAG,
                            seq,
                            entry_digest: stable.entry_digest(&WRITER, &TAG, seq, bytes).unwrap(),
                        },
                        bytes,
                        &[8; 32],
                        &signer(),
                    )
                    .unwrap()
                    .encode()
                })
                .collect(),
        }
    }

    fn decide(
        rows: &MemRows,
        request: &StreamAppendRequest,
    ) -> StreamDecision<StreamAppendSuccess> {
        append(rows, ACCOUNT, WRITER, request, |key| {
            Ok((*key == signer().verifying_key().to_bytes()).then_some(WRITER))
        })
        .unwrap()
    }

    fn commit(rows: &mut MemRows, request: &StreamAppendRequest) {
        let decision = decide(rows, request);
        assert_eq!(
            decision.result,
            Ok(StreamAppendSuccess {
                seq_end: request.seq + request.entries.len() as u64 - 1
            })
        );
        assert_eq!(decision.effects.len(), request.entries.len() + 2);
        rows.apply(&decision.effects).unwrap();
    }

    fn assert_stream_quota(rows: &MemRows) {
        let wire_bytes: u64 = rows
            .stream_entries
            .values()
            .map(|row| row.wire.len() as u64)
            .sum();
        assert_eq!(rows.reg.stream_bytes, wire_bytes);
        assert_eq!(rows.reg.used_bytes, wire_bytes);
    }

    fn refused<T: std::fmt::Debug>(decision: StreamDecision<T>, expected: StreamRefusal) {
        assert_eq!(decision.result.unwrap_err(), expected);
        assert!(
            decision.effects.is_empty(),
            "a refusal must have zero effects"
        );
    }

    fn edit_envelope(
        request: &mut StreamAppendRequest,
        index: usize,
        edit: impl FnOnce(&mut StreamEnvelope),
    ) {
        let mut envelope = StreamEnvelope::decode(&request.entries[index]).unwrap();
        edit(&mut envelope);
        // Keep signatures valid after changing account, writer, tag or sequence,
        // so these tests fail only when the metadata binding check is missing.
        envelope.signature = signer().sign(&envelope.signing_bytes()).to_bytes();
        request.entries[index] = envelope.encode();
    }

    #[test]
    fn insert_stores_header_digest_and_quota() {
        let mut rows = fixture();
        let req = request(1, &[b"\xff\0\xfe", b"second"]);
        let bytes = req
            .entries
            .iter()
            .map(|wire| wire.len() as u64)
            .sum::<u64>();
        commit(&mut rows, &req);
        assert_eq!(rows.reg.used_bytes, bytes);
        assert_eq!(rows.stream_wire_bytes().unwrap(), bytes);
        assert_eq!(rows.stream_head(&WRITER, &TAG).unwrap(), 2);
        assert_eq!(rows.stream_head(&OTHER, &TAG).unwrap(), 0);
        assert_eq!(rows.stream_head(&WRITER, &[0; 32]).unwrap(), 0);
        for (i, wire) in req.entries.iter().enumerate() {
            let stored = &rows.stream_entries[&(WRITER, TAG, i as u64 + 1)];
            assert_eq!(stored.wire, *wire);
            assert_eq!(
                stored.digest,
                StreamEnvelope::decode(wire).unwrap().header.entry_digest
            );
        }
        assert_stream_quota(&rows);
        assert_eq!(rows.reg.stream_bytes, bytes);
    }

    #[test]
    fn resend_ignores_moved_fence_control_and_removed_member() {
        let mut rows = fixture();
        let mut req = request(1, &[b"one", b"two"]);
        req.fence = Some(StreamFence {
            row_key: FENCE,
            version: 1,
        });
        rows.agent_records.insert(
            FENCE,
            AgentRecordRow {
                row_key: FENCE,
                version: 1,
                author: OTHER,
                wire: vec![0xff],
            },
        );
        commit(&mut rows, &req);
        let used_bytes = rows.reg.used_bytes;
        rows.agent_records.get_mut(&FENCE).unwrap().version = 2;
        rows.control_head = [99; 32];
        rows.control_chain.insert(2, vec![2]);
        for removed in [false, true] {
            if removed {
                rows.roster_state.devices.clear();
            }
            let decision = append(&rows, ACCOUNT, WRITER, &req, |_| {
                panic!("replay consulted signer binding")
            })
            .unwrap();
            assert_eq!(decision.result, Ok(StreamAppendSuccess { seq_end: 2 }));
            assert!(decision.effects.is_empty());
            rows.apply(&decision.effects).unwrap();
            assert_eq!(rows.reg.used_bytes, used_bytes);
            assert_eq!(rows.stream_entries.len(), 2);
            assert_eq!(rows.stream_head(&WRITER, &TAG).unwrap(), 2);
        }
    }

    #[test]
    fn resend_uses_digest_not_wire_or_signature() {
        let mut rows = fixture();
        let mut req = request(1, &[b"same"]);
        commit(&mut rows, &req);
        edit_envelope(&mut req, 0, |e| {
            e.header.common.nonce = [77; 24];
            e.ciphertext[0] ^= 1;
        });
        let wire = req.entries.first_mut().unwrap();
        *wire.last_mut().unwrap() ^= 1;
        let decision = decide(&rows, &req);
        assert_eq!(decision.result.unwrap().seq_end, 1);
        assert!(decision.effects.is_empty());
    }

    #[test]
    fn quota_equality_and_resend_at_full_quota() {
        let mut rows = fixture();
        let req = request(1, &[b"full"]);
        rows.reg.quota_bytes = req.entries[0].len() as u64;
        commit(&mut rows, &req);
        assert_eq!(rows.reg.used_bytes, rows.reg.quota_bytes);
        let decision = decide(&rows, &req);
        assert_eq!(decision.result.unwrap().seq_end, 1);
        assert!(decision.effects.is_empty());
        assert_stream_quota(&rows);
    }

    #[test]
    fn quota_one_byte_over_and_integer_overflow_refuse() {
        let req = request(1, &[b"full"]);
        let len = req.entries[0].len() as u64;
        for (used, quota) in [
            (0, len - 1),
            (MAX_SQL_INTEGER - len + 1, MAX_SQL_INTEGER + 1),
            (u64::MAX, u64::MAX),
        ] {
            let mut rows = fixture();
            rows.reg.used_bytes = used;
            rows.reg.quota_bytes = quota;
            refused(decide(&rows, &req), StreamRefusal::StorageCeilingExceeded);
            assert!(rows.stream_entries.is_empty());
            assert_eq!(rows.reg.used_bytes, used);
        }
    }

    #[test]
    fn quota_counts_every_wire_in_batch() {
        let mut rows = fixture();
        let req = request(1, &[b"first", b"last"]);
        rows.reg.quota_bytes = req.entries.iter().map(|w| w.len() as u64).sum::<u64>() - 1;
        refused(decide(&rows, &req), StreamRefusal::StorageCeilingExceeded);
    }

    #[test]
    fn seq_reused_precedes_moved_and_authorization() {
        let mut rows = fixture();
        commit(&mut rows, &request(1, &[b"one", b"two"]));
        rows.roster_state.devices.clear();
        let req = request(2, &[b"changed", b"three"]);
        refused(
            append(&rows, ACCOUNT, WRITER, &req, |_| {
                panic!("overlap consulted signer")
            })
            .unwrap(),
            StreamRefusal::SeqReused,
        );
        let error = StreamRefusal::SeqReused;
        assert_eq!(error.status(), 409);
        assert_eq!(error.body(), json!({"error":"seq_reused"}));
    }

    #[test]
    fn gaps_and_partial_overlap_return_unchanged_head() {
        let mut rows = fixture();
        commit(&mut rows, &request(1, &[b"one", b"two"]));
        for req in [request(4, &[b"gap"]), request(2, &[b"two", b"three"])] {
            refused(decide(&rows, &req), StreamRefusal::SeqMoved { head: 2 });
        }
        assert_eq!(
            StreamRefusal::SeqMoved { head: 2 }.body(),
            json!({"error":"seq_moved","head":2})
        );
    }

    #[test]
    fn missing_digest_is_not_a_successful_resend() {
        let mut rows = fixture();
        let req = request(1, &[b"one", b"two"]);
        commit(&mut rows, &req);
        rows.stream_entries.remove(&(WRITER, TAG, 1));
        refused(decide(&rows, &req), StreamRefusal::SeqMoved { head: 2 });
    }

    #[test]
    fn token_writer_owns_namespace_and_must_be_current() {
        let mut rows = fixture();
        let req = request(1, &[b"one"]);
        rows.roster_state.devices.retain(|device| *device != WRITER);
        refused(
            append(&rows, ACCOUNT, WRITER, &req, |_| {
                panic!("removed token checked signer")
            })
            .unwrap(),
            StreamRefusal::NotMember,
        );
        rows.roster_state.devices.push(WRITER);
        refused(
            append(&rows, ACCOUNT, OTHER, &req, |_| Ok(Some(WRITER))).unwrap(),
            StreamRefusal::NotMember,
        );
        assert!(rows.stream_heads.is_empty());
        assert_eq!(StreamRefusal::NotMember.status(), 403);
    }

    #[test]
    fn all_signers_checked_before_any_verification() {
        let rows = fixture();
        let mut req = request(1, &[b"one", b"two"]);
        *req.entries[0].last_mut().unwrap() ^= 1;
        edit_envelope(&mut req, 1, |e| e.header.common.signer = [55; 32]);
        refused(decide(&rows, &req), StreamRefusal::NotMember);
        refused(
            append(&rows, ACCOUNT, WRITER, &request(1, &[b"one"]), |_| {
                Ok(Some(OTHER))
            })
            .unwrap(),
            StreamRefusal::NotMember,
        );
    }

    #[test]
    fn every_header_binding_is_verified_before_control_and_fence() {
        let mut rows = fixture();
        rows.control_head = [99; 32];
        for field in ["account", "writer", "module_tag", "seq", "control_seq"] {
            let mut req = request(1, &[b"one", b"two"]);
            req.fence = Some(StreamFence {
                row_key: FENCE,
                version: 1,
            });
            edit_envelope(&mut req, 1, |e| match field {
                "account" => e.header.common.account_id = OTHER,
                "writer" => e.header.writer = OTHER,
                "module_tag" => e.header.module_tag = [99; 32],
                "seq" => e.header.seq = 3,
                "control_seq" => e.header.common.control_seq = MAX_SQL_INTEGER + 1,
                _ => unreachable!(),
            });
            refused(decide(&rows, &req), StreamRefusal::VerifyFailed);
        }
        assert_eq!(StreamRefusal::VerifyFailed.status(), 422);
    }

    #[test]
    fn last_bad_signature_has_no_effects() {
        let rows = fixture();
        let mut req = request(1, &[b"one", b"two"]);
        *req.entries[1].last_mut().unwrap() ^= 1;
        refused(decide(&rows, &req), StreamRefusal::VerifyFailed);
        assert_eq!(rows.reg.used_bytes, 0);
        assert!(rows.stream_heads.is_empty());
    }

    #[test]
    fn current_control_head_and_sequence_are_both_required() {
        let mut rows = fixture();
        let mut req = request(1, &[b"one"]);
        req.fence = Some(StreamFence {
            row_key: FENCE,
            version: 1,
        });
        rows.control_head = [99; 32];
        refused(decide(&rows, &req), StreamRefusal::ControlHeadStale);
        rows.control_head = CONTROL;
        rows.control_chain.insert(2, vec![2]);
        refused(decide(&rows, &req), StreamRefusal::ControlHeadStale);
        rows.control_chain.clear();
        refused(decide(&rows, &req), StreamRefusal::ControlHeadStale);
    }

    #[test]
    fn fence_uses_only_exact_existing_version() {
        let mut rows = fixture();
        let mut req = request(1, &[b"one"]);
        req.fence = Some(StreamFence {
            row_key: FENCE,
            version: 3,
        });
        refused(
            decide(&rows, &req),
            StreamRefusal::FenceStale { version: 0 },
        );
        rows.agent_records.insert(
            FENCE,
            AgentRecordRow {
                row_key: FENCE,
                version: 4,
                author: OTHER,
                wire: vec![0xff, 0, 0xfe],
            },
        );
        refused(
            decide(&rows, &req),
            StreamRefusal::FenceStale { version: 4 },
        );
        req.fence.as_mut().unwrap().version = 4;
        commit(&mut rows, &req);
        assert_eq!(
            StreamRefusal::FenceStale { version: 4 }.body(),
            json!({"error":"fence_stale","version":4})
        );
    }

    #[test]
    fn unfenced_append_needs_no_record() {
        let mut rows = fixture();
        commit(&mut rows, &request(1, &[b"one"]));
        assert!(rows.agent_records.is_empty());
    }

    #[test]
    fn malformed_append_is_invalid_with_no_effects() {
        let rows = fixture();
        let mut cases = Vec::new();
        let mut req = request(1, &[b"one"]);
        req.seq = 0;
        cases.push(req);
        let mut req = request(1, &[b"one"]);
        req.seq = MAX_SQL_INTEGER + 1;
        cases.push(req);
        let mut req = request(1, &[b"one"]);
        req.entries.clear();
        cases.push(req);
        let mut req = request(1, &[b"one"]);
        req.entries[0].pop();
        cases.push(req);
        let mut req = request(1, &[b"one"]);
        req.entries[0].push(0);
        cases.push(req);
        for req in cases {
            refused(
                decide(&rows, &req),
                StreamRefusal::InvalidRequest {
                    field: "body",
                    head: None,
                },
            );
        }
    }

    #[test]
    fn page_returns_present_rows_only_in_ascending_window() {
        let mut rows = fixture();
        commit(&mut rows, &request(1, &[b"one", b"two", b"three", b"four"]));
        rows.stream_entries.remove(&(WRITER, TAG, 2));
        let decision = page(&rows, &WRITER, &TAG, 1, 2).unwrap();
        assert!(decision.effects.is_empty());
        let result = decision.result.unwrap();
        assert_eq!(result.head, 4);
        assert_eq!(
            result.entries.iter().map(|row| row.seq).collect::<Vec<_>>(),
            vec![3]
        );
        assert_eq!(
            result.entries[0].wire,
            rows.stream_entries[&(WRITER, TAG, 3)].wire
        );
        let result = page(&rows, &WRITER, &TAG, 0, 4).unwrap().result.unwrap();
        assert_eq!(
            result.entries.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![1, 3, 4]
        );
        rows.stream_entries.clear();
        let result = page(&rows, &WRITER, &TAG, 0, 4).unwrap().result.unwrap();
        assert!(result.entries.is_empty());
        assert_eq!(result.head, 4);
    }

    #[test]
    fn page_stops_before_byte_cap_and_can_resume() {
        let mut rows = fixture();
        let cap = crate::agent_sync::limits::PAGE_DATA_CAP;
        for seq in 1..=4 {
            rows.stream_entries.insert(
                (WRITER, TAG, seq),
                StreamEntryRow {
                    writer: WRITER,
                    module_tag: TAG,
                    seq,
                    digest: [0; 32],
                    wire: vec![seq as u8; cap / 2],
                },
            );
        }
        rows.stream_heads.insert((WRITER, TAG), 4);
        let first = page(&rows, &WRITER, &TAG, 0, 4).unwrap().result.unwrap();
        assert_eq!(
            first.entries.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(
            first.entries.iter().map(|r| r.wire.len()).sum::<usize>(),
            cap
        );
        let second = page(&rows, &WRITER, &TAG, 2, 4).unwrap().result.unwrap();
        assert_eq!(
            second.entries.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![3, 4]
        );
        rows.stream_entries.get_mut(&(WRITER, TAG, 1)).unwrap().wire = vec![0; cap + 1];
        assert!(page(&rows, &WRITER, &TAG, 0, 4)
            .unwrap()
            .result
            .unwrap()
            .entries
            .is_empty());
    }

    #[test]
    fn page_bounds_after_limit_and_empty_head() {
        let mut rows = fixture();
        assert_eq!(
            page(&rows, &WRITER, &TAG, 0, 1).unwrap().result.unwrap(),
            StreamPage {
                head: 0,
                entries: vec![]
            }
        );
        commit(&mut rows, &request(1, &[b"one", b"two"]));
        assert!(page(&rows, &WRITER, &TAG, 2, 1)
            .unwrap()
            .result
            .unwrap()
            .entries
            .is_empty());
        let error = StreamRefusal::InvalidRequest {
            field: "after",
            head: Some(2),
        };
        refused(page(&rows, &WRITER, &TAG, 3, 1).unwrap(), error.clone());
        assert_eq!(error.status(), 422);
        assert_eq!(
            error.body(),
            json!({"error":"invalid_request","field":"after","head":2})
        );
        for limit in [0, 257] {
            refused(
                page(&rows, &WRITER, &TAG, 0, limit).unwrap(),
                StreamRefusal::InvalidRequest {
                    field: "limit",
                    head: None,
                },
            );
        }
        refused(
            page(&rows, &WRITER, &TAG, MAX_SQL_INTEGER + 1, 1).unwrap(),
            StreamRefusal::InvalidRequest {
                field: "after",
                head: None,
            },
        );
    }

    #[test]
    fn heads_preserve_request_order_zero_and_namespace() {
        let mut rows = fixture();
        rows.stream_heads.insert((WRITER, TAG), 5);
        rows.stream_heads.insert((OTHER, [99; 32]), 9);
        let decision = heads(
            &rows,
            &StreamHeadsRequest {
                module_tag: TAG,
                writers: vec![OTHER, WRITER, [0; 16]],
            },
        )
        .unwrap();
        assert!(decision.effects.is_empty());
        assert_eq!(
            decision.result.unwrap().heads,
            vec![
                StreamHead {
                    writer: OTHER,
                    head: 0
                },
                StreamHead {
                    writer: WRITER,
                    head: 5
                },
                StreamHead {
                    writer: [0; 16],
                    head: 0
                }
            ]
        );
        assert_eq!(rows.stream_heads.len(), 2);
    }

    #[test]
    fn duplicate_heads_are_invalid() {
        let rows = fixture();
        for writers in [
            vec![WRITER, WRITER],
            vec![],
            (0..65).map(|i| [i; 16]).collect(),
        ] {
            refused(
                heads(
                    &rows,
                    &StreamHeadsRequest {
                        module_tag: TAG,
                        writers,
                    },
                )
                .unwrap(),
                StreamRefusal::InvalidRequest {
                    field: "writers",
                    head: None,
                },
            );
        }
    }

    #[test]
    fn stream_reads_are_bounded_and_apply_is_atomic() {
        let mut rows = fixture();
        assert!(rows.stream_digests(&WRITER, &TAG, 1, 257).is_err());
        assert!(rows.stream_digests(&WRITER, &TAG, 0, 1).is_err());
        assert!(rows.stream_digests(&WRITER, &TAG, 2, 1).is_err());
        assert!(rows.stream_entries(&WRITER, &TAG, 1, 2, 0).is_err());
        let req = request(1, &[b"one"]);
        let decision = decide(&rows, &req);
        rows.fail_next_batch = true;
        assert!(rows.apply(&decision.effects).is_err());
        assert!(rows.stream_entries.is_empty());
        assert!(rows.stream_heads.is_empty());
        assert_eq!(rows.reg.used_bytes, 0);
        rows.apply(&decision.effects).unwrap();
        assert!(rows.apply(&decision.effects).is_err());
        assert_eq!(rows.stream_entries.len(), 1);
        assert_stream_quota(&rows);
    }
}
