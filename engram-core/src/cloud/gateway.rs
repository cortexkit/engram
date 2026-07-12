//! The account-DO request gateway: pure state-in/state-out processing
//! of §2A mutating requests. The Cloudflare DO shell persists the
//! state blob and forwards request bytes; every decision lives here,
//! natively testable, same Rust as the clients.
//!
//! Wire contract (POST /account/:id/op body):
//!   req_len u32 | signed_req wire | op body bytes
//! The envelope's body_digest must match the op body (verify_req).
//!
//! State: the verified control chain (raw records — the roster state
//! machine replays it on load; no derived state is trusted from
//! storage), the nonce ledger, head cells, and the generation. The
//! chain IS the authorization ground truth (§2A.2); replaying it on
//! every load makes a storage-tampered roster unrepresentable — a
//! corrupted chain fails verification and the DO refuses to serve.
//!
//! v1 slice ops: GENESIS_CREATE (bootstrap predicate: first record,
//! attestation checked by the Worker edge before forwarding — REQ-2A-8
//! marker carried), CONTROL_HEAD_CAS (roster/rotation/gc records),
//! MANIFEST_HEAD_CAS (device head cells, descendant-only enforced
//! client-side, CAS enforced here). The remaining ops join as their
//! slices land; unknown-but-valid ops answer NotImplemented — typed,
//! never silent.

use std::collections::BTreeMap;

use crate::control::{
    record_from_bytes, verify_chain, ControlRecord, RecordBody, RosterState,
};
use crate::signed_req::{req_from_bytes, verify_req, Operation, ReqError, SignedReq};

/// Durable gateway state. Serialization is a strict custom encoding
/// (same discipline as every other wire format in the system).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GatewayState {
    /// Raw control records, verified on every load.
    pub chain: Vec<Vec<u8>>,
    /// Seen nonces with their expiry (pruned by expiry sweep).
    pub nonces: BTreeMap<[u8; 24], u64>,
    /// Device head cells: pseudonym → full CommitRef (gate-3 finding 7).
    pub heads: BTreeMap<[u8; 16], HeadRef>,
    pub account_generation: u32,
}

/// A head cell's CommitRef fields: (object_id, commit_hash, key_epoch,
/// encoding_id).
pub type HeadRef = ([u8; 16], [u8; 32], u32, u8);

#[derive(Debug, PartialEq, Eq)]
pub enum GatewayError {
    Malformed,
    Req(ReqError),
    /// Nonce already seen inside its expiry window (replay).
    NonceReplayed,
    /// Envelope expiry is in the past (DO time).
    Expired,
    /// The op's precondition failed (CAS mismatch, bad chain append).
    Precondition(&'static str),
    /// Recognized op whose slice hasn't landed.
    NotImplemented(Operation),
    /// State blob failed verification on load — refuse to serve.
    CorruptState,
}

/// One processed request: the state mutation happened iff Ok.
#[derive(Debug, PartialEq, Eq)]
pub enum GatewayOk {
    GenesisCreated { head: [u8; 32] },
    ControlAppended { head: [u8; 32], seq: u64 },
    HeadCasOk,
}

pub struct Gateway {
    pub state: GatewayState,
    /// Verified roster replayed from the chain at load.
    roster: Option<RosterState>,
}

impl Gateway {
    /// Load from the persisted state; an empty state is a fresh DO
    /// awaiting GENESIS_CREATE. A chain that fails verification is
    /// CorruptState — the DO refuses rather than guesses.
    pub fn load(state: GatewayState) -> Result<Self, GatewayError> {
        let roster = if state.chain.is_empty() {
            None
        } else {
            let records: Vec<ControlRecord> = state
                .chain
                .iter()
                .map(|w| record_from_bytes(w).ok_or(GatewayError::CorruptState))
                .collect::<Result<_, _>>()?;
            Some(verify_chain(&records).map_err(|_| GatewayError::CorruptState)?)
        };
        Ok(Self { state, roster })
    }

    /// Process one mutating request. `now_do_ms` is DO time (the
    /// authority for expiry, §2A.4d).
    pub fn process(&mut self, body: &[u8], now_do_ms: u64) -> Result<GatewayOk, GatewayError> {
        // ---- decode the two-part body ----------------------------------
        if body.len() < 4 {
            return Err(GatewayError::Malformed);
        }
        let req_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
        let rest = &body[4..];
        if rest.len() < req_len {
            return Err(GatewayError::Malformed);
        }
        let (req_wire, op_body) = rest.split_at(req_len);
        let req = req_from_bytes(req_wire).ok_or(GatewayError::Malformed)?;

        // ---- freshness: expiry + nonce (REQ-2A-4d) ----------------------
        if now_do_ms >= req.expiry_do_ms {
            return Err(GatewayError::Expired);
        }
        if self.state.nonces.contains_key(&req.nonce) {
            return Err(GatewayError::NonceReplayed);
        }

        // ---- authorization ---------------------------------------------
        let result = match req.operation {
            Operation::GenesisCreate => self.genesis_create(&req, op_body),
            Operation::ControlHeadCas => self.control_append(&req, op_body),
            Operation::ManifestHeadCas => self.head_cas(&req, op_body),
            other => Err(GatewayError::NotImplemented(other)),
        }?;

        // Nonce recorded only for ACCEPTED requests: a denied envelope
        // spends nothing (the signature gate already binds it), and
        // recording rejects would let junk grow the ledger unboundedly.
        self.state.nonces.insert(req.nonce, req.expiry_do_ms);
        self.state.nonces.retain(|_, exp| *exp > now_do_ms);
        Ok(result)
    }

    /// GENESIS_CREATE (bootstrap predicate, REQ-2A-4b): valid only on
    /// an EMPTY account; op body = the genesis record; the envelope's
    /// signer must be the genesis device key itself. The step-up
    /// attestation gate runs at the Worker edge (CKCRED contract);
    /// this predicate is the DO-side half.
    fn genesis_create(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        if self.roster.is_some() {
            return Err(GatewayError::Precondition("account already created"));
        }
        let record = record_from_bytes(op_body).ok_or(GatewayError::Malformed)?;
        if !matches!(record.body, RecordBody::Genesis { .. }) {
            return Err(GatewayError::Precondition("genesis record required"));
        }
        if record.signer_pubkey != req.signer_pubkey {
            return Err(GatewayError::Precondition("envelope signer must be genesis device"));
        }
        // Chain-of-one must verify (signature, structure, self-binding).
        let roster =
            verify_chain(std::slice::from_ref(&record)).map_err(|_| GatewayError::Malformed)?;
        if roster.account_id != req.account_id {
            return Err(GatewayError::Precondition("genesis names a different account"));
        }
        // Envelope must verify against the just-created roster (the
        // bootstrap predicate: signer IS the roster it creates).
        verify_req(req, op_body, &roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;

        let head = roster.head;
        self.state.chain.push(op_body.to_vec());
        self.roster = Some(roster);
        Ok(GatewayOk::GenesisCreated { head })
    }

    /// CONTROL_HEAD_CAS: append one control record. The record's own
    /// chain rules (parent, seq, per-type authorization) are enforced
    /// by re-verifying the extended chain — the roster state machine
    /// is the single authority, never re-implemented here.
    fn control_append(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;

        let record = record_from_bytes(op_body).ok_or(GatewayError::Malformed)?;
        // CAS discipline: resource_id names the head this append
        // expects (serialization under concurrent writers).
        if req.resource_id != roster.head {
            return Err(GatewayError::Precondition("control head moved"));
        }
        let mut records: Vec<ControlRecord> = self
            .state
            .chain
            .iter()
            .map(|w| record_from_bytes(w).expect("verified at load"))
            .collect();
        records.push(record.clone());
        let new_roster = verify_chain(&records).map_err(|_| {
            GatewayError::Precondition("record rejected by chain rules")
        })?;

        let head = new_roster.head;
        let seq = new_roster.head_seq;
        self.state.chain.push(op_body.to_vec());
        self.roster = Some(new_roster);
        Ok(GatewayOk::ControlAppended { head, seq })
    }

    /// MANIFEST_HEAD_CAS: move one device head cell. Op body =
    /// pseudonym[16] || expected (present u8, CommitRef?) || new
    /// CommitRef, where CommitRef = object_id[16] || commit_hash[32]
    /// || key_epoch u32 || encoding_id u8.
    fn head_cas(&mut self, req: &SignedReq, op_body: &[u8]) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;

        // The signer moves ITS OWN head cell only (§6.2: one CAS cell
        // per device; heads move only via their device).
        let pseudonym: [u8; 16] = op_body.get(0..16).ok_or(GatewayError::Malformed)?
            .try_into()
            .unwrap();
        let signer_pseudonym = roster
            .devices
            .get(&req.signer_pubkey)
            .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
        if *signer_pseudonym != pseudonym {
            return Err(GatewayError::Precondition("head cell belongs to another device"));
        }

        const REF_LEN: usize = 16 + 32 + 4 + 1;
        let parse_ref = |b: &[u8]| -> Option<HeadRef> {
            Some((
                b.get(0..16)?.try_into().ok()?,
                b.get(16..48)?.try_into().ok()?,
                u32::from_le_bytes(b.get(48..52)?.try_into().ok()?),
                *b.get(52)?,
            ))
        };
        let present = *op_body.get(16).ok_or(GatewayError::Malformed)?;
        let (expected, new_at) = match present {
            0 => (None, 17),
            1 => (
                Some(parse_ref(&op_body[17..]).ok_or(GatewayError::Malformed)?),
                17 + REF_LEN,
            ),
            _ => return Err(GatewayError::Malformed),
        };
        let new_ref = parse_ref(op_body.get(new_at..).ok_or(GatewayError::Malformed)?)
            .ok_or(GatewayError::Malformed)?;
        if op_body.len() != new_at + REF_LEN {
            return Err(GatewayError::Malformed);
        }

        let current = self.state.heads.get(&pseudonym).copied();
        if current != expected {
            return Err(GatewayError::Precondition("head CAS mismatch"));
        }
        self.state.heads.insert(pseudonym, new_ref);
        Ok(GatewayOk::HeadCasOk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::sign_record;
    use crate::signed_req::sign_req;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn genesis_record(device: &SigningKey) -> ControlRecord {
        sign_record(
            [0; 32],
            0,
            device,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [0x01; 16],
                recovery_authority_pubkey: key(9).verifying_key().to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0xCC; 32],
                ts: 1,
            },
        )
    }

    fn wire_body(req: &SignedReq, op_body: &[u8]) -> Vec<u8> {
        let req_wire = crate::signed_req::req_to_bytes(req);
        let mut b = (req_wire.len() as u32).to_le_bytes().to_vec();
        b.extend_from_slice(&req_wire);
        b.extend_from_slice(op_body);
        b
    }

    fn signed(
        device: &SigningKey,
        op: Operation,
        resource: [u8; 32],
        op_body: &[u8],
        head: [u8; 32],
        nonce_seed: u8,
    ) -> Vec<u8> {
        let req = sign_req(
            device,
            [0xAA; 16],
            op,
            resource,
            op_body,
            [nonce_seed; 16],
            [nonce_seed; 24],
            10_000,
            head,
            0,
        );
        wire_body(&req, op_body)
    }

    fn fresh_with_genesis() -> (Gateway, SigningKey, [u8; 32]) {
        let d = key(1);
        let g = genesis_record(&d);
        let g_wire = crate::control::record_to_bytes(&g);
        let mut gw = Gateway::load(GatewayState::default()).unwrap();
        let body = signed(&d, Operation::GenesisCreate, [0; 32], &g_wire, [0; 32], 1);
        let GatewayOk::GenesisCreated { head } = gw.process(&body, 100).unwrap() else {
            panic!("genesis must create");
        };
        (gw, d, head)
    }

    #[test]
    fn genesis_then_reload_then_head_cas() {
        let (gw, d, control_head) = fresh_with_genesis();

        // Reload from the persisted state (the DO restart path): the
        // chain re-verifies.
        let mut gw = Gateway::load(gw.state).unwrap();

        // First head CAS: absent → some ref.
        let mut op = Vec::new();
        op.extend_from_slice(&[0x01; 16]); // own pseudonym
        op.push(0); // expected: absent
        op.extend_from_slice(&[0xE1; 16]);
        op.extend_from_slice(&[0xE2; 32]);
        op.extend_from_slice(&0u32.to_le_bytes());
        op.push(1);
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 2);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);

        // Same CAS again (absent-expected) now fails: the cell moved.
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 3);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("head CAS mismatch"))
        );
    }

    #[test]
    fn genesis_only_once_and_only_self_signed() {
        let (mut gw, d, _) = fresh_with_genesis();
        let g_wire = crate::control::record_to_bytes(&genesis_record(&d));
        let body = signed(&d, Operation::GenesisCreate, [0; 32], &g_wire, [0; 32], 4);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("account already created"))
        );

        // A genesis record signed by X inside an envelope signed by Y.
        let mut gw2 = Gateway::load(GatewayState::default()).unwrap();
        let outsider = key(7);
        let g_wire = crate::control::record_to_bytes(&genesis_record(&d));
        let body = signed(&outsider, Operation::GenesisCreate, [0; 32], &g_wire, [0; 32], 5);
        assert_eq!(
            gw2.process(&body, 100),
            Err(GatewayError::Precondition("envelope signer must be genesis device"))
        );
    }

    #[test]
    fn control_append_and_revoked_device_loses_access() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let d2 = key(2);

        // Add device 2 via CONTROL_HEAD_CAS.
        let add = sign_record(
            control_head,
            1,
            &d,
            RecordBody::RosterAdd {
                new_pubkey: d2.verifying_key().to_bytes(),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        let add_wire = crate::control::record_to_bytes(&add);
        let body = signed(&d, Operation::ControlHeadCas, control_head, &add_wire, control_head, 6);
        let GatewayOk::ControlAppended { head: head2, seq } = gw.process(&body, 100).unwrap()
        else {
            panic!("append");
        };
        assert_eq!(seq, 1);

        // Device 2 can now mutate (its own head cell)…
        let mut op = Vec::new();
        op.extend_from_slice(&[0x02; 16]);
        op.push(0);
        op.extend_from_slice(&[0xE1; 16]);
        op.extend_from_slice(&[0xE2; 32]);
        op.extend_from_slice(&0u32.to_le_bytes());
        op.push(1);
        let body = signed(&d2, Operation::ManifestHeadCas, [0; 32], &op, head2, 7);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);

        // Revoke device 2; its envelopes now fail — and an envelope
        // signed against the PRE-revocation head fails too
        // (STALE_CONTROL_HEAD closes the race).
        let revoke = sign_record(
            head2,
            2,
            &d,
            RecordBody::RosterRevoke {
                revoked_pubkey: d2.verifying_key().to_bytes(),
                reason_class: 0,
                ts: 3,
            },
        );
        let revoke_wire = crate::control::record_to_bytes(&revoke);
        let body = signed(&d, Operation::ControlHeadCas, head2, &revoke_wire, head2, 8);
        let GatewayOk::ControlAppended { head: head3, .. } = gw.process(&body, 100).unwrap()
        else {
            panic!("append");
        };

        let body = signed(&d2, Operation::ManifestHeadCas, [0; 32], &op, head2, 9);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Req(ReqError::StaleControlHead))
        );
        let body = signed(&d2, Operation::ManifestHeadCas, [0; 32], &op, head3, 10);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Req(ReqError::UnauthorizedSigner))
        );
    }

    #[test]
    fn replay_expiry_and_cross_device_cells() {
        let (mut gw, d, control_head) = fresh_with_genesis();

        let mut op = Vec::new();
        op.extend_from_slice(&[0x01; 16]);
        op.push(0);
        op.extend_from_slice(&[0xE1; 16]);
        op.extend_from_slice(&[0xE2; 32]);
        op.extend_from_slice(&0u32.to_le_bytes());
        op.push(1);

        // Expired envelope.
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 11);
        assert_eq!(gw.process(&body, 20_000), Err(GatewayError::Expired));

        // Successful op, then the SAME wire replayed → nonce.
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 12);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);
        assert_eq!(gw.process(&body, 100), Err(GatewayError::NonceReplayed));

        // A device cannot move another device's head cell.
        let mut foreign = Vec::new();
        foreign.extend_from_slice(&[0x99; 16]); // not d's pseudonym
        foreign.push(0);
        foreign.extend_from_slice(&[0xE1; 16]);
        foreign.extend_from_slice(&[0xE2; 32]);
        foreign.extend_from_slice(&0u32.to_le_bytes());
        foreign.push(1);
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &foreign, control_head, 13);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("head cell belongs to another device"))
        );
    }

    #[test]
    fn corrupt_state_refuses_to_serve() {
        let (gw, _, _) = fresh_with_genesis();
        let mut state = gw.state;
        // Flip a byte inside the stored genesis record.
        let mid = state.chain[0].len() / 2;
        state.chain[0][mid] ^= 1;
        assert_eq!(Gateway::load(state).err(), Some(GatewayError::CorruptState));
    }

    #[test]
    fn unimplemented_ops_are_typed() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let body = signed(&d, Operation::RestorePin, [0; 32], b"pin", control_head, 14);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::NotImplemented(Operation::RestorePin))
        );
    }
}
