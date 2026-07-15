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
    /// Reservations keyed (pub_id, attempt) — §7/V18.
    pub reservations: BTreeMap<([u8; 16], u32), ReservationRow>,
    /// Live object table: object_id → (bytes, quarantined, pin_count).
    /// Uploaded objects register here at OBJECT_COMMIT.
    pub objects: BTreeMap<[u8; 16], (u64, bool, u32)>,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    /// Versioned restore-pin ledger (§10.1, closure finding 10): every
    /// RESTORE_PIN bumps the generation, invalidating in-flight GC
    /// plans. Rows: generation → (roots, expires_do_ms).
    pub pin_generation: u64,
    pub restore_pins: BTreeMap<u64, (Vec<[u8; 16]>, u64)>,
    /// Journal-intent index (§12.4): per device pseudonym, the ordered
    /// list of (intent_seq, object_id, kind) registrations. PROTECTED
    /// class — GC never names these; DO-loss reconstruction replays
    /// them.
    pub journal_intents: BTreeMap<[u8; 16], Vec<IntentRow>>,
    /// §13 purge flag: set by ACCOUNT_PURGE_REQUEST, consumed by the
    /// Worker's deletion job. A purging account refuses all mutations.
    pub purging: bool,
    /// §12.4 REOPEN RULE (audit #6): after DO_RESEED, writes stay FROZEN
    /// until every unrevoked roster device confirms its own head cell
    /// (ReseedConfirm) or the recovery authority overrides the missing
    /// ones (ReseedOverride). The set holds the pseudonyms still
    /// awaiting confirmation; empty ⇒ writes reopen. `None` ⇒ no reseed
    /// pending, writes open (the normal steady state).
    pub reseed_unconfirmed: Option<std::collections::BTreeSet<[u8; 16]>>,
}

/// One journal-intent registration: (intent_seq, object_id, kind)
/// where kind: 0 intent | 1 landed | 2 rollup.
pub type IntentRow = (u64, [u8; 16], u8);

/// A head cell's CommitRef fields: (object_id, commit_hash, key_epoch,
/// encoding_id).
pub type HeadRef = ([u8; 16], [u8; 32], u32, u8);

/// One reservation row (design §7 RESERVED; V18 lifecycle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationRow {
    pub pub_id: [u8; 16],
    pub attempt: u32,
    pub intent_digest: [u8; 32],
    pub bytes: u64,
    pub pins: Vec<[u8; 16]>,
    /// The publication-class object-ids this reservation AUTHORIZES for
    /// upload (audit #2b). A PUT of a publication object is admitted
    /// only if its id is in some OPEN reservation's set — an attacker
    /// without a reservation cannot spend R2 storage. Bounded because
    /// the reservation counted these objects' bytes against quota.
    pub upload_ids: Vec<[u8; 16]>,
    /// 0 reserved | 1 finalized | 2 aborted | 3 expired
    pub state: u8,
    pub expires_do_ms: u64,
}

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
    Reserved,
    ObjectCommitted,
    /// Reservation state answered from the idempotency path (§7
    /// resume-by-pub_id): 0..3 per ReservationRow::state.
    ReservationState(u8),
    PinSet { pin_generation: u64 },
    Quarantined { count: u64 },
    Deleted { count: u64, freed_bytes: u64 },
    Unquarantined { count: u64 },
    IntentRegistered { intent_seq: u64 },
    Reseeded { account_generation: u32, heads: u64 },
    /// §12.4 REOPEN RULE: a device confirmed (or the authority
    /// overrode); `writes_open` true once the last one clears.
    ReseedConfirmed { writes_open: bool },
    PurgeAccepted,
}

/// Bootstrap authorization context (§2A.5a) supplied by the Worker
/// BEFORE process(): the Worker verifies the engram-enable attestation
/// JWT (signature, aud, purpose, exp — engram-core's verify_attestation)
/// and hands the gateway the VERIFIED genesis_hash it carried, plus
/// whether enforcement is active. The gateway is pure — it never touches
/// JWKS; it only enforces tuple-EQUALITY (verified genesis_hash ==
/// genesis record hash), which is the binding that stops a stolen
/// resting JWT from squatting an account.
#[derive(Default, Clone)]
pub struct BootstrapAuthz {
    /// When true, GENESIS_CREATE REQUIRES a matching verified
    /// attestation. Flipped ON at the prod cutover (env-gated at the
    /// Worker), the same gate as the JWKS swap — OFF during the
    /// fixture-signed pre-prod posture so the module's own genesis path
    /// still works before the enable-ceremony UX exists.
    pub enforce: bool,
    /// The genesis_hash the Worker extracted from a VERIFIED
    /// engram-enable attestation on this request (None if none present).
    pub verified_genesis_hash: Option<[u8; 32]>,
}

pub struct Gateway {
    pub state: GatewayState,
    /// Verified roster replayed from the chain at load.
    roster: Option<RosterState>,
    /// Per-request bootstrap authorization (set by the Worker before
    /// process; default = no enforcement, no attestation).
    bootstrap: BootstrapAuthz,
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
        Ok(Self { state, roster, bootstrap: BootstrapAuthz::default() })
    }

    /// Attach the Worker's per-request bootstrap authorization before
    /// process(). Only GENESIS_CREATE consults it.
    pub fn with_bootstrap(mut self, bootstrap: BootstrapAuthz) -> Self {
        self.bootstrap = bootstrap;
        self
    }

    /// Is `object_id` authorized for a publication-class PUT (audit
    /// #2b)? True iff it appears in some OPEN (state==reserved)
    /// reservation's upload set. The Worker calls this before writing a
    /// chunk/slab/manifest/header-archive to R2, so an attacker without
    /// a reservation cannot spend storage. Journal-intent objects are
    /// NOT gated here (small, capped, separately accounted) — the
    /// Worker only consults this for publication-class types.
    pub fn is_upload_authorized(&self, object_id: &[u8; 16]) -> bool {
        self.state
            .reservations
            .values()
            .any(|r| r.state == 0 && r.upload_ids.contains(object_id))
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

        // ---- purge fence (§13): a purging account is terminal --------
        if self.state.purging && req.operation != Operation::AccountPurgeRequest {
            return Err(GatewayError::Precondition("account is being purged"));
        }

        // ---- reseed freeze (§12.4 REOPEN RULE, audit #6): after a
        // reseed, writes stay FROZEN until every roster device confirms
        // its head (or the recovery authority overrides). Only the
        // reopen ops — and an idempotent re-reseed — are admitted while
        // frozen; reads never reach process(), so they stay available.
        if self.state.reseed_unconfirmed.is_some()
            && !matches!(
                req.operation,
                Operation::ReseedConfirm
                    | Operation::ReseedOverride
                    | Operation::DoReseed
            )
        {
            return Err(GatewayError::Precondition(
                "account writes are frozen pending post-reseed head confirmation",
            ));
        }

        // ---- authorization ---------------------------------------------
        let result = match req.operation {
            Operation::GenesisCreate => self.genesis_create(&req, op_body),
            Operation::ReseedConfirm => self.reseed_confirm(&req, op_body),
            Operation::ReseedOverride => self.reseed_override(&req, op_body),
            Operation::ControlHeadCas => self.control_append(&req, op_body),
            Operation::ManifestHeadCas => self.head_cas(&req, op_body, now_do_ms),
            Operation::ObjectReserve => self.object_reserve(&req, op_body, now_do_ms),
            Operation::ObjectCommit => self.object_commit(&req, op_body),
            Operation::RestorePin => self.restore_pin(&req, op_body, now_do_ms),
            Operation::GcPlanSubmit => self.gc_plan(&req, op_body, now_do_ms),
            Operation::GcUnquarantine => self.gc_unquarantine(&req, op_body),
            Operation::JournalIntentAppend => self.journal_intent_append(&req, op_body),
            Operation::DoReseed => self.do_reseed(&req, op_body),
            Operation::AccountPurgeRequest => self.purge_request(&req, op_body),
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
    /// attestation JWT is verified by the Worker (§2A.5a, CKCRED
    /// contract); this predicate enforces its BINDING — the attested
    /// genesis_hash must equal this genesis record's hash, so a stolen
    /// resting JWT (which can neither pass step-up nor bind this hash)
    /// cannot squat an account.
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
        // BOOTSTRAP ATTESTATION BINDING (§2A.5a): when enforcement is
        // active, a verified engram-enable attestation must be present
        // AND its genesis_hash must equal this record's hash. Mint-time
        // binding means one attestation authorizes exactly ONE genesis.
        if self.bootstrap.enforce {
            let record_hash = crate::control::record_hash(&record);
            match self.bootstrap.verified_genesis_hash {
                Some(h) if h == record_hash => {}
                Some(_) => {
                    return Err(GatewayError::Precondition(
                        "attestation genesis_hash does not bind this genesis",
                    ))
                }
                None => {
                    return Err(GatewayError::Precondition(
                        "genesis requires an engram-enable attestation",
                    ))
                }
            }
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
        let record = record_from_bytes(op_body).ok_or(GatewayError::Malformed)?;

        // Authorization predicate (REQ-2A-4b): ordinary records need a
        // roster member at the current head; RECOVERY_RESET is the
        // typed bootstrap case — total loss means NO device key exists,
        // so the envelope is signed by the RECOVERY AUTHORITY itself
        // (the same key verify_chain requires on the record). Envelope
        // freshness (head, generation) still applies; nonce/expiry ran
        // in process().
        match verify_req(req, op_body, roster, self.state.account_generation) {
            Ok(()) => {}
            Err(crate::signed_req::ReqError::UnauthorizedSigner)
                if matches!(record.body, RecordBody::RecoveryReset { .. })
                    && req.signer_pubkey == roster.recovery_authority
                    && req.control_head == roster.head
                    && req.account_generation >= self.state.account_generation => {}
            Err(e) => return Err(GatewayError::Req(e)),
        }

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

    /// OBJECT_RESERVE (§7 RESERVED, V18): op body = pub_id[16] ||
    /// attempt u32 || intent_digest[32] || total_bytes u64 ||
    /// pin_count u32 || pins. Admission is the ONLY quota check; the
    /// same (pub_id, attempt) with the same intent is idempotent; a
    /// different intent under a known pub_id is rejected.
    fn object_reserve(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;

        // Expiry sweep first (V18 EXPIRED: bytes return, pins release).
        self.expire_reservations(now_do_ms);

        let pub_id: [u8; 16] =
            op_body.get(0..16).ok_or(GatewayError::Malformed)?.try_into().unwrap();
        let attempt =
            u32::from_le_bytes(op_body.get(16..20).ok_or(GatewayError::Malformed)?.try_into().unwrap());
        let intent_digest: [u8; 32] =
            op_body.get(20..52).ok_or(GatewayError::Malformed)?.try_into().unwrap();
        let bytes =
            u64::from_le_bytes(op_body.get(52..60).ok_or(GatewayError::Malformed)?.try_into().unwrap());
        let pin_count =
            u32::from_le_bytes(op_body.get(60..64).ok_or(GatewayError::Malformed)?.try_into().unwrap())
                as usize;
        if pin_count > 1 << 20 {
            return Err(GatewayError::Malformed);
        }
        let mut pins = Vec::with_capacity(pin_count);
        for i in 0..pin_count {
            let at = 64 + i * 16;
            pins.push(
                op_body
                    .get(at..at + 16)
                    .ok_or(GatewayError::Malformed)?
                    .try_into()
                    .unwrap(),
            );
        }
        // Authorized upload set (audit #2b): the object-ids this
        // reservation permits PUTting. Follows the pin list.
        let upload_base = 64 + pin_count * 16;
        let upload_count = u32::from_le_bytes(
            op_body.get(upload_base..upload_base + 4).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
        ) as usize;
        if upload_count > 1 << 20 {
            return Err(GatewayError::Malformed);
        }
        let mut upload_ids = Vec::with_capacity(upload_count);
        for i in 0..upload_count {
            let at = upload_base + 4 + i * 16;
            upload_ids.push(
                op_body.get(at..at + 16).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
            );
        }
        if op_body.len() != upload_base + 4 + upload_count * 16 {
            return Err(GatewayError::Malformed);
        }

        // Idempotent resume: same (pub_id, attempt) + same intent →
        // answer the recorded state (§7 resume-by-pub_id).
        if let Some(existing) = self.state.reservations.get(&(pub_id, attempt)) {
            return if existing.intent_digest == intent_digest {
                Ok(GatewayOk::ReservationState(existing.state))
            } else {
                Err(GatewayError::Precondition("pub_id bound to a different intent"))
            };
        }
        // A DIFFERENT attempt of a known pub_id must carry the SAME
        // intent (V18 immutable binding).
        if self
            .state
            .reservations
            .values()
            .any(|r| r.pub_id == pub_id && r.intent_digest != intent_digest)
        {
            return Err(GatewayError::Precondition("pub_id bound to a different intent"));
        }
        // Pin-before-reference (§10.3: quarantined reuse REFUSED —
        // forces fresh upload; unknown objects likewise).
        for pin in &pins {
            match self.state.objects.get(pin) {
                Some((_, false, _)) => {}
                _ => return Err(GatewayError::Precondition("pin refused")),
            }
        }
        if self.state.used_bytes + bytes > self.state.quota_bytes {
            return Err(GatewayError::Precondition("quota exceeded"));
        }
        for pin in &pins {
            self.state.objects.get_mut(pin).unwrap().2 += 1;
        }
        self.state.used_bytes += bytes;
        self.state.reservations.insert(
            (pub_id, attempt),
            ReservationRow {
                pub_id,
                attempt,
                intent_digest,
                bytes,
                pins,
                upload_ids,
                state: 0,
                expires_do_ms: now_do_ms + 24 * 3600 * 1000,
            },
        );
        Ok(GatewayOk::Reserved)
    }

    /// OBJECT_COMMIT: register one uploaded object into the live table
    /// (the R2 PUT already happened at the edge; this is the DO-side
    /// accounting row GC/pins read). Op body = object_id[16] ||
    /// wire_len u64. Idempotent by construction (same row).
    fn object_commit(&mut self, req: &SignedReq, op_body: &[u8]) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        if op_body.len() != 24 {
            return Err(GatewayError::Malformed);
        }
        let object_id: [u8; 16] = op_body[0..16].try_into().unwrap();
        let wire_len = u64::from_le_bytes(op_body[16..24].try_into().unwrap());
        self.state
            .objects
            .entry(object_id)
            .or_insert((wire_len, false, 0));
        Ok(GatewayOk::ObjectCommitted)
    }

    /// RESTORE_PIN (op 14, §10.1 root-set pins): op body = ttl_ms u64
    /// || root_count u32 || roots. Pins the whole root set atomically,
    /// bumps the pin ledger generation (invalidating in-flight GC
    /// plans, closure finding 10). Quarantined roots are pinnable —
    /// restores keep working during grace (§10.3).
    fn restore_pin(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        self.expire_restore_pins(now_do_ms);

        let ttl_ms =
            u64::from_le_bytes(op_body.get(0..8).ok_or(GatewayError::Malformed)?.try_into().unwrap());
        // 72h server-side ceiling (§10.1): a crashed restore leaves at
        // most a bounded retention extension, never a leak.
        const TTL_CEIL_MS: u64 = 72 * 3600 * 1000;
        if ttl_ms == 0 || ttl_ms > TTL_CEIL_MS {
            return Err(GatewayError::Malformed);
        }
        let count = u32::from_le_bytes(
            op_body.get(8..12).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
        ) as usize;
        if count > 1 << 20 {
            return Err(GatewayError::Malformed);
        }
        let mut roots = Vec::with_capacity(count);
        for i in 0..count {
            let at = 12 + i * 16;
            roots.push(
                op_body.get(at..at + 16).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
            );
        }
        if op_body.len() != 12 + count * 16 {
            return Err(GatewayError::Malformed);
        }
        // Root-set atomicity: every root must exist (quarantined OK).
        for root in &roots {
            if !self.state.objects.contains_key(root) {
                return Err(GatewayError::Precondition("pin refused"));
            }
        }
        for root in &roots {
            self.state.objects.get_mut(root).unwrap().2 += 1;
        }
        self.state.pin_generation += 1;
        self.state
            .restore_pins
            .insert(self.state.pin_generation, (roots, now_do_ms + ttl_ms));
        Ok(GatewayOk::PinSet { pin_generation: self.state.pin_generation })
    }

    fn expire_restore_pins(&mut self, now_do_ms: u64) {
        let expired: Vec<u64> = self
            .state
            .restore_pins
            .iter()
            .filter(|(_, (_, exp))| *exp <= now_do_ms)
            .map(|(g, _)| *g)
            .collect();
        for generation in expired {
            let (roots, _) = self.state.restore_pins.remove(&generation).unwrap();
            for root in roots {
                if let Some((_, _, count)) = self.state.objects.get_mut(&root) {
                    *count = count.saturating_sub(1);
                }
            }
        }
    }

    /// GC_PLAN_SUBMIT (§10.3 two-pass): op body = pass u8 (1 quarantine
    /// | 2 delete) || expected_pin_generation u64 || head_count u32 ||
    /// (pseudonym[16] || CommitRef[53])* || candidate_count u32 ||
    /// candidates. Expectations validate ATOMICALLY: every device head
    /// must match, the head set must be complete, and the pin
    /// generation must be current — anything moved rejects the whole
    /// plan (re-mark). The GC_PLAN control record (§6.6 visibility)
    /// rides CONTROL_HEAD_CAS separately; this op is the execution.
    fn gc_plan(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        self.expire_restore_pins(now_do_ms);
        self.expire_reservations(now_do_ms);

        let pass = *op_body.first().ok_or(GatewayError::Malformed)?;
        let expected_pin_generation = u64::from_le_bytes(
            op_body.get(1..9).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
        );
        let head_count = u32::from_le_bytes(
            op_body.get(9..13).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
        ) as usize;
        if head_count > 4096 {
            return Err(GatewayError::Malformed);
        }
        const REF_LEN: usize = 16 + 32 + 4 + 1;
        let mut expected_heads = BTreeMap::new();
        let mut at = 13;
        for _ in 0..head_count {
            let pseudonym: [u8; 16] =
                op_body.get(at..at + 16).ok_or(GatewayError::Malformed)?.try_into().unwrap();
            let b = op_body.get(at + 16..at + 16 + REF_LEN).ok_or(GatewayError::Malformed)?;
            let head: HeadRef = (
                b[0..16].try_into().unwrap(),
                b[16..48].try_into().unwrap(),
                u32::from_le_bytes(b[48..52].try_into().unwrap()),
                b[52],
            );
            expected_heads.insert(pseudonym, head);
            at += 16 + REF_LEN;
        }
        let cand_count = u32::from_le_bytes(
            op_body.get(at..at + 4).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
        ) as usize;
        at += 4;
        if cand_count > 1 << 20 {
            return Err(GatewayError::Malformed);
        }
        let mut candidates: Vec<[u8; 16]> = Vec::with_capacity(cand_count);
        for i in 0..cand_count {
            let o = at + i * 16;
            candidates.push(
                op_body.get(o..o + 16).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
            );
        }
        if op_body.len() != at + cand_count * 16 {
            return Err(GatewayError::Malformed);
        }

        // Atomic expectation check (both passes): exact head-set match
        // + current pin generation.
        if expected_heads != self.state.heads {
            return Err(GatewayError::Precondition("gc expectations stale: heads moved"));
        }
        if expected_pin_generation != self.state.pin_generation {
            return Err(GatewayError::Precondition("gc expectations stale: pins moved"));
        }

        match pass {
            1 => {
                // Quarantine: candidates must be live, unpinned,
                // unquarantined — all-or-nothing.
                for c in &candidates {
                    match self.state.objects.get(c) {
                        Some((_, false, 0)) => {}
                        _ => return Err(GatewayError::Precondition("quarantine candidate not eligible")),
                    }
                }
                for c in &candidates {
                    self.state.objects.get_mut(c).unwrap().1 = true;
                }
                Ok(GatewayOk::Quarantined { count: candidates.len() as u64 })
            }
            2 => {
                // Delete = quarantined ∩ still-unpinned (two marks).
                for c in &candidates {
                    match self.state.objects.get(c) {
                        Some((_, true, 0)) => {}
                        _ => return Err(GatewayError::Precondition("delete candidate not eligible")),
                    }
                }
                let mut freed = 0u64;
                for c in &candidates {
                    let (bytes, _, _) = self.state.objects.remove(c).unwrap();
                    freed += bytes;
                }
                self.state.used_bytes = self.state.used_bytes.saturating_sub(freed);
                Ok(GatewayOk::Deleted { count: candidates.len() as u64, freed_bytes: freed })
            }
            _ => Err(GatewayError::Malformed),
        }
    }

    /// GC_UNQUARANTINE (design §10.3): explicit operator/repair path
    /// out of quarantine during the grace window — the loud recovery
    /// for a sweep the user disputes. Op body = count u32 || ids.
    /// All-or-nothing; unquarantined/unknown candidates reject.
    fn gc_unquarantine(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        let count = u32::from_le_bytes(
            op_body.get(0..4).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
        ) as usize;
        if count == 0 || count > 1 << 20 {
            return Err(GatewayError::Malformed);
        }
        let mut ids: Vec<[u8; 16]> = Vec::with_capacity(count);
        for i in 0..count {
            let at = 4 + i * 16;
            ids.push(op_body.get(at..at + 16).ok_or(GatewayError::Malformed)?.try_into().unwrap());
        }
        if op_body.len() != 4 + count * 16 {
            return Err(GatewayError::Malformed);
        }
        for id in &ids {
            match self.state.objects.get(id) {
                Some((_, true, _)) => {}
                _ => return Err(GatewayError::Precondition("unquarantine candidate not eligible")),
            }
        }
        for id in &ids {
            self.state.objects.get_mut(id).unwrap().1 = false;
        }
        // Leaving quarantine invalidates in-flight pass-2 plans exactly
        // like a new pin would (the two-mark rule's re-pin case).
        self.state.pin_generation += 1;
        Ok(GatewayOk::Unquarantined { count: ids.len() as u64 })
    }

    /// JOURNAL_INTENT_APPEND (design §12.4): register one journal
    /// record object in the protected per-device index. The object
    /// itself is a normal encrypted R2 PUT (journal role); this op is
    /// the DO-side index entry reconstruction replays. Op body =
    /// pseudonym[16] || intent_seq u64 || object_id[16] || kind u8.
    /// intent_seq must be the device's next (gapless per-device chain;
    /// an equal-seq replay with the same object id is idempotent).
    fn journal_intent_append(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        if op_body.len() != 16 + 8 + 16 + 1 {
            return Err(GatewayError::Malformed);
        }
        let pseudonym: [u8; 16] = op_body[0..16].try_into().unwrap();
        let intent_seq = u64::from_le_bytes(op_body[16..24].try_into().unwrap());
        let object_id: [u8; 16] = op_body[24..40].try_into().unwrap();
        let kind = op_body[40];
        if kind > 2 {
            return Err(GatewayError::Malformed);
        }
        // The signer registers under ITS OWN pseudonym only (per-device
        // chains; §12.4's origin-signature rule).
        let signer_pseudonym = roster
            .devices
            .get(&req.signer_pubkey)
            .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
        if *signer_pseudonym != pseudonym {
            return Err(GatewayError::Precondition("intent chain belongs to another device"));
        }
        let chain = self.state.journal_intents.entry(pseudonym).or_default();
        let next = chain.last().map(|(s, _, _)| s + 1).unwrap_or(0);
        match intent_seq.cmp(&next) {
            std::cmp::Ordering::Equal => {
                chain.push((intent_seq, object_id, kind));
                Ok(GatewayOk::IntentRegistered { intent_seq })
            }
            std::cmp::Ordering::Less => {
                // Replay of an existing seq: idempotent iff identical.
                let existing = chain.iter().find(|(s, _, _)| *s == intent_seq);
                match existing {
                    Some((_, oid, k)) if *oid == object_id && *k == kind => {
                        Ok(GatewayOk::IntentRegistered { intent_seq })
                    }
                    _ => Err(GatewayError::Precondition("intent seq already bound differently")),
                }
            }
            std::cmp::Ordering::Greater => {
                Err(GatewayError::Precondition("intent seq gap (chain is gapless)"))
            }
        }
    }

    /// ACCOUNT_PURGE_REQUEST (design §13): an enrolled device requests
    /// full account deletion. The gateway flips the purge flag — the
    /// Worker's purge job (retryable, queryable) does the actual R2 +
    /// DO deletion. Op body = the fixed confirmation string (a typed
    /// speed bump against a stray signed call; the REAL consent gate
    /// is client-side UX). Purge is terminal: every subsequent
    /// mutation on this DO is refused until deletion completes.
    fn purge_request(&mut self, req: &SignedReq, op_body: &[u8]) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        if op_body != b"purge-this-account-permanently" {
            return Err(GatewayError::Malformed);
        }
        self.state.purging = true;
        Ok(GatewayOk::PurgeAccepted)
    }

    /// DO_RESEED (design §12.4 rebuild order; REQ-2A-4b predicate c):
    /// rebuild an EMPTY-OR-REBUILDING account DO from client-replayed
    /// durable records. The reseeding device proves nothing about
    /// itself — every trust decision re-derives from record signatures:
    /// the control chain re-verifies from genesis, and each head cell
    /// re-verifies against its device's journal chain (INTENT+LANDED
    /// pairs, decrypted client-side and re-signed — the DO receives the
    /// verified result but only accepts it under the full chain replay
    /// and only into an account whose generation strictly advances).
    ///
    /// Op body:
    ///   chain_count u32 || (len u32 || control record wire)* ||
    ///   head_count u32 || (pseudonym[16] || CommitRef[53])* ||
    ///   intent_count u32 || (pseudonym[16] || seq u64 || object_id[16] || kind u8)*
    ///
    /// Writes stay closed (the generation fence rejects every pre-reseed
    /// envelope; REOPEN is head-confirmation per device, tracked by the
    /// caller — v1 keeps the DO-side gate minimal: reseed itself only
    /// succeeds on an empty/rebuilding DO, never over live state).
    fn do_reseed(&mut self, req: &SignedReq, op_body: &[u8]) -> Result<GatewayOk, GatewayError> {
        // Predicate: only an EMPTY DO (no chain) accepts a reseed — a
        // live account can never be overwritten by this op.
        if self.roster.is_some() {
            return Err(GatewayError::Precondition("reseed requires an empty account DO"));
        }

        let mut at = 0usize;
        let take = |at: &mut usize, n: usize| -> Result<&[u8], GatewayError> {
            let s = op_body.get(*at..*at + n).ok_or(GatewayError::Malformed)?;
            *at += n;
            Ok(s)
        };

        // 1. Control chain: full re-verification from genesis.
        let chain_count =
            u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        if chain_count == 0 || chain_count > 1 << 16 {
            return Err(GatewayError::Malformed);
        }
        let mut wires = Vec::with_capacity(chain_count);
        let mut records = Vec::with_capacity(chain_count);
        for _ in 0..chain_count {
            let len = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
            if len > 1 << 20 {
                return Err(GatewayError::Malformed);
            }
            let wire = take(&mut at, len)?.to_vec();
            records.push(record_from_bytes(&wire).ok_or(GatewayError::Malformed)?);
            wires.push(wire);
        }
        let roster = verify_chain(&records)
            .map_err(|_| GatewayError::Precondition("reseed chain fails verification"))?;
        if roster.account_id != req.account_id {
            return Err(GatewayError::Precondition("reseed chain names a different account"));
        }

        // 2. The envelope: signed by an unrevoked member of the
        // REPLAYED roster at ITS head (the bootstrap predicate — there
        // is no current roster to check against).
        if req.control_head != roster.head {
            return Err(GatewayError::Precondition("reseed envelope must name the replayed head"));
        }
        if !roster.devices.contains_key(&req.signer_pubkey) {
            return Err(GatewayError::Req(ReqError::UnauthorizedSigner));
        }
        verify_req(req, op_body, &roster, 0).map_err(GatewayError::Req)?;

        // 3. Head cells + journal-intent index, replayed as claimed —
        // bounded and well-formed; per-device verification happened
        // client-side against decrypted records, and every future
        // publication re-validates against these cells by CAS.
        let head_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        if head_count > 1 << 12 {
            return Err(GatewayError::Malformed);
        }
        let mut heads = BTreeMap::new();
        for _ in 0..head_count {
            let pseudonym: [u8; 16] = take(&mut at, 16)?.try_into().unwrap();
            let cell = take(&mut at, 53)?;
            let head_ref: HeadRef = (
                cell[0..16].try_into().unwrap(),
                cell[16..48].try_into().unwrap(),
                u32::from_le_bytes(cell[48..52].try_into().unwrap()),
                cell[52],
            );
            heads.insert(pseudonym, head_ref);
        }
        let intent_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        if intent_count > 1 << 20 {
            return Err(GatewayError::Malformed);
        }
        let mut intents: BTreeMap<[u8; 16], Vec<IntentRow>> = BTreeMap::new();
        for _ in 0..intent_count {
            let pseudonym: [u8; 16] = take(&mut at, 16)?.try_into().unwrap();
            let seq = u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
            let object_id: [u8; 16] = take(&mut at, 16)?.try_into().unwrap();
            let kind = *take(&mut at, 1)?.first().unwrap();
            if kind > 2 {
                return Err(GatewayError::Malformed);
            }
            intents.entry(pseudonym).or_default().push((seq, object_id, kind));
        }
        if at != op_body.len() {
            return Err(GatewayError::Malformed);
        }
        // Intent chains must be gapless from 0 per device (the same
        // discipline JOURNAL_INTENT_APPEND enforces incrementally).
        for chain in intents.values() {
            for (i, (seq, _, _)) in chain.iter().enumerate() {
                if *seq != i as u64 {
                    return Err(GatewayError::Precondition("reseed intent chain has gaps"));
                }
            }
        }
        // Every replayed head's device must exist in the replayed
        // roster (pseudonym-level integrity).
        let roster_pseudonyms: std::collections::BTreeSet<[u8; 16]> =
            roster.devices.values().copied().collect();
        for pseudonym in heads.keys() {
            if !roster_pseudonyms.contains(pseudonym) {
                return Err(GatewayError::Precondition("reseed head names an unknown device"));
            }
        }

        // 4. Commit: GENERATION STRICTLY ADVANCES (the fence that makes
        // lost nonce/authorization ledgers safe — pre-reseed envelopes
        // carry the old generation and die at verify_req). The lost DO
        // cannot know the previous generation; the reseeding client
        // CAN (its GENERATION_ADVANCE records are durable), and claims
        // it in the envelope — the new generation clears both that
        // claim and anything this DO instance has seen.
        let heads_count = heads.len() as u64;
        self.state.chain = wires;
        self.state.heads = heads;
        self.state.journal_intents = intents;
        self.state.account_generation =
            self.state.account_generation.max(req.account_generation) + 1;
        self.state.nonces.clear();

        // §12.4 REOPEN RULE (audit #6): writes FREEZE until every
        // unrevoked roster device confirms its own head cell. The
        // reseeding device presented the whole state, so its own cell is
        // taken as confirmed; every OTHER unrevoked device must confirm
        // (or be overridden by the recovery authority). A sole-device
        // account (the reseeder is the only member) reopens immediately.
        let reseeder_pseudonym = roster.devices.get(&req.signer_pubkey).copied();
        let unconfirmed: std::collections::BTreeSet<[u8; 16]> = roster
            .devices
            .values()
            .copied()
            .filter(|p| Some(*p) != reseeder_pseudonym)
            .collect();
        self.state.reseed_unconfirmed =
            if unconfirmed.is_empty() { None } else { Some(unconfirmed) };

        self.roster = Some(roster);
        Ok(GatewayOk::Reseeded {
            account_generation: self.state.account_generation,
            heads: heads_count,
        })
    }

    /// RESEED_CONFIRM (§12.4 REOPEN RULE): a roster device asserts its
    /// AUTHORITATIVE head cell after a reseed. Because a device is the
    /// sole authority for its own head cell (heads move only via their
    /// device), this OVERWRITES the reseed-provisional cell with the
    /// device's true head — so a reseeder that fabricated another
    /// device's head cannot make it stick; the real device corrects it
    /// on confirmation. When the last device confirms, writes reopen.
    /// Op body = the confirming device's CommitRef (53 bytes:
    /// object_id[16] || commit_hash[32] || key_epoch u32 || encoding u8).
    fn reseed_confirm(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        let pseudonym = *roster
            .devices
            .get(&req.signer_pubkey)
            .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
        if op_body.len() != 53 {
            return Err(GatewayError::Malformed);
        }
        let cell: HeadRef = (
            op_body[0..16].try_into().unwrap(),
            op_body[16..48].try_into().unwrap(),
            u32::from_le_bytes(op_body[48..52].try_into().unwrap()),
            op_body[52],
        );
        // The device owns its cell — set it to the confirmed value.
        self.state.heads.insert(pseudonym, cell);
        let reopened = match self.state.reseed_unconfirmed.as_mut() {
            Some(set) => {
                set.remove(&pseudonym);
                if set.is_empty() {
                    self.state.reseed_unconfirmed = None;
                    true
                } else {
                    false
                }
            }
            None => true, // already open — a redundant confirm is harmless
        };
        Ok(GatewayOk::ReseedConfirmed { writes_open: reopened })
    }

    /// RESEED_OVERRIDE (§12.4 REOPEN RULE): the RECOVERY AUTHORITY signs
    /// off the lost/unreachable devices so a sole-survivor account is
    /// not dead-ended forever. Op body = count u32 || pseudonyms[16*n].
    /// Signed by the recovery-authority key (the one the chain names),
    /// NOT a device key — the same authority that can author
    /// RECOVERY_RESET. Named devices are cleared from the unconfirmed
    /// set; when empty, writes reopen.
    fn reseed_override(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self.roster.as_ref().ok_or(GatewayError::Precondition("no account"))?;
        // Recovery-authority signature (not device membership): the
        // envelope must verify under the chain-named recovery authority.
        crate::signed_req::verify_req_by_key(
            req,
            op_body,
            &roster.recovery_authority,
            self.state.account_generation,
        )
        .map_err(GatewayError::Req)?;
        let count = u32::from_le_bytes(
            op_body.get(0..4).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
        ) as usize;
        if op_body.len() != 4 + count * 16 {
            return Err(GatewayError::Malformed);
        }
        let reopened = match self.state.reseed_unconfirmed.as_mut() {
            Some(set) => {
                for i in 0..count {
                    let at = 4 + i * 16;
                    let p: [u8; 16] = op_body[at..at + 16].try_into().unwrap();
                    set.remove(&p);
                }
                if set.is_empty() {
                    self.state.reseed_unconfirmed = None;
                    true
                } else {
                    false
                }
            }
            None => true,
        };
        Ok(GatewayOk::ReseedConfirmed { writes_open: reopened })
    }

    fn expire_reservations(&mut self, now_do_ms: u64) {
        let mut freed = 0u64;
        let mut released: Vec<[u8; 16]> = Vec::new();
        for res in self.state.reservations.values_mut() {
            if res.state == 0 && res.expires_do_ms <= now_do_ms {
                res.state = 3; // expired
                freed += res.bytes;
                released.extend(res.pins.iter().copied());
            }
        }
        self.state.used_bytes = self.state.used_bytes.saturating_sub(freed);
        for pin in released {
            if let Some((_, _, count)) = self.state.objects.get_mut(&pin) {
                *count = count.saturating_sub(1);
            }
        }
    }

    /// MANIFEST_HEAD_CAS: move one device head cell, atomically
    /// finalizing the named reservation (§7 PUBLISHING — both refs are
    /// intent-bound; an admitted reservation ALWAYS may finalize, V18).
    /// Op body = pseudonym[16] || pub_id[16] || attempt u32 || expected
    /// (present u8, CommitRef?) || new CommitRef, CommitRef =
    /// object_id[16] || commit_hash[32] || key_epoch u32 || encoding u8.
    fn head_cas(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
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

        let pub_id: [u8; 16] =
            op_body.get(16..32).ok_or(GatewayError::Malformed)?.try_into().unwrap();
        let attempt = u32::from_le_bytes(
            op_body.get(32..36).ok_or(GatewayError::Malformed)?.try_into().unwrap(),
        );

        const REF_LEN: usize = 16 + 32 + 4 + 1;
        let parse_ref = |b: &[u8]| -> Option<HeadRef> {
            Some((
                b.get(0..16)?.try_into().ok()?,
                b.get(16..48)?.try_into().ok()?,
                u32::from_le_bytes(b.get(48..52)?.try_into().ok()?),
                *b.get(52)?,
            ))
        };
        let present = *op_body.get(36).ok_or(GatewayError::Malformed)?;
        let (expected, new_at) = match present {
            0 => (None, 37),
            1 => (
                Some(parse_ref(&op_body[37..]).ok_or(GatewayError::Malformed)?),
                37 + REF_LEN,
            ),
            _ => return Err(GatewayError::Malformed),
        };
        let new_ref = parse_ref(op_body.get(new_at..).ok_or(GatewayError::Malformed)?)
            .ok_or(GatewayError::Malformed)?;
        if op_body.len() != new_at + REF_LEN {
            return Err(GatewayError::Malformed);
        }

        // The reservation must exist, be admitted (reserved), unexpired,
        // and intent-bound to this publication (§7: the CAS and the
        // finalize are ONE atomic step; a lapsed reservation cannot
        // finalize — it re-reserves first).
        let res = self
            .state
            .reservations
            .get(&(pub_id, attempt))
            .ok_or(GatewayError::Precondition("no reservation for publication"))?;
        if res.state != 0 || res.expires_do_ms <= now_do_ms {
            return Err(GatewayError::Precondition("reservation not admissible"));
        }

        let current = self.state.heads.get(&pseudonym).copied();
        if current != expected {
            return Err(GatewayError::Precondition("head CAS mismatch"));
        }
        self.state.heads.insert(pseudonym, new_ref);
        // Finalize atomically with the CAS (V18: an admitted reservation
        // ALWAYS may finalize; pins release, bytes stay counted).
        let res = self.state.reservations.get_mut(&(pub_id, attempt)).unwrap();
        res.state = 1;
        let pins = res.pins.clone();
        for pin in pins {
            if let Some((_, _, count)) = self.state.objects.get_mut(&pin) {
                *count = count.saturating_sub(1);
            }
        }
        Ok(GatewayOk::HeadCasOk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::sign_record;
    use crate::signed_req::sign_req;
    use ed25519_dalek::SigningKey;

    pub(super) fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    pub(super) fn genesis_record(device: &SigningKey) -> ControlRecord {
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

    pub(super) fn wire_body(req: &SignedReq, op_body: &[u8]) -> Vec<u8> {
        let req_wire = crate::signed_req::req_to_bytes(req);
        let mut b = (req_wire.len() as u32).to_le_bytes().to_vec();
        b.extend_from_slice(&req_wire);
        b.extend_from_slice(op_body);
        b
    }

    pub(super) fn signed(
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
            1 << 60, // far-future expiry; the expiry test signs its own
            head,
            0,
        );
        wire_body(&req, op_body)
    }

    pub(super) fn fresh_with_genesis() -> (Gateway, SigningKey, [u8; 32]) {
        let d = key(1);
        let g = genesis_record(&d);
        let g_wire = crate::control::record_to_bytes(&g);
        let state = GatewayState { quota_bytes: 1 << 30, ..Default::default() };
        let mut gw = Gateway::load(state).unwrap();
        let body = signed(&d, Operation::GenesisCreate, [0; 32], &g_wire, [0; 32], 1);
        let GatewayOk::GenesisCreated { head } = gw.process(&body, 100).unwrap() else {
            panic!("genesis must create");
        };
        (gw, d, head)
    }

    /// §2A.5a: with enforcement ON, genesis requires an attestation
    /// whose genesis_hash binds THIS record; without it (or with a
    /// mismatched hash) genesis is refused, closing the squat.
    #[test]
    fn genesis_attestation_binding_enforced() {
        let d = key(1);
        let g = genesis_record(&d);
        let g_wire = crate::control::record_to_bytes(&g);
        let record_hash = crate::control::record_hash(&g);
        let body = signed(&d, Operation::GenesisCreate, [0; 32], &g_wire, [0; 32], 1);

        // Enforcement ON, NO attestation → refused.
        let state = GatewayState { quota_bytes: 1 << 30, ..Default::default() };
        let mut gw = Gateway::load(state).unwrap().with_bootstrap(BootstrapAuthz {
            enforce: true,
            verified_genesis_hash: None,
        });
        assert!(matches!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("genesis requires an engram-enable attestation"))
        ));

        // Enforcement ON, WRONG hash → refused.
        let state = GatewayState { quota_bytes: 1 << 30, ..Default::default() };
        let mut gw = Gateway::load(state).unwrap().with_bootstrap(BootstrapAuthz {
            enforce: true,
            verified_genesis_hash: Some([0x77; 32]),
        });
        assert!(matches!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("attestation genesis_hash does not bind this genesis"))
        ));

        // Enforcement ON, CORRECT hash → created.
        let state = GatewayState { quota_bytes: 1 << 30, ..Default::default() };
        let mut gw = Gateway::load(state).unwrap().with_bootstrap(BootstrapAuthz {
            enforce: true,
            verified_genesis_hash: Some(record_hash),
        });
        assert!(matches!(gw.process(&body, 100), Ok(GatewayOk::GenesisCreated { .. })));

        // Enforcement OFF (pre-prod posture) → created without attestation.
        let state = GatewayState { quota_bytes: 1 << 30, ..Default::default() };
        let mut gw = Gateway::load(state).unwrap();
        assert!(matches!(gw.process(&body, 100), Ok(GatewayOk::GenesisCreated { .. })));
    }

    /// Reserve op body: pub_id, attempt, intent, bytes, pins.
    pub(super) fn reserve_body(pub_id: u8, attempt: u32, intent: u8, bytes: u64, pins: &[[u8; 16]]) -> Vec<u8> {
        reserve_body_with_uploads(pub_id, attempt, intent, bytes, pins, &[])
    }

    pub(super) fn reserve_body_with_uploads(
        pub_id: u8,
        attempt: u32,
        intent: u8,
        bytes: u64,
        pins: &[[u8; 16]],
        uploads: &[[u8; 16]],
    ) -> Vec<u8> {
        let mut op = Vec::new();
        op.extend_from_slice(&[pub_id; 16]);
        op.extend_from_slice(&attempt.to_le_bytes());
        op.extend_from_slice(&[intent; 32]);
        op.extend_from_slice(&bytes.to_le_bytes());
        op.extend_from_slice(&(pins.len() as u32).to_le_bytes());
        for p in pins {
            op.extend_from_slice(p);
        }
        op.extend_from_slice(&(uploads.len() as u32).to_le_bytes());
        for u in uploads {
            op.extend_from_slice(u);
        }
        op
    }

    /// Head-CAS op body for the publication (pub_id, attempt).
    pub(super) fn cas_body(pseudonym: [u8; 16], pub_id: u8, attempt: u32, expected: Option<u8>, new: u8) -> Vec<u8> {
        let mut op = Vec::new();
        op.extend_from_slice(&pseudonym);
        op.extend_from_slice(&[pub_id; 16]);
        op.extend_from_slice(&attempt.to_le_bytes());
        match expected {
            None => op.push(0),
            Some(fill) => {
                op.push(1);
                op.extend_from_slice(&[fill; 16]);
                op.extend_from_slice(&[fill; 32]);
                op.extend_from_slice(&0u32.to_le_bytes());
                op.push(1);
            }
        }
        op.extend_from_slice(&[new; 16]);
        op.extend_from_slice(&[new; 32]);
        op.extend_from_slice(&0u32.to_le_bytes());
        op.push(1);
        op
    }

    /// Reserve (pub_id, attempt 0, no pins) then return the CAS body.
    pub(super) fn reserve_then_cas(
        gw: &mut Gateway,
        d: &SigningKey,
        control_head: [u8; 32],
        pub_id: u8,
        nonce: u8,
    ) {
        let op = reserve_body(pub_id, 0, pub_id, 1000, &[]);
        let body = signed(d, Operation::ObjectReserve, [0; 32], &op, control_head, nonce);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
    }

    #[test]
    fn genesis_then_reload_then_head_cas() {
        let (gw, d, control_head) = fresh_with_genesis();

        // Reload from the persisted state (the DO restart path): the
        // chain re-verifies.
        let mut gw = Gateway::load(gw.state).unwrap();

        // Reserve, then head CAS: absent → some ref, finalizing.
        reserve_then_cas(&mut gw, &d, control_head, 0x30, 2);
        let op = cas_body([0x01; 16], 0x30, 0, None, 0xE1);
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 3);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);
        assert_eq!(gw.state.reservations[&([0x30; 16], 0)].state, 1, "finalized");

        // Same CAS again (absent-expected) fails twice over: the cell
        // moved AND the reservation is no longer admissible.
        reserve_then_cas(&mut gw, &d, control_head, 0x31, 4);
        let op = cas_body([0x01; 16], 0x31, 0, None, 0xE1);
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 5);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("head CAS mismatch"))
        );
    }

    /// §2b: a publication PUT is authorized ONLY while an OPEN
    /// reservation names its object-id — before reserve: no; while
    /// reserved: yes; after finalize/expiry: no.
    #[test]
    fn upload_authorization_follows_reservation_lifecycle() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let oid = [0xD7; 16];
        assert!(!gw.is_upload_authorized(&oid), "unreserved id must be unauthorized");

        let op = reserve_body_with_uploads(0x21, 0, 0x21, 1000, &[], &[oid]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 95);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert!(gw.is_upload_authorized(&oid), "open reservation authorizes");
        assert!(!gw.is_upload_authorized(&[0xD8; 16]), "unnamed id stays unauthorized");

        // Finalize via head CAS → the reservation closes → unauthorized.
        let op = cas_body([0x01; 16], 0x21, 0, None, 0xE9);
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 96);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);
        assert!(!gw.is_upload_authorized(&oid), "finalized reservation no longer authorizes");
    }

    #[test]
    fn reservation_lifecycle() {
        let (mut gw, d, control_head) = fresh_with_genesis();

        // Admit with a pin on a live object.
        let obj = [0xAB; 16];
        gw.state.objects.insert(obj, (500, false, 0));
        let op = reserve_body(1, 0, 7, 1000, &[obj]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 20);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert_eq!(gw.state.objects[&obj].2, 1, "pinned");
        assert_eq!(gw.state.used_bytes, 1000);

        // Same (pub_id, attempt), same intent → idempotent state answer.
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 21);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::ReservationState(0));

        // Same pub_id, DIFFERENT intent → rejected (V18 binding).
        let op_evil = reserve_body(1, 1, 9, 1000, &[]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op_evil, control_head, 22);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("pub_id bound to a different intent"))
        );

        // Pin on a quarantined object → refused.
        gw.state.objects.insert([0xAC; 16], (500, true, 0));
        let op = reserve_body(2, 0, 8, 100, &[[0xAC; 16]]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 23);
        assert_eq!(gw.process(&body, 100), Err(GatewayError::Precondition("pin refused")));

        // Quota exceeded → refused at admission.
        let op = reserve_body(3, 0, 9, 2 << 30, &[]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 24);
        assert_eq!(gw.process(&body, 100), Err(GatewayError::Precondition("quota exceeded")));

        // Expiry: bytes return, pins release; resume answers Expired;
        // a lapsed reservation cannot finalize.
        let day = 25 * 3600 * 1000;
        let op = reserve_body(1, 0, 7, 1000, &[obj]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 25);
        assert_eq!(gw.process(&body, day).unwrap(), GatewayOk::ReservationState(3));
        assert_eq!(gw.state.used_bytes, 0, "expired bytes returned");
        assert_eq!(gw.state.objects[&obj].2, 0, "expired pins released");
        let op = cas_body([0x01; 16], 1, 0, None, 0xE1);
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 26);
        assert_eq!(
            gw.process(&body, day),
            Err(GatewayError::Precondition("reservation not admissible"))
        );
    }

    #[test]
    fn object_commit_registers_live_row() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let mut op = Vec::new();
        op.extend_from_slice(&[0xCD; 16]);
        op.extend_from_slice(&4096u64.to_le_bytes());
        let body = signed(&d, Operation::ObjectCommit, [0; 32], &op, control_head, 30);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::ObjectCommitted);
        assert_eq!(gw.state.objects[&[0xCD; 16]], (4096, false, 0));
        // Idempotent: replaying the effect (new nonce) changes nothing.
        let body = signed(&d, Operation::ObjectCommit, [0; 32], &op, control_head, 31);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::ObjectCommitted);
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
        reserve_then_cas(&mut gw, &d2, head2, 0x40, 70);
        let op = cas_body([0x02; 16], 0x40, 0, None, 0xE1);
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

        let op = cas_body([0x02; 16], 0x41, 0, None, 0xE2);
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
        reserve_then_cas(&mut gw, &d, control_head, 0x50, 60);
        let op = cas_body([0x01; 16], 0x50, 0, None, 0xE1);

        // Expired envelope (explicit short expiry).
        let req = sign_req(
            &d,
            [0xAA; 16],
            Operation::ManifestHeadCas,
            [0; 32],
            &op,
            [11; 16],
            [11; 24],
            10_000,
            control_head,
            0,
        );
        let body = wire_body(&req, &op);
        assert_eq!(gw.process(&body, 20_000), Err(GatewayError::Expired));

        // Successful op, then the SAME wire replayed → nonce.
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 12);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);
        assert_eq!(gw.process(&body, 100), Err(GatewayError::NonceReplayed));

        // A device cannot move another device's head cell.
        let foreign = cas_body([0x99; 16], 0x50, 0, None, 0xE1);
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

    /// §12.4 journal-intent chains: gapless per device, idempotent
    /// same-content replay, cross-device registration refused.
    #[test]
    fn journal_intent_chain_discipline() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let intent = |seq: u64, oid: u8, kind: u8| {
            let mut op = Vec::new();
            op.extend_from_slice(&[0x01; 16]); // own pseudonym
            op.extend_from_slice(&seq.to_le_bytes());
            op.extend_from_slice(&[oid; 16]);
            op.push(kind);
            op
        };
        let send = |gw: &mut Gateway, op: &[u8], nonce: u8| {
            let body = signed(&d, Operation::JournalIntentAppend, [0; 32], op, control_head, nonce);
            gw.process(&body, 100)
        };

        assert_eq!(send(&mut gw, &intent(0, 0xA0, 0), 70).unwrap(), GatewayOk::IntentRegistered { intent_seq: 0 });
        assert_eq!(send(&mut gw, &intent(1, 0xA1, 1), 71).unwrap(), GatewayOk::IntentRegistered { intent_seq: 1 });
        // Gap refused.
        assert_eq!(
            send(&mut gw, &intent(3, 0xA3, 0), 72),
            Err(GatewayError::Precondition("intent seq gap (chain is gapless)"))
        );
        // Same-content replay of seq 1: idempotent.
        assert_eq!(send(&mut gw, &intent(1, 0xA1, 1), 73).unwrap(), GatewayOk::IntentRegistered { intent_seq: 1 });
        // Different content under seq 1: refused.
        assert_eq!(
            send(&mut gw, &intent(1, 0xEE, 1), 74),
            Err(GatewayError::Precondition("intent seq already bound differently"))
        );
        // Another device's chain: refused.
        let mut foreign = Vec::new();
        foreign.extend_from_slice(&[0x99; 16]);
        foreign.extend_from_slice(&0u64.to_le_bytes());
        foreign.extend_from_slice(&[0xB0; 16]);
        foreign.push(0);
        assert_eq!(
            send(&mut gw, &foreign, 75),
            Err(GatewayError::Precondition("intent chain belongs to another device"))
        );
    }

    #[test]
    fn unimplemented_ops_are_typed() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let body = signed(&d, Operation::LeaseAcquire, [0; 32], b"x", control_head, 14);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::NotImplemented(Operation::LeaseAcquire))
        );
    }

    /// DO_RESEED (§12.4): a lost DO rebuilds from the replayed chain +
    /// heads + intent index; the generation fences the old world; a
    /// LIVE DO refuses reseed outright.
    #[test]
    fn do_reseed_rebuilds_empty_do_and_fences() {
        // Build the "lost" DO's world: genesis + one published head +
        // a two-record intent chain.
        let (gw_old, d, control_head) = fresh_with_genesis();
        let genesis_wire = gw_old.state.chain[0].clone();
        let pseudonym = [0x01; 16];
        let head_ref: HeadRef = ([0xE1; 16], [0xE2; 32], 0, 1);

        let mut op = Vec::new();
        op.extend_from_slice(&1u32.to_le_bytes());
        op.extend_from_slice(&(genesis_wire.len() as u32).to_le_bytes());
        op.extend_from_slice(&genesis_wire);
        op.extend_from_slice(&1u32.to_le_bytes());
        op.extend_from_slice(&pseudonym);
        op.extend_from_slice(&head_ref.0);
        op.extend_from_slice(&head_ref.1);
        op.extend_from_slice(&head_ref.2.to_le_bytes());
        op.push(head_ref.3);
        op.extend_from_slice(&2u32.to_le_bytes());
        for (seq, oid, kind) in [(0u64, [0xAA; 16], 0u8), (1, [0xAB; 16], 1)] {
            op.extend_from_slice(&pseudonym);
            op.extend_from_slice(&seq.to_le_bytes());
            op.extend_from_slice(&oid);
            op.push(kind);
        }

        // A LIVE DO refuses.
        let mut gw_live = Gateway::load(gw_old.state).unwrap();
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 80);
        assert_eq!(
            gw_live.process(&body, 100),
            Err(GatewayError::Precondition("reseed requires an empty account DO"))
        );

        // An EMPTY DO rebuilds. The envelope claims the pre-loss
        // generation (0 here) via account_generation.
        let mut gw_new = Gateway::load(GatewayState {
            quota_bytes: 1 << 30,
            ..Default::default()
        })
        .unwrap();
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 81);
        assert_eq!(
            gw_new.process(&body, 100).unwrap(),
            GatewayOk::Reseeded { account_generation: 1, heads: 1 }
        );
        assert_eq!(gw_new.state.heads[&pseudonym], head_ref);
        assert_eq!(gw_new.state.journal_intents[&pseudonym].len(), 2);

        // The fence: a pre-reseed envelope (generation 0 — what the
        // `signed` helper produces) dies at StaleGeneration.
        let op_stale = reserve_body(0x70, 0, 0x70, 1000, &[]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op_stale, control_head, 82);
        assert_eq!(
            gw_new.process(&body, 100),
            Err(GatewayError::Req(ReqError::StaleGeneration))
        );

        // Post-reseed traffic at the new generation works.
        let op2 = reserve_body(0x71, 0, 0x71, 1000, &[]);
        let req = sign_req(
            &d,
            [0xAA; 16],
            Operation::ObjectReserve,
            [0; 32],
            &op2,
            [83; 16],
            [83; 24],
            1 << 60,
            control_head,
            1, // the new generation
        );
        let body = wire_body(&req, &op2);
        assert_eq!(gw_new.process(&body, 100).unwrap(), GatewayOk::Reserved);

        // Tampered reseed bodies fail closed.
        let mut evil = op.clone();
        let n = evil.len();
        evil[n - 1] = 9; // invalid intent kind
        let body = signed(&d, Operation::DoReseed, [0; 32], &evil, control_head, 84);
        let mut gw_fresh = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(gw_fresh.process(&body, 100), Err(GatewayError::Malformed));
    }

    /// §12.4 REOPEN RULE (audit #6): a MULTI-device reseed FREEZES
    /// writes until every non-reseeding device confirms its head (or
    /// the recovery authority overrides). The single-device case
    /// reopens immediately (covered by do_reseed_rebuilds_*).
    #[test]
    fn reseed_freezes_writes_until_devices_confirm() {
        use crate::control::{record_hash, record_to_bytes, sign_record, RecordBody};
        // Two-device roster: genesis d1 ([0x01]) + ROSTER_ADD d2 ([0x02]).
        let d1 = key(1);
        let d2 = key(2);
        let genesis = genesis_record(&d1);
        let g_wire = record_to_bytes(&genesis);
        let g_head = record_hash(&genesis);
        let add = sign_record(
            g_head,
            1,
            &d1,
            RecordBody::RosterAdd {
                new_pubkey: d2.verifying_key().to_bytes(),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        let add_wire = record_to_bytes(&add);
        let head2 = record_hash(&add);

        // Reseed op: both records + both device head cells + no intents.
        let cell1: HeadRef = ([0xE1; 16], [0xE2; 32], 0, 1);
        let cell2: HeadRef = ([0xF1; 16], [0xF2; 32], 0, 1);
        let mut op = Vec::new();
        op.extend_from_slice(&2u32.to_le_bytes());
        for w in [&g_wire, &add_wire] {
            op.extend_from_slice(&(w.len() as u32).to_le_bytes());
            op.extend_from_slice(w);
        }
        op.extend_from_slice(&2u32.to_le_bytes());
        for (p, c) in [([0x01u8; 16], cell1), ([0x02; 16], cell2)] {
            op.extend_from_slice(&p);
            op.extend_from_slice(&c.0);
            op.extend_from_slice(&c.1);
            op.extend_from_slice(&c.2.to_le_bytes());
            op.push(c.3);
        }
        op.extend_from_slice(&0u32.to_le_bytes()); // no intents

        // Reseed into an empty DO, signed by d1 (names the replayed head).
        let mut gw = Gateway::load(GatewayState { quota_bytes: 1 << 30, ..Default::default() })
            .unwrap();
        let req =
            sign_req(&d1, [0xAA; 16], Operation::DoReseed, [0; 32], &op, [90; 16], [90; 24], 1 << 60, head2, 0);
        let body = wire_body(&req, &op);
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::Reseeded { account_generation: 1, heads: 2 }
        );
        // d1 (the reseeder) counts confirmed; d2 is still pending → frozen.
        assert_eq!(
            gw.state.reseed_unconfirmed.as_ref().unwrap().iter().copied().collect::<Vec<_>>(),
            vec![[0x02; 16]]
        );

        // A write is FROZEN while confirmation is pending.
        let op_r = reserve_body(0x70, 0, 0x70, 1000, &[]);
        let req = sign_req(&d1, [0xAA; 16], Operation::ObjectReserve, [0; 32], &op_r, [91; 16], [91; 24], 1 << 60, head2, 1);
        let body = wire_body(&req, &op_r);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "account writes are frozen pending post-reseed head confirmation"
            ))
        );

        // d2 confirms its OWN head → its cell is set + writes reopen.
        let confirmed: HeadRef = ([0xC2; 16], [0xC3; 32], 0, 1);
        let mut cbody = Vec::new();
        cbody.extend_from_slice(&confirmed.0);
        cbody.extend_from_slice(&confirmed.1);
        cbody.extend_from_slice(&confirmed.2.to_le_bytes());
        cbody.push(confirmed.3);
        let req = sign_req(&d2, [0xAA; 16], Operation::ReseedConfirm, [0; 32], &cbody, [92; 16], [92; 24], 1 << 60, head2, 1);
        let body = wire_body(&req, &cbody);
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::ReseedConfirmed { writes_open: true }
        );
        assert!(gw.state.reseed_unconfirmed.is_none(), "writes reopened");
        assert_eq!(gw.state.heads[&[0x02; 16]], confirmed, "d2's cell corrected to its truth");

        // Now a write is admitted.
        let op_r = reserve_body(0x71, 0, 0x71, 1000, &[]);
        let req = sign_req(&d1, [0xAA; 16], Operation::ObjectReserve, [0; 32], &op_r, [93; 16], [93; 24], 1 << 60, head2, 1);
        let body = wire_body(&req, &op_r);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
    }

    /// §13 purge: typed confirmation body, terminal fence on every
    /// other op, idempotent re-request.
    #[test]
    fn purge_flag_and_fence() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // Wrong confirmation string → malformed, nothing flips.
        let body = signed(&d, Operation::AccountPurgeRequest, [0; 32], b"yes", control_head, 70);
        assert_eq!(gw.process(&body, 100), Err(GatewayError::Malformed));
        assert!(!gw.state.purging);

        let confirm = b"purge-this-account-permanently";
        let body = signed(&d, Operation::AccountPurgeRequest, [0; 32], confirm, control_head, 71);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::PurgeAccepted);
        assert!(gw.state.purging);

        // Every other mutation is fenced.
        let op = reserve_body(0x60, 0, 0x60, 100, &[]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 72);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("account is being purged"))
        );
        // Re-request stays answerable (idempotent job kick).
        let body = signed(&d, Operation::AccountPurgeRequest, [0; 32], confirm, control_head, 73);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::PurgeAccepted);
    }

    /// Reseed refuses: chains failing verification, wrong-account
    /// chains, non-member envelope signers, gapped intent chains, and
    /// heads naming unknown devices.
    #[test]
    fn do_reseed_rejection_matrix() {
        let (gw_old, d, control_head) = fresh_with_genesis();
        let genesis_wire = gw_old.state.chain[0].clone();
        let stranger = key(9);

        let build = |heads: &[( [u8; 16], HeadRef )], intents: &[([u8; 16], u64, u8)]| {
            let mut op = Vec::new();
            op.extend_from_slice(&1u32.to_le_bytes());
            op.extend_from_slice(&(genesis_wire.len() as u32).to_le_bytes());
            op.extend_from_slice(&genesis_wire);
            op.extend_from_slice(&(heads.len() as u32).to_le_bytes());
            for (p, h) in heads {
                op.extend_from_slice(p);
                op.extend_from_slice(&h.0);
                op.extend_from_slice(&h.1);
                op.extend_from_slice(&h.2.to_le_bytes());
                op.push(h.3);
            }
            op.extend_from_slice(&(intents.len() as u32).to_le_bytes());
            for (p, seq, kind) in intents {
                op.extend_from_slice(p);
                op.extend_from_slice(&seq.to_le_bytes());
                op.extend_from_slice(&[0xAA; 16]);
                op.push(*kind);
            }
            op
        };

        // Non-member signer.
        let op = build(&[], &[]);
        let body = signed(&stranger, Operation::DoReseed, [0; 32], &op, control_head, 90);
        let mut gw = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Req(ReqError::UnauthorizedSigner))
        );

        // Gapped intent chain (seq 0 then 2).
        let op = build(&[], &[([0x01; 16], 0, 0), ([0x01; 16], 2, 1)]);
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 91);
        let mut gw = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("reseed intent chain has gaps"))
        );

        // Head cell for a pseudonym the roster never enrolled.
        let op = build(&[([0x99; 16], ([1; 16], [2; 32], 0, 1))], &[]);
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 92);
        let mut gw = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("reseed head names an unknown device"))
        );
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::tests::*;
    use super::*;
    use crate::control::sign_record;
    use crate::signed_req::{sign_req, Operation};

    /// Total-loss recovery against the gateway: the RECOVERY_RESET
    /// control append is signed by the recovery AUTHORITY (no device
    /// key exists), lands as a bootstrap-predicate exception, and the
    /// new device is a functioning roster member afterwards. A
    /// non-authority signer with the same shape still fails.
    #[test]
    fn recovery_reset_bootstrap_append() {
        let (mut gw, _lost_device, control_head) = fresh_with_genesis();
        let recovery = key(9); // fresh_with_genesis names key(9) as the authority
        let new_device = key(7);

        let reset = sign_record(
            control_head,
            1,
            &recovery,
            RecordBody::RecoveryReset {
                new_device_pubkey: new_device.verifying_key().to_bytes(),
                device_pseudonym: [0x77; 16],
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                wrapper_epoch: 0,
                ts: 9,
            },
        );
        let wire = crate::control::record_to_bytes(&reset);

        // A RANDOM key signing the envelope (even with the valid
        // record inside) must fail — only the authority passes.
        let impostor = key(8);
        let body = {
            let req = sign_req(
                &impostor,
                [0xAA; 16],
                Operation::ControlHeadCas,
                control_head,
                &wire,
                [90; 16],
                [90; 24],
                1 << 60,
                control_head,
                0,
            );
            wire_body(&req, &wire)
        };
        assert!(gw.process(&body, 100).is_err(), "impostor envelope must fail");

        // The authority's envelope passes.
        let body = {
            let req = sign_req(
                &recovery,
                [0xAA; 16],
                Operation::ControlHeadCas,
                control_head,
                &wire,
                [91; 16],
                [91; 24],
                1 << 60,
                control_head,
                0,
            );
            wire_body(&req, &wire)
        };
        let GatewayOk::ControlAppended { head, seq } = gw.process(&body, 100).unwrap() else {
            panic!("reset must append");
        };
        assert_eq!(seq, 1);

        // The recovered device can now mutate (reserve).
        let op = reserve_body(0x71, 0, 1, 100, &[]);
        let body = signed(&new_device, Operation::ObjectReserve, [0; 32], &op, head, 92);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
    }
}

#[cfg(test)]
mod gc_tests {
    use super::tests::*;
    use super::*;
    use crate::signed_req::Operation;

    fn pin_body(ttl_ms: u64, roots: &[[u8; 16]]) -> Vec<u8> {
        let mut op = ttl_ms.to_le_bytes().to_vec();
        op.extend_from_slice(&(roots.len() as u32).to_le_bytes());
        for r in roots {
            op.extend_from_slice(r);
        }
        op
    }

    fn gc_body(
        pass: u8,
        pin_generation: u64,
        heads: &BTreeMap<[u8; 16], HeadRef>,
        candidates: &[[u8; 16]],
    ) -> Vec<u8> {
        let mut op = vec![pass];
        op.extend_from_slice(&pin_generation.to_le_bytes());
        op.extend_from_slice(&(heads.len() as u32).to_le_bytes());
        for (p, (o, h, e, enc)) in heads {
            op.extend_from_slice(p);
            op.extend_from_slice(o);
            op.extend_from_slice(h);
            op.extend_from_slice(&e.to_le_bytes());
            op.push(*enc);
        }
        op.extend_from_slice(&(candidates.len() as u32).to_le_bytes());
        for c in candidates {
            op.extend_from_slice(c);
        }
        op
    }

    /// Full two-pass GC over live objects, with the §10.3 protections:
    /// moved heads reject, a restore pin invalidates the generation,
    /// quarantined-then-pinned survives pass 2.
    #[test]
    fn two_pass_gc_with_pin_races() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // Live objects: A (garbage), B (garbage-then-pinned), C (live head target).
        for (fill, bytes) in [(0xA1u8, 100u64), (0xB2, 200), (0xC3, 300)] {
            gw.state.objects.insert([fill; 16], (bytes, false, 0));
        }
        gw.state.used_bytes = 600;

        // Pass 1 with a STALE head set (empty map while a head exists
        // after this CAS) — first move a head to make expectations real.
        reserve_then_cas(&mut gw, &d, control_head, 0x60, 40);
        let op = cas_body([0x01; 16], 0x60, 0, None, 0xC3);
        let body = signed(&d, Operation::ManifestHeadCas, [0; 32], &op, control_head, 41);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);

        // Stale plan: claims no heads.
        let op = gc_body(1, 0, &BTreeMap::new(), &[[0xA1; 16]]);
        let body = signed(&d, Operation::GcPlanSubmit, [0; 32], &op, control_head, 42);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("gc expectations stale: heads moved"))
        );

        // Correct plan: quarantine A and B.
        let heads = gw.state.heads.clone();
        let op = gc_body(1, 0, &heads, &[[0xA1; 16], [0xB2; 16]]);
        let body = signed(&d, Operation::GcPlanSubmit, [0; 32], &op, control_head, 43);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Quarantined { count: 2 });

        // A restore pins B mid-grace (quarantined roots ARE pinnable).
        let op = pin_body(3600 * 1000, &[[0xB2; 16]]);
        let body = signed(&d, Operation::RestorePin, [0; 32], &op, control_head, 44);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::PinSet { pin_generation: 1 });

        // Pass 2 against the OLD pin generation: rejected wholesale.
        let op = gc_body(2, 0, &heads, &[[0xA1; 16], [0xB2; 16]]);
        let body = signed(&d, Operation::GcPlanSubmit, [0; 32], &op, control_head, 45);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("gc expectations stale: pins moved"))
        );

        // Re-marked pass 2 at generation 1, naming only A (B is pinned;
        // naming it would refuse — candidate not eligible).
        let op = gc_body(2, 1, &heads, &[[0xB2; 16]]);
        let body = signed(&d, Operation::GcPlanSubmit, [0; 32], &op, control_head, 46);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("delete candidate not eligible"))
        );
        let op = gc_body(2, 1, &heads, &[[0xA1; 16]]);
        let body = signed(&d, Operation::GcPlanSubmit, [0; 32], &op, control_head, 47);
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::Deleted { count: 1, freed_bytes: 100 }
        );
        assert!(!gw.state.objects.contains_key(&[0xA1; 16]));
        assert!(gw.state.objects.contains_key(&[0xB2; 16]), "pinned survives");
        // 600 seeded + 1000 finalized reservation − 100 deleted.
        assert_eq!(gw.state.used_bytes, 1500);
    }

    /// The unquarantine escape hatch: rescued objects leave quarantine,
    /// bump the pin generation (killing in-flight pass-2 plans), and
    /// survive a re-marked pass 2 that no longer names them.
    #[test]
    fn unquarantine_rescues_and_invalidates_pass2() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        gw.state.objects.insert([0xA1; 16], (100, false, 0));
        let heads = gw.state.heads.clone();

        // Quarantine A.
        let op = gc_body(1, 0, &heads, &[[0xA1; 16]]);
        let body = signed(&d, Operation::GcPlanSubmit, [0; 32], &op, control_head, 60);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Quarantined { count: 1 });

        // Rescue it.
        let mut op = 1u32.to_le_bytes().to_vec();
        op.extend_from_slice(&[0xA1; 16]);
        let body = signed(&d, Operation::GcUnquarantine, [0; 32], &op, control_head, 61);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Unquarantined { count: 1 });
        assert!(!gw.state.objects[&[0xA1; 16]].1, "left quarantine");

        // Pass 2 against the pre-rescue pin generation: stale.
        let op = gc_body(2, 0, &heads, &[[0xA1; 16]]);
        let body = signed(&d, Operation::GcPlanSubmit, [0; 32], &op, control_head, 62);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("gc expectations stale: pins moved"))
        );

        // Re-marked pass 2 at generation 1 naming the rescued object:
        // not eligible (it is no longer quarantined).
        let op = gc_body(2, 1, &heads, &[[0xA1; 16]]);
        let body = signed(&d, Operation::GcPlanSubmit, [0; 32], &op, control_head, 63);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("delete candidate not eligible"))
        );

        // Rescuing a never-quarantined object refuses.
        let mut op = 1u32.to_le_bytes().to_vec();
        op.extend_from_slice(&[0xA1; 16]);
        let body = signed(&d, Operation::GcUnquarantine, [0; 32], &op, control_head, 64);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("unquarantine candidate not eligible"))
        );
    }

    /// Pin TTL: expiry releases the roots and a too-long TTL is
    /// refused at parse (72h server ceiling).
    #[test]
    fn restore_pin_ttl_and_ceiling() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        gw.state.objects.insert([0xD4; 16], (100, false, 0));

        let op = pin_body(73 * 3600 * 1000, &[[0xD4; 16]]);
        let body = signed(&d, Operation::RestorePin, [0; 32], &op, control_head, 50);
        assert_eq!(gw.process(&body, 100), Err(GatewayError::Malformed));

        let op = pin_body(3600 * 1000, &[[0xD4; 16]]);
        let body = signed(&d, Operation::RestorePin, [0; 32], &op, control_head, 51);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::PinSet { pin_generation: 1 });
        assert_eq!(gw.state.objects[&[0xD4; 16]].2, 1);

        // Another pin op arriving after expiry sweeps the old one.
        gw.state.objects.insert([0xD5; 16], (100, false, 0));
        let op = pin_body(3600 * 1000, &[[0xD5; 16]]);
        let two_hours = 2 * 3600 * 1000 + 100;
        let body = signed(&d, Operation::RestorePin, [0; 32], &op, control_head, 52);
        assert_eq!(gw.process(&body, two_hours).unwrap(), GatewayOk::PinSet { pin_generation: 2 });
        assert_eq!(gw.state.objects[&[0xD4; 16]].2, 0, "expired pin released");

        // Atomicity: a set naming one missing root pins NOTHING.
        let op = pin_body(3600 * 1000, &[[0xD5; 16], [0xEE; 16]]);
        let body = signed(&d, Operation::RestorePin, [0; 32], &op, control_head, 53);
        assert_eq!(gw.process(&body, two_hours), Err(GatewayError::Precondition("pin refused")));
        assert_eq!(gw.state.objects[&[0xD5; 16]].2, 1, "no partial pin");
    }
}
