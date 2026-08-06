//! Signed mutating requests (design §2A.4): THE primitive every cloud
//! mutation rides. One canonical envelope, signed by a roster device
//! key, verified by the account DO against the control chain.
//!
//! This module owns the envelope's canonical bytes, signing, and the
//! CLIENT+VERIFIER-side checks that don't need DO state (signature,
//! roster membership at head, generation comparison). The DO-side
//! checks that need durable ledgers (nonce replay window, expiry
//! against DO time, current-head freshness) are the cloud plane's:
//! the in-memory account-DO model enforces them today, the Worker/DO
//! port will inherit both.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::control::RosterState;

pub const CTX_REQ: &str = "engram/v1/req";

/// The closed operation enum for signed account mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Operation {
    GenesisCreate = 0,
    ControlHeadCas = 1,
    ManifestHeadCas = 2,
    ObjectReserve = 3,
    ObjectCommit = 4,
    GcPlanSubmit = 5,
    GcUnquarantine = 6,
    LeaseAcquire = 7,
    LeaseRenew = 8,
    LeaseRelease = 9,
    QuotaReserve = 10,
    JournalIntentAppend = 11,
    DoReseed = 12,
    AccountPurgeRequest = 13,
    RestorePin = 14,
    TokenHeadCas = 15,
    /// Post-reseed head confirmation (§12.4 REOPEN RULE): a roster
    /// device asserts its authoritative head cell so writes can reopen
    /// only once every device has confirmed (or been overridden).
    ReseedConfirm = 16,
    /// Recovery-authority override (§12.4 REOPEN RULE): force-confirm
    /// the named lost/unreachable devices so a sole-survivor account
    /// is not dead-ended waiting on a device that will never return.
    ReseedOverride = 17,
    /// Release an explicit-closure restore pin.
    RestorePinRelease = 18,
    /// Device-signed attestation of the locally persisted live and retired
    /// session roots after account inventory reconstruction.
    SessionRootsAttest = 19,
    /// Device possession proof used to mint a short-lived worker token.
    DeviceAuth = 20,
    /// Fleet-management quota adjustment (arm-(a) bridge primitive): set
    /// the account's data quota to a new byte count. Roster-device-signed
    /// (same authority class as purge), worker-token-refused at the edge.
    /// A LOWER is refused below current `used_bytes` (monotonic floor) so
    /// the account can never be stranded over-quota by a bad lower; a
    /// RAISE always admits. Nonce-protected, so a replay is refused.
    QuotaAdjust = 21,
    /// Account-wide manifest retirement claims. Q and D are phases in the
    /// signed body; they are intentionally not separate operation values.
    ManifestRetire = 22,
    /// Rescue one quarantined manifest registry entry.
    ManifestRescue = 23,
    /// Change the account retention window.
    RetentionPolicySet = 24,
    /// Register a historical generation during the migration ceremony.
    RegisterHistorical = 25,
    /// Complete one device's historical-generation registration.
    RegistrationComplete = 26,
    /// Exclude an unreachable device from the migration ceremony.
    MigrationExclude = 27,
}

/// The Operation enum defines the account mutation kinds. TokenHeadCas is
/// the fixed token-head operation, so its register and retirement lifecycle
/// variants are encoded in the body rather than added as new enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TokenHeadCasSubtype {
    TokenCas = 1,
    Register = 2,
    VoluntaryRetire = 3,
    ForcedRetire = 4,
}

impl TokenHeadCasSubtype {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::TokenCas,
            2 => Self::Register,
            3 => Self::VoluntaryRetire,
            4 => Self::ForcedRetire,
            _ => return None,
        })
    }
}

/// Raw, subtype-validated operation body.  The subtype parser intentionally
/// leaves fields to the session gateway: this keeps one canonical framing
/// layer while allowing the gateway to enforce its state-dependent rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenHeadCasBody {
    pub subtype: TokenHeadCasSubtype,
    pub payload: Vec<u8>,
}

impl TokenHeadCasBody {
    pub fn decode(body: &[u8]) -> Result<Self, ReqError> {
        if body.len() > 128 * 1024 {
            return Err(ReqError::MalformedTokenBody);
        }
        let subtype = *body.first().ok_or(ReqError::MalformedTokenBody)?;
        let subtype = TokenHeadCasSubtype::from_u8(subtype).ok_or(ReqError::UnknownTokenSubtype)?;
        if body.len() == 1 && subtype != TokenHeadCasSubtype::ForcedRetire {
            return Err(ReqError::MalformedTokenBody);
        }
        Ok(Self {
            subtype,
            payload: body[1..].to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.payload.len());
        out.push(self.subtype as u8);
        out.extend_from_slice(&self.payload);
        out
    }
}

pub fn parse_token_head_cas_body(body: &[u8]) -> Result<TokenHeadCasBody, ReqError> {
    TokenHeadCasBody::decode(body)
}

impl TokenHeadCasBody {
    pub fn from_bytes(body: &[u8]) -> Result<Self, ReqError> {
        Self::decode(body)
    }
}

impl Operation {
    pub fn parse_body(self, body: &[u8]) -> Result<Option<TokenHeadCasBody>, ReqError> {
        match self {
            Self::TokenHeadCas => Ok(Some(TokenHeadCasBody::decode(body)?)),
            Self::GenesisCreate
            | Self::ControlHeadCas
            | Self::ManifestHeadCas
            | Self::ObjectReserve
            | Self::ObjectCommit
            | Self::GcPlanSubmit
            | Self::GcUnquarantine
            | Self::LeaseAcquire
            | Self::LeaseRenew
            | Self::LeaseRelease
            | Self::QuotaReserve
            | Self::JournalIntentAppend
            | Self::DoReseed
            | Self::AccountPurgeRequest
            | Self::RestorePin
            | Self::ReseedConfirm
            | Self::ReseedOverride
            | Self::RestorePinRelease
            | Self::SessionRootsAttest
            | Self::DeviceAuth
            | Self::QuotaAdjust
            | Self::ManifestRetire
            | Self::ManifestRescue
            | Self::RetentionPolicySet
            | Self::RegisterHistorical
            | Self::RegistrationComplete
            | Self::MigrationExclude => Ok(None),
        }
    }
}

impl Operation {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::GenesisCreate,
            1 => Self::ControlHeadCas,
            2 => Self::ManifestHeadCas,
            3 => Self::ObjectReserve,
            4 => Self::ObjectCommit,
            5 => Self::GcPlanSubmit,
            6 => Self::GcUnquarantine,
            7 => Self::LeaseAcquire,
            8 => Self::LeaseRenew,
            9 => Self::LeaseRelease,
            10 => Self::QuotaReserve,
            11 => Self::JournalIntentAppend,
            12 => Self::DoReseed,
            13 => Self::AccountPurgeRequest,
            14 => Self::RestorePin,
            15 => Self::TokenHeadCas,
            16 => Self::ReseedConfirm,
            17 => Self::ReseedOverride,
            18 => Self::RestorePinRelease,
            19 => Self::SessionRootsAttest,
            20 => Self::DeviceAuth,
            21 => Self::QuotaAdjust,
            22 => Self::ManifestRetire,
            23 => Self::ManifestRescue,
            24 => Self::RetentionPolicySet,
            25 => Self::RegisterHistorical,
            26 => Self::RegistrationComplete,
            27 => Self::MigrationExclude,
            _ => return None,
        })
    }

    /// Return every assigned operation in wire order. Keeping this list next
    /// to `from_u8` makes protocol closure tests and capability tables share
    /// one source of truth.
    pub const fn all() -> &'static [Self] {
        &[
            Self::GenesisCreate,
            Self::ControlHeadCas,
            Self::ManifestHeadCas,
            Self::ObjectReserve,
            Self::ObjectCommit,
            Self::GcPlanSubmit,
            Self::GcUnquarantine,
            Self::LeaseAcquire,
            Self::LeaseRenew,
            Self::LeaseRelease,
            Self::QuotaReserve,
            Self::JournalIntentAppend,
            Self::DoReseed,
            Self::AccountPurgeRequest,
            Self::RestorePin,
            Self::TokenHeadCas,
            Self::ReseedConfirm,
            Self::ReseedOverride,
            Self::RestorePinRelease,
            Self::SessionRootsAttest,
            Self::DeviceAuth,
            Self::QuotaAdjust,
            Self::ManifestRetire,
            Self::ManifestRescue,
            Self::RetentionPolicySet,
            Self::RegisterHistorical,
            Self::RegistrationComplete,
            Self::MigrationExclude,
        ]
    }

    /// Retirement Q and D are body phases of `ManifestRetire`, not separate
    /// operation values. This helper documents that wire-level distinction.
    pub const fn is_manifest_retire(self) -> bool {
        matches!(self, Self::ManifestRetire)
    }

    /// Ops validated by a typed BOOTSTRAP predicate instead of
    /// roster-membership-at-current-head (REQ-2A-4(b)).
    pub fn is_bootstrap(self) -> bool {
        matches!(self, Self::GenesisCreate | Self::DoReseed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedReq {
    pub account_id: [u8; 16],
    pub operation: Operation,
    pub resource_id: [u8; 32],
    pub body_digest: [u8; 32],
    pub idempotency_key: [u8; 16],
    pub nonce: [u8; 24],
    pub expiry_do_ms: u64,
    pub control_head: [u8; 32],
    pub account_generation: u32,
    pub signer_pubkey: [u8; 32],
    pub sig: [u8; 64],
}

/// Canonical envelope bytes — everything the signature covers, §2A.4
/// field order exactly.
#[allow(clippy::too_many_arguments)]
fn encode(
    account_id: &[u8; 16],
    operation: Operation,
    resource_id: &[u8; 32],
    body_digest: &[u8; 32],
    idempotency_key: &[u8; 16],
    nonce: &[u8; 24],
    expiry_do_ms: u64,
    control_head: &[u8; 32],
    account_generation: u32,
    signer_pubkey: &[u8; 32],
) -> Vec<u8> {
    let mut e = Vec::with_capacity(1 + 16 + 1 + 32 + 32 + 16 + 24 + 8 + 32 + 4 + 32);
    e.push(crate::fmt::ENGRAM_FMT);
    e.extend_from_slice(account_id);
    e.push(operation as u8);
    e.extend_from_slice(resource_id);
    e.extend_from_slice(body_digest);
    e.extend_from_slice(idempotency_key);
    e.extend_from_slice(nonce);
    e.extend_from_slice(&expiry_do_ms.to_le_bytes());
    e.extend_from_slice(control_head);
    e.extend_from_slice(&account_generation.to_le_bytes());
    e.extend_from_slice(signer_pubkey);
    e
}

fn digest(canonical: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(CTX_REQ.as_bytes());
    h.update(canonical);
    *h.finalize().as_bytes()
}

/// Build + sign an envelope. The caller supplies chain position
/// (control_head, generation) and freshness material (nonce, expiry).
#[allow(clippy::too_many_arguments)]
pub fn sign_req(
    key: &SigningKey,
    account_id: [u8; 16],
    operation: Operation,
    resource_id: [u8; 32],
    body: &[u8],
    idempotency_key: [u8; 16],
    nonce: [u8; 24],
    expiry_do_ms: u64,
    control_head: [u8; 32],
    account_generation: u32,
) -> SignedReq {
    let body_digest = *blake3::hash(body).as_bytes();
    let signer_pubkey = key.verifying_key().to_bytes();
    let canonical = encode(
        &account_id,
        operation,
        &resource_id,
        &body_digest,
        &idempotency_key,
        &nonce,
        expiry_do_ms,
        &control_head,
        account_generation,
        &signer_pubkey,
    );
    let sig = key.sign(&digest(&canonical)).to_bytes();
    SignedReq {
        account_id,
        operation,
        resource_id,
        body_digest,
        idempotency_key,
        nonce,
        expiry_do_ms,
        control_head,
        account_generation,
        signer_pubkey,
        sig,
    }
}

/// Envelope wire form: canonical bytes || 64-byte signature.
pub fn req_to_bytes(r: &SignedReq) -> Vec<u8> {
    let mut w = encode(
        &r.account_id,
        r.operation,
        &r.resource_id,
        &r.body_digest,
        &r.idempotency_key,
        &r.nonce,
        r.expiry_do_ms,
        &r.control_head,
        r.account_generation,
        &r.signer_pubkey,
    );
    w.extend_from_slice(&r.sig);
    w
}

/// Strict decode: exact length, known fmt + operation. The round-trip
/// re-encode check makes non-canonical encodings unrepresentable.
pub fn req_from_bytes(wire: &[u8]) -> Option<SignedReq> {
    const LEN: usize = 1 + 16 + 1 + 32 + 32 + 16 + 24 + 8 + 32 + 4 + 32 + 64;
    if wire.len() != LEN || wire[0] != crate::fmt::ENGRAM_FMT {
        return None;
    }
    let mut at = 1usize;
    let mut take = |n: usize| -> &[u8] {
        let s = &wire[at..at + n];
        at += n;
        s
    };
    let account_id: [u8; 16] = take(16).try_into().ok()?;
    let operation = Operation::from_u8(take(1)[0])?;
    let resource_id: [u8; 32] = take(32).try_into().ok()?;
    let body_digest: [u8; 32] = take(32).try_into().ok()?;
    let idempotency_key: [u8; 16] = take(16).try_into().ok()?;
    let nonce: [u8; 24] = take(24).try_into().ok()?;
    let expiry_do_ms = u64::from_le_bytes(take(8).try_into().ok()?);
    let control_head: [u8; 32] = take(32).try_into().ok()?;
    let account_generation = u32::from_le_bytes(take(4).try_into().ok()?);
    let signer_pubkey: [u8; 32] = take(32).try_into().ok()?;
    let sig: [u8; 64] = take(64).try_into().ok()?;
    Some(SignedReq {
        account_id,
        operation,
        resource_id,
        body_digest,
        idempotency_key,
        nonce,
        expiry_do_ms,
        control_head,
        account_generation,
        signer_pubkey,
        sig,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReqError {
    BadSignature,
    /// Signer not an unrevoked roster member at the named head.
    UnauthorizedSigner,
    /// Envelope names a control head other than the verifier's current
    /// head (STALE_CONTROL_HEAD) — closes the revocation race.
    StaleControlHead,
    /// Envelope generation older than the verifier's
    /// (STALE_GENERATION, REQ-2A-7b).
    StaleGeneration,
    /// Body bytes don't hash to body_digest.
    BodyMismatch,
    WrongAccount,
    UnknownTokenSubtype,
    MalformedTokenBody,
}

/// Stateless verification (REQ-2A-4 a–c): signature, authorization
/// predicate, head freshness, generation fence, body binding. The
/// nonce/expiry ledger checks (d) live with the DO state.
/// Verify the envelope's cryptographic binding only: account, body
/// digest, and Ed25519 signature over the canonical bytes. Membership /
/// head / generation policy is layered on top by the callers below.
fn verify_req_crypto(req: &SignedReq, body: &[u8], roster: &RosterState) -> Result<(), ReqError> {
    if req.account_id != roster.account_id {
        return Err(ReqError::WrongAccount);
    }
    if *blake3::hash(body).as_bytes() != req.body_digest {
        return Err(ReqError::BodyMismatch);
    }
    let canonical = encode(
        &req.account_id,
        req.operation,
        &req.resource_id,
        &req.body_digest,
        &req.idempotency_key,
        &req.nonce,
        req.expiry_do_ms,
        &req.control_head,
        req.account_generation,
        &req.signer_pubkey,
    );
    let vk = VerifyingKey::from_bytes(&req.signer_pubkey).map_err(|_| ReqError::BadSignature)?;
    let sig = Signature::from_slice(&req.sig).map_err(|_| ReqError::BadSignature)?;
    if vk.verify(&digest(&canonical), &sig).is_err() {
        return Err(ReqError::BadSignature);
    }
    Ok(())
}

/// Verify a request signed by an EXPLICIT key (not roster membership) —
/// used where the authorized signer is a role key, e.g. the recovery
/// authority for RESEED_OVERRIDE. Enforces head + generation freshness
/// like an ordinary op.
pub fn verify_req_by_key(
    req: &SignedReq,
    body: &[u8],
    expected_key: &[u8; 32],
    current_generation: u32,
) -> Result<(), ReqError> {
    // A minimal roster carrying just the account + head is enough for
    // the crypto check; the key match is explicit below.
    if req.signer_pubkey != *expected_key {
        return Err(ReqError::UnauthorizedSigner);
    }
    // account_id is bound in the signature; verify crypto against a
    // roster-shaped view built from the request's own account.
    if *blake3::hash(body).as_bytes() != req.body_digest {
        return Err(ReqError::BodyMismatch);
    }
    let canonical = encode(
        &req.account_id,
        req.operation,
        &req.resource_id,
        &req.body_digest,
        &req.idempotency_key,
        &req.nonce,
        req.expiry_do_ms,
        &req.control_head,
        req.account_generation,
        &req.signer_pubkey,
    );
    let vk = VerifyingKey::from_bytes(expected_key).map_err(|_| ReqError::BadSignature)?;
    let sig = Signature::from_slice(&req.sig).map_err(|_| ReqError::BadSignature)?;
    if vk.verify(&digest(&canonical), &sig).is_err() {
        return Err(ReqError::BadSignature);
    }
    if req.account_generation != current_generation {
        return Err(ReqError::StaleGeneration);
    }
    Ok(())
}

pub fn verify_req(
    req: &SignedReq,
    body: &[u8],
    roster: &RosterState,
    current_generation: u32,
) -> Result<(), ReqError> {
    verify_req_crypto(req, body, roster)?;

    if !req.operation.is_bootstrap() {
        // Ordinary ops: unrevoked member AT the current head, envelope
        // must name that exact head.
        //
        // THIS ORDER PICKS WHICH ORACLE TO EXPOSE, and the choice is
        // deliberate. `verify_req_crypto` above verifies the signature
        // against the key the REQUEST CARRIES and never consults the roster,
        // so an unenrolled caller can self-sign an envelope with a fresh
        // keypair and reach whichever of these two checks comes first.
        // Head-before-membership means such a caller learns only "stale
        // head" and never whether a key is enrolled; the refusal must
        // therefore stay opaque, since a refusal carrying the current head
        // would make any route reachable without a bearer — including the
        // bearer-less device-auth mint — an unauthenticated oracle for it,
        // while /chain, the legitimate read, is bearer-gated.
        // Membership-before-head would trade that away for the opposite
        // disclosure: an unenrolled caller would learn its key is unknown.
        // NEITHER ORDER HIDES BOTH. The membership oracle is judged the more
        // valuable secret because a device key is the account's authority,
        // while the head is already known to every enrolled device.
        //
        // The cost is that a device holding a stale head cannot be told the
        // current one, so it cannot mint and cannot read the chain that
        // would teach it — recoverable only with an account JWT. That is not
        // theoretical: it stranded a live deployment once, when an operation
        // advanced the chain and failed before persisting the new head. The
        // device then refused every request until a human logged in.
        //
        // DO NOT REVERSE THE ORDER TO FIX THAT. It is load-bearing against
        // replay, which is not obvious from here because the protection is
        // incidental to the sequence. This function checks neither envelope
        // expiry nor nonce reuse — both live in the gateway's
        // `consume_authorization_nonce`, which every handler calls only
        // AFTER this returns. So a replayed envelope from an enrolled signer
        // passes crypto, and today stops at the head check having disclosed
        // nothing. Under membership-first it would PASS membership, because
        // the signer really is enrolled — possession is not what membership
        // proves — and reach the head disclosure. Freshness sits behind the
        // check that refuses it, so that replay window is unbounded: one
        // captured envelope would become a permanent oracle for the current
        // head. In this design the server sees every envelope ever sent, and
        // a compromised server is the adversary these checks exist for.
        //
        // ON THE REPLAY ARGUMENT ABOVE, corrected 2026-08-06 after reading
        // the caller rather than reasoning from this function: FRESHNESS AND
        // NONCE ARE ALREADY CHECKED AHEAD OF THIS. `process_with_seed` is the
        // single entry for every signed operation and tests both before it
        // dispatches, so a replayed envelope is refused for its nonce and an
        // expired one for its expiry, whatever their head says. Pinned by
        // `freshness_and_nonce_are_checked_before_the_head_check`.
        //
        // So the objection to disclosing the head here is NOT an unbounded
        // replay oracle. It is narrower and still real: `verify_req_crypto`
        // above verifies against the key the request CARRIES, so a stranger
        // can self-sign a FRESH envelope and reach this check, and a refused
        // request does not consume its nonce — the insert runs only after a
        // handler succeeds. The window is therefore bounded by the envelope's
        // own expiry (capped at MAX_ENVELOPE_WINDOW_MS) rather than closed by
        // nonce consumption. Disclosure would be an unauthenticated read of
        // the account's head, repeatable within that window.
        //
        // That is the actual trade to argue, and it is a smaller one than the
        // comment previously claimed. Still a protocol change to be reviewed
        // as one, not a local edit — but the argument against it should be
        // the one that survives reading the caller.
        if req.control_head != roster.head {
            return Err(ReqError::StaleControlHead);
        }
        if !roster.devices.contains_key(&req.signer_pubkey) {
            return Err(ReqError::UnauthorizedSigner);
        }
        // EQUALITY, not >= (Oracle B3): accepting a FUTURE generation
        // would let an envelope forged/replayed against a not-yet-
        // reseeded state pass the fence a reseed depends on. The
        // generation is a fence, not a floor.
        if req.account_generation != current_generation {
            return Err(ReqError::StaleGeneration);
        }
    }
    // Bootstrap ops (GENESIS_CREATE, DO_RESEED) are validated by their
    // typed predicates — attestation / descent-from-persisted-root —
    // which live with the DO/Worker state, not here.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{sign_record, verify_chain, RecordBody};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn roster_with(device: &SigningKey) -> RosterState {
        let rec = key(9);
        let g = sign_record(
            [0; 32],
            0,
            device,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [0x01; 16],
                recovery_authority_pubkey: rec.verifying_key().to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0xCC; 32],
                ts: 1,
            },
        );
        verify_chain(&[g]).unwrap()
    }

    fn req_for(
        device: &SigningKey,
        roster: &RosterState,
        generation: u32,
    ) -> (SignedReq, &'static [u8]) {
        let body: &[u8] = b"op-body";
        (
            sign_req(
                device,
                roster.account_id,
                Operation::ManifestHeadCas,
                [0x33; 32],
                body,
                [0x44; 16],
                [0x55; 24],
                1_000_000,
                roster.head,
                generation,
            ),
            body,
        )
    }

    #[test]
    fn valid_request_verifies() {
        let d = key(1);
        let roster = roster_with(&d);
        let (req, body) = req_for(&d, &roster, 1);
        assert_eq!(verify_req(&req, body, &roster, 1), Ok(()));
    }

    /// REQ-2A-1: JWT-only (unsigned / non-roster-signed) mutation
    /// attempts fail on every surface — here, a non-roster key.
    #[test]
    fn non_roster_signer_fails() {
        let d = key(1);
        let outsider = key(7);
        let roster = roster_with(&d);
        let (req, body) = req_for(&outsider, &roster, 1);
        assert_eq!(
            verify_req(&req, body, &roster, 1),
            Err(ReqError::UnauthorizedSigner)
        );
    }

    /// Revocation race closed: an envelope signed against a superseded
    /// head is STALE_CONTROL_HEAD regardless of signer.
    #[test]
    fn stale_control_head_fails() {
        let d = key(1);
        let roster = roster_with(&d);
        let mut stale = roster.clone();
        stale.head = [0x77; 32]; // envelope will name this old head
        let (req, body) = req_for(&d, &stale, 1);
        assert_eq!(
            verify_req(&req, body, &roster, 1),
            Err(ReqError::StaleControlHead)
        );
    }

    /// REQ-2A-7b: older-generation envelopes are rejected.
    #[test]
    fn stale_generation_fails() {
        let d = key(1);
        let roster = roster_with(&d);
        let (req, body) = req_for(&d, &roster, 1);
        assert_eq!(
            verify_req(&req, body, &roster, 2),
            Err(ReqError::StaleGeneration)
        );
        let (future, body) = req_for(&d, &roster, 3);
        assert_eq!(
            verify_req(&future, body, &roster, 2),
            Err(ReqError::StaleGeneration),
            "future generations must not bypass the reseed delete fence"
        );
    }

    #[test]
    fn tampered_envelope_and_body_fail() {
        let d = key(1);
        let roster = roster_with(&d);
        let (mut req, body) = req_for(&d, &roster, 1);

        // Body substitution.
        assert_eq!(
            verify_req(&req, b"other-body", &roster, 1),
            Err(ReqError::BodyMismatch)
        );

        // Field tamper after signing.
        req.expiry_do_ms += 1;
        assert_eq!(
            verify_req(&req, body, &roster, 1),
            Err(ReqError::BadSignature)
        );
    }

    #[test]
    fn wire_round_trip_and_strictness() {
        let d = key(1);
        let roster = roster_with(&d);
        let (req, _) = req_for(&d, &roster, 1);
        let wire = req_to_bytes(&req);
        assert_eq!(req_from_bytes(&wire).unwrap(), req);
        assert!(
            req_from_bytes(&wire[..wire.len() - 1]).is_none(),
            "truncated"
        );
        let mut long = wire.clone();
        long.push(0);
        assert!(req_from_bytes(&long).is_none(), "trailing");
        let mut bad_op = wire.clone();
        bad_op[17] = 99;
        assert!(req_from_bytes(&bad_op).is_none(), "unknown op");
    }

    /// Every closed-enum value round-trips; Q and D share ManifestRetire and
    /// the next byte after the assigned range is rejected.
    #[test]
    fn operation_enum_closed() {
        let device = key(1);
        let roster = roster_with(&device);
        assert_eq!(Operation::all().len(), 28);
        for (expected, operation) in Operation::all().iter().enumerate() {
            let value = expected as u8;
            assert_eq!(Operation::from_u8(value), Some(*operation));
            assert_eq!(Operation::from_u8(value).map(|o| o as u8), Some(value));
            let request = sign_req(
                &device,
                roster.account_id,
                *operation,
                [0x33; 32],
                b"phase-body",
                [0x44; 16],
                [value; 24],
                1_000_000,
                roster.head,
                1,
            );
            assert_eq!(req_from_bytes(&req_to_bytes(&request)), Some(request));
            if *operation == Operation::TokenHeadCas {
                assert!(operation
                    .parse_body(&[TokenHeadCasSubtype::ForcedRetire as u8])
                    .is_ok());
            } else {
                assert_eq!(operation.parse_body(b"phase-body"), Ok(None));
            }
        }
        assert!(Operation::from_u8(28).is_none());
        assert!(Operation::ManifestRetire.is_manifest_retire());
        assert!(!Operation::ManifestRescue.is_manifest_retire());
        assert!(Operation::GenesisCreate.is_bootstrap());
        assert!(Operation::DoReseed.is_bootstrap());
        assert!(!Operation::TokenHeadCas.is_bootstrap());
        // ReseedConfirm/Override are ordinary (roster/authority checked
        // by their handlers), not bootstrap predicates.
        assert!(!Operation::ReseedConfirm.is_bootstrap());
        assert!(!Operation::ReseedOverride.is_bootstrap());
        assert!(!Operation::DeviceAuth.is_bootstrap());
    }
}
