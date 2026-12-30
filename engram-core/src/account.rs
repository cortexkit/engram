//! Account ceremonies: the pure client-side assembly of everything the
//! earlier modules provide — backup master key (BMK) minting, device keys,
//! recovery code and wrapper, GENESIS record, and enrollment-side BMK
//! verification.
//!
//! Everything here is deterministic given the caller-supplied entropy
//! (tests pin it; production draws from the OS CSPRNG) — no I/O, no
//! network. The cloud half of these ceremonies (attestation-gated
//! GENESIS_CREATE, wrapper PUT, approver flow) uses the signed_req module.
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::control::{bmk_commitment, sign_record, ControlRecord, RecordBody, RosterState};
use crate::wrapper::{
    generate_code, open_wrapper, open_wrapper_v2, parse_wrapper_frame, seal_wrapper, ArgonParams,
    WrapperError, WRAPPER_FORMAT_V1, WRAPPER_FORMAT_V2,
};

const ENTRY_PSEUDONYM_INFO: &[u8] = b"engram/entry-pseudonym/v1";

/// Derive the stable per-account entry pseudonym key from the epoch-zero BMK.
pub fn derive_entry_pseudonym_key(bmk_epoch0: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, bmk_epoch0)
        .expand(ENTRY_PSEUDONYM_INFO, key.as_mut())
        .expect("32-byte HKDF output is valid");
    key
}

/// Return the wire-width prefix of the keyed entry identity.
pub fn entry_pseudonym(k_entry: &[u8; 32], entry_id: &str) -> [u8; 16] {
    let digest = blake3::keyed_hash(k_entry, entry_id.as_bytes());
    digest.as_bytes()[..16]
        .try_into()
        .expect("BLAKE3 digest has a 16-byte prefix")
}

/// Everything a freshly-created account holds locally after the
/// genesis ceremony. Secrets are zeroized on drop where the type
/// allows; the SigningKeys are dalek types with their own hygiene.
pub struct GenesisOutput {
    pub bmk: Zeroizing<[u8; 32]>,
    pub device_key: SigningKey,
    pub recovery_key: SigningKey,
    /// Display form (grouped); shown ONCE, with mandatory typed re-entry
    /// enforced by the module layer.
    pub recovery_code: Zeroizing<String>,
    pub wrapper_wire: Vec<u8>,
    pub wrapper_locator: [u8; 32],
    pub genesis: ControlRecord,
}

/// Entropy the genesis ceremony consumes — drawn once by the caller.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct GenesisEntropy {
    pub bmk: [u8; 32],
    pub device_seed: [u8; 32],
    pub recovery_seed: [u8; 32],
    pub code: [u8; 16],
    pub device_pseudonym: [u8; 16],
    pub keyset_id: [u8; 16],
    pub wrapper_salt: [u8; 16],
    pub wrapper_nonce: [u8; 24],
    pub locator_salt: [u8; 32],
}

/// The recovery wrapper payload in canonical fixed-order encoding:
/// keyset id, BMK epoch/key pairs, recovery private key seed, and genesis hash.
pub fn build_wrapper_payload(
    keyset_id: &[u8; 16],
    bmks: &[(u32, [u8; 32])],
    recovery_key: &SigningKey,
    genesis_hash: &[u8; 32],
) -> Zeroizing<Vec<u8>> {
    // Reserve before writing any secrets: Vec growth would leave the previous
    // allocation's BMKs behind even though the final allocation is wiped.
    let mut p = Zeroizing::new(Vec::with_capacity(16 + 4 + bmks.len() * 36 + 32 + 32));
    p.extend_from_slice(keyset_id);
    p.extend_from_slice(&(bmks.len() as u32).to_le_bytes());
    for (epoch, bmk) in bmks {
        p.extend_from_slice(&epoch.to_le_bytes());
        p.extend_from_slice(bmk);
    }
    p.extend_from_slice(Zeroizing::new(recovery_key.to_bytes()).as_ref());
    p.extend_from_slice(genesis_hash);
    p
}

/// The parsed wrapper payload (recovery path).
pub struct WrapperPayload {
    pub bmks: Vec<(u32, [u8; 32])>,
    pub recovery_seed: [u8; 32],
    pub genesis_hash: [u8; 32],
}

impl Zeroize for WrapperPayload {
    fn zeroize(&mut self) {
        for (_, key) in &mut self.bmks {
            key.zeroize();
        }
        self.bmks.clear();
        self.recovery_seed.zeroize();
    }
}
impl ZeroizeOnDrop for WrapperPayload {}
impl Drop for WrapperPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub fn parse_wrapper_payload(payload: &[u8]) -> Option<WrapperPayload> {
    let mut at = 0usize;
    let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
        let s = payload.get(*at..*at + n)?;
        *at += n;
        Some(s)
    };
    let _keyset = take(&mut at, 16)?;
    let count = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?) as usize;
    if count > 4096 {
        return None; // parser cap: bound allocation from untrusted count
    }
    let mut parsed = WrapperPayload {
        bmks: Vec::with_capacity(count),
        recovery_seed: [0; 32],
        genesis_hash: [0; 32],
    };
    for _ in 0..count {
        let epoch = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?);
        let bmk: &[u8; 32] = take(&mut at, 32)?.try_into().ok()?;
        parsed.bmks.push((epoch, *bmk));
    }
    parsed.recovery_seed = take(&mut at, 32)?.try_into().ok()?;
    parsed.genesis_hash = take(&mut at, 32)?.try_into().ok()?;
    if at != payload.len() {
        return None; // trailing bytes = malformed
    }
    // Epoch order is preserved for compatibility; callers bind each epoch to
    // its chain commitment rather than assigning meaning to vector position.
    Some(parsed)
}

/// The genesis ceremony: mint everything, seal the wrapper,
/// sign the GENESIS record. The wrapper seals AFTER the record is
/// signed so the payload can carry the genesis hash, which binds the
/// recovery copy to its account history.
pub fn create_account(
    account_id: [u8; 16],
    e: GenesisEntropy,
    params: ArgonParams,
    ts: u64,
) -> Result<GenesisOutput, WrapperError> {
    let device_key = SigningKey::from_bytes(&e.device_seed);
    let recovery_key = SigningKey::from_bytes(&e.recovery_seed);
    let recovery_code = generate_code(&e.code);

    // Opaque wrapper locator: derived from a random salt, so the server
    // sees a fixed random-looking name it cannot derive from known inputs.
    let mut h = blake3::Hasher::new();
    h.update(&e.locator_salt);
    h.update(b"engram/v1/wrapper");
    let wrapper_locator = *h.finalize().as_bytes();

    let genesis = sign_record(
        [0; 32],
        0,
        &device_key,
        RecordBody::Genesis {
            account_id,
            keyset_id: e.keyset_id,
            device_pseudonym: e.device_pseudonym,
            recovery_authority_pubkey: recovery_key.verifying_key().to_bytes(),
            bmk_commitment: bmk_commitment(&e.keyset_id, 0, &e.bmk),
            wrapper_locator,
            ts,
        },
    );
    let genesis_hash = crate::control::record_hash(&genesis);

    let bmks = Zeroizing::new([(0, e.bmk)]);
    let payload = build_wrapper_payload(&e.keyset_id, &bmks[..], &recovery_key, &genesis_hash);
    let wrapper_wire = seal_wrapper(
        &recovery_code,
        &account_id,
        &e.keyset_id,
        0,
        params,
        e.wrapper_salt,
        e.wrapper_nonce,
        &payload,
    )?;

    Ok(GenesisOutput {
        bmk: Zeroizing::new(e.bmk),
        device_key,
        recovery_key,
        recovery_code,
        wrapper_wire,
        wrapper_locator,
        genesis,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum EnrollError {
    /// Transferred BMK fails the chain's commitment — MITM or
    /// corruption; never trust it.
    BmkCommitmentMismatch { epoch: u32 },
    /// The chain carries no commitment for a transferred epoch.
    UnknownEpoch { epoch: u32 },
}

/// Enrollment-side BMK verification: every transferred epoch
/// key must match the chain's commitment BEFORE the new device trusts
/// or stores it. The approver flow that DELIVERS the transfer (QR /
/// short-code channel) is module-layer; this is the gate.
pub fn verify_transferred_bmks(
    roster: &RosterState,
    transferred: &[(u32, [u8; 32])],
) -> Result<(), EnrollError> {
    // This authenticates only keys present in the transfer; completeness is
    // checked by the recovery/enrollment ceremony against its expected epochs.
    for (epoch, bmk) in transferred {
        let Some(committed) = roster.bmk_commitments.get(epoch) else {
            return Err(EnrollError::UnknownEpoch { epoch: *epoch });
        };
        if bmk_commitment(&roster.keyset_id, *epoch, bmk) != *committed {
            return Err(EnrollError::BmkCommitmentMismatch { epoch: *epoch });
        }
    }
    Ok(())
}

/// Each verified key rotation advances the epoch by one, so a current keyset
/// must cover the whole range, without counting duplicate epochs as coverage.
pub fn bmks_cover_epochs(bmks: &[(u32, [u8; 32])], current_epoch: u32) -> bool {
    let epochs: std::collections::BTreeSet<_> = bmks.iter().map(|(epoch, _)| *epoch).collect();
    epochs.range(..=current_epoch).count() as u64 == u64::from(current_epoch) + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::verify_chain;
    use crate::wrapper::open_wrapper;

    #[test]
    fn security_regression_secret_types_zeroize_on_drop() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        use std::marker::PhantomData;
        struct Marker<T>(PhantomData<T>);
        trait Detect {
            fn detects(self) -> bool;
        }
        impl<T> Detect for &&Marker<T> {
            fn detects(self) -> bool {
                false
            }
        }
        impl<T: zeroize::ZeroizeOnDrop> Detect for &Marker<T> {
            fn detects(self) -> bool {
                true
            }
        }
        assert!((&Marker::<GenesisEntropy>(PhantomData)).detects());
        assert!((&Marker::<WrapperPayload>(PhantomData)).detects());
        let mut e = entropy();
        e.zeroize();
        assert_eq!(
            (e.bmk, e.device_seed, e.recovery_seed, e.code),
            ([0; 32], [0; 32], [0; 32], [0; 16])
        );
        let mut payload = WrapperPayload {
            bmks: vec![(0, [42; 32])],
            recovery_seed: [7; 32],
            genesis_hash: [0; 32],
        };
        payload.zeroize();
        assert!(payload.bmks.is_empty());
        assert_eq!(payload.recovery_seed, [0; 32]);
    }

    fn entropy() -> GenesisEntropy {
        GenesisEntropy {
            bmk: [0x42; 32],
            device_seed: [0x11; 32],
            recovery_seed: [0x99; 32],
            code: [0x07; 16],
            device_pseudonym: [0x01; 16],
            keyset_id: [0xBB; 16],
            wrapper_salt: [0x51; 16],
            wrapper_nonce: [0x52; 24],
            locator_salt: [0x53; 32],
        }
    }

    /// The full ceremony: genesis verifies as a chain, the wrapper
    /// opens with the shown code, and the payload's BMK matches the
    /// chain commitment — recovery and enrollment agree.
    #[test]
    fn genesis_ceremony_end_to_end() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let out = create_account([0xAA; 16], entropy(), ArgonParams::default(), 1).unwrap();

        // The chain verifies and carries the epoch-0 commitment.
        let state = verify_chain(std::slice::from_ref(&out.genesis)).unwrap();
        assert_eq!(state.key_epoch, 0);
        assert_eq!(state.wrapper_locator, out.wrapper_locator);

        // Recovery path: code opens the wrapper; payload parses; the
        // recovered BMK passes the SAME check enrollment uses.
        let (epoch, payload) = open_wrapper(
            &out.recovery_code,
            &[0xAA; 16],
            &[0xBB; 16],
            &out.wrapper_wire,
        )
        .unwrap();
        assert_eq!(epoch, 0);
        let parsed = parse_wrapper_payload(&payload).unwrap();
        assert_eq!(parsed.bmks, vec![(0, [0x42; 32])]);
        assert_eq!(parsed.recovery_seed, [0x99; 32]);
        assert_eq!(
            parsed.genesis_hash,
            crate::control::record_hash(&out.genesis)
        );
        assert_eq!(verify_transferred_bmks(&state, &parsed.bmks), Ok(()));
    }

    /// Enrollment MITM: a substituted BMK fails the commitment gate.
    #[test]
    fn enrollment_rejects_substituted_bmk() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let out = create_account([0xAA; 16], entropy(), ArgonParams::default(), 1).unwrap();
        let state = verify_chain(std::slice::from_ref(&out.genesis)).unwrap();

        assert_eq!(
            verify_transferred_bmks(&state, &[(0, [0x43; 32])]),
            Err(EnrollError::BmkCommitmentMismatch { epoch: 0 })
        );
        assert_eq!(
            verify_transferred_bmks(&state, &[(7, [0x42; 32])]),
            Err(EnrollError::UnknownEpoch { epoch: 7 })
        );
    }

    #[test]
    fn payload_parser_rejects_malformed() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        assert!(parse_wrapper_payload(b"short").is_none());
        // Oversized count claim.
        let mut p = vec![0u8; 16];
        p.extend_from_slice(&(5000u32).to_le_bytes());
        p.extend_from_slice(&[0; 200]);
        assert!(parse_wrapper_payload(&p).is_none());
        // Trailing garbage.
        let out = create_account([0xAA; 16], entropy(), ArgonParams::default(), 1).unwrap();
        let (_, payload) = open_wrapper(
            &out.recovery_code,
            &[0xAA; 16],
            &[0xBB; 16],
            &out.wrapper_wire,
        )
        .unwrap();
        let mut extended = payload.clone();
        extended.push(0);
        assert!(parse_wrapper_payload(&extended).is_none());
    }
}

/// Everything total-loss recovery reconstructs from the verified chain and
/// a copy opened with a recovery code or a vault-derived key.
pub struct RecoveredAccount {
    pub bmks: Zeroizing<Vec<(u32, [u8; 32])>>,
    pub device_key: SigningKey,
    pub device_pseudonym: [u8; 16],
    /// The exact RECOVERY_RESET record to reconcile. When `reset_already_landed`
    /// is false, callers must durably witness these bytes before sending them.
    pub reset_record: ControlRecord,
    /// Public input to the bootstrap derivation. Persist it alongside the exact
    /// record, never the derived private key. Legacy witnesses have no nonce.
    pub reset_nonce: Option<[u8; 32]>,
    /// True only when the verified input chain contains `reset_record` byte for
    /// byte. A matching roster shape is deliberately not sufficient evidence.
    pub reset_already_landed: bool,
    /// The verified roster after the reset. For a resumed reset this is the
    /// current chain roster; for a prepared reset it is the projected roster.
    pub roster_after: RosterState,
}

/// The credential used to open the recovery copy. The format decides which
/// credential is valid; neither credential belongs in logs.
pub enum RecoveryInput<'a> {
    Code(&'a str),
    DerivedKey(&'a Zeroizing<[u8; 32]>),
}

impl std::fmt::Debug for RecoveryInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Code(_) => f.write_str("Code(REDACTED)"),
            Self::DerivedKey(_) => f.write_str("DerivedKey(REDACTED)"),
        }
    }
}

impl<'a> From<&'a str> for RecoveryInput<'a> {
    fn from(code: &'a str) -> Self {
        Self::Code(code)
    }
}

impl<'a> From<&'a Zeroizing<String>> for RecoveryInput<'a> {
    fn from(code: &'a Zeroizing<String>) -> Self {
        Self::Code(code.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecoverError {
    /// The fetched chain fails verification — do not proceed.
    ChainInvalid,
    /// The credential kind does not match the recovery copy's format.
    InputMismatch,
    /// The credential failed validation or the copy failed authentication.
    WrongKey,
    /// The frame or the decrypted payload is invalid.
    WrapperRejected,
    /// The wrapper's genesis hash does not match this chain — the
    /// server paired a valid wrapper with the wrong chain (the inverse
    /// of the chain naming the wrapper locator).
    WrapperChainMismatch,
    /// A transferred BMK fails its chain commitment.
    BmkMismatch,
    /// The current recovery wrapper omits one or more committed BMK epochs.
    RecoveryWrapperIncomplete,
    /// The signing key in the copy does not match the chain's current
    /// recovery authority.
    StaleRecoveryCode,
    /// A witnessed reset's position was occupied by different bytes or its
    /// derived bootstrap identity is not the active roster member anymore.
    ResetConflict,
    /// The OS could not supply a fresh nonce for a new attempt.
    EntropyUnavailable,
}

const RECOVERY_DEVICE_DERIVATION_CONTEXT: &str =
    "engram/v1/recovery-reset/bootstrap-device-derivation";

fn derive_recovery_bytes<const N: usize>(
    recovery_seed: &[u8; 32],
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    parent: &[u8; 32],
    seq: u64,
    label: &[u8],
    nonce: Option<&[u8; 32]>,
) -> [u8; N] {
    // The recovery seed is the PRF key. Every journalled or chain-visible input
    // is public context, so none of it can be inverted into the recovery seed.
    let key = Zeroizing::new(blake3::derive_key(
        RECOVERY_DEVICE_DERIVATION_CONTEXT,
        recovery_seed,
    ));
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(account_id);
    hasher.update(keyset_id);
    hasher.update(parent);
    hasher.update(&seq.to_le_bytes());
    hasher.update(label);
    if let Some(nonce) = nonce {
        hasher.update(nonce);
    }
    let mut output = [0u8; N];
    hasher.finalize_xof().fill(&mut output);
    output
}

fn derived_recovery_identity(
    recovery_seed: &[u8; 32],
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    parent: &[u8; 32],
    seq: u64,
    nonce: Option<&[u8; 32]>,
) -> (SigningKey, [u8; 16]) {
    (
        SigningKey::from_bytes(&derive_recovery_bytes(
            recovery_seed,
            account_id,
            keyset_id,
            parent,
            seq,
            b"device-seed",
            nonce,
        )),
        derive_recovery_bytes(
            recovery_seed,
            account_id,
            keyset_id,
            parent,
            seq,
            b"device-pseudonym",
            nonce,
        ),
    )
}

fn matching_recovery_identity(
    record: &ControlRecord,
    recovery_seed: &[u8; 32],
    account_id: &[u8; 16],
    roster: &RosterState,
    nonce: Option<&[u8; 32]>,
) -> Option<(SigningKey, [u8; 16])> {
    let RecordBody::RecoveryReset {
        new_device_pubkey,
        device_pseudonym,
        recovery_authority_pubkey,
        wrapper_epoch,
        ..
    } = record.body
    else {
        return None;
    };
    if recovery_authority_pubkey != roster.recovery_authority || wrapper_epoch != roster.key_epoch {
        return None;
    }
    let (device_key, derived_pseudonym) = derived_recovery_identity(
        recovery_seed,
        account_id,
        &roster.keyset_id,
        &record.parent,
        record.seq,
        nonce,
    );
    (device_key.verifying_key().to_bytes() == new_device_pubkey
        && derived_pseudonym == device_pseudonym)
        .then_some((device_key, derived_pseudonym))
}

/// Total-loss recovery, client side: verify the chain, open the wrapper,
/// cross-check both directions, then derive the bootstrap device identity from
/// the portable recovery seed, public chain position and a fresh nonce.
///
/// `pending_reset` is the caller's durable exact-byte witness. When supplied,
/// it is the only record that may settle the attempt; a different record at its
/// sequence is a conflict. Use [`recover_account_with_nonce`] to resume a
/// witness that also has a nonce. Without a local witness, start a new reset.
pub fn recover_account<'a>(
    chain: &[ControlRecord],
    wrapper_wire: &[u8],
    input: impl Into<RecoveryInput<'a>>,
    account_id: [u8; 16],
    pending_reset: Option<&ControlRecord>,
    ts: u64,
) -> Result<RecoveredAccount, RecoverError> {
    recover_account_with_nonce(
        chain,
        wrapper_wire,
        input,
        account_id,
        pending_reset.map(|record| (record, None)),
        ts,
    )
}

/// Open the recovery copy and prepare or reconcile a reset. The nonce, if
/// present, must be the one persisted with the exact pending record.
pub fn recover_account_with_nonce<'a>(
    chain: &[ControlRecord],
    wrapper_wire: &[u8],
    input: impl Into<RecoveryInput<'a>>,
    account_id: [u8; 16],
    pending_reset: Option<(&ControlRecord, Option<&[u8; 32]>)>,
    ts: u64,
) -> Result<RecoveredAccount, RecoverError> {
    let roster = crate::control::verify_chain(chain).map_err(|_| RecoverError::ChainInvalid)?;

    let frame = parse_wrapper_frame(wrapper_wire).map_err(|_| RecoverError::WrapperRejected)?;
    let (_wrapper_epoch, payload) = match (frame.format, input.into()) {
        (WRAPPER_FORMAT_V1, RecoveryInput::Code(code)) => {
            open_wrapper(code, &account_id, &roster.keyset_id, wrapper_wire)
        }
        (WRAPPER_FORMAT_V2, RecoveryInput::DerivedKey(key)) => {
            open_wrapper_v2(key, &account_id, &roster.keyset_id, wrapper_wire)
        }
        _ => return Err(RecoverError::InputMismatch),
    }
    .map_err(|err| match err {
        WrapperError::BadCode | WrapperError::OpenFailed => RecoverError::WrongKey,
        _ => RecoverError::WrapperRejected,
    })?;
    let mut parsed = parse_wrapper_payload(&payload).ok_or(RecoverError::WrapperRejected)?;

    let genesis_hash = crate::control::record_hash(&chain[0]);
    if parsed.genesis_hash != genesis_hash {
        return Err(RecoverError::WrapperChainMismatch);
    }
    verify_transferred_bmks(&roster, &parsed.bmks).map_err(|_| RecoverError::BmkMismatch)?;
    let recovery_key = SigningKey::from_bytes(&parsed.recovery_seed);
    if recovery_key.verifying_key().to_bytes() != roster.recovery_authority {
        return Err(RecoverError::StaleRecoveryCode);
    }
    if !bmks_cover_epochs(&parsed.bmks, roster.key_epoch) {
        return Err(RecoverError::RecoveryWrapperIncomplete);
    }

    if let Some((pending, nonce)) = pending_reset {
        let pending_wire = crate::control::record_to_bytes(pending);
        if chain
            .iter()
            .any(|record| crate::control::record_to_bytes(record) == pending_wire)
        {
            let (device_key, device_pseudonym) = matching_recovery_identity(
                pending,
                &parsed.recovery_seed,
                &account_id,
                &roster,
                nonce,
            )
            .ok_or(RecoverError::ResetConflict)?;
            if roster.devices.get(&device_key.verifying_key().to_bytes()) != Some(&device_pseudonym)
            {
                return Err(RecoverError::ResetConflict);
            }
            return Ok(RecoveredAccount {
                bmks: Zeroizing::new(std::mem::take(&mut parsed.bmks)),
                device_key,
                device_pseudonym,
                reset_record: pending.clone(),
                reset_nonce: nonce.copied(),
                reset_already_landed: true,
                roster_after: roster,
            });
        }
        if chain.iter().any(|record| record.seq == pending.seq)
            || pending.parent != roster.head
            || pending.seq != roster.head_seq + 1
        {
            return Err(RecoverError::ResetConflict);
        }
        let (device_key, device_pseudonym) =
            matching_recovery_identity(pending, &parsed.recovery_seed, &account_id, &roster, nonce)
                .ok_or(RecoverError::ResetConflict)?;
        let roster_after = crate::control::verify_append(chain, pending)
            .map_err(|_| RecoverError::ResetConflict)?;
        return Ok(RecoveredAccount {
            bmks: Zeroizing::new(std::mem::take(&mut parsed.bmks)),
            device_key,
            device_pseudonym,
            reset_record: pending.clone(),
            reset_nonce: nonce.copied(),
            reset_already_landed: false,
            roster_after,
        });
    }

    // Two computers can prepare a reset at the same head. They must not
    // produce the same key even when their clocks and recovery copy agree.
    let mut nonce = [0; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| RecoverError::EntropyUnavailable)?;
    let (device_key, device_pseudonym) = derived_recovery_identity(
        &parsed.recovery_seed,
        &account_id,
        &roster.keyset_id,
        &roster.head,
        roster.head_seq + 1,
        Some(&nonce),
    );
    let reset_record = sign_record(
        roster.head,
        roster.head_seq + 1,
        &recovery_key,
        RecordBody::RecoveryReset {
            new_device_pubkey: device_key.verifying_key().to_bytes(),
            device_pseudonym,
            recovery_authority_pubkey: roster.recovery_authority,
            wrapper_epoch: roster.key_epoch,
            ts,
        },
    );
    let roster_after = crate::control::verify_append(chain, &reset_record)
        .map_err(|_| RecoverError::ChainInvalid)?;

    Ok(RecoveredAccount {
        bmks: Zeroizing::new(std::mem::take(&mut parsed.bmks)),
        device_key,
        device_pseudonym,
        reset_record,
        reset_nonce: Some(nonce),
        reset_already_landed: false,
        roster_after,
    })
}

#[cfg(test)]
mod recover_tests {
    use super::*;

    fn fixture() -> (GenesisOutput, [u8; 16], Vec<ControlRecord>) {
        let account_id = [0xAA; 16];
        let e = GenesisEntropy {
            bmk: [0x42; 32],
            device_seed: [0x01; 32],
            recovery_seed: [0x99; 32],
            code: [0x07; 16],
            device_pseudonym: [0x11; 16],
            keyset_id: [0xBB; 16],
            wrapper_salt: [0x22; 16],
            wrapper_nonce: [0x33; 24],
            locator_salt: [0x44; 32],
        };
        let out = create_account(account_id, e, ArgonParams::default(), 1).unwrap();
        let chain = vec![out.genesis.clone()];
        (out, account_id, chain)
    }

    #[test]
    fn recovery_dispatches_by_format_and_distinguishes_credential_errors() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, chain) = fixture();
        let roster = crate::control::verify_chain(&chain).unwrap();
        let payload = build_wrapper_payload(
            &roster.keyset_id,
            &[(0, [0x42; 32])],
            &out.recovery_key,
            &crate::control::record_hash(&chain[0]),
        );
        let key = Zeroizing::new([0x55; 32]);
        let wire = crate::wrapper::seal_wrapper_v2(
            &key,
            &account_id,
            &roster.keyset_id,
            0,
            [0x66; 16],
            [0x77; 24],
            &payload,
        )
        .unwrap();

        let rec = recover_account(
            &chain,
            &wire,
            RecoveryInput::DerivedKey(&key),
            account_id,
            None,
            2,
        )
        .unwrap();
        assert_eq!(&rec.bmks[..], &[(0, [0x42; 32])]);
        assert_eq!(
            rec.roster_after
                .devices
                .get(&rec.device_key.verifying_key().to_bytes()),
            Some(&rec.device_pseudonym)
        );

        let wrong_key = Zeroizing::new([0x56; 32]);
        for (wire, input, expected) in [
            (
                wire.as_slice(),
                RecoveryInput::Code(&out.recovery_code),
                RecoverError::InputMismatch,
            ),
            (
                out.wrapper_wire.as_slice(),
                RecoveryInput::DerivedKey(&key),
                RecoverError::InputMismatch,
            ),
            (
                wire.as_slice(),
                RecoveryInput::DerivedKey(&wrong_key),
                RecoverError::WrongKey,
            ),
        ] {
            assert_eq!(
                recover_account(&chain, wire, input, account_id, None, 2).err(),
                Some(expected)
            );
        }
    }

    #[test]
    fn recovery_input_debug_redacts_both_credentials() {
        let key = Zeroizing::new([0xed; 32]);
        assert_eq!(
            format!("{:?}", RecoveryInput::DerivedKey(&key)),
            "DerivedKey(REDACTED)"
        );
        assert_eq!(
            format!("{:?}", RecoveryInput::Code("not for logs")),
            "Code(REDACTED)"
        );
    }

    #[test]
    fn total_loss_round_trip() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, chain) = fixture();
        let rec = recover_account(
            &chain,
            &out.wrapper_wire,
            &out.recovery_code,
            account_id,
            None,
            2,
        )
        .unwrap();
        fn assert_zeroizes_on_drop<T: ZeroizeOnDrop>(_: &T) {}
        assert_zeroizes_on_drop(&rec.bmks);
        assert_eq!(&rec.bmks[..], &[(0, [0x42; 32])]);
        // The new device is a roster member after the reset.
        let new_pk = rec.device_key.verifying_key().to_bytes();
        assert_eq!(
            rec.roster_after.devices.get(&new_pk),
            Some(&rec.device_pseudonym)
        );
        // The OLD device is still a member (total loss ≠ revocation).
        let old_pk = out.device_key.verifying_key().to_bytes();
        assert!(rec.roster_after.devices.contains_key(&old_pk));
    }

    #[test]
    fn total_loss_refuses_a_wrapper_missing_a_committed_epoch() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, mut chain) = fixture();
        let roster = crate::control::verify_chain(&chain).unwrap();
        chain.push(crate::control::sign_record(
            roster.head,
            1,
            &out.device_key,
            crate::control::RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [7; 32],
                new_wrapper_ct_hash: [8; 32],
                new_recovery_authority_pubkey: roster.recovery_authority,
                bmk_commitment: [9; 32],
                ts: 2,
            },
        ));
        let result = recover_account(
            &chain,
            &out.wrapper_wire,
            &out.recovery_code,
            account_id,
            None,
            3,
        );
        assert!(
            result.is_err(),
            "the epoch-zero wrapper does not hold the committed epoch one"
        );
        assert_eq!(
            format!("{:?}", result.err().unwrap()),
            "RecoveryWrapperIncomplete"
        );
    }

    #[test]
    fn recovery_retry_reproduces_exact_bootstrap_identity() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, chain) = fixture();
        let first = recover_account(
            &chain,
            &out.wrapper_wire,
            &out.recovery_code,
            account_id,
            None,
            2,
        )
        .unwrap();
        let first_wire = crate::control::record_to_bytes(&first.reset_record);
        assert!(!first.reset_already_landed);

        let mut landed_chain = chain.clone();
        landed_chain.push(first.reset_record.clone());
        // A fresh store no longer reproduces this identity: only the machine
        // that persisted the witness and nonce can resume this attempt.
        for (history, landed) in [(&chain, false), (&landed_chain, true)] {
            let witnessed = recover_account_with_nonce(
                history,
                &out.wrapper_wire,
                &out.recovery_code,
                account_id,
                Some((&first.reset_record, first.reset_nonce.as_ref())),
                999,
            )
            .unwrap();
            assert!(witnessed.device_key.to_bytes() == first.device_key.to_bytes());
            assert_eq!(witnessed.device_pseudonym, first.device_pseudonym);
            assert!(crate::control::record_to_bytes(&witnessed.reset_record) == first_wire);
            assert_eq!(witnessed.reset_already_landed, landed);
        }
    }

    #[test]
    fn fresh_recovery_does_not_adopt_another_computers_reset() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, mut chain) = fixture();
        let prepare = |history: &[ControlRecord]| {
            recover_account(
                history,
                &out.wrapper_wire,
                &out.recovery_code,
                account_id,
                None,
                2,
            )
            .unwrap()
        };
        let first = prepare(&chain);
        let concurrent = prepare(&chain);
        assert_ne!(
            first.device_key.verifying_key(),
            concurrent.device_key.verifying_key()
        );
        assert_ne!(first.device_pseudonym, concurrent.device_pseudonym);
        chain.push(first.reset_record);
        let next = prepare(&chain);
        assert!(!next.reset_already_landed);
        assert_ne!(
            first.device_key.verifying_key(),
            next.device_key.verifying_key()
        );
        assert_ne!(first.device_pseudonym, next.device_pseudonym);
        chain.push(next.reset_record);
        let roster = crate::control::verify_chain(&chain).unwrap();
        assert_eq!(
            roster
                .devices
                .get(&first.device_key.verifying_key().to_bytes()),
            Some(&first.device_pseudonym)
        );
        assert_eq!(
            roster
                .devices
                .get(&next.device_key.verifying_key().to_bytes()),
            Some(&next.device_pseudonym)
        );
    }

    #[test]
    fn a_legacy_reset_without_a_nonce_requires_its_exact_local_witness() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, mut chain) = fixture();
        let roster = crate::control::verify_chain(&chain).unwrap();
        let (key, pseudonym) = derived_recovery_identity(
            &out.recovery_key.to_bytes(),
            &account_id,
            &roster.keyset_id,
            &roster.head,
            1,
            None,
        );
        let reset = sign_record(
            roster.head,
            1,
            &out.recovery_key,
            RecordBody::RecoveryReset {
                new_device_pubkey: key.verifying_key().to_bytes(),
                device_pseudonym: pseudonym,
                recovery_authority_pubkey: roster.recovery_authority,
                wrapper_epoch: 0,
                ts: 2,
            },
        );
        chain.push(reset.clone());
        let resumed = recover_account(
            &chain,
            &out.wrapper_wire,
            &out.recovery_code,
            account_id,
            Some(&reset),
            3,
        )
        .unwrap();
        assert!(resumed.reset_already_landed);
        assert!(resumed.reset_nonce.is_none());
        assert_eq!(resumed.device_key.verifying_key(), key.verifying_key());
        let stranger = recover_account(
            &chain,
            &out.wrapper_wire,
            &out.recovery_code,
            account_id,
            None,
            3,
        )
        .unwrap();
        assert!(!stranger.reset_already_landed);
        assert_ne!(stranger.device_key.verifying_key(), key.verifying_key());
        assert_eq!(stranger.reset_record.seq, 2);
    }

    #[test]
    fn foreign_record_at_witnessed_recovery_sequence_is_refused() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, chain) = fixture();
        let prepared = recover_account(
            &chain,
            &out.wrapper_wire,
            &out.recovery_code,
            account_id,
            None,
            2,
        )
        .unwrap();
        let foreign = sign_record(
            crate::control::record_hash(&chain[0]),
            1,
            &out.device_key,
            RecordBody::GcPlan {
                plan_digest: [0x61; 32],
                sweep_epoch: 1,
                ts: 3,
            },
        );
        let mut occupied = chain;
        occupied.push(foreign);
        assert_eq!(
            recover_account(
                &occupied,
                &out.wrapper_wire,
                &out.recovery_code,
                account_id,
                Some(&prepared.reset_record),
                4,
            )
            .err(),
            Some(RecoverError::ResetConflict)
        );
    }

    #[test]
    fn stale_recovery_code_after_authority_rotation_is_refused() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, mut chain) = fixture();
        let new_recovery = SigningKey::from_bytes(&[0xA5; 32]);
        let rotate = sign_record(
            crate::control::record_hash(&chain[0]),
            1,
            &out.device_key,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [0x71; 32],
                new_wrapper_ct_hash: [0x72; 32],
                new_recovery_authority_pubkey: new_recovery.verifying_key().to_bytes(),
                bmk_commitment: bmk_commitment(&[0xBB; 16], 1, &[0x73; 32]),
                ts: 3,
            },
        );
        chain.push(rotate);
        assert_eq!(
            recover_account(
                &chain,
                &out.wrapper_wire,
                &out.recovery_code,
                account_id,
                None,
                4,
            )
            .err(),
            Some(RecoverError::StaleRecoveryCode)
        );
    }

    #[test]
    fn rejection_matrix() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let (out, account_id, chain) = fixture();
        // Wrong code.
        assert_eq!(
            recover_account(
                &chain,
                &out.wrapper_wire,
                "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA",
                account_id,
                None,
                2
            )
            .err(),
            Some(RecoverError::WrongKey)
        );
        // Wrapper from a DIFFERENT account paired with this chain.
        let e2 = GenesisEntropy {
            bmk: [0x43; 32],
            device_seed: [0x02; 32],
            recovery_seed: [0x9A; 32],
            code: [0x08; 16],
            device_pseudonym: [0x12; 16],
            keyset_id: [0xBB; 16], // same keyset id — the AAD's account half must still reject
            wrapper_salt: [0x23; 16],
            wrapper_nonce: [0x34; 24],
            locator_salt: [0x45; 32],
        };
        let other = create_account([0xAB; 16], e2, ArgonParams::default(), 1).unwrap();
        assert_eq!(
            recover_account(
                &chain,
                &other.wrapper_wire,
                &other.recovery_code,
                account_id,
                None,
                2
            )
            .err(),
            Some(RecoverError::WrongKey),
            "cross-account wrapper must fail the AAD, not decrypt"
        );
        // Tampered chain (genesis swapped) → wrapper/chain mismatch or
        // chain-invalid, never success.
        let mut evil_chain = chain.clone();
        evil_chain[0] = other.genesis.clone();
        let r = recover_account(
            &evil_chain,
            &out.wrapper_wire,
            &out.recovery_code,
            account_id,
            None,
            2,
        );
        assert!(r.is_err(), "foreign genesis must not recover");
    }
}
