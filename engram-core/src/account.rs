//! Account ceremonies (design §2.5 genesis, §11 enrollment): the pure
//! client-side assembly of everything the earlier modules provide —
//! BMK minting, device keys, recovery code + wrapper, GENESIS record,
//! and the enrollment-side BMK verification.
//!
//! Everything here is deterministic given the caller-supplied entropy
//! (tests pin it; production draws from the OS CSPRNG) — no I/O, no
//! network. The cloud half of these ceremonies (attestation-gated
//! GENESIS_CREATE, wrapper PUT, approver flow) rides the signed_req
//! plane.

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::control::{bmk_commitment, sign_record, ControlRecord, RecordBody, RosterState};
use crate::wrapper::{generate_code, seal_wrapper, ArgonParams, WrapperError};

/// Everything a freshly-created account holds locally after the
/// genesis ceremony. Secrets are zeroized on drop where the type
/// allows; the SigningKeys are dalek types with their own hygiene.
pub struct GenesisOutput {
    pub bmk: Zeroizing<[u8; 32]>,
    pub device_key: SigningKey,
    pub recovery_key: SigningKey,
    /// Display form (grouped); shown ONCE, mandatory typed re-entry
    /// (§0 S0.3 UX contract — enforcement is module-layer).
    pub recovery_code: String,
    pub wrapper_wire: Vec<u8>,
    pub wrapper_locator: [u8; 32],
    pub genesis: ControlRecord,
}

/// Entropy the genesis ceremony consumes — drawn once by the caller.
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

/// The §4.5 wrapper payload (canonical fixed-order encoding, §6.1
/// rules): keyset, epoch set, BMKs, recovery privkey, genesis hash.
/// Roster/roots snapshots join as those planes go live — the encoding
/// is length-prefixed per section so additions are structural.
fn wrapper_payload(
    keyset_id: &[u8; 16],
    bmks: &[(u32, [u8; 32])],
    recovery_key: &SigningKey,
    genesis_hash: &[u8; 32],
) -> Zeroizing<Vec<u8>> {
    let mut p = Zeroizing::new(Vec::new());
    p.extend_from_slice(keyset_id);
    p.extend_from_slice(&(bmks.len() as u32).to_le_bytes());
    for (epoch, bmk) in bmks {
        p.extend_from_slice(&epoch.to_le_bytes());
        p.extend_from_slice(bmk);
    }
    p.extend_from_slice(&recovery_key.to_bytes());
    p.extend_from_slice(genesis_hash);
    p
}

/// The parsed §4.5 wrapper payload (recovery path).
pub struct WrapperPayload {
    pub bmks: Vec<(u32, [u8; 32])>,
    pub recovery_seed: [u8; 32],
    pub genesis_hash: [u8; 32],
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
        return None; // parser cap, §4.3 spirit
    }
    let mut bmks = Vec::with_capacity(count);
    for _ in 0..count {
        let epoch = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?);
        let bmk: [u8; 32] = take(&mut at, 32)?.try_into().ok()?;
        bmks.push((epoch, bmk));
    }
    let recovery_seed: [u8; 32] = take(&mut at, 32)?.try_into().ok()?;
    let genesis_hash: [u8; 32] = take(&mut at, 32)?.try_into().ok()?;
    if at != payload.len() {
        return None; // trailing bytes = malformed
    }
    Some(WrapperPayload { bmks, recovery_seed, genesis_hash })
}

/// The genesis ceremony (§2.5): mint everything, seal the wrapper,
/// sign the GENESIS record. The wrapper seals AFTER the record is
/// signed so the payload can carry the genesis hash (the §12.4
/// locator + freshness anchor for recovery).
pub fn create_account(
    account_id: [u8; 16],
    e: GenesisEntropy,
    params: ArgonParams,
    ts: u64,
) -> Result<GenesisOutput, WrapperError> {
    let device_key = SigningKey::from_bytes(&e.device_seed);
    let recovery_key = SigningKey::from_bytes(&e.recovery_seed);
    let recovery_code = generate_code(&e.code);

    // Opaque wrapper locator (§12.4): random-salt-derived, server sees
    // a fixed random-looking name it cannot derive.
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

    let payload = wrapper_payload(&e.keyset_id, &[(0, e.bmk)], &recovery_key, &genesis_hash);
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
    /// corruption; never trust it (§11).
    BmkCommitmentMismatch { epoch: u32 },
    /// The chain carries no commitment for a transferred epoch.
    UnknownEpoch { epoch: u32 },
}

/// Enrollment-side BMK verification (§11): every transferred epoch
/// key must match the chain's commitment BEFORE the new device trusts
/// or stores it. The approver flow that DELIVERS the transfer (QR /
/// short-code channel) is module-layer; this is the gate.
pub fn verify_transferred_bmks(
    roster: &RosterState,
    transferred: &[(u32, [u8; 32])],
) -> Result<(), EnrollError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::verify_chain;
    use crate::wrapper::open_wrapper;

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
        let out = create_account([0xAA; 16], entropy(), ArgonParams::default(), 1).unwrap();

        // The chain verifies and carries the epoch-0 commitment.
        let state = verify_chain(std::slice::from_ref(&out.genesis)).unwrap();
        assert_eq!(state.key_epoch, 0);
        assert_eq!(state.wrapper_locator, out.wrapper_locator);

        // Recovery path: code opens the wrapper; payload parses; the
        // recovered BMK passes the SAME check enrollment uses.
        let (epoch, payload) =
            open_wrapper(&out.recovery_code, &[0xAA; 16], &[0xBB; 16], &out.wrapper_wire)
                .unwrap();
        assert_eq!(epoch, 0);
        let parsed = parse_wrapper_payload(&payload).unwrap();
        assert_eq!(parsed.bmks, vec![(0, [0x42; 32])]);
        assert_eq!(parsed.recovery_seed, [0x99; 32]);
        assert_eq!(parsed.genesis_hash, crate::control::record_hash(&out.genesis));
        assert_eq!(verify_transferred_bmks(&state, &parsed.bmks), Ok(()));
    }

    /// Enrollment MITM: a substituted BMK fails the commitment gate.
    #[test]
    fn enrollment_rejects_substituted_bmk() {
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
        assert!(parse_wrapper_payload(b"short").is_none());
        // Oversized count claim.
        let mut p = vec![0u8; 16];
        p.extend_from_slice(&(5000u32).to_le_bytes());
        p.extend_from_slice(&[0; 200]);
        assert!(parse_wrapper_payload(&p).is_none());
        // Trailing garbage.
        let out = create_account([0xAA; 16], entropy(), ArgonParams::default(), 1).unwrap();
        let (_, payload) =
            open_wrapper(&out.recovery_code, &[0xAA; 16], &[0xBB; 16], &out.wrapper_wire)
                .unwrap();
        let mut extended = payload.clone();
        extended.push(0);
        assert!(parse_wrapper_payload(&extended).is_none());
    }
}
