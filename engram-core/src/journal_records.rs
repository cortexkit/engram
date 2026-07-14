//! Journal records (design §12.4): the durable per-device evidence
//! trail that makes account-DO state reconstructable. Each record is
//! an IMMUTABLE encrypted object (journal role) plus a DO-side index
//! registration; reconstruction replays the decrypted records against
//! chain-verified signatures.
//!
//! v1 record kinds:
//! - PUB_INTENT (before the head CAS): this device is about to move
//!   its head to the named commit.
//! - PUB_LANDED (after the CAS + readback): the move happened.
//!
//! Canonical encoding, fixed order, strict decode — same rules as
//! every other wire structure (design §6.1).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub const KIND_INTENT: u8 = 0;
pub const KIND_LANDED: u8 = 1;

/// One §12.4 record's plaintext (sealed into a journal-role object).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub kind: u8,
    pub intent_seq: u64,
    pub device_pseudonym: [u8; 16],
    /// The publication this record witnesses.
    pub pub_id: [u8; 16],
    /// Manifest CommitRef fields: object id + commit hash.
    pub manifest_object_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    /// Object id of this device's previous record (zeros at seq 0).
    pub prev_record_object_id: [u8; 16],
    /// Origin signature (device key) over the canonical bytes — an
    /// unsigned or wrong-signer record is SKIPPED at reconstruction.
    pub signer_pubkey: [u8; 32],
    pub sig: [u8; 64],
}

fn canonical(r: &JournalRecord) -> Vec<u8> {
    let mut b = Vec::with_capacity(1 + 8 + 16 * 4 + 32 + 4);
    b.push(r.kind);
    b.extend_from_slice(&r.intent_seq.to_le_bytes());
    b.extend_from_slice(&r.device_pseudonym);
    b.extend_from_slice(&r.pub_id);
    b.extend_from_slice(&r.manifest_object_id);
    b.extend_from_slice(&r.commit_hash);
    b.extend_from_slice(&r.key_epoch.to_le_bytes());
    b.extend_from_slice(&r.prev_record_object_id);
    b.extend_from_slice(&r.signer_pubkey);
    b
}

fn digest(canonical: &[u8]) -> [u8; 32] {
    *blake3::hash(&[b"engram/v1/journal-record".as_slice(), canonical].concat()).as_bytes()
}

/// Build + sign one record.
#[allow(clippy::too_many_arguments)]
pub fn sign_journal_record(
    kind: u8,
    intent_seq: u64,
    device_pseudonym: [u8; 16],
    pub_id: [u8; 16],
    manifest_object_id: [u8; 16],
    commit_hash: [u8; 32],
    key_epoch: u32,
    prev_record_object_id: [u8; 16],
    device_key: &SigningKey,
) -> JournalRecord {
    let mut r = JournalRecord {
        kind,
        intent_seq,
        device_pseudonym,
        pub_id,
        manifest_object_id,
        commit_hash,
        key_epoch,
        prev_record_object_id,
        signer_pubkey: device_key.verifying_key().to_bytes(),
        sig: [0; 64],
    };
    let c = canonical(&r);
    r.sig = device_key.sign(&digest(&c)).to_bytes();
    r
}

/// Record → wire bytes (canonical || sig).
pub fn journal_record_to_bytes(r: &JournalRecord) -> Vec<u8> {
    let mut b = canonical(r);
    b.extend_from_slice(&r.sig);
    b
}

/// Strict decode + signature verification. None on ANY malformation
/// or bad signature (reconstruction skips, never guesses).
pub fn journal_record_from_bytes(wire: &[u8]) -> Option<JournalRecord> {
    const CANONICAL_LEN: usize = 1 + 8 + 16 + 16 + 16 + 32 + 4 + 16 + 32;
    if wire.len() != CANONICAL_LEN + 64 {
        return None;
    }
    let c = &wire[..CANONICAL_LEN];
    let mut at = 0usize;
    let mut take = |n: usize| {
        let s = &c[at..at + n];
        at += n;
        s
    };
    let kind = take(1)[0];
    if kind > 1 {
        return None;
    }
    let intent_seq = u64::from_le_bytes(take(8).try_into().unwrap());
    let device_pseudonym: [u8; 16] = take(16).try_into().unwrap();
    let pub_id: [u8; 16] = take(16).try_into().unwrap();
    let manifest_object_id: [u8; 16] = take(16).try_into().unwrap();
    let commit_hash: [u8; 32] = take(32).try_into().unwrap();
    let key_epoch = u32::from_le_bytes(take(4).try_into().unwrap());
    let prev_record_object_id: [u8; 16] = take(16).try_into().unwrap();
    let signer_pubkey: [u8; 32] = take(32).try_into().unwrap();
    let sig: [u8; 64] = wire[CANONICAL_LEN..].try_into().unwrap();

    let vk = VerifyingKey::from_bytes(&signer_pubkey).ok()?;
    let s = Signature::from_slice(&sig).ok()?;
    vk.verify(&digest(c), &s).ok()?;

    Some(JournalRecord {
        kind,
        intent_seq,
        device_pseudonym,
        pub_id,
        manifest_object_id,
        commit_hash,
        key_epoch,
        prev_record_object_id,
        signer_pubkey,
        sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let r = sign_journal_record(
            KIND_INTENT,
            3,
            [1; 16],
            [2; 16],
            [3; 16],
            [4; 32],
            0,
            [5; 16],
            &key,
        );
        let wire = journal_record_to_bytes(&r);
        assert_eq!(journal_record_from_bytes(&wire).unwrap(), r);

        // Any flipped byte (content or signature) kills it.
        for at in [0, 10, 40, wire.len() - 1] {
            let mut evil = wire.clone();
            evil[at] ^= 1;
            assert!(journal_record_from_bytes(&evil).is_none(), "tamper at {at}");
        }
        // Truncation/extension rejected.
        assert!(journal_record_from_bytes(&wire[..wire.len() - 1]).is_none());
        let mut long = wire.clone();
        long.push(0);
        assert!(journal_record_from_bytes(&long).is_none());
        // Unknown kind rejected even with a valid signature.
        let evil = sign_journal_record(9, 3, [1; 16], [2; 16], [3; 16], [4; 32], 0, [5; 16], &key);
        assert!(journal_record_from_bytes(&journal_record_to_bytes(&evil)).is_none());
    }
}
