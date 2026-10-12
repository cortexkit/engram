//! Identity-log wire compatibility, pinned to bytes encoded before the
//! generic record primitive was added beside it.
//!
//! `tests/vectors/identity_log_request.txt` holds a `MutationRequest` and a
//! `DigestRequest::Append` digest produced by the agent-sync encoder at
//! commit 7ee1d70c59a3. The expected values are static file contents, never
//! recomputed by the code under test, so any change to identity-log labels,
//! header layout, caps or digest inputs fails here.

use ed25519_dalek::SigningKey;
use engram_core::agent_sync::*;

const VECTOR: &str = include_str!("../vectors/identity_log_request.txt");

const EPOCH_ZERO_BMK: [u8; 32] = [0x30; 32];
const WRITE_EPOCH: u32 = 2;
const WRITE_BMK: [u8; 32] = [0x32; 32];
const REQUEST_ID: [u8; 16] = [0x1D; 16];
const SIGNER_PSEUDONYM: [u8; 16] = [0x5E; 16];
const EXPECTED_HEAD: u64 = 4;

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[0x5A; 32])
}
fn entry() -> Entry {
    Entry {
        kind: EntryKind::Change,
        data: b"pinned identity-log entry".to_vec(),
    }
}
fn header() -> Header {
    Header::Log {
        common: CommonHeader {
            envelope_version: 1,
            account_id: [0xA1; 16],
            signer: signer().verifying_key().to_bytes(),
            control_head: [0xC0; 32],
            control_seq: 7,
            key_id: KeyId { epoch: WRITE_EPOCH },
            nonce: [0x4E; 24],
        },
        entry_id: REQUEST_ID,
        position: 5,
    }
}
fn append() -> [u8; 32] {
    StableKeys::from_epoch_zero(Some(&EPOCH_ZERO_BMK))
        .unwrap()
        .request_digest(&DigestRequest::Append {
            id: &REQUEST_ID,
            signer: &SIGNER_PSEUDONYM,
            expected_head: EXPECTED_HEAD,
            entry: &entry(),
        })
        .unwrap()
}

fn pinned(name: &str) -> Vec<u8> {
    let prefix = format!("{name}=");
    let value = VECTOR
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("vector file has no {name} line"));
    assert!(value.len() % 2 == 0, "{name} is not whole bytes");
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("hex vector"))
        .collect()
}

#[test]
fn pinned_identity_log_request_decodes_verifies_and_opens() {
    let wire = pinned("request");
    let request = MutationRequest::decode(&wire, false).expect("pinned request decodes");
    assert_eq!(
        request.encode(),
        wire,
        "pinned request re-encodes byte-exact"
    );
    assert_eq!(request.request_id, REQUEST_ID);
    assert_eq!(request.envelope.header, header());
    request
        .envelope
        .verify_signature()
        .expect("pinned signature verifies");
    let mut asked = None;
    let opened = open_log(&request.envelope, |epoch| {
        asked = Some(epoch);
        (epoch == WRITE_EPOCH).then_some(WRITE_BMK)
    })
    .expect("pinned envelope opens");
    assert_eq!(asked, Some(WRITE_EPOCH));
    assert_eq!(opened, entry());
    // Ed25519 and the fixed nonce make sealing deterministic, so the seal
    // path must still produce the pinned bytes, not just accept them.
    let resealed = MutationRequest {
        request_id: REQUEST_ID,
        digest: append(),
        envelope: seal_log(header(), &entry(), &WRITE_BMK, &signer()).unwrap(),
    };
    assert_eq!(resealed.encode(), wire, "identity-log seal output moved");
}

#[test]
fn pinned_append_digest_is_unchanged() {
    let digest = pinned("append_digest");
    assert_eq!(
        append().as_slice(),
        digest.as_slice(),
        "identity-log Append digest moved"
    );
    let wire = pinned("request");
    let request = MutationRequest::decode(&wire, false).unwrap();
    assert_eq!(request.digest.as_slice(), digest.as_slice());
}
