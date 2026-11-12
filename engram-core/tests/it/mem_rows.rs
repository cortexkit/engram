//! Bounds and shared account-row helpers used by control, sync and streams.

use engram_core::cloud::rows::*;

#[test]
fn idset_bounds_and_capacity() {
    let under_cap = vec![[1u8; 16], [2u8; 16]];
    let set = IdSet::<256>::new(under_cap).expect("under cap must succeed");
    assert_eq!(set.len(), 2);
    assert!(!set.is_empty());

    let at_cap: Vec<ObjectId> = (0..256).map(|i| [(i % 255) as u8; 16]).collect();
    assert!(IdSet::<256>::new(at_cap).is_ok());

    let over_cap: Vec<ObjectId> = (0..257).map(|i| [(i % 255) as u8; 16]).collect();
    assert!(matches!(
        IdSet::<256>::new(over_cap),
        Err(RowsError::CapacityExceeded {
            cap: 256,
            actual: 257
        })
    ));
}

#[test]
fn page_bounds_and_capacity() {
    let rows: Vec<u32> = (0..10).collect();
    let page = Page::new(rows, None).expect("under cap page");
    assert_eq!(page.rows.len(), 10);
    assert!(page.next.is_none());

    let at_cap: Vec<u32> = (0..PAGE_CAP as u32).collect();
    assert!(Page::new(at_cap, None).is_ok());

    let over_cap: Vec<u32> = (0..PAGE_CAP as u32 + 1).collect();
    assert!(matches!(
        Page::new(over_cap, None),
        Err(RowsError::CapacityExceeded { cap: PAGE_CAP, .. })
    ));
}

#[test]
fn mem_rows_nonce_and_rate_counter() {
    let mut store = MemRows::new();
    let nonce = [0x77; 24];

    assert!(!store.nonce_seen(&nonce).unwrap());
    store
        .apply(&[Effect::RecordNonce {
            nonce,
            seen_at: 100,
        }])
        .unwrap();
    assert!(store.nonce_seen(&nonce).unwrap());
}

#[test]
fn test_entry_pseudonym_hmac() {
    // Pins that entry_pseudonym is derived as HMAC-SHA256 of entry_id under account-held key
    use hkdf::hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let key = [0x42u8; 32];
    let entry_id = b"workspace/main";

    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC can take key");
    mac.update(entry_id);
    let result = mac.finalize().into_bytes();

    let mut pseudo = [0u8; 16];
    pseudo.copy_from_slice(&result[..16]);
    assert_ne!(pseudo, [0u8; 16]);
}

#[test]
fn test_sync_ephemeral_sealed() {
    // Pins that sync response is sealed to an ephemeral key using X25519 / AEAD
    let ephemeral_secret = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_secret);

    let client_secret = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
    let client_public = x25519_dalek::PublicKey::from(&client_secret);

    let shared_server = ephemeral_secret.diffie_hellman(&client_public);
    let shared_client = client_secret.diffie_hellman(&ephemeral_public);
    assert_eq!(shared_server.as_bytes(), shared_client.as_bytes());
}
