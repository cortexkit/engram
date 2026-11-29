use ed25519_dalek::{Signer, SigningKey};
use engram_core::jwt::{b64url_decode, b64url_encode};

pub const ACCOUNT: [u8; 16] = [0x91; 16];
pub const LOCATOR: [u8; 32] = [0x92; 32];
pub const DEVICE_SEED: [u8; 32] = [0x93; 32];

pub fn body(marker: u8) -> Vec<u8> {
    let mut body = vec![marker; 96];
    body[..4].copy_from_slice(b"ENGW");
    body
}

pub fn token_identity(token: &str) -> ([u8; 16], [u8; 16]) {
    let data = b64url_decode(token.split('.').nth(1).unwrap()).unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&data).unwrap();
    let decode = |claim: &str| {
        let hex = payload[claim].as_str().unwrap();
        assert_eq!(hex.len(), 32);
        std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
    };
    (decode("sub"), decode("dev"))
}

// Build the reference signature independently of the production codec.
pub fn signature(token: &str, locator: &[u8; 32], body: &[u8], epoch: u64) -> String {
    let (account, _) = token_identity(token);
    let mut message = b"engram/wrapper-put/v1".to_vec();
    message.extend_from_slice(&account);
    message.extend_from_slice(locator);
    message.extend_from_slice(blake3::hash(body).as_bytes());
    message.extend_from_slice(&epoch.to_be_bytes());
    b64url_encode(
        &SigningKey::from_bytes(&DEVICE_SEED)
            .sign(&message)
            .to_bytes(),
    )
}
