//! The signing format for a device's recovery wrapper PUT.

pub const EPOCH_HEADER: &str = "x-engram-wrapper-epoch";
pub const SIGNATURE_HEADER: &str = "x-engram-wrapper-signature";

const DOMAIN: &[u8; 21] = b"engram/wrapper-put/v1";
pub const MESSAGE_LEN: usize = DOMAIN.len() + 16 + 32 + 32 + 8;

/// `account_id` is the Worker token's decoded subject; `body_hash` is BLAKE3
/// over the complete ENGW frame, not just its encrypted payload.
pub fn signing_message(
    account_id: &[u8; 16],
    locator: &[u8; 32],
    body_hash: &[u8; 32],
    epoch: u64,
) -> [u8; MESSAGE_LEN] {
    let mut message = [0; MESSAGE_LEN];
    let (domain, tail) = message.split_at_mut(DOMAIN.len());
    let (account, tail) = tail.split_at_mut(16);
    let (path, tail) = tail.split_at_mut(32);
    let (digest, key_epoch) = tail.split_at_mut(32);
    domain.copy_from_slice(DOMAIN);
    account.copy_from_slice(account_id);
    path.copy_from_slice(locator);
    digest.copy_from_slice(body_hash);
    key_epoch.copy_from_slice(&epoch.to_be_bytes());
    message
}
