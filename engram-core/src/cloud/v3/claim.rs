//! Claim header and receipt inputs. All lengths/times are u64 LE; the verified
//! worker token's generation is u32 LE. Domains have no trailing NUL.

use super::{
    codec::{Invalid, Reader},
    Digest, Id,
};
use crate::{client_ops::PublishClaim, worker_token::WorkerTokenClaims};
use subtle::ConstantTimeEq;

pub use super::codec::Invalid as ClaimInvalid;
pub const CLAIM_HEADER: &str = "x-engram-claim-v3";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptContext {
    account: Id,
    account_generation: u32,
}

impl ReceiptContext {
    /// Call only with values the edge took from a verified worker token and
    /// carried in its internal header, never a request body or local state.
    pub fn from_verified_account(account: Id, account_generation: u32) -> Self {
        Self {
            account,
            account_generation,
        }
    }

    /// Call only after token signature/audience/expiry verification. Generation
    /// is not supplied by a request body or a daemon's local account state.
    pub fn from_verified_token(token: &WorkerTokenClaims) -> Result<Self, Invalid> {
        Ok(Self {
            account: crate::wire_hex::decode(&token.sub).ok_or(Invalid)?,
            account_generation: token.generation,
        })
    }
}

pub struct ReceiptKeys {
    pub claim: [u8; 32],
    pub upload: [u8; 32],
}

impl ReceiptKeys {
    pub fn derive(receipt_key: &[u8; 32]) -> Self {
        Self {
            claim: blake3::derive_key("engram/v3/claim-key", receipt_key),
            upload: blake3::derive_key("engram/v3/upload-key", receipt_key),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimHeader {
    pub batch_id: Id,
    pub object_type: u8,
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
    pub expires_at: u64,
    pub mac: Digest,
}

impl ClaimHeader {
    pub fn encode(&self) -> String {
        let mut b = Vec::with_capacity(81);
        b.extend_from_slice(&self.batch_id);
        b.push(self.object_type);
        b.extend_from_slice(&self.wire_len.to_le_bytes());
        b.extend_from_slice(&self.wire_b3);
        b.extend_from_slice(&self.expires_at.to_le_bytes());
        b.extend_from_slice(&self.mac);
        crate::jwt::b64url_encode(&b)
    }

    pub fn decode(s: &str) -> Result<Self, Invalid> {
        if s.len() != 108 {
            return Err(Invalid);
        }
        let b = crate::jwt::b64url_decode(s).ok_or(Invalid)?;
        let mut r = Reader(&b);
        let out = Self {
            batch_id: r.array()?,
            object_type: r.u8()?,
            wire_len: r.u64()?,
            wire_b3: r.array()?,
            expires_at: r.u64()?,
            mac: r.array()?,
        };
        r.done()?;
        if out.encode() != s {
            return Err(Invalid);
        }
        Ok(out)
    }

    pub fn claim(&self, object_id: Id) -> PublishClaim {
        PublishClaim {
            object_id,
            object_type: self.object_type,
            wire_len: self.wire_len,
            wire_b3: self.wire_b3,
        }
    }

    pub fn verify(&self, context: ReceiptContext, object_id: Id, claim_key: &[u8; 32]) -> bool {
        let want = mac(
            claim_key,
            &claim_mac_input(
                context,
                self.batch_id,
                &self.claim(object_id),
                self.expires_at,
            ),
        );
        bool::from(self.mac.ct_eq(&want))
    }
}

fn append_claim(b: &mut Vec<u8>, claim: &PublishClaim) {
    b.extend_from_slice(&claim.object_id);
    b.push(claim.object_type);
    b.extend_from_slice(&claim.wire_len.to_le_bytes());
    b.extend_from_slice(&claim.wire_b3);
}

pub fn claim_mac_input(
    context: ReceiptContext,
    batch_id: Id,
    claim: &PublishClaim,
    expires_at: u64,
) -> Vec<u8> {
    let mut b = b"engram/v3/claim".to_vec();
    b.extend_from_slice(&context.account);
    b.extend_from_slice(&context.account_generation.to_le_bytes());
    b.extend_from_slice(&batch_id);
    append_claim(&mut b, claim);
    b.extend_from_slice(&expires_at.to_le_bytes());
    b
}

pub fn upload_mac_input(account: Id, batch_id: Id, claim: &PublishClaim) -> Vec<u8> {
    let mut b = b"engram/v3/stored".to_vec();
    b.extend_from_slice(&account);
    b.extend_from_slice(&batch_id);
    append_claim(&mut b, claim);
    b
}

pub fn mac(key: &[u8; 32], input: &[u8]) -> Digest {
    blake3::keyed_hash(key, input).as_bytes()[..16]
        .try_into()
        .unwrap()
}

pub fn verify_upload(
    key: &[u8; 32],
    account: Id,
    batch_id: Id,
    claim: &PublishClaim,
    receipt: &Digest,
) -> bool {
    bool::from(receipt.ct_eq(&mac(key, &upload_mac_input(account, batch_id, claim))))
}

pub fn bind(account: Id, batch_id: Id) -> Digest {
    let mut b = b"engram/v3/bind".to_vec();
    b.extend_from_slice(&account);
    b.extend_from_slice(&batch_id);
    blake3::hash(&b).as_bytes()[..16].try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn claim_header_and_mac_input_vectors() {
        let token = WorkerTokenClaims {
            iss: String::new(),
            aud: String::new(),
            sub: "01010101010101010101010101010101".into(),
            device_pseudonym: [9; 16],
            generation: 0x04030201,
            iat_ms: 0,
            exp_ms: 0,
            jti: [0; 16],
        };
        let context = ReceiptContext::from_verified_token(&token).unwrap();
        let claim = PublishClaim {
            object_id: [3; 16],
            object_type: 7,
            wire_len: 0x0807060504030201,
            wire_b3: [4; 32],
        };
        let expected = [
            b"engram/v3/claim".as_slice(),
            &[1; 16],
            &[1, 2, 3, 4],
            &[2; 16],
            &[3; 16],
            &[7, 1, 2, 3, 4, 5, 6, 7, 8],
            &[4; 32],
            &[8, 7, 6, 5, 4, 3, 2, 1],
        ]
        .concat();
        assert_eq!(
            claim_mac_input(context, [2; 16], &claim, 0x0102030405060708),
            expected
        );
        let upload = [
            b"engram/v3/stored".as_slice(),
            &[1; 16],
            &[2; 16],
            &[3; 16],
            &[7, 1, 2, 3, 4, 5, 6, 7, 8],
            &[4; 32],
        ]
        .concat();
        assert_eq!(upload_mac_input([1; 16], [2; 16], &claim), upload);
        let header = ClaimHeader {
            batch_id: [2; 16],
            object_type: 7,
            wire_len: claim.wire_len,
            wire_b3: claim.wire_b3,
            expires_at: 0x0102030405060708,
            mac: [5; 16],
        };
        let vector = "AgICAgICAgICAgICAgICAgcBAgMEBQYHCAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQECAcGBQQDAgEFBQUFBQUFBQUFBQUFBQUF";
        assert_eq!(header.encode(), vector);
        assert_eq!(ClaimHeader::decode(vector).unwrap(), header);
        assert!(ClaimHeader::decode(&(vector.to_owned() + "=")).is_err());
        let keys = ReceiptKeys::derive(&[6; 32]);
        assert_eq!(
            keys.claim,
            blake3::derive_key("engram/v3/claim-key", &[6; 32])
        );
        assert_eq!(
            keys.upload,
            blake3::derive_key("engram/v3/upload-key", &[6; 32])
        );
        assert_eq!(
            mac(&[6; 32], &expected),
            blake3::keyed_hash(&[6; 32], &expected).as_bytes()[..16]
        );
        assert_ne!(keys.claim, keys.upload);
        let mut signed = header;
        signed.mac = mac(&keys.claim, &expected);
        assert!(signed.verify(context, [3; 16], &keys.claim));
        let mut newer = token;
        newer.generation += 1;
        assert!(!signed.verify(
            ReceiptContext::from_verified_token(&newer).unwrap(),
            [3; 16],
            &keys.claim
        ));
        let receipt = mac(&keys.upload, &upload);
        assert!(verify_upload(
            &keys.upload,
            [1; 16],
            [2; 16],
            &claim,
            &receipt
        ));
        assert!(!verify_upload(
            &keys.upload,
            [1; 16],
            [8; 16],
            &claim,
            &receipt
        ));
    }
}
