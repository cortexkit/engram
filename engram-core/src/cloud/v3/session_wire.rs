//! Additional session operations. The operation tag is the route registration
//! key; fixed-width values use lowercase hex and u64 values use decimal strings.

use super::session::{Hex, Uploaded};
use crate::client_ops::PublishClaim;
use serde::{Deserialize, Serialize};

/// Canonical decimal strings preserve all u64 values through JavaScript.
pub mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(n: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&n.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let text = String::deserialize(d)?;
        let n: u64 = text.parse().map_err(serde::de::Error::custom)?;
        if n.to_string() != text {
            return Err(serde::de::Error::custom("noncanonical decimal"));
        }
        Ok(n)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub session_ref: Hex<16>,
    #[serde(with = "decimal")]
    pub term: u64,
    pub instance_id: Hex<16>,
    #[serde(flatten)]
    pub request: Request,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexKind {
    Leaf,
    Super,
}

/// Chunk numbers start at zero; retries keep the same ordered members and
/// receipts. Finalize checks the total count and digest over all ordered chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", deny_unknown_fields)]
pub enum Request {
    #[serde(rename = "v3.session_claim_batch")]
    ClaimBatch {
        client_key: Hex<16>,
        claims: Vec<PublishClaim>,
    },
    #[serde(rename = "v3.index_declare")]
    IndexDeclare {
        index: Uploaded,
        kind: IndexKind,
        count: u32,
        digest: Hex<16>,
    },
    #[serde(rename = "v3.index_chunk")]
    IndexChunk {
        index_id: Hex<16>,
        chunk: u32,
        members: Vec<Hex<16>>,
        receipts: Vec<Uploaded>,
    },
    #[serde(rename = "v3.index_finalize")]
    IndexFinalize { index_id: Hex<16> },
    #[serde(rename = "v3.cut.handoff")]
    Handoff {
        receiver: Hex<16>,
        cut_id: Hex<16>,
        #[serde(with = "decimal")]
        expected_seq: u64,
        #[serde(with = "decimal")]
        expected_bind_gen: u64,
    },
    #[serde(rename = "v3.cut.takeover")]
    Takeover {
        cut_id: Hex<16>,
        #[serde(with = "decimal")]
        expected_seq: u64,
        #[serde(with = "decimal")]
        expected_bind_gen: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Claimed {
        batch_id: Hex<16>,
        #[serde(with = "decimal")]
        expires_at: u64,
        receipts: Vec<Hex<16>>,
    },
    IndexDeclared,
    IndexChunkStored,
    IndexFinalized,
    HandedOff,
    TakenOver {
        #[serde(with = "decimal")]
        bind_gen: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_wire_round_trips() {
        let id = Hex([1; 16]);
        let upload = Uploaded {
            object_id: id,
            batch_id: id,
            receipt: id,
        };
        for request in [
            Request::ClaimBatch {
                client_key: id,
                claims: vec![],
            },
            Request::IndexDeclare {
                index: upload,
                kind: IndexKind::Leaf,
                count: 0,
                digest: id,
            },
            Request::IndexChunk {
                index_id: id,
                chunk: 0,
                members: vec![id],
                receipts: vec![],
            },
            Request::IndexFinalize { index_id: id },
            Request::Handoff {
                receiver: id,
                cut_id: id,
                expected_seq: 1,
                expected_bind_gen: 2,
            },
            Request::Takeover {
                cut_id: id,
                expected_seq: 1,
                expected_bind_gen: 2,
            },
        ] {
            let message = Envelope {
                session_ref: id,
                term: u64::MAX,
                instance_id: id,
                request,
            };
            let value = serde_json::to_value(&message).unwrap();
            assert_eq!(value["term"], u64::MAX.to_string());
            let mut bad = value.clone();
            bad["extra"] = true.into();
            assert!(serde_json::from_value::<Envelope>(bad).is_err());
            for bad_term in [serde_json::json!(1), serde_json::json!("01")] {
                let mut bad = value.clone();
                bad["term"] = bad_term;
                assert!(serde_json::from_value::<Envelope>(bad).is_err());
            }
            assert_eq!(serde_json::from_value::<Envelope>(value).unwrap(), message);
        }
        for reply in [
            Reply::Claimed {
                batch_id: id,
                expires_at: u64::MAX,
                receipts: vec![id],
            },
            Reply::IndexDeclared,
            Reply::IndexChunkStored,
            Reply::IndexFinalized,
            Reply::HandedOff,
            Reply::TakenOver { bind_gen: u64::MAX },
        ] {
            assert_eq!(
                serde_json::from_value::<Reply>(serde_json::to_value(&reply).unwrap()).unwrap(),
                reply
            );
        }
    }
}
