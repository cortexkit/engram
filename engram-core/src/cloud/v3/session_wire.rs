//! Additional session operations. The operation tag is the route registration
//! key; fixed-width values use lowercase hex and u64 values use decimal strings.

use super::session::{Container, Hex, SessionRequest, Uploaded};
use crate::client_ops::PublishClaim;
use serde::{Deserialize, Serialize};

pub const MAX_NOTE_BYTES: usize = 4 * 1024;

/// Bytes the session plane stores with a head without interpreting them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadNote(Vec<u8>);

impl HeadNote {
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() <= MAX_NOTE_BYTES).then_some(Self(bytes))
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl Serialize for HeadNote {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(
            &self
                .0
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        )
    }
}

impl<'de> Deserialize<'de> for HeadNote {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() > 2 * MAX_NOTE_BYTES || text.len() % 2 != 0 {
            return Err(serde::de::Error::custom("invalid head note length"));
        }
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| crate::wire_hex::decode::<1>(std::str::from_utf8(pair).ok()?).map(|b| b[0]))
            .collect::<Option<Vec<_>>>()
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("invalid head note hex"))
    }
}

/// Opt-in extensions to the existing CAS and read request shapes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionNoteRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<HeadNote>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub with_note: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub with_replacement: bool,
    #[serde(flatten)]
    pub request: SessionRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerWithNote {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<HeadNote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_attempt: Option<Hex<16>>,
    #[serde(flatten)]
    pub container: Container,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionNoteReply {
    ContainerRead {
        now_do_ms: u64,
        container: Option<ContainerWithNote>,
    },
}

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
    fn note_extension_keeps_the_legacy_wire_shape_and_limits_opaque_bytes() {
        use serde_json::{json, Value};
        let vectors: Value = serde_json::from_str(include_str!("session_vectors.json")).unwrap();
        for value in vectors["requests"].as_array().unwrap() {
            let parsed: SessionNoteRequest = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), *value);
            let mut bad = value.clone();
            bad["typo"] = true.into();
            assert!(serde_json::from_value::<SessionNoteRequest>(bad).is_err());
        }
        let reply = vectors["replies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|reply| reply["ok"] == "container_read" && reply["container"].is_object())
            .unwrap();
        let extension: SessionNoteReply = serde_json::from_value(reply.clone()).unwrap();
        let old: super::super::session::SessionReply =
            serde_json::from_value(reply.clone()).unwrap();
        assert_eq!(
            serde_json::to_vec(&extension).unwrap(),
            serde_json::to_vec(&old).unwrap()
        );
        let mut reply = reply.clone();
        reply["container"]["note"] = json!("ff00");
        assert!(
            serde_json::from_value::<super::super::session::SessionReply>(reply.clone()).is_err()
        );
        assert_eq!(
            serde_json::to_value(
                serde_json::from_value::<SessionNoteReply>(reply.clone()).unwrap()
            )
            .unwrap(),
            reply
        );
        for input in [
            json!("00".repeat(MAX_NOTE_BYTES + 1)),
            json!("F0"),
            json!("a"),
            json!([0]),
        ] {
            assert!(serde_json::from_value::<HeadNote>(input).is_err());
        }
        assert_eq!(
            serde_json::from_value::<HeadNote>(json!("fe".repeat(MAX_NOTE_BYTES)))
                .unwrap()
                .into_bytes(),
            vec![254; MAX_NOTE_BYTES]
        );
    }

    #[test]
    fn replacement_read_opt_in_round_trips() {
        use serde_json::json;
        let session = "aa".repeat(16);
        let request = json!({"op":"container_read","session_ref":session,"with_replacement":true});
        let read: SessionNoteRequest = serde_json::from_value(request.clone()).unwrap();
        assert!(read.with_replacement);
        assert_eq!(serde_json::to_value(read).unwrap(), request);

        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("session_vectors.json")).unwrap();
        let mut reply = vectors["replies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|reply| reply["ok"] == "container_read" && reply["container"].is_object())
            .unwrap()
            .clone();
        reply["container"]["replacement_attempt"] = session.into();
        let typed: SessionNoteReply = serde_json::from_value(reply.clone()).unwrap();
        assert_eq!(serde_json::to_value(typed).unwrap(), reply);
    }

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
