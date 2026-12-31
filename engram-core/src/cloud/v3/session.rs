//! Signed session/container JSON bodies. Fixed-width values and canonical
//! ancestry/fold bytes are lowercase hex, never JSON arrays or base64. The
//! enclosing signed request supplies the account and authenticated device.
//! JSON terms, sequences, bind generations and times are unsigned u64 decimal
//! integers; set versions are u32. Hex-encoded header/fold bytes keep their
//! existing canonical little-endian token encoding.

use crate::cloud::token::{AncestryHeader, FoldMarker};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hex<const N: usize>(#[serde(with = "crate::wire_hex")] pub [u8; N]);

macro_rules! binary_hex {
    ($module:ident, $ty:ty) => {
        mod $module {
            use super::*;
            pub fn serialize<S: serde::Serializer>(v: &$ty, s: S) -> Result<S::Ok, S::Error> {
                let b = v
                    .canonical_bytes()
                    .map_err(|e| serde::ser::Error::custom(format!("{e:?}")))?;
                s.serialize_str(&b.iter().map(|v| format!("{v:02x}")).collect::<String>())
            }
            pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<$ty, D::Error> {
                let s = String::deserialize(d)?;
                if s.len() % 2 != 0 || s.len() > 16 * 1024 {
                    return Err(serde::de::Error::custom("invalid hex length"));
                }
                let bytes = s
                    .as_bytes()
                    .chunks_exact(2)
                    .map(|p| {
                        let text = std::str::from_utf8(p).ok()?;
                        crate::wire_hex::decode::<1>(text).map(|b| b[0])
                    })
                    .collect::<Option<Vec<u8>>>()
                    .ok_or_else(|| serde::de::Error::custom("invalid lowercase hex"))?;
                <$ty>::decode(&bytes).map_err(|e| serde::de::Error::custom(format!("{e:?}")))
            }
        }
    };
}
binary_hex!(header_hex, AncestryHeader);
binary_hex!(fold_hex, FoldMarker);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Header(#[serde(with = "header_hex")] pub AncestryHeader);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fold(#[serde(with = "fold_hex")] pub FoldMarker);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub seq: u64,
    pub token_object_id: Option<Hex<16>>,
    pub token_digest: Option<Hex<32>>,
    pub header_hash: Option<Hex<32>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uploaded {
    pub object_id: Hex<16>,
    pub batch_id: Hex<16>,
    pub receipt: Hex<16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SetUpdate {
    Full(Vec<Hex<16>>),
    Delta {
        added: Vec<Hex<16>>,
        removed: Vec<Hex<16>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionRequest {
    SessionCas {
        session_ref: Hex<16>,
        term: u64,
        instance_id: Hex<16>,
        expected_seq: u64,
        seq: u64,
        token: Uploaded,
        header: Box<Header>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fold_marker: Option<Box<Fold>>,
        set: SetUpdate,
        receipts: Vec<Uploaded>,
        new_set_digest: Hex<16>,
        closure_digest: Hex<16>,
    },
    ContainerBind {
        session_ref: Hex<16>,
        term: u64,
        instance_id: Hex<16>,
        expected_head: Head,
        expected_bind_gen: u64,
    },
    ContainerRelease {
        session_ref: Hex<16>,
        term: u64,
        instance_id: Hex<16>,
        expected_seq: u64,
        expected_bind_gen: u64,
        /// The conversation moved to another computer. The account remembers it
        /// until somebody binds or takes the container again. Its last holder
        /// can also say so after the container was released, or after the
        /// lease it was bound under has ended.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        moved: bool,
    },
    /// Delete the container itself, not only this writer's hold on it. The
    /// sequence and bind generation of a container created again afterwards
    /// start over, so they can't tell it apart from the removed one. Its head's
    /// token id and header hash can: they are never used twice.
    ContainerRemove {
        session_ref: Hex<16>,
        term: u64,
        instance_id: Hex<16>,
        expected_head: Head,
        expected_bind_gen: u64,
    },
    ContainerReplace {
        session_ref: Hex<16>,
        term: u64,
        instance_id: Hex<16>,
        expected_head: Head,
        expected_bind_gen: u64,
        attempt_id: Hex<16>,
        /// Start again: drop the unfinished copy of this open attempt, whose
        /// head and generation are the expected ones, and keep the copy that
        /// is set aside.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_attempt: Option<Hex<16>>,
    },
    ContainerReplaced {
        session_ref: Hex<16>,
        term: u64,
        instance_id: Hex<16>,
        expected_head: Head,
        expected_bind_gen: u64,
        attempt_id: Hex<16>,
    },
    ContainerDiscard {
        session_ref: Hex<16>,
        term: u64,
        instance_id: Hex<16>,
        expected_head: Head,
        expected_bind_gen: u64,
        attempt_id: Hex<16>,
    },
    ContainerTake {
        session_ref: Hex<16>,
        term: u64,
        instance_id: Hex<16>,
        expected_seq: u64,
        expected_bind_gen: u64,
        /// A forced take still requires operator confirmation; the `force`
        /// field alone does not grant authority.
        force: bool,
    },
    ContainerRead {
        session_ref: Hex<16>,
        /// Ask for `Container::moved`. Not part of every reply, because older
        /// daemons refuse a reply with a member they don't know.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        with_moved: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    pub holder_device: Hex<16>,
    pub holder_term: u64,
    pub holder_instance_id: Hex<16>,
    pub holder_lease_expires_at: u64,
    pub holder_lease_unexpired: bool,
    pub released: bool,
    pub bind_gen: u64,
    pub head: Head,
    pub set_version: u32,
    pub set: Vec<Hex<16>>,
    pub closure_digest: Hex<16>,
    pub header_interval: Vec<Header>,
    pub cumulative_archive_index: Vec<Hex<16>>,
    pub last_cas_was_fold: bool,
    pub plane: u8,
    pub handoff_to: Option<Hex<16>>,
    pub cut_id: Option<Hex<16>>,
    pub parked: bool,
    pub forked: bool,
    /// Whether the holder gave the conversation to another computer. None
    /// unless the request asked for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionReply {
    SessionCasCommitted {
        head: Head,
        bind_gen: u64,
    },
    ContainerBound {
        head: Head,
        bind_gen: u64,
    },
    ContainerReleased {
        head: Head,
        bind_gen: u64,
    },
    /// The account has no such container, whether this request deleted it or
    /// an earlier one whose reply was lost.
    ContainerRemoved {},
    ContainerReplacing {
        head: Head,
        bind_gen: u64,
    },
    ContainerReplaced {},
    ContainerDiscarded {},
    ContainerTaken {
        head: Head,
        bind_gen: u64,
    },
    ContainerRead {
        now_do_ms: u64,
        container: Option<Container>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_container_request_reply_vectors() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("session_vectors.json")).unwrap();
        let requests = vectors["requests"].as_array().unwrap();
        assert_eq!(requests.len(), 9);
        for value in requests {
            let parsed: SessionRequest = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), *value);
            let mut bad = value.clone();
            bad["extra"] = true.into();
            assert!(serde_json::from_value::<SessionRequest>(bad).is_err());
        }
        let replies = vectors["replies"].as_array().unwrap();
        assert_eq!(replies.len(), 8);
        for value in replies {
            let parsed: SessionReply = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), *value);
        }
        let mut bad = replies[5].clone();
        for required in [
            "header_interval",
            "cumulative_archive_index",
            "last_cas_was_fold",
        ] {
            let saved = bad["container"]
                .as_object_mut()
                .unwrap()
                .remove(required)
                .unwrap();
            assert!(serde_json::from_value::<SessionReply>(bad.clone()).is_err());
            bad["container"][required] = saved;
        }
        let mut bad = requests[0].clone();
        bad["term"] = (-1).into();
        assert!(serde_json::from_value::<SessionRequest>(bad).is_err());
        let mut bad = requests[0].clone();
        bad["session_ref"] = serde_json::json!([1, 2]);
        assert!(serde_json::from_value::<SessionRequest>(bad).is_err());
    }
}
