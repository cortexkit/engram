//! Shared JSON control plane for v3 publication. Pages use `publication::Page`
//! in an octet-stream body with `x-engram-operation: v3.commit_page` instead.
//! Unbounded counters are decimal strings so JavaScript cannot round them.

use super::session::Hex;
use crate::client_ops::{PublishClaim, PUBLICATION_OBJECT_CAP};
use serde::{Deserialize, Serialize};

pub const PAGE_OPERATION_HEADER: &str = "x-engram-operation";
pub const PAGE_OPERATION: &str = "v3.commit_page";

pub const MAX_SOURCES: usize = 32;
pub const MAX_ENTRIES: u64 = 4_096;
pub const MAX_CLOSURE: u64 = PUBLICATION_OBJECT_CAP as u64;
/// Optional plane-3 health member. Its absence describes the original limit.
pub const HEALTH_BACKUP_OBJECT_LIMIT: &str = "backup_object_limit";
pub const MAX_MEMBERSHIPS: u64 = 1 << 20;
/// Declaration framing: two u32 counts (8), entry descriptors (21 each), member ids
/// (16 each), and upload tuples (89 each). Every upload is a member of the
/// publication's closure (the set of every object the new generation
/// references), so uploads are bounded by `MAX_CLOSURE`.
pub const MAX_DECLARATION_BYTES: usize =
    8 + MAX_ENTRIES as usize * 21 + MAX_MEMBERSHIPS as usize * 16 + MAX_CLOSURE as usize * 89;
/// Round the full-page requirement up to a power of two to allow partially
/// filled pages while bounding staging-row overhead as well as stream memory.
pub const MAX_PAGES: u64 = MAX_DECLARATION_BYTES
    .div_ceil(super::publication::PAGE_MAX - super::publication::PAGE_HEADER)
    .next_power_of_two() as u64;

pub fn declaration_size_allowed(bytes: usize) -> bool {
    bytes <= MAX_DECLARATION_BYTES
}

pub mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(n: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&n.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let text = String::deserialize(d)?;
        parse(&text)
    }
    fn parse<E: serde::de::Error>(text: &str) -> Result<u64, E> {
        let n: u64 = text.parse().map_err(serde::de::Error::custom)?;
        if n.to_string() != text {
            return Err(serde::de::Error::custom("noncanonical decimal"));
        }
        Ok(n)
    }

    pub mod optional {
        use super::*;

        pub fn serialize<S: Serializer>(n: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
            match n {
                Some(n) => super::serialize(n, s),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
            Option::<String>::deserialize(d)?
                .as_deref()
                .map(parse)
                .transpose()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub device: Hex<16>,
    #[serde(with = "decimal")]
    pub rank: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Begin {
    pub pub_id: Hex<16>,
    pub device: Hex<16>,
    #[serde(with = "decimal")]
    pub rank: u64,
    pub manifest_id: Hex<16>,
    pub expected_manifest_id: Option<Hex<16>>,
    pub head_hash: Hex<32>,
    #[serde(with = "decimal")]
    pub entry_count: u64,
    #[serde(with = "decimal")]
    pub member_count: u64,
    #[serde(with = "decimal")]
    pub upload_count: u64,
    #[serde(with = "decimal")]
    pub page_count: u64,
    pub commitment: Hex<32>,
    /// Full logical manifest size, independent of stored or uploaded bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "decimal::optional"
    )]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum Request {
    #[serde(rename = "v3.reserve")]
    Reserve {
        pub_id: Hex<16>,
        #[serde(with = "decimal")]
        bytes: u64,
        #[serde(with = "decimal")]
        expires_at: u64,
        sources: Vec<Source>,
    },
    #[serde(rename = "v3.claim_batch")]
    ClaimBatch {
        pub_id: Hex<16>,
        #[serde(with = "decimal")]
        batch_seq: u64,
        claims: Vec<PublishClaim>,
    },
    #[serde(rename = "v3.commit_begin")]
    CommitBegin(Begin),
    #[serde(rename = "v3.commit")]
    Commit {
        pub_id: Hex<16>,
        device: Hex<16>,
        #[serde(with = "decimal")]
        rank: u64,
        manifest_id: Hex<16>,
        head_hash: Hex<32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub control_head: Hex<32>,
    pub request: Request,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum Reply {
    Reserved {
        pub_id: Hex<16>,
    },
    Claimed {
        batch_id: Hex<16>,
        #[serde(with = "decimal")]
        expires_at: u64,
        receipts: Vec<Hex<16>>,
    },
    Staged,
    HeadCasCommitted {
        manifest_id: Hex<16>,
        #[serde(with = "decimal")]
        rank: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored {
    pub stored: bool,
    pub receipt: Hex<16>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publish_json_roundtrips_exact_counters() {
        let envelope = Envelope {
            control_head: Hex([1; 32]),
            request: Request::Reserve {
                pub_id: Hex([2; 16]),
                bytes: u64::MAX,
                expires_at: 42,
                sources: vec![Source {
                    device: Hex([3; 16]),
                    rank: u64::MAX,
                }],
            },
        };
        let json = serde_json::to_string(&envelope).unwrap();
        assert!(json.contains("\"18446744073709551615\""));
        assert_eq!(serde_json::from_str::<Envelope>(&json).unwrap(), envelope);
        assert!(serde_json::from_str::<Envelope>(
            &json.replace("\"18446744073709551615\"", "18446744073709551615")
        )
        .is_err());
        let reply = Reply::Claimed {
            batch_id: Hex([4; 16]),
            expires_at: u64::MAX,
            receipts: vec![Hex([5; 16])],
        };
        assert_eq!(
            serde_json::from_slice::<Reply>(&serde_json::to_vec(&reply).unwrap()).unwrap(),
            reply
        );
    }
}

#[cfg(test)]
mod vectors {
    use super::*;
    #[test]
    fn every_publish_message_roundtrips() {
        let b = Begin {
            size_bytes: None,
            pub_id: Hex([1; 16]),
            device: Hex([2; 16]),
            rank: u64::MAX,
            manifest_id: Hex([3; 16]),
            expected_manifest_id: Some(Hex([4; 16])),
            head_hash: Hex([5; 32]),
            entry_count: MAX_ENTRIES,
            member_count: MAX_MEMBERSHIPS,
            upload_count: MAX_CLOSURE,
            page_count: MAX_PAGES,
            commitment: Hex([6; 32]),
        };
        for request in [
            Request::CommitBegin(b.clone()),
            Request::Commit {
                pub_id: b.pub_id,
                device: b.device,
                rank: b.rank,
                manifest_id: b.manifest_id,
                head_hash: b.head_hash,
            },
            Request::ClaimBatch {
                pub_id: b.pub_id,
                batch_seq: u64::MAX,
                claims: vec![PublishClaim {
                    object_id: [7; 16],
                    object_type: 1,
                    wire_len: 4096,
                    wire_b3: [8; 32],
                }],
            },
        ] {
            let envelope = Envelope {
                control_head: Hex([9; 32]),
                request,
            };
            assert_eq!(
                serde_json::from_slice::<Envelope>(&serde_json::to_vec(&envelope).unwrap())
                    .unwrap(),
                envelope
            );
        }
        for reply in [
            Reply::Reserved { pub_id: b.pub_id },
            Reply::Staged,
            Reply::HeadCasCommitted {
                manifest_id: b.manifest_id,
                rank: b.rank,
            },
        ] {
            assert_eq!(
                serde_json::from_slice::<Reply>(&serde_json::to_vec(&reply).unwrap()).unwrap(),
                reply
            );
        }
        let stored = Stored {
            stored: true,
            receipt: Hex([10; 16]),
        };
        assert_eq!(
            serde_json::from_slice::<Stored>(&serde_json::to_vec(&stored).unwrap()).unwrap(),
            stored
        );
        assert_eq!(MAX_CLOSURE, 131_072);
        assert_eq!(MAX_DECLARATION_BYTES, 28_528_648);
        // 28 full pages hold this declaration; the allowance rounds up to a power of two.
        assert_eq!(MAX_PAGES, 32);
        assert!(declaration_size_allowed(28_528_648));
        assert!(!declaration_size_allowed(28_528_649));
    }
}
