//! Journal requests use the session endpoint, separate from publication.
//! The older container request and reply types continue to deny unknown fields.

use super::{
    session::{Head, Hex, Uploaded},
    Id,
};
use crate::client_ops::PublishClaim;
use serde::{Deserialize, Deserializer, Serialize};

fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

fn present_nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    nullable(d).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalObject {
    pub object_id: Hex<16>,
    pub wire_len: u64,
    pub wire_b3: Hex<32>,
    pub key_epoch: u32,
    pub encoding: u8,
}

impl JournalObject {
    pub fn binding(&self) -> PublishClaim {
        PublishClaim {
            object_id: self.object_id.0,
            object_type: crate::envelope::ObjectType::Slab as u8,
            wire_len: self.wire_len,
            wire_b3: self.wire_b3.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendEntry {
    pub session_ref: Hex<16>,
    #[serde(deserialize_with = "nullable")]
    pub copy_id: Option<Hex<16>>,
    pub bind_gen: u64,
    pub head: Head,
    #[serde(deserialize_with = "nullable")]
    pub previous: Option<Hex<16>>,
    pub base_last_seq: u64,
    pub last_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_read: Option<Hex<16>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", deny_unknown_fields)]
pub enum JournalRequest {
    #[serde(rename = "v3.journal_claim")]
    Claim {
        term: u64,
        instance_id: Hex<16>,
        control_head: Hex<32>,
        account_generation: u32,
        client_key: Hex<16>,
        claim: PublishClaim,
    },
    #[serde(rename = "v3.tail_append")]
    Append {
        term: u64,
        instance_id: Hex<16>,
        control_head: Hex<32>,
        account_generation: u32,
        object: JournalObject,
        receipt: Uploaded,
        entries: Vec<AppendEntry>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case", deny_unknown_fields)]
pub enum JournalReply {
    TailAppended { accepted: Vec<Hex<16>> },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailOptions {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub with_tail: bool,
    /// Omitted and explicit null differ: only null says the writer saw an empty tail.
    #[serde(
        default,
        deserialize_with = "present_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub tail: Option<Option<Hex<16>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_read: Option<Hex<16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_given_up: Option<Hex<16>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailView {
    #[serde(deserialize_with = "nullable")]
    pub copy_id: Option<Hex<16>>,
    #[serde(deserialize_with = "nullable")]
    pub object: Option<JournalObject>,
    pub last_seq: u64,
}

impl TailView {
    pub fn object_id(&self) -> Option<Id> {
        self.object.map(|o| o.object_id.0)
    }
}

/// A separate opt-in carrier so clients that ask for tails can keep using the
/// strict, unchanged reply types for all other requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithTail<T> {
    #[serde(flatten)]
    pub reply: T,
    #[serde(deserialize_with = "nullable")]
    pub tail: Option<TailView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadContainerWithTail {
    #[serde(flatten)]
    pub container: WithTail<super::session_wire::ContainerWithNote>,
    /// The set-aside copy's tail object, only for naming it in a discard of both copies.
    #[serde(
        default,
        deserialize_with = "present_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub set_aside_tail: Option<Option<Hex<16>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadWithTail {
    ContainerRead {
        now_do_ms: u64,
        container: Option<ReadContainerWithTail>,
    },
}
