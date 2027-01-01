use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CutState {
    Pending,
    Published,
    Aborted,
    Failed,
}

/// Non-secret cut metadata: encoded stream ends and publication/move progress.
/// The `fenced` flag blocks local appends while those ends must stay fixed;
/// items use the shared canonical byte encoding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CutRow {
    pub cut_id: [u8; 16],
    pub items: Vec<u8>,
    pub digest: [u8; 32],
    pub author: [u8; 16],
    pub local: bool,
    pub state: CutState,
    pub publish_sent: bool,
    pub fenced: bool,
    pub abort_requested: bool,
    pub failure: Option<String>,
    pub handoff: BTreeMap<String, String>,
    pub takeover: BTreeMap<String, String>,
    /// Also set when ending an archive without handing off, so older programs
    /// recognize that the archive has been released.
    #[serde(default)]
    pub handoff_started: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archive_kept_copy: bool,
    /// Source sequence heads at the hub freeze, shared by a container's streams.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) hub_seq_heads: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) hub_floors: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) hub_stream_indexes: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CutOutcome {
    Row(CutRow),
    Refused {
        code: String,
        session_ref: Option<[u8; 16]>,
        stream: Option<String>,
        end: Option<u64>,
    },
}

impl CutOutcome {
    pub(super) fn refused(code: &str) -> Self {
        Self::Refused {
            code: code.into(),
            session_ref: None,
            stream: None,
            end: None,
        }
    }
}
