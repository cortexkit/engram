//! The closed inventory of v3 operations, including operations sharing a URL.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceKind {
    Event,
    Handover,
    BindingOnly,
    None,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Credential {
    Device,
    /// A device-signed lifecycle record: the signature is the authority, so
    /// the account JWT and the signing device's own worker token are both
    /// admitted (the account object checks the token's device is the signer).
    SignedRecord,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    ObjectPut,
    Reserve,
    ClaimBatch,
    CommitBegin,
    CommitPage,
    Commit,
    JournalAppend,
    JournalClaim,
    TailAppend,
    PinSet,
    PinRenew,
    PinRelease,
    Generations,
    DeviceLease,
    DeviceLeaseRenew,
    DeviceLeaseRelease,
    ContainerBind,
    ContainerRelease,
    ContainerRemove,
    ContainerReplace,
    ContainerReplaced,
    ContainerDiscard,
    ContainerTake,
    ContainerRead,
    SessionClaimBatch,
    SessionCas,
    IndexDeclare,
    IndexChunk,
    IndexFinalize,
    CutHandoff,
    CutTakeover,
    ReleaseEntryFloors,
    RetentionPolicySet,
    DeleteGenerations,
    BackupWipe,
}

/// BackupWipe is the escape hatch for old accounts; every reference-bearing
/// v3 route must wait until the old backup inventory has been erased.
pub(crate) const fn readiness_refusal(route: Route, ready: bool) -> Option<&'static str> {
    let gated = match route {
        Route::BackupWipe | Route::RetentionPolicySet => false,
        Route::ObjectPut
        | Route::Reserve
        | Route::ClaimBatch
        | Route::CommitBegin
        | Route::CommitPage
        | Route::Commit
        | Route::JournalAppend
        | Route::JournalClaim
        | Route::TailAppend
        | Route::PinSet
        | Route::PinRenew
        | Route::PinRelease
        | Route::Generations
        | Route::DeviceLease
        | Route::DeviceLeaseRenew
        | Route::DeviceLeaseRelease
        | Route::ContainerBind
        | Route::ContainerRelease
        | Route::ContainerRemove
        | Route::ContainerReplace
        | Route::ContainerReplaced
        | Route::ContainerDiscard
        | Route::ContainerTake
        | Route::ContainerRead
        | Route::SessionClaimBatch
        | Route::SessionCas
        | Route::IndexDeclare
        | Route::IndexChunk
        | Route::IndexFinalize
        | Route::CutHandoff
        | Route::CutTakeover
        | Route::ReleaseEntryFloors
        | Route::DeleteGenerations => true,
    };
    if gated && !ready {
        Some("backup_wipe_required")
    } else {
        None
    }
}

#[cfg(test)]
#[test]
fn g1a_readiness_guard_covers_reference_bearing_routes() {
    for route in Route::ALL {
        assert_eq!(readiness_refusal(*route, true), None);
        assert_eq!(
            readiness_refusal(*route, false),
            if matches!(route, Route::BackupWipe | Route::RetentionPolicySet) {
                None
            } else {
                Some("backup_wipe_required")
            }
        );
    }
}

impl Route {
    pub const ALL: &'static [Self] = &[
        Self::ObjectPut,
        Self::Reserve,
        Self::ClaimBatch,
        Self::CommitBegin,
        Self::CommitPage,
        Self::Commit,
        Self::JournalAppend,
        Self::JournalClaim,
        Self::TailAppend,
        Self::PinSet,
        Self::PinRenew,
        Self::PinRelease,
        Self::Generations,
        Self::DeviceLease,
        Self::DeviceLeaseRenew,
        Self::DeviceLeaseRelease,
        Self::ContainerBind,
        Self::ContainerRelease,
        Self::ContainerRemove,
        Self::ContainerReplace,
        Self::ContainerReplaced,
        Self::ContainerDiscard,
        Self::ContainerTake,
        Self::ContainerRead,
        Self::SessionClaimBatch,
        Self::SessionCas,
        Self::IndexDeclare,
        Self::IndexChunk,
        Self::IndexFinalize,
        Self::CutHandoff,
        Self::CutTakeover,
        Self::ReleaseEntryFloors,
        Self::RetentionPolicySet,
        Self::DeleteGenerations,
        Self::BackupWipe,
    ];

    /// Endpoint and operation are one registration key. The v3 publish and
    /// session bodies use distinct codes so v2 requests cannot become v3 mutations.
    pub const fn key(self) -> (&'static str, &'static str) {
        match self {
            Self::ObjectPut => ("o", ""),
            Self::Reserve => ("publish", "v3.reserve"),
            Self::ClaimBatch => ("publish", "v3.claim_batch"),
            Self::CommitBegin => ("publish", "v3.commit_begin"),
            Self::CommitPage => ("publish", "v3.commit_page"),
            Self::Commit => ("publish", "v3.commit"),
            Self::JournalAppend => ("publish", "v3.journal_append"),
            Self::JournalClaim => ("session", "v3.journal_claim"),
            Self::TailAppend => ("session", "v3.tail_append"),
            Self::PinSet => ("restore", "pin_set"),
            Self::PinRenew => ("restore", "pin_renew"),
            Self::PinRelease => ("restore", "pin_release"),
            Self::Generations => ("generations", ""),
            Self::DeviceLease => ("session", "v3.device_lease"),
            Self::DeviceLeaseRenew => ("session", "v3.device_lease_renew"),
            Self::DeviceLeaseRelease => ("session", "v3.device_lease_release"),
            Self::ContainerBind => ("session", "v3.container_bind"),
            Self::ContainerRelease => ("session", "v3.container_release"),
            Self::ContainerRemove => ("session", "v3.container_remove"),
            Self::ContainerReplace => ("session", "v3.container_replace"),
            Self::ContainerReplaced => ("session", "v3.container_replaced"),
            Self::ContainerDiscard => ("session", "v3.container_discard"),
            Self::ContainerTake => ("session", "v3.container_take"),
            Self::ContainerRead => ("session", "v3.container_read"),
            Self::SessionClaimBatch => ("session", "v3.session_claim_batch"),
            Self::SessionCas => ("session", "v3.session_cas"),
            Self::IndexDeclare => ("session", "v3.index_declare"),
            Self::IndexChunk => ("session", "v3.index_chunk"),
            Self::IndexFinalize => ("session", "v3.index_finalize"),
            Self::CutHandoff => ("session", "v3.cut.handoff"),
            Self::CutTakeover => ("session", "v3.cut.takeover"),
            Self::ReleaseEntryFloors => ("lifecycle", "release_entry_floors"),
            Self::RetentionPolicySet => ("lifecycle", "retention_policy_set"),
            Self::DeleteGenerations => ("lifecycle", "delete_generations"),
            Self::BackupWipe => ("lifecycle", "backup_wipe"),
        }
    }

    pub fn from_key(endpoint: &str, operation: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|route| route.key() == (endpoint, operation))
    }

    pub const fn method(self) -> &'static str {
        match self {
            Self::ObjectPut => "PUT",
            Self::Generations => "GET",
            _ => "POST",
        }
    }

    pub const fn credential(self) -> Credential {
        match self {
            Self::ReleaseEntryFloors
            | Self::RetentionPolicySet
            | Self::DeleteGenerations
            | Self::BackupWipe => Credential::SignedRecord,
            Self::ObjectPut
            | Self::Reserve
            | Self::ClaimBatch
            | Self::CommitBegin
            | Self::CommitPage
            | Self::Commit
            | Self::JournalAppend
            | Self::JournalClaim
            | Self::TailAppend
            | Self::PinSet
            | Self::PinRenew
            | Self::PinRelease
            | Self::Generations
            | Self::DeviceLease
            | Self::DeviceLeaseRenew
            | Self::DeviceLeaseRelease
            | Self::ContainerBind
            | Self::ContainerRelease
            | Self::ContainerRemove
            | Self::ContainerReplace
            | Self::ContainerReplaced
            | Self::ContainerDiscard
            | Self::ContainerTake
            | Self::ContainerRead
            | Self::SessionClaimBatch
            | Self::SessionCas
            | Self::IndexDeclare
            | Self::IndexChunk
            | Self::IndexFinalize
            | Self::CutHandoff
            | Self::CutTakeover => Credential::Device,
        }
    }

    pub const fn body_limit(self) -> u64 {
        match self {
            Self::Generations => 0,
            Self::ObjectPut
            | Self::Reserve
            | Self::ClaimBatch
            | Self::CommitBegin
            | Self::CommitPage
            | Self::Commit
            | Self::JournalAppend
            | Self::JournalClaim
            | Self::TailAppend
            | Self::PinSet
            | Self::PinRenew
            | Self::PinRelease
            | Self::DeviceLease
            | Self::DeviceLeaseRenew
            | Self::DeviceLeaseRelease
            | Self::ContainerBind
            | Self::ContainerRelease
            | Self::ContainerRemove
            | Self::ContainerReplace
            | Self::ContainerReplaced
            | Self::ContainerDiscard
            | Self::ContainerTake
            | Self::ContainerRead
            | Self::SessionClaimBatch
            | Self::SessionCas
            | Self::IndexDeclare
            | Self::IndexChunk
            | Self::IndexFinalize
            | Self::CutHandoff
            | Self::CutTakeover
            | Self::ReleaseEntryFloors
            | Self::RetentionPolicySet
            | Self::DeleteGenerations
            | Self::BackupWipe => engram_core::client_ops::MAX_SIGNED_OP_BYTES,
        }
    }
}

pub const OPERATION_HEADER: &str = "x-engram-operation";

/// Only commit pages use a binary carrier. Reject ambiguous carriers before
/// reading a body, rather than guessing which decoder should consume it.
pub fn header_route(
    endpoint: &str,
    operation: Option<&str>,
    content_type: Option<&str>,
) -> Result<Option<Route>, &'static str> {
    let binary = content_type.is_some_and(|value| {
        value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/octet-stream")
    });
    match operation {
        Some(operation) if endpoint == "publish" && operation == "v3.commit_page" && binary => {
            Ok(Some(Route::CommitPage))
        }
        Some(_) => Err("invalid_request"),
        None => Ok(None),
    }
}

/// Index staging does not make members live: only a session token CAS
/// (`SessionCas`, the compare-and-swap that moves a container to a new set)
/// that attaches the index does. Claims protect pending uploads, but do not
/// create reader references.
pub const fn reference_kind(route: Route) -> ReferenceKind {
    match route {
        // The upload binds a receipt to fresh bytes; only commit or CAS can
        // name those bytes in a live reference.
        Route::ObjectPut => ReferenceKind::BindingOnly,
        Route::Commit | Route::SessionCas | Route::TailAppend | Route::PinSet | Route::PinRenew => ReferenceKind::Event,
        Route::DeviceLease
        | Route::DeviceLeaseRenew
        | Route::DeviceLeaseRelease
        | Route::ContainerBind
        | Route::ContainerRelease
        | Route::ContainerReplace
        | Route::ContainerTake
        | Route::CutHandoff
        | Route::CutTakeover => ReferenceKind::BindingOnly,
        Route::Reserve
        | Route::ClaimBatch
        | Route::CommitBegin
        | Route::CommitPage
        | Route::JournalAppend
        | Route::JournalClaim
        | Route::PinRelease
        | Route::Generations
        // Removal only drops references; the objects stay until a sweep.
        | Route::ContainerRemove
        | Route::ContainerReplaced
        | Route::ContainerDiscard
        | Route::ContainerRead
        | Route::SessionClaimBatch
        | Route::IndexDeclare
        | Route::IndexChunk
        | Route::IndexFinalize
        | Route::ReleaseEntryFloors
        | Route::RetentionPolicySet
        | Route::DeleteGenerations
        | Route::BackupWipe => ReferenceKind::None,
    }
}

/// Resolve public paths, including the retained index URL aliases. Lifecycle
/// callers supply the kind decoded from the signed record, not an unsigned act.
pub fn served_route(method: &str, path: &str, operation: &str) -> Option<Route> {
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    match parts.as_slice() {
        ["o", object] if method == "PUT" && canonical_id(object) => Some(Route::ObjectPut),
        ["a", _, endpoint] => Route::from_key(endpoint, operation)
            .filter(|route| *route != Route::ObjectPut && route.method() == method),
        ["a", _, "session-index", session, index, op]
            if method == "POST" && canonical_id(session) && canonical_id(index) =>
        {
            match *op {
                "declare" => Some(Route::IndexDeclare),
                "chunk" => Some(Route::IndexChunk),
                "finalize" => Some(Route::IndexFinalize),
                _ => None,
            }
        }
        _ => None,
    }
}

fn canonical_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum AlarmTask {
    PublishExpiry,
    ResolveAbandoned,
    Retention,
    PinSweep,
    GenerationRemoval,
    Sweep,
    IndexExpiry,
    BackupWipe,
    Purge,
}

impl AlarmTask {
    pub const ALL: &'static [Self] = &[
        Self::PublishExpiry,
        Self::ResolveAbandoned,
        Self::Retention,
        Self::PinSweep,
        Self::GenerationRemoval,
        Self::Sweep,
        Self::IndexExpiry,
        Self::BackupWipe,
        Self::Purge,
    ];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum SweepPhase {
    Mark,
    Scan,
    Delete,
    Verify,
}

impl SweepPhase {
    pub const ALL: &'static [Self] = &[Self::Mark, Self::Scan, Self::Delete, Self::Verify];
}
