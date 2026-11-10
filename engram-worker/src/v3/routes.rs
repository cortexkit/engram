//! The closed inventory of v3 operations, including operations sharing a URL.
//!
//! Signed cut publish and read remain on `/a/:id/cut/:cutId`: its existing
//! first-write-wins manifest/abort receipts are account rows, not object rows,
//! so the cut contract does not need a second v3 session operation.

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
    Account,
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
    PinSet,
    PinRenew,
    PinRelease,
    Generations,
    DeviceLease,
    DeviceLeaseRenew,
    ContainerBind,
    ContainerRelease,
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
        | Route::PinSet
        | Route::PinRenew
        | Route::PinRelease
        | Route::Generations
        | Route::DeviceLease
        | Route::DeviceLeaseRenew
        | Route::ContainerBind
        | Route::ContainerRelease
        | Route::ContainerTake
        | Route::ContainerRead
        | Route::SessionClaimBatch
        | Route::SessionCas
        | Route::IndexDeclare
        | Route::IndexChunk
        | Route::IndexFinalize
        | Route::CutHandoff
        | Route::CutTakeover
        | Route::ReleaseEntryFloors => true,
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
        Self::PinSet,
        Self::PinRenew,
        Self::PinRelease,
        Self::Generations,
        Self::DeviceLease,
        Self::DeviceLeaseRenew,
        Self::ContainerBind,
        Self::ContainerRelease,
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
            Self::PinSet => ("restore", "pin_set"),
            Self::PinRenew => ("restore", "pin_renew"),
            Self::PinRelease => ("restore", "pin_release"),
            Self::Generations => ("generations", ""),
            Self::DeviceLease => ("session", "v3.device_lease"),
            Self::DeviceLeaseRenew => ("session", "v3.device_lease_renew"),
            Self::ContainerBind => ("session", "v3.container_bind"),
            Self::ContainerRelease => ("session", "v3.container_release"),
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
            Self::ReleaseEntryFloors | Self::RetentionPolicySet | Self::BackupWipe => {
                Credential::Account
            }
            Self::ObjectPut
            | Self::Reserve
            | Self::ClaimBatch
            | Self::CommitBegin
            | Self::CommitPage
            | Self::Commit
            | Self::JournalAppend
            | Self::PinSet
            | Self::PinRenew
            | Self::PinRelease
            | Self::Generations
            | Self::DeviceLease
            | Self::DeviceLeaseRenew
            | Self::ContainerBind
            | Self::ContainerRelease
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
            | Self::PinSet
            | Self::PinRenew
            | Self::PinRelease
            | Self::DeviceLease
            | Self::DeviceLeaseRenew
            | Self::ContainerBind
            | Self::ContainerRelease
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
            | Self::BackupWipe => engram_core::client_ops::MAX_SIGNED_OP_BYTES,
        }
    }
}

pub const OPERATION_HEADER: &str = "x-engram-operation";

/// Temporary selector for paths whose v2 and v3 request bodies are identical.
/// Remove this header when v2 is deleted; every request on those paths is then
/// v3, without a selector.
pub const PROTOCOL_HEADER: &str = "x-engram-protocol";

/// Mixed receipt families are ambiguous and must not reach either upload path.
pub fn object_put_route(
    has_v3_claim: bool,
    has_v2_claim: bool,
) -> Result<Option<Route>, &'static str> {
    match (has_v3_claim, has_v2_claim) {
        (true, true) => Err("invalid_request"),
        (true, false) => Ok(Some(Route::ObjectPut)),
        (false, _) => Ok(None),
    }
}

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
        Route::Commit | Route::SessionCas | Route::PinSet | Route::PinRenew => ReferenceKind::Event,
        Route::DeviceLease
        | Route::DeviceLeaseRenew
        | Route::ContainerBind
        | Route::ContainerRelease
        | Route::ContainerTake
        | Route::CutHandoff
        | Route::CutTakeover => ReferenceKind::BindingOnly,
        Route::Reserve
        | Route::ClaimBatch
        | Route::CommitBegin
        | Route::CommitPage
        | Route::JournalAppend
        | Route::PinRelease
        | Route::Generations
        | Route::ContainerRead
        | Route::SessionClaimBatch
        | Route::IndexDeclare
        | Route::IndexChunk
        | Route::IndexFinalize
        | Route::ReleaseEntryFloors
        | Route::RetentionPolicySet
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

/// Shared path aliases need an explicit selector until their v2 handlers are
/// removed. Operation codes starting with v3. already identify their protocol.
pub fn selected_route(
    method: &str,
    path: &str,
    operation: &str,
    protocol: Option<&str>,
) -> Option<Route> {
    let route = served_route(method, path, operation)?;
    let shared = matches!(
        route,
        Route::Generations | Route::PinSet | Route::PinRenew | Route::PinRelease
    ) || path.trim_matches('/').split('/').nth(2) == Some("session-index");
    if shared && protocol != Some("3") {
        None
    } else {
        Some(route)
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
