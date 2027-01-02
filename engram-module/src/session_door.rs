//! A participant stream is a module's opaque bytes within a session container,
//! formed by concatenating its admitted records. The daemon-attested caller
//! module ID names it (`reserved:<module_id>`) and scopes ordinary stream
//! operations. Agents and Projects can also discard another module's waiting import.

#[derive(Clone)]
pub(crate) struct Binding {
    pub epoch: u32,
    pub principal: Option<subc_protocol::Principal>,
    pub scoped: bool,
}
use crate::{session, EngramState};
use engram_store::{DoorAppend, LeaseState, SessionRecordAppend};
use serde_json::{json, Value};
use subc_protocol::Principal;

pub(crate) mod cut_owner;
mod fragments;
#[cfg(test)]
pub(crate) use fragments::fragment_tests as fragment_fixture;
pub(crate) mod metrics;
pub(crate) mod place;
pub(crate) mod transfer_start;

pub const SERVICE_ID: &str = "session-door";
// Hex doubles opaque bytes in JSON. Leave room for fields and routing metadata
// within the daemon's 4 MiB frame in either direction, for every stream label.
const MAX_CALL_BYTES: usize = 1_048_576;
// ESR1 framing adds magic, label length, offset and payload length to the label
// and bytes. The writer's MAX_RECORD_BYTES independently bounds stored records.
const STORED_RECORD_OVERHEAD_BYTES: usize = 17;
// Serialize the verifier's short lease-row updates with the independent
// timer's re-acquire, so a newer fencing term is never overwritten.
pub(crate) static VERIFY_LEASE_LANE: std::sync::Mutex<()> = std::sync::Mutex::new(());
const METHODS: &[&str] = &[
    "session.admit",
    "session.read",
    "session.cover",
    "session.offsets",
    "session.digest",
    "session.checkpoint",
    "session.trim",
    STATUS,
    DISCARD,
    CUT_SEAL,
    CUT_ABORT,
    CUT_HANDOFF,
    CUT_TAKEOVER,
    CUT_ACCEPT,
    CUT_DISCARD_WAITING,
    CUT_STATUS,
    CUT_READ,
    RELEASE,
    ARCHIVE_PROTECTION,
];

pub fn methods() -> impl Iterator<Item = &'static str> {
    METHODS
        .iter()
        .copied()
        .chain(fragments::METHODS.iter().copied())
        .chain(transfer_start::RELEASE_ENABLED.then_some(TRANSFER_START))
}
type Result<T> = std::result::Result<T, Value>;

/// What a participant should do after a classified door refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalNext {
    /// The condition can clear without the caller changing the request; send
    /// it again later. The meaning says what clears it.
    Retry,
    /// Stop this request or writer as the meaning directs; do not retry it
    /// unchanged while the condition holds.
    Stop,
    /// Retention is unavailable here (switched off on this cloud, or this
    /// computer has no cloud backup); treat the call as a no-op and keep
    /// writing the stream.
    NoOp,
}

/// One refusal code a door method can return.
#[derive(Debug)]
// `meaning` and `next` are documentation whose completeness the tests check;
// they are not sent with refusals.
#[allow(dead_code)]
pub struct RetentionRefusal {
    pub code: &'static str,
    pub methods: &'static [&'static str],
    pub meaning: &'static str,
    pub next: RefusalNext,
}

const CHECKPOINT: &str = "session.checkpoint";
const TRIM: &str = "session.trim";
const DISCARD: &str = "session.discard";
const RELEASE: &str = "cut.release";
const DIGEST: &str = "session.digest";
const ADMIT: &str = "session.admit";
const COVER: &str = "session.cover";
const READ: &str = "session.read";
const OFFSETS: &str = "session.offsets";
const STATUS: &str = "session.status";
pub(crate) const OFFSETS_WATCH: &str = "session.offsets_watch";
const TRANSFER_START: &str = "session.transfer_start";
const STREAM_METHODS: &[&str] = &[
    ADMIT,
    COVER,
    READ,
    OFFSETS,
    OFFSETS_WATCH,
    STATUS,
    TRANSFER_START,
];

#[cfg(test)]
mod refusal_tables;

/// The closed refusal contract for stream admission, coverage and reads.
/// Keep this separate from retention: a pending handoff stops a writer, while
/// a trim request may wait for the handoff to be abandoned. Errors from underlying
/// store or cloud calls not listed here surface only as `unavailable`.
pub const STREAM_REFUSALS: &[RetentionRefusal] = &[
    RetentionRefusal {
        code: "invalid_request",
        methods: STREAM_METHODS,
        meaning: "A parameter is missing, malformed or out of range; fix `detail.field` before resending.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "caller_forbidden",
        methods: STREAM_METHODS,
        meaning: "The caller needs a current, unscoped route binding with a daemon-attested module principal.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "stream_label_too_long",
        methods: STREAM_METHODS,
        meaning: "The caller's module ID makes a stream label longer than 64 bytes; use a shorter module ID.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "unavailable",
        methods: STREAM_METHODS,
        meaning: "Storage, cloud access, authentication or complete range verification failed; retry after service or verified data is available.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "record_too_large",
        methods: &[ADMIT, READ],
        meaning: "The payload or read limit exceeds `detail.cap`; send a smaller admission or page.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "response_too_large",
        methods: STREAM_METHODS,
        meaning: "The serialized reply exceeds `detail.cap`; the operation may have completed. Check offsets or state before a narrower request or repairing the oversized error source.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "transfer_start_refused",
        methods: &[TRANSFER_START],
        meaning: "This start was not accepted; carry on without relying on it. An earlier hint or frozen range is unchanged; use a fresh cut ID for a fresh choice.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "offset_mismatch",
        methods: &[ADMIT],
        meaning: "The admission does not start at the current durable end; resend from `detail.expectedOffset`.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "lease_acquiring",
        methods: &[ADMIT, COVER],
        meaning: "A valid lease grant is not yet available, or takeover verification is pending. For admission, an expired or missing persisted deadline or a clock step can also invalidate the grant; retry to start recovery.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "lease_unavailable",
        methods: &[ADMIT, COVER, READ],
        meaning: "Cloud work needs enrollment, a cloud target or a successful cloud exchange; retry once those are available (reads do not acquire a lease).",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "lease_held_elsewhere",
        methods: &[ADMIT],
        meaning: "Another device holds an unexpired lease; stop this writer and use the holder or arrange a handoff.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "lease_not_writable",
        methods: &[ADMIT],
        meaning: "The local lease is in a non-writable terminal or handoff state, or the session's signed cloud history failed its check (`detail.state: \"Parked\"`); stop this writer and recover on the rightful holder.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "container_handed_off",
        methods: &[ADMIT, OFFSETS_WATCH],
        meaning: "This device handed off the container, or it has no history of the session and another computer has it (see `session.status`); stop this writer and continue on the computer that has the session.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_pending_handoff",
        methods: &[ADMIT],
        meaning: "A source cut awaiting handoff or a verified receiver cut awaiting acceptance fences admission; stop this writer. A source can clear the fence with `cut.abort` before handoff starts; on the receiver it clears on `cut.accept` or `cut.abort`.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "offset_out_of_range",
        methods: &[READ],
        meaning: "The read starts past the stream or cut end; resend at or below `detail.streamEnd`.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "below_floor",
        methods: &[READ],
        meaning: "The read starts below the committed trim floor; stop a cut-bound import because the requested bytes are no longer available through the door. For an unbound read, restart at `detail.floor` using its authenticated midstate.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_not_published",
        methods: &[READ],
        meaning: "This computer has no record of the cut yet, or the source is still preparing it. Retry within the caller's own limit; the door cannot tell an unknown cut from one that has not arrived.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "cut_import_pending",
        methods: &[READ],
        meaning: "The receiver has not imported this stream yet, including after a retryable failure such as `receiver_disk_full`.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "cut_takeover_closed",
        methods: &[READ],
        meaning: "The cut is closed on this computer: the takeover failed for good, or the cut was aborted or released; do not retry this cut.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_range_not_local",
        methods: &[READ],
        meaning: "The frozen history is missing from this computer's WAL and eligible cloud history; use the receiver once it has imported the cut.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_history_untrusted",
        methods: &[READ],
        meaning: "The signed cloud history that holds part of the frozen range failed its check; do not retry the read.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_digest_mismatch",
        methods: &[READ],
        meaning: "A source record does not match the verified index for the frozen range; do not retry the read.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_item_missing",
        methods: &[READ],
        meaning: "The verified manifest has no item for this session and caller's stream; use a cut that includes it.",
        next: RefusalNext::Stop,
    },
];

/// The closed refusal contract for checkpoint, trim, discard and digest.
/// Store refusals outside this list are reported as `unavailable`.
pub const RETENTION_REFUSALS: &[RetentionRefusal] = &[
    RetentionRefusal {
        code: "invalid_request",
        methods: &[CHECKPOINT, TRIM, DISCARD, DIGEST],
        meaning: "A parameter is missing, malformed or out of range; `detail.field` names it.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "caller_forbidden",
        methods: &[CHECKPOINT, TRIM, DISCARD, DIGEST],
        meaning: "The caller is not a daemon-attested module on an unscoped door binding.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "stream_label_too_long",
        methods: &[CHECKPOINT, TRIM, DISCARD, DIGEST],
        meaning: "The caller's module ID makes a stream label longer than 64 bytes.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "unavailable",
        methods: &[CHECKPOINT, TRIM, DISCARD, DIGEST],
        meaning: "Local storage failed; discard also uses this code if enrollment is unreadable or the stream end has no indexed SHA-256 state. For checkpoint and trim, enrollment is unreadable or the cloud is unreachable \
                  and no local confirmed commit proves cloud-backed retention is enabled.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "cloud_backup_off",
        methods: &[CHECKPOINT, TRIM],
        meaning: "This computer has no cloud backup (unenrolled or purged), or it is not continuing this chat's backup. Nothing is trimmed; keep writing with `session.admit` and skip retention until `session.offsets` reports `cloudBackup: true`.",
        next: RefusalNext::NoOp,
    },
    RetentionRefusal {
        code: "offset_out_of_range",
        methods: &[DIGEST],
        meaning: "The requested end exceeds the durable end; `detail.streamEnd` names it.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "below_floor",
        methods: &[DIGEST],
        meaning: "The requested end precedes the committed trim floor; `detail.floor` names it.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "digest_unindexed",
        methods: &[DIGEST],
        meaning: "No running-hash index row ends at the requested end, or its hash chain is unknown; verification is impossible.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "plane_version_unsupported",
        methods: &[CHECKPOINT, TRIM],
        meaning: "The session data-format capability is below 3, which enables \
                  retention; the operator has not switched it on.",
        next: RefusalNext::NoOp,
    },
    RetentionRefusal {
        code: "checkpoint_invalid_offsets",
        methods: &[CHECKPOINT],
        meaning: "`start` is not a record start or `end` not a record end of the caller's \
                  stream, `start >= end`, `end` is above the durable end, or `start` is below \
                  the committed floor.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "checkpoint_unindexed",
        methods: &[CHECKPOINT],
        meaning: "No record index row (or signed floor) ends exactly at a nonzero `start`, so \
                  the SHA-256 state there is unknown; declare a later checkpoint.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "trim_checkpoint_unknown",
        methods: &[TRIM],
        meaning: "`floor` is not the `start` of a checkpoint declared on this device; declare \
                  it with session.checkpoint first (declarations do not move with the session).",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "trim_cut_reserved",
        methods: &[TRIM, DISCARD],
        meaning: "An unreleased cut names this container, whatever its end offset; clears \
                  once the device holding the cut releases it with `cut.release`.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "trim_checkpoint_uncovered",
        methods: &[TRIM],
        meaning: "The checkpoint's `end` is above the confirmed container's end. An acknowledged \
                  journal does not qualify; an ordinary `session.cover` pass can save the container first.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "cut_pending_handoff",
        methods: &[TRIM],
        meaning: "A source cut awaiting handoff or a verified receiver cut awaiting acceptance fences this container; clears on source abort before handoff or on receiver accept or abort. An unreleased reservation may still block trim.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "container_handed_off",
        methods: &[TRIM],
        meaning: "This device handed the container to another device; trim on the new holder.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "lease_acquiring",
        methods: &[CHECKPOINT, TRIM, DISCARD],
        meaning: "History verification is pending; retry after the scheduler finishes. Discard also retries if it cannot check the cloud for a conversation with no local history.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "lease_not_active",
        methods: &[TRIM],
        meaning: "This device's lease for the container is not Active; retry once it becomes Active or call the current lease holder.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "trim_unavailable_legacy",
        methods: &[TRIM],
        meaning: "The confirmed head does not carry this stream in a retention-aware commit; \
                  can clear after a later fold, but a session whose history predates the \
                  record index stays untrimmable.",
        next: RefusalNext::Retry,
    },
];

const CUT_SEAL: &str = "cut.seal";
const CUT_HANDOFF: &str = "cut.handoff";
const CUT_TAKEOVER: &str = "cut.takeover";
const CUT_ABORT: &str = "cut.abort";
const CUT_ACCEPT: &str = "cut.accept";
const CUT_DISCARD_WAITING: &str = "cut.discard_waiting";
const CUT_READ: &str = "cut.read";
const CUT_STATUS: &str = "cut.status";
const ARCHIVE_PROTECTION: &str = "archive.protection";
const CUT_METHODS: &[&str] = &[
    CUT_SEAL,
    CUT_HANDOFF,
    CUT_TAKEOVER,
    CUT_ABORT,
    CUT_ACCEPT,
    RELEASE,
    CUT_READ,
    CUT_STATUS,
    CUT_DISCARD_WAITING,
];

/// The cut methods' wire refusals, separate from asynchronous job outcomes.
#[allow(dead_code)]
pub const CUT_REFUSALS: &[RetentionRefusal] = &[
    RetentionRefusal {
        code: "invalid_request",
        methods: CUT_METHODS,
        meaning: "A parameter is missing, malformed or inconsistent with the caller's role; check `detail.field` and, for cut items, `detail.index` if present.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "caller_forbidden",
        methods: CUT_METHODS,
        meaning: "The caller must be Agents and Projects (`reserved:entorhinal`) on an unscoped route with a daemon-attested module principal.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "stream_label_too_long",
        methods: CUT_METHODS,
        meaning: "The route's module ID, or `module` on `cut.discard_waiting`, makes a stream label longer than 64 bytes.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "response_too_large",
        methods: CUT_METHODS,
        meaning: "The serialized reply exceeds `detail.cap`; the operation may have completed. Check state before resending.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "unavailable",
        methods: CUT_METHODS,
        meaning: "A dependency such as local storage, local box identity, enrollment or the cloud could not serve the call; retry when it recovers. Seal also retries while cloud-only history is imported.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "not_waiting",
        methods: &[CUT_DISCARD_WAITING],
        meaning: "The stream did not arrive in an accepted receiver import, or its durable end has changed since that import. Leave it to its owning module.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "trim_cut_reserved",
        methods: &[CUT_DISCARD_WAITING],
        meaning: "A cut or an in-progress handoff still protects the container; wait until the protection clears as for `session.discard`.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "lease_acquiring",
        methods: &[CUT_DISCARD_WAITING],
        meaning: "History verification is pending or lease authority is uncertain; retry when authority is established.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "too_large",
        methods: &[CUT_SEAL],
        meaning: "The item list exceeds the cut's size limit.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: crate::hub_cut_jobs::MOVE_TOO_LARGE,
        methods: &[CUT_SEAL],
        meaning: "The hub move exceeds the entire store's capacity; `detail.sizeBytes` is the estimated storage size and `detail.limitBytes` is the cap.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_item_duplicate",
        methods: &[CUT_SEAL],
        meaning: "The items repeat a container and stream pair; list each pair once.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "id_reused",
        methods: &[CUT_SEAL, CUT_TAKEOVER],
        meaning: "This ID already identifies a different request. Reuse the original request or choose a new cut ID.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_item_unknown",
        methods: &[CUT_SEAL],
        meaning: "The item names an unknown stream.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_end_mismatch",
        methods: &[CUT_SEAL, CUT_HANDOFF, RELEASE],
        meaning: "The requested end differs from the local durable end, or a live stream is missing from the cut. Refresh the items before sealing. End a refused hub handoff with `cut.abort` and then `cut.release`; this computer keeps its copy. If Agents and Projects has already ended the move into the archive, use `keepCopy: true` instead of aborting it.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_digest_mismatch",
        methods: &[CUT_SEAL, CUT_HANDOFF, RELEASE],
        meaning: "The digest does not match the live stream state at the requested end. Do not seal these items. End a refused hub handoff as above. If Agents and Projects has already ended the move into the archive, use `keepCopy: true` instead of aborting it.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_container_incomplete",
        methods: &[CUT_SEAL],
        meaning: "A container has a stream not listed in the hub cut's `items`; include every stream.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "container_handed_off",
        methods: &[CUT_SEAL],
        meaning: "A container named in a hub seal is latched or handed off on this device; do not seal it here.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_pending_handoff",
        methods: &[CUT_SEAL, CUT_HANDOFF, RELEASE],
        meaning: "An incoming cut fences a container. Accept or abort that cut before sealing or handing off. End a refused hub handoff as above. If Agents and Projects has already ended the move into the archive, use `keepCopy: true` instead of aborting it.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_range_not_local",
        methods: &[CUT_SEAL],
        meaning: "The source lacks the frozen range in both its WAL and eligible confirmed cloud history.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_history_lost",
        methods: &[CUT_SEAL],
        meaning: "The older part of a stream was only in the cloud backup, and that has ended on this computer. Nothing was sealed, and the session goes on here. `message` is the sentence to show the person.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_trim_in_flight",
        methods: &[CUT_SEAL],
        meaning: "A persisted compaction plan has frozen a new floor for a named container; retry after the plan clears.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "cut_reservations_full",
        methods: &[CUT_SEAL],
        meaning: "A named container has reached its cut reservation limit; retry after a reservation is dropped.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "not_found",
        methods: &[CUT_HANDOFF, CUT_ABORT, CUT_ACCEPT, RELEASE, CUT_READ, CUT_STATUS],
        meaning: "This computer has no hub cut with that ID.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_not_published",
        methods: &[CUT_HANDOFF, CUT_TAKEOVER, CUT_ACCEPT, CUT_READ],
        meaning: "The cut is known locally but is not sealed, not yet verified, or no longer readable. Check status; retry only if the cut is still becoming ready.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "hub_cut_step_unavailable",
        methods: &[CUT_HANDOFF, CUT_TAKEOVER, CUT_ABORT, CUT_ACCEPT, RELEASE],
        meaning: "The call omitted the takeover credentials for a known cut or used a step that belongs on the other computer.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_handoff_started",
        methods: &[CUT_HANDOFF, CUT_ABORT],
        meaning: "The source handoff already started, or the archive was released. The source cannot abandon it.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_handoff_required",
        methods: &[RELEASE],
        meaning: "The hub source is sealed and has neither started handoff nor aborted. Call `cut.handoff` for an activated move or `cut.abort` for an abandoned move before releasing.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_takeover_incomplete",
        methods: &[CUT_ACCEPT, RELEASE],
        meaning: "The receiver has not reached the phase this call requires, including after `receiver_disk_full`. Wait for `taken` before accepting, and accept before releasing.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "cut_import_conflict",
        methods: &[CUT_ACCEPT],
        meaning: "The receiver changed after the cut was staged. Stop and call `cut.abort`.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "cut_takeover_closed",
        methods: &[CUT_ABORT, CUT_ACCEPT, RELEASE],
        meaning: "The receiver phase cannot satisfy this call: accept is closed after abort or a terminal failure, release is closed after a terminal failure, and abort is closed after accept or release.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "archive_not_found",
        methods: &[CUT_TAKEOVER],
        meaning: "The archive has no published record or file, or its local writing cut has not released.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "archive_unreadable",
        methods: &[CUT_TAKEOVER],
        meaning: "The archive cannot be opened; `detail.reason` is `password`, `account` or `damaged`.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "archive_protection_unavailable",
        methods: &[CUT_SEAL, CUT_TAKEOVER],
        meaning: "The archive operation requires a protection kind this computer cannot use for the request.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "archive_ticket_unknown",
        methods: &[CUT_SEAL, CUT_TAKEOVER, CUT_ACCEPT, CUT_READ],
        meaning: "The password ticket is missing, expired, dropped or does not match the operation or archive. A restart loses all tickets.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "archive_not_written",
        methods: &[RELEASE],
        meaning: "The archive has not been written. Wait for `written`; if writing failed, abort the cut instead.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "receiver_disk_full",
        methods: &[CUT_TAKEOVER],
        meaning: "The receiver has insufficient disk space. Free space and retry the same request.",
        next: RefusalNext::Retry,
    },
];

/// Archive-specific refusals of the management surface, not cut methods.
pub const ARCHIVE_MANAGEMENT_REFUSALS: &[RetentionRefusal] = &[
    RetentionRefusal {
        code: "operator_carrier_required",
        methods: &[
            crate::archive::tickets::TICKET_OP,
            crate::archive::ops::LIST_OP,
            crate::archive::ops::READ_OP,
            crate::archive::ops::DELETE_OP,
            crate::archive::import::BEGIN_OP,
            crate::archive::import::APPEND_OP,
            crate::archive::import::STATUS_OP,
            crate::archive::import::COMMIT_OP,
        ],
        meaning: "The caller is not the trusted desktop app.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "unavailable",
        methods: &crate::archive::WAIT_FOR_CLEANUP,
        meaning: "Files left over from an interrupted archive aren't cleaned up yet. The daemon keeps trying.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "archive_not_found",
        methods: &[crate::archive::tickets::TICKET_OP, crate::archive::ops::READ_OP, crate::archive::ops::DELETE_OP],
        meaning: "The archive is absent or not yet available to the requested operation.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "archive_unreadable",
        methods: &[crate::archive::tickets::TICKET_OP, crate::archive::ops::READ_OP, crate::archive::import::COMMIT_OP],
        meaning: "The archive cannot be opened; `detail.reason` is `password`, `account` or `damaged`. A read whose file size differs from the archive record refuses `damaged`.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "archive_protection_unavailable",
        methods: &[crate::archive::tickets::TICKET_OP],
        meaning: "A computer with backup cannot request a password archive ticket; a computer without backup cannot open an account-key archive.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "archive_in_use",
        methods: &[crate::archive::ops::DELETE_OP],
        meaning: "A live writing or restore cut references the archive. Retry after the cut releases or aborts.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "id_reused",
        methods: &[crate::archive::import::BEGIN_OP, crate::archive::import::COMMIT_OP],
        meaning: "The caller key is bound to another size, or the final archive ID has a different owner.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "not_found",
        methods: &[crate::archive::import::APPEND_OP, crate::archive::import::STATUS_OP, crate::archive::import::COMMIT_OP],
        meaning: "The upload ID is unknown or has expired.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "receiver_disk_full",
        methods: &[crate::archive::import::BEGIN_OP, crate::archive::import::APPEND_OP],
        meaning: "There is not enough space to stage the archive. Free space and retry.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "invalid_request",
        methods: &[crate::archive::import::BEGIN_OP, crate::archive::import::APPEND_OP, crate::archive::import::STATUS_OP, crate::archive::import::COMMIT_OP],
        meaning: "Invalid arguments, or an import failed the check named in `detail.reason`: `too_large`, `past_size`, `gap`, `conflict`, `committed`, `incomplete` or `digest`.",
        next: RefusalNext::Stop,
    },
];

fn documented(method: &str, code: &str) -> bool {
    RETENTION_REFUSALS
        .iter()
        .chain(STREAM_REFUSALS)
        .chain(CUT_REFUSALS)
        .chain(fragments::REFUSALS)
        .any(|r| r.code == code && r.methods.contains(&method))
}

/// Pass a store refusal through only when it is documented for `method`.
fn retention_error(method: &str, error: engram_store::EngramStoreError) -> Value {
    match &error {
        engram_store::EngramStoreError::Conflict(conflict)
            if documented(method, conflict.reason) =>
        {
            refusal(conflict.reason)
        }
        _ => storage(error),
    }
}

fn refusal(code: &str) -> Value {
    json!({"error":code})
}

pub(crate) fn require_entorhinal(stream: &str) -> Result<()> {
    if stream != "reserved:entorhinal" {
        return Err(refusal("caller_forbidden"));
    }
    Ok(())
}

/// This device's enrollment, keeping "not enrolled" apart from a keystore or
/// vault failure. A failure answers `unavailable` (retry later); reading it as
/// "not enrolled" would admit records without checking the device lease.
pub(crate) fn checked_enrollment(state: &EngramState) -> Result<Option<crate::keystore::Keystore>> {
    state
        .enrollment_for_writing()
        .map_err(|(_, message)| storage(message))
}
fn storage(error: impl std::fmt::Display) -> Value {
    json!({"error":"unavailable","message":error.to_string()})
}
fn route_error((code, message): (String, String)) -> Value {
    if code == engram_store::SESSION_HISTORY_CHANGED {
        return storage(message);
    }
    json!({"error":code,"message":message})
}
fn number(params: &Value, name: &str) -> Result<u64> {
    params[name].as_u64().ok_or_else(|| invalid_field(name))
}
/// A stream offset the store can hold; SQLite integers are signed.
fn stored_offset(params: &Value, name: &str) -> Result<u64> {
    number(params, name).and_then(|v| i64::try_from(v).map(|_| v).map_err(|_| invalid_field(name)))
}

pub fn stream(principal: Option<&Principal>, scoped: bool) -> Result<String> {
    let Some(Principal::Reserved { module_id }) = principal.filter(|_| !scoped) else {
        return Err(refusal("caller_forbidden"));
    };
    reserved_stream(module_id)
}

fn reserved_stream(module_id: &str) -> Result<String> {
    let label = format!("reserved:{module_id}");
    if label.len() > 64 {
        return Err(json!({"error":"stream_label_too_long","cap":64}));
    }
    Ok(label)
}

pub fn is_target(target: &subc_protocol::RouteTarget) -> bool {
    let value = serde_json::to_value(target).unwrap_or(Value::Null);
    value["kind"] == "internal_service" && value["service_id"] == SERVICE_ID
}

fn stored_payload_cap(stream: &str) -> usize {
    session::writer::MAX_RECORD_BYTES - STORED_RECORD_OVERHEAD_BYTES - stream.len()
}

/// Directory holding the session read cache for a module whose keystore lives
/// in `data_dir`. Unenroll and purge delete this directory, so it must be the
/// same path `read_cache` fills.
pub(crate) fn read_cache_dir(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("session-read-cache")
}

pub(crate) fn read_cache(
    state: &EngramState,
    ks: &crate::keystore::Keystore,
    session_ref: [u8; 16],
) -> std::result::Result<session::read_cache::ReadCache, (String, String)> {
    let root = state
        .keystore
        .as_ref()
        .map(|kf| kf.data_dir().to_path_buf())
        .or_else(|| {
            state
                .connection_file_path
                .parent()
                .map(std::path::Path::to_path_buf)
        })
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("engram-cache-{}", std::process::id()))
        });
    Ok(session::read_cache::ReadCache::new(
        read_cache_dir(&root),
        ks.account_id,
        session_ref,
    ))
}

fn offsets(state: &EngramState, session_ref: [u8; 16], stream: &str) -> Result<Value> {
    let cloud_backup =
        !has_old_container(state, session_ref)? && checked_enrollment(state)?.is_some();
    offset_reply(state, session_ref, stream, cloud_backup)
}

pub(crate) fn offset_reply(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    cloud_backup: bool,
) -> Result<Value> {
    let (end, cloud, isolated) = stream_offsets(state, session_ref, stream, cloud_backup)?;
    let cloud_backup = cloud_backup && !isolated;
    Ok(json!({"durableOffset":end,"cloudOffset":cloud,"cloudBackup":cloud_backup}))
}

fn stream_offsets(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    cloud_backup: bool,
) -> Result<(u64, u64, bool)> {
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    // After a wipe by another computer, the records of what is in the cloud
    // mean nothing until they have been compared with it.
    let wiped = state
        .keystore
        .as_ref()
        .is_some_and(|kf| kf.cloud_wipe_waiting());
    store
        .session_stream_backup_view(
            session_ref,
            stream,
            cloud_backup && !wiped,
            confirmed_sequence,
            crate::session::device_lease::instance_id(),
        )
        .map_err(storage)
}

fn confirmed_sequence(journal: Option<&[u8]>) -> std::result::Result<u64, String> {
    journal
        .filter(|bytes| !bytes.is_empty())
        .map(serde_json::from_slice::<crate::FoldRecoveryJournal>)
        .transpose()
        .map(|journal| journal.unwrap_or_default().confirmed_last_seq)
        .map_err(|error| error.to_string())
}

fn digest(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    params: &Value,
) -> Result<Value> {
    let requested = params
        .get("end")
        .map(|_| number(params, "end"))
        .transpose()?;
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    for _ in 0..2 {
        let scoped = store.session_history_scope(session_ref).map_err(storage)?;
        let result = digest_at(&scoped, session_ref, stream, requested);
        if history_scope_is_current(&scoped, session_ref)? {
            return result;
        }
    }
    Err(refusal("unavailable"))
}

fn history_scope_is_current(
    scoped: &engram_store::EngramStore,
    session_ref: [u8; 16],
) -> Result<bool> {
    match scoped.session_history_generation(session_ref) {
        Ok(_) => Ok(true),
        Err(engram_store::EngramStoreError::Conflict(conflict))
            if conflict.reason == engram_store::SESSION_HISTORY_CHANGED =>
        {
            Ok(false)
        }
        Err(error) => Err(storage(error)),
    }
}

fn digest_at(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    stream: &str,
    requested: Option<u64>,
) -> Result<Value> {
    let durable = store
        .session_stream_offsets(session_ref)
        .map_err(storage)?
        .get(stream)
        .copied()
        .unwrap_or(0);
    let end = requested.unwrap_or(durable);
    if end > durable {
        return Err(json!({"error":"offset_out_of_range","streamEnd":durable}));
    }
    let floor = local_floor(store, session_ref, stream)?;
    floor.refuse_below(end)?;
    let hash = if end == 0 {
        engram_core::session_index::RunningSha256::new().finish()
    } else {
        store
            .session_stream_digest(session_ref, stream, end)
            .map_err(|error| match error {
                engram_store::EngramStoreError::InvalidData(_) => refusal("digest_unindexed"),
                other => storage(other),
            })?
            .ok_or_else(|| refusal("digest_unindexed"))?
            .digest
    };
    Ok(
        json!({"end":end,"digest":crate::hex_bytes(&hash),"floor":floor.offset,"midstate":floor.midstate()}),
    )
}

#[cfg(test)]
type TestCloud = Box<
    dyn Fn() -> (
        crate::cloud::CloudTarget,
        crate::keystore::Keystore,
        Option<engram_core::cloud::token::TokenBody>,
    ),
>;
#[cfg(test)]
thread_local! {
    /// Stands in for the enrolled cloud in unit tests: the target to probe and
    /// read objects from, the keys, and the current head token (`None` for a
    /// session with no cloud head).
    static TEST_CLOUD: std::cell::RefCell<Option<TestCloud>> =
        const { std::cell::RefCell::new(None) };
    /// Replaces the read cache's byte limit for reads from `TEST_CLOUD`.
    static TEST_READ_CACHE_CAP: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// The cloud target this device would probe, or `None` when no cloud is
/// configured. It carries no credentials: the plane version is read from the
/// Worker's public `/health`, which needs no sign-in.
fn plane_target(state: &EngramState) -> Option<crate::cloud::CloudTarget> {
    #[cfg(test)]
    if let Some(target) = TEST_CLOUD.with(|c| c.borrow().as_ref().map(|c| c().0)) {
        return Some(target);
    }
    state.cloud_target(&Value::Null)
}

/// Worker URLs whose `/health` has already reported a plane that enables
/// session retention, with the version reported. The plane is never lowered,
/// so one such answer stands for the rest of the process.
static RETENTION_PLANE_CONFIRMED: std::sync::Mutex<Vec<(String, u64)>> =
    std::sync::Mutex::new(Vec::new());

fn confirmed_retention_plane(base_url: &str) -> Option<u64> {
    RETENTION_PLANE_CONFIRMED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find_map(|(url, version)| (url == base_url).then_some(*version))
}

/// Ask the Worker for its plane version once. A door caller is waiting, and
/// when the Worker cannot be reached the local mirror can still answer, so a
/// lost connection is not retried here.
fn probe_retention_plane(
    target: &crate::cloud::CloudTarget,
) -> std::result::Result<u64, crate::cloud::CloudError> {
    if let Some(version) = confirmed_retention_plane(&target.base_url) {
        return Ok(version);
    }
    let version = target.cloud_plane_version_once()?;
    if engram_core::session_plane::require_session_retention_plane(version).is_ok() {
        let mut confirmed = RETENTION_PLANE_CONFIRMED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !confirmed.iter().any(|(url, _)| *url == target.base_url) {
            confirmed.push((target.base_url.clone(), version));
        }
    }
    Ok(version)
}

/// The cloud plane version that gates `session.checkpoint` and `session.trim`.
///
/// The Worker's answer decides whenever it gives one. When it cannot be asked
/// (no cloud configured, or unreachable), a local confirmed-state mirror
/// stands in: that mirror holds a retention-aware commit, which can only have
/// been written after the operator raised the plane, and the plane is never
/// lowered. This keeps trim refusals answerable offline from local state.
/// Without either, the version is unknown and the call is retryable.
fn retention_plane(
    state: &EngramState,
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
) -> Result<u64> {
    if store
        .session_has_old_container(session_ref)
        .map_err(storage)?
    {
        return Err(refusal("cloud_backup_off"));
    }
    checked_enrollment(state)?.ok_or_else(|| refusal("cloud_backup_off"))?;
    let version = match plane_target(state).map(|target| probe_retention_plane(&target)) {
        Some(Ok(version)) => version,
        Some(Err(crate::cloud::CloudError::CloudPlaneVersionMismatch { found })) => {
            found.unwrap_or(0)
        }
        _ if store
            .session_confirmed_state(session_ref)
            .map_err(storage)?
            .is_some() =>
        {
            engram_core::session_plane::SESSION_RETENTION_PLANE_VERSION
        }
        _ => return Err(refusal("unavailable")),
    };
    engram_core::session_plane::require_session_retention_plane(version).map_err(refusal)?;
    Ok(version)
}

/// Declare that the caller's own stream rebuilds from `start`, through at
/// least `end`. The row stays on this device; a new holder needs its own.
fn checkpoint(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    params: &Value,
) -> Result<Value> {
    let start = stored_offset(params, "start")?;
    let end = stored_offset(params, "end")?;
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    let store = store.session_history_scope(session_ref).map_err(storage)?;
    let plane = retention_plane(state, &store, session_ref)?;
    store
        .declare_session_checkpoint(session_ref, stream, start, end, plane)
        .map_err(|e| retention_error(CHECKPOINT, e))?;
    // A repeated declaration at the same start keeps the larger end.
    let end = store
        .session_checkpoint_end(session_ref, stream, start)
        .map_err(storage)?
        .unwrap_or(end);
    crate::request_session_flush(state, session_ref).map_err(storage)?;
    Ok(json!({"start":start,"end":end}))
}

/// Ask for the caller's stream to be trimmed below `floor`. The store checks
/// every condition again in the transaction that records the request, using
/// only local state (declared checkpoints, cut rows, the lease and the
/// confirmed-state mirror), never the cloud; with a mirror this answers
/// offline. The reply separates the floor requested so far from the floor a
/// signed commit holds.
fn trim(state: &EngramState, session_ref: [u8; 16], stream: &str, params: &Value) -> Result<Value> {
    let floor = stored_offset(params, "floor")?;
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    let store = store.session_history_scope(session_ref).map_err(storage)?;
    let plane = retention_plane(state, &store, session_ref)?;
    // A trim request is applied by the writer, so an idle-released session
    // re-takes its lease first. Any other `Inactive` lease (a handed-off
    // container, for one) goes straight to the store, whose refusal names it.
    // The same goes for a session whose emptied container was removed.
    let asleep = match store.get_lease_state(session_ref).map_err(storage)? {
        Some(row) => crate::idle_released(&store, &row).map_err(storage)?,
        None => store.container_given_up(session_ref).map_err(storage)?,
    };
    if asleep {
        let lane = state.session_lane_for(session_ref);
        let guard = lane
            .lock_for_door()
            .map_err(storage)?
            .ok_or_else(|| refusal("lease_acquiring"))?;
        // The trim request exists only after reacquisition. Invalidate the
        // verified-head receipt now so verification replays the history
        // affected by this request.
        store
            .invalidate_session_history(session_ref)
            .map_err(storage)?;
        require_writable_using(state, session_ref, LeaseAccess::Acquire(None), Some(&guard))
            .map_err(|_| refusal("lease_not_active"))?;
    }
    // Serialize a new trim request with idle release's final local checks.
    let fence = state.session_handoff_fence_for(session_ref);
    let _fence = fence.lock().map_err(storage)?;
    let status = store
        .request_session_trim(session_ref, stream, floor, plane)
        .map_err(|e| retention_error(TRIM, e))?;
    crate::request_session_flush(state, session_ref).map_err(storage)?;
    Ok(json!({
        "requestedFloor": status.requested_floor,
        "committedFloor": status.committed_floor,
    }))
}

fn discard(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    method: &str,
) -> Result<Value> {
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    if method == DISCARD {
        place::prepare_discard(state, store, session_ref, stream)?;
    }
    // Serialize the local decision with the final idle-release and handoff
    // checks. No cloud lease work runs on the door's reply path.
    let fence = state.session_handoff_fence_for(session_ref);
    let _fence = fence.lock().map_err(storage)?;
    let isolated = store
        .session_has_old_container(session_ref)
        .map_err(storage)?;
    let cloud_backup = !isolated && checked_enrollment(state)?.is_some();
    let _enrollment = state.keystore.as_ref().map(|kf| kf.hold_enrollment());
    let verification_pending = !isolated && state.session_verification_pending(session_ref);
    let floor = if method == CUT_DISCARD_WAITING {
        store.discard_waiting_session_stream(
            session_ref,
            stream,
            cloud_backup,
            verification_pending,
        )
    } else {
        // A locked vault must not prevent discarding a locally writable chat.
        // The deletion note needs the enrollment's account, not its keys.
        let account = state
            .keystore
            .as_ref()
            .and_then(|kf| kf.reporting_enrollment(false).ok().flatten())
            .filter(|report| !state.account_is_gone(&report.state))
            .map(|report| report.state.account_id);
        store.discard_session_stream_with_account(
            session_ref,
            stream,
            cloud_backup,
            verification_pending,
            account,
        )
    }
    .map_err(|e| retention_error(method, e))?;
    crate::SESSION_WRITER_WAKE.notify_one();
    Ok(json!({"floor":floor}))
}

/// Acquire or resume `Inactive`, `LocalOnly` and `AcquireAmbiguous` leases;
/// `Active` and `Uncertain` holders remain writable under live device authority. When an
/// acquired session has a cloud token, the scheduler verifies and imports its
/// records before allowing new appends. Only tests call this; production code
/// goes through `require_admit_lease` or, for the scheduler's bind,
/// `bind_held_lease`.
#[cfg(test)]
pub(crate) fn require_writable_lease(
    state: &EngramState,
    session_ref: [u8; 16],
    supplied: Option<crate::cloud::CloudTarget>,
) -> Result<()> {
    require_writable_using(state, session_ref, LeaseAccess::Acquire(supplied), None)
}

pub(crate) fn require_admit_lease(
    state: &EngramState,
    session_ref: [u8; 16],
    supplied: Option<crate::cloud::CloudTarget>,
) -> Result<()> {
    // An operator's call has no module whose data could have been restored.
    require_writable_using(state, session_ref, LeaseAccess::Admit(supplied, None), None)
}

fn require_writable_using(
    state: &EngramState,
    session_ref: [u8; 16],
    access: LeaseAccess<'_>,
    door_lane: Option<&crate::session_runtime::lane::UploadGuard<'_>>,
) -> Result<()> {
    match writable_using(state, session_ref, access, door_lane)? {
        Some(WriteAuthority::Lease { .. }) => Ok(()),
        _ => Err(refusal("lease_unavailable")),
    }
}

/// The writer scheduler's bind of a container this computer holds locally.
/// It holds the session's upload lane, so the door queues any verification
/// the acquisition needs on that lane and returns `lease_acquiring`; the
/// scheduler's recovery step then runs it as a job instead of on the tick.
pub(crate) fn bind_held_lease(
    state: &EngramState,
    session_ref: [u8; 16],
    target: crate::cloud::CloudTarget,
    lane: &crate::session_runtime::lane::UploadGuard<'_>,
) -> Result<()> {
    require_writable_using(state, session_ref, LeaseAccess::Bind(target), Some(lane))
}

pub(crate) fn bind_cloud_history(
    state: &EngramState,
    session_ref: [u8; 16],
    target: crate::cloud::CloudTarget,
    module: Option<&str>,
    lane: &crate::session_runtime::lane::UploadGuard<'_>,
) -> Result<()> {
    writable_using(
        state,
        session_ref,
        LeaseAccess::RecoverCloud(target, module),
        Some(lane),
    )
    .map(drop)
}

enum LeaseAccess<'a> {
    CheckOnly,
    Acquire(Option<crate::cloud::CloudTarget>),
    /// With the module that writes, if one does.
    Admit(Option<crate::cloud::CloudTarget>, Option<&'a str>),
    RecoverCloud(crate::cloud::CloudTarget, Option<&'a str>),
    /// See `bind_held_lease`.
    Bind(crate::cloud::CloudTarget),
}

#[derive(Clone, Copy)]
enum WriteAuthority {
    Local,
    Isolated,
    Lease { account: [u8; 16], holder: [u8; 16] },
}

fn has_old_container(state: &EngramState, session: [u8; 16]) -> Result<bool> {
    state.store.as_ref().map_or(Ok(false), |store| {
        store.session_has_old_container(session).map_err(storage)
    })
}

/// Only the slow path may acquire a lease: it holds the upload lane. Local
/// authority and a live lease grant can both proceed without that lane.
fn writable_using(
    state: &EngramState,
    session_ref: [u8; 16],
    access: LeaseAccess<'_>,
    door_lane: Option<&crate::session_runtime::lane::UploadGuard<'_>>,
) -> Result<Option<WriteAuthority>> {
    use crate::session_runtime::lane::DoorVerification;
    use session::device_lease::{check_door_grant, DoorGrant};
    if has_old_container(state, session_ref)? {
        return Ok(Some(WriteAuthority::Isolated));
    }
    let Some(ks) = checked_enrollment(state)? else {
        return Ok(Some(WriteAuthority::Local));
    };
    let store = state
        .store
        .as_ref()
        .ok_or_else(|| refusal("lease_unavailable"))?;
    let row = store.get_lease_state(session_ref).map_err(storage)?;
    if row
        .as_ref()
        .is_some_and(|row| state.parked_check_due(&ks, row))
    {
        // The writer loop checks the history again by itself.
        return Err(refusal("lease_acquiring"));
    }
    let mut lease = row.as_ref().map_or(LeaseState::Inactive, |row| row.state);
    let check_grant =
        lease != LeaseState::TakeoverVerify && lease_admits(store, session_ref, lease)?;
    let recover_grant = if check_grant {
        match check_door_grant(
            ks.account_id,
            ks.device_pseudonym,
            session_ref,
            row.and_then(|row| row.renewal_deadline_unix_ms),
        ) {
            DoorGrant::Live => {
                return Ok(Some(WriteAuthority::Lease {
                    account: ks.account_id,
                    holder: ks.device_pseudonym,
                }))
            }
            DoorGrant::ClockRefused => return Err(refusal("lease_acquiring")),
            DoorGrant::NeedsRecovery => true,
            DoorGrant::Missing => false,
        }
    } else {
        if lease == LeaseState::TakeoverVerify
            && matches!(access, LeaseAccess::CheckOnly)
            && session::device_lease::admits(ks.account_id, ks.device_pseudonym, session_ref)
        {
            return Err(refusal("lease_acquiring"));
        }
        false
    };
    // A participant's door call answers at once rather than retrying an
    // acquisition; the scheduler's bind has no one waiting on it.
    let retry_acquire = door_lane.is_none() || matches!(access, LeaseAccess::Bind(_));
    let recover_cloud = matches!(access, LeaseAccess::RecoverCloud(..));
    let (supplied, from_admit, module) = match access {
        LeaseAccess::CheckOnly => return Ok(None),
        LeaseAccess::Acquire(supplied) => (supplied, false, None),
        LeaseAccess::Admit(supplied, module) => (supplied, true, module),
        LeaseAccess::RecoverCloud(target, module) => (Some(target), true, module),
        LeaseAccess::Bind(target) => (Some(target), false, None),
    };
    if store.backup_wipe_unfinished().map_err(storage)? {
        return Err(refusal("lease_acquiring"));
    }
    if store
        .container_replacement_pending(session_ref)
        .map_err(storage)?
    {
        // The scheduler first resolves the replacement's cloud binding.
        crate::SESSION_WRITER_WAKE.notify_one();
        return Err(refusal("lease_acquiring"));
    }
    if let Some(guard) = door_lane.filter(|_| lease == LeaseState::TakeoverVerify) {
        // The scheduler discovers persisted verification work on restart,
        // including sessions that still need this process to bind the lease.
        guard.wake_scheduler_on_release();
        return Err(refusal("lease_acquiring"));
    }
    let target = match (supplied, door_lane) {
        (Some(target), _) => target,
        (None, Some(guard)) => {
            let target = state
                .cloud_target_for_publish(&Value::Null)
                .ok()
                .flatten()
                .ok_or_else(|| refusal("lease_unavailable"))?;
            if *state.lock_session_door_stale_head() == Some(ks.control_head) {
                return Err(refusal("lease_acquiring"));
            }
            if let Err(error) = target.ensure_worker_token(&ks) {
                if matches!(error, crate::cloud::CloudError::SteppedAside)
                    && state
                        .membership
                        .left_backup_as(ks.account_id, ks.device_pseudonym)
                {
                    return Ok(Some(WriteAuthority::Local));
                }
                if error.is_stale_head_mint_refusal() {
                    // All sessions use the same signed account history. The
                    // scheduler must replay it before admits can mint a token.
                    let mut pending = state.lock_session_door_stale_head();
                    if *pending != Some(ks.control_head) {
                        *pending = Some(ks.control_head);
                        guard.wake_scheduler_on_release();
                    }
                    return Err(refusal("lease_acquiring"));
                }
                guard.wake_scheduler_on_release();
                return Err(refusal("lease_unavailable"));
            }
            target
        }
        (None, None) => match state.cloud_worker_target(&Value::Null, &ks, state.keystore.as_ref())
        {
            Some(target) => target,
            None if state
                .membership
                .left_backup_as(ks.account_id, ks.device_pseudonym) =>
            {
                return Ok(Some(WriteAuthority::Local));
            }
            None => {
                return Err(refusal(if lease == LeaseState::TakeoverVerify {
                    "lease_acquiring"
                } else {
                    "lease_unavailable"
                }));
            }
        },
    };
    let lane = state.session_lane_for(session_ref);
    if lease == LeaseState::TakeoverVerify {
        if lane.restart_resume() {
            state.complete_recovery_verify(&target, &ks, session_ref, store)
        } else {
            state.complete_takeover_verify(&target, &ks, session_ref)
        }
        .map_err(route_error)?;
        lane.set_restart_resume(false);
        return Err(refusal("lease_acquiring"));
    }
    // A conversation has one home. Restored data can name one that lives on
    // another computer now, and writing to it here would split it in two.
    let _approved = if place::here(store, session_ref)?.is_none() {
        if !recover_cloud && state.session_background.cloud_history_pending(session_ref) {
            return Err(refusal("lease_acquiring"));
        }
        let container = place::require_free(state, &ks, store, &target, session_ref, module)?;
        if recover_cloud {
            let Some(found) = container
                .as_ref()
                .filter(|found| found.has_history())
                .map(|found| &found.container)
            else {
                return Ok(None);
            };
            // A live device grant from the previous process cannot be used
            // by this one. The bind driver's readback can classify a refusal
            // as ambiguous without preserving why the attempt was refused.
            if found.holder_device.0 == ks.device_pseudonym
                && found.holder_lease_unexpired
                && found.holder_instance_id.0 != session::device_lease::instance_id()
            {
                state.log_previous_lease_wait(session_ref);
                return Err(refusal("lease_acquiring"));
            }
        }
        let lease = target
            .session_runtime(ks.account_id)
            .map_err(|error| storage(format!("{error:?}")))?;
        Some(session::device_lease::Approved::new(
            lease,
            session_ref,
            container,
        ))
    } else if recover_cloud {
        return Ok(None);
    } else {
        None
    };
    if !recover_grant && matches!(lease, LeaseState::Active | LeaseState::Uncertain) {
        // The row says this computer holds the lease, but this process holds
        // no binding for it: the process restarted. Resuming it keeps the
        // history receipt, even if the previous instance's device lease makes
        // this acquisition ambiguous and a later admit resumes it.
        lane.set_restart_resume(true);
        let mut row = store
            .get_lease_state(session_ref)
            .map_err(storage)?
            .ok_or_else(|| refusal("unavailable"))?;
        row.state = LeaseState::LocalOnly;
        row.acquire_id = None;
        store.put_lease_state(&row).map_err(storage)?;
        lease = LeaseState::LocalOnly;
    }
    let transport = session::lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref,
        holder: ks.device_pseudonym,
    };
    let mut driver =
        session::lease_driver::LeaseDriver::load(store, session_ref, transport).map_err(storage)?;
    // When this computer released the lease because the session sat idle, it
    // recorded that release, with the lease term, in the session's fold
    // journal. A successful acquire clears that record, so read it now, from
    // the same lease snapshot the non-forced acquire will update. Only such a
    // wake may reuse the receipt of the history this computer last verified.
    let idle_wake =
        from_admit && lease == LeaseState::Inactive && driver.idle_released().map_err(storage)?;
    // Restart resumption has its own marker. Other fresh acquisitions may
    // reuse only an eligible receipt naming this device; a missing or foreign
    // proof still replays history.
    let restart_resume = matches!(lease, LeaseState::LocalOnly | LeaseState::AcquireAmbiguous)
        && lane.restart_resume();
    let mut acquired = if recover_grant {
        driver.recover_door_grant()
    } else if lease == LeaseState::AcquireAmbiguous {
        driver.resume_acquire()
    } else {
        driver.acquire(false)
    };
    let verify_idle_wake = idle_wake && acquired.is_ok();
    // A higher term in a signed cloud read supersedes our locally recorded
    // lease term, but a released or expired lease still leaves the container
    // free. The driver records foreign_holder only for another device's
    // unexpired lease, so retry once unless it did.
    if retry_acquire
        && acquired.is_err()
        && driver.state().lease == engram_core::cloud::session_lease::LeaseState::LocalOnly
        && store.lease_loss_cause(session_ref).map_err(storage)?
            != Some(engram_store::LeaseLossCause::ForeignHolder)
    {
        acquired = driver.acquire(false);
    }
    if acquired.is_err() {
        if recover_cloud {
            match &acquired {
                Err(session::lease_driver::DriverError::Transport(
                    session::lease_driver::TransportError::PreviousInstance,
                )) => {
                    lane.set_restart_resume(true);
                    state.log_previous_lease_wait(session_ref);
                }
                Err(error) => state.log_session_recovery_failure(session_ref, &error.to_string()),
                Ok(_) => unreachable!(),
            }
        }
        if matches!(
            acquired,
            Err(session::lease_driver::DriverError::Transport(
                session::lease_driver::TransportError::HandedOff
            ))
        ) {
            return Err(refusal("container_handed_off"));
        }
        if matches!(
            acquired,
            Err(session::lease_driver::DriverError::ForeignHolder)
        ) {
            if store
                .accepted_hub_import_cut(session_ref)
                .map_err(storage)?
                .is_some()
            {
                return Err(refusal("lease_acquiring"));
            }
            if recover_cloud {
                return Err(refusal("lease_held_elsewhere"));
            } else if let Some(guard) = door_lane {
                guard.queue_verification(DoorVerification::ForeignHolder);
            } else {
                state
                    .verify_foreign_session(&target, &ks, session_ref)
                    .map_err(route_error)?;
            }
            return Err(refusal("lease_held_elsewhere"));
        }
        return Err(refusal("lease_acquiring"));
    }
    if let Some(guard) = door_lane {
        guard.queue_verification(if verify_idle_wake {
            DoorVerification::IdleWake
        } else if restart_resume {
            DoorVerification::Restart
        } else {
            DoorVerification::Takeover
        });
        return Err(refusal("lease_acquiring"));
    }
    if verify_idle_wake {
        state.complete_idle_wake_verify(&target, &ks, session_ref, store)
    } else if restart_resume {
        state.complete_recovery_verify(&target, &ks, session_ref, store)
    } else {
        state.complete_takeover_verify(&target, &ks, session_ref)
    }
    .map_err(route_error)?;
    lane.set_restart_resume(false);
    Err(refusal("lease_acquiring"))
}

/// Whether a session in `lease` admits records now (`true`), needs its lease
/// acquired or resumed from the cloud first (`false`), or refuses.
fn lease_admits(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    lease: LeaseState,
) -> Result<bool> {
    match lease {
        LeaseState::Active | LeaseState::Uncertain => Ok(true),
        LeaseState::TakeoverVerify => Err(refusal("lease_acquiring")),
        LeaseState::Inactive | LeaseState::LocalOnly | LeaseState::AcquireAmbiguous => Ok(false),
        LeaseState::Handoff | LeaseState::Ambiguous
            if crate::session_runtime::wake_uncertain_idle_release(store, session_ref)
                .map_err(storage)? =>
        {
            Err(refusal("lease_acquiring"))
        }
        _ => Err(json!({"error":"lease_not_writable","state":format!("{lease:?}")})),
    }
}

#[cfg(test)]
thread_local! {
    /// Runs in `append_admitted_record` after its own checks and before the store
    /// append, to model a caller paused between the two.
    pub(crate) static ADMIT_BEFORE_APPEND: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    pub(crate) static ADMIT_AFTER_ISOLATED_CHOICE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) struct AdmittedRecord {
    pub(crate) seq: u64,
    pub(crate) end_offset: u64,
    cloud_backup: bool,
}

/// Admit one record under the session's handoff fence without taking the upload
/// lane, so participants with a live grant need not wait for a writer pass.
/// Recheck the cut fence, the requested offset (if any) and lease authority in
/// the append transaction. Return `None` without appending if the lease must
/// first be acquired or resumed from the cloud.
pub(crate) fn append_admitted_record<T>(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    from: Option<u64>,
    bytes: &[u8],
    on_append: impl FnOnce(AdmittedRecord) -> Result<T>,
) -> Result<Option<T>> {
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    let mut on_append = Some(on_append);
    for _ in 0..2 {
        let scoped = store.session_history_scope(session_ref).map_err(storage)?;
        let result = append_admitted_record_at(
            state,
            &scoped,
            session_ref,
            stream,
            from,
            bytes,
            &mut on_append,
        );
        // A successful append consumes its callback, so it must never be
        // repeated even if the live copy changes immediately afterwards.
        if on_append.is_none() || history_scope_is_current(&scoped, session_ref)? {
            return result;
        }
    }
    Err(refusal("unavailable"))
}

fn append_admitted_record_at<T>(
    state: &EngramState,
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    stream: &str,
    from: Option<u64>,
    bytes: &[u8],
    on_append: &mut Option<impl FnOnce(AdmittedRecord) -> Result<T>>,
) -> Result<Option<T>> {
    if let Some((id, handed_off)) = store.session_cut_fence(session_ref).map_err(storage)? {
        return Err(
            json!({"error":if handed_off {"container_handed_off"} else {"cut_pending_handoff"},"cutId":crate::hex16(&id)}),
        );
    }
    if let Some(from) = from {
        let end = store
            .session_stream_offsets(session_ref)
            .map_err(storage)?
            .get(stream)
            .copied()
            .unwrap_or(0);
        if from != end {
            return Err(json!({"error":"offset_mismatch","expectedOffset":end}));
        }
    }
    // A cold enrollment read can consult the vault. Read first, then under
    // the shared fence prove that the enrollment has not changed since the
    // check began. Keep that fence through the append so enrollment cannot
    // switch a local writer to lease authority halfway through a record.
    let enrollment_epoch = state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::subscribe_enrollment_changes);
    let Some(mut authority) = writable_using(state, session_ref, LeaseAccess::CheckOnly, None)?
    else {
        return Ok(None);
    };
    #[cfg(test)]
    if matches!(authority, WriteAuthority::Isolated) {
        ADMIT_AFTER_ISOLATED_CHOICE.with(|hook| hook.borrow_mut().take().map(|hook| hook()));
    }
    // The authority check is advisory until this fence is held. A comparison
    // can install a cloud grant meanwhile; the append transaction then refuses
    // the old isolated authority and the door uses the new grant.
    let fence = state.session_handoff_fence_for(session_ref);
    let _fence = fence.lock().unwrap_or_else(|error| {
        crate::log_recovered_lock("session_handoff");
        fence.clear_poison();
        error.into_inner()
    });
    let enrollment_fence = state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::hold_enrollment);
    if enrollment_epoch.is_some_and(|epoch| epoch.has_changed().unwrap_or(true)) {
        return Err(refusal("unavailable"));
    }
    #[cfg(test)]
    ADMIT_BEFORE_APPEND.with(|hook| hook.borrow_mut().take().map(|hook| hook()));
    let frame = |offset| {
        session::records::encode(&session::records::Record {
            stream: stream.into(),
            offset,
            bytes: bytes.to_vec(),
        })
    };
    let append = |authority| match authority {
        WriteAuthority::Local => {
            store.append_session_local_record(session_ref, stream, from, bytes.len() as u64, frame)
        }
        WriteAuthority::Isolated => store.append_isolated_session_record(
            session_ref,
            stream,
            from,
            bytes.len() as u64,
            frame,
        ),
        // The in-process grant may lapse while the append waits for the
        // store. Recheck it inside the transaction just before appending.
        WriteAuthority::Lease { account, holder } => store.append_session_door_record(
            session_ref,
            stream,
            from,
            bytes.len() as u64,
            |deadline| {
                matches!(
                    session::device_lease::check_door_grant(account, holder, session_ref, deadline),
                    session::device_lease::DoorGrant::Live
                )
            },
            frame,
        ),
    };
    let mut outcome = append(authority).map_err(storage)?;
    if matches!(authority, WriteAuthority::Isolated) && outcome == DoorAppend::AuthorityLapsed {
        let Some(current) = writable_using(state, session_ref, LeaseAccess::CheckOnly, None)?
        else {
            return Ok(None);
        };
        authority = current;
        outcome = append(authority).map_err(storage)?;
    }
    drop(enrollment_fence);
    match outcome {
        DoorAppend::Record(SessionRecordAppend::Appended {
            seq, end_offset, ..
        }) => on_append
            .take()
            .expect("only a committed append consumes the callback")(
            AdmittedRecord {
                seq,
                end_offset,
                cloud_backup: matches!(authority, WriteAuthority::Lease { .. }),
            },
        )
        .map(Some),
        DoorAppend::Record(SessionRecordAppend::OffsetMismatch { expected_offset }) => {
            Err(json!({"error":"offset_mismatch","expectedOffset":expected_offset}))
        }
        DoorAppend::Fenced { cut_id, handed_off } => Err(
            json!({"error":if handed_off {"container_handed_off"} else {"cut_pending_handoff"},"cutId":crate::hex16(&cut_id)}),
        ),
        // The lease changed after the read above. The store returns this
        // only for a lease that is not Active or Uncertain, so this either
        // refuses or sends the caller to acquire the lease.
        DoorAppend::LeaseNotWritable(lease) => {
            lease_admits(store, session_ref, lease.unwrap_or(LeaseState::Inactive)).map(|_| None)
        }
        // Leave recovery to the next call; the failed append changed no state.
        DoorAppend::AuthorityLapsed => Err(refusal("lease_acquiring")),
    }
}

fn admit_locally(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    bytes: &[u8],
) -> Result<Option<Value>> {
    append_admitted_record(state, session_ref, stream, Some(from), bytes, |record| {
        let (end, cloud, _) = stream_offsets(state, session_ref, stream, record.cloud_backup)?;
        Ok(json!({"durableOffset":end,"cloudOffset":cloud}))
    })
}

pub fn execute(state: &EngramState, stream: &str, method: &str, params: &Value) -> Result<Value> {
    execute_inner(state, stream, method, params).map_err(|mut error| {
        if method == ADMIT && error["error"] == "container_handed_off" {
            if let Ok(session) = EngramState::session_ref(params) {
                error = cut_owner::on_refusal(state, session, error);
            }
        }
        if STREAM_METHODS.contains(&method) {
            stream_error(method, error)
        } else {
            error
        }
    })
}

/// Store and cloud calls made by stream door handlers can add internal error
/// codes. Preserve only codes classified for the door method in STREAM_REFUSALS.
fn stream_error(method: &str, error: Value) -> Value {
    if error["error"].as_str().is_some_and(|code| {
        STREAM_REFUSALS
            .iter()
            .any(|row| row.code == code && row.methods.contains(&method))
    }) {
        error
    } else {
        storage(error)
    }
}

/// `invalid_request` for a missing or malformed parameter; `field` names it
/// (dotted for a nested field) and lands in the reply's
/// `detail.field`.
pub(crate) fn invalid_field(field: &str) -> Value {
    json!({"error":"invalid_request","message":format!("parameter {field} is missing or malformed"),"field":field})
}
/// Refuse a method the service does not serve, naming both in the wire reply.
pub(crate) fn unknown_method(service: &str, method: &str) -> Value {
    json!({"error":"invalid_request","message":format!("service {service} does not serve method {method}"),"method":method,"service":service})
}

/// Renders an internal refusal as subc's `ErrorBody`. Fields beyond the code
/// (`field` and `cap` on `too_large`, for example) go under
/// `detail`: `ErrorBody` has no catch-all, so a client decoding it would
/// silently drop them at top level.
/// A string `message` becomes the body's human-readable `message`; without
/// one, the message repeats the code.
pub(crate) fn error_body(error: Value) -> Value {
    let mut fields = match error {
        Value::Object(fields) => fields,
        _ => Default::default(),
    };
    let code = match fields.remove("error") {
        Some(Value::String(code)) => code,
        _ => "unavailable".to_owned(),
    };
    let message = match fields.remove("message") {
        Some(Value::String(message)) => message,
        Some(other) => {
            fields.insert("message".into(), other);
            code.clone()
        }
        None => code.clone(),
    };
    let body = subc_protocol::ErrorBody {
        message,
        code,
        detail: (!fields.is_empty()).then_some(Value::Object(fields)),
    };
    serde_json::to_value(body).unwrap_or(Value::Null)
}

fn execute_inner(state: &EngramState, stream: &str, method: &str, params: &Value) -> Result<Value> {
    // An unknown method is refused before any parameter is read, so a call
    // sent to the wrong service is named as such rather than as a missing
    // parameter of a method this service never had.
    if method == TRANSFER_START && state.hub_cuts.transfer_starts.enabled() {
        return transfer_start::register(state, stream, params);
    }
    if !METHODS.contains(&method) {
        return Err(unknown_method(SERVICE_ID, method));
    }
    if method == CUT_DISCARD_WAITING {
        require_entorhinal(stream)?;
    } else if method.starts_with("cut.") {
        return crate::cut_ops::execute(state, stream, method, params);
    }
    if method == ARCHIVE_PROTECTION {
        require_entorhinal(stream)?;
        if let Some(refusal) = state.absent_store_door_refusal() {
            return Err(refusal);
        }
        if !params.as_object().is_some_and(serde_json::Map::is_empty) {
            return Err(invalid_field("params"));
        }
        let account =
            crate::archive::archive_seal_account(state).map_err(|_| refusal("unavailable"))?;
        let protection = if account.is_some() {
            "account_keys"
        } else {
            "password_required"
        };
        return Ok(json!({"protection":protection}));
    }
    if let Some(refusal) = state.absent_store_door_refusal() {
        return Err(refusal);
    }
    let session_ref = EngramState::session_ref(params).map_err(|_| invalid_field("sessionRef"))?;
    if matches!(method, COVER | CHECKPOINT | TRIM)
        && state.session_verification_pending(session_ref)
    {
        return Err(refusal("lease_acquiring"));
    }
    match method {
        "session.admit" => {
            let from = number(params, "fromOffset")?;
            let encoded = params["bytes"]
                .as_str()
                .ok_or_else(|| invalid_field("bytes"))?;
            if encoded.len() > MAX_CALL_BYTES * 2 {
                return Err(json!({"error":"record_too_large","cap":MAX_CALL_BYTES}));
            }
            if encoded.len() > stored_payload_cap(stream) * 2 {
                return Err(json!({"error":"record_too_large","cap":stored_payload_cap(stream)}));
            }
            let bytes = crate::hex_decode(encoded).ok_or_else(|| invalid_field("bytes"))?;
            if !has_old_container(state, session_ref)?
                && state.session_verification_pending(session_ref)
            {
                return Err(refusal("lease_acquiring"));
            }
            match admit_locally(state, session_ref, stream, from, &bytes) {
                Ok(Some(reply)) => return Ok(reply),
                Ok(None) => {}
                Err(refused) if refused["error"] == "offset_mismatch" => {
                    return Err(place::wrong_offset(state, session_ref, stream, refused))
                }
                Err(refused) => return Err(refused),
            }
            // Acquiring or resuming the lease is cloud work on the lease, so
            // it takes the upload lane like every other lease driver and may
            // wait for a writer pass. Only this path can.
            let lane = state.session_lane_for(session_ref);
            let guard = lane
                .lock_for_door()
                .map_err(storage)?
                .ok_or_else(|| refusal("lease_acquiring"))?;
            let access = LeaseAccess::Admit(None, place::module_of(stream));
            writable_using(state, session_ref, access, Some(&guard))?;
            admit_locally(state, session_ref, stream, from, &bytes)?
                .ok_or_else(|| refusal("lease_unavailable"))
        }
        // Local store reads only: never the writer, never the upload lane, so
        // it answers while an upload of this session is in flight. Unlike
        // session.cover, it does not flush.
        "session.offsets" => offsets(state, session_ref, stream),
        STATUS => place::status(state, session_ref, stream),
        "session.digest" => digest(state, session_ref, stream, params),
        "session.cover" => {
            // Local-only coverage never waits for a writer or contacts the cloud.
            if has_old_container(state, session_ref)? {
                return offset_reply(state, session_ref, stream, false);
            }
            if let Some(store) = state.store.as_ref() {
                if !store
                    .session_has_finished_cloud_copy(session_ref)
                    .map_err(storage)?
                {
                    // Read-back has the upload lane, but none of the new head
                    // can count as coverage while the intent is open.
                    return offsets(state, session_ref, stream);
                }
            }
            let Some(ks) = checked_enrollment(state)? else {
                return offset_reply(state, session_ref, stream, false);
            };
            // Modules call this by themselves, so it uploads only when Engram may
            // upload by itself. Otherwise it says how far the cloud has got,
            // without waiting for a pass that is just being stopped.
            if state.upload_gate().hold(ks.account_id).is_some() {
                return offsets(state, session_ref, stream);
            }
            let lane = state.session_lane_for(session_ref);
            let _lane = lane
                .lock_for_door()
                .map_err(storage)?
                .ok_or_else(|| refusal("lease_acquiring"))?;
            if has_old_container(state, session_ref)? {
                return offset_reply(state, session_ref, stream, false);
            }
            let Some(ks) = checked_enrollment(state)? else {
                return offset_reply(state, session_ref, stream, false);
            };
            // Again under the lane: this may have waited there for long.
            if state.upload_gate().hold(ks.account_id).is_some() {
                return offsets(state, session_ref, stream);
            }
            // An idle release happens only once every admitted byte is in the
            // cloud, and any later admit re-takes the lease first, so an
            // idle-released session is already covered: answer from local
            // offsets without re-taking the lease.
            let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
            if let Some(row) = store.get_lease_state(session_ref).map_err(storage)? {
                if crate::idle_released(store, &row).map_err(storage)? {
                    return offset_reply(state, session_ref, stream, true);
                }
            } else if store.container_given_up(session_ref).map_err(storage)? {
                // Uploading nothing would only create the container again.
                return offset_reply(state, session_ref, stream, true);
            }
            if !store
                .session_has_local_state(session_ref)
                .map_err(storage)?
            {
                return offset_reply(state, session_ref, stream, true);
            }
            let target = state
                .session_door_cloud_target(&ks)
                .map_err(|_| refusal("lease_unavailable"))?
                .with_upload_stop(state.upload_stop(ks.account_id));
            match state.drive_session_writer(&target, &ks, session_ref, false) {
                Err((code, _)) if code == crate::backup_app::STEPPED_ASIDE_CODE => {}
                result => {
                    result.map_err(route_error)?;
                }
            }
            offsets(state, session_ref, stream)
        }
        "session.read" => read(state, session_ref, stream, params),
        "session.checkpoint" => checkpoint(state, session_ref, stream, params),
        "session.trim" => trim(state, session_ref, stream, params),
        DISCARD => discard(state, session_ref, stream, DISCARD),
        CUT_DISCARD_WAITING => {
            let module = params["module"]
                .as_str()
                .filter(|&id| {
                    id != "entorhinal"
                        && subc_protocol::module_id::module_id_path_hazard(id).is_ok()
                })
                .ok_or_else(|| invalid_field("module"))?;
            discard(
                state,
                session_ref,
                &reserved_stream(module)?,
                CUT_DISCARD_WAITING,
            )
        }
        _ => Err(unknown_method(SERVICE_ID, method)),
    }
}

fn copy_range(
    record: &session::records::Record,
    stream: &str,
    from: u64,
    limit: usize,
    out: &mut Vec<u8>,
) {
    if record.stream != stream || out.len() == limit {
        return;
    }
    let end = record.offset + record.bytes.len() as u64;
    let next = from + out.len() as u64;
    if next >= record.offset && next < end {
        let start = (next - record.offset) as usize;
        let count = (limit - out.len()).min(record.bytes.len() - start);
        out.extend_from_slice(&record.bytes[start..start + count]);
    }
}

/// Copy a stream's held bytes through `through` (zero reads nothing). Start at
/// the first unfilled offset so a verified cloud prefix can join a local suffix.
///
/// A seq the store does not hold contributes nothing and is never an error: a
/// completed fold deletes the seqs below its retention floor, and the WAL
/// watermark also counts seqs uploaded from elsewhere. `copy_range` only
/// extends `out` contiguously, so a missing seq leaves `out` short and the
/// caller reads the rest from the cloud. WAL reads are slab-bounded: no read
/// allocates the container's backlog.
fn copy_held_wal(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    position: &engram_store::SessionReadPosition,
    stream: &str,
    from: u64,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    let mut decoded = Ok(());
    let indexed = store
        .visit_indexed_session_wal_page_at(
            session_ref,
            Some(position.generation),
            position.through,
            stream,
            from.saturating_add(out.len() as u64)..from.saturating_add(limit as u64),
            |raw| match session::records::decode(&raw) {
                Ok(records) => {
                    for record in &records {
                        copy_range(record, stream, from, limit, out);
                    }
                    out.len() < limit
                }
                Err(error) => {
                    decoded = Err(storage(error));
                    false
                }
            },
        )
        .map_err(storage)?;
    if indexed {
        return decoded;
    }
    let Some((first, last)) = store
        .session_wal_held_range_at(session_ref, Some(position.generation))
        .map_err(storage)?
    else {
        return Ok(());
    };
    for seq in first..=last.min(position.through) {
        let Some(raw) = store
            .read_held_session_wal_at(session_ref, Some(position.generation), seq)
            .map_err(storage)?
        else {
            continue;
        };
        for record in session::records::decode(&raw).map_err(storage)? {
            copy_range(&record, stream, from, limit, out);
        }
        if out.len() == limit {
            break;
        }
    }
    Ok(())
}

fn read(state: &EngramState, session_ref: [u8; 16], stream: &str, params: &Value) -> Result<Value> {
    let from = number(params, "fromOffset")?;
    let limit = usize::try_from(number(params, "limit")?).map_err(|_| invalid_field("limit"))?;
    if limit > MAX_CALL_BYTES {
        return Err(json!({"error":"record_too_large","cap":MAX_CALL_BYTES}));
    }
    if let Some(id) = params.get("cutId") {
        let id = id
            .as_str()
            .and_then(engram_core::wire_hex::decode)
            .ok_or_else(|| invalid_field("cutId"))?;
        let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
        if !store.session_cut_is_hub(id).map_err(storage)? {
            return Err(refusal("cut_not_published"));
        }
        use crate::hub_cut_jobs::{self, takeover};
        return match store.hub_takeover(id).map_err(storage)? {
            Some(job) => takeover::read(store, &job, session_ref, stream, from, limit),
            None => hub_cut_jobs::read_source(state, store, id, session_ref, stream, from, limit)
                .map_err(|error| {
                    if error["error"] == "not_found" {
                        refusal("cut_not_published")
                    } else {
                        error
                    }
                }),
        };
    }
    read_range(state, session_ref, stream, from, limit)
}
/// A stream's read floor and the SHA-256 state after its bytes
/// `[0, floor)`. Bytes below the floor may no longer exist anywhere.
struct Floor {
    offset: u64,
    prefix: engram_core::session_index::RunningSha256,
}

impl Floor {
    fn midstate(&self) -> Value {
        json!({
            "chaining": crate::hex_bytes(&self.prefix.chaining_value()),
            "tail": crate::hex_bytes(self.prefix.tail()),
        })
    }

    fn zero() -> Self {
        Self {
            offset: 0,
            prefix: engram_core::session_index::RunningSha256::new(),
        }
    }

    fn of(streams: &[engram_core::commit::SessionStream], stream: &str) -> Result<Self> {
        let Some(signed) = streams.iter().find(|s| s.label == stream) else {
            return Ok(Self::zero());
        };
        Self::from_parts(signed.floor, signed.sha_chaining, &signed.sha_tail)
    }

    fn from_parts(offset: u64, chaining: [u8; 32], tail: &[u8]) -> Result<Self> {
        let prefix = engram_core::session_index::RunningSha256::from_parts(chaining, tail, offset)
            .ok_or_else(|| storage("stream floor state is inconsistent"))?;
        Ok(Self { offset, prefix })
    }

    fn refuse_below(&self, from: u64) -> Result<()> {
        if from < self.offset {
            return Err(json!({"error":"below_floor","floor":self.offset}));
        }
        Ok(())
    }
}

fn local_floor(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    stream: &str,
) -> Result<Floor> {
    match store
        .session_stream_read_floor(session_ref, stream)
        .map_err(storage)?
    {
        Some((offset, state)) => Floor::from_parts(offset, state.sha_chaining, &state.sha_tail),
        None => Ok(Floor::zero()),
    }
}

/// Where a cloud read fetches from, with which keys, and the head it reads.
struct CloudHead {
    target: crate::cloud::CloudTarget,
    ks: crate::keystore::Keystore,
    cache: Option<session::read_cache::ReadCache>,
    body: engram_core::cloud::token::TokenBody,
}

/// The session's current cloud head, or `None` when it has none.
fn cloud_head(state: &EngramState, session_ref: [u8; 16]) -> Result<Option<CloudHead>> {
    #[cfg(test)]
    if let Some((target, ks, body)) = TEST_CLOUD.with(|c| c.borrow().as_ref().map(|c| c())) {
        let mut cache = read_cache(state, &ks, session_ref).map_err(route_error)?;
        if let Some(cap) = TEST_READ_CACHE_CAP.get() {
            cache = cache.with_cap(cap);
        }
        return Ok(body.map(|body| CloudHead {
            target,
            ks,
            cache: Some(cache),
            body,
        }));
    }
    let Some(ks) = checked_enrollment(state)? else {
        return Ok(None);
    };
    let target = state
        .session_door_cloud_target(&ks)
        .map_err(|_| refusal("lease_unavailable"))?;
    let cache = read_cache(state, &ks, session_ref).map_err(route_error)?;
    let token = crate::read_current_session_token_cached(
        &target,
        &ks,
        session_ref,
        Some(&cache),
        crate::ObjectReadCaller::SessionRead,
    )
    .map_err(storage)?;
    Ok(token.map(|(_, token)| CloudHead {
        target,
        ks,
        cache: Some(cache),
        body: token.body,
    }))
}

fn read_range(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    limit: usize,
) -> Result<Value> {
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    // A switch during a local page or a cloud fetch invalidates the whole
    // attempt, including any refusal computed from the old copy's bounds.
    for _ in 0..2 {
        let position = store
            .session_read_position(session_ref, stream)
            .map_err(storage)?;
        let result = read_range_at(state, store, session_ref, stream, from, limit, &position);
        if store
            .session_history_generation(session_ref)
            .map_err(storage)?
            == position.generation
        {
            return result;
        }
    }
    Err(refusal("unavailable"))
}

fn read_range_at(
    state: &EngramState,
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    limit: usize,
    position: &engram_store::SessionReadPosition,
) -> Result<Value> {
    // Even when this device still has the bytes, its local floor bounds reads.
    // A cloud replay also checks the floor signed in the commit it reads.
    if let Some((floor, state)) = &position.floor {
        Floor::from_parts(*floor, state.sha_chaining, &state.sha_tail)?.refuse_below(from)?;
    }
    if position.old_container {
        let end = position.end;
        if from > end {
            return Err(json!({"error":"offset_out_of_range","streamEnd":end}));
        }
        let to = end.min(from.saturating_add(limit as u64));
        let bytes = store
            .read_isolated_session_range(session_ref, stream, position, from..to, |seqs| {
                crate::hub_cut_jobs::source::read_old_container_records(
                    state,
                    session_ref,
                    stream,
                    seqs,
                )
            })
            .map_err(|_| refusal("unavailable"))?;
        return Ok(
            json!({"bytes":crate::hex_bytes(&bytes),"fromOffset":from,"endOffset":to,"streamEnd":end}),
        );
    }
    let mut end = position.end;
    let mut bytes = Vec::new();
    copy_held_wal(
        store,
        session_ref,
        position,
        stream,
        from,
        limit,
        &mut bytes,
    )?;
    let requested = end.saturating_sub(from).min(limit as u64) as usize;
    if bytes.len() != requested
        || (position.through == 0 && end == 0)
        || (from > end && checked_enrollment(state)?.is_some())
    {
        if let Some(head) = cloud_head(state, session_ref)? {
            // The floor check and the read both use this one commit. If the
            // read has to replay the history, `visit_records` reads the same
            // reference again, and authenticating it against the token's
            // commit hash makes it the same snapshot.
            let commit = head
                .body
                .folded_commit
                .as_ref()
                .map(|reference| {
                    session::state::read_authenticated_commit(
                        &head.target,
                        &head.ks,
                        reference,
                        head.cache.as_ref(),
                        crate::ObjectReadCaller::SessionRead,
                    )
                })
                .transpose()
                .map_err(storage)?;
            let floor = match &commit {
                Some(engram_core::commit::DecodedSessionCommit::V2(signed)) => {
                    Floor::of(&signed.body.streams, stream)?
                }
                _ => Floor::zero(),
            };
            let (cloud_from, mut cloud_bytes) = if from < floor.offset {
                let local_start = position.floor.as_ref().map_or(0, |(floor, _)| *floor);
                let Some(engram_core::commit::DecodedSessionCommit::V2(signed)) = &commit else {
                    return Err(refusal("unavailable"));
                };
                let kept = signed
                    .body
                    .streams
                    .iter()
                    .find(|signed| signed.label == stream);
                if !kept
                    .map(|signed| {
                        store.session_has_confirmed_split_start(session_ref, local_start, signed)
                    })
                    .transpose()
                    .map_err(storage)?
                    .unwrap_or(false)
                {
                    floor.refuse_below(from)?;
                }
                // The local read starts at `from` and stops at the first
                // gap. Keep only the bytes before the signed start; the
                // cloud replay continues from that byte.
                let prefix = (floor.offset - from).min(limit as u64) as usize;
                if bytes.len() < prefix {
                    return Err(refusal("unavailable"));
                }
                bytes.truncate(prefix);
                (floor.offset, bytes)
            } else {
                (from, Vec::new())
            };
            let cloud_end = session::state::visit_stream_range(
                &head.target,
                &head.ks,
                &head.body,
                commit.as_ref(),
                stream,
                cloud_from..from.saturating_add(limit as u64),
                head.cache.as_ref(),
                crate::ObjectReadCaller::SessionRead,
                |record| copy_range(record, stream, from, limit, &mut cloud_bytes),
            )
            .map_err(storage)?;
            end = end.max(cloud_end);
            // Reads without a cut ID can include offline appends.
            copy_held_wal(
                store,
                session_ref,
                position,
                stream,
                from,
                limit,
                &mut cloud_bytes,
            )?;
            bytes = cloud_bytes;
        }
    }
    if from > end {
        return Err(json!({"error":"offset_out_of_range","streamEnd":end}));
    }
    if bytes.len() as u64 != end.saturating_sub(from).min(limit as u64) {
        return Err(refusal("unavailable"));
    }
    Ok(
        json!({"bytes":crate::hex_bytes(&bytes),"fromOffset":from,"endOffset":from+bytes.len() as u64,"streamEnd":end}),
    )
}

fn bound_stream(state: &EngramState, frame: &subc_protocol::Frame) -> Result<String> {
    let binding = state
        .session_routes
        .lock()
        .ok()
        .and_then(|routes| routes.get(&frame.header.channel).cloned())
        .filter(|binding| binding.epoch == frame.header.epoch)
        .ok_or_else(|| refusal("caller_forbidden"))?;
    stream(binding.principal.as_ref(), binding.scoped)
}

pub(crate) fn record_recovery_refusal(
    state: &EngramState,
    frame: &subc_protocol::Frame,
    code: &str,
) {
    if let Ok(request) = serde_json::from_slice::<crate::ManagementRequest>(&frame.body) {
        if let Some(method) = metrics::Method::parse(&request.method) {
            let label = bound_stream(state, frame).ok();
            let call = state.session_door_metrics.begin(method, label.as_deref());
            state.session_door_metrics.refused(call, code);
        }
    }
}

pub async fn serve(
    frame: subc_protocol::Frame,
    writer: &tokio::sync::mpsc::Sender<subc_protocol::Frame>,
    state: &std::sync::Arc<EngramState>,
) -> std::result::Result<(), crate::ModuleError> {
    let request = serde_json::from_slice::<crate::ManagementRequest>(&frame.body).ok();
    let mut call = None;
    let result = match request {
        Some(request) => {
            let label = bound_stream(state, &frame);
            if let Some(method) = metrics::Method::parse(&request.method) {
                call = Some(
                    state
                        .session_door_metrics
                        .begin(method, label.as_deref().ok()),
                );
            }
            match label {
                Ok(label) if fragments::METHODS.contains(&request.method.as_str()) => {
                    fragments::execute(state, &label, &request.method, &request.params).await
                }
                Ok(label) => {
                    let state = std::sync::Arc::clone(state);
                    tokio::task::spawn_blocking(move || {
                        execute(&state, &label, &request.method, &request.params)
                    })
                    .await
                    .map_err(|e| crate::ModuleError::Message(e.to_string()))?
                }
                Err(error) => Err(error),
            }
        }
        None => Err(refusal("caller_forbidden")),
    };
    let (ty, body) = match result {
        Ok(value) => (subc_protocol::FrameType::Response, json!({"result":value})),
        Err(error) => (subc_protocol::FrameType::Error, error_body(error)),
    };
    let crate::reply::EncodedReply {
        ty,
        bytes,
        size_refusal,
    } = crate::reply::body_with_refusal(ty, &body)?;
    if let Some(call) = call {
        if let Some(code) = size_refusal.or_else(|| body["code"].as_str()) {
            state.session_door_metrics.refused(call, code);
        }
    }
    let reply = subc_protocol::Frame::build_with_version(
        frame.header.ver,
        ty,
        frame.header.flags,
        frame.header.channel,
        frame.header.epoch,
        frame.header.corr,
        bytes,
    )
    .map_err(|e| crate::ModuleError::Message(e.to_string()))?;
    crate::send(writer, reply).await
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) mod discard_samples {
        include!("session_door/discard_samples.rs");
    }
    mod discard_waiting_tests {
        include!("session_door/discard_waiting_tests.rs");
    }
    mod offsets_watch_tests {
        include!("session_door/offsets_watch_tests.rs");
    }
    mod range_read;
    use super::*;
    pub(crate) fn local_fixture() -> (session::TestDirectory, EngramState) {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id).unwrap();
        let unique = crate::hex16(&id);
        let dir = session::TestDirectory(std::env::temp_dir().join(format!("door-{unique}")));
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = engram_store::EngramStore::open(&cortexkit_store_types::StorageDescriptor {
            module_id: unique,
            storage_namespace: "engram".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: dir.0.join("store.db").to_string_lossy().into(),
            },
        })
        .unwrap();
        let state = EngramState {
            store: Some(store),
            connection_file_path: dir.0.join("connection.json"),
            keystore: Some(crate::keystore::KeystoreFile::new(&dir.0)),
            ..Default::default()
        };
        (dir, state)
    }
    fn fixture() -> (session::TestDirectory, EngramState) {
        let (dir, state) = local_fixture();
        state.keystore.as_ref().unwrap().enroll_for_test();
        (dir, state)
    }
    fn active(state: &EngramState, id: [u8; 16]) {
        crate::test_support::activate_session_lease(state, id);
    }
    fn params(id: [u8; 16], from: u64, bytes: &[u8]) -> Value {
        json!({"sessionRef":crate::hex16(&id),"fromOffset":from,"bytes":crate::hex_bytes(bytes)})
    }

    #[test]
    fn discard_without_cloud_only_empties_the_callers_stream() {
        let (_dir, state) = local_fixture();
        let id = [41; 16];
        let prefix = [0x61; 137];
        let request = json!({"sessionRef":crate::hex16(&id),"stream":T});
        assert_eq!(
            execute(&state, S, DISCARD, &request).unwrap(),
            json!({"floor":0})
        );
        admit(&state, id, S, 0, &prefix);
        admit(&state, id, T, 0, b"other module");
        for _ in 0..2 {
            assert_eq!(
                execute(&state, S, DISCARD, &request).unwrap(),
                json!({"floor":137})
            );
        }
        let read = |stream, from| {
            execute(
                &state,
                stream,
                READ,
                &json!({"sessionRef":crate::hex16(&id),"fromOffset":from,"limit":128}),
            )
        };
        let error = read(S, 0).unwrap_err();
        assert_eq!(error["error"], "below_floor");
        assert_eq!(error["floor"], 137);
        assert_eq!(read(S, 137).unwrap()["bytes"], "");
        assert_eq!(
            read(T, 0).unwrap()["bytes"],
            crate::hex_bytes(b"other module")
        );
        admit(&state, id, S, 137, b"tail");
        let mut whole = prefix.to_vec();
        whole.extend(b"tail");
        let digest = state
            .store
            .as_ref()
            .unwrap()
            .session_stream_digest(id, S, 141)
            .unwrap()
            .unwrap();
        assert_eq!(digest.digest, sha256(&whole));
    }

    #[test]
    fn discard_refuses_a_cut_then_discards_a_handed_off_copy_without_cloud() {
        let (_dir, state) = fixture();
        let id = [42; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"bytes");
        let request = json!({"sessionRef":crate::hex16(&id)});
        let store = state.store.as_ref().unwrap();
        let cut = [43; 16];
        let item = engram_core::cut::CutItem {
            session_ref: id,
            stream: S.into(),
            end_offset: 5,
            digest: sha256(b"bytes"),
        };
        assert!(matches!(
            store.seal_session_cut(cut, &[item], [2; 16]).unwrap(),
            engram_store::CutOutcome::Row(_)
        ));
        let server = crate::cloud::object_test_server::Server::new();
        let _cloud = use_cloud(&server, None);
        assert_eq!(
            documented_code(DISCARD, execute(&state, S, DISCARD, &request).unwrap_err()),
            "trim_cut_reserved"
        );
        assert!(store.session_stream_read_floor(id, S).unwrap().is_none());
        store
            .resolve_session_cut(cut, engram_store::CutState::Published, None)
            .unwrap();
        assert!(matches!(
            store.start_cut_handoff(cut).unwrap(),
            engram_store::CutOutcome::Row(_)
        ));
        assert_eq!(
            documented_code(DISCARD, execute(&state, S, DISCARD, &request).unwrap_err()),
            "trim_cut_reserved",
            "the final handoff fold may still need this WAL"
        );
        lease(&state, id, LeaseState::Inactive);
        store
            .advance_cut_move(cut, false, id, "in_progress", "released")
            .unwrap();
        assert_eq!(
            execute(&state, S, DISCARD, &request).unwrap(),
            json!({"floor":5})
        );
        assert!(!store.prune_session_discard_batch(id, S).unwrap());
        assert!(store.session_wal_page(id, 1, 10).unwrap().is_empty());
        assert!(server.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn a_parked_session_waits_for_its_next_check_and_then_says_so() {
        let (_dir, state) = fixture();
        let id = [86; 16];
        active(&state, id);
        lease(&state, id, LeaseState::Parked);
        let admit = || execute(&state, S, ADMIT, &params(id, 0, b"x")).unwrap_err();
        assert_eq!(documented_code(ADMIT, admit()), "lease_acquiring");
        // Checked again under this state of the account, and it failed.
        let head = state.enrollment().unwrap().control_head;
        state.session_lane_for(id).note_parked(head);
        assert_eq!(
            admit(),
            json!({"error":"lease_not_writable","state":"Parked"})
        );
        // The account has changed since then.
        state.session_lane_for(id).note_parked([0xEE; 32]);
        assert_eq!(documented_code(ADMIT, admit()), "lease_acquiring");
    }

    #[test]
    fn local_admit_and_cover_need_neither_a_lease_nor_the_upload_lane() {
        let (_dir, state) = local_fixture();
        let id = [84; 16];
        let request = json!({"sessionRef":crate::hex16(&id)});
        assert_eq!(
            execute(&state, S, COVER, &request).unwrap(),
            json!({"durableOffset":0,"cloudOffset":0,"cloudBackup":false})
        );
        let store = state.store.as_ref().unwrap();
        assert!(!store.session_has_local_state(id).unwrap());
        assert_eq!(
            answered_while_lane_held(&state, id, |state| {
                execute(state, S, ADMIT, &params(id, 0, b"abc"))
            })
            .expect("local admission waited for the upload lane")
            .unwrap(),
            json!({"durableOffset":3,"cloudOffset":0})
        );
        let expected = json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":false});
        assert_eq!(execute(&state, S, OFFSETS, &request).unwrap(), expected);
        assert_eq!(
            answered_while_lane_held(&state, id, |state| execute(state, S, COVER, &request))
                .expect("local cover waited for the upload lane")
                .unwrap(),
            expected
        );
        assert_eq!(store.locally_held_containers().unwrap(), vec![id]);
        assert!(store.get_lease_state(id).unwrap().is_none());
    }

    #[test]
    fn local_admit_cannot_cross_an_enrollment_install() {
        let (_dir, state) = local_fixture();
        let id = [105; 16];
        let store = state.store.as_ref().unwrap();
        let kf = state.keystore.as_ref().unwrap();
        let (admitted, wal_at_install) = std::thread::scope(|scope| {
            let (paused_tx, paused_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            let state = &state;
            let admit = scope.spawn(move || {
                ADMIT_BEFORE_APPEND.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        paused_tx.send(()).unwrap();
                        resume_rx.recv().unwrap();
                    }));
                });
                execute(state, S, ADMIT, &params(id, 0, b"abc"))
            });
            paused_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();

            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            let (installed_tx, installed_rx) = std::sync::mpsc::channel();
            scope.spawn(move || {
                crate::keystore::ENROLL_BEFORE_COMMIT.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || ready_tx.send(()).unwrap()));
                });
                kf.enroll_for_test();
                installed_tx
                    .send(store.session_wal_watermark(id).unwrap())
                    .unwrap();
            });
            let ready = ready_rx.recv_timeout(std::time::Duration::from_secs(10));
            // If installation is not fenced, it can finish while the append
            // is paused and observe a WAL without the admitted record.
            let early_install = ready
                .is_ok()
                .then(|| {
                    installed_rx
                        .recv_timeout(std::time::Duration::from_secs(1))
                        .ok()
                })
                .flatten();
            resume_tx.send(()).unwrap();
            ready.unwrap();
            let admitted = admit.join().unwrap();
            let wal_at_install = early_install.unwrap_or_else(|| {
                installed_rx
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .unwrap()
            });
            (admitted, wal_at_install)
        });
        let retry_at = match admitted {
            Ok(_) => {
                assert_eq!(
                    wal_at_install, 1,
                    "local authority admitted a record after enrollment was active"
                );
                3
            }
            Err(error) => {
                assert_eq!(error["error"], "unavailable");
                assert_eq!(store.session_wal_watermark(id).unwrap(), 0);
                0
            }
        };
        assert_eq!(
            execute(&state, S, ADMIT, &params(id, retry_at, b"d")).unwrap_err()["error"],
            "lease_unavailable"
        );
    }

    #[test]
    fn participant_door_distinguishes_purged_and_unreadable_enrollment() {
        let (dir, state) = fixture();
        let id = [100; 16];
        let request = json!({"sessionRef":crate::hex16(&id),"start":0,"end":3,"floor":0});
        let store = state.store.as_ref().unwrap();
        state
            .keystore
            .as_ref()
            .unwrap()
            .mark_cloud_purged()
            .unwrap();
        assert_eq!(
            execute(&state, S, ADMIT, &params(id, 0, b"abc")).unwrap(),
            json!({"durableOffset":3,"cloudOffset":0})
        );
        let local = json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":false});
        for method in [OFFSETS, COVER] {
            assert_eq!(execute(&state, S, method, &request).unwrap(), local);
        }
        for method in [CHECKPOINT, TRIM] {
            assert_eq!(
                execute(&state, S, method, &request).unwrap_err()["error"],
                "cloud_backup_off"
            );
        }
        assert!(store.get_lease_state(id).unwrap().is_none());

        std::fs::write(dir.0.join("keystore.json"), b"unreadable enrollment").unwrap();
        assert_eq!(
            execute(&state, S, ADMIT, &params(id, 3, b"d")).unwrap_err()["error"],
            "unavailable"
        );
        for method in [OFFSETS, COVER, CHECKPOINT, TRIM] {
            assert_eq!(
                execute(&state, S, method, &request).unwrap_err()["error"],
                "unavailable",
                "{method}"
            );
        }
        assert_eq!(store.session_wal_watermark(id).unwrap(), 1);
    }

    #[test]
    fn unenrolled_health_reports_live_sessions_are_saved_locally_only() {
        let (_dir, state) = local_fixture();
        let id = [101; 16];
        admit(&state, id, S, 0, b"abc");
        state.refresh_startup_health_cache();
        let (status, detail, _) = state.health_report();
        assert!(matches!(status, crate::HealthStatus::Ok), "{detail}");
        assert_eq!(detail, "Sessions are saved locally only.");
    }

    #[test]
    fn promoted_local_floor_bounds_reads_and_digest_but_is_not_cloud_coverage() {
        let (_dir, state) = fixture();
        let id = [102; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"abc");
        admit(&state, id, S, 3, b"def");
        let store = state.store.as_ref().unwrap();
        prune_wal_below(&state, id, 2, 2);
        store.wipe_backup_plane().unwrap();
        assert!(store.session_floor_is_local_only(id, S).unwrap());

        let request = json!({"sessionRef":crate::hex16(&id)});
        assert_eq!(
            execute(&state, S, OFFSETS, &request).unwrap(),
            json!({"durableOffset":6,"cloudOffset":0,"cloudBackup":true})
        );
        let read = |from| {
            execute(
                &state,
                S,
                "session.read",
                &json!({"sessionRef":crate::hex16(&id),"fromOffset":from,"limit":3}),
            )
        };
        let below = read(0).unwrap_err();
        assert_eq!(below["error"], "below_floor");
        assert_eq!(below["floor"], 3);
        assert_eq!(read(3).unwrap()["bytes"], crate::hex_bytes(b"def"));
        let digest = execute(&state, S, DIGEST, &request).unwrap();
        assert_eq!(digest["floor"], 3);
        assert_eq!(digest["digest"], crate::hex_bytes(&sha256(b"abcdef")));
    }

    #[test]
    fn cover_with_admitted_bytes_still_requires_cloud() {
        let (_dir, state) = fixture();
        let id = [85; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"abc");
        let request = json!({"sessionRef":crate::hex16(&id)});
        for stream in [S, T] {
            assert_eq!(
                execute(&state, stream, COVER, &request).unwrap_err()["error"],
                "lease_unavailable",
                "history in any stream still needs the writer's cloud target"
            );
        }
        assert_eq!(
            execute(&state, S, OFFSETS, &request).unwrap(),
            json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":true})
        );
    }

    #[test]
    fn principal_label_and_scope_are_checked_before_storage() {
        assert_eq!(
            stream(Some(&Principal::Direct), false).unwrap_err()["error"],
            "caller_forbidden"
        );
        let principal = Principal::Reserved {
            module_id: "mc".into(),
        };
        assert_eq!(
            stream(Some(&principal), true).unwrap_err()["error"],
            "caller_forbidden"
        );
        assert_eq!(stream(Some(&principal), false).unwrap(), "reserved:mc");
        let long = Principal::Reserved {
            module_id: "x".repeat(56),
        };
        assert_eq!(
            stream(Some(&long), false).unwrap_err(),
            json!({"error":"stream_label_too_long","cap":64})
        );
    }

    #[test]
    fn oversized_admission_does_not_acquire_or_append() {
        let (_dir, state) = fixture();
        let id = [8; 16];
        let error = execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 0, &vec![0; MAX_CALL_BYTES + 1]),
        )
        .unwrap_err();
        assert_eq!(error["error"], "record_too_large");
        assert_eq!(error["cap"], 1_048_576);
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .get_lease_state(id)
            .unwrap()
            .is_none());
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .session_wal_watermark(id)
                .unwrap(),
            0
        );
    }

    #[test]
    fn oversized_admission_is_refused_even_during_verification() {
        let (_dir, state) = fixture();
        let id = [8; 16];
        let lane = state.session_lane_for(id);
        let guard = lane.lock().unwrap();
        let _verifying = guard.begin_verification();
        let error = execute(
            &state,
            "reserved:mc",
            ADMIT,
            &params(id, 0, &vec![0; MAX_CALL_BYTES + 1]),
        )
        .unwrap_err();
        assert_eq!(error, json!({"error":"record_too_large","cap":1048576}));
    }

    #[test]
    fn largest_door_calls_fit_daemon_json_body() {
        const MAX_JSON_BODY_BYTES: usize = 4_194_283;
        let (_dir, state) = fixture();
        let id = [9; 16];
        active(&state, id);
        let label = format!("reserved:{}", "x".repeat(55));
        assert_eq!(label.len(), 64);
        let mut admission = params(id, 0, &vec![0xff; MAX_CALL_BYTES]);
        // A supplied stream is ignored in favor of the attested caller label,
        // but still occupies space if a producer includes it on the wire.
        admission["stream"] = json!(label);
        let mut request = json!({"method":"session.admit","params":admission});
        request["params"]["fromOffset"] = json!(u64::MAX);
        let wire = serde_json::to_vec(&request).unwrap();
        assert!(
            wire.len() < MAX_JSON_BODY_BYTES,
            "admit JSON exceeds daemon body limit: {}",
            wire.len()
        );
        request["params"]["fromOffset"] = json!(0);
        let request: crate::ManagementRequest = serde_json::from_value(request).unwrap();
        execute(&state, &label, &request.method, &request.params).unwrap();
        let mut reply = execute(
            &state,
            &label,
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":0,"limit":MAX_CALL_BYTES}),
        )
        .unwrap();
        assert_eq!(reply["bytes"].as_str().unwrap().len(), MAX_CALL_BYTES * 2);
        // Include the optional cut digest and maximum-width numeric fields.
        reply["digest"] = json!("f".repeat(64));
        reply["floor"] = json!(u64::MAX);
        // A SHA-256 tail is shorter than one 64-byte block.
        reply["midstate"] = json!({"chaining":"f".repeat(64),"tail":"f".repeat(126)});
        for field in ["fromOffset", "endOffset", "streamEnd"] {
            reply[field] = json!(u64::MAX);
        }
        let wire = serde_json::to_vec(&json!({"result":reply})).unwrap();
        assert!(
            wire.len() < MAX_JSON_BODY_BYTES,
            "read JSON exceeds daemon body limit: {}",
            wire.len()
        );
    }

    #[test]
    fn oversized_read_is_refused_before_storage_for_every_stream() {
        let state = EngramState::default();
        for label in ["reserved:mc".to_owned(), "x".repeat(64)] {
            let error = execute(
                &state,
                &label,
                "session.read",
                &json!({
                    "sessionRef":crate::hex16(&[0; 16]), "fromOffset":0, "limit":1_048_577
                }),
            )
            .unwrap_err();
            assert_eq!(error, json!({"error":"record_too_large","cap":1_048_576}));
        }
    }

    #[test]
    fn byte_ranges_ignore_record_boundaries_and_other_principals() {
        let (_dir, state) = fixture();
        let id = [4; 16];
        active(&state, id);
        execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 0, b"one\npar"),
        )
        .unwrap();
        execute(
            &state,
            "reserved:broca",
            "session.admit",
            &params(id, 0, b"secret"),
        )
        .unwrap();
        let admitted = execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 7, b"tial\n\0\xff"),
        )
        .unwrap();
        assert_eq!(admitted, json!({"durableOffset":14,"cloudOffset":0}));
        let other = execute(
            &state,
            "reserved:broca",
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":0,"limit":64}),
        )
        .unwrap();
        assert_eq!(other["bytes"], crate::hex_bytes(b"secret"));
        let read = execute(&state,"reserved:mc","session.read", &json!({"sessionRef":crate::hex16(&id),"fromOffset":5,"limit":6,"stream":"reserved:broca"})).unwrap();
        assert_eq!(
            read,
            json!({"bytes":crate::hex_bytes(b"artial"),"fromOffset":5,"endOffset":11,"streamEnd":14})
        );
        let read = execute(
            &state,
            "reserved:mc",
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":14,"limit":6}),
        )
        .unwrap();
        assert_eq!(read["bytes"], "");
        let server = crate::cloud::object_test_server::Server::new();
        let _cloud = use_cloud(&server, None);
        let error = execute(
            &state,
            "reserved:mc",
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":15,"limit":6}),
        )
        .unwrap_err();
        assert_eq!(error["error"], "offset_out_of_range");
        let mismatch =
            execute(&state, "reserved:mc", "session.admit", &params(id, 0, b"x")).unwrap_err();
        let body: subc_protocol::ErrorBody = serde_json::from_value(error_body(mismatch)).unwrap();
        assert_eq!(body.code, "offset_mismatch");
        assert_eq!(body.detail.unwrap()["expectedOffset"], 14);
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 2).unwrap();
        assert_eq!(
            offsets(&state, id, "reserved:mc").unwrap()["cloudOffset"],
            7
        );
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 3).unwrap();
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 1).unwrap();
        assert_eq!(
            offsets(&state, id, "reserved:mc").unwrap()["cloudOffset"],
            14
        );
    }

    /// Delete WAL seqs below `floor` the way a completed fold does.
    fn prune_wal_below(state: &EngramState, id: [u8; 16], floor: u64, last_seq: u64) {
        let store = state.store.as_ref().unwrap();
        let plan = engram_store::WriterFoldPlan {
            kind: engram_store::WriterFoldKind::Fold,
            plane_version: 2,
            confirmed_state: None,
            dropped_entries: Vec::new(),
            written_summaries: Vec::new(),
            bytes_verified: Default::default(),
            next_compaction_seq: None,
            covered_through: 0,
            last_seq,
            retention_floor: floor,
            lease_term: 1,
            account_generation: 1,
            token_seq: 1,
            token_header_hash: [0x51; 32],
            signed_token_header: Vec::new(),
            objects: Vec::new(),
            memberships: Vec::new(),
        };
        store.put_writer_fold_plan(id, &plan, &[]).unwrap();
        store
            .complete_writer_fold_plan(id, plan.token_header_hash)
            .unwrap();
        assert_eq!(
            store.session_wal_held_range(id).unwrap(),
            Some((floor, last_seq))
        );
    }

    #[test]
    fn read_after_fold_pruning_serves_held_seqs_and_sends_pruned_ones_to_the_cloud() {
        let (_dir, state) = fixture();
        let id = [10; 16];
        active(&state, id);
        for (at, record) in [b"aaa", b"bbb", b"ccc", b"ddd"].into_iter().enumerate() {
            execute(
                &state,
                "reserved:mc",
                "session.admit",
                &params(id, at as u64 * 3, record),
            )
            .unwrap();
        }
        prune_wal_below(&state, id, 3, 4);
        let read = |from: u64, limit: u64| {
            execute(
                &state,
                "reserved:mc",
                "session.read",
                &json!({"sessionRef":crate::hex16(&id),"fromOffset":from,"limit":limit}),
            )
        };
        // Bytes in pruned seqs go to the cloud path. This fixture is not
        // enrolled, so that path answers `lease_unavailable`. A seq missing
        // from the local WAL must never surface as a storage error.
        for (from, limit) in [(0, 64), (4, 1), (5, 4)] {
            let error = read(from, limit).unwrap_err();
            assert_eq!(
                error,
                json!({"error":"lease_unavailable"}),
                "read from {from} must fall back to the cloud, not fail on a pruned seq"
            );
        }
        // Bytes wholly inside seqs still held are served from the local WAL.
        assert_eq!(
            read(6, 64).unwrap(),
            json!({"bytes":crate::hex_bytes(b"cccddd"),"fromOffset":6,"endOffset":12,"streamEnd":12})
        );
        assert_eq!(read(7, 4).unwrap()["bytes"], crate::hex_bytes(b"ccdd"));
        assert_eq!(read(12, 6).unwrap()["bytes"], "");
    }

    /// Run `call` on another thread while this thread holds the session's
    /// upload lane, as a writer pass does for its whole cloud upload, and
    /// return what the call answered within ten seconds (`None` if it waited).
    fn answered_while_lane_held(
        state: &EngramState,
        id: [u8; 16],
        call: impl FnOnce(&EngramState) -> Result<Value> + Send,
    ) -> Option<Result<Value>> {
        let lane = state.session_lane_for(id);
        let held = lane.lock().unwrap();
        std::thread::scope(|scope| {
            let (done, answered) = std::sync::mpsc::channel();
            scope.spawn(move || {
                let _ = done.send(call(state));
            });
            let outcome = answered
                .recv_timeout(std::time::Duration::from_secs(10))
                .ok();
            drop(held);
            outcome
        })
    }

    #[test]
    fn admit_does_not_wait_for_a_writer_pass_holding_the_upload_lane() {
        let (_dir, state) = fixture();
        let id = [5; 16];
        active(&state, id);
        execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 0, b"abc"),
        )
        .unwrap();
        let admitted = answered_while_lane_held(&state, id, |state| {
            execute(state, "reserved:mc", "session.admit", &params(id, 3, b"de"))
        })
        .expect("an admit on an active lease waited for the upload lane");
        assert_eq!(
            admitted.unwrap(),
            json!({"durableOffset":5,"cloudOffset":0})
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .session_wal_watermark(id)
                .unwrap(),
            2
        );
    }

    #[test]
    fn offsets_answer_while_a_writer_pass_holds_the_upload_lane() {
        let (_dir, state) = fixture();
        let id = [6; 16];
        active(&state, id);
        execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 0, b"abc"),
        )
        .unwrap();
        execute(
            &state,
            "reserved:broca",
            "session.admit",
            &params(id, 0, b"z"),
        )
        .unwrap();
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 1).unwrap();
        let request = json!({"sessionRef":crate::hex16(&id)});
        let offsets = answered_while_lane_held(&state, id, |state| {
            execute(state, "reserved:mc", "session.offsets", &request)
        })
        .expect("session.offsets waited for the upload lane");
        assert_eq!(
            offsets.unwrap(),
            json!({"durableOffset":3,"cloudOffset":3,"cloudBackup":true})
        );
        assert_eq!(
            execute(&state, "reserved:broca", "session.offsets", &request).unwrap(),
            json!({"durableOffset":1,"cloudOffset":0,"cloudBackup":true}),
            "each caller sees only its own stream"
        );
        assert_eq!(
            execute(&state, "reserved:other", "session.offsets", &request).unwrap(),
            json!({"durableOffset":0,"cloudOffset":0,"cloudBackup":true})
        );
    }

    #[test]
    fn digest_matches_read_bytes_at_durable_and_intermediate_record_ends() {
        use sha2::{Digest, Sha256};
        let (_dir, state) = fixture();
        let id = [31; 16];
        active(&state, id);
        let mut end = 0;
        for bytes in [vec![0x61; 65], vec![0x62; 73], vec![0x63; 9]] {
            admit(&state, id, S, end, &bytes);
            end += bytes.len() as u64;
        }
        admit(&state, id, T, 0, b"another stream");
        let request = json!({"sessionRef":crate::hex16(&id),"stream":T});
        let durable = execute(&state, S, "session.offsets", &request).unwrap()["durableOffset"]
            .as_u64()
            .unwrap();
        assert_eq!(durable, 147);
        for bound in [None, Some(65), Some(138), Some(0)] {
            let mut request = request.clone();
            if let Some(bound) = bound {
                request["end"] = json!(bound);
            }
            let reply = execute(&state, S, DIGEST, &request).unwrap();
            let end = bound.unwrap_or(durable);
            let read = execute(
                &state,
                S,
                "session.read",
                &json!({"sessionRef":crate::hex16(&id),"fromOffset":0,"limit":end}),
            )
            .unwrap();
            let bytes = crate::hex_decode(read["bytes"].as_str().unwrap()).unwrap();
            assert_eq!(bytes.len() as u64, end);
            assert_eq!(reply["end"], end);
            assert_eq!(reply["digest"], crate::hex_bytes(&Sha256::digest(&bytes)));
            assert_eq!(reply["floor"], 0);
            assert_eq!(reply["midstate"], Floor::zero().midstate());
        }
        let empty = execute(&state, S, DIGEST, &json!({"sessionRef":"ff".repeat(16)})).unwrap();
        assert_eq!(
            empty,
            json!({"end":0,"digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","floor":0,
            "midstate":{"chaining":"6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19","tail":""}})
        );
        assert_eq!(
            execute(&state, "reserved:absent", DIGEST, &request).unwrap(),
            empty
        );
    }

    #[test]
    fn digest_answers_without_a_lease_while_the_upload_lane_is_held() {
        let (_dir, state) = fixture();
        let id = [32; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"abc");
        lease(&state, id, LeaseState::Inactive);
        let reply = answered_while_lane_held(&state, id, |state| {
            execute(state, S, DIGEST, &json!({"sessionRef":crate::hex16(&id)}))
        })
        .expect("session.digest waited for the upload lane")
        .expect("session.digest must not require a lease");
        assert_eq!(reply["end"], 3);
        assert_eq!(
            reply["digest"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .get_lease_state(id)
                .unwrap()
                .unwrap()
                .state,
            LeaseState::Inactive
        );
    }

    #[test]
    fn cut_seal_without_receiver_refuses_with_field_detail() {
        let (_dir, state) = fixture();
        let error = execute(
            &state,
            "reserved:entorhinal",
            CUT_SEAL,
            &json!({"cutId":crate::hex16(&[37; 16]),"items":[]}),
        )
        .unwrap_err();
        let body: subc_protocol::ErrorBody = serde_json::from_value(error_body(error)).unwrap();
        assert_eq!(body.code, "invalid_request");
        assert_eq!(body.detail, Some(json!({"field":"receiver"})));
    }

    #[test]
    fn digest_refuses_invalid_ranges_and_unindexed_history() {
        let (dir, state) = fixture();
        let id = [33; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"aaaa");
        admit(&state, id, S, 4, b"bbbb");
        let call = |params: Value| execute(&state, S, DIGEST, &params);
        let wire_error = |error: Value| -> subc_protocol::ErrorBody {
            let code = documented_code(DIGEST, error.clone());
            let body =
                serde_json::from_value::<subc_protocol::ErrorBody>(error_body(error)).unwrap();
            assert_eq!(body.code, code);
            body
        };
        for (params, field) in [
            (json!({}), "sessionRef"),
            (json!({"sessionRef":"bad"}), "sessionRef"),
            (json!({"sessionRef":crate::hex16(&id),"end":null}), "end"),
            (json!({"sessionRef":crate::hex16(&id),"end":-1}), "end"),
            (json!({"sessionRef":crate::hex16(&id),"end":"4"}), "end"),
            (json!({"sessionRef":crate::hex16(&id),"end":1.5}), "end"),
        ] {
            let error = wire_error(call(params).unwrap_err());
            assert_eq!(error.code, "invalid_request");
            assert_eq!(error.detail, Some(json!({"field":field})));
        }
        for end in [9, u64::MAX] {
            let error =
                wire_error(call(json!({"sessionRef":crate::hex16(&id),"end":end})).unwrap_err());
            assert_eq!(error.code, "offset_out_of_range");
            assert_eq!(error.detail, Some(json!({"streamEnd":8})));
        }
        let error = wire_error(call(json!({"sessionRef":crate::hex16(&id),"end":6})).unwrap_err());
        assert_eq!(error.code, "digest_unindexed");
        let conn = rusqlite::Connection::open(dir.0.join("store.db")).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        conn.execute(
            &format!(
                "UPDATE {index} SET sha_tail=X'00' WHERE end_offset=8",
                index = engram_store::test_history_tables().index
            ),
            [],
        )
        .unwrap();
        let error = wire_error(call(json!({"sessionRef":crate::hex16(&id)})).unwrap_err());
        assert_eq!(
            error.code, "digest_unindexed",
            "a malformed running state cannot prove a digest"
        );
        // Legacy history can have durable bytes but no running-hash index.
        rusqlite::Connection::open(dir.0.join("store.db"))
            .unwrap()
            .execute(
                &format!(
                    "DELETE FROM {index}",
                    index = engram_store::test_history_tables().index
                ),
                [],
            )
            .unwrap();
        let error = wire_error(call(json!({"sessionRef":crate::hex16(&id)})).unwrap_err());
        assert_eq!(error.code, "digest_unindexed");
        admit(&state, id, S, 8, b"cccc");
        let error = wire_error(call(json!({"sessionRef":crate::hex16(&id)})).unwrap_err());
        assert_eq!(
            error.code, "digest_unindexed",
            "new records cannot bridge missing hash history"
        );
        let row = RETENTION_REFUSALS
            .iter()
            .find(|r| r.code == "digest_unindexed")
            .unwrap();
        assert_eq!(row.next, RefusalNext::Stop);
        let unavailable = execute(
            &EngramState::default(),
            S,
            DIGEST,
            &json!({"sessionRef":crate::hex16(&id)}),
        )
        .unwrap_err();
        assert_eq!(documented_code(DIGEST, unavailable), "unavailable");
    }

    #[test]
    fn operator_admission_refuses_reserved_labels_without_advancing_end() {
        let (_dir, state) = fixture();
        let id = [7; 16];
        active(&state, id);
        let error = state.session_admit(&json!({"sessionRef":crate::hex16(&id),"stream":"reserved:mc","fromOffset":0,"walBytes":"ff"})).unwrap_err();
        assert_eq!(error.0, "invalid_request");
        assert!(error.1.contains("reserved:mc"));
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .session_stream_offsets(id)
            .unwrap()
            .is_empty());
        let own = state.session_admit(&json!({"sessionRef":crate::hex16(&id),"stream":"host","fromOffset":0,"walBytes":"ff"})).unwrap();
        assert_eq!(own["durableOffset"], 1);
    }

    /// Conversations are saved on pooled threads, and a backup is started from
    /// one. With a single pooled thread, the save gets the one the backup had.
    #[test]
    fn a_conversation_is_saved_at_normal_priority_after_a_backup() {
        use engram_core::low_priority::system_says_lowered;
        let (_dir, state) = fixture();
        let id = [7; 16];
        active(&state, id);
        state.session_routes.lock().unwrap().insert(
            1,
            Binding {
                epoch: 1,
                principal: Some(Principal::Reserved {
                    module_id: "magic-context".into(),
                }),
                scoped: false,
            },
        );
        // The store tells its watchers on the thread that saved.
        let saved = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&saved);
        let _watch = state.store.as_ref().unwrap().subscribe_session_changes(
            id,
            std::sync::Arc::new(move || seen.lock().unwrap().push(system_says_lowered())),
        );
        let state = std::sync::Arc::new(state);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let frame = subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            crate::control_flags(),
            1,
            1,
            1,
            serde_json::to_vec(&json!({"method":"session.admit","params":params(id, 0, b"a")}))
                .unwrap(),
        )
        .unwrap();
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                assert!(crate::backup_thread::spawn(system_says_lowered)
                    .await
                    .unwrap());
                serve(frame, &tx, &state).await.unwrap();
                let reply = rx.recv().await.unwrap();
                assert_eq!(
                    reply.header.ty,
                    subc_protocol::FrameType::Response,
                    "{}",
                    String::from_utf8_lossy(&reply.body)
                );
            });
        let saved = saved.lock().unwrap();
        assert!(
            !saved.is_empty() && saved.iter().all(|lowered| !lowered),
            "{saved:?}"
        );
    }

    /// Send one request through the service's real dispatch as
    /// `reserved:entorhinal` and decode the refusal it returns.
    async fn entorhinal_refusal(method: &str, params: Value) -> subc_protocol::ErrorBody {
        let state = std::sync::Arc::new(EngramState::default());
        state.session_routes.lock().unwrap().insert(
            1,
            Binding {
                epoch: 1,
                principal: Some(Principal::Reserved {
                    module_id: "entorhinal".into(),
                }),
                scoped: false,
            },
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let frame = subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            crate::control_flags(),
            1,
            1,
            1,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .unwrap();
        serve(frame, &tx, &state).await.unwrap();
        let reply = rx.recv().await.unwrap();
        assert_eq!(reply.header.ty, subc_protocol::FrameType::Error);
        serde_json::from_slice(&reply.body).unwrap()
    }

    #[tokio::test]
    async fn session_door_refusals_name_the_unknown_method_or_missing_field() {
        for method in ["record.read", "cut.unknown", "identity_log.append"] {
            let error = entorhinal_refusal(method, json!({})).await;
            assert_eq!(error.code, "invalid_request");
            assert_eq!(
                error.detail,
                Some(json!({"method":method,"service":"session-door"})),
                "an unknown method names itself and the service"
            );
            assert!(error.message.contains(method), "{}", error.message);
        }
        for method in ["cut.seal", "cut.status", "cut.read", "cut.handoff"] {
            let error = entorhinal_refusal(method, json!({"items":[]})).await;
            assert_eq!(error.code, "invalid_request");
            assert_eq!(error.detail, Some(json!({"field":"cutId"})), "{method}");
            assert!(error.message.contains("cutId"), "{}", error.message);
        }
        let error = entorhinal_refusal("session.read", json!({"fromOffset":0,"limit":1})).await;
        assert_eq!(error.detail, Some(json!({"field":"sessionRef"})));
        let error = entorhinal_refusal(
            "session.read",
            json!({"sessionRef":"00".repeat(16),"limit":1}),
        )
        .await;
        assert_eq!(error.detail, Some(json!({"field":"fromOffset"})));
    }

    #[tokio::test]
    async fn session_door_counters_track_wire_calls_and_their_refusal_codes() {
        use std::sync::Arc;
        use subc_protocol::{ErrorBody, Frame, FrameType};

        let (_dir, state) = local_fixture();
        let state = Arc::new(state);
        let label = "reserved:thalamus-harness";
        state.session_routes.lock().unwrap().insert(
            1,
            Binding {
                epoch: 2,
                principal: Some(Principal::Reserved {
                    module_id: "thalamus-harness".into(),
                }),
                scoped: false,
            },
        );
        let id = [42; 16];
        let lane = state.session_lane_for(id);
        let guard = lane.lock().unwrap();
        let _verifying = guard.begin_verification();
        let session = json!({"sessionRef":crate::hex16(&id),"stream":"reserved:spoofed"});
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        for (corr, (method, params, refusal)) in [
            (OFFSETS, session.clone(), None),
            (OFFSETS, json!({}), Some("invalid_request")),
            (ADMIT, params(id, 0, b"record"), Some("lease_acquiring")),
            (COVER, session, Some("lease_acquiring")),
        ]
        .into_iter()
        .enumerate()
        {
            let frame = Frame::build(
                FrameType::Request,
                crate::control_flags(),
                1,
                2,
                corr as u64 + 1,
                serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
            )
            .unwrap();
            crate::handle_frame(frame, &tx, &state).await.unwrap();
            let reply = rx.recv().await.unwrap();
            if let Some(code) = refusal {
                assert_eq!(reply.header.ty, FrameType::Error);
                assert_eq!(
                    serde_json::from_slice::<ErrorBody>(&reply.body)
                        .unwrap()
                        .code,
                    code
                );
            } else {
                assert_eq!(reply.header.ty, FrameType::Response);
            }
        }
        let calls = state.session_door_metrics.snapshot();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[label][OFFSETS]["total"],
            json!({"count": 2, "refusals": {"invalid_request": 1}})
        );
        for method in [ADMIT, COVER] {
            assert_eq!(
                calls[label][method]["total"],
                json!({"count": 1, "refusals": {"lease_acquiring": 1}})
            );
        }
    }

    #[tokio::test]
    async fn offsets_refuse_callers_like_the_other_door_methods() {
        async fn refused(
            principal: Principal,
            scoped: bool,
            params: Value,
        ) -> subc_protocol::ErrorBody {
            let state = std::sync::Arc::new(EngramState::default());
            state.session_routes.lock().unwrap().insert(
                1,
                Binding {
                    epoch: 1,
                    principal: Some(principal),
                    scoped,
                },
            );
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            let frame = subc_protocol::Frame::build(
                subc_protocol::FrameType::Request,
                crate::control_flags(),
                1,
                1,
                1,
                serde_json::to_vec(&json!({"method":"session.offsets","params":params})).unwrap(),
            )
            .unwrap();
            serve(frame, &tx, &state).await.unwrap();
            let reply = rx.recv().await.unwrap();
            assert_eq!(reply.header.ty, subc_protocol::FrameType::Error);
            serde_json::from_slice(&reply.body).unwrap()
        }
        let session = json!({"sessionRef":"00".repeat(16)});
        assert_eq!(
            refused(Principal::Direct, false, session.clone())
                .await
                .code,
            "caller_forbidden"
        );
        let module = Principal::Reserved {
            module_id: "mc".into(),
        };
        assert_eq!(
            refused(module.clone(), true, session).await.code,
            "caller_forbidden",
            "a session-scoped caller is refused"
        );
        let missing = refused(module, false, json!({})).await;
        assert_eq!(missing.code, "invalid_request");
        assert_eq!(missing.detail, Some(json!({"field":"sessionRef"})));
        assert!(METHODS.contains(&"session.offsets"));
    }

    #[tokio::test]
    async fn direct_route_is_refused_caller_forbidden() {
        let state = std::sync::Arc::new(EngramState::default());
        state.session_routes.lock().unwrap().insert(
            1,
            Binding {
                epoch: 1,
                principal: Some(Principal::Direct),
                scoped: false,
            },
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let frame = subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            crate::control_flags(),
            1,
            1,
            1,
            serde_json::to_vec(&json!({"method":"session.admit","params":{}})).unwrap(),
        )
        .unwrap();
        serve(frame, &tx, &state).await.unwrap();
        let reply = rx.recv().await.unwrap();
        let error: subc_protocol::ErrorBody = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(error.code, "caller_forbidden");
    }

    // Fixtures for the retention methods and for reads after a trim.

    const S: &str = "reserved:mc";
    const T: &str = "reserved:broca";

    fn lease(state: &EngramState, id: [u8; 16], lease: LeaseState) {
        let store = state.store.as_ref().unwrap();
        let mut row = store.get_lease_state(id).unwrap().unwrap();
        row.state = lease;
        store.put_lease_state(&row).unwrap();
    }

    fn admit(state: &EngramState, id: [u8; 16], stream: &str, from: u64, bytes: &[u8]) {
        execute(state, stream, "session.admit", &params(id, from, bytes)).unwrap();
    }

    fn signed_stream(label: &str, prefix: &[u8], end: u64) -> engram_core::commit::SessionStream {
        let mut hash = engram_core::session_index::RunningSha256::new();
        hash.update(prefix);
        engram_core::commit::SessionStream {
            label: label.into(),
            floor: prefix.len() as u64,
            sha_chaining: hash.chaining_value(),
            sha_tail: hash.tail().to_vec(),
            end,
        }
    }

    /// Write the confirmed-state mirror the way a takeover does.
    fn mirror(
        state: &EngramState,
        id: [u8; 16],
        last_seq: u64,
        streams: Vec<engram_core::commit::SessionStream>,
    ) {
        lease(state, id, LeaseState::TakeoverVerify);
        state
            .store
            .as_ref()
            .unwrap()
            .begin_takeover_import(
                id,
                Some(&engram_store::SessionConfirmedState {
                    last_seq,
                    streams,
                    reservations: vec![],
                }),
                &Default::default(),
            )
            .unwrap();
        lease(state, id, LeaseState::Active);
    }

    /// Clears the stand-in cloud when a test ends, even on panic.
    struct CloudGuard;
    impl Drop for CloudGuard {
        fn drop(&mut self) {
            TEST_CLOUD.with(|c| c.borrow_mut().take());
        }
    }

    /// Answer cloud probes and reads from `server`, with `body` as the head.
    fn use_cloud(
        server: &crate::cloud::object_test_server::Server,
        body: Option<engram_core::cloud::token::TokenBody>,
    ) -> CloudGuard {
        let target = server.target.clone();
        TEST_CLOUD.with(|c| {
            *c.borrow_mut() = Some(Box::new(move || {
                (
                    target.clone(),
                    session::state::tests::keystore(),
                    body.clone(),
                )
            }))
        });
        CloudGuard
    }

    #[test]
    fn interrupted_session_read_restarts_on_the_new_history_generation() {
        let (dir, state) = local_fixture();
        let id = [79; 16];
        let store = state.store.as_ref().unwrap();
        let append = |bytes: &[u8]| {
            store
                .append_session_record(id, S, Some(0), bytes.len() as u64, |offset| {
                    engram_core::session_index::encode_record_frame(S, offset, bytes)
                        .map_err(|error| error.to_string())
                })
                .unwrap()
        };
        append(b"old");
        store
            .import_session_stream_offsets(id, &[(S.into(), 6)].into())
            .unwrap();
        let conn = rusqlite::Connection::open(dir.0.join("store.db")).unwrap();
        conn.execute(
            "INSERT INTO session_history_generations(session_ref) VALUES(?1)",
            [id],
        )
        .unwrap();
        let new = conn.last_insert_rowid();
        let activate = move || {
            conn.execute(
                "INSERT INTO session_live_generations(session_ref,generation_id) VALUES(?1,?2)",
                rusqlite::params![id, new],
            )
            .unwrap();
        };
        activate();
        append(b"uvwxyz");
        let reset = rusqlite::Connection::open(dir.0.join("store.db")).unwrap();
        reset
            .execute(
                "DELETE FROM session_live_generations WHERE session_ref=?1",
                [id],
            )
            .unwrap();

        let server = crate::cloud::object_test_server::Server::new();
        let target = server.target.clone();
        let _cloud = CloudGuard;
        TEST_CLOUD.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move || {
                // The old copy is missing its suffix. Switch after the local
                // page, at the cloud probe; the retry needs no cloud at all.
                activate();
                (target.clone(), session::state::tests::keystore(), None)
            }));
        });
        let page = read_range(&state, id, S, 0, 6).unwrap();
        assert_eq!(page["bytes"], crate::hex_bytes(b"uvwxyz"));
        assert_eq!(page["streamEnd"], 6);
    }

    #[test]
    fn original_append_uses_one_extra_pointer_seek_when_scoped() {
        use rusqlite::trace::TraceEvent;
        use std::sync::{Arc, Mutex};

        let (_dir, state) = local_fixture();
        let store = state.store.as_ref().unwrap();
        let id = [77; 16];
        let scoped = store.session_history_scope(id).unwrap();
        let statements = |handle: &engram_store::EngramStore| {
            let output = Arc::new(Mutex::new(Vec::new()));
            let trace = Arc::clone(&output);
            store
                .with_test_sql_trace(
                    move |event| {
                        if let TraceEvent::Stmt(stmt, _) = event {
                            trace.lock().unwrap().push(stmt.sql().into_owned());
                        }
                    },
                    || {
                        handle
                            .append_session_record(id, S, None, 1, |offset| {
                                engram_core::session_index::encode_record_frame(S, offset, b"a")
                                    .map_err(|error| error.to_string())
                            })
                            .unwrap();
                    },
                )
                .unwrap();
            Arc::try_unwrap(output).unwrap().into_inner().unwrap()
        };
        let unscoped = statements(store);
        let scoped = statements(&scoped);
        let pointer_seeks = |queries: &[String]| {
            queries
                .iter()
                .filter(|sql| {
                    sql.starts_with(
                        "SELECT generation_id FROM session_live_generations WHERE session_ref=",
                    )
                })
                .count()
        };
        assert_eq!(pointer_seeks(&unscoped), 1);
        assert_eq!(pointer_seeks(&scoped), 2);
        assert_eq!(scoped.len(), unscoped.len() + 1);
        assert!(scoped
            .iter()
            .all(|sql| !sql.contains("session_generation_wal_records")));
    }

    fn report_plane(server: &crate::cloud::object_test_server::Server, version: u64) {
        server.objects.lock().unwrap().insert(
            "/health".into(),
            serde_json::to_vec(&json!({"status":"ok","version":version})).unwrap(),
        );
    }

    /// Seal `raw` as object `n` on `server`, as the writer would upload it.
    fn put_object(
        server: &crate::cloud::object_test_server::Server,
        n: u8,
        raw: &[u8],
    ) -> engram_core::commit::ObjRef {
        use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
        let ks = session::state::tests::keystore();
        let mut id = [0x5d; 16];
        id[0] = n;
        let context = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: id,
            object_type: ObjectType::Slab,
            key_epoch: 0,
            encoding: Encoding::Raw,
        };
        let wire = envelope::seal(&ks.bmks[0].1, &context, &[n; 24], raw).unwrap();
        server
            .objects
            .lock()
            .unwrap()
            .insert(format!("/o/{}", crate::hex16(&id)), wire.clone());
        engram_core::commit::ObjRef {
            object_id: id,
            digest: *blake3::hash(raw).as_bytes(),
            encoding_id: 0,
            key_epoch: 0,
            raw_len: raw.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        }
    }

    /// A signed retention-aware head for a container whose stream `S` held
    /// `aaaa bbbb cccc` and was trimmed below offset 8, beside an untrimmed
    /// stream `T` holding `ttuu`. Sequences 1 and 2 (S below the floor) are
    /// gone; the open slab holds sequences 3 to 5: T@0, S@8 and T@2.
    fn trimmed_head(
        server: &crate::cloud::object_test_server::Server,
        id: [u8; 16],
    ) -> engram_core::cloud::token::TokenBody {
        use engram_core::commit::{
            CommitRef, SessionCommit, SessionCommitV2, SignedSessionCommitV2,
        };
        let records = [(T, 0, &b"tt"[..]), (S, 8, b"cccc"), (T, 2, b"uu")];
        let raw: Vec<u8> = records
            .iter()
            .flat_map(|(stream, offset, bytes)| {
                session::records::encode(&session::records::Record {
                    stream: (*stream).into(),
                    offset: *offset,
                    bytes: bytes.to_vec(),
                })
                .unwrap()
            })
            .collect();
        let commit = SessionCommitV2 {
            history: SessionCommit {
                closed_super_indexes: vec![],
                open_super_index: None,
                open_leaf: None,
                open_slab: Some(put_object(server, 1, &raw)),
                folded_seq: 5,
                retention_floor: 3,
            },
            streams: vec![signed_stream(S, b"aaaabbbb", 12), signed_stream(T, b"", 4)],
            reservations: vec![],
        };
        let ks = session::state::tests::keystore();
        let signed = SignedSessionCommitV2::build(
            commit,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            3,
        )
        .unwrap();
        let object = put_object(server, 2, &signed.to_plaintext(3).unwrap());
        let mut body = session::state::tests::body();
        body.session_ref = id;
        body.last_seq = 5;
        body.folded_commit = Some(CommitRef {
            object_id: object.object_id,
            commit_hash: signed.commit_hash().unwrap(),
            key_epoch: 0,
            encoding_id: 0,
        });
        body
    }

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        let mut hash = engram_core::session_index::RunningSha256::new();
        hash.update(bytes);
        hash.finish()
    }

    fn read_s(state: &EngramState, id: [u8; 16], from: u64) -> Result<Value> {
        read_range(state, id, S, from, 64)
    }

    /// The refusal's code, after checking it is listed for `method`.
    fn documented_code(method: &str, error: Value) -> String {
        let code = error["error"].as_str().unwrap().to_owned();
        assert!(
            documented(method, &code),
            "{method} returned undocumented refusal {code}: {error}"
        );
        code
    }

    #[test]
    fn stream_refusal_list_is_complete_and_hides_undocumented_errors() {
        for (method, codes) in [
            (
                ADMIT,
                &[
                    "record_too_large",
                    "offset_mismatch",
                    "lease_acquiring",
                    "lease_unavailable",
                    "lease_held_elsewhere",
                    "lease_not_writable",
                    "container_handed_off",
                    "cut_pending_handoff",
                ][..],
            ),
            (COVER, &["lease_unavailable"][..]),
            (
                READ,
                &[
                    "record_too_large",
                    "lease_unavailable",
                    "offset_out_of_range",
                    "below_floor",
                    "cut_not_published",
                    "cut_import_pending",
                    "cut_takeover_closed",
                    "cut_range_not_local",
                    "cut_item_missing",
                ][..],
            ),
            (OFFSETS, &[][..]),
        ] {
            for code in codes.iter().copied().chain([
                "invalid_request",
                "caller_forbidden",
                "stream_label_too_long",
                "unavailable",
                "response_too_large",
            ]) {
                assert!(documented(method, code), "{method} {code}");
                let error = json!({"error":code,"detail":{"test":"preserved"}});
                assert_eq!(stream_error(method, error.clone()), error);
            }
            let (_dir, state) = fixture();
            let error = execute(&state, S, method, &json!({})).unwrap_err();
            assert_eq!(documented_code(method, error), "invalid_request");
            // Internal store conflicts and codes belonging only to another
            // method must not be exposed as new refusal codes to callers.
            for error in [
                json!({"error":"internal_store_conflict"}),
                json!({"error":"not_found"}),
                json!({"error":"cloud_backup_off"}),
                json!({"error":"trim_cut_reserved"}),
                json!({"error":"writer_upload_failed"}),
                json!({"error":"takeover_verification_failed"}),
                storage(engram_store::EngramStoreError::Conflict(
                    engram_store::StoreConflict {
                        reason: "internal_store_conflict",
                    },
                )),
            ] {
                assert_eq!(stream_error(method, error)["error"], "unavailable");
            }
        }
        for row in STREAM_REFUSALS {
            assert!(!row.meaning.is_empty() && !row.methods.is_empty());
            assert!(row
                .methods
                .iter()
                .all(|method| STREAM_METHODS.contains(method)));
            assert_eq!(
                row.next,
                if matches!(
                    row.code,
                    "unavailable"
                        | "lease_acquiring"
                        | "lease_unavailable"
                        | "cut_not_published"
                        | "cut_import_pending"
                ) {
                    RefusalNext::Retry
                } else {
                    RefusalNext::Stop
                },
                "{} next action",
                row.code
            );
            assert_eq!(
                STREAM_REFUSALS
                    .iter()
                    .filter(|r| r.code == row.code)
                    .count(),
                1,
                "{} is listed once",
                row.code
            );
        }
        let (_dir, state) = fixture();
        let id = [31; 16];
        active(&state, id);
        let error = execute(&state, S, ADMIT, &params(id, 1, b"x")).unwrap_err();
        assert_eq!(documented_code(ADMIT, error), "offset_mismatch");
        for (state_value, expected) in [
            (LeaseState::TakeoverVerify, "lease_acquiring"),
            (LeaseState::Handoff, "lease_not_writable"),
        ] {
            lease(&state, id, state_value);
            let error = execute(&state, S, ADMIT, &params(id, 0, b"x")).unwrap_err();
            assert_eq!(documented_code(ADMIT, error), expected);
        }
        let (ty, bytes) = crate::reply::body(
            subc_protocol::FrameType::Response,
            &json!({"result":"x".repeat(crate::reply::MAX_BODY_BYTES)}),
        )
        .unwrap();
        assert_eq!(ty, subc_protocol::FrameType::Error);
        let error: subc_protocol::ErrorBody = serde_json::from_slice(&bytes).unwrap();
        for method in STREAM_METHODS {
            assert!(documented(method, &error.code), "{method} {}", error.code);
        }
    }

    #[test]
    fn retention_refusal_list_is_complete_and_hides_undocumented_store_codes() {
        for method in [CHECKPOINT, TRIM] {
            for code in [
                "invalid_request",
                "caller_forbidden",
                "unavailable",
                "plane_version_unsupported",
            ] {
                assert!(documented(method, code), "{method} {code}");
            }
        }
        for row in RETENTION_REFUSALS {
            assert!(
                !row.meaning.is_empty() && !row.methods.is_empty(),
                "{row:?}"
            );
            assert_eq!(
                RETENTION_REFUSALS
                    .iter()
                    .filter(|r| r.code == row.code)
                    .count(),
                1,
                "{} is listed once",
                row.code
            );
        }
        assert_eq!(
            RETENTION_REFUSALS
                .iter()
                .find(|r| r.code == "trim_cut_reserved")
                .unwrap()
                .next,
            RefusalNext::Retry
        );
        // A store refusal no retention method documents is reported as
        // `unavailable` rather than leaked.
        let (_dir, state) = fixture();
        let id = [21; 16];
        active(&state, id);
        let error = retention_error(
            TRIM,
            state
                .store
                .as_ref()
                .unwrap()
                .begin_takeover_import(
                    id,
                    Some(&engram_store::SessionConfirmedState {
                        last_seq: 0,
                        streams: vec![],
                        reservations: vec![],
                    }),
                    &Default::default(),
                )
                .unwrap_err(),
        );
        assert_eq!(error["error"], "unavailable");
    }

    #[test]
    fn checkpoint_and_trim_refuse_until_the_cloud_plane_enables_retention() {
        let (_dir, state) = fixture();
        let id = [22; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"aaaa");
        admit(&state, id, S, 4, b"bbbb");
        let store = state.store.as_ref().unwrap();
        let declare = json!({"sessionRef":crate::hex16(&id),"start":4,"end":8});
        let request = json!({"sessionRef":crate::hex16(&id),"floor":4});
        // No cloud and no confirmed-state mirror: the plane version is unknown.
        for (method, call) in [(CHECKPOINT, &declare), (TRIM, &request)] {
            let error = execute(&state, S, method, call).unwrap_err();
            assert_eq!(documented_code(method, error), "unavailable", "{method}");
        }
        let server = crate::cloud::object_test_server::Server::new();
        let _cloud = use_cloud(&server, None);
        report_plane(&server, 2);
        for (method, call) in [(CHECKPOINT, &declare), (TRIM, &request)] {
            let error =
                execute(&state, S, method, call).expect_err("plane 2 refuses checkpoint and trim");
            assert_eq!(
                documented_code(method, error),
                "plane_version_unsupported",
                "{method} at plane 2"
            );
        }
        assert_eq!(store.session_checkpoint_end(id, S, 4).unwrap(), None);
        assert_eq!(store.session_trim_status(id, S).unwrap().requested_floor, 0);
        report_plane(&server, 3);
        assert_eq!(
            execute(&state, S, CHECKPOINT, &declare).unwrap(),
            json!({"start":4,"end":8})
        );
        // At plane 3 trim passes the version gate and reaches the store's
        // refusal for a session with no retention-aware confirmed head.
        let error = execute(&state, S, TRIM, &request).unwrap_err();
        assert_eq!(documented_code(TRIM, error), "trim_unavailable_legacy");
    }

    #[test]
    fn checkpoint_declares_only_the_callers_stream_and_refuses_bad_offsets() {
        let (_dir, state) = fixture();
        let id = [23; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"aaaa");
        admit(&state, id, S, 4, b"bbbb");
        admit(&state, id, T, 0, b"zz");
        let server = crate::cloud::object_test_server::Server::new();
        let _cloud = use_cloud(&server, None);
        report_plane(&server, 3);
        let store = state.store.as_ref().unwrap();
        let declare = |stream: &str, start: u64, end: u64| {
            execute(
                &state,
                stream,
                CHECKPOINT,
                &json!({"sessionRef":crate::hex16(&id),"start":start,"end":end,"stream":T}),
            )
        };
        // A supplied stream is ignored: the attested caller names the stream.
        assert_eq!(
            declare(S, 4, 8).expect("the caller's own stream accepts the checkpoint"),
            json!({"start":4,"end":8})
        );
        assert_eq!(store.session_checkpoint_end(id, S, 4).unwrap(), Some(8));
        assert_eq!(store.session_checkpoint_end(id, T, 4).unwrap(), None);
        assert_eq!(declare(S, 0, 4).unwrap(), json!({"start":0,"end":4}));
        let code = |result: Result<Value>| documented_code(CHECKPOINT, result.unwrap_err());
        assert_eq!(code(declare(S, 2, 8)), "checkpoint_unindexed");
        for (start, end) in [(4, 6), (4, 4), (4, 12), (8, 4)] {
            assert_eq!(
                code(declare(S, start, end)),
                "checkpoint_invalid_offsets",
                "[{start}, {end})"
            );
        }
        // The other caller's stream has only two bytes, so S's ranges [0, 4)
        // and [4, 8) are not valid checkpoints of it.
        for (start, end) in [(4, 8), (0, 4)] {
            assert_eq!(
                code(declare(T, start, end)),
                "checkpoint_invalid_offsets",
                "T [{start}, {end})"
            );
        }
        assert_eq!(declare(T, 0, 2).unwrap(), json!({"start":0,"end":2}));
        for (field, value) in [("start", json!(-1)), ("end", json!(u64::MAX))] {
            let mut call = json!({"sessionRef":crate::hex16(&id),"start":0,"end":4});
            call[field] = value;
            let error = execute(&state, S, CHECKPOINT, &call).unwrap_err();
            assert_eq!(error["field"], field);
            assert_eq!(documented_code(CHECKPOINT, error), "invalid_request");
        }
    }

    #[test]
    fn trim_reports_both_floors_and_every_refusal_from_the_mirror_offline() {
        let (_dir, state) = fixture();
        let id = [24; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"aaaa");
        admit(&state, id, S, 4, b"bbbb");
        let store = state.store.as_ref().unwrap();
        // No cloud is configured in this test: every answer below comes from
        // local state, with the mirror standing in for the plane probe.
        mirror(&state, id, 1, vec![signed_stream(T, b"", 0)]);
        let trim = |floor: u64| {
            execute(
                &state,
                S,
                TRIM,
                &json!({"sessionRef":crate::hex16(&id),"floor":floor}),
            )
        };
        let code = |result: Result<Value>| documented_code(TRIM, result.unwrap_err());
        assert_eq!(code(trim(4)), "trim_checkpoint_unknown");
        execute(
            &state,
            S,
            CHECKPOINT,
            &json!({"sessionRef":crate::hex16(&id),"start":4,"end":8}),
        )
        .unwrap();
        assert_eq!(code(trim(4)), "trim_unavailable_legacy");
        mirror(
            &state,
            id,
            1,
            vec![signed_stream(T, b"", 0), signed_stream(S, b"", 8)],
        );
        // The confirmed head covers sequence 1, offsets [0, 4) only.
        assert_eq!(code(trim(4)), "trim_checkpoint_uncovered");
        mirror(
            &state,
            id,
            2,
            vec![signed_stream(T, b"", 0), signed_stream(S, b"", 8)],
        );
        assert_eq!(
            trim(4).unwrap(),
            json!({"requestedFloor":4,"committedFloor":0})
        );
        execute(
            &state,
            S,
            CHECKPOINT,
            &json!({"sessionRef":crate::hex16(&id),"start":0,"end":4}),
        )
        .unwrap();
        assert_eq!(
            trim(0).unwrap(),
            json!({"requestedFloor":4,"committedFloor":0}),
            "the requested floor only rises"
        );
        lease(&state, id, LeaseState::Uncertain);
        assert_eq!(code(trim(4)), "lease_not_active");
        lease(&state, id, LeaseState::Active);
        let item = engram_core::cut::CutItem {
            session_ref: id,
            stream: S.into(),
            end_offset: 8,
            digest: sha256(b"aaaabbbb"),
        };
        assert!(matches!(
            store.seal_session_cut([7; 16], &[item], [2; 16]).unwrap(),
            engram_store::CutOutcome::Row(_)
        ));
        assert_eq!(code(trim(4)), "trim_cut_reserved");
        store
            .resolve_session_cut([7; 16], engram_store::CutState::Published, None)
            .unwrap();
        assert_eq!(code(trim(4)), "cut_pending_handoff");
        store.start_cut_handoff([7; 16]).unwrap();
        assert_eq!(code(trim(4)), "container_handed_off");
    }

    /// The plane version is public, so checkpoint and trim read it without a
    /// worker token, and a Worker that has reported plane 3 is not asked again.
    #[test]
    fn checkpoint_and_trim_read_the_plane_without_signing_in() {
        let (_dir, state) = fixture();
        let id = [25; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"aaaa");
        admit(&state, id, S, 4, b"bbbb");
        let server = crate::cloud::object_test_server::Server::new();
        report_plane(&server, 3);
        // The configured Worker, not the stand-in: this is the production path.
        state.settings.test_cloud_url(&server.target.base_url);
        crate::test_support::mark_cloud_enrollment(&state);
        assert_eq!(
            execute(
                &state,
                S,
                CHECKPOINT,
                &json!({"sessionRef":crate::hex16(&id),"start":4,"end":8}),
            )
            .unwrap(),
            json!({"start":4,"end":8})
        );
        let error = execute(
            &state,
            S,
            TRIM,
            &json!({"sessionRef":crate::hex16(&id),"floor":4}),
        )
        .unwrap_err();
        assert_eq!(documented_code(TRIM, error), "trim_unavailable_legacy");
        let requests = server.requests.lock().unwrap().clone();
        assert!(
            !requests.iter().any(|(_, path, _)| path.ends_with("/auth")),
            "checkpoint or trim minted a worker token: {requests:?}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|(method, path, _)| method == "GET" && path == "/health")
                .count(),
            1,
            "plane 3 is read once per process: {requests:?}"
        );
    }

    /// With the configured Worker unreachable, trim answers from the local
    /// mirror after one connection attempt, not after a retried token mint.
    #[test]
    fn an_offline_trim_answers_from_the_mirror_after_one_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_dir, state) = fixture();
        let id = [26; 16];
        active(&state, id);
        admit(&state, id, S, 0, b"aaaa");
        admit(&state, id, S, 4, b"bbbb");
        mirror(&state, id, 1, vec![signed_stream(T, b"", 0)]);
        // A Worker address that accepts connections and closes them at once,
        // as an unreachable network does to every attempt.
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let connections = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&connections);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        state.settings.test_cloud_url(&format!("http://{address}"));
        crate::test_support::mark_cloud_enrollment(&state);
        let error = execute(
            &state,
            S,
            TRIM,
            &json!({"sessionRef":crate::hex16(&id),"floor":4}),
        )
        .unwrap_err();
        assert_eq!(documented_code(TRIM, error), "trim_checkpoint_unknown");
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn digest_after_checkpoint_and_trim_verifies_only_the_retained_suffix() {
        use sha2::{Digest, Sha256};
        let (_dir, state) = fixture();
        let id = [34; 16];
        active(&state, id);
        let prefix = vec![0x61; 137];
        let suffix = b"retained checkpoint";
        admit(&state, id, S, 0, &prefix[..65]);
        admit(&state, id, S, 65, &prefix[65..]);
        admit(&state, id, S, 137, suffix);
        let end = 137 + suffix.len() as u64;
        let server = crate::cloud::object_test_server::Server::new();
        let _cloud = use_cloud(&server, None);
        report_plane(&server, 3);
        mirror(&state, id, 3, vec![signed_stream(S, b"", end)]);
        let request = json!({"sessionRef":crate::hex16(&id)});
        execute(
            &state,
            S,
            CHECKPOINT,
            &json!({"sessionRef":crate::hex16(&id),"start":137,"end":end}),
        )
        .unwrap();
        assert_eq!(
            execute(
                &state,
                S,
                TRIM,
                &json!({"sessionRef":crate::hex16(&id),"floor":137})
            )
            .unwrap(),
            json!({"requestedFloor":137,"committedFloor":0})
        );
        // A confirmed fold records the requested floor before pruning its prefix.
        mirror(&state, id, 3, vec![signed_stream(S, &prefix, end)]);
        lease(&state, id, LeaseState::Inactive);
        let reply = execute(&state, S, DIGEST, &request).unwrap();
        assert_eq!(reply["floor"], 137);
        assert_eq!(reply["end"], end);

        let read = read_s(&state, id, 137).unwrap();
        let retained = crate::hex_decode(read["bytes"].as_str().unwrap()).unwrap();
        assert_eq!(retained, suffix);
        let chaining = crate::hex_decode(reply["midstate"]["chaining"].as_str().unwrap()).unwrap();
        let tail = crate::hex_decode(reply["midstate"]["tail"].as_str().unwrap()).unwrap();
        let mut verifier = engram_core::session_index::RunningSha256::from_parts(
            chaining.try_into().unwrap(),
            &tail,
            reply["floor"].as_u64().unwrap(),
        )
        .unwrap();
        verifier.update(&retained);
        assert_eq!(crate::hex_bytes(&verifier.finish()), reply["digest"]);
        assert_eq!(
            reply["digest"],
            crate::hex_bytes(&Sha256::digest([prefix.as_slice(), suffix].concat()))
        );
        let error = execute(
            &state,
            S,
            DIGEST,
            &json!({"sessionRef":crate::hex16(&id),"end":65}),
        )
        .unwrap_err();
        assert_eq!(documented_code(DIGEST, error.clone()), "below_floor");
        let body: subc_protocol::ErrorBody = serde_json::from_value(error_body(error)).unwrap();
        assert_eq!(body.detail, Some(json!({"floor":137})));
        let at_floor = execute(
            &state,
            S,
            DIGEST,
            &json!({"sessionRef":crate::hex16(&id),"end":137}),
        )
        .unwrap();
        assert_eq!(
            at_floor["digest"],
            crate::hex_bytes(&Sha256::digest(&prefix))
        );
    }

    #[test]
    fn local_read_below_the_mirror_floor_refuses_with_the_floor() {
        let (_dir, state) = fixture();
        let id = [25; 16];
        active(&state, id);
        for (at, record) in [b"aaaa", b"bbbb", b"cccc"].into_iter().enumerate() {
            admit(&state, id, S, at as u64 * 4, record);
        }
        mirror(&state, id, 3, vec![signed_stream(S, b"aaaabbbb", 12)]);
        // This device still holds every byte, and no cloud is configured, so
        // only the mirror's floor can refuse.
        for from in [0, 4, 7] {
            let error = read_s(&state, id, from)
                .expect_err("a held byte below the mirror floor is refused");
            assert_eq!(
                error,
                json!({"error":"below_floor","floor":8}),
                "from {from}"
            );
        }
        let body: subc_protocol::ErrorBody =
            serde_json::from_value(error_body(read_s(&state, id, 0).unwrap_err())).unwrap();
        assert_eq!(body.code, "below_floor");
        assert_eq!(body.detail, Some(json!({"floor":8})));
        assert_eq!(
            read_s(&state, id, 8).unwrap(),
            json!({"bytes":crate::hex_bytes(b"cccc"),"fromOffset":8,"endOffset":12,"streamEnd":12})
        );
    }

    #[test]
    fn cloud_read_takes_the_floor_from_the_signed_commit() {
        let server = crate::cloud::object_test_server::Server::new();
        let id = [26; 16];
        let _cloud = use_cloud(&server, Some(trimmed_head(&server, id)));
        // A device with no mirror and no local bytes, then one whose mirror
        // predates the trim another holder made.
        for stale_mirror in [false, true] {
            let (_dir, state) = fixture();
            if stale_mirror {
                active(&state, id);
                mirror(&state, id, 0, vec![signed_stream(S, b"", 12)]);
            }
            for from in [0, 4] {
                assert_eq!(
                    read_s(&state, id, from).unwrap_err(),
                    json!({"error":"below_floor","floor":8}),
                    "unbound read from {from}, stale mirror {stale_mirror}"
                );
            }
            assert_eq!(
                read_s(&state, id, 8).unwrap()["bytes"],
                crate::hex_bytes(b"cccc")
            );
            let untrimmed = read_range(&state, id, T, 0, 64).unwrap();
            assert_eq!(untrimmed["bytes"], crate::hex_bytes(b"ttuu"));
        }
    }

    #[test]
    fn cloud_read_pages_share_one_worker_token_real_worker() {
        use crate::test_support::*;
        use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

        let _kdf = kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"cloud-read-pages";
        let Some((worker, path, writer, target, _)) = session_fix_worker(id) else {
            return;
        };
        let _writer_dir = session::TestDirectory(path);
        session_fix_acquire(&writer, &target, id);
        session_fix_pub(&writer, id, engram_store::LeasePubOk::Ok);
        door_admit(&writer, id, 0, b"aabbcc").unwrap();
        let ks = writer.enrollment().unwrap();
        writer.drive_session_writer(&target, &ks, id, true).unwrap();

        // A separate store has no local records to answer the reads from.
        let (_reader_dir, mut reader) = local_fixture();
        reader.keystore = writer.keystore.clone();
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        reader.settings.test_cloud_url(&proxy.url());
        let read = |from: usize| {
            execute(
                &reader,
                S,
                READ,
                &json!({"sessionRef":crate::hex16(&id),"fromOffset":from,"limit":2}),
            )
        };
        let count_mints = || {
            proxy
                .take_requests()
                .iter()
                .filter(|request| request.method == "POST" && request.path.ends_with("/auth"))
                .count()
        };
        for (page, expected) in ["6161", "6262", "6363"].into_iter().enumerate() {
            let from = page * 2;
            assert_eq!(
                read(from).unwrap(),
                json!({"bytes":expected,"fromOffset":from,"endOffset":from+2,"streamEnd":6})
            );
        }
        assert_eq!(
            count_mints(),
            1,
            "three cloud pages must mint exactly one token"
        );

        proxy.set_fault(Some(Box::new(|request| {
            request
                .path
                .ends_with("/session")
                .then_some(ProxyFault::Status(401))
        })));
        assert_eq!(read(0).unwrap_err()["error"], "unavailable");
        assert_eq!(
            count_mints(),
            0,
            "the refused read must not retry with a new bearer"
        );
        proxy.set_fault(None);
        assert_eq!(read(0).unwrap()["bytes"], "6161");
        assert_eq!(
            count_mints(),
            1,
            "the next page must mint after the refusal"
        );

        reader
            .session_door_cloud_target(&ks)
            .ok()
            .unwrap()
            .age_worker_token(u64::MAX);
        assert_eq!(
            count_mints(),
            0,
            "aging the current token must not mint another"
        );
        assert_eq!(read(0).unwrap()["bytes"], "6161");
        assert_eq!(count_mints(), 1, "a page must refresh an expired token");
    }

    #[test]
    fn last_mib_page_reads_only_its_overlapping_wal_payload() {
        use rusqlite::trace::TraceEvent;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let (_dir, state) = local_fixture();
        let id = [64; 16];
        let stream = "reserved:mc";
        for offset in 0..1699 {
            admit(&state, id, stream, offset, b"x");
        }
        let page = vec![b'y'; MAX_CALL_BYTES];
        admit(&state, id, stream, 1699, &page);
        let store = state.store.as_ref().unwrap();
        let payloads = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&payloads);
        let reply = store
            .with_test_sql_trace(
                move |event| {
                    if let TraceEvent::Row(stmt) = event {
                        let sql = stmt.sql();
                        if sql.contains(engram_store::test_history_tables().records)
                            && sql.contains("bytes")
                        {
                            observed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                },
                || read_range(&state, id, stream, 1699, MAX_CALL_BYTES),
            )
            .unwrap()
            .unwrap();
        assert_eq!(reply["bytes"], crate::hex_bytes(&page));
        assert_eq!(reply["endOffset"], 1699 + MAX_CALL_BYTES);
        let read = payloads.load(Ordering::Relaxed);
        println!("last page read {read} WAL payloads");
        assert!((1..=2).contains(&read));
    }

    #[test]
    fn local_page_read_falls_back_when_the_stream_predates_the_index() {
        let (dir, state) = local_fixture();
        let id = [65; 16];
        let stream = "reserved:mc";
        admit(&state, id, stream, 0, b"old");
        admit(&state, id, stream, 3, b" WAL");
        rusqlite::Connection::open(dir.0.join("store.db"))
            .unwrap()
            .execute(
                &format!(
                    "DELETE FROM {index} WHERE session_ref=?1",
                    index = engram_store::test_history_tables().index
                ),
                [id],
            )
            .unwrap();
        let reply = read_range(&state, id, stream, 2, 4).unwrap();
        assert_eq!(reply["bytes"], crate::hex_bytes(b"d WA"));
    }

    #[test]
    fn reads_across_missing_local_seqs_stitch_held_appends_and_refuse_the_trimmed_stream() {
        let (_dir, state) = fixture();
        let id = [27; 16];
        active(&state, id);
        // The same history the cloud head below holds, admitted locally first.
        admit(&state, id, S, 0, b"aaaa");
        admit(&state, id, S, 4, b"bbbb");
        admit(&state, id, T, 0, b"tt");
        admit(&state, id, S, 8, b"cccc");
        admit(&state, id, T, 2, b"uu");
        // A completed fold deletes sequences 1 to 3, then the device appends
        // offline.
        prune_wal_below(&state, id, 4, 5);
        admit(&state, id, T, 4, b"vv");
        let server = crate::cloud::object_test_server::Server::new();
        let _cloud = use_cloud(&server, Some(trimmed_head(&server, id)));
        // T's first bytes are only in the cloud. The read walks the local WAL
        // twice, once before and once after the cloud bytes; neither walk may
        // fail on the deleted sequences.
        assert_eq!(
            read_range(&state, id, T, 0, 64).unwrap(),
            json!({"bytes":crate::hex_bytes(b"ttuuvv"),"fromOffset":0,"endOffset":6,"streamEnd":6})
        );
        assert_eq!(
            read_s(&state, id, 0).unwrap_err(),
            json!({"error":"below_floor","floor":8})
        );
    }
}

/// A session door write checks the device lease against the enrollment. A
/// vault or keystore failure must answer `unavailable` (retry), never read as
/// "not enrolled", which would skip the lease check, and the vault's own codes
/// stay off this service.
#[cfg(test)]
mod enrollment_refusal_tests {
    use super::*;

    #[test]
    fn a_vault_outage_is_unavailable_and_no_enrollment_keeps_its_lease_answer() {
        let _kdf_slot = crate::test_support::kdf();
        let (_, state) = crate::test_support::ceremony_test_state();
        let session_ref = [0x5A; 16];
        assert_eq!(
            require_writable_lease(&state, session_ref, None).unwrap_err()["error"],
            "lease_unavailable"
        );

        let kf = state.keystore.as_ref().unwrap();
        kf.enroll_for_test();
        kf.simulate_vault_outage();
        assert_eq!(
            require_writable_lease(&state, session_ref, None).unwrap_err()["error"],
            "unavailable"
        );
    }
}
