//! Closed v3 operation refusals. A caller must match status and code together;
//! unknown codes and known codes under the wrong status are not typed refusals.

use super::Id;
use serde::{Deserialize, Serialize};

macro_rules! refusals {
    ($( $variant:ident => ($code:literal, $status:literal) ),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum Refusal {
            $(#[serde(rename = $code)] $variant),+
        }
        impl Refusal {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            pub fn code(self) -> &'static str { match self { $(Self::$variant => $code),+ } }
            pub fn http_status(self) -> u16 { match self { $(Self::$variant => $status),+ } }
        }
    }
}

refusals! {
    ReservationTooLong => ("reservation_too_long", 400),
    TooManySources => ("too_many_sources", 400),
    DuplicateSource => ("duplicate_source", 400),
    ContainerNotBound => ("container_not_bound", 409),
    BackupWipeRequired => ("backup_wipe_required", 409),
    FloorRankStale => ("floor_rank_stale", 409),
    GenerationNotRestorable => ("generation_not_restorable", 409),
    TakenOver => ("taken_over", 409),
    ObjectExists => ("object_exists", 409),
    ObjectBeingDeleted => ("object_being_deleted", 409),
    SetCorrupt => ("set_corrupt", 500),
    SourceNotRetained => ("source_not_retained", 409),
    ClaimBatchConflict => ("claim_batch_conflict", 409),
    TooManyOpenClaims => ("too_many_open_claims", 409),
    TooManyOpenReservations => ("too_many_open_reservations", 409),
    ReuseNotInSource => ("reuse_not_in_source", 409),
    ReuseBeingDeleted => ("reuse_being_deleted", 409),
    PublishStorageCeilingExceeded => ("publish_storage_ceiling_exceeded", 409),
    StorageCeilingExceeded => ("storage_ceiling_exceeded", 409),
    DeviceLeaseOtherInstance => ("device_lease_other_instance", 409),
    DeviceLeaseNotActive => ("device_lease_not_active", 409),
    SetDigestMismatch => ("set_digest_mismatch", 409),
    ClosureDigestMismatch => ("closure_digest_mismatch", 409),
    AdditionWithoutClaim => ("addition_without_claim", 409),
    ClaimExpired => ("claim_expired", 409),
    ContainerHandedOff => ("container_handed_off", 409),
    HeadConflict => ("head_conflict", 409),
    TailChanged => ("tail_changed", 409),
    TailUnread => ("tail_unread", 409),
    TailReadersPending => ("tail_readers_pending", 409),
    StaleControlHead => ("stale_control_head", 409),
    StaleAccountGeneration => ("stale_account_generation", 409),
    IndexExpired => ("index_expired", 409),
    InvalidInput => ("invalid_input", 400),
    ReceiptInvalid => ("receipt_invalid", 403),
    CloudPlaneVersionMismatch => ("cloud_plane_version_mismatch", 426),
    AccountPurging => ("account_purging", 409),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalReply {
    pub code: Refusal,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::wire_hex::option"
    )]
    pub object_id: Option<Id>,
}

impl RefusalReply {
    pub fn decode(status: u16, body: &[u8]) -> Option<Self> {
        let reply: Self = serde_json::from_slice(body).ok()?;
        (status == reply.code.http_status()).then_some(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v3_refusal_status_vectors_are_closed() {
        let vectors = [
            ("reservation_too_long", 400),
            ("too_many_sources", 400),
            ("duplicate_source", 400),
            ("container_not_bound", 409),
            ("backup_wipe_required", 409),
            ("floor_rank_stale", 409),
            ("generation_not_restorable", 409),
            ("taken_over", 409),
            ("object_exists", 409),
            ("object_being_deleted", 409),
            ("set_corrupt", 500),
            ("source_not_retained", 409),
            ("claim_batch_conflict", 409),
            ("too_many_open_claims", 409),
            ("too_many_open_reservations", 409),
            ("reuse_not_in_source", 409),
            ("reuse_being_deleted", 409),
            ("publish_storage_ceiling_exceeded", 409),
            ("storage_ceiling_exceeded", 409),
            ("device_lease_other_instance", 409),
            ("device_lease_not_active", 409),
            ("set_digest_mismatch", 409),
            ("closure_digest_mismatch", 409),
            ("addition_without_claim", 409),
            ("claim_expired", 409),
            ("container_handed_off", 409),
            ("head_conflict", 409),
            ("tail_changed", 409),
            ("tail_unread", 409),
            ("tail_readers_pending", 409),
            ("stale_control_head", 409),
            ("stale_account_generation", 409),
            ("index_expired", 409),
            ("invalid_input", 400),
            ("receipt_invalid", 403),
            ("cloud_plane_version_mismatch", 426),
            ("account_purging", 409),
        ];
        assert_eq!(Refusal::ALL.len(), vectors.len());
        for (code, status) in vectors {
            let b = format!("{{\"code\":\"{code}\"}}");
            let reply = RefusalReply::decode(status, b.as_bytes()).unwrap();
            assert_eq!(reply.code.code(), code);
            assert_eq!(serde_json::to_string(&reply).unwrap(), b);
            assert!(RefusalReply::decode(200, b.as_bytes()).is_none());
        }
        for old in [
            "retired_id",
            "delete_pending_reuse",
            "object_id_bound_differently",
            "claim_seq_conflict",
            "session_root_delete_pending",
            "session_union_foreign_object",
            "account_frozen",
            "future_refusal",
        ] {
            assert!(
                RefusalReply::decode(409, format!("{{\"code\":\"{old}\"}}").as_bytes()).is_none()
            );
        }
    }
}
