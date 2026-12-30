use super::{app_causes::BackupObservation, *};
use backup_app::{delete_restore_points, jobs, pause};

pub(crate) struct OperationReply {
    pub(crate) value: serde_json::Value,
    pub(crate) upload_stop: Option<crate::state::UploadStopReason>,
    pub(crate) overview_causes: Option<backup_app::OverviewCauses>,
}

impl From<serde_json::Value> for OperationReply {
    fn from(value: serde_json::Value) -> Self {
        Self {
            value,
            upload_stop: None,
            overview_causes: None,
        }
    }
}

impl From<backup_app::OverviewReply> for OperationReply {
    fn from(overview: backup_app::OverviewReply) -> Self {
        Self {
            value: overview.value,
            upload_stop: None,
            overview_causes: Some(overview.causes),
        }
    }
}

/// What the replying operation can prove about its own effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Before,
    Uncertain,
    Begun,
}

impl Stage {
    pub(crate) fn wire(self) -> cortexkit_causes::Started {
        match self {
            Self::Before => "no",
            Self::Uncertain => "unknown",
            Self::Begun => "yes",
        }
        .into()
    }
}

/// A refusal that still needs to be converted to the route's standard error response.
#[derive(Debug)]
pub(crate) struct OperationRefusal {
    pub(crate) legacy: (String, String),
    pub(crate) stage: Stage,
    pub(crate) local_fault: Option<crate::https::LocalFault>,
    pub(crate) backup_observation: Option<BackupObservation>,
    pub(crate) restore_damage: Vec<crate::restore_runtime::damaged::DamagedDatabase>,
}

impl OperationRefusal {
    pub(crate) fn before(legacy: (String, String)) -> Self {
        Self {
            legacy,
            stage: Stage::Before,
            local_fault: None,
            backup_observation: None,
            restore_damage: Vec::new(),
        }
    }

    pub(crate) fn uncertain(legacy: (String, String)) -> Self {
        Self {
            legacy,
            stage: Stage::Uncertain,
            local_fault: None,
            backup_observation: None,
            restore_damage: Vec::new(),
        }
    }
}

impl From<(String, String)> for OperationRefusal {
    fn from(legacy: (String, String)) -> Self {
        Self::uncertain(legacy)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Read,
    Excluded,
    Mutation,
    KeyedMutation,
    Cancel,
}

impl Operation {
    #[deny(unreachable_patterns)]
    pub(super) fn classify(method: &str) -> Option<Self> {
        Some(match method {
            jobs::RESTORE_STATUS
            | jobs::EXPORT_STATUS
            | jobs::WATCH
            | archive::ops::LIST_OP
            | archive::ops::READ_OP
            | archive::import::STATUS_OP
            | BACKUP_STATUS_OP
            | BACKUP_USAGE_OP
            | BACKUP_OVERVIEW_OP
            | backup_app::watch::WATCH
            | backup_app::history::HISTORY
            | BACKUP_LIST_OP
            | BACKUP_BROWSE_OP
            | BACKUP_COMPUTERS_OP
            | project_files::PREVIEW
            | project_files::SOURCES
            | project_files::WATCH
            | RETAINED_ENTRIES_OP
            | VERIFY_OP
            | SESSION_READ_OP
            | SESSION_STATUS_OP
            | ROOTS_OP => Self::Read,
            session_door::OFFSETS_WATCH | backup_join::REQUEST | backup_join::STATUS => {
                Self::Excluded
            }
            jobs::RESTORE_CANCEL | jobs::EXPORT_CANCEL | crate::backup_enable::CANCEL => {
                Self::Cancel
            }
            jobs::RESTORE_START
            | jobs::EXPORT_START
            | project::OPERATION
            | project_files::BRING
            | crate::backup_enable::ENABLE
            | crate::backup_enable::JOIN
            | pause::PAUSE
            | pause::RESUME
            | delete_restore_points::OPERATION => Self::KeyedMutation,
            archive::tickets::TICKET_OP
            | archive::ops::DELETE_OP
            | archive::import::BEGIN_OP
            | archive::import::APPEND_OP
            | archive::import::COMMIT_OP
            | BACKUP_RUN_OP
            | BACKUP_PUBLISH_OP
            | EXPORT_GENERATION_OP
            | GENERATION_RETIREMENT_BACKFILL_OP
            | RESTORE_RUN_OP
            | RETENTION_SET_OP
            | RELEASE_ENTRY_FLOORS_OP
            | ENROLL_OP
            | RECOVER_OP
            | ENROLL_REQUEST_OP
            | ENROLL_CHALLENGE_OP
            | ENROLL_APPROVE_OP
            | ENROLL_COMPLETE_OP
            | REVOKE_OP
            | RECOVERY_CONFIRM_OP
            | RECOVERY_MOVE_OP
            | PURGE_OP
            | BACKUP_WIPE_OP
            | UNENROLL_OP
            | QUOTA_SET_OP
            | SESSION_ADMIT_OP
            | SESSION_STOP_EVAL_OP
            | SESSION_SEED_FENCE_OP
            | SESSION_REGISTER_OP
            | SESSION_HANDOFF_OP
            | SESSION_FORCE_TAKE_OP
            | SESSION_PARK_REPAIR_OP
            | SESSION_FORK_PUBLISH_OP => Self::Mutation,
            _ => return None,
        })
    }

    pub(super) fn accepts_dry_run(method: &str) -> bool {
        matches!(method, RESTORE_RUN_OP | delete_restore_points::OPERATION)
    }

    pub(super) fn for_params(self, method: &str, dry_run: bool) -> Self {
        if Self::accepts_dry_run(method) && dry_run {
            Self::Read
        } else {
            self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_management_op_has_exactly_one_started_policy() {
        // The classifier rejects overlapping patterns at compile time. The
        // manifest's operation list must not omit or duplicate a classification.
        let mut methods = std::collections::BTreeSet::new();
        for &method in MANAGEMENT_OPS {
            assert!(methods.insert(method), "duplicate method {method}");
            let operation =
                Operation::classify(method).unwrap_or_else(|| panic!("unclassified {method}"));
            let expected = match method {
                RESTORE_RUN_OP | delete_restore_points::OPERATION => Operation::Read,
                _ => operation,
            };
            assert_eq!(
                operation.for_params(method, true),
                expected,
                "dryRun on {method}"
            );
            assert_eq!(
                operation.for_params(method, false),
                operation,
                "no dryRun on {method}"
            );
        }
        assert_eq!(Operation::classify("unknown.method"), None);
    }
}
