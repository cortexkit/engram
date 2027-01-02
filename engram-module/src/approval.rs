//! Validate management arguments before asking the person to approve an effect.

use serde_json::Value;

use crate::{
    enrollment::recovery_seal::{CopySeal, SealPlan},
    operator_confirm::{quoted_to_fit, summary, width, SUMMARY_LIMIT},
    *,
};

mod restore;

type Refusal = (String, String);

pub(crate) const ROUTINE_CONFIRM_OPERATIONS: &[&str] = &[
    QUOTA_SET_OP,
    GENERATION_RETIREMENT_BACKFILL_OP,
    SESSION_PARK_REPAIR_OP,
    backup_app::pause::PAUSE,
    backup_app::pause::RESUME,
];

/// Operations that run without a question to the person, by the reason. One that
/// isn't here and has no question in `describe` is refused, so a new operation can't
/// run without a question by oversight.
const ASKS_NOTHING: &[&str] = &[
    // These only read, or show what is there.
    BACKUP_STATUS_OP,
    BACKUP_USAGE_OP,
    BACKUP_OVERVIEW_OP,
    BACKUP_LIST_OP,
    BACKUP_BROWSE_OP,
    BACKUP_COMPUTERS_OP,
    VERIFY_OP,
    RETAINED_ENTRIES_OP,
    ROOTS_OP,
    SESSION_STATUS_OP,
    backup_app::watch::WATCH,
    backup_app::history::HISTORY,
    backup_app::jobs::RESTORE_STATUS,
    backup_app::jobs::EXPORT_STATUS,
    backup_app::jobs::WATCH,
    project_files::PREVIEW,
    project_files::SOURCES,
    project_files::WATCH,
    session_door::OFFSETS_WATCH,
    archive::ops::LIST_OP,
    archive::ops::READ_OP,
    archive::import::STATUS_OP,
    // These need the recovery key from the vault and only read with it.
    restore_runtime::preview::TRY,
    restore_runtime::preview::SOURCES,
    restore_runtime::preview::INVENTORY,
    // CortexKit itself asks the person before a whole restore, and these first
    // ask CortexKit whether the person said yes to this one.
    restore_runtime::confirmed::READY,
    restore_runtime::confirmed::PREPARE,
    restore_runtime::confirmed::FINISH,
    // These add a backup or an archive and take nothing away.
    BACKUP_RUN_OP,
    BACKUP_PUBLISH_OP,
    capture::project::OPERATION,
    archive::import::BEGIN_OP,
    archive::import::APPEND_OP,
    archive::import::COMMIT_OP,
    // The person enters the password of the archive in the app for it.
    archive::tickets::TICKET_OP,
    // The person has just started what these stop.
    backup_app::jobs::RESTORE_CANCEL,
    backup_app::jobs::EXPORT_CANCEL,
    crate::backup_enable::CANCEL,
    // The vault asks the person before it hands over what a setup needs.
    crate::backup_enable::ENABLE,
    // The computer that is asked shows the question, or the one whose person
    // approves in the next step, and no key is handed over before that.
    backup_join::REQUEST,
    backup_join::STATUS,
    ENROLL_REQUEST_OP,
    ENROLL_CHALLENGE_OP,
    // Released programs refuse these.
    SESSION_ADMIT_OP,
    SESSION_READ_OP,
    SESSION_STOP_EVAL_OP,
    SESSION_SEED_FENCE_OP,
    SESSION_REGISTER_OP,
    SESSION_HANDOFF_OP,
    SESSION_FORK_PUBLISH_OP,
];

#[derive(Default)]
pub(crate) struct PreparedApproval {
    pub(crate) summary: Option<String>,
    /// The account that the question was about, with `None` inside for a
    /// computer without backup. `None` if nothing is asked.
    account: Option<Option<[u8; 16]>>,
    pub(crate) quota_raise_only: bool,
    pub(crate) release: Option<entry_floors::ReleasePlan>,
    pub(crate) revoke: Option<RevokePlan>,
    pub(crate) unenroll: Option<enrollment::unenroll::UnenrollPlan>,
    pub(crate) recovery: Option<enrollment::RecoveryEffect>,
}

impl PreparedApproval {
    /// Refuse if this computer has left the account that the person was asked
    /// about, or joined another one. The question can be open for minutes.
    pub(crate) fn require_same_account(&self, state: &EngramState) -> Result<(), Refusal> {
        match self.account {
            Some(asked) if asked != account_of(state) => Err(account_changed()),
            _ => Ok(()),
        }
    }
}

/// The backup account of this computer. It is read without the keys, because reading
/// those can change the keystore. An account that can't be read counts as none,
/// and then the comparison refuses.
pub(crate) fn account_of(state: &EngramState) -> Option<[u8; 16]> {
    let enrollment = state.reporting_enrollment(false).ok()??;
    Some(enrollment.state.account_id)
}

pub(crate) fn account_changed() -> Refusal {
    (
        "account_changed".into(),
        "The backup account of this computer changed while the question was open. Nothing was \
         done. Try again."
            .into(),
    )
}

/// The computer's check for `engram.recovery_move`. Approving ends the old
/// backup recovery code; the other computers keep their keys and backups.
pub(crate) fn recovery_move_summary() -> String {
    "move backup recovery to your vault's recovery key; the old backup recovery code stops working, and your other computers keep backing up".into()
}

pub(crate) fn routine_confirmation_operation(
    method: &str,
    quota_raise_only: bool,
) -> Option<&'static str> {
    match method {
        QUOTA_SET_OP if quota_raise_only => Some(QUOTA_SET_OP),
        GENERATION_RETIREMENT_BACKFILL_OP => Some(GENERATION_RETIREMENT_BACKFILL_OP),
        SESSION_PARK_REPAIR_OP => Some(SESSION_PARK_REPAIR_OP),
        backup_app::pause::PAUSE => Some(backup_app::pause::PAUSE),
        backup_app::pause::RESUME => Some(backup_app::pause::RESUME),
        _ => None,
    }
}

/// What a removal leaves behind on the removed computer, and what to do first.
const LEAVES_CONVERSATIONS: &str =
    ". Its backups stay. Move its Fonsos first: long conversations can't leave it afterwards.";

/// How backup recovery changed since a pending removal started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyChange {
    /// The vault has another recovery key now.
    NewKey([u8; 16]),
    /// The removal started with the old recovery code, and the account has
    /// moved to the vault's recovery key since. `None` if this computer's
    /// vault can't say which key it holds.
    Moved(Option<[u8; 16]>),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RevokePlan {
    Remove {
        target: String,
        decline_rotation: bool,
        journal: Option<[u8; 32]>,
        /// The computer is off the list already, by this signed removal, and
        /// only the key change is missing. Another computer may have begun it.
        owed: Option<[u8; 32]>,
        seal: Option<SealPlan>,
        /// `None` when this computer has not read the current recovery copy
        /// yet, so it cannot tell whether the copy still uses the old code.
        moves_recovery: Option<bool>,
        change: Option<KeyChange>,
    },
    FinishRotation([u8; 32], SealPlan),
    ShowRecoveryCode([u8; 32]),
}

impl RevokePlan {
    /// What the person is asked, and how a refusal names what they confirmed.
    ///
    /// The other computers aren't mentioned: they get the changed keys from
    /// this one by themselves.
    fn question(&self) -> String {
        self.question_with_name(None)
    }

    fn question_with_name(&self, name: Option<&enrollment::device_name::ApprovalName>) -> String {
        match self {
            Self::Remove {
                target,
                decline_rotation,
                journal,
                owed,
                seal,
                moves_recovery,
                change,
            } => {
                let effect = if owed.is_some() {
                    "finish removing computer"
                } else if journal.is_some() {
                    "resume removing computer"
                } else {
                    "remove computer"
                };
                let keys = if *decline_rotation {
                    " from your backups; the backup keys will not change"
                } else if matches!(change, Some(KeyChange::NewKey(_))) {
                    " and change the backup keys; your recovery key has changed meanwhile, and the new one will open your backups"
                } else if matches!(change, Some(KeyChange::Moved(_))) {
                    " and change the backup keys; backup recovery moved to your vault's recovery key since the removal started"
                } else if *moves_recovery == Some(true) {
                    " from your backups, change the backup keys and use your vault's recovery key; the old recovery code stops working"
                } else if !matches!(seal, Some(SealPlan::Vault(_))) {
                    " from your backups, change the backup keys and show a new recovery code; the old one stops working"
                } else if moves_recovery.is_none() {
                    " from your backups, change the backup keys and use your vault's recovery key; any old recovery code stops working"
                } else {
                    " from your backups and change the backup keys; your recovery key still works"
                };
                // A long conversation is in the cloud with its older part, and
                // a removed computer can't read that any more. A removal that
                // goes on may have taken the computer off the list already, and
                // the questions about an old recovery code have no room.
                let starts = journal.is_none() && owed.is_none();
                let vault_key_stays = change.is_none()
                    && matches!(seal, Some(SealPlan::Vault(_)))
                    && *moves_recovery == Some(false);
                let (keys, after) = if starts && *decline_rotation {
                    (keys, LEAVES_CONVERSATIONS)
                } else if starts && vault_key_stays {
                    let keys = " and change the backup keys; your recovery key still works";
                    (keys, LEAVES_CONVERSATIONS)
                } else {
                    (keys, ". Its backups stay until you delete them.")
                };
                let words = |computer: &str| format!("{effect} {computer}{keys}{after}");
                let room = SUMMARY_LIMIT.saturating_sub(width(&words("")));
                let computer = name.map(|name| name.quoted_to_fit(room)).unwrap_or_else(|| {
                    hex_to_16(target).map_or_else(
                        || target.clone(),
                        |device| enrollment::device_name::in_words(&device, room),
                    )
                });
                words(&computer)
            }
            Self::FinishRotation(_, SealPlan::Code) => {
                "finish changing the backup keys and show a new recovery code; the old one stops working".into()
            }
            Self::FinishRotation(_, SealPlan::Vault(_)) => {
                "finish changing the backup keys; your recovery key still works".into()
            }
            Self::ShowRecoveryCode(_) => {
                "display the legacy backup recovery code for the pending key confirmation".into()
            }
        }
    }

    /// Whether an answer to this question also covers `current`. A question
    /// asked before this computer had read the recovery copy already said that
    /// an old recovery code stops working, so either answer to that is covered.
    fn covers(&self, current: &Self) -> bool {
        match (self, current) {
            (
                Self::Remove {
                    target,
                    decline_rotation,
                    journal,
                    owed,
                    seal,
                    moves_recovery: None,
                    change,
                },
                Self::Remove {
                    target: current_target,
                    decline_rotation: current_decline,
                    journal: current_journal,
                    owed: current_owed,
                    seal: current_seal,
                    moves_recovery: _,
                    change: current_change,
                },
            ) => {
                (target, decline_rotation, journal, owed, seal, change)
                    == (
                        current_target,
                        current_decline,
                        current_journal,
                        current_owed,
                        current_seal,
                        current_change,
                    )
            }
            _ => self == current,
        }
    }

    pub(crate) fn require_unchanged(&self, current: &Self) -> Result<(), Refusal> {
        if self.covers(current) {
            return Ok(());
        }
        let approved_effect = self.question();
        let current_effect = current.question();
        let change = if approved_effect == current_effect {
            "The pending removal or its recovery key changed.".into()
        } else {
            format!(
                "You confirmed: {}. The current request would: {}.",
                approved_effect.trim_end_matches('.'),
                current_effect.trim_end_matches('.')
            )
        };
        Err((
            "revoke_changed".into(),
            format!("{change} Review the current request and try again."),
        ))
    }
}

pub(crate) fn prepare_revoke(state: &EngramState, params: &Value) -> Result<RevokePlan, Refusal> {
    // The question to the person has replaced this member. A caller that still
    // sends it has to mean yes.
    if params.get("confirm").is_some() {
        confirmation(params)?;
    }
    let supplied = params
        .get("devicePseudonym")
        .map(|_| hex16_field(params, "devicePseudonym"))
        .transpose()?;
    if let Some(store) = &state.store {
        if let Some(journal) = store.revoke_journal().map_err(store_error)? {
            let target = hex16(&journal.target);
            if supplied
                .as_ref()
                .is_some_and(|supplied| *supplied != target)
            {
                return Err(("revoke_target_mismatch".into(), format!("A removal is already pending for device {target}. Resume that removal before choosing another device.")));
            }
            return Ok(RevokePlan::Remove {
                target,
                decline_rotation: journal.decline_rotation,
                journal: Some(journal.id),
                owed: None,
                seal: (!journal.decline_rotation)
                    .then(|| SealPlan::from_journal(journal.seal_format, journal.recovery_key_id))
                    .transpose()?,
                moves_recovery: Some(false),
                change: None,
            });
        }
        if let Some(wal) = store.rotation_wal().map_err(store_error)? {
            return Ok(RevokePlan::FinishRotation(
                wal.derivation_seed,
                SealPlan::from_journal(wal.seal_format, wal.recovery_key_id)?,
            ));
        }
        if let Some(pending) = store
            .pending_recovery_confirm()
            .map_err(store_error)?
            .filter(|pending| {
                pending.reset_record.is_some()
                    || pending.rekey_record.is_some()
                    || (supplied.is_none()
                        && !state.keystore.as_ref().is_some_and(|kf| {
                            kf.reporting_enrollment(false).ok().flatten().is_some_and(
                                |enrollment| {
                                    enrollment::recovery_seal::uses_vault_key(
                                        &enrollment.state.wrapper_wire,
                                    )
                                },
                            )
                        }))
            })
        {
            return Ok(RevokePlan::ShowRecoveryCode(pending.code_hash));
        }
    }
    let target = supplied.ok_or_else(|| invalid("devicePseudonym must be 32 hex chars"))?;
    let decline_rotation = optional_bool(params, "declineRotation")?;
    let owed = match hex_to_16(&target) {
        Some(device) if !decline_rotation => state.noted_owed_removal(device)?,
        _ => None,
    };
    Ok(RevokePlan::Remove {
        target,
        decline_rotation,
        journal: None,
        owed,
        seal: None,
        moves_recovery: Some(false),
        change: None,
    })
}

impl RevokePlan {
    /// Note how backup recovery changed since a pending removal started, given
    /// what locks the account's `copy` now. This reads only the local vault. A
    /// vault that can't be read is not a new key; the removal reports that
    /// itself if it needs the key.
    pub(crate) fn note_key_change(&mut self, state: &EngramState, copy: CopySeal) {
        if let Self::Remove {
            journal: Some(_),
            seal: Some(started_with),
            change,
            ..
        } = self
        {
            let vault = || state.recovery_seal_key().ok().map(|key| key.id);
            *change = match started_with {
                SealPlan::Vault(id) => vault().filter(|now| now != id).map(KeyChange::NewKey),
                SealPlan::Code => {
                    matches!(copy, CopySeal::Vault(_)).then(|| KeyChange::Moved(vault()))
                }
            };
        }
    }

    pub(crate) fn declines_key_change(&self) -> bool {
        matches!(
            self,
            Self::Remove {
                decline_rotation: true,
                ..
            }
        )
    }

    /// A new removal that keeps the backup keys. One that has begun may be in the
    /// account's history already, and only the cloud can tell.
    fn starts_without_key_change(&self) -> bool {
        self.declines_key_change() && matches!(self, Self::Remove { journal: None, .. })
    }

    /// Whether `device` is off the list, and only the key change is missing.
    pub(crate) fn finishes_removal_of(&self, device: [u8; 16]) -> bool {
        matches!(self, Self::Remove { owed: Some(_), target, .. } if *target == hex16(&device))
    }

    /// Note what the account's history says about the computer now.
    pub(crate) fn note_owed_removal(&mut self, removal: Option<[u8; 32]>) {
        if let Self::Remove { owed, .. } = self {
            *owed = removal;
        }
    }

    /// The recovery key that replaced the one a pending removal started with.
    pub(crate) fn new_key(&self) -> Option<[u8; 16]> {
        match self {
            Self::Remove {
                change: Some(KeyChange::NewKey(id)),
                ..
            } => Some(*id),
            _ => None,
        }
    }

    pub(crate) fn resolve_seal(
        &mut self,
        state: &EngramState,
        current_copy: impl FnOnce() -> Result<CopySeal, Refusal>,
    ) -> Result<Option<enrollment::recovery_seal::RecoverySealKey>, Refusal> {
        if let Self::Remove {
            journal: None,
            decline_rotation: false,
            seal,
            moves_recovery,
            ..
        } = self
        {
            let copy = current_copy()?;
            let (plan, key) = state.choose_recovery_seal(matches!(copy, CopySeal::Vault(_)))?;
            *moves_recovery = match (plan, copy) {
                (SealPlan::Code, _) | (_, CopySeal::Vault(_)) => Some(false),
                (_, CopySeal::Code) => Some(true),
                (_, CopySeal::Unread) => None,
            };
            *seal = Some(plan);
            if plan == SealPlan::Code {
                if let Some(pending) = state
                    .store
                    .as_ref()
                    .map(|store| store.pending_recovery_confirm())
                    .transpose()
                    .map_err(store_error)?
                    .flatten()
                {
                    *self = Self::ShowRecoveryCode(pending.code_hash);
                }
            }
            return Ok(key);
        }
        Ok(None)
    }
}

/// The checked removal together with the question about it.
fn prepare_revoke_prompt(
    state: &EngramState,
    params: &Value,
) -> Result<(RevokePlan, String), Refusal> {
    let mut plan = prepare_revoke(state, params)?;
    validate_cloud_arguments(params)?;
    // Loading keys can migrate the keystore, and syncing the roster signs
    // requests and writes state. Until approval, use only the cached copy and
    // a local vault read, unless they already say that the removal would be
    // refused. Execution checks the plan against the cloud again.
    let enrollment = state
        .keystore
        .as_ref()
        .map_or(Ok(None), |kf| kf.reporting_enrollment(false))
        .map_err(crate::state::enrollment_load_failure)?
        .ok_or((
            "not_enrolled".into(),
            crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
        ))?;
    preflight(state, REVOKE_OP, params)?;
    let copy = CopySeal::cached(&enrollment.state);
    plan.note_key_change(state, copy);
    if let Some(key) = plan.resolve_seal(state, || Ok(copy))? {
        let current = state.vault_key_for_question(params, &enrollment.state, key.id)?;
        if current != copy {
            drop(plan.resolve_seal(state, || Ok(current))?);
        }
    } else if plan.starts_without_key_change() {
        if let Some(vault) = state.vault_key_of_a_removal_without_key_change(copy)? {
            state.vault_key_for_question(params, &enrollment.state, vault)?;
        }
    }
    let name = match &plan {
        RevokePlan::Remove { target, .. } => hex_to_16(target).and_then(|device| {
            enrollment::device_name::disambiguated_for_approval(
                state,
                &enrollment.state,
                device,
                None,
            )
        }),
        _ => None,
    };
    let question = summary(plan.question_with_name(name.as_ref()))?;
    Ok((plan, question))
}

pub(crate) fn prepare_call(
    state: &EngramState,
    method: &str,
    params: &Value,
) -> Result<PreparedApproval, Refusal> {
    if ASKS_NOTHING.contains(&method) {
        return Ok(PreparedApproval::default());
    }
    // Read before the question is written, so that a change in between counts.
    let account = account_of(state);
    let mut approval = prepare_question(state, method, params)?;
    approval.account = approval.summary.is_some().then_some(account);
    Ok(approval)
}

fn prepare_question(
    state: &EngramState,
    method: &str,
    params: &Value,
) -> Result<PreparedApproval, Refusal> {
    if method == RELEASE_ENTRY_FLOORS_OP {
        let plan = entry_floors::prepare_release(state, params)?;
        let summary = release_summary(
            plan.entries
                .iter()
                .map(|entry| (entry.device_status, entry.entry_id.as_str())),
            plan.logical_bytes,
        )?;
        return Ok(PreparedApproval {
            summary: Some(summary),
            release: Some(plan),
            ..Default::default()
        });
    }
    if method == REVOKE_OP {
        let (revoke, question) = prepare_revoke_prompt(state, params)?;
        return Ok(PreparedApproval {
            summary: Some(question),
            revoke: Some(revoke),
            ..Default::default()
        });
    }
    if method == UNENROLL_OP {
        let plan = prepare_unenroll(state, params)?;
        return Ok(PreparedApproval {
            summary: Some(summary(plan.description())?),
            unenroll: Some(plan),
            ..Default::default()
        });
    }
    if method == RECOVER_OP {
        let (effect, question) = prepare_recovery(state, params)?;
        return Ok(PreparedApproval {
            summary: Some(question),
            recovery: Some(effect),
            ..Default::default()
        });
    }
    let summary = prepare(state, method, params)?;
    let quota_raise_only = if method == QUOTA_SET_OP && summary.is_some() {
        check_quota_raise(state, params)?
    } else {
        false
    };
    Ok(PreparedApproval {
        summary,
        quota_raise_only,
        ..Default::default()
    })
}

fn check_quota_raise(state: &EngramState, params: &Value) -> Result<bool, Refusal> {
    let requested = number(params, "quotaBytes")?;
    let limits = || {
        let enrollment = state.enrollment_checked().ok()??;
        let target = state.cloud_target(params)?;
        target.ensure_worker_token(&enrollment).ok()?;
        target.quota_limits(&enrollment.account_id).ok()
    };
    // Unknown (including a failed read) and unchanged quotas must still prompt.
    let Some((current, max)) = limits() else {
        return Ok(false);
    };
    if let Some(max) = max {
        if requested > engram_core::cloud::rows::effective_quota(current) && requested > max {
            return Err(crate::cloud::quota::account_limit_refusal(max, requested));
        }
    }
    Ok(requested > current)
}

fn prepare_unenroll(
    state: &EngramState,
    params: &Value,
) -> Result<enrollment::unenroll::UnenrollPlan, Refusal> {
    phrase(params, "confirmPhrase", "delete my local engram enrollment")?;
    validate_cloud_arguments(params)?;
    state.unenroll_preflight(params)
}

fn invalid(message: impl Into<String>) -> Refusal {
    ("invalid_request".into(), message.into())
}

/// The confirmation prompt for a floor release. The prompt holds at most 200
/// characters, so it can't list every entry: the operator chose the entries
/// from `engram.retained_entries`. It names how many entries each kind of
/// device loses and which modules they belong to, and drops the module names,
/// then the per-device counts, when the full text would not fit.
fn release_summary<'a>(
    entries: impl IntoIterator<Item = (entry_floors::DeviceStatus, &'a str)>,
    logical_bytes: u64,
) -> Result<String, Refusal> {
    let mut devices =
        std::collections::BTreeMap::<_, (usize, std::collections::BTreeSet<&str>)>::new();
    let mut count = 0;
    for (status, entry_id) in entries {
        count += 1;
        let group = devices.entry((status as u8, status.label())).or_default();
        group.0 += 1;
        group.1.insert(match entry_id.split('/').next() {
            _ if entry_id == "engram/settings" => "CortexKit settings",
            Some("repo") => "projects",
            Some(module) => health::module_names::module_name(module),
            None => entry_id,
        });
    }
    let size = human_bytes(logical_bytes);
    let detailed = devices
        .iter()
        .map(|((_, label), (n, modules))| {
            let modules = modules.iter().copied().collect::<Vec<_>>().join(", ");
            format!("{label} {n} ({modules})")
        })
        .collect::<Vec<_>>()
        .join("; ");
    let brief = devices
        .iter()
        .map(|((_, label), (n, _))| format!("{label} {n}"))
        .collect::<Vec<_>>()
        .join("; ");
    for groups in [detailed, brief] {
        let text = format!(
            "release {count} retired backup entries, {size} uncompressed: {groups}; deleted after grace period"
        );
        if text.len() <= 200 {
            return summary(text);
        }
    }
    summary(format!(
        "release {count} retired backup entries, {size} uncompressed; deleted after grace period"
    ))
}

pub(crate) fn human_bytes(bytes: u64) -> String {
    match bytes {
        b if b >= 1_000_000_000 => format!("{:.1} GB", b as f64 / 1e9),
        b if b >= 1_000_000 => format!("{:.1} MB", b as f64 / 1e6),
        b => format!("{b} bytes"),
    }
}

fn text<'a>(params: &'a Value, field: &str) -> Result<&'a str, Refusal> {
    params[field]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(format!("{field} must be a non-empty string")))
}

fn number(params: &Value, field: &str) -> Result<u64, Refusal> {
    params[field]
        .as_u64()
        .ok_or_else(|| invalid(format!("{field} must be an unsigned integer")))
}

fn optional_number(params: &Value, field: &str) -> Result<Option<u64>, Refusal> {
    params.get(field).map(|_| number(params, field)).transpose()
}

pub(crate) fn optional_bool(params: &Value, field: &str) -> Result<bool, Refusal> {
    params
        .get(field)
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| invalid(format!("{field} must be a boolean")))
        })
        .transpose()
        .map(|value| value.unwrap_or(false))
}

fn confirmation(params: &Value) -> Result<(), Refusal> {
    if params["confirm"] == true {
        Ok(())
    } else {
        Err((
            "confirmation_required".into(),
            "confirm:true is required".into(),
        ))
    }
}

fn phrase(params: &Value, field: &str, expected: &str) -> Result<(), Refusal> {
    if params[field].as_str() == Some(expected) {
        Ok(())
    } else {
        Err((
            "confirmation_required".into(),
            format!("{field} must exactly equal {expected:?}"),
        ))
    }
}

fn hex16_field(params: &Value, field: &str) -> Result<String, Refusal> {
    hex_to_16(text(params, field)?)
        .map(|value| hex16(&value))
        .ok_or_else(|| invalid(format!("{field} must be 32 hex chars")))
}

/// Only management effects gated by operator confirmation produce a summary.
/// The request stays owned by its serving task while confirmation is pending;
/// neither the summary nor an approval is stored for a subsequent call.
pub(crate) fn prepare(
    state: &EngramState,
    method: &str,
    params: &Value,
) -> Result<Option<String>, Refusal> {
    if method == UNENROLL_OP {
        return summary(prepare_unenroll(state, params)?.description()).map(Some);
    }
    if method == REVOKE_OP {
        return prepare_revoke_prompt(state, params).map(|(_, question)| Some(question));
    }
    if method == RECOVER_OP {
        return prepare_recovery(state, params).map(|(_, question)| Some(question));
    }
    let effect = describe(state, method, params)?;
    if effect.is_none() {
        return Ok(None);
    }
    preflight(state, method, params)?;
    if resumes_recorded_operation(state, method, params)? {
        return Ok(None);
    }
    Ok(effect)
}

/// Whether `method` with `params` only resumes an operation this device has
/// already recorded for its current account: a wipe that the cloud has taken in
/// (without `fresh`), or a purge intent awaiting its sweep. What is left of these
/// deletes nothing in the cloud that the person hasn't agreed to lose.
///
/// A wipe that is only `prepared` may never have reached the cloud. The other
/// computers went on backing up meanwhile, maybe for weeks, and sending it now
/// would delete that, too. So the person is asked again, as for a fresh operation.
fn resumes_recorded_operation(
    state: &EngramState,
    method: &str,
    params: &Value,
) -> Result<bool, Refusal> {
    if !matches!(method, BACKUP_WIPE_OP | PURGE_OP) {
        return Ok(false);
    }
    let Some(store) = state.store.as_ref() else {
        return Ok(false);
    };
    let Some(current) = state.enrollment_checked()? else {
        return Ok(false);
    };
    Ok(match method {
        BACKUP_WIPE_OP => {
            !optional_bool(params, "fresh")?
                && store
                    .backup_wipe_journal()
                    .map_err(store_error)?
                    .is_some_and(|journal| {
                        journal.account_id == current.account_id
                            && !matches!(journal.phase.as_str(), "prepared" | "complete")
                    })
        }
        PURGE_OP => store
            .pending_purge()
            .map_err(store_error)?
            .is_some_and(|pending| pending.account_id == current.account_id),
        _ => false,
    })
}

fn enrollment_guard(
    state: &EngramState,
    method: &str,
) -> Result<Option<crate::keystore::ceremony::CeremonyGuard>, Refusal> {
    if !matches!(
        method,
        ENROLL_OP | ENROLL_APPROVE_OP | ENROLL_COMPLETE_OP | RECOVER_OP | RECOVERY_CONFIRM_OP
    ) {
        return Ok(None);
    }
    let guard = crate::keystore::ceremony::lock();
    if let Some(file) = &state.keystore {
        file.require_no_erasure()
            .map_err(crate::keystore::ceremony_failure)?;
    }
    Ok(Some(guard))
}

/// What a purge takes away besides the backups: the cloud's recovery copy of the
/// keys that archive files are protected by, and the only copy of the older part
/// of long conversations.
pub(crate) fn purge_effect(state: &EngramState) -> Result<String, Refusal> {
    let enrollment = state
        .reporting_enrollment(false)
        .map_err(|message| ("unavailable".into(), message))?;
    let files = match enrollment {
        Some(enrollment) => {
            crate::archive::ops::files_of_account(state, Some(enrollment.state.account_id))?
        }
        None => 0,
    };
    let archives = match files {
        0 => String::new(),
        files => format!(
            "; {} can't be opened once this computer leaves the account",
            enrollment::unenroll::archive_files(files)
        ),
    };
    Ok(format!("permanently purge the backup account and all cloud backups{archives}; long conversations can't be moved or archived afterwards"))
}

fn describe(state: &EngramState, method: &str, params: &Value) -> Result<Option<String>, Refusal> {
    let lifecycle = enrollment_guard(state, method)?;
    let effect = match method {
        archive::ops::DELETE_OP => {
            let id = archive::ops::archive_id(params)?;
            format!(
                "permanently delete Fonso archive {}; this may be the only copy",
                hex16(&id)
            )
        }
        RETENTION_SET_OP => {
            let (generations, days) = retention_policy_params(params)?;
            format!(
                "set backup retention to {generations} generations and {}",
                days.map(|n| format!("{n} days"))
                    .unwrap_or_else(|| "no age limit".into())
            )
        }
        QUOTA_SET_OP => {
            let quota = number(params, "quotaBytes")?;
            format!("set the backup account storage quota to {quota} bytes")
        }
        PURGE_OP => {
            phrase(
                params,
                "confirmPhrase",
                "delete my cloud backups permanently",
            )?;
            purge_effect(state)?
        }
        BACKUP_WIPE_OP => {
            let fresh = optional_bool(params, "fresh")?;
            let action = if fresh { "start a new wipe of" } else { "wipe" };
            // An unfinished wipe can be weeks old when it is asked about again,
            // so the question says up to when and whose backups it takes. Uploads
            // resume by themselves afterwards. There is no room for that, because
            // the question has to name what is lost for good.
            format!("{action} all backups and conversation copies of all computers up to now; account, computers, Fonso records and memory streams stay; long conversations can't be moved or archived afterwards")
        }
        UNENROLL_OP => {
            phrase(params, "confirmPhrase", "delete my local engram enrollment")?;
            "delete local enrollment, keys, staged backups and session read cache".into()
        }
        ENROLL_OP => {
            let local_only = optional_bool(params, "localOnly")?;
            optional_number(params, "quotaBytes")?;
            let existing = state.enrollment_checked()?;
            // Once the keystore exists, enrollment can redisplay its pending
            // recovery code from durable derivation material. That redisplay
            // does not create an account or require the original account JWT.
            if existing.is_none() && !local_only {
                if number(params, "quotaBytes")? == 0 {
                    return Err((
                        "quota_bytes_required".into(),
                        "quotaBytes must be positive".into(),
                    ));
                }
                if let Some(jwt) = params.get("accountJwt") {
                    account_id_from_jwt_sub(
                        jwt.as_str()
                            .ok_or_else(|| invalid("accountJwt must be a string"))?,
                    )?;
                }
            }
            if let Some(existing) = existing {
                let action = if existing.genesis_recovery_confirmed
                    || enrollment::recovery_seal::uses_vault_key(&existing.wrapper_wire)
                {
                    "check the existing backup enrollment for account"
                } else {
                    "display the pending legacy backup recovery code for account"
                };
                format!("{action} {}", hex16(&existing.account_id))
            } else if local_only {
                "create a local backup account and protect its recovery copy".into()
            } else {
                format!(
                    "enable cloud backup with a quota of {} bytes and protect recovery with your vault's recovery key",
                    number(params, "quotaBytes")?
                )
            }
        }
        RECOVER_OP => recovery_question(state, params)?.1,
        RECOVERY_CONFIRM_OP => {
            let code = text(params, "recoveryCode")?;
            engram_core::wrapper::normalize_code(code)
                .map_err(|error| ("recovery_code_invalid".into(), format!("{error:?}")))?;
            "finish a pending legacy recovery-code confirmation".into()
        }
        REVOKE_OP => prepare_revoke(state, params)?.question(),
        ENROLL_APPROVE_OP => {
            confirmation(params)?;
            let challenge = decode_fixed_blob(params, "challengeId")?;
            format!(
                "enroll a device and export account keys for challenge {}",
                hex32(&challenge)
            )
        }
        ENROLL_COMPLETE_OP => {
            let challenge = decode_blob(params, "challengeBlob")?;
            engram_core::enrollment::EnrollmentChallenge::decode(&challenge)
                .map_err(|error| invalid(format!("challengeBlob: {error:?}")))?;
            if params.get("approveBlob").is_none() {
                return Ok(None);
            }
            let approve = decode_blob(params, "approveBlob")?;
            let guard = lifecycle
                .as_ref()
                .expect("enroll completion holds the lifecycle lock");
            let pending = state
                .store
                .as_ref()
                .ok_or_else(|| ("no_storage".into(), "no managed storage".into()))?
                .pending_enrollment()
                .map_err(store_error)?
                .ok_or_else(|| {
                    (
                        "enrollment_missing".into(),
                        "no pending enrollment request".into(),
                    )
                })?;
            let kf = state
                .keystore
                .as_ref()
                .ok_or(("no_storage".into(), "no keystore home".into()))?;
            let ceremonies = guard.open(kf).map_err(crate::keystore::ceremony_failure)?;
            let secrets = ceremonies
                .requester(pending.request_digest)
                .map_err(crate::keystore::ceremony_failure)?;
            engram_core::enrollment::open_approve_blob(
                &pending.request_blob,
                *secrets.ephemeral_secret,
                &challenge,
                &approve,
            )
            .map_err(|error| invalid(format!("approveBlob: {error:?}")))?;
            "install transferred backup account keys and device enrollment".into()
        }
        EXPORT_GENERATION_OP => {
            let generation = number(params, "generationSeq")?;
            let dir = text(params, "dir")?;
            requested_generation_device(params)?;
            restore_runtime::identity::Choice::of_export(params)?;
            let effect = |dir: &str| {
                format!("export generation {generation} including private account keys into {dir}")
            };
            let [dir] = quoted_to_fit(effect("").len(), [dir]);
            effect(&dir)
        }
        GENERATION_RETIREMENT_BACKFILL_OP => {
            let generation = number(params, "deviceSeq")?;
            let publication = hex16_field(params, "pubId")?;
            hex_to_32(text(params, "commitHash")?)
                .ok_or_else(|| invalid("commitHash must be 64 hex chars"))?;
            if text(params, "evidence")?.trim().is_empty() {
                return Err(invalid("evidence must not be blank"));
            }
            phrase(params, "confirm", "BACKFILL RETIRED GENERATION EVIDENCE")?;
            format!("record retired generation {generation} publication {publication} as operator-attested history")
        }
        RESTORE_RUN_OP => {
            let paths = parse_restore_paths(params)?;
            if paths.as_ref().is_some_and(Vec::is_empty) {
                return Err((
                    "restore_paths_unmatched".into(),
                    "requested paths matched no manifest entries: []".into(),
                ));
            }
            let computer = requested_generation_device(params)?;
            let generation = optional_number(params, "generation")?;
            for field in ["overwrite", "keepBackup", "dryRun"] {
                optional_bool(params, field)?;
            }
            let target = restore_runtime::restore_target_root(params)?;
            restore_runtime::identity::Choice::of_restore(params)?;
            let entry = requested_entry(params)?;
            let selectors = paths.or_else(|| entry.map(|entry| vec![entry.into()]));
            // A dry run creates only disposable preparation work, never installs.
            if params["dryRun"] == true {
                return Ok(None);
            }
            // The app names this computer by its ID, too.
            let own = state
                .enrollment_checked()?
                .map(|keys| keys.device_pseudonym);
            let computer = computer.filter(|id| Some(*id) != own);
            let entries = match (&computer, state.store.as_ref()) {
                (None, Some(store)) => entries_of(store, generation, &params["manifestId"]),
                _ => None,
            };
            restore::Restore {
                selectors,
                entries,
                generation,
                computer: computer.map(|id| restore::computer(&id)),
                target,
                overwrite: params["overwrite"] == true,
                keep_copies: params["keepBackup"] != false,
            }
            .question()
        }
        SESSION_FORCE_TAKE_OP => {
            confirmation(params)?;
            let session = EngramState::session_ref(params)?;
            format!("forcibly replace the writer of session {}", hex16(&session))
        }
        SESSION_PARK_REPAIR_OP => {
            let session = EngramState::session_ref(params)?;
            let retry = optional_number(params, "retryGeneration")?;
            let abandon = optional_bool(params, "abandon")?;
            if retry.is_none() && !abandon {
                return Err(invalid("provide retryGeneration or abandon:true"));
            }
            if let Some(generation) = retry {
                format!(
                    "retry takeover of parked session {} (retryGeneration request={generation})",
                    hex16(&session)
                )
            } else {
                format!("abandon the parked writer of session {}", hex16(&session))
            }
        }
        method if ASKS_NOTHING.contains(&method) => return Ok(None),
        _ => {
            return Err((
                "internal_error".into(),
                "Engram doesn't know what to ask before this operation, so it didn't start.".into(),
            ))
        }
    };
    validate_cloud_arguments(params)?;
    let effect = summary(effect)?;
    Ok(Some(effect))
}

/// The IDs of everything in a backup of this computer, by its own record. Nothing
/// depends on it but the words of a question, so it is `None` if that can't be read.
fn entries_of(
    store: &engram_store::EngramStore,
    generation: Option<u64>,
    manifest: &Value,
) -> Option<std::collections::BTreeSet<String>> {
    let row = match generation {
        Some(_) => store.generation(generation),
        None => store.newest_published_generation(),
    };
    let row = row.ok()??;
    // The same number can also be that of another backup.
    if manifest
        .as_str()
        .is_some_and(|wanted| hex_to_16(wanted) != Some(row.manifest_object_id))
    {
        return None;
    }
    let entries = row.generation_closure_entries?.into_keys();
    Some(entries.collect())
}

fn validate_cloud_arguments(params: &Value) -> Result<(), Refusal> {
    if !params.is_object() {
        return Err(invalid("params must be an object"));
    }
    // Validate shared cloud argument types, even if a local retry will not use
    // them. A malformed value must not cause a presence prompt.
    for field in ["workerUrl", "accountJwt", "enableAttestation"] {
        if params.get(field).is_some() {
            text(params, field)?;
        }
    }
    Ok(())
}

pub(crate) fn project_files_summary(
    request: &crate::project_files::Request,
    params: &Value,
    peer: Option<&str>,
) -> Result<String, Refusal> {
    validate_cloud_arguments(params)?;
    let computer = restore::computer(&request.computer()?);
    let generation = request
        .generation
        .map_or_else(|| "latest".into(), |rank| rank.to_string());
    let effect = |source: &str, target: &str, name: &str| {
        let asked = peer.map_or_else(String::new, |_| format!("; asked from {name}"));
        format!(
            "Bring files from {source} on {computer} ({generation}) into {target}; keep local edits{asked}"
        )
    };
    let [source, target, name] = quoted_to_fit(
        effect("", "", "").len(),
        [
            request.source_path(),
            &request.target_root.to_string_lossy(),
            peer.unwrap_or(""),
        ],
    );
    summary(effect(&source, &target, &name))
}

fn preflight(state: &EngramState, method: &str, params: &Value) -> Result<(), Refusal> {
    if method == archive::ops::DELETE_OP {
        // Local archives can exist without backup enrollment or readable keys.
        return archive::require_cleanup(state, method);
    }
    let _lifecycle = enrollment_guard(state, method)?;
    let needs_enrollment = !matches!(
        method,
        ENROLL_OP
            | RECOVER_OP
            | ENROLL_COMPLETE_OP
            | RECOVERY_CONFIRM_OP
            | GENERATION_RETIREMENT_BACKFILL_OP
            | SESSION_FORCE_TAKE_OP
            | SESSION_PARK_REPAIR_OP
    );
    if method == RESTORE_RUN_OP {
        state.check_recovery_rekey_pending()?;
    }
    // Loading an older keystore can migrate its secrets. Recovery must first
    // authenticate the chain-named copy, and revoke checks only metadata until
    // the operator approves.
    if !matches!(method, RECOVER_OP | REVOKE_OP)
        && state.enrollment_checked()?.is_none()
        && needs_enrollment
    {
        return Err((
            "not_enrolled".into(),
            crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
        ));
    }
    state
        .store
        .as_ref()
        .ok_or_else(|| ("no_storage".into(), "no managed storage".into()))?;
    if !matches!(
        method,
        GENERATION_RETIREMENT_BACKFILL_OP | SESSION_FORCE_TAKE_OP | SESSION_PARK_REPAIR_OP
    ) {
        state
            .keystore
            .as_ref()
            .ok_or_else(|| ("no_storage".into(), "no keystore home".into()))?;
    }
    if let Some(url) = params.get("workerUrl") {
        let url = reqwest::Url::parse(
            url.as_str()
                .ok_or_else(|| invalid("workerUrl must be a string"))?,
        )
        .map_err(|_| invalid("workerUrl must be an HTTP(S) URL"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(invalid("workerUrl must be an HTTP(S) URL"));
        }
    }
    if method == RECOVER_OP {
        state.recovery_worker_url(params)?;
    }
    if matches!(
        method,
        RETENTION_SET_OP | QUOTA_SET_OP | PURGE_OP | BACKUP_WIPE_OP | EXPORT_GENERATION_OP
    ) {
        let target = state.cloud_target_for_publish(params)?;
        let code = match method {
            RETENTION_SET_OP => "cloud_unconfigured",
            EXPORT_GENERATION_OP => "export_cloud_not_configured",
            _ => "cloud_required",
        };
        target.ok_or_else(|| {
            (
                code.into(),
                "the operation requires the cloud control plane".into(),
            )
        })?;
    }
    Ok(())
}

/// The question before a recovery, and what a yes to it allows.
fn prepare_recovery(
    state: &EngramState,
    params: &Value,
) -> Result<(enrollment::RecoveryEffect, String), Refusal> {
    let (effect, question) = {
        let _lifecycle = enrollment_guard(state, RECOVER_OP)?;
        recovery_question(state, params)?
    };
    let question = summary(question)?;
    preflight(state, RECOVER_OP, params)?;
    Ok((effect, question))
}

fn recovery_question(
    state: &EngramState,
    params: &Value,
) -> Result<(enrollment::RecoveryEffect, String), Refusal> {
    use enrollment::RecoveryEffect::{MissingKeys, NewDeviceKey};
    let account = enrollment::validate_recovery_request(params)?;
    let credential = if params.get("derivedKey").is_some() {
        "your vault's recovery key"
    } else {
        "the old backup recovery code"
    };
    let effect = state.recovery_effect(account);
    let result = match effect {
        MissingKeys => "add the backup keys that this computer lacks",
        NewDeviceKey => "enroll this computer with a fresh device key",
    };
    let question = format!("recover backup account {account} using {credential} and {result}");
    Ok((effect, question))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator_confirm::quoted;

    /// Operations whose own handler asks the person, if there is something to ask.
    /// They never come to `prepare_call`.
    const ASKS_ITSELF: &[&str] = &[
        // Only on a computer that shares its entry in the backup with another one.
        crate::backup_enable::JOIN,
        backup_app::delete_restore_points::OPERATION,
        backup_app::jobs::RESTORE_START,
        backup_app::jobs::EXPORT_START,
        backup_app::pause::PAUSE,
        backup_app::pause::RESUME,
        project_files::BRING,
        RECOVERY_MOVE_OP,
    ];

    #[test]
    fn release_summary_fits_the_prompt_for_many_entries() {
        use entry_floors::DeviceStatus::{Enrolled, This};
        // Twelve entries from three modules on two devices: listing each by
        // name would exceed the prompt's 200 characters.
        let entries = [
            (This, "broca/durable-archive"),
            (This, "broca/durable-media"),
            (This, "broca/durable-wals"),
            (This, "prefrontal-core/archive"),
            (This, "prefrontal-core/artifact-cas"),
            (This, "prefrontal-core/attachments"),
            (This, "prefrontal-core/sidekick-answers"),
            (This, "prefrontal-core/store"),
            (This, "thalamus-pi/removals"),
            (This, "thalamus-pi/store"),
            (This, "thalamus/store"),
            (Enrolled, "prefrontal-core/store"),
        ];
        let text = release_summary(entries, 20_970_000_000).unwrap();
        assert_eq!(
            text,
            "release 12 retired backup entries, 21.0 GB uncompressed: this computer 11 \
             (Model Runner, prefrontal-core, thalamus, thalamus-pi); another computer 1 \
             (prefrontal-core); deleted after grace period"
        );
        let project = format!("repo/{}/tree/{}", hex_bytes(b"/w/shop"), hex_bytes(b"docs"));
        let entries = [
            (This, "claustrum/store"),
            (This, "claustrum/trust"),
            (This, "engram/settings"),
            (This, project.as_str()),
        ];
        assert_eq!(
            release_summary(entries, 1).unwrap(),
            "release 4 retired backup entries, 1 bytes uncompressed: this computer 4 (CortexKit \
             settings, Credential Vault, projects); deleted after grace period"
        );
        let many = (0..64).map(|n| {
            (
                This,
                if n % 2 == 0 {
                    "a-very-long-module-name/x"
                } else {
                    "another-long-module-name/y"
                },
            )
        });
        let many = many.chain((0..64).map(|n| {
            (
                Enrolled,
                ["third-long-module-name/z", "fourth-long-module-name/w"][n % 2],
            )
        }));
        let text = release_summary(many, 1).unwrap();
        assert_eq!(
            text,
            "release 128 retired backup entries, 1 bytes uncompressed: this computer 64; \
             another computer 64; deleted after grace period"
        );
    }
    fn valid_requests() -> Vec<(&'static str, Value)> {
        let code = engram_core::wrapper::generate_code(&[7; 16]);
        vec![
            (RETENTION_SET_OP, json!({"keepGenerations":3,"keepDays":7})),
            (QUOTA_SET_OP, json!({"quotaBytes":4096})),
            (
                PURGE_OP,
                json!({"confirmPhrase":"delete my cloud backups permanently"}),
            ),
            (BACKUP_WIPE_OP, json!({})),
            (
                UNENROLL_OP,
                json!({"confirmPhrase":"delete my local engram enrollment"}),
            ),
            (ENROLL_OP, json!({"localOnly":true})),
            (
                RECOVER_OP,
                json!({"accountId":"11".repeat(16),"accountJwt":"fixture-account-jwt","recoveryCode":code.as_str()}),
            ),
            (RECOVERY_CONFIRM_OP, json!({"recoveryCode":code.as_str()})),
            (
                REVOKE_OP,
                json!({"confirm":true,"devicePseudonym":"22".repeat(16)}),
            ),
            (
                ENROLL_APPROVE_OP,
                json!({"confirm":true,"challengeId":engram_core::jwt::b64url_encode(&[3;32])}),
            ),
            (
                EXPORT_GENERATION_OP,
                json!({"generationSeq":8,"dir":"/tmp/export"}),
            ),
            (
                GENERATION_RETIREMENT_BACKFILL_OP,
                json!({"deviceSeq":9,"pubId":"33".repeat(16),"commitHash":"44".repeat(32),"evidence":"independent ledger","confirm":"BACKFILL RETIRED GENERATION EVIDENCE"}),
            ),
            (
                RESTORE_RUN_OP,
                json!({"generation":5,"paths":["magic-context/store"],"targetRoot":if cfg!(windows) { "C:/tmp/restore" } else { "/tmp/restore" },"overwrite":true}),
            ),
            (
                SESSION_FORCE_TAKE_OP,
                json!({"sessionRef":"55".repeat(16),"confirm":true}),
            ),
            (
                SESSION_PARK_REPAIR_OP,
                json!({"sessionRef":"55".repeat(16),"abandon":true}),
            ),
        ]
    }

    #[test]
    fn revoke_prompt_refuses_target_different_from_the_journal() {
        use crate::test_support::{ceremony_test_state, enroll_local_only, kdf};
        let _slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        let account_id = state.enrollment().unwrap().account_id;
        state
            .store
            .as_ref()
            .unwrap()
            .put_revoke_journal(&engram_store::RevokeJournal {
                id: [4; 32],
                account_id,
                target: [5; 16],
                attempts: vec![vec![7]],
                derivation_seed: Some([8; 32]),
                seal_format: None,
                recovery_key_id: None,
                decline_rotation: false,
                capacity_blocked: false,
            })
            .unwrap();
        let request = json!({"confirm":true, "devicePseudonym": hex16(&[6; 16])});
        let reason = prepare(&state, REVOKE_OP, &request)
            .expect_err("must refuse before producing a prompt");
        assert_eq!(reason.0, "revoke_target_mismatch");
        assert!(reason.1.contains(&hex16(&[5; 16])));
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn revoke_prompt_expires_when_a_journal_appears_during_confirmation() {
        use crate::test_support::{ceremony_test_state, enroll_local_only, kdf};
        let _slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        let target = [5; 16];
        let request = json!({"confirm":true, "devicePseudonym": hex16(&target)});
        let approved = prepare_call(&state, REVOKE_OP, &request)
            .unwrap()
            .revoke
            .unwrap();
        state
            .store
            .as_ref()
            .unwrap()
            .put_revoke_journal(&engram_store::RevokeJournal {
                id: [4; 32],
                account_id: state.enrollment().unwrap().account_id,
                target,
                attempts: vec![vec![7]],
                derivation_seed: None,
                seal_format: None,
                recovery_key_id: None,
                decline_rotation: true,
                capacity_blocked: false,
            })
            .unwrap();
        assert_eq!(
            state
                .revoke_prepared(&request, Some(&approved))
                .unwrap_err()
                .0,
            "revoke_changed"
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// Learn a computer's name the way the daemon does, from the cloud's list.
    fn learn_name(state: &EngramState, device: [u8; 16], name: &str) {
        let ks = state.enrollment().unwrap();
        let record = engram_core::device_name::seal_with_machine(
            ks.bmk_ref_for_epoch(0).unwrap(),
            &ks.keyset_id,
            &ks.account_id,
            device,
            0,
            name,
            None,
        )
        .unwrap();
        enrollment::device_name::roster_names(&ks, &json!({"names": [record]}));
    }

    #[test]
    fn revoke_prompt_names_the_computer_and_says_that_its_backups_stay() {
        use crate::test_support::{ceremony_test_state, enroll_local_only, kdf};
        let _slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        let own = state.enrollment().unwrap().device_pseudonym;
        let [laptop, studio, mini, unknown] = [[0xA1; 16], [0xA2; 16], [0xA3; 16], [0xA4; 16]];
        learn_name(&state, laptop, "Laptop");
        learn_name(&state, studio, "MacBook Pro");
        learn_name(&state, mini, "MacBook Pro");
        let ask = |target: [u8; 16], decline: bool, roster: &[[u8; 16]]| {
            let file = path.join("keystore.json");
            let mut stored: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            stored["roster_devices"] = json!(roster
                .iter()
                .enumerate()
                .map(|(n, device)| ([n as u8; 32], *device))
                .collect::<Vec<_>>());
            std::fs::write(&file, stored.to_string()).unwrap();
            let request = json!({
                "confirm":true, "devicePseudonym": hex16(&target), "declineRotation": decline,
            });
            let question = prepare(&state, REVOKE_OP, &request).unwrap().unwrap();
            assert_eq!(
                prepare_call(&state, REVOKE_OP, &request).unwrap().summary,
                Some(question.clone())
            );
            question
        };

        let shown = ask(laptop, false, &[own, laptop]);
        assert!(
            shown.starts_with(
                "remove computer \"Laptop\" from your backups, change the backup keys"
            ),
            "{shown}"
        );
        assert!(
            shown.ends_with(". Its backups stay until you delete them."),
            "{shown}"
        );
        // The others get the changed keys by themselves.
        assert_eq!(ask(laptop, false, &[own, laptop, studio, mini]), shown);
        assert_eq!(
            ask(laptop, true, &[own, laptop, studio, mini]),
            "remove computer \"Laptop\" from your backups; the backup keys will not change. \
             Its backups stay. Move its Fonsos first: long conversations can't leave it afterwards."
        );
        // Two computers with one name, and one whose name was never read.
        assert_eq!(
            ask(studio, true, &[own, studio, mini]),
            "remove computer \"MacBook Pro\" (a2a2a2a2) from your backups; the backup keys will \
             not change. Its backups stay. Move its Fonsos first: long conversations can't leave \
             it afterwards."
        );
        assert_eq!(
            ask(unknown, true, &[own, unknown]),
            "remove computer a4a4a4a4 from your backups; the backup keys will not change. Its \
             backups stay. Move its Fonsos first: long conversations can't leave it afterwards."
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn every_revoke_prompt_fits_and_keeps_both_ends_of_a_long_name() {
        use crate::test_support::{ceremony_test_state, enroll_local_only, kdf};
        let _slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        let target = [0xB1; 16];
        learn_name(
            &state,
            target,
            &format!("Mira {} Studio", "\u{4e2d}".repeat(52)),
        );
        let vault = SealPlan::Vault([1; 16]);
        let mut shapes = Vec::new();
        for (journal, owed) in [(None, None), (Some([4; 32]), None), (None, Some([5; 32]))] {
            for (seal, moves_recovery, change) in [
                (Some(SealPlan::Code), Some(false), None),
                (Some(vault), Some(false), None),
                (Some(vault), Some(true), None),
                (Some(vault), None, None),
                (Some(vault), Some(false), Some(KeyChange::NewKey([2; 16]))),
                (
                    Some(SealPlan::Code),
                    Some(false),
                    Some(KeyChange::Moved(None)),
                ),
            ] {
                // A resumed removal never moves the recovery copy by itself.
                if journal.is_some() && moves_recovery != Some(false) {
                    continue;
                }
                shapes.push(RevokePlan::Remove {
                    target: hex16(&target),
                    decline_rotation: false,
                    journal,
                    owed,
                    seal,
                    moves_recovery,
                    change,
                });
            }
        }
        for plan in &shapes {
            let question = summary(plan.question()).expect("must fit");
            let name = question.split('"').nth(1).unwrap();
            assert!(name.starts_with("Mira"), "{question}");
            assert!(name.ends_with("Studio"), "{question}");
            // The one question here that starts a removal and has room for it.
            let warns = matches!(
                plan,
                RevokePlan::Remove {
                    journal: None,
                    owed: None,
                    seal: Some(SealPlan::Vault(_)),
                    moves_recovery: Some(false),
                    change: None,
                    ..
                }
            );
            let end = if warns {
                " and change the backup keys; your recovery key still works. Its backups stay. \
                 Move its Fonsos first: long conversations can't leave it afterwards."
            } else {
                ". Its backups stay until you delete them."
            };
            assert!(question.ends_with(end), "{question}");
            let loses_the_code = matches!(
                plan,
                RevokePlan::Remove {
                    seal: Some(SealPlan::Code),
                    change: None,
                    ..
                } | RevokePlan::Remove {
                    moves_recovery: None | Some(true),
                    ..
                }
            );
            assert_eq!(
                loses_the_code,
                question.contains("stops working"),
                "{question}"
            );
        }
        for seal in [SealPlan::Code, vault] {
            summary(RevokePlan::FinishRotation([3; 32], seal).question()).unwrap();
        }
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn restore_prompt_names_another_computer() {
        use crate::test_support::{ceremony_test_state, enroll_local_only, kdf};
        let _slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        let target = path.join("restored");
        let ask = |device: [u8; 16]| {
            let params = json!({
                "device": hex16(&device), "generation": 3, "targetRoot": target,
                "entry": "claustrum/store", "confirm": true,
            });
            describe(&state, RESTORE_RUN_OP, &params).unwrap().unwrap()
        };
        learn_name(&state, [0xC1; 16], "Kitchen");
        let question = ask([0xC1; 16]);
        assert!(
            question.contains("from backup 3 of computer \"Kitchen\" into"),
            "{question}"
        );
        let question = ask([0xC2; 16]);
        assert!(
            question.contains("from backup 3 of computer c2c2c2c2 into"),
            "{question}"
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn revoke_prompt_says_keys_will_not_change_when_rotation_is_declined() {
        let target = hex16(&[6; 16]);
        let prompt = describe(
            &EngramState::default(),
            REVOKE_OP,
            &json!({"confirm":true, "devicePseudonym":target, "declineRotation":true}),
        )
        .unwrap()
        .unwrap();
        assert!(prompt.contains(&target[..8]), "{prompt}");
        assert!(prompt.contains("keys will not change"), "{prompt}");
        assert!(!prompt.contains("recovery code"), "{prompt}");
    }

    #[test]
    fn destructive_and_secret_bearing_requests_each_have_an_effect_summary() {
        let state = EngramState::default();
        let requests = valid_requests();
        assert_eq!(requests.len(), 15);
        let gated = requests
            .iter()
            .map(|(method, _)| *method)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            gated
                .iter()
                .copied()
                .chain([ENROLL_COMPLETE_OP])
                .collect::<std::collections::BTreeSet<_>>(),
            crate::test_support::GATED_METHOD_NAMES
                .into_iter()
                .chain([BACKUP_WIPE_OP])
                .collect(),
        );
        for (method, params) in requests {
            let effect = describe(&state, method, &params).unwrap().unwrap();
            assert!(!effect.is_empty(), "{method}");
            assert!(effect.len() <= 200, "{method}: {effect}");
            assert!(effect.is_ascii(), "{method}");
            assert!(
                !effect.contains("recoveryCode"),
                "recovery code values must never enter prompts"
            );
        }
        for method in ASKS_NOTHING {
            let effect = describe(&state, method, &json!({})).unwrap();
            assert_eq!(effect, None, "{method}");
        }
        assert_eq!(
            describe(&state, RESTORE_RUN_OP, &json!({"dryRun":true})).unwrap(),
            None
        );
    }

    /// An operation that is added to the manifest runs only once it is clear
    /// where the person is asked, or why nobody asks.
    #[test]
    fn every_operation_of_the_manifest_asks_or_says_why_it_does_not() {
        let state = EngramState::default();
        let asked: Vec<_> = valid_requests()
            .iter()
            .map(|(method, _)| *method)
            .chain([
                ENROLL_COMPLETE_OP,
                RELEASE_ENTRY_FLOORS_OP,
                archive::ops::DELETE_OP,
            ])
            .collect();
        let manifest = crate::test_support::manifest_operations();
        for method in &manifest {
            let method = method.as_str();
            let lists = [&asked[..], ASKS_ITSELF, ASKS_NOTHING];
            let named = lists.iter().filter(|list| list.contains(&method)).count();
            assert_eq!(named, 1, "{method} has to be in exactly one list");
            if !ASKS_NOTHING.contains(&method) {
                let prepared = prepare_call(&state, method, &json!({})).map(|asked| asked.summary);
                let runs_unasked = matches!(prepared, Ok(None)) && method != ENROLL_COMPLETE_OP;
                assert!(!runs_unasked, "{method}");
            }
        }
        for list in [ASKS_ITSELF, ASKS_NOTHING] {
            assert!(list
                .iter()
                .all(|op| manifest.iter().any(|known| known == op)));
        }
        let new = prepare_call(&state, "backup.a_new_operation", &json!({}));
        assert_eq!(new.err().unwrap().0, "internal_error");
    }

    #[test]
    fn a_yes_about_one_account_does_nothing_in_another_one() {
        use crate::test_support::{ceremony_test_state, enroll_local_only, kdf};
        let _slot = kdf();
        let (path, state) = ceremony_test_state();
        let (other_path, other) = ceremony_test_state();
        enroll_local_only(&other);
        crate::test_support::mark_cloud_enrollment(&other);
        let elsewhere = std::fs::read(other_path.join("keystore.json")).unwrap();
        enroll_local_only(&state);
        crate::test_support::mark_cloud_enrollment(&state);
        let requests = [
            (RETENTION_SET_OP, json!({"keepGenerations":3})),
            (QUOTA_SET_OP, json!({"quotaBytes":4096})),
            (
                PURGE_OP,
                json!({"confirmPhrase":"delete my cloud backups permanently"}),
            ),
            (BACKUP_WIPE_OP, json!({"fresh":true})),
        ]
        .map(|(method, mut params)| {
            params["workerUrl"] = json!("http://127.0.0.1:9");
            (method, prepare_call(&state, method, &params).unwrap())
        });
        for (method, approval) in &requests {
            assert!(approval.summary.is_some(), "{method}");
            approval.require_same_account(&state).unwrap();
        }
        let reads = prepare_call(&state, BACKUP_LIST_OP, &json!({})).unwrap();
        std::fs::write(path.join("keystore.json"), elsewhere).unwrap();
        for (method, approval) in &requests {
            let refused = approval.require_same_account(&state).unwrap_err();
            assert_eq!(refused.0, "account_changed", "{method}");
        }
        reads.require_same_account(&state).unwrap();
        std::fs::remove_file(path.join("keystore.json")).unwrap();
        for (_, approval) in &requests {
            approval.require_same_account(&state).unwrap_err();
        }
        drop((state, other));
        std::fs::remove_dir_all(path).unwrap();
        std::fs::remove_dir_all(other_path).unwrap();
    }

    #[test]
    fn backup_wipe_asks_for_confirmation_naming_what_it_deletes_and_keeps() {
        let state = EngramState::default();
        let effect = describe(&state, BACKUP_WIPE_OP, &json!({}))
            .unwrap()
            .expect("a backup wipe must ask the person before any work");
        assert!(
            effect.len() <= 200,
            "operator summaries must fit the daemon's prompt: {effect}"
        );
        for named in [
            "all backups and conversation copies of all computers up to now",
            "account, computers, Fonso records and memory streams stay",
            "long conversations can't be moved or archived afterwards",
        ] {
            assert!(effect.contains(named), "{named}: {effect}");
        }
        // Only a gated method reaches preflight; an ungated one returns None.
        assert_eq!(
            prepare(&state, BACKUP_WIPE_OP, &json!({})).unwrap_err().0,
            "not_enrolled"
        );
        assert!(describe(&state, BACKUP_WIPE_OP, &json!({"fresh":true}))
            .unwrap()
            .unwrap()
            .contains("start a new wipe"));
        assert!(describe(&state, BACKUP_WIPE_OP, &json!({"fresh":"true"})).is_err());
    }

    #[test]
    fn a_wipe_that_may_not_have_reached_the_cloud_asks_again_before_it_is_sent() {
        use crate::test_support::{ceremony_test_state, enroll_local_only, kdf};
        let _slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        crate::test_support::mark_cloud_enrollment(&state);
        let account = state.enrollment().unwrap().account_id;
        let store = state.store.as_ref().unwrap();
        let params = json!({"workerUrl": "http://127.0.0.1:9"});
        let question = || prepare(&state, BACKUP_WIPE_OP, &params).unwrap();
        let journal = || store.backup_wipe_journal().unwrap().unwrap();

        store.prepare_backup_wipe(account, b"act", false).unwrap();
        let asked = question().expect("other computers may have backed up since");
        assert!(asked.contains("of all computers up to now"), "{asked}");
        // The cloud has taken it in, so going on deletes nothing more there.
        store.await_accepted_backup_wipe(&journal()).unwrap();
        assert_eq!(journal().phase, "joining");
        assert_eq!(question(), None);
        store.bind_joined_backup_wipe(account, b"act").unwrap();
        for phase in ["cloud_complete", "local_cleared"] {
            assert_eq!(journal().phase, phase);
            assert_eq!(question(), None, "{phase}");
            let done = (phase == "local_cleared").then_some("{}");
            store.advance_backup_wipe(&journal(), done).unwrap();
        }
        assert_eq!(journal().phase, "complete");
        assert!(question().is_some());
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn malformed_management_arguments_never_produce_an_approval_summary() {
        let state = EngramState::default();
        for (method, params) in [
            (RETENTION_SET_OP, json!({"keepGenerations":0})),
            (RETENTION_SET_OP, json!({"keepGenerations":1,"keepDays":0})),
            (QUOTA_SET_OP, json!({"quotaBytes":-1})),
            (PURGE_OP, json!({"confirmPhrase":"yes"})),
            (UNENROLL_OP, json!({})),
            (ENROLL_OP, json!({"localOnly":"true"})),
            (RECOVER_OP, json!({"accountId":"bad","recoveryCode":"bad"})),
            (RECOVERY_CONFIRM_OP, json!({"code":"bad"})),
            (REVOKE_OP, json!({"confirm":true,"devicePseudonym":"bad"})),
            (
                ENROLL_APPROVE_OP,
                json!({"confirm":true,"challengeId":"AQ"}),
            ),
            (
                ENROLL_COMPLETE_OP,
                json!({"challengeBlob":"AQ","approveBlob":"!"}),
            ),
            (EXPORT_GENERATION_OP, json!({"generationSeq":1,"dir":""})),
            (GENERATION_RETIREMENT_BACKFILL_OP, json!({"deviceSeq":1})),
            (RESTORE_RUN_OP, json!({"targetRoot":42})),
            (RESTORE_RUN_OP, json!({"generation":"latest"})),
            (RESTORE_RUN_OP, json!({"keepBackup":"false"})),
            (RESTORE_RUN_OP, json!({"paths":[]})),
            (RESTORE_RUN_OP, json!({"paths":[42]})),
            (
                SESSION_FORCE_TAKE_OP,
                json!({"sessionRef":"55".repeat(16),"confirm":false}),
            ),
            (
                SESSION_PARK_REPAIR_OP,
                json!({"sessionRef":"55".repeat(16)}),
            ),
        ] {
            assert!(
                describe(&state, method, &params).is_err(),
                "{method}: {params}"
            );
        }
        for (method, mut params) in valid_requests() {
            params["workerUrl"] = json!(42);
            assert!(describe(&state, method, &params).is_err(), "{method}");
        }
    }

    #[test]
    fn a_restore_names_this_computer_even_when_the_request_gives_its_id() {
        use crate::test_support::{ceremony_test_state, enroll_local_only, kdf};
        let _slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        let own = state.enrollment().unwrap().device_pseudonym;
        let target = if cfg!(windows) { "C:/tmp/x" } else { "/tmp/x" };
        let ask = |device: &[u8; 16], options: Value| {
            let mut params = json!({
                "device": hex16(device), "generation": 3, "paths": ["a/b"], "targetRoot": target,
            });
            params
                .as_object_mut()
                .unwrap()
                .extend(options.as_object().unwrap().clone());
            prepare(&state, RESTORE_RUN_OP, &params).unwrap()
        };
        let question = |computer: &str, files: &str| {
            Some(format!(
                "restore \"a/b\" from backup 3 of {computer} into \"{target}\"; {files}"
            ))
        };
        let untouched = "no existing file is replaced";
        let replaced = "existing files are replaced or deleted";
        assert_eq!(ask(&own, json!({})), question("this computer", untouched));
        assert_eq!(
            ask(&[0xCD; 16], json!({"overwrite": false})),
            question("computer cdcdcdcd", untouched)
        );
        assert_eq!(
            ask(&own, json!({"overwrite": true})),
            question("this computer", &format!("{replaced}, copies stay 7 days"))
        );
        assert_eq!(
            ask(&own, json!({"overwrite": true, "keepBackup": false})),
            question("this computer", &format!("{replaced}, without a copy"))
        );
        assert_eq!(ask(&own, json!({"dryRun": true})), None);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// As if this process had read the name of `device` from the cloud.
    fn name_a_computer(device: [u8; 16], name: &str) {
        let seal_key = enrollment::recovery_seal::RecoverySealKey {
            id: [2; 16],
            key: zeroize::Zeroizing::new([3; 32]),
        };
        let ks = enrollment::recovery_seal::vault_genesis([1; 16], None, seal_key).unwrap();
        let key = ks.bmk_ref_for_epoch(0).unwrap();
        let sealed =
            engram_core::device_name::seal(key, &ks.keyset_id, &ks.account_id, device, 0, name);
        let reply = json!({"names": [sealed.unwrap()]});
        enrollment::device_name::roster_names(&ks, &reply);
    }

    #[test]
    fn deep_project_folders_and_a_long_app_name_still_fit_the_bring_prompt() {
        let base = if cfg!(windows) {
            "C:/Users/ada"
        } else {
            "/Users/ada"
        };
        let deep = "Work/clients/a customer with a long name/".repeat(4);
        let params = json!({
            "projectId": "p",
            "from": {"computer": "ab".repeat(16), "path": format!("/home/bob/{deep}shop")},
            "targetRoot": format!("{base}/{deep}shop"),
        });
        let request = crate::project_files::Request::parse(&params).unwrap();
        let phone = "\u{130}smet\u{2019}s MacBook Pro in the office";
        // The names that were read are kept for the whole process, so this ID and
        // this name must not appear in any other test.
        let named = [0xE7; 16];
        name_a_computer(named, "Bakery till beside the oven");
        let known = {
            let mut params = params.clone();
            params["from"]["computer"] = json!(hex16(&named));
            crate::project_files::Request::parse(&params).unwrap()
        };
        for (request, computer, peer) in [
            (&request, "computer abababab", None),
            (&request, "computer abababab", Some(phone)),
            (&known, "computer \"Baker...e the oven\"", None),
            (&known, "computer \"Baker...e the oven\"", Some(phone)),
        ] {
            let effect = project_files_summary(request, &params, peer).unwrap();
            assert!(
                effect.starts_with("Bring files from \"/home/bob/"),
                "{effect}"
            );
            assert!(
                effect.contains(&format!("shop\" on {computer} (latest) into ")),
                "{effect}"
            );
            // Without an app's name, its two quotation marks stay free.
            let full = SUMMARY_LIMIT - if peer.is_none() { 2 } else { 0 };
            assert_eq!(width(&effect), full, "{effect}");
            // The names leave less room for the folders, but both ends show.
            let start = &base[..8];
            assert!(effect.contains(&format!("into \"{start}")), "{effect}");
            assert_eq!(effect.matches("/shop\"").count(), 2, "{effect}");
            assert!(effect.contains("; keep local edits"), "{effect}");
            assert_eq!(effect.contains("; asked from "), peer.is_some(), "{effect}");
        }
    }

    #[test]
    fn effect_summaries_name_targets_values_and_backup_expiry_without_injection() {
        let state = EngramState::default();
        assert!(describe(
            &state,
            SESSION_PARK_REPAIR_OP,
            &json!({"sessionRef":"55".repeat(16),"retryGeneration":67})
        )
        .unwrap()
        .unwrap()
        .contains("retryGeneration request=67"));
        let target = if cfg!(windows) { "C:/tmp/" } else { "/tmp/" };
        let params = json!({"generation":7,"paths":["magic-context/store"],"targetRoot":format!("{target}\"; purge\n\u{202e}"),"overwrite":true});
        let effect = describe(&state, RESTORE_RUN_OP, &params).unwrap().unwrap();
        assert!(effect.contains("\"store\" of Context and Memory Manager"));
        assert!(effect.contains("from backup 7 of this computer into"));
        assert!(effect.contains(&quoted(params["targetRoot"].as_str().unwrap())));
        assert!(effect.contains("existing files are replaced or deleted, copies stay 7 days"));
        assert!(!effect.contains('\n'));
        assert!(!effect.contains('\u{202e}'));
        assert_eq!(
            describe(
                &state,
                RETENTION_SET_OP,
                &json!({"keepGenerations":12,"keepDays":30})
            )
            .unwrap()
            .unwrap(),
            "set backup retention to 12 generations and 30 days"
        );
        assert!(describe(&state, QUOTA_SET_OP, &json!({"quotaBytes":4096}))
            .unwrap()
            .unwrap()
            .contains("4096 bytes"));
        let deep = format!("/Volumes/Backup/{}/exports", "a folder/".repeat(40));
        let effect = describe(
            &state,
            EXPORT_GENERATION_OP,
            &json!({"generationSeq":1,"dir":deep}),
        )
        .unwrap()
        .expect("a deep folder must not make an export impossible");
        assert!(effect.contains("\"/Volumes/Backup/"), "{effect}");
        assert!(effect.ends_with("/exports\""), "{effect}");
        let code = engram_core::wrapper::generate_code(&[8; 16]);
        assert!(!describe(
            &state,
            RECOVERY_CONFIRM_OP,
            &json!({"recoveryCode":code.as_str()})
        )
        .unwrap()
        .unwrap()
        .contains(code.as_str()));
    }
}

#[cfg(test)]
mod transfer_tests {
    use super::*;

    #[test]
    fn malformed_or_unauthenticated_enrollment_transfer_never_prompts() {
        use engram_core::enrollment::*;
        let dir = cortexkit_test_support::ScratchDir::new("engram-approval-transfer");
        let descriptor = cortexkit_store_types::StorageDescriptor {
            module_id: "engram-approval-test".into(),
            storage_namespace: "engram".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: dir.path().join("store.db").to_string_lossy().into_owned(),
            },
        };
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        let secret = [7; 32];
        let public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
        let request = EnrollmentRequest::new([1; 16], [2; 32], public).encode();
        let kf = crate::keystore::KeystoreFile::new(dir.path());
        crate::keystore::ceremony::lock()
            .open(&kf)
            .unwrap()
            .insert_requester(
                EnrollmentRequest::digest(&request),
                crate::keystore::ceremony::RequesterSecrets {
                    device_seed: zeroize::Zeroizing::new([3; 32]),
                    ephemeral_secret: zeroize::Zeroizing::new(secret),
                },
            )
            .unwrap();
        store
            .put_pending_enrollment(&engram_store::PendingEnrollmentRow {
                account_id: [1; 16],
                request_digest: EnrollmentRequest::digest(&request),
                request_blob: request.clone(),
            })
            .unwrap();
        let state = EngramState {
            store: Some(store),
            keystore: Some(kf),
            ..EngramState::default()
        };
        let challenge = build_challenge(&request, [4; 32], [5; 32])
            .unwrap()
            .challenge_wire;
        let transfer = EnrollmentTransfer {
            account_id: [1; 16],
            keyset_id: [2; 16],
            bmks: vec![(0, [3; 32])],
            genesis_wire: vec![4],
            control_records: vec![vec![4]],
            last_data_root: vec![5; 32],
            last_control_root: [6; 32],
            token_roots: vec![],
            retired_terminal_roots: vec![],
        };
        let approve = seal_approve_blob(&request, &challenge, [5; 32], &transfer).unwrap();
        let mut params = json!({"challengeBlob":engram_core::jwt::b64url_encode(&challenge),"approveBlob":engram_core::jwt::b64url_encode(&approve)});
        assert!(describe(&state, ENROLL_COMPLETE_OP, &params)
            .unwrap()
            .is_some());
        let mut corrupt = approve.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        params["approveBlob"] = json!(engram_core::jwt::b64url_encode(&corrupt));
        assert_eq!(
            describe(&state, ENROLL_COMPLETE_OP, &params).unwrap_err().0,
            "invalid_request"
        );
        params["approveBlob"] = json!("AQ");
        assert!(describe(&state, ENROLL_COMPLETE_OP, &params).is_err());
        params.as_object_mut().unwrap().remove("approveBlob");
        assert_eq!(describe(&state, ENROLL_COMPLETE_OP, &params).unwrap(), None);
        params["challengeBlob"] = json!("AQ");
        assert!(describe(&state, ENROLL_COMPLETE_OP, &params).is_err());
    }
}

#[cfg(test)]
mod preflight_tests {
    use super::*;

    #[test]
    fn malformed_or_impossible_requests_fail_before_presence_is_requested() {
        let state = EngramState::default();
        assert_eq!(
            prepare(&state, ENROLL_OP, &json!({"localOnly":true}))
                .unwrap_err()
                .0,
            "no_storage"
        );
        assert_eq!(
            prepare(&state, RETENTION_SET_OP, &json!({"keepGenerations":1}))
                .unwrap_err()
                .0,
            "not_enrolled"
        );
        assert_eq!(
            prepare(&state, RETENTION_SET_OP, &json!({"keepGenerations":0}))
                .unwrap_err()
                .0,
            "invalid_request"
        );
        assert_eq!(
            prepare(&state, RESTORE_RUN_OP, &json!({})).unwrap_err().0,
            "not_enrolled"
        );
        assert_eq!(
            prepare(&state, RESTORE_RUN_OP, &json!({"dryRun":true})).unwrap(),
            None
        );
    }
}
