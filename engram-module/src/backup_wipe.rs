//! `engram.backup_wipe`: the clean start of the v3 cloud plane.
//!
//! The op appends a signed `BackupWipe` act. The Worker then deletes every
//! backup and session copy it holds for the account, in pages run by its
//! alarm, while it keeps the account, roster and control history.
//! When the Worker reports the wipe finished, this device clears its local
//! backup state so its next generation starts at rank 1 with an empty journal.
//! Locally held sessions stay here and the session writer backs them up again.
//! The approval summary in `approval.rs` makes the person confirm all of this
//! before the op runs.

use crate::*;

/// How long one call waits for the Worker's paged wipe before it returns an
/// in-progress reply. Re-running the op resumes waiting without appending a
/// second act, even if the cloud already finished.
const WIPE_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// What `/state` says about the wipe.
enum CloudWipe {
    /// The Worker refuses account routes because its wipe is running.
    Running,
    /// The wipe's pages finished, but the Worker keeps v3 backup routes closed
    /// until upload receipts issued before the wipe expire, at `ready_at_ms`.
    /// For this op it is still a running wipe.
    Draining { ready_at_ms: u64 },
    /// The account answers normally; `ready` is whether it serves v3 routes,
    /// which is how a finished wipe leaves it.
    Answering { ready: bool },
}

fn cloud_wipe(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
) -> Result<CloudWipe, (String, String)> {
    match target.get_state(&account_id) {
        // `v3` is null exactly while the account is not v3-ready (and not
        // halted, which only a ready account can be).
        Ok(state) => Ok(
            match state["backup_wipe_draining"]["ready_at_ms"].as_u64() {
                Some(ready_at_ms) => CloudWipe::Draining { ready_at_ms },
                None => CloudWipe::Answering {
                    ready: state["v3"].is_object(),
                },
            },
        ),
        Err(error) if error.is_wipe_in_progress() => Ok(CloudWipe::Running),
        Err(error) => Err(cloud_route_error(error)),
    }
}

pub(crate) fn handle(
    state: &EngramState,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (String, String)> {
    // Held for the whole op: a capture or publish running beside it would
    // upload into the plane being wiped, or record local state the local
    // wipe then deletes.
    let _guard = RunGuard::acquire_over_upload(state, RunKind::Lifecycle)?;
    let store = state
        .store
        .as_ref()
        .ok_or(("no_storage".into(), "no managed storage".into()))?;
    let kf = state
        .keystore
        .as_ref()
        .ok_or(("no_storage".into(), "no keystore home".into()))?;
    let ks = state.enrollment_checked()?.ok_or((
        "not_enrolled".into(),
        crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
    ))?;
    let fresh = match params.get("fresh") {
        None | Some(serde_json::Value::Bool(false)) => false,
        Some(serde_json::Value::Bool(true)) => true,
        _ => return Err(("invalid_params".into(), "fresh must be a boolean".into())),
    };
    let saved = store.backup_wipe_journal().map_err(store_error)?;
    if let Some(saved) = &saved {
        if saved.account_id != ks.account_id {
            return Err((
                "backup_wipe_account_changed".into(),
                "the saved wipe belongs to another account".into(),
            ));
        }
        if fresh && saved.phase != "complete" && saved.phase != "prepared" {
            return Err(incomplete());
        }
        if !fresh && saved.phase == "complete" {
            return serde_json::from_str(saved.result_json.as_deref().unwrap_or_default())
                .map_err(|error| ("backup_wipe_invalid_result".into(), error.to_string()));
        }
    }
    let target = state.cloud_target(params).ok_or((
        "cloud_required".into(),
        "backup wipe requires the cloud control plane".into(),
    ))?;
    // `/state` needs the device's mint credentials, which this also records.
    // A failed mint leaves only a configured account JWT, if any, for the reads.
    if let Err(error) = ensure_worker_token_resyncing(&target, &ks, Some(kf)) {
        tracing::warn!(
            error = ?error,
            "could not get a cloud access token for the backup wipe; reading with the account \
            sign-in instead, if there is one"
        );
    }

    // A signed act names its place in the account's history. Once another
    // record has it, the act can never land, so nothing is left to resume, and
    // a new wipe that the person asked for may take its journal over. A wipe
    // that a deletion for lack of credit made unnecessary is closed first, and
    // the new one is then recorded as after any finished wipe. If nobody can tell
    // whether it did, the new one takes the journal over as it is: a wipe that is
    // closed counts as done, and the new one may not get as far as being recorded.
    let abandoned = match &saved {
        Some(saved) if fresh && saved.phase == "prepared" => {
            if !matches!(
                cloud_wipe(&target, ks.account_id)?,
                CloudWipe::Answering { .. }
            ) {
                return Err(incomplete());
            }
            let place = act_place(&target, saved)?;
            if place == ActPlace::Landed {
                return Err(incomplete());
            }
            match unnoted_credit_deletion(state, &target, store, &ks)? {
                Some(deletion) if saved.credit_noted => {
                    close_after_credit_deletion(state, store, &ks, saved, &deletion)?;
                    None
                }
                Some(_) => Some(saved.clone()),
                None if place == ActPlace::Taken => Some(saved.clone()),
                None => return Err(incomplete()),
            }
        }
        _ => None,
    };
    let (mut journal, resumed) = if let Some(saved) = saved.filter(|_| !fresh) {
        (saved, true)
    } else {
        let (wire, phase, resumed) = match cloud_wipe(&target, ks.account_id)? {
            CloudWipe::Running | CloudWipe::Draining { .. } if fresh => return Err(("backup_wipe_incomplete".into(), "join the running wipe without fresh before requesting another wipe".into())),
            // Save the join intent now, and bind the signed act from the
            // chain once the cloud reports the wipe finished.
            CloudWipe::Running | CloudWipe::Draining { .. } => (Vec::new(), "joining", true),
            CloudWipe::Answering { ready: true } if !fresh => return Err(("backup_wipe_fresh_required".into(), "the account already completed a wipe; use fresh=true to explicitly request another destructive wipe".into())),
            CloudWipe::Answering { .. } => {
                // A deletion for lack of credit that isn't noted when this wipe
                // is resumed counts as newer than the wipe, so an older one has
                // to be noted before the wipe is recorded. None can be noted while
                // an abandoned wipe is still in the journal.
                if abandoned.is_none() {
                    if let Some(deletion) = unnoted_credit_deletion(state, &target, store, &ks)? {
                        note_credit_deletion(state, store, &ks, &deletion)?;
                    }
                }
                let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
                (target.prepare_backup_wipe(ks.account_id, &signer).map_err(cloud_route_error)?, "prepared", false)
            }
        };
        let recorded = match &abandoned {
            Some(abandoned) => store.replace_prepared_backup_wipe(abandoned, &wire),
            None => store.prepare_backup_wipe(ks.account_id, &wire, fresh),
        };
        recorded.map_err(store_error)?;
        (
            engram_store::BackupWipeJournal {
                account_id: ks.account_id,
                record_wire: wire,
                phase: phase.into(),
                result_json: None,
                credit_noted: phase == "prepared"
                    && abandoned.as_ref().is_none_or(|saved| saved.credit_noted),
            },
            resumed,
        )
    };

    if journal.phase == "prepared" {
        let mut signed_again = false;
        let mut accepted = false;
        while matches!(
            cloud_wipe(&target, ks.account_id)?,
            CloudWipe::Answering { .. }
        ) {
            match act_place(&target, &journal)? {
                ActPlace::Landed => {
                    accepted = true;
                    break;
                }
                ActPlace::Taken => {}
                ActPlace::Free => {
                    if resumed {
                        if let Some(deletion) =
                            deletion_since_recorded(state, &target, store, &ks, &journal)?
                        {
                            return close_after_credit_deletion(
                                state, store, &ks, &journal, &deletion,
                            );
                        }
                    }
                    let Err(error) =
                        target.post_signed_lifecycle_act(&ks.account_id, &journal.record_wire)
                    else {
                        accepted = true;
                        break;
                    };
                    // A lost reply can hide an act that landed and started the wipe.
                    // A running wipe is that act's effect; otherwise require this
                    // exact act on the chain, not readiness alone.
                    if matches!(cloud_wipe(&target, ks.account_id)?, CloudWipe::Running) {
                        break;
                    }
                    match act_place(&target, &journal)? {
                        ActPlace::Landed => {
                            accepted = true;
                            break;
                        }
                        ActPlace::Taken => {}
                        ActPlace::Free => return Err(cloud_route_error(error)),
                    }
                }
            }
            if signed_again {
                return Err((
                    "backup_wipe_act_conflict".into(),
                    "the account changed again while the wipe was being sent; run it again".into(),
                ));
            }
            let wire = match next_act(&target, &ks, &journal)? {
                NextAct::Joined(wire) => wire,
                NextAct::Signed(wire) => {
                    // Before the new act is saved: an older version sends a
                    // saved act without looking for such a deletion.
                    if resumed {
                        if let Some(deletion) =
                            deletion_since_recorded(state, &target, store, &ks, &journal)?
                        {
                            return close_after_credit_deletion(
                                state, store, &ks, &journal, &deletion,
                            );
                        }
                    }
                    wire
                }
            };
            store
                .replace_prepared_backup_wipe(&journal, &wire)
                .map_err(store_error)?;
            journal.record_wire = wire;
            signed_again = true;
        }
        // From here on nothing more is sent, so a later call can go on without
        // asking the person again. The running wipe can also be another one, and
        // the history says whose it is. If it can't be read now, the act stays
        // unconfirmed, and the next call asks.
        if accepted || matches!(act_place(&target, &journal), Ok(ActPlace::Landed)) {
            store
                .await_accepted_backup_wipe(&journal)
                .map_err(store_error)?;
            journal.phase = "joining".into();
            journal.record_wire.clear();
            journal.credit_noted = false;
        }
    }

    if journal.phase == "prepared" || journal.phase == "joining" {
        let deadline = std::time::Instant::now() + WIPE_WAIT;
        let mut polls = 0;
        loop {
            match cloud_wipe(&target, ks.account_id)? {
                CloudWipe::Answering { ready: true } => break,
                CloudWipe::Answering { ready: false } => {
                    // The act sets the wipe flag in its own transaction, and only
                    // a finished wipe clears it, by making the account ready.
                    return Err((
                    "backup_wipe_not_started".into(),
                    "the Worker accepted the backup wipe but reports neither a running nor a finished wipe".into(),
                ));
                }
                // Waiting out receipt lifetimes can take up to two days, so
                // report when the cloud reopens rather than polling for it.
                CloudWipe::Draining { ready_at_ms } => {
                    return Ok(json!({
                        "wiped": false,
                        "complete": false,
                        "status": "draining",
                        "readyAtMs": ready_at_ms,
                        "resume": "the cloud reopens backups at readyAtMs; re-run engram.backup_wipe without fresh then to finish this same wipe",
                    }));
                }
                CloudWipe::Running if std::time::Instant::now() >= deadline => {
                    return Ok(json!({
                        "wiped": false,
                        "complete": false,
                        "status": "in_progress",
                        "resume": "re-run engram.backup_wipe without fresh to finish this same wipe",
                    }));
                }
                CloudWipe::Running => {
                    std::thread::sleep(purge_slice_backoff(polls));
                    polls += 1;
                }
            }
        }

        if journal.phase == "joining" {
            // The wipe that was waited for can be a deletion for lack of credit,
            // which has no signed act to join. A signed one that this computer
            // hasn't dealt with comes first, because an unnoted deletion can be
            // much older than the wait, and the reply would name the wrong reason.
            let (_, history) =
                verified_history(&target, ks.account_id).map_err(|failure| failure.reason)?;
            let chain: Vec<_> = history.iter().map(|(record, _)| record.clone()).collect();
            let signed = kf
                .observe_cloud_wipe(ks.account_id, ks.device_pseudonym, &chain)
                .map_err(keystore::ceremony_failure)?;
            if !signed {
                if let Some(deletion) = unnoted_credit_deletion(state, &target, store, &ks)? {
                    return close_after_credit_deletion(state, store, &ks, &journal, &deletion);
                }
            }
            let (_, wire) = newest_wipe(&history).ok_or_else(no_signed_wipe)?;
            store
                .bind_joined_backup_wipe(ks.account_id, &wire)
                .map_err(store_error)?;
            journal.record_wire = wire;
        } else {
            if act_place(&target, &journal)? != ActPlace::Landed {
                // The wipe that was waited for can be another computer's or a
                // deletion for lack of credit. Either did what the recorded one
                // was meant to do.
                let NextAct::Joined(wire) = next_act(&target, &ks, &journal)? else {
                    // It ran while this one was already recorded, so it is the
                    // newer of the two whoever recorded this one.
                    if let Some(deletion) = unnoted_credit_deletion(state, &target, store, &ks)? {
                        return close_after_credit_deletion(state, store, &ks, &journal, &deletion);
                    }
                    return Err((
                        "backup_wipe_not_landed".into(),
                        "the ready cloud does not contain the recorded wipe act".into(),
                    ));
                };
                store
                    .replace_prepared_backup_wipe(&journal, &wire)
                    .map_err(store_error)?;
                journal.record_wire = wire;
            }
            store
                .advance_backup_wipe(&journal, None)
                .map_err(store_error)?;
        }
        journal.phase = "cloud_complete".into();
    }

    // The cloud no longer holds anything this device's backup or session state
    // refers to, so that state goes too.
    if journal.phase == "cloud_complete" {
        crate::restore_runtime::confirmed::reuse::forget(state, None)?;
        // Unless this device already has a head on the wiped account. The wipe
        // removed every head, so a head now can only come from a publish after
        // the wipe, and clearing local state would erase that backup's records
        // and staging. Daemons that let the scheduler publish while a wipe
        // journal was unfinished left accounts in exactly this state.
        if let Some(head) = own_head(&target, ks.account_id)? {
            tracing::warn!(
                generation_ref = %head["rank"],
                "kept this computer's backup records after a wipe, because it already uploaded a \
                newer backup"
            );
            store
                .keep_local_after_backup_wipe(&journal)
                .map_err(store_error)?;
        } else {
            crate::publication::newest_backup::forget(kf)?;
            state.with_session_clear(store, || {
                store.advance_backup_wipe(&journal, None)?;
                session::device_lease::forget_account(ks.account_id, ks.device_pseudonym);
                Ok(())
            })?;
            state.end_copied_state();
            // Only here: records that were kept still have to be checked.
            settle(kf, &journal);
        }
        journal.phase = "local_cleared".into();
    }
    let staging_removed = state.reclaim_unindexed_staging().len();
    // The act moved the control head. Worker tokens are minted only at the
    // current head, so the keystore must learn it before the next publish.
    sync_chain(&target, &ks, kf)
        .map_err(|failure| landed_but_unreconciled("the backup wipe", failure))?;
    // This asks the cloud, so it comes before the wipe is recorded as complete: if it
    // fails, the wipe can be started again and goes on from here. The deletion itself
    // can only be recorded as dealt with after that.
    let earlier_deletion = unnoted_credit_deletion(state, &target, store, &ks)?;
    let result = json!({
        "wiped": true,
        "complete": true,
        "resumed": resumed,
        "stagingDirsRemoved": staging_removed,
        "detail": "the recorded cloud and local backup wipe completed; locally held sessions will be uploaded again, and subsequent backups are not wiped by resuming this operation",
    });
    store
        .advance_backup_wipe(&journal, Some(&result.to_string()))
        .map_err(store_error)?;
    if let Some(deletion) = earlier_deletion {
        deletion.note_after_wipe(state, store, &ks)?;
    }
    SESSION_WRITER_WAKE.notify_one();
    Ok(result)
}

fn incomplete() -> (String, String) {
    (
        "backup_wipe_incomplete".into(),
        "resume the recorded wipe before requesting a fresh wipe".into(),
    )
}

/// Count a wipe that this computer adopted as dealt with. Runs at start-up,
/// before anything reads the signed history: adopting a wipe cleared every
/// record it made wrong together with writing the journal, also in builds that
/// didn't note this in the keystore, and checking the conversations again would
/// report all of them as not stored for a while.
///
/// A wipe that an older build ran on this computer itself is not counted. Its
/// journal looks the same whether it cleared the records or kept them because a
/// backup had been published after the wipe, so the cloud has to be asked.
pub(crate) fn settle_adopted_wipe(state: &EngramState) {
    let (Some(store), Some(kf)) = (&state.store, &state.keystore) else {
        return;
    };
    let adopted = |journal: &engram_store::BackupWipeJournal| {
        journal.phase == "complete"
            && journal
                .result_json
                .as_deref()
                .and_then(|result| serde_json::from_str::<serde_json::Value>(result).ok())
                .is_some_and(|result| result["adopted"] == true)
    };
    match store.backup_wipe_journal() {
        Ok(Some(journal)) if adopted(&journal) => settle(kf, &journal),
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(
                error = %error,
                "could not read the record of a backup wipe at the start"
            )
        }
    }
}

/// Note in the keystore that this computer's upload records take the wipe in
/// `journal` into account. Without the note they are compared with the cloud
/// once more, so a failure is only logged.
fn settle(kf: &keystore::KeystoreFile, journal: &engram_store::BackupWipeJournal) {
    let Some(act) = engram_core::control::record_from_bytes(&journal.record_wire) else {
        tracing::warn!("the record of a backup wipe is unreadable");
        return;
    };
    if let Err(error) = kf.settle_cloud_wipe(journal.account_id, act.seq) {
        let (code, detail) = keystore::ceremony_failure(error);
        tracing::warn!(
            code = %code,
            detail = %detail,
            "could not save that a backup wipe is dealt with"
        );
    }
}

/// The refusal of a read or a change that the cloud doesn't allow while it
/// deletes the account's backups.
pub(crate) const DELETING_CODE: &str = "backup_wipe_in_progress";
pub(crate) const DELETING_SENTENCE: &str =
    "The backups of this account are being deleted. Try again in a few minutes.";

/// Why no backup can be read, if the reason is a wipe that isn't finished. Asks
/// the cloud once if it hasn't said so lately; without an answer, the failed
/// read keeps its own refusal.
pub(crate) fn why_unreadable(state: &EngramState, ks: &keystore::Keystore) -> Option<String> {
    let ready_at = || {
        let now_ms = crate::backup_app::now_ms();
        let ready_at_ms = state
            .backup_usage_cache
            .wipe_ready_at_ms(ks.account_id, now_ms)?;
        let left = crate::health::time_left_short(ready_at_ms.saturating_sub(now_ms));
        Some(format!(
            "The backups of this account are being deleted, so none can be read. New backups \
             start in {left}."
        ))
    };
    ready_at().or_else(|| {
        let target = state
            .cloud_target_for_read(&serde_json::Value::Null)
            .ok()??;
        match target.read_usage_state(ks) {
            Err(error) if error.is_wipe_in_progress() => Some(DELETING_SENTENCE.into()),
            _ => ready_at(),
        }
    })
}

/// Whether the cloud says that this computer's newest backup is gone as a whole,
/// which is what a wipe leaves until this computer has dealt with it. Missing
/// objects are then no damage.
pub(crate) fn removed_own_head(
    state: &EngramState,
    params: &serde_json::Value,
    ks: &keystore::Keystore,
) -> bool {
    state
        .cloud_worker_target(params, ks, state.keystore.as_ref())
        .and_then(|target| target.get_state(&ks.account_id).ok())
        .is_some_and(|cloud| {
            cloud["backup_wipe_draining"]["ready_at_ms"].is_u64()
                || cloud
                    .get("calling_device_head")
                    .is_some_and(serde_json::Value::is_null)
        })
}

/// Refuse a backup while a wipe is finishing. The page and the history show the
/// time that the cloud reported with it.
fn draining(ready_at_ms: u64) -> (String, String) {
    (
        engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE.into(),
        crate::health::wipe_draining_sentence(Some(ready_at_ms), crate::backup_app::now_ms()),
    )
}

/// Clear this device's local backup state when another device of the account
/// wiped the cloud's backup plane, the way this op clears it on the wiping
/// device. Returns whether it cleared the backups. While the wipe is finishing,
/// or if one that was started here still has to be resumed, it refuses with the
/// wipe's own code: this device's missing head is then no sign of a copied
/// computer.
///
/// The evidence is durable and all of it must hold:
/// - this device holds a published generation, so its local state claims a
///   head in the cloud;
/// - the account is v3-ready and not draining, so any wipe has finished, and
///   `/state` names no head for this device although it published one;
/// - the verified control chain carries a signed `BackupWipe` the device has
///   not recorded, or the account status reports an unadopted credit deletion.
///
/// A healthy device fails the second test: its head is in the cloud. A device
/// that published after the wipe fails it too, which is the rule
/// `keep_local_after_backup_wipe` applies on the wiping device: its head can
/// only come from a publish after the wipe, and clearing would erase that
/// backup's records. Its conversations are `adopt_pending_wipe`'s to settle.
/// Nothing in the cloud and no source data is deleted, and the person already
/// approved the wipe on the device that ran it, so this asks nothing.
pub(crate) fn adopt_wipe_by_another_device(
    state: &EngramState,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
) -> Result<bool, CloudFailure> {
    let store = state
        .store
        .as_ref()
        .ok_or_else(|| CloudFailure::from(("no_storage".into(), "no managed storage".into())))?;
    if store
        .newest_published_generation()
        .map_err(store_error)?
        .is_none()
    {
        return Ok(false);
    }
    let cloud = target
        .get_state(&ks.account_id)
        .map_err(CloudFailure::route)?;
    if let Some(ready_at_ms) = cloud["backup_wipe_draining"]["ready_at_ms"].as_u64() {
        state.end_copied_state();
        return Err(draining(ready_at_ms).into());
    }
    if !cloud["v3"].is_object() || !cloud["calling_device_head"].is_null() {
        return Ok(false);
    }
    if store.backup_wipe_unfinished().map_err(store_error)? {
        state.end_copied_state();
        return Err((
            engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE.into(),
            crate::health::WIPE_PENDING_SENTENCE.into(),
        )
            .into());
    }
    if let Some(at) = crate::backup_app::credit::completed_deletion(&cloud) {
        if adopt_credit_wipe(state, store, ks, at)? {
            return Ok(true);
        }
    }
    let act = match joined_act(target, ks.account_id) {
        Ok(act) => act,
        Err(failure) if failure.reason.0 == "backup_wipe_not_landed" => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(adopt_signed_wipe(state, target, store, ks, act, true)? == Some(true))
}

/// How soon to look again at a wipe that the cloud hasn't finished.
pub(crate) const WIPE_RECHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// Deal with a wipe by another computer that the signed history showed this
/// one, before anything more is uploaded. Returns how long to wait if that
/// isn't possible yet, because the cloud or a wipe started here hasn't
/// finished.
///
/// Unlike `adopt_wipe_by_another_device`, this needs no published backup: a
/// computer uploads its conversations long before its first nightly backup,
/// and also while its backups are paused.
pub(crate) fn adopt_pending_wipe(
    state: &EngramState,
    target: &cloud::CloudTarget,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
) -> Result<Option<std::time::Duration>, (String, String)> {
    // Only backup records need this guard, and only a computer that has
    // published has any that a wipe can have made wrong. A first backup may
    // hold the slot for hours, which must not hold back every conversation. It can
    // also be published while this runs, so without the guard no backup record is
    // touched below, also if there is one by then.
    let guard = store
        .newest_published_generation()
        .map_err(store_error)?
        .is_some()
        .then(|| RunGuard::acquire(state, RunKind::Lifecycle))
        .transpose()?;
    match cloud_wipe(target, ks.account_id)? {
        CloudWipe::Answering { ready: true } => {}
        CloudWipe::Draining { ready_at_ms } => {
            let left = ready_at_ms.saturating_sub(crate::backup_app::now_ms());
            return Ok(Some(
                std::time::Duration::from_millis(left)
                    .clamp(WIPE_RECHECK, std::time::Duration::from_secs(3_600)),
            ));
        }
        CloudWipe::Running | CloudWipe::Answering { ready: false } => {
            return Ok(Some(WIPE_RECHECK));
        }
    }
    let head = own_head(target, ks.account_id)?;
    let adopted = joined_act(target, ks.account_id)
        .and_then(|act| {
            // A finished wipe leaves no head from before it in the cloud, so this one
            // was uploaded after it.
            if let (Some(_), Some(kf), Some(manifest)) = (
                &guard,
                &state.keystore,
                head.as_ref().and_then(head_manifest),
            ) {
                crate::publication::newest_backup::outlived(store, kf, manifest, Some(act.0), None);
            }
            let published = store.newest_published_generation().map_err(store_error)?;
            if guard.is_none() && published.is_some() {
                // The first backup finished since. The next look takes the guard.
                return Ok(None);
            }
            let backups_gone = guard.is_some() && head.is_none();
            adopt_signed_wipe(state, target, store, ks, act, backups_gone)
        })
        .map_err(|failure| failure.reason)?;
    if adopted.is_none() {
        return Ok(Some(WIPE_RECHECK));
    }
    let nothing_left_to_clear = match head {
        // Without the run guard, a backup may be running, and the file that names the
        // newest uploaded backup may only be changed by the run that holds it.
        Some(_) => guard.is_some(),
        None => store
            .newest_published_generation()
            .map_err(store_error)?
            .is_none(),
    };
    if nothing_left_to_clear {
        if let Some(deletion) = unnoted_credit_deletion(state, target, store, ks)? {
            deletion.note_after_wipe(state, store, ks)?;
        }
    }
    Ok(None)
}

/// Clear what the wipe signed as `wire`, at `seq` of the signed history,
/// removed from the cloud. Returns whether that included backups, or `None`
/// while a wipe started on this computer is unfinished.
///
/// The wipe's position alone doesn't say what it removed. The Worker checks a
/// computer's position only when it issues a token, so a computer that hasn't
/// read the wipe yet can still upload for as long as its token lasts, and
/// older builds uploaded for longer. The cloud itself is the evidence: a
/// conversation's records are kept only if the cloud has the head they name.
///
/// `backups_gone` says that the cloud has no backup of this computer. The caller
/// holds the run guard since before it asked, so that no backup can have been
/// published since.
fn adopt_signed_wipe(
    state: &EngramState,
    target: &cloud::CloudTarget,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    (seq, wire): (u64, Vec<u8>),
    backups_gone: bool,
) -> Result<Option<bool>, CloudFailure> {
    let recorded = match store.backup_wipe_journal().map_err(store_error)? {
        Some(journal) if journal.phase != "complete" => return Ok(None),
        journal => journal.is_some_and(|journal| journal.record_wire == wire),
    };
    let backups = !recorded
        && backups_gone
        && store
            .newest_published_generation()
            .map_err(store_error)?
            .is_some();
    let mut wiped = Vec::new();
    for record in store.session_cloud_records().map_err(store_error)? {
        let (_, container) = session::device_lease::read(target, ks.account_id, record.session)
            .map_err(CloudFailure::route)?;
        if !still_in_cloud(container.as_ref(), &record, ks.device_pseudonym) {
            wiped.push(engram_store::WipedSession {
                record,
                held_here: container
                    .is_none_or(|container| container.holder_device.0 == ks.device_pseudonym),
            });
        }
    }
    let result = json!({
        "wiped": true,
        "complete": true,
        "resumed": false,
        "adopted": true,
        "detail": "another device of this account wiped the cloud backup plane; this device cleared its local backup state and will upload locally held sessions again",
    });
    if let Some(kf) = state.keystore.as_ref().filter(|_| backups) {
        crate::publication::newest_backup::forget(kf)?;
    }
    let adopted = state.with_session_clear(store, || {
        let adopted =
            store.adopt_backup_wipe(ks.account_id, &wire, &result.to_string(), backups, &wiped)?;
        if adopted && (backups || !wiped.is_empty()) {
            session::device_lease::forget_account(ks.account_id, ks.device_pseudonym);
        }
        Ok(adopted)
    })?;
    if !adopted {
        return Ok(None);
    }
    if let Some(kf) = state.keystore.as_ref() {
        kf.settle_cloud_wipe(ks.account_id, seq)
            .map_err(keystore::ceremony_failure)?;
    }
    SESSION_WRITER_WAKE.notify_one();
    if backups {
        state.end_copied_state();
        let staging_removed = state.reclaim_unindexed_staging().len();
        tracing::info!(
            n_removed_folders = staging_removed,
            "another computer wiped the cloud backups; cleared the backup records here, and the \
            next backup starts fresh"
        );
    }
    if !wiped.is_empty() {
        tracing::info!(
            n_sessions = wiped.len(),
            "another computer wiped the cloud copies; the sessions kept here will be uploaded \
            again"
        );
    }
    Ok(Some(backups))
}

/// Whether `record`, what this computer noted about a conversation, still fits
/// the cloud's copy of it.
fn still_in_cloud(
    container: Option<&engram_core::cloud::v3::session::Container>,
    record: &engram_store::SessionCloudRecord,
    device: [u8; 16],
) -> bool {
    let Some(container) = container else {
        return false;
    };
    let head = container.head.token_object_id.map(|id| id.0);
    // The reply that confirms a newer head can still be missing.
    let sent = head.is_some()
        && record.sending.as_deref().is_some_and(|request| {
            engram_core::cloud::session_gateway::TokenCasRequest::decode(request)
                .is_ok_and(|request| head == Some(request.new_blob.object_id))
        });
    let bound_here = container.holder_device.0 == device;
    match record.confirmed {
        Some((token, _)) if head == Some(token) => true,
        // This computer or another one went on with the conversation, so the
        // cloud's head has a higher number. After a wipe the numbers start
        // again, and a lower one can never be confirmed over the old record.
        Some((_, number)) => (sent || !bound_here) && container.head.seq > number,
        // Nothing was confirmed, so the records claim nothing that a wipe
        // could have removed. Only the lease has to be a current one.
        None => sent || !bound_here || record.lease_term == Some(container.holder_term),
    }
}

fn adopt_credit_wipe(
    state: &EngramState,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    at: u64,
) -> Result<bool, (String, String)> {
    if store
        .adopted_credit_wipe_at(ks.account_id)
        .map_err(store_error)?
        .is_some_and(|prior| prior >= at)
    {
        return Ok(false);
    }
    clear_after_credit_deletion(state, store, ks, || {
        store.adopt_credit_wipe(ks.account_id, at)
    })
}

/// Run `clear`, which removes the records of uploads that a deletion for lack of
/// credit made wrong and returns whether it did, and what has to follow it.
fn clear_after_credit_deletion(
    state: &EngramState,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    clear: impl FnOnce() -> Result<bool, engram_store::EngramStoreError>,
) -> Result<bool, (String, String)> {
    crate::restore_runtime::confirmed::reuse::forget(state, None)?;
    if let Some(kf) = state.keystore.as_ref() {
        crate::publication::newest_backup::forget(kf)?;
    }
    let adopted = state.with_session_clear(store, || {
        let adopted = clear()?;
        if adopted {
            session::device_lease::forget_account(ks.account_id, ks.device_pseudonym);
        }
        Ok(adopted)
    })?;
    if adopted {
        state.end_copied_state();
        SESSION_WRITER_WAKE.notify_one();
        let staging_removed = state.reclaim_unindexed_staging().len();
        tracing::info!(
            n_removed_folders = staging_removed,
            "the cloud deleted the backups because the account ran out of credit; cleared the \
            upload records here"
        );
    }
    Ok(adopted)
}

/// A session writer may have uploaded conversation history even if this
/// device has no published backup head. Adopt a completed credit wipe before
/// using those old upload records. Read again under the backup run guard so a
/// cached status cannot clear a backup that has since published.
pub(crate) fn adopt_credit_wipe_for_sessions(
    state: &EngramState,
    target: &cloud::CloudTarget,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
) -> Result<bool, (String, String)> {
    let Some(at) = state
        .backup_usage_cache
        .credit
        .latest(ks.account_id)
        .and_then(|reading| reading.deleted)
    else {
        return Ok(false);
    };
    if store
        .adopted_credit_wipe_at(ks.account_id)
        .map_err(store_error)?
        .is_some_and(|prior| prior >= at)
    {
        return Ok(false);
    }
    if joined_after(state, target, store, ks, at)? {
        store
            .skip_credit_wipe(ks.account_id, at)
            .map_err(store_error)?;
        return Ok(false);
    }
    let _guard = RunGuard::acquire(state, RunKind::Lifecycle)?;
    let cloud = target
        .get_state(&ks.account_id)
        .map_err(cloud_route_error)?;
    match crate::backup_app::credit::completed_deletion(&cloud) {
        Some(at) => adopt_credit_wipe(state, store, ks, at),
        None => Ok(false),
    }
}

/// Whether this computer joined the account after a credit deletion at `at`,
/// which then cannot have removed anything this computer uploaded. Adopting it
/// anyway would throw away the first backup while it is waiting or uploading.
///
/// The join time comes from the signed control chain, but the clock that wrote
/// it may have been wrong, while `at` is the server's. So the join has to be a
/// clear day later and not in the future, and a computer that has published a
/// backup never takes this path.
fn joined_after(
    state: &EngramState,
    target: &cloud::CloudTarget,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    at: u64,
) -> Result<bool, (String, String)> {
    const CLOCK_MARGIN_MS: u64 = 24 * 3_600_000;
    let Some(kf) = state.keystore.as_ref() else {
        return Ok(false);
    };
    if store
        .newest_published_generation()
        .map_err(store_error)?
        .is_some()
    {
        return Ok(false);
    }
    let own = ks.device_pseudonym;
    let mut joined = kf.roster_added_at(ks).get(&own).copied();
    if joined.is_none() {
        // Join times are kept in memory only, so after a restart they are
        // unknown until the chain has been read once. If it can't be read,
        // the join time stays unknown and the deletion is adopted as usual.
        let _ = sync_chain(target, ks, kf);
        joined = state
            .enrollment()
            .and_then(|ks| kf.roster_added_at(&ks).get(&own).copied());
    }
    Ok(joined.is_some_and(|joined| {
        joined <= crate::backup_app::now_ms() && joined > at.saturating_add(CLOCK_MARGIN_MS)
    }))
}

/// This device's publication head on the account, or `None` when `/state` names
/// no head for it (`calling_device_head` is null).
fn own_head(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
) -> Result<Option<serde_json::Value>, (String, String)> {
    let mut state = target.get_state(&account_id).map_err(cloud_route_error)?;
    Ok(Some(state["calling_device_head"].take()).filter(|head| !head.is_null()))
}

fn head_manifest(cloud_head: &serde_json::Value) -> Option<[u8; 16]> {
    cloud_head["manifest_id"].as_str().and_then(hex_to_16)
}

/// An account's signed history: each record with its bytes.
type SignedHistory = Vec<(engram_core::control::ControlRecord, Vec<u8>)>;

/// The account's history as the cloud serves it, verified from its first record.
fn verified_history(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
) -> Result<(engram_core::control::RosterState, SignedHistory), CloudFailure> {
    let wires = target
        .get_chain_device_or_account(&account_id, 0)
        .map_err(CloudFailure::route)?;
    let decoded = wires
        .iter()
        .map(|wire| {
            engram_core::control::record_from_bytes(wire)
                .ok_or(("chain_invalid".into(), "malformed control record".into()))
        })
        .collect::<Result<Vec<_>, (String, String)>>()?;
    let roster = engram_core::control::verify_chain(&decoded).map_err(|error| {
        CloudFailure::from((
            "chain_invalid".into(),
            format!("invalid control chain: {error:?}"),
        ))
    })?;
    if roster.account_id != account_id {
        return Err((
            "chain_invalid".into(),
            "the wipe chain belongs to another account".into(),
        )
            .into());
    }
    Ok((roster, decoded.into_iter().zip(wires).collect()))
}

/// The newest wipe in `history`: its position and its bytes.
fn newest_wipe(
    history: &[(engram_core::control::ControlRecord, Vec<u8>)],
) -> Option<(u64, Vec<u8>)> {
    history
        .iter()
        .rev()
        .find(|(record, _)| {
            matches!(
                record.body,
                engram_core::control::RecordBody::Lifecycle(
                    engram_core::control::LifecycleAct::BackupWipe
                )
            )
        })
        .map(|(record, wire)| (record.seq, wire.clone()))
}

/// The newest wipe on the verified control chain: its position and its bytes.
fn joined_act(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
) -> Result<(u64, Vec<u8>), CloudFailure> {
    let (_, history) = verified_history(target, account_id)?;
    newest_wipe(&history).ok_or_else(|| no_signed_wipe().into())
}

fn no_signed_wipe() -> (String, String) {
    (
        "backup_wipe_not_landed".into(),
        "the joined wipe has no signed act on the chain".into(),
    )
}

/// What the cloud's history has at the place that the saved wipe was signed for.
#[derive(Debug, PartialEq, Eq)]
enum ActPlace {
    Landed,
    /// The history ends before it, so the act can still land.
    Free,
    /// Another record has it, so the act can never land.
    Taken,
}

fn saved_act(
    journal: &engram_store::BackupWipeJournal,
) -> Result<engram_core::control::ControlRecord, (String, String)> {
    engram_core::control::record_from_bytes(&journal.record_wire).ok_or((
        "backup_wipe_invalid_record".into(),
        "the saved wipe act is malformed".into(),
    ))
}

fn act_place(
    target: &cloud::CloudTarget,
    journal: &engram_store::BackupWipeJournal,
) -> Result<ActPlace, (String, String)> {
    let chain = target
        .get_chain_device_or_account(&journal.account_id, saved_act(journal)?.seq)
        .map_err(cloud_route_error)?;
    Ok(match chain.first() {
        Some(wire) if wire == &journal.record_wire => ActPlace::Landed,
        Some(_) => ActPlace::Taken,
        None => ActPlace::Free,
    })
}

/// What a saved wipe goes on with when it didn't land.
enum NextAct {
    /// A wipe that is in the history at the saved one's place or later. It
    /// removed what the person agreed to lose. Sending another one would also
    /// remove what was backed up after it.
    Joined(Vec<u8>),
    /// The same wipe, signed for the end of the history.
    Signed(Vec<u8>),
}

/// Both answers come from one read of the history. The Worker accepts a record
/// only at the end of the history it was signed for, so a wipe that lands after
/// this read makes the signed one unusable instead of being followed by it.
fn next_act(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    journal: &engram_store::BackupWipeJournal,
) -> Result<NextAct, (String, String)> {
    let saved = saved_act(journal)?;
    let (roster, history) =
        verified_history(target, journal.account_id).map_err(|failure| failure.reason)?;
    // Only a history that goes on from the record before the saved act proves
    // that this act has lost its place.
    let continues = saved
        .seq
        .checked_sub(1)
        .and_then(|seq| history.get(usize::try_from(seq).ok()?))
        .is_some_and(|(record, _)| engram_core::control::record_hash(record) == saved.parent);
    if !continues {
        return Err((
            "backup_wipe_act_conflict".into(),
            "the account's history is not the one that the saved wipe was signed for; no new \
             wipe was signed"
                .into(),
        ));
    }
    if let Some((_, wire)) = newest_wipe(&history).filter(|(seq, _)| *seq >= saved.seq) {
        return Ok(NextAct::Joined(wire));
    }
    let record = engram_core::control::sign_record(
        roster.head,
        roster.head_seq + 1,
        &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        engram_core::control::RecordBody::Lifecycle(engram_core::control::LifecycleAct::BackupWipe),
    );
    Ok(NextAct::Signed(engram_core::control::record_to_bytes(
        &record,
    )))
}

/// A deletion for lack of credit that this computer hasn't noted yet.
struct CreditDeletion {
    /// When the cloud deleted the backups, in the cloud's time.
    at: u64,
    /// Whether it removed what this computer's records describe. It didn't if
    /// this computer has a backup in the cloud, which must be newer, or if it
    /// joined the account later.
    clears: bool,
    /// The manifest of that backup.
    kept: Option<[u8; 16]>,
}

impl CreditDeletion {
    /// Keep the note of a backup that was made after this deletion. Call it before
    /// the deletion is recorded.
    fn keep_later_backup(&self, state: &EngramState, store: &engram_store::EngramStore) {
        if let (Some(kf), Some(kept)) = (&state.keystore, self.kept) {
            crate::publication::newest_backup::outlived(store, kf, kept, None, Some(self.at));
        }
    }

    /// Note this deletion once a wipe is complete. This computer's records then
    /// describe only what the cloud still has, so there is nothing left to clear. If
    /// the deletion stayed unnoted, it would be taken for a new one later and would
    /// clear what was made after the wipe.
    fn note_after_wipe(
        &self,
        state: &EngramState,
        store: &engram_store::EngramStore,
        ks: &keystore::Keystore,
    ) -> Result<(), (String, String)> {
        self.keep_later_backup(state, store);
        store
            .skip_credit_wipe(ks.account_id, self.at)
            .map(drop)
            .map_err(store_error)
    }
}

/// A deletion for lack of credit that is newer than the recorded wipe `journal`,
/// which was never sent. It did what the wipe was meant to do. One that came
/// before a wipe is noted when the wipe is recorded, and none is noted while a
/// wipe is unfinished, so one that isn't noted is newer.
///
/// Older versions didn't note any before they recorded a wipe. Then nobody can
/// tell which came first, and this refuses. Closing the wipe could report backups
/// as deleted that the person agreed to lose and that are all still there. Sending
/// it could delete backups that were made after the person agreed.
fn deletion_since_recorded(
    state: &EngramState,
    target: &cloud::CloudTarget,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    journal: &engram_store::BackupWipeJournal,
) -> Result<Option<CreditDeletion>, (String, String)> {
    let deletion = unnoted_credit_deletion(state, target, store, ks)?;
    if deletion.is_some() && !journal.credit_noted {
        return Err((
            "backup_wipe_fresh_required".into(),
            "the cloud deleted the backups for lack of credit, before or after this wipe was \
             recorded; use fresh=true to wipe what is backed up now"
                .into(),
        ));
    }
    Ok(deletion)
}

/// The cloud's last deletion for lack of credit, if this computer hasn't noted
/// it. Such a deletion leaves no record in the signed history.
///
/// A backup of this computer in the cloud doesn't rule that out: older versions
/// also uploaded while a wipe was unfinished.
fn unnoted_credit_deletion(
    state: &EngramState,
    target: &cloud::CloudTarget,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
) -> Result<Option<CreditDeletion>, (String, String)> {
    let cloud = target
        .get_state(&ks.account_id)
        .map_err(cloud_route_error)?;
    let Some(at) = crate::backup_app::credit::Status::read(&cloud)
        .and_then(|status| status.deleted_for_credit_at_ms)
    else {
        return Ok(None);
    };
    if store
        .adopted_credit_wipe_at(ks.account_id)
        .map_err(store_error)?
        .is_some_and(|noted| noted >= at)
    {
        return Ok(None);
    }
    let clears = crate::backup_app::credit::completed_deletion(&cloud).is_some()
        && !joined_after(state, target, store, ks, at)?;
    Ok(Some(CreditDeletion {
        at,
        clears,
        kept: head_manifest(&cloud["calling_device_head"]),
    }))
}

/// Take a deletion for lack of credit into account while no wipe is unfinished.
fn note_credit_deletion(
    state: &EngramState,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    deletion: &CreditDeletion,
) -> Result<(), (String, String)> {
    if deletion.clears {
        adopt_credit_wipe(state, store, ks, deletion.at)?;
    } else {
        deletion.keep_later_backup(state, store);
        store
            .skip_credit_wipe(ks.account_id, deletion.at)
            .map_err(store_error)?;
    }
    Ok(())
}

/// End a recorded wipe that hasn't deleted anything, because the cloud has
/// deleted the backups for lack of credit since. That removed what the person
/// agreed to lose. Sending the wipe now would also remove what was backed up
/// after it.
fn close_after_credit_deletion(
    state: &EngramState,
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    journal: &engram_store::BackupWipeJournal,
    deletion: &CreditDeletion,
) -> Result<serde_json::Value, (String, String)> {
    let result = json!({
        "wiped": true,
        "complete": true,
        "resumed": true,
        "detail": "the cloud had already deleted the backups for lack of credit, so the recorded wipe was closed without being sent; backups that were made after that deletion stay",
    });
    let close = || {
        store.close_backup_wipe_after_credit_deletion(
            journal,
            &result.to_string(),
            deletion.at,
            deletion.clears,
        )
    };
    if deletion.clears {
        clear_after_credit_deletion(state, store, ks, || close().map(|()| true))?;
    } else {
        deletion.keep_later_backup(state, store);
        close().map_err(store_error)?;
        // Conversations waited while the wipe was unfinished.
        SESSION_WRITER_WAKE.notify_one();
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use engram_core::cloud::v3::session::{Container, Head, Hex};

    const OWN: [u8; 16] = [1; 16];
    const OTHER: [u8; 16] = [2; 16];

    /// The cloud's copy of a conversation: who bound it, and its head.
    fn container(holder: [u8; 16], token: Option<[u8; 16]>, seq: u64) -> Container {
        serde_json::from_value(serde_json::json!({
            "holder_device": crate::hex16(&holder), "holder_term": 4,
            "holder_instance_id": crate::hex16(&[0; 16]), "holder_lease_expires_at": 0,
            "holder_lease_unexpired": false, "released": false, "bind_gen": 1,
            "head": Head { seq, token_object_id: token.map(Hex),
                token_digest: None, header_hash: None },
            "set_version": 0, "set": [], "closure_digest": crate::hex16(&[0; 16]),
            "header_interval": [], "cumulative_archive_index": [], "last_cas_was_fold": false,
            "plane": 3, "handoff_to": null, "cut_id": null, "parked": false, "forked": false,
        }))
        .unwrap()
    }

    #[test]
    fn the_cloud_decides_which_conversation_records_a_wipe_left_behind() {
        let fits = |container: Option<Container>, confirmed, lease_term| {
            let record = engram_store::SessionCloudRecord {
                session: [9; 16],
                confirmed,
                sending: None,
                lease_term,
                replacement: None,
            };
            super::still_in_cloud(container.as_ref(), &record, OWN)
        };
        let uploaded = Some(([5; 16], 6));
        let cloud = |holder, token, seq| Some(container(holder, Some([token; 16]), seq));
        assert!(!fits(None, uploaded, Some(4)));
        assert!(!fits(None, None, Some(4)));
        assert!(fits(cloud(OWN, 5, 6), uploaded, Some(4)));
        // An older build began the numbers again after the wipe.
        assert!(!fits(cloud(OWN, 8, 1), uploaded, Some(4)));
        // Another computer continued the conversation, or began it again.
        assert!(fits(cloud(OTHER, 8, 7), uploaded, None));
        assert!(!fits(cloud(OTHER, 8, 6), uploaded, None));
        // Nothing was uploaded from here yet.
        assert!(fits(Some(container(OWN, None, 0)), None, Some(4)));
        assert!(!fits(Some(container(OWN, None, 0)), None, Some(3)));
        assert!(fits(cloud(OTHER, 8, 1), None, None));
    }

    #[test]
    fn credit_wipe_adoption_clears_the_local_head_without_a_control_act() {
        let _kdf = crate::test_support::kdf();
        let (path, state) = crate::test_support::publish_staleness_fixture(Some(1), 0);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        assert!(store.newest_published_generation().unwrap().is_some());
        let note = path.join(crate::publication::newest_backup::FILE);
        std::fs::write(&note, b"{}").unwrap();
        assert!(super::adopt_credit_wipe(&state, store, &ks, 5000).unwrap());
        assert!(store.newest_published_generation().unwrap().is_none());
        assert!(!note.exists());
        assert!(store.backup_wipe_journal().unwrap().is_none());
        assert_eq!(state.enrollment().unwrap().control_head, ks.control_head);
        assert!(!super::adopt_credit_wipe(&state, store, &ks, 5000).unwrap());
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// Run the session writer's check against an account whose backups were
    /// deleted for lack of credit `days` after (or, if negative, before) this
    /// computer joined. Returns the staged backups left and what it answered.
    fn session_adoption(days: i64) -> (usize, Result<bool, (String, String)>) {
        let _kdf = crate::test_support::kdf();
        let (path, state) = crate::test_support::publish_staleness_fixture(None, 1);
        crate::test_support::mark_cloud_enrollment(&state);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        let deleted_at = crate::backup_app::now_ms()
            .checked_add_signed(days * 86_400_000)
            .unwrap();
        let account = serde_json::json!({
            "credit": {"mode":"prepaid","state":"ok","sinceMs":null,"deleteAfterMs":null,
                "deletedForCreditAtMs":deleted_at},
            "v3": {}, "calling_device_head": null,
        });
        state
            .backup_usage_cache
            .credit
            .observe(ks.account_id, &account);
        let expiry = engram_core::jwt::b64url_encode(br#"{"exp":9999999999}"#);
        let (url, requests) = crate::test_support::health_double(vec![
            (200, format!(r#"{{"token":"header.{expiry}.signature"}}"#)),
            (200, account.to_string()),
        ]);
        let target = crate::cloud::CloudTarget::new(url, String::new(), None);
        if days > 0 {
            target.ensure_worker_token(&ks).unwrap();
        }
        // A first backup of many gigabytes holds the run slot for hours.
        let guard =
            (days < 0).then(|| crate::RunGuard::acquire(&state, crate::RunKind::Backup).unwrap());
        let adopted = super::adopt_credit_wipe_for_sessions(&state, &target, store, &ks);
        drop(guard);
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            if days > 0 { 2 } else { 0 },
            "{adopted:?}"
        );
        assert_eq!(
            store.adopted_credit_wipe_at(ks.account_id).unwrap(),
            Some(deleted_at),
            "{adopted:?}"
        );
        let staged = store.list_unpublished_generations().unwrap().len();
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
        (staged, adopted)
    }

    #[test]
    fn a_credit_deletion_before_this_computer_joined_leaves_its_first_backup_alone() {
        assert_eq!(session_adoption(-7), (1, Ok(false)));
    }

    #[test]
    fn a_credit_deletion_after_this_computer_joined_clears_its_local_backup_state() {
        assert_eq!(session_adoption(7), (0, Ok(true)));
    }

    #[test]
    fn backup_wipe_is_registered_and_refuses_before_work_without_an_enrollment() {
        let state = crate::EngramState::default();
        assert!(crate::MANAGEMENT_OPS.contains(&crate::BACKUP_WIPE_OP));
        let error =
            crate::dispatch_management_op(&state, crate::BACKUP_WIPE_OP, &serde_json::json!({}))
                .unwrap_err();
        assert_eq!(error.0, "no_storage");
    }
}
