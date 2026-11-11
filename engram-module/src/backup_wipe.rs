//! `engram.backup_wipe`: the clean start of the v3 cloud plane.
//!
//! The op appends a signed `BackupWipe` act. The Worker then deletes every
//! backup and session copy it holds for the account, in pages run by its
//! alarm, while it keeps the account, roster, agent sync and device streams.
//! When the Worker reports the wipe finished, this device forgets its own copy
//! of the same plane (`EngramStore::wipe_backup_plane`), so its next
//! generation is rank 1 with an empty journal, as the emptied account expects.
//! The approval summary in `approval.rs` makes the person confirm all of this
//! before the op runs.

use crate::*;

/// How long one call waits for the Worker's paged wipe before it returns an
/// in-progress reply. Re-running the op resumes waiting without appending a
/// second act while the wipe is still running.
const WIPE_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// What `/state` says about the wipe.
enum CloudWipe {
    /// The Worker refuses account routes because its wipe is running.
    Running,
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
        Ok(state) => Ok(CloudWipe::Answering {
            ready: state["v3"].is_object(),
        }),
        Err(cloud::CloudError::Rejected(409, text)) if text.contains("backup_wipe_in_progress") => {
            Ok(CloudWipe::Running)
        }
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
    let _guard = RunGuard::acquire(state, RunKind::Lifecycle)?;
    let store = state
        .store
        .as_ref()
        .ok_or(("no_storage".into(), "no managed storage".into()))?;
    let kf = state
        .keystore
        .as_ref()
        .ok_or(("no_storage".into(), "no keystore home".into()))?;
    let ks = state
        .enrollment_checked()?
        .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
    let target = cloud_target(params).ok_or((
        "cloud_required".into(),
        "backup wipe requires the cloud control plane".into(),
    ))?;
    // `/state` needs the device's mint credentials, which this also records.
    // A failed mint leaves the account JWT to authenticate the reads.
    if let Err(error) = ensure_worker_token_resyncing(&target, &ks, Some(kf)) {
        eprintln!("engram backup wipe: worker token mint failed [{error:?}]; reads fall back to the account JWT");
    }

    let resumed = match cloud_wipe(&target, ks.account_id)? {
        CloudWipe::Running => true,
        CloudWipe::Answering { .. } => {
            let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            if let Err(error) = target.backup_wipe_request(ks.account_id, &signer) {
                // A lost reply is settled by readback. While the wipe runs the
                // Worker refuses the chain read the lifecycle client uses, so
                // a running wipe on `/state` is the evidence that it landed.
                if !matches!(cloud_wipe(&target, ks.account_id)?, CloudWipe::Running) {
                    return Err(cloud_route_error(error));
                }
            }
            false
        }
    };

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
            CloudWipe::Running if std::time::Instant::now() >= deadline => {
                return Ok(json!({
                    "wiped": false,
                    "complete": false,
                    "status": "in_progress",
                    "resume": "re-run engram.backup_wipe to keep waiting; it does not start a second wipe while this one runs",
                }));
            }
            CloudWipe::Running => {
                std::thread::sleep(purge_slice_backoff(polls));
                polls += 1;
            }
        }
    }

    // The cloud no longer holds anything this device's backup or session state
    // refers to, so that state goes too.
    store.wipe_backup_plane().map_err(store_error)?;
    let staging_removed = state.reclaim_unindexed_staging().len();
    // The act moved the control head. Worker tokens are minted only at the
    // current head, so the keystore must learn it before the next publish.
    sync_chain(&target, &ks, kf)
        .map_err(|failure| landed_but_unreconciled("the backup wipe", failure))?;
    Ok(json!({
        "wiped": true,
        "complete": true,
        "resumed": resumed,
        "stagingDirsRemoved": staging_removed,
        "detail": "the cloud backup and session plane and this device's copy of it are empty; the next backup starts at generation 1",
    }))
}

#[cfg(test)]
mod tests {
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
