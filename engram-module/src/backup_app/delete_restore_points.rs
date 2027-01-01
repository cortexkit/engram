use super::jobs::blocking;
use super::request_keys::{storage, Answer, Refusal, RequestKey, Scope};
use crate::enrollment::chain::{landed_but_unreconciled, sync_chain};
use crate::enrollment::device_name;
use crate::management::started::Stage;
use crate::{cloud, hex16, keystore, EngramState, RunGuard};
use engram_core::control::LifecycleAct;
use engram_store::{BackupRequestPending, BackupRequestUpdate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use subc_protocol::Frame;
use tokio::sync::mpsc;

mod plan;
use plan::{Plan, Query, Selector};

pub(crate) const OPERATION: &str = "backup.delete_restore_points";

/// The cloud could not be read, said without the error but with this computer's
/// proxy or clock if that was the reason.
fn unreadable(error: &impl std::fmt::Debug, sentence: &str) -> Refusal {
    Refusal::new(
        "cloud_read_error",
        crate::https::read_failure(error, sentence),
    )
}

const HISTORY_UNREADABLE: &str = "Your backup's history could not be read.";

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new("invalid_request", message)
}

struct Cloud {
    target: cloud::CloudTarget,
    ks: keystore::Keystore,
}

impl Cloud {
    fn connect(state: &EngramState, scope: &Scope, params: &Value) -> Result<Self, Refusal> {
        let target = state
            .cloud_target_for_publish(params)?
            .ok_or_else(super::no_cloud)?;
        let enrollment = || {
            state
                .enrollment_checked()?
                .filter(|ks| ks.account_id == scope.account)
                .ok_or_else(super::not_enrolled)
        };
        let ks = enrollment()?;
        crate::ensure_worker_token_resyncing(&target, &ks, state.keystore.as_ref())
            .map_err(|error| unreadable(&error, "The cloud account could not be read."))?;
        Ok(Self {
            target,
            ks: enrollment()?,
        })
    }

    fn sign(&self, plan: &Plan, signer: [u8; 16]) -> Result<Vec<u8>, Refusal> {
        if self.ks.account_generation != plan.account_generation
            || self.ks.device_pseudonym != signer
        {
            return Err(plan.changed());
        }
        let wire = self
            .target
            .prepare_lifecycle_act(
                &self.ks.account_id,
                &ed25519_dalek::SigningKey::from_bytes(&self.ks.device_seed),
                LifecycleAct::DeleteGenerations {
                    device: plan.device,
                    ranks: plan.ranks(),
                },
            )
            .map_err(|error| unreadable(&error, HISTORY_UNREADABLE))?;
        // The signed record binds the current parent as well as the approved
        // pairs. A change after this recheck is fenced by the Worker transaction.
        plan.recheck(self)?;
        Ok(wire)
    }
}

#[derive(Serialize, Deserialize)]
struct Journal {
    plan: Plan,
    signer: [u8; 16],
    wire: Vec<u8>,
}

impl Journal {
    fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("signed deletion journal is serializable")
    }
}

enum Prepared {
    Reply(Answer),
    Confirm {
        plan: Plan,
        signer: [u8; 16],
        summary: String,
    },
    Resume(BackupRequestPending),
}

pub(crate) async fn handle(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    mut params: Value,
) -> Answer {
    let request = RequestKey::parse(OPERATION, &mut params)?;
    let query = Query::parse(&params)?;
    let scope = blocking(state, |state| Scope::read(state)).await??;
    let gate = state.backup_request_keys.gate(scope.account, &request);
    let locked = gate.lock_owned().await;
    let (prepared, request, scope, params, locked) = blocking(state, move |state| {
        prepare(state, &request, &scope, &query, &params)
            .map(|prepared| (prepared, request, scope, params, locked))
    })
    .await??;
    match prepared {
        Prepared::Reply(answer) => answer,
        Prepared::Confirm {
            plan,
            signer,
            summary,
        } => {
            // This permanently removes data, so even a trusted app gets a
            // presence check rather than a routine-operation auto-approval.
            state
                .operator
                .confirm(writer, frame, summary, None)
                .await
                .map_err(|refusal| Refusal::from(refusal).before())?;
            blocking(state, move |state| {
                let _locked = locked;
                start(state, &request, &scope, &params, plan, signer)
            })
            .await
            .map_err(Refusal::uncertain)?
        }
        Prepared::Resume(pending) => blocking(state, move |state| {
            let _locked = locked;
            resume(state, &request, &scope, &params, pending)
        })
        .await
        .map_err(Refusal::uncertain)?,
    }
}

fn prepare(
    state: &EngramState,
    request: &RequestKey,
    scope: &Scope,
    query: &Query,
    params: &Value,
) -> Result<Prepared, Refusal> {
    if let Some(answer) = request.replay(scope)? {
        return Ok(Prepared::Reply(answer));
    }
    let pending = request.pending(scope)?;
    if !query.dry_run {
        if let Some(refusal) = state.recovery_request_refusal() {
            return Err(Refusal::from(refusal).at(if pending.is_some() {
                Stage::Uncertain
            } else {
                Stage::Before
            }));
        }
    }
    if let Some(pending) = pending {
        return Ok(Prepared::Resume(pending));
    }
    let cloud = Cloud::connect(state, scope, params).map_err(Refusal::before)?;
    let plan = query
        .plan(&cloud)
        .map_err(|refusal| {
            let wipe = (refusal.code == "cloud_read_error")
                .then(|| crate::backup_wipe::why_unreadable(state, &cloud.ks))
                .flatten();
            match wipe {
                Some(sentence) => Refusal::new(crate::backup_wipe::DELETING_CODE, sentence),
                None => refusal,
            }
        })
        .map_err(Refusal::before)?;
    let digest = plan.digest(scope.account);
    let answer = if query.dry_run {
        let mut reply = plan.reply(None);
        reply["viewDigest"] = json!(digest);
        if plan.removes_last {
            reply["removesLast"] = json!(true);
        }
        Ok(reply)
    } else if let Some(refusal) = matches!(query.selector, Selector::Ranks(_))
        .then(|| plan::rank_refusal(&plan.keep))
        .flatten()
    {
        Err(refusal)
    } else {
        match params.get("viewDigest") {
            Some(approved) if approved.as_str() != Some(&digest) => Err(plan.changed()),
            _ if plan.is_empty() => Ok(plan.reply(Some(false))),
            Some(_) => {
                let registration = learn_name(&cloud, plan.device);
                let signer = cloud.ks.device_pseudonym;
                let own_name = (plan.device == signer)
                    .then(|| device_name::own_name(state.keystore.as_ref(), &cloud.ks))
                    .flatten();
                let other_name = (plan.device != signer)
                    .then(|| {
                        device_name::disambiguated_for_approval(
                            state,
                            &cloud.ks.persisted(),
                            plan.device,
                            registration.as_ref(),
                        )
                    })
                    .flatten();
                return confirm(plan, signer, own_name.as_deref(), other_name.as_ref());
            }
            None => Err(invalid("viewDigest from the dry run is required")),
        }
    };
    Ok(Prepared::Reply(
        request.commit(scope, |_, _| Ok(answer.map_err(Refusal::before))),
    ))
}

/// The question says whose backups go. After a restart nothing may have read the
/// names yet. A name that can't be read shows as the start of the computer's ID.
fn learn_name(cloud: &Cloud, device: [u8; 16]) -> Option<engram_core::device_name::Registration> {
    if device == cloud.ks.device_pseudonym || device_name::known(&device).is_some() {
        return None;
    }
    let reply = cloud.target.get_roster(&cloud.ks.account_id).ok()?;
    device_name::roster_metadata(&cloud.ks, &reply)
        .remove(&device)?
        .registration
}

fn confirm(
    plan: Plan,
    signer: [u8; 16],
    own_name: Option<&str>,
    other_name: Option<&device_name::ApprovalName>,
) -> Result<Prepared, Refusal> {
    let summary = plan
        .summary(signer, own_name, other_name)
        .map_err(Refusal::before)?;
    Ok(Prepared::Confirm {
        plan,
        signer,
        summary,
    })
}

fn start(
    state: &EngramState,
    request: &RequestKey,
    scope: &Scope,
    params: &Value,
    plan: Plan,
    signer: [u8; 16],
) -> Answer {
    let guard =
        match RunGuard::acquire_for_deletion(state, scope.account, plan.device, &plan.ranks()) {
            Ok(guard) => guard,
            Err(refusal) => return request.commit(scope, |_, _| Ok(Err(refusal.before()))),
        };
    let cloud = Cloud::connect(state, scope, params).map_err(Refusal::before)?;
    let wire = match cloud.sign(&plan, signer) {
        Ok(wire) => wire,
        Err(refusal) => return request.commit(scope, |_, _| Ok(Err(refusal.before()))),
    };
    let journal = Journal { plan, signer, wire };
    let pending = request.record_pending(scope, journal.encode())?;
    post(state, request, scope, guard, cloud, pending, journal)
}

fn resume(
    state: &EngramState,
    request: &RequestKey,
    scope: &Scope,
    params: &Value,
    pending: BackupRequestPending,
) -> Answer {
    let journal: Journal =
        serde_json::from_slice(&pending.journal).map_err(|error| storage(error).uncertain())?;
    let guard = RunGuard::acquire_for_deletion(
        state,
        scope.account,
        journal.plan.device,
        &journal.plan.ranks(),
    )
    .map_err(Refusal::uncertain)?;
    let cloud = Cloud::connect(state, scope, params).map_err(Refusal::uncertain)?;
    // The points may already be Removing: replay the exact bytes before doing
    // any freshness check. Only a stale-parent verdict permits a replacement.
    post(state, request, scope, guard, cloud, pending, journal)
}

fn post(
    state: &EngramState,
    request: &RequestKey,
    scope: &Scope,
    guard: RunGuard,
    mut cloud: Cloud,
    mut pending: BackupRequestPending,
    mut journal: Journal,
) -> Answer {
    let kf = state
        .keystore
        .as_ref()
        .ok_or_else(|| Refusal::new("no_storage", "no keystore home").uncertain())?;
    // Keep an unconfirmed attempt pending so a retry can replay the signed
    // record, even if the Worker already committed it before the reply was lost.
    let attempt = (|| {
        let mut replaced = false;
        loop {
            match cloud
                .target
                .post_signed_lifecycle_act(&scope.account, &journal.wire)
            {
                Ok(_) => return Ok(Ok(journal.plan.reply(Some(true)))),
                Err(cloud::CloudError::Rejected(409, ref body))
                    if crate::enrollment::is_stale_control_head_refusal(body) =>
                {
                    if replaced {
                        return Err(Refusal::new(
                            "signed_operation_stale",
                            "The control head changed again; retry the same requestKey.",
                        ));
                    }
                    sync_chain(&cloud.target, &cloud.ks, kf)
                        .map_err(|error| unreadable(&error, HISTORY_UNREADABLE))?;
                    cloud.ks = state
                        .enrollment_checked()?
                        .filter(|ks| ks.account_id == scope.account)
                        .ok_or_else(super::not_enrolled)?;
                    match cloud.sign(&journal.plan, journal.signer) {
                        Ok(wire) => journal.wire = wire,
                        Err(refusal) if refusal.code == "cloud_read_error" => return Err(refusal),
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                    let next = journal.encode();
                    request.advance_pending(
                        scope,
                        &pending,
                        BackupRequestUpdate::Pending(&next),
                    )?;
                    pending.journal = next;
                    replaced = true;
                }
                Err(error) => match worker_refusal(&error) {
                    Some(refusal) => return Ok(Err(refusal)),
                    None => return Err(Refusal::new(
                        "cloud_unreachable",
                        crate::https::read_failure(
                            &error,
                            "The cloud did not confirm the deletion; retry the same requestKey.",
                        ),
                    )),
                },
            }
        }
    })();
    // Sync also handles uncertain outcomes and applies deletions from verified
    // records. Release the posting guard so that cleanup can claim the run slot.
    drop(guard);
    let synced = sync_chain(&cloud.target, &cloud.ks, kf);
    let answer = attempt
        .map_err(Refusal::uncertain)?
        .map_err(Refusal::uncertain);
    if answer.is_ok() {
        synced.map_err(|failure| {
            Refusal::from(landed_but_unreconciled(
                "the restore point deletion",
                failure,
            ))
            .at(Stage::Begun)
        })?;
    }
    let encoded = serde_json::to_vec(&answer).expect("JSON answer is serializable");
    request.advance_pending(scope, &pending, BackupRequestUpdate::Answer(&encoded))?;
    answer
}

fn worker_refusal(error: &cloud::CloudError) -> Option<Refusal> {
    let cloud::CloudError::Rejected(409, body) = error else {
        return None;
    };
    let parsed: Value = serde_json::from_str(body).ok()?;
    let code = parsed["code"].as_str()?;
    let detail = match code {
        "restore_point_changed"
        | "restore_point_deleted"
        | "restore_point_is_newest"
        | "restore_point_in_use"
        | "restore_point_holds_last_copy" => {
            json!({"ranks": parsed["detail"]["ranks"].as_array()?})
        }
        "delete_not_supported_by_all_computers" => {
            json!({"computers": parsed["detail"]["computers"].as_array()?})
        }
        "control_chain_full" => {
            return Some(
                crate::cloud_route_error(cloud::CloudError::Rejected(409, body.clone())).into(),
            )
        }
        _ => return None,
    };
    Some(Refusal::with_detail(code, detail))
}

impl EngramState {
    pub(crate) fn forget_deleted_ranks(
        &self,
        account: [u8; 16],
        device: [u8; 16],
        ranks: &[(u64, [u8; 16])],
    ) -> Result<(), Refusal> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| Refusal::new("no_storage", "no managed storage"))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or_else(|| Refusal::new("no_storage", "no keystore home"))?;
        forget_deleted_ranks(store, kf, account, device, ranks)
    }
}

/// Apply a verified deletion to this computer's matching local generations.
/// A reused rank is not the deleted point unless the manifest also matches.
pub(crate) fn forget_deleted_ranks(
    store: &engram_store::EngramStore,
    kf: &crate::keystore::KeystoreFile,
    account: [u8; 16],
    device: [u8; 16],
    ranks: &[(u64, [u8; 16])],
) -> Result<(), Refusal> {
    let Some(ks) = kf.load().map_err(crate::enrollment_load_failure)? else {
        return Err(super::not_enrolled().into());
    };
    if ks.account_id != account {
        return Err(super::not_enrolled().into());
    }
    if ks.device_pseudonym != device {
        return Ok(());
    }
    let store = store.enrollment_scope().map_err(storage)?;
    let staging_root = kf.data_dir().join("staging");
    for &(rank, manifest) in ranks {
        if store
            .restore_point_marked_deleted(account, device, rank, manifest)
            .map_err(storage)?
        {
            continue;
        }
        if let Some(local) = store
            .generation(Some(rank))
            .map_err(storage)?
            .filter(|row| row.manifest_object_id == manifest)
        {
            match std::fs::remove_dir_all(staging_root.join(hex16(&local.pub_id))) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(storage(error)),
            }
        }
        // Mark after removing staging. A restart between those steps sees
        // the missing directory and can finish without removing it twice.
        store
            .with_backup_app_write(account, |write| {
                write.mark_restore_point_deleted(device, rank, manifest)
            })
            .map_err(storage)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
