use super::{
    pin, plan_changed, query_run, refusal, run_unknown, run_verification_failed, service_refusal,
    Answer, Refusal,
};
use crate::{restore_runtime::preview, EngramState};
use cortexkit_restore::plan::Plan;
use std::sync::Arc;

pub(super) async fn ensure_enrollment(
    state: &Arc<EngramState>,
    run: &str,
    digest: &str,
    plan: &Plan,
) -> Answer<bool> {
    let account = engram_core::ulid::decode(&plan.backup.account_id)
        .filter(|id| engram_core::ulid::encode(*id) == plan.backup.account_id)
        .ok_or_else(plan_changed)?;
    let executor = tokio::runtime::Handle::current();
    let subscriber = tracing::dispatcher::get_default(Clone::clone);
    let reply = tokio::task::spawn_blocking({
        let state = Arc::clone(state);
        let run = run.to_owned();
        let digest = digest.to_owned();
        let plan = plan.clone();
        move || {
            tracing::dispatcher::with_default(&subscriber, || {
                let mut needs_key_id = None;
                let result = state.recover_for_restore(account, || {
                    executor.block_on(async {
                        let proof =
                            preview::prove_join(&state, &run, &plan)
                                .await
                                .map_err(|failure| {
                                    needs_key_id = failure.needs_key_id;
                                    failure.error
                                })?;
                        verify_same_plan(&state, &run, &digest, &plan)
                            .await
                            .map_err(Refusal::legacy)?;
                        Ok(proof)
                    })
                });
                (result, needs_key_id)
            })
        }
    })
    .await
    .map_err(|_| pin::cloud_unavailable())?;
    match reply {
        (Err((code, _)), _) if code == "run_unknown" => {
            verify_same_plan(state, run, digest, plan).await?;
            Err(run_unknown())
        }
        (Err(failure), Some(id)) if failure.0 == "recovery_other_key" => Err(join_refusal(failure)
            .with_detail(serde_json::json!({"needs_key_id":crate::hex16(&id)}))),
        (result, _) => result.map_err(join_refusal),
    }
}

pub(super) async fn verify_same_plan(
    state: &EngramState,
    run: &str,
    digest: &str,
    plan: &Plan,
) -> Answer<()> {
    let reply = query_run(state, run).await.map_err(service_refusal)?;
    let (fresh, _) = reply
        .verify_running(run)
        .map_err(|_| run_verification_failed(reply.state))?;
    if reply.plan_sha256.as_deref() != Some(digest) || fresh.backup != plan.backup {
        return Err(plan_changed());
    }
    Ok(())
}

fn join_refusal((code, message): (String, String)) -> Refusal {
    match code.as_str() {
        "needs_recovery_key"
        | "restore_other_backup"
        | "restore_account_full"
        | "restore_account_busy"
        | "recovery_uses_old_code"
        | "recovery_other_key"
        | "recovery_incomplete"
        | "restore_vault_unavailable"
        | "restore_backup_unavailable"
        | "restore_rate_limited"
        | "busy" => refusal(&code, &message),
        "plan_changed" => plan_changed(),
        "no_storage" => pin::keys_missing(),
        "keys_not_erased" | "recovery_confirmation_pending" => refusal(
            "busy",
            "Wait for this computer's backup setup, recovery or disconnect to finish.",
        ),
        "control_chain_full" => refusal(
            "restore_account_full",
            "The backup account can't take in another computer. Contact support.",
        ),
        "keys_unavailable"
        | "keystore_vault_conflict"
        | "old_keys_unreadable"
        | "keystore_failed"
        | "keys_missing"
        | "module_secret_version_conflict" => refusal(
            "restore_vault_unavailable",
            "Credential Vault could not provide the restore credentials.",
        ),
        // Transport and journal errors can contain arbitrary upstream detail.
        // Only the fixed restore refusals above cross the management boundary.
        _ => pin::cloud_unavailable(),
    }
}
