use super::{
    cloud::Gateway, connect_vault, inventory, open_current, sources, vault, Backup, Failure,
};
use crate::enrollment::lifecycle::{restore_recovery_raced, RestoreRecoveryProof};
use crate::EngramState;
use cortexkit_restore::plan::Plan;
use std::sync::Arc;
use tokio::time::Instant;

type Answer<T> = Result<T, ProofRefusal>;

pub(in crate::restore_runtime) struct ProofRefusal {
    pub error: (String, String),
    pub needs_key_id: Option<[u8; 16]>,
}

impl From<(String, String)> for ProofRefusal {
    fn from(error: (String, String)) -> Self {
        Self {
            error,
            needs_key_id: None,
        }
    }
}

/// Verify the run's selection afresh. A preview session may still hold a
/// usable copy of an earlier history, even after the selected backup is gone.
pub(in crate::restore_runtime) async fn prove_join(
    state: &EngramState,
    run: &str,
    plan: &Plan,
) -> Answer<RestoreRecoveryProof> {
    let vault = connect_vault(state).await.map_err(vault_refusal)?;
    let result = prove_with_vault(state, run, plan, &vault).await;
    vault.close().await;
    result
}

async fn prove_with_vault(
    state: &EngramState,
    run: &str,
    plan: &Plan,
    vault: &vault::Vault,
) -> Answer<RestoreRecoveryProof> {
    let selected = &plan.backup;
    let backup = Backup {
        device: selected.device.clone(),
        manifest_id: selected.manifest_id.clone(),
        commit_hash: selected.commit_hash.clone(),
    };
    backup.validate().map_err(|_| changed())?;
    let token = Arc::new(
        vault::token(vault)
            .await
            .inspect_err(|error| {
                if !matches!(error, Failure::RateLimited(_)) {
                    state.restore_preview.history.clear();
                }
            })
            .map_err(vault_refusal)?,
    );
    state.restore_preview.history.retain_account(token.account);
    let key = vault::key(
        vault,
        vault::For::Run {
            run,
            account: &selected.account_id,
            backup: &backup,
        },
    )
    .await
    .map_err(vault_refusal)?;
    if token.account != key.account {
        state.restore_preview.history.clear();
        return Err(changed().into());
    }
    let base = state.cloud_address().ok_or_else(cloud_unavailable)?;
    let gateway = Gateway::new(
        base.clone(),
        Arc::clone(&token),
        Instant::now() + super::READ_DEADLINE,
        state.restore_preview.stopped.clone(),
    )
    .map_err(cloud_refusal)?;
    let (opened, chain) = open_current(&state.restore_preview, &gateway, &key)
        .await
        .map_err(cloud_refusal)?;
    let wrapper = opened.wire.clone();
    let opened = Arc::new(opened);
    let proof = opened.proof(&token);
    let (row, has_two_slots) = sources::exact(&gateway, &proof, &backup)
        .await
        .map_err(cloud_refusal)?;
    let root = row
        .root(&gateway, &opened, &proof)
        .await
        .map_err(cloud_refusal)?;
    for module in &plan.modules {
        let module = super::super::restore_entries(module);
        if !module.entries.is_empty() {
            engram_core::restore_handoff::select_handoff_entries(
                &root.manifest,
                &module.module,
                &module.entries,
            )
            .map_err(|_| changed())?;
        }
    }
    inventory::load_pieces(&gateway, opened, &proof, root)
        .await
        .map_err(cloud_refusal)?;
    Ok(RestoreRecoveryProof {
        target: crate::cloud::CloudTarget::new(base, token.jwt.to_string(), None),
        key: key.bytes,
        chain,
        wrapper,
        has_two_slots,
    })
}

fn changed() -> (String, String) {
    (
        "plan_changed".into(),
        "The service's restore selection or step changed.".into(),
    )
}

fn vault_refusal(failure: Failure) -> (String, String) {
    match failure {
        Failure::NeedsKey(_) => (
            "needs_recovery_key".into(),
            "Enter the recovery key again.".into(),
        ),
        Failure::PlanChanged => changed(),
        Failure::RateLimited(ms) => crate::enrollment::lifecycle::restore_rate_limited(ms),
        Failure::RunNotActive => failure.answer(),
        _ => (
            "restore_vault_unavailable".into(),
            "Credential Vault could not provide the restore credentials.".into(),
        ),
    }
}

fn cloud_unavailable() -> (String, String) {
    (
        "restore_cloud_unavailable".into(),
        "Cloud backup storage could not verify the selected backup or its hold.".into(),
    )
}

fn cloud_refusal(failure: Failure) -> ProofRefusal {
    match failure {
        Failure::Head => restore_recovery_raced(),
        Failure::RateLimited(ms) => crate::enrollment::lifecycle::restore_rate_limited(ms),
        Failure::OtherKey(id) => {
            return ProofRefusal {
                error: failure.answer(),
                needs_key_id: Some(id),
            }
        }
        Failure::OldForm | Failure::Incomplete => failure.answer(),
        Failure::BackupUnavailable | Failure::Corrupt => (
            "restore_backup_unavailable".into(),
            "The selected backup could not be verified and held for restoration.".into(),
        ),
        _ => cloud_unavailable(),
    }
    .into()
}
