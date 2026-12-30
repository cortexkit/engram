use std::{collections::BTreeSet, sync::Arc};

use cortexkit_restore::plan::{Plan, PlanBackup};
use engram_core::{
    commit::{load_entries_batched, DataRef, ManifestResolveError, PieceLoadOptions, Selection},
    restore::{fetch_page_map, page_map_tip, RestoreError},
};
use serde_json::{json, Value};

use crate::{
    capture::pieced_keys_from_keystore,
    cloud::{restore_pin_ran_out, CloudRestorePin, CloudTarget, RESTORE_PIN_TTL_MS},
    enrollment::ensure_worker_token_resyncing,
    generation_deletions::{generation_commit_hash, generation_manifest_id},
    keystore::Keystore,
    restore_runtime::{
        handoff_source::{verify_manifest, AdmissionError, BackupIdentity},
        source::CLOUD_OBJECT_READS,
    },
};

use super::{
    ack, ledger, now_ms, plan_changed, query_run, refusal, release_for_observation, remember_known,
    Answer, EngramState, Ledger, Refusal, RunRecord,
};

const BACKUP_READY: &str = "restore.backup_ready";

fn keys_missing() -> Refusal {
    refusal(
        "restore_keys_missing",
        "This computer does not have the keys for the selected backup.",
    )
}

pub(super) fn pin_lost() -> Refusal {
    refusal(
        "restore_pin_lost",
        "The hold on the selected backup was lost. Verify the same backup to continue.",
    )
}

fn cloud_unavailable() -> Refusal {
    refusal(
        "restore_cloud_unavailable",
        "Cloud backup storage could not verify the selected backup or its hold.",
    )
}

fn backup_unavailable() -> Refusal {
    refusal(
        "restore_backup_unavailable",
        "The selected backup could not be verified and held for restoration.",
    )
}

/// Only an enrolled computer with the exact account and the required epoch
/// can read this backup. The lowercase/uppercase aliases accepted by some id
/// decoders do not authorize a restore under a different account spelling.
pub(super) fn load_keys(
    state: &EngramState,
    account: &str,
    epoch: Option<u32>,
) -> Answer<Arc<Keystore>> {
    let ks = state
        .enrollment_checked()
        .ok()
        .flatten()
        .ok_or_else(keys_missing)?;
    if !ks.is_cloud_enrollment()
        || engram_core::ulid::encode(ks.account_id) != account
        || epoch.is_some_and(|epoch| ks.bmk_ref_for_epoch(epoch).is_none())
    {
        return Err(keys_missing());
    }
    Ok(Arc::new(ks))
}

fn target(state: &EngramState, ks: &Keystore) -> Answer<CloudTarget> {
    let target = state
        .cloud_target_for_read(&json!({}))
        .ok()
        .flatten()
        .ok_or_else(cloud_unavailable)?;
    ensure_worker_token_resyncing(&target, ks, state.keystore.as_ref()).map_err(|error| {
        if error.is_device_not_enrolled_refusal() {
            keys_missing()
        } else {
            cloud_unavailable()
        }
    })?;
    Ok(target)
}

pub(super) fn find_backup(
    target: &CloudTarget,
    account: &[u8; 16],
    backup: &PlanBackup,
) -> Answer<BackupIdentity> {
    let device = crate::hex_to_16(&backup.device).ok_or_else(plan_changed)?;
    let manifest_id = crate::hex_to_16(&backup.manifest_id).ok_or_else(plan_changed)?;
    let commit_hash = crate::hex_to_32(&backup.commit_hash).ok_or_else(plan_changed)?;
    let mut matched = target
        .get_generations(account)
        .map_err(|_| cloud_unavailable())?
        .into_iter()
        .filter(|row| {
            row["device"].as_str() == Some(backup.device.as_str())
                && generation_manifest_id(row).ok() == Some(manifest_id)
                && generation_commit_hash(row).ok() == Some(commit_hash)
        });
    let row = matched.next().ok_or_else(backup_unavailable)?;
    if matched.next().is_some()
        || !matches!(row["state"].as_str(), Some("retained" | "quarantined"))
    {
        return Err(backup_unavailable());
    }
    let rank = row["rank"]
        .as_u64()
        .filter(|rank| *rank != 0)
        .ok_or_else(backup_unavailable)?;
    Ok(BackupIdentity {
        device,
        rank,
        manifest_id,
        commit_hash,
    })
}

pub(super) fn admission_refusal(error: AdmissionError) -> Refusal {
    match error {
        AdmissionError::ManifestKeyUnavailable => keys_missing(),
        AdmissionError::GenerationReadFailed | AdmissionError::ControlChainUnavailable => {
            cloud_unavailable()
        }
        _ => backup_unavailable(),
    }
}

fn prove_backup(
    state: &EngramState,
    ks: &Arc<Keystore>,
    target: &CloudTarget,
    plan: &Plan,
    backup: BackupIdentity,
    pin: Option<CloudRestorePin>,
) -> Answer<u32> {
    let kf = state.keystore.as_ref().ok_or_else(keys_missing)?;
    let store = state.store.as_ref().ok_or_else(backup_unavailable)?;
    let signed = verify_manifest(
        backup,
        pin,
        target,
        Arc::clone(ks),
        store,
        &kf.data_dir().join("staging"),
    )
    .map_err(admission_refusal)?;
    let epoch = signed.manifest.commit().header.key_epoch;
    let mut entries = BTreeSet::new();
    for module in &plan.modules {
        if !module.entries.is_empty() {
            engram_core::restore_handoff::select_handoff_entries(
                &signed.manifest,
                &module.module,
                &module.entries,
            )
            .map_err(|_| plan_changed())?;
            entries.extend(module.entries.iter().cloned());
        }
    }
    if entries.is_empty() {
        return Ok(epoch);
    }
    // Readiness proves the selected backup's structure, that all data needed
    // by the plan can be held against removal, and the required keys.
    // Preparation verifies payload bytes; readiness neither downloads them
    // nor promises each is readable.
    let loaded = load_entries_batched(
        signed.manifest,
        &pieced_keys_from_keystore(ks),
        |ids| signed.reader.find_manifest_pieces(ids),
        Selection::Subset(entries),
        PieceLoadOptions {
            width: CLOUD_OBJECT_READS,
            keep_piece_wires: false,
        },
    )
    .map_err(|error| match error {
        ManifestResolveError::PieceKeyUnavailable(_) => keys_missing(),
        _ => backup_unavailable(),
    })?;
    let require_key = |epoch| {
        ks.bmk_ref_for_epoch(epoch)
            .ok_or_else(keys_missing)
            .map(|_| ())
    };
    let mut maps = BTreeSet::new();
    for item in loaded.entries.iter().flat_map(|entry| &entry.items) {
        for data in &item.data {
            let object = match data {
                DataRef::Whole { obj } => obj,
                DataRef::Slice { slab, .. } => slab,
            };
            require_key(object.key_epoch)?;
        }
        if let Some(tip) = page_map_tip(item).filter(|tip| maps.insert(tip.object_id)) {
            let map = fetch_page_map(&signed.reader, tip).map_err(|error| match error {
                RestoreError::KeyUnavailable(_) => keys_missing(),
                _ => backup_unavailable(),
            })?;
            for slab in map.rows.values().filter_map(|row| row.slab.as_ref()) {
                require_key(slab.key_epoch)?;
            }
        }
    }
    Ok(epoch)
}

pub(super) fn reopen_pin(
    state: &EngramState,
    record: &RunRecord,
) -> Answer<(Arc<Keystore>, CloudTarget, CloudRestorePin)> {
    if record.pin_lost {
        return Err(pin_lost());
    }
    let ks = load_keys(state, &record.account, Some(record.key_epoch))?;
    let target = target(state, &ks)?;
    let device = crate::hex_to_16(&record.device).ok_or_else(plan_changed)?;
    let pin = CloudRestorePin::from_run(
        target.clone(),
        ks.account_id,
        device,
        record.rank,
        record.pin_id,
    );
    check_pin(&pin)?;
    Ok((ks, target, pin))
}

pub(super) fn check_pin(pin: &CloudRestorePin) -> Answer<()> {
    pin.ensure_valid().map_err(|error| {
        if restore_pin_ran_out(&error) {
            pin_lost()
        } else {
            cloud_unavailable()
        }
    })
}

pub(super) fn remember_loss(state: &EngramState, run: &str, record: &RunRecord, error: &Refusal) {
    if error.0 == "restore_pin_lost" && !record.pin_lost {
        let _ = Ledger::edit(state, |ledger| {
            let Some(current) = ledger
                .runs
                .get_mut(run)
                .filter(|current| current.pin_id == record.pin_id)
            else {
                return Ok(false);
            };
            current.pin_lost = true;
            Ok(true)
        });
    }
}

fn open_or_reacquire(
    state: &EngramState,
    plan: &Plan,
    digest: &str,
    previous: Option<RunRecord>,
) -> Answer<RunRecord> {
    if let Some(record) = &previous {
        match reopen_pin(state, record) {
            Ok(_) => return Ok(record.clone()),
            Err(error) if error.0 == "restore_pin_lost" => (),
            Err(error) => return Err(error),
        }
    }
    let ks = load_keys(state, &plan.backup.account_id, None)?;
    let target = target(state, &ks)?;
    let backup = find_backup(&target, &ks.account_id, &plan.backup)?;
    let epoch = prove_backup(state, &ks, &target, plan, backup, None)?;
    let mut pin_id = [0; 16];
    getrandom::getrandom(&mut pin_id).map_err(|_| cloud_unavailable())?;
    target
        .restore_pin_set(
            ks.account_id,
            pin_id,
            backup.device,
            backup.rank,
            now_ms().saturating_add(RESTORE_PIN_TTL_MS),
        )
        .map_err(|_| backup_unavailable())?;
    let held = CloudRestorePin::from_run(
        target.clone(),
        ks.account_id,
        backup.device,
        backup.rank,
        pin_id,
    );
    // The generation number is not immutable. Recheck its current identity
    // and full retention state with the hold already installed.
    let rechecked = (|| {
        let data = state.keystore.as_ref().ok_or_else(keys_missing)?.data_dir();
        let store = state.store.as_ref().ok_or_else(backup_unavailable)?;
        verify_manifest(
            backup,
            Some(held),
            &target,
            ks.clone(),
            store,
            &data.join("staging"),
        )
        .map_err(admission_refusal)
    })();
    if let Err(error) = rechecked {
        let _ = target.restore_pin_release_on_drop(ks.account_id, pin_id);
        return Err(error);
    }
    Ok(RunRecord {
        plan_sha256: digest.to_owned(),
        account: plan.backup.account_id.clone(),
        device: plan.backup.device.clone(),
        manifest_id: plan.backup.manifest_id.clone(),
        commit_hash: plan.backup.commit_hash.clone(),
        pin_id,
        pin_lost: false,
        rank: backup.rank,
        key_epoch: epoch,
        last_seen_ms: now_ms(),
        modules: previous.map_or_else(Default::default, |record| record.modules),
    })
}

pub(super) async fn ready(
    state: &Arc<EngramState>,
    run: String,
    digest: &str,
    plan: &Plan,
    previous: Option<RunRecord>,
) -> Answer<Value> {
    let record = blocking(state, {
        let plan = plan.clone();
        let digest = digest.to_owned();
        move |state| open_or_reacquire(state, &plan, &digest, previous)
    })
    .await?;
    let fresh = query_run(state, &run)
        .await
        .map_err(super::service_refusal)?;
    let (fresh_plan, _) = fresh
        .verify_running(&run)
        .map_err(|_| super::run_unknown())?;
    if !record.matches(
        fresh
            .plan_sha256
            .as_deref()
            .ok_or_else(super::run_unknown)?,
        &fresh_plan.backup,
    ) {
        return Err(plan_changed());
    }
    let mut record = record;
    record.last_seen_ms = record.last_seen_ms.max(now_ms());
    Ledger::edit(state, |ledger| {
        if let Some(current) = ledger.runs.get(&run) {
            record.modules = current.modules.clone();
        }
        ledger.runs.insert(run.clone(), record);
        Ok(true)
    })?;
    ack(
        state,
        BACKUP_READY,
        json!({
            "op": BACKUP_READY, "run": run,
            "manifest_id": plan.backup.manifest_id, "commit_hash": plan.backup.commit_hash,
        }),
    )
    .await?;
    Ok(json!({"ready":true}))
}

async fn blocking<T: Send + 'static>(
    state: &Arc<EngramState>,
    work: impl FnOnce(&EngramState) -> Answer<T> + Send + 'static,
) -> Answer<T> {
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || work(&state))
        .await
        .map_err(|_| cloud_unavailable())?
}

pub(super) async fn release_existing(state: &Arc<EngramState>, run: String) -> Answer<()> {
    if let Some(record) = ledger::lookup(state, &run)? {
        blocking(state, move |state| {
            let ks = load_keys(state, &record.account, None)?;
            let target = target(state, &ks)?;
            target
                .restore_pin_release_on_drop(ks.account_id, record.pin_id)
                .map_err(|_| cloud_unavailable())
        })
        .await?;
        Ledger::edit(state, |ledger| Ok(ledger.runs.remove(&run).is_some()))?;
    }
    state
        .confirmed_restore
        .jobs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|(job_run, _), _| job_run != &run);
    Ok(())
}

pub(super) async fn maintain(state: &Arc<EngramState>) {
    let mut runs = Vec::new();
    let _ = Ledger::inspect(state, |ledger| runs.extend(ledger.runs));
    for (run, _) in runs {
        let Ok(Some(record)) = ledger::lookup(state, &run) else {
            continue;
        };
        let observed = query_run(state, &run).await.map(|reply| reply.state);
        if observed.is_ok() {
            let _ = remember_known(state, &run);
        }
        if release_for_observation(observed, record.last_seen_ms, now_ms()) {
            if let Ok(_operation) = state.confirmed_restore.operations.try_lock() {
                let observed = query_run(state, &run).await.map(|reply| reply.state);
                if observed.is_ok() {
                    let _ = remember_known(state, &run);
                }
                if ledger::lookup(state, &run)
                    .ok()
                    .flatten()
                    .is_some_and(|current| {
                        release_for_observation(observed, current.last_seen_ms, now_ms())
                    })
                {
                    let _ = release_existing(state, run).await;
                }
            }
            continue;
        }
        // A stopped or unreachable run retains its backup. Renewals don't
        // hold up preparation or check-only reads: a strict renewal can't
        // recreate a pin that finish released in the meantime.
        let _ = blocking(state, move |state| {
            reopen_pin(state, &record)
                .map(|_| ())
                .inspect_err(|error| remember_loss(state, &run, &record, error))
        })
        .await;
    }
}
