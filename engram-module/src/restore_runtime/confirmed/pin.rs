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

pub(super) fn keys_missing() -> Refusal {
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

pub(super) fn cloud_unavailable() -> Refusal {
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
    authenticate(state, ks, &target)?;
    Ok(target)
}

fn authenticate(state: &EngramState, ks: &Keystore, target: &CloudTarget) -> Answer<()> {
    ensure_worker_token_resyncing(target, ks, state.keystore.as_ref())
        .map(|_| ())
        .map_err(|error| {
            if error.is_device_not_enrolled_refusal() {
                keys_missing()
            } else {
                cloud_unavailable()
            }
        })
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
        let module = super::super::restore_entries(module);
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

#[derive(Clone)]
pub(super) struct OpenPin {
    id: [u8; 16],
    cloud: Arc<PinResources>,
}

struct PinResources(Option<(CloudTarget, CloudRestorePin)>);

impl Drop for PinResources {
    fn drop(&mut self) {
        if let Ok(executor) = tokio::runtime::Handle::try_current() {
            // The final cached target can be dropped by the async control
            // loop. Its blocking HTTP client shuts down on a blocking thread.
            let cloud = self.0.take();
            drop(executor.spawn_blocking(move || drop(cloud)));
        }
    }
}

impl OpenPin {
    fn new(id: [u8; 16], target: CloudTarget, pin: CloudRestorePin) -> Self {
        Self {
            id,
            cloud: Arc::new(PinResources(Some((target, pin)))),
        }
    }

    fn resources(&self) -> &(CloudTarget, CloudRestorePin) {
        self.cloud.0.as_ref().expect("live restore pin resources")
    }

    fn renewal_due(&self) -> bool {
        self.resources().1.renewal_due()
    }

    #[cfg(test)]
    pub(super) fn cached_renewal_due(state: &EngramState, run: &str, record: &RunRecord) -> bool {
        Self::cached(state, run, record)
            .expect("run has no cached pin")
            .renewal_due()
    }

    fn cached(state: &EngramState, run: &str, record: &RunRecord) -> Option<Self> {
        state
            .confirmed_restore
            .pins
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(run)
            .filter(|open| open.id == record.pin_id)
            .cloned()
    }

    fn remember(self, state: &EngramState, run: &str) {
        // Maintenance can race a replacement or release. Don't cache a pin
        // that is no longer named by the durable run record.
        let _ = Ledger::inspect(state, |ledger| {
            if ledger
                .runs
                .get(run)
                .is_some_and(|record| record.pin_id == self.id && !record.pin_lost)
            {
                state
                    .confirmed_restore
                    .pins
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(run.to_owned(), self);
            }
        });
    }
}

pub(super) fn reopen_pin(
    state: &EngramState,
    run: &str,
    record: &RunRecord,
) -> Answer<(Arc<Keystore>, CloudTarget, CloudRestorePin)> {
    let (keys, open) = open_existing(state, run, record)?;
    let (target, pin) = open.resources().clone();
    Ok((keys, target, pin))
}

fn open_existing(
    state: &EngramState,
    run: &str,
    record: &RunRecord,
) -> Answer<(Arc<Keystore>, OpenPin)> {
    // On a restart, a preparation can arrive during the maintenance pass.
    // Share its first renewal rather than creating two independent leases.
    let _opening = state
        .confirmed_restore
        .opening_pin
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if record.pin_lost {
        return Err(pin_lost());
    }
    let ks = load_keys(state, &record.account, Some(record.key_epoch))?;
    if let Some(open) = OpenPin::cached(state, run, record) {
        if open.renewal_due() {
            let (target, pin) = open.resources();
            authenticate(state, &ks, target)?;
            check_pin(pin)?;
        }
        return Ok((ks, open));
    }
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
    let open = OpenPin::new(record.pin_id, target, pin);
    open.clone().remember(state, run);
    Ok((ks, open))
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
    if error.code == "restore_pin_lost" && !record.pin_lost {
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

struct ReadyPin {
    record: RunRecord,
    open: OpenPin,
    acquired_for_request: Option<[u8; 16]>,
}

fn open_or_reacquire(
    state: &EngramState,
    run: &str,
    plan: &Plan,
    digest: &str,
    previous: Option<RunRecord>,
) -> Answer<ReadyPin> {
    if let Some(record) = &previous {
        match open_existing(state, run, record) {
            Ok((_, open)) => {
                return Ok(ReadyPin {
                    record: record.clone(),
                    open,
                    acquired_for_request: None,
                })
            }
            Err(error) if error.code == "restore_pin_lost" => {
                remember_loss(state, run, record, &error)
            }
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
            Some(held.clone()),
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
    let record = RunRecord {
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
    };
    Ok(ReadyPin {
        record,
        open: OpenPin::new(pin_id, target, held),
        acquired_for_request: Some(ks.account_id),
    })
}

pub(super) async fn ready(
    state: &Arc<EngramState>,
    run: String,
    digest: &str,
    plan: &Plan,
    previous: Option<RunRecord>,
) -> Answer<Value> {
    let ReadyPin {
        mut record,
        open,
        acquired_for_request,
    } = blocking(state, {
        let plan = plan.clone();
        let digest = digest.to_owned();
        let run = run.clone();
        move |state| open_or_reacquire(state, &run, &plan, &digest, previous)
    })
    .await?;
    let persisted = async {
        let fresh = query_run(state, &run)
            .await
            .map_err(super::service_refusal)?;
        let (fresh_plan, _) = fresh
            .verify_running(&run)
            .map_err(|_| super::run_verification_failed(fresh.state))?;
        if !record.matches(
            fresh
                .plan_sha256
                .as_deref()
                .ok_or_else(super::run_unknown)?,
            &fresh_plan.backup,
        ) {
            return Err(plan_changed());
        }
        record.last_seen_ms = record.last_seen_ms.max(now_ms());
        Ledger::edit(state, |ledger| {
            if let Some(current) = ledger.runs.get(&run) {
                record.modules = current.modules.clone();
                if current.pin_id == record.pin_id && current.pin_lost {
                    return Err(pin_lost());
                }
            }
            super::reuse::remember_at_admission(state, ledger, &record)?;
            ledger.runs.insert(run.clone(), record);
            Ok(true)
        })
    }
    .await;
    if let Err(error) = persisted {
        if let Some(account) = acquired_for_request {
            let _ = blocking(state, move |_| {
                release(&open.resources().0, account, open.id)
            })
            .await;
        }
        return Err(error);
    }
    open.remember(state, &run);
    ack(
        state,
        BACKUP_READY,
        json!({
            "op": BACKUP_READY, "run": run,
            "manifest_id": plan.backup.manifest_id, "commit_hash": plan.backup.commit_hash,
        }),
    )
    .await?;
    super::preparation::forget_failed_jobs(state, &run);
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
            // Only a definitive local change of enrollment ends our ability
            // to manage this pin. Vault and Worker failures leave it recorded.
            let ks = state.enrollment_checked().map_err(|_| keys_missing())?;
            let Some(ks) = ks.filter(|ks| {
                ks.is_cloud_enrollment()
                    && engram_core::ulid::encode(ks.account_id) == record.account
            }) else {
                return Ok(());
            };
            let target = target(state, &ks)?;
            release(&target, ks.account_id, record.pin_id)
        })
        .await?;
        Ledger::edit(state, |ledger| Ok(ledger.runs.remove(&run).is_some()))?;
    }
    state
        .confirmed_restore
        .pins
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&run);
    state
        .confirmed_restore
        .jobs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|(job_run, _), _| job_run != &run);
    Ok(())
}

fn release(target: &CloudTarget, account_id: [u8; 16], pin_id: [u8; 16]) -> Answer<()> {
    target
        .restore_pin_release_on_drop(account_id, pin_id)
        .map_err(|_| cloud_unavailable())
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
            if OpenPin::cached(state, &run, &record).is_some_and(|open| !open.renewal_due()) {
                return Ok(());
            }
            reopen_pin(state, &run, &record)
                .map(|_| ())
                .inspect_err(|error| remember_loss(state, &run, &record, error))
        })
        .await;
    }
}
