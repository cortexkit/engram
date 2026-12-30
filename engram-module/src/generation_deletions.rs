use std::sync::{atomic::AtomicU8, Arc, Mutex};

use engram_core::control::{record_hash, ControlRecord, LifecycleAct, RecordBody};
use engram_store::{EngramStore, GenerationRow};

use crate::{cloud::CloudTarget, keystore::Keystore, EngramState, RunGuard, RunSlot};

type Id = [u8; 16];
type ReadError = (String, String);

fn deleted_ranks(chain: &[ControlRecord], device: Id) -> impl Iterator<Item = (u64, Id)> + '_ {
    chain
        .iter()
        .flat_map(move |record| match &record.body {
            RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
                device: target,
                ranks,
            }) if *target == device => ranks.as_slice(),
            _ => &[],
        })
        .copied()
}

pub(crate) struct ReadChain(Vec<ControlRecord>);

impl ReadChain {
    pub(crate) fn from_verified(records: Vec<ControlRecord>) -> Self {
        Self(records)
    }

    fn from_wires(ks: &Keystore, wires: &[Vec<u8>]) -> Result<Self, ReadError> {
        let chain = crate::decode_verified_chain(wires)?;
        let hashes: Vec<_> = chain.iter().map(record_hash).collect();
        crate::check_persisted_root(&hashes, ks.control_seq, ks.control_head)?;
        Ok(Self(chain))
    }

    /// Fetch history without applying its deletion records to local generations.
    pub(crate) fn read(ks: &Keystore, target: &CloudTarget) -> Result<Self, ReadError> {
        let wires = target
            .get_chain(&ks.account_id, 0)
            .map_err(cloud_read_error)?;
        Self::from_wires(ks, &wires)
    }

    /// The computers that are on the account's signed list now.
    pub(crate) fn listed_computers(&self) -> Result<std::collections::BTreeSet<Id>, ReadError> {
        engram_core::control::verify_chain(&self.0)
            .map(|roster| roster.devices.into_values().collect())
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))
    }

    pub(crate) fn manifest_verifier(&self) -> Result<crate::ManifestVerifier, ReadError> {
        crate::manifest_verifier(&self.0)
    }

    /// With no current row, a signed entry still identifies the purged rank.
    pub(crate) fn check(
        &self,
        device: Id,
        rank: u64,
        manifest: Option<Id>,
    ) -> Result<(), ReadError> {
        if deleted_ranks(&self.0, device).any(|(deleted_rank, deleted_id)| {
            deleted_rank == rank && manifest.is_none_or(|id| id == deleted_id)
        }) {
            return Err((
                "restore_point_deleted".into(),
                format!("Restore point {rank} was deleted."),
            ));
        }
        Ok(())
    }

    /// With no local row, check a surviving cloud row's identity before
    /// falling back to the signed deletion of the now-absent rank.
    pub(crate) fn check_requested(
        &self,
        target: Option<&CloudTarget>,
        ks: &Keystore,
        device: Id,
        rank: u64,
        local: Option<&GenerationRow>,
    ) -> Result<(), ReadError> {
        let manifest = match local {
            Some(row) => Some(row.manifest_object_id),
            None if deleted_ranks(&self.0, device).any(|(deleted, _)| deleted == rank) => {
                let target = target.ok_or_else(chain_unavailable)?;
                cloud_generation_row(target, ks, device, rank, false)?
                    .as_ref()
                    .map(generation_manifest_id)
                    .transpose()?
            }
            None => return Ok(()),
        };
        self.check(device, rank, manifest)
    }
}

/// The cloud's row of one backup. It asks for the page that starts there: the
/// cloud lists the backups of all computers in one order, and works out for each
/// row whether that backup can be deleted.
pub(crate) fn cloud_generation_row(
    target: &CloudTarget,
    ks: &Keystore,
    device: Id,
    rank: u64,
    retry: bool,
) -> Result<Option<serde_json::Value>, ReadError> {
    if rank == 0 {
        return Ok(None);
    }
    let rows = target
        .restore_generation_page(&ks.account_id, &ks.device_pseudonym, &device, rank, retry)
        .map_err(cloud_read_error)?;
    Ok(rows.into_iter().find(|row| {
        row["device"].as_str().and_then(crate::hex_to_16) == Some(device)
            && row["rank"].as_u64() == Some(rank)
    }))
}

pub(crate) fn generation_manifest_id(row: &serde_json::Value) -> Result<Id, ReadError> {
    row["manifest_id"]
        .as_str()
        .and_then(crate::hex_to_16)
        .ok_or((
            "cloud_unreachable".into(),
            "generation manifest_id is malformed".into(),
        ))
}

pub(crate) fn generation_commit_hash(row: &serde_json::Value) -> Result<[u8; 32], ReadError> {
    row["commit_hash"]
        .as_str()
        .and_then(crate::hex_to_32)
        .ok_or((
            "cloud_unreachable".into(),
            "generation commit_hash is malformed".into(),
        ))
}

pub(crate) fn cloud_read_error(error: crate::cloud::CloudError) -> ReadError {
    match error {
        crate::cloud::CloudError::CertificateUnverified => crate::https::certificate_refusal(),
        other => ("cloud_unreachable".into(), format!("{other:?}")),
    }
}

fn chain_unavailable() -> ReadError {
    (
        "cloud_unreachable".into(),
        "The cloud control chain is unavailable.".into(),
    )
}

pub(crate) fn generation_allows_offline(
    store: &EngramStore,
    local: Option<&GenerationRow>,
) -> Result<bool, ReadError> {
    let Some(row) = local else {
        return Ok(false);
    };
    let attempted = |rank| {
        store
            .publication_attempt(rank)
            .map(|row| row.is_some())
            .map_err(crate::store_error)
    };
    if !row.published {
        return Ok(!attempted(row.device_seq)?);
    }
    let is_local_head = store
        .newest_published_generation()
        .map_err(crate::store_error)?
        .is_some_and(|head| {
            head.device_seq == row.device_seq && head.manifest_object_id == row.manifest_object_id
        });
    if !is_local_head {
        return Ok(false);
    }
    // The Worker may have moved the head even though the publication reply
    // never reached this daemon. An unresolved attempt makes the old head
    // unsafe to restore without checking the chain.
    for next in store
        .list_unpublished_generations()
        .map_err(crate::store_error)?
    {
        if next.device_seq > row.device_seq && attempted(next.device_seq)? {
            return Ok(false);
        }
    }
    Ok(true)
}

impl EngramState {
    /// Called while holding the run guard, before a reader starts using staging.
    pub(crate) fn generation_read_chain(
        &self,
        ks: &Keystore,
        target: Option<&CloudTarget>,
        allow_offline: impl FnOnce() -> Result<bool, ReadError>,
    ) -> Result<Option<ReadChain>, ReadError> {
        let Some(target) = target else {
            // Without a Worker there is no remote deletion history to check.
            return Ok(None);
        };
        let wires = match target.get_chain(&ks.account_id, 0) {
            Ok(wires) => wires,
            Err(error) => {
                if !allow_offline()? {
                    return Err(cloud_read_error(error));
                }
                tracing::warn!(
                    error = ?error,
                    "the account's signed history could not be read; using the backup records on \
                    this computer instead"
                );
                return Ok(None);
            }
        };
        let chain = ReadChain::from_wires(ks, &wires)?;
        if let Some(store) = &self.store {
            crate::last_copy::forget_released_in_history(store, ks, &chain.0);
        }
        let own: Vec<_> = deleted_ranks(&chain.0, ks.device_pseudonym).collect();
        if !own.is_empty() {
            if let Err(error) = self.forget_deleted_ranks(ks.account_id, ks.device_pseudonym, &own)
            {
                tracing::warn!(error = ?error, "could not clean up the records of deleted backups");
            }
        }
        Ok(Some(chain))
    }

    pub(crate) fn sync_cleanup(&self) -> Option<SyncCleanup> {
        Some(SyncCleanup {
            store: self.store.clone()?,
            keystore: self.keystore.clone()?,
            run_slot: Arc::clone(&self.run_slot),
            active_run: Arc::clone(&self.active_run),
        })
    }
}

#[derive(Clone)]
pub(crate) struct SyncCleanup {
    store: EngramStore,
    keystore: crate::keystore::KeystoreFile,
    run_slot: Arc<Mutex<RunSlot>>,
    active_run: Arc<AtomicU8>,
}

impl SyncCleanup {
    pub(crate) fn clear_superseded_recovery_code(
        &self,
        account_id: [u8; 16],
    ) -> Result<(), (String, String)> {
        crate::enrollment::recovery_seal::clear_moved_recovery_state(
            &self.store,
            &self.keystore,
            account_id,
        )
    }

    pub(crate) fn apply_deletions(&self, ks: &Keystore, chain: &[ControlRecord]) {
        crate::last_copy::forget_released_in_history(&self.store, ks, chain);
        let mut own = deleted_ranks(chain, ks.device_pseudonym).peekable();
        if own.peek().is_none() {
            return;
        }
        // A sync may be a token refresh for a reader that is still using
        // staging. Leave cleanup for a sync that can claim the run slot.
        let Ok(_guard) = RunGuard::for_sync_cleanup(&self.run_slot, &self.active_run) else {
            return;
        };
        if let Err(error) = crate::backup_app::delete_restore_points::forget_deleted_ranks(
            &self.store,
            &self.keystore,
            ks.account_id,
            ks.device_pseudonym,
            &own.collect::<Vec<_>>(),
        ) {
            tracing::warn!(error = ?error, "could not clean up the records of deleted backups");
        }
    }
}
