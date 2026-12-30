use super::{Error, Request};
use crate::backup_app::list::{Generation, GenerationPage, GenerationState};
use crate::cloud::{CloudError, CloudRestorePin, CloudTarget};
use crate::enrollment::device_name;
use crate::generation_deletions::ReadChain;
use crate::keystore::Keystore;
use crate::restore_runtime::repeated_reads::{object_requests, RepeatedReads};
use crate::restore_runtime::{manifest_entries_refusal, StagingSource, CLOUD_OBJECT_READS};
use crate::{hex16, hex_bytes, hex_to_32, pieced_keys_from_keystore, store_error, EngramState};
use engram_core::commit::{self, Entry, PieceLoadOptions, Selection};
use engram_store::project_files::ProjectFileSource;
use std::{collections::BTreeMap, path::Path, sync::Arc};

/// The computers on the account's signed list, each with the machine id it
/// published, if any.
pub(super) type Listed = BTreeMap<[u8; 16], Option<String>>;

pub(super) struct Incoming {
    pub(super) record: ProjectFileSource,
    pub(super) entries: Vec<Entry>,
    pub(super) source: StagingSource,
    pub(super) listed: Listed,
}

fn not_backed_up() -> Error {
    (
        "source_not_backed_up".into(),
        "no published backup matches the source folder".into(),
    )
}

fn unavailable(rank: u64) -> Error {
    (
        "generation_unavailable".into(),
        format!("generation {rank} is no longer available"),
    )
}

fn generations(
    cloud: &CloudTarget,
    ks: &Keystore,
    computer: [u8; 16],
    rank: Option<u64>,
) -> Result<Vec<Generation>, Error> {
    let mut after = (computer, rank.map_or(0, |rank| rank - 1));
    let mut rows = Vec::new();
    loop {
        let page = GenerationPage::read(cloud, ks, Some(after))?;
        let next = page
            .continuation()
            .filter(|(device, _)| *device == computer);
        rows.extend(
            page.rows
                .into_iter()
                .take_while(|row| row.device == computer)
                .filter(|row| {
                    matches!(
                        row.state,
                        GenerationState::Retained | GenerationState::Quarantined
                    ) && rank.is_none_or(|rank| rank == row.rank)
                }),
        );
        match next {
            Some(next) if rank.is_none() => after = next,
            _ => break,
        }
    }
    rows.reverse();
    Ok(rows)
}

fn pin(cloud: &CloudTarget, ks: &Keystore, row: &Generation) -> Result<CloudRestorePin, Error> {
    CloudRestorePin::acquire_generation(cloud.clone(), ks.account_id, row.device, row.rank)
        .map_err(|error| pin_refusal(error, row.rank))
}

fn pin_refusal(error: CloudError, rank: u64) -> Error {
    match &error {
        CloudError::Rejected(404 | 410, _) => unavailable(rank),
        CloudError::Rejected(409, body)
            if crate::cloud::typed_refusal_code(body).as_deref()
                == Some("generation_not_restorable") =>
        {
            unavailable(rank)
        }
        _ => ("restore_pin_failed".into(), format!("{error:?}")),
    }
}

impl super::merge::MergeSource for StagingSource {
    fn check_pin(&self, rank: u64) -> Result<(), Error> {
        // A bring may skip every payload read when local files are unchanged.
        // Renew at file boundaries as well as during cloud reads.
        if let Some(pin) = &self.restore_pin {
            pin.ensure_valid()
                .map_err(|error| pin_refusal(error, rank))?;
        }
        Ok(())
    }
}

pub(super) fn load(
    state: &EngramState,
    cloud: CloudTarget,
    ks: Arc<Keystore>,
    request: &Request,
    target: &Path,
    bring: bool,
) -> Result<Incoming, Error> {
    let computer = request.computer()?;
    // The generation list can read with one token, but the restore requests
    // also need the receiving device id and credentials for token renewal.
    cloud
        .ensure_worker_token(&ks)
        .map_err(crate::generation_deletions::cloud_read_error)?;
    let rows = generations(&cloud, &ks, computer, request.generation)?;
    if rows.is_empty() {
        return Err(request.generation.map_or_else(not_backed_up, unavailable));
    }
    let staging = state
        .keystore
        .as_ref()
        .ok_or(("no_storage".into(), "no keystore directory".into()))?
        .data_dir()
        .join("staging");
    let store = state
        .store
        .as_ref()
        .ok_or(("no_storage".into(), "no managed storage".into()))?;
    let chain = ReadChain::read(&ks, &cloud)?;
    let verifier = chain.manifest_verifier()?;
    let entry_prefix = format!("repo/{}/", hex_bytes(request.source_path().as_bytes()));
    for row in rows {
        if let Err(error) = chain.check(computer, row.rank, Some(row.manifest_id)) {
            if request.generation.is_some() {
                return Err(unavailable(row.rank));
            }
            debug_assert_eq!(error.0, "restore_point_deleted");
            continue;
        }
        let hash = row
            .commit_hash
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_32)
            .ok_or((
                "cloud_read_error".into(),
                "generation has no valid commit hash".into(),
            ))?;
        let local = if computer == ks.device_pseudonym {
            store
                .generation(Some(row.rank))
                .map_err(store_error)?
                .filter(|local| local.manifest_object_id == row.manifest_id)
        } else {
            None
        };
        let dir = local
            .as_ref()
            .map(|local| hex16(&local.pub_id))
            .unwrap_or_else(|| format!("cloud-{}-{}", hex16(&computer), row.rank));
        let mut source = StagingSource {
            staging_dir: staging.join(dir),
            staging_root: staging.clone().into(),
            cloud: Some(cloud.clone()),
            cloud_holds_objects: true,
            restore_pin: (bring && request.generation.is_some())
                .then(|| pin(&cloud, &ks, &row))
                .transpose()?,
            keystore: Arc::clone(&ks),
            missing_cloud_objects: Default::default(),
            job_reads: None,
            repeated: None,
        };
        let (root, _, _) = source.read_manifest_root(
            row.manifest_id,
            hash,
            local.as_ref().map(|local| local.key_epoch),
            Some(&verifier),
        )?;
        let header = &root.commit().header;
        if header.writer_device_id != computer
            || header.writer_device_seq != row.rank
            || verifier.signer_pseudonym(root.commit(), &hash) != Some(computer)
        {
            return Err((
                "object_corrupt".into(),
                "manifest does not match the source computer and generation".into(),
            ));
        }
        let selected: std::collections::BTreeSet<_> = root
            .entry_ids()
            .into_iter()
            .filter(|entry| entry.starts_with(&entry_prefix))
            .map(str::to_owned)
            .collect();
        if selected.is_empty() {
            continue;
        }
        if bring && source.restore_pin.is_none() {
            source.restore_pin = Some(pin(&cloud, &ks, &row)?);
        }
        let loaded = commit::load_entries_batched(
            root,
            &pieced_keys_from_keystore(&ks),
            |ids| source.find_manifest_pieces(ids),
            Selection::Subset(selected),
            PieceLoadOptions {
                width: CLOUD_OBJECT_READS,
                keep_piece_wires: false,
            },
        )
        .map_err(manifest_entries_refusal)?;
        if bring {
            source.repeated = RepeatedReads::of(object_requests(
                loaded.entries.iter().flat_map(|entry| &entry.items),
            ));
        }
        let mut metadata = cloud
            .get_roster(&ks.account_id)
            .map(|reply| device_name::roster_metadata(&ks, &reply))
            .unwrap_or_default();
        let listed = chain
            .listed_computers()?
            .into_iter()
            .map(|id| {
                let machine = metadata.get(&id).and_then(|row| row.machine.clone());
                (id, machine)
            })
            .collect();
        let (machine, name) = metadata
            .remove(&computer)
            .map_or((None, None), |row| (row.machine, Some(row.name)));
        return Ok(Incoming {
            record: ProjectFileSource {
                target_root: target.to_string_lossy().into_owned(),
                project_id: request.project_id.clone(),
                computer,
                machine,
                name,
                path: request.source_path().to_owned(),
                generation: row.rank,
                brought_at_ms: crate::backup_app::now_ms(),
                outcome: serde_json::Value::Null,
            },
            entries: loaded.entries,
            source,
            listed,
        });
    }
    Err(not_backed_up())
}
