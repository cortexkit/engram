use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use cortexkit_restore::{
    answer::ProgressStatus,
    folder::{Destination, FolderError, Handoff, DOCUMENT_NAME},
    plan::{Plan, PlanModule},
    run::{Phase, Step},
};
use engram_core::{
    catalog::{CaptureMechanism, EntryRoot},
    restore::RestoreCheckProgress,
    restore_handoff::HandoffRequest,
};
use serde_json::{json, Value};

use crate::{
    cloud::{CloudRestorePin, CloudTarget},
    keystore::Keystore,
    restore_runtime::{
        handoff_preparation::{self, Managed, Paths, PrepareError, Progress, VerifiedRequest},
        handoff_source::{verify_manifest, BackupIdentity},
        private_target::handoff_publication::{
            check_private_dir, flush_private_dir, inspect_private_dir, ContentError, FolderShape,
            PublicationError,
        },
    },
};

use super::{
    ack,
    ledger::{Complete, ModuleRecord},
    now_ms, pin, plan_changed, query_run, refusal, run_unknown, run_verification_failed,
    service_refusal, Answer, EngramState, Ledger, Refusal, RunRecord,
};

const PREPARED: &str = "restore.prepared";

pub(super) struct Call<'a> {
    pub run: &'a str,
    pub plan: &'a Plan,
    pub module: &'a PlanModule,
    pub digest: &'a str,
    pub open: Option<&'a Step>,
    pub record: Option<RunRecord>,
    pub check_only: bool,
}

struct Work {
    run: String,
    plan: Plan,
    module: PlanModule,
    digest: String,
    record: RunRecord,
    paths: ModuleRecord,
    service_digest: Option<String>,
}

pub(super) struct Job {
    pin_id: [u8; 16],
    answer: Mutex<Option<Answer<Complete>>>,
    checks: RestoreCheckProgress,
    done: AtomicU64,
    total: AtomicU64,
}

impl Job {
    #[cfg(test)]
    pub(super) fn settled(&self) -> bool {
        self.answer.lock().unwrap().is_some()
    }
    #[cfg(test)]
    pub(super) fn failed(&self) -> bool {
        self.answer
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(Result::is_err)
    }
    fn new(pin_id: [u8; 16], expected_bytes: Option<u64>) -> Self {
        Self {
            pin_id,
            answer: Default::default(),
            checks: Default::default(),
            done: AtomicU64::new(0),
            total: AtomicU64::new(expected_bytes.unwrap_or_default()),
        }
    }

    fn pending(&self) -> Value {
        let total = self.total.load(Ordering::Relaxed);
        let mut reply = json!({
            "phase": "preparing", "bytes_done": self.done.load(Ordering::Relaxed).min(total), "bytes_total": total,
        });
        let ticks = self.checks.ticks();
        if ticks != 0 {
            reply["progress"] = json!(ProgressStatus::new(ticks, None, "sqlite_check"));
        }
        reply
    }
}

fn prepared(complete: &Complete) -> Value {
    json!({"phase": "prepared", "bytes_done": complete.bytes, "bytes_total": complete.bytes,
        "document_sha256": complete.document_sha256})
}

#[derive(Clone, Copy)]
enum FolderIssue {
    NotOurs,
    Changed,
    Io,
}

impl FolderIssue {
    fn refusal(self) -> Refusal {
        let reason = match self {
            Self::NotOurs => "not_ours",
            Self::Changed => "changed",
            Self::Io => "io",
        };
        refusal(
            "folder_unreadable",
            "The private restore folder is unavailable or is not the verified handoff for this step.",
        ).with_detail(json!({"reason":reason}))
    }

    fn handoff_error(error: FolderError, otherwise: Self) -> Self {
        match error {
            FolderError::Io { .. } | FolderError::DocumentUnreadable { .. } => Self::Io,
            _ => otherwise,
        }
    }
}

impl From<io::Error> for FolderIssue {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::NotFound {
            Self::Changed
        } else {
            Self::Io
        }
    }
}

fn missing_step() -> Refusal {
    refusal(
        "restore_wrong_step",
        "The service has not opened preparation for this module.",
    )
}

fn paths_from_step(step: &Step) -> Answer<ModuleRecord> {
    let folder = step
        .folder
        .clone()
        .filter(|path| path.is_absolute() && path.file_name().is_some())
        .ok_or_else(missing_step)?;
    let undo = step
        .undo
        .clone()
        .filter(|path| path.is_absolute() && path.file_name().is_some())
        .ok_or_else(missing_step)?;
    if folder.starts_with(&undo) || undo.starts_with(&folder) {
        return Err(FolderIssue::Io.refusal());
    }
    Ok(ModuleRecord {
        folder,
        undo,
        complete: None,
    })
}

/// Whether nothing lies in the module's undo folder yet. The service may make the
/// folder only when it places the module, so an absent one counts, if its parent
/// is there and private.
fn undo_is_unused(undo: &Path) -> bool {
    match fs::symlink_metadata(undo) {
        Ok(_) => {
            check_private_dir(undo)
                && fs::read_dir(undo).is_ok_and(|mut children| children.next().is_none())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            undo.parent().is_some_and(check_private_dir)
        }
        Err(_) => false,
    }
}

fn verified_folder(
    run: &str,
    module: &PlanModule,
    plan: &Plan,
    paths: &ModuleRecord,
    service_digest: Option<&str>,
    verify_payload: bool,
) -> Result<Complete, FolderIssue> {
    inspect_private_dir(&paths.folder, || {
        read_verified_folder(run, module, plan, paths, service_digest, verify_payload)
    })
}

fn read_verified_folder(
    run: &str,
    module: &PlanModule,
    plan: &Plan,
    paths: &ModuleRecord,
    service_digest: Option<&str>,
    verify_payload: bool,
) -> Result<Complete, FolderIssue> {
    let saved = paths
        .complete
        .as_ref()
        .map(|complete| complete.document_sha256.as_str());
    let expected = service_digest.or(saved).ok_or(FolderIssue::NotOurs)?;
    if saved.is_some_and(|saved| saved != expected) {
        return Err(FolderIssue::NotOurs);
    }
    // The verified descriptor establishes ownership; absent or unrelated
    // descriptors cannot authorize reusing a folder at the same path.
    match fs::symlink_metadata(paths.folder.join(DOCUMENT_NAME)) {
        Ok(meta) if meta.is_file() => (),
        Ok(_) => return Err(FolderIssue::NotOurs),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(FolderIssue::NotOurs),
        Err(error) => return Err(error.into()),
    }
    let unowned = |error| FolderIssue::handoff_error(error, FolderIssue::NotOurs);
    let handoff = Handoff::open(&paths.folder, &module.module).map_err(unowned)?;
    let digest = handoff.document_sha256().map_err(unowned)?;
    if digest != expected
        || handoff.restore_run.as_deref() != Some(run)
        || handoff.run.as_deref() != Some(plan.backup.manifest_id.as_str())
        || handoff.undo.as_deref() != paths.undo.to_str()
        || handoff.this_computer != plan.this_computer
        || handoff.entries.len() != module.entries.len()
        || handoff
            .entries
            .iter()
            .any(|entry| entry.digest.is_none() || !module.entries.contains(&entry.id))
    {
        return Err(FolderIssue::NotOurs);
    }
    if let Some((complete, shape)) = paths
        .complete
        .as_ref()
        .and_then(|complete| complete.shape.as_ref().map(|shape| (complete, shape)))
    {
        if !shape.matches(&paths.folder)? {
            return Err(FolderIssue::Changed);
        }
        if !verify_payload {
            // This shape came from verified contents. The space check
            // doesn't read payload again; a new job after restart does.
            return Ok(complete.clone());
        }
    }
    // The shared codec verifies referenced entries. There must also be no
    // unreferenced sibling that a placement command could take by mistake.
    for child in fs::read_dir(&paths.folder)? {
        let name = child?.file_name();
        if name != DOCUMENT_NAME
            && !handoff
                .entries
                .iter()
                .any(|entry| name == entry.path.as_str())
        {
            return Err(FolderIssue::Changed);
        }
    }
    let mut bytes = 0;
    handoff
        .verify_with(|read| bytes = read)
        .map_err(|error| FolderIssue::handoff_error(error, FolderIssue::Changed))?;
    if paths
        .complete
        .as_ref()
        .is_some_and(|complete| complete.bytes != bytes)
    {
        return Err(FolderIssue::Changed);
    }
    Ok(Complete {
        document_sha256: digest,
        bytes,
        shape: Some(FolderShape::read_verified(&paths.folder)?.ok_or(FolderIssue::Changed)?),
    })
}

pub(super) async fn prepare(state: &Arc<EngramState>, call: Call<'_>) -> Answer<Value> {
    let Call {
        run,
        plan,
        module,
        digest,
        open,
        record,
        check_only,
    } = call;
    let saved = record
        .as_ref()
        .and_then(|record| record.modules.get(&module.module));
    let mut paths = open.map(paths_from_step).transpose()?;
    if let (Some(paths), Some(saved)) = (&mut paths, saved) {
        if paths.folder != saved.folder || paths.undo != saved.undo {
            return if check_only {
                Ok(check_reply(None))
            } else {
                Err(plan_changed())
            };
        }
        paths.complete.clone_from(&saved.complete);
    }
    let service_digest = open.and_then(|step| step.document_sha256.clone());
    if check_only {
        let Some(paths) = paths.or_else(|| saved.cloned()) else {
            return Ok(check_reply(None));
        };
        let (run, module, plan) = (run.to_owned(), module.clone(), plan.clone());
        let complete = tokio::task::spawn_blocking(move || {
            verified_folder(
                &run,
                &module,
                &plan,
                &paths,
                service_digest.as_deref(),
                false,
            )
        })
        .await
        .map_err(|_| FolderIssue::Io.refusal())?;
        return Ok(check_reply(complete.as_ref().ok()));
    }
    let paths = paths.ok_or_else(missing_step)?;
    let Some(record) = record else {
        let context = Arc::clone(state);
        let account = plan.backup.account_id.clone();
        tokio::task::spawn_blocking(move || pin::load_keys(&context, &account, None))
            .await
            .map_err(|_| prep_stopped())??;
        return Err(refusal(
            "restore_not_ready",
            "Verify and hold the selected backup before preparing a module.",
        ));
    };
    if record.pin_lost {
        return Err(pin::pin_lost());
    }
    if paths.complete.is_none()
        && service_digest.is_none()
        && fs::symlink_metadata(&paths.folder).is_ok()
    {
        return Err(FolderIssue::NotOurs.refusal());
    }
    let key = (run.to_owned(), module.module.clone());
    let previous = state
        .confirmed_restore
        .jobs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&key)
        .cloned();
    if let Some(job) = previous.filter(|job| job.pin_id == record.pin_id) {
        let result = job.answer.lock().unwrap_or_else(|p| p.into_inner()).clone();
        return match result {
            None => Ok(job.pending()),
            Some(Ok(_)) => {
                let (run, module, plan) = (run.to_owned(), module.clone(), plan.clone());
                let complete = tokio::task::spawn_blocking(move || {
                    verified_folder(
                        &run,
                        &module,
                        &plan,
                        &paths,
                        service_digest.as_deref(),
                        false,
                    )
                })
                .await
                .map_err(|_| FolderIssue::Io.refusal())?
                .map_err(FolderIssue::refusal)?;
                Ok(prepared(&complete))
            }
            Some(Err(error)) => {
                state
                    .confirmed_restore
                    .jobs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&key);
                Err(error)
            }
        };
    }

    // Check the run's hold before reserving work. A lost pin cannot leave a
    // new job or modify the module's preparation record.
    let context = Arc::clone(state);
    let saved_record = record.clone();
    let run_for_pin = run.to_owned();
    let cloud = tokio::task::spawn_blocking(move || {
        pin::reopen_pin(&context, &run_for_pin, &saved_record)
            .inspect_err(|error| pin::remember_loss(&context, &run_for_pin, &saved_record, error))
    })
    .await
    .map_err(|_| prep_stopped())??;
    Ledger::edit(state, |ledger| {
        let current = ledger.runs.get_mut(run).ok_or_else(pin::pin_lost)?;
        current.last_seen_ms = current.last_seen_ms.max(now_ms());
        current.modules.insert(module.module.clone(), paths.clone());
        Ok(true)
    })?;
    let job = Arc::new(Job::new(record.pin_id, module.bytes));
    state
        .confirmed_restore
        .jobs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(key, Arc::clone(&job));
    let work = Work {
        run: run.to_owned(),
        plan: plan.clone(),
        module: module.clone(),
        digest: digest.to_owned(),
        record,
        paths,
        service_digest,
    };
    tokio::spawn(worker(Arc::clone(state), Arc::clone(&job), work, cloud));
    Ok(job.pending())
}

fn check_reply(complete: Option<&Complete>) -> Value {
    match complete {
        Some(complete) => json!({"phase":"prepared", "prepared_bytes":complete.bytes,
            "document_sha256":complete.document_sha256}),
        None => json!({"phase":"preparing", "prepared_bytes":0}),
    }
}

fn prep_stopped() -> Refusal {
    refusal(
        "restore_prepare_failed",
        "The private preparation job stopped unexpectedly.",
    )
}

pub(super) fn forget_failed_jobs(state: &EngramState, run: &str) {
    state
        .confirmed_restore
        .jobs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|(job_run, _), job| {
            job_run != run
                || !job
                    .answer
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .is_some_and(Result::is_err)
        });
}

type HeldCloud = (Arc<Keystore>, CloudTarget, CloudRestorePin);

async fn worker(state: Arc<EngramState>, job: Arc<Job>, work: Work, cloud: HeldCloud) {
    let task_state = Arc::clone(&state);
    let task_job = Arc::clone(&job);
    let task = tokio::task::spawn_blocking(move || {
        materialize(&task_state, &task_job, &work, cloud)
            .inspect_err(|error| pin::remember_loss(&task_state, &work.run, &work.record, error))
    });
    let result = match task.await {
        Ok(Ok((work, complete))) => acknowledge(&state, &work, &complete)
            .await
            .map(|()| complete),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(prep_stopped()),
    };
    *job.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(result);
}

fn materialize(
    state: &EngramState,
    job: &Job,
    work: &Work,
    cloud: HeldCloud,
) -> Answer<(WorkAck, Complete)> {
    let (keys, target, run_pin) = cloud;
    pin::check_pin(&run_pin)?;
    let published = match fs::symlink_metadata(&work.paths.folder) {
        Ok(_) => Some(
            verified_folder(
                &work.run,
                &work.module,
                &work.plan,
                &work.paths,
                work.service_digest.as_deref(),
                true,
            )
            .map_err(FolderIssue::refusal)?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(FolderIssue::Io.refusal()),
    };
    if let Some(complete) = published {
        let parent = work
            .paths
            .folder
            .parent()
            .ok_or_else(|| FolderIssue::Io.refusal())?;
        flush_private_dir(parent).map_err(|_| FolderIssue::Io.refusal())?;
        return Ok((work.ack(), complete));
    }
    if work.service_digest.is_some() {
        return Err(FolderIssue::Changed.refusal());
    }
    if !undo_is_unused(&work.paths.undo) {
        return Err(FolderIssue::Io.refusal());
    }
    let data_dir = state
        .keystore
        .as_ref()
        .ok_or_else(|| FolderIssue::Io.refusal())?
        .data_dir();
    let store = state
        .store
        .as_ref()
        .ok_or_else(|| FolderIssue::Io.refusal())?;
    let folder = &work.paths.folder;
    let parent = folder.parent().ok_or_else(|| FolderIssue::Io.refusal())?;
    let name = folder
        .file_name()
        .ok_or_else(|| FolderIssue::Io.refusal())?;
    let backup = BackupIdentity {
        device: crate::hex_to_16(&work.record.device).ok_or_else(plan_changed)?,
        rank: work.record.rank,
        manifest_id: crate::hex_to_16(&work.record.manifest_id).ok_or_else(plan_changed)?,
        commit_hash: crate::hex_to_32(&work.record.commit_hash).ok_or_else(plan_changed)?,
    };
    let catalog = catalog(&data_dir, &work.module)?;
    let installed = catalog.as_ref().map_or_else(
        || Ok(Vec::new()),
        |(_, catalog)| destinations(catalog, &work.module),
    )?;
    let destinations = installed
        .iter()
        .map(|(id, path, is_file)| {
            (
                *id,
                if *is_file {
                    Destination::File(path)
                } else {
                    Destination::Folder(path)
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let signed = verify_manifest(
        backup,
        Some(run_pin.clone()),
        &target,
        keys.clone(),
        store,
        &data_dir.join("staging"),
    )
    .map_err(|error| {
        pin::check_pin(&run_pin)
            .err()
            .unwrap_or_else(|| pin::admission_refusal(error))
    })?;
    let machine_id = if work.plan.this_computer {
        Some(work.plan.here.machine_id.as_str())
    } else {
        work.plan.lost.as_ref().map(|lost| lost.machine_id.as_str())
    };
    // The plan names no lost computer once it has left the account. Its backups
    // still have a name, and this computer usually read it before.
    let known_name = || crate::enrollment::device_name::known(&backup.device);
    let computer_name = match &work.plan.lost {
        Some(lost) => lost.name.clone(),
        None => known_name().unwrap_or_default(),
    };
    let handoff = HandoffRequest {
        module: &work.module.module,
        run: &work.record.manifest_id,
        computer_name: &computer_name,
        machine_id,
        this_computer: work.plan.this_computer,
    };
    let executor = &state
        .confirmed_restore
        .connection
        .as_ref()
        .ok_or_else(run_unknown)?
        .executor;
    let verified = handoff_preparation::prepare_verified(
        signed,
        &keys,
        VerifiedRequest {
            managed: Managed {
                progress: &job.checks,
                restore_run: &work.run,
                undo: &work.paths.undo,
                destinations: &destinations,
                data_here: catalog
                    .as_ref()
                    .map_or(data_dir.as_path(), |(data_here, _)| data_here),
            },
            handoff,
            entry_ids: &work.module.entries,
            paths: Paths {
                data_dir: &data_dir,
                parent,
                name,
            },
            progress: Progress {
                bytes_total: Some(&job.total),
                bytes_done: Some(&job.done),
            },
        },
        |verified| {
            let authorize = || -> Answer<()> {
                pin::check_pin(&run_pin)?;
                let ack = work.ack();
                executor.block_on(check_open(state, &ack, &verified.document_sha256))?;
                // This receipt precedes rename. If the process is cut after the
                // rename, the next one can prove what it finds without downloading.
                save_receipt(
                    state,
                    &ack,
                    Complete {
                        document_sha256: verified.document_sha256.clone(),
                        bytes: verified.bytes,
                        shape: Some(verified.shape.clone()),
                    },
                )
            };
            authorize().map_err(ContentError::Authorization)
        },
    )
    .map_err(|error| prepare_refusal(error, &run_pin))?;
    Ok((
        work.ack(),
        Complete {
            document_sha256: verified.document_sha256,
            bytes: verified.bytes,
            shape: Some(verified.shape),
        },
    ))
}

struct WorkAck {
    run: String,
    module: String,
    digest: String,
    pin_id: [u8; 16],
    folder: PathBuf,
    undo: PathBuf,
}

impl Work {
    fn ack(&self) -> WorkAck {
        WorkAck {
            run: self.run.clone(),
            module: self.module.module.clone(),
            digest: self.digest.clone(),
            pin_id: self.record.pin_id,
            folder: self.paths.folder.clone(),
            undo: self.paths.undo.clone(),
        }
    }
}

async fn check_open(state: &EngramState, work: &WorkAck, document_sha256: &str) -> Answer<()> {
    let reply = query_run(state, &work.run).await.map_err(service_refusal)?;
    let (_, step) = reply
        .verify_step_for(&work.run, &work.module)
        .map_err(|_| run_verification_failed(reply.state))?;
    if reply.plan_sha256.as_deref() != Some(&work.digest)
        || step.phase != Phase::Prepare
        || step.folder.as_ref() != Some(&work.folder)
        || step.undo.as_ref() != Some(&work.undo)
        || step
            .document_sha256
            .as_ref()
            .is_some_and(|expected| expected != document_sha256)
    {
        return Err(plan_changed());
    }
    Ok(())
}

fn save_receipt(state: &EngramState, work: &WorkAck, complete: Complete) -> Answer<()> {
    Ledger::edit(state, |ledger| {
        let run = ledger.runs.get_mut(&work.run).ok_or_else(pin::pin_lost)?;
        if run.pin_id != work.pin_id || run.plan_sha256 != work.digest {
            return Err(plan_changed());
        }
        let paths = run.modules.get_mut(&work.module).ok_or_else(missing_step)?;
        if paths.folder != work.folder || paths.undo != work.undo {
            return Err(plan_changed());
        }
        paths.complete = Some(complete);
        run.last_seen_ms = run.last_seen_ms.max(now_ms());
        Ok(true)
    })
}

async fn acknowledge(state: &EngramState, work: &WorkAck, complete: &Complete) -> Answer<()> {
    check_open(state, work, &complete.document_sha256).await?;
    save_receipt(state, work, complete.clone())?;
    ack(
        state,
        PREPARED,
        json!({
            "op": PREPARED, "run": work.run, "module": work.module, "folder": work.folder,
            "document_sha256": complete.document_sha256,
        }),
    )
    .await
}

fn catalog(
    data_dir: &Path,
    module: &PlanModule,
) -> Answer<Option<(PathBuf, engram_core::catalog::CapturePlan)>> {
    if module.entries.is_empty() {
        return Ok(None);
    }
    let data_home = data_dir.parent().ok_or_else(missing_catalog)?;
    crate::fleet::discover(data_home)
        .modules
        .into_iter()
        .find_map(|catalog| match catalog {
            crate::fleet::ModuleCatalog::Enrolled {
                module_id,
                data_dir,
                plan,
            } if module_id == module.module => Some((data_dir, plan)),
            _ => None,
        })
        .map(Some)
        .ok_or_else(missing_catalog)
}

fn missing_catalog() -> Refusal {
    refusal(
        "no_destination",
        "The installed backup catalog has no supported destination for a selected entry.",
    )
}

fn destinations<'a>(
    catalog: &'a engram_core::catalog::CapturePlan,
    module: &PlanModule,
) -> Answer<Vec<(&'a str, String, bool)>> {
    module
        .entries
        .iter()
        .map(|id| {
            let entry = catalog
                .include
                .iter()
                .find(|entry| entry.entry_id == *id && entry.root == EntryRoot::Data)
                .ok_or_else(missing_catalog)?;
            let path = entry
                .rel_path
                .iter()
                .map(|part| part.to_str().ok_or_else(missing_catalog))
                .collect::<Answer<Vec<_>>>()?
                .join("/");
            let file = match entry.mechanism {
                CaptureMechanism::WholeDb | CaptureMechanism::PageDb => true,
                CaptureMechanism::Filetree => false,
                _ => return Err(missing_catalog()),
            };
            Ok((entry.entry_id.as_str(), path, file))
        })
        .collect()
}

fn prepare_refusal(error: PrepareError, run_pin: &CloudRestorePin) -> Refusal {
    match error {
        PrepareError::Publication(PublicationError::Content(ContentError::Authorization(
            error,
        ))) => error,
        PrepareError::SelectedPieceKeyUnavailable
        | PrepareError::Publication(PublicationError::Content(ContentError::KeyUnavailable)) => {
            refusal(
                "restore_keys_missing",
                "This computer does not have the keys for the selected backup.",
            )
        }
        PrepareError::MissingSelectedPiece
        | PrepareError::SelectedPieceUnavailable
        | PrepareError::Publication(PublicationError::Content(ContentError::ObjectUnavailable)) => {
            if let Err(error) = pin::check_pin(run_pin) {
                return error;
            }
            refusal(
                "restore_payload_unavailable",
                "A selected backup object could not be read for this module.",
            )
        }
        PrepareError::Publication(PublicationError::Occupied) => FolderIssue::NotOurs.refusal(),
        PrepareError::Publication(
            PublicationError::UnsafeParent | PublicationError::InvalidDestination,
        )
        | PrepareError::InvalidDescriptor
        | PrepareError::InvalidManagedRun => FolderIssue::Io.refusal(),
        PrepareError::MissingDestination => missing_catalog(),
        PrepareError::Publication(PublicationError::Content(
            ContentError::DatabaseDamaged | ContentError::CorruptObject,
        ))
        | PrepareError::InvalidSelectedIndex => refusal(
            "restore_payload_damaged",
            "The module's selected backup data did not pass verification.",
        ),
        PrepareError::Admission(error) => pin::admission_refusal(error),
        _ => refusal(
            "restore_prepare_failed",
            "The module's private restore folder could not be prepared.",
        ),
    }
}
