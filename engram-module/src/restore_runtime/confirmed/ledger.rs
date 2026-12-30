use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::PathBuf,
};

use cortexkit_restore::plan::PlanBackup;
use serde::{Deserialize, Serialize};

use super::{refusal, Answer, EngramState, Refusal};

const FILE: &str = "confirmed-restores.json";
const TEMP: &str = "confirmed-restores.tmp";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct RunRecord {
    pub plan_sha256: String,
    pub account: String,
    pub device: String,
    pub manifest_id: String,
    pub commit_hash: String,
    pub pin_id: [u8; 16],
    #[serde(default)]
    pub pin_lost: bool,
    pub rank: u64,
    pub key_epoch: u32,
    pub last_seen_ms: u64,
    pub modules: BTreeMap<String, ModuleRecord>,
}

impl RunRecord {
    pub fn matches(&self, digest: &str, backup: &PlanBackup) -> bool {
        self.plan_sha256 == digest
            && self.account == backup.account_id
            && self.device == backup.device
            && self.manifest_id == backup.manifest_id
            && self.commit_hash == backup.commit_hash
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ModuleRecord {
    pub folder: PathBuf,
    pub undo: PathBuf,
    pub complete: Option<Complete>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Complete {
    pub document_sha256: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<crate::restore_runtime::private_target::handoff_publication::FolderShape>,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Ledger {
    pub runs: BTreeMap<String, RunRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse: Option<super::reuse::RestoreReuse>,
}

fn storage_error() -> Refusal {
    refusal(
        "restore_record_unavailable",
        "The private record of this restore could not be opened or saved.",
    )
}

fn data_dir(state: &EngramState) -> Answer<PathBuf> {
    state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::data_dir)
        .ok_or_else(storage_error)
}

impl Ledger {
    fn read(path: PathBuf) -> Answer<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| storage_error()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(_) => Err(storage_error()),
        }
    }

    pub fn inspect(state: &EngramState, state_read: impl FnOnce(Self)) -> Answer<()> {
        let _access = state
            .confirmed_restore
            .ledger
            .lock()
            .map_err(|_| storage_error())?;
        state_read(Self::read(data_dir(state)?.join(FILE))?);
        Ok(())
    }

    pub fn edit(state: &EngramState, edit: impl FnOnce(&mut Self) -> Answer<bool>) -> Answer<()> {
        let _access = state
            .confirmed_restore
            .ledger
            .lock()
            .map_err(|_| storage_error())?;
        let dir = data_dir(state)?;
        let path = dir.join(FILE);
        let mut ledger = Self::read(path.clone())?;
        if !edit(&mut ledger)? {
            return Ok(());
        }
        let temp = dir.join(TEMP);
        match fs::remove_file(&temp) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(_) => return Err(storage_error()),
        }
        engram_core::durability::replace(&temp, &path, |file| {
            file.write_all(&serde_json::to_vec(&ledger)?)
        })
        .map_err(|_| storage_error())
    }
}

pub(super) fn lookup(state: &EngramState, run: &str) -> Answer<Option<RunRecord>> {
    if state.keystore.is_none() {
        return Ok(None);
    }
    let mut record = None;
    Ledger::inspect(state, |mut ledger| record = ledger.runs.remove(run))?;
    Ok(record)
}
