use std::{io::Write as _, path::Path, time::Duration};

use ed25519_dalek::SigningKey;
use engram_core::{
    backup_source::{self, BackupSource},
    commit::SignedCommit,
    envelope::ObjectContext,
    staging::BACKUP_SOURCE_FILE,
    wire_hex,
};
use subc_protocol::machine_id::MachineId;

use crate::{
    backup_join::ports::{LiveModules, Modules},
    owner_call::block_on_bounded,
    EngramState,
};

pub(super) fn observe(
    state: &EngramState,
    registration: Option<&MachineId>,
) -> Option<BackupSource> {
    let registration = registration?.as_str();
    let machine_id = wire_hex::decode(registration)?;
    let modules = LiveModules::new(state);
    let account_fingerprint = block_on_bounded(Duration::from_secs(2), modules.computers())
        .ok()
        .and_then(Result::ok)
        .filter(|reply| reply.here.machine_id == registration)
        .and_then(|reply| wire_hex::decode(&reply.here.fingerprint));
    Some(BackupSource {
        machine_id,
        account_fingerprint,
    })
}

pub(super) fn stage(
    dir: &Path,
    bmk: &[u8; 32],
    manifest: &ObjectContext,
    commit: &SignedCommit,
    signer: &SigningKey,
    source: &BackupSource,
) -> Result<(), (String, String)> {
    let sealed = backup_source::seal(
        bmk,
        manifest.account_id,
        manifest.keyset_id,
        manifest.object_id,
        commit,
        signer,
        source,
    )
    .map_err(|error| ("capture_failed".into(), error.to_string()))?;
    // The generation's staging barrier makes the sealed bytes durable.
    engram_core::private_fs::open_options()
        .create_new(true)
        .open(dir.join(BACKUP_SOURCE_FILE))
        .and_then(|mut file| file.write_all(&sealed))
        .map_err(|error| {
            (
                "capture_failed".into(),
                format!("writing staged backup source: {error}"),
            )
        })
}
