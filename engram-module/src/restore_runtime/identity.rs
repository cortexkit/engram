//! Which backup a number means.
//!
//! A computer numbers its backups itself. Two computers that share one entry in
//! the account, for example after a disk was copied, can give the same number to
//! different backups, and numbers start over after a backup wipe. The ID of the
//! manifest names one backup for good.

use crate::generation_deletions::{cloud_generation_row, generation_manifest_id};
use crate::*;

type Refusal = (String, String);

/// The backup that the caller chose from a list. Its number may have gone to
/// another one since.
pub(crate) fn requested_manifest(params: &serde_json::Value) -> Result<Option<[u8; 16]>, Refusal> {
    let invalid = |message: &str| ("invalid_request".to_owned(), message.to_owned());
    match params.get("manifestId") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(_) if params["generation"].as_u64().is_none() => {
            Err(invalid("manifestId requires a generation"))
        }
        Some(id) => id
            .as_str()
            .and_then(hex_to_16)
            .map(Some)
            .ok_or_else(|| invalid("manifestId must be 32 lowercase hexadecimal characters")),
    }
}

pub(super) fn check_requested_manifest(
    requested: Option<[u8; 16]>,
    found: [u8; 16],
    rank: u64,
) -> Result<(), Refusal> {
    if requested.is_none_or(|requested| requested == found) {
        return Ok(());
    }
    Err((
        "restore_point_changed".into(),
        format!("Backup {rank} isn't the one that was chosen any more, so nothing was restored. Load the list of backups again."),
    ))
}

/// Refuse a backup that waits here for its upload if the cloud gave its number
/// to a different one. Nobody could tell which of the two the caller means. A
/// backup whose upload arrived without this computer hearing of it is the same
/// one in both places.
///
/// Call this only when the cloud answers: without it there is just one backup
/// to choose from.
pub(super) fn check_waiting_number(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    local: Option<&engram_store::GenerationRow>,
    retry: bool,
) -> Result<(), Refusal> {
    let Some(waiting) = local.filter(|backup| !backup.published) else {
        return Ok(());
    };
    let rank = waiting.device_seq;
    let row = cloud_generation_row(target, ks, ks.device_pseudonym, rank, retry)?
        // The others are being removed and can't be restored any more.
        .filter(|row| matches!(row["state"].as_str(), Some("retained" | "quarantined")));
    let Some(row) = row else {
        return Ok(());
    };
    if generation_manifest_id(&row)? == waiting.manifest_object_id {
        return Ok(());
    }
    Err((
        "restore_point_conflict".into(),
        format!("Backup {rank} on this computer hasn't been uploaded, and the cloud has a different backup {rank} from another computer that uses the same entry in your backups. So nothing was restored. Once this computer has an entry of its own, the one in the cloud can be restored."),
    ))
}
