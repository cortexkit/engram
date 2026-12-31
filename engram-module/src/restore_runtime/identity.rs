//! Which backup a number means.
//!
//! A computer numbers its backups itself. Two computers that share one entry in
//! the account, for example after a disk was copied, can give the same number to
//! different backups, and numbers start over after a backup wipe. The ID of the
//! manifest names one backup for good.

use crate::generation_deletions::{cloud_generation_row, generation_manifest_id};
use crate::*;

type Refusal = (String, String);

pub(crate) fn generation_number(params: &serde_json::Value) -> Result<Option<u64>, Refusal> {
    match params.get("generation") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(rank) => rank
            .as_u64()
            .filter(|&n| (1..=i64::MAX as u64).contains(&n))
            .map(Some)
            .ok_or_else(|| {
                (
                    "invalid_request".into(),
                    "generation must be a positive generation number".into(),
                )
            }),
    }
}

/// How a call names the backup that it wants.
pub(crate) struct Choice {
    /// Without a number, the call means this computer's newest backup.
    numbered: bool,
    /// The backup that the caller chose from a list. Its number may have gone to
    /// another one since.
    manifest: Option<[u8; 16]>,
    /// What the call does with it, for the refusals.
    done: &'static str,
}

impl Choice {
    pub(crate) fn of_restore(params: &serde_json::Value) -> Result<Self, Refusal> {
        Self::read(params, "generation", "restored")
    }

    pub(crate) fn of_export(params: &serde_json::Value) -> Result<Self, Refusal> {
        Self::read(params, "generationSeq", "exported")
    }

    pub(crate) fn of_check(params: &serde_json::Value) -> Result<Self, Refusal> {
        Self::read(params, "generation", "checked")
    }

    fn read(params: &serde_json::Value, number: &str, done: &'static str) -> Result<Self, Refusal> {
        let invalid = |message: String| ("invalid_request".to_owned(), message);
        let numbered = params[number].as_u64().is_some();
        let manifest = match params.get("manifestId") {
            None | Some(serde_json::Value::Null) => None,
            Some(_) if !numbered => {
                return Err(invalid(format!("manifestId requires {number}")));
            }
            Some(id) => Some(id.as_str().and_then(hex_to_16).ok_or_else(|| {
                invalid("manifestId must be 32 lowercase hexadecimal characters".into())
            })?),
        };
        Ok(Self {
            numbered,
            manifest,
            done,
        })
    }

    /// Whether the call says which manifest it wants.
    pub(super) fn names_manifest(&self) -> bool {
        self.manifest.is_some()
    }

    /// Refuse if the number that the call was made with means `found` by now and
    /// the caller chose another one.
    pub(crate) fn check_manifest(&self, found: [u8; 16], rank: u64) -> Result<(), Refusal> {
        if self.manifest.is_none_or(|chosen| chosen == found) {
            return Ok(());
        }
        Err((
            "restore_point_changed".into(),
            format!(
                "Backup {rank} isn't the one that was chosen any more, so nothing was {}. Load \
                 the list of backups again.",
                self.done
            ),
        ))
    }

    /// Whether the cloud gave the number of `local`, a backup that waits here for
    /// its upload, to a different one. A backup whose upload arrived without this
    /// computer hearing of it is the same one in both places.
    ///
    /// Refuses in that case if the call has only the number, because nobody could
    /// tell which of the two it means.
    ///
    /// Call this only when the cloud answers: without it there is just one backup
    /// to choose from.
    pub(crate) fn number_is_taken(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        local: Option<&engram_store::GenerationRow>,
        retry: bool,
    ) -> Result<bool, Refusal> {
        let Some(waiting) = local.filter(|backup| !backup.published) else {
            return Ok(false);
        };
        let rank = waiting.device_seq;
        let row = cloud_generation_row(target, ks, ks.device_pseudonym, rank, retry)?
            // The others are being removed and can't be read any more.
            .filter(|row| matches!(row["state"].as_str(), Some("retained" | "quarantined")));
        let Some(row) = row else {
            return Ok(false);
        };
        if generation_manifest_id(&row)? == waiting.manifest_object_id {
            return Ok(false);
        }
        if !self.numbered || self.manifest == Some(waiting.manifest_object_id) {
            return Ok(true);
        }
        Err((
            "restore_point_conflict".into(),
            format!(
                "Backup {rank} on this computer hasn't been uploaded, and the cloud has a \
                 different backup {rank} from another computer that uses the same entry in your \
                 backups. So nothing was {}. Once this computer has an entry of its own, the one \
                 in the cloud can be restored. The one that waits here is deleted then.",
                self.done
            ),
        ))
    }
}
