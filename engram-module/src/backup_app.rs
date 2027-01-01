use crate::EngramState;
use serde_json::{json, Value};

mod browse;
mod computers;
pub(crate) mod credit;
pub(crate) mod delete_restore_points;
pub(crate) mod history;
pub(crate) mod jobs;
mod list;
mod overview;
#[cfg(test)]
pub(crate) mod overview_tests;
pub(crate) mod pause;
pub(crate) mod progress;
pub(crate) mod project_files;
pub(crate) mod request_keys;
pub(crate) mod schedule;
mod usage;
pub(crate) mod watch;
pub(crate) use browse::BrowseCache;
pub(crate) use overview::{OverviewCauses, OverviewReply};
pub(crate) use usage::UsageReading;
pub(crate) use usage::{UsageCache, UsageObserver};

type Refusal = (String, String);

#[cfg(test)]
thread_local! {
    static TEST_NOW_MS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_clock<T>(now: u64, read: impl FnOnce() -> T) -> T {
    struct Reset(Option<u64>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_NOW_MS.set(self.0);
        }
    }
    let _reset = Reset(TEST_NOW_MS.replace(Some(now)));
    read()
}

pub(crate) fn now_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = TEST_NOW_MS.get() {
        return now;
    }
    crate::now_micros() / 1000
}

fn not_enrolled() -> Refusal {
    (
        "not_enrolled".into(),
        crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
    )
}

/// The account no longer lists this computer, so the cloud answers none of its
/// reads.
pub(crate) const NOT_IN_BACKUP_CODE: &str = "not_in_backup";
pub(crate) const REMOVED_COMPUTER_SENTENCE: &str = "This computer was removed from your backups.";

pub(crate) fn not_in_backup() -> Refusal {
    (NOT_IN_BACKUP_CODE.into(), REMOVED_COMPUTER_SENTENCE.into())
}

/// What a backup, a restore or a list answers once the account's backups were
/// deleted, here or on another computer.
pub(crate) const PURGED_CODE: &str = "cloud_purged";
pub(crate) const PURGED_PUBLISH_CODE: &str = "publish_cloud_purged";
pub(crate) const PURGED_SENTENCE: &str =
    "The backups of this account were deleted, so nothing is backed up on this computer.";
const PURGED_READ_SENTENCE: &str = "The backups of this account were deleted. The data of a \
    backup that had been uploaded is gone from this computer, too, so it can't be restored.";

pub(crate) fn backups_deleted() -> Refusal {
    (PURGED_CODE.into(), PURGED_READ_SENTENCE.into())
}

/// The backup account doesn't exist any more (see `enrollment::account_gone`).
pub(crate) const ACCOUNT_GONE_CODE: &str = "account_gone";
/// What the page and health say about it.
pub(crate) const ACCOUNT_GONE_SENTENCE: &str = "The backup account of this computer was deleted, and its cloud backups with it. Turn on backup to start again.";

pub(crate) const NO_CLOUD_CODE: &str = "publish_cloud_not_configured";
/// An upload that stopped to make way for a person's request, for a pause or
/// because the network became metered.
pub(crate) const STEPPED_ASIDE_CODE: &str = "upload_stepped_aside";
pub(crate) const STEPPED_ASIDE_SENTENCE: &str =
    "The upload paused for something you asked for. It continues by itself.";
pub(crate) const UPLOAD_PAUSED_SENTENCE: &str =
    "The upload stopped because you paused backups. It goes on when the pause ends.";

pub(crate) fn stepped_aside_sentence(held: Option<crate::UploadHold>) -> &'static str {
    match held {
        Some(crate::UploadHold::Paused) => UPLOAD_PAUSED_SENTENCE,
        Some(crate::UploadHold::AccountChanged) => {
            "The upload stopped because this computer left the backup account."
        }
        Some(_) => METERED_SENTENCE,
        None => STEPPED_ASIDE_SENTENCE,
    }
}
pub(crate) const NO_CLOUD_SENTENCE: &str = "This computer isn't set up for cloud backup.";

/// Why nothing uploads while the network is metered and the setting that would
/// allow it is off.
pub(crate) const METERED_CODE: &str = "network_metered";
pub(crate) const METERED_SENTENCE: &str = "Backups and conversations wait to upload because this network is metered. Connect to another network, or turn on Upload on metered networks.";

fn no_cloud() -> Refusal {
    (NO_CLOUD_CODE.into(), NO_CLOUD_SENTENCE.into())
}

pub(crate) fn recovery_key_status(ks: Option<&crate::keystore::PersistedState>) -> Option<Value> {
    let id = match ks {
        Some(ks) if (ks.cloud_quota_bytes.is_some() || ks.cloud_account) && !ks.cloud_purged => {
            ks.current_recovery_frame()?.recovery_key_id
        }
        _ => None,
    };
    Some(json!({"set": id.is_some(), "id": id.as_ref().map(crate::hex16)}))
}

#[cfg(test)]
mod contract_samples;
#[cfg(test)]
mod list_computers_tests;
#[cfg(test)]
mod pause_tests;
#[cfg(test)]
mod scheduling_tests;
#[cfg(test)]
mod tests;
