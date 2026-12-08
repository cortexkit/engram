use crate::{store_error, EngramState};
use engram_store::EngramStore;
use serde_json::{json, Value};

mod browse;
mod computers;
pub(crate) mod delete_restore_points;
pub(crate) mod history;
pub(crate) mod jobs;
mod list;
mod overview;
pub(crate) mod pause;
pub(crate) mod progress;
pub(crate) mod request_keys;
pub(crate) mod schedule;
mod usage;
pub(crate) mod watch;
pub(crate) use browse::BrowseCache;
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
    ("not_enrolled".into(), "Run engram.enroll first.".into())
}

pub(crate) const NO_CLOUD_CODE: &str = "publish_cloud_not_configured";
pub(crate) const NO_CLOUD_SENTENCE: &str = "This computer isn't set up for cloud backup.";

fn no_cloud() -> Refusal {
    (NO_CLOUD_CODE.into(), NO_CLOUD_SENTENCE.into())
}

pub(crate) fn record_recovery_code(store: &EngramStore, account: [u8; 16]) -> Result<(), Refusal> {
    store
        .with_backup_app_write(account, |write| write.record_recovery_code_set_at(now_ms()))
        .map_err(store_error)
}

impl EngramState {
    pub(crate) fn recovery_code_status(&self, copy: Option<([u8; 16], &[u8])>) -> Value {
        let Some((account, wire)) = copy else {
            return json!({"set": false});
        };
        if crate::enrollment::recovery_seal::uses_vault_key(wire) {
            return json!({"set": false});
        }
        let mut status = json!({"set": true});
        if let Some(store) = &self.store {
            match store.recovery_code_set_at(account) {
                Ok(Some(set_at)) => status["setAt"] = json!(set_at),
                Ok(None) => {}
                Err(error) => eprintln!("engram: recovery code timestamp unavailable: {error}"),
            }
        }
        status
    }
}

#[cfg(test)]
mod contract_samples;
#[cfg(test)]
mod list_computers_tests;
#[cfg(test)]
mod scheduling_tests;
#[cfg(test)]
mod tests;
