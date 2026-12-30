use super::{EngramState, Refusal};
use crate::{cloud, keystore, store_error};
use engram_store::{BackupUsageSample, EngramStore};
use serde_json::{json, Value};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub(super) const STATE_FRESH_MS: u64 = 10 * 60 * 1000;
/// How long the overview waits for the usage. The rest of the page is on this
/// computer, and a cloud that doesn't answer may not hold it up.
#[cfg(not(test))]
pub(super) const OVERVIEW_WAIT: Duration = Duration::from_secs(1);
/// The tests of what the page says with an answer wait for it.
#[cfg(test)]
pub(super) const OVERVIEW_WAIT: Duration = Duration::from_secs(60);
const DAY_MS: u64 = 86_400_000;
const WINDOW_DAYS: u64 = 7;

#[derive(Clone, Copy)]
pub(crate) struct UsageReading {
    pub(super) read_at_ms: u64,
    pub(super) used_bytes: u64,
    pub(super) limit_bytes: u64,
    max_quota_bytes: Option<u64>,
    split: [Option<u64>; 5],
}

const REGISTER_NAMES: [(&str, &str); 5] = [
    ("liveBytes", "live_bytes"),
    ("deletingBytes", "deleting_bytes"),
    ("claimedBytes", "pending_claim_bytes"),
    ("abandonedKeptBytes", "abandoned_kept_bytes"),
    ("recoveryCopyBytes", "wrapper_bytes"),
];

impl UsageReading {
    pub(crate) fn from_state(state: &Value, read_at_ms: u64) -> Option<Self> {
        let registers = &state["v3"]["registers"];
        Some(Self {
            read_at_ms,
            used_bytes: state["used_bytes"].as_u64()?,
            limit_bytes: state["quota_bytes"].as_u64()?,
            max_quota_bytes: state["max_quota_bytes"].as_u64(),
            split: REGISTER_NAMES.map(|(_, key)| registers[key].as_str()?.parse().ok()),
        })
    }

    /// What the Worker still takes. It reads a stored limit of zero as a default.
    pub(crate) fn free_bytes(self) -> u64 {
        engram_core::cloud::rows::effective_quota(self.limit_bytes).saturating_sub(self.used_bytes)
    }

    fn reply(self) -> Value {
        let mut reply = json!({"usedBytes": self.used_bytes, "limitBytes": self.limit_bytes});
        if let Some(max) = self.max_quota_bytes {
            reply["maxQuotaBytes"] = json!(max);
        }
        for ((member, _), value) in REGISTER_NAMES.into_iter().zip(self.split) {
            if let Some(value) = value {
                reply[member] = json!(value);
            }
        }
        reply
    }
}

#[derive(Clone, Copy)]
struct CachedReading {
    account: [u8; 16],
    reading: UsageReading,
}

#[derive(Default, Clone)]
pub(crate) struct UsageCache {
    state: Arc<Mutex<CacheState>>,
    pub(crate) credit: super::credit::Tracker,
}

#[derive(Default)]
struct CacheState {
    reading: Option<CachedReading>,
    watch_refresh: Option<([u8; 16], u64)>,
    running: Option<([u8; 16], Arc<UsageRead>)>,
    /// The account's cloud is being emptied and takes backups again at this time.
    wipe_ready_at_ms: Option<([u8; 16], u64)>,
}

/// A read of the usage that runs in the background.
#[derive(Default)]
pub(super) struct UsageRead {
    /// Set once the read has ended, without a reading if it failed.
    ended: Mutex<Option<Option<UsageReading>>>,
    changed: Condvar,
}

impl UsageRead {
    /// The reading, if it comes in time.
    pub(super) fn wait(&self, limit: Duration) -> Option<UsageReading> {
        let ended = self.ended.lock().unwrap();
        let (ended, _) = self
            .changed
            .wait_timeout_while(ended, limit, |ended| ended.is_none())
            .unwrap();
        (*ended).flatten()
    }
}

/// Ends the read when it is dropped, so that a read that broke off leaves nobody
/// waiting and the next one can start.
struct RunningRead {
    cache: UsageCache,
    read: Arc<UsageRead>,
    reading: Option<UsageReading>,
}

impl Drop for RunningRead {
    fn drop(&mut self) {
        if let Ok(mut state) = self.cache.state.lock() {
            if matches!(&state.running, Some((_, running)) if Arc::ptr_eq(running, &self.read)) {
                state.running = None;
            }
        }
        if let Ok(mut ended) = self.read.ended.lock() {
            *ended = Some(self.reading);
        }
        self.read.changed.notify_all();
    }
}

impl UsageCache {
    pub(super) fn latest(&self, account: [u8; 16]) -> Option<UsageReading> {
        let cached = self.state.lock().ok()?.reading?;
        (cached.account == account).then_some(cached.reading)
    }

    /// When the cloud takes backups again, while a backup wipe is finishing.
    pub(crate) fn wipe_ready_at_ms(&self, account: [u8; 16], now: u64) -> Option<u64> {
        let (id, ready_at) = self.state.lock().ok()?.wipe_ready_at_ms?;
        (id == account && ready_at > now).then_some(ready_at)
    }

    pub(super) fn begin_watch_refresh(&self, account: [u8; 16], now: u64) -> bool {
        let mut state = self.state.lock().unwrap();
        // A time from the future is from before the clock was put back.
        let recent = |at: u64| now.checked_sub(at).is_some_and(|age| age < STATE_FRESH_MS);
        if state
            .reading
            .is_some_and(|cached| cached.account == account && recent(cached.reading.read_at_ms))
            || state
                .watch_refresh
                .is_some_and(|(id, at)| id == account && recent(at))
        {
            return false;
        }
        state.watch_refresh = Some((account, now));
        true
    }
}

#[derive(Clone)]
pub(crate) struct UsageObserver {
    cache: UsageCache,
    store: EngramStore,
    keystore: keystore::KeystoreFile,
}

impl UsageObserver {
    pub(crate) fn credit(&self) -> &super::credit::Tracker {
        &self.cache.credit
    }

    pub(crate) fn scoped(&self) -> Option<Self> {
        let store = self.store.enrollment_scope().ok()?;
        Some(Self {
            store,
            ..self.clone()
        })
    }

    pub(crate) fn observe_wipe(&self, account: [u8; 16], state: &Value) {
        if let Ok(mut entry) = self.cache.state.lock() {
            entry.wipe_ready_at_ms = state["backup_wipe_draining"]["ready_at_ms"]
                .as_u64()
                .map(|ready_at| (account, ready_at));
        }
    }

    pub(crate) fn observe(&self, account: [u8; 16], reading: UsageReading) {
        if !self
            .keystore
            .reporting_enrollment(false)
            .is_ok_and(|reported| {
                reported.is_some_and(|enrolled| enrolled.state.account_id == account)
            })
        {
            return;
        }
        let result = self.store.with_backup_app_write(account, |write| {
            write.record_usage_sample(BackupUsageSample {
                read_at_ms: reading.read_at_ms,
                used_bytes: reading.used_bytes,
            })
        });
        if let Err(error) = result {
            tracing::warn!(error = %error, "could not save the cloud storage use");
            return;
        }
        if let Ok(mut entry) = self.cache.state.lock() {
            // A reading from the future was made before the clock was put back.
            // Every new one would look older than it until that time comes.
            if entry.reading.is_none_or(|last| {
                last.account != account
                    || last.reading.read_at_ms <= reading.read_at_ms
                    || last.reading.read_at_ms > super::now_ms()
            }) {
                entry.reading = Some(CachedReading { account, reading });
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Forecast {
    pub(super) bytes_per_day: i64,
    pub(super) full_by: Option<u64>,
}

pub(super) fn forecast(samples: &[BackupUsageSample], reading: UsageReading) -> Option<Forecast> {
    let latest_day = reading.read_at_ms / DAY_MS;
    let earliest_day = latest_day.saturating_sub(WINDOW_DAYS - 1);
    let earliest = samples.iter().find(|sample| {
        let day = sample.read_at_ms / DAY_MS;
        (earliest_day..latest_day).contains(&day)
    })?;
    let days = i128::from(latest_day - earliest.read_at_ms / DAY_MS);
    let growth = i128::from(reading.used_bytes) - i128::from(earliest.used_bytes);
    let bytes_per_day = i64::try_from(growth.div_euclid(days)).ok()?;
    let full_by = if reading.used_bytes >= reading.limit_bytes {
        Some(reading.read_at_ms)
    } else if bytes_per_day > 0 {
        let days = (reading.limit_bytes - reading.used_bytes).div_ceil(bytes_per_day as u64);
        days.checked_mul(DAY_MS)
            .and_then(|ms| reading.read_at_ms.checked_add(ms))
    } else {
        None
    };
    Some(Forecast {
        bytes_per_day,
        full_by,
    })
}

impl EngramState {
    pub(crate) fn usage_observer(&self) -> Option<UsageObserver> {
        Some(UsageObserver {
            cache: self.backup_usage_cache.clone(),
            store: self.store.clone()?,
            keystore: self.keystore.clone()?,
        })
    }

    pub(super) fn usage_forecast(
        &self,
        account: [u8; 16],
        reading: UsageReading,
    ) -> Result<Option<Forecast>, Refusal> {
        let Some(store) = &self.store else {
            return Ok(None);
        };
        let samples = store
            .backup_usage_samples(account, reading.read_at_ms)
            .map_err(store_error)?;
        Ok(forecast(&samples, reading))
    }

    pub(super) fn fetch_usage(
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
    ) -> Result<UsageReading, Refusal> {
        target.read_usage_state(ks).map_err(|error| {
            (
                "cloud_read_error".into(),
                crate::https::read_failure(&error, "Cloud backup storage use could not be read."),
            )
        })
    }

    /// Read the usage in the background and tell the watches when it is there. One
    /// read serves everybody who asks for this account meanwhile.
    pub(super) fn read_usage_in_background(
        &self,
        target: cloud::CloudTarget,
        ks: keystore::Keystore,
    ) -> Arc<UsageRead> {
        let read = Arc::new(UsageRead::default());
        {
            let mut state = self.backup_usage_cache.state.lock().unwrap();
            if let Some((_, running)) = state
                .running
                .as_ref()
                .filter(|(account, _)| *account == ks.account_id)
            {
                return Arc::clone(running);
            }
            state.running = Some((ks.account_id, Arc::clone(&read)));
        }
        let mut running = RunningRead {
            cache: self.backup_usage_cache.clone(),
            read: Arc::clone(&read),
            reading: None,
        };
        let tell_watches = self.backup_activity.notifier();
        #[cfg(test)]
        let clock = super::TEST_NOW_MS.get();
        let started = std::thread::Builder::new()
            .name("engram-usage-read".into())
            .spawn(move || {
                crate::thread_protection::protect_current_thread("usage read");
                #[cfg(test)]
                super::TEST_NOW_MS.set(clock);
                running.reading = Self::fetch_usage(&target, &ks).ok();
                let is_new = running.reading.is_some();
                drop(running);
                if is_new {
                    tell_watches();
                }
            });
        if let Err(error) = started {
            tracing::warn!(error = %error, "could not start reading the cloud storage use");
        }
        read
    }

    pub(crate) fn backup_usage(&self, params: &Value) -> Result<Value, Refusal> {
        let ks = match self.enrollment_checked() {
            Ok(Some(ks)) => ks,
            Ok(None) => return Err(super::not_enrolled()),
            Err(_) => return Ok(json!({})),
        };
        let target = self
            .cloud_target_for_publish(params)?
            .ok_or_else(super::no_cloud)?;
        let reading = Self::fetch_usage(&target, &ks)?;
        let mut reply = reading.reply();
        if let Some(forecast) = self.usage_forecast(ks.account_id, reading)? {
            let mut fields = json!({"bytesPerDay": forecast.bytes_per_day});
            if let Some(full_by) = forecast.full_by {
                fields["fullBy"] = json!(full_by);
            }
            reply["forecast"] = fields;
        } else {
            reply["forecastUnavailable"] = json!("too_few_samples");
        }
        Ok(reply)
    }
}

#[test]
fn usage_omits_maximum_from_an_older_worker() {
    let reading = UsageReading::from_state(&json!({"used_bytes":1, "quota_bytes":2}), 0).unwrap();
    assert_eq!(reading.reply(), json!({"usedBytes":1, "limitBytes":2}));
}
