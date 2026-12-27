use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

pub(crate) const REFUSAL: &str = "credit_exhausted";
pub(crate) const CHECK_UNAVAILABLE: &str = "credit_state_unavailable";
pub(crate) const PAUSED: &str = "out_of_credit";
pub(crate) const ENABLE_SENTENCE: &str =
    "Add credit to your CortexKit account to turn on cloud backup.";
const NEVER_FUNDED_ENABLE: &str =
    "Your CortexKit account has no credit yet. Add credit to turn on cloud backup.";
const NEVER_FUNDED_PAUSE: &str =
    "Your CortexKit account has no credit yet. Add credit to start backing up.";
/// How soon to try again after a refusal, so that uploads go on about a minute
/// after somebody added credit.
const RETRY_MS: u64 = 60 * 1_000;

pub(crate) fn enable_refusal_detail(message: &str) -> Value {
    // The management dispatcher carries a code and message internally. Use
    // the same sentence as the typed credit refusal to restore its detail.
    if message == NEVER_FUNDED_ENABLE {
        json!({"neverFunded": true})
    } else {
        json!({})
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    NotBilled,
    Prepaid,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Ok,
    OutOfCredit,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Status {
    mode: Mode,
    state: State,
    since_ms: Option<u64>,
    delete_after_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) deleted_for_credit_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    never_funded: Option<bool>,
}

impl Status {
    pub(crate) fn read(state: &Value) -> Option<Self> {
        serde_json::from_value(state.get("credit")?.clone()).ok()
    }

    pub(crate) fn exhausted(self) -> bool {
        self.mode == Mode::Prepaid && self.state == State::OutOfCredit
    }
}

pub(crate) fn completed_deletion(state: &Value) -> Option<u64> {
    Status::read(state)?.deleted_for_credit_at_ms.filter(|_| {
        state["v3"].is_object() && state.get("calling_device_head").is_some_and(Value::is_null)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Exhausted {
    since_ms: Option<u64>,
    delete_after_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    never_funded: Option<bool>,
}

impl Exhausted {
    pub(crate) fn parse(status: u16, body: &str) -> Option<Self> {
        if status != 402 {
            return None;
        }
        let value: Value = serde_json::from_str(body).ok()?;
        if value["code"] != REFUSAL {
            return None;
        }
        value["detail"].get("sinceMs")?;
        value["detail"].get("deleteAfterMs")?;
        serde_json::from_value(value["detail"].clone()).ok()
    }

    pub(crate) fn body(self) -> String {
        json!({"code": REFUSAL, "detail": self}).to_string()
    }

    pub(crate) fn sentence(self) -> String {
        if self.never_funded == Some(true) {
            NEVER_FUNDED_PAUSE.into()
        } else {
            pause_sentence(self.delete_after_ms)
        }
    }

    pub(crate) fn enable_sentence(self) -> &'static str {
        if self.never_funded == Some(true) {
            NEVER_FUNDED_ENABLE
        } else {
            ENABLE_SENTENCE
        }
    }

    pub(crate) fn grace_expired(self, now_ms: u64) -> bool {
        self.delete_after_ms.is_some_and(|at| at <= now_ms)
    }
}

fn local_date(ms: Option<u64>) -> String {
    ms.and_then(|ms| i64::try_from(ms).ok())
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map_or_else(
            || "an unknown date".into(),
            |utc| utc.with_timezone(&chrono::Local).date_naive().to_string(),
        )
}

fn pause_sentence(at: Option<u64>) -> String {
    format!("Cloud backup is paused: add credit to your CortexKit account. Your backups are deleted on {} unless credit is added.", local_date(at))
}

#[derive(Clone, Copy)]
pub(crate) struct Reading {
    pub(crate) status: Status,
    pub(crate) deleted: Option<u64>,
}

impl Reading {
    /// Whether the backups will be deleted on a day that is still to come.
    pub(crate) fn threatens_backups(self) -> bool {
        self.status.exhausted()
            && self.status.never_funded != Some(true)
            && self.status.delete_after_ms.is_some()
            && self.deleted.is_none()
    }

    pub(crate) fn notice(self) -> Option<String> {
        if self.status.exhausted() && self.status.never_funded == Some(true) {
            Some(NEVER_FUNDED_PAUSE.into())
        } else if let Some(at) = self.deleted {
            Some(format!("Your cloud backups were deleted on {} because your account ran out of credit. Add credit to start backing up again.", local_date(Some(at))))
        } else if self.status.exhausted() {
            Some(
                Exhausted {
                    since_ms: self.status.since_ms,
                    delete_after_ms: self.status.delete_after_ms,
                    never_funded: self.status.never_funded,
                }
                .sentence(),
            )
        } else {
            None
        }
    }
}

#[derive(Default, Clone)]
pub(crate) struct Tracker(Arc<Mutex<Option<Entry>>>);

struct Entry {
    account: [u8; 16],
    reading: Reading,
    /// When to try an upload again, by `session_wait_now_ms`.
    retry: Option<(u64, Exhausted)>,
    published_after_deletion: Option<u64>,
}

/// Every `now` here is a time of `session_wait_now_ms`, which goes on while the
/// computer sleeps.
impl Tracker {
    pub(crate) fn latest(&self, account: [u8; 16]) -> Option<Reading> {
        self.0
            .lock()
            .ok()?
            .as_ref()
            .filter(|entry| entry.account == account)
            .map(|entry| entry.reading)
    }

    pub(crate) fn observe(&self, account: [u8; 16], state: &Value) {
        let Ok(mut entry) = self.0.lock() else { return };
        let Some(status) = Status::read(state) else {
            if entry.as_ref().is_some_and(|prior| prior.account == account) {
                *entry = None
            }
            return;
        };
        let prior = entry.as_ref().filter(|prior| prior.account == account);
        let mut published_after_deletion = prior.and_then(|prior| prior.published_after_deletion);
        if state["v3"].is_object() && state["calling_device_head"].is_object() {
            // A head present after the credit deletion proves the device has published again.
            published_after_deletion =
                published_after_deletion.max(status.deleted_for_credit_at_ms);
        }
        let deleted = completed_deletion(state)
            .filter(|at| published_after_deletion.is_none_or(|seen| seen < *at));
        let retry = prior
            .filter(|_| status.exhausted())
            .and_then(|prior| prior.retry);
        *entry = Some(Entry {
            account,
            reading: Reading { status, deleted },
            retry,
            published_after_deletion,
        });
    }

    pub(crate) fn refused(&self, account: [u8; 16], now: u64, detail: Exhausted) {
        let Ok(mut entry) = self.0.lock() else { return };
        let prior = entry.as_ref().filter(|prior| prior.account == account);
        let reading = prior.map(|entry| entry.reading);
        let published_after_deletion = prior.and_then(|prior| prior.published_after_deletion);
        *entry = Some(Entry {
            account,
            reading: Reading {
                status: Status {
                    mode: Mode::Prepaid,
                    state: State::OutOfCredit,
                    since_ms: detail.since_ms,
                    delete_after_ms: detail.delete_after_ms,
                    never_funded: detail.never_funded,
                    deleted_for_credit_at_ms: reading
                        .and_then(|prior| prior.status.deleted_for_credit_at_ms),
                },
                deleted: reading.and_then(|prior| prior.deleted),
            },
            retry: Some((now.saturating_add(RETRY_MS), detail)),
            published_after_deletion,
        });
    }

    /// Once the account has refused an upload, reserve just one retry for all
    /// local publishers and conversation writers at the end of the backoff.
    pub(crate) fn admit(&self, account: [u8; 16], now: u64) -> Result<(), Exhausted> {
        let Ok(mut entry) = self.0.lock() else {
            return Ok(());
        };
        if let Some((retry_at, reason)) = entry
            .as_mut()
            .filter(|entry| entry.account == account)
            .and_then(|entry| entry.retry.as_mut())
        {
            if now < *retry_at {
                return Err(*reason);
            }
            *retry_at = now.saturating_add(RETRY_MS);
        }
        Ok(())
    }

    pub(crate) fn waiting(&self, account: [u8; 16], now: u64) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|entry| {
                entry
                    .as_ref()
                    .filter(|entry| entry.account == account)
                    .and_then(|entry| entry.retry)
            })
            .is_some_and(|(deadline, _)| now < deadline)
    }

    /// Whether the last upload was refused for lack of credit, also once it is
    /// time to try again.
    pub(crate) fn refused_last(&self, account: [u8; 16]) -> bool {
        self.0.lock().is_ok_and(|entry| {
            entry
                .as_ref()
                .is_some_and(|entry| entry.account == account && entry.retry.is_some())
        })
    }

    pub(crate) fn admitted(&self, account: [u8; 16]) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|mut entry| {
                entry
                    .as_mut()
                    .filter(|entry| entry.account == account)
                    .and_then(|entry| entry.retry.take())
            })
            .is_some()
    }

    pub(crate) fn published(&self, account: [u8; 16]) {
        if let Ok(mut entry) = self.0.lock() {
            if let Some(entry) = entry.as_mut().filter(|entry| entry.account == account) {
                entry.published_after_deletion = entry
                    .published_after_deletion
                    .max(entry.reading.status.deleted_for_credit_at_ms);
                entry.reading.deleted = None;
            }
        }
    }
}
