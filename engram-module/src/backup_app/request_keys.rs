use super::now_ms;
use crate::management::started::Stage;
use crate::EngramState;
use engram_store::{
    BackupAppWrite, BackupRequestAnswer, BackupRequestPending, BackupRequestUpdate, EngramStore,
    EngramStoreError,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

pub(crate) type Answer = Result<Value, Refusal>;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Refusal {
    pub(crate) code: String,
    pub(crate) detail: Value,
    // The stage describes this call, not the persisted answer or a replay.
    #[serde(skip)]
    pub(crate) stage: Option<Stage>,
    #[serde(skip)]
    pub(crate) waiting_upload_stop: Option<crate::state::UploadStopReason>,
}

impl Refusal {
    pub(crate) fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::with_detail(code, json!({"message": message.into()}))
    }

    pub(crate) fn with_detail(code: impl Into<String>, detail: Value) -> Self {
        Self {
            code: code.into(),
            detail,
            stage: None,
            waiting_upload_stop: None,
        }
    }

    pub(crate) fn at(mut self, stage: Stage) -> Self {
        self.stage = Some(stage);
        self
    }

    pub(crate) fn before(self) -> Self {
        self.at(Stage::Before)
    }

    pub(crate) fn uncertain(self) -> Self {
        self.at(Stage::Uncertain)
    }

    pub(crate) fn redact_params(mut self, params: &Value) -> Self {
        if let Some(message) = self.detail["message"].as_str() {
            let mut message = message.to_owned();
            for field in ["accountJwt", "enableAttestation", "workerUrl"] {
                if let Some(value) = params[field]
                    .as_str()
                    .map(|value| value.trim_end_matches('/'))
                    .filter(|value| !value.is_empty())
                {
                    message = message.replace(value, "[redacted]");
                }
            }
            self.detail["message"] = message.into();
        }
        self
    }
}

impl From<(String, String)> for Refusal {
    fn from(failure: (String, String)) -> Self {
        let (code, message) = crate::https::name_local_fault(failure);
        Self::new(code, message)
    }
}

impl From<crate::operator_confirm::Refusal> for Refusal {
    fn from(refusal: crate::operator_confirm::Refusal) -> Self {
        let mut reply = Self::new(refusal.code, &refusal.daemon_code);
        refusal.add_reason(&mut reply.detail);
        reply
    }
}

pub(crate) fn storage(error: impl std::fmt::Display) -> Refusal {
    Refusal::new("store_failed", error.to_string())
}

#[derive(Clone)]
pub(crate) struct Scope {
    pub(crate) store: EngramStore,
    pub(crate) account: [u8; 16],
}

impl Scope {
    pub(crate) fn read(state: &EngramState) -> Result<Self, Refusal> {
        let store = state
            .store
            .as_ref()
            .ok_or_else(|| Refusal::new("no_storage", "no managed storage"))?
            .enrollment_scope()
            .map_err(storage)?;
        let account = state
            .keystore
            .as_ref()
            .ok_or_else(|| Refusal::new("no_storage", "no keystore home"))?
            .reporting_enrollment(false)
            .map_err(crate::enrollment_load_failure)?
            .ok_or_else(|| Refusal::new("not_enrolled", crate::enrollment::NOT_ENROLLED_SENTENCE))?
            .state
            .account_id;
        Ok(Self { store, account })
    }
}

type Gate = tokio::sync::Mutex<()>;
type Key = ([u8; 16], &'static str, String);

#[derive(Default)]
pub(crate) struct RequestKeys(Mutex<HashMap<Key, Weak<Gate>>>);

impl RequestKeys {
    pub(crate) fn gate(&self, account: [u8; 16], request: &RequestKey) -> Arc<Gate> {
        let mut gates = self.0.lock().unwrap();
        gates.retain(|_, gate| gate.strong_count() != 0);
        let key = (account, request.operation, request.key.clone());
        if let Some(gate) = gates.get(&key).and_then(Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(Gate::default());
        gates.insert(key, Arc::downgrade(&gate));
        gate
    }
}

pub(crate) struct RequestKey {
    operation: &'static str,
    key: String,
    hash: [u8; 32],
}

impl RequestKey {
    pub(crate) fn parse(operation: &'static str, params: &mut Value) -> Result<Self, Refusal> {
        let key = params
            .as_object_mut()
            .and_then(|object| object.remove("requestKey"))
            .and_then(|key| key.as_str().map(str::to_owned))
            .filter(|key| (1..=128).contains(&key.chars().count()))
            .ok_or_else(|| {
                Refusal::new("invalid_request", "requestKey must be 1–128 characters")
            })?;
        // Hash canonical JSON, including ignored parameters, but never store
        // the input itself: it can contain cloud credentials.
        fn canonical(value: &Value) -> Value {
            match value {
                Value::Object(object) => object
                    .iter()
                    .map(|(key, value)| (key.clone(), canonical(value)))
                    .collect::<std::collections::BTreeMap<_, _>>()
                    .into_iter()
                    .collect::<serde_json::Map<_, _>>()
                    .into(),
                Value::Array(values) => Value::Array(values.iter().map(canonical).collect()),
                other => other.clone(),
            }
        }
        Ok(Self {
            operation,
            key,
            hash: Sha256::digest(serde_json::to_vec(&canonical(params)).map_err(storage)?).into(),
        })
    }

    pub(crate) fn replay(&self, scope: &Scope) -> Result<Option<Answer>, Refusal> {
        let Some(record) = scope
            .store
            .backup_request_answer(scope.account, self.operation, &self.key, now_ms())
            .map_err(storage)?
        else {
            return Ok(None);
        };
        self.check_hash(record.params_hash)?;
        serde_json::from_slice(&record.answer)
            .map(Some)
            .map_err(storage)
    }

    fn check_hash(&self, hash: [u8; 32]) -> Result<(), Refusal> {
        if hash != self.hash {
            return Err(Refusal::new(
                "request_key_reused",
                "requestKey was already used with different parameters",
            ));
        }
        Ok(())
    }

    pub(crate) fn pending(&self, scope: &Scope) -> Result<Option<BackupRequestPending>, Refusal> {
        let pending = scope
            .store
            .backup_request_pending(scope.account, self.operation, &self.key, now_ms())
            .map_err(storage)?;
        if let Some(record) = &pending {
            self.check_hash(record.params_hash)?;
        }
        Ok(pending)
    }

    pub(crate) fn record_pending(
        &self,
        scope: &Scope,
        journal: Vec<u8>,
    ) -> Result<BackupRequestPending, Refusal> {
        let pending = BackupRequestPending {
            params_hash: self.hash,
            journal,
        };
        scope
            .store
            .with_backup_app_write(scope.account, |write| {
                write.record_request_pending(self.operation, &self.key, &pending, now_ms())
            })
            .map_err(|error| storage(error).uncertain())?;
        Ok(pending)
    }

    pub(crate) fn advance_pending(
        &self,
        scope: &Scope,
        expected: &BackupRequestPending,
        update: BackupRequestUpdate<'_>,
    ) -> Result<(), Refusal> {
        scope
            .store
            .with_backup_app_write(scope.account, |write| {
                write.advance_request_pending(self.operation, &self.key, expected, update, now_ms())
            })
            .map_err(|error| storage(error).uncertain())
    }

    /// Keep a mutation and its reply in the same commit, so a lost reply
    /// (even across restart) does not cause the mutation to be repeated.
    /// The transaction failure is distinct from a refusal the caller committed
    /// as the answer. Only the latter keeps the stage the caller proved.
    pub(crate) fn commit(
        &self,
        scope: &Scope,
        mutate: impl FnOnce(&BackupAppWrite<'_>, u64) -> Result<Answer, EngramStoreError>,
    ) -> Answer {
        let now = now_ms();
        scope
            .store
            .with_backup_app_write(scope.account, |write| {
                let answer = mutate(write, now)?;
                write.record_request_answer(
                    self.operation,
                    &self.key,
                    &BackupRequestAnswer {
                        params_hash: self.hash,
                        answer: serde_json::to_vec(&answer).expect("JSON answer is serializable"),
                    },
                    now,
                )?;
                Ok(answer)
            })
            .map_err(|error| storage(error).uncertain())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_errors_have_no_stage_but_commit_errors_are_uncertain() {
        let (path, state, _) = crate::test_support::enrolled_local_state();
        let scope = Scope::read(&state).unwrap();
        let operation = super::super::jobs::RESTORE_START;
        let key = RequestKey::parse(operation, &mut json!({"requestKey":"stored"})).unwrap();
        assert!(key.replay(&scope).unwrap().is_none());
        let failed = key
            .commit(&scope, |_, _| {
                Err(EngramStoreError::InvalidData("test commit refusal".into()))
            })
            .unwrap_err();
        assert_eq!(failed.code, "store_failed");
        assert_eq!(failed.stage, Some(Stage::Uncertain));
        assert!(key.replay(&scope).unwrap().is_none());

        scope
            .store
            .with_backup_app_write(scope.account, |write| {
                write.record_request_answer(
                    operation,
                    "stored",
                    &BackupRequestAnswer {
                        params_hash: key.hash,
                        answer: b"invalid stored JSON".to_vec(),
                    },
                    now_ms(),
                )
            })
            .unwrap();
        let unreadable = key.replay(&scope).unwrap_err();
        assert_eq!(unreadable.code, "store_failed");
        assert_eq!(unreadable.stage, None);
        let different = RequestKey::parse(
            operation,
            &mut json!({"requestKey":"stored", "dryRun":true}),
        )
        .unwrap();
        let reused = different.replay(&scope).unwrap_err();
        assert_eq!(reused.code, "request_key_reused");
        assert_eq!(reused.stage, None);
        drop(scope);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}
