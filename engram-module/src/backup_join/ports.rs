use super::Computer;
use crate::{backup_app::request_keys::Refusal as CallRefusal, hub_keys, EngramState};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_client_rs::{CallError, SubcConsumer};
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) mod computers_test_transport;

pub(super) const CAPABILITY: &str = "card-requester-engram/v1";

pub(crate) type Refusal = (String, String);

pub(super) fn refusal(code: &str, message: &str) -> Refusal {
    (code.into(), message.into())
}

const REFUSED: &str = "A module refused the backup join operation.";
/// The detail of a refusal that says how long to wait before asking again.
pub(crate) const RETRY_AFTER_MS: &str = "retryAfterMs";

pub(super) fn unavailable() -> Refusal {
    refusal("unavailable", "Backup join is temporarily unavailable.")
}

#[derive(Deserialize)]
pub(crate) struct ComputerList {
    #[serde(rename = "self")]
    pub(crate) here: ListedComputer,
    pub(crate) computers: Vec<ListedComputer>,
}

#[derive(Deserialize)]
pub(crate) struct ListedComputer {
    pub(crate) machine_id: String,
    pub(crate) fingerprint: String,
    pub(super) name: Option<String>,
    verified_by_person: Option<bool>,
    introduced_by: Option<Introducer>,
    same_account: Option<bool>,
    #[serde(default)]
    removed: bool,
    pub(crate) connected: Option<bool>,
    pub(crate) last_seen_ms: Option<u64>,
}

/// The computer whose introduction made this pairing. It stays named after it
/// was unpaired itself, so it need not be in the list.
#[derive(Deserialize)]
struct Introducer {
    name: Option<String>,
}

/// A name that is safe to show on one line, or `None` if nothing is left of it.
fn clean_name(name: Option<&str>) -> Option<String> {
    let name: String = name?
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
                    '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' |
                    '\u{2060}'..='\u{2069}' | '\u{feff}')
        })
        .take(64)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.into())
}

impl ListedComputer {
    /// Whether the person paired this computer: here by comparing the codes, or
    /// on another of their computers, which then introduced it. `None` if
    /// Connected Devices doesn't say.
    fn paired(&self) -> Option<bool> {
        if self.introduced_by.is_some() {
            Some(true)
        } else {
            self.verified_by_person
        }
    }

    pub(crate) fn eligible(&self) -> bool {
        self.require_pairing().is_ok()
    }

    pub(crate) fn require_pairing(&self) -> Result<(), Refusal> {
        if self.paired() != Some(true) || self.removed || self.same_account == Some(false) {
            return Err(not_paired());
        }
        if self.same_account.is_none() {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(crate) fn pairing_unknown(&self) -> bool {
        !self.removed
            && self.paired() != Some(false)
            && self.same_account != Some(false)
            && (self.paired().is_none() || self.same_account.is_none())
    }

    pub(crate) fn display_name(&self) -> String {
        clean_name(self.name.as_deref()).unwrap_or_else(|| "Computer".into())
    }

    /// The name of the computer that introduced this one, as the approval card
    /// shows it. `None` for a computer that a person compared codes with here.
    pub(super) fn paired_through(&self) -> Option<String> {
        if self.verified_by_person == Some(true) {
            return None;
        }
        self.introduced_by.as_ref().map(|introducer| {
            clean_name(introducer.name.as_deref())
                .unwrap_or_else(|| "Another of your computers".into())
        })
    }
}

impl ComputerList {
    pub(super) fn require(&self, computer: &Computer) -> Result<&ListedComputer, Refusal> {
        let computer = self
            .computers
            .iter()
            .find(|row| row.machine_id == computer.id && row.fingerprint == computer.fingerprint)
            .ok_or_else(not_paired)?;
        computer.require_pairing()?;
        Ok(computer)
    }
}

fn not_paired() -> Refusal {
    refusal(
        "not_paired",
        "This computer is not paired and verified on the same account.",
    )
}

#[async_trait::async_trait]
pub(crate) trait Modules: Sync {
    async fn computers(&self) -> Result<ComputerList, Refusal>;
    async fn can_file(&self) -> Result<bool, Refusal>;
    async fn consent(&self, method: &str, params: Value) -> Result<Value, Refusal>;
}

pub(crate) struct LiveModules<'a> {
    state: &'a EngramState,
    consumer: tokio::sync::OnceCell<std::sync::Arc<SubcConsumer>>,
}

impl<'a> LiveModules<'a> {
    pub(crate) fn new(state: &'a EngramState) -> Self {
        Self {
            state,
            consumer: Default::default(),
        }
    }

    async fn consumer(&self) -> Result<&SubcConsumer, Refusal> {
        self.consumer
            .get_or_try_init(|| hub_keys::connect_claimed(&self.state.connection_file_path))
            .await
            .map(std::sync::Arc::as_ref)
            .map_err(|_| unavailable())
    }

    pub(crate) async fn call(
        &self,
        target: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, Refusal> {
        let called = self.call_with_detail(target, method, params).await;
        called.map_err(|error| {
            let message = error.detail["message"].as_str().unwrap_or(REFUSED).into();
            (error.code, message)
        })
    }

    /// The same with the time after which the module may be asked again, as
    /// `retryAfterMs`, if its refusal names one.
    pub(crate) async fn call_with_detail(
        &self,
        target: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, CallRefusal> {
        let body = serde_json::to_vec(&json!({"method": method, "params": params}))
            .map_err(|_| unavailable())?;
        #[cfg(test)]
        let reply = if target == "callosum" && method == "callosum.computers_read" {
            computers_test_transport::reply(&body)
        } else {
            None
        };
        #[cfg(not(test))]
        let reply = None;
        let bytes = match reply {
            Some(bytes) => bytes,
            None => self.call_raw(target, body).await?,
        };
        serde_json::from_slice(&Zeroizing::new(bytes)).map_err(|_| unavailable().into())
    }

    async fn call_raw(&self, target: &str, body: Vec<u8>) -> Result<Vec<u8>, CallRefusal> {
        hub_keys::call(self.consumer().await?, target, body)
            .await
            .map_err(|error| match error {
                // Read only the refusal code and this number; upstream messages
                // may include inputs.
                CallError::Module(error) => {
                    let mut refused = CallRefusal::new(error.code, REFUSED);
                    let detail = error.detail.unwrap_or_default();
                    if let Some(wait) = detail[RETRY_AFTER_MS].as_u64() {
                        refused.detail[RETRY_AFTER_MS] = json!(wait);
                    }
                    refused
                }
                _ => unavailable().into(),
            })
    }
}

#[async_trait::async_trait]
impl Modules for LiveModules<'_> {
    async fn computers(&self) -> Result<ComputerList, Refusal> {
        serde_json::from_value(
            self.call("callosum", "callosum.computers_read", json!({}))
                .await?,
        )
        .map_err(|_| unavailable())
    }

    async fn can_file(&self) -> Result<bool, Refusal> {
        let catalog = self
            .consumer()
            .await?
            .catalog_list()
            .await
            .map_err(|_| unavailable())?;
        Ok(catalog.modules.iter().any(|entry| {
            entry.module_id == "cingulate"
                && entry
                    .capabilities
                    .as_ref()
                    .is_some_and(|caps| caps.provides.iter().any(|cap| cap == CAPABILITY))
        }))
    }

    async fn consent(&self, method: &str, params: Value) -> Result<Value, Refusal> {
        let mut reply = self.call("cingulate", method, params).await?;
        reply
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(unavailable)
    }
}
