use super::Computer;
use crate::{hub_keys, EngramState};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_client_rs::{CallError, SubcConsumer};
use zeroize::Zeroizing;

pub(super) const CAPABILITY: &str = "card-requester-engram/v1";

pub(super) type Refusal = (String, String);

pub(super) fn refusal(code: &str, message: &str) -> Refusal {
    (code.into(), message.into())
}

pub(super) fn unavailable() -> Refusal {
    refusal("unavailable", "Backup join is temporarily unavailable.")
}

#[derive(Deserialize)]
pub(super) struct ComputerList {
    #[serde(rename = "self")]
    pub(super) here: ListedComputer,
    pub(super) computers: Vec<ListedComputer>,
}

#[derive(Deserialize)]
pub(super) struct ListedComputer {
    pub(super) machine_id: String,
    pub(super) fingerprint: String,
    pub(super) name: Option<String>,
    #[serde(default)]
    verified_by_person: bool,
    same_account: Option<bool>,
    #[serde(default)]
    removed: bool,
}

impl ListedComputer {
    pub(super) fn eligible(&self) -> bool {
        self.verified_by_person && self.same_account == Some(true) && !self.removed
    }

    pub(super) fn display_name(&self) -> String {
        self.name.as_deref().map_or_else(
            || "Computer".into(),
            |name| {
                let name: String = name
                    .chars()
                    .filter(|c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}'))
                    .take(64)
                    .collect();
                let name = name.trim();
                if name.is_empty() {
                    "Computer".into()
                } else {
                    name.into()
                }
            },
        )
    }
}

impl ComputerList {
    pub(super) fn require(&self, computer: &Computer) -> Result<&ListedComputer, Refusal> {
        self.computers
            .iter()
            .find(|row| {
                row.machine_id == computer.id
                    && row.fingerprint == computer.fingerprint
                    && row.eligible()
            })
            .ok_or_else(|| {
                refusal(
                    "not_paired",
                    "This computer is not paired and verified on the same account.",
                )
            })
    }
}

#[async_trait::async_trait]
pub(super) trait Modules: Sync {
    async fn computers(&self) -> Result<ComputerList, Refusal>;
    async fn can_file(&self) -> Result<bool, Refusal>;
    async fn consent(&self, method: &str, params: Value) -> Result<Value, Refusal>;
}

pub(super) struct LiveModules<'a> {
    state: &'a EngramState,
    consumer: tokio::sync::OnceCell<std::sync::Arc<SubcConsumer>>,
}

impl<'a> LiveModules<'a> {
    pub(super) fn new(state: &'a EngramState) -> Self {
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

    pub(super) async fn call(
        &self,
        target: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, Refusal> {
        let body = serde_json::to_vec(&json!({"method": method, "params": params}))
            .map_err(|_| unavailable())?;
        let bytes = hub_keys::call(self.consumer().await?, target, body)
            .await
            .map_err(|error| match error {
                // Read only the refusal code; upstream messages may include inputs.
                CallError::Module(error) => (
                    error.code,
                    "A module refused the backup join operation.".into(),
                ),
                _ => unavailable(),
            })?;
        serde_json::from_slice(&Zeroizing::new(bytes)).map_err(|_| unavailable())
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
