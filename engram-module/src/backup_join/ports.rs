use super::Computer;
use crate::{backup_app::request_keys::Refusal as CallRefusal, hub_keys, EngramState};
use engram_core::device_name::Registration;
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
    /// Missing on versions that don't report confirmed account removals.
    pub(crate) removed: Option<Vec<RemovedComputer>>,
}

#[derive(Deserialize)]
pub(crate) struct ListedComputer {
    pub(crate) machine_id: String,
    pub(crate) fingerprint: String,
    #[serde(default, deserialize_with = "optional_account_id")]
    account_id: Option<[u8; 16]>,
    #[serde(default, deserialize_with = "optional_account_id")]
    left_account_id: Option<[u8; 16]>,
    enrollment_id: Option<String>,
    pub(super) name: Option<String>,
    verified_by_person: Option<bool>,
    introduced_by: Option<Introducer>,
    same_account: Option<bool>,
    #[serde(default)]
    removed: bool,
    /// The pairing is over on the other side, so this computer can't reach the
    /// other one even if it is on. Older versions never say so.
    #[serde(default)]
    pair_again: bool,
    pub(crate) connected: Option<bool>,
    pub(crate) last_seen_ms: Option<u64>,
}

fn optional_account_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<[u8; 16]>, D::Error> {
    Ok(Value::deserialize(deserializer)?
        .as_str()
        .and_then(engram_core::ulid::decode))
}

#[derive(Deserialize)]
pub(crate) struct RemovedComputer {
    fingerprint: Option<String>,
    enrollment_id: Option<String>,
    #[serde(rename = "self")]
    this_computer: Option<bool>,
}

impl RemovedComputer {
    pub(crate) fn registration(&self) -> Option<Registration> {
        if self.this_computer == Some(true) {
            return None;
        }
        Registration::from_parts(self.fingerprint.as_deref()?, self.enrollment_id.as_deref()?)
    }
}

/// The computer whose introduction made this pairing. It stays named after it
/// was unpaired itself, so it need not be in the list.
#[derive(Deserialize)]
struct Introducer {
    name: Option<String>,
    #[serde(default, deserialize_with = "optional_fingerprint")]
    fingerprint: Option<String>,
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

pub(crate) fn valid_fingerprint(fingerprint: &str) -> bool {
    fingerprint.len() == 32
        && fingerprint
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn optional_fingerprint<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(deserializer)? {
        Value::String(value) if valid_fingerprint(&value) => Some(value),
        _ => None,
    })
}

pub(crate) fn name_suffix(
    name: &str,
    fingerprint: Option<&str>,
    other_names: impl IntoIterator<Item = impl AsRef<str>>,
) -> Option<String> {
    let fingerprint = fingerprint.filter(|value| valid_fingerprint(value))?;
    let name = name.trim().to_lowercase();
    other_names
        .into_iter()
        .any(|other| other.as_ref().trim().to_lowercase() == name)
        .then(|| format!(" · {}", &fingerprint[..8]))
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
        if self.paired() != Some(true)
            || self.removed
            || self.pair_again
            || self.same_account == Some(false)
        {
            return Err(not_paired());
        }
        if self.same_account.is_none() {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(crate) fn pairing_unknown(&self) -> bool {
        !self.removed
            && !self.pair_again
            && self.paired() != Some(false)
            && self.same_account != Some(false)
            && (self.paired().is_none() || self.same_account.is_none())
    }

    pub(crate) fn display_name(&self) -> String {
        clean_name(self.name.as_deref()).unwrap_or_else(|| "Computer".into())
    }

    pub(crate) fn registration(&self) -> Option<Registration> {
        Registration::from_parts(&self.fingerprint, self.enrollment_id.as_deref()?)
    }

    pub(super) fn approval_name(&self, list: &ComputerList) -> String {
        list.approval_name(self.name.as_deref(), Some(&self.fingerprint), "Computer")
    }

    /// The name of the computer that introduced this one, as the approval card
    /// shows it. `None` for a computer that a person compared codes with here.
    pub(super) fn paired_through(&self, list: &ComputerList) -> Option<String> {
        if self.verified_by_person == Some(true) {
            return None;
        }
        self.introduced_by.as_ref().map(|introducer| {
            list.approval_name(
                introducer.name.as_deref(),
                introducer.fingerprint.as_deref(),
                "Another of your computers",
            )
        })
    }
}

impl ComputerList {
    /// Only the entries about this computer say where it belongs. Peers and
    /// removals describe the inventory, not this computer's account.
    pub(crate) fn own_account(&self) -> (Option<[u8; 16]>, Option<[u8; 16]>) {
        (self.here.account_id, self.here.left_account_id)
    }

    pub(crate) fn same_account(&self) -> impl Iterator<Item = &ListedComputer> {
        std::iter::once(&self.here).chain(self.computers.iter().filter(|row| row.eligible()))
    }

    pub(crate) fn other_names<'a>(
        &'a self,
        fingerprint: &'a str,
    ) -> impl Iterator<Item = String> + 'a {
        self.same_account()
            .filter(move |row| row.fingerprint != fingerprint)
            .filter_map(|row| clean_name(row.name.as_deref()))
    }

    fn approval_name(
        &self,
        name: Option<&str>,
        fingerprint: Option<&str>,
        fallback: &str,
    ) -> String {
        let Some(mut name) = clean_name(name) else {
            return fallback.into();
        };
        if let Some(suffix) =
            fingerprint.and_then(|fp| name_suffix(&name, Some(fp), self.other_names(fp)))
        {
            name.push_str(&suffix);
        }
        name
    }

    pub(crate) fn self_name(&self) -> Option<String> {
        clean_name(self.here.name.as_deref())
    }

    pub(crate) fn self_registration(&self) -> Option<Registration> {
        self.here.registration()
    }

    pub(crate) fn rejoined(&self, registration: &Registration) -> bool {
        self.computers.iter().any(|row| {
            row.same_account == Some(true)
                && row.fingerprint == registration.fingerprint
                && row
                    .enrollment_id
                    .as_deref()
                    .is_some_and(|id| !id.is_empty() && id != registration.enrollment_id)
        })
    }

    pub(crate) fn leaves_with_account(&self, registration: &Registration) -> bool {
        self.removed.is_some()
            && !self.rejoined(registration)
            && self
                .computers
                .iter()
                .any(|row| row.fingerprint == registration.fingerprint && row.eligible())
    }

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

/// A refused or unanswered lookup is not evidence that any computer left.
pub(crate) async fn account_computers(state: &EngramState) -> Option<ComputerList> {
    account_computers_at(&state.connection_file_path).await
}

pub(crate) async fn account_computers_at(connection: &std::path::Path) -> Option<ComputerList> {
    account_computers_with(LiveModules::at(connection).computers()).await
}

mod fragment_computers;
pub(crate) use fragment_computers::fragment_boxes;

async fn account_computers_with(
    read: impl std::future::Future<Output = Result<ComputerList, Refusal>>,
) -> Option<ComputerList> {
    tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .ok()?
        .ok()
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
    connection: &'a std::path::Path,
    consumer: tokio::sync::OnceCell<std::sync::Arc<SubcConsumer>>,
}

impl<'a> LiveModules<'a> {
    pub(crate) fn new(state: &'a EngramState) -> Self {
        Self::at(&state.connection_file_path)
    }

    fn at(connection: &'a std::path::Path) -> Self {
        Self {
            connection,
            consumer: Default::default(),
        }
    }

    async fn consumer(&self) -> Result<&SubcConsumer, Refusal> {
        self.consumer
            .get_or_try_init(|| hub_keys::connect_claimed(self.connection))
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
        read_computers(
            self.call("callosum", "callosum.computers_read", json!({}))
                .await?,
        )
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

fn read_computers(reply: Value) -> Result<ComputerList, Refusal> {
    serde_json::from_value(reply).map_err(|_| unavailable())
}

#[cfg(test)]
#[path = "computers_read_tests.rs"]
mod computers_read_tests;

#[cfg(test)]
mod name_suffix_tests {
    use super::name_suffix;

    const FP: &str = "28dd3344abcdef000000000000000000";

    #[test]
    fn equal_names_get_the_fingerprint_characters_and_different_names_do_not() {
        assert_eq!(
            name_suffix("Studio", Some(FP), ["Studio"]).as_deref(),
            Some(" · 28dd3344")
        );
        assert_eq!(name_suffix("Studio", Some(FP), ["Desk"]), None);
    }

    #[test]
    fn case_and_surrounding_whitespace_do_not_distinguish_names() {
        assert_eq!(
            name_suffix(" Étude ", Some(FP), ["\tétUDE\n"]).as_deref(),
            Some(" · 28dd3344")
        );
    }

    #[test]
    fn unknown_fingerprint_gives_no_suffix() {
        assert_eq!(name_suffix("Studio", None, ["Studio"]), None);
    }
}
