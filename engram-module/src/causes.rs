//! Engram's cause definitions and the facts it can put in a cause.

use std::{collections::BTreeMap, sync::LazyLock};

use cortexkit_causes::{Cause, CauseDefinition, CauseList, ListError, Started, Value};

const BYTES: &[u8] = include_bytes!("../../causes-engram.json");

struct Registry {
    list: CauseList,
    active: BTreeMap<String, usize>,
}

static REGISTRY: LazyLock<Result<Registry, ListError>> = LazyLock::new(|| {
    let list = CauseList::parse(BYTES)?;
    let active = list
        .causes
        .iter()
        .enumerate()
        .filter(|(_, definition)| !definition.retired)
        .map(|(index, definition)| (definition.code.clone(), index))
        .collect();
    Ok(Registry { list, active })
});

impl Registry {
    fn definition(&self, code: &str) -> Option<&CauseDefinition> {
        self.active.get(code).map(|&index| &self.list.causes[index])
    }
}

/// The validated publication, in its original byte form for `--causes`.
pub fn registry_bytes() -> Result<&'static [u8], &'static ListError> {
    REGISTRY.as_ref().map(|_| BYTES)
}

/// The provenance of an existing outer code, established where it is classified.
#[derive(Clone, Copy, Debug)]
pub enum OuterCode<'a> {
    Classified(&'a str),
    UnvalidatedInbound(&'a str),
}

/// Optional facts from the operation or health snapshot, not from its messages.
#[derive(Clone, Copy, Debug, Default)]
pub struct Observations<'a> {
    pub waiting: Option<u64>,
    pub capture_failure_count: Option<u64>,
    /// The beginning of the current failure streak, in Unix seconds.
    pub streak_started_at: Option<u64>,
    /// The last full publish, in Unix seconds.
    pub last_publish_unix: Option<u64>,
    pub free: Option<u64>,
    pub needed: Option<u64>,
    /// The most that this account may set as its storage limit.
    pub maximum: Option<u64>,
    /// The owner of a damaged database entry.
    pub module: Option<&'a str>,
    /// The known name of the device, never its fallback display text.
    pub computer_name: Option<&'a str>,
}

impl Observations<'_> {
    fn value(self, name: &str) -> Option<Value> {
        match name {
            "waiting" => self.waiting.map(Value::count),
            "failures" => self.capture_failure_count.map(Value::count),
            "first_failure" => unix_ms(self.streak_started_at),
            "last_upload" => unix_ms(self.last_publish_unix),
            "free" => self.free.map(Value::size),
            "needed" => self.needed.map(Value::size),
            "maximum" => self.maximum.map(Value::size),
            "module" => self.module.filter(|id| valid_module(id)).map(Value::thing),
            "computer_name" => self
                .computer_name
                .filter(|name| !name.contains(['/', '\\']))
                .map(Value::name),
            _ => None,
        }
    }
}

fn unix_ms(seconds: Option<u64>) -> Option<Value> {
    seconds?.checked_mul(1000).map(Value::time)
}

fn valid_module(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Build one Engram entry from a specific typed condition or a classified outer
/// code. An inbound string cannot establish ownership, even if it matches the
/// exact spelling of an Engram code.
pub fn entry(
    specific: Option<&'static str>,
    outer: Option<OuterCode<'_>>,
    observations: Observations<'_>,
    started: Option<Started>,
) -> Option<Cause> {
    let registry = REGISTRY.as_ref().ok()?;
    let definition = specific
        .and_then(|code| registry.definition(code))
        .or_else(|| match outer {
            // Only a typed row finding distinguishes damage from a check
            // that couldn't run. The old aggregate code covers both.
            Some(OuterCode::Classified("restored_database_damaged")) => None,
            Some(OuterCode::Classified(code)) => registry.definition(code),
            Some(OuterCode::UnvalidatedInbound(_)) | None => None,
        })?;

    let mut cause = Cause::new(&definition.code, definition.group.clone());
    if let Some(started) = started.filter(Started::known) {
        cause = cause.with_started(started);
    }
    for spec in &definition.values {
        if let Some(value) = observations.value(&spec.name) {
            let candidate = cause.clone().with_value(&spec.name, value);
            // Reject a bad optional fact, not the cause or its other facts.
            if candidate.check().is_ok() && registry.list.allows(&candidate).is_ok() {
                cause = candidate;
            }
        }
    }
    Some(cause)
}
