//! Restored databases that SQLite doesn't call sound, although they are byte for
//! byte what was backed up. The restore goes on, and its reply names them.

use super::ScopedPaths;
use crate::health::module_names::module_name;
use cortexkit_causes::Cause;
use engram_core::restore::{DatabaseFinding, PreparedEntry};
use engram_module::causes::{entry, Observations};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

type Refusal = (String, String);

/// The refusal of a private restore whose caller didn't say that it takes such
/// a database. Its caller imports what it gets, so it has to know.
pub(crate) const REFUSED: &str = "restored_database_damaged";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DamagedDatabase {
    entry_id: String,
    path: String,
    /// For the person.
    sentence: String,
    /// What SQLite said, for whoever looks into it.
    detail: String,
    /// `false` if the check itself couldn't run, so that nothing is known.
    #[serde(default = "checked", skip_serializing_if = "Clone::clone")]
    checked: bool,
}

fn checked() -> bool {
    true
}

impl DamagedDatabase {
    fn owner(entry_id: &str) -> &str {
        entry_id.split('/').next().unwrap_or_default()
    }

    fn new(entry_id: String, path: String, finding: &DatabaseFinding, restored: bool) -> Self {
        let owner = module_name(Self::owner(&entry_id));
        let sentence = match (finding.checked, restored) {
            (true, true) => format!(
                "The database of {owner} was already damaged when it was backed up. It was \
                 restored as it is."
            ),
            (true, false) => format!(
                "The database of {owner} was already damaged when it was backed up. It was not \
                 restored."
            ),
            (false, true) => format!(
                "The database of {owner} was restored as it was backed up, but it couldn't be \
                 checked for damage."
            ),
            (false, false) => format!(
                "The database of {owner} couldn't be checked for damage. It was not restored."
            ),
        };
        Self {
            entry_id,
            path,
            sentence,
            detail: finding.detail.clone(),
            checked: finding.checked,
        }
    }

    pub(crate) fn reply_cause(&self, restored: bool) -> Option<Cause> {
        let code = match (self.checked, restored) {
            (true, true) => "restore_database_damaged_as_is",
            (false, true) => "restore_database_unchecked_as_is",
            (true, false) => REFUSED,
            (false, false) => "restore_database_unchecked",
        };
        entry(
            Some(code),
            None,
            Observations {
                module: Some(Self::owner(&self.entry_id)),
                ..Observations::default()
            },
            None,
        )
    }

    fn log(&self) {
        let (entry, detail) = (&self.entry_id, &self.detail);
        if self.checked {
            tracing::warn!(
                entry = %entry,
                detail = %detail,
                "a database in the backup was already damaged when it was backed up"
            );
        } else {
            tracing::warn!(
                entry = %entry,
                detail = %detail,
                "a database from the backup could not be checked for damage"
            );
        }
    }
}

/// The databases to name in one prepared entry, by the names of the request.
pub(super) fn found(
    id: &str,
    preparation: &PreparedEntry,
    labels: &ScopedPaths,
    restored: bool,
) -> Vec<DamagedDatabase> {
    let named = preparation.database_findings.iter().map(|(path, finding)| {
        let (entry, path) = labels.item(id, path);
        let database = DamagedDatabase::new(entry, path, finding, restored);
        // Written before anything is installed, so a crash can't lose it.
        database.log();
        database
    });
    named.collect()
}

pub(super) fn add_to(result: &mut Value, damaged: &[DamagedDatabase]) {
    if !damaged.is_empty() {
        result["damaged"] = json!(damaged);
    }
}

/// Render rows from a finished restore result or the committed entries of a
/// recovered job. Leave the original unchanged for storage and cancel replies.
pub(crate) fn add_restored_causes(original: &Value, enriched: &mut Option<Value>) {
    if let Some(rows) = original.get("damaged").and_then(Value::as_array) {
        for (index, row) in rows.iter().enumerate() {
            if let Some(cause) = DamagedDatabase::deserialize(row)
                .ok()
                .and_then(|database| database.reply_cause(true))
            {
                enriched.get_or_insert_with(|| original.clone())["damaged"][index]["causes"] =
                    json!([cause]);
            }
        }
    }
}

pub(super) fn refusal(damaged: &[DamagedDatabase]) -> Refusal {
    let sentences: Vec<_> = damaged
        .iter()
        .map(|database| database.sentence.as_str())
        .collect();
    let message = json!({"message": sentences.join(" "), "damaged": damaged});
    (REFUSED.into(), message.to_string())
}

/// Whether the caller takes damaged databases. Only a private restore refuses
/// them, so the parameter means nothing elsewhere and is refused there.
pub(super) fn allowed(params: &Value, private: bool) -> Result<bool, Refusal> {
    let invalid = |message: &str| ("invalid_request".into(), message.into());
    match params.get("allowDamaged") {
        None => Ok(false),
        Some(_) if !private => Err(invalid("allowDamaged requires privateTarget")),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| invalid("allowDamaged must be a boolean")),
    }
}
