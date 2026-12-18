//! Pure pointer edits for upgrading the old user settings document. The JSONC
//! editor, not the converter, will preserve comments and replace the file.

use serde_json::Value;
use subc_client_rs::config::{LayerValue, ValidationContext};
use subc_protocol::config::Layer;

use super::{parse_effective, schema};

#[derive(Debug, PartialEq)]
pub(super) enum Edit {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the edit contract supports sets; current legacy keys need only removals"
        )
    )]
    Set {
        pointer: String,
        value: Value,
    },
    Remove {
        pointer: String,
    },
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the edit contract supports renames; current legacy keys need only removals"
        )
    )]
    Rename {
        from: String,
        to: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Unrecognized;

/// Return no edits for a valid new document. Refuse unknown or invalid content
/// before producing any edits so the editor never partially upgrades a file.
pub(super) fn convert(old: &Value) -> Result<Vec<Edit>, Unrecognized> {
    let old = old.as_object().ok_or(Unrecognized)?;
    let mut candidate = old.clone();
    let mut edits = Vec::new();
    // Settings Engram no longer reads. Whatever value an old file holds for
    // one, the value has no effect now, so it is dropped rather than judged:
    // the cloud address is built in, and restore steps are not configured.
    for key in ["jwtPath", "workspaceRoots", "workerUrl", "restoreKinds"] {
        if candidate.remove(key).is_some() {
            edits.push(Edit::Remove {
                pointer: format!("/{key}"),
            });
        }
    }
    let candidate = schema()
        .review_tuple(
            &[LayerValue::new(Layer::User, Value::Object(candidate))],
            &ValidationContext::new(crate::DEFAULT_MODULE_ID, None),
        )
        .map_err(|_| Unrecognized)?;
    parse_effective(&candidate.effective).map_err(|_| Unrecognized)?;
    Ok(edits)
}

#[cfg(test)]
mod tests;
