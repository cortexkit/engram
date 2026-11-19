//! Pure pointer edits for upgrading the old user settings document. The JSONC
//! editor, not the converter, will preserve comments and replace the file.

use serde_json::{json, Value};
use subc_client_rs::config::{LayerValue, ValidationContext};
use subc_protocol::config::Layer;

use super::{parse_effective, schema};

#[derive(Debug, PartialEq)]
pub(super) enum Edit {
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
            reason = "the edit contract supports renames; current legacy keys need only sets and removals"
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
    let mut new_restore_shape = false;
    if let Some(kinds) = old.get("restoreKinds") {
        match kinds {
            Value::Object(map) => {
                let value = Value::Array(map.iter().map(|(kind, participants)| {
                    json!({"kind":kind, "participants":participants})
                }).collect());
                candidate.insert("restoreKinds".into(), value.clone());
                edits.push(Edit::Set {
                    pointer: "/restoreKinds".into(),
                    value,
                });
            }
            Value::Array(_) => new_restore_shape = true,
            _ => return Err(Unrecognized),
        }
    }
    for key in ["jwtPath", "workspaceRoots"] {
        if candidate.remove(key).is_some() {
            // The previous format never accepted the array together with a
            // retired key; do not guess what to do with a hybrid document.
            if new_restore_shape {
                return Err(Unrecognized);
            }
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
