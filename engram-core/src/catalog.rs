//! Catalog descriptors (design §3): the fleet-wide device-local state
//! contract, parsed fail-closed.
//!
//! Every backup-eligible module ships an `engram-catalog.json`. Engram
//! never guesses: absence of a descriptor, an unknown schema version,
//! an unknown class, or an unknown capture mechanism all mean the
//! module is skipped with a loud status — never a best-effort walk
//! (REQ-3-*, §3.4 fail-closed rule).

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Descriptor schema versions this engram build can consume.
pub const SUPPORTED_SCHEMA: &[u32] = &[1];

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    Portable,
    DeviceLocal,
    Rebuild,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureMechanism {
    /// SQLite backup API on the whole file (single-class PORTABLE DBs).
    WholeDb,
    /// Module-owned `engram.export` op (mixed-class stores).
    OwnerExport,
    /// File-level capture per §8 class rules.
    Filetree,
    /// Append-only log stream with a cursor (§8.3).
    LogStream,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CursorAuthority {
    /// Byte offsets are authoritative (default).
    #[default]
    Offset,
    /// Record seq is authoritative; offsets are hints (B2 — owners with
    /// torn-tail/truncation-on-open semantics MUST declare this).
    Seq,
}

#[derive(Debug, Deserialize)]
pub struct Descriptor {
    pub schema_version: u32,
    pub module_id: String,
    pub entries: Vec<EntryDecl>,
}

#[derive(Debug, Deserialize)]
pub struct EntryDecl {
    pub entry_id: String,
    pub class: Class,
    pub mechanism: CaptureMechanism,
    /// Root-relative path of the entry's data (file or directory).
    pub path: String,
    #[serde(default)]
    pub cursor_authority: CursorAuthority,
    /// Export/import op contract version, required for OwnerExport.
    #[serde(default)]
    pub export_contract: Option<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CatalogError {
    /// Unknown schema version: fail-closed skip + loud status (§3.4).
    UnsupportedSchema(u32),
    Malformed(String),
    /// Path escapes the declared root (absolute, `..`, or empty).
    PathEscape(String),
    /// OwnerExport entry without an export contract version.
    MissingExportContract(String),
}

/// A walkable capture plan: PORTABLE entries only, with validated
/// root-relative paths. DEVICE-LOCAL and REBUILD entries are recorded
/// as excluded (visible in status output — exclusion is honest, §13).
#[derive(Debug)]
pub struct CapturePlan {
    pub module_id: String,
    pub include: Vec<PlannedEntry>,
    pub excluded: BTreeMap<String, Class>,
}

#[derive(Debug)]
pub struct PlannedEntry {
    pub entry_id: String,
    pub mechanism: CaptureMechanism,
    pub rel_path: PathBuf,
    pub cursor_authority: CursorAuthority,
}

/// Parse and validate a descriptor into a capture plan (fail-closed).
pub fn plan(json: &str) -> Result<CapturePlan, CatalogError> {
    let d: Descriptor =
        serde_json::from_str(json).map_err(|e| CatalogError::Malformed(e.to_string()))?;
    if !SUPPORTED_SCHEMA.contains(&d.schema_version) {
        return Err(CatalogError::UnsupportedSchema(d.schema_version));
    }
    let mut include = Vec::new();
    let mut excluded = BTreeMap::new();
    for e in d.entries {
        match e.class {
            Class::Portable => {
                let rel = validate_rel_path(&e.path)
                    .ok_or_else(|| CatalogError::PathEscape(e.path.clone()))?;
                if e.mechanism == CaptureMechanism::OwnerExport && e.export_contract.is_none() {
                    return Err(CatalogError::MissingExportContract(e.entry_id));
                }
                include.push(PlannedEntry {
                    entry_id: e.entry_id,
                    mechanism: e.mechanism,
                    rel_path: rel,
                    cursor_authority: e.cursor_authority,
                });
            }
            c @ (Class::DeviceLocal | Class::Rebuild) => {
                excluded.insert(e.entry_id, c);
            }
        }
    }
    Ok(CapturePlan { module_id: d.module_id, include, excluded })
}

/// §9/F21 path rules, applied at declaration time too: root-relative,
/// no absolute paths, no `..`, no empty components.
fn validate_rel_path(p: &str) -> Option<PathBuf> {
    if p.is_empty() {
        return None;
    }
    let path = Path::new(p);
    if path.is_absolute() {
        return None;
    }
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return None,
        }
    }
    Some(path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(entries: &str) -> String {
        format!(
            r#"{{"schema_version":1,"module_id":"thalamus","entries":[{entries}]}}"#
        )
    }

    #[test]
    fn portable_planned_device_local_excluded() {
        let json = base(
            r#"{"entry_id":"mid","class":"portable","mechanism":"owner-export","path":"store.db","export_contract":1},
               {"entry_id":"lease","class":"device-local","mechanism":"whole-db","path":"store.db"},
               {"entry_id":"index","class":"rebuild","mechanism":"whole-db","path":"idx.db"}"#,
        );
        let p = plan(&json).unwrap();
        assert_eq!(p.include.len(), 1);
        assert_eq!(p.include[0].entry_id, "mid");
        assert_eq!(p.excluded.len(), 2);
        assert_eq!(p.excluded["lease"], Class::DeviceLocal);
    }

    #[test]
    fn unknown_schema_fails_closed() {
        let json = r#"{"schema_version":99,"module_id":"x","entries":[]}"#;
        assert!(matches!(plan(json), Err(CatalogError::UnsupportedSchema(99))));
    }

    #[test]
    fn unknown_class_fails_closed() {
        // A future class name must not silently degrade to skip-or-include.
        let json = base(r#"{"entry_id":"a","class":"portable-v2","mechanism":"whole-db","path":"a.db"}"#);
        assert!(matches!(plan(&json), Err(CatalogError::Malformed(_))));
    }

    #[test]
    fn path_escapes_rejected() {
        for bad in ["../up.db", "/abs/path.db", ""] {
            let json = base(&format!(
                r#"{{"entry_id":"a","class":"portable","mechanism":"whole-db","path":"{bad}"}}"#
            ));
            assert!(
                matches!(plan(&json), Err(CatalogError::PathEscape(_)) | Err(CatalogError::Malformed(_))),
                "path {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn owner_export_requires_contract() {
        let json = base(
            r#"{"entry_id":"mid","class":"portable","mechanism":"owner-export","path":"store.db"}"#,
        );
        assert!(matches!(plan(&json), Err(CatalogError::MissingExportContract(_))));
    }
}
