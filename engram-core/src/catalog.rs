//! Catalog descriptors: the fleet-wide device-local state contract,
//! parsed fail-closed.
//!
//! Every backup-eligible module ships an `engram-catalog.json`. Engram
//! never guesses: absence of a descriptor, an unknown schema version,
//! an unknown class, or an unknown capture mechanism all mean the
//! module is skipped with a loud status — never a best-effort walk.
//!
//! A `page-db` entry may also name tables whose rows engram must not back up,
//! with `"exclude_tables": ["table", ...]`. Capture then backs the database up
//! as a normal SQLite file in which those tables (and every index on them)
//! are empty; a restore needs no extra step. Engram resolves each table's
//! b-trees from the captured snapshot's own schema every time, so an index a
//! module adds later is emptied with its table. A table that cannot be emptied
//! safely (a kept table's foreign key points into it, a virtual or internal
//! table, a name the database does not hold, an auto_vacuum database, or
//! reserved page bytes in use) stops only that entry's capture: the entry is
//! skipped with a named reason and its last good copy is carried forward.
//! Triggers that cross between excluded and kept tables are reported as
//! warnings, not refused.
//!
//! A portable `filetree` entry whose folder people and agents fill with
//! whatever they like declares `"filled_by_people": true`. The module then
//! doesn't decide what lies in the folder, so nothing in it may cost another
//! entry its backup:
//!
//! - It is captured after everything else and only takes the room that is left
//!   under the object limit and on this computer's disk. Small files come first,
//!   then the large ones from the smallest to the largest. Files that don't fit
//!   are left out. If not even the small files fit, nothing new is taken and the
//!   last copy stays if it fits.
//! - Of files that a computer that ignores case can't tell apart, only the first
//!   in byte order is backed up. In any other folder one such pair sets the
//!   whole entry aside.
//! - A file that can't be read is left out alone, and links are reported.
//!
//! The backup's report names the files that were left out. Don't declare it for
//! data that is only useful as a whole. It is refused on every other class and
//! mechanism. An older engram ignores it and treats the entry like any other
//! folder.
//!
//! Capture ignores entry keys it does not know, so a misspelled key (for
//! example `excludeTables` for `exclude_tables`) silently does nothing. For
//! `exclude_tables` that means every table is backed up. The catalog
//! pre-flight (`catalog_check`) therefore warns about every unknown entry key
//! ([`unknown_entry_keys`]).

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
    Excluded,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureMechanism {
    /// SQLite backup API on the whole file (single-class PORTABLE DBs).
    WholeDb,
    /// Pager-mediated SQLite page capture with page dedup and slab packing.
    PageDb,
    /// Module-owned `engram.export` op (mixed-class stores).
    OwnerExport,
    /// File-level capture for portable entries.
    Filetree,
    /// Append-only log stream with a cursor.
    LogStream,
}

/// Requested timing for a capture mechanism within a fleet generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureOrder {
    /// Start this filetree entry only after every WholeDb and PageDb source has
    /// finished being read for the generation.
    AfterDatabases,
}

impl CaptureMechanism {
    /// Whether a capture path for this mechanism EXISTS.
    ///
    /// Two of the five declared mechanisms have no implementation
    /// anywhere in the workspace — not behind a feature flag, not in
    /// another crate. A descriptor may declare them, `plan` validates
    /// and includes them, and `capture_filetrees` then records a skip.
    /// So a planned entry is NOT evidence that anything is captured.
    ///
    /// This exists because that gap was invisible from every surface an
    /// operator can read: a module declaring only unimplemented
    /// mechanisms reports exactly like one whose data is fully captured.
    /// The most available signal read as confirmation, which is worse
    /// than reporting nothing — a check written against it manufactures
    /// the confidence it was meant to establish.
    ///
    /// Exhaustive on purpose: a new mechanism must decide its answer
    /// here rather than inheriting one from a `_` arm.
    pub fn is_implemented(self) -> bool {
        match self {
            CaptureMechanism::WholeDb | CaptureMechanism::PageDb | CaptureMechanism::Filetree => {
                true
            }
            CaptureMechanism::OwnerExport | CaptureMechanism::LogStream => false,
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CursorAuthority {
    /// Byte offsets are authoritative (default).
    #[default]
    Offset,
    /// Record seq is authoritative; offsets are hints. Owners with
    /// torn-tail/truncation-on-open semantics must declare this.
    Seq,
}

/// How capture coexists with the store's writer (whole-db entries).
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WriterInteraction {
    /// Capture runs against the live DB (safe under WAL; the backup
    /// API never takes the writer lock). The default.
    #[default]
    BackupApiLive,
    /// The owner module must be asked to pause writes first.
    QuiesceRequired,
    /// Capture holds a pager read transaction. WAL writers can continue, but
    /// checkpoint progress waits until the page sweep releases its read mark.
    ReadTransactionLive,
    /// No interaction concern declared (non-DB mechanisms).
    None,
}

/// Typed root a portable entry's path resolves against. Paths are
/// NEVER absolute; the root enum is what makes entry ids durable
/// across machines and env-configured locations.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EntryRoot {
    /// The module's daemon-resolved data dir (default).
    #[default]
    Data,
    /// The user's configuration directory. The `engram/settings` entry
    /// backs up its CortexKit folder on behalf of all modules.
    ConfigHome,
    /// An engram-discovered workspace root. The index is capture-local; stable
    /// root names live in entry IDs, never absolute paths in manifests.
    #[serde(skip)]
    Workspace(usize),
}

/// A module-op contract reference: `{ "op": "engram.export", "version": 1 }`.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct OpContract {
    pub op: String,
    pub version: u32,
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
    /// Why the owner assigned this class; mandatory for deliberate exclusions.
    #[serde(default)]
    pub reason: Option<String>,
    /// How a portable entry is captured. Required for `portable` (planning
    /// refuses a portable entry without one, naming the entry id). Optional for
    /// the classes that are never captured (`device-local`, `rebuild`,
    /// `excluded`): nothing is read for them. On a device-local or rebuild
    /// entry, `filetree` still lists its path for symlink reporting; an
    /// excluded entry's path is listed whatever the mechanism. Owners declaring
    /// a secrets folder as excluded need not invent a capture method.
    #[serde(default)]
    pub mechanism: Option<CaptureMechanism>,
    /// Root-relative path of the entry's data (file or directory).
    /// OPTIONAL for owner-export entries (capture calls the op; no
    /// path exists) and for device-local/rebuild entries (their path
    /// is exclusion documentation, not a capture instruction).
    /// Deliberately excluded entries must name a path so drift can be detected.
    #[serde(default)]
    pub path: Option<String>,
    /// Which typed root `path` resolves against.
    #[serde(default)]
    pub root: EntryRoot,
    #[serde(default)]
    pub cursor_authority: CursorAuthority,
    #[serde(default)]
    pub writer_interaction: WriterInteraction,
    /// Export/import op contract, required for OwnerExport.
    #[serde(default)]
    pub export_contract: Option<OpContract>,
    /// Post-restore validation op, optional for any portable entry.
    #[serde(default)]
    pub validate_hook: Option<OpContract>,
    /// `page-db` only: tables whose rows are never backed up. The restored
    /// database holds these tables (and every index on them) empty but
    /// otherwise intact, so the module can keep writing to them. Each name
    /// must be a plain SQLite identifier (letters, digits and underscores,
    /// not starting with a digit), named once; names compare ASCII
    /// case-insensitively, as SQLite compares them. Absent means every table
    /// is backed up; an empty list is refused, since it is more likely a
    /// mistake than a request.
    #[serde(default)]
    pub exclude_tables: Option<Vec<String>>,
    /// Optional capture timing. `after_databases` is supported only for a
    /// captured filetree entry and runs after every WholeDb and PageDb entry.
    #[serde(default, deserialize_with = "deserialize_capture")]
    pub capture: Option<String>,
    /// Portable `filetree` only: people and agents put into this folder what
    /// they like. It takes the room that all other entries leave, and single
    /// files that can't be backed up are left out instead of the folder.
    #[serde(default)]
    pub filled_by_people: bool,
    /// Every key this build does not know, by name. Capture ignores them, as
    /// it always has; the catalog pre-flight warns about each one, because a
    /// misspelled key is otherwise invisible.
    #[serde(flatten)]
    pub unknown_keys: BTreeMap<String, serde_json::Value>,
}

fn deserialize_capture<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(value) => Ok(Some(value)),
        _ => Err(<D::Error as serde::de::Error>::custom(
            "capture must be a string; expected \"after_databases\"",
        )),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CatalogError {
    /// Unknown schema version: fail-closed skip with a loud status.
    UnsupportedSchema(u32),
    Malformed(String),
    /// Entry ownership must be recoverable from the ID without a descriptor.
    InvalidEntryOwner {
        entry_id: String,
        module_id: String,
    },
    /// Engram supplies repo entries itself; module catalogs cannot claim them.
    ReservedModuleId(String),
    /// Path escapes the declared root (absolute, `..`, or empty).
    PathEscape(String),
    /// OwnerExport entry without an export contract version.
    MissingExportContract(String),
    /// A PORTABLE entry that declares no capture mechanism.
    MissingMechanism(String),
    MissingExclusionReason(String),
    /// A PORTABLE entry ID cannot derive a canonical restore filesystem key.
    InvalidPortableEntryId(String),
    /// Two PORTABLE entry IDs derive restore filesystem keys that compare equal.
    PortableEntryIdCollision {
        key: String,
        first: String,
        second: String,
    },
    /// An entry's `exclude_tables` is invalid: declared on a mechanism other
    /// than page-db, empty, holding a duplicate, or naming something that is
    /// not a plain SQLite identifier.
    InvalidExcludeTables {
        entry_id: String,
        reason: String,
    },
    /// An entry's `capture` value is unknown or is not valid for its class and
    /// mechanism.
    InvalidCapture {
        entry_id: String,
        reason: String,
    },
    /// `filled_by_people` on an entry that isn't a captured folder.
    InvalidFilledByPeople {
        entry_id: String,
        reason: String,
    },
}

/// A walkable capture plan: portable entries have validated root-relative
/// paths; non-portable entries remain visible in status but are not captured.
#[derive(Debug)]
pub struct CapturePlan {
    pub module_id: String,
    pub include: Vec<PlannedEntry>,
    /// Wholly captured file contents that must match the bytes that approved
    /// their capture. Used for the list that opted a plain project folder in.
    pub approved_file_digests: BTreeMap<String, [u8; 32]>,
    pub excluded: BTreeMap<String, Exclusion>,
    /// Valid declared non-portable paths. Filetrees prune these from their
    /// descendants; diagnostics also check for excluded sources and links.
    pub excluded_filetrees: Vec<ExcludedFiletree>,
    /// What the lists of all modules keep out of the settings folder. Only the plan
    /// that backs up this folder has any
    /// ([`share_settings_exclusions`](crate::staging::share_settings_exclusions)).
    pub settings_exclusions: crate::staging::SettingsExclusions,
    /// Local restore scratch directories attributed to this computer's journal.
    pub restore_scratch_dirs: std::sync::Arc<std::collections::BTreeSet<PathBuf>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Exclusion {
    pub class: Class,
    pub reason: Option<String>,
}

#[derive(Debug)]
pub struct ExcludedFiletree {
    pub entry_id: String,
    pub class: Class,
    /// `None` when the non-captured entry declared no mechanism.
    pub mechanism: Option<CaptureMechanism>,
    pub rel_path: PathBuf,
    pub root: EntryRoot,
}

#[derive(Debug)]
pub struct PlannedEntry {
    pub entry_id: String,
    pub mechanism: CaptureMechanism,
    pub reason: Option<String>,
    /// Empty for owner-export entries (capture calls the op).
    pub rel_path: PathBuf,
    pub root: EntryRoot,
    pub cursor_authority: CursorAuthority,
    pub writer_interaction: WriterInteraction,
    pub export_contract: Option<OpContract>,
    pub validate_hook: Option<OpContract>,
    /// Tables a page-db capture empties in the backed-up image (see
    /// `EntryDecl::exclude_tables`); empty for every other entry.
    pub exclude_tables: Vec<String>,
    /// Requested timing for a captured filetree entry.
    pub capture: Option<CaptureOrder>,
    /// People fill this folder (see `EntryDecl::filled_by_people`). Only ever
    /// true for a filetree entry.
    pub filled_by_people: bool,
}

/// Parse and validate a descriptor into a capture plan (fail-closed).
pub fn plan(json: &str) -> Result<CapturePlan, CatalogError> {
    let d: Descriptor =
        serde_json::from_str(json).map_err(|e| CatalogError::Malformed(e.to_string()))?;
    if !SUPPORTED_SCHEMA.contains(&d.schema_version) {
        return Err(CatalogError::UnsupportedSchema(d.schema_version));
    }
    if d.module_id == "repo" {
        return Err(CatalogError::ReservedModuleId(d.module_id));
    }
    let owner_prefix = format!("{}/", d.module_id);
    let mut include = Vec::new();
    let mut excluded = BTreeMap::new();
    let mut excluded_filetrees = Vec::new();
    let mut entry_ids = BTreeMap::new();
    for e in d.entries {
        if e.entry_id
            .strip_prefix(&owner_prefix)
            .is_none_or(str::is_empty)
        {
            return Err(CatalogError::InvalidEntryOwner {
                entry_id: e.entry_id,
                module_id: d.module_id,
            });
        }
        if entry_ids
            .insert(e.entry_id.clone(), e.class)
            .is_some_and(|prior| prior != Class::Portable || e.class != Class::Portable)
        {
            return Err(CatalogError::Malformed(format!(
                "duplicate entry id: {}",
                e.entry_id
            )));
        }
        if e.class == Class::Portable
            && e.mechanism == Some(CaptureMechanism::PageDb)
            && e.writer_interaction != WriterInteraction::ReadTransactionLive
        {
            return Err(CatalogError::Malformed(format!(
                "{}: page-db requires writer-interaction=read-transaction-live",
                e.entry_id
            )));
        }
        validate_exclude_tables(&e)?;
        let capture = validate_capture(&e)?;
        if e.filled_by_people
            && (e.class, e.mechanism) != (Class::Portable, Some(CaptureMechanism::Filetree))
        {
            return Err(CatalogError::InvalidFilledByPeople {
                entry_id: e.entry_id,
                reason: "filled_by_people is only valid on portable filetree entries, whose files \
                         can be left out one by one"
                    .into(),
            });
        }
        match e.class {
            Class::Portable => {
                let Some(mechanism) = e.mechanism else {
                    return Err(CatalogError::MissingMechanism(e.entry_id));
                };
                if mechanism == CaptureMechanism::OwnerExport && e.export_contract.is_none() {
                    return Err(CatalogError::MissingExportContract(e.entry_id));
                }
                // Owner-export entries need no path (capture calls the
                // op); every other portable mechanism does.
                let rel = match (&e.path, mechanism) {
                    (None, CaptureMechanism::OwnerExport) => PathBuf::new(),
                    (None, _) => {
                        return Err(CatalogError::Malformed(format!(
                            "{}: path required for this mechanism",
                            e.entry_id
                        )))
                    }
                    (Some(p), _) => {
                        validate_rel_path(p).ok_or_else(|| CatalogError::PathEscape(p.clone()))?
                    }
                };
                include.push(PlannedEntry {
                    entry_id: e.entry_id,
                    mechanism,
                    reason: e.reason,
                    rel_path: rel,
                    root: e.root,
                    cursor_authority: e.cursor_authority,
                    writer_interaction: e.writer_interaction,
                    export_contract: e.export_contract,
                    validate_hook: e.validate_hook,
                    exclude_tables: e.exclude_tables.unwrap_or_default(),
                    capture,
                    filled_by_people: e.filled_by_people,
                });
            }
            c @ (Class::DeviceLocal | Class::Rebuild | Class::Excluded) => {
                if c == Class::Excluded && e.reason.as_deref().is_none_or(|r| r.trim().is_empty()) {
                    return Err(CatalogError::MissingExclusionReason(e.entry_id));
                }
                if c == Class::Excluded && e.path.is_none() {
                    return Err(CatalogError::Malformed(format!(
                        "{}: excluded entry requires a path",
                        e.entry_id
                    )));
                }
                if let Some(path) = e.path.as_deref() {
                    // Only an excluded entry is refused for a path it
                    // cannot resolve: its path exists to detect drift.
                    // Device-local and rebuild paths are documentation
                    // that is never captured, and live descriptors use
                    // forms like "." for the module root; refusing them
                    // would fail the whole fleet capture over data nobody
                    // backs up.
                    let rel_path = match validate_rel_path(path) {
                        Some(rel_path) => Some(rel_path),
                        None if c == Class::Excluded => {
                            return Err(CatalogError::PathEscape(path.to_owned()))
                        }
                        None => None,
                    };
                    if let Some(rel_path) = rel_path {
                        excluded_filetrees.push(ExcludedFiletree {
                            entry_id: e.entry_id.clone(),
                            class: c,
                            mechanism: e.mechanism,
                            rel_path,
                            root: e.root,
                        });
                    }
                }
                excluded.insert(
                    e.entry_id,
                    Exclusion {
                        class: c,
                        reason: e.reason,
                    },
                );
            }
        }
    }
    crate::restore::validate_restore_entry_ids(include.iter().map(|entry| entry.entry_id.as_str()))
        .map_err(|error| match error {
            crate::restore::RestoreError::InvalidEntryId(entry_id) => {
                CatalogError::InvalidPortableEntryId(entry_id)
            }
            crate::restore::RestoreError::EntryKeyCollision { key, first, second } => {
                CatalogError::PortableEntryIdCollision { key, first, second }
            }
            error => CatalogError::Malformed(format!(
                "restore entry ID validation failed unexpectedly: {error:?}"
            )),
        })?;

    Ok(CapturePlan {
        module_id: d.module_id,
        include,
        approved_file_digests: BTreeMap::new(),
        excluded,
        excluded_filetrees,
        settings_exclusions: Default::default(),
        restore_scratch_dirs: Default::default(),
    })
}

/// Validate the opt-in capture timing without letting an unknown value become
/// an ignored descriptor key.
fn validate_capture(entry: &EntryDecl) -> Result<Option<CaptureOrder>, CatalogError> {
    let Some(capture) = entry.capture.as_deref() else {
        return Ok(None);
    };
    let invalid = |reason: String| CatalogError::InvalidCapture {
        entry_id: entry.entry_id.clone(),
        reason,
    };
    match capture {
        "after_databases"
            if entry.class == Class::Portable
                && entry.mechanism == Some(CaptureMechanism::Filetree) =>
        {
            Ok(Some(CaptureOrder::AfterDatabases))
        }
        "after_databases" => Err(invalid(
            "capture=after_databases is only valid on captured portable filetree entries".into(),
        )),
        other => Err(invalid(format!(
            "unknown capture value {other:?}; expected \"after_databases\""
        ))),
    }
}

/// Every (entry id, key) pair in a descriptor whose key this build does not
/// know, in descriptor order. Capture ignores such keys; the pre-flight warns
/// about them so a misspelling (which silently does nothing) is seen.
pub fn unknown_entry_keys(json: &str) -> Result<Vec<(String, String)>, CatalogError> {
    let descriptor: Descriptor =
        serde_json::from_str(json).map_err(|e| CatalogError::Malformed(e.to_string()))?;
    Ok(descriptor
        .entries
        .into_iter()
        .flat_map(|entry| {
            let entry_id = entry.entry_id;
            entry
                .unknown_keys
                .into_keys()
                .map(move |key| (entry_id.clone(), key))
        })
        .collect())
}

/// Check an entry's `exclude_tables` list, if it has one.
fn validate_exclude_tables(entry: &EntryDecl) -> Result<(), CatalogError> {
    let Some(tables) = entry.exclude_tables.as_ref() else {
        return Ok(());
    };
    let invalid = |reason: String| CatalogError::InvalidExcludeTables {
        entry_id: entry.entry_id.clone(),
        reason,
    };
    if entry.mechanism != Some(CaptureMechanism::PageDb) {
        return Err(invalid(
            "exclude_tables is only valid on page-db entries, which back a database up page by \
             page and can empty named tables in the copy"
                .into(),
        ));
    }
    if tables.is_empty() {
        return Err(invalid(
            "exclude_tables is empty; omit it to back up every table".into(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for table in tables {
        if !is_plain_identifier(table) {
            return Err(invalid(format!(
                "{table:?} is not a plain SQLite identifier (letters, digits and underscores, \
                 not starting with a digit)"
            )));
        }
        if !seen.insert(table.to_ascii_lowercase()) {
            return Err(invalid(format!(
                "{table:?} is named more than once (SQLite compares table names ignoring ASCII \
                 case)"
            )));
        }
    }
    Ok(())
}

/// A name SQLite accepts unquoted as a table name: ASCII letters, digits and
/// underscores, not starting with a digit. Quoting rules and non-ASCII names
/// are left out on purpose, so a declared name always means exactly one table.
fn is_plain_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Root-relative path rules, applied at declaration time too:
/// no absolute paths, no `..`, no empty components.
fn validate_rel_path(p: &str) -> Option<PathBuf> {
    if !crate::restore::validate_restore_path(p) {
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
mod portable_prefix_tests {
    #[test]
    fn catalog_refuses_unc_and_verbatim_prefixes_on_every_host() {
        for path in [
            "//server/share",
            "\\\\server\\share",
            "\\\\?\\C:\\tree",
            "\\\\.\\CON",
            "//?/C:/tree",
        ] {
            assert!(super::validate_rel_path(path).is_none(), "{path}");
        }
        assert_eq!(
            super::validate_rel_path("safe/tree"),
            Some("safe/tree".into())
        );
    }
}

#[cfg(test)]
mod implemented_tests {
    use super::*;

    /// The discriminator behind `backup.status`'s `capturable` count.
    ///
    /// Both arms run against ONE descriptor so the only variable is the
    /// mechanism. Without the control arm, the zero arm would also pass
    /// on a plan that was empty for an unrelated reason — a parse
    /// failure, a class exclusion — and prove nothing about mechanism
    /// implementation.
    #[test]
    fn a_planned_entry_is_not_evidence_of_a_capture_path() {
        let plan = plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/db","class":"portable","mechanism":"whole-db","path":"a.db"},
                {"entry_id":"m/pages","class":"portable","mechanism":"page-db","path":"b.db","writer_interaction":"read-transaction-live"},
                {"entry_id":"m/wal","class":"portable","mechanism":"log-stream","path":"wal"}
            ]}"#,
        )
        .expect("both entries are valid declarations");

        assert_eq!(plan.include.len(), 3, "all entries PLAN");
        assert_eq!(
            plan.include
                .iter()
                .filter(|entry| entry.mechanism.is_implemented())
                .count(),
            2,
            "whole-db and page-db have capture paths; log-stream plans, validates, \
             and is then skipped at capture"
        );

        // Check each mechanism separately so a wiring regression identifies
        // the affected mechanism rather than only changing a count.
        assert!(CaptureMechanism::WholeDb.is_implemented());
        assert!(CaptureMechanism::PageDb.is_implemented());
        assert!(CaptureMechanism::Filetree.is_implemented());
        assert!(!CaptureMechanism::OwnerExport.is_implemented());
        assert!(!CaptureMechanism::LogStream.is_implemented());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(entries: &str) -> String {
        format!(r#"{{"schema_version":1,"module_id":"thalamus","entries":[{entries}]}}"#)
    }

    #[test]
    fn entry_ids_require_the_declaring_module_and_a_nonempty_name() {
        for entry_id in ["db", "thalamus/", "thalamusx/db", "other/db"] {
            for class in ["portable", "device-local", "rebuild", "excluded"] {
                let json = base(&format!(
                    r#"{{"entry_id":"{entry_id}","class":"{class}","mechanism":"filetree","path":"state","reason":"test data"}}"#
                ));
                assert_eq!(
                    plan(&json).unwrap_err(),
                    CatalogError::InvalidEntryOwner {
                        entry_id: entry_id.into(),
                        module_id: "thalamus".into(),
                    }
                );
            }
        }
        let json = base(
            r#"{"entry_id":"thalamus/db","class":"portable","mechanism":"filetree","path":"state"}"#,
        );
        assert_eq!(plan(&json).unwrap().include[0].entry_id, "thalamus/db");
    }

    #[test]
    fn repo_module_id_is_reserved_even_without_entries() {
        for entries in [
            "",
            r#"{"entry_id":"repo/config","class":"portable","mechanism":"filetree","path":"config"}"#,
        ] {
            let json =
                format!(r#"{{"schema_version":1,"module_id":"repo","entries":[{entries}]}}"#);
            assert_eq!(
                plan(&json).unwrap_err(),
                CatalogError::ReservedModuleId("repo".into())
            );
        }
    }

    #[test]
    fn nonportable_page_db_needs_no_reader_consent() {
        for class in ["device-local", "rebuild", "excluded"] {
            let json = base(&format!(
                r#"{{"entry_id":"thalamus/db","class":"{class}","mechanism":"page-db","path":"state.db","reason":"not captured"}}"#
            ));
            assert!(plan(&json).unwrap().include.is_empty());
        }
    }

    #[test]
    fn page_db_requires_explicit_held_read_transaction_consent() {
        let missing = base(
            r#"{"entry_id":"thalamus/db","class":"portable","mechanism":"page-db","path":"state.db"}"#,
        );
        assert!(matches!(
            plan(&missing),
            Err(CatalogError::Malformed(message))
                if message.contains("page-db requires writer-interaction=read-transaction-live")
        ));
        let consented = base(
            r#"{"entry_id":"thalamus/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}"#,
        );
        let planned = plan(&consented).unwrap();
        assert_eq!(
            planned.include[0].writer_interaction,
            WriterInteraction::ReadTransactionLive
        );
        // A descriptor written before exclude_tables existed plans exactly as
        // before: nothing is excluded.
        assert!(planned.include[0].exclude_tables.is_empty());
    }

    fn page_db_entry(extra: &str) -> String {
        base(&format!(
            r#"{{"entry_id":"thalamus/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"{extra}}}"#
        ))
    }

    fn exclude_tables_refusal(json: &str) -> String {
        match plan(json) {
            Err(CatalogError::InvalidExcludeTables { entry_id, reason }) => {
                assert_eq!(entry_id, "thalamus/db");
                reason
            }
            other => panic!("expected an exclude_tables refusal, got {other:?}"),
        }
    }

    #[test]
    fn exclude_tables_plans_on_a_page_db_entry() {
        let planned = plan(&page_db_entry(
            r#","exclude_tables":["event_log","_cache2","Telemetry"]"#,
        ))
        .unwrap();
        assert_eq!(
            planned.include[0].exclude_tables,
            ["event_log", "_cache2", "Telemetry"]
        );
    }

    /// No alias: the camelCase spelling is an unknown key, which capture
    /// ignores (so nothing is excluded) and the pre-flight names.
    #[test]
    fn a_misspelled_exclude_tables_excludes_nothing_and_is_reported_as_unknown() {
        let json = page_db_entry(r#","excludeTables":["log"],"writer_interactoin":"none""#);
        let planned = plan(&json).expect("unknown keys are tolerated by capture");
        assert!(planned.include[0].exclude_tables.is_empty());
        assert_eq!(
            unknown_entry_keys(&json).unwrap(),
            [
                ("thalamus/db".to_string(), "excludeTables".to_string()),
                ("thalamus/db".to_string(), "writer_interactoin".to_string()),
            ]
        );
        assert_eq!(
            unknown_entry_keys(&page_db_entry(r#","exclude_tables":["log"]"#)).unwrap(),
            []
        );
    }

    #[test]
    fn exclude_tables_is_refused_on_every_other_mechanism() {
        for entry in [
            r#"{"entry_id":"thalamus/db","class":"portable","mechanism":"whole-db","path":"a.db","exclude_tables":["log"]}"#,
            r#"{"entry_id":"thalamus/db","class":"portable","mechanism":"filetree","path":"tree","exclude_tables":["log"]}"#,
            r#"{"entry_id":"thalamus/db","class":"device-local","path":"a.db","exclude_tables":["log"]}"#,
        ] {
            let reason = exclude_tables_refusal(&base(entry));
            assert!(reason.contains("only valid on page-db entries"), "{reason}");
        }
    }

    #[test]
    fn exclude_tables_refuses_an_empty_list_duplicates_and_non_identifiers() {
        let reason = exclude_tables_refusal(&page_db_entry(r#","exclude_tables":[]"#));
        assert!(reason.contains("is empty"), "{reason}");
        let reason =
            exclude_tables_refusal(&page_db_entry(r#","exclude_tables":["log","other","LOG"]"#));
        assert!(
            reason.contains("\"LOG\" is named more than once"),
            "{reason}"
        );
        for name in [
            "",
            "1log",
            "main.log",
            "log table",
            "\"log\"",
            "[log]",
            "lög",
            "log;",
        ] {
            let json = page_db_entry(&format!(
                r#","exclude_tables":[{}]"#,
                serde_json::to_string(name).unwrap()
            ));
            let reason = exclude_tables_refusal(&json);
            assert!(
                reason.contains("is not a plain SQLite identifier"),
                "{name:?}: {reason}"
            );
        }
    }

    #[test]
    fn after_databases_capture_is_limited_to_captured_filetrees() {
        let filetree = base(
            r#"{"entry_id":"thalamus/journal","class":"portable","mechanism":"filetree","path":"removals/journal","capture":"after_databases"}"#,
        );
        assert_eq!(
            plan(&filetree).unwrap().include[0].capture,
            Some(CaptureOrder::AfterDatabases)
        );

        for (mechanism, extra) in [
            ("whole-db", ""),
            (
                "page-db",
                r#", "writer_interaction":"read-transaction-live""#,
            ),
        ] {
            let json = base(&format!(
                r#"{{"entry_id":"thalamus/journal","class":"portable","mechanism":"{mechanism}","path":"state.db"{extra},"capture":"after_databases"}}"#
            ));
            assert!(matches!(
                plan(&json),
                Err(CatalogError::InvalidCapture { entry_id, reason })
                    if entry_id == "thalamus/journal"
                        && reason.contains("only valid on captured portable filetree entries")
            ));
        }

        let unknown = base(
            r#"{"entry_id":"thalamus/journal","class":"portable","mechanism":"filetree","path":"removals/journal","capture":"before_databases"}"#,
        );
        assert!(matches!(
            plan(&unknown),
            Err(CatalogError::InvalidCapture { entry_id, reason })
                if entry_id == "thalamus/journal"
                    && reason.contains("unknown capture value \"before_databases\"")
        ));

        let null = base(
            r#"{"entry_id":"thalamus/journal","class":"portable","mechanism":"filetree","path":"removals/journal","capture":null}"#,
        );
        assert!(matches!(
            plan(&null),
            Err(CatalogError::Malformed(reason)) if reason.contains("capture must be a string")
        ));
    }

    #[test]
    fn filled_by_people_is_limited_to_captured_filetrees() {
        let entry = |rest: &str| base(&format!(r#"{{"entry_id":"thalamus/files",{rest}}}"#));
        let folder = r#""class":"portable","mechanism":"filetree","path":"files""#;
        for (rest, expected) in [
            (folder.to_string(), false),
            (format!(r#"{folder},"filled_by_people":false"#), false),
            (format!(r#"{folder},"filled_by_people":true"#), true),
        ] {
            let json = entry(&rest);
            assert_eq!(plan(&json).unwrap().include[0].filled_by_people, expected);
            assert_eq!(unknown_entry_keys(&json).unwrap(), [], "a known key");
        }
        for rest in [
            r#""class":"portable","mechanism":"whole-db","path":"a.db""#,
            r#""class":"portable","mechanism":"page-db","path":"a.db","writer_interaction":"read-transaction-live""#,
            r#""class":"rebuild","mechanism":"filetree","path":"files""#,
            r#""class":"device-local","path":"files""#,
        ] {
            let json = entry(&format!(r#"{rest},"filled_by_people":true"#));
            assert!(
                matches!(
                    plan(&json),
                    Err(CatalogError::InvalidFilledByPeople { ref entry_id, ref reason })
                        if entry_id == "thalamus/files"
                            && reason.contains("only valid on portable filetree entries")
                ),
                "{rest}"
            );
        }
    }

    #[test]
    fn portable_planned_device_local_excluded() {
        // An owner export resolves to an operation, not a path. Test it
        // alongside device-local and rebuild entries, which are excluded.
        let json = base(
            r#"{"entry_id":"thalamus/mid","class":"portable","mechanism":"owner-export","export_contract":{"op":"engram.export","version":1},"validate_hook":{"op":"engram.validate","version":1}},
               {"entry_id":"thalamus/lease","class":"device-local","mechanism":"whole-db","path":"store.db"},
               {"entry_id":"thalamus/index","class":"rebuild","mechanism":"whole-db","path":"idx.db"}"#,
        );
        let p = plan(&json).unwrap();
        assert_eq!(p.include.len(), 1);
        assert_eq!(p.include[0].entry_id, "thalamus/mid");
        assert_eq!(p.include[0].rel_path, PathBuf::new());
        assert_eq!(
            p.include[0].export_contract,
            Some(OpContract {
                op: "engram.export".into(),
                version: 1
            })
        );
        assert_eq!(p.excluded.len(), 2);
        assert_eq!(p.excluded["thalamus/lease"].class, Class::DeviceLocal);
    }

    #[test]
    fn pathless_non_export_rejected_and_typed_roots_parse() {
        // A filetree entry without a path is malformed…
        let json = base(r#"{"entry_id":"thalamus/a","class":"portable","mechanism":"filetree"}"#);
        assert!(matches!(plan(&json), Err(CatalogError::Malformed(_))));
        // …while typed roots + writer_interaction round-trip.
        let json = base(
            r#"{"entry_id":"thalamus/cfg","class":"portable","mechanism":"filetree","path":"cortexkit","root":"config-home"},
               {"entry_id":"thalamus/db","class":"portable","mechanism":"whole-db","path":"ctx.db","writer_interaction":"backup-api-live"}"#,
        );
        let p = plan(&json).unwrap();
        assert_eq!(p.include[0].root, EntryRoot::ConfigHome);
        assert_eq!(p.include[1].root, EntryRoot::Data);
        assert_eq!(
            p.include[1].writer_interaction,
            WriterInteraction::BackupApiLive
        );
    }

    #[test]
    fn unknown_schema_fails_closed() {
        let json = r#"{"schema_version":99,"module_id":"x","entries":[]}"#;
        assert!(matches!(
            plan(json),
            Err(CatalogError::UnsupportedSchema(99))
        ));
    }

    #[test]
    fn unknown_class_fails_closed() {
        // A future class name must not silently degrade to skip-or-include.
        let json = base(
            r#"{"entry_id":"thalamus/a","class":"portable-v2","mechanism":"whole-db","path":"a.db"}"#,
        );
        assert!(matches!(plan(&json), Err(CatalogError::Malformed(_))));
    }

    #[test]
    fn path_escapes_rejected() {
        for bad in ["../up.db", "/abs/path.db", ""] {
            let json = base(&format!(
                r#"{{"entry_id":"thalamus/a","class":"portable","mechanism":"whole-db","path":"{bad}"}}"#
            ));
            assert!(
                matches!(
                    plan(&json),
                    Err(CatalogError::PathEscape(_)) | Err(CatalogError::Malformed(_))
                ),
                "path {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn duplicate_portable_entry_id_is_rejected_by_name() {
        let json = base(
            r#"{"entry_id":"thalamus/state","class":"portable","mechanism":"filetree","path":"state-a"},
               {"entry_id":"thalamus/state","class":"portable","mechanism":"filetree","path":"state-b"}"#,
        );
        assert_eq!(
            plan(&json).unwrap_err(),
            CatalogError::PortableEntryIdCollision {
                key: "thalamus_state".into(),
                first: "thalamus/state".into(),
                second: "thalamus/state".into(),
            }
        );
    }

    #[test]
    fn portable_entry_id_filesystem_folding_refuses_case_and_unicode_collisions() {
        for (first, second) in [
            ("thalamus/Case", "thalamus/case"),
            ("thalamus/caf\u{e9}", "thalamus/cafe\u{301}"),
        ] {
            let json = base(&format!(
                r#"{{"entry_id":"{first}","class":"portable","mechanism":"filetree","path":"state-a"}},
                   {{"entry_id":"{second}","class":"portable","mechanism":"filetree","path":"state-b"}}"#,
            ));
            let expected_key = crate::restore::restore_entry_key(second).unwrap();
            assert_eq!(
                plan(&json).unwrap_err(),
                CatalogError::PortableEntryIdCollision {
                    key: expected_key,
                    first: first.into(),
                    second: second.into(),
                }
            );
        }
    }

    #[test]
    fn restore_derived_entry_key_collision_is_refused_at_plan_time() {
        let json = base(
            r#"{"entry_id":"thalamus/a/b","class":"portable","mechanism":"filetree","path":"state-a"},
               {"entry_id":"thalamus/a_b","class":"portable","mechanism":"filetree","path":"state-b"}"#,
        );

        assert_eq!(
            plan(&json).unwrap_err(),
            CatalogError::PortableEntryIdCollision {
                key: "thalamus_a_b".into(),
                first: "thalamus/a/b".into(),
                second: "thalamus/a_b".into(),
            }
        );
    }

    #[test]
    fn portable_entry_ids_must_be_restore_canonical_at_plan_time() {
        for name in [".", "..", "/a", "a/", "a//b", "a/./b", r"a\b"] {
            let entry_id = format!("thalamus/{name}");
            let json = serde_json::json!({
                "schema_version": 1,
                "module_id": "thalamus",
                "entries": [{
                    "entry_id": &entry_id,
                    "class": "portable",
                    "mechanism": "filetree",
                    "path": "state",
                }],
            })
            .to_string();

            assert_eq!(
                plan(&json).unwrap_err(),
                CatalogError::InvalidPortableEntryId(entry_id.clone()),
                "unsafe restore entry ID {entry_id:?} must fail during planning"
            );
        }
        assert_eq!(
            plan(
                r#"{"schema_version":1,"module_id":"C:","entries":[
                    {"entry_id":"C:/a","class":"portable","mechanism":"filetree","path":"state"}
                ]}"#
            )
            .unwrap_err(),
            CatalogError::InvalidPortableEntryId("C:/a".into())
        );
    }

    #[test]
    fn live_entry_ids_and_prefix_neighbors_still_plan() {
        let entry_ids = [
            "broca/session-wals",
            "broca/run-index",
            "broca/leases",
            "broca/request-dumps",
            "magic-context/context-db",
            "magic-context/module-store",
            "magic-context/embedding-models",
            "magic-context/rpc",
            "a/b",
            "a/bc",
        ];
        for module_id in ["broca", "magic-context", "a"] {
            let owned_ids = entry_ids
                .iter()
                .filter(|entry_id| entry_id.starts_with(&format!("{module_id}/")))
                .copied()
                .collect::<Vec<_>>();
            let declarations = owned_ids
                .iter()
                .enumerate()
                .map(|(index, entry_id)| {
                    format!(
                        r#"{{"entry_id":"{entry_id}","class":"portable","mechanism":"filetree","path":"state-{index}"}}"#
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let json = format!(
                r#"{{"schema_version":1,"module_id":"{module_id}","entries":[{declarations}]}}"#
            );
            let capture_plan = plan(&json).unwrap();
            assert_eq!(
                capture_plan
                    .include
                    .iter()
                    .map(|entry| entry.entry_id.as_str())
                    .collect::<Vec<_>>(),
                owned_ids
            );
        }
    }

    #[test]
    fn duplicate_excluded_entry_ids_are_rejected_by_name() {
        let json = base(
            r#"{"entry_id":"thalamus/scratch","class":"device-local","mechanism":"filetree","path":"cache-a"},
               {"entry_id":"thalamus/scratch","class":"rebuild","mechanism":"filetree","path":"cache-b"}"#,
        );
        assert_eq!(
            plan(&json).unwrap_err(),
            CatalogError::Malformed("duplicate entry id: thalamus/scratch".into())
        );
    }

    #[test]
    fn unresolvable_paths_refuse_only_excluded_entries() {
        // The live `models` descriptor declares its rebuild tree as "."; a
        // refusal here fails the whole fleet capture.
        for class in ["rebuild", "device-local"] {
            let json = base(&format!(
                r#"{{"entry_id":"thalamus/blobs","class":"{class}","mechanism":"filetree","path":"."}}"#
            ));
            let plan = plan(&json).unwrap();
            assert!(plan.excluded.contains_key("thalamus/blobs"), "{class}");
            assert!(plan.excluded_filetrees.is_empty(), "{class}");
        }
        let json = base(
            r#"{"entry_id":"thalamus/scratch","class":"excluded","mechanism":"filetree","path":".","reason":"temp"}"#,
        );
        assert_eq!(
            plan(&json).unwrap_err(),
            CatalogError::PathEscape(".".into())
        );
    }

    #[test]
    fn excluded_requires_reason_and_declared_path_by_name() {
        for reason in [None, Some(""), Some("  ")] {
            let json = serde_json::json!({
                "schema_version": 1, "module_id": "thalamus",
                "entries": [{"entry_id": "thalamus/scratch", "class": "excluded",
                    "mechanism": "filetree", "path": "scratch", "reason": reason}]
            });
            assert_eq!(
                plan(&json.to_string()).unwrap_err(),
                CatalogError::MissingExclusionReason("thalamus/scratch".into())
            );
        }
        let json = base(
            r#"{"entry_id":"thalamus/scratch","class":"excluded","mechanism":"filetree","reason":"ephemeral"}"#,
        );
        assert!(
            matches!(plan(&json), Err(CatalogError::Malformed(message)) if message.contains("scratch"))
        );
    }

    #[test]
    fn excluded_and_other_class_reasons_survive_planning() {
        let json = base(
            r#"{"entry_id":"thalamus/docs","class":"portable","mechanism":"filetree","path":"docs","reason":"user documents"},
               {"entry_id":"thalamus/scratch","class":"excluded","mechanism":"filetree","path":"scratch","reason":"temporary output"},
               {"entry_id":"thalamus/lease","class":"device-local","mechanism":"filetree","reason":"bound to device"},
               {"entry_id":"thalamus/index","class":"rebuild","mechanism":"filetree","reason":"derived index"}"#,
        );
        let plan = plan(&json).unwrap();
        assert_eq!(plan.include.len(), 1);
        assert_eq!(plan.include[0].reason.as_deref(), Some("user documents"));
        assert_eq!(plan.excluded.len(), 3);
        assert_eq!(
            plan.excluded["thalamus/scratch"],
            Exclusion {
                class: Class::Excluded,
                reason: Some("temporary output".into())
            }
        );
        assert_eq!(
            plan.excluded["thalamus/lease"].reason.as_deref(),
            Some("bound to device")
        );
        assert_eq!(
            plan.excluded["thalamus/index"].reason.as_deref(),
            Some("derived index")
        );
        assert_eq!(plan.excluded_filetrees.len(), 1);
    }

    /// Non-captured classes parse without `mechanism`: nothing is ever read
    /// for them, so a capture method would be invented documentation.
    #[test]
    fn non_captured_classes_parse_without_mechanism() {
        let json = base(
            r#"{"entry_id":"thalamus/vault","class":"excluded","path":"secrets","reason":"credentials never leave the device"},
               {"entry_id":"thalamus/lease","class":"device-local","path":"lease.db"},
               {"entry_id":"thalamus/index","class":"rebuild"}"#,
        );
        let plan = plan(&json).expect("non-captured entries need no mechanism");
        assert!(plan.include.is_empty());
        assert_eq!(plan.excluded["thalamus/vault"].class, Class::Excluded);
        assert_eq!(plan.excluded["thalamus/lease"].class, Class::DeviceLocal);
        assert_eq!(plan.excluded["thalamus/index"].class, Class::Rebuild);
        // Both declared paths must stay out of any enclosing filetree, even
        // without a mechanism. Only the excluded one feeds the absence check.
        assert_eq!(plan.excluded_filetrees.len(), 2);
        for (entry, id) in plan
            .excluded_filetrees
            .iter()
            .zip(["thalamus/vault", "thalamus/lease"])
        {
            assert_eq!(entry.entry_id, id);
            assert_eq!(entry.mechanism, None);
        }
    }

    /// Declaring a mechanism on a non-captured entry keeps parsing exactly as
    /// before, so existing descriptors need no edit.
    #[test]
    fn non_captured_classes_still_accept_a_declared_mechanism() {
        let json = base(
            r#"{"entry_id":"thalamus/vault","class":"excluded","mechanism":"filetree","path":"secrets","reason":"credentials"},
               {"entry_id":"thalamus/lease","class":"device-local","mechanism":"filetree","path":"leases"}"#,
        );
        let plan = plan(&json).unwrap();
        assert_eq!(plan.excluded.len(), 2);
        let mechanisms = plan
            .excluded_filetrees
            .iter()
            .map(|entry| (entry.entry_id.as_str(), entry.mechanism))
            .collect::<Vec<_>>();
        assert_eq!(
            mechanisms,
            [
                ("thalamus/vault", Some(CaptureMechanism::Filetree)),
                ("thalamus/lease", Some(CaptureMechanism::Filetree))
            ]
        );
    }

    /// A portable entry is a capture promise: without a mechanism there is no
    /// way to keep it, so planning refuses it and names the entry.
    #[test]
    fn portable_entry_without_mechanism_is_rejected_by_name() {
        let json = base(r#"{"entry_id":"thalamus/docs","class":"portable","path":"docs"}"#);
        assert_eq!(
            plan(&json).unwrap_err(),
            CatalogError::MissingMechanism("thalamus/docs".into())
        );
    }

    #[test]
    fn owner_export_requires_contract() {
        let json = base(
            r#"{"entry_id":"thalamus/mid","class":"portable","mechanism":"owner-export","path":"store.db"}"#,
        );
        assert!(matches!(
            plan(&json),
            Err(CatalogError::MissingExportContract(_))
        ));
    }
}

#[cfg(test)]
mod regression_paths {
    use super::*;
    #[test]
    fn declaration_paths_are_canonical_on_every_host() {
        for path in ["a//b", "a\\b", "C:drive", "a/./b"] {
            assert!(validate_rel_path(path).is_none(), "{path}");
        }
    }
}
