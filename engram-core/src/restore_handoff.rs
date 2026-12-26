//! Typed `restore.json` handoff metadata and exact-id selection over an
//! already authenticated manifest root.
//!
//! A handoff folder restores whole entries of one module, each placed in its
//! own relative directory derived from its entry id by [`restore_entry_key`]
//! (the directory-name rule Engram's `restore.run` command uses when restoring
//! into a private target folder). Callers name exact entry ids: unlike an
//! interactive path selector, this check never merges duplicate requests,
//! never turns a missing id into a child path of an entry, and never
//! substitutes a different entry for one that is absent.
//!
//! Only the authenticated root table's read times are consulted
//! ([`AuthenticatedManifest::read_times`], whose keys are the table's entry
//! ids); the already authenticated manifest body is never decoded again and
//! pieces are never fetched. For a pieced manifest the item lists live in
//! index pieces that preparation loads and verifies later.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::commit::AuthenticatedManifest;
use crate::restore::{restore_entry_key, validate_restore_entry_ids, RestoreError};

/// Document identifier written in `restore.json`.
pub const RESTORE_JSON_FORMAT: &str = "engram-restore/v1";

/// The module whose only restorable handoff entry is the shared settings entry.
pub const ENGRAM_MODULE: &str = "engram";

/// The single entry that module `engram` accepts, and only on its own.
pub const ENGRAM_SETTINGS_ENTRY: &str = "engram/settings";

const REPO_PREFIX: &str = "repo/";
const MICROSECONDS_PER_MILLISECOND: u64 = 1_000;

/// The source computer a handoff descriptor describes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffComputer {
    pub name: String,
    pub machine_id: Option<String>,
}

/// One selected entry in a handoff folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffEntry {
    pub id: String,
    /// Relative entry directory name derived by [`restore_entry_key`].
    pub path: String,
    pub read_at_ms: u64,
}

/// The handoff descriptor written as `restore.json` inside a module's folder.
///
/// `restore_run`, `undo`, `to` and any per-module invocation fields are added
/// by core's later adapter from its own trusted inputs and are never emitted
/// here. Deserialization ignores unknown members so a reader passes over
/// adapter additions, but still refuses an unknown `format` value. The type
/// never carries backup keys, item paths, or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffMetadata {
    #[serde(deserialize_with = "deserialize_document_format")]
    format: String,
    pub module: String,
    /// Opaque backup identifier copied from [`HandoffRequest::run`].
    pub run: String,
    pub computer: HandoffComputer,
    pub made_at_ms: u64,
    pub this_computer: bool,
    pub entries: Vec<HandoffEntry>,
}

impl HandoffMetadata {
    /// The document identifier, always [`RESTORE_JSON_FORMAT`].
    pub fn format(&self) -> &str {
        &self.format
    }

    /// Serialize the descriptor for writing to `restore.json`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

fn deserialize_document_format<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value != RESTORE_JSON_FORMAT {
        // Never include the rejected value in the message: metadata errors
        // must stay free of untrusted strings.
        return Err(serde::de::Error::custom(
            "unsupported restore handoff format",
        ));
    }
    Ok(value)
}

/// Trusted handoff inputs for one module, supplied by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoffRequest<'a> {
    pub module: &'a str,
    /// Opaque backup identifier supplied by the caller and copied verbatim;
    /// not core's `restore_run` field.
    pub run: &'a str,
    /// Verified source computer display name; descriptive only.
    pub computer_name: &'a str,
    /// Verified source computer machine identity, if known.
    pub machine_id: Option<&'a str>,
    /// The caller's own same-computer decision.
    pub this_computer: bool,
}

/// Closed refusal set for handoff selection and metadata construction.
///
/// Variants carry no strings on purpose. A rejected requested string may name
/// an item path rather than an entry, and inputs may hold a computer name;
/// keeping payloads empty guarantees `Display` and `Debug` cannot leak item
/// paths, computer names, or file contents. [`HandoffError::code`] gives a
/// stable diagnostic code for each case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandoffError {
    /// The requested entry id list is empty.
    #[error("restore handoff selection must not be empty")]
    EmptySelection,
    /// The requested entry id list names the same id more than once.
    #[error("restore handoff selection contains a duplicate entry id")]
    DuplicateEntryId,
    /// A requested id is not a whole entry id in the authenticated table.
    #[error("requested id is not an entry in the authenticated manifest")]
    UnknownEntryId,
    /// A requested id is not an entry id itself but lies beneath one.
    #[error("requested id names a child path of an entry, not a whole entry id")]
    ChildPathOnly,
    /// A requested id is not under `{module}/` (another module or prefix lookalike).
    #[error("requested id is outside the selected module")]
    ModulePrefixMismatch,
    /// A repo entry cannot be selected into a module handoff.
    #[error("repo entries cannot be selected for a module handoff")]
    RepoEntry,
    /// Module `engram` allows only `engram/settings`, and only alone.
    #[error("the engram module handoff selection must be engram/settings alone")]
    EngramSettingsOnly,
    /// The module name itself is empty or not a plain module segment.
    #[error("handoff module name is invalid")]
    InvalidModule,
    /// A selected id cannot derive a safe portable entry directory name.
    #[error("requested entry id cannot derive a portable restore path")]
    InvalidEntryId,
    /// Two selected ids derive folder names that collide on a filesystem.
    #[error("selected entry ids derive colliding folder names")]
    FolderNameCollision,
    /// Caller claimed `this_computer` without a known, non-blank machine id.
    #[error("same-computer handoff requires a known computer machine identity")]
    ComputerIdentityMissing,
}

impl HandoffError {
    /// Stable machine-readable code for diagnostics and reports.
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptySelection => "empty_selection",
            Self::DuplicateEntryId => "duplicate_entry_id",
            Self::UnknownEntryId => "unknown_entry_id",
            Self::ChildPathOnly => "child_path_only",
            Self::ModulePrefixMismatch => "module_prefix_mismatch",
            Self::RepoEntry => "repo_entry",
            Self::EngramSettingsOnly => "engram_settings_only",
            Self::InvalidModule => "invalid_module",
            Self::InvalidEntryId => "invalid_entry_id",
            Self::FolderNameCollision => "folder_name_collision",
            Self::ComputerIdentityMissing => "computer_identity_missing",
        }
    }
}

fn valid_module_name(module: &str) -> bool {
    !module.is_empty()
        && module != "."
        && module != ".."
        && module != "repo"
        && !module.contains('/')
        && !module.contains('\\')
        && !module.contains('\0')
}

fn is_repo_entry_id(id: &str) -> bool {
    id == "repo" || id.starts_with(REPO_PREFIX)
}

fn is_single_relative_component(path: &str) -> bool {
    let mut components = Path::new(path).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

/// Validate `requested_ids` as exact whole entry ids of `module` in
/// `manifest`, returning the selected [`HandoffEntry`] values sorted by
/// ascending entry id.
///
/// Every id must be non-duplicated, start with `{module}/` (never a module
/// prefix lookalike), never be a repo entry, and equal a whole entry id in the
/// authenticated root table. A requested string that only matches a child
/// path beneath an entry is refused distinctly from an unknown id.
/// `validate_restore_entry_ids` then checks portable directory keys and
/// refuses folder-name collisions by case or Unicode form on every OS.
pub fn select_handoff_entries<S: AsRef<str>>(
    manifest: &AuthenticatedManifest,
    module: &str,
    requested_ids: &[S],
) -> Result<Vec<HandoffEntry>, HandoffError> {
    let read_times = manifest.read_times();
    select_handoff_entries_with_times(module, requested_ids, &read_times)
}

/// Shared selection check over a prebuilt `read_times` map, so callers that
/// also need whole-table timestamps build the map only once. Keys of
/// `read_times` are the authenticated table's entry ids and values their
/// signed capture stamps in microseconds.
fn select_handoff_entries_with_times<S: AsRef<str>>(
    module: &str,
    requested_ids: &[S],
    read_times: &BTreeMap<String, u64>,
) -> Result<Vec<HandoffEntry>, HandoffError> {
    if !valid_module_name(module) {
        return Err(HandoffError::InvalidModule);
    }
    if requested_ids.is_empty() {
        return Err(HandoffError::EmptySelection);
    }

    let requested: Vec<&str> = requested_ids.iter().map(|id| id.as_ref()).collect();
    let unique: BTreeSet<&str> = requested.iter().copied().collect();
    if unique.len() != requested.len() {
        return Err(HandoffError::DuplicateEntryId);
    }

    let module_prefix = format!("{module}/");
    for id in &requested {
        if is_repo_entry_id(id) {
            return Err(HandoffError::RepoEntry);
        }
        if !id.starts_with(&module_prefix) {
            return Err(HandoffError::ModulePrefixMismatch);
        }
        // Non-empty and duplicate-free, every id equal to ENGRAM_SETTINGS_ENTRY
        // already implies the list is exactly that single entry.
        if module == ENGRAM_MODULE && *id != ENGRAM_SETTINGS_ENTRY {
            return Err(HandoffError::EngramSettingsOnly);
        }
    }

    for &id in &requested {
        if read_times.contains_key(id) {
            continue;
        }
        // Match RestoreSelection's rule for naming a child of an entry: a
        // complete entry id followed by '/' and a remainder.
        let names_child = id
            .rmatch_indices('/')
            .any(|(end, _)| read_times.contains_key(&id[..end]));
        if names_child {
            return Err(HandoffError::ChildPathOnly);
        }
        return Err(HandoffError::UnknownEntryId);
    }

    validate_restore_entry_ids(requested.iter().copied()).map_err(|error| match error {
        RestoreError::EntryKeyCollision { .. } => HandoffError::FolderNameCollision,
        _ => HandoffError::InvalidEntryId,
    })?;

    let mut entries = Vec::with_capacity(unique.len());
    // BTreeSet iteration yields ascending entry-id order, matching manifest order.
    for id in unique {
        let path = restore_entry_key(id).map_err(|_| HandoffError::InvalidEntryId)?;
        if !is_single_relative_component(&path) {
            return Err(HandoffError::InvalidEntryId);
        }
        let capture_stamp = read_times
            .get(id)
            .copied()
            .ok_or(HandoffError::UnknownEntryId)?;
        entries.push(HandoffEntry {
            id: id.to_owned(),
            path,
            read_at_ms: capture_stamp / MICROSECONDS_PER_MILLISECOND,
        });
    }
    Ok(entries)
}

/// Build the typed `restore.json` descriptor for one module from `manifest`.
///
/// `read_at_ms` is each selected entry's signed `capture_stamp` in
/// microseconds divided by 1,000. A carried-forward entry — one copied into
/// this backup from an earlier backup without re-reading its files — keeps
/// the stamp of when its data was originally read, so its `read_at_ms` can be
/// older than the backup's. In backups made before carried-forward entries
/// kept their original time, the signed stamp is the backup's own; it is
/// copied unchanged either way. `made_at_ms` is the newest `capture_stamp` in
/// the whole authenticated table divided by 1,000, because the root manifest
/// has no timestamp of its own. Both times are always present and current
/// time is never consulted.
///
/// `this_computer` is emitted from `request.this_computer` unchanged and is
/// never inferred from `computer_name`, from the identity that signed the
/// backup (or how it compares to the local device), or from any other local
/// state. A caller claiming `this_computer: true` must supply a known,
/// non-blank `machine_id`; the consistency refusal never proves same-computer
/// rights on its own. Blank `machine_id` values are treated as absent and
/// serialized as `null` when `this_computer` is false.
pub fn build_handoff_metadata<S: AsRef<str>>(
    manifest: &AuthenticatedManifest,
    request: &HandoffRequest<'_>,
    requested_ids: &[S],
) -> Result<HandoffMetadata, HandoffError> {
    let read_times = manifest.read_times();
    let entries = select_handoff_entries_with_times(request.module, requested_ids, &read_times)?;

    let machine_id = request
        .machine_id
        .filter(|id| !id.trim().is_empty())
        .map(str::to_owned);
    if request.this_computer && machine_id.is_none() {
        return Err(HandoffError::ComputerIdentityMissing);
    }

    // Non-empty exact selection guarantees at least one entry in the table,
    // so the newest table stamp always exists here.
    let made_at_ms = read_times
        .values()
        .max()
        .map(|stamp| stamp / MICROSECONDS_PER_MILLISECOND)
        .ok_or(HandoffError::EmptySelection)?;

    Ok(HandoffMetadata {
        format: RESTORE_JSON_FORMAT.to_owned(),
        module: request.module.to_owned(),
        run: request.run.to_owned(),
        computer: HandoffComputer {
            name: request.computer_name.to_owned(),
            machine_id,
        },
        made_at_ms,
        this_computer: request.this_computer,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::{
        pack_index, piece_digest, verify_manifest_root_plaintext, CommitHeader, CommitRef, DataRef,
        Entry, Item, ItemKind, ObjRef, SignedCommit,
    };
    use ed25519_dalek::SigningKey;

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42; 32])
    }

    fn base_header() -> CommitHeader {
        CommitHeader {
            fmt_features: 0,
            writer_device_id: [0xD1; 16],
            writer_device_seq: 3,
            control_head: [0xC0; 32],
            parents: vec![],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        }
    }

    fn test_item(path: &str) -> Item {
        let digest = *blake3::hash(path.as_bytes()).as_bytes();
        let mut object_id = [0u8; 16];
        object_id.copy_from_slice(&digest[..16]);
        Item {
            path: path.to_owned(),
            kind: ItemKind::File,
            mode: 0o600,
            raw_len: 64,
            digest,
            data: vec![DataRef::Whole {
                obj: ObjRef {
                    object_id,
                    digest,
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 64,
                    wire_len: 128,
                    wire_b3: *blake3::hash(&object_id).as_bytes(),
                },
            }],
            symlink_target: String::new(),
        }
    }

    fn entry(id: &str, capture_stamp: u64, item_paths: &[&str]) -> Entry {
        Entry {
            entry_id: id.to_owned(),
            adapter_version: 1,
            class: 0,
            capture_stamp,
            cursor_authority: 0,
            items: item_paths.iter().map(|p| test_item(p)).collect(),
        }
    }

    /// Authenticate a synthetic root through the production verifier so tests
    /// exercise the real `AuthenticatedManifest` for both body formats.
    fn authenticated_manifest(mut entries: Vec<Entry>, pieced: bool) -> AuthenticatedManifest {
        entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
        assert!(entries.windows(2).all(|w| w[0].entry_id < w[1].entry_id));
        let key = signing_key();
        let header = base_header();
        if pieced {
            let packed = pack_index(&entries).unwrap();
            let rows: Vec<ObjRef> = packed
                .pieces
                .iter()
                .enumerate()
                .map(|(index, plaintext)| {
                    let mut object_id = [0x70; 16];
                    object_id[..4].copy_from_slice(&(index as u32).to_le_bytes());
                    ObjRef {
                        object_id,
                        digest: piece_digest(plaintext),
                        encoding_id: 1,
                        key_epoch: 0,
                        raw_len: plaintext.len() as u64,
                        wire_len: plaintext.len() as u64 + 64,
                        wire_b3: *blake3::hash(plaintext).as_bytes(),
                    }
                })
                .collect();
            let root = packed.into_root(rows).unwrap();
            let commit = SignedCommit::build_pieced(header, &entries, &root, &key).unwrap();
            let wire = commit.to_pieced_root_plaintext(&root).unwrap();
            let expected = CommitRef {
                object_id: [0x33; 16],
                commit_hash: commit.commit_hash(),
                key_epoch: 0,
                encoding_id: 1,
            };
            let manifest =
                verify_manifest_root_plaintext(&wire, &expected, None, &[key.verifying_key()])
                    .unwrap();
            assert!(matches!(manifest, AuthenticatedManifest::Pieced(_)));
            manifest
        } else {
            let commit = SignedCommit::build(header, &entries, &key).unwrap();
            let wire = commit.to_manifest_plaintext(&entries).unwrap();
            let expected = CommitRef {
                object_id: [0x44; 16],
                commit_hash: commit.commit_hash(),
                key_epoch: 0,
                encoding_id: 1,
            };
            let manifest =
                verify_manifest_root_plaintext(&wire, &expected, None, &[key.verifying_key()])
                    .unwrap();
            assert!(matches!(manifest, AuthenticatedManifest::Unpieced(_)));
            manifest
        }
    }

    fn both_manifests(entries: &[Entry]) -> [AuthenticatedManifest; 2] {
        [
            authenticated_manifest(entries.to_vec(), false),
            authenticated_manifest(entries.to_vec(), true),
        ]
    }

    fn assert_exact_json_both(
        entries: &[Entry],
        request: &HandoffRequest<'_>,
        ids: &[&str],
        expected_json: &str,
    ) {
        for manifest in both_manifests(entries) {
            let metadata = build_handoff_metadata(&manifest, request, ids).unwrap();
            assert_eq!(metadata.format(), RESTORE_JSON_FORMAT);
            let encoded = serde_json::to_string(&metadata).unwrap();
            assert_eq!(encoded, expected_json);
            assert_eq!(metadata.to_json_bytes().unwrap(), expected_json.as_bytes());
            let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            assert!(value.get("restore_run").is_none());
            assert!(value.get("undo").is_none());
            assert!(value.get("to").is_none());
            for entry_value in value["entries"].as_array().unwrap() {
                let path = entry_value["path"].as_str().unwrap();
                assert!(
                    is_single_relative_component(path),
                    "path not relative: {path}"
                );
                assert!(entry_value["read_at_ms"].as_u64().is_some());
            }
            assert!(value.get("made_at_ms").unwrap().is_u64());
        }
    }

    #[test]
    fn pins_multi_entry_module_json_for_both_formats() {
        let entries = vec![
            entry("other/unselected", 1_798_286_399_999_999, &["other.db"]),
            entry("example/store", 1_798_286_390_123_456, &["store.db"]),
            entry("example/files", 1_798_286_380_000_000, &["notes.txt"]),
        ];
        let request = HandoffRequest {
            module: "example",
            run: "01JTESTACCT00000000000000N",
            computer_name: "Study",
            machine_id: Some("01JTESTACCT00000000000000M"),
            this_computer: false,
        };
        // Deliberately request in descending order: output sorts by entry id.
        assert_exact_json_both(
            &entries,
            &request,
            &["example/store", "example/files"],
            r#"{"format":"engram-restore/v1","module":"example","run":"01JTESTACCT00000000000000N","computer":{"name":"Study","machine_id":"01JTESTACCT00000000000000M"},"made_at_ms":1798286399999,"this_computer":false,"entries":[{"id":"example/files","path":"example_files","read_at_ms":1798286380000},{"id":"example/store","path":"example_store","read_at_ms":1798286390123}]}"#,
        );
    }

    #[test]
    fn pins_carried_entry_with_older_time_json_for_both_formats() {
        let entries = vec![
            entry("example/fresh", 1_798_286_400_000_999, &["fresh.db"]),
            entry("example/carried", 1_798_200_000_987_654, &["carried.db"]),
        ];
        let request = HandoffRequest {
            module: "example",
            run: "run-carried-01",
            computer_name: "Old Laptop",
            machine_id: Some("machine-study-2"),
            this_computer: false,
        };
        assert_exact_json_both(
            &entries,
            &request,
            &["example/carried", "example/fresh"],
            r#"{"format":"engram-restore/v1","module":"example","run":"run-carried-01","computer":{"name":"Old Laptop","machine_id":"machine-study-2"},"made_at_ms":1798286400000,"this_computer":false,"entries":[{"id":"example/carried","path":"example_carried","read_at_ms":1798200000987},{"id":"example/fresh","path":"example_fresh","read_at_ms":1798286400000}]}"#,
        );

        // Backups made before carried entries kept their own time signed the
        // backup's stamp on them: copy that stamp as signed, still present.
        let legacy_stamp_entries = vec![
            entry("example/fresh", 1_798_286_400_000_999, &["fresh.db"]),
            entry("example/carried", 1_798_286_400_000_999, &["carried.db"]),
        ];
        assert_exact_json_both(
            &legacy_stamp_entries,
            &request,
            &["example/carried"],
            r#"{"format":"engram-restore/v1","module":"example","run":"run-carried-01","computer":{"name":"Old Laptop","machine_id":"machine-study-2"},"made_at_ms":1798286400000,"this_computer":false,"entries":[{"id":"example/carried","path":"example_carried","read_at_ms":1798286400000}]}"#,
        );
    }

    #[test]
    fn pins_older_selection_while_newest_is_in_another_module_json() {
        let entries = vec![
            entry("beta/newest", 9_999_999_999_999, &["b.db"]),
            entry("alpha/old", 1_000_000_000_500, &["a.db"]),
        ];
        let request = HandoffRequest {
            module: "alpha",
            run: "run-old-only",
            computer_name: "Attic",
            machine_id: Some("machine-attic"),
            this_computer: true,
        };
        assert_exact_json_both(
            &entries,
            &request,
            &["alpha/old"],
            r#"{"format":"engram-restore/v1","module":"alpha","run":"run-old-only","computer":{"name":"Attic","machine_id":"machine-attic"},"made_at_ms":9999999999,"this_computer":true,"entries":[{"id":"alpha/old","path":"alpha_old","read_at_ms":1000000000}]}"#,
        );
    }

    #[test]
    fn pins_paths_across_different_home_directories() {
        let request = HandoffRequest {
            module: "example",
            run: "01JTESTACCT00000000000000R",
            computer_name: "Studio",
            machine_id: Some("machine-studio"),
            this_computer: false,
        };
        let expected = r#"{"format":"engram-restore/v1","module":"example","run":"01JTESTACCT00000000000000R","computer":{"name":"Studio","machine_id":"machine-studio"},"made_at_ms":1798286390000,"this_computer":false,"entries":[{"id":"example/files","path":"example_files","read_at_ms":1798286390000},{"id":"example/store","path":"example_store","read_at_ms":1798286385000}]}"#;

        for item_paths in [
            &["notes.txt", "Users/ada/Library/store.db"][..],
            &["notes.txt", "home/linus/.local/store.db"][..],
        ] {
            let entries = vec![
                entry("example/store", 1_798_286_385_000_000, &item_paths[1..]),
                entry("example/files", 1_798_286_390_000_000, &item_paths[..1]),
            ];
            for manifest in both_manifests(&entries) {
                let metadata = build_handoff_metadata(
                    &manifest,
                    &request,
                    &["example/store", "example/files"],
                )
                .unwrap();
                let json = serde_json::to_string(&metadata).unwrap();
                assert_eq!(json, expected);
                assert!(!json.contains("ada"));
                assert!(!json.contains("linus"));
                assert!(!json.contains("store.db"));
            }
        }
    }

    #[test]
    fn pins_engram_settings_alone_json_for_both_formats() {
        let entries = vec![
            entry("engram/settings", 1_798_200_000_000_000, &["config.toml"]),
            entry("engram/extra", 1_798_100_000_000_000, &["extra.toml"]),
            entry("other/newer", 1_798_286_400_000_000, &["other.db"]),
        ];
        let request = HandoffRequest {
            module: ENGRAM_MODULE,
            run: "run-settings-1",
            computer_name: "Desk",
            machine_id: Some("machine-desk"),
            this_computer: false,
        };
        assert_exact_json_both(
            &entries,
            &request,
            &[ENGRAM_SETTINGS_ENTRY],
            r#"{"format":"engram-restore/v1","module":"engram","run":"run-settings-1","computer":{"name":"Desk","machine_id":"machine-desk"},"made_at_ms":1798286400000,"this_computer":false,"entries":[{"id":"engram/settings","path":"engram_settings","read_at_ms":1798200000000}]}"#,
        );
    }

    fn refusal_table() -> Vec<Entry> {
        vec![
            entry("example/store", 1_700_000_000_000_000, &["store.db"]),
            entry("example/files", 1_700_000_000_000_000, &["notes.txt"]),
            entry("engram/settings", 1_700_000_000_000_000, &["settings.json"]),
            entry("engram/other", 1_700_000_000_000_000, &["other.json"]),
            entry("repo/checkout/tree", 1_700_000_000_000_000, &["README.md"]),
            entry("m/Store", 1_700_000_000_000_000, &["a.txt"]),
            entry("m/store", 1_700_000_000_000_000, &["b.txt"]),
            entry("m/caf\u{e9}", 1_700_000_000_000_000, &["c.txt"]),
            entry("m/cafe\u{301}", 1_700_000_000_000_000, &["d.txt"]),
            entry("example/bad//key", 1_700_000_000_000_000, &["bad.txt"]),
        ]
    }

    fn base_request<'a>(module: &'a str) -> HandoffRequest<'a> {
        HandoffRequest {
            module,
            run: "run-test-selection",
            computer_name: "Test Computer",
            machine_id: Some("machine-test-1"),
            this_computer: false,
        }
    }

    #[test]
    fn refuses_each_selection_case_with_its_distinct_typed_error() {
        let table = refusal_table();
        let cases: Vec<(&str, Vec<&str>, HandoffError)> = vec![
            ("example", vec![], HandoffError::EmptySelection),
            (
                "example",
                vec!["example/store", "example/store"],
                HandoffError::DuplicateEntryId,
            ),
            (
                "example",
                vec!["example/missing"],
                HandoffError::UnknownEntryId,
            ),
            (
                "example",
                vec!["example/store/notes.txt"],
                HandoffError::ChildPathOnly,
            ),
            (
                "example",
                vec!["example/store/nested/deep.txt"],
                HandoffError::ChildPathOnly,
            ),
            (
                "example",
                vec!["example2/store"],
                HandoffError::ModulePrefixMismatch,
            ),
            (
                "example",
                vec!["example_extra/store"],
                HandoffError::ModulePrefixMismatch,
            ),
            (
                "example",
                vec!["example"],
                HandoffError::ModulePrefixMismatch,
            ),
            (
                "example",
                vec!["other/files"],
                HandoffError::ModulePrefixMismatch,
            ),
            (
                "example",
                vec!["engram/settings"],
                HandoffError::ModulePrefixMismatch,
            ),
            (
                "example",
                vec!["repo/checkout/tree"],
                HandoffError::RepoEntry,
            ),
            ("example", vec!["repo"], HandoffError::RepoEntry),
            (
                "engram",
                vec!["engram/other"],
                HandoffError::EngramSettingsOnly,
            ),
            (
                "engram",
                vec!["engram/settings2"],
                HandoffError::EngramSettingsOnly,
            ),
            (
                "engram",
                vec!["engram/settings", "engram/other"],
                HandoffError::EngramSettingsOnly,
            ),
            (
                "engram",
                vec!["engram/settings", "example/store"],
                HandoffError::ModulePrefixMismatch,
            ),
            (
                "engram",
                vec!["engrams/settings"],
                HandoffError::ModulePrefixMismatch,
            ),
            (
                "engram",
                vec!["engram/settings", "engram/settings"],
                HandoffError::DuplicateEntryId,
            ),
            (
                "m",
                vec!["m/Store", "m/store"],
                HandoffError::FolderNameCollision,
            ),
            (
                "m",
                vec!["m/caf\u{e9}", "m/cafe\u{301}"],
                HandoffError::FolderNameCollision,
            ),
            (
                "example",
                vec!["example/bad//key"],
                HandoffError::InvalidEntryId,
            ),
            ("", vec!["example/store"], HandoffError::InvalidModule),
            (
                "repo",
                vec!["repo/checkout/tree"],
                HandoffError::InvalidModule,
            ),
            (
                "exa/mple",
                vec!["exa/mple/store"],
                HandoffError::InvalidModule,
            ),
            (".", vec!["./store"], HandoffError::InvalidModule),
        ];

        let manifests = both_manifests(&table);
        for (module, ids, expected) in &cases {
            for manifest in &manifests {
                let request = base_request(module);
                let metadata_err = build_handoff_metadata(manifest, &request, ids).unwrap_err();
                assert_eq!(&metadata_err, expected, "module={module} ids={ids:?}");
                let select_err = select_handoff_entries(manifest, module, ids).unwrap_err();
                assert_eq!(&select_err, expected, "select module={module}");
            }
        }

        // `engram/settings` must also exist as a whole entry in the table.
        let no_settings = both_manifests(&[entry(
            "engram/other",
            1_700_000_000_000_000,
            &["other.json"],
        )]);
        for manifest in &no_settings {
            let request = base_request(ENGRAM_MODULE);
            assert_eq!(
                build_handoff_metadata(manifest, &request, &[ENGRAM_SETTINGS_ENTRY]).unwrap_err(),
                HandoffError::UnknownEntryId
            );
        }
    }

    #[test]
    fn child_path_check_never_shadows_exact_deeper_entry_ids() {
        let table = vec![
            entry("m/docs", 1_700_000_000_000_000, &["index", "index/page"]),
            entry("m/docs/index", 1_700_000_000_000_000, &["page"]),
            entry("m/docs/index/page", 1_700_000_000_000_000, &["body"]),
        ];
        for manifest in both_manifests(&table) {
            let selected =
                select_handoff_entries(&manifest, "m", &["m/docs/index/page", "m/docs/index"])
                    .unwrap();
            assert_eq!(
                selected.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
                vec!["m/docs/index", "m/docs/index/page"]
            );
            assert_eq!(selected[0].path, "m_docs_index");
            assert_eq!(selected[1].path, "m_docs_index_page");

            assert_eq!(
                select_handoff_entries(&manifest, "m", &["m/docs/index/page/2"]).unwrap_err(),
                HandoffError::ChildPathOnly
            );
            assert_eq!(
                select_handoff_entries(&manifest, "m", &["m/other/missing"]).unwrap_err(),
                HandoffError::UnknownEntryId
            );
        }
    }

    #[test]
    fn case_and_unicode_folder_collisions_are_refused_on_every_os() {
        // `validate_restore_entry_ids` applies Unicode canonical
        // decomposition (NFD) and case folding on every OS, not only on
        // case-insensitive filesystems.
        let entries = vec![
            entry("m/Cafe\u{301}", 1, &["a"]),
            entry("m/caf\u{e9}", 1, &["b"]),
        ];
        for manifest in both_manifests(&entries) {
            assert_eq!(
                select_handoff_entries(&manifest, "m", &["m/Cafe\u{301}", "m/caf\u{e9}"])
                    .unwrap_err(),
                HandoffError::FolderNameCollision
            );
        }
    }

    #[test]
    fn emits_caller_flag_unchanged_and_handles_absent_identity_per_rule() {
        let entries = vec![entry("example/store", 1_700_000_000_000_000, &["store.db"])];
        let manifests = both_manifests(&entries);

        for manifest in &manifests {
            // Known machine identity: caller flag emitted unchanged, never
            // recomputed from display name or machine identity comparisons.
            for caller_flag in [true, false] {
                let request = HandoffRequest {
                    module: "example",
                    run: "run-flag",
                    computer_name: "Identical Display Name",
                    machine_id: Some("machine-known-9"),
                    this_computer: caller_flag,
                };
                let meta = build_handoff_metadata(manifest, &request, &["example/store"]).unwrap();
                assert_eq!(meta.this_computer, caller_flag);
                assert_eq!(meta.computer.machine_id.as_deref(), Some("machine-known-9"));
                assert_eq!(meta.computer.name, "Identical Display Name");
            }

            // Unknown or blank identity with caller flag false: allowed,
            // identity written as null, flag still false.
            for identity in [None, Some(""), Some("  \t\n ")] {
                let request = HandoffRequest {
                    module: "example",
                    run: "run-null-machine",
                    computer_name: "NoMachine",
                    machine_id: identity,
                    this_computer: false,
                };
                let meta = build_handoff_metadata(manifest, &request, &["example/store"]).unwrap();
                assert!(!meta.this_computer);
                assert_eq!(meta.computer.machine_id, None);
                let expected = r#"{"format":"engram-restore/v1","module":"example","run":"run-null-machine","computer":{"name":"NoMachine","machine_id":null},"made_at_ms":1700000000000,"this_computer":false,"entries":[{"id":"example/store","path":"example_store","read_at_ms":1700000000000}]}"#;
                assert_eq!(serde_json::to_string(&meta).unwrap(), expected);
            }

            // Unknown or blank identity with caller flag true: typed refusal,
            // never silent masking and never same-computer rights.
            for identity in [None, Some(""), Some("  \t\n ")] {
                let request = HandoffRequest {
                    module: "example",
                    run: "run-contradiction",
                    computer_name: "NoMachine",
                    machine_id: identity,
                    this_computer: true,
                };
                assert_eq!(
                    build_handoff_metadata(manifest, &request, &["example/store"]).unwrap_err(),
                    HandoffError::ComputerIdentityMissing
                );
            }
        }
    }

    fn all_error_variants() -> [HandoffError; 11] {
        [
            HandoffError::EmptySelection,
            HandoffError::DuplicateEntryId,
            HandoffError::UnknownEntryId,
            HandoffError::ChildPathOnly,
            HandoffError::ModulePrefixMismatch,
            HandoffError::RepoEntry,
            HandoffError::EngramSettingsOnly,
            HandoffError::InvalidModule,
            HandoffError::InvalidEntryId,
            HandoffError::FolderNameCollision,
            HandoffError::ComputerIdentityMissing,
        ]
    }

    #[test]
    fn error_codes_and_messages_are_distinct_and_closed() {
        let variants = all_error_variants();
        let codes: BTreeSet<&str> = variants.iter().map(|e| e.code()).collect();
        assert_eq!(codes.len(), variants.len());
        let messages: BTreeSet<String> = variants.iter().map(|e| e.to_string()).collect();
        assert_eq!(messages.len(), variants.len());
    }

    #[test]
    fn errors_never_contain_computer_name_item_paths_or_content() {
        const COMPUTER_CANARY: &str = "ComputerNameCanary-7f2a91c4";
        const MACHINE_CANARY: &str = "MachineIdCanary-55aa8c1b";
        const ITEM_CANARY: &str = "ItemFileCanary-3b81e05d.txt";
        const CONTENT_CANARY: &str = "FileContentCanary-8c04d6a1";

        let secret_table = vec![
            entry(
                "example/store",
                1_700_000_000_000_000,
                &[ITEM_CANARY, CONTENT_CANARY],
            ),
            entry("example/bad//key", 1_700_000_000_000_000, &[ITEM_CANARY]),
            entry(
                "secret/CollideCanary",
                1_700_000_000_000_000,
                &[ITEM_CANARY],
            ),
            entry(
                "secret/collidecanary",
                1_700_000_000_000_000,
                &[ITEM_CANARY],
            ),
            entry("engram/secret", 1_700_000_000_000_000, &[ITEM_CANARY]),
        ];
        let base = HandoffRequest {
            module: "example",
            run: "run-secret-check",
            computer_name: COMPUTER_CANARY,
            machine_id: Some(MACHINE_CANARY),
            this_computer: false,
        };

        for manifest in both_manifests(&secret_table) {
            let mut errors = Vec::new();

            let empty_ids: [&str; 0] = [];
            errors.push(build_handoff_metadata(&manifest, &base, &empty_ids).unwrap_err());
            let duplicate_req_ids = [ITEM_CANARY, ITEM_CANARY].map(|c| format!("example/{c}"));
            errors.push(build_handoff_metadata(&manifest, &base, &duplicate_req_ids).unwrap_err());
            errors.push(
                build_handoff_metadata(
                    &manifest,
                    &base,
                    &[format!("example/Unknown{ITEM_CANARY}")],
                )
                .unwrap_err(),
            );
            errors.push(
                build_handoff_metadata(&manifest, &base, &[format!("example/store/{ITEM_CANARY}")])
                    .unwrap_err(),
            );
            errors.push(
                build_handoff_metadata(&manifest, &base, &[format!("example2/{ITEM_CANARY}")])
                    .unwrap_err(),
            );
            errors.push(
                build_handoff_metadata(&manifest, &base, &[format!("repo/checkout/{ITEM_CANARY}")])
                    .unwrap_err(),
            );
            errors.push(
                build_handoff_metadata(
                    &manifest,
                    &base_request_with_module(ENGRAM_MODULE, COMPUTER_CANARY, false),
                    &["engram/secret"],
                )
                .unwrap_err(),
            );
            errors.push(
                build_handoff_metadata(
                    &manifest,
                    &base_request_with_module("secret", COMPUTER_CANARY, false),
                    &["secret/CollideCanary", "secret/collidecanary"],
                )
                .unwrap_err(),
            );
            errors.push(
                build_handoff_metadata(
                    &manifest,
                    &base_request_with_module("bad/module", COMPUTER_CANARY, false),
                    &["bad/module/store"],
                )
                .unwrap_err(),
            );
            errors
                .push(build_handoff_metadata(&manifest, &base, &["example/bad//key"]).unwrap_err());
            errors.push(
                build_handoff_metadata(
                    &manifest,
                    &HandoffRequest {
                        this_computer: true,
                        machine_id: None,
                        ..base
                    },
                    &["example/store"],
                )
                .unwrap_err(),
            );

            // Every variant of the closed error enum was produced above.
            let produced: BTreeSet<&str> = errors.iter().map(|e| e.code()).collect();
            let expected_codes: BTreeSet<&str> =
                all_error_variants().iter().map(|e| e.code()).collect();
            assert_eq!(produced, expected_codes);
            assert_eq!(errors.len(), all_error_variants().len());
            for err in &errors {
                let display = err.to_string();
                let debug = format!("{err:?}");
                for secret in [
                    COMPUTER_CANARY,
                    MACHINE_CANARY,
                    ITEM_CANARY,
                    CONTENT_CANARY,
                    "ComputerNameCanary",
                    "ItemFileCanary",
                    "CollideCanary",
                ] {
                    assert!(
                        !display.contains(secret),
                        "Display leaked {secret}: {display}"
                    );
                    assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
                    assert!(!err.code().contains(secret));
                }
            }

            // Unknown format errors from deserialization also drop the value.
            let mut value = serde_json::to_value(
                build_handoff_metadata(&manifest, &base, &["example/store"]).unwrap(),
            )
            .unwrap();
            value["format"] = serde_json::Value::String(CONTENT_CANARY.to_owned());
            let ser_err = serde_json::from_value::<HandoffMetadata>(value).unwrap_err();
            assert!(!ser_err.to_string().contains(CONTENT_CANARY));
        }
    }

    fn base_request_with_module<'a>(
        module: &'a str,
        computer_name: &'a str,
        this_computer: bool,
    ) -> HandoffRequest<'a> {
        HandoffRequest {
            module,
            run: "run-canary",
            computer_name,
            machine_id: None,
            this_computer,
        }
    }

    #[test]
    fn metadata_holds_no_item_paths_and_ignores_adapter_fields_on_read() {
        const ITEM_CANARY: &str = "OnlyItemPathCanary-91ab2c.txt";
        const CONTENT_CANARY: &str = "ContentBytesCanary-42de88";
        let entries = vec![entry(
            "example/store",
            1_700_000_000_123_456,
            &[ITEM_CANARY, CONTENT_CANARY],
        )];
        let request = HandoffRequest {
            module: "example",
            run: "01JRUNOPAQUE",
            computer_name: "Visible Computer Name",
            machine_id: Some("machine-visible"),
            this_computer: false,
        };
        for manifest in both_manifests(&entries) {
            let meta = build_handoff_metadata(&manifest, &request, &["example/store"]).unwrap();
            let json = serde_json::to_string(&meta).unwrap();
            assert!(json.contains("Visible Computer Name"));
            assert!(json.contains("01JRUNOPAQUE"));
            assert!(!json.contains(ITEM_CANARY));
            assert!(!json.contains(CONTENT_CANARY));
            assert!(!json.contains("store.db"));

            // The later core adapter adds its own fields; readers pass over
            // unknown members and re-serialize only our approved shape.
            let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
            value["restore_run"] = serde_json::json!({"anything": 1});
            value["undo"] = serde_json::Value::String("some-undo-folder".into());
            value["to"] = serde_json::Value::String("some-target-folder".into());
            let parsed: HandoffMetadata = serde_json::from_value(value).unwrap();
            assert_eq!(parsed, meta);
            assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
        }
    }
}
