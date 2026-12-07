//! Which repos engram backs up comes from one source: a fresh answer from the
//! Entorhinal module's `enumerate` call, which lists this machine's registered
//! project checkouts. Engram never keeps its own copy of that list, so a path
//! that is no longer a registered checkout can't be captured or restored into.
//! An invalid `.engram` declaration or a linked listed path rejects that
//! repo's whole list; missing or unrepresentable listed paths produce notes.

use engram_core::catalog::{CaptureMechanism, CapturePlan, EntryRoot, PlannedEntry};
use engram_store::{GenerationCaptureSkip, GenerationCaptureSkipCause as Cause};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
};

pub type RootReply = Result<Vec<PathBuf>, (Cause, String)>;

// Only the fields engram acts on are read; every other key in Entorhinal's
// reply is ignored, so a field it adds or drops elsewhere can't stop repo
// backup. A missing `projects` or `rootRecords` is still refused by name.
#[derive(Deserialize)]
struct Enumeration {
    projects: Vec<Project>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Project {
    root_records: Vec<RootRecord>,
}

#[derive(Deserialize)]
struct RootRecord {
    root: PathBuf,
    identity: String,
}

pub fn bound_roots(reply: Value) -> Result<Vec<PathBuf>, String> {
    let enumeration: Enumeration = serde_json::from_value(reply).map_err(|e| e.to_string())?;
    let mut roots = Vec::new();
    for project in enumeration.projects {
        for record in project.root_records {
            if !record.root.is_absolute()
                || record.root.components().any(|p| {
                    !matches!(
                        p,
                        Component::RootDir | Component::Prefix(_) | Component::Normal(_)
                    )
                })
            {
                return Err(format!(
                    "non-absolute or traversing root: {}",
                    record.root.display()
                ));
            }
            if record.identity == "bound" {
                roots.push(record.root);
            }
        }
    }
    roots.sort();
    roots.dedup();
    Ok(roots)
}

pub fn enumerate(connection: &Path) -> RootReply {
    subc_transport::connection_file::read(connection).map_err(|e| {
        (
            Cause::EntorhinalUnavailable,
            format!("read connection file: {e}"),
        )
    })?;
    let reply = crate::restore_unit::block_on_bounded(
        Duration::from_secs(5),
        crate::restore_unit::call_owner_method(
            connection,
            "entorhinal",
            subc_protocol::BindIdentity::new("engram-repo-backup", "enumerate"),
            "enumerate",
            json!({}),
        ),
    )
    .map_err(|_| (Cause::EntorhinalUnavailable, "enumerate timed out".into()))?
    .map_err(|e| (Cause::EntorhinalUnavailable, format!("{e:?}")))?
    .map_err(|e| {
        (
            Cause::EntorhinalRefused,
            format!("{}: {}", e.code, e.message),
        )
    })?;
    bound_roots(reply).map_err(|e| (Cause::EntorhinalMalformed, e))
}

pub struct Discovery {
    pub roots: Vec<PathBuf>,
    pub plan: CapturePlan,
    pub skips: Vec<GenerationCaptureSkip>,
}

fn skip(skips: &mut Vec<GenerationCaptureSkip>, id: &str, cause: Cause, reason: impl Into<String>) {
    skips.push(GenerationCaptureSkip {
        repo_limit: None,
        entry_id: id.into(),
        cause,
        reason: reason.into(),
    });
}

pub fn entry_id(root: &Path, relative: &str) -> String {
    format!(
        "repo/{}/tree/{}",
        crate::hex_bytes(root.to_string_lossy().as_bytes()),
        crate::hex_bytes(relative.as_bytes())
    )
}

pub fn file_entry_id(root: &Path, relative: &str) -> String {
    entry_id(root, relative).replacen("/tree/", "/file/", 1)
}

// Check ancestors as well as the leaf: an ordinary-looking checkout below a
// linked parent would otherwise escape the registered original-path boundary.
pub(crate) fn path_metadata(path: &Path) -> Result<Option<fs::Metadata>, (Cause, String)> {
    let mut current = PathBuf::new();
    let mut last = None;
    for part in path.components() {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if engram_core::native_paths::is_link(&meta) => {
                return Err((
                    Cause::WorkspaceSymlink,
                    format!("repo_symlink_refused: {}", current.display()),
                ))
            }
            Ok(meta) => last = Some(meta),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err((
                    Cause::WorkspaceUnreadable,
                    format!("{}: {e}", current.display()),
                ))
            }
        }
    }
    Ok(last)
}

pub fn discover(result: RootReply) -> Discovery {
    let mut discovery = Discovery {
        roots: Vec::new(),
        plan: CapturePlan {
            module_id: "engram".into(),
            include: Vec::new(),
            excluded: Default::default(),
            excluded_filetrees: Vec::new(),
        },
        skips: Vec::new(),
    };
    discovery.roots = match result {
        Ok(roots) => roots,
        Err((cause, reason)) => {
            eprintln!("engram: {}: repo backup skipped: {reason}", cause.as_str());
            skip(&mut discovery.skips, "repo", cause, reason);
            return discovery;
        }
    };
    for (index, root) in discovery.roots.iter().enumerate() {
        let id = entry_id(root, "");
        let planned = (|| -> Result<Vec<PlannedEntry>, (Cause, String)> {
            match path_metadata(root)? {
                Some(meta) if meta.is_dir() => {}
                None => {
                    return Err((
                        Cause::RepoRootMissing,
                        "registered checkout is absent; previous backups remain recoverable".into(),
                    ))
                }
                _ => {
                    return Err((
                        Cause::WorkspaceUnavailable,
                        "registered root is not a directory".into(),
                    ))
                }
            }
            let include = root.join(".engram");
            let Some(meta) = path_metadata(&include)? else {
                return Ok(Vec::new());
            };
            if !meta.is_file() {
                return Err((
                    Cause::RepoInvalidInclude,
                    ".engram must be a regular file".into(),
                ));
            }
            let tracked = Command::new("git")
                .env_clear()
                .arg("-C")
                .arg(root)
                .args(["ls-files", "--error-unmatch", "--", ".engram"])
                .output()
                .map_err(|e| {
                    (
                        Cause::WorkspaceUnreadable,
                        format!("checking tracked .engram: {e}"),
                    )
                })?;
            if !tracked.status.success() {
                return Err((
                    Cause::RepoUntrackedInclude,
                    ".engram must be tracked in git".into(),
                ));
            }
            let text = fs::read_to_string(include)
                .map_err(|e| (Cause::WorkspaceUnreadable, format!("reading .engram: {e}")))?;
            let includes = engram_core::repo_backup::parse(&text).map_err(|e| {
                (
                    Cause::RepoInvalidInclude,
                    format!("{}: line {}", e.reason.as_str(), e.line),
                )
            })?;
            let mut entries = Vec::new();
            for include in includes {
                let Some(relative) =
                    engram_core::native_paths::protocol_path(Path::new(&include.path))
                else {
                    skip(
                        &mut discovery.skips,
                        &entry_id(root, &include.path),
                        Cause::UnrepresentableItemPath,
                        format!("line {}: repo path is not representable", include.line),
                    );
                    continue;
                };
                let mut entry_id = entry_id(root, &relative);
                let Some(meta) = path_metadata(&root.join(&relative))? else {
                    skip(
                        &mut discovery.skips,
                        &entry_id,
                        Cause::RepoPathMissing,
                        format!("line {}: listed path is absent", include.line),
                    );
                    continue;
                };
                if (!meta.is_dir() && !meta.is_file()) || (include.directory && !meta.is_dir()) {
                    return Err((
                        Cause::RepoInvalidInclude,
                        format!("line {}: repo_path_type_refused", include.line),
                    ));
                }
                if meta.is_file() {
                    entry_id = file_entry_id(root, &relative);
                }
                // Duplicate or nested declarations would install overlapping
                // targets independently, so collapse them to the enclosing tree.
                if entries
                    .iter()
                    .any(|e: &PlannedEntry| Path::new(&include.path).starts_with(&e.rel_path))
                {
                    continue;
                }
                entries.retain(|e: &PlannedEntry| !e.rel_path.starts_with(&include.path));
                entries.push(PlannedEntry {
                    entry_id,
                    mechanism: CaptureMechanism::Filetree,
                    reason: None,
                    rel_path: relative.into(),
                    root: EntryRoot::Workspace(index),
                    cursor_authority: Default::default(),
                    writer_interaction: Default::default(),
                    export_contract: None,
                    validate_hook: None,
                    exclude_tables: Vec::new(),
                    capture: None,
                });
            }
            Ok(entries)
        })();
        match planned {
            Ok(entries) => discovery.plan.include.extend(entries),
            Err((cause, reason)) => skip(&mut discovery.skips, &id, cause, reason),
        }
    }
    discovery
}

pub fn original_target(id: &str, roots: &[PathBuf]) -> Result<PathBuf, (String, String)> {
    let invalid = || {
        (
            "repo_entry_invalid".into(),
            format!("cannot resolve repo entry: {id}"),
        )
    };
    let parts = id.split('/').collect::<Vec<_>>();
    if parts.len() != 4 || parts[0] != "repo" || !matches!(parts[2], "tree" | "file") {
        return Err(invalid());
    }
    let root = String::from_utf8(crate::hex_decode(parts[1]).ok_or_else(invalid)?)
        .map(PathBuf::from)
        .map_err(|_| invalid())?;
    let relative = String::from_utf8(crate::hex_decode(parts[3]).ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let parsed = engram_core::repo_backup::parse(&relative).map_err(|_| invalid())?;
    if parsed.len() != 1
        || parsed[0].path != relative
        || (if parts[2] == "file" {
            file_entry_id(&root, &relative)
        } else {
            entry_id(&root, &relative)
        }) != id
    {
        return Err(invalid());
    }
    if !roots.contains(&root) {
        return Err((
            "repo_root_not_bound".into(),
            format!(
                "{id}: original checkout is not a currently bound registered root; give targetRoot"
            ),
        ));
    }
    let target = root.join(relative);
    path_metadata(&target).map_err(|(_, e)| ("repo_target_refused".into(), e))?;
    Ok(target)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn init_repo(root: &Path, list: &str) {
        fs::create_dir_all(root).unwrap();
        assert!(Command::new("git")
            .env_clear()
            .arg("init")
            .arg("--quiet")
            .arg(root)
            .status()
            .unwrap()
            .success());
        fs::write(root.join(".engram"), list).unwrap();
        assert!(Command::new("git")
            .env_clear()
            .arg("-C")
            .arg(root)
            .args(["add", "--", ".engram"])
            .status()
            .unwrap()
            .success());
    }

    /// Creates `dir` and returns it with every symlink in its path resolved,
    /// for fixtures to build repo checkouts in. Repo backup refuses a checkout
    /// whose path passes through any symlink, and the system temp directory
    /// the fixtures live under can itself sit behind one (on macOS, /var is a
    /// link to /private/var), which would refuse every fixture checkout before
    /// the behaviour under test runs. On Windows the path is returned as it
    /// is: canonicalizing there yields `\\?\` verbatim paths, which would
    /// change every path the tests compare, and its temp directory is not
    /// reached through a link.
    pub(crate) fn unlinked_dir(dir: &Path) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        if cfg!(windows) {
            dir.to_path_buf()
        } else {
            fs::canonicalize(dir).unwrap()
        }
    }

    fn temp() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        unlinked_dir(&std::env::temp_dir().join(format!(
            "engram-repos-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )))
    }

    #[test]
    fn repo_declaration_captures_three_level_tree_with_protocol_keys() {
        use engram_core::staging::{CaptureRoots, Staging};
        let base = temp();
        let root = base.join("repo");
        init_repo(&root, "tree/\n");
        fs::create_dir_all(root.join("tree/one/two/three")).unwrap();
        fs::write(root.join("tree/one/two/three/file"), b"repo bytes").unwrap();
        let discovery = discover(Ok(vec![root.clone()]));
        assert!(discovery.skips.is_empty(), "{:?}", discovery.skips);
        let id = entry_id(&root, "tree");
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: base.join("stage"),
        };
        let mut next = 0u128;
        let journal = staging
            .capture_filetrees_uncommitted(
                &discovery.plan,
                CaptureRoots::data(&base).with_workspaces(&discovery.roots),
                &mut || {
                    next += 1;
                    next.to_le_bytes()
                },
                None,
            )
            .unwrap();
        assert!(journal.skip_reports.is_empty());
        assert_eq!(journal.entries[&id].len(), 1);
        let item = &journal.entries[&id][0];
        assert_eq!(item.path, "one/two/three/file");
        assert_eq!(item.digest, *blake3::hash(b"repo bytes").as_bytes());
        let chunk = &item.chunks[0];
        let bytes = staging.read_chunk(chunk).unwrap();
        let slice = chunk.slice.unwrap();
        assert_eq!(
            &bytes[slice.offset as usize..(slice.offset + slice.len) as usize],
            b"repo bytes"
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn repo_capture_reports_descendant_links_without_following_them() {
        use engram_core::staging::{CaptureRoots, CaptureSkipCause, Staging};
        use std::os::unix::fs::symlink;

        let base = temp();
        let root = base.join("repo");
        init_repo(&root, "docs/\n");
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs/keep"), b"kept bytes").unwrap();
        fs::write(base.join("outside"), b"not part of the checkout").unwrap();
        symlink(base.join("outside"), root.join("docs/guide")).unwrap();
        for i in 0..200 {
            let name = format!("z-{i:03}-{}", "x".repeat(100));
            symlink(base.join("outside"), root.join("docs").join(name)).unwrap();
        }
        let discovery = discover(Ok(vec![root.clone()]));
        assert!(discovery.skips.is_empty());
        let id = entry_id(&root, "docs");
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: base.join("stage"),
        };
        let journal = staging
            .capture_filetrees_uncommitted(
                &discovery.plan,
                CaptureRoots::data(&base).with_workspaces(&discovery.roots),
                &mut || [1; 16],
                None,
            )
            .unwrap();
        assert_eq!(journal.entries[&id].len(), 1);
        assert_eq!(journal.entries[&id][0].path, "keep");
        assert!(
            journal.skip_reports.get(&id).is_some_and(|reports| {
                reports.iter().any(|(cause, reason)| {
                    *cause == CaptureSkipCause::NonRegularFilesystemEntry
                        && reason.contains("guide")
                        && reason.len() <= 16 * 1024
                        && reason.contains("additional paths omitted")
                })
            }),
            "descendant link must appear in the repo entry's skips"
        );
        fs::remove_dir_all(base).unwrap();
    }

    fn assert_repo_capture_skips_root_changed_to_other_kind(was_file: bool) {
        use engram_core::staging::{CaptureRoots, CaptureSkipCause, Staging};

        let base = temp();
        let root = base.join("repo");
        init_repo(&root, "source\nkeep\n");
        fs::write(root.join("keep"), b"kept bytes").unwrap();
        let source = root.join("source");
        let id = if was_file {
            fs::write(&source, b"old file").unwrap();
            file_entry_id(&root, "source")
        } else {
            fs::create_dir(&source).unwrap();
            entry_id(&root, "source")
        };
        let discovery = discover(Ok(vec![root.clone()]));
        assert!(discovery.skips.is_empty());
        assert!(discovery
            .plan
            .include
            .iter()
            .any(|entry| entry.entry_id == id));
        if was_file {
            fs::remove_file(&source).unwrap();
            fs::create_dir(&source).unwrap();
            fs::write(source.join("child"), b"new directory data").unwrap();
        } else {
            fs::remove_dir(&source).unwrap();
            fs::write(&source, b"new file data").unwrap();
        }

        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: base.join("stage"),
        };
        let mut next = 0u128;
        let journal = staging
            .capture_filetrees_uncommitted(
                &discovery.plan,
                CaptureRoots::data(&base).with_workspaces(&discovery.roots),
                &mut || {
                    next += 1;
                    next.to_le_bytes()
                },
                None,
            )
            .unwrap();
        assert!(
            !journal.entries.contains_key(&id),
            "repo root changed kind but was still captured: {:?}",
            journal.entries[&id]
        );
        assert_eq!(journal.entries[&file_entry_id(&root, "keep")].len(), 1);
        assert!(journal.skip_reports[&id].iter().any(|(cause, reason)| {
            *cause == CaptureSkipCause::WorkspaceRootKindChanged && reason.contains("source")
        }));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn repo_capture_skips_root_changed_from_file_to_directory() {
        assert_repo_capture_skips_root_changed_to_other_kind(true);
    }

    #[test]
    fn repo_capture_skips_root_changed_from_directory_to_file() {
        assert_repo_capture_skips_root_changed_to_other_kind(false);
    }

    #[test]
    fn discovery_uses_only_bound_project_roots_with_tracked_declarations() {
        let base = temp();
        let first = base.join("first");
        let second = base.join("second");
        let unbound = base.join("unbound");
        let missing = base.join("missing");
        let no_list = base.join("no-list");
        let workspace = base.join("workspace");
        for root in [&first, &second, &unbound, &workspace] {
            init_repo(root, "docs/\nfile.txt\nabsent\n");
            fs::create_dir_all(root.join("docs")).unwrap();
            fs::write(root.join("docs/note"), "content").unwrap();
            fs::write(root.join("file.txt"), "file").unwrap();
        }
        fs::create_dir_all(&no_list).unwrap();
        let reply = json!({"generation": 12, "incarnation": "test-incarnation", "projects": [
            {"projectId": "one", "name": "First", "workspaceId": "workspace", "implicit": false,
                "roots": [first, unbound], "rootRecords": [{"root": first, "identity": "bound"}, {"root": unbound, "identity": "unbound"}]},
            {"projectId": "two", "name": "Second", "workspaceId": null, "implicit": true,
                "roots": [second, missing, no_list], "rootRecords": [{"root": second, "identity": "bound"}, {"root": missing, "identity": "bound"}, {"root": no_list, "identity": "bound"}]}
        ], "workspaces": [{"root": workspace}]});
        let discovery = discover(Ok(bound_roots(reply).unwrap()));
        let actual = discovery
            .plan
            .include
            .iter()
            .map(|e| {
                (
                    discovery.roots[match e.root {
                        EntryRoot::Workspace(i) => i,
                        _ => unreachable!(),
                    }]
                    .clone(),
                    e.rel_path.clone(),
                )
            })
            .collect::<std::collections::BTreeSet<_>>();
        let expected = [&first, &second]
            .into_iter()
            .flat_map(|root| ["docs", "file.txt"].map(|p| (root.clone(), PathBuf::from(p))))
            .collect();
        assert_eq!(
            actual, expected,
            "only bound declared project paths may be captured"
        );
        assert!(
            discovery
                .skips
                .iter()
                .any(|s| s.cause == Cause::RepoRootMissing && s.entry_id == entry_id(&missing, "")),
            "missing checkout must be reported, not erased"
        );
        assert_eq!(
            discovery
                .skips
                .iter()
                .filter(|s| s.cause == Cause::RepoPathMissing)
                .count(),
            2
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn discovery_refuses_symlinked_listed_paths_and_roots() {
        use std::os::unix::fs::symlink;
        let base = temp();
        let root = base.join("checkout");
        init_repo(&root, "safe\nlinked/note\n");
        fs::write(root.join("safe"), "keep").unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();
        fs::write(base.join("outside/note"), "outside").unwrap();
        symlink(base.join("outside"), root.join("linked")).unwrap();
        symlink(&root, base.join("linked-root")).unwrap();
        let discovery = discover(Ok(vec![root, base.join("linked-root")]));
        assert!(
            discovery.plan.include.is_empty(),
            "linked listed paths must reject the whole repo"
        );
        assert_eq!(
            discovery
                .skips
                .iter()
                .filter(|s| s.cause == Cause::WorkspaceSymlink)
                .count(),
            2
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn live_enumerate_shape_yields_only_bound_roots() {
        // Same keys and nesting as Entorhinal 0.1.27's real `enumerate` reply
        // (after the `result` envelope is removed), with invented paths. Roots
        // must be absolute, which on Windows needs a drive.
        let w = if cfg!(windows) { r"C:\w" } else { "/w" };
        let one = PathBuf::from(w).join("one");
        let odd = PathBuf::from(w).join("odd");
        let reply = json!({
            "generation": 333,
            "incarnation": "inc-1",
            "workspaces": [{"root": w}],
            "projects": [{
                "projectId": "pj-1", "name": "one", "workspaceId": null, "implicit": false,
                "refKind": "root", "lastRouteActivityMs": 5, "roots": [one, odd],
                "rootRecords": [
                    {"root": one, "identity": "bound", "approval": {}, "incarnation": "i",
                     "registrationEpoch": "e", "remotes": [], "rootKey": {}, "rootKeyMismatch": false},
                    {"root": odd, "identity": "unverifiable", "approval": {}, "incarnation": "i",
                     "registrationEpoch": "e", "remotes": [], "rootKey": {}, "rootKeyMismatch": false}
                ]
            }]
        });
        assert_eq!(bound_roots(reply).unwrap(), vec![one]);
    }

    #[test]
    fn malformed_enumeration_never_becomes_an_empty_success() {
        for reply in [
            json!({}),
            json!({"projects":[{}]}),
            json!({"projects":[{"rootRecords":[{"root":"relative/path","identity":"bound"}]}]}),
            json!({"projects":[{"rootRecords":[{"root":"/a/../b","identity":"bound"}]}]}),
        ] {
            let result = bound_roots(reply).map_err(|e| (Cause::EntorhinalMalformed, e));
            let discovery = discover(result);
            assert_eq!(discovery.skips[0].cause, Cause::EntorhinalMalformed);
        }
    }

    #[test]
    fn untracked_or_invalid_declarations_reject_only_the_repo() {
        let base = temp();
        let root = base.join("repo");
        init_repo(&root, "docs\n../secret\n");
        fs::create_dir_all(root.join("docs")).unwrap();
        let invalid = discover(Ok(vec![root.clone()]));
        assert!(invalid.plan.include.is_empty());
        assert_eq!(invalid.skips[0].cause, Cause::RepoInvalidInclude);
        assert!(invalid.skips[0].reason.contains("engram_traversal_refused"));
        assert!(Command::new("git")
            .env_clear()
            .arg("-C")
            .arg(&root)
            .args(["rm", "--quiet", "--cached", "--force", ".engram"])
            .status()
            .unwrap()
            .success());
        let untracked = discover(Ok(vec![root]));
        assert!(untracked.plan.include.is_empty());
        assert_eq!(untracked.skips[0].cause, Cause::RepoUntrackedInclude);
        fs::remove_dir_all(base).unwrap();
    }
}
