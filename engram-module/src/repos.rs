//! Which repos engram backs up comes from one source: a fresh answer from the
//! Entorhinal module's `enumerate` call, which lists this machine's registered
//! project folders. Engram never keeps its own copy of that list, so a folder
//! that is no longer bound can't be captured or used for original-path restore.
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

// A dot names the bound folder itself, and cannot collide with a listed path:
// the .engram parser rejects dot components.
const WHOLE_FOLDER: &str = ".";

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
    project_id: Option<String>,
    root_records: Vec<RootRecord>,
}

#[derive(Deserialize)]
struct RootRecord {
    root: PathBuf,
    identity: String,
}

pub fn bound_roots(reply: Value) -> Result<Vec<PathBuf>, String> {
    roots_from_enumeration(reply, None)
}

fn roots_from_enumeration(reply: Value, project_id: Option<&str>) -> Result<Vec<PathBuf>, String> {
    let enumeration: Enumeration = serde_json::from_value(reply).map_err(|e| e.to_string())?;
    let mut roots = Vec::new();
    for project in enumeration.projects {
        if project_id.is_some() && project.project_id.as_deref() != project_id {
            continue;
        }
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
    enumerate_roots(connection, None)
}

pub(crate) fn enumerate_project(connection: &Path, project_id: &str) -> RootReply {
    enumerate_roots(connection, Some(project_id))
}

fn enumerate_roots(connection: &Path, project_id: Option<&str>) -> RootReply {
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
    let roots = match project_id {
        Some(project_id) => roots_from_enumeration(reply, Some(project_id)),
        None => bound_roots(reply),
    };
    roots.map_err(|e| (Cause::EntorhinalMalformed, e))
}

pub struct Discovery {
    pub roots: Vec<PathBuf>,
    pub plan: CapturePlan,
    pub skips: Vec<GenerationCaptureSkip>,
    /// Bound folders that contribute nothing because they have no `.engram`
    /// list (or, in a Git checkout, no tracked one).
    pub unlisted_roots: Vec<PathBuf>,
}

/// What a bound folder without Git and without an `.engram` list contributes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlainFolders {
    /// Nothing. Backup is opt-in: only a folder's own `.engram` list puts it
    /// in the nightly backup, whether or not it is a Git checkout.
    Unlisted,
    /// The whole folder. Only a person's on-request project backup does this,
    /// so that project's files can be brought to another computer.
    WholeFolder,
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

fn filetree_entry(entry_id: String, rel_path: PathBuf, root_index: usize) -> PlannedEntry {
    PlannedEntry {
        entry_id,
        mechanism: CaptureMechanism::Filetree,
        reason: None,
        rel_path,
        root: EntryRoot::Workspace(root_index),
        cursor_authority: Default::default(),
        writer_interaction: Default::default(),
        export_contract: None,
        validate_hook: None,
        exclude_tables: Vec::new(),
        capture: None,
    }
}

fn git_program(root: &Path) -> PathBuf {
    #[cfg(test)]
    if let Some(program) = tests::fake_git_program(root) {
        return program;
    }
    PathBuf::from("git")
}

fn git_check(root: &Path, args: &[&str]) -> Result<std::process::Output, (Cause, String)> {
    Command::new(git_program(root))
        .env_clear()
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|error| {
            (
                Cause::WorkspaceUnreadable,
                format!("git {}: {error}", args[0]),
            )
        })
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

/// Plans the nightly repo backup: every bound folder's `.engram` list.
pub fn discover(result: RootReply) -> Discovery {
    discover_with(result, PlainFolders::Unlisted)
}

/// Plans a person's on-request backup of one project's folders, where a plain
/// folder without a list is captured whole.
pub fn discover_for_project(result: RootReply) -> Discovery {
    discover_with(result, PlainFolders::WholeFolder)
}

fn discover_with(result: RootReply, plain_folders: PlainFolders) -> Discovery {
    let mut discovery = Discovery {
        roots: Vec::new(),
        plan: CapturePlan {
            module_id: "engram".into(),
            include: Vec::new(),
            excluded: Default::default(),
            excluded_filetrees: Vec::new(),
        },
        skips: Vec::new(),
        unlisted_roots: Vec::new(),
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
            let git = git_check(root, &["rev-parse", "--is-inside-work-tree"])?;
            let is_git = git.status.success();
            // A failed probe is only evidence of a plain folder if Git says it
            // did not find a repository. For example, an ownership or access
            // refusal must not turn a tracked-list checkout into a full backup.
            if !is_git && !git.stderr.starts_with(b"fatal: not a git repository") {
                return Err((
                    Cause::WorkspaceUnreadable,
                    format!(
                        "checking Git checkout: {}",
                        String::from_utf8_lossy(&git.stderr).trim()
                    ),
                ));
            }
            let include = root.join(".engram");
            let Some(meta) = path_metadata(&include)? else {
                if is_git || plain_folders == PlainFolders::Unlisted {
                    discovery.unlisted_roots.push(root.clone());
                    return Ok(Vec::new());
                }
                if root.parent().is_none() {
                    return Err((
                        Cause::WorkspaceUnavailable,
                        "repo_filesystem_root_refused: a filesystem root cannot be backed up as a whole folder".into(),
                    ));
                }
                return Ok(vec![filetree_entry(
                    entry_id(root, WHOLE_FOLDER),
                    PathBuf::new(),
                    index,
                )]);
            };
            if !meta.is_file() {
                return Err((
                    Cause::RepoInvalidInclude,
                    ".engram must be a regular file".into(),
                ));
            }
            if is_git
                && !git_check(root, &["ls-files", "--error-unmatch", "--", ".engram"])?
                    .status
                    .success()
            {
                discovery.unlisted_roots.push(root.clone());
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
                entries.push(filetree_entry(entry_id, relative.into(), index));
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
    let whole_folder = parts[2] == "tree" && relative == WHOLE_FOLDER;
    if whole_folder {
        if root.parent().is_none() {
            return Err(invalid());
        }
    } else {
        let parsed = engram_core::repo_backup::parse(&relative).map_err(|_| invalid())?;
        if parsed.len() != 1 || parsed[0].path != relative {
            return Err(invalid());
        }
    }
    if (if parts[2] == "file" {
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
    let target = if whole_folder {
        root
    } else {
        root.join(relative)
    };
    path_metadata(&target).map_err(|(_, e)| ("repo_target_refused".into(), e))?;
    Ok(target)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    #[derive(Default)]
    struct TestRootConfig {
        fake_git: Option<PathBuf>,
        timeout: Option<Duration>,
    }

    static TEST_ROOTS: OnceLock<Mutex<std::collections::HashMap<PathBuf, TestRootConfig>>> =
        OnceLock::new();

    fn test_roots() -> &'static Mutex<std::collections::HashMap<PathBuf, TestRootConfig>> {
        TEST_ROOTS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
    }

    pub(super) fn fake_git_program(root: &Path) -> Option<PathBuf> {
        test_roots()
            .lock()
            .unwrap()
            .get(root)
            .and_then(|config| config.fake_git.clone())
    }

    #[allow(dead_code)]
    pub(super) fn test_probe_timeout(root: &Path) -> Option<Duration> {
        test_roots()
            .lock()
            .unwrap()
            .get(root)
            .and_then(|config| config.timeout)
    }

    pub(crate) struct FakeGitGuard {
        root: PathBuf,
    }

    impl Drop for FakeGitGuard {
        fn drop(&mut self) {
            test_roots().lock().unwrap().remove(&self.root);
        }
    }

    pub(crate) fn install_fake_git(
        root: &Path,
        program: PathBuf,
        timeout: Duration,
    ) -> FakeGitGuard {
        test_roots().lock().unwrap().insert(
            root.to_path_buf(),
            TestRootConfig {
                fake_git: Some(program),
                timeout: Some(timeout),
            },
        );
        FakeGitGuard {
            root: root.to_path_buf(),
        }
    }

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
        init_repo(&no_list, "");
        fs::remove_file(no_list.join(".engram")).unwrap();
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
    fn plain_folders_use_their_list_or_capture_the_whole_root_on_request() {
        let base = temp();
        let listed = base.join("listed");
        let whole = base.join("whole");
        fs::create_dir_all(&listed).unwrap();
        fs::create_dir_all(&whole).unwrap();
        fs::write(listed.join(".engram"), "keep # comment\n").unwrap();
        fs::write(listed.join("keep"), b"listed").unwrap();
        fs::write(listed.join("omit"), b"not listed").unwrap();

        let found = discover_for_project(Ok(vec![listed.clone(), whole.clone()]));
        assert!(found.skips.is_empty(), "{:?}", found.skips);
        assert_eq!(found.plan.include.len(), 2);
        assert_eq!(
            found.plan.include[0].entry_id,
            file_entry_id(&listed, "keep")
        );
        assert_eq!(found.plan.include[1].entry_id, entry_id(&whole, "."));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn nightly_backup_skips_a_plain_folder_without_a_list() {
        let base = temp();
        let listed = base.join("listed");
        let plain = base.join("plain");
        fs::create_dir_all(&listed).unwrap();
        fs::create_dir_all(&plain).unwrap();
        fs::write(listed.join(".engram"), "keep\n").unwrap();
        fs::write(listed.join("keep"), b"listed").unwrap();
        fs::write(plain.join("private"), b"never opted in").unwrap();

        let found = discover(Ok(vec![listed.clone(), plain.clone()]));
        assert!(found.skips.is_empty(), "{:?}", found.skips);
        let ids: Vec<_> = found
            .plan
            .include
            .iter()
            .map(|e| e.entry_id.clone())
            .collect();
        assert_eq!(ids, vec![file_entry_id(&listed, "keep")]);
        assert_eq!(found.unlisted_roots, vec![plain]);
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn whole_folder_capture_uses_the_repo_walker_and_limits() {
        use engram_core::staging::{CaptureRoots, CaptureSkipCause, Staging};
        use std::os::unix::fs::symlink;

        let base = temp();
        let root = base.join("plain-folder");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested/file"), b"whole folder bytes").unwrap();
        symlink(root.join("nested/file"), root.join("link")).unwrap();
        fs::File::create(root.join("huge"))
            .unwrap()
            .set_len(2 * 1024 * 1024 * 1024 + 1)
            .unwrap();
        let found = discover_for_project(Ok(vec![root.clone()]));
        assert!(found.skips.is_empty(), "{:?}", found.skips);
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: base.join("stage"),
        };
        let roots = CaptureRoots::data(&base).with_workspaces(&found.roots);
        assert_eq!(roots.filetree_pack_reserves(&found.plan).unwrap().len(), 1);
        let mut next = 0u128;
        let journal = staging
            .capture_filetrees_uncommitted(
                &found.plan,
                roots,
                &mut || {
                    next += 1;
                    next.to_le_bytes()
                },
                None,
            )
            .unwrap();
        let id = entry_id(&root, WHOLE_FOLDER);
        let [item] = journal.entries[&id].as_slice() else {
            panic!("expected only the small regular file");
        };
        assert_eq!(item.path, "nested/file");
        assert_eq!(item.digest, *blake3::hash(b"whole folder bytes").as_bytes());
        let reports = &journal.skip_reports[&id];
        assert!(reports.iter().any(|(cause, reason)| {
            *cause == CaptureSkipCause::NonRegularFilesystemEntry && reason.contains("link")
        }));
        assert!(reports.iter().any(|(cause, reason)| {
            *cause == CaptureSkipCause::PlainFileOverLimit && reason.contains("huge")
        }));
        fs::remove_dir_all(base).unwrap();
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
