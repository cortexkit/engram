//! Which repos engram backs up comes from one source: a fresh answer from the
//! Agents and Projects module's `enumerate` call, which lists this machine's
//! registered project folders. Engram never keeps its own copy of that list, so a folder
//! that is no longer bound can't be captured or used for original-path restore.
//! An invalid `.engram` declaration or a linked listed path rejects that
//! repo's whole list; missing or unrepresentable listed paths produce notes.

use engram_core::catalog::{CaptureMechanism, CapturePlan, EntryRoot, PlannedEntry};
use engram_store::{GenerationCaptureSkip, GenerationCaptureSkipCause as Cause};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::{Duration, Instant},
};

pub type RootReply = Result<Vec<PathBuf>, (Cause, String)>;

// A dot names the bound folder itself, and cannot collide with a listed path:
// the .engram parser rejects dot components.
pub(crate) const WHOLE_FOLDER: &str = ".";
const INCLUDE_LIST: &str = ".engram";
const ROOT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const GIT_POLL_INTERVAL: Duration = Duration::from_millis(20);

// Only the fields Engram acts on are read; every other key in the
// reply is ignored, so adding or dropping an unused field can't stop repo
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
    let reply = crate::owner_call::block_on_bounded(
        Duration::from_secs(5),
        crate::owner_call::call_owner_method(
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

#[derive(Clone)]
enum RootProbeSuccess {
    Listed {
        entries: Vec<(String, PathBuf)>,
        approved_list: Option<[u8; 32]>,
    },
    /// `in_checkout`: a Git checkout, whose files are only backed up through
    /// a tracked list.
    NoList { in_checkout: bool },
}

#[derive(Clone)]
struct RootProbeResult {
    outcome: Result<RootProbeSuccess, (Cause, String)>,
    skips: Vec<GenerationCaptureSkip>,
    unlisted: bool,
    /// The folder can't be used, but it has no list that asks for a backup.
    no_list: bool,
}

impl RootProbeResult {
    fn failure(cause: Cause, reason: String) -> Self {
        Self {
            outcome: Err((cause, reason)),
            skips: Vec::new(),
            unlisted: false,
            no_list: false,
        }
    }
}

struct RootProbeState {
    step: String,
    result: Option<RootProbeResult>,
}

struct RootProbe {
    state: Mutex<RootProbeState>,
    ready: Condvar,
    deadline: Instant,
    timeout: Duration,
}

impl RootProbe {
    fn set_step(&self, step: impl Into<String>) {
        self.state.lock().unwrap().step = step.into();
    }

    fn finish(&self, result: RootProbeResult) {
        self.state.lock().unwrap().result = Some(result);
        self.ready.notify_all();
    }
}

// Capture, project runs and status all share this process-wide registry. A
// thread stuck in a kernel filesystem call cannot be killed, so its root's
// entry remains here until that thread returns and no caller can start a
// second probe of the same root behind it.
static ROOT_PROBES: OnceLock<Mutex<std::collections::HashMap<PathBuf, Arc<RootProbe>>>> =
    OnceLock::new();

fn root_probes() -> &'static Mutex<std::collections::HashMap<PathBuf, Arc<RootProbe>>> {
    ROOT_PROBES.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn probe_limit(timeout: Duration) -> String {
    if timeout.subsec_nanos() == 0 {
        let seconds = timeout.as_secs();
        format!("{seconds} second{}", if seconds == 1 { "" } else { "s" })
    } else {
        format!("{} milliseconds", timeout.as_millis())
    }
}

fn probe_timeout_reason(root: &Path, step: &str, timeout: Duration, in_flight: bool) -> String {
    let suffix = if in_flight {
        "; its earlier probe is still running"
    } else {
        ""
    };
    format!(
        "The project folder {} wasn't backed up because {step} did not finish within {}{suffix}",
        root.display(),
        probe_limit(timeout)
    )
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

pub(crate) fn is_implicit_list(kind: &str, relative: &str) -> bool {
    kind == "file" && relative == INCLUDE_LIST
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
        filled_by_people: false,
    }
}

fn git_program(_root: &Path) -> PathBuf {
    #[cfg(test)]
    if let Some(program) = tests::fake_git_program(_root) {
        return program;
    }
    PathBuf::from("git")
}

/// On a Mac, Git may be a stand-in that opens an installation window when it
/// starts. This is the program that tells, without a window.
fn developer_tools_check(_root: &Path) -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(program) = tests::fake_developer_tools_check(_root) {
        return Some(program);
    }
    cfg!(target_os = "macos").then(|| PathBuf::from("/usr/bin/xcode-select"))
}

/// Refuse to start Git where only its stand-in is installed. A backup runs at
/// night, so nobody would be there to answer the window.
fn require_real_git(
    root: &Path,
    deadline: Instant,
    timeout: Duration,
) -> Result<(), (Cause, String)> {
    let Some(program) = developer_tools_check(root) else {
        return Ok(());
    };
    let installed = run_bounded(
        Command::new(program).env_clear().arg("-p"),
        "xcode-select",
        root,
        deadline,
        timeout,
    )?;
    let folder = String::from_utf8_lossy(&installed.stdout);
    if installed.status.success() && Path::new(folder.trim()).is_dir() {
        return Ok(());
    }
    Err((
        Cause::GitUnavailable,
        "the Apple developer tools, which include Git, are not installed".into(),
    ))
}

/// The only variables of this process that Git gets, each by its name. Without
/// the home folder Git doesn't read the person's settings, so the folder they
/// allowed with `safe.directory`, as Git itself advises, would stay refused.
/// On Windows, Git looks for that folder in `HOMEDRIVE` and `HOMEPATH` before
/// `USERPROFILE`, and a company can put it on another drive.
/// Without `PATH` a Git outside the system's default folders isn't found.
/// Nothing else is passed on, because this process can hold secrets in its
/// environment.
const GIT_ENVIRONMENT: [&str; 6] = [
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "PATH",
];

fn git_check(
    root: &Path,
    args: &[&str],
    deadline: Instant,
    timeout: Duration,
) -> Result<std::process::Output, (Cause, String)> {
    run_bounded(
        Command::new(git_program(root))
            .env_clear()
            .envs(
                GIT_ENVIRONMENT
                    .iter()
                    .filter_map(|name| Some((name, std::env::var_os(name)?))),
            )
            .arg("-C")
            .arg(root)
            .args(args),
        &format!("git {}", args[0]),
        root,
        deadline,
        timeout,
    )
}

fn run_bounded(
    command: &mut Command,
    step: &str,
    root: &Path,
    deadline: Instant,
    timeout: Duration,
) -> Result<std::process::Output, (Cause, String)> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| (Cause::GitUnavailable, format!("{step}: {error}")))?;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                // The discovery caller may already have returned at the
                // deadline. This worker kills only the process spawned above
                // and still waits to reap it before reporting the timeout.
                let kill_error = child.kill().err();
                let reap_error = child.wait().err();
                let mut reason = probe_timeout_reason(root, step, timeout, false);
                if let Some(error) = kill_error {
                    reason.push_str(&format!("; killing Git also failed: {error}"));
                }
                if let Some(error) = reap_error {
                    reason.push_str(&format!("; reaping Git also failed: {error}"));
                }
                return Err((Cause::RepoRootUnreadable, reason));
            }
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err((
                    Cause::WorkspaceUnreadable,
                    format!("{step}: waiting for Git: {error}"),
                ));
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(GIT_POLL_INTERVAL.min(remaining));
    };
    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout).map_err(|error| {
            (
                Cause::WorkspaceUnreadable,
                format!("{step}: reading Git output: {error}"),
            )
        })?;
    }
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut stderr).map_err(|error| {
            (
                Cause::WorkspaceUnreadable,
                format!("{step}: reading Git error output: {error}"),
            )
        })?;
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

// Check ancestors as well as the leaf: an ordinary-looking checkout below a
// linked parent would otherwise escape the registered original-path boundary.
pub(crate) fn path_metadata(path: &Path) -> Result<Option<fs::Metadata>, (Cause, String)> {
    path_metadata_inside(Path::new(""), path)
}

/// The same for a path inside `root`, a folder that a person chose. Links on the
/// way to that folder are fine, for example `/home` on some Linux systems.
pub(crate) fn path_metadata_inside(
    root: &Path,
    path: &Path,
) -> Result<Option<fs::Metadata>, (Cause, String)> {
    let mut current = root.to_path_buf();
    let mut last = None;
    for part in path.strip_prefix(root).unwrap_or(path).components() {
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

/// Whether the folder or one above it holds a `.git`, as every checkout does.
/// Only then is there anything to ask Git, so a folder outside Git is backed up
/// on a computer without Git too.
pub(crate) fn in_checkout(root: &Path) -> bool {
    root.ancestors()
        .any(|folder| fs::symlink_metadata(folder.join(".git")).is_ok())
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

fn probe_root(root: &Path, probe: &RootProbe) -> RootProbeResult {
    let mut skips = Vec::new();
    let mut unlisted = false;
    let mut no_list = false;
    let outcome = (|| -> Result<RootProbeSuccess, (Cause, String)> {
        probe.set_step("checking the root folder");
        #[cfg(test)]
        tests::before_filesystem_probe(root);
        let folder = path_metadata(root).inspect_err(|_| {
            no_list = matches!(
                fs::metadata(root.join(".engram")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            );
        })?;
        match folder {
            Some(meta) if meta.is_dir() => {}
            None => {
                return Err((
                    Cause::RepoRootMissing,
                    "registered checkout is absent; previous backups remain recoverable".into(),
                ));
            }
            _ => {
                return Err((
                    Cause::WorkspaceUnavailable,
                    "registered root is not a directory".into(),
                ));
            }
        }
        let in_checkout = in_checkout(root);
        let include = root.join(INCLUDE_LIST);
        probe.set_step("checking .engram");
        let Some(meta) = path_metadata(&include)? else {
            return Ok(RootProbeSuccess::NoList { in_checkout });
        };
        if !meta.is_file() {
            return Err((
                Cause::RepoInvalidInclude,
                ".engram must be a regular file".into(),
            ));
        }
        let mut is_git = false;
        if in_checkout {
            probe.set_step("git rev-parse");
            require_real_git(root, probe.deadline, probe.timeout)?;
            let git = git_check(
                root,
                &["rev-parse", "--is-inside-work-tree"],
                probe.deadline,
                probe.timeout,
            )?;
            is_git = git.status.success();
            // A failed probe is only evidence of a plain folder if Git says it
            // did not find a repository. For example, an ownership or access
            // refusal must not turn a tracked-list checkout into a full backup.
            if !is_git && !git.stderr.starts_with(b"fatal: not a git repository") {
                return Err((
                    Cause::RepoGitRefused,
                    format!(
                        "checking Git checkout: {}",
                        String::from_utf8_lossy(&git.stderr).trim()
                    ),
                ));
            }
        }
        if is_git {
            probe.set_step("git ls-files");
            if !git_check(
                root,
                &["ls-files", "--error-unmatch", "--", ".engram"],
                probe.deadline,
                probe.timeout,
            )?
            .status
            .success()
            {
                unlisted = true;
                return Err((
                    Cause::RepoUntrackedInclude,
                    ".engram must be tracked in git".into(),
                ));
            }
        }
        probe.set_step("reading .engram");
        let text = fs::read_to_string(include)
            .map_err(|e| (Cause::WorkspaceUnreadable, format!("reading .engram: {e}")))?;
        let approved_list = (!in_checkout).then(|| *blake3::hash(text.as_bytes()).as_bytes());
        let includes = engram_core::repo_backup::parse(&text).map_err(|e| {
            (
                Cause::RepoInvalidInclude,
                format!("{}: line {}", e.reason.as_str(), e.line),
            )
        })?;
        let mut entries = Vec::new();
        for include in includes {
            let Some(relative) = engram_core::native_paths::protocol_path(Path::new(&include.path))
            else {
                skip(
                    &mut skips,
                    &entry_id(root, &include.path),
                    Cause::RepoInvalidInclude,
                    format!("line {}: repo path is not representable", include.line),
                );
                continue;
            };
            let mut entry_id = entry_id(root, &relative);
            if entry_id.len() > engram_core::commit::MANIFEST_STRING_BYTES {
                // Both entry kinds have the same encoded length. The include
                // list is all we know about a path we won't open.
                if !include.directory {
                    entry_id = file_entry_id(root, &relative);
                }
                omit_overlong_entry(&entry_id, &mut skips);
                continue;
            }
            probe.set_step("checking a listed .engram path");
            let Some(meta) = path_metadata(&root.join(&relative))? else {
                skip(
                    &mut skips,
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
            if entries.iter().any(|(_, rel_path): &(String, PathBuf)| {
                Path::new(&include.path).starts_with(rel_path)
            }) {
                continue;
            }
            entries.retain(|(_, rel_path)| !rel_path.starts_with(&include.path));
            entries.push((entry_id, relative.into()));
        }
        if approved_list.is_some() {
            let id = file_entry_id(root, INCLUDE_LIST);
            if !omit_overlong_entry(&id, &mut skips) {
                entries.push((id, INCLUDE_LIST.into()));
            }
        }
        Ok(RootProbeSuccess::Listed {
            entries,
            approved_list,
        })
    })();
    RootProbeResult {
        outcome,
        skips,
        unlisted,
        no_list,
    }
}

fn omit_overlong_entry(id: &str, skips: &mut Vec<GenerationCaptureSkip>) -> bool {
    if id.len() <= engram_core::commit::MANIFEST_STRING_BYTES {
        return false;
    }
    let reason = crate::repo_budget::left_out_sentence(id).expect("planned project entry ID");
    skip(skips, id, Cause::RepoOverBackupLimit, reason);
    true
}

fn configured_probe_timeout(_root: &Path) -> Duration {
    #[cfg(test)]
    if let Some(timeout) = tests::test_probe_timeout(_root) {
        return timeout;
    }
    ROOT_PROBE_TIMEOUT
}

fn start_root_probe(root: &Path) -> Arc<RootProbe> {
    let mut probes = root_probes().lock().unwrap();
    if let Some(probe) = probes.get(root) {
        // A result that arrived after its deadline has no reader left. It
        // describes the folder as it was back then, for example before the
        // person answered a privacy prompt, so look again.
        let late = Instant::now() >= probe.deadline && probe.state.lock().unwrap().result.is_some();
        if !late {
            return Arc::clone(probe);
        }
    }
    let timeout = configured_probe_timeout(root);
    let probe = Arc::new(RootProbe {
        state: Mutex::new(RootProbeState {
            step: "starting the root probe".into(),
            result: None,
        }),
        ready: Condvar::new(),
        deadline: Instant::now() + timeout,
        timeout,
    });
    probes.insert(root.to_path_buf(), Arc::clone(&probe));
    drop(probes);

    let worker_probe = Arc::clone(&probe);
    let worker_root = root.to_path_buf();
    let priority = crate::backup_thread::SamePriority::as_this_thread();
    if let Err(error) = std::thread::Builder::new()
        .name("engram-repo-probe".into())
        .spawn(move || {
            priority.apply();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                probe_root(&worker_root, &worker_probe)
            }))
            .unwrap_or_else(|_| {
                RootProbeResult::failure(
                    Cause::RepoRootUnreadable,
                    format!(
                        "The project folder {} wasn't backed up because its probe stopped unexpectedly",
                        worker_root.display()
                    ),
                )
            });
            worker_probe.finish(result);
            #[cfg(test)]
            tests::probe_finished(&worker_root);
        })
    {
        probe.finish(RootProbeResult::failure(
            Cause::RepoRootUnreadable,
            format!(
                "The project folder {} wasn't backed up because starting its probe failed: {error}",
                root.display()
            ),
        ));
    }
    probe
}

fn wait_root_probe(root: &Path, probe: &Arc<RootProbe>) -> RootProbeResult {
    let mut state = probe.state.lock().unwrap();
    let result = loop {
        if let Some(result) = &state.result {
            break result.clone();
        }
        let now = Instant::now();
        if now >= probe.deadline {
            return RootProbeResult::failure(
                Cause::RepoRootUnreadable,
                probe_timeout_reason(root, &state.step, probe.timeout, true),
            );
        }
        let (next, _) = probe
            .ready
            .wait_timeout(state, probe.deadline.saturating_duration_since(now))
            .unwrap();
        state = next;
    };
    drop(state);

    // A completed result is shared with callers already waiting on this slot.
    // Removing it lets the next discovery take a fresh look at the root.
    let mut probes = root_probes().lock().unwrap();
    if probes
        .get(root)
        .is_some_and(|current| Arc::ptr_eq(current, probe))
    {
        probes.remove(root);
    }
    result
}

fn discover_with(result: RootReply, plain_folders: PlainFolders) -> Discovery {
    let mut discovery = Discovery {
        roots: Vec::new(),
        plan: CapturePlan {
            module_id: "engram".into(),
            include: Vec::new(),
            approved_file_digests: Default::default(),
            excluded: Default::default(),
            excluded_filetrees: Vec::new(),
            settings_exclusions: Default::default(),
            restore_scratch_dirs: Default::default(),
        },
        skips: Vec::new(),
        unlisted_roots: Vec::new(),
    };
    discovery.roots = match result {
        Ok(roots) => roots,
        Err((cause, reason)) => {
            tracing::warn!(
                cause = cause.as_str(),
                detail = %reason,
                "project files are not backed up"
            );
            skip(&mut discovery.skips, "repo", cause, reason);
            return discovery;
        }
    };

    // Start every root before waiting for any one of them. One privacy prompt
    // therefore cannot delay the first probe of every later healthy root, and
    // a discovery pass waits about one root bound rather than the sum of all
    // stuck roots' bounds.
    let probes = discovery
        .roots
        .iter()
        .map(|root| (root.clone(), start_root_probe(root)))
        .collect::<Vec<_>>();
    for (index, (root, probe)) in probes.into_iter().enumerate() {
        let result = wait_root_probe(&root, &probe);
        discovery.skips.extend(result.skips);
        if result.unlisted {
            discovery.unlisted_roots.push(root.clone());
        }
        match result.outcome {
            Ok(RootProbeSuccess::Listed {
                entries,
                approved_list,
            }) => {
                if let Some(digest) = approved_list {
                    discovery
                        .plan
                        .approved_file_digests
                        .insert(file_entry_id(&root, INCLUDE_LIST), digest);
                }
                discovery.plan.include.extend(
                    entries
                        .into_iter()
                        .map(|(id, relative)| filetree_entry(id, relative, index)),
                );
            }
            Ok(RootProbeSuccess::NoList { in_checkout }) => {
                if in_checkout || plain_folders == PlainFolders::Unlisted {
                    discovery.unlisted_roots.push(root);
                } else if root.parent().is_none() {
                    skip(
                        &mut discovery.skips,
                        &entry_id(&root, ""),
                        Cause::WorkspaceUnavailable,
                        "repo_filesystem_root_refused: a filesystem root cannot be backed up as a whole folder",
                    );
                } else {
                    let id = entry_id(&root, WHOLE_FOLDER);
                    if !omit_overlong_entry(&id, &mut discovery.skips) {
                        discovery
                            .plan
                            .include
                            .push(filetree_entry(id, PathBuf::new(), index));
                    }
                }
            }
            // Nobody asked for a nightly backup of this folder, so there is
            // nothing to report either.
            Err(_) if result.no_list && plain_folders == PlainFolders::Unlisted => {
                discovery.unlisted_roots.push(root);
            }
            Err((cause, reason)) => {
                skip(&mut discovery.skips, &entry_id(&root, ""), cause, reason);
            }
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
    let implicit_list = is_implicit_list(parts[2], &relative);
    if whole_folder {
        if root.parent().is_none() {
            return Err(invalid());
        }
    } else if !implicit_list {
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
    if implicit_list {
        if !roots
            .iter()
            .any(|bound| bound.as_os_str() == root.as_os_str())
        {
            return Err(invalid());
        }
        if in_checkout(&root) {
            return Err((
                "repo_target_refused".into(),
                "a plain folder's .engram list cannot be restored into a Git checkout".into(),
            ));
        }
    }
    let target = if whole_folder {
        root
    } else {
        root.join(relative)
    };
    let metadata = path_metadata(&target).map_err(|(_, e)| ("repo_target_refused".into(), e))?;
    if implicit_list && metadata.is_some_and(|meta| !meta.is_file()) {
        return Err((
            "repo_target_refused".into(),
            ".engram must be a regular file".into(),
        ));
    }
    Ok(target)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    #[derive(Default)]
    struct TestRootConfig {
        fake_git: Option<PathBuf>,
        developer_tools_check: Option<PathBuf>,
        timeout: Option<Duration>,
        block: Option<Arc<TestBlock>>,
    }

    #[derive(Default)]
    struct TestBlockState {
        released: bool,
        finished: bool,
    }

    #[derive(Default)]
    struct TestBlock {
        state: Mutex<TestBlockState>,
        changed: Condvar,
        starts: std::sync::atomic::AtomicUsize,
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

    pub(super) fn fake_developer_tools_check(root: &Path) -> Option<PathBuf> {
        test_roots()
            .lock()
            .unwrap()
            .get(root)
            .and_then(|config| config.developer_tools_check.clone())
    }

    pub(super) fn test_probe_timeout(root: &Path) -> Option<Duration> {
        test_roots()
            .lock()
            .unwrap()
            .get(root)
            .and_then(|config| config.timeout)
    }

    fn test_block(root: &Path) -> Option<Arc<TestBlock>> {
        test_roots()
            .lock()
            .unwrap()
            .get(root)
            .and_then(|config| config.block.clone())
    }

    pub(super) fn before_filesystem_probe(root: &Path) {
        let Some(block) = test_block(root) else {
            return;
        };
        block
            .starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut state = block.state.lock().unwrap();
        while !state.released {
            state = block.changed.wait(state).unwrap();
        }
    }

    pub(super) fn probe_finished(root: &Path) {
        let Some(block) = test_block(root) else {
            return;
        };
        block.state.lock().unwrap().finished = true;
        block.changed.notify_all();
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
                developer_tools_check: None,
                timeout: Some(timeout),
                block: None,
            },
        );
        FakeGitGuard {
            root: root.to_path_buf(),
        }
    }

    pub(crate) struct FilesystemBlockGuard {
        root: PathBuf,
        block: Arc<TestBlock>,
    }

    impl FilesystemBlockGuard {
        pub(crate) fn starts(&self) -> usize {
            self.block.starts.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Drop for FilesystemBlockGuard {
        fn drop(&mut self) {
            {
                let mut state = self.block.state.lock().unwrap();
                state.released = true;
                self.block.changed.notify_all();
            }
            if self.starts() != 0 {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut state = self.block.state.lock().unwrap();
                while !state.finished {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    assert!(!remaining.is_zero(), "test root probe did not finish");
                    let (next, _) = self.block.changed.wait_timeout(state, remaining).unwrap();
                    state = next;
                }
            }
            root_probes().lock().unwrap().remove(&self.root);
            test_roots().lock().unwrap().remove(&self.root);
        }
    }

    fn install_filesystem_block(root: &Path, timeout: Duration) -> FilesystemBlockGuard {
        let block = Arc::new(TestBlock::default());
        test_roots().lock().unwrap().insert(
            root.to_path_buf(),
            TestRootConfig {
                fake_git: None,
                developer_tools_check: None,
                timeout: Some(timeout),
                block: Some(Arc::clone(&block)),
            },
        );
        FilesystemBlockGuard {
            root: root.to_path_buf(),
            block,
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
        // Same keys and nesting as an `enumerate` reply from Agents and Projects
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
        assert_eq!(found.plan.include.len(), 3);
        assert_eq!(
            found.plan.include[0].entry_id,
            file_entry_id(&listed, "keep")
        );
        assert_eq!(
            found.plan.include[1].entry_id,
            file_entry_id(&listed, ".engram")
        );
        assert_eq!(found.plan.include[2].entry_id, entry_id(&whole, "."));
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
        assert_eq!(
            ids,
            vec![
                file_entry_id(&listed, "keep"),
                file_entry_id(&listed, ".engram")
            ]
        );
        assert_eq!(found.unlisted_roots, vec![plain]);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn plain_project_list_capture_uses_the_approved_bytes() {
        use engram_core::staging::{CaptureRoots, CaptureSkipCause, Staging};

        let base = temp();
        let root = base.join("plain");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("keep"), b"listed").unwrap();
        fs::write(root.join("omit"), b"private").unwrap();
        let list = root.join(".engram");
        let id = file_entry_id(&root, ".engram");
        let mut next = 0u128;
        let large = format!(
            "keep\n# {}\n",
            "x".repeat(engram_core::filetree_pack::PACK_MEMBER_MAX as usize)
        );
        for (index, approved, changed) in [
            (0, "keep\n", false),
            (1, "keep\n", true),
            (2, "", false),
            (3, large.as_str(), false),
            (4, large.as_str(), true),
        ] {
            fs::write(&list, approved).unwrap();
            let discovery = if index == 2 {
                discover_for_project(Ok(vec![root.clone()]))
            } else {
                discover(Ok(vec![root.clone()]))
            };
            assert!(discovery.skips.is_empty(), "{:?}", discovery.skips);
            if changed {
                fs::write(&list, approved.replacen("keep", "omit", 1)).unwrap();
            }
            let staging = Staging {
                bmk: &[7; 32],
                chunker_bmk_epoch0: &[7; 32],
                account_id: [1; 16],
                keyset_id: [2; 16],
                key_epoch: 0,
                dir: base.join(format!("stage-{index}")),
            };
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
            assert!(!journal.entries.contains_key(&file_entry_id(&root, "omit")));
            assert_eq!(
                journal.entries.contains_key(&file_entry_id(&root, "keep")),
                !approved.is_empty()
            );
            if changed {
                assert!(!journal.entries.contains_key(&id));
                assert_eq!(
                    journal.skip_reports[&id][0].0,
                    CaptureSkipCause::WorkspaceUnreadable
                );
                assert_eq!(
                    fs::read_dir(&staging.dir).unwrap().count(),
                    1,
                    "only the listed file was staged"
                );
            } else {
                assert!(
                    journal.skip_reports.is_empty(),
                    "{:?}",
                    journal.skip_reports
                );
                let [item] = journal.entries[&id].as_slice() else {
                    panic!("expected one list item")
                };
                assert_eq!(item.path, ".engram");
                assert_eq!(item.digest, *blake3::hash(approved.as_bytes()).as_bytes());
            }
        }
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn implicit_project_list_original_target_requires_canonical_id_and_plain_bound_root() {
        let base = temp();
        let root = base.join("plain");
        fs::create_dir(&root).unwrap();
        let bound = std::slice::from_ref(&root);
        let list = root.join(".engram");
        let id = file_entry_id(&root, ".engram");
        assert_eq!(original_target(&id, bound).unwrap(), list);
        assert_eq!(
            original_target(&id, &[]).unwrap_err().0,
            "repo_root_not_bound"
        );
        assert_eq!(crate::decode_repo_entry_id(&id).unwrap().1, ".engram");
        for forged in [
            entry_id(&root, ".engram"),
            file_entry_id(&root, ".ENGRAM"),
            file_entry_id(&root, "./.engram"),
            file_entry_id(&root, "x/../.engram"),
            file_entry_id(&root.join("."), ".engram"),
            id.replace("2e656e6772616d", "2E656E6772616D"),
        ] {
            assert_eq!(
                original_target(&forged, bound).unwrap_err().0,
                "repo_entry_invalid",
                "{forged}"
            );
        }
        // A nested file with the same basename is still an ordinary declared path.
        assert_eq!(
            original_target(&file_entry_id(&root, "sub/.engram"), bound).unwrap(),
            root.join("sub/.engram")
        );
        fs::create_dir(&list).unwrap();
        assert_eq!(
            original_target(&id, bound).unwrap_err().0,
            "repo_target_refused"
        );
        fs::remove_dir(&list).unwrap();
        fs::create_dir(base.join(".git")).unwrap();
        assert_eq!(
            original_target(&id, bound).unwrap_err().0,
            "repo_target_refused"
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn plain_project_list_still_refuses_self_include_and_nonregular_sources() {
        let base = temp();
        let root = base.join("plain");
        fs::create_dir(&root).unwrap();
        let list = root.join(".engram");
        for invalid in [".engram\n", ".ENGRAM/\n", "./.engram\n", "../private\n"] {
            fs::write(&list, invalid).unwrap();
            let discovery = discover_for_project(Ok(vec![root.clone()]));
            assert!(discovery.plan.include.is_empty(), "{invalid}");
            assert_eq!(discovery.skips[0].cause, Cause::RepoInvalidInclude);
        }
        fs::remove_file(&list).unwrap();
        fs::create_dir(&list).unwrap();
        let discovery = discover(Ok(vec![root.clone()]));
        assert!(discovery.plan.include.is_empty());
        assert_eq!(discovery.skips[0].cause, Cause::RepoInvalidInclude);
        fs::remove_dir(&list).unwrap();
        #[cfg(unix)]
        {
            fs::write(base.join("outside"), "# otherwise valid\n").unwrap();
            std::os::unix::fs::symlink(base.join("outside"), &list).unwrap();
            let discovery = discover(Ok(vec![root.clone()]));
            assert!(discovery.plan.include.is_empty());
            assert_eq!(discovery.skips[0].cause, Cause::WorkspaceSymlink);
            assert_eq!(
                original_target(
                    &file_entry_id(&root, ".engram"),
                    std::slice::from_ref(&root)
                )
                .unwrap_err()
                .0,
                "repo_target_refused"
            );
            fs::remove_file(&list).unwrap();
        }
        fs::write(&list, "missing\n").unwrap();
        let discovery = discover(Ok(vec![root.clone()]));
        assert_eq!(discovery.plan.include.len(), 1);
        assert_eq!(
            discovery.plan.include[0].entry_id,
            file_entry_id(&root, ".engram")
        );
        assert_eq!(discovery.skips[0].cause, Cause::RepoPathMissing);
        fs::remove_dir_all(base).unwrap();
    }

    /// Programs that write a file when they are started.
    #[cfg(unix)]
    fn script(path: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_path_buf()
    }

    /// Without the developer tools `/usr/bin/git` on a Mac opens a window that
    /// offers to install them, on every nightly backup.
    #[cfg(unix)]
    #[test]
    fn the_stand_in_for_git_on_a_mac_is_never_started() {
        let base = temp();
        let root = base.join("checkout");
        init_repo(&root, "docs/\n");
        fs::create_dir_all(root.join("docs")).unwrap();
        let started = base.join("window-opened");
        let stand_in = script(
            &base.join("git"),
            &format!("echo started > '{}'; exit 1", started.display()),
        );
        let guard = install_fake_git(&root, stand_in, Duration::from_secs(10));
        let tools = base.join("tools");
        for (missing, answer) in [
            (
                "no tools",
                "echo 'error: Unable to get active developer directory' >&2; exit 2".to_string(),
            ),
            ("removed tools", format!("echo '{}'", tools.display())),
        ] {
            let check = script(&base.join("xcode-select"), &answer);
            test_roots()
                .lock()
                .unwrap()
                .get_mut(&root)
                .unwrap()
                .developer_tools_check = Some(check);
            let found = discover(Ok(vec![root.clone()]));
            assert_eq!(found.skips[0].cause, Cause::GitUnavailable, "{missing}");
            assert!(!started.exists(), "{missing}: Git was started");
        }
        // With the tools in place Git is asked.
        fs::create_dir(&tools).unwrap();
        discover(Ok(vec![root.clone()]));
        assert!(started.exists());
        drop(guard);
        fs::remove_dir_all(base).unwrap();
    }

    /// Git needs the home folder for the person's own settings, for example a
    /// folder they allowed, and `PATH` to be found. Every other variable stays
    /// here, because one of them can be a secret.
    #[cfg(unix)]
    #[test]
    fn git_gets_the_home_folder_and_path_and_nothing_else() {
        let base = temp();
        let root = base.join("checkout");
        init_repo(&root, "docs/\n");
        fs::create_dir_all(root.join("docs")).unwrap();
        let seen = base.join("environment");
        let git = script(
            &base.join("git"),
            &format!("/usr/bin/env > '{}'; exit 1", seen.display()),
        );
        let guard = install_fake_git(&root, git, Duration::from_secs(10));
        discover(Ok(vec![root.clone()]));
        drop(guard);

        let seen = fs::read_to_string(seen).unwrap();
        let passed: std::collections::BTreeMap<_, _> = seen
            .lines()
            .filter_map(|line| line.split_once('='))
            // The shell that runs the stand-in for Git sets these itself.
            .filter(|(name, _)| !["PWD", "OLDPWD", "SHLVL", "_"].contains(name))
            .collect();
        let expected = [
            "HOME",
            "HOMEDRIVE",
            "HOMEPATH",
            "USERPROFILE",
            "XDG_CONFIG_HOME",
            "PATH",
        ];
        for name in expected {
            if let Some(value) = std::env::var_os(name) {
                assert_eq!(
                    passed.get(name).copied(),
                    value.to_str(),
                    "Git must get {name}"
                );
            }
        }
        // This test itself runs with more variables than these, so passing the
        // whole environment on would show here.
        let own = |name: &str| expected.contains(&name);
        assert!(std::env::vars_os().any(|(name, _)| name.to_str().is_some_and(|name| !own(name))));
        let others: Vec<_> = passed.keys().filter(|name| !own(name)).collect();
        assert!(others.is_empty(), "Git also got {others:?}");
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn git_gets_the_variables_that_windows_keeps_the_home_folder_in() {
        let base = temp();
        let root = base.join("checkout");
        fs::create_dir_all(&root).unwrap();
        // It prints all its variables.
        let program = base.join("git.cmd");
        fs::write(&program, "@set\r\n").unwrap();
        let timeout = Duration::from_secs(30);
        let guard = install_fake_git(&root, program, timeout);
        let output = git_check(&root, &["version"], Instant::now() + timeout, timeout).unwrap();
        drop(guard);

        let printed = String::from_utf8_lossy(&output.stdout);
        for name in ["HOMEDRIVE", "HOMEPATH", "USERPROFILE"] {
            let got = printed
                .lines()
                .any(|line| line.split_once('=').is_some_and(|(key, _)| key == name));
            assert_eq!(got, std::env::var_os(name).is_some(), "{name}");
        }
        fs::remove_dir_all(base).unwrap();
    }

    /// Neither needs Git: a folder outside a checkout, and a checkout that
    /// asks for no backup.
    #[cfg(unix)]
    #[test]
    fn folders_that_need_no_git_are_not_held_up_by_a_missing_one() {
        let base = temp();
        let plain = base.join("plain");
        fs::create_dir_all(&plain).unwrap();
        fs::write(plain.join(".engram"), "keep\n").unwrap();
        fs::write(plain.join("keep"), b"listed").unwrap();
        let no_list = base.join("no-list");
        init_repo(&no_list, "");
        fs::remove_file(no_list.join(".engram")).unwrap();
        let listed = base.join("listed");
        init_repo(&listed, "docs/\n");
        fs::create_dir_all(listed.join("docs")).unwrap();
        let guards = [&plain, &no_list, &listed]
            .map(|root| install_fake_git(root, base.join("not-there"), Duration::from_secs(10)));

        let found = discover(Ok(vec![plain.clone(), no_list.clone(), listed.clone()]));
        assert_eq!(found.plan.include.len(), 2);
        assert_eq!(
            found.plan.include[0].entry_id,
            file_entry_id(&plain, "keep")
        );
        assert_eq!(
            found.plan.include[1].entry_id,
            file_entry_id(&plain, ".engram")
        );
        assert_eq!(found.unlisted_roots, [no_list]);
        assert_eq!(found.skips.len(), 1, "{:?}", found.skips);
        assert_eq!(found.skips[0].cause, Cause::GitUnavailable);
        assert_eq!(found.skips[0].entry_id, entry_id(&listed, ""));
        drop(guards);
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_folder_without_a_list_is_no_omission() {
        let base = temp();
        let real = base.join("real");
        fs::create_dir_all(&real).unwrap();
        let linked = base.join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        let found = discover(Ok(vec![linked.clone()]));
        assert!(found.skips.is_empty(), "{:?}", found.skips);
        assert_eq!(found.unlisted_roots, std::slice::from_ref(&linked));
        fs::write(real.join(".engram"), "docs/\n").unwrap();
        let found = discover(Ok(vec![linked]));
        assert_eq!(found.skips[0].cause, Cause::WorkspaceSymlink);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn stuck_filesystem_probe_is_shared_without_starting_a_second_thread() {
        let base = temp();
        let stuck = base.join("stuck-filesystem");
        let healthy = base.join("healthy");
        fs::create_dir_all(&stuck).unwrap();
        init_repo(&healthy, "docs/\n");
        fs::create_dir_all(healthy.join("docs")).unwrap();
        fs::write(healthy.join("docs/note"), b"captured").unwrap();
        let block = install_filesystem_block(&stuck, Duration::from_millis(150));

        let started = Instant::now();
        let first = discover(Ok(vec![stuck.clone(), healthy.clone()]));
        assert!(started.elapsed() < Duration::from_secs(1));
        let started = Instant::now();
        let second = discover(Ok(vec![stuck.clone(), healthy.clone()]));
        assert!(started.elapsed() < Duration::from_secs(1));

        assert_eq!(
            block.starts(),
            1,
            "both calls must share the stuck root's existing probe"
        );
        for found in [&first, &second] {
            let skip = found
                .skips
                .iter()
                .find(|skip| skip.cause == Cause::RepoRootUnreadable)
                .expect("the stuck root has a named skip");
            assert_eq!(skip.entry_id, entry_id(&stuck, ""));
            assert!(skip.reason.contains(&stuck.to_string_lossy().to_string()));
            assert!(skip.reason.contains("checking the root folder"));
            assert!(skip.reason.contains("earlier probe is still running"));
            assert!(
                found
                    .plan
                    .include
                    .iter()
                    .any(|entry| entry.entry_id == entry_id(&healthy, "docs")),
                "the readable root remains in both plans"
            );
        }
        drop(block);
        fs::remove_dir_all(base).unwrap();
    }

    /// A folder can stay blocked past the time limit, for example until the
    /// person answers a privacy prompt. The answer that arrives late says
    /// nothing about the next night.
    #[test]
    fn a_probe_that_finished_too_late_is_not_reused_by_the_next_discovery() {
        let base = temp();
        let root = base.join("prompted");
        init_repo(&root, "docs/\n");
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs/note"), b"content").unwrap();
        let timeout = Duration::from_millis(150);
        let guard = install_filesystem_block(&root, timeout);
        let blocked = discover(Ok(vec![root.clone()]));
        assert_eq!(blocked.skips[0].cause, Cause::RepoRootUnreadable);
        {
            let mut state = guard.block.state.lock().unwrap();
            state.released = true;
            guard.block.changed.notify_all();
            while !state.finished {
                state = guard.block.changed.wait(state).unwrap();
            }
        }
        // Give the fresh probe the ordinary time limit.
        test_roots().lock().unwrap().get_mut(&root).unwrap().timeout = None;

        let next = discover(Ok(vec![root.clone()]));
        assert!(next.skips.is_empty(), "{:?}", next.skips);
        assert_eq!(next.plan.include.len(), 1);
        assert_eq!(guard.starts(), 2);
        drop(guard);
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
