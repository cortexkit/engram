use super::{
    source::Listed,
    target::{self, Local, Root, Temp},
    Error,
};
use crate::database_logs::{database_of, logs_of};
use engram_core::{
    commit::{Entry, Item, ItemKind},
    native_paths::windows_component_ok,
    path_identity::filesystem_path_comparison_key as path_key,
    restore::{self, ChunkSource, FileItemReader, RestoreError},
};
use engram_store::{
    project_files::{FileBaseline, ProjectFileSource},
    EngramStore,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    path::Path,
};

const CAP: usize = 100;
const LIST_BYTES: usize = 256 * 1024;
const LISTS: [&str; 7] = [
    "newFiles",
    "updated",
    "unchanged",
    "keptLocal",
    "conflicts",
    "removedOnSource",
    "skipped",
];

pub(super) trait MergeSource: ChunkSource {
    fn check_pin(&self, rank: u64) -> Result<(), Error>;
}

#[derive(Default)]
pub(super) struct Report {
    buckets: BTreeMap<&'static str, Bucket>,
    page: Option<Page>,
}

#[derive(Default)]
struct Bucket {
    items: Vec<Value>,
    count: usize,
    more: bool,
    bytes: usize,
}

pub(super) struct Page {
    list: &'static str,
    after: Option<String>,
    limit: usize,
}

impl Page {
    pub(super) fn parse(params: &Value) -> Result<Option<Self>, Error> {
        let invalid = |message: &str| ("invalid_request".into(), message.into());
        let Some(list) = params.get("list") else {
            if params.get("after").is_some() || params.get("limit").is_some() {
                return Err(invalid("after and limit require list"));
            }
            return Ok(None);
        };
        let list = LISTS
            .into_iter()
            .find(|&name| name != "unchanged" && list == name)
            .ok_or_else(|| invalid("unknown project files list"))?;
        let after = params
            .get("after")
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("after must be a path"))
            })
            .transpose()?;
        let limit = params.get("limit").map_or(Ok(CAP), |value| {
            value
                .as_u64()
                .filter(|&value| (1..=CAP as u64).contains(&value))
                .map(|value| value as usize)
                .ok_or_else(|| invalid("limit is outside the allowed range"))
        })?;
        Ok(Some(Self { list, after, limit }))
    }

    /// Whether this page depends on the local file at `path`. Finding out means
    /// reading the whole file, and a project can hold gigabytes.
    fn needs_local(
        &self,
        path: &str,
        incoming: [u8; 32],
        baseline: Option<&FileBaseline>,
        computer: [u8; 16],
    ) -> bool {
        // Which name a conflict copy gets depends on the copies before it, so
        // that list starts from the first file on every page.
        if self.list != "conflicts" && self.after.as_deref().is_some_and(|after| path <= after) {
            return false;
        }
        let last = baseline.and_then(|baseline| baseline.digest);
        // What `decide` can still answer, whatever the local file holds.
        match self.list {
            "newFiles" => last.is_none(),
            "updated" => {
                last.is_some_and(|last| last != incoming)
                    && baseline.is_some_and(|baseline| baseline.computer == Some(computer))
            }
            "keptLocal" => last == Some(incoming),
            "conflicts" => last != Some(incoming),
            _ => false,
        }
    }
}

impl Report {
    pub(super) fn with_page(page: Option<Page>) -> Self {
        Self {
            page,
            ..Self::default()
        }
    }

    fn push(&mut self, list: &'static str, path: &str, copy: Option<&str>) {
        let bucket = self.buckets.entry(list).or_default();
        bucket.count += 1;
        let limit = match &self.page {
            Some(page)
                if page.list != list
                    || page.after.as_deref().is_some_and(|after| path <= after) =>
            {
                return
            }
            Some(page) => page.limit,
            None => CAP,
        };
        let item = copy.map_or_else(|| json!(path), |copy| json!({"path":path,"copy":copy}));
        let bytes = item.to_string().len() + 1;
        if bucket.more || bucket.items.len() == limit || bucket.bytes + bytes > LIST_BYTES {
            bucket.more = true;
        } else {
            bucket.items.push(item);
            bucket.bytes += bytes;
        }
    }

    /// Whether the requested page has all its items and knows that more follow.
    fn page_is_done(&self) -> bool {
        self.page.as_ref().is_some_and(|page| {
            self.buckets
                .get(page.list)
                .is_some_and(|bucket| bucket.more)
        })
    }

    pub(super) fn outcome(&self, at: u64) -> Value {
        let count = |list| self.buckets.get(list).map_or(0, |bucket| bucket.count);
        let items = self
            .buckets
            .get("conflicts")
            .map(|bucket| bucket.items.as_slice())
            .unwrap_or_default();
        json!({"at":at,"conflicts":{"count":count("conflicts"),"items":items},
            "newFiles":count("newFiles"),"updated":count("updated")})
    }

    pub(super) fn reply(mut self, generation: u64) -> Value {
        let mut reply = json!({"generation":generation});
        if let Some(page) = self.page {
            let bucket = self.buckets.remove(page.list).unwrap_or_default();
            let next = bucket.items.last().filter(|_| bucket.more).map(|item| {
                item.as_str()
                    .unwrap_or_else(|| item["path"].as_str().expect("conflict path"))
            });
            reply["next"] = json!(next);
            reply[page.list] = Value::Array(bucket.items);
        } else {
            for list in LISTS {
                let bucket = self.buckets.remove(list).unwrap_or_default();
                reply[format!("{list}Count")] = json!(bucket.count);
                reply[list] = Value::Array(bucket.items);
            }
        }
        reply
    }
}

#[derive(PartialEq, Eq, Debug)]
enum Decision {
    Unchanged,
    New,
    Keep,
    Update,
    Conflict,
}

impl Decision {
    /// Whether the incoming content is at its own place after the bring.
    fn leaves_the_incoming(&self) -> bool {
        matches!(self, Self::Unchanged | Self::New | Self::Update)
    }

    /// The list that names a file which was put in its place.
    fn list(&self) -> &'static str {
        if *self == Self::New {
            "newFiles"
        } else {
            "updated"
        }
    }
}

/// The files that this bring puts here, and what earlier ones left.
struct Incoming<'a> {
    files: &'a BTreeMap<String, Item>,
    baselines: &'a BTreeMap<String, FileBaseline>,
    computer: [u8; 16],
}

impl Incoming<'_> {
    /// What `decide` says about the file at `path` by itself. `None` if this
    /// bring has no such file.
    fn alone(&self, dir: Option<&target::Directory>, path: &str) -> io::Result<Option<Decision>> {
        let Some(item) = self.files.get(path).filter(|item| can_arrive(path, item)) else {
            return Ok(None);
        };
        let baseline = self.baselines.get(path);
        Ok(Some(decide(
            item.digest,
            target::read(dir, target::split(path).1)?,
            baseline.and_then(|baseline| baseline.digest),
            baseline.is_some_and(|baseline| baseline.computer == Some(self.computer)),
        )))
    }

    /// Whether `file` has only incoming logs beside it after the bring.
    fn brings_all_logs(&self, dir: Option<&target::Directory>, file: &str) -> io::Result<bool> {
        for log in logs_of(file) {
            let brought = match self.alone(dir, &log)? {
                Some(decision) => decision.leaves_the_incoming(),
                None => !target::exists(dir, target::split(&log).1)?,
            };
            if !brought {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The logs beside `file` that have to be put in their place together with it.
    fn logs_to_install(
        &self,
        dir: Option<&target::Directory>,
        file: &str,
    ) -> io::Result<Vec<(String, Decision)>> {
        let mut logs = Vec::new();
        for log in logs_of(file) {
            if let Some(decision @ (Decision::New | Decision::Update)) = self.alone(dir, &log)? {
                logs.push((log, decision));
            }
        }
        Ok(logs)
    }

    /// Whether the file at `path` can be put in its place without mixing the
    /// database of one computer with the log of another. SQLite replays the log
    /// it finds beside a database, and the backup doesn't say which files are
    /// databases, so only the names count.
    fn fits_its_neighbours(&self, dir: Option<&target::Directory>, path: &str) -> io::Result<bool> {
        if !self.brings_all_logs(dir, path)? {
            return Ok(false);
        }
        let Some(database) = database_of(path) else {
            return Ok(true);
        };
        Ok(match self.alone(dir, database)? {
            Some(decision) => {
                decision.leaves_the_incoming() && self.brings_all_logs(dir, database)?
            }
            None => !target::exists(dir, target::split(database).1)?,
        })
    }
}

/// `last` is what the last bring left here. Only the computer it came from
/// may replace it: from any other one, an unedited local file can be newer than
/// the incoming one.
fn decide(
    incoming: [u8; 32],
    current: Local,
    last: Option<[u8; 32]>,
    same_source: bool,
) -> Decision {
    if current == Local::File(incoming) {
        return Decision::Unchanged;
    }
    match last {
        None if current == Local::Missing => Decision::New,
        Some(last) if incoming == last => Decision::Keep,
        Some(last) if same_source && current == Local::File(last) => Decision::Update,
        _ => Decision::Conflict,
    }
}

fn invalid_entry(message: impl std::fmt::Display) -> Error {
    (
        "object_corrupt".into(),
        format!("invalid repo entries: {message}"),
    )
}

/// The rule for paths in every backup, whichever system made it.
fn safe(path: &str) -> bool {
    restore::validate_restore_path(path) && !path.contains('\0')
}

/// Whether this system can hold a file with this path. macOS and Linux back up
/// names that Windows reserves or changes, such as `aux.c` or `notes: plan.md`.
fn fits_here(path: &str) -> bool {
    !cfg!(windows) || path.split('/').all(windows_component_ok)
}

/// Whether a bring can write this file at all. It leaves out links and names
/// that this system can't hold.
fn can_arrive(path: &str, item: &Item) -> bool {
    item.kind == ItemKind::File && fits_here(path)
}

fn project_items(entries: Vec<Entry>) -> Result<(BTreeMap<String, Item>, bool), Error> {
    let mut files = BTreeMap::new();
    let mut has_implicit_list = false;
    for entry in entries {
        let (_, encoded) = entry
            .entry_id
            .strip_prefix("repo/")
            .and_then(|id| id.split_once('/'))
            .ok_or_else(|| invalid_entry(&entry.entry_id))?;
        let (kind, relative) = encoded
            .split_once('/')
            .ok_or_else(|| invalid_entry(&entry.entry_id))?;
        let prefix = crate::cloud::hex_decode_public(relative)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| invalid_entry(&entry.entry_id))?;
        // A whole-folder capture encodes its relative root as `.`. It is an
        // entry-id marker, never a component of a restore destination.
        let whole_tree = kind == "tree" && matches!(prefix.as_str(), "" | ".");
        if (!whole_tree && !safe(&prefix)) || !matches!(kind, "tree" | "file") {
            return Err(invalid_entry(entry.entry_id));
        }
        let implicit_list = crate::repos::is_implicit_list(kind, &prefix);
        if implicit_list && crate::decode_repo_entry_id(&entry.entry_id).is_none() {
            return Err(invalid_entry(entry.entry_id));
        }
        for item in entry.items {
            if !safe(&item.path) {
                return Err(invalid_entry(item.path));
            }
            if item.kind == ItemKind::Tombstone {
                continue;
            }
            let path = if kind == "file" {
                if prefix.is_empty() || prefix.rsplit('/').next() != Some(item.path.as_str()) {
                    return Err(invalid_entry(&entry.entry_id));
                }
                prefix.clone()
            } else if whole_tree {
                item.path.clone()
            } else {
                format!("{prefix}/{}", item.path)
            };
            has_implicit_list |= implicit_list;
            match files.entry(path) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(item);
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    let first: &Item = slot.get();
                    if (first.digest, first.kind, first.mode) != (item.digest, item.kind, item.mode)
                    {
                        return Err(invalid_entry(format!(
                            "overlapping backups disagree for {}",
                            slot.key()
                        )));
                    }
                }
            }
        }
    }
    restore::validate_restore_item_paths("repo", files.keys().map(String::as_str))
        .map_err(|error| invalid_entry(format!("{error:?}")))?;
    Ok((files, has_implicit_list))
}

fn source_label(record: &ProjectFileSource) -> String {
    let mut label = String::new();
    for ch in record.name.as_deref().unwrap_or_default().trim().chars() {
        if label.len() + ch.len_utf8() > 48 {
            break;
        }
        label.push(if ch.is_control() || "<>:\"|?*/\\".contains(ch) {
            '_'
        } else {
            ch
        });
    }
    let label = label.trim_end_matches(['.', ' ']);
    if label.is_empty() {
        crate::hex16(&record.computer)[..8].to_owned()
    } else {
        label.to_owned()
    }
}

fn conflict_name(name: &str, label: &str, index: usize) -> String {
    let mut suffix = format!(".from-{label}");
    if index > 1 {
        suffix.push_str(&format!("-{index}"));
    }
    let mut end = name.len().min(254 - suffix.len());
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let candidate = format!("{}{suffix}", &name[..end]);
    if windows_component_ok(&candidate) {
        candidate
    } else {
        // A Unix file can have a spelling that Windows reserves, even after a
        // suffix is added (for example CON.txt). Make the copy name portable.
        format!(
            "_{}",
            candidate
                .chars()
                .map(|ch| if ch <= '\u{1f}' || "<>:\"|?*/\\".contains(ch) {
                    '_'
                } else {
                    ch
                })
                .collect::<String>()
        )
    }
}

fn unsafe_path(error: io::Error) -> Error {
    (
        "restore_target_unsafe".into(),
        format!("project path is not a plain, accessible directory: {error}"),
    )
}

fn io_error(error: io::Error) -> Error {
    ("restore_failed".into(), error.to_string())
}

fn verified_copy(
    reader: &mut FileItemReader,
    source: &dyn ChunkSource,
    item: &Item,
    mut file: File,
    dir: &target::Directory,
    name: &str,
) -> Result<(), Error> {
    reader
        .copy(source, item, &mut file)
        .map_err(|error| match error {
            RestoreError::ObjectReadUnavailable(error) => {
                crate::restore_runtime::object_read_refusal(&error, "bring file")
            }
            error => ("restore_failed".into(), format!("restore: {error:?}")),
        })?;
    target::set_mode(dir, name, &file, item.mode).map_err(io_error)?;
    file.sync_all().map_err(io_error)
}

struct Conflict<'a> {
    reserved: &'a BTreeSet<String>,
    brought: &'a Incoming<'a>,
    path: &'a str,
    baseline: &'a FileBaseline,
    /// The computer the incoming file comes from, and the file's digest.
    computer: [u8; 16],
    incoming: [u8; 32],
    label: &'a str,
    parent: &'a Path,
    name: &'a str,
    implicit_list: bool,
}

impl Conflict<'_> {
    fn list_refused(&self, root: &Root) -> bool {
        self.implicit_list && crate::repos::in_checkout(root.path())
    }

    fn candidates(&self) -> impl Iterator<Item = (String, String)> + '_ {
        (1..)
            .map(|index| {
                let name = conflict_name(self.name, self.label, index);
                let path = if self.parent.as_os_str().is_empty() {
                    name.clone()
                } else {
                    format!("{}/{name}", self.parent.to_str().expect("protocol path"))
                };
                (name, path)
            })
            .filter(|(_, path)| {
                // The names of a database and its logs belong together.
                std::iter::once(path.as_str())
                    .chain(logs_of(path).iter().map(String::as_str))
                    .chain(database_of(path))
                    .all(|path| !self.reserved.contains(&path_key(path)))
            })
    }

    /// Whether the copy can go to `name`, where `current` is now. A person can
    /// have opened an earlier copy of a database, so its log is looked for, too.
    fn has_room(
        &self,
        dir: Option<&target::Directory>,
        (name, path): (&str, &str),
        current: Local,
    ) -> io::Result<bool> {
        if !self.acceptable(path, current) {
            return Ok(false);
        }
        if current == Local::File(self.incoming) {
            // Nothing is replaced.
            return Ok(true);
        }
        let logs = logs_of(name);
        for name in logs.iter().map(String::as_str).chain(database_of(name)) {
            if target::exists(dir, name)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// An earlier copy is replaced only by the computer it came from. Two
    /// computers can have the same name, and one's version must not take the
    /// place of the other's.
    fn acceptable(&self, path: &str, current: Local) -> bool {
        // An identical but unrecorded file may belong to the user. If a
        // crash finished the rename but not the record, leave that copy
        // alone too; a retry will create another copy with the next suffix.
        current == Local::Missing
            || self.baseline.copies.get(path).is_some_and(|digest| {
                current == Local::File(*digest)
                    && (*digest == self.incoming
                        || self.baseline.copy_computers.get(path) == Some(&self.computer))
            })
    }
}

/// Note that `computer` left the conflict copy at `path`. A copy that also
/// stands for the version of another computer, or of an unknown one, gets no
/// computer: neither of them may replace it later.
fn record_copy(baseline: &mut FileBaseline, path: &str, digest: [u8; 32], computer: [u8; 16]) {
    let shared = baseline.copies.get(path) == Some(&digest)
        && baseline.copy_computers.get(path) != Some(&computer);
    baseline.copies.insert(path.to_owned(), digest);
    if shared {
        baseline.copy_computers.remove(path);
    } else {
        baseline.copy_computers.insert(path.to_owned(), computer);
    }
}

#[cfg(test)]
thread_local! {
    static AFTER_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static RECORDED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static BEFORE_INSTALL: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

fn after_rename() -> Result<(), Error> {
    #[cfg(test)]
    if AFTER_RENAME.replace(false) {
        return Err(("interrupted".into(), "test interrupted after rename".into()));
    }
    Ok(())
}

/// The ids that this source had before, among the ones that brought files into
/// this folder. A removed or emptied computer gets back into the backup with a
/// new id and is still the same machine.
///
/// A copied computer shares its machine id with the original. Two listed
/// computers are never one, so a listed id is never an earlier one. If another
/// listed computer has this machine id, too, nothing tells which of the two had
/// the old id, and neither of them is taken for it. That stays so when one of the
/// two leaves the list; see [`shared_machines`].
fn earlier_ids(
    record: &ProjectFileSource,
    listed: &Listed,
    machines: &BTreeMap<[u8; 16], String>,
) -> BTreeSet<[u8; 16]> {
    let Some(machine) = &record.machine else {
        return BTreeSet::new();
    };
    let is_shared = listed
        .iter()
        .any(|(id, other)| *id != record.computer && other.as_ref() == Some(machine));
    if is_shared {
        return BTreeSet::new();
    }
    machines
        .iter()
        .filter(|(id, other)| {
            **id != record.computer && *other == machine && !listed.contains_key(*id)
        })
        .map(|(id, _)| *id)
        .collect()
}

/// The machine ids that two listed computers have.
fn shared_machines(listed: &Listed) -> BTreeSet<&str> {
    let mut seen = BTreeSet::new();
    listed
        .values()
        .flatten()
        .map(String::as_str)
        .filter(|machine| !seen.insert(*machine))
        .collect()
}

/// Whether the store already describes the file as `now` does. `stored` is what
/// it holds, and `machine` the machine id it has for the source. A bring that
/// finds thousands of unchanged files must not write a transaction for each. The
/// generation and the time of the bring don't count: nothing reads them per file,
/// and the record of the whole bring has them.
fn already_recorded(
    stored: Option<&FileBaseline>,
    now: &FileBaseline,
    record: &ProjectFileSource,
    machine: Option<&String>,
) -> bool {
    stored == Some(now)
        && (record.machine.is_none() || machine == record.machine.as_ref())
        && (now.computer != Some(record.computer) || now.source_path.as_ref() == Some(&record.path))
}

fn record_file(
    store: &EngramStore,
    record: &ProjectFileSource,
    path: &str,
    baseline: &FileBaseline,
) -> Result<(), Error> {
    #[cfg(test)]
    RECORDED.set(RECORDED.get() + 1);
    store
        .record_project_file(record, path, baseline)
        .map_err(crate::store_error)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    root: &Root,
    store: &EngramStore,
    record: &ProjectFileSource,
    listed: &Listed,
    entries: Vec<Entry>,
    source: &impl MergeSource,
    bring: bool,
    report: &mut Report,
) -> Result<(), Error> {
    let (files, has_implicit_list) = project_items(entries)?;
    let mut reserved = BTreeSet::new();
    for path in files.keys() {
        reserved.insert(path_key(path));
        reserved.extend(path.match_indices('/').map(|(i, _)| path_key(&path[..i])));
    }
    let mut baselines = store
        .project_file_baselines(&record.target_root)
        .map_err(crate::store_error)?;
    let shared = shared_machines(listed);
    if bring && !shared.is_empty() {
        store
            .note_shared_project_machines(record, &shared)
            .map_err(crate::store_error)?;
    }
    let machines = store
        .project_file_machines(&record.target_root)
        .map_err(crate::store_error)?;
    let was_shared = match &record.machine {
        Some(machine) => store
            .project_machine_was_shared(machine)
            .map_err(crate::store_error)?,
        None => false,
    };
    let earlier_ids = if was_shared {
        BTreeSet::new()
    } else {
        earlier_ids(record, listed, &machines)
    };
    // The store still has these files under an earlier id. The conflict copies
    // move, too: the computer may go on replacing the ones it left itself, also
    // beside a file that another computer brought.
    let mut moved = BTreeSet::new();
    for (path, baseline) in &mut baselines {
        let ids = baseline
            .computer
            .iter_mut()
            .chain(baseline.copy_computers.values_mut());
        for id in ids {
            if earlier_ids.contains(id) {
                *id = record.computer;
                moved.insert(path.clone());
            }
        }
    }
    let label = source_label(record);
    let mut reader = FileItemReader::default();
    // The logs that are already in place, because their database came before them.
    let mut installed_logs = BTreeMap::new();
    for (path, item) in &files {
        if report.page_is_done() {
            break;
        }
        if bring {
            source.check_pin(record.generation)?;
        }
        let implicit_list = has_implicit_list && path == ".engram";
        if !can_arrive(path, item) || (implicit_list && crate::repos::in_checkout(root.path())) {
            report.push("skipped", path, None);
            continue;
        }
        if let Some(list) = installed_logs.remove(path) {
            report.push(list, path, None);
            continue;
        }
        if report.page.as_ref().is_some_and(|page| {
            !page.needs_local(path, item.digest, baselines.get(path), record.computer)
        }) {
            continue;
        }
        // Whatever stops here, the person needs to know at which file.
        let at_file = |(code, message): Error| (code, format!("{path}: {message}"));
        let (parent, name) = target::split(path);
        let dir = root
            .parent(parent, false)
            .map_err(unsafe_path)
            .map_err(at_file)?;
        let current = target::read(dir.as_ref(), name)
            .map_err(io_error)
            .map_err(at_file)?;
        let mut baseline = baselines.remove(path).unwrap_or_default();
        let stored = (bring && !moved.contains(path)).then(|| baseline.clone());
        let decision = decide(
            item.digest,
            current,
            baseline.digest,
            baseline.computer == Some(record.computer),
        );
        let brought = Incoming {
            files: &files,
            baselines: &baselines,
            computer: record.computer,
        };
        let decision = match decision {
            Decision::New | Decision::Update
                if !brought
                    .fits_its_neighbours(dir.as_ref(), path)
                    .map_err(io_error)
                    .map_err(at_file)? =>
            {
                Decision::Conflict
            }
            decision => decision,
        };
        let conflict = Conflict {
            reserved: &reserved,
            brought: &brought,
            path,
            baseline: &baseline,
            computer: record.computer,
            incoming: item.digest,
            label: &label,
            parent,
            name,
            implicit_list,
        };

        let mut logs = Vec::new();
        let (list, copy) = match decision {
            Decision::Unchanged => ("unchanged", None),
            Decision::Keep => ("keptLocal", None),
            Decision::New if !bring => ("newFiles", None),
            Decision::Update if !bring => ("updated", None),
            Decision::Conflict if !bring => {
                let copy = conflict
                    .candidates()
                    .find_map(|(name, copy)| {
                        let room = target::read(dir.as_ref(), &name).and_then(|current| {
                            conflict.has_room(dir.as_ref(), (&name, &copy), current)
                        });
                        match room {
                            Ok(true) => Some(Ok(copy)),
                            Ok(false) => None,
                            Err(error) => Some(Err(io_error(error))),
                        }
                    })
                    .expect("there are always more suffixes")
                    .map_err(at_file)?;
                ("conflicts", Some(copy))
            }
            Decision::New | Decision::Update | Decision::Conflict => {
                let dir = match dir {
                    Some(dir) => dir,
                    None => root
                        .parent(parent, true)
                        .map_err(unsafe_path)
                        .map_err(at_file)?
                        .expect("created parent"),
                };
                install(
                    root,
                    &dir,
                    conflict,
                    decision,
                    current,
                    item,
                    &mut reader,
                    source,
                    &mut logs,
                )
                .map_err(at_file)?
            }
        };
        if let Some(copy) = &copy {
            reserved.insert(path_key(copy));
        }
        if bring && !matches!(list, "keptLocal" | "skipped") {
            if let Some(copy) = &copy {
                record_copy(&mut baseline, copy, item.digest, record.computer);
            } else {
                baseline.digest = Some(item.digest);
                baseline.computer = Some(record.computer);
            }
            let machine = machines.get(&record.computer);
            if !already_recorded(stored.as_ref(), &baseline, record, machine) {
                record_file(store, record, path, &baseline)?;
            }
        }
        baselines.insert(path.clone(), baseline);
        for (log, decision) in logs {
            let baseline = baselines.entry(log.clone()).or_default();
            baseline.digest = Some(files[&log].digest);
            baseline.computer = Some(record.computer);
            record_file(store, record, &log, baseline)?;
            installed_logs.insert(log, decision.list());
        }
        report.push(list, path, copy.as_deref());
    }
    for (path, baseline) in baselines {
        if baseline.digest.is_some()
            && baseline.computer == Some(record.computer)
            && !files.contains_key(&path)
        {
            report.push("removedOnSource", &path, None);
        }
    }
    if bring {
        source.check_pin(record.generation)?;
    }
    Ok(())
}

/// Put the incoming file in its place, or beside the local one. The logs that were
/// put in place with it are added to `installed_logs`.
#[allow(clippy::too_many_arguments)]
fn install(
    root: &Root,
    dir: &target::Directory,
    conflict: Conflict<'_>,
    decision: Decision,
    current: Local,
    item: &Item,
    reader: &mut FileItemReader,
    source: &dyn ChunkSource,
    installed_logs: &mut Vec<(String, Decision)>,
) -> Result<(&'static str, Option<String>), Error> {
    let mut temp = if decision != Decision::Conflict {
        let (temp, file) = Temp::create(dir).map_err(io_error)?;
        verified_copy(reader, source, item, file, dir, conflict.name)?;
        // A new database must not wait beside its old log for a download, which can
        // take long or fail. So its logs are here before any of them is replaced.
        let brought = conflict.brought;
        let logs = brought
            .logs_to_install(Some(dir), conflict.path)
            .map_err(io_error)?;
        let mut log_temps = Vec::new();
        for (log, _) in &logs {
            let name = target::split(log).1;
            let (temp, file) = Temp::create(dir).map_err(io_error)?;
            verified_copy(reader, source, &brought.files[log], file, dir, name)?;
            log_temps.push((name, temp));
        }
        #[cfg(test)]
        BEFORE_INSTALL.with(|slot| {
            if let Some(hook) = slot.borrow_mut().take() {
                hook();
            }
        });
        if !root
            .still_named(conflict.parent, dir)
            .map_err(unsafe_path)?
        {
            return Err(unsafe_path(io::Error::other("parent was replaced")));
        }
        // The file can have been edited or opened during the download.
        if dir.read(conflict.name).map_err(io_error)? == current
            && brought
                .fits_its_neighbours(Some(dir), conflict.path)
                .map_err(io_error)?
            && brought
                .logs_to_install(Some(dir), conflict.path)
                .map_err(io_error)?
                == logs
        {
            if conflict.list_refused(root) {
                return Ok(("skipped", None));
            }
            temp.install(conflict.name).map_err(io_error)?;
            for (name, temp) in log_temps {
                temp.install(name).map_err(io_error)?;
            }
            after_rename()?;
            *installed_logs = logs;
            return Ok((decision.list(), None));
        }
        Some(temp)
    } else {
        None
    };
    for (name, copy) in conflict.candidates() {
        if conflict.list_refused(root) {
            return Ok(("skipped", None));
        }
        let preimage = dir.read(&name).map_err(io_error)?;
        let has_room = || {
            conflict
                .has_room(Some(dir), (&name, &copy), preimage)
                .map_err(io_error)
        };
        if !has_room()? {
            continue;
        }
        if preimage == Local::File(item.digest) {
            // The owned copy already contains these bytes.
            return Ok(("conflicts", Some(copy)));
        }
        if temp.is_none() {
            let (new, file) = Temp::create(dir).map_err(io_error)?;
            verified_copy(reader, source, item, file, dir, &name)?;
            temp = Some(new);
        }
        if !root
            .still_named(conflict.parent, dir)
            .map_err(unsafe_path)?
        {
            return Err(unsafe_path(io::Error::other("parent was replaced")));
        }
        if dir.read(&name).map_err(io_error)? != preimage || !has_room()? {
            continue;
        }
        if conflict.list_refused(root) {
            return Ok(("skipped", None));
        }
        temp.expect("prepared conflict file")
            .install(&name)
            .map_err(io_error)?;
        after_rename()?;
        return Ok(("conflicts", Some(copy)));
    }
    unreachable!("suffixes are unbounded")
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::{
        commit::{DataRef, ObjRef},
        envelope::ObjectType,
    };
    use std::{fs, path::PathBuf};

    struct Fixture {
        home: PathBuf,
        target: PathBuf,
        store: EngramStore,
        /// The computer the files come from, and its name.
        from: std::cell::Cell<(u8, &'static str)>,
        /// The machine id it published, and the ids on the account's list.
        machine: std::cell::Cell<Option<&'static str>>,
        listed: std::cell::RefCell<BTreeSet<[u8; 16]>>,
        /// The machine ids of other computers on that list.
        others: std::cell::RefCell<BTreeMap<[u8; 16], &'static str>>,
    }

    impl Fixture {
        fn new() -> Self {
            let (home, state) = crate::test_support::ceremony_test_state();
            let target = home.join("project");
            fs::create_dir(&target).unwrap();
            Self {
                home,
                target,
                store: state.store.unwrap(),
                from: std::cell::Cell::new((3, "Other PC")),
                machine: Default::default(),
                listed: Default::default(),
                others: Default::default(),
            }
        }

        fn record(&self) -> ProjectFileSource {
            ProjectFileSource {
                target_root: self.target.to_string_lossy().into(),
                project_id: "project".into(),
                computer: [self.from.get().0; 16],
                machine: self.machine.get().map(Into::into),
                name: Some(self.from.get().1.into()),
                path: "/other".into(),
                generation: 1,
                brought_at_ms: 100,
                outcome: Value::Null,
            }
        }

        fn merge(
            &self,
            files: &[(&str, &str)],
            bring: bool,
            fail: Option<&str>,
            params: Value,
        ) -> Result<Value, Error> {
            self.merge_with_list(files, bring, fail, params, false)
        }

        fn merge_with_list(
            &self,
            files: &[(&str, &str)],
            bring: bool,
            fail: Option<&str>,
            params: Value,
            implicit_list: bool,
        ) -> Result<Value, Error> {
            let mut chunks = Chunks {
                objects: BTreeMap::new(),
                fail: fail.map(|bytes| *blake3::hash(bytes.as_bytes()).as_bytes()),
            };
            let items = files
                .iter()
                .map(|(path, bytes)| {
                    let digest = *blake3::hash(bytes.as_bytes()).as_bytes();
                    let object_id = digest[..16].try_into().unwrap();
                    let raw_len = bytes.len() as u64;
                    chunks.objects.insert(object_id, bytes.as_bytes().to_vec());
                    Item {
                        path: (*path).into(),
                        kind: ItemKind::File,
                        mode: 0o755,
                        digest,
                        raw_len,
                        data: vec![DataRef::Whole {
                            obj: ObjRef {
                                object_id,
                                digest,
                                raw_len,
                                key_epoch: 0,
                                encoding_id: 0,
                                wire_len: 1,
                                wire_b3: [0; 32],
                            },
                        }],
                        symlink_target: String::new(),
                    }
                })
                .collect::<Vec<_>>();
            let (lists, items) = items
                .into_iter()
                .partition(|item| implicit_list && item.path == ".engram");
            let mut entries = vec![Entry {
                items,
                ..crate::test_support::restore_test_entry("repo/2f6f74686572/tree/2e", [0; 16])
            }];
            if implicit_list {
                let id = crate::repos::file_entry_id(&self.home.join("source"), ".engram");
                entries.push(Entry {
                    items: lists,
                    ..crate::test_support::restore_test_entry(&id, [0; 16])
                });
            }
            let record = self.record();
            let root = Root::open(&self.target).unwrap();
            let mut report = Report::with_page(Page::parse(&params).unwrap());
            let others = self.others.borrow();
            let listed = self.listed.borrow();
            let listed: Listed = listed
                .iter()
                .map(|id| {
                    let own = self.machine.get().filter(|_| *id == record.computer);
                    let machine = others.get(id).copied().or(own);
                    (*id, machine.map(String::from))
                })
                .collect();
            run(
                &root,
                &self.store,
                &record,
                &listed,
                entries,
                &chunks,
                bring,
                &mut report,
            )?;
            Ok(report.reply(1))
        }

        fn bring(&self, files: &[(&str, &str)]) -> Value {
            self.merge(files, true, None, json!({})).unwrap()
        }

        fn put(&self, name: &str, data: &str) {
            fs::write(self.target.join(name), data).unwrap();
        }
        fn get(&self, name: &str) -> String {
            fs::read_to_string(self.target.join(name)).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.home);
        }
    }

    #[test]
    fn implicit_project_list_preserves_local_edits_and_is_skipped_in_git() {
        let project = Fixture::new();
        let merge = |bring| {
            project
                .merge_with_list(
                    &[(".engram", "note\n"), ("sub/.engram", "nested")],
                    bring,
                    None,
                    json!({}),
                    true,
                )
                .unwrap()
        };
        project.put(".engram", "my-note\n");
        let preview = merge(false);
        assert_eq!(preview["conflicts"][0]["path"], ".engram");
        let brought = merge(true);
        assert_eq!(brought["conflicts"], preview["conflicts"]);
        assert_eq!(project.get(".engram"), "my-note\n");
        assert_eq!(
            project.get(brought["conflicts"][0]["copy"].as_str().unwrap()),
            "note\n"
        );
        assert_eq!(project.get("sub/.engram"), "nested");

        fs::remove_file(project.target.join(".engram")).unwrap();
        fs::create_dir(project.home.join(".git")).unwrap();
        for bring in [false, true] {
            let report = merge(bring);
            assert_eq!(report["skipped"], json!([".engram"]));
            assert!(!project.target.join(".engram").exists());
        }
        // A newly arriving nested list is not the root's implicit opt-in list.
        let nested = project
            .merge_with_list(
                &[(".engram", "note\n"), ("new/.engram", "nested")],
                true,
                None,
                json!({}),
                true,
            )
            .unwrap();
        assert_eq!(nested["newFiles"], json!(["new/.engram"]));
        assert_eq!(project.get("new/.engram"), "nested");
    }

    #[test]
    fn implicit_project_list_rechecks_git_before_install() {
        let project = Fixture::new();
        let target = project.target.clone();
        BEFORE_INSTALL.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                fs::create_dir(target.join(".git")).unwrap();
            }))
        });
        let report = project
            .merge_with_list(
                &[(".engram", "note\n"), ("note", "normal file")],
                true,
                None,
                json!({}),
                true,
            )
            .unwrap();
        assert_eq!(report["skipped"], json!([".engram"]));
        assert_eq!(report["newFiles"], json!(["note"]));
        assert_eq!(fs::read_dir(&project.target).unwrap().count(), 2);
    }

    struct Chunks {
        objects: BTreeMap<[u8; 16], Vec<u8>>,
        fail: Option<[u8; 32]>,
    }

    impl ChunkSource for Chunks {
        fn fetch(&self, object: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
            if self.fail == Some(object.digest) {
                return Err(RestoreError::ValidationFailed(
                    "interrupted between files".into(),
                ));
            }
            Ok(self.objects[&object.object_id].clone())
        }
    }

    impl MergeSource for Chunks {
        fn check_pin(&self, _rank: u64) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn project_files_merge_obeys_rules_in_order_and_replaces_its_own_copies() {
        let f = Fixture::new();
        f.put("already", "same");
        f.put("never", "mine");
        f.put("never.from-Other PC", "not our copy");
        let first = f.bring(&[
            ("already", "same"),
            ("never", "theirs"),
            ("deleted", "old"),
            ("edited", "old"),
            ("replaced", "old"),
            ("gone", "old"),
            ("edited-same", "old"),
            ("missing", "old"),
        ]);
        assert_eq!(first["unchanged"], json!(["already"]));
        assert_eq!(first["newFilesCount"], 6);
        assert_eq!(
            first["conflicts"],
            json!([{"path":"never","copy":"never.from-Other PC-2"}])
        );
        assert_eq!(f.get("never.from-Other PC"), "not our copy");
        fs::remove_file(f.target.join("deleted")).unwrap();
        fs::remove_file(f.target.join("missing")).unwrap();
        f.put("edited", "my edit");
        f.put("edited-same", "my other edit");
        let second = f.bring(&[
            ("already", "same"),
            ("never", "new source"),
            ("deleted", "old"),
            ("edited", "new source"),
            ("replaced", "new source"),
            ("edited-same", "old"),
            ("missing", "new source"),
        ]);
        assert_eq!(second["keptLocal"], json!(["deleted", "edited-same"]));
        assert_eq!(second["updated"], json!(["replaced"]));
        assert_eq!(second["removedOnSource"], json!(["gone"]));
        assert_eq!(
            second["conflicts"],
            json!([
                {"path":"edited","copy":"edited.from-Other PC"},
                {"path":"missing","copy":"missing.from-Other PC"},
                {"path":"never","copy":"never.from-Other PC-2"}
            ])
        );
        assert_eq!(f.get("edited"), "my edit");
        assert_eq!(f.get("edited.from-Other PC"), "new source");
        assert_eq!(f.get("never.from-Other PC-2"), "new source");
        assert_eq!(f.get("gone"), "old");
        assert_eq!(f.get("replaced"), "new source");
        assert!(!f.target.join("deleted").exists());
        assert!(!f.target.join("missing").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(
                fs::metadata(f.target.join("replaced"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o100,
                0
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn project_files_keeps_local_permissions_and_gives_new_files_the_backed_up_ones() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        let mode = |name: &str| {
            fs::metadata(f.target.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        // The fixture's incoming files are all mode 0755.
        f.bring(&[("shared", "old"), ("private", "old")]);
        assert_eq!(mode("shared"), 0o755);
        for (name, before) in [("shared", 0o644), ("private", 0o600)] {
            let path = f.target.join(name);
            fs::set_permissions(path, fs::Permissions::from_mode(before)).unwrap();
        }
        let report = f.bring(&[("shared", "new"), ("private", "new")]);
        assert_eq!(report["updatedCount"], 2);
        // Execute is added only for those who may read the local file.
        assert_eq!(mode("shared"), 0o755);
        assert_eq!(mode("private"), 0o700);
    }

    /// A backup does not record folder permissions, so a folder created here
    /// gets the ones an ordinary restore gives it.
    #[cfg(unix)]
    #[test]
    fn project_files_creates_folders_like_a_restore_and_leaves_existing_ones_alone() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        let mode = |name: &str| {
            fs::metadata(f.target.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        fs::create_dir(f.target.join("mine")).unwrap();
        fs::set_permissions(f.target.join("mine"), fs::Permissions::from_mode(0o700)).unwrap();
        let brought = [("mine/new/file", "x"), ("new/deep/file", "x")];
        f.bring(&brought);
        let expected = 0o755 & !restore::restore_umask();
        for created in ["mine/new", "new", "new/deep"] {
            assert_eq!(mode(created), expected, "{created}");
        }
        assert_eq!(mode("mine"), 0o700);

        // A folder an earlier bring created belongs to the person now.
        fs::set_permissions(f.target.join("new"), fs::Permissions::from_mode(0o750)).unwrap();
        f.bring(&[
            ("mine/new/file", "y"),
            ("new/deep/file", "y"),
            ("new/more", "y"),
        ]);
        assert_eq!(mode("new"), 0o750);
    }

    #[test]
    fn project_files_can_retry_after_rename_or_between_files() {
        for conflict in [false, true] {
            let f = Fixture::new();
            if conflict {
                f.put("a", "mine");
            }
            AFTER_RENAME.set(true);
            let inputs = [("a", "incoming"), ("b", "later")];
            let error = f.merge(&inputs, true, None, json!({})).unwrap_err();
            assert_eq!(error.0, "interrupted");
            assert!(!f.target.join("b").exists());
            assert!(f
                .store
                .project_file_baselines(f.target.to_str().unwrap())
                .unwrap()
                .is_empty());
            let report = f.bring(&inputs);
            if conflict {
                assert_eq!(f.get("a"), "mine");
                assert_eq!(f.get("a.from-Other PC"), "incoming");
                assert_eq!(f.get("a.from-Other PC-2"), "incoming");
                assert_eq!(report["conflicts"][0]["copy"], "a.from-Other PC-2");
                assert_eq!(report["conflictsCount"], 1);
            } else {
                assert_eq!(f.get("a"), "incoming");
                assert_eq!(report["unchanged"], json!(["a"]));
            }
            assert_eq!(f.get("b"), "later");
        }

        let f = Fixture::new();
        let inputs = [("a", "complete"), ("b", "later")];
        assert!(f.merge(&inputs, true, Some("later"), json!({})).is_err());
        assert_eq!(f.get("a"), "complete");
        assert!(!f.target.join("b").exists());
        assert_eq!(
            fs::read_dir(&f.target).unwrap().count(),
            1,
            "no partial or temporary file survives a failed read"
        );
        assert_eq!(f.bring(&inputs)["newFiles"], json!(["b"]));
    }

    /// A file nobody edited here is still someone's newer work if another
    /// computer brought it.
    #[test]
    fn project_files_from_a_second_computer_never_replace_what_the_first_brought() {
        let f = Fixture::new();
        f.bring(&[
            ("plan", "v1"),
            ("edited", "old"),
            ("deleted", "old"),
            ("shared", "same"),
            ("only-first", "x"),
        ]);
        f.bring(&[
            ("plan", "v2"),
            ("edited", "old"),
            ("deleted", "old"),
            ("shared", "same"),
            ("only-first", "x"),
        ]);
        f.put("edited", "my edit");
        fs::remove_file(f.target.join("deleted")).unwrap();

        f.from.set((4, "Laptop"));
        let second = [
            ("plan", "v1"),
            ("edited", "old"),
            ("deleted", "theirs"),
            ("shared", "same"),
        ];
        let conflicts = json!([
            {"path":"deleted","copy":"deleted.from-Laptop"},
            {"path":"plan","copy":"plan.from-Laptop"}
        ]);
        let preview = f.merge(&second, false, None, json!({})).unwrap();
        // Bringing the same files again must not take the first conflict as a
        // reason to replace the file.
        for report in [preview, f.bring(&second), f.bring(&second)] {
            assert_eq!(report["conflicts"], conflicts, "{report}");
            assert_eq!(report["updated"], json!([]), "{report}");
            assert_eq!(report["keptLocal"], json!(["edited"]), "{report}");
            assert_eq!(report["unchanged"], json!(["shared"]), "{report}");
            assert_eq!(
                report["removedOnSource"],
                json!([]),
                "this computer never had that file: {report}"
            );
        }
        assert_eq!(f.get("plan"), "v2");
        assert_eq!(f.get("plan.from-Laptop"), "v1");
        assert_eq!(f.get("edited"), "my edit");
        assert!(!f.target.join("deleted").exists());

        // The computer that brought the file can still update it.
        f.from.set((3, "Other PC"));
        let first = f.bring(&[("plan", "v3"), ("edited", "old"), ("deleted", "old")]);
        assert_eq!(first["updated"], json!(["plan"]));
        assert_eq!(first["removedOnSource"], json!(["only-first"]));
        assert_eq!(f.get("plan"), "v3");
    }

    /// Computer 3 left the account's list and is back as computer 5.
    #[test]
    fn project_files_of_a_computer_with_a_new_id_go_on_as_before() {
        let brought = |machines: [Option<&'static str>; 2], listed: &[u8]| {
            let f = Fixture::new();
            f.machine.set(machines[0]);
            f.bring(&[("plan", "v1"), ("gone", "x"), ("edited", "old")]);
            f.put("edited", "my edit");
            f.from.set((5, "Other PC"));
            f.machine.set(machines[1]);
            *f.listed.borrow_mut() = listed.iter().map(|id| [*id; 16]).collect();
            let first = f.bring(&[("plan", "v2"), ("edited", "new")]);
            let second = f.bring(&[("plan", "v3"), ("edited", "new")]);
            (first, second, f.get("plan"), f.get("edited"))
        };
        let same = [Some("one"), Some("one")];
        let (first, second, plan, edited) = brought(same, &[5, 7]);
        for report in [&first, &second] {
            assert_eq!(report["updated"], json!(["plan"]), "{report}");
            assert_eq!(report["removedOnSource"], json!(["gone"]), "{report}");
            assert_eq!(
                report["conflicts"],
                json!([{"path":"edited","copy":"edited.from-Other PC"}]),
                "{report}"
            );
        }
        assert_eq!((plan.as_str(), edited.as_str()), ("v3", "my edit"));

        // A copied computer beside its original, another machine, and files
        // that were brought before the machine was noted.
        for (machines, listed) in [
            (same, &[3, 5][..]),
            ([Some("one"), Some("two")], &[5]),
            ([None, Some("one")], &[5]),
            ([None, None], &[5]),
        ] {
            let (_, second, plan, edited) = brought(machines, listed);
            assert_eq!(second["updated"], json!([]), "{machines:?}: {second}");
            assert_eq!(second["removedOnSource"], json!([]), "{machines:?}");
            assert_eq!((plan.as_str(), edited.as_str()), ("v1", "my edit"));
        }
    }

    /// How many rows a bring writes, also when it only changes what the store
    /// knows about a file.
    #[test]
    fn project_files_writes_a_row_only_when_something_about_the_file_changed() {
        let f = Fixture::new();
        f.put("conflict", "mine");
        f.machine.set(Some("one"));
        f.listed.borrow_mut().insert([3; 16]);
        let files = [("a", "x"), ("b", "x"), ("conflict", "theirs")];
        let written = |files: &[(&str, &str)]| {
            RECORDED.set(0);
            f.bring(files);
            RECORDED.get()
        };
        assert_eq!(written(&files), 3);
        assert_eq!(written(&files), 0);
        assert_eq!(written(&[("a", "y"), files[1], files[2]]), 1);

        // The computer now reports another machine id.
        let files = [("a", "y"), files[1], files[2]];
        f.machine.set(Some("two"));
        assert_eq!(written(&files), 3);
        assert_eq!(written(&files), 0);

        // It left the account and is back with a new id.
        f.from.set((5, "Other PC"));
        *f.listed.borrow_mut() = [[5; 16]].into();
        assert_eq!(written(&files), 3);
        assert_eq!(written(&files), 0);

        // It left the account again, but its backups are still there.
        f.listed.borrow_mut().clear();
        assert_eq!(written(&files), 0);

        // Another computer has the same files. It may update them from now on.
        f.from.set((4, "Laptop"));
        f.machine.set(None);
        f.listed.borrow_mut().insert([4; 16]);
        assert_eq!(written(&files[..2]), 2);
        assert_eq!(written(&files[..2]), 0);
        assert_eq!(f.bring(&[("a", "z")])["updated"], json!(["a"]));
    }

    #[test]
    fn project_files_never_adopts_an_identical_unowned_conflict_copy() {
        let f = Fixture::new();
        f.put("a", "mine");
        f.put("a.from-Other PC", "incoming");
        assert_eq!(
            f.bring(&[("a", "incoming")])["conflicts"][0]["copy"],
            "a.from-Other PC-2"
        );
        f.bring(&[("a", "next")]);
        assert_eq!(f.get("a.from-Other PC"), "incoming");
        assert_eq!(f.get("a.from-Other PC-2"), "next");
    }

    /// Two computers called "Laptop" get a copy each, and only refresh their own.
    #[test]
    fn project_files_of_two_computers_with_one_name_never_replace_each_others_copy() {
        let f = Fixture::new();
        f.put("plan", "mine");
        let bring = |computer, data| {
            f.from.set((computer, "Laptop"));
            let preview = f.merge(&[("plan", data)], false, None, json!({})).unwrap();
            let report = f.bring(&[("plan", data)]);
            assert_eq!(preview["conflicts"], report["conflicts"]);
            let copy = report["conflicts"][0]["copy"].as_str().unwrap().to_owned();
            assert_eq!(f.get(&copy), data);
            copy
        };
        let (first, second) = ("plan.from-Laptop", "plan.from-Laptop-2");
        assert_eq!(bring(3, "third v1"), first);
        assert_eq!(bring(4, "fourth v1"), second);
        assert_eq!(f.get(first), "third v1");
        assert_eq!(bring(3, "third v2"), first);
        assert_eq!(bring(4, "fourth v2"), second);
        assert_eq!(f.get(first), "third v2");

        // The fourth computer now has the same version as the third. The copy
        // stands for both, so the third can't replace it any more.
        assert_eq!(bring(4, "third v2"), first);
        assert_eq!(bring(3, "third v3"), "plan.from-Laptop-3");
        assert_eq!(bring(4, "fourth v3"), second);
        assert_eq!(f.get(first), "third v2");
        assert_eq!(f.get("plan.from-Laptop-3"), "third v3");
        assert_eq!(f.get("plan"), "mine");
    }

    /// Computer 3 left the account's list and is back as computer 5. Its copies
    /// are still its own: one beside a local file, and one beside a file that
    /// computer 4 brought.
    #[test]
    fn project_files_of_a_computer_with_a_new_id_refreshes_its_own_conflict_copies() {
        let f = Fixture::new();
        f.put("mine", "mine");
        f.from.set((4, "Desktop"));
        f.bring(&[("theirs", "x")]);
        let conflicts = json!([
            {"path":"mine","copy":"mine.from-Laptop"},
            {"path":"theirs","copy":"theirs.from-Laptop"}
        ]);
        f.machine.set(Some("one"));
        for (computer, data) in [(3, "v1"), (5, "v1"), (5, "v2"), (5, "v3")] {
            f.from.set((computer, "Laptop"));
            *f.listed.borrow_mut() = [[4; 16], [computer; 16]].into();
            let files = [("mine", data), ("theirs", data)];
            let preview = f.merge(&files, false, None, json!({})).unwrap();
            for report in [preview, f.bring(&files)] {
                assert_eq!(report["conflicts"], conflicts, "{computer} {data}");
            }
            assert_eq!(f.get("mine.from-Laptop"), data);
            assert_eq!(f.get("theirs.from-Laptop"), data);
        }
        assert_eq!(
            (f.get("mine"), f.get("theirs")),
            ("mine".into(), "x".into())
        );
    }

    /// Laptop is computer 3 and comes back as computer 5. No file here names it
    /// as the one that brought it: it only left a copy, or another computer
    /// brought the same files later.
    #[test]
    fn project_files_finds_the_copies_of_a_computer_that_no_file_names() {
        let left_only_a_copy = |f: &Fixture| {
            f.machine.set(Some("one"));
            f.bring(&[("plan", "v1")]);
        };
        let its_files_came_again = |f: &Fixture| {
            f.machine.set(Some("one"));
            f.bring(&[("same", "x"), ("plan", "v1")]);
            f.from.set((4, "Desktop"));
            f.machine.set(Some("two"));
            f.bring(&[("same", "x"), ("plan", "d")]);
        };
        let published_its_machine_later = |f: &Fixture| {
            f.machine.set(None);
            f.bring(&[("plan", "v1")]);
            f.machine.set(Some("one"));
            f.bring(&[("plan", "v1")]);
        };
        let comes_back = |before: &dyn Fn(&Fixture), other: Option<&'static str>| {
            let f = Fixture::new();
            *f.listed.borrow_mut() = [[3; 16], [4; 16]].into();
            f.from.set((4, "Desktop"));
            f.machine.set(Some("two"));
            f.bring(&[("same", "x"), ("plan", "d")]);
            f.from.set((3, "Laptop"));
            before(&f);
            assert_eq!(f.get("plan.from-Laptop"), "v1");

            f.from.set((5, "Laptop"));
            f.machine.set(Some("one"));
            *f.listed.borrow_mut() = [[4; 16], [5; 16], [7; 16]].into();
            *f.others.borrow_mut() = other
                .map(|machine| ([7; 16], machine))
                .into_iter()
                .collect();
            let report = f.bring(&[("plan", "v2")]);
            let copy = report["conflicts"][0]["copy"].as_str().unwrap().to_owned();
            assert_eq!(f.get(&copy), "v2");
            assert_eq!(f.get("plan"), "d");
            copy
        };
        let ways: [&dyn Fn(&Fixture); 3] = [
            &left_only_a_copy,
            &its_files_came_again,
            &published_its_machine_later,
        ];
        for before in ways {
            assert_eq!(comes_back(before, Some("three")), "plan.from-Laptop");
            // A copied computer on the list has the same machine id. Perhaps the
            // old id was the other one's, so its copy stays.
            assert_eq!(comes_back(before, Some("one")), "plan.from-Laptop-2");
        }
    }

    /// A copied computer never replaces the files of the one it shares its
    /// machine id with, also under an id that one had before.
    #[test]
    fn project_files_of_a_copied_computer_stay_apart_from_the_other_one() {
        let f = Fixture::new();
        f.machine.set(Some("one"));
        f.bring(&[("plan", "v1")]);
        f.from.set((5, "Copy"));
        *f.listed.borrow_mut() = [[5; 16], [7; 16]].into();
        *f.others.borrow_mut() = [([7; 16], "one")].into();
        let report = f.bring(&[("plan", "older")]);
        assert_eq!(report["updatedCount"], 0, "{report}");
        assert_eq!(f.get("plan"), "v1");
        assert_eq!(f.get("plan.from-Copy"), "older");
    }

    /// The original leaves the account. Its files here can be newer than those of its
    /// copy, which now is the only listed computer with this machine id.
    #[test]
    fn project_files_of_a_copied_computer_stay_apart_after_the_other_one_left() {
        let with_the_original = |f: &Fixture| {
            f.bring(&[("plan", "v1")]);
        };
        // The disk is copied after that bring, and then a third computer brings files.
        let with_a_third_computer = |f: &Fixture| {
            f.listed.borrow_mut().remove(&[5; 16]);
            f.bring(&[("plan", "v1")]);
            f.listed.borrow_mut().insert([5; 16]);
            f.from.set((4, "Desktop"));
            f.machine.set(Some("two"));
            f.bring(&[("other", "x")]);
        };
        let ways: [&dyn Fn(&Fixture); 2] = [&with_the_original, &with_a_third_computer];
        for bring_while_both_are_listed in ways {
            let f = Fixture::new();
            f.machine.set(Some("one"));
            *f.listed.borrow_mut() = [[3; 16], [4; 16], [5; 16]].into();
            *f.others.borrow_mut() = [([3; 16], "one"), ([5; 16], "one")].into();
            bring_while_both_are_listed(&f);

            f.from.set((5, "Copy"));
            f.machine.set(Some("one"));
            f.listed.borrow_mut().remove(&[3; 16]);
            let files = [("plan", "older")];
            let preview = f.merge(&files, false, None, json!({})).unwrap();
            for report in [preview, f.bring(&files)] {
                assert_eq!(report["updatedCount"], 0, "{report}");
                assert_eq!(report["conflicts"][0]["copy"], "plan.from-Copy");
            }
            assert_eq!(f.get("plan"), "v1");
        }
    }

    /// The program that recorded this copy didn't note its computer.
    #[test]
    fn project_files_keeps_a_copy_from_an_unknown_computer() {
        let f = Fixture::new();
        f.put("plan", "mine");
        f.put("plan.from-Other PC", "v1");
        let copy = "plan.from-Other PC".to_owned();
        f.store
            .record_project_file(
                &f.record(),
                "plan",
                &FileBaseline {
                    copies: [(copy, *blake3::hash(b"v1").as_bytes())].into(),
                    ..FileBaseline::default()
                },
            )
            .unwrap();
        for (data, copy) in [
            ("v1", "plan.from-Other PC"),
            ("v2", "plan.from-Other PC-2"),
            ("v3", "plan.from-Other PC-2"),
        ] {
            assert_eq!(f.bring(&[("plan", data)])["conflicts"][0]["copy"], copy);
        }
        assert_eq!(f.get("plan.from-Other PC"), "v1");
        assert_eq!(f.get("plan.from-Other PC-2"), "v3");
    }

    #[test]
    fn project_files_checks_the_live_file_after_streaming_before_install() {
        let f = Fixture::new();
        f.bring(&[("a", "baseline")]);
        let live = f.target.join("a");
        BEFORE_INSTALL.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || fs::write(live, "late edit").unwrap()))
        });
        let report = f.bring(&[("a", "incoming")]);
        assert_eq!(report["updatedCount"], 0);
        assert_eq!(report["conflictsCount"], 1);
        assert_eq!(f.get("a"), "late edit");
        assert_eq!(f.get("a.from-Other PC"), "incoming");
    }

    /// Bring a file twice, with `log` beside it in between, and return where
    /// the second version is and what the report says.
    fn bring_beside(f: &Fixture, log: &str) -> Value {
        f.bring(&[("x.db", "v1")]);
        f.put(log, "changes made here");
        let preview = f.merge(&[("x.db", "v2")], false, None, json!({})).unwrap();
        let report = f.bring(&[("x.db", "v2")]);
        assert_eq!(preview["conflicts"], report["conflicts"], "{log}");
        assert_eq!(f.get(log), "changes made here");
        report
    }

    /// With a write-ahead log, a database can be edited while its own file
    /// still has the bytes of the last bring.
    #[test]
    fn project_files_never_replaces_a_file_beside_a_log_that_stays() {
        for log in ["x.db-wal", "x.db-journal"] {
            let f = Fixture::new();
            let report = bring_beside(&f, log);
            assert_eq!(report["updatedCount"], 0, "{report}");
            assert_eq!(
                report["conflicts"],
                json!([{"path":"x.db","copy":"x.db.from-Other PC"}])
            );
            assert_eq!(f.get("x.db"), "v1");
            assert_eq!(f.get("x.db.from-Other PC"), "v2");

            // The person opened the copy as well, and its log is still there.
            let of_the_copy = log.replace("x.db", "x.db.from-Other PC");
            f.put(&of_the_copy, "changes made here");
            for (data, copy) in [
                ("v3", "x.db.from-Other PC-2"),
                ("v4", "x.db.from-Other PC-2"),
            ] {
                let report = f.bring(&[("x.db", data)]);
                assert_eq!(report["conflicts"][0]["copy"], copy, "{report}");
                assert_eq!(f.get(copy), data);
            }
            assert_eq!(f.get("x.db.from-Other PC"), "v2");

            // Closing a database without changes removes its log.
            fs::remove_file(f.target.join(log)).unwrap();
            assert_eq!(f.bring(&[("x.db", "v5")])["updated"], json!(["x.db"]));
            assert_eq!(f.get("x.db"), "v5");
        }
    }

    /// These systems find the log of `x.db` under this name, too.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn project_files_finds_a_log_in_another_spelling() {
        let f = Fixture::new();
        assert_eq!(bring_beside(&f, "X.DB-WAL")["conflictsCount"], 1);
        assert_eq!(f.get("x.db"), "v1");
    }

    #[test]
    fn project_files_replaces_a_database_together_with_its_log() {
        let f = Fixture::new();
        f.bring(&[("x.db", "v1"), ("x.db-wal", "log 1")]);
        let both = [("x.db", "v2"), ("x.db-wal", "log 2")];
        let report = f.bring(&both);
        assert_eq!(report["updated"], json!(["x.db", "x.db-wal"]), "{report}");
        assert_eq!(f.get("x.db-wal"), "log 2");

        // The log is gone on the other computer, and removals don't delete
        // files here.
        let report = f.bring(&[("x.db", "v3")]);
        assert_eq!(report["removedOnSource"], json!(["x.db-wal"]));
        assert_eq!(report["conflicts"][0]["copy"], "x.db.from-Other PC");
        assert_eq!(
            (f.get("x.db"), f.get("x.db-wal")),
            ("v2".into(), "log 2".into())
        );

        // One of the two was edited here, so neither is replaced.
        f.put("x.db-wal", "changes made here");
        let report = f.bring(&[("x.db", "v4"), ("x.db-wal", "log 4")]);
        assert_eq!(report["conflictsCount"], 2, "{report}");
        assert_eq!(f.get("x.db"), "v2");
        assert_eq!(f.get("x.db-wal"), "changes made here");
    }

    /// While a log is downloaded, the connection can break off, and the person can
    /// open the database after that.
    #[test]
    fn project_files_replaces_a_database_only_once_its_log_is_here_too() {
        let f = Fixture::new();
        f.bring(&[("x.db", "v1"), ("x.db-more", "a"), ("x.db-wal", "log 1")]);
        let content = || (f.get("x.db"), f.get("x.db-wal"));
        let second = [("x.db", "v2"), ("x.db-more", "b"), ("x.db-wal", "log 2")];
        f.merge(&second, true, Some("log 2"), json!({}))
            .unwrap_err();
        assert_eq!(content(), ("v1".into(), "log 1".into()));
        assert_eq!(fs::read_dir(&f.target).unwrap().count(), 3, "no leftovers");

        // The log comes right after its database, not after the file between them.
        f.merge(&second, true, Some("b"), json!({})).unwrap_err();
        assert_eq!(content(), ("v2".into(), "log 2".into()));

        // Both were recorded, so newer versions replace them.
        let report = f.bring(&[("x.db", "v3"), ("x.db-more", "b"), ("x.db-wal", "log 3")]);
        assert_eq!(
            report["updated"],
            json!(["x.db", "x.db-more", "x.db-wal"]),
            "{report}"
        );
        assert_eq!(content(), ("v3".into(), "log 3".into()));
    }

    #[test]
    fn project_files_looks_at_the_log_that_it_replaces_again_before_install() {
        let f = Fixture::new();
        f.bring(&[("x.db", "v1"), ("x.db-wal", "log 1")]);
        let log = f.target.join("x.db-wal");
        BEFORE_INSTALL.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || fs::write(log, "late").unwrap()))
        });
        let report = f.bring(&[("x.db", "v2"), ("x.db-wal", "log 2")]);
        assert_eq!(report["conflictsCount"], 2, "{report}");
        assert_eq!(f.get("x.db"), "v1");
        assert_eq!(f.get("x.db-wal"), "late");
        assert_eq!(f.get("x.db.from-Other PC"), "v2");
        assert_eq!(f.get("x.db-wal.from-Other PC"), "log 2");
    }

    /// The log of another computer's database would change the one here.
    #[test]
    fn project_files_never_puts_a_log_beside_a_database_that_stays() {
        let f = Fixture::new();
        f.bring(&[("x.db", "v1")]);
        f.put("x.db", "my edit");
        f.put("notes", "only here");
        let files = [
            ("notes-journal", "log"),
            ("x.db", "v1"),
            ("x.db-wal", "log"),
        ];
        let preview = f.merge(&files, false, None, json!({})).unwrap();
        for report in [preview, f.bring(&files)] {
            assert_eq!(report["keptLocal"], json!(["x.db"]), "{report}");
            assert_eq!(
                report["conflicts"],
                json!([
                    {"path":"notes-journal","copy":"notes-journal.from-Other PC"},
                    {"path":"x.db-wal","copy":"x.db-wal.from-Other PC"}
                ])
            );
        }
        assert_eq!(f.get("x.db"), "my edit");
        for log in ["x.db-wal", "notes-journal"] {
            assert!(!f.target.join(log).exists(), "{log}");
        }
    }

    /// This bring has a file with the name that the log of the copy would have,
    /// in a spelling that some systems take for the same name.
    #[test]
    fn project_files_never_names_a_copy_like_the_database_of_an_incoming_log() {
        let f = Fixture::new();
        f.put("x.db", "mine");
        let files = [("x.db", "theirs"), ("x.db.FROM-other pc-WAL", "log")];
        let report = f.bring(&files);
        assert_eq!(
            report["conflicts"],
            json!([{"path":"x.db","copy":"x.db.from-Other PC-2"}])
        );
        assert_eq!(report["newFiles"], json!(["x.db.FROM-other pc-WAL"]));
    }

    #[test]
    fn project_files_looks_for_a_log_again_before_install() {
        let f = Fixture::new();
        f.bring(&[("x.db", "v1")]);
        let log = f.target.join("x.db-wal");
        BEFORE_INSTALL.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || fs::write(log, "late").unwrap()))
        });
        let report = f.bring(&[("x.db", "v2")]);
        assert_eq!(report["conflictsCount"], 1, "{report}");
        assert_eq!(f.get("x.db"), "v1");
        assert_eq!(f.get("x.db.from-Other PC"), "v2");
    }

    #[test]
    fn project_files_replaces_a_read_only_file_and_keeps_it_read_only() {
        let f = Fixture::new();
        f.bring(&[("a", "v1"), ("b", "v1")]);
        let a = f.target.join("a");
        let mark = |read_only| {
            let mut permissions = fs::metadata(&a).unwrap().permissions();
            permissions.set_readonly(read_only);
            fs::set_permissions(&a, permissions).unwrap();
        };
        mark(true);
        let second = f.bring(&[("a", "v2"), ("b", "v2")]);
        assert_eq!(second["updated"], json!(["a", "b"]));
        assert_eq!((f.get("a"), f.get("b")), ("v2".into(), "v2".into()));
        assert!(fs::metadata(&a).unwrap().permissions().readonly());
        #[cfg(windows)]
        mark(false);
    }

    /// macOS and Linux allow these names. Where the system can't hold one, the
    /// rest of the project still arrives.
    #[test]
    fn project_files_skips_only_the_names_this_system_cannot_hold() {
        let f = Fixture::new();
        let paths = ["aux/inside.txt", "notes: plan.md", "ok.txt", "sub/aux.c"];
        let files = paths.map(|path| (path, "x"));
        let (brought, skipped) = if cfg!(windows) {
            (
                json!(["ok.txt"]),
                json!(["aux/inside.txt", "notes: plan.md", "sub/aux.c"]),
            )
        } else {
            (json!(paths), json!([]))
        };
        for bring in [false, true] {
            let report = f.merge(&files, bring, None, json!({})).unwrap();
            assert_eq!(report["newFiles"], brought, "{report}");
            assert_eq!(report["skipped"], skipped, "{report}");
        }
        assert_eq!(f.get("ok.txt"), "x");

        // No backup holds a path like this one, so it is still damage.
        for outside in ["../outside.txt", "sub/../../outside.txt"] {
            let error = f
                .merge(&[("ok.txt", "x"), (outside, "x")], true, None, json!({}))
                .unwrap_err();
            assert_eq!(error.0, "object_corrupt", "{outside}");
        }
    }

    /// Another program has the file open and lets nobody replace it.
    #[cfg(windows)]
    #[test]
    fn project_files_names_a_file_it_cannot_replace_and_keeps_its_read_only_mark() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let f = Fixture::new();
        fs::create_dir(f.target.join("src")).unwrap();
        f.bring(&[("src/a", "v1")]);
        let a = f.target.join("src").join("a");
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&a)
            .unwrap();
        let writable = fs::metadata(&a).unwrap().permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&a, read_only).unwrap();
        let error = f
            .merge(&[("src/a", "v2")], true, None, json!({}))
            .unwrap_err();
        assert_eq!(error.0, "restore_failed");
        assert!(error.1.starts_with("src/a: "), "{}", error.1);
        assert!(fs::metadata(&a).unwrap().permissions().readonly());
        assert_eq!(fs::read(&a).unwrap(), b"v1");
        assert_eq!(fs::read_dir(f.target.join("src")).unwrap().count(), 1);

        drop(held);
        let second = f.bring(&[("src/a", "v2")]);
        assert_eq!(second["updated"], json!(["src/a"]));
        fs::set_permissions(&a, writable).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn project_files_names_the_file_a_bring_or_a_preview_stops_at() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        f.bring(&[("a", "v1"), ("src/b", "v1")]);
        let mode = |path: &str, mode| {
            fs::set_permissions(f.target.join(path), fs::Permissions::from_mode(mode)).unwrap();
        };
        let stops = |bring, code| {
            let error = f
                .merge(&[("a", "v2"), ("src/b", "v2")], bring, None, json!({}))
                .unwrap_err();
            assert_eq!(error.0, code);
            assert!(error.1.starts_with("src/b: "), "{}", error.1);
        };
        // No new file can be created beside it.
        mode("src", 0o500);
        stops(true, "restore_failed");
        // It can't even be looked at.
        mode("src", 0o700);
        mode("src/b", 0o000);
        stops(false, "restore_failed");
        stops(true, "restore_failed");
        mode("src/b", 0o600);
        mode("src", 0o000);
        stops(true, "restore_target_unsafe");
        mode("src", 0o700);
        assert_eq!(f.get("a"), "v2");
    }

    #[cfg(unix)]
    #[test]
    fn project_files_refuses_a_directory_symlink_without_writing_through_it() {
        let f = Fixture::new();
        let outside = f.home.join("outside");
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, f.target.join("linked")).unwrap();
        let error = f
            .merge(&[("linked/nested/file", "private")], true, None, json!({}))
            .unwrap_err();
        assert_eq!(error.0, "restore_target_unsafe");
        assert!(fs::read_dir(outside).unwrap().next().is_none());
    }

    #[test]
    fn project_files_paged_preview_sorts_and_reports_next_without_writing() {
        let f = Fixture::new();
        let inputs = [
            ("third", "incoming"),
            ("first", "incoming"),
            ("second", "incoming"),
        ];
        let first = f
            .merge(
                &inputs,
                false,
                Some("incoming"),
                json!({"list":"newFiles","limit":2}),
            )
            .unwrap();
        assert_eq!(
            first,
            json!({"generation":1,"newFiles":["first","second"],"next":"second"})
        );
        let last = f
            .merge(
                &inputs,
                false,
                Some("incoming"),
                json!({"list":"newFiles","limit":2,"after":first["next"]}),
            )
            .unwrap();
        assert_eq!(
            last,
            json!({"generation":1,"newFiles":["third"],"next":null})
        );
        assert!(fs::read_dir(&f.target).unwrap().next().is_none());
        assert!(f
            .store
            .project_file_baselines(f.target.to_str().unwrap())
            .unwrap()
            .is_empty());
    }

    /// Every page of a list on its own, and how many local files it read.
    fn pages(f: &Fixture, files: &[(&str, &str)], list: &str) -> (Vec<Value>, Vec<usize>) {
        let (mut items, mut reads, mut after) = (Vec::new(), Vec::new(), Value::Null);
        loop {
            target::FILES_READ.set(0);
            let params = json!({"list":list,"limit":2,"after":after});
            let mut page = f.merge(files, false, None, params).unwrap();
            reads.push(target::FILES_READ.get());
            items.extend(page[list].as_array().unwrap().iter().cloned());
            after = page["next"].take();
            if after.is_null() {
                return (items, reads);
            }
        }
    }

    #[test]
    fn project_files_paged_preview_reads_only_the_files_a_page_depends_on() {
        let f = Fixture::new();
        let names = ["a", "b", "c", "d", "e"];
        f.bring(&[&names.map(|name| (name, "v1"))[..], &[("gone", "v1")]].concat());
        let next = names.map(|name| (name, "v2"));
        let whole = f.merge(&next, false, None, json!({})).unwrap();

        // Each page reads its two files and the one that shows that more follow.
        let (updated, reads) = pages(&f, &next, "updated");
        assert_eq!(json!(updated), whole["updated"]);
        assert_eq!(updated.len(), 5);
        assert_eq!(reads, [3, 3, 1]);
        // The records alone answer these.
        for (list, items) in [("removedOnSource", 1), ("keptLocal", 0), ("newFiles", 0)] {
            let (found, reads) = pages(&f, &next, list);
            assert_eq!(json!(found), whole[list]);
            assert_eq!((found.len(), reads), (items, vec![0]), "{list}");
        }

        // The two long names are cut to the same name for their copies, so the
        // second one's name depends on a file of an earlier page.
        let long = ["a", "b"].map(|end| "x".repeat(250) + end);
        for name in ["b", "d", long[0].as_str(), long[1].as_str()] {
            f.put(name, "mine");
        }
        let next = [
            ("b", "v2"),
            ("c", "v2"),
            ("d", "v2"),
            (long[0].as_str(), "v2"),
            (long[1].as_str(), "v2"),
        ];
        let whole = f.merge(&next, false, None, json!({})).unwrap();
        let (conflicts, _) = pages(&f, &next[2..], "conflicts");
        assert_ne!(conflicts[1]["copy"], conflicts[2]["copy"]);
        let (conflicts, _) = pages(&f, &next, "conflicts");
        assert_eq!(json!(conflicts), whole["conflicts"]);
        assert_eq!(conflicts.len(), 4);
    }
}
