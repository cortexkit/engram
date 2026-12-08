use super::{
    database_names::DatabaseRestoreNames, object_read_refusal, restore_plan_error,
    restore_plan_json, RestoreSelection, ScopedPaths,
};
use crate::{hex16, hex_to_16, ProvisionalDirectory};
use engram_core::commit::Entry;
use engram_core::restore::{
    self, ChunkSource, PlannedAction, PlannedChange, PreparedEntry, RestoreError, RestoreJournal,
    RestoreRun, RestoreState,
};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat, CWD};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Seek};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

type Refusal = (String, String);
const SCRATCH_PREFIX: &str = "private-target-";
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const PRIVATE_DIR: Mode = Mode::from_bits_truncate(0o700);
const PRIVATE_FILE: Mode = Mode::from_bits_truncate(0o600);

pub(super) fn abandoned_scratch_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(SCRATCH_PREFIX))
        .and_then(hex_to_16)
        .is_some()
}

fn unsafe_target() -> Refusal {
    (
        "restore_target_unsafe".into(),
        "privateTarget needs an existing, empty, daemon-owned directory with mode 0700 and no symlink at targetRoot".into(),
    )
}

fn failed(error: impl std::fmt::Display) -> Refusal {
    ("restore_failed".into(), format!("private restore: {error}"))
}

fn creating(error: Errno) -> Refusal {
    match error {
        Errno::EXIST | Errno::NOTEMPTY | Errno::NOTDIR | Errno::NOENT | Errno::LOOP => {
            unsafe_target()
        }
        other => failed(other),
    }
}

pub(super) struct PrivateTarget(OwnedFd);

pub(super) struct Request<'a> {
    pub restore_root: &'a Path,
    pub restore_id: [u8; 16],
    pub entries: Vec<Entry>,
    pub requested: Option<RestoreSelection>,
    pub source: &'a dyn ChunkSource,
    pub generation_label: u64,
    pub origin: super::RestoreOrigin,
    pub warnings: Vec<Value>,
    pub dry_run: bool,
}

impl PrivateTarget {
    pub(super) fn open(root: Option<&str>) -> Result<Self, Refusal> {
        Self::open_for_owner(root, geteuid().as_raw())
    }

    fn open_for_owner(root: Option<&str>, owner: u32) -> Result<Self, Refusal> {
        let root = root
            .map(Path::new)
            .filter(|path| path.is_absolute())
            .ok_or_else(unsafe_target)?;
        // Strip a trailing slash or `/.` so neither can defeat final-component NOFOLLOW.
        let name = root.file_name().ok_or_else(unsafe_target)?;
        let path = root.parent().ok_or_else(unsafe_target)?.join(name);
        let fd = fs::openat(CWD, path, DIRECTORY, Mode::empty()).map_err(|_| unsafe_target())?;
        check_root(&fd, owner)?;
        Directory::default().check_contents(&fd)?;
        Ok(Self(fd))
    }

    pub(super) fn restore(self, request: Request<'_>) -> Result<Value, Refusal> {
        let Request {
            restore_root,
            restore_id,
            entries,
            requested,
            source,
            generation_label,
            origin,
            mut warnings,
            dry_run,
        } = request;
        let work = restore_root.join(format!("{SCRATCH_PREFIX}{}", hex16(&restore_id)));
        // Scope selectors against an absent path in Engram's scratch area, not
        // the caller's pathname, which may no longer name the opened directory.
        let absent = work.join("preview-target");
        let mut targets = entries
            .iter()
            .map(|entry| {
                let key =
                    restore::restore_entry_key(&entry.entry_id).map_err(restore_plan_error)?;
                Ok((entry.entry_id.clone(), absent.join(key)))
            })
            .collect::<Result<BTreeMap<_, _>, Refusal>>()?;
        // Vault recovery can run before the modules are installed. Use the
        // names in the backup rather than depending on a local catalog.
        let (entries, labels) = match requested.filter(RestoreSelection::has_children) {
            Some(requested) => requested.scope(
                entries,
                &mut targets,
                false,
                &DatabaseRestoreNames::default(),
            )?,
            None => (entries, ScopedPaths::default()),
        };
        if dry_run {
            let preview =
                restore::plan_restore_preview(&entries, &targets).map_err(restore_plan_error)?;
            for (entry, path) in preview.unconfirmed_page_dbs {
                let (entry, path) = labels.item(&entry, &path);
                warnings.push(json!({"code": "page_db_preview_identity_unconfirmed", "entry": entry, "path": path}));
            }
            return Ok(json!({
                "generation": generation_label,
                "dryRun": true,
                "origin": origin.json(),
                "warnings": warnings,
                "plan": restore_plan_json(&preview.plan, &labels),
                "report": labels.report(preview.report),
                "detail": "dry run: no payload fetched or files written",
            }));
        }

        std::fs::create_dir_all(restore_root).map_err(failed)?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&work)
            .map_err(failed)?;
        let _scratch = ProvisionalDirectory::new(work.clone());
        let run = RestoreRun {
            scratch_dirs: BTreeMap::new(),
            targets: BTreeMap::new(),
            work_dir: work.clone(),
            source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut prepared = Preparations::default();
        let report = run
            .prepare(&entries, &mut prepared)
            .map_err(|error| match error {
                RestoreError::ObjectReadUnavailable(error) => {
                    object_read_refusal(&error, "prepare")
                }
                error => failed(format!("prepare: {error:?}")),
            })?;

        let mut output = Directory::default();
        let mut plan = Vec::new();
        for entry in &entries {
            let id = &entry.entry_id;
            let dest = targets[id].strip_prefix(&absent).map_err(failed)?;
            let key = restore::restore_entry_key(id).map_err(restore_plan_error)?;
            let temp = work.join("tmp").join(key);
            let prep = prepared
                .0
                .remove(id)
                .ok_or_else(|| failed("missing verified preparation"))?;
            let file_root = engram_core::repo_backup::file_basename(id).is_some();
            if !file_root {
                output.directory(dest)?;
            }
            for (path, node) in prep.nodes {
                plan.push(PlannedChange {
                    entry_id: id.clone(),
                    path: path.clone(),
                    action: PlannedAction::Add,
                    bytes: node.bytes,
                    target_fingerprint: None,
                });
                let (src, dest) = if file_root {
                    (temp.clone(), dest.to_path_buf())
                } else {
                    (temp.join(&path), dest.join(&path))
                };
                output.insert(&dest, Payload::File(src, node))?;
            }
        }

        #[cfg(test)]
        BEFORE_PUBLISH.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        self.publish(&mut output)?;
        Ok(json!({
            "generation": generation_label,
            "origin": origin.json(),
            "warnings": warnings,
            "restored": entries.iter().map(|entry| labels.selector(&entry.entry_id)).collect::<Vec<_>>(),
            "plan": restore_plan_json(&plan, &labels),
            "report": labels.report(report),
            "preRestoreBackup": null,
            "preRestoreBackups": {},
            "retainedUnconsentedData": [],
            "detail": "restored to the verified private target",
        }))
    }

    fn publish(&self, output: &mut Directory) -> Result<(), Refusal> {
        let owner = geteuid().as_raw();
        check_root(&self.0, owner)?;
        Directory::default().check_contents(&self.0)?;
        let publication = output
            .publish(&self.0)
            .and_then(|()| output.check_contents(&self.0));
        let result = check_root(&self.0, owner).and(publication);
        if result.is_err() {
            output.rollback(&self.0);
        }
        result
    }
}

fn check_root(fd: &OwnedFd, owner: u32) -> Result<(), Refusal> {
    let stat = fs::fstat(fd).map_err(|_| unsafe_target())?;
    if stat.st_uid == owner && stat.st_nlink > 0 && Mode::from_raw_mode(stat.st_mode) == PRIVATE_DIR
    {
        Ok(())
    } else {
        Err(unsafe_target())
    }
}

// Preparation is scratch only. Its dedicated directory can be reclaimed at
// boot without a journal because it can never hold a pre-restore copy.
#[derive(Default)]
struct Preparations(BTreeMap<String, PreparedEntry>);

impl RestoreJournal for Preparations {
    fn record(&mut self, _: &str, _: RestoreState) -> Result<(), RestoreError> {
        Err(RestoreError::JournalWrite(io::Error::other(
            "private restore only prepares scratch",
        )))
    }

    fn states(&self) -> BTreeMap<String, RestoreState> {
        self.0
            .keys()
            .map(|id| (id.clone(), RestoreState::Prepared))
            .collect()
    }

    fn record_preparation(
        &mut self,
        id: &str,
        state: RestoreState,
        preparation: PreparedEntry,
    ) -> Result<(), RestoreError> {
        if state != RestoreState::Prepared {
            return self.record(id, state);
        }
        self.0.insert(id.to_owned(), preparation);
        Ok(())
    }

    fn preparation(&self, id: &str) -> Option<PreparedEntry> {
        self.0.get(id).cloned()
    }
}

#[derive(Default)]
struct Directory(BTreeMap<OsString, Node>);

struct Node {
    payload: Payload,
    created: Option<Stat>,
}

enum Payload {
    Directory(Directory),
    File(PathBuf, restore::PreparedNode),
}

impl Directory {
    fn descend(&mut self, name: &OsStr) -> Result<&mut Self, Refusal> {
        let node = self.0.entry(name.to_owned()).or_insert_with(|| Node {
            payload: Payload::Directory(Self::default()),
            created: None,
        });
        match &mut node.payload {
            Payload::Directory(dir) => Ok(dir),
            Payload::File(..) => Err(failed("overlapping private restore output paths")),
        }
    }

    fn directory(&mut self, path: &Path) -> Result<&mut Self, Refusal> {
        let mut dir = self;
        for component in path.components() {
            let Component::Normal(name) = component else {
                return Err(failed("non-relative private restore output path"));
            };
            dir = dir.descend(name)?;
        }
        Ok(dir)
    }

    fn insert(&mut self, path: &Path, payload: Payload) -> Result<(), Refusal> {
        let name = path
            .file_name()
            .ok_or_else(|| failed("missing private restore file name"))?;
        let parent = self.directory(
            path.parent()
                .ok_or_else(|| failed("missing private restore parent"))?,
        )?;
        match parent.0.entry(name.to_owned()) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(Node {
                    payload,
                    created: None,
                });
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(_) => {
                Err(failed("overlapping private restore output paths"))
            }
        }
    }

    fn check_contents(&self, parent: &OwnedFd) -> Result<(), Refusal> {
        let mut count = 0;
        for entry in Dir::read_from(parent).map_err(|_| unsafe_target())? {
            let entry = entry.map_err(|_| unsafe_target())?;
            let bytes = entry.file_name().to_bytes();
            if matches!(bytes, b"." | b"..") {
                continue;
            }
            count += 1;
            let name = OsStr::from_bytes(bytes);
            let node = self.0.get(name).ok_or_else(unsafe_target)?;
            let actual = stat_child(parent, name).map_err(|_| unsafe_target())?;
            if !node
                .created
                .as_ref()
                .is_some_and(|expected| same_inode(expected, &actual))
                || actual.st_uid != geteuid().as_raw()
            {
                return Err(unsafe_target());
            }
            match &node.payload {
                Payload::Directory(dir) => {
                    let fd = open_child(parent, name, &actual).ok_or_else(unsafe_target)?;
                    check_root(&fd, geteuid().as_raw())?;
                    dir.check_contents(&fd)?;
                }
                Payload::File(_, prepared)
                    if !prepared.symlink && Mode::from_raw_mode(actual.st_mode) != PRIVATE_FILE =>
                {
                    return Err(unsafe_target());
                }
                Payload::File(..) => {}
            }
        }
        if count != self.0.len() {
            return Err(unsafe_target());
        }
        Ok(())
    }

    fn publish(&mut self, parent: &OwnedFd) -> Result<(), Refusal> {
        for (name, node) in &mut self.0 {
            match &mut node.payload {
                Payload::Directory(dir) => {
                    fs::mkdirat(parent, name, PRIVATE_DIR).map_err(creating)?;
                    let actual = stat_child(parent, name).map_err(creating)?;
                    if FileType::from_raw_mode(actual.st_mode) != FileType::Directory
                        || actual.st_uid != geteuid().as_raw()
                    {
                        return Err(unsafe_target());
                    }
                    let fd = open_child(parent, name, &actual).ok_or_else(unsafe_target)?;
                    node.created = Some(actual);
                    fs::fchmod(&fd, PRIVATE_DIR).map_err(failed)?;
                    dir.publish(&fd)?;
                }
                Payload::File(src, prepared) if prepared.symlink => {
                    let target = std::fs::read_link(src).map_err(failed)?;
                    let bytes = target.as_os_str().as_bytes();
                    if bytes.len() as u64 != prepared.bytes
                        || blake3::hash(bytes).as_bytes() != &prepared.digest
                    {
                        return Err(failed("prepared symlink did not match its verified digest"));
                    }
                    fs::symlinkat(&target, parent, name).map_err(creating)?;
                    let stat = stat_child(parent, name).map_err(creating)?;
                    if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink
                        || stat.st_uid != geteuid().as_raw()
                        || fs::readlinkat(parent, name, Vec::new())
                            .map_err(creating)?
                            .as_bytes()
                            != bytes
                    {
                        return Err(unsafe_target());
                    }
                    node.created = Some(stat);
                }
                Payload::File(src, prepared) => {
                    // The preparation preserves captured permissions. Make only
                    // the private scratch copy readable, even for mode 000 files.
                    std::fs::set_permissions(&*src, std::fs::Permissions::from_mode(0o600))
                        .map_err(failed)?;
                    let mut source = std::fs::File::open(src).map_err(failed)?;
                    let fd = fs::openat(
                        parent,
                        name,
                        OFlags::RDWR
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::CLOEXEC,
                        PRIVATE_FILE,
                    )
                    .map_err(creating)?;
                    node.created = Some(fs::fstat(&fd).map_err(failed)?);
                    fs::fchmod(&fd, PRIVATE_FILE).map_err(failed)?;
                    let mut dest = std::fs::File::from(fd);
                    let copied = io::copy(&mut source, &mut dest).map_err(failed)?;
                    dest.rewind().map_err(failed)?;
                    let mut hasher = blake3::Hasher::new();
                    hasher.update_reader(&mut dest).map_err(failed)?;
                    if copied != prepared.bytes
                        || dest.metadata().map_err(failed)?.len() != prepared.bytes
                        || hasher.finalize().as_bytes() != &prepared.digest
                    {
                        return Err(failed("restored file did not match its verified digest"));
                    }
                    dest.sync_all().map_err(failed)?;
                }
            }
        }
        fs::fsync(parent).map_err(failed)
    }

    fn rollback(&self, parent: &OwnedFd) {
        // Never follow a substituted link or remove a name we did not create.
        for (name, node) in &self.0 {
            let Some(stat) = &node.created else { continue };
            if !stat_child(parent, name).is_ok_and(|actual| same_inode(stat, &actual)) {
                continue;
            }
            let flags = match &node.payload {
                Payload::Directory(dir) => {
                    let Some(fd) = open_child(parent, name, stat) else {
                        continue;
                    };
                    dir.rollback(&fd);
                    AtFlags::REMOVEDIR
                }
                Payload::File(..) => AtFlags::empty(),
            };
            if let Err(error) = fs::unlinkat(parent, name, flags) {
                eprintln!("engram: could not remove private restore output on refusal: {error}");
            }
        }
        let _ = fs::fsync(parent);
    }
}

fn stat_child(parent: &OwnedFd, name: &OsStr) -> Result<Stat, Errno> {
    fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
}

fn same_inode(expected: &Stat, actual: &Stat) -> bool {
    expected.st_dev == actual.st_dev && expected.st_ino == actual.st_ino
}

fn open_child(parent: &OwnedFd, name: &OsStr, expected: &Stat) -> Option<OwnedFd> {
    let fd = fs::openat(parent, name, DIRECTORY, Mode::empty()).ok()?;
    same_inode(expected, &fs::fstat(&fd).ok()?).then_some(fd)
}

#[cfg(test)]
std::thread_local! {
    pub(super) static BEFORE_PUBLISH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::commit::{DataRef, ObjRef};
    use engram_core::envelope::ObjectType;

    fn fixture() -> (PathBuf, PathBuf) {
        let home = crate::test_support::ceremony_test_dir();
        let root = home.join("target");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        (home, root)
    }

    #[test]
    fn rejects_a_private_empty_directory_with_a_different_owner() {
        let (home, root) = fixture();
        // Check real inode metadata without needing permission to chown the fixture.
        let other_user = geteuid().as_raw() ^ 1;
        let refusal = PrivateTarget::open_for_owner(root.to_str(), other_user)
            .err()
            .unwrap();
        assert_eq!(refusal.0, "restore_target_unsafe");
        assert!(std::fs::read_dir(root).unwrap().next().is_none());
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn does_not_publish_the_first_entry_if_the_second_fails_verification() {
        struct Source;
        impl ChunkSource for Source {
            fn fetch(&self, _: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
                Ok(vec![0x11])
            }
        }
        let (home, root) = fixture();
        let restore_root = home.join("restore");
        let entry = |id, object, digest| {
            let mut entry = crate::test_support::restore_test_entry(id, [object; 16]);
            entry.items[0].digest = *blake3::hash(&[digest]).as_bytes();
            let DataRef::Whole { obj } = &mut entry.items[0].data[0] else {
                panic!("expected whole chunk")
            };
            obj.digest = *blake3::hash(&[0x11]).as_bytes();
            entry
        };
        let refusal = PrivateTarget::open(root.to_str())
            .unwrap()
            .restore(Request {
                restore_root: &restore_root,
                restore_id: [0; 16],
                entries: vec![
                    entry("claustrum/store", 0x11, 0x11),
                    entry("claustrum/trust", 0x22, 0x22),
                ],
                requested: None,
                source: &Source,
                generation_label: 1,
                origin: super::super::RestoreOrigin {
                    author: [0; 16],
                    this_machine: Some(true),
                },
                warnings: vec![],
                dry_run: false,
            })
            .unwrap_err();
        assert_eq!(refusal.0, "restore_failed", "{refusal:?}");
        assert!(refusal.1.contains("claustrum/trust"), "{refusal:?}");
        assert!(std::fs::read_dir(root).unwrap().next().is_none());
        assert!(std::fs::read_dir(restore_root).unwrap().next().is_none());
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn rolls_back_its_own_output_if_verified_bytes_do_not_reach_the_target() {
        let (home, root) = fixture();
        let scratch = home.join("scratch");
        std::fs::write(&scratch, b"verified bytes").unwrap();
        let mut output = Directory::default();
        for (path, expected) in [
            ("entry/first", &b"verified bytes"[..]),
            ("entry/second", &b"different bytes"[..]),
        ] {
            output
                .insert(
                    Path::new(path),
                    Payload::File(
                        scratch.clone(),
                        restore::PreparedNode {
                            digest: *blake3::hash(expected).as_bytes(),
                            bytes: expected.len() as u64,
                            symlink: false,
                        },
                    ),
                )
                .unwrap();
        }
        let refusal = PrivateTarget::open(root.to_str())
            .unwrap()
            .publish(&mut output)
            .unwrap_err();
        assert_eq!(refusal.0, "restore_failed", "{refusal:?}");
        assert!(refusal.1.contains("verified digest"));
        assert!(std::fs::read_dir(root).unwrap().next().is_none());
        std::fs::remove_dir_all(home).unwrap();
    }
}
