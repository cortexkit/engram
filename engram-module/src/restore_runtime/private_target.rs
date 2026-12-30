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
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Seek};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use {
    rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat, CWD},
    rustix::io::Errno,
    rustix::process::geteuid,
    std::os::fd::OwnedFd,
    std::os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, PermissionsExt},
    },
};

pub(super) mod handoff_publication;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::{Created, Pinned};
#[cfg(unix)]
type Created = Stat;
#[cfg(unix)]
type Pinned = OwnedFd;

type Refusal = (String, String);
const SCRATCH_PREFIX: &str = "private-target-";
#[cfg(unix)]
pub(crate) const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
#[cfg(unix)]
const PRIVATE_DIR: Mode = Mode::from_bits_truncate(0o700);
#[cfg(unix)]
const PRIVATE_FILE: Mode = Mode::from_bits_truncate(0o600);

pub(super) fn abandoned_scratch_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(SCRATCH_PREFIX))
        .and_then(hex_to_16)
        .is_some()
}

fn unsafe_target() -> Refusal {
    #[cfg(unix)]
    let message = "privateTarget needs an existing, empty, daemon-owned directory with mode 0700 and no symlink at targetRoot";
    #[cfg(windows)]
    let message = "privateTarget needs an existing, empty directory at targetRoot owned by the daemon user, with an owner-only protected DACL and no reparse point";
    ("restore_target_unsafe".into(), message.into())
}

fn failed(error: impl std::fmt::Display) -> Refusal {
    ("restore_failed".into(), format!("private restore: {error}"))
}

#[cfg(unix)]
fn creating(error: Errno) -> Refusal {
    match error {
        Errno::EXIST | Errno::NOTEMPTY | Errno::NOTDIR | Errno::NOENT | Errno::LOOP => {
            unsafe_target()
        }
        other => failed(other),
    }
}

pub(super) struct PrivateTarget(Pinned);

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
    pub allow_damaged: bool,
    pub refused_damage: &'a mut Vec<super::damaged::DamagedDatabase>,
}

impl PrivateTarget {
    pub(super) fn open(root: Option<&str>) -> Result<Self, Refusal> {
        Self::open_pinned(target_path(root)?)
    }

    #[cfg(unix)]
    fn open_pinned(path: PathBuf) -> Result<Self, Refusal> {
        Self::open_for_owner(&path, geteuid().as_raw())
    }

    #[cfg(unix)]
    fn open_for_owner(path: &Path, owner: u32) -> Result<Self, Refusal> {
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
            allow_damaged,
            refused_damage,
        } = request;
        let work = scratch_path(restore_root, &restore_id);
        // Scope selectors against an absent path in Engram's scratch area, not
        // the caller's pathname, which may no longer name the opened directory.
        let absent = work.join("preview-target");
        let mut targets = private_destinations(&entries, &absent).map_err(restore_plan_error)?;
        // Vault recovery can run before the modules are installed. Use the
        // names in the backup rather than depending on a local catalog.
        let (entries, labels) = match requested.filter(RestoreSelection::has_children) {
            Some(requested) => requested.scope(
                entries,
                &mut targets,
                Some(&absent),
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

        let (_scratch, prepared, report) =
            prepare_files(restore_root, &work, &entries, source, None, None).map_err(|error| {
                match error {
                    PrepareFilesError::Scratch(error) => failed(error),
                    PrepareFilesError::Restore(RestoreError::ObjectReadUnavailable(error)) => {
                        object_read_refusal(&error, "prepare")
                    }
                    PrepareFilesError::Restore(error) => failed(format!("prepare: {error:?}")),
                }
            })?;

        let mut plan = Vec::new();
        let mut damaged = Vec::new();
        let mut output = output_tree(&work, &entries, &targets, prepared, |id, prep| {
            damaged.extend(super::damaged::found(id, prep, &labels, allow_damaged));
            for (path, node) in &prep.nodes {
                plan.push(PlannedChange {
                    entry_id: id.to_owned(),
                    path: path.clone(),
                    action: PlannedAction::Add,
                    bytes: node.bytes,
                    target_fingerprint: None,
                });
            }
        })?;

        if !allow_damaged && !damaged.is_empty() {
            let refusal = super::damaged::refusal(&damaged);
            *refused_damage = damaged;
            return Err(refusal);
        }

        #[cfg(test)]
        super::BEFORE_PRIVATE_TARGET_PUBLISH.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        self.publish(&mut output)?;
        let mut result = json!({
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
        });
        super::damaged::add_to(&mut result, &damaged);
        Ok(result)
    }

    #[cfg(unix)]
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

fn target_path(root: Option<&str>) -> Result<PathBuf, Refusal> {
    let root = root
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or_else(unsafe_target)?;
    // Keep the final name as the final component of the no-follow open.
    let name = root.file_name().ok_or_else(unsafe_target)?;
    Ok(root.parent().ok_or_else(unsafe_target)?.join(name))
}

fn create_scratch(restore_root: &Path, work: &Path) -> io::Result<ProvisionalDirectory> {
    #[cfg(unix)]
    {
        std::fs::create_dir_all(restore_root)?;
        std::fs::DirBuilder::new().mode(0o700).create(work)?;
    }
    #[cfg(windows)]
    {
        engram_core::private_fs::create_dir_all(restore_root)?;
        let parent = engram_core::windows_file::open_directory_no_follow(restore_root)?;
        cortexkit_lease::verify_private_handle(&parent).map_err(io::Error::other)?;
        let name = work.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        drop(cortexkit_lease::create_private_dir_at(&parent, name)?);
    }
    Ok(ProvisionalDirectory::new(work.to_path_buf()))
}

fn scratch_path(restore_root: &Path, restore_id: &[u8; 16]) -> PathBuf {
    restore_root.join(format!("{SCRATCH_PREFIX}{}", hex16(restore_id)))
}

fn private_destinations(
    entries: &[Entry],
    absent: &Path,
) -> Result<BTreeMap<String, PathBuf>, RestoreError> {
    entries
        .iter()
        .map(|entry| {
            let key = restore::restore_entry_key(&entry.entry_id)?;
            Ok((entry.entry_id.clone(), absent.join(key)))
        })
        .collect()
}

enum PrepareFilesError {
    Scratch(io::Error),
    Restore(RestoreError),
}

fn prepare_files<'a>(
    restore_root: &Path,
    work: &Path,
    entries: &[Entry],
    source: &dyn ChunkSource,
    progress: Option<&engram_core::restore::RestoreCheckProgress>,
    done: Option<&'a std::sync::atomic::AtomicU64>,
) -> Result<(ProvisionalDirectory, Preparations<'a>, Vec<String>), PrepareFilesError> {
    let scratch = create_scratch(restore_root, work).map_err(PrepareFilesError::Scratch)?;
    let run = RestoreRun {
        scratch_dirs: BTreeMap::new(),
        targets: BTreeMap::new(),
        work_dir: work.to_path_buf(),
        source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let mut prepared = Preparations(BTreeMap::new(), done);
    let report = match progress {
        Some(counter) => run.prepare_with_progress(entries, &mut prepared, counter),
        None => run.prepare(entries, &mut prepared),
    }
    .map_err(|error| {
        // What a caller does next depends on why the read failed, whether the
        // file lay alone or in a pack with others.
        PrepareFilesError::Restore(match error {
            RestoreError::PackedFileRead { source, .. } => *source,
            error => error,
        })
    })?;
    Ok((scratch, prepared, report))
}

fn output_tree(
    work: &Path,
    entries: &[Entry],
    targets: &BTreeMap<String, PathBuf>,
    mut prepared: Preparations<'_>,
    mut observe: impl FnMut(&str, &PreparedEntry),
) -> Result<Directory, Refusal> {
    let absent = work.join("preview-target");
    let mut output = Directory::default();
    for entry in entries {
        let id = &entry.entry_id;
        let dest = targets[id].strip_prefix(&absent).map_err(failed)?;
        let key = restore::restore_entry_key(id).map_err(restore_plan_error)?;
        let temp = work.join("tmp").join(key);
        let prep = prepared
            .0
            .remove(id)
            .ok_or_else(|| failed("missing verified preparation"))?;
        observe(id, &prep);
        let file_root = engram_core::repo_backup::file_basename(id).is_some();
        if !file_root {
            output.directory(dest)?;
        }
        for (path, node) in prep.nodes {
            let (src, dest) = if file_root {
                (temp.clone(), dest.to_path_buf())
            } else {
                (temp.join(&path), dest.join(&path))
            };
            output.insert(&dest, Payload::File(src, node))?;
        }
    }
    Ok(output)
}

#[cfg(unix)]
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
struct Preparations<'a>(
    BTreeMap<String, PreparedEntry>,
    Option<&'a std::sync::atomic::AtomicU64>,
);

impl RestoreJournal for Preparations<'_> {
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
        if let Some(done) = self.1 {
            let bytes = preparation
                .nodes
                .values()
                .map(|node| node.bytes)
                .sum::<u64>();
            done.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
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
    created: Option<Created>,
    sha256: Option<[u8; 32]>,
}

enum Payload {
    Directory(Directory),
    File(PathBuf, restore::PreparedNode),
    Descriptor,
}

impl Directory {
    fn descend(&mut self, name: &OsStr) -> Result<&mut Self, Refusal> {
        let node = self.0.entry(name.to_owned()).or_insert_with(|| Node {
            payload: Payload::Directory(Self::default()),
            created: None,
            sha256: None,
        });
        match &mut node.payload {
            Payload::Directory(dir) => Ok(dir),
            _ => Err(failed("overlapping private restore output paths")),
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
                    sha256: None,
                });
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(_) => {
                Err(failed("overlapping private restore output paths"))
            }
        }
    }

    #[cfg(unix)]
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
                Payload::File(_, prepared) if prepared.symlink => {}
                _ if Mode::from_raw_mode(actual.st_mode) != PRIVATE_FILE => {
                    return Err(unsafe_target());
                }
                _ => {}
            }
        }
        if count != self.0.len() {
            return Err(unsafe_target());
        }
        Ok(())
    }

    #[cfg(unix)]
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
                    let source = File::open(src).map_err(failed)?;
                    let dest = create_output_file(parent, name, &mut node.created)?;
                    copy_verified(source, &dest, prepared, node.sha256.as_mut())?;
                }
                Payload::Descriptor => return Err(failed("descriptor is written after content")),
            }
        }
        fs::fsync(parent).map_err(failed)
    }

    #[cfg(unix)]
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
                _ => AtFlags::empty(),
            };
            if let Err(error) = fs::unlinkat(parent, name, flags) {
                tracing::warn!(
                    error = %error,
                    "could not remove the files of a restore that was refused"
                );
            }
        }
        let _ = fs::fsync(parent);
    }
}

#[cfg(unix)]
fn create_output_file(
    parent: &OwnedFd,
    name: &OsStr,
    created: &mut Option<Created>,
) -> Result<File, Refusal> {
    let fd = fs::openat(
        parent,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        PRIVATE_FILE,
    )
    .map_err(creating)?;
    *created = Some(fs::fstat(&fd).map_err(failed)?);
    fs::fchmod(&fd, PRIVATE_FILE).map_err(failed)?;
    Ok(fd.into())
}

fn copy_verified(
    mut source: File,
    mut dest: &File,
    prepared: &restore::PreparedNode,
    sha256: Option<&mut [u8; 32]>,
) -> Result<(), Refusal> {
    let copied = io::copy(&mut source, &mut dest).map_err(failed)?;
    handoff_publication::checkpoint(handoff_publication::Point::FileCopied).map_err(failed)?;
    dest.rewind().map_err(failed)?;
    let mut hasher = blake3::Hasher::new();
    if let Some(sha256) = sha256 {
        handoff_publication::hash_verified_copy(dest, &mut hasher, sha256).map_err(failed)?;
    } else {
        hasher.update_reader(&mut dest).map_err(failed)?;
    }
    if copied != prepared.bytes
        || dest.metadata().map_err(failed)?.len() != prepared.bytes
        || hasher.finalize().as_bytes() != &prepared.digest
    {
        return Err(failed("restored file did not match its verified digest"));
    }
    dest.sync_all().map_err(failed)
}

#[cfg(unix)]
fn stat_child(parent: &OwnedFd, name: &OsStr) -> Result<Stat, Errno> {
    fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
}

#[cfg(unix)]
fn same_inode(expected: &Stat, actual: &Stat) -> bool {
    expected.st_dev == actual.st_dev && expected.st_ino == actual.st_ino
}

#[cfg(unix)]
fn open_child(parent: &OwnedFd, name: &OsStr, expected: &Stat) -> Option<OwnedFd> {
    let fd = fs::openat(parent, name, DIRECTORY, Mode::empty()).ok()?;
    same_inode(expected, &fs::fstat(&fd).ok()?).then_some(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::commit::{DataRef, ObjRef};
    use engram_core::envelope::ObjectType;

    fn fixture() -> (PathBuf, PathBuf) {
        let home = crate::test_support::ceremony_test_dir();
        let root = home.join("target");
        #[cfg(unix)]
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        #[cfg(windows)]
        {
            std::fs::create_dir(&root).unwrap();
            cortexkit_lease::protect_dir_only(&root).unwrap();
        }
        (home, root)
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_private_empty_directory_with_a_different_owner() {
        let (home, root) = fixture();
        // Check real inode metadata without needing permission to chown the fixture.
        let other_user = geteuid().as_raw() ^ 1;
        let refusal = PrivateTarget::open_for_owner(&root, other_user)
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
                allow_damaged: false,
                refused_damage: &mut Vec::new(),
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

    #[test]
    fn a_selected_file_in_an_unreachable_pack_can_be_tried_again() {
        use engram_core::commit::{DataRef, Item, ItemKind, ObjRef};
        use engram_core::envelope::ObjectType;
        use engram_core::restore::{ObjectReadError, ObjectReadSource};

        struct Unreachable;
        impl ChunkSource for Unreachable {
            fn fetch(&self, object: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
                Err(RestoreError::ObjectReadUnavailable(ObjectReadError {
                    from: ObjectReadSource::Cloud,
                    object_id: object.object_id,
                    detail: "no answer".into(),
                }))
            }
        }

        let home = crate::test_support::short_test_dir("private-pack");
        let entry = Entry {
            entry_id: engram_core::repo_backup::selected_file_id("one", "note.txt"),
            items: vec![Item {
                path: "note.txt".into(),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len: 4,
                digest: [0; 32],
                data: vec![DataRef::Slice {
                    slab: ObjRef {
                        object_id: [7; 16],
                        digest: [0; 32],
                        encoding_id: 1,
                        key_epoch: 0,
                        raw_len: 4,
                        wire_len: 4,
                        wire_b3: [0; 32],
                    },
                    offset: 0,
                    len: 4,
                }],
                symlink_target: String::new(),
            }],
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
        };
        let failed = prepare_files(
            &home,
            &home.join("work"),
            &[entry],
            &Unreachable,
            None,
            None,
        );
        assert!(matches!(
            failed,
            Err(PrepareFilesError::Restore(
                RestoreError::ObjectReadUnavailable(_)
            ))
        ));
        std::fs::remove_dir_all(home).unwrap();
    }
}
