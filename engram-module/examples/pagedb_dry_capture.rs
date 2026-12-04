//! Read-only, offline rehearsal of production PageDb capture into private scratch space.
//!
//! Run with `cargo run -p engram-module --example pagedb_dry_capture -- --out PATH --recovery-code CODE`.
//! PATH must not exist and must be outside the live data roots. JSON lines go to
//! stdout; sealed objects are deleted on exit unless `--keep` is supplied.
//! Source connections use production's `mode=ro`: main DBs and WALs are not
//! written, but SQLite may update transient read marks in their `-shm` files.
//! Head loading is offline and never updates the page-map cache. Closure caps
//! are disabled: allocating an entry's object allowance requires subtracting
//! every other entry's objects from the generation-wide closure limit.
//! `elapsed_ms` times capture, excluding head loading and report construction;
//! refusal measurements are null when production returns no capture receipt.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[allow(dead_code)]
#[path = "../src/fleet.rs"]
mod fleet;
#[allow(dead_code)]
#[path = "../../engram-core/examples/support/recovery.rs"]
mod recovery;
use recovery::Keys;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Options {
    data_home: PathBuf,
    engram_dir: PathBuf,
    recovery_code: Zeroizing<String>,
    entry: Option<String>,
    out: PathBuf,
    keep: bool,
}

impl Options {
    const USAGE: &'static str = "usage: pagedb_dry_capture [--help] [--data-home DIR] [--engram-dir DIR] --recovery-code CODE --out <new temporary directory> [--entry ENTRY] [--keep]";
    fn parse(args: impl Iterator<Item = std::ffi::OsString>) -> Result<Self> {
        // Collect first so `--help` is never consumed as an option value and
        // never opens anything; an unknown option is refused by name.
        let raw: Vec<std::ffi::OsString> = args.into_iter().collect();
        if raw.iter().any(|arg| arg == "--help" || arg == "-h") {
            println!("{}", Self::USAGE);
            std::process::exit(0);
        }
        let mut data_home = None;
        let mut engram_dir = None;
        let mut recovery_code = None;
        let mut entry = None;
        let mut out = None;
        let mut keep = false;
        let mut args = raw.into_iter();
        while let Some(arg) = args.next() {
            if arg == "--keep" {
                keep = true;
                continue;
            }
            if arg == "--help" || arg == "-h" {
                println!("{}", Self::USAGE);
                std::process::exit(0);
            }
            // Every flag besides `--keep` takes a value, so check the raw
            // text and refuse unknown options before consuming a value.
            let text = arg.to_string_lossy().into_owned();
            if !matches!(
                text.as_str(),
                "--data-home" | "--engram-dir" | "--recovery-code" | "--entry" | "--out"
            ) {
                eprintln!("unknown option `{text}`");
                std::process::exit(2);
            }
            let value = args.next().ok_or("expected a value after option")?;
            match arg.to_str() {
                Some("--data-home") => data_home = Some(PathBuf::from(value)),
                Some("--engram-dir") => engram_dir = Some(PathBuf::from(value)),
                Some("--recovery-code") if recovery_code.is_none() => {
                    recovery_code = Some(Zeroizing::new(
                        value.into_string().map_err(|_| "invalid recovery code")?,
                    ));
                }
                Some("--recovery-code") => return Err("duplicate --recovery-code".into()),
                Some("--entry") => {
                    entry = Some(value.into_string().map_err(|_| "invalid entry id")?)
                }
                Some("--out") => out = Some(PathBuf::from(value)),
                _ => {
                    eprintln!("unknown option `{text}`");
                    std::process::exit(2);
                }
            }
        }
        let data_home = match data_home {
            Some(path) => path,
            None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is unset")?)
                .join(".local/share/cortexkit"),
        };
        Ok(Self {
            engram_dir: engram_dir.unwrap_or_else(|| data_home.join("engram")),
            recovery_code: recovery_code.ok_or("--recovery-code is required")?,
            data_home,
            entry,
            out: out.ok_or("--out <new temporary directory> is required")?,
            keep,
        })
    }
}

struct Scratch {
    path: PathBuf,
    keep: bool,
}

impl Scratch {
    fn create(options: &Options) -> Result<Self> {
        let parent = options
            .out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let path = parent
            .canonicalize()?
            .join(options.out.file_name().ok_or("invalid --out")?);
        let mut roots = vec![
            options.data_home.canonicalize()?,
            options.engram_dir.canonicalize()?,
        ];
        // Module directories can resolve through symlinks outside the
        // data home. Those targets remain live roots, not scratch locations.
        let modules = engram_core::catalog_placement::module_directories(&options.data_home)
            .map_err(|error| format!("discover live roots: {error}"))?;
        for module in modules.dirs {
            roots.push(module.canonicalize()?);
        }
        if let Some(config) = config_home().filter(|path| path.exists()) {
            roots.push(config.canonicalize()?);
        }
        for live in roots {
            if path.starts_with(&live) || live.starts_with(&path) {
                return Err("--out must be outside the live data roots".into());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        fs::DirBuilder::new().create(&path)?;
        if let Err(error) = engram_core::private_fs::create_dir_all(&path) {
            let _ = fs::remove_dir(&path);
            return Err(error.into());
        }
        Ok(Self {
            path,
            keep: options.keep,
        })
    }

    fn clean(&mut self) -> Result<()> {
        if !self.keep {
            fs::remove_dir_all(&self.path)?;
        }
        self.keep = true;
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.keep {
            if let Err(error) = fs::remove_dir_all(&self.path) {
                eprintln!("scratch cleanup failed at {}: {error}", self.path.display());
            }
        }
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

use engram_core::capture_db::{
    page_db_content_minimum, plan_repack_selection_with_age, slab_pages_for, DbCaptureError,
    MaterializedPageMap, PageVersionAge,
};
use engram_core::staging::{entry_closure, Staging};

#[derive(serde::Serialize)]
struct EntryReport {
    entry: String,
    source: PathBuf,
    head: String,
    head_unavailable: Option<String>,
    closure_cap: &'static str,
    writer_interaction: String,
    exclude_tables: Vec<String>,
    projected_closure: Option<u64>,
    emitted_closure: Option<u64>,
    refused: bool,
    mismatch: bool,
    error: Option<String>,
    slabs_written: Option<usize>,
    slabs_reused: Option<usize>,
    kind: Option<&'static str>,
    distinct_digests: Option<usize>,
    page_count: Option<u32>,
    zeroed_pages: Option<u32>,
    elapsed_ms: f64,
    read_hold_ms: Option<f64>,
    map_tip: Option<ObjRef>,
}

impl EntryReport {
    fn failed(&self) -> bool {
        self.refused || self.mismatch
    }
}

fn projected_closure(
    capture: &engram_core::capture_db::PageDbCapture,
    head: Option<&MaterializedPageMap>,
    age: PageVersionAge<'_>,
) -> u64 {
    let count = capture.status.page_count;
    let page_bytes = (capture.items[0].raw_len / u64::from(count)) as u32;
    match head {
        Some(head) => {
            // Use the digests from the capture's own WAL snapshot, including
            // exclusion/free-page overrides, rather than opening a later view.
            let dirty = capture
                .page_digests
                .iter()
                .enumerate()
                .filter_map(|(index, digest)| {
                    let index = index as u32;
                    let previous = head
                        .rows
                        .get(&index)
                        .filter(|_| index < head.header.page_count);
                    (previous.map(|row| &row.page_digest) != Some(digest)).then_some(index)
                })
                .collect();
            plan_repack_selection_with_age(
                head,
                &dirty,
                Some(&capture.page_digests),
                count,
                page_bytes,
                slab_pages_for(page_bytes as usize),
                None,
                age,
            )
            .projected_closure
        }
        None => page_db_content_minimum(
            capture.page_digests.iter().collect::<BTreeSet<_>>().len() as u64,
            u64::from(count),
            page_bytes,
        ),
    }
}

fn capture_entry(
    staging: &Staging<'_>,
    entry: &engram_core::catalog::PlannedEntry,
    base: &Path,
    head: Option<&MaterializedPageMap>,
    head_source: &str,
    head_unavailable: Option<String>,
    age: PageVersionAge<'_>,
) -> EntryReport {
    let source = base.join(&entry.rel_path);
    let mut report = EntryReport {
        entry: entry.entry_id.clone(),
        source: source.clone(),
        head: head_source.into(),
        head_unavailable,
        closure_cap: "uncapped (no whole-fleet budget)",
        writer_interaction: format!("{:?}", entry.writer_interaction),
        exclude_tables: entry.exclude_tables.clone(),
        projected_closure: None,
        emitted_closure: None,
        refused: false,
        mismatch: false,
        error: None,
        slabs_written: None,
        slabs_reused: None,
        kind: None,
        distinct_digests: None,
        page_count: None,
        zeroed_pages: None,
        elapsed_ms: 0.0,
        read_hold_ms: None,
        map_tip: None,
    };
    let started = Instant::now();
    let result = checked_source(base, &entry.rel_path)
        .map_err(DbCaptureError::Stage)
        .and_then(|source| {
            staging.capture_page_db_excluding_with_age(
                &entry.entry_id,
                &source,
                &mut || {
                    let mut id = [0; 16];
                    getrandom::getrandom(&mut id).expect("OS randomness unavailable");
                    id
                },
                head,
                None,
                &entry.exclude_tables,
                age,
            )
        });
    report.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    match result {
        Ok(capture) => {
            let projected = projected_closure(&capture, head, age);
            let emitted = entry_closure(&capture.items)
                .map(|r| r.object_id)
                .collect::<BTreeSet<_>>()
                .len() as u64;
            report.projected_closure = Some(projected);
            report.emitted_closure = Some(emitted);
            report.mismatch = projected != emitted || emitted != capture.status.closure_objects;
            report.slabs_written = Some(capture.status.slabs_written);
            report.slabs_reused = Some(capture.status.slabs_reused);
            report.kind = Some(if capture.status.is_base {
                "Base"
            } else {
                "Patch"
            });
            report.distinct_digests =
                Some(capture.page_digests.iter().collect::<BTreeSet<_>>().len());
            report.page_count = Some(capture.status.page_count);
            report.zeroed_pages = Some(capture.status.zeroed_pages);
            report.read_hold_ms = Some(capture.read_transaction_hold.as_secs_f64() * 1000.0);
            report.map_tip = Some(capture.map_tip);
        }
        Err(error) => {
            report.refused = true;
            // The production refusal carries these counts in an invariant
            // message, not separate fields. Preserve the entire typed error;
            // other early refusals have no observable projection or read hold.
            if let DbCaptureError::InvariantViolation(message) = &error {
                let prefix = format!("page-db entry {} projected ", entry.entry_id);
                if let Some((projected, emitted)) = message
                    .strip_prefix(&prefix)
                    .and_then(|s| s.split_once(" closure objects but its map names "))
                {
                    report.projected_closure = projected.parse().ok();
                    report.emitted_closure = emitted.parse().ok();
                    report.mismatch = true;
                }
            }
            report.error = Some(format!("{error:?}"));
        }
    }
    report
}

use engram_core::capture_db::{materialize_page_map_onto, PageMapCache, PageMapError};
use engram_core::commit::{CommitRef, ObjRef};
use engram_core::envelope::{open, Encoding, ObjectContext, ObjectType};
use std::io::Read;

struct Reader<'a> {
    keys: &'a Keys,
    dirs: Vec<PathBuf>,
}

impl Reader<'_> {
    fn wire(&self, id: [u8; 16], kind: ObjectType) -> Result<Vec<u8>> {
        for dir in &self.dirs {
            match fs::File::open(dir.join(hex(&id))) {
                Ok(file) => {
                    let cap = engram_core::envelope::wire_cap(kind);
                    let mut wire = Vec::new();
                    file.take(cap + 1).read_to_end(&mut wire)?;
                    if wire.len() as u64 > cap {
                        return Err("sealed object exceeds read cap".into());
                    }
                    return Ok(wire);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(format!("object {} unavailable in local staging (offline)", hex(&id)).into())
    }

    fn open(
        &self,
        id: [u8; 16],
        epoch: u32,
        encoding: Encoding,
        kind: ObjectType,
    ) -> Result<Vec<u8>> {
        Ok(open(
            self.keys.bmk(epoch)?,
            &ObjectContext {
                account_id: self.keys.account_id,
                keyset_id: self.keys.keyset_id,
                object_id: id,
                key_epoch: epoch,
                encoding,
                object_type: kind,
            },
            &self.wire(id, kind)?,
        )?)
    }

    fn map(&self, object: &ObjRef) -> std::result::Result<Vec<u8>, PageMapError> {
        let load = || -> Result<Vec<u8>> {
            let plain = self.open(
                object.object_id,
                object.key_epoch,
                Encoding::from_u8(object.encoding_id).ok_or("unknown map encoding")?,
                ObjectType::PageMap,
            )?;
            if plain.len() as u64 != object.raw_len
                || blake3::hash(&plain).as_bytes() != &object.digest
            {
                return Err("page-map digest or length mismatch".into());
            }
            Ok(plain)
        };
        load().map_err(|error| PageMapError::ChainBroken(error.to_string()))
    }

    fn tips(&self, head: &CommitRef) -> Result<BTreeMap<String, ObjRef>> {
        let plain = self.open(
            head.object_id,
            head.key_epoch,
            Encoding::from_u8(head.encoding_id).ok_or("unknown manifest encoding")?,
            ObjectType::Manifest,
        )?;
        let roster = self.keys.signers();
        let root = engram_core::commit::verify_manifest_root_object(
            head.object_id,
            &plain,
            head,
            None,
            &roster,
        )?;
        let loaded = self.keys.with_piece_keys(|keys| {
            engram_core::commit::load_entries(
                &root,
                keys,
                |id| {
                    self.wire(id, ObjectType::IndexPiece)
                        .map(Some)
                        .map_err(|error| error.to_string())
                },
                engram_core::commit::Selection::All,
            )
        });
        let mut tips = BTreeMap::new();
        for entry in loaded?.entries {
            for item in &entry.items {
                if let Some(tip) = engram_core::restore::page_map_tip(item) {
                    if tips.insert(entry.entry_id.clone(), tip.clone()).is_some() {
                        return Err(format!("multiple PageDb tips for {}", entry.entry_id).into());
                    }
                }
            }
        }
        Ok(tips)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn store_descriptor(path: &Path) -> Result<cortexkit_store_types::StorageDescriptor> {
    Ok(cortexkit_store_types::StorageDescriptor {
        module_id: "engram".into(),
        storage_namespace: "default".into(), // Match the daemon's HELLO_ACK owner.
        isolation: cortexkit_store_types::Isolation::Module,
        backend: cortexkit_store_types::StorageBackend::Sqlite {
            path: path.to_str().ok_or("store path is not UTF-8")?.into(),
        },
    })
}

fn store_copy(live: &Path, scratch: &Path) -> Result<engram_store::EngramStore> {
    let names = ["store.db", "store.db-wal", "store.db-shm"];
    let stamp = || -> Result<Vec<Option<(u64, SystemTime)>>> {
        names
            .iter()
            .map(|name| match fs::metadata(live.join(name)) {
                Ok(meta) => Ok(Some((meta.len(), meta.modified()?))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
            })
            .collect()
    };
    let before = stamp()?;
    if before[0].is_none() {
        return Err("live store.db is absent".into());
    }
    for (name, metadata) in names.iter().zip(&before) {
        if metadata.is_some() {
            fs::copy(live.join(name), scratch.join(name))?;
        }
    }
    // Never open live SQLite: even a mode=ro WAL reader can update its shared
    // memory file. Refuse a visibly moving copy rather than rehearse stale data.
    if before != stamp()? {
        return Err("store changed while copying; retry when the daemon is idle".into());
    }
    Ok(engram_store::EngramStore::open(&store_descriptor(
        &scratch.join("store.db"),
    )?)?)
}

fn load_head(
    entry: &str,
    head: Option<&CommitRef>,
    cache: &PageMapCache<'_>,
    reader: &Reader<'_>,
    tips: &mut Option<std::result::Result<BTreeMap<String, ObjRef>, String>>,
) -> Result<(Option<MaterializedPageMap>, &'static str)> {
    let Some(head) = head else {
        return Ok((None, "no-head (no published generation)"));
    };
    let cached = cache.load_any(entry);
    // The authenticated cache body binds its tip to the published manifest.
    // A stale cache is only an ancestor hint, never the selected head.
    if let Some((key, _)) = &cached {
        if key.head_manifest_id == head.object_id {
            return Ok((cached.map(|(_, map)| map), "cache"));
        }
    }
    let tips = tips.get_or_insert_with(|| reader.tips(head).map_err(|error| error.to_string()));
    let tip = tips
        .as_ref()
        .map_err(|error| format!("head manifest unavailable: {error}"))?
        .get(entry);
    let Some(tip) = tip else {
        return Ok((None, "no-head (new entry)"));
    };
    let map = materialize_page_map_onto(
        tip,
        &|object| reader.map(object),
        cached.map(|(_, map)| map),
    )
    .map_err(|error| format!("head map unavailable: {error:?}"))?;
    Ok((Some(map), "staging (offline)"))
}

fn run(options: &Options) -> Result<Vec<EntryReport>> {
    let mut scratch = Scratch::create(options)?;
    let result = run_in(options, &scratch.path);
    // Drop all SQLite connections before removing the snapshot, including on
    // capture refusal. --keep retains only scratch output, never live changes.
    let cleanup = scratch.clean();
    match (result, cleanup) {
        (Ok(reports), Ok(())) => Ok(reports),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(format!("scratch cleanup failed: {error}").into()),
        (Err(error), Err(cleanup)) => {
            Err(format!("{error}; scratch cleanup failed: {cleanup}").into())
        }
    }
}

fn run_in(options: &Options, scratch: &Path) -> Result<Vec<EntryReport>> {
    let store = store_copy(&options.engram_dir, scratch)?;
    let keys = Keys::load_private(
        &options.engram_dir.join("keystore.json"),
        &options.recovery_code,
    )?;
    let (epoch, write_bmk) = keys
        .bmks
        .iter()
        .max_by_key(|(epoch, _)| *epoch)
        .ok_or("no BMK")?;
    let epoch0 = keys.bmk(0)?;
    let published = store.newest_published_generation()?;
    if let Some(row) = &published {
        keys.bmk(row.key_epoch)?;
    }
    let head = published.as_ref().map(|row| CommitRef {
        object_id: row.manifest_object_id,
        commit_hash: row.commit_hash,
        key_epoch: row.key_epoch,
        encoding_id: Encoding::Zstd as u8,
    });
    let staging_root = options.engram_dir.join("staging");
    let mut dirs = vec![staging_root.clone()];
    match fs::read_dir(&staging_root) {
        Ok(children) => {
            for child in children {
                let child = child?;
                if child.file_type()?.is_dir() {
                    dirs.push(child.path());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    dirs.sort();
    if let Some(row) = &published {
        dirs.insert(0, staging_root.join(hex(&row.pub_id)));
    }
    let reader = Reader { keys: &keys, dirs };
    let cache = PageMapCache {
        dir: options.engram_dir.join("page-map-cache"),
        bmk: epoch0,
        account_id: keys.account_id,
        keyset_id: keys.keyset_id,
    };
    let mut tips = None;
    let mut reports = Vec::new();
    let capture_time_ms = unix_ms();
    let discovered = fleet::discover(&options.data_home);
    if let Some(error) = discovered.error {
        return Err(error.into());
    }
    for module in discovered.modules {
        let (module, plan) = match module {
            fleet::ModuleCatalog::Enrolled { data_dir, plan, .. } => (data_dir, plan),
            fleet::ModuleCatalog::Invalid { module_id, error } => {
                return Err(format!("catalog {module_id}: {error}").into())
            }
            fleet::ModuleCatalog::NotEnrolled { .. } | fleet::ModuleCatalog::SkippedCopy { .. } => {
                continue
            }
        };
        for entry in &plan.include {
            if entry.mechanism != engram_core::catalog::CaptureMechanism::PageDb
                || options
                    .entry
                    .as_ref()
                    .is_some_and(|id| id != &entry.entry_id)
            {
                continue;
            }
            let base = match entry.root {
                engram_core::catalog::EntryRoot::Data => module.clone(),
                engram_core::catalog::EntryRoot::ConfigHome => {
                    config_home().ok_or("config home unavailable")?
                }
                other => {
                    return Err(
                        format!("unsupported PageDb root {other:?} for {}", entry.entry_id).into(),
                    )
                }
            };
            let (map, head_source, unavailable) =
                match load_head(&entry.entry_id, head.as_ref(), &cache, &reader, &mut tips) {
                    Ok((map, source)) => (map, source, None),
                    Err(error) => (None, "no-head (head unavailable)", Some(error.to_string())),
                };
            let deaths = if map.is_some() {
                store.page_db_death_times(&entry.entry_id)?
            } else {
                BTreeMap::new()
            };
            let dir = scratch.join(format!("capture-{}", reports.len()));
            engram_core::private_fs::create_dir_all(&dir)?;
            let staging = Staging {
                bmk: write_bmk,
                chunker_bmk_epoch0: epoch0,
                account_id: keys.account_id,
                keyset_id: keys.keyset_id,
                key_epoch: *epoch,
                dir,
            };
            let report = capture_entry(
                &staging,
                entry,
                &base,
                map.as_ref(),
                head_source,
                unavailable,
                PageVersionAge {
                    death_times: &deaths,
                    capture_time_ms,
                },
            );
            reports.push(report);
        }
    }
    if options.entry.is_some() && reports.is_empty() {
        return Err("--entry did not select a portable page-db entry".into());
    }
    Ok(reports)
}

fn checked_source(
    base: &Path,
    relative: &Path,
) -> std::result::Result<PathBuf, engram_core::staging::StageError> {
    let mut path = base.to_path_buf();
    for component in std::iter::once(None).chain(relative.components().map(Some)) {
        if let Some(component) = component {
            path.push(component);
        }
        if engram_core::native_paths::is_link(&fs::symlink_metadata(&path)?) {
            return Err(engram_core::staging::StageError::SymlinkRoot(path));
        }
    }
    Ok(path)
}

fn config_home() -> Option<PathBuf> {
    let var = |key| {
        std::env::var_os(key)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    var("XDG_CONFIG_HOME")
        .or_else(|| {
            if cfg!(windows) {
                var("APPDATA").or_else(|| var("USERPROFILE").map(|p| p.join("AppData/Roaming")))
            } else {
                None
            }
        })
        .or_else(|| var("HOME").map(|p| p.join(".config")))
}

fn main() {
    let result = Options::parse(std::env::args_os().skip(1)).and_then(|options| run(&options));
    match result {
        Ok(reports) => {
            for report in &reports {
                println!("{}", serde_json::to_string(report).expect("report JSON"));
            }
            let failed = reports.iter().filter(|report| report.failed()).count();
            println!(
                "{}",
                serde_json::json!({
                    "summary": { "entries": reports.len(), "failed": failed,
                        "head_unavailable": reports.iter().filter(|r| r.head_unavailable.is_some()).count(),
                        "closure_cap": "uncapped (no whole-fleet budget)", "cloud": "offline",
                        "refusal_statistics": "null when production did not return a capture receipt" }
                })
            );
            if failed != 0 {
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("pagedb_dry_capture: {error}");
            println!(
                "{}",
                serde_json::json!({"summary": {"error": error.to_string()}})
            );
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::commit::{CommitHeader, DataRef, Entry, Item, ItemKind, SignedCommit};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let mut id = [0; 16];
            getrandom::getrandom(&mut id).unwrap();
            let root = std::env::temp_dir().join(format!("engram-dry-capture-{}", hex(&id)));
            engram_core::private_fs::create_dir_all(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, found: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for child in fs::read_dir(dir).unwrap() {
                let child = child.unwrap();
                if child.file_type().unwrap().is_dir() {
                    walk(root, &child.path(), found);
                } else {
                    found.insert(
                        child.path().strip_prefix(root).unwrap().to_path_buf(),
                        fs::read(child.path()).unwrap(),
                    );
                }
            }
        }
        let mut found = BTreeMap::new();
        walk(root, root, &mut found);
        found
    }

    fn assert_capture(report: &EntryReport) {
        assert!(!report.refused, "{:?}", report.error);
        assert!(!report.mismatch);
        assert_eq!(report.projected_closure, report.emitted_closure);
        assert!(report.projected_closure.unwrap() >= 2);
        assert!(report.distinct_digests.unwrap() < report.page_count.unwrap() as usize);
        assert!(report.zeroed_pages.unwrap() > 0);
        assert!(report.read_hold_ms.unwrap() > 0.0);
        assert_eq!(report.exclude_tables, ["ephemeral"]);
    }

    #[test]
    fn dry_capture_fixture_preserves_live_store_and_staging_with_and_without_head() {
        let fixture = Fixture::new();
        let data = fixture.0.join("data");
        let engram = data.join("engram");
        let module = data.join("fixture");
        engram_core::private_fs::create_dir_all(&engram.join("staging")).unwrap();
        fs::create_dir(&module).unwrap();
        fs::write(
            engram.join("staging/sentinel"),
            b"live staging must not change",
        )
        .unwrap();
        let keyfile = engram.join("keystore.json");
        let device = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let (state, recovery_code) = recovery::fixture_state(
            [1; 16],
            [2; 16],
            [3; 16],
            &[(device.verifying_key().to_bytes(), [3; 16])],
            &[(0, [7; 32])],
        );
        engram_core::private_fs::write(&keyfile, serde_json::to_vec(&state).unwrap()).unwrap();
        fs::write(module.join("engram-catalog.json"), r#"{
            "schema_version":1,"module_id":"fixture","entries":[
                {"entry_id":"fixture/pages","class":"portable","mechanism":"page-db",
                 "path":"pages.db","writer_interaction":"read-transaction-live","exclude_tables":["ephemeral"]}
            ]}"#).unwrap();
        let source = rusqlite::Connection::open(module.join("pages.db")).unwrap();
        source
            .execute_batch(
                "PRAGMA page_size=4096; PRAGMA journal_mode=WAL;
            PRAGMA wal_autocheckpoint=0; PRAGMA secure_delete=OFF;
            CREATE TABLE kept(id INTEGER PRIMARY KEY, body BLOB);
            CREATE TABLE ephemeral(id INTEGER PRIMARY KEY, body BLOB);
            CREATE TABLE discarded(id INTEGER PRIMARY KEY, body BLOB);
             WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1500)
                INSERT INTO kept SELECT i, randomblob(3000) FROM n;
            WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100)
                INSERT INTO discarded SELECT i, randomblob(3000) FROM n;
            DELETE FROM discarded;
            INSERT INTO ephemeral VALUES(1, randomblob(3000));",
            )
            .unwrap();
        let free: u32 = source
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .unwrap();
        assert!(free > 50);
        let store =
            engram_store::EngramStore::open(&store_descriptor(&engram.join("store.db")).unwrap())
                .unwrap();
        let mut options = Options {
            data_home: data.clone(),
            engram_dir: engram.clone(),
            recovery_code,
            entry: Some("fixture/pages".into()),
            out: fixture.0.join("first"),
            keep: true,
        };
        let before = bytes(&engram);
        let source_before = [
            fs::read(module.join("pages.db")).unwrap(),
            fs::read(module.join("pages.db-wal")).unwrap(),
        ];
        let first = run(&options).unwrap();
        assert_eq!(first.len(), 1);
        assert_capture(&first[0]);
        assert_eq!(first[0].head, "no-head (no published generation)");
        assert_eq!(first[0].kind, Some("Base"));
        assert_eq!(first[0].slabs_reused, Some(0));
        assert!(first[0].slabs_written.unwrap() > 1);
        assert_eq!(bytes(&engram), before);
        assert_eq!(
            [
                fs::read(module.join("pages.db")).unwrap(),
                fs::read(module.join("pages.db-wal")).unwrap()
            ],
            source_before
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&options.out).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        // Installing the first rehearsal as a published local head is fixture
        // setup. The following snapshot brackets only the second dry run.
        let pub_id = [4; 16];
        let live_stage = engram.join("staging").join(hex(&pub_id));
        fs::create_dir(&live_stage).unwrap();
        for file in fs::read_dir(options.out.join("capture-0")).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), live_stage.join(file.file_name())).unwrap();
        }
        let tip = first[0].map_tip.clone().unwrap();
        let entries = vec![Entry {
            entry_id: "fixture/pages".into(),
            adapter_version: 1,
            class: 0,
            capture_stamp: unix_ms(),
            cursor_authority: 0,
            items: vec![Item {
                path: "fixture/pages".into(),
                kind: ItemKind::Db,
                mode: 0o600,
                raw_len: u64::from(first[0].page_count.unwrap()) * 4096,
                digest: tip.digest,
                data: vec![DataRef::Whole { obj: tip.clone() }],
                symlink_target: String::new(),
            }],
        }];
        let header = CommitHeader {
            fmt_features: 0,
            writer_device_id: [3; 16],
            writer_device_seq: 1,
            control_head: [0; 32],
            parents: vec![],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        };
        let commit = SignedCommit::build(header, &entries, &device).unwrap();
        let manifest_id = [5; 16];
        let wire = engram_core::envelope::seal(
            &[7; 32],
            &ObjectContext {
                account_id: [1; 16],
                keyset_id: [2; 16],
                object_id: manifest_id,
                key_epoch: 0,
                encoding: Encoding::Zstd,
                object_type: ObjectType::Manifest,
            },
            &[6; 24],
            &commit.to_manifest_plaintext(&entries).unwrap(),
        )
        .unwrap();
        fs::write(live_stage.join(hex(&manifest_id)), wire).unwrap();
        let seq = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                pub_id,
                commit.commit_hash(),
                manifest_id,
                0,
                engram_store::ChunkPolicy::ContentDefined,
                1,
                0,
                &[],
                None,
            )
            .unwrap();
        store.complete_publication(seq, 0, 0, seq, [0; 16]).unwrap();
        source
            .execute("UPDATE kept SET body=randomblob(3000) WHERE id=1", [])
            .unwrap();
        options.out = fixture.0.join("second");
        options.keep = false;
        let before = bytes(&engram);
        let source_before = [
            fs::read(module.join("pages.db")).unwrap(),
            fs::read(module.join("pages.db-wal")).unwrap(),
        ];
        let second = run(&options).unwrap();
        assert_eq!(second.len(), 1);
        assert_capture(&second[0]);
        assert_eq!(second[0].head, "staging (offline)");
        assert_eq!(second[0].kind, Some("Patch"));
        assert!(second[0].slabs_reused.unwrap() > 0);
        assert!(second[0].slabs_written.unwrap() > 0);
        assert_eq!(bytes(&engram), before);
        assert_eq!(
            [
                fs::read(module.join("pages.db")).unwrap(),
                fs::read(module.join("pages.db-wal")).unwrap()
            ],
            source_before
        );
        assert!(
            !options.out.exists(),
            "default cleanup must remove sealed output"
        );
        assert!(
            !engram.join("page-map-cache").exists(),
            "a staging rebuild must not populate the live cache"
        );

        let keys = Keys::load_private(&keyfile, &options.recovery_code).unwrap();
        let reader = Reader {
            keys: &keys,
            dirs: vec![live_stage],
        };
        let head = CommitRef {
            object_id: manifest_id,
            commit_hash: commit.commit_hash(),
            key_epoch: 0,
            encoding_id: Encoding::Zstd as u8,
        };
        let map = materialize_page_map_onto(&tip, &|object| reader.map(object), None).unwrap();
        let cache = PageMapCache {
            dir: engram.join("page-map-cache"),
            bmk: keys.bmk(0).unwrap(),
            account_id: keys.account_id,
            keyset_id: keys.keyset_id,
        };
        cache
            .store(
                &engram_core::capture_db::PageMapCacheKey {
                    entry_id: "fixture/pages".into(),
                    head_manifest_id: manifest_id,
                    tip_digest: tip.digest,
                },
                &map,
            )
            .unwrap();
        let before = bytes(&engram);
        let (cached, origin) =
            load_head("fixture/pages", Some(&head), &cache, &reader, &mut None).unwrap();
        assert_eq!(origin, "cache");
        assert_eq!(cached.unwrap().tip_ref, tip);
        assert_eq!(bytes(&engram), before);

        let unavailable_head = CommitRef {
            object_id: [8; 16],
            ..head
        };
        assert!(
            load_head(
                "fixture/pages",
                Some(&unavailable_head),
                &cache,
                &reader,
                &mut None
            )
            .is_err(),
            "a cache bound to an older manifest must not become the selected head"
        );
        assert_eq!(bytes(&engram), before);
    }

    #[test]
    fn dry_capture_refusal_and_scratch_guards_are_fail_closed() {
        let fixture = Fixture::new();
        let data = fixture.0.join("data");
        let engram = data.join("engram");
        let module = data.join("fixture");
        fs::create_dir_all(&engram).unwrap();
        fs::create_dir(&module).unwrap();
        let mut options = Options::parse(
            [
                "--data-home".into(),
                data.clone().into_os_string(),
                "--out".into(),
                fixture.0.join("out").into_os_string(),
                "--recovery-code".into(),
                "fixture".into(),
            ]
            .into_iter(),
        )
        .unwrap();
        assert_eq!(options.engram_dir, engram);
        assert!(!options.keep);
        assert!(Options::parse(
            [
                "--data-home".into(),
                data.clone().into_os_string(),
                "--recovery-code".into(),
                "fixture".into(),
            ]
            .into_iter()
        )
        .is_err());
        assert!(Options::parse(
            [
                "--data-home".into(),
                data.clone().into_os_string(),
                "--out".into(),
                fixture.0.join("out").into_os_string(),
            ]
            .into_iter()
        )
        .err()
        .unwrap()
        .to_string()
        .contains("--recovery-code"));
        fs::create_dir(&options.out).unwrap();
        fs::write(options.out.join("sentinel"), b"existing output").unwrap();
        assert!(Scratch::create(&options).is_err());
        assert_eq!(
            fs::read(options.out.join("sentinel")).unwrap(),
            b"existing output"
        );
        options.out = engram.join("unsafe-output");
        assert!(Scratch::create(&options).is_err());
        assert!(!options.out.exists());
        #[cfg(unix)]
        {
            let external = fixture.0.join("external-module");
            fs::create_dir(&external).unwrap();
            std::os::unix::fs::symlink(&external, data.join("external-module")).unwrap();
            options.out = external.join("unsafe-output");
            assert!(Scratch::create(&options).is_err());
            assert!(!options.out.exists());
        }
        options.out = fixture.0.join("private-output");
        let scratch = Scratch::create(&options).unwrap();
        let source = rusqlite::Connection::open(module.join("pages.db")).unwrap();
        source
            .execute_batch("CREATE TABLE kept(id INTEGER PRIMARY KEY);")
            .unwrap();
        let plan = engram_core::catalog::plan(r#"{"schema_version":1,"module_id":"fixture","entries":[
            {"entry_id":"fixture/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}
        ]}"#).unwrap();
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: scratch.path.clone(),
        };
        let report = capture_entry(
            &staging,
            &plan.include[0],
            &module,
            None,
            "no-head",
            None,
            PageVersionAge {
                death_times: &BTreeMap::new(),
                capture_time_ms: unix_ms(),
            },
        );
        assert!(report.failed());
        assert!(report.refused);
        assert!(report.error.unwrap().starts_with("UnsupportedJournalMode"));
        assert_eq!(report.projected_closure, None);
        assert_eq!(report.emitted_closure, None);
        assert_eq!(report.read_hold_ms, None);
        drop(scratch);
        assert!(!options.out.exists());
    }
}
