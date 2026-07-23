//! Local staging pipeline (design §7, CAPTURING → STAGED): walk a
//! capture plan's filetree entries, chunk (account-keyed CDC), seal
//! (§4 envelope), and stage ciphertext + a durable encrypted journal.
//!
//! Spike scope: the Filetree mechanism end-to-end. WholeDb (backup
//! API), OwnerExport (module op), and LogStream cursors arrive with
//! the module slice — the staging contract they feed is this one.
//!
//! Invariants proven by the tests:
//! - staging holds CIPHERTEXT ONLY (F43): no source byte appears in
//!   the staging dir in plaintext, ever (streamed seal, no snapshot
//!   subdir needed for filetrees);
//! - the journal is encrypted at rest under the `index` role (V2) and
//!   round-trips the would-be commit body exactly;
//! - re-staging after a crash mid-write discards partial staging
//!   (journal incomplete ⇒ restart capture, §7 crash table);
//! - staged objects re-open byte-exact under the manifest's refs.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::catalog::{CaptureMechanism, CapturePlan};
use crate::chunker::Gear;
use crate::envelope::{open, seal, Encoding, EnvelopeError, ObjectContext, ObjectType};

/// One chunk reference in the would-be commit body (§6.1a Item.chunks).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChunkRef {
    pub object_id: [u8; 16],
    /// BLAKE3 of the chunk plaintext (§6.0 ObjRef).
    pub digest: [u8; 32],
    pub raw_len: u64,
}

/// One captured item (§6.1a Item, filetree subset).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagedItem {
    pub path: String,
    pub raw_len: u64,
    pub digest: [u8; 32],
    pub chunks: Vec<ChunkRef>,
}

/// Cloud head persisted with a publication plan so retries bind the same CAS.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagedCommitRef {
    pub object_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    pub encoding_id: u8,
}

/// Immutable cloud inputs chosen when the signed generation is built.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublicationPlan {
    pub upload_ids: Vec<[u8; 16]>,
    pub pin_ids: Vec<[u8; 16]>,
    pub expected_head: Option<StagedCommitRef>,
}

/// The staging journal: the would-be commit body plus enough state to
/// resume (§7 STAGED). Serialized, then sealed under the INDEX role.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Journal {
    pub module_id: String,
    pub entries: BTreeMap<String, Vec<StagedItem>>,
    /// Entries the walk could NOT capture, with the reason (entry_id →
    /// reason). A backup that silently omits declared data is a lie in
    /// a backup product — every skip is surfaced so backup.run reports
    /// it and the generation is honestly labelled incomplete-for-these.
    #[serde(default)]
    pub skipped: BTreeMap<String, String>,
    /// Dedup decision and predecessor persisted with the staged generation.
    /// A resumed publication must reserve and CAS the same sets even after the
    /// local cache or cloud head has changed.
    #[serde(default)]
    pub publication: Option<PublicationPlan>,
    /// Set only when every object is sealed and fsynced — the STAGED
    /// barrier. An unset flag on resume means CAPTURING crashed:
    /// discard and restart (§7 crash table).
    pub complete: bool,
}

pub struct Staging<'a> {
    pub bmk: &'a [u8; 32],
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub key_epoch: u32,
    pub dir: PathBuf,
}

#[derive(Debug)]
pub enum StageError {
    Io(std::io::Error),
    Envelope(EnvelopeError),
    /// Journal missing or its `complete` flag unset — partial staging.
    Incomplete,
}

impl From<std::io::Error> for StageError {
    fn from(e: std::io::Error) -> Self {
        StageError::Io(e)
    }
}
impl From<EnvelopeError> for StageError {
    fn from(e: EnvelopeError) -> Self {
        StageError::Envelope(e)
    }
}

impl Staging<'_> {
    fn ctx(&self, object_id: [u8; 16], object_type: ObjectType) -> ObjectContext {
        ObjectContext {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            object_id,
            object_type,
            key_epoch: self.key_epoch,
            encoding: Encoding::Zstd,
        }
    }

    /// CAPTURING: walk the plan's filetree entries under `source_root`,
    /// chunk, seal, stage. Returns the journal after the STAGED barrier
    /// (everything sealed + fsynced + journal written).
    pub fn capture_filetrees(
        &self,
        plan: &CapturePlan,
        source_root: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<Journal, StageError> {
        fs::create_dir_all(&self.dir)?;
        let gear = Gear::derive(self.bmk);
        let mut journal = Journal {
            module_id: plan.module_id.clone(),
            ..Default::default()
        };

        for entry in &plan.include {
            match entry.mechanism {
                CaptureMechanism::Filetree => {
                    let root = source_root.join(&entry.rel_path);
                    let mut items = Vec::new();
                    for file in walk_files(&root)? {
                        let rel = file
                            .strip_prefix(&root)
                            .expect("walk stays under root")
                            .to_string_lossy()
                            .into_owned();
                        let mut fh = fs::File::open(&file)?;
                        let mut item = self.stage_stream(&mut fh, mint_object_id, &gear)?;
                        item.path = rel;
                        items.push(item);
                    }
                    items.sort_by(|a, b| a.path.cmp(&b.path));
                    journal.entries.insert(entry.entry_id.clone(), items);
                }
                #[cfg(feature = "capture-db")]
                CaptureMechanism::WholeDb => {
                    // Snapshot via the backup API + integrity gate; the
                    // plaintext snapshot is deleted before this returns.
                    let db_path = source_root.join(&entry.rel_path);
                    let items = self
                        .capture_whole_db(&entry.entry_id, &db_path, mint_object_id)
                        .map_err(|e| {
                            StageError::Io(std::io::Error::other(format!(
                                "{}: whole-db capture: {e:?}",
                                entry.entry_id
                            )))
                        })?;
                    journal.entries.insert(entry.entry_id.clone(), items);
                }
                #[cfg(not(feature = "capture-db"))]
                CaptureMechanism::WholeDb => {
                    return Err(StageError::Io(std::io::Error::other(format!(
                        "{}: whole-db capture requires the capture-db feature",
                        entry.entry_id
                    ))));
                }
                // OwnerExport entries are captured by calling the owning
                // module's engram.export op over the subc wire (module
                // layer); LogStream capture (cursored WAL tails) ships
                // with the session-resume feature. Neither is reachable
                // from this walk — record the skip VISIBLY (never a
                // silent omission from a "complete" generation).
                CaptureMechanism::OwnerExport => {
                    journal.skipped.insert(
                        entry.entry_id.clone(),
                        "owner-export capture not wired to this walk (module-layer op)".into(),
                    );
                }
                CaptureMechanism::LogStream => {
                    journal.skipped.insert(
                        entry.entry_id.clone(),
                        "log-stream capture ships with session-resume".into(),
                    );
                }
            }
        }

        // STAGED durability barrier: every sealed chunk (and the staging
        // directory) is fsynced BEFORE the journal commit point below, so
        // a durable journal always implies durable chunks. See
        // `sync_staged_chunks` for the crash contract.
        self.sync_staged_chunks(&journal)?;

        journal.complete = true;
        self.write_journal(&journal, mint_object_id)?;
        Ok(journal)
    }

    /// Seal one complete chunk into staging (write only). Durability is
    /// NOT per-chunk: the ciphertext lands in the page cache here and is
    /// flushed in one batch by `sync_staged_chunks` before the journal
    /// commit point — see that method for the crash contract. (Inlining
    /// an fsync per chunk serialized ~1000 syscalls per GB of capture.)
    fn seal_chunk(
        &self,
        piece: &[u8],
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<ChunkRef, StageError> {
        let object_id = mint_object_id();
        let wire = seal(
            self.bmk,
            &self.ctx(object_id, ObjectType::Chunk),
            &fresh_nonce(),
            piece,
        )?;
        let f = self.dir.join(hex(&object_id));
        let mut fh = fs::File::create(&f)?;
        fh.write_all(&wire)?;
        Ok(ChunkRef {
            object_id,
            digest: *blake3::hash(piece).as_bytes(),
            raw_len: piece.len() as u64,
        })
    }

    /// STAGED durability barrier. Fsyncs every sealed chunk file the
    /// journal references, then fsyncs the staging directory so the
    /// freshly-created chunk dentries are durable too. Called once,
    /// after ALL chunks are sealed and BEFORE the journal commit point
    /// is written by `write_journal`.
    ///
    /// Crash contract (unchanged from the old per-chunk fsync): the
    /// journal is the commit point. Once `write_journal`'s fsyncs make
    /// the journal durable, every chunk it references is provably
    /// durable as well, because this barrier ran first. A crash before
    /// the journal write leaves no/incomplete journal, which `resume`
    /// discards — so the chunks (fsynced or not) are irrelevant on that
    /// side. Batching the fsyncs here instead of one-per-chunk inline
    /// lets the filesystem pipeline the writebacks.
    fn sync_staged_chunks(&self, journal: &Journal) -> Result<(), StageError> {
        for item in journal.entries.values().flatten() {
            for chunk in &item.chunks {
                let fh = fs::File::open(self.dir.join(hex(&chunk.object_id)))?;
                fh.sync_all()?;
            }
        }
        // Fsync the staging directory itself so the chunk dentries are
        // durable alongside their data (a file-data fsync does not
        // guarantee the directory entry that names the file — a latent
        // gap the old per-chunk path never closed). Unix-only: opening
        // a directory for fsync is not portable (Windows/wasm); the
        // chunk-data fsyncs above are the load-bearing guarantee and run
        // on every platform.
        #[cfg(unix)]
        {
            let dir = fs::File::open(&self.dir)?;
            dir.sync_all()?;
        }
        Ok(())
    }

    /// Stage one source stream INCREMENTALLY (the flat-memory path:
    /// bounded by the reader's buffer + the chunker's ≤ MAX_CHUNK
    /// lookahead — never the whole source). Used by every file-capture
    /// path and, when the owner-export contract lands, by the export
    /// route's chunk consumer.
    pub fn stage_stream(
        &self,
        reader: &mut dyn std::io::Read,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        gear: &Gear,
    ) -> Result<StagedItem, StageError> {
        let mut stream = gear.stream();
        let mut hasher = blake3::Hasher::new();
        let mut chunks = Vec::new();
        let mut raw_len = 0u64;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            raw_len += n as u64;
            hasher.update(&buf[..n]);
            for piece in stream.feed(&buf[..n]) {
                chunks.push(self.seal_chunk(&piece, mint_object_id)?);
            }
        }
        for piece in stream.finish() {
            chunks.push(self.seal_chunk(&piece, mint_object_id)?);
        }
        Ok(StagedItem {
            path: String::new(),
            raw_len,
            digest: *hasher.finalize().as_bytes(),
            chunks,
        })
    }

    /// Stage one on-disk file via the incremental path (WholeDb
    /// snapshots and large tree files; the caller owns the file's
    /// lifecycle — e.g. delete-after-seal).
    pub(crate) fn stage_file(
        &self,
        _entry_id: &str,
        file: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<StagedItem, StageError> {
        let gear = Gear::derive(self.bmk);
        let mut fh = fs::File::open(file)?;
        let mut item = self.stage_stream(&mut fh, mint_object_id, &gear)?;
        item.path = "db".to_string();
        Ok(item)
    }

    /// Boot-time hygiene sweep (§7 plaintext rules; owner-export
    /// contract obligation 2): remove every PLAINTEXT leftover under a
    /// staging root — `snapshot/` subdirs (a crash between WholeDb
    /// snapshot and delete-after-seal strands one) and any staging dir
    /// whose journal is absent/incomplete (CAPTURING crashed: the §7
    /// crash table says discard, and the discard must happen even if
    /// no new capture ever runs). Sealed-object dirs with complete
    /// journals are untouched (they are ciphertext, and the warm
    /// restore cache). Returns the removed paths for the status log.
    pub fn sweep_staging_root(
        staging_root: &Path,
        bmk: &[u8; 32],
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        key_epoch: u32,
    ) -> Vec<PathBuf> {
        let mut removed = Vec::new();
        let Ok(entries) = fs::read_dir(staging_root) else {
            return removed;
        };
        for dir in entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
            // Stranded plaintext snapshot subdir: always removable.
            let snap = dir.join("snapshot");
            if snap.exists() && fs::remove_dir_all(&snap).is_ok() {
                removed.push(snap);
            }
            // Incomplete staging: discard ONLY on definite evidence —
            // journal files absent (CAPTURING crashed before the
            // two-file commit) or a journal that decrypts to
            // complete=false. A PRESENT journal that fails to decrypt
            // is NOT deleted (e.g. sealed under an older key epoch:
            // deleting would destroy a possibly-unpublished backup);
            // it is left for the capture path to report loudly.
            let definite_incomplete =
                !dir.join("journal.bin").exists() || !dir.join("journal.id").exists() || {
                    let staging = Staging {
                        bmk,
                        account_id,
                        keyset_id,
                        key_epoch,
                        dir: dir.clone(),
                    };
                    matches!(staging.resume(), Err(StageError::Incomplete))
                };
            if definite_incomplete && fs::remove_dir_all(&dir).is_ok() {
                removed.push(dir);
            }
        }
        removed
    }

    /// STAGED journal, encrypted at rest under the INDEX role (V2).
    /// Public for multi-plan callers (fleet capture merges per-module
    /// journals and re-writes the combined one — last write is the
    /// resume authority).
    pub fn write_journal(
        &self,
        journal: &Journal,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<(), StageError> {
        let body = serde_json::to_vec(journal).expect("journal serializes");
        let object_id = mint_object_id();
        let wire = seal(
            self.bmk,
            &self.ctx(object_id, ObjectType::StagingJournal),
            &fresh_nonce(),
            &body,
        )?;
        // Two-file commit: id file names the journal object; both fsynced.
        let jf = self.dir.join("journal.bin");
        let idf = self.dir.join("journal.id");
        let mut fh = fs::File::create(&jf)?;
        fh.write_all(&wire)?;
        fh.sync_all()?;
        let mut fh = fs::File::create(&idf)?;
        fh.write_all(&object_id)?;
        fh.sync_all()?;
        Ok(())
    }

    /// Resume: decrypt + validate the journal. Missing/partial journal
    /// (or complete=false) ⇒ Incomplete ⇒ caller discards staging and
    /// restarts capture (§7 crash table, CAPTURING row).
    pub fn resume(&self) -> Result<Journal, StageError> {
        let jf = self.dir.join("journal.bin");
        let idf = self.dir.join("journal.id");
        if !jf.exists() || !idf.exists() {
            return Err(StageError::Incomplete);
        }
        let id_bytes = fs::read(&idf)?;
        let object_id: [u8; 16] = id_bytes.try_into().map_err(|_| StageError::Incomplete)?;
        let wire = fs::read(&jf)?;
        let body = open(
            self.bmk,
            &self.ctx(object_id, ObjectType::StagingJournal),
            &wire,
        )?;
        let journal: Journal = serde_json::from_slice(&body).map_err(|_| StageError::Incomplete)?;
        if !journal.complete {
            return Err(StageError::Incomplete);
        }
        Ok(journal)
    }

    /// Read one staged chunk back, verifying against its ref.
    pub fn read_chunk(&self, r: &ChunkRef) -> Result<Vec<u8>, StageError> {
        let wire = fs::read(self.dir.join(hex(&r.object_id)))?;
        let out = open(self.bmk, &self.ctx(r.object_id, ObjectType::Chunk), &wire)?;
        if *blake3::hash(&out).as_bytes() != r.digest || out.len() as u64 != r.raw_len {
            return Err(StageError::Envelope(EnvelopeError::ObjectCorrupt));
        }
        Ok(out)
    }
}

fn fresh_nonce() -> [u8; 24] {
    let mut n = [0u8; 24];
    getrandom::getrandom(&mut n).expect("OS CSPRNG");
    n
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Depth-first file walk, symlinks NOT followed (§8.1/F21 rule).
fn walk_files(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if root.is_file() {
        out.push(root.to_path_buf());
        return Ok(out);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let ty = e.file_type()?;
            if ty.is_symlink() {
                continue; // never followed at capture (§8.1)
            } else if ty.is_dir() {
                stack.push(e.path());
            } else {
                out.push(e.path());
            }
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(all(test, feature = "capture-db"))]
mod whole_db_tests {
    use super::*;
    use crate::catalog::plan;

    fn tempdir(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "engram-wdb-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A mixed descriptor (filetree + whole_db) captures both classes
    /// in one journal, and the DB snapshot round-trips through chunk
    /// reassembly into a database that passes integrity and holds the
    /// rows.
    #[test]
    fn mixed_plan_captures_filetree_and_db() {
        let src = tempdir("src");
        fs::create_dir_all(src.join("tree")).unwrap();
        fs::write(src.join("tree/a.toml"), b"x = 1\n").unwrap();
        let db_path = src.join("state.db");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE rows(id INTEGER PRIMARY KEY, v TEXT NOT NULL);
                 INSERT INTO rows(v) VALUES ('alpha'), ('beta');",
            )
            .unwrap();
        }

        let descriptor = r#"{"schema_version":1,"module_id":"mixed","entries":[
            {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"},
            {"entry_id":"mixed/db","class":"portable","mechanism":"whole-db","path":"state.db"}
        ]}"#;
        let p = plan(descriptor).unwrap();

        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            account_id: [0xA1; 16],
            keyset_id: [0xB2; 16],
            key_epoch: 0,
            dir: tempdir("stage"),
        };
        let mut n: u128 = 0;
        let mut ids = move || {
            n += 1;
            n.to_le_bytes()
        };
        let journal = staging.capture_filetrees(&p, &src, &mut ids).unwrap();

        assert_eq!(journal.entries.len(), 2);
        assert_eq!(journal.entries["mixed/tree"].len(), 1);
        let db_items = &journal.entries["mixed/db"];
        assert_eq!(db_items.len(), 1);
        assert_eq!(db_items[0].path, "db");

        // No plaintext snapshot survived.
        assert!(!staging.dir.join("snapshot").exists());

        // Reassemble the DB from its sealed chunks and validate.
        let mut reassembled = Vec::new();
        for c in &db_items[0].chunks {
            reassembled.extend_from_slice(&staging.read_chunk(c).unwrap());
        }
        let out = tempdir("out").join("restored.db");
        fs::write(&out, &reassembled).unwrap();
        let conn = rusqlite::Connection::open(&out).unwrap();
        let ok: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM rows", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }
}

#[cfg(test)]
mod sweep_tests {
    use super::*;

    fn tempdir(label: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-sweep-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// The boot sweep removes exactly the §7 discard classes: stranded
    /// plaintext snapshots and definite-incomplete staging dirs —
    /// while complete staging and undecryptable-but-present journals
    /// survive untouched.
    #[test]
    fn sweep_removes_only_definite_leftovers() {
        let root = tempdir("root");
        let bmk = [0x42u8; 32];
        let mk = |name: &str| {
            let d = root.join(name);
            fs::create_dir_all(&d).unwrap();
            d
        };

        // (a) COMPLETE staging: real capture through the normal path.
        let complete = mk("complete");
        let src = tempdir("src");
        fs::create_dir_all(src.join("t")).unwrap();
        fs::write(src.join("t/f.txt"), b"data").unwrap();
        let staging = Staging {
            bmk: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: complete.clone(),
        };
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/t","class":"portable","mechanism":"filetree","path":"t"}
            ]}"#,
        )
        .unwrap();
        let mut n: u128 = 0;
        let mut mint = move || {
            n += 1;
            n.to_le_bytes()
        };
        staging.capture_filetrees(&plan, &src, &mut mint).unwrap();

        // (b) CAPTURING crash: chunks but no journal.
        let crashed = mk("crashed");
        fs::write(crashed.join("00112233445566778899aabbccddeeff"), b"x").unwrap();

        // (c) stranded plaintext snapshot inside an otherwise complete
        // dir (crash between snapshot and delete-after-seal).
        let snap = complete.join("snapshot");
        fs::create_dir_all(&snap).unwrap();
        fs::write(snap.join("db-snapshot"), b"PLAINTEXT").unwrap();

        // (d) journal present but sealed under a DIFFERENT key: kept.
        let foreign = mk("foreign");
        let other = Staging {
            bmk: &[0x43u8; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: foreign.clone(),
        };
        let mut n2: u128 = 1000;
        let mut mint2 = move || {
            n2 += 1;
            n2.to_le_bytes()
        };
        other.capture_filetrees(&plan, &src, &mut mint2).unwrap();

        let removed = Staging::sweep_staging_root(&root, &bmk, [1; 16], [2; 16], 0);

        assert!(
            complete.join("journal.bin").exists(),
            "complete staging survives"
        );
        assert!(!snap.exists(), "plaintext snapshot swept");
        assert!(!crashed.exists(), "journal-less staging swept");
        assert!(
            foreign.join("journal.bin").exists(),
            "undecryptable journal KEPT"
        );
        assert_eq!(removed.len(), 2);
    }

    /// §11 honesty: a declared owner-export entry the walk cannot
    /// capture is RECORDED in journal.skipped, never silently omitted
    /// from a "complete" generation. The filetree sibling still
    /// captures — the skip is per-entry, not fatal.
    #[test]
    fn owner_export_entry_is_visibly_skipped_not_silently_dropped() {
        let src = tempdir("oe-src");
        fs::create_dir_all(src.join("tree")).unwrap();
        fs::write(src.join("tree/a.toml"), b"x = 1\n").unwrap();
        let descriptor = r#"{"schema_version":1,"module_id":"mixed","entries":[
            {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"},
            {"entry_id":"mixed/mid","class":"portable","mechanism":"owner-export","export_contract":{"op":"engram.export","version":1}}
        ]}"#;
        let plan = crate::catalog::plan(descriptor).unwrap();
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("oe-stage"),
        };
        let mut n: u128 = 0;
        let mut ids = move || {
            n += 1;
            n.to_le_bytes()
        };
        let journal = staging.capture_filetrees(&plan, &src, &mut ids).unwrap();

        // The filetree entry captured; the owner-export entry is SKIPPED
        // WITH A REASON, not absent-without-trace.
        assert!(journal.entries.contains_key("mixed/tree"));
        assert!(!journal.entries.contains_key("mixed/mid"));
        assert!(
            journal.skipped.contains_key("mixed/mid"),
            "owner-export skip must be visible, got {:?}",
            journal.skipped
        );
    }
}
