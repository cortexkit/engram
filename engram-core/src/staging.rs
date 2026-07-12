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

/// The staging journal: the would-be commit body plus enough state to
/// resume (§7 STAGED). Serialized, then sealed under the INDEX role.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Journal {
    pub module_id: String,
    pub entries: BTreeMap<String, Vec<StagedItem>>,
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
            if entry.mechanism != CaptureMechanism::Filetree {
                // Only filetrees walk here. WholeDb entries are captured
                // by capture_whole_db (snapshot + integrity gate);
                // OwnerExport entries are captured by calling the owning
                // module's engram.export op over the subc wire.
                continue;
            }
            let root = source_root.join(&entry.rel_path);
            let mut items = Vec::new();
            for file in walk_files(&root)? {
                let rel = file
                    .strip_prefix(&root)
                    .expect("walk stays under root")
                    .to_string_lossy()
                    .into_owned();
                let content = fs::read(&file)?;
                let mut item = self.stage_bytes(&content, mint_object_id, &gear)?;
                item.path = rel;
                items.push(item);
            }
            items.sort_by(|a, b| a.path.cmp(&b.path));
            journal.entries.insert(entry.entry_id.clone(), items);
        }

        journal.complete = true;
        self.write_journal(&journal, mint_object_id)?;
        Ok(journal)
    }

    /// Chunk + seal one blob of source bytes into staged chunk objects.
    /// The returned item carries an empty path — the caller names it.
    pub(crate) fn stage_bytes(
        &self,
        content: &[u8],
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        gear: &Gear,
    ) -> Result<StagedItem, StageError> {
        let digest = *blake3::hash(content).as_bytes();
        let mut chunks = Vec::new();
        let mut off = 0;
        for len in gear.chunk_lengths(content) {
            let piece = &content[off..off + len];
            off += len;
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
            fh.sync_all()?;
            chunks.push(ChunkRef {
                object_id,
                digest: *blake3::hash(piece).as_bytes(),
                raw_len: piece.len() as u64,
            });
        }
        Ok(StagedItem {
            path: String::new(),
            raw_len: content.len() as u64,
            digest,
            chunks,
        })
    }

    /// Stage one on-disk file (used by the WholeDb snapshot path; the
    /// caller owns the file's lifecycle — e.g. delete-after-seal).
    pub(crate) fn stage_file(
        &self,
        _entry_id: &str,
        file: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<StagedItem, StageError> {
        let gear = Gear::derive(self.bmk);
        let content = fs::read(file)?;
        let mut item = self.stage_bytes(&content, mint_object_id, &gear)?;
        item.path = "db".to_string();
        Ok(item)
    }

    /// STAGED journal, encrypted at rest under the INDEX role (V2).
    fn write_journal(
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
        let body = open(self.bmk, &self.ctx(object_id, ObjectType::StagingJournal), &wire)?;
        let journal: Journal =
            serde_json::from_slice(&body).map_err(|_| StageError::Incomplete)?;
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
