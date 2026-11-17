//! Read-only command-line and authenticated staging input.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use engram_core::capture_db::{
    materialize_page_map, MaterializedPageMap, PageMapCache, PageMapError,
};
use engram_core::commit::ObjRef;
use engram_core::envelope::{open, parse_header, wire_cap, Encoding, ObjectContext, ObjectType};
use engram_core::staging::{Journal, Staging};
use zeroize::{Zeroize, Zeroizing};

use super::Result;

pub const USAGE: &str = "slab_target_sim --staging <generation-dir> --keystore <keystore.json> \
    --nights <N> --copied <entry_id=count> [--copied <entry_id=count> ...] \
    --mean-range <pages> --wire-ratio <sealed-slab-bytes/raw-slab-bytes> \
    [--page-map-cache <dir>] [--entries <entry_id,entry_id>] \
    [--death-times <headerless.tsv> | --initial-dead-age-days <days>] \
    [--start-ms <unix-ms>] [--seed <u64>]";

pub struct Options {
    pub staging: PathBuf,
    pub keystore: PathBuf,
    pub page_map_cache: Option<PathBuf>,
    pub entries: Option<BTreeSet<String>>,
    pub nights: usize,
    pub copied: BTreeMap<String, usize>,
    pub mean: f64,
    pub ratio: f64,
    pub death_times: Option<PathBuf>,
    pub initial_age_days: u64,
    pub start_ms: u64,
    pub seed: u64,
}

impl Options {
    pub fn parse(args: impl Iterator<Item = String>) -> Result<Self> {
        let mut staging = None;
        let mut keystore = None;
        let mut page_map_cache = None;
        let mut entries = None;
        let mut nights = None;
        let mut copied = BTreeMap::new();
        let mut mean = None;
        let mut ratio = None;
        let mut death_times = None;
        let mut initial_age_days = None;
        let mut start_ms = None;
        let mut seed = 1;
        let mut args = args;
        while let Some(arg) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {arg}"))?;
            match arg.as_str() {
                "--staging" => staging = Some(PathBuf::from(value)),
                "--keystore" => keystore = Some(PathBuf::from(value)),
                "--page-map-cache" => page_map_cache = Some(PathBuf::from(value)),
                "--entries" => {
                    let mut selected = BTreeSet::new();
                    for entry in value.split(',').map(str::trim) {
                        if entry.is_empty() || !selected.insert(entry.to_owned()) {
                            return Err("empty or duplicate --entries entry".into());
                        }
                    }
                    entries = Some(selected);
                }
                "--nights" => nights = Some(value.parse()?),
                "--copied" => {
                    let (entry, count) = value.rsplit_once('=').ok_or("expected entry_id=count")?;
                    if entry.is_empty() || copied.insert(entry.to_owned(), count.parse()?).is_some()
                    {
                        return Err("empty or duplicate --copied entry".into());
                    }
                }
                "--mean-range" => mean = Some(value.parse::<f64>()?),
                "--wire-ratio" => ratio = Some(value.parse::<f64>()?),
                "--death-times" => death_times = Some(PathBuf::from(value)),
                "--initial-dead-age-days" => initial_age_days = Some(value.parse::<u64>()?),
                "--start-ms" => start_ms = Some(value.parse()?),
                "--seed" => seed = value.parse()?,
                _ => return Err(format!("unknown argument {arg}").into()),
            }
        }
        if death_times.is_some() && initial_age_days.is_some() {
            return Err("choose --death-times or --initial-dead-age-days, not both".into());
        }
        let mean = mean.ok_or("--mean-range is required")?;
        let ratio = ratio.ok_or("--wire-ratio is required")?;
        let nights = nights.ok_or("--nights is required")?;
        if !mean.is_finite() || mean < 1.0 || !ratio.is_finite() || ratio <= 0.0 || nights == 0 {
            return Err("mean must be finite and >= 1; ratio finite and > 0; nights > 0".into());
        }
        Ok(Self {
            staging: staging.ok_or("--staging is required")?,
            keystore: keystore.ok_or("--keystore is required")?,
            page_map_cache,
            entries,
            nights,
            copied,
            mean,
            ratio,
            death_times,
            initial_age_days: initial_age_days.unwrap_or(0),
            start_ms: start_ms.unwrap_or(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)?
                    .as_millis()
                    .try_into()?,
            ),
            seed,
        })
    }
}

// Deserialize only identity and encryption keys, never the keystore's mutation
// helpers. The source JSON and deserialized backup master keys are zeroized on drop.
#[derive(serde::Deserialize)]
pub struct Keys {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub bmks: Vec<(u32, [u8; 32])>,
}

impl Drop for Keys {
    fn drop(&mut self) {
        for (_, key) in &mut self.bmks {
            key.zeroize();
        }
    }
}

impl Keys {
    pub fn load(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                return Err("keystore must not be accessible to group or other users".into());
            }
        }
        Ok(serde_json::from_slice(&Zeroizing::new(fs::read(path)?))?)
    }

    pub fn bmk(&self, epoch: u32) -> Result<&[u8; 32]> {
        self.bmks
            .iter()
            .find(|(e, _)| *e == epoch)
            .map(|(_, k)| k)
            .ok_or_else(|| format!("missing BMK epoch {epoch}").into())
    }
}

pub type DeathTimes = BTreeMap<String, BTreeMap<[u8; 16], u64>>;

pub fn read_deaths(path: &Path) -> Result<DeathTimes> {
    let mut deaths = DeathTimes::new();
    for (line, text) in fs::read_to_string(path)?.lines().enumerate() {
        let fields: Vec<_> = text.split('\t').collect();
        let invalid = || format!("invalid death-times TSV line {}", line + 1);
        if fields.len() != 3 || fields[0].is_empty() || fields[1].len() != 32 {
            return Err(invalid().into());
        }
        let mut id = [0; 16];
        for (i, byte) in id.iter_mut().enumerate() {
            let pair = fields[1].get(i * 2..i * 2 + 2).ok_or_else(invalid)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
        }
        if deaths
            .entry(fields[0].to_owned())
            .or_default()
            .insert(id, fields[2].parse()?)
            .is_some()
        {
            return Err(format!("duplicate slab at death-times line {}", line + 1).into());
        }
    }
    Ok(deaths)
}

pub struct Head {
    pub entry: String,
    pub map: MaterializedPageMap,
    pub source: &'static str,
}

pub fn journal(dir: &Path, keys: &Keys) -> Result<Journal> {
    let framed = fs::read(dir.join("journal.bin"))?;
    let wire = if framed.starts_with(b"EJ03") || framed.starts_with(b"EJ02") {
        framed.get(20..).ok_or("truncated framed journal")?
    } else {
        &framed
    };
    let epoch = parse_header(wire)?.key_epoch;
    Ok(Staging {
        bmk: keys.bmk(epoch)?,
        chunker_bmk_epoch0: keys.bmk(0)?,
        account_id: keys.account_id,
        keyset_id: keys.keyset_id,
        key_epoch: epoch,
        dir: dir.to_owned(),
    }
    .resume()
    .map_err(|error| format!("read staging journal: {error:?}"))?)
}

pub struct Reader<'a> {
    keys: &'a Keys,
    dirs: Vec<PathBuf>,
    cache: Option<PageMapCache<'a>>,
}

impl<'a> Reader<'a> {
    pub fn new(dir: &Path, keys: &'a Keys, cache_dir: Option<&Path>) -> Result<Self> {
        let dir = dir.canonicalize()?;
        let mut dirs = vec![dir.clone()];
        // A Patch may name maps in earlier generation directories. Search the
        // supplied generation first, then its staging-root siblings, offline.
        let root = dir.parent().ok_or("generation directory has no parent")?;
        dirs.push(root.to_owned());
        let mut siblings = Vec::new();
        for child in fs::read_dir(root)? {
            let child = child?;
            if child.file_type()?.is_dir() && child.path() != dir {
                siblings.push(child.path());
            }
        }
        siblings.sort();
        dirs.extend(siblings);
        let cache = cache_dir
            .map(|dir| -> Result<_> {
                Ok(PageMapCache {
                    dir: dir.to_owned(),
                    bmk: keys.bmk(0)?,
                    account_id: keys.account_id,
                    keyset_id: keys.keyset_id,
                })
            })
            .transpose()?;
        Ok(Self { keys, dirs, cache })
    }

    fn map(&self, reference: &ObjRef) -> std::result::Result<Vec<u8>, PageMapError> {
        let load = || -> Result<Vec<u8>> {
            let name: String = reference
                .object_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            for dir in &self.dirs {
                let file = match fs::File::open(dir.join(&name)) {
                    Ok(file) => file,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                };
                let mut wire = Vec::new();
                file.take(wire_cap(ObjectType::PageMap) + 1)
                    .read_to_end(&mut wire)?;
                if wire.len() as u64 > wire_cap(ObjectType::PageMap)
                    || wire.len() as u64 != reference.wire_len
                    || blake3::hash(&wire).as_bytes() != &reference.wire_b3
                {
                    return Err(format!("map {name}: wire length or hash mismatch").into());
                }
                let plain = open(
                    self.keys.bmk(reference.key_epoch)?,
                    &ObjectContext {
                        account_id: self.keys.account_id,
                        keyset_id: self.keys.keyset_id,
                        object_id: reference.object_id,
                        key_epoch: reference.key_epoch,
                        object_type: ObjectType::PageMap,
                        encoding: Encoding::from_u8(reference.encoding_id)
                            .ok_or("unknown map encoding")?,
                    },
                    &wire,
                )?;
                if plain.len() as u64 != reference.raw_len
                    || blake3::hash(&plain).as_bytes() != &reference.digest
                {
                    return Err(format!("map {name}: plaintext length or digest mismatch").into());
                }
                return Ok(plain);
            }
            Err(format!("map {name} unavailable in local staging; no network fallback").into())
        };
        load().map_err(|e| PageMapError::ChainBroken(e.to_string()))
    }

    pub fn head(
        &self,
        entry: &str,
        items: &[engram_core::staging::StagedItem],
    ) -> Result<Option<Head>> {
        let tips: Vec<_> = items
            .iter()
            .filter(|i| i.is_db)
            .flat_map(|i| &i.chunks)
            .filter(|c| c.object_type == ObjectType::PageMap)
            .collect();
        if tips.is_empty() {
            return Ok(None);
        }
        if tips.len() != 1 {
            return Err(format!("{entry}: expected exactly one PageDb tip").into());
        }
        let tip = tips[0];
        let tip = ObjRef {
            object_id: tip.object_id,
            digest: tip.digest,
            encoding_id: tip.encoding_id,
            key_epoch: tip.key_epoch,
            raw_len: tip.raw_len,
            wire_len: tip.wire_len.ok_or("tip has no wire length")?,
            wire_b3: tip.wire_b3.ok_or("tip has no wire hash")?,
        };
        let (map, source) = match materialize_page_map(&tip, &|r| self.map(r)) {
            Ok(map) => (map, "staging"),
            Err(staging_error) => {
                let Some(cache) = &self.cache else {
                    return Err(staging_error.into());
                };
                // Use the production authenticated cache reader. A stale map is
                // not a substitute for a missing chain: it must be this exact tip.
                let (_, map) = cache.load_any(entry).ok_or_else(|| format!(
                    "{entry}: staging head unavailable ({staging_error}); page-map cache unavailable or failed validation"
                ))?;
                if map.tip_ref != tip {
                    return Err(format!("{entry}: cached head does not match journal tip; staging head unavailable ({staging_error})").into());
                }
                (map, "page-map-cache")
            }
        };
        if map.header.entry_id != entry {
            return Err("journal entry and map entry disagree".into());
        }
        if map.header.page_count == 0 || map.header.page_bytes == 0 {
            return Err(format!("{entry}: empty geometry is unsupported").into());
        }
        Ok(Some(Head {
            entry: entry.to_owned(),
            map,
            source,
        }))
    }
}
