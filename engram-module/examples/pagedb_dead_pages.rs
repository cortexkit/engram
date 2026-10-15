//! Count unreferenced physical page slots in slabs still used by the latest
//! locally published PageDb maps, using read-only store/cache/staging access and
//! optional authenticated cloud GETs. Slab age is not time since a page became
//! dead. Slabs have no write timestamp: ages use the earliest available published
//! generation whose map chain references them, a lower-bound stand-in that can
//! be younger than the slab after history pruning or a Base-map rollover.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use engram_core::capture_db::MaterializedPageMap;
use engram_core::capture_db::{
    materialize_page_map, PageMap, PageMapCache, PageMapCacheKey, PageMapError,
};
use engram_core::commit::ObjRef;
use engram_core::envelope::{open, Encoding, ObjectContext, ObjectType};
use zeroize::{Zeroize, Zeroizing};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const DAY_MS: u64 = 86_400_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone)]
struct Generation {
    observation: Observation,
    manifest_id: [u8; 16],
    commit_hash: [u8; 32],
    key_epoch: u32,
}

fn published_generations(path: &Path) -> Result<Vec<Generation>> {
    // Immutable mode prevents even WAL sidecar creation. It is safe only for a
    // standalone SQLite backup, not a running store whose WAL may hold commits.
    let path = path.canonicalize()?;
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    if std::fs::metadata(Path::new(&wal)).is_ok_and(|metadata| metadata.len() != 0) {
        return Err(
            "--store must be a standalone sqlite3 .backup, not a database with a WAL".into(),
        );
    }
    let mut url = reqwest::Url::from_file_path(path).map_err(|_| "invalid store path")?;
    url.query_pairs_mut()
        .append_pair("mode", "ro")
        .append_pair("immutable", "1");
    let conn = rusqlite::Connection::open_with_flags(
        url.as_str(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )?;
    let mut statement = conn.prepare(
        "SELECT device_seq, created_at, manifest_object_id, commit_hash, key_epoch
         FROM generations WHERE published = 1 ORDER BY device_seq ASC",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, u64>(0)?,
            row.get::<_, u64>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Vec<u8>>(3)?,
            row.get::<_, u32>(4)?,
        ))
    })?;
    rows.map(|row| {
        let (generation, seconds, manifest, commit, key_epoch) = row?;
        Ok(Generation {
            observation: Observation {
                generation,
                created_ms: seconds
                    .checked_mul(1000)
                    .ok_or("generation time overflow")?,
            },
            manifest_id: manifest
                .try_into()
                .map_err(|_| "invalid manifest id length")?,
            commit_hash: commit
                .try_into()
                .map_err(|_| "invalid commit hash length")?,
            key_epoch,
        })
    })
    .collect()
}

#[derive(Default)]
struct ChainIndex {
    links: BTreeMap<[u8; 16], MapLink>,
}

struct MapLink {
    reference: ObjRef,
    slabs: BTreeSet<[u8; 16]>,
    next: Vec<ObjRef>,
}

impl ChainIndex {
    fn observe(
        &mut self,
        tip: &ObjRef,
        generation: &Observation,
        first_seen: &mut BTreeMap<[u8; 16], Observation>,
        fetch: &dyn Fn(&ObjRef) -> Result<Vec<u8>>,
    ) -> Result<()> {
        let mut queue = vec![tip.clone()];
        let mut visited = BTreeSet::new();
        let mut referenced = BTreeSet::new();
        while let Some(object) = queue.pop() {
            if !visited.insert(object.object_id) {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(entry) =
                self.links.entry(object.object_id)
            {
                let map = PageMap::decode(&fetch(&object)?)?;
                let slabs: BTreeSet<_> = map
                    .rows
                    .iter()
                    .filter_map(|row| row.slab.as_ref().map(|slab| slab.object_id))
                    .collect();
                let mut next = map.header.chunks;
                next.extend(map.header.prev);
                entry.insert(MapLink {
                    reference: object.clone(),
                    slabs,
                    next,
                });
            }
            let link = &self.links[&object.object_id];
            if link.reference != object {
                return Err("conflicting page-map object reference".into());
            }
            referenced.extend(link.slabs.iter().copied());
            queue.extend(link.next.iter().cloned());
        }
        for slab in referenced {
            first_seen
                .entry(slab)
                .and_modify(|old| {
                    if generation.generation < old.generation {
                        *old = generation.clone();
                    }
                })
                .or_insert_with(|| generation.clone());
        }
        Ok(())
    }
}

#[derive(serde::Deserialize)]
struct Keys {
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    device_pseudonym: [u8; 16],
    device_seed: [u8; 32],
    control_head: [u8; 32],
    #[serde(default)]
    account_generation: u32,
    bmks: Vec<(u32, [u8; 32])>,
    #[serde(default)]
    roster_devices: Vec<([u8; 32], [u8; 16])>,
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.device_seed.zeroize();
        for (_, key) in &mut self.bmks {
            key.zeroize();
        }
    }
}

impl Keys {
    fn load(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                return Err("keystore must not be accessible to group or other users".into());
            }
        }
        let bytes = Zeroizing::new(std::fs::read(path)?);
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn bmk(&self, epoch: u32) -> Result<&[u8; 32]> {
        self.bmks
            .iter()
            .find(|(e, _)| *e == epoch)
            .map(|(_, key)| key)
            .ok_or_else(|| format!("BMK epoch {epoch} unavailable").into())
    }
}

fn unix_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

struct Cloud {
    base: reqwest::Url,
    client: reqwest::blocking::Client,
    token: RefCell<(Zeroizing<String>, u64)>,
}

impl Cloud {
    fn new(url: &str) -> Result<Self> {
        let base = reqwest::Url::parse(url)?;
        if base.scheme() != "https"
            || base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/"
        {
            return Err(
                "worker URL must be an HTTPS origin without credentials, path or query".into(),
            );
        }
        Ok(Self {
            base,
            client: reqwest::blocking::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .https_only(true)
                .timeout(Duration::from_secs(60))
                .build()?,
            token: RefCell::new((Zeroizing::new(String::new()), 0)),
        })
    }

    fn get(&self, path: &str, keys: &Keys) -> Result<reqwest::blocking::Response> {
        let now = unix_ms()?;
        let mut token = self.token.borrow_mut();
        if token.1 <= now {
            let mut idem = [0; 16];
            let mut nonce = [0; 24];
            getrandom::getrandom(&mut idem).map_err(|e| format!("randomness: {e}"))?;
            getrandom::getrandom(&mut nonce).map_err(|e| format!("randomness: {e}"))?;
            let body = engram_core::client_ops::device_auth(
                &ed25519_dalek::SigningKey::from_bytes(&keys.device_seed),
                &engram_core::client_ops::OpContext {
                    account_id: keys.account_id,
                    control_head: keys.control_head,
                    account_generation: keys.account_generation,
                    expiry_do_ms: now + 120_000,
                },
                "engram-worker",
                900,
                idem,
                nonce,
            )?;
            let reply = self
                .client
                .post(
                    self.base
                        .join(&format!("a/{}/auth", hex(&keys.account_id)))?,
                )
                .body(body)
                .send()?
                .error_for_status()?;
            let bytes = Zeroizing::new(read_bounded(reply, 1 << 20)?);
            #[derive(serde::Deserialize)]
            struct Mint {
                token: String,
            }
            let mint: Mint = serde_json::from_slice(&bytes)?;
            *token = (Zeroizing::new(mint.token), now + 840_000);
        }
        Ok(self
            .client
            .get(self.base.join(path)?)
            .bearer_auth(token.0.as_str())
            .send()?
            .error_for_status()?)
    }

    fn verifier(&self, keys: &Keys) -> Result<engram_core::commit::ManifestVerifier> {
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        let mut chain = Vec::new();
        loop {
            let mut url = self
                .base
                .join(&format!("a/{}/chain", hex(&keys.account_id)))?;
            url.query_pairs_mut().append_pair("from", "0");
            if let Some(value) = &cursor {
                url.query_pairs_mut().append_pair("cursor", value);
            }
            let reply = self.get(&format!("{}?{}", url.path(), url.query().unwrap()), keys)?;
            let next = reply
                .headers()
                .get("x-engram-next-cursor")
                .map(|v| v.to_str().map(str::to_owned))
                .transpose()?;
            let body = read_bounded(reply, 64 * 1024 * 1024)?;
            let mut at = 0usize;
            while at < body.len() {
                let len = u32::from_le_bytes(
                    body.get(at..at + 4)
                        .ok_or("truncated chain length")?
                        .try_into()?,
                ) as usize;
                at += 4;
                let end = at.checked_add(len).ok_or("chain length overflow")?;
                chain.push(
                    engram_core::control::record_from_bytes(
                        body.get(at..end).ok_or("truncated control record")?,
                    )
                    .ok_or("malformed control record")?,
                );
                at = end;
            }
            match next {
                Some(next) if seen.insert(next.clone()) => cursor = Some(next),
                Some(_) => return Err("control chain cursor cycle".into()),
                None => break,
            }
        }
        Ok(engram_core::commit::ManifestVerifier::new(&chain)
            .map_err(|e| format!("invalid control chain: {e:?}"))?)
    }
}

fn read_bounded(reader: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("object exceeds read limit".into());
    }
    Ok(bytes)
}

struct Reader {
    keys: Keys,
    staging_dirs: Vec<PathBuf>,
    cloud: Option<Cloud>,
    verifier: Option<engram_core::commit::ManifestVerifier>,
}

impl Reader {
    fn wire(&self, id: &[u8; 16], kind: ObjectType) -> Result<Vec<u8>> {
        let cap = engram_core::envelope::wire_cap(kind);
        for dir in &self.staging_dirs {
            if let Ok(file) = std::fs::File::open(dir.join(hex(id))) {
                return read_bounded(file, cap);
            }
        }
        let cloud = self
            .cloud
            .as_ref()
            .ok_or_else(|| format!("object {} not staged; no --worker-url", hex(id)))?;
        read_bounded(cloud.get(&format!("o/{}", hex(id)), &self.keys)?, cap)
    }

    fn open(
        &self,
        id: [u8; 16],
        epoch: u32,
        encoding: Encoding,
        kind: ObjectType,
    ) -> Result<Vec<u8>> {
        let wire = self.wire(&id, kind)?;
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
            &wire,
        )?)
    }

    fn map(&self, object: &ObjRef) -> Result<Vec<u8>> {
        let plain = self.open(
            object.object_id,
            object.key_epoch,
            Encoding::from_u8(object.encoding_id).ok_or("unknown map encoding")?,
            ObjectType::PageMap,
        )?;
        if plain.len() as u64 != object.raw_len || blake3::hash(&plain).as_bytes() != &object.digest
        {
            return Err("page-map digest or length mismatch".into());
        }
        Ok(plain)
    }

    fn manifest(&self, generation: &Generation) -> Result<engram_core::commit::VerifiedManifest> {
        let plain = self.open(
            generation.manifest_id,
            generation.key_epoch,
            Encoding::Zstd,
            ObjectType::Manifest,
        )?;
        let expected = engram_core::commit::CommitRef {
            object_id: generation.manifest_id,
            key_epoch: generation.key_epoch,
            commit_hash: generation.commit_hash,
            encoding_id: Encoding::Zstd as u8,
        };
        let verified = if let Some(verifier) = &self.verifier {
            verifier.verify_object(generation.manifest_id, &plain, &expected, None)?
        } else {
            let own = ed25519_dalek::SigningKey::from_bytes(&self.keys.device_seed);
            let mut roster = vec![own.verifying_key()];
            roster.extend(
                self.keys
                    .roster_devices
                    .iter()
                    .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
            );
            engram_core::commit::verify_manifest_object(
                generation.manifest_id,
                &plain,
                &expected,
                None,
                &roster,
            )?
        };
        if verified.commit.header.writer_device_seq != generation.observation.generation
            || verified.commit.header.writer_device_id != self.keys.device_pseudonym
        {
            return Err("manifest writer identity does not match local generation".into());
        }
        Ok(verified)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Observation {
    generation: u64,
    created_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct Measurement {
    slabs: u64,
    total_slots: u64,
    live_slots: u64,
    dead_slots: u64,
    referenced_bytes: u64,
    dead_bytes: u64,
    over_half_dead: u64,
    dead_age_buckets: [u64; 4],
    unknown_age: u64,
    oldest: Option<Observation>,
}

fn measure(
    map: &MaterializedPageMap,
    first_seen: &BTreeMap<[u8; 16], Observation>,
    now_ms: u64,
) -> Result<Measurement> {
    let page_bytes = u64::from(map.header.page_bytes);
    if page_bytes == 0 {
        return Err("zero page size".into());
    }
    let mut slabs = BTreeMap::new();
    for row in map.rows.values() {
        if let Some(slab) = &row.slab {
            let (reference, offsets) = slabs
                .entry(slab.object_id)
                .or_insert_with(|| (slab.clone(), BTreeSet::new()));
            if reference != slab || slab.raw_len % page_bytes != 0 {
                return Err("inconsistent slab reference or non-integral page slots".into());
            }
            if u64::from(row.offset) >= slab.raw_len / page_bytes {
                return Err("page offset outside slab".into());
            }
            offsets.insert(row.offset);
        }
    }
    let mut result = Measurement {
        slabs: slabs.len() as u64,
        total_slots: 0,
        live_slots: 0,
        dead_slots: 0,
        referenced_bytes: 0,
        dead_bytes: 0,
        over_half_dead: 0,
        dead_age_buckets: [0; 4],
        unknown_age: 0,
        oldest: None,
    };
    for (id, (slab, offsets)) in slabs {
        let slots = slab.raw_len / page_bytes;
        let live = offsets.len() as u64;
        let dead = slots - live;
        result.total_slots += slots;
        result.live_slots += live;
        result.dead_slots += dead;
        result.referenced_bytes += slab.raw_len;
        result.dead_bytes += dead * page_bytes;
        result.over_half_dead += u64::from(dead > slots / 2);
        if dead == 0 {
            continue;
        }
        match first_seen.get(&id) {
            Some(observation) if observation.created_ms <= now_ms => {
                let age = now_ms - observation.created_ms;
                let bucket = if age < 7 * DAY_MS {
                    0
                } else if age < 30 * DAY_MS {
                    1
                } else if age <= 90 * DAY_MS {
                    2
                } else {
                    3
                };
                result.dead_age_buckets[bucket] += dead;
                if result.oldest.as_ref().is_none_or(|old| {
                    (observation.created_ms, observation.generation)
                        < (old.created_ms, old.generation)
                }) {
                    result.oldest = Some(observation.clone());
                }
            }
            _ => result.unknown_age += dead,
        }
    }
    Ok(result)
}

struct EntryReport {
    entry: String,
    measurement: Measurement,
    dated_maps: usize,
    unavailable_maps: usize,
}

struct Diagnostic {
    latest: Generation,
    reports: Vec<EntryReport>,
    available_manifests: usize,
    unavailable_manifests: usize,
}

fn tips(entries: &[engram_core::commit::Entry]) -> Result<BTreeMap<String, ObjRef>> {
    let mut result = BTreeMap::new();
    for entry in entries {
        for item in &entry.items {
            if let Some(tip) = engram_core::restore::page_map_tip(item) {
                if result.insert(entry.entry_id.clone(), tip.clone()).is_some() {
                    return Err(format!(
                        "entry {} has multiple PageDb items; cannot aggregate different page sizes",
                        entry.entry_id
                    )
                    .into());
                }
            }
        }
    }
    Ok(result)
}

fn analyze(
    reader: &Reader,
    generations: &[Generation],
    cache_dir: &Path,
    now_ms: u64,
) -> Result<Diagnostic> {
    let latest = generations
        .last()
        .ok_or("no locally published generation")?;
    let latest_tips = tips(&reader.manifest(latest)?.entries)?;
    let mut history = BTreeMap::<String, Vec<(Observation, ObjRef)>>::new();
    let mut available_manifests = 0;
    let mut unavailable_manifests = 0;
    for generation in generations {
        let generation_tips = if generation.manifest_id == latest.manifest_id {
            Ok(latest_tips.clone())
        } else {
            reader
                .manifest(generation)
                .and_then(|manifest| tips(&manifest.entries))
        };
        match generation_tips {
            Ok(tips) => {
                available_manifests += 1;
                for (entry, tip) in tips {
                    if latest_tips.contains_key(&entry) {
                        history
                            .entry(entry)
                            .or_default()
                            .push((generation.observation.clone(), tip));
                    }
                }
            }
            Err(error) => {
                unavailable_manifests += 1;
                eprintln!(
                    "history generation {} unavailable: {error}",
                    generation.observation.generation
                );
            }
        }
    }
    let cache = PageMapCache {
        dir: cache_dir.into(),
        bmk: reader.keys.bmk(0)?,
        account_id: reader.keys.account_id,
        keyset_id: reader.keys.keyset_id,
    };
    let fetch = |object: &ObjRef| reader.map(object);
    let mut reports = Vec::new();
    for (entry, tip) in latest_tips {
        let key = PageMapCacheKey {
            entry_id: entry.clone(),
            head_manifest_id: latest.manifest_id,
            tip_digest: tip.digest,
        };
        let map = cache
            .load(&key)
            .filter(|map| map.tip_ref == tip)
            .map(Ok)
            .unwrap_or_else(|| {
                materialize_page_map(&tip, &|object| {
                    reader
                        .map(object)
                        .map_err(|error| PageMapError::ChainBroken(error.to_string()))
                })
            })?;
        let mut index = ChainIndex::default();
        let mut first_seen = BTreeMap::new();
        let mut dated_maps = 0;
        let mut unavailable_maps = 0;
        for (observation, tip) in &history[&entry] {
            match index.observe(tip, observation, &mut first_seen, &fetch) {
                Ok(()) => dated_maps += 1,
                Err(error) => {
                    unavailable_maps += 1;
                    eprintln!(
                        "entry {entry:?}, generation {} map chain unavailable: {error}",
                        observation.generation
                    );
                }
            }
        }
        reports.push(EntryReport {
            entry,
            measurement: measure(&map, &first_seen, now_ms)?,
            dated_maps,
            unavailable_maps,
        });
    }
    Ok(Diagnostic {
        latest: latest.clone(),
        reports,
        available_manifests,
        unavailable_manifests,
    })
}

fn print_report(diagnostic: &Diagnostic, now_ms: u64) {
    println!(
        "generation={} manifest={} generation_created_unix_s={} measured_unix_s={}",
        diagnostic.latest.observation.generation,
        hex(&diagnostic.latest.manifest_id),
        diagnostic.latest.observation.created_ms / 1000,
        now_ms / 1000
    );
    println!(
        "available_manifests={} unavailable_manifests={}",
        diagnostic.available_manifests, diagnostic.unavailable_manifests
    );
    println!("Slab write generation is not recorded. Ages use earliest available published generation referencing each slab through its Base/Patch chain (first-reference stand-in, lower bounds if history is missing). Not time since page supersession.");
    println!("Bytes are uncompressed slab plaintext, excluding map/envelope overhead; compressed dead-byte shares cannot be apportioned to individual slots.");
    println!("Age buckets count dead slots: [0,7d), [7d,30d), [30d,90d], >90d. Unknown includes missing chains or future timestamps. Entry names are JSON-quoted.");
    println!("entry\tlive_slabs\ttotal_slots\tlive_slots\tdead_slots\treferenced_bytes\tdead_bytes\tdead_pct\tdead_0_7d\tdead_7_30d\tdead_30_90d\tdead_gt90d\tdead_unknown_age\toldest_first_ref_gen\toldest_first_ref_unix_s\toldest_age_s\tslabs_gt50pct_dead\tdated_maps\tunavailable_maps");
    for report in &diagnostic.reports {
        let m = &report.measurement;
        let pct = if m.referenced_bytes == 0 {
            0.0
        } else {
            100.0 * m.dead_bytes as f64 / m.referenced_bytes as f64
        };
        let oldest = m
            .oldest
            .as_ref()
            .map(|old| {
                format!(
                    "{}\t{}\t{}",
                    old.generation,
                    old.created_ms / 1000,
                    (now_ms - old.created_ms) / 1000
                )
            })
            .unwrap_or_else(|| "unknown\tunknown\tunknown".into());
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{pct:.6}\t{}\t{}\t{}\t{}\t{}\t{oldest}\t{}\t{}\t{}",
            serde_json::to_string(&report.entry).unwrap(),
            m.slabs,
            m.total_slots,
            m.live_slots,
            m.dead_slots,
            m.referenced_bytes,
            m.dead_bytes,
            m.dead_age_buckets[0],
            m.dead_age_buckets[1],
            m.dead_age_buckets[2],
            m.dead_age_buckets[3],
            m.unknown_age,
            m.over_half_dead,
            report.dated_maps,
            report.unavailable_maps
        );
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut paths = BTreeMap::new();
    while let Some(flag) = args.next() {
        if flag == "--help" {
            println!("pagedb_dead_pages --store SQLITE_BACKUP --cache PAGE_MAP_CACHE_DIR --keystore KEYSTORE_JSON --staging STAGING_ROOT [--worker-url HTTPS_ORIGIN]");
            println!("--store must be a standalone sqlite3 .backup, never the running store; it is opened read-only and immutable to avoid sidecar writes.");
            return Ok(());
        }
        if ![
            "--store",
            "--cache",
            "--keystore",
            "--staging",
            "--worker-url",
        ]
        .contains(&flag.as_str())
        {
            return Err(format!("unknown argument {flag}; use --help").into());
        }
        let value = args.next().ok_or("argument requires a value")?;
        if paths.insert(flag, value).is_some() {
            return Err("duplicate argument".into());
        }
    }
    let required = |key: &str| {
        paths
            .get(key)
            .ok_or_else(|| format!("missing {key}; use --help"))
    };
    let generations = published_generations(Path::new(required("--store")?))?;
    let keys = Keys::load(Path::new(required("--keystore")?))?;
    let root = PathBuf::from(required("--staging")?);
    let mut staging_dirs = vec![root.clone()];
    match std::fs::read_dir(&root) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    staging_dirs.push(entry.path());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    staging_dirs.sort();
    let cloud = paths
        .get("--worker-url")
        .map(|url| Cloud::new(url))
        .transpose()?;
    let verifier = cloud
        .as_ref()
        .map(|cloud| cloud.verifier(&keys))
        .transpose()?;
    eprintln!(
        "manifest authorization={}",
        if verifier.is_some() {
            "control_chain"
        } else {
            "current_roster (offline)"
        }
    );
    let reader = Reader {
        keys,
        staging_dirs,
        cloud,
        verifier,
    };
    let now = unix_ms()?;
    let diagnostic = analyze(&reader, &generations, Path::new(required("--cache")?), now)?;
    print_report(&diagnostic, now);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use engram_core::capture_db::{
        materialize_page_map, PageMapError, PageMapHeader, PageMapKind, PageMapRow, SlabRef,
    };
    use engram_core::commit::ObjRef;
    use engram_core::envelope::{open, Encoding, ObjectContext, ObjectType};
    use engram_core::staging::Staging;

    struct FixtureDir(PathBuf);

    impl FixtureDir {
        fn new() -> Self {
            let mut suffix = [0; 16];
            getrandom::getrandom(&mut suffix).unwrap();
            let path = std::env::temp_dir().join(format!("engram-dead-pages-{}", hex(&suffix)));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for FixtureDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn capture_map(
        staging: &Staging<'_>,
        db_path: &Path,
        minter: &mut dyn FnMut() -> [u8; 16],
        previous: Option<&MaterializedPageMap>,
    ) -> MaterializedPageMap {
        let capture = staging
            .capture_page_db("fixture", db_path, minter, previous)
            .unwrap();
        let fetch = |object: &ObjRef| {
            let wire = std::fs::read(staging.dir.join(hex(&object.object_id))).unwrap();
            open(
                staging.bmk,
                &ObjectContext {
                    account_id: staging.account_id,
                    keyset_id: staging.keyset_id,
                    object_id: object.object_id,
                    object_type: ObjectType::PageMap,
                    key_epoch: object.key_epoch,
                    encoding: Encoding::Raw,
                },
                &wire,
            )
            .map_err(|e| PageMapError::ChainBroken(format!("{e:?}")))
        };
        materialize_page_map(&capture.map_tip, &fetch).unwrap()
    }

    fn synthetic_map() -> MaterializedPageMap {
        let object = ObjRef {
            object_id: [1; 16],
            digest: [2; 32],
            encoding_id: 1,
            key_epoch: 0,
            raw_len: 1,
            wire_len: 1,
            wire_b3: [3; 32],
        };
        MaterializedPageMap {
            header: PageMapHeader {
                format_version: 1,
                kind: PageMapKind::Base,
                entry_id: "fixture".into(),
                page_bytes: 4096,
                page_count: 0,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: Vec::new(),
            },
            tip_ref: object.clone(),
            map_objects: vec![object],
            map_object_count: 1,
            rows: BTreeMap::new(),
        }
    }

    #[test]
    fn real_capture_three_patches_reports_exact_dead_counts_and_ages() {
        let tmp = FixtureDir::new();
        let store_path = tmp.0.join("store.db");
        let store = engram_store::EngramStore::open(&cortexkit_store_types::StorageDescriptor {
            module_id: "engram-dead-pages-test".into(),
            storage_namespace: "engram".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: store_path.to_str().unwrap().into(),
            },
        })
        .unwrap();
        let db_path = tmp.0.join("source.db");
        let source = rusqlite::Connection::open(&db_path).unwrap();
        source
            .execute_batch(
                "PRAGMA page_size=4096; PRAGMA journal_mode=WAL;
             CREATE TABLE items (id INTEGER PRIMARY KEY, body BLOB NOT NULL);",
            )
            .unwrap();
        // Two initial slabs leave room for three Patches under the 2C repack
        // bound. The last update replaces a one-slot slab outright, so that
        // wholly dead slab must not be included in the referenced-byte count.
        for id in 1..=300 {
            source
                .execute(
                    "INSERT INTO items VALUES (?1, ?2)",
                    rusqlite::params![id, vec![id as u8; 3000]],
                )
                .unwrap();
        }
        let pages: u64 = source
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        assert_eq!(pages, 302);
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [0; 16],
            keyset_id: [0; 16],
            key_epoch: 0,
            dir: tmp.0.join("staging"),
        };
        let mut next = 1u128;
        let mut minter = || {
            let id = next.to_le_bytes();
            next += 1;
            id
        };
        let now = 200 * DAY_MS;
        let mut previous = None;
        let mut index = ChainIndex::default();
        let mut first_seen = BTreeMap::new();
        let cache_dir = tmp.0.join("cache");
        let signing = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        for (step, (changed, days)) in
            [(vec![], 100), (vec![1, 2], 20), (vec![1], 10), (vec![1], 2)]
                .into_iter()
                .enumerate()
        {
            for id in changed {
                source
                    .execute(
                        "UPDATE items SET body=?1 WHERE id=?2",
                        rusqlite::params![vec![100 + step as u8; 3000], id],
                    )
                    .unwrap();
            }
            let map = capture_map(&staging, &db_path, &mut minter, previous.as_ref());
            assert_eq!(map.header.seq, step as u32);
            let observation = Observation {
                generation: step as u64 + 1,
                created_ms: now - days * DAY_MS,
            };
            let entries = vec![engram_core::commit::Entry {
                entry_id: "fixture".into(),
                adapter_version: 1,
                class: 0,
                capture_stamp: observation.created_ms,
                cursor_authority: 0,
                items: vec![engram_core::commit::Item {
                    path: "data.db".into(),
                    kind: engram_core::commit::ItemKind::Db,
                    mode: 0o600,
                    raw_len: pages * 4096,
                    digest: [0; 32],
                    data: vec![engram_core::commit::DataRef::Whole {
                        obj: map.tip_ref.clone(),
                    }],
                    symlink_target: String::new(),
                }],
            }];
            let commit = engram_core::commit::SignedCommit::build(
                engram_core::commit::CommitHeader {
                    fmt_features: 0,
                    writer_device_id: [0; 16],
                    writer_device_seq: observation.generation,
                    control_head: [0; 32],
                    parents: Vec::new(),
                    key_epoch: 0,
                    entries_hash: [0; 32],
                    state_root: [0; 32],
                    checkpoint: false,
                    checkpoint_anchors: Vec::new(),
                    header_archives: Vec::new(),
                },
                &entries,
                &signing,
            )
            .unwrap();
            let manifest_id = minter();
            let manifest = engram_core::envelope::seal(
                staging.bmk,
                &ObjectContext {
                    account_id: [0; 16],
                    keyset_id: [0; 16],
                    object_id: manifest_id,
                    object_type: ObjectType::Manifest,
                    key_epoch: 0,
                    encoding: Encoding::Zstd,
                },
                &[step as u8; 24],
                &commit.to_manifest_plaintext(&entries).unwrap(),
            )
            .unwrap();
            std::fs::write(staging.dir.join(hex(&manifest_id)), manifest).unwrap();
            let seq = store
                .record_generation_full(
                    store.reserve_generation().unwrap(),
                    [step as u8; 16],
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
            assert_eq!(seq, observation.generation);
            store.complete_publication(seq, 0, 0, seq, [0; 16]).unwrap();
            rusqlite::Connection::open(&store_path)
                .unwrap()
                .execute(
                    "UPDATE generations SET created_at=?1 WHERE device_seq=?2",
                    rusqlite::params![observation.created_ms / 1000, seq],
                )
                .unwrap();
            PageMapCache {
                dir: cache_dir.clone(),
                bmk: staging.bmk,
                account_id: [0; 16],
                keyset_id: [0; 16],
            }
            .store(
                &PageMapCacheKey {
                    entry_id: "fixture".into(),
                    head_manifest_id: manifest_id,
                    tip_digest: map.tip_ref.digest,
                },
                &map,
            )
            .unwrap();
            let fetch = |object: &ObjRef| -> Result<Vec<u8>> {
                Ok(open(
                    staging.bmk,
                    &ObjectContext {
                        account_id: [0; 16],
                        keyset_id: [0; 16],
                        object_id: object.object_id,
                        object_type: ObjectType::PageMap,
                        key_epoch: 0,
                        encoding: Encoding::Raw,
                    },
                    &std::fs::read(staging.dir.join(hex(&object.object_id)))?,
                )?)
            };
            index
                .observe(&map.tip_ref, &observation, &mut first_seen, &fetch)
                .unwrap();
            previous = Some(map);
        }
        let result = measure(previous.as_ref().unwrap(), &first_seen, now).unwrap();
        assert_eq!(result.slabs, 4);
        assert_eq!(result.total_slots, 305);
        assert_eq!(result.live_slots, 302);
        assert_eq!(result.dead_slots, 3);
        assert_eq!(result.referenced_bytes, 305 * 4096);
        assert_eq!(result.dead_bytes, 3 * 4096);
        assert_eq!(result.over_half_dead, 0);
        assert_eq!(result.dead_age_buckets, [0, 1, 0, 2]);
        assert_eq!(result.unknown_age, 0);
        assert_eq!(
            result.oldest,
            Some(Observation {
                generation: 1,
                created_ms: now - 100 * DAY_MS
            })
        );
        let reader = Reader {
            keys: Keys {
                account_id: [0; 16],
                keyset_id: [0; 16],
                device_pseudonym: [0; 16],
                device_seed: [9; 32],
                control_head: [0; 32],
                account_generation: 0,
                bmks: vec![(0, [7; 32])],
                roster_devices: Vec::new(),
            },
            staging_dirs: vec![staging.dir.clone()],
            cloud: None,
            verifier: None,
        };
        let snapshot_path = tmp.0.join("snapshot.db");
        {
            let source = rusqlite::Connection::open_with_flags(
                &store_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let mut snapshot = rusqlite::Connection::open(&snapshot_path).unwrap();
            rusqlite::backup::Backup::new(&source, &mut snapshot)
                .unwrap()
                .run_to_completion(100, Duration::from_millis(1), None)
                .unwrap();
        }
        let generations = published_generations(&snapshot_path).unwrap();
        let diagnostic = analyze(&reader, &generations, &cache_dir, now).unwrap();
        assert_eq!(diagnostic.latest.observation.generation, 4);
        assert_eq!(diagnostic.available_manifests, 4);
        assert_eq!(diagnostic.unavailable_manifests, 0);
        assert_eq!(diagnostic.reports.len(), 1);
        assert_eq!(diagnostic.reports[0].entry, "fixture");
        assert_eq!(diagnostic.reports[0].measurement, result);
        assert_eq!(diagnostic.reports[0].dated_maps, 4);
        assert_eq!(diagnostic.reports[0].unavailable_maps, 0);
        print_report(&diagnostic, now);
        let uncached = analyze(&reader, &generations, &tmp.0.join("absent-cache"), now).unwrap();
        assert_eq!(uncached.reports[0].measurement, result);
    }

    #[test]
    fn distinct_offsets_age_boundaries_and_strict_half_threshold() {
        let now = 200 * DAY_MS;
        let mut map = synthetic_map();
        let mut observations = BTreeMap::new();
        for (i, days) in [0, 7, 30, 90, 91].into_iter().enumerate() {
            let slab = Arc::new(SlabRef {
                object_id: [i as u8; 16],
                digest: [i as u8; 32],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: 4 * 4096,
                wire_len: 100,
                wire_b3: [0; 32],
            });
            observations.insert(
                slab.object_id,
                Observation {
                    generation: i as u64 + 1,
                    created_ms: now - days * DAY_MS,
                },
            );
            // Two logical pages alias one physical slot; aliases are not dead bytes.
            for _ in 0..2 {
                let page = map.rows.len() as u32;
                map.rows.insert(
                    page,
                    PageMapRow {
                        page_index: page,
                        page_digest: [0; 32],
                        slab: Some(slab.clone()),
                        offset: 0,
                    },
                );
            }
        }
        let result = measure(&map, &observations, now).unwrap();
        assert_eq!(result.slabs, 5);
        assert_eq!(result.total_slots, 20);
        assert_eq!(result.live_slots, 5);
        assert_eq!(result.dead_slots, 15);
        assert_eq!(result.referenced_bytes, 20 * 4096);
        assert_eq!(result.dead_bytes, 15 * 4096);
        assert_eq!(result.over_half_dead, 5);
        assert_eq!(result.dead_age_buckets, [3, 3, 6, 3]);
        assert_eq!(result.oldest, observations.get(&[4; 16]).cloned());
        assert_eq!(result.unknown_age, 0);

        map.rows.get_mut(&1).unwrap().offset = 1;
        assert_eq!(measure(&map, &observations, now).unwrap().over_half_dead, 4);
        observations.clear();
        assert_eq!(measure(&map, &observations, now).unwrap().unknown_age, 14);
        map.rows.get_mut(&0).unwrap().offset = 4;
        assert!(measure(&map, &observations, now).is_err());
    }
}
