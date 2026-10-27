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
    entry_new: Option<BTreeMap<String, EntryNew>>,
}

#[derive(Clone, serde::Deserialize)]
struct EntryNew {
    new_bytes: u64,
    new_objects: u64,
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
        "SELECT device_seq, created_at, manifest_object_id, commit_hash, key_epoch,
                generation_entry_new_json
         FROM generations WHERE published = 1 ORDER BY device_seq ASC",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, u64>(0)?,
            row.get::<_, u64>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Vec<u8>>(3)?,
            row.get::<_, u32>(4)?,
            row.get::<_, Option<Vec<u8>>>(5)?,
        ))
    })?;
    rows.map(|row| {
        let (generation, seconds, manifest, commit, key_epoch, entry_new) = row?;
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
            entry_new: entry_new
                .map(|json| serde_json::from_slice(&json))
                .transpose()?,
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
    plain: Vec<u8>,
    prev: Option<ObjRef>,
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
                let plain = fetch(&object)?;
                let map = PageMap::decode(&plain)?;
                let slabs: BTreeSet<_> = map
                    .rows
                    .iter()
                    .filter_map(|row| row.slab.as_ref().map(|slab| slab.object_id))
                    .collect();
                let prev = map.header.prev.clone();
                let mut next = map.header.chunks;
                next.extend(map.header.prev);
                entry.insert(MapLink {
                    reference: object.clone(),
                    slabs,
                    next,
                    plain,
                    prev,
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

    fn states(&self, tip: &ObjRef, seen: &BTreeSet<[u8; 16]>) -> Result<Vec<MaterializedPageMap>> {
        let mut states = Vec::new();
        let mut next = Some(tip);
        let mut visited = BTreeSet::new();
        while let Some(object) = next {
            if seen.contains(&object.object_id) {
                break;
            }
            if !visited.insert(object.object_id) {
                return Err("cycle in page-map history".into());
            }
            states.push(materialize_page_map(object, &|reference| {
                self.links
                    .get(&reference.object_id)
                    .filter(|link| link.reference == *reference)
                    .map(|link| link.plain.clone())
                    .ok_or_else(|| PageMapError::ChainBroken("map unavailable in index".into()))
            })?);
            next = self.links[&object.object_id].prev.as_ref();
        }
        states.reverse();
        Ok(states)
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

    /// Read an index piece for the core loader: the staging directories in
    /// order, then the cloud. `Ok(None)` when every source it reads reports
    /// the object absent (a missing file, an HTTP 404, or no cloud at all);
    /// any other read or transport failure is an error, never a miss.
    fn piece(&self, id: [u8; 16]) -> std::result::Result<Option<Vec<u8>>, String> {
        let cap = engram_core::envelope::wire_cap(ObjectType::IndexPiece);
        for dir in &self.staging_dirs {
            let path = dir.join(hex(&id));
            match std::fs::File::open(&path) {
                Ok(file) => {
                    return read_bounded(file, cap)
                        .map(Some)
                        .map_err(|error| format!("{}: {error}", path.display()))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("{}: {error}", path.display())),
            }
        }
        let Some(cloud) = &self.cloud else {
            return Ok(None);
        };
        match cloud.get(&format!("o/{}", hex(&id)), &self.keys) {
            Ok(reply) => read_bounded(reply, cap)
                .map(Some)
                .map_err(|error| error.to_string()),
            Err(error)
                if error
                    .downcast_ref::<reqwest::Error>()
                    .and_then(reqwest::Error::status)
                    == Some(reqwest::StatusCode::NOT_FOUND) =>
            {
                Ok(None)
            }
            Err(error) => Err(error.to_string()),
        }
    }

    /// Open, authenticate and load every entry of a generation's manifest,
    /// unpieced or pieced. A pieced root's index pieces come from
    /// [`Reader::piece`] and pass the core loader's binding, digest, layout
    /// and `state_root` checks.
    fn manifest(&self, generation: &Generation) -> Result<engram_core::commit::LoadedManifest> {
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
        let root = if let Some(verifier) = &self.verifier {
            verifier.verify_root_object(generation.manifest_id, &plain, &expected, None)?
        } else {
            let own = ed25519_dalek::SigningKey::from_bytes(&self.keys.device_seed);
            let mut roster = vec![own.verifying_key()];
            roster.extend(
                self.keys
                    .roster_devices
                    .iter()
                    .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
            );
            engram_core::commit::verify_manifest_root_object(
                generation.manifest_id,
                &plain,
                &expected,
                None,
                &roster,
            )?
        };
        let header = &root.commit().header;
        if header.writer_device_seq != generation.observation.generation
            || header.writer_device_id != self.keys.device_pseudonym
        {
            return Err("manifest writer identity does not match local generation".into());
        }
        let mut keys = engram_core::commit::PieceKeys {
            bmks: self.keys.bmks.iter().cloned().collect(),
            account_id: self.keys.account_id,
            keyset_id: self.keys.keyset_id,
        };
        let loaded = engram_core::commit::load_entries(
            &root,
            &keys,
            |id| self.piece(id),
            engram_core::commit::Selection::All,
        );
        // This copy of the base keys is plaintext key material, scrubbed
        // like the keystore's own on every outcome.
        for key in keys.bmks.values_mut() {
            key.zeroize();
        }
        Ok(loaded?)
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
    retention: RetentionHistory,
    nightly: Nightly,
}

struct Diagnostic {
    latest: Generation,
    reports: Vec<EntryReport>,
    available_manifests: usize,
    unavailable_manifests: usize,
}

#[derive(Clone, Debug)]
struct SlabState {
    id: [u8; 16],
    live_slots: u64,
    raw_live_bytes: u64,
    wire_live_bytes: f64,
    raw_fallback: bool,
    oldest_death_ms: Option<u64>,
    unknown_dead: u64,
}

#[derive(Default)]
struct RetentionHistory {
    seen_maps: BTreeSet<[u8; 16]>,
    live: BTreeSet<([u8; 16], u16)>,
    deaths: BTreeMap<([u8; 16], u16), u64>,
    snapshots: Vec<(u64, Vec<SlabState>)>,
}

impl RetentionHistory {
    fn observe(&mut self, map: &MaterializedPageMap, time_ms: u64) -> Result<()> {
        if !self.seen_maps.insert(map.tip_ref.object_id) {
            return Ok(());
        }
        if self
            .snapshots
            .last()
            .is_some_and(|(time, _)| *time > time_ms)
        {
            return Err("published page-map timestamps run backwards".into());
        }
        let mut slabs = BTreeMap::new();
        let mut live = BTreeSet::new();
        for row in map.rows.values() {
            if let Some(slab) = &row.slab {
                slabs
                    .entry(slab.object_id)
                    .or_insert((slab, BTreeSet::new()))
                    .1
                    .insert(row.offset);
                live.insert((slab.object_id, row.offset));
            }
        }
        for slot in self.live.difference(&live) {
            self.deaths.entry(*slot).or_insert(time_ms);
        }
        for slot in &live {
            self.deaths.remove(slot);
        }
        self.live = live;
        let page_bytes = u64::from(map.header.page_bytes);
        if page_bytes == 0 {
            return Err("zero page size".into());
        }
        let mut states = Vec::new();
        for (id, (slab, offsets)) in slabs {
            let slots = slab.raw_len / page_bytes;
            if slab.raw_len % page_bytes != 0
                || offsets.iter().any(|offset| u64::from(*offset) >= slots)
            {
                return Err("invalid slab page slots".into());
            }
            let live_slots = offsets.len() as u64;
            let mut oldest_death_ms = None;
            let mut known_dead = 0;
            for ((_, offset), time) in self.deaths.range((id, 0)..=(id, u16::MAX)) {
                if u64::from(*offset) < slots {
                    known_dead += 1;
                    oldest_death_ms =
                        Some(oldest_death_ms.map_or(*time, |old: u64| old.min(*time)));
                }
            }
            let raw_live_bytes = live_slots * page_bytes;
            states.push(SlabState {
                id,
                live_slots,
                raw_live_bytes,
                wire_live_bytes: if slab.wire_len == 0 {
                    raw_live_bytes as f64
                } else {
                    slab.wire_len as f64 * live_slots as f64 / slots as f64
                },
                raw_fallback: slab.wire_len == 0,
                oldest_death_ms,
                unknown_dead: slots - live_slots - known_dead,
            });
        }
        // Intermediate Patches without their own published manifest share the
        // first observation time. Only the final state at that instant persists.
        if self
            .snapshots
            .last()
            .is_some_and(|(time, _)| *time == time_ms)
        {
            self.snapshots.pop();
        }
        self.snapshots.push((time_ms, states));
        Ok(())
    }

    fn cost(&self, days: u64, now_ms: u64) -> RetentionCost {
        let mut result = RetentionCost::default();
        let Some((start, latest)) = self
            .snapshots
            .first()
            .zip(self.snapshots.last())
            .map(|(a, b)| (a.0, &b.1))
        else {
            return result;
        };
        for slab in latest {
            if slab
                .oldest_death_ms
                .is_some_and(|death| overdue(now_ms, death, days))
            {
                result.violations.push(slab.id);
                result.catchup.add(slab);
            }
            if slab.unknown_dead != 0 {
                result.unknown.add(slab);
                result.unknown_dead_slots += slab.unknown_dead;
            }
        }
        result.history_days = now_ms.saturating_sub(start) as f64 / DAY_MS as f64;
        let mut expired = BTreeSet::new();
        for (index, (time, slabs)) in self.snapshots.iter().enumerate() {
            let end = self
                .snapshots
                .get(index + 1)
                .map_or(now_ms, |(time, _)| *time)
                .min(now_ms);
            for slab in slabs {
                if slab
                    .oldest_death_ms
                    .is_some_and(|death| !overdue(*time, death, days) && overdue(end, death, days))
                    && expired.insert(slab.id)
                {
                    result.crossings.add(slab);
                }
            }
        }
        result
    }
}

fn overdue(now_ms: u64, death_ms: u64, days: u64) -> bool {
    now_ms.saturating_sub(death_ms) > days * DAY_MS
}

#[derive(Default, Debug)]
struct CostBytes {
    slabs: u64,
    live_slots: u64,
    raw: u64,
    wire: f64,
    raw_fallback_slabs: u64,
}

impl CostBytes {
    fn add(&mut self, slab: &SlabState) {
        self.slabs += 1;
        self.live_slots += slab.live_slots;
        self.raw += slab.raw_live_bytes;
        self.wire += slab.wire_live_bytes;
        self.raw_fallback_slabs += u64::from(slab.raw_fallback);
    }
}

#[derive(Default)]
struct RetentionCost {
    violations: Vec<[u8; 16]>,
    catchup: CostBytes,
    unknown: CostBytes,
    unknown_dead_slots: u64,
    crossings: CostBytes,
    history_days: f64,
}

#[derive(Default)]
struct Nightly {
    bytes: u64,
    objects: u64,
    samples: u64,
    missing: u64,
    days: f64,
}

fn nightly(generations: &[Generation], entry: &str, recent_days: u64) -> Nightly {
    let mut result = Nightly::default();
    let Some(latest) = generations.last() else {
        return result;
    };
    let end = latest.observation.created_ms;
    let start = end.saturating_sub(recent_days * DAY_MS);
    let recent: Vec<_> = generations
        .iter()
        .filter(|g| g.observation.created_ms > start && g.observation.created_ms <= end)
        .collect();
    if let Some(first) = recent.first() {
        result.days = ((end - first.observation.created_ms) as f64 / DAY_MS as f64 + 1.0)
            .min(recent_days as f64);
    }
    for generation in recent {
        if let Some(new) = generation
            .entry_new
            .as_ref()
            .and_then(|entries| entries.get(entry))
        {
            result.samples += 1;
            result.bytes += new.new_bytes;
            result.objects += new.new_objects;
        } else {
            result.missing += 1;
        }
    }
    result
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
    recent_days: u64,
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
        let mut retention = RetentionHistory::default();
        for (observation, tip) in &history[&entry] {
            match index.observe(tip, observation, &mut first_seen, &fetch) {
                Ok(()) => {
                    for state in index.states(tip, &retention.seen_maps)? {
                        retention.observe(&state, observation.created_ms)?;
                    }
                    dated_maps += 1;
                }
                Err(error) => {
                    unavailable_maps += 1;
                    eprintln!(
                        "entry {entry:?}, generation {} map chain unavailable: {error}",
                        observation.generation
                    );
                }
            }
        }
        retention.observe(&map, latest.observation.created_ms)?;
        reports.push(EntryReport {
            nightly: nightly(generations, &entry, recent_days),
            entry,
            measurement: measure(&map, &first_seen, now_ms)?,
            dated_maps,
            unavailable_maps,
            retention,
        });
    }
    Ok(Diagnostic {
        latest: latest.clone(),
        reports,
        available_manifests,
        unavailable_manifests,
    })
}

fn print_report(diagnostic: &Diagnostic, now_ms: u64, retention_days: &[u64], recent_days: u64) {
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
    print_retention(diagnostic, now_ms, retention_days, recent_days);
}

fn rate(value: f64, days: f64) -> Option<f64> {
    (days > 0.0).then(|| value / days)
}

fn number(value: Option<f64>) -> String {
    value.map_or_else(|| "unknown".into(), |n| format!("{n:.3}"))
}

fn print_retention(diagnostic: &Diagnostic, now_ms: u64, thresholds: &[u64], recent_days: u64) {
    println!("Retention ages date physical-slot supersession, not slab creation: compare materialized Base/Patch states in published order, using each generation's capture timestamp (created_at), not its cloud landing time. Intermediate prev/seq states first seen together share that timestamp; missing history makes known ages lower bounds. Never-observed-live dead slots have unknown ages and can hide additional violations; unknown-age slabs may overlap known violations.");
    println!("Catch-up counts each currently referenced violating source slab once (strictly older than N days), and all its distinct live slots. raw_live_bytes is exact plaintext; estimated_wire_live_bytes prorates each slab's sealed wire_len by live/total slots, falling back to plaintext when wire_len=0. Compression/envelope changes after repacking are unknown; source slab counts are not predicted output-object counts.");
    println!("Steady-state estimate: replay each observed slab's oldest known death + N days over the observed history through now, counting it once if still referenced at expiry. Use live slots and sealed-size shares from the last snapshot at/before expiry, held constant until the next snapshot; divide by full observed calendar days (including warm-up). Extrapolates stationary churn, does not simulate replacement slabs, competing natural repacks, compression changes, or retained historical-generation GC. Missing history and survivor bias can undercount; this is not a forecast or an upper bound.");
    println!("Today: sum generation_entry_new_json new_bytes/new_objects from published generations in the last {recent_days} days ending at the latest capture timestamp; divide by elapsed calendar days from the first selected generation plus one night, capped at the window. Multiple generations in a night are summed. Missing JSON or entry accounting makes the comparison unknown (never a false zero). Baseline includes all entry object types, not just slabs. Percent compares estimated added wire bytes/day with recorded new_bytes/day. Total rates sum entry rates, not means of percentages.");
    println!("retention_entry\tlimit_days\tviolating_source_slabs\tcatchup_live_slots\tcatchup_raw_live_bytes\tcatchup_estimated_wire_live_bytes\tunknown_age_slabs\tunknown_dead_slots\tunknown_age_raw_live_bytes\thistory_days\texpiring_source_slabs_per_day\tsteady_raw_live_bytes_per_day\tsteady_estimated_wire_live_bytes_per_day\tbaseline_days\tbaseline_generations\tbaseline_missing_accounting\ttoday_new_bytes_per_day\ttoday_new_objects_per_day\tadded_pct\twire_fallback_slabs\tviolating_slab_ids");
    for &days in thresholds {
        let mut total_catchup = CostBytes::default();
        let mut unknown_slabs = 0;
        let mut unknown_dead = 0;
        let mut unknown_raw = 0;
        let mut steady_raw = Some(0.0);
        let mut steady_wire = Some(0.0);
        let mut steady_objects = Some(0.0);
        let mut today_bytes = Some(0.0);
        let mut today_objects = Some(0.0);
        for report in &diagnostic.reports {
            let c = report.retention.cost(days, now_ms);
            let n = &report.nightly;
            let raw = rate(c.crossings.raw as f64, c.history_days);
            let wire = rate(c.crossings.wire, c.history_days);
            let objects = rate(c.crossings.slabs as f64, c.history_days);
            let baseline = (n.missing == 0 && n.samples > 0)
                .then(|| rate(n.bytes as f64, n.days))
                .flatten();
            let baseline_objects = (n.missing == 0 && n.samples > 0)
                .then(|| rate(n.objects as f64, n.days))
                .flatten();
            let percent = wire
                .zip(baseline)
                .filter(|(_, b)| *b > 0.0)
                .map(|(w, b)| 100.0 * w / b);
            println!("{}\t{days}\t{}\t{}\t{}\t{:.3}\t{}\t{}\t{}\t{:.3}\t{}\t{}\t{}\t{:.3}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                serde_json::to_string(&report.entry).unwrap(), c.catchup.slabs, c.catchup.live_slots,
                c.catchup.raw, c.catchup.wire, c.unknown.slabs, c.unknown_dead_slots, c.unknown.raw,
                c.history_days, number(objects), number(raw), number(wire), n.days, n.samples, n.missing,
                number(baseline), number(baseline_objects), number(percent), c.catchup.raw_fallback_slabs,
                serde_json::to_string(&c.violations.iter().map(|id| hex(id)).collect::<Vec<_>>()).unwrap());
            total_catchup.slabs += c.catchup.slabs;
            total_catchup.live_slots += c.catchup.live_slots;
            total_catchup.raw += c.catchup.raw;
            total_catchup.wire += c.catchup.wire;
            total_catchup.raw_fallback_slabs += c.catchup.raw_fallback_slabs;
            unknown_slabs += c.unknown.slabs;
            unknown_dead += c.unknown_dead_slots;
            unknown_raw += c.unknown.raw;
            steady_raw = steady_raw.zip(raw).map(|(a, b)| a + b);
            steady_wire = steady_wire.zip(wire).map(|(a, b)| a + b);
            steady_objects = steady_objects.zip(objects).map(|(a, b)| a + b);
            today_bytes = today_bytes.zip(baseline).map(|(a, b)| a + b);
            today_objects = today_objects.zip(baseline_objects).map(|(a, b)| a + b);
        }
        let percent = steady_wire
            .zip(today_bytes)
            .filter(|(_, b)| *b > 0.0)
            .map(|(w, b)| 100.0 * w / b);
        println!("TOTAL\t{days}\t{}\t{}\t{}\t{:.3}\t{unknown_slabs}\t{unknown_dead}\t{unknown_raw}\tper_entry\t{}\t{}\t{}\tper_entry\tper_entry\tper_entry\t{}\t{}\t{}\t{}\tnot_listed",
            total_catchup.slabs, total_catchup.live_slots, total_catchup.raw, total_catchup.wire,
            number(steady_objects), number(steady_raw), number(steady_wire), number(today_bytes), number(today_objects), number(percent), total_catchup.raw_fallback_slabs);
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut paths = BTreeMap::new();
    while let Some(flag) = args.next() {
        if flag == "--help" {
            println!("pagedb_dead_pages --store SQLITE_BACKUP --cache PAGE_MAP_CACHE_DIR --keystore KEYSTORE_JSON --staging STAGING_ROOT [--worker-url HTTPS_ORIGIN] [--retention-days 7,14,30] [--recent-days 30]");
            println!("--store must be a standalone sqlite3 .backup, never the running store; it is opened read-only and immutable to avoid sidecar writes.");
            println!("--retention-days accepts comma-separated positive day limits (default 7). --recent-days is the nightly accounting window (default 30).");
            return Ok(());
        }
        if ![
            "--store",
            "--cache",
            "--keystore",
            "--staging",
            "--worker-url",
            "--retention-days",
            "--recent-days",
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
    let retention_days =
        parse_thresholds(paths.get("--retention-days").map_or("7", String::as_str))?;
    let recent_days = parse_days(paths.get("--recent-days").map_or("30", String::as_str))?;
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
    let diagnostic = analyze(
        &reader,
        &generations,
        Path::new(required("--cache")?),
        now,
        recent_days,
    )?;
    print_report(&diagnostic, now, &retention_days, recent_days);
    Ok(())
}

fn parse_days(value: &str) -> Result<u64> {
    let days: u64 = value.parse()?;
    if days == 0 || days > u64::MAX / DAY_MS {
        return Err("day limits must be positive and fit in milliseconds".into());
    }
    Ok(days)
}

fn parse_thresholds(value: &str) -> Result<Vec<u64>> {
    value
        .split(',')
        .map(parse_days)
        .collect::<Result<BTreeSet<_>>>()
        .map(|days| days.into_iter().collect())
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
                format_version: engram_core::capture_db::PAGE_MAP_FORMAT_VERSION,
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
            let header = engram_core::commit::CommitHeader {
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
            };
            // Generations alternate between the unpieced body and a pieced
            // root with staged index pieces, so the history walk below reads
            // both formats, and the latest generation is pieced.
            let (commit, plaintext) = if step % 2 == 0 {
                let commit =
                    engram_core::commit::SignedCommit::build(header, &entries, &signing).unwrap();
                let plaintext = commit.to_manifest_plaintext(&entries).unwrap();
                (commit, plaintext)
            } else {
                let packed = engram_core::commit::pack_index(&entries).unwrap();
                let mut rows = Vec::new();
                for piece in &packed.pieces {
                    let piece_id = minter();
                    let sealed = engram_core::commit::seal_index_piece(
                        staging.bmk,
                        [0; 16],
                        [0; 16],
                        0,
                        piece_id,
                        &[100 + step as u8; 24],
                        piece,
                    )
                    .unwrap();
                    std::fs::write(staging.dir.join(hex(&piece_id)), &sealed.wire).unwrap();
                    rows.push(sealed.row);
                }
                let root = packed.into_root(rows).unwrap();
                let commit = engram_core::commit::SignedCommit::build_pieced(
                    header, &entries, &root, &signing,
                )
                .unwrap();
                let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
                (commit, plaintext)
            };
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
                &plaintext,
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
                    "UPDATE generations SET created_at=?1, generation_entry_new_json=?3 WHERE device_seq=?2",
                    rusqlite::params![observation.created_ms / 1000, seq,
                        serde_json::to_vec(&serde_json::json!({"fixture": {"new_bytes": seq * 100, "new_objects": seq}})).unwrap()],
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
        let before = fixture_files(&tmp.0);
        let diagnostic = analyze(&reader, &generations, &cache_dir, now, 30).unwrap();
        assert_eq!(diagnostic.latest.observation.generation, 4);
        assert_eq!(diagnostic.available_manifests, 4);
        assert_eq!(diagnostic.unavailable_manifests, 0);
        assert_eq!(diagnostic.reports.len(), 1);
        assert_eq!(diagnostic.reports[0].entry, "fixture");
        assert_eq!(diagnostic.reports[0].measurement, result);
        assert_eq!(diagnostic.reports[0].dated_maps, 4);
        assert_eq!(diagnostic.reports[0].unavailable_maps, 0);
        assert_eq!(diagnostic.reports[0].nightly.bytes, 900);
        assert_eq!(diagnostic.reports[0].nightly.objects, 9);
        assert_eq!(diagnostic.reports[0].nightly.samples, 3);
        assert_eq!(diagnostic.reports[0].nightly.missing, 0);
        assert_eq!(diagnostic.reports[0].nightly.days, 19.0);
        print_report(&diagnostic, now, &[7, 14, 30], 30);
        let uncached =
            analyze(&reader, &generations, &tmp.0.join("absent-cache"), now, 30).unwrap();
        assert_eq!(uncached.reports[0].measurement, result);
        assert_eq!(
            fixture_files(&tmp.0),
            before,
            "analysis must not write store, staging, cache, or sidecars"
        );
    }

    fn fixture_files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                files.extend(fixture_files(&entry.path()));
            } else {
                files.insert(entry.path(), std::fs::read(entry.path()).unwrap());
            }
        }
        files
    }

    fn retention_fixture(times: [u64; 3]) -> RetentionHistory {
        let slab = |id, slots: u64, wire_len| {
            Arc::new(SlabRef {
                object_id: [id; 16],
                digest: [id; 32],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: slots * 4096,
                wire_len,
                wire_b3: [id; 32],
            })
        };
        let a = slab(10, 4, 400);
        let b = slab(11, 2, 200);
        let c = slab(12, 2, 200);
        let d = slab(13, 1, 100);
        let row = |page_index, slab: Arc<SlabRef>, offset| PageMapRow {
            page_index,
            slab: Some(slab),
            offset,
            page_digest: [0; 32],
        };
        let rows = [
            (0..4)
                .map(|i| row(i, a.clone(), i as u16))
                .chain((4..6).map(|i| row(i, b.clone(), (i - 4) as u16)))
                .collect(),
            vec![row(0, c.clone(), 0), row(4, c, 1)],
            vec![row(5, d, 0)],
        ];
        let mut previous = None;
        let mut wires = BTreeMap::new();
        let mut index = ChainIndex::default();
        let mut first_seen = BTreeMap::new();
        let mut retention = RetentionHistory::default();
        for (seq, rows) in rows.into_iter().enumerate() {
            let mut header = synthetic_map().header;
            header.page_count = 6;
            header.seq = seq as u32;
            header.kind = if seq == 0 {
                PageMapKind::Base
            } else {
                PageMapKind::Patch
            };
            header.prev = previous;
            let wire = PageMap { header, rows }.encode().unwrap();
            let mut reference = synthetic_map().tip_ref;
            reference.object_id = [100 + seq as u8; 16];
            reference.raw_len = wire.len() as u64;
            reference.digest = *blake3::hash(&wire).as_bytes();
            wires.insert(reference.object_id, wire);
            let fetch = |r: &ObjRef| -> Result<Vec<u8>> { Ok(wires[&r.object_id].clone()) };
            index
                .observe(
                    &reference,
                    &Observation {
                        generation: seq as u64 + 1,
                        created_ms: times[seq] * DAY_MS,
                    },
                    &mut first_seen,
                    &fetch,
                )
                .unwrap();
            for state in index.states(&reference, &retention.seen_maps).unwrap() {
                retention.observe(&state, times[seq] * DAY_MS).unwrap();
            }
            previous = Some(reference);
        }
        retention
    }

    #[test]
    fn retention_chain_costs_match_hand_computed_supersession_ages() {
        // A loses one of four slots on day 2; B loses one of two then
        // disappears on day 12. Their slab creation time is day 0, not day 2.
        let history = retention_fixture([0, 2, 12]);
        let cost = history.cost(7, 20 * DAY_MS);
        assert_eq!(
            cost.violations,
            vec![[10; 16]],
            "old dead version must force its slab to be repacked"
        );
        assert_eq!(
            (
                cost.catchup.slabs,
                cost.catchup.live_slots,
                cost.catchup.raw
            ),
            (1, 3, 12288)
        );
        assert_eq!(cost.catchup.wire, 300.0);
        assert_eq!(cost.unknown.slabs, 0);
        assert_eq!(
            (
                cost.crossings.slabs,
                cost.crossings.live_slots,
                cost.crossings.raw
            ),
            (2, 4, 16384)
        );
        assert_eq!(cost.crossings.wire, 400.0);
        assert_eq!(cost.history_days, 20.0);
        assert_eq!(rate(cost.crossings.wire, cost.history_days), Some(20.0));
        let fortnight = history.cost(14, 20 * DAY_MS);
        assert_eq!(fortnight.catchup.wire, 300.0);
        assert_eq!(
            fortnight.crossings.wire, 300.0,
            "B is naturally retired before its day-16 deadline"
        );
        assert_eq!(history.cost(30, 20 * DAY_MS).catchup.slabs, 0);
        assert_eq!(history.cost(30, 20 * DAY_MS).crossings.slabs, 0);

        let young = retention_fixture([0, 18, 19]);
        assert_eq!(
            young.cost(7, 20 * DAY_MS).catchup.slabs,
            0,
            "old slab with young dead versions is compliant"
        );
        assert_eq!(
            young.cost(7, 25 * DAY_MS).catchup.slabs,
            0,
            "exactly seven days is not older than seven days"
        );
        assert_eq!(young.cost(7, 25 * DAY_MS + 1).catchup.slabs, 1);
    }

    #[test]
    fn retention_missing_history_is_unknown_and_wire_falls_back_explicitly() {
        let full = retention_fixture([0, 2, 12]);
        let mut map = synthetic_map();
        map.rows.insert(
            0,
            PageMapRow {
                page_index: 0,
                page_digest: [0; 32],
                offset: 0,
                slab: Some(Arc::new(SlabRef {
                    object_id: [9; 16],
                    digest: [0; 32],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 8192,
                    wire_len: 0,
                    wire_b3: [0; 32],
                })),
            },
        );
        let mut history = RetentionHistory::default();
        history.observe(&map, 10 * DAY_MS).unwrap();
        let cost = history.cost(7, 20 * DAY_MS);
        assert_eq!(cost.catchup.slabs, 0);
        assert_eq!(cost.unknown_dead_slots, 1);
        assert_eq!(cost.unknown.raw, 4096);
        assert_eq!(cost.unknown.wire, 4096.0);
        assert_eq!(cost.unknown.raw_fallback_slabs, 1);
        assert_eq!(full.cost(7, 0).history_days, 0.0);
    }

    #[test]
    fn nightly_accounting_uses_calendar_days_and_preserves_unknowns() {
        let generation = |day, new: Option<(u64, u64)>| Generation {
            observation: Observation {
                generation: day,
                created_ms: day * DAY_MS,
            },
            manifest_id: [0; 16],
            commit_hash: [0; 32],
            key_epoch: 0,
            entry_new: new.map(|(new_bytes, new_objects)| {
                BTreeMap::from([(
                    "fixture".into(),
                    EntryNew {
                        new_bytes,
                        new_objects,
                    },
                )])
            }),
        };
        let generations = vec![
            generation(1, None),
            generation(20, Some((600, 1))),
            generation(21, Some((1200, 2))),
        ];
        let n = nightly(&generations, "fixture", 7);
        assert_eq!(
            (n.bytes, n.objects, n.samples, n.missing, n.days),
            (1800, 3, 2, 0, 2.0)
        );
        assert_eq!(rate(n.bytes as f64, n.days), Some(900.0));
        assert_eq!(rate(n.objects as f64, n.days), Some(1.5));
        assert_eq!(nightly(&generations, "fixture", 30).missing, 1);
        assert_eq!(nightly(&generations, "absent", 7).missing, 2);
        assert_eq!(parse_thresholds("7,14,30,7").unwrap(), [7, 14, 30]);
        for invalid in ["", "0", "-1", "7,", "18446744073709551615"] {
            assert!(parse_thresholds(invalid).is_err());
        }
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
