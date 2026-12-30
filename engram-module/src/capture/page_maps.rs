use crate::*;

#[cfg(test)]
thread_local! {
    pub(crate) static FULL_HEAD_INDEX_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Where the materialised head page maps are cached, under engram's data dir.
///
/// A file per entry rather than a store table: a `context.db`-sized map is
/// ~90 MB of rows, which as blobs would bloat the fenced store and its WAL on
/// every daily rewrite, and the store's one-row-per-map shape already had to be
/// chunked for the dedup map. A file replaced by rename is atomic on its own,
/// and losing it is only a cache miss.
pub(crate) const PAGE_MAP_CACHE_DIR: &str = "page-map-cache";

pub(crate) fn page_map_cache<'a>(
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    bmk_epoch0: &'a [u8; 32],
) -> engram_core::capture_db::PageMapCache<'a> {
    engram_core::capture_db::PageMapCache {
        dir: kf.data_dir().join(PAGE_MAP_CACHE_DIR),
        bmk: bmk_epoch0,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
    }
}

/// The last page-map cache write for `entry_id`, as reported on
/// `backup.status`. A cache that fails on every write makes every capture
/// rebuild the head map from map objects; `consecutiveFailures` and the error
/// say so here instead of only in the module's log.
pub(crate) fn page_map_cache_write_status(
    kf: &keystore::KeystoreFile,
    entry_id: &str,
) -> serde_json::Value {
    match engram_core::capture_db::PageMapCache::last_write_outcome(
        &kf.data_dir().join(PAGE_MAP_CACHE_DIR),
        entry_id,
    ) {
        None => json!({ "lastWrite": "none" }),
        Some(outcome) => json!({
            "lastWrite": if outcome.written { "written" } else { "failed" },
            "atUnix": outcome.at_unix,
            "error": outcome.error,
            "consecutiveFailures": outcome.consecutive_failures,
        }),
    }
}

/// Reads page-map objects to materialise a published head's map:
/// local staging first, the cloud last. It never reads a slab.
///
/// Local lookup tries the head generation's own staging directory, then every
/// other one, because a Patch chain spans the generations that wrote it and
/// each generation staged only its own map objects. Objects are addressed by
/// the ids the published chain names and opened under the key and id they were
/// sealed with, so a stray file from an unpublished attempt cannot stand in
/// for a published one.
///
/// The cloud target is built only when an object is missing locally, so a
/// capture that finds everything on disk holds no cloud credential.
pub(crate) struct MapObjectReader<'a> {
    pub(crate) keystore: &'a keystore::Keystore,
    pub(crate) staging_root: SiblingDirs,
    pub(crate) preferred_dir: Option<std::path::PathBuf>,
    pub(crate) cloud_factory: &'a dyn Fn() -> Option<cloud::CloudTarget>,
    pub(crate) cloud: std::cell::OnceCell<Option<cloud::CloudTarget>>,
    pub(crate) used_cloud: std::cell::Cell<bool>,
    /// Whether a read failed only because the cloud gave no verdict or couldn't be
    /// asked.
    pub(crate) outage: std::cell::Cell<bool>,
    /// An error other than a definitive absence does not disprove a restore source.
    pub(crate) cloud_errors_unanswered: bool,
}

impl MapObjectReader<'_> {
    pub(crate) fn staged(&self, object_id: &[u8; 16]) -> Option<Vec<u8>> {
        self.staging_root
            .read(self.preferred_dir.as_deref(), &hex16(object_id))
    }

    pub(crate) fn uploaded(&self, object_id: &[u8; 16], what: &str) -> Result<Vec<u8>, String> {
        let name = hex16(object_id);
        let Some(cloud) = self.cloud.get_or_init(|| (self.cloud_factory)()) else {
            // That says nothing about the object. A computer that uses the cloud can
            // be without a target for a while.
            self.outage.set(true);
            return Err(format!(
                "{what} {name} is not in local staging and no cloud target is configured"
            ));
        };
        match cloud.get_object(
            object_id,
            cloud::object_read_metrics::ObjectReadCaller::Capture,
        ) {
            Ok(Some(wire)) => {
                self.used_cloud.set(true);
                Ok(wire)
            }
            Ok(None) => Err(format!(
                "{what} {name} is in neither local staging nor the cloud"
            )),
            Err(error) => {
                if self.cloud_errors_unanswered || error.is_outage() {
                    self.outage.set(true);
                }
                Err(format!("{what} {name}: cloud read failed: {error:?}"))
            }
        }
    }

    pub(crate) fn open(
        &self,
        object_id: [u8; 16],
        object_type: engram_core::envelope::ObjectType,
        key_epoch: u32,
        encoding_id: u8,
        wire: &[u8],
    ) -> Result<Vec<u8>, String> {
        let name = hex16(&object_id);
        let bmk = self
            .keystore
            .bmk_for_epoch(key_epoch)
            .ok_or_else(|| format!("{name}: key epoch {key_epoch} is not held"))?;
        let encoding = engram_core::envelope::Encoding::from_u8(encoding_id)
            .ok_or_else(|| format!("{name}: unknown encoding {encoding_id}"))?;
        let context = engram_core::envelope::ObjectContext {
            account_id: self.keystore.account_id,
            keyset_id: self.keystore.keyset_id,
            object_id,
            object_type,
            key_epoch,
            encoding,
        };
        engram_core::envelope::open(&bmk, &context, wire)
            .map_err(|error| format!("{name} does not open: {error:?}"))
    }

    pub(crate) fn fetch_map(
        &self,
        object: &engram_core::commit::ObjRef,
    ) -> Result<Vec<u8>, engram_core::capture_db::PageMapError> {
        let open = |wire: &[u8]| {
            let plaintext = self.open(
                object.object_id,
                engram_core::envelope::ObjectType::PageMap,
                object.key_epoch,
                object.encoding_id,
                wire,
            )?;
            if *blake3::hash(&plaintext).as_bytes() != object.digest {
                return Err(format!(
                    "map object {} does not match the digest its reference names",
                    hex16(&object.object_id)
                ));
            }
            Ok(plaintext)
        };
        // A damaged copy here says nothing about the one in the cloud.
        let damaged = match self.staged(&object.object_id).map(|wire| open(&wire)) {
            Some(Ok(plaintext)) => return Ok(plaintext),
            Some(Err(problem)) => Some(problem),
            None => None,
        };
        self.uploaded(&object.object_id, "map object")
            .and_then(|wire| open(&wire))
            .map_err(|problem| {
                engram_core::capture_db::PageMapError::ChainBroken(match damaged {
                    Some(staged) => format!("{staged}; {problem}"),
                    None => problem,
                })
            })
    }
}

pub(crate) type HeadMapTips = std::collections::BTreeMap<String, engram_core::commit::ObjRef>;

/// Extract PageDb tips from entries already authenticated against the head.
pub(crate) fn head_page_map_tips(entries: &[engram_core::commit::Entry]) -> HeadMapTips {
    let mut tips = HeadMapTips::new();
    for entry in entries {
        for item in &entry.items {
            if let (
                engram_core::commit::ItemKind::Db,
                [engram_core::commit::DataRef::Whole { obj }],
            ) = (item.kind, item.data.as_slice())
            {
                tips.insert(entry.entry_id.clone(), obj.clone());
            }
        }
    }
    tips
}

/// Materialise the map `key` names from map objects and cache it.
///
/// `known` is what the cache holds for the entry, offered as a known ancestor,
/// so a head one Patch past the cached one costs one map object. The cache is
/// written only with the map of a PUBLISHED tip read from published map
/// objects; a failed cache write is reported and costs a rebuild later.
pub(crate) fn materialize_and_cache_head_map(
    cache: &engram_core::capture_db::PageMapCache<'_>,
    reader: &MapObjectReader<'_>,
    key: &engram_core::capture_db::PageMapCacheKey,
    tip: &engram_core::commit::ObjRef,
    known: Option<engram_core::capture_db::MaterializedPageMap>,
) -> Result<engram_core::capture_db::MaterializedPageMap, engram_core::capture_db::PageMapError> {
    let map = engram_core::capture_db::materialize_page_map_onto(
        tip,
        &|object| reader.fetch_map(object),
        known,
    )?;
    if let Err(error) = cache.store(key, &map) {
        tracing::warn!(
            entry_id = %key.entry_id,
            error = %error,
            "could not save the cached page list of a database; the next backup rebuilds it"
        );
    }
    Ok(map)
}

#[cfg(test)]
thread_local! {
    pub(crate) static PAGE_DB_CAPTURE_TIME_MS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn page_db_capture_time_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = PAGE_DB_CAPTURE_TIME_MS.with(|clock| clock.get()) {
        return now;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn page_db_head_deaths(
    journal: &engram_core::staging::Journal,
) -> engram_store::PageDbHeadDeaths {
    engram_store::PageDbHeadDeaths {
        entries: journal
            .entries
            .iter()
            .filter(|(_, items)| {
                items.iter().any(|item| {
                    item.chunks.iter().any(|chunk| {
                        chunk.object_type == engram_core::envelope::ObjectType::PageMap
                    })
                })
            })
            .map(|(entry, _)| entry.clone())
            .collect(),
        captured: journal
            .page_db_deaths
            .iter()
            .map(|(entry_id, state)| engram_store::PageDbSlabDeaths {
                entry_id: entry_id.clone(),
                capture_time_ms: state.capture_time_ms,
                dead_slabs: state.dead_slabs.clone(),
            })
            .collect(),
    }
}

/// Supplies published page maps, one database at a time. A Patch points to
/// the tip in the backup chosen for reuse, not necessarily the device's own head.
pub(crate) struct PublishedHeadMaps<'a> {
    pub(crate) store: &'a engram_store::EngramStore,
    pub(crate) capture_time_ms: u64,
    pub(crate) reader: MapObjectReader<'a>,
    pub(crate) cache: engram_core::capture_db::PageMapCache<'a>,
    pub(crate) head_manifest_id: [u8; 16],
    pub(crate) tips: HeadMapTips,
    pub(crate) map_read_failed: bool,
}

impl engram_core::staging::PageDbHeadMaps for PublishedHeadMaps<'_> {
    fn page_version_age(
        &mut self,
        entry_id: &str,
    ) -> Result<engram_core::staging::PageDbAge, engram_core::capture_db::PageMapError> {
        Ok(engram_core::staging::PageDbAge {
            death_times: self.store.page_db_death_times(entry_id).map_err(|error| {
                engram_core::capture_db::PageMapError::ChainBroken(format!(
                    "read slab death times: {error}"
                ))
            })?,
            capture_time_ms: self.capture_time_ms,
        })
    }
    fn head_map(
        &mut self,
        entry_id: &str,
    ) -> Result<
        Option<(
            engram_core::capture_db::MaterializedPageMap,
            engram_core::staging::HeadMapSource,
        )>,
        engram_core::capture_db::PageMapError,
    > {
        let Some(tip) = self.tips.get(entry_id) else {
            // The head has no map for this entry (a new entry): a Base is right.
            return Ok(None);
        };
        // A backup of an unchanged database names the map tip of the backup
        // before it. The tip pins every row, so a map cached under an earlier
        // head is this head's map too, and needs no new file.
        let known = match self.cache.load_any(entry_id) {
            Some((_, map))
                if map.tip_ref.object_id == tip.object_id && map.tip_ref.digest == tip.digest =>
            {
                return Ok(Some((map, engram_core::staging::HeadMapSource::Cache)));
            }
            known => known.map(|(_, map)| map),
        };
        let key = engram_core::capture_db::PageMapCacheKey {
            entry_id: entry_id.to_string(),
            head_manifest_id: self.head_manifest_id,
            tip_digest: tip.digest,
        };
        self.reader.used_cloud.set(false);
        let map = materialize_and_cache_head_map(&self.cache, &self.reader, &key, tip, known)
            .inspect_err(|_| self.map_read_failed = true)?;
        let source = if self.reader.used_cloud.get() {
            engram_core::staging::HeadMapSource::Cloud
        } else {
            engram_core::staging::HeadMapSource::Staging
        };
        Ok(Some((map, source)))
    }
}

/// After a publish LANDED, cache the new head's page maps from its published
/// map objects, so the next capture patches against them without a rebuild.
///
/// Runs before predecessor staging is swept, while the older links of each
/// chain are still local; with the previous head's map cached, a Patch on top
/// of it needs only the new map object. Failures are reported, not raised: the
/// publish has landed and a missing cache entry is only a rebuild later.
pub(crate) fn refresh_page_map_cache_after_landing(
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    generation: &engram_store::GenerationRow,
    target: &cloud::CloudTarget,
    tips: HeadMapTips,
) {
    let Some(bmk_epoch0) = ks.bmk_for_epoch(0) else {
        tracing::warn!(
            "the cached page lists of the databases are not refreshed, because a key is missing"
        );
        return;
    };
    let cache = page_map_cache(kf, ks, &bmk_epoch0);
    let cloud_factory = || Some(target.clone());
    let reader = MapObjectReader {
        keystore: ks,
        staging_root: kf.data_dir().join("staging").into(),
        preferred_dir: Some(
            kf.data_dir()
                .join("staging")
                .join(hex16(&generation.pub_id)),
        ),
        cloud_factory: &cloud_factory,
        cloud: std::cell::OnceCell::new(),
        used_cloud: std::cell::Cell::new(false),
        outage: std::cell::Cell::new(false),
        cloud_errors_unanswered: false,
    };
    for (entry_id, tip) in tips {
        let key = engram_core::capture_db::PageMapCacheKey {
            entry_id,
            head_manifest_id: generation.manifest_object_id,
            tip_digest: tip.digest,
        };
        // An unchanged database keeps its tip, and with it the cached file,
        // whichever head that was written for. The capture checks the tip
        // again inside the sealed body before it uses the map.
        if cache
            .peek_key(&key.entry_id)
            .is_some_and(|cached| cached.tip_digest == key.tip_digest)
        {
            continue;
        }
        let known = cache.load_any(&key.entry_id).map(|(_, map)| map);
        if let Err(error) = materialize_and_cache_head_map(&cache, &reader, &key, &tip, known) {
            tracing::warn!(
                entry_id = %key.entry_id,
                generation_ref = generation.device_seq,
                error = %error,
                "could not refresh the cached page list of a database after an upload; the next \
                backup rebuilds it"
            );
        }
    }
}

/// How many full backups in a row must lack a database before its cached map
/// goes. One night's backup can miss a module that is only being reinstalled.
const FULL_BACKUPS_WITHOUT_ENTRY: usize = 2;

impl EngramState {
    /// Cache files of databases that are backed up no more: absent from the
    /// newest full backups and from every catalog on this computer. Whatever
    /// can't be read in full yields nothing, because an entry it might name
    /// would look unused.
    pub(crate) fn unused_page_maps(&self) -> Vec<std::path::PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        let cache_dir = kf.data_dir().join(PAGE_MAP_CACHE_DIR);
        if !cache_dir.is_dir() {
            return Vec::new();
        }
        let backups =
            match store.newest_published_full_generations(FULL_BACKUPS_WITHOUT_ENTRY as u32) {
                Ok(backups) => backups,
                Err(error) => {
                    tracing::warn!(
                        reason = "database_unreadable",
                        error = %error,
                        "unused cached page lists are kept for now"
                    );
                    return Vec::new();
                }
            };
        if backups.len() < FULL_BACKUPS_WITHOUT_ENTRY {
            return Vec::new();
        }
        let mut used = std::collections::BTreeSet::new();
        for backup in backups {
            // Rows from older builds don't record their entries.
            let Some(entries) = backup.generation_closure_entries else {
                return Vec::new();
            };
            used.extend(entries.into_keys());
        }
        let Some(data_home) = kf.data_dir().parent().map(Path::to_path_buf) else {
            return Vec::new();
        };
        let discovery = fleet::discover(&data_home);
        if let Some(error) = discovery.error {
            tracing::warn!(
                reason = "modules_not_listed",
                error = %error,
                "unused cached page lists are kept for now"
            );
            return Vec::new();
        }
        for module in discovery.modules {
            match module {
                fleet::ModuleCatalog::Enrolled { plan, .. } => {
                    used.extend(plan.include.into_iter().map(|entry| entry.entry_id));
                }
                fleet::ModuleCatalog::Invalid {
                    module_id, error, ..
                } => {
                    tracing::warn!(
                        reason = "backup_list_unreadable",
                        module_id = %module_id,
                        error = %error,
                        "unused cached page lists are kept for now"
                    );
                    return Vec::new();
                }
                fleet::ModuleCatalog::NotEnrolled { .. }
                | fleet::ModuleCatalog::SkippedCopy { .. } => {}
            }
        }
        engram_core::capture_db::PageMapCache::unused_files(
            &cache_dir,
            used.iter().map(String::as_str),
        )
        .unwrap_or_else(|error| {
            tracing::warn!(
                reason = "folder_unreadable",
                error = %error,
                "unused cached page lists are kept for now"
            );
            Vec::new()
        })
    }

    /// Delete the cached maps nothing will patch against again. The caller holds
    /// the run guard, so no capture is using the cache. A map deleted by mistake
    /// costs a rebuild from the map objects.
    pub(crate) fn delete_unused_page_maps(&self) {
        for file in self.unused_page_maps() {
            match std::fs::remove_file(&file) {
                Ok(()) => {
                    tracing::debug!(path = %file.display(), "removed an unused cached page list")
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::warn!(
                        path = %file.display(),
                        error = %error,
                        "could not remove an unused cached page list"
                    )
                }
            }
        }
    }
}

/// Warm filetree member rows for a local-only device from its newest local
/// generation's manifest, read from local staging.
///
/// The rows are vouched exactly as rows from a published head are
/// (`DedupMap::warm_filetree_members`), and additionally each pack must still
/// be in local staging with the wire length the manifest records: a
/// local-only device has no server to refuse a missing object, so the file on
/// disk is the liveness check. An unreadable manifest means no member reuse,
/// never a failed capture; the tree is then packed afresh.
pub(crate) fn warm_local_head_members(
    dedup: &mut engram_core::dedup::DedupMap,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    generation: &engram_store::GenerationRow,
) {
    let staging_root = kf.data_dir().join("staging");
    let entries = local_generation_manifest_entries(generation, kf, ks);
    let entries = match entries {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                generation_ref = generation.device_seq,
                error = %error,
                "the contents list of a local backup is unreadable; its small files are encrypted \
                again"
            );
            return;
        }
    };
    let warmed = dedup.warm_filetree_members(&entries);
    // A reused pack may live in any earlier generation's staging directory.
    // An unlistable staging root finds no packs, which drops every member
    // below: the safe direction, since a member is reused only when its pack
    // is provably on disk.
    let staging_dirs: Vec<std::path::PathBuf> = match std::fs::read_dir(&staging_root) {
        Ok(dirs) => dirs.flatten().map(|dir| dir.path()).collect(),
        Err(error) => {
            tracing::warn!(
                error = %error,
                "could not list the local backup files; no small files are reused"
            );
            Vec::new()
        }
    };
    let mut present = std::collections::BTreeMap::<[u8; 16], bool>::new();
    let dropped = dedup.retain_members(|member| {
        *present.entry(member.pack.object_id).or_insert_with(|| {
            staging_dirs.iter().any(|dir| {
                std::fs::metadata(dir.join(hex16(&member.pack.object_id)))
                    .is_ok_and(|metadata| metadata.len() == member.pack.wire_len)
            })
        })
    });
    tracing::debug!(
        generation_ref = generation.device_seq,
        n_files = dedup.members.len(),
        n_missing = dropped,
        detail = ?warmed,
        "small files of a local backup can be reused"
    );
}
