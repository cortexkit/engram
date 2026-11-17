use crate::*;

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

/// Reads page-map objects (and the head manifest that names their tips) for
/// materialising a published head's map: local staging first, the cloud last.
/// It never reads a slab.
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
    /// The account's manifest verifier, fetched only for a head manifest
    /// signed outside the current roster, and then once.
    pub(crate) manifest_verifier: VerifierCell,
    pub(crate) used_cloud: std::cell::Cell<bool>,
}

impl MapObjectReader<'_> {
    pub(crate) fn wire(&self, object_id: &[u8; 16], what: &str) -> Result<Vec<u8>, String> {
        let name = hex16(object_id);
        if let Some(wire) = self.staging_root.read(self.preferred_dir.as_deref(), &name) {
            return Ok(wire);
        }
        let Some(cloud) = self.cloud.get_or_init(|| (self.cloud_factory)()) else {
            return Err(format!(
                "{what} {name} is not in local staging and no cloud target is configured"
            ));
        };
        match cloud.get_object(object_id) {
            Ok(Some(wire)) => {
                self.used_cloud.set(true);
                Ok(wire)
            }
            Ok(None) => Err(format!(
                "{what} {name} is in neither local staging nor the cloud"
            )),
            Err(error) => Err(format!("{what} {name}: cloud read failed: {error:?}")),
        }
    }

    /// Read one object for pieced loading: staging first, then the cloud.
    /// Absence from every source is `Ok(None)`; any other local read error
    /// or a cloud transport failure is `Err`.
    pub(crate) fn wire_optional(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
        if let Some(wire) = self
            .staging_root
            .read_optional(self.preferred_dir.as_deref(), &hex16(object_id))?
        {
            return Ok(Some(wire));
        }
        let Some(cloud) = self.cloud.get_or_init(|| (self.cloud_factory)()) else {
            return Ok(None);
        };
        match cloud.get_object(object_id) {
            Ok(Some(wire)) => {
                self.used_cloud.set(true);
                Ok(Some(wire))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(format!("cloud read failed: {error:?}")),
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
        let broken = engram_core::capture_db::PageMapError::ChainBroken;
        let wire = self.wire(&object.object_id, "map object").map_err(broken)?;
        let plaintext = self
            .open(
                object.object_id,
                engram_core::envelope::ObjectType::PageMap,
                object.key_epoch,
                object.encoding_id,
                &wire,
            )
            .map_err(broken)?;
        if *blake3::hash(&plaintext).as_bytes() != object.digest {
            return Err(broken(format!(
                "map object {} does not match the digest its reference names",
                hex16(&object.object_id)
            )));
        }
        Ok(plaintext)
    }

    /// The PageDb map tip of every entry in one published manifest, after
    /// authenticating the manifest against the CommitRef that names it.
    pub(crate) fn manifest_tips(
        &self,
        head: &engram_core::commit::CommitRef,
    ) -> Result<
        std::collections::BTreeMap<String, engram_core::commit::ObjRef>,
        engram_core::capture_db::PageMapError,
    > {
        let broken = engram_core::capture_db::PageMapError::ChainBroken;
        let manifest_object_id = head.object_id;
        let wire = self
            .wire(&manifest_object_id, "head manifest")
            .map_err(broken)?;
        let plaintext = self
            .open(
                manifest_object_id,
                engram_core::envelope::ObjectType::Manifest,
                head.key_epoch,
                head.encoding_id,
                &wire,
            )
            .map_err(broken)?;
        // The head may have come from the cloud, so it is authenticated, not
        // merely parsed, before its map tips are trusted. Both body formats
        // load through the shared loader, reading pieces staging-first then cloud.
        let authenticated = verify_root_with_available_chain(
            manifest_object_id,
            &plaintext,
            head,
            cached_verifier(&self.manifest_verifier, || {
                fetch_manifest_verifier(
                    self.cloud.get_or_init(|| (self.cloud_factory)()).as_ref(),
                    &self.keystore.account_id,
                )
            })
            .map_err(|(code, detail)| {
                broken(format!(
                    "head manifest {} verifier unavailable [{code}]: {detail}",
                    hex16(&manifest_object_id)
                ))
            })?,
            self.keystore,
        )
        .map_err(|(code, detail)| {
            broken(format!(
                "head manifest {} does not verify [{code}]: {detail}",
                hex16(&manifest_object_id)
            ))
        })?;
        let piece_keys = pieced_keys_from_keystore(self.keystore);
        let entries = engram_core::commit::load_entries(
            &authenticated,
            &piece_keys,
            |object_id| self.wire_optional(&object_id),
            engram_core::commit::Selection::All,
        )
        .map(|loaded| loaded.entries)
        .map_err(|error| {
            broken(format!(
                "head manifest {} entries do not load: {error}",
                hex16(&manifest_object_id)
            ))
        })?;
        let mut tips = std::collections::BTreeMap::new();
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
        Ok(tips)
    }
}

/// Materialise the map `key` names from map objects and cache it.
///
/// Whatever the cache already holds for the entry is offered as a known
/// ancestor, so a head one Patch past the cached one costs one map object. The
/// cache is written only with the map of a PUBLISHED tip read from published
/// map objects; a failed cache write is reported and costs a rebuild later.
pub(crate) fn materialize_and_cache_head_map(
    cache: &engram_core::capture_db::PageMapCache<'_>,
    reader: &MapObjectReader<'_>,
    key: &engram_core::capture_db::PageMapCacheKey,
    tip: &engram_core::commit::ObjRef,
) -> Result<engram_core::capture_db::MaterializedPageMap, engram_core::capture_db::PageMapError> {
    let known = cache.load_any(&key.entry_id).map(|(_, map)| map);
    let map = engram_core::capture_db::materialize_page_map_onto(
        tip,
        &|object| reader.fetch_map(object),
        known,
    )?;
    if let Err(error) = cache.store(key, &map) {
        eprintln!(
            "engram: page-map cache for {} not written: {error}; the next capture rebuilds \
             the head map from map objects",
            key.entry_id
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

/// Supplies capture with the device's published head maps, entry by entry.
///
/// The head is the newest publication head in the local ledger, which is the
/// head the publish of this capture names as `expected_head`; a Patch's `prev`
/// is therefore that head's tip, and a head that moved in the meantime is
/// refused by the cloud's expected-head fence rather than forked.
pub(crate) struct PublishedHeadMaps<'a> {
    pub(crate) store: &'a engram_store::EngramStore,
    pub(crate) capture_time_ms: u64,
    pub(crate) reader: MapObjectReader<'a>,
    pub(crate) cache: engram_core::capture_db::PageMapCache<'a>,
    pub(crate) head: engram_core::commit::CommitRef,
    pub(crate) tips: Option<std::collections::BTreeMap<String, engram_core::commit::ObjRef>>,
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
        // Read the head manifest on the first PageDb entry only, so a capture
        // with no PageDb entries never needs it.
        if self.tips.is_none() {
            self.tips = Some(self.reader.manifest_tips(&self.head)?);
        }
        let Some(tip) = self
            .tips
            .as_ref()
            .and_then(|tips| tips.get(entry_id))
            .cloned()
        else {
            // The head has no map for this entry (a new entry): a Base is right.
            return Ok(None);
        };
        let key = engram_core::capture_db::PageMapCacheKey {
            entry_id: entry_id.to_string(),
            head_manifest_id: self.head.object_id,
            tip_digest: tip.digest,
        };
        if let Some(map) = self.cache.load(&key) {
            return Ok(Some((map, engram_core::staging::HeadMapSource::Cache)));
        }
        self.reader.used_cloud.set(false);
        let map = materialize_and_cache_head_map(&self.cache, &self.reader, &key, &tip)?;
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
) {
    let Some(bmk_epoch0) = ks.bmk_for_epoch(0) else {
        eprintln!("engram: page-map cache not refreshed: the epoch-zero base key is not held");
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
        manifest_verifier: VerifierCell::new(),
        used_cloud: std::cell::Cell::new(false),
    };
    let tips = match reader.manifest_tips(&generation_commit_ref(generation)) {
        Ok(tips) => tips,
        Err(error) => {
            eprintln!(
                "engram: page-map cache not refreshed for generation {}: {error}",
                generation.device_seq
            );
            return;
        }
    };
    for (entry_id, tip) in tips {
        let key = engram_core::capture_db::PageMapCacheKey {
            entry_id,
            head_manifest_id: generation.manifest_object_id,
            tip_digest: tip.digest,
        };
        if cache.peek_key(&key.entry_id).as_ref() == Some(&key) {
            continue;
        }
        if let Err(error) = materialize_and_cache_head_map(&cache, &reader, &key, &tip) {
            eprintln!(
                "engram: page-map cache for {} not refreshed after generation {} landed: \
                 {error}; the next capture rebuilds it",
                key.entry_id, generation.device_seq
            );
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
            eprintln!(
                "engram: local generation {} manifest is unreadable ({error}); filetree packs \
                 are sealed afresh",
                generation.device_seq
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
            eprintln!("engram: staging root unlistable, no filetree members reused: {error}");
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
    eprintln!(
        "engram: {} filetree pack members reusable from local generation {} ({dropped} whose \
         pack is missing from local staging dropped; {warmed:?})",
        dedup.members.len(),
        generation.device_seq
    );
}
