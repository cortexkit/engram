use crate::*;

#[derive(Debug)]
pub(crate) enum DedupRebuildOutcome {
    Resolved {
        map: engram_core::dedup::DedupMap,
        tips: HeadMapTips,
    },
    /// Capture stops when the published manifest cannot rebuild the dedup map;
    /// this outcome records the specific reason it is unreadable.
    Unreadable(DedupRebuildFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DedupRebuildFailure {
    /// No BMK for the published generation's key epoch. Checked before any I/O.
    KeyEpochMissing,
    /// Neither the cloud object nor the staged copy could be read.
    ManifestUnavailable,
    /// The cloud could not answer a read, not a verdict about the bytes.
    CloudReadUnavailable,
    /// The manifest bytes were read but did not decode or authenticate.
    ManifestUndecodable,
    /// The index verified but the head's local copy could not be made durable.
    PieceCacheWriteFailed,
}

impl DedupRebuildFailure {
    /// Written for the operator who sees a halted backup, so each arm names the
    /// place to look rather than restating the enum.
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::KeyEpochMissing => {
                "no base key for that generation's key epoch (keystore is missing an epoch it should hold)"
            }
            Self::ManifestUnavailable => {
                "its manifest object could not be fetched from the cloud or read from local staging"
            }
            Self::CloudReadUnavailable => "the cloud could not serve its manifest or index",
            Self::ManifestUndecodable => {
                "its manifest object was read but did not decode or verify (wrong key epoch, a corrupt or truncated object, or a commit that does not match the ledger)"
            }
            Self::PieceCacheWriteFailed => "its verified index could not be kept in local staging",
        }
    }
}

fn read_unavailable(error: &cloud::CloudError) -> bool {
    matches!(
        error,
        cloud::CloudError::Unanswered(_)
            | cloud::CloudError::Http(_)
            | cloud::CloudError::Rejected(401 | 403 | 408 | 429 | 500..=599, _)
    )
}

pub(crate) fn fetch_capture_manifest_verifier(
    target: Option<&cloud::CloudTarget>,
    account_id: &[u8; 16],
) -> Result<Option<engram_core::commit::ManifestVerifier>, (String, String)> {
    target
        .map(|target| {
            let wires = target.get_chain(account_id, 0).map_err(|error| {
                let code = if read_unavailable(&error) {
                    engram_store::TRANSIENT_DEDUP_READ_CODE
                } else {
                    "cloud_unreachable"
                };
                (code.into(), format!("{error:?}"))
            })?;
            manifest_verifier(&decode_verified_chain(&wires)?)
        })
        .transpose()
}

fn cache_verified_pieces(
    dir: &Path,
    wires: std::collections::BTreeMap<[u8; 16], Vec<u8>>,
) -> std::io::Result<()> {
    use std::io::{ErrorKind, Write};
    let temp = dir.join("index-piece.tmp");
    let mut wrote = false;
    for (id, wire) in wires {
        let dest = dir.join(hex16(&id));
        if dest.try_exists()? {
            continue;
        }
        if !wrote {
            // A crash before replacement may leave the unpublished temporary.
            match std::fs::remove_file(&temp) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        engram_core::durability::replace(&temp, &dest, |file| file.write_all(&wire))?;
        wrote = true;
    }
    Ok(())
}

/// Load the chunked dedup map, or `None` when it is absent, torn, or does not
/// verify. Every reason other than absence is logged: a map that silently
/// reads as absent forces the expensive rebuild with nothing saying why.
///
/// The map is stored in chunks because it is one row BY SCHEMA otherwise, and at
/// PageDb scale a single sealed body is ~120 MiB against a 16 MiB per-object cap
/// -- it silently never persisted, which is what forced every capture to rebuild
/// from the manifest and made the cloud load-bearing for a local operation.
///
/// Verification is not decoration. A TORN map is worse than an absent one: the
/// capture would trust it, treat everything missing as new, and re-upload the
/// catalogue -- the exact failure that walled this account at its quota. The
/// store already refuses a chunk set whose count or sequence disagrees with its
/// manifest; this adds the half only the key can check, that the reassembled
/// plaintext is what the writer sealed.
pub(crate) fn load_dedup_map(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
) -> Option<engram_core::dedup::DedupMap> {
    match read_dedup_map(store, ks) {
        Ok(map) => map,
        Err(reason) => {
            tracing::warn!(
                detail = %reason,
                "the index of data already backed up cannot be used; it will be rebuilt"
            );
            None
        }
    }
}

/// `load_dedup_map` keeping the reason: `Ok(None)` only when no map is stored.
pub(crate) fn read_dedup_map(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
) -> Result<Option<engram_core::dedup::DedupMap>, String> {
    let Some((object_id, chunks, body_digest)) = store
        .get_dedup_map_chunks()
        .map_err(|error| format!("reading its chunks failed: {error}"))?
    else {
        return Ok(None);
    };
    let ctx = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id,
        object_type: engram_core::envelope::ObjectType::DedupMap,
        // The map rides epoch-0 (BMK-stable, like the gear): open under epoch-0's
        // BMK explicitly, never the write epoch's.
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let bmk = ks
        .bmk_for_epoch(0)
        .ok_or_else(|| "the keystore holds no epoch-0 base key".to_string())?;
    let mut body = Vec::new();
    for (index, chunk) in chunks.iter().enumerate() {
        body.extend_from_slice(
            &engram_core::envelope::open(&bmk, &ctx, chunk)
                .map_err(|error| format!("chunk {index} does not open: {error:?}"))?,
        );
    }
    if *blake3::hash(&body).as_bytes() != body_digest {
        return Err(
            "the reassembled body does not match the digest recorded when it was written; \
             a partial map is not trusted, since it would re-upload everything it wrongly \
             believes is new"
                .to_string(),
        );
    }
    serde_json::from_slice::<engram_core::dedup::DedupMap>(&body)
        .map(Some)
        .map_err(|error| format!("the body does not parse: {error}"))
}

/// Persist the dedup map, reporting every way it can fail.
///
/// The guards this replaces were nested and silent (`if let Some`, `if let Ok`,
/// `let _ =`), which turned a hard structural limit into an empty table nobody
/// could see: at PageDb scale the map is ~424k page rows and serialises to
/// ~120 MiB against DedupMap's 16 MiB cap, so sealing failed on every capture
/// since PageDb was enrolled and nothing said so.
///
/// Reports rather than refuses. A failed persist costs a rebuild on the next
/// capture; refusing would cost the capture itself, and the map is an
/// optimisation whose absence must never stop a backup. But it has to be
/// VISIBLE, because the rebuild it forces is the expensive path -- and for
/// PageDb entries that path needs the cloud.
pub(crate) fn persist_dedup_map(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    map_object_id: [u8; 16],
    map_ctx: &engram_core::envelope::ObjectContext,
    map_nonce: &[u8; 24],
    map_body: Option<Vec<u8>>,
) -> Option<u64> {
    let Some(map_body) = map_body else {
        tracing::warn!(
            reason = "not_serialized",
            "could not save the index of data already backed up; the next backup rebuilds it"
        );
        return None;
    };
    let Some(map_bmk) = ks.bmk_for_epoch(0) else {
        tracing::warn!(
            reason = "key_missing",
            "could not save the index of data already backed up; the next backup rebuilds it"
        );
        return None;
    };
    let body_len = map_body.len();
    // CHUNKED, because the map is one row BY SCHEMA and that is a ceiling rather
    // than a convenience: at PageDb scale the body is ~120 MiB against a 16 MiB
    // per-object wire cap, so a single seal can never succeed and never did. The
    // budget leaves room for the envelope header and for zstd being unable to
    // help on already-random ciphertext-adjacent data.
    const CHUNK_BUDGET: usize = 8 * 1024 * 1024;
    let body_digest = *blake3::hash(&map_body).as_bytes();
    let mut sealed = Vec::new();
    let mut failure: Option<String> = None;
    for (index, piece) in map_body.chunks(CHUNK_BUDGET).enumerate() {
        // Each chunk gets its own nonce derived from the caller's, so two chunks
        // never seal under the same (key, nonce) pair.
        let mut nonce = *map_nonce;
        nonce[..8].copy_from_slice(&(index as u64).to_le_bytes());
        match engram_core::envelope::seal(&map_bmk, map_ctx, &nonce, piece) {
            Ok(wire) => sealed.push(wire),
            Err(error) => {
                failure = Some(format!(
                    "sealing chunk {index} of {body_len} bytes failed ({error:?}) against a {} \
                     byte cap for this object type",
                    engram_core::envelope::wire_cap(engram_core::envelope::ObjectType::DedupMap)
                ));
                break;
            }
        }
    }
    if failure.is_none() {
        if let Err(error) = store.put_dedup_map_chunks(map_object_id, &sealed, body_digest) {
            failure = Some(format!("the store write failed: {error}"));
        }
    }
    if let Some(reason) = failure {
        tracing::warn!(
            reason = "not_stored",
            detail = %reason,
            "could not save the index of data already backed up; the next backup rebuilds it"
        );
        None
    } else {
        Some(
            sealed
                .iter()
                .fold(0u64, |total, wire| total.saturating_add(wire.len() as u64)),
        )
    }
}

impl EngramState {
    /// Resolve reusable rows and PageDb tips from the same authenticated head.
    /// `persist` stores the rebuilt map and keeps its verified pieces in the
    /// head's staging. Capture itself seals its own map later. A map to store
    /// comes without the small files inside packs, because they are never stored.
    pub(crate) fn rebuild_dedup_map_from_published(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
        target: Option<&cloud::CloudTarget>,
        persist: bool,
    ) -> DedupRebuildOutcome {
        self.rebuild_dedup_map(store, kf, ks, generation, target, persist, None)
    }

    pub(crate) fn rebuild_dedup_map_with_capture_verifier(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
        target: Option<&cloud::CloudTarget>,
        verifier: &VerifierCell,
    ) -> DedupRebuildOutcome {
        self.rebuild_dedup_map(store, kf, ks, generation, target, false, Some(verifier))
    }

    #[allow(clippy::too_many_arguments)]
    fn rebuild_dedup_map(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
        target: Option<&cloud::CloudTarget>,
        persist: bool,
        capture_verifier: Option<&VerifierCell>,
    ) -> DedupRebuildOutcome {
        let Some(bmk) = ks.bmk_for_epoch(generation.key_epoch) else {
            return DedupRebuildOutcome::Unreadable(DedupRebuildFailure::KeyEpochMissing);
        };
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: generation.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        // The manifest may come from the cloud, so it is authenticated against
        // the CommitRef the ledger recorded, not merely parsed. The staged and
        // the cloud copy share one verifier, so the chain is fetched once.
        let verifier = VerifierCell::new();
        let siblings = SiblingDirs::from(kf.data_dir().join("staging"));
        let generation_staging_dir = siblings.root.join(hex16(&generation.pub_id));
        let authenticate = |wire: &[u8]| {
            let plaintext = engram_core::envelope::open(&bmk, &manifest_ctx, wire)
                .map_err(|error| ("object_corrupt".into(), format!("opening: {error:?}")))?;
            let expected = generation_commit_ref(generation);
            if let Some(verifier) = capture_verifier {
                verify_capture_base_root(
                    generation.manifest_object_id,
                    &plaintext,
                    &expected,
                    ks,
                    target,
                    verifier,
                )
            } else {
                verify_root_with_available_chain(
                    generation.manifest_object_id,
                    &plaintext,
                    &expected,
                    cached_verifier(&verifier, || {
                        fetch_capture_manifest_verifier(target, &ks.account_id)
                    })?,
                    ks,
                )
            }
        };
        // Local staging first: the just-published generation is normally still
        // staged, and reading it costs no download of a manifest that can be
        // tens of megabytes. The cloud copy is the fallback for a swept one.
        let staged =
            std::fs::read(generation_staging_dir.join(hex16(&generation.manifest_object_id)));
        let local_absent = staged
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        let authenticated = match staged
            .as_deref()
            .map_err(|error| error.to_string())
            .map(authenticate)
        {
            Ok(Ok(root)) => root,
            local => {
                let local_problem = match local {
                    Ok(Err((code, problem))) => {
                        if code == engram_store::TRANSIENT_DEDUP_READ_CODE {
                            tracing::warn!(
                                detail = %problem,
                                "could not check the account's signed history while rebuilding \
                                the index of data already backed up"
                            );
                            return DedupRebuildOutcome::Unreadable(
                                DedupRebuildFailure::CloudReadUnavailable,
                            );
                        }
                        format!("staged copy does not verify: [{code}] {problem}")
                    }
                    Err(problem) => format!("staged copy unreadable: {problem}"),
                    Ok(Ok(_)) => unreachable!("matched above"),
                };
                let cloud_wire = match target.map(|cloud| {
                    cloud.get_object(
                        &generation.manifest_object_id,
                        cloud::object_read_metrics::ObjectReadCaller::Capture,
                    )
                }) {
                    Some(Ok(Some(wire))) => Ok(wire),
                    Some(Ok(None)) => Err("the cloud has no such object".to_string()),
                    Some(Err(error)) if read_unavailable(&error) => {
                        tracing::warn!(
                            generation_ref = generation.device_seq,
                            reason = "cloud_unavailable",
                            error = ?error,
                            detail = %local_problem,
                            "could not rebuild the index of data already backed up from an \
                            earlier backup"
                        );
                        return DedupRebuildOutcome::Unreadable(
                            DedupRebuildFailure::CloudReadUnavailable,
                        );
                    }
                    Some(Err(error)) => Err(format!("cloud read failed: {error:?}")),
                    None if ks.is_cloud_enrollment() && local_absent => {
                        tracing::warn!(
                            generation_ref = generation.device_seq,
                            reason = "offline",
                            detail = %local_problem,
                            "could not rebuild the index of data already backed up from an \
                            earlier backup"
                        );
                        return DedupRebuildOutcome::Unreadable(
                            DedupRebuildFailure::CloudReadUnavailable,
                        );
                    }
                    None => Err("no cloud target".to_string()),
                };
                let wire = match cloud_wire {
                    Ok(wire) => wire,
                    Err(cloud_problem) => {
                        tracing::warn!(
                            generation_ref = generation.device_seq,
                            reason = "contents_list_missing",
                            error = %cloud_problem,
                            detail = %local_problem,
                            "could not rebuild the index of data already backed up from an \
                            earlier backup"
                        );
                        return DedupRebuildOutcome::Unreadable(
                            DedupRebuildFailure::ManifestUnavailable,
                        );
                    }
                };
                match authenticate(&wire) {
                    Ok(root) => root,
                    Err((code, problem)) => {
                        tracing::warn!(
                            generation_ref = generation.device_seq,
                            reason = "contents_list_not_verified",
                            code = %code,
                            error = %problem,
                            detail = %local_problem,
                            "could not rebuild the index of data already backed up from an \
                            earlier backup"
                        );
                        return DedupRebuildOutcome::Unreadable(
                            if code == engram_store::TRANSIENT_DEDUP_READ_CODE {
                                DedupRebuildFailure::CloudReadUnavailable
                            } else {
                                DedupRebuildFailure::ManifestUndecodable
                            },
                        );
                    }
                }
            }
        };
        // The signed piece rows let us reject a damaged staged copy before it
        // can mask the uploaded one. The loader still verifies the chosen copy.
        let piece_digests: std::collections::BTreeMap<_, _> = authenticated
            .piece_rows()
            .iter()
            .map(|piece| (piece.object_id, piece.wire_b3))
            .collect();
        let mut cloud_unavailable = false;
        let mut fetch_piece = |object_id| {
            let staged = siblings
                .read_optional(Some(&generation_staging_dir), &hex16(&object_id))?
                .filter(|wire| {
                    piece_digests.get(&object_id) == Some(blake3::hash(wire).as_bytes())
                });
            if staged.is_some() {
                return Ok(staged);
            }
            match target {
                Some(cloud) => cloud
                    .get_object(
                        &object_id,
                        cloud::object_read_metrics::ObjectReadCaller::Capture,
                    )
                    .map_err(|error| {
                        cloud_unavailable = read_unavailable(&error);
                        format!("cloud read failed: {error:?}")
                    }),
                None if ks.is_cloud_enrollment() => {
                    cloud_unavailable = true;
                    Err("no cloud target while the piece has no usable copy in staging".into())
                }
                None => Ok(None),
            }
        };
        #[cfg(test)]
        FULL_HEAD_INDEX_LOADS.with(|loads| loads.set(loads.get() + 1));
        use engram_core::commit::{ManifestResolveError, PieceLoadOptions};
        let loaded = match engram_core::commit::load_entries_batched(
            authenticated,
            &pieced_keys_from_keystore(ks),
            |ids| {
                ids.iter()
                    .map(|&id| fetch_piece(id).map_err(ManifestResolveError::PieceFetchFailed))
                    .collect()
            },
            engram_core::commit::Selection::All,
            PieceLoadOptions {
                width: 1,
                keep_piece_wires: persist,
            },
        ) {
            Ok(loaded) => loaded,
            Err(error) => {
                tracing::warn!(
                    generation_ref = generation.device_seq,
                    reason = "contents_list_unreadable",
                    error = %error,
                    "could not rebuild the index of data already backed up from an earlier backup"
                );
                return DedupRebuildOutcome::Unreadable(if cloud_unavailable {
                    DedupRebuildFailure::CloudReadUnavailable
                } else {
                    DedupRebuildFailure::ManifestUndecodable
                });
            }
        };
        if persist {
            if let Err(error) = cache_verified_pieces(&generation_staging_dir, loaded.piece_wires) {
                tracing::warn!(
                    path = %generation_staging_dir.display(),
                    error = %error,
                    "could not keep the downloaded parts of a backup's contents list"
                );
                return DedupRebuildOutcome::Unreadable(DedupRebuildFailure::PieceCacheWriteFailed);
            }
        }
        let entries = loaded.entries;
        drop(staged);

        // Build a fresh map from the published head. Constructing region rows
        // directly from its ObjRefs is the poison filter: no prior row survives
        // unless that exact object is named by this manifest.
        let mut dedup = engram_core::dedup::DedupMap::default();
        dedup.warm_from_entries(&entries);
        // Filetree pack members, vouched against this same head manifest. They
        // exist only for the capture this rebuild feeds: the save below skips
        // them, and the next capture derives them again from its own head. For a
        // backup of many small files they take tens of megabytes, so a rebuild
        // for the save leaves them out.
        if !persist {
            let members = dedup.warm_filetree_members(&entries);
            if members != engram_core::dedup::MemberWarm::default() {
                tracing::debug!(
                    generation_ref = generation.device_seq,
                    n_files = members.inserted,
                    detail = ?members,
                    "small files of an earlier backup can be reused"
                );
            }
        }

        let tips = head_page_map_tips(&entries);
        drop(entries);
        let prior = std::cell::OnceCell::new();
        fill_missing_wire_lengths(&mut dedup, |id| {
            std::fs::metadata(generation_staging_dir.join(hex16(&id)))
                .ok()
                .map(|metadata| metadata.len())
                .filter(|&len| len != 0)
                .or_else(|| {
                    prior
                        .get_or_init(|| {
                            load_dedup_map(store, ks)
                                .map(|map| map.known_wire_lengths())
                                .unwrap_or_default()
                        })
                        .get(&id)
                        .copied()
                        .filter(|&len| len != 0)
                })
        });

        if persist {
            persist_rebuilt_dedup_map(store, ks, &dedup);
        }
        DedupRebuildOutcome::Resolved { map: dedup, tips }
    }
}

/// A nonzero authenticated length takes precedence over both disk and the old map.
/// Cache failed fallback lookups too: many members can point at one missing pack.
fn fill_missing_wire_lengths(
    dedup: &mut engram_core::dedup::DedupMap,
    mut fallback: impl FnMut([u8; 16]) -> Option<u64>,
) {
    let mut resolved = std::collections::HashMap::new();
    let mut lookup = |id| *resolved.entry(id).or_insert_with(|| fallback(id));
    for row in dedup
        .rows
        .values_mut()
        .filter(|row| row.wire_len.unwrap_or(0) == 0)
    {
        row.wire_len = lookup(row.object_id).or(row.wire_len);
    }
    for row in dedup
        .members
        .values_mut()
        .filter(|row| row.pack.wire_len == 0)
    {
        row.pack.wire_len = lookup(row.pack.object_id).unwrap_or(0);
    }
}

fn persist_rebuilt_dedup_map(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    dedup: &engram_core::dedup::DedupMap,
) {
    let map_body = serde_json::to_vec(dedup).ok();
    let mut map_object_id = [0u8; 16];
    let mut map_nonce = [0u8; 24];
    // A rebuild can still feed capture if randomness for persisting it fails.
    if let Err((_, error)) =
        fill_random(&mut map_object_id).and_then(|()| fill_random(&mut map_nonce))
    {
        tracing::warn!(
            reason = "no_randomness",
            error = %error,
            "could not save the index of data already backed up; the next backup rebuilds it"
        );
        return;
    }
    let map_ctx = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: map_object_id,
        object_type: engram_core::envelope::ObjectType::DedupMap,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let _ = persist_dedup_map(store, ks, map_object_id, &map_ctx, &map_nonce, map_body);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_base_without_an_answer_from_the_cloud_is_unread_and_not_damaged() {
        let lost = cloud::CloudError::Unanswered("reset".into());
        assert!(read_unavailable(&lost));
        assert!(!read_unavailable(&cloud::CloudError::CasNotLanded));
    }

    #[test]
    fn rebuild_only_looks_up_missing_lengths_once_per_object() {
        use engram_core::dedup::{DedupMap, MapRow, MemberRow};

        let mut map = DedupMap::default();
        for (digest, object, wire_len) in [(1, 1, None), (2, 1, Some(0)), (3, 2, Some(75))] {
            map.insert(
                [digest; 32],
                MapRow {
                    object_id: [object; 16],
                    wire_len,
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 1,
                    slice: None,
                    wire_b3: Some([0; 32]),
                },
            );
        }
        for (digest, object, wire_len) in [(1, 3, 0), (2, 3, 0), (3, 4, 88)] {
            map.members.insert(
                ("m/tree".into(), [digest; 32]),
                MemberRow {
                    pack: engram_core::commit::ObjRef {
                        object_id: [object; 16],
                        wire_len,
                        encoding_id: 1,
                        key_epoch: 0,
                        raw_len: 2,
                        digest: [0; 32],
                        wire_b3: [0; 32],
                    },
                    offset: 0,
                    len: 1,
                },
            );
        }
        let mut visited = Vec::new();
        fill_missing_wire_lengths(&mut map, |id| {
            visited.push(id);
            (id == [1; 16]).then_some(64)
        });
        assert_eq!(visited, [[1; 16], [3; 16]]);
        assert_eq!(map.lookup(&[1; 32]).unwrap().wire_len, Some(64));
        assert_eq!(map.lookup(&[2; 32]).unwrap().wire_len, Some(64));
        assert_eq!(map.lookup(&[3; 32]).unwrap().wire_len, Some(75));
        assert_eq!(map.member("m/tree", &[3; 32]).unwrap().pack.wire_len, 88);
    }
}
