use crate::*;

/// Decode a repo entry id into its checkout path, repo-relative path and kind.
///
/// Repo entry ids encode the absolute checkout path and the repo-relative
/// path as lowercase hex (`repo/<hex checkout>/tree/<hex relative>` for a
/// directory include, `repo/<hex checkout>/file/<hex relative>` for a file
/// include). Decoding the hex here lets status show the paths a module owner
/// recognizes instead of the encoded ids. The decoded pair is validated by
/// checking the implicit list or parsing the `.engram` include grammar, then
/// rebuilding the entry id from the decoded parts: only a canonical id
/// produced by repo discovery passes, so a malformed ledger row cannot
/// produce a misleading checkout listing.
pub(crate) fn decode_repo_entry_id(entry_id: &str) -> Option<(String, String, String)> {
    let parts: Vec<&str> = entry_id.split('/').collect();
    if parts.len() != 4 || parts[0] != "repo" {
        return None;
    }
    let kind = parts[2];
    if kind != "tree" && kind != "file" {
        return None;
    }
    let checkout_bytes = hex_decode(parts[1])?;
    let relative_bytes = hex_decode(parts[3])?;
    let checkout = String::from_utf8(checkout_bytes).ok()?;
    let relative = String::from_utf8(relative_bytes).ok()?;
    if !std::path::Path::new(&checkout).is_absolute() {
        return None;
    }
    if !repos::is_implicit_list(kind, &relative) {
        let includes = engram_core::repo_backup::parse(&relative).ok()?;
        if includes.len() != 1 || includes[0].path != relative {
            return None;
        }
    }
    let rebuilt = if kind == "file" {
        repos::file_entry_id(std::path::Path::new(&checkout), &relative)
    } else {
        repos::entry_id(std::path::Path::new(&checkout), &relative)
    };
    if rebuilt != entry_id {
        return None;
    }
    Some((checkout, relative, kind.to_string()))
}

/// Authenticate the newest generation manifest from local staging only.
///
/// The returned value holds the verified root table (entry metadata and
/// index-piece rows) without any entry items. Item bytes are loaded later
/// only for the repo entries the caller selects, so a large module fleet
/// does not pay for a full manifest decode on every status read. Only the
/// staged manifest copy is read: no cloud fetch happens here, and no payload
/// chunk object is opened. Index pieces hold file metadata, not file
/// contents, and chunk objects are never requested by this path.
pub(crate) fn authenticate_repo_manifest_root(
    row: &engram_store::GenerationRow,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
) -> Result<engram_core::commit::AuthenticatedManifest, String> {
    let bmk = ks
        .bmk_for_epoch(row.key_epoch)
        .ok_or_else(|| format!("generation {} key epoch is unavailable", row.device_seq))?;
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: row.manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: row.key_epoch,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let manifest_path = kf
        .data_dir()
        .join("staging")
        .join(hex16(&row.pub_id))
        .join(hex16(&row.manifest_object_id));
    let wire = std::fs::read(&manifest_path).map_err(|error| {
        format!(
            "reading local manifest {}: {error}",
            manifest_path.display()
        )
    })?;
    let plaintext = engram_core::envelope::open(&bmk, &context, &wire)
        .map_err(|error| format!("opening manifest envelope: {error:?}"))?;
    verify_root_with_available_chain(
        row.manifest_object_id,
        &plaintext,
        &generation_commit_ref(row),
        None,
        ks,
    )
    .map_err(|(code, detail)| format!("verifying manifest [{code}]: {detail}"))
}

/// Count files and bytes for one checkout group from locally staged pieces.
///
/// Each file in a repo tree or file include is one manifest item, so the
/// file count is the item count and the byte count is the sum of item
/// `raw_len` values. Pieces are read only from the generation staging
/// directory and its siblings on local disk; a piece that is no longer
/// staged (swept staging, pruned directory) yields `None` for every entry
/// that needs the piece. A missing count is reported as null, never as
/// zero, so an unreadable listing cannot pass for an empty checkout.
pub(crate) fn count_repo_checkout_entries(
    authenticated: &engram_core::commit::AuthenticatedManifest,
    piece_keys: &engram_core::commit::PieceKeys,
    staging_root: &SiblingDirs,
    staging_dir: &std::path::Path,
    wanted: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeMap<String, (Option<u64>, Option<u64>)> {
    let mut counts = std::collections::BTreeMap::new();
    let mark_unknown =
        |counts: &mut std::collections::BTreeMap<String, (Option<u64>, Option<u64>)>| {
            for entry_id in wanted.iter() {
                counts.insert(entry_id.clone(), (None, None));
            }
        };
    let mut fetch_piece =
        |object_id: [u8; 16]| staging_root.read_optional(Some(staging_dir), &hex16(&object_id));
    match engram_core::commit::load_entries(
        authenticated,
        piece_keys,
        &mut fetch_piece,
        engram_core::commit::Selection::Subset(wanted.clone()),
    ) {
        Ok(loaded) => {
            let mut by_id = std::collections::BTreeMap::new();
            for entry in loaded.entries {
                by_id.insert(entry.entry_id.clone(), entry);
            }
            for entry_id in wanted.iter() {
                match by_id.get(entry_id) {
                    Some(entry) => {
                        let mut bytes: Option<u64> = Some(0);
                        for item in &entry.items {
                            bytes = bytes.and_then(|total| total.checked_add(item.raw_len));
                            if bytes.is_none() {
                                break;
                            }
                        }
                        match bytes {
                            Some(total) => {
                                counts.insert(
                                    entry_id.clone(),
                                    (Some(entry.items.len() as u64), Some(total)),
                                );
                            }
                            None => {
                                counts.insert(entry_id.clone(), (None, None));
                            }
                        }
                    }
                    None => {
                        counts.insert(entry_id.clone(), (None, None));
                    }
                }
            }
        }
        Err(_) => {
            mark_unknown(&mut counts);
        }
    }
    counts
}

/// Format an integer with thousands separators for the one-line summary.
/// The separators are display-only; the machine-readable `files` fields
/// stay plain numbers.
pub(crate) fn format_thousands(value: u64) -> String {
    let text = value.to_string();
    let mut grouped = String::with_capacity(text.len() + text.len() / 3);
    for (index, digit) in text.bytes().enumerate() {
        if index > 0 && (text.len() - index).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit as char);
    }
    grouped
}

/// Build the readable repo listing for `backup.status` from the newest row.
///
/// The listing covers only the newest generation manifest: earlier
/// generations stay out of the response so the cost stays bounded to one
/// manifest root plus the small index pieces that hold repo file metadata.
/// Payload chunk objects are never read. An entry whose pieces are no
/// longer staged reports null file and byte counts. An entry that the
/// current repo discovery no longer plans (a checkout that is unbound, a
/// `.engram` line that was removed, an Agents and Projects outage) is marked
/// carried, because the newest backup still holds the last good copy while
/// a fresh capture would not recapture the path now.
pub(crate) fn repo_backup_repos(
    row: Option<&engram_store::GenerationRow>,
    kf: Option<&keystore::KeystoreFile>,
    ks: Option<&keystore::Keystore>,
    planned_repo_ids: &std::collections::BTreeSet<String>,
    read_errors: &mut Vec<String>,
) -> (Vec<serde_json::Value>, String) {
    let Some(row) = row else {
        return (Vec::new(), "no repo backups yet".to_string());
    };
    let (Some(kf), Some(ks)) = (kf, ks) else {
        return (
            Vec::new(),
            format!(
                "repo listing unavailable in generation {}: enrollment unavailable",
                row.device_seq
            ),
        );
    };
    let authenticated = match authenticate_repo_manifest_root(row, kf, ks) {
        Ok(authenticated) => authenticated,
        Err(error) => {
            read_errors.push(format!("repo backup listing: {error}"));
            return (
                Vec::new(),
                format!("repo listing unavailable in generation {}", row.device_seq),
            );
        }
    };
    // Entry ids, decoded checkout paths and kinds for every well-formed
    // repo entry in the newest manifest. A malformed id is skipped rather
    // than failing the whole status read.
    let mut decoded: Vec<(String, String, String, String)> = Vec::new();
    match &authenticated {
        engram_core::commit::AuthenticatedManifest::Unpieced(verified) => {
            for entry in &verified.entries {
                if !entry.entry_id.starts_with("repo/") {
                    continue;
                }
                if let Some((checkout, relative, kind)) = decode_repo_entry_id(&entry.entry_id) {
                    decoded.push((entry.entry_id.clone(), checkout, relative, kind));
                }
            }
        }
        engram_core::commit::AuthenticatedManifest::Pieced(authenticated) => {
            for root_entry in &authenticated.root.entries {
                if !root_entry.entry_id.starts_with("repo/") {
                    continue;
                }
                if let Some((checkout, relative, kind)) = decode_repo_entry_id(&root_entry.entry_id)
                {
                    decoded.push((root_entry.entry_id.clone(), checkout, relative, kind));
                }
            }
        }
    }
    // File and byte counts per entry id. Unpieced manifests already hold
    // items; pieced manifests load only the repo entries checkout by
    // checkout from local staging, so one missing piece cannot fail the
    // entries of another checkout.
    let mut counts: std::collections::BTreeMap<String, (Option<u64>, Option<u64>)> =
        std::collections::BTreeMap::new();
    match &authenticated {
        engram_core::commit::AuthenticatedManifest::Unpieced(verified) => {
            for entry in &verified.entries {
                if !entry.entry_id.starts_with("repo/") {
                    continue;
                }
                if decode_repo_entry_id(&entry.entry_id).is_none() {
                    continue;
                }
                let mut bytes: Option<u64> = Some(0);
                for item in &entry.items {
                    bytes = bytes.and_then(|total| total.checked_add(item.raw_len));
                    if bytes.is_none() {
                        break;
                    }
                }
                match bytes {
                    Some(total) => {
                        counts.insert(
                            entry.entry_id.clone(),
                            (Some(entry.items.len() as u64), Some(total)),
                        );
                    }
                    None => {
                        counts.insert(entry.entry_id.clone(), (None, None));
                    }
                }
            }
        }
        engram_core::commit::AuthenticatedManifest::Pieced(_) => {
            let piece_keys = pieced_keys_from_keystore(ks);
            let staging_root = SiblingDirs::from(kf.data_dir().join("staging"));
            let staging_dir = staging_root.root.join(hex16(&row.pub_id));
            let mut by_checkout: std::collections::BTreeMap<
                String,
                std::collections::BTreeSet<String>,
            > = std::collections::BTreeMap::new();
            for (entry_id, checkout, _, _) in &decoded {
                by_checkout
                    .entry(checkout.clone())
                    .or_default()
                    .insert(entry_id.clone());
            }
            for wanted in by_checkout.values() {
                for (entry_id, count) in count_repo_checkout_entries(
                    &authenticated,
                    &piece_keys,
                    &staging_root,
                    &staging_dir,
                    wanted,
                ) {
                    counts.insert(entry_id, count);
                }
            }
            for (entry_id, _, _, _) in &decoded {
                counts.entry(entry_id.clone()).or_insert((None, None));
            }
        }
    }
    // Group decoded entries by checkout for the sorted response shape.
    type GroupedEntry = (String, String, String, Option<u64>, Option<u64>, bool);
    let mut grouped: std::collections::BTreeMap<String, Vec<GroupedEntry>> =
        std::collections::BTreeMap::new();
    for (entry_id, checkout, relative, kind) in decoded {
        let (files, bytes) = counts.get(&entry_id).copied().unwrap_or((None, None));
        let carried = !planned_repo_ids.contains(&entry_id);
        grouped
            .entry(checkout)
            .or_default()
            .push((entry_id, relative, kind, files, bytes, carried));
    }
    let mut repos = Vec::with_capacity(grouped.len());
    let mut total_paths: u64 = 0;
    let mut total_files: Option<u64> = Some(0);
    let mut unknown_paths: u64 = 0;
    for (checkout, mut entries) in grouped {
        entries.sort_by(|left, right| left.1.cmp(&right.1));
        total_paths = total_paths.saturating_add(entries.len() as u64);
        let mut checkout_files: Option<u64> = Some(0);
        let mut checkout_bytes: Option<u64> = Some(0);
        let mut entry_values = Vec::with_capacity(entries.len());
        for (_, relative, kind, files, bytes, carried) in entries {
            match (files, bytes) {
                (Some(file_count), Some(byte_count)) => {
                    checkout_files = checkout_files.and_then(|total| total.checked_add(file_count));
                    checkout_bytes = checkout_bytes.and_then(|total| total.checked_add(byte_count));
                    total_files = total_files.and_then(|total| total.checked_add(file_count));
                }
                _ => {
                    checkout_files = None;
                    checkout_bytes = None;
                    total_files = None;
                    unknown_paths = unknown_paths.saturating_add(1);
                }
            }
            let mut value = serde_json::json!({
                "path": relative,
                "kind": kind,
                "files": files,
                "bytes": bytes,
                "generation": row.device_seq,
                "capturedAt": row.created_at,
            });
            if carried {
                if let Some(object) = value.as_object_mut() {
                    object.insert("carried".to_string(), serde_json::Value::Bool(true));
                }
            }
            entry_values.push(value);
        }
        repos.push(serde_json::json!({
            "checkout": checkout,
            "entries": entry_values,
            "files": checkout_files,
            "bytes": checkout_bytes,
        }));
    }
    let summary = match total_files {
        Some(files) if unknown_paths == 0 => format!(
            "{} repos, {} paths, {} files backed up in generation {}",
            repos.len(),
            total_paths,
            format_thousands(files),
            row.device_seq
        ),
        _ => {
            if total_paths == 0 {
                format!(
                    "0 repos, 0 paths backed up in generation {}",
                    row.device_seq
                )
            } else {
                format!(
                    "{} repos, {} paths backed up in generation {} (file counts unavailable for {} paths)",
                    repos.len(),
                    total_paths,
                    row.device_seq,
                    unknown_paths
                )
            }
        }
    };
    (repos, summary)
}

/// Refresh the carried flags of cached repo rows against current discovery.
///
/// The expensive manifest and piece reads stay cached per generation. The
/// carried mark is a cheap set lookup: entries absent from the current plan
/// are marked carried without reopening the manifest when discovery changes
/// but the newest generation has not.
pub(crate) fn apply_repo_carried_flags(
    repos: &mut [serde_json::Value],
    planned_repo_ids: &std::collections::BTreeSet<String>,
) {
    for repo in repos.iter_mut() {
        let checkout = repo["checkout"].as_str().unwrap_or_default().to_string();
        let Some(entries) = repo
            .get_mut("entries")
            .and_then(|value| value.as_array_mut())
        else {
            continue;
        };
        for entry in entries.iter_mut() {
            let path = entry["path"].as_str().unwrap_or_default();
            let kind = entry["kind"].as_str().unwrap_or_default();
            let entry_id = if kind == "file" {
                repos::file_entry_id(std::path::Path::new(&checkout), path)
            } else {
                repos::entry_id(std::path::Path::new(&checkout), path)
            };
            let carried = !planned_repo_ids.contains(&entry_id);
            if let Some(object) = entry.as_object_mut() {
                if carried {
                    object.insert("carried".to_string(), serde_json::Value::Bool(true));
                } else {
                    object.remove("carried");
                }
            }
        }
    }
}

pub(crate) fn published_manifest_coverage_for_entries(
    row: &engram_store::GenerationRow,
    entries: &[engram_core::commit::Entry],
) -> Result<Vec<serde_json::Value>, String> {
    let mut coverage = Vec::with_capacity(entries.len());
    for entry in entries {
        // Match entry_churn's accounting: one row owns each distinct manifest
        // object reference once, and its byte figure is the referenced object's
        // recorded raw length rather than a local staging-file measurement.
        let mut objects = std::collections::BTreeSet::new();
        for item in &entry.items {
            for data in &item.data {
                let object = match data {
                    engram_core::commit::DataRef::Whole { obj } => obj,
                    engram_core::commit::DataRef::Slice { slab, .. } => slab,
                };
                objects.insert((object.object_id, object.raw_len));
            }
        }
        let bytes = objects.iter().try_fold(0u64, |total, (_, length)| {
            total.checked_add(*length).ok_or_else(|| {
                format!("manifest byte total overflows for entry {}", entry.entry_id)
            })
        })?;
        let (new_objects, new_bytes) = match row
            .entry_new
            .as_ref()
            .and_then(|entry_new| entry_new.get(&entry.entry_id))
        {
            Some(item) => (json!(item.new_objects), json!(item.new_bytes)),
            None => (serde_json::Value::Null, serde_json::Value::Null),
        };
        coverage.push(json!({
            "entryId": entry.entry_id,
            "objects": objects.len(),
            "bytes": bytes,
            "newObjects": new_objects,
            "newBytes": new_bytes,
        }));
    }
    coverage.sort_by(|left, right| left["entryId"].as_str().cmp(&right["entryId"].as_str()));
    Ok(coverage)
}

pub(crate) fn published_manifest_coverage(
    row: &engram_store::GenerationRow,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    target: Option<&cloud::CloudTarget>,
) -> Result<Vec<serde_json::Value>, String> {
    let manifest_path = kf
        .data_dir()
        .join("staging")
        .join(hex16(&row.pub_id))
        .join(hex16(&row.manifest_object_id));
    let staging_root = kf.data_dir().join("staging");
    let staging_dir = staging_root.join(hex16(&row.pub_id));
    let siblings = SiblingDirs::from(staging_root);
    let mut fetch_piece = |object_id| {
        if let Some(wire) = siblings.read_optional(Some(&staging_dir), &hex16(&object_id))? {
            return Ok(Some(wire));
        }
        target
            .map(|cloud| {
                cloud
                    .get_object(
                        &object_id,
                        cloud::object_read_metrics::ObjectReadCaller::Browse,
                    )
                    .map_err(|error| format!("cloud read failed: {error:?}"))
            })
            .unwrap_or(Ok(None))
    };
    let local = std::fs::read(&manifest_path)
        .map_err(|error| {
            format!(
                "reading local manifest {}: {error}",
                manifest_path.display()
            )
        })
        .and_then(|wire| decode_generation_manifest_at(row, ks, &wire, target, &mut fetch_piece));
    let entries = match local {
        Ok(entries) => entries,
        Err(local_error) => {
            let cloud = target.ok_or_else(|| {
                format!("{local_error}; cloud manifest read is unavailable without a worker target")
            })?;
            let wire = cloud
                .get_object(
                    &row.manifest_object_id,
                    cloud::object_read_metrics::ObjectReadCaller::Browse,
                )
                .map_err(|error| format!("{local_error}; reading cloud manifest: {error:?}"))?
                .ok_or_else(|| format!("{local_error}; cloud manifest object was not found"))?;
            decode_generation_manifest_at(row, ks, &wire, Some(cloud), &mut fetch_piece)
                .map_err(|error| format!("{local_error}; cloud manifest is undecodable: {error}"))?
        }
    };

    published_manifest_coverage_for_entries(row, &entries)
}

/// Module state served over the wire. The store opens from the
/// HELLO_ACK's resolved descriptor (managed storage, fleet pattern);
/// absent managed storage the module serves status without
/// persistence (still honest — store presence is itself reported).
/// The keystore holds enrollment (device keys, BMKs) in a 0600 file
/// outside every catalog root.
/// One cached repo listing for `backup.status`, keyed by the newest
/// generation identity. The manifest root plus the small index pieces that
/// hold repo file metadata are read once per generation; later status calls
/// reuse the cached rows while the generation identity is unchanged. A
/// listing whose file counts were unreadable is retried at most once per
/// ten minutes, in case staging holds the pieces again.
#[derive(Clone)]
pub(crate) struct RepoListingCache {
    pub(crate) device_seq: u64,
    pub(crate) manifest_object_id: [u8; 16],
    pub(crate) repos: Vec<serde_json::Value>,
    pub(crate) summary: String,
    pub(crate) has_nulls: bool,
    pub(crate) read_error: Option<String>,
    pub(crate) computed_at: std::time::Instant,
}

/// How long a listing with unreadable counts stays cached before one retry.
/// Ten minutes avoids re-reading the manifest on every status call while
/// allowing a retry if the missing pieces reappear.
pub(crate) const REPO_LISTING_NULL_RETRY: std::time::Duration =
    std::time::Duration::from_secs(10 * 60);

impl EngramState {
    /// Cached readable repo listing for `backup.status`.
    ///
    /// The manifest root is opened and verified and the repo index pieces are
    /// decrypted once per newest generation identity (device sequence plus
    /// manifest object id). Later status calls reuse the cached rows while the
    /// identity is unchanged. A listing with unreadable counts is recomputed
    /// once the cached rows are older than ten minutes, in case staging holds
    /// the pieces again; a complete listing never recomputes until the
    /// generation changes.
    pub(crate) fn cached_repo_backup_repos(
        &self,
        row: Option<&engram_store::GenerationRow>,
        kf: Option<&keystore::KeystoreFile>,
        ks: Option<&keystore::Keystore>,
        planned_repo_ids: &std::collections::BTreeSet<String>,
        read_errors: &mut Vec<String>,
    ) -> (Vec<serde_json::Value>, String) {
        let (Some(row), Some(_), Some(_)) = (row, kf, ks) else {
            return repo_backup_repos(row, kf, ks, planned_repo_ids, read_errors);
        };
        if let Some(cached) = self
            .repo_listing_cache
            .lock()
            .map(|cache| cache.clone())
            .unwrap_or(None)
        {
            let same_generation = cached.device_seq == row.device_seq
                && cached.manifest_object_id == row.manifest_object_id;
            if same_generation {
                let nulls_fresh =
                    cached.has_nulls && cached.computed_at.elapsed() < REPO_LISTING_NULL_RETRY;
                if !cached.has_nulls || nulls_fresh {
                    if let Some(error) = cached.read_error.clone() {
                        read_errors.push(error);
                    }
                    let mut repos = cached.repos.clone();
                    apply_repo_carried_flags(&mut repos, planned_repo_ids);
                    return (repos, cached.summary.clone());
                }
            }
        }
        let errors_before = read_errors.len();
        let (repos, summary) = repo_backup_repos(Some(row), kf, ks, planned_repo_ids, read_errors);
        let read_error = if read_errors.len() > errors_before {
            read_errors.last().cloned()
        } else {
            None
        };
        let has_nulls = read_error.is_some() || repos.iter().any(|repo| repo["files"].is_null());
        if let Ok(mut slot) = self.repo_listing_cache.lock() {
            *slot = Some(RepoListingCache {
                device_seq: row.device_seq,
                manifest_object_id: row.manifest_object_id,
                repos: repos.clone(),
                summary: summary.clone(),
                has_nulls,
                read_error,
                computed_at: std::time::Instant::now(),
            });
        }
        #[cfg(test)]
        self.repo_piece_decode_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (repos, summary)
    }
}
