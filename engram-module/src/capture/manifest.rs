use super::published_base::{Contents, Unreadable};
use crate::*;

/// `decode_generation_manifest_at` with no cloud: a signer outside the current
/// roster is refused rather than checked against the control chain.
/// `fetch_piece` supplies index pieces according to the caller's source
/// policy; it is never called for unpieced roots.
pub(crate) fn decode_generation_manifest(
    row: &engram_store::GenerationRow,
    ks: &keystore::Keystore,
    wire: &[u8],
    fetch_piece: &mut dyn FnMut([u8; 16]) -> Result<Option<Vec<u8>>, String>,
) -> Result<Vec<engram_core::commit::Entry>, String> {
    decode_generation_manifest_at(row, ks, wire, None, fetch_piece)
}

/// Open and authenticate a generation's manifest against the CommitRef its
/// ledger row records. `target` supplies the control chain only when the
/// signer is outside the current roster; with no target that case is refused.
pub(crate) fn decode_generation_manifest_at(
    row: &engram_store::GenerationRow,
    ks: &keystore::Keystore,
    wire: &[u8],
    target: Option<&cloud::CloudTarget>,
    fetch_piece: &mut dyn FnMut([u8; 16]) -> Result<Option<Vec<u8>>, String>,
) -> Result<Vec<engram_core::commit::Entry>, String> {
    decode_generation_manifest_with_chain(
        row,
        ks,
        wire,
        &|| {
            target
                .map(|target| {
                    target
                        .get_chain(&ks.account_id, 0)
                        .map_err(|error| format!("reading the control chain: {error:?}"))
                })
                .transpose()
        },
        fetch_piece,
        engram_core::commit::Selection::All,
    )
}

/// Open and authenticate a generation's manifest the way restore does, for
/// either body format: the current roster (and this device's own key) first,
/// then, only for a signer outside it, the historical roster at the manifest's
/// control head from the verified chain `chain_wires` returns. A manifest
/// signed by a device since revoked or rotated away therefore still opens,
/// while a signer no roster ever authorized is refused. `chain_wires` is
/// called at most once and returns `Ok(None)` when no chain is available,
/// which refuses that case. The caller chooses the entries and piece source;
/// unpieced roots never call `fetch_piece`.
pub(crate) fn decode_generation_manifest_with_chain(
    row: &engram_store::GenerationRow,
    ks: &keystore::Keystore,
    wire: &[u8],
    chain_wires: &dyn Fn() -> Result<Option<Vec<Vec<u8>>>, String>,
    fetch_piece: &mut dyn FnMut([u8; 16]) -> Result<Option<Vec<u8>>, String>,
    selection: engram_core::commit::Selection,
) -> Result<Vec<engram_core::commit::Entry>, String> {
    let authenticated = authenticate_generation_manifest(row, ks, wire, chain_wires)?;
    let piece_keys = pieced_keys_from_keystore(ks);
    engram_core::commit::load_entries(authenticated, &piece_keys, fetch_piece, selection)
        .map(|loaded| loaded.entries)
        .map_err(|error| format!("loading entries: {error}"))
}

/// The part of `decode_generation_manifest_with_chain` that needs no pieces.
fn authenticate_generation_manifest(
    row: &engram_store::GenerationRow,
    ks: &keystore::Keystore,
    wire: &[u8],
    chain_wires: &dyn Fn() -> Result<Option<Vec<Vec<u8>>>, String>,
) -> Result<engram_core::commit::AuthenticatedManifest, String> {
    let plaintext = open_generation_manifest(row, ks, wire)?;
    let verifier = VerifierCell::new();
    let authenticated = verify_root_with_available_chain(
        row.manifest_object_id,
        &plaintext,
        &generation_commit_ref(row),
        cached_verifier(&verifier, || {
            chain_wires()
                .map_err(|detail| ("cloud_unreachable".to_string(), detail))?
                .map(|wires| manifest_verifier(&decode_verified_chain(&wires)?))
                .transpose()
        })
        .map_err(|(code, detail)| format!("verifying manifest [{code}]: {detail}"))?,
        ks,
    )
    .map_err(|(code, detail)| format!("verifying manifest [{code}]: {detail}"))?;
    Ok(authenticated)
}

/// Decrypt a backup's manifest, without checking who signed it.
pub(crate) fn open_generation_manifest(
    row: &engram_store::GenerationRow,
    ks: &keystore::Keystore,
    wire: &[u8],
) -> Result<Vec<u8>, String> {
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
    engram_core::envelope::open(&bmk, &context, wire)
        .map_err(|error| format!("opening manifest envelope: {error:?}"))
}

pub(crate) fn local_generation_manifest_entries(
    row: &engram_store::GenerationRow,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
) -> Result<Vec<engram_core::commit::Entry>, String> {
    let manifest_path = kf.data_dir().join("staging").join(hex16(&row.pub_id));
    let manifest_path = manifest_path.join(hex16(&row.manifest_object_id));
    let wire = std::fs::read(&manifest_path).map_err(|error| {
        format!(
            "reading local manifest {}: {error}",
            manifest_path.display()
        )
    })?;
    let staging_root = SiblingDirs::from(kf.data_dir().join("staging"));
    let staging_dir = staging_root.root.join(hex16(&row.pub_id));
    let mut fetch_piece =
        |object_id| staging_root.read_optional(Some(&staging_dir), &hex16(&object_id));
    decode_generation_manifest(row, ks, &wire, &mut fetch_piece)
}

/// When a backup read each of its entries, in Unix microseconds, from the copy of
/// its signed contents list on this computer.
pub(crate) fn local_generation_read_times(
    row: &engram_store::GenerationRow,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
) -> Result<std::collections::BTreeMap<String, u64>, String> {
    let staging_dir = kf.data_dir().join("staging").join(hex16(&row.pub_id));
    let wire = std::fs::read(staging_dir.join(hex16(&row.manifest_object_id)))
        .map_err(|error| format!("reading the local manifest: {error}"))?;
    authenticate_generation_manifest(row, ks, &wire, &|| Ok(None)).map(|root| root.read_times())
}

pub(crate) fn manifest_object_count_from_entries(entries: &[engram_core::commit::Entry]) -> u64 {
    // Publishing costs one claim/PUT/finalize cycle per distinct payload
    // object. Multiple PageDb runs can name one slab, so counting DataRefs
    // would overstate the denominator after sparse churn.
    let mut object_ids = std::collections::BTreeSet::new();
    for entry in entries {
        for item in &entry.items {
            for data in &item.data {
                let object_id = match data {
                    engram_core::commit::DataRef::Whole { obj } => obj.object_id,
                    engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
                };
                object_ids.insert(object_id);
            }
        }
    }
    object_ids.len() as u64
}

pub(crate) fn manifest_object_count(
    row: &engram_store::GenerationRow,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
) -> Option<u64> {
    // `None` renders as an unknown denominator in the saturation status: the
    // staged manifest is routinely gone once its staging is swept, and a
    // manifest that fails to verify gives no count worth reporting either.
    let entries = local_generation_manifest_entries(row, kf, ks).ok()?;
    Some(manifest_object_count_from_entries(&entries))
}

/// Said of an entry that is left out and has no copy to stand in for it. Health
/// tells the two cases apart by this text (`source_ever_captured`).
pub(crate) const NEVER_BACKED_UP: &str = "no earlier generation holds a copy of it, so it has \
                                          never been backed up yet";

/// Entries reused from the generation the new capture builds on, without
/// opening their source paths.
#[derive(Default)]
pub(crate) struct CarriedModules {
    /// The generation the entries were read from; `None` when there was none.
    pub(crate) from_generation: Option<u64>,
    /// Entry id -> (module id, the entry's staged items, unchanged).
    pub(crate) entries:
        std::collections::BTreeMap<String, (String, Vec<engram_core::staging::StagedItem>)>,
    /// Folder with a rejected list -> the other module that this list names. The
    /// folder can be that module's own one under a new name.
    pub(crate) claimed: std::collections::BTreeMap<String, String>,
    /// Entry id -> why its copy in that generation can't be taken over.
    pub(crate) unreadable: std::collections::BTreeMap<String, String>,
    pub(crate) earlier_settings: Vec<engram_core::staging::StagedItem>,
}

impl CarriedModules {
    /// Note which entries that `is_needed` picks can't be taken over from `base`.
    fn note_unreadable(&mut self, base: &CarryBase, is_needed: impl Fn(&str) -> bool) {
        for entry_id in base.unreadable.keys().filter(|id| is_needed(id)) {
            if let Some(why) = base.why_unreadable(entry_id) {
                self.unreadable.insert(entry_id.clone(), why);
            }
        }
    }

    /// With the entries of the module that the list in this folder names.
    pub(crate) fn entry_ids_of(&self, module_id: &str) -> Vec<&str> {
        let claimed = self.claimed.get(module_id);
        self.entries
            .iter()
            .filter(|(_, (owner, _))| owner == module_id || Some(owner) == claimed)
            .map(|(entry_id, _)| entry_id.as_str())
            .collect()
    }

    /// One generation skip row per rejected module, so the generation ledger
    /// says which modules were not captured, why, and what stands in for them.
    /// The row is keyed by module id: a rejected descriptor names no entries.
    pub(crate) fn skips(
        &self,
        rejected: &[(String, String)],
    ) -> Vec<engram_store::GenerationCaptureSkip> {
        rejected
            .iter()
            .map(|(module_id, error)| {
                let entry_ids = self.entry_ids_of(module_id);
                let names = [Some(module_id), self.claimed.get(module_id)];
                let prefixes = names.map(|name| name.map(|name| format!("{name}/")));
                let is_of_module = |id: &str| {
                    prefixes
                        .iter()
                        .flatten()
                        .any(|prefix| id.starts_with(prefix))
                };
                let unreadable = self
                    .unreadable
                    .iter()
                    .filter(|(entry_id, _)| is_of_module(entry_id))
                    .map(|(entry_id, why)| format!("; {entry_id} is missing, because {why}"))
                    .collect::<String>();
                let carried = match (self.from_generation, entry_ids.is_empty()) {
                    (Some(generation), true) if !unreadable.is_empty() => {
                        format!("no entry could be carried from generation {generation}")
                    }
                    (Some(generation), false) => format!(
                        "carried {} entries unchanged from generation {generation}: {}",
                        entry_ids.len(),
                        entry_ids.join(", ")
                    ),
                    (Some(generation), true) => {
                        let claimed = self
                            .claimed
                            .get(module_id)
                            .map(|claimed| format!(" or '{claimed}/...'"))
                            .unwrap_or_default();
                        format!(
                            "generation {generation} holds no entries named \
                             '{module_id}/...'{claimed}, so this generation has none for the \
                             module"
                        )
                    }
                    (None, _) => "no earlier generation to carry entries from, so this \
                                  generation has none for the module"
                        .to_string(),
                };
                engram_store::GenerationCaptureSkip {
                    entry_id: module_id.clone(),
                    repo_limit: None,
                    cause: engram_store::GenerationCaptureSkipCause::DescriptorRejected,
                    reason: format!("{error}; {carried}{unreadable}"),
                }
            })
            .collect()
    }

    /// One generation skip row per portable entry whose source was absent, so
    /// the ledger says which entry was not captured, where its source was
    /// expected, and whether its last good copy stands in for it.
    pub(crate) fn absent_skips(
        &self,
        absent: &[AbsentPortableSource],
    ) -> Vec<engram_store::GenerationCaptureSkip> {
        absent
            .iter()
            .map(|source| {
                let carried = match (
                    self.from_generation,
                    self.entries.contains_key(&source.entry_id),
                ) {
                    _ if self.unreadable.contains_key(&source.entry_id) => format!(
                        "this generation has none, because {}",
                        self.unreadable[&source.entry_id]
                    ),
                    (Some(generation), true) => {
                        format!("carried unchanged from generation {generation}")
                    }
                    (Some(generation), false) => format!(
                        "generation {generation} holds no copy of it, so this generation has none"
                    ),
                    (None, _) => "no earlier generation holds a copy of it, so this generation \
                                  has none"
                        .to_string(),
                };
                engram_store::GenerationCaptureSkip {
                    entry_id: source.entry_id.clone(),
                    repo_limit: None,
                    cause: engram_store::GenerationCaptureSkipCause::PortableSourceAbsent,
                    reason: format!(
                        "portable source of module {} is absent at {}; {carried}",
                        source.module_id,
                        source.path.display()
                    ),
                }
            })
            .collect()
    }
}

/// The generation a capture carries entries forward from: its device
/// sequence number, the key epoch its staged objects were sealed under, and
/// its journal.
pub(crate) struct CarryBase {
    pub(crate) generation: u64,
    pub(crate) key_epoch: u32,
    pub(crate) journal: engram_core::staging::Journal,
    /// Entries of that generation that can't be taken over, and why. Empty if the
    /// journal was read from staging.
    pub(crate) unreadable: std::collections::BTreeMap<String, String>,
}

impl CarryBase {
    pub(crate) fn why_unreadable(&self, entry_id: &str) -> Option<String> {
        let reason = self.unreadable.get(entry_id)?;
        Some(format!(
            "its copy in generation {} could not be read: {reason}",
            self.generation
        ))
    }

    pub(super) fn repo_object_counts(&self) -> std::collections::BTreeMap<String, u64> {
        self.journal
            .entries
            .iter()
            .filter(|(id, _)| id.starts_with("repo/"))
            .map(|(id, items)| {
                let objects = engram_core::staging::entry_closure(items)
                    .map(|reference| reference.object_id)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len() as u64;
                (id.clone(), objects)
            })
            .collect()
    }
}

/// When the data of the entries that a capture takes over from an earlier backup
/// was read. The new backup would otherwise claim to have read it itself, and on
/// another computer nobody could see that such an entry is older than the rest.
pub(crate) struct CarriedTimes<'a> {
    published: &'a PublishedBase<'a>,
    /// The backup that every such entry of this capture comes from.
    base: Option<engram_store::GenerationRow>,
    /// The times in that backup's signed root, read when the first is needed.
    read: std::cell::OnceCell<std::collections::BTreeMap<String, u64>>,
    /// Whether the log already says that they couldn't be read.
    logged: &'a std::cell::Cell<bool>,
}

impl<'a> CarriedTimes<'a> {
    pub(crate) fn new(
        store: &engram_store::EngramStore,
        ks: &keystore::Keystore,
        published: &'a PublishedBase<'a>,
        logged: &'a std::cell::Cell<bool>,
    ) -> Result<Self, (String, String)> {
        Ok(Self {
            published,
            base: carry_base_row(store, ks, published)?,
            read: Default::default(),
            logged,
        })
    }

    /// In Unix microseconds. An entry that was itself taken over keeps its time.
    /// Without a readable root, this is when the earlier backup was captured. The
    /// time can be in the future if the clock was put back since; the new backup
    /// then signs its own time instead. `None` without an earlier backup.
    pub(crate) fn of(&self, entry_id: &str) -> Option<u64> {
        let base = self.base.as_ref()?;
        let captured = base.created_at.saturating_mul(1_000_000);
        Some(self.signed(base).get(entry_id).copied().unwrap_or(captured))
    }

    /// When `row` read this entry, if `row` is the earlier backup and its signed
    /// root says so.
    pub(crate) fn signed_time(
        &self,
        row: &engram_store::GenerationRow,
        entry_id: &str,
    ) -> Option<u64> {
        let base = self.base.as_ref()?;
        (base.pub_id == row.pub_id).then(|| self.signed(base).get(entry_id).copied())?
    }

    /// The times in the signed root of the earlier backup; empty if it can't be read.
    fn signed(
        &self,
        base: &engram_store::GenerationRow,
    ) -> &std::collections::BTreeMap<String, u64> {
        self.read.get_or_init(|| {
            self.published
                .root(base)
                .map(|root| root.read_times())
                .unwrap_or_else(|error| {
                    if !self.logged.replace(true) {
                        tracing::warn!(
                            generation_ref = base.device_seq,
                            error = %error.reason,
                            "the age of data taken over from the previous backup is only \
                            estimated, because that backup's contents list could not be read"
                        );
                    }
                    Default::default()
                })
        })
    }

    pub(crate) fn note(&self, journal: &mut engram_core::staging::Journal, entry_id: &str) {
        if let Some(read_at) = self.of(entry_id) {
            journal.carried_read_at.insert(entry_id.to_owned(), read_at);
        }
    }
}

/// The backup that a capture takes entries over from (see `carry_base_journal`).
fn carry_base_row(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    published: &PublishedBase<'_>,
) -> Result<Option<engram_store::GenerationRow>, (String, String)> {
    match published.row {
        Some(row) => Ok(Some(row.clone())),
        None if ks.builds_on_staging() => store.generation(None).map_err(|error| {
            (
                "store_unreadable".to_string(),
                format!(
                    "cannot read the newest local generation to carry entries forward: {error:?}"
                ),
            )
        }),
        None => Ok(None),
    }
}

/// A portable entry of a valid module whose declared source does not exist
/// at capture time (for example a folder the module has not created yet).
pub(crate) struct AbsentPortableSource {
    pub(crate) module_id: String,
    pub(crate) entry_id: String,
    pub(crate) path: std::path::PathBuf,
    /// Its last copy only gets the room that everything else leaves.
    pub(crate) filled_by_people: bool,
}

/// The entries of `module_id` in `base`, ready to be published again by a
/// generation that did not capture the module.
///
/// Ownership is read from the entry id: the descriptor convention prefixes
/// every entry id with its module id and a slash, and the staged journal
/// records no other owner. An entry that breaks the convention cannot be
/// attributed and is not carried.
///
/// The items keep every object they named, including a database's whole
/// page-map chain and slabs in `closure_only`, so publication declares the
/// same closure as before. Objects the base capture sealed itself are marked as
/// already stored rather than staged by this capture, under the epoch they were
/// sealed with: they live in the base generation's staging directory and, once
/// published, in the cloud, never in the new generation's staging directory.
pub(crate) fn carried_module_entries(
    base: &engram_core::staging::Journal,
    base_key_epoch: u32,
    module_id: &str,
) -> std::collections::BTreeMap<String, Vec<engram_core::staging::StagedItem>> {
    let prefix = format!("{module_id}/");
    base.entries
        .iter()
        .filter(|(entry_id, _)| entry_id.starts_with(&prefix))
        .map(|(entry_id, items)| (entry_id.clone(), carried_items(items, base_key_epoch)))
        .collect()
}

/// One entry's staged items, re-published unchanged by a later generation:
/// every object the base capture sealed itself is marked as already stored,
/// under the epoch it was sealed with (see `carried_module_entries`).
pub(crate) fn carried_items(
    items: &[engram_core::staging::StagedItem],
    base_key_epoch: u32,
) -> Vec<engram_core::staging::StagedItem> {
    let mut items = items.to_vec();
    for item in &mut items {
        for reference in item.chunks.iter_mut().chain(item.closure_only.iter_mut()) {
            if reference.staged_locally {
                reference.staged_locally = false;
                reference.key_epoch = base_key_epoch;
            }
        }
    }
    items
}

pub(crate) fn validate_capture_entry_ids<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), (String, String)> {
    let entry_owners = entries.into_iter().collect::<Vec<_>>();
    engram_core::restore::validate_restore_entry_ids(
        entry_owners.iter().map(|(entry_id, _)| *entry_id),
    )
    .map_err(|error| match error {
        engram_core::restore::RestoreError::InvalidEntryId(entry_id) => (
            "capture_failed".to_string(),
            format!(
                "catalog entry_id '{entry_id}' cannot derive a canonical restore filesystem key"
            ),
        ),
        engram_core::restore::RestoreError::EntryKeyCollision { key, first, second } => {
            let mut first_module = None;
            let mut second_module = None;
            for &(candidate, module_id) in &entry_owners {
                if first_module.is_none() && candidate == first.as_str() {
                    first_module = Some(module_id);
                    continue;
                }
                if second_module.is_none() && candidate == second.as_str() {
                    second_module = Some(module_id);
                }
            }
            (
                "capture_failed".to_string(),
                format!(
                    "catalog entry_ids '{first}' from module '{}' and '{second}' from module '{}' \
                     share restore filesystem key '{key}'; refusing an ambiguous fleet capture",
                    first_module.unwrap_or("unknown"),
                    second_module.unwrap_or("unknown"),
                ),
            )
        }
        error => (
            "capture_failed".to_string(),
            format!("restore entry ID validation failed unexpectedly: {error:?}"),
        ),
    })
}

/// Whether a declared database entry names a file with no content.
///
/// Reported, never refused. Size is used deliberately: opening a WAL database
/// read-only can create its `-wal` companion, so this status path must not open
/// the database and change what capture later observes. `None` means the entry
/// has no single database file or its size cannot be measured.
pub(crate) fn declared_store_is_empty(
    data_dir: &std::path::Path,
    entry: &engram_core::catalog::PlannedEntry,
) -> Option<bool> {
    use engram_core::catalog::CaptureMechanism;
    if !matches!(
        entry.mechanism,
        CaptureMechanism::WholeDb | CaptureMechanism::PageDb
    ) {
        return None;
    }
    let path = data_dir.join(&entry.rel_path);
    let metadata = std::fs::metadata(&path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    Some(metadata.len() == 0)
}

/// Keys for opening index pieces: one base key per epoch named by piece rows.
pub(crate) fn pieced_keys_from_keystore(ks: &keystore::Keystore) -> engram_core::commit::PieceKeys {
    engram_core::commit::PieceKeys::from_bmks(ks.account_id, ks.keyset_id, &ks.bmks)
}

/// Authenticate either manifest body and return its authenticated root.
pub(crate) fn verify_root_with_available_chain(
    object_id: [u8; 16],
    plaintext: &[u8],
    expected: &engram_core::commit::CommitRef,
    verifier: Option<&ManifestVerifier>,
    ks: &keystore::Keystore,
) -> Result<engram_core::commit::AuthenticatedManifest, (String, String)> {
    verify_root_with_available_chain_typed(object_id, plaintext, expected, verifier, ks)
        .map_err(|error| manifest_root_verification_refusal(error, verifier.is_some()))
}

pub(crate) fn verify_root_with_available_chain_typed(
    object_id: [u8; 16],
    plaintext: &[u8],
    expected: &engram_core::commit::CommitRef,
    verifier: Option<&ManifestVerifier>,
    ks: &keystore::Keystore,
) -> Result<engram_core::commit::AuthenticatedManifest, engram_core::commit::ManifestResolveError> {
    match verifier {
        Some(verifier) => verifier.verify_root_object(object_id, plaintext, expected, None),
        None => {
            let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            let mut roster_keys = vec![own_key.verifying_key()];
            roster_keys.extend(
                ks.roster_devices
                    .iter()
                    .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
            );
            engram_core::commit::verify_manifest_root_object(
                object_id,
                plaintext,
                expected,
                None,
                &roster_keys,
            )
        }
    }
}

pub(crate) fn manifest_root_verification_refusal(
    error: engram_core::commit::ManifestResolveError,
    has_verifier: bool,
) -> (String, String) {
    match error {
        engram_core::commit::ManifestResolveError::UnauthorizedSignature if !has_verifier => (
            "authorization_unavailable_offline".into(),
            "manifest signer is not in the current roster; connect to the cloud to verify its historical authorization".into(),
        ),
        error => (
            "object_corrupt".into(),
            format!("manifest resolver: {error}"),
        ),
    }
}

/// A signer known locally does not need a history read. For a signer absent
/// from the local roster, share one verified chain across reads of the base.
pub(crate) fn verify_capture_base_root(
    object_id: [u8; 16],
    plaintext: &[u8],
    expected: &engram_core::commit::CommitRef,
    ks: &keystore::Keystore,
    target: Option<&cloud::CloudTarget>,
    verifier: &VerifierCell,
) -> Result<engram_core::commit::AuthenticatedManifest, (String, String)> {
    match verify_root_with_available_chain(object_id, plaintext, expected, None, ks) {
        Err((code, _)) if code == "authorization_unavailable_offline" && target.is_some() => {
            let verifier = cached_verifier(verifier, || {
                fetch_capture_manifest_verifier(target, &ks.account_id)
            })?;
            verify_root_with_available_chain(object_id, plaintext, expected, verifier, ks)
        }
        other => other,
    }
}

/// Read one staged file, distinguishing absence from other I/O failures.
pub(crate) fn read_staged_file_optional(path: &std::path::Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(wire) => Ok(Some(wire)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "staged read failed for {}: {error}",
            path.display()
        )),
    }
}

/// Refused ids cannot be reused even when the plaintext piece still matches.
pub(crate) fn exclude_refused_piece_rows(
    rows: &mut std::collections::BTreeMap<[u8; 32], engram_core::commit::ObjRef>,
    excluded: &[[u8; 16]],
) {
    rows.retain(|_, row| !excluded.contains(&row.object_id));
}

/// Piece rows of the newest published generation keyed by piece digest.
/// An unpieced base, a missing key, an unreadable wire or a base that does
/// not authenticate yields no rows, so the capture seals every piece fresh.
pub(crate) fn base_piece_reuse_map(
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    base: &engram_store::GenerationRow,
    cloud: Option<&cloud::CloudTarget>,
    verifier: &VerifierCell,
) -> std::collections::BTreeMap<[u8; 32], engram_core::commit::ObjRef> {
    let staging_path = kf
        .data_dir()
        .join("staging")
        .join(hex16(&base.pub_id))
        .join(hex16(&base.manifest_object_id));
    let wire = match std::fs::read(&staging_path) {
        Ok(wire) => Some(wire),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => match cloud {
            Some(target) => match target.get_object(
                &base.manifest_object_id,
                cloud::object_read_metrics::ObjectReadCaller::Capture,
            ) {
                Ok(wire) => wire,
                Err(error) => {
                    tracing::warn!(
                        reason = "cloud_read_failed",
                        error = ?error,
                        "no part of the previous backup's contents list is reused; all of it is \
                        written again"
                    );
                    return Default::default();
                }
            },
            None => return Default::default(),
        },
        Err(error) => {
            tracing::warn!(
                reason = "local_read_failed",
                error = %error,
                "no part of the previous backup's contents list is reused; all of it is written \
                again"
            );
            return Default::default();
        }
    };
    let Some(wire) = wire else {
        return Default::default();
    };
    let Some(bmk) = ks.bmk_for_epoch(base.key_epoch) else {
        tracing::warn!(
            reason = "key_missing",
            "no part of the previous backup's contents list is reused; all of it is written again"
        );
        return Default::default();
    };
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: base.manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: base.key_epoch,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let plaintext = match engram_core::envelope::open(&bmk, &context, &wire) {
        Ok(plaintext) => plaintext,
        Err(error) => {
            tracing::warn!(
                reason = "not_decrypted",
                error = ?error,
                "no part of the previous backup's contents list is reused; all of it is written \
                again"
            );
            return Default::default();
        }
    };
    let expected = generation_commit_ref(base);
    let authenticated = match verify_capture_base_root(
        base.manifest_object_id,
        &plaintext,
        &expected,
        ks,
        cloud,
        verifier,
    ) {
        Ok(authenticated) => authenticated,
        Err((code, detail)) => {
            tracing::warn!(
                reason = "not_verified",
                code = %code,
                error = %detail,
                "no part of the previous backup's contents list is reused; all of it is written \
                again"
            );
            return Default::default();
        }
    };
    match authenticated {
        engram_core::commit::AuthenticatedManifest::Pieced(authenticated) => authenticated
            .root
            .pieces
            .into_iter()
            .map(|row| (row.digest, row))
            .collect(),
        engram_core::commit::AuthenticatedManifest::Unpieced(_) => Default::default(),
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_JOURNAL_RESUME_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static TEST_JOURNAL_RESUME_ONLY: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

impl EngramState {
    pub(crate) fn resume_generation_journal(
        &self,
        row: &engram_store::GenerationRow,
        ks: &keystore::Keystore,
    ) -> Result<
        (
            engram_core::staging::Journal,
            engram_core::staging::JournalSizes,
        ),
        String,
    > {
        let bmk = ks
            .bmk_for_epoch(row.key_epoch)
            .ok_or_else(|| format!("generation {} key epoch is unavailable", row.device_seq))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or_else(|| "keystore is unavailable".to_string())?;
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            // Resume does not chunk, so it never consults the chunker key.
            chunker_bmk_epoch0: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: row.key_epoch,
            dir: kf.data_dir().join("staging").join(hex16(&row.pub_id)),
        };
        #[cfg(test)]
        if TEST_JOURNAL_RESUME_ONLY.with(|seq| seq.get().is_none_or(|seq| seq == row.device_seq)) {
            TEST_JOURNAL_RESUME_COUNT.with(|count| count.set(count.get() + 1));
        }
        staging
            .resume_with_sizes()
            .map_err(|error| format!("latest staging journal is unavailable: {error:?}"))
    }

    /// Collect the last good entries of every set-aside module, and the last
    /// good copy of every portable entry whose source is absent, from the
    /// generation this capture builds on. `claimed` holds the modules that
    /// rejected lists in other folders name, by folder. Their entries are
    /// carried as well: after a rename of its folder, a module's entries still
    /// have the old name.
    ///
    /// That generation is the one whose objects the new generation may
    /// reference: on a cloud device the newest PUBLISHED generation (its
    /// objects are live in the cloud, so the new publication pins them), on a
    /// local-only device the newest local generation (its objects are in local
    /// staging). A cloud device that has never published carries nothing: the
    /// objects of an unpublished generation exist only in its own staging
    /// directory, which a later publication would not upload.
    ///
    /// If the journal of an uploaded base is gone, its entries come from the
    /// cloud. If the page map of one database can't be read there, only that one is
    /// left out, and the skip says so; the cloud keeps the last backup that has it.
    /// A base generation that cannot be read at all refuses the capture.
    /// Proceeding would publish a generation without the module's data, and
    /// retention would then age out the generations that still hold it while
    /// every surface reported the module as carried.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn carry_forward_set_aside_modules(
        &self,
        store: &engram_store::EngramStore,
        ks: &keystore::Keystore,
        published: &PublishedBase<'_>,
        rejected: &[(String, String)],
        claimed: &std::collections::BTreeMap<String, String>,
        absent: &[AbsentPortableSource],
        half_placed: &std::collections::BTreeSet<String>,
    ) -> Result<CarriedModules, (String, String)> {
        let modules = || {
            rejected
                .iter()
                .map(|(module_id, _)| module_id)
                .chain(claimed.values())
                .chain(
                    half_placed
                        .iter()
                        .filter(|module| module.as_str() != "repo"),
                )
        };
        let not_captured = modules()
            .map(String::as_str)
            .chain(absent.iter().map(|source| source.entry_id.as_str()))
            .chain((!half_placed.is_empty()).then_some(super::set_aside::SETTINGS_ENTRY))
            .collect::<Vec<_>>();
        let Some(base) = self.carry_base_journal(store, ks, published, &not_captured)? else {
            return Ok(CarriedModules::default());
        };
        let key_epoch = base.key_epoch;
        let mut carried = CarriedModules {
            from_generation: Some(base.generation),
            claimed: claimed.clone(),
            ..Default::default()
        };
        for module_id in modules() {
            for (entry_id, items) in carried_module_entries(&base.journal, key_epoch, module_id) {
                if half_placed.contains("engram") && entry_id == super::set_aside::SETTINGS_ENTRY {
                    continue;
                }
                carried.entries.insert(entry_id, (module_id.clone(), items));
            }
            let prefix = format!("{module_id}/");
            carried.note_unreadable(&base, |id| id.starts_with(&prefix));
        }
        // An absent source's entry is named exactly by its (valid) module's
        // plan, so it is looked up by id rather than by prefix.
        for source in absent {
            carried.note_unreadable(&base, |id| id == source.entry_id);
            if let Some(items) = base.journal.entries.get(&source.entry_id) {
                carried.entries.insert(
                    source.entry_id.clone(),
                    (source.module_id.clone(), carried_items(items, key_epoch)),
                );
            }
        }
        if !half_placed.is_empty() {
            if let Some(items) = base.journal.entries.get(super::set_aside::SETTINGS_ENTRY) {
                let items = carried_items(items, key_epoch);
                if half_placed.contains(super::set_aside::RESTORED_SETTINGS) {
                    carried.entries.insert(
                        super::set_aside::SETTINGS_ENTRY.into(),
                        ("engram".into(), items),
                    );
                } else {
                    carried.earlier_settings = items;
                }
            }
        }
        Ok(carried)
    }

    /// The backup of one project takes over everything else, and it becomes the
    /// newest one. So it refuses if any other entry can't be read.
    pub(super) fn carry_forward_other_projects(
        &self,
        store: &engram_store::EngramStore,
        ks: &keystore::Keystore,
        published: &PublishedBase<'_>,
        roots: &[PathBuf],
        carry_objects: &mut Option<std::collections::BTreeMap<String, u64>>,
    ) -> Result<CarriedModules, (String, String)> {
        let Some(base) =
            self.carry_base_journal(store, ks, published, &["entries outside the project"])?
        else {
            carry_objects.get_or_insert_with(Default::default);
            return Ok(CarriedModules::default());
        };
        if let Some((entry_id, why)) = base
            .unreadable
            .keys()
            .find_map(|id| Some((id, base.why_unreadable(id)?)))
        {
            return Err((
                "carry_forward_unavailable".into(),
                format!("{entry_id} can't be taken over into the backup of one project: {why}"),
            ));
        }
        // The object limit can leave out a selected entry but still fit an older copy.
        // Count those copies before consuming the journal for the unselected entries.
        carry_objects.get_or_insert_with(|| base.repo_object_counts());
        let selected = roots
            .iter()
            .map(|root| hex_bytes(root.to_string_lossy().as_bytes()))
            .collect::<std::collections::BTreeSet<_>>();
        let entries = base
            .journal
            .entries
            .into_iter()
            .filter_map(|(id, items)| {
                let (module, path) = id.split_once('/').unwrap_or((&id, ""));
                if module == "repo"
                    && path
                        .split_once('/')
                        .is_some_and(|(key, _)| selected.contains(key))
                {
                    return None;
                }
                let owner = if module == "repo" { "engram" } else { module }.to_owned();
                Some((id, (owner, carried_items(&items, base.key_epoch))))
            })
            .collect();
        Ok(CarriedModules {
            from_generation: Some(base.generation),
            entries,
            ..Default::default()
        })
    }

    /// The generation a capture carries entries forward from; `None` when
    /// there is none. `published` is this computer's newest uploaded head.
    /// Another computer's backup may supply reusable objects, never entries. See
    /// `carry_forward_rejected_modules` for the local-only fallback and why
    /// an unreadable base refuses the capture. `not_captured` names the
    /// modules or entries being carried, for that refusal's message.
    pub(crate) fn carry_base_journal(
        &self,
        store: &engram_store::EngramStore,
        ks: &keystore::Keystore,
        published: &PublishedBase<'_>,
        not_captured: &[&str],
    ) -> Result<Option<CarryBase>, (String, String)> {
        let Some(base) = carry_base_row(store, ks, published)? else {
            return Ok(None);
        };
        let contents = match self.resume_generation_journal(&base, ks) {
            Ok((journal, _)) => Ok(Contents {
                journal,
                unreadable: Default::default(),
            }),
            Err(staged) if published.row.is_some() => {
                published.contents(&base).map_err(|uploaded| Unreadable {
                    reason: format!("{staged}; {}", uploaded.reason),
                    ..uploaded
                })
            }
            Err(staged) => Err(staged.into()),
        };
        let Contents {
            mut journal,
            unreadable,
        } = contents.map_err(|Unreadable { reason, outage }| {
            // An outage passes, so it isn't counted as a failure, and the schedule
            // tries again in a few minutes. Once this run has read the modules' data,
            // that would repeat most of a backup each time, so then it counts.
            let code = if outage && !published.reads_sources.get() {
                engram_store::TRANSIENT_DEDUP_READ_CODE
            } else {
                "carry_forward_unavailable"
            };
            (
                code.to_string(),
                format!(
                    "modules or entries {} are not being captured and generation {}, \
                     which holds their last good entries, cannot be read: {reason}",
                    not_captured.join(", "),
                    base.device_seq
                ),
            )
        })?;
        if let Some(kf) = self.keystore.as_ref().filter(|_| ks.cloud_purged) {
            super::after_purge::keep_staged_entries(&mut journal, &kf.data_dir().join("staging"));
        }
        Ok(Some(CarryBase {
            generation: base.device_seq,
            key_epoch: base.key_epoch,
            journal,
            unreadable,
        }))
    }

    /// Reconcile a commit that landed before its local completion write, before
    /// choosing any reuse source. An unknown remote head is not an older head.
    pub(crate) fn reconcile_capture_head<'a>(
        &self,
        params: &serde_json::Value,
        store: &engram_store::EngramStore,
        ks: &keystore::Keystore,
        cloud: impl FnOnce() -> Option<&'a cloud::CloudTarget>,
    ) -> Result<(), (String, String)> {
        if !ks.is_cloud_enrollment()
            || params["captureOnly"].as_bool() == Some(true)
            || params["stageOnly"].as_bool() == Some(true)
        {
            return Ok(());
        }
        let published = store.newest_published_generation().map_err(store_error)?;
        let pending = store.list_unpublished_generations().map_err(store_error)?;
        let mut attempted = false;
        for row in &pending {
            if store
                .publication_attempt(row.device_seq)
                .map_err(store_error)?
                .is_some()
            {
                attempted = true;
                break;
            }
        }
        if published.is_none() && !attempted {
            return Ok(());
        }
        let Some(target) = cloud() else {
            return Ok(());
        };
        let observed = match target.read_publish_head(&ks.account_id, &ks.device_pseudonym) {
            Ok(observed) => observed,
            Err(
                error @ (cloud::CloudError::Unanswered(_)
                | cloud::CloudError::Http(_)
                | cloud::CloudError::Rejected(..)),
            ) => {
                tracing::warn!(
                    error = ?error,
                    "could not ask the cloud for the newest backup; continuing with the newest \
                    one known here"
                );
                // Publication admission still checks the cloud head before claims.
                return Ok(());
            }
            Err(error) => return Err(("cloud_head_read_failed".into(), format!("{error:?}"))),
        };
        if published
            .as_ref()
            .is_some_and(|row| observed == (Some(row.manifest_object_id), Some(row.commit_hash)))
            || (published.is_none() && observed == (None, None))
        {
            self.end_copied_state();
            return Ok(());
        }
        if let Some(row) = pending
            .iter()
            .find(|row| observed == (Some(row.manifest_object_id), Some(row.commit_hash)))
        {
            self.publish_generation(params, row)?;
            return Ok(());
        }
        // The cloud names no head for a device whose ledger holds one: when
        // another device wiped the account's backups, clear this device's
        // copy to match, and the capture that follows publishes fresh.
        if observed == (None, None)
            && published.is_some()
            && backup_wipe::adopt_wipe_by_another_device(self, target, ks)
                .map_err(|failure| self.upload_failed(failure))?
        {
            return Ok(());
        }
        Err((
            "cloud_equivocation_detected".into(),
            "calling device head is not a known local publication; refusing reuse of an older head"
                .into(),
        ))
    }

    /// `backup.status` fields (see `SCHEMAS.stage2.md` "`backup.status` signals"
    /// and `ARCHITECTURE.md` "Capture"): every field reported from real state,
    /// never aspirational. Staleness is surfaced loudly: an account never
    /// captured, or stale past the hard bound, reads as an error-class status,
    /// not a quiet field.
    pub(crate) fn repo_roots(
        &self,
    ) -> Result<Vec<PathBuf>, (engram_store::GenerationCaptureSkipCause, String)> {
        #[cfg(test)]
        if let Some(reply) = self.repo_roots_override.lock().unwrap().clone() {
            return reply;
        }
        repos::enumerate(&self.connection_file_path)
    }

    pub(crate) fn roots(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "root service requires the module store".into(),
        ))?;
        let roots = local_root_set(store)?;
        if let Some(peer) = params.get("peerRoots").and_then(serde_json::Value::as_str) {
            let peer = hex_decode(peer)
                .ok_or(("invalid_request".into(), "peerRoots must be hex".into()))?;
            let peer = engram_core::roots::RootSet::decode(&peer)
                .map_err(|_| ("roots_invalid".into(), "peer root set is invalid".into()))?;
            if roots.compare_monotonic(&peer).is_err() {
                return Err((
                    "root_equivocation".into(),
                    "peer root set regressed or continued a retired chain".into(),
                ));
            }
        }
        let encoded = roots
            .canonical_bytes()
            .map_err(|_| ("roots_invalid".into(), "root set exceeds its bound".into()))?;
        if roots.live.is_empty() && roots.retired.is_empty() {
            store.cache_empty_root_set().map_err(store_error)?;
        } else {
            store.put_root_set(&encoded).map_err(store_error)?;
        }
        Ok(
            json!({ "version": engram_core::roots::ROOTS_VERSION, "encoded": hex_bytes(&encoded), "live": roots.live.iter().map(|root| json!({ "sessionRef": hex16(&root.session_ref), "tokenHash": hex32(&root.token_hash), "tokenSeq": root.token_seq })).collect::<Vec<_>>(), "retired": roots.retired.iter().map(|root| json!({ "sessionRef": hex16(&root.session_ref), "terminalHeaderHash": hex32(&root.terminal_header_hash), "terminalTokenSeq": root.terminal_token_seq })).collect::<Vec<_>>() }),
        )
    }
}
