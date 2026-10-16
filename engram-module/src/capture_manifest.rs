use engram_core::{envelope, staging};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(crate) const UPLOAD_LIMIT: u64 = envelope::EDGE_OBJECT_WIRE_LIMIT;

// Production passes the fixed edge upload limit. Tests can pass a smaller
// manifest limit here to exercise fallback without staging a large fleet;
// capture request parameters cannot change this limit.
pub(crate) fn seal(
    bmk: &[u8; 32],
    context: &envelope::ObjectContext,
    nonce: &[u8; 24],
    plaintext: &[u8],
    limit: u64,
) -> Result<Vec<u8>, envelope::EnvelopeError> {
    let wire = envelope::seal(bmk, context, nonce, plaintext)?;
    if wire.len() as u64 > limit {
        return Err(envelope::EnvelopeError::ManifestExceedsUploadLimit {
            sealed_size: wire.len() as u64,
            limit,
        });
    }
    Ok(wire)
}

// Count a packed object once even when many members or page runs refer to it.
pub(crate) fn wire_inventory(
    journal: &staging::Journal,
    dir: &Path,
) -> (Vec<([u8; 16], u64)>, bool, u64) {
    let mut objects = BTreeMap::new();
    for items in journal.entries.values() {
        for reference in staging::entry_closure(items) {
            objects.entry(reference.object_id).or_insert(reference);
        }
    }
    let mut wire = Vec::new();
    let mut lengths = Vec::new();
    let mut complete = true;
    for (id, reference) in objects {
        let len = if reference.staged_locally {
            std::fs::metadata(dir.join(crate::hex16(&id)))
                .ok()
                .map(|metadata| metadata.len())
        } else {
            reference.wire_len
        };
        match len {
            Some(len) => lengths.push(len),
            None => complete = false,
        }
        wire.push((id, len.unwrap_or(0)));
    }
    let bytes = if complete {
        engram_core::saturation::sum_wire_lengths(&lengths)
    } else {
        0
    };
    (wire, complete, bytes)
}

pub(crate) fn drop_repos(
    journal: &mut staging::Journal,
    dir: &Path,
) -> Vec<engram_store::GenerationCaptureSkip> {
    let repo_ids = journal
        .entries
        .keys()
        .filter(|id| id.starts_with("repo/"))
        .cloned()
        .collect::<BTreeSet<_>>();
    let repo_objects = repo_ids
        .iter()
        .flat_map(|id| staging::entry_closure(&journal.entries[id]))
        .filter(|reference| reference.staged_locally)
        .map(|reference| reference.object_id)
        .collect::<BTreeSet<_>>();
    journal.entries.retain(|id, _| !repo_ids.contains(id));
    journal.filetree.retain(|id, _| !repo_ids.contains(id));
    journal.page_db.retain(|id, _| !repo_ids.contains(id));
    let retained = journal
        .entries
        .values()
        .flat_map(|items| staging::entry_closure(items))
        .map(|reference| reference.object_id)
        .collect::<BTreeSet<_>>();
    // Keep objects that module entries still reference. Repo-only files no
    // longer belong to any upload or reuse inventory, so leaving one on disk
    // after a cleanup failure cannot endanger module publication.
    for id in repo_objects.difference(&retained) {
        if let Err(error) = std::fs::remove_file(dir.join(crate::hex16(id))) {
            eprintln!(
                "engram: removing unreferenced repo staging object {}: {error}",
                crate::hex16(id)
            );
        }
    }
    repo_ids
        .into_iter()
        .map(|entry_id| engram_store::GenerationCaptureSkip {
            entry_id,
            cause: engram_store::GenerationCaptureSkipCause::ManifestUploadLimit,
            reason: "repo backup omitted so the module manifest can fit the upload limit".into(),
        })
        .collect()
}
