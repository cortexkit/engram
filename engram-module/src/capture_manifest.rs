use engram_core::{envelope, staging};
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) const UPLOAD_LIMIT: u64 = envelope::EDGE_OBJECT_WIRE_LIMIT;

// Production passes the fixed edge upload limit. Tests pass a smaller limit
// to exercise the root size refusal without staging a large fleet; capture
// request parameters cannot change this limit. The index is always pieced,
// so an oversized root refuses with `manifest_exceeds_upload_limit` and
// drops nothing: there is no repo-dropping fallback.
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
