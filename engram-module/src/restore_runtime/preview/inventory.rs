use super::{
    super::{confirmed, plan_facts_module},
    cloud::{Gateway, Proof},
    plan_facts, sources, Backup, Failure, Opened, Result,
};
use engram_core::{
    commit::{self, AuthenticatedManifest, Entry, LoadedManifest, ObjRef, PieceKeys, Selection},
    envelope::{wire_cap, ObjectType},
    restore::{ChunkSource, RestoreError},
    restore_inventory::{inventory, Inventory, InventorySelection},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeSet, convert::Infallible, sync::Arc};
use tokio::time::Instant;

const PAGE: usize = 50;

pub(super) struct Params {
    pub(super) backup: Backup,
    offset: usize,
}

impl Params {
    pub(super) fn parse(value: Value) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            device: String,
            manifest_id: String,
            commit_hash: String,
            cursor: Option<String>,
        }
        let wire: Wire = serde_json::from_value(value).map_err(|_| Failure::Invalid)?;
        let backup = Backup {
            device: wire.device,
            manifest_id: wire.manifest_id,
            commit_hash: wire.commit_hash,
        };
        backup.validate()?;
        let offset = match wire.cursor {
            None => 0,
            Some(cursor) => {
                let (selection, offset) = cursor.split_once(':').ok_or(Failure::Invalid)?;
                if selection != cursor_selection(&backup)
                    || offset.is_empty()
                    || !offset.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(Failure::Invalid);
                }
                offset
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0 && n.is_multiple_of(PAGE))
                    .ok_or(Failure::Invalid)?
            }
        };
        Ok(Self { backup, offset })
    }
}

fn cursor_selection(backup: &Backup) -> String {
    let mut tag = blake3::Hasher::new_derive_key("engram/restore-inventory-cursor/v1");
    tag.update(backup.device.as_bytes());
    tag.update(backup.manifest_id.as_bytes());
    tag.update(backup.commit_hash.as_bytes());
    crate::hex_bytes(tag.finalize().as_bytes())
}

pub(super) struct Page {
    reply: Value,
    report: Option<Value>,
    facts: Option<plan_facts::Files>,
}

impl Page {
    pub(super) async fn answer(
        mut self,
        state: &crate::EngramState,
        deadline: Instant,
    ) -> std::result::Result<Value, confirmed::Refusal> {
        if let Some(report) = self.report {
            confirmed::backup_seen(state, report).await?;
        }
        if let Some(files) = self.facts {
            let facts = files.read(deadline).await;
            if !facts.is_empty() {
                self.reply["plan_facts"] = Value::Object(facts);
                // Optional hints must not turn a usable inventory into an oversized reply.
                if serde_json::to_vec(&json!({"result": self.reply}))
                    .is_ok_and(|bytes| bytes.len() > crate::reply::MAX_BODY_BYTES)
                {
                    self.reply.as_object_mut().unwrap().remove("plan_facts");
                }
            }
        }
        Ok(self.reply)
    }
}

pub(super) async fn read(
    gateway: &Gateway,
    opened: Arc<Opened>,
    proof: &Proof,
    params: &Params,
) -> Result<Page> {
    let (row, _) = sources::exact(gateway, proof, &params.backup).await?;
    let root = row.root(gateway, &opened, proof).await?;
    let backup = row.display(&opened, &root.manifest, true);
    let offset = params.offset;
    let mut facts = (offset == 0).then(|| plan_facts::Files::new(gateway, proof, opened.clone()));
    let (root, mut loaded) = load_pieces(gateway, opened, proof, root).await?;
    let mut entries = Vec::new();
    for entry in std::mem::take(&mut loaded.entries) {
        if let Some(module) = plan_facts_module(&entry.entry_id) {
            if let Some(files) = &mut facts {
                let module = module.to_owned();
                files.add(module, entry);
            }
        } else {
            entries.push(entry);
        }
    }
    if offset != 0 && offset >= entries.len() {
        return Err(Failure::Invalid);
    }
    let mut reply = json!({"backup": backup});
    let visible_pieces = entries
        .iter()
        .try_fold(BTreeSet::new(), |mut pieces, entry| {
            pieces.extend(entry_pieces(entry, &root.manifest)?);
            Ok(pieces)
        })?
        .into_iter()
        .collect::<Vec<_>>();
    number_fields(
        &mut reply,
        InventorySelection {
            entries: &entries,
            selected_pieces: &visible_pieces,
        },
        (root.id, root.len),
    )?;
    let end = offset.saturating_add(PAGE).min(entries.len());
    let rows = entries[offset..end]
        .iter()
        .map(|entry| describe(entry, &root.manifest, (root.id, root.len)))
        .collect::<Result<Vec<_>>>()?;
    reply["entries"] = json!(rows);
    reply["more"] = json!(end < entries.len());
    if end < entries.len() {
        let selection = cursor_selection(&params.backup);
        reply["next_cursor"] = json!(format!("{selection}:{end}"));
    }
    // A restore plan requires a date. An undated backup can still be inspected,
    // but it has no dated selection for the service to confirm.
    let report = reply["backup"].get("made_at_ms").map(|_| {
        let mut report = reply["backup"].clone();
        if let Some(source) = root.source {
            report["machine_id"] = json!(crate::hex16(&source.machine_id));
            if let Some(id) = source.account_fingerprint {
                report["fingerprint"] = json!(crate::hex16(&id));
            }
        }
        report
    });
    Ok(Page {
        reply,
        report,
        facts,
    })
}

pub(super) async fn load_pieces(
    gateway: &Gateway,
    opened: Arc<Opened>,
    proof: &Proof,
    root: sources::Root,
) -> Result<(sources::Root, LoadedManifest)> {
    let gateway = gateway.clone();
    let proof = proof.clone();
    let handle = tokio::runtime::Handle::current();
    // The verified loader is synchronous. Keep just one piece read in flight
    // and let the async gateway enforce the same deadline and stop signal.
    tokio::task::spawn_blocking(move || {
        let keys = PieceKeys::from_bmks(
            opened.roster.account_id,
            opened.roster.keyset_id,
            &opened.payload.bmks,
        );
        let mut read_error = None;
        let loaded = commit::load_entries(
            &root.manifest,
            &keys,
            |id| match handle.block_on(gateway.object(id, &proof, wire_cap(ObjectType::IndexPiece)))
            {
                Ok((wire, _)) => Ok(Some(wire)),
                Err(Failure::BackupUnavailable) => Ok(None),
                Err(error) => {
                    read_error = Some(error);
                    Err("Could not read the backup index.".into())
                }
            },
            Selection::All,
        )
        .map_err(|_| read_error.unwrap_or(Failure::Corrupt))?;
        Ok((root, loaded))
    })
    .await
    .map_err(|_| Failure::Unreachable)?
}

fn describe(
    entry: &Entry,
    manifest: &AuthenticatedManifest,
    root: ([u8; 16], u64),
) -> Result<Value> {
    let module = entry
        .entry_id
        .split_once('/')
        .map_or(entry.entry_id.as_str(), |(module, _)| module);
    let mut row = json!({"id": entry.entry_id, "module": module});
    if entry.capture_stamp != 0 {
        row["read_at_ms"] = json!(entry.capture_stamp / 1_000);
    }
    let pieces = entry_pieces(entry, manifest)?;
    number_fields(
        &mut row,
        InventorySelection {
            entries: std::slice::from_ref(entry),
            selected_pieces: &pieces,
        },
        root,
    )?;
    Ok(row)
}

fn entry_pieces(entry: &Entry, manifest: &AuthenticatedManifest) -> Result<Vec<([u8; 16], u64)>> {
    if let AuthenticatedManifest::Pieced(manifest) = manifest {
        let entry = manifest
            .root
            .entries
            .binary_search_by(|row| row.entry_id.cmp(&entry.entry_id))
            .ok()
            .and_then(|i| manifest.root.entries.get(i))
            .ok_or(Failure::Corrupt)?;
        entry
            .spans
            .iter()
            .map(|span| {
                let piece = manifest
                    .root
                    .pieces
                    .get(span.piece as usize)
                    .ok_or(Failure::Corrupt)?;
                Ok((piece.object_id, piece.wire_len))
            })
            .collect()
    } else {
        Ok(Vec::new())
    }
}

struct MetadataOnly;

impl ChunkSource for MetadataOnly {
    fn fetch(&self, object: &ObjRef, _: ObjectType) -> std::result::Result<Vec<u8>, RestoreError> {
        // Giving an inventory size never requires downloading data.
        Err(RestoreError::KeyUnavailable(object.key_epoch))
    }
}

fn number_fields(
    reply: &mut Value,
    selection: InventorySelection<'_>,
    root: ([u8; 16], u64),
) -> Result<()> {
    let sizes = inventory::<Infallible>(Ok(selection), root, &MetadataOnly, || Ok(()))
        .map_err(|_| Failure::Corrupt)?;
    match sizes {
        Inventory::Complete(totals) => {
            reply["disk_bytes"] = json!(totals.item_bytes);
            reply["download_bytes"] = json!(totals.transfer_bytes());
        }
        Inventory::PageMapUnreadable { item_bytes, .. } => reply["disk_bytes"] = json!(item_bytes),
        Inventory::PieceUnreadable => return Err(Failure::Corrupt),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_preview_omits_transfer_size_when_a_page_map_is_unreadable() {
        use commit::{DataRef, Item, ItemKind};
        let entry = Entry {
            entry_id: "example/store".into(),
            adapter_version: 1,
            capture_stamp: 1_000,
            class: 0,
            cursor_authority: 0,
            items: vec![Item {
                path: "store.db".into(),
                kind: ItemKind::Db,
                mode: 0o600,
                raw_len: 4096,
                digest: [0; 32],
                symlink_target: String::new(),
                data: vec![DataRef::Whole {
                    obj: ObjRef {
                        object_id: [0x33; 16],
                        digest: [0; 32],
                        encoding_id: 0,
                        key_epoch: 0,
                        raw_len: 100,
                        wire_len: 200,
                        wire_b3: [0; 32],
                    },
                }],
            }],
        };
        let mut reply = json!({});
        number_fields(
            &mut reply,
            InventorySelection {
                entries: &[entry],
                selected_pieces: &[],
            },
            ([0x44; 16], 150),
        )
        .unwrap();
        assert_eq!(reply, json!({"disk_bytes":4096}));
    }
}
