//! Seal and move agent cuts through the shared hub.

use crate::session_door::transfer_start;
use crate::session_door::{invalid_field, require_entorhinal, unknown_method};
use crate::{hub_cut_jobs, EngramState};
use engram_core::{
    cut::{self, CutItem},
    hub_cut::CutIdentity,
};
use engram_store::{archives::SessionCutKind, CutOutcome, CutRow, EngramStore};
use serde_json::{json, Value};

type Result<T> = std::result::Result<T, Value>;
fn refusal(code: &str) -> Value {
    json!({"error":code})
}
fn storage(e: impl std::fmt::Display) -> Value {
    json!({"error":"unavailable","message":e.to_string()})
}
fn store(state: &EngramState) -> Result<&EngramStore> {
    state.store.as_ref().ok_or_else(|| refusal("unavailable"))
}
/// The detail of a `cut_history_lost` that a person can put right: the history
/// is still in the cloud backup, which no longer lists this computer.
pub(crate) const NOT_IN_BACKUP: &str = "not in the backup";

/// What a person reads when a move or an archive ends for good because of the
/// history itself. The caller passes it on as it is.
fn sentence(code: &str, detail: Option<&str>) -> Option<&'static str> {
    match code {
        "cut_history_lost" if detail == Some(NOT_IN_BACKUP) => Some(
            "This Fonso can't be moved or archived: the older part of a long conversation is \
             only in the cloud backup, and this computer was removed from it. Let this computer \
             back into the backup, then try again. The chat itself goes on working here.",
        ),
        "cut_history_lost" => Some(
            "This Fonso can't be moved or archived: the older part of a long conversation was \
             only in the cloud backup, and that has ended. The chat itself goes on working here.",
        ),
        "cut_history_untrusted" => Some(
            "This Fonso can't be moved or archived: part of the older history of a conversation \
             in the cloud backup couldn't be verified.",
        ),
        _ => None,
    }
}

/// Give a refusal or a failure with this code its sentence, if it has one.
pub(crate) fn add_sentence(answer: &mut Value, code: &str, detail: Option<&str>) {
    if let Some(sentence) = sentence(code, detail) {
        answer["message"] = json!(sentence);
    }
}

pub(crate) fn row(outcome: CutOutcome) -> Result<CutRow> {
    match outcome {
        CutOutcome::Row(row) => Ok(row),
        CutOutcome::Refused {
            code,
            session_ref,
            stream,
            end,
        } => {
            let mut refusal = json!({"error":code,"sessionRef":session_ref.map(|v|crate::hex16(&v)),"stream":stream,"endOffset":end});
            add_sentence(&mut refusal, &code, None);
            Err(refusal)
        }
    }
}
fn id(params: &Value) -> Result<[u8; 16]> {
    params["cutId"]
        .as_str()
        .and_then(engram_core::wire_hex::decode)
        .ok_or_else(|| invalid_field("cutId"))
}
/// `invalid_request` for one field of `items[index]`: `field` plus `index`.
fn item_field(index: usize, field: &str) -> Value {
    let mut error = invalid_field(&format!("items.{field}"));
    error["index"] = json!(index);
    error
}
fn items(row: &CutRow) -> Result<Vec<CutItem>> {
    cut::decode_items(&row.items).map_err(storage)
}
fn parse_items(params: &Value) -> Result<Vec<CutItem>> {
    let raw = params["items"]
        .as_array()
        .ok_or_else(|| invalid_field("items"))?;
    if raw.len() > cut::MAX_ITEMS {
        return Err(refusal("too_large"));
    }
    // An empty list is a valid cut: an agent with no sessions still moves,
    // and its manifest records that nothing had to travel.
    let parsed = raw
        .iter()
        .enumerate()
        .map(|(index, v)| {
            let stream = v["stream"]
                .as_str()
                .ok_or_else(|| item_field(index, "stream"))?;
            let module = stream
                .strip_prefix("reserved:")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| item_field(index, "stream"))?;
            // Cut items name reserved streams belonging to module identities, so
            // their labels must use module-ID syntax rather than arbitrary stream names.
            if !module
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(item_field(index, "stream"));
            }
            Ok(CutItem {
                session_ref: v["sessionRef"]
                    .as_str()
                    .and_then(engram_core::wire_hex::decode)
                    .ok_or_else(|| item_field(index, "sessionRef"))?,
                stream: stream.into(),
                end_offset: v["endOffset"]
                    .as_u64()
                    .ok_or_else(|| item_field(index, "endOffset"))?,
                digest: v["digest"]
                    .as_str()
                    .and_then(engram_core::wire_hex::decode)
                    .ok_or_else(|| item_field(index, "digest"))?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    cut::encode_items(&parsed).map_err(|e| match e {
        cut::CutItemError::Duplicate { .. } => refusal("cut_item_duplicate"),
        cut::CutItemError::TooLarge => refusal("too_large"),
        cut::CutItemError::InvalidStream { stream } => {
            let index = parsed.iter().position(|i| i.stream == stream).unwrap_or(0);
            item_field(index, "stream")
        }
        cut::CutItemError::InvalidEncoding => invalid_field("items"),
    })?;
    Ok(parsed)
}
fn item_view(item: &CutItem) -> Value {
    json!({"sessionRef":crate::hex16(&item.session_ref),"stream":item.stream,
        "endOffset":item.end_offset,"digest":crate::hex_bytes(&item.digest)})
}

#[cfg(test)]
pub(crate) fn view(author: [u8; 16], items: &[CutItem]) -> Value {
    json!({"author":crate::hex16(&author),"items":items.iter().map(item_view).collect::<Vec<_>>()})
}

pub(crate) fn read_view<'a>(
    author: [u8; 16],
    items: impl Iterator<Item = (&'a CutItem, u64)>,
) -> Value {
    let items = items
        .map(|(item, floor)| {
            let mut view = item_view(item);
            view["floor"] = json!(floor);
            view
        })
        .collect::<Vec<_>>();
    json!({"author":crate::hex16(&author),"items":items})
}

pub fn execute(state: &EngramState, stream: &str, method: &str, params: &Value) -> Result<Value> {
    execute_with_identity(state, stream, method, params, || {
        crate::hub_cut_jobs::own_box_id(state)
    })
}

pub(crate) fn with_cut_lanes<T>(
    state: &EngramState,
    items: &[engram_core::cut::CutItem],
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    with_lanes(state, items, false, action)
}

pub(crate) fn with_seal_lanes<T>(
    state: &EngramState,
    items: &[engram_core::cut::CutItem],
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    with_lanes(state, items, true, action)
}

fn with_lanes<T>(
    state: &EngramState,
    items: &[engram_core::cut::CutItem],
    seal: bool,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    use crate::session_door::place;

    let sessions: std::collections::BTreeSet<_> =
        items.iter().map(|item| item.session_ref).collect();
    let lanes: Vec<_> = sessions
        .into_iter()
        .map(|id| (id, state.session_lane_for(id)))
        .collect();
    let mut guards = Vec::with_capacity(lanes.len());
    for (id, lane) in &lanes {
        if seal && place::needs_cloud_history(store(state)?, *id)? {
            // A seal must retry, not block behind a whole history download.
            let Some(guard) = lane.lock_for_door().map_err(storage)? else {
                drop(guards);
                place::prepare_cut(state, store(state)?, items)?;
                return Err(refusal("unavailable"));
            };
            guards.push(guard);
        } else {
            guards.push(lane.lock().map_err(storage)?);
        }
    }
    action()
}

pub(crate) fn execute_with_identity(
    state: &EngramState,
    stream: &str,
    method: &str,
    params: &Value,
    own_box_id: impl FnOnce() -> Result<[u8; 16]>,
) -> Result<Value> {
    require_entorhinal(stream)?;
    if let Some(refusal) = state.absent_store_door_refusal() {
        return Err(refusal);
    }
    let id = id(params)?;
    let owner = if method == "cut.seal" {
        crate::session_door::cut_owner::parse(params)?
    } else {
        None
    };
    if matches!(method, "cut.seal" | "cut.takeover")
        && params.get("archive").is_some()
        && hub_cut_jobs::archive::cleanup_pending(state)
    {
        return Err(
            json!({"error":"unavailable","message":hub_cut_jobs::archive::CLEANUP_SENTENCE}),
        );
    }
    if method == "cut.takeover" && params.get("archive").is_some() {
        return hub_cut_jobs::takeover::start_restore(state, store(state)?, id, params);
    }
    let kind = state
        .store
        .as_ref()
        .map(|store| store.session_cut_kind(id))
        .transpose()
        .map_err(storage)?
        .flatten();
    let keep_copy = method == "cut.release"
        && params
            .get("keepCopy")
            .map(|value| value.as_bool().ok_or_else(|| invalid_field("keepCopy")))
            .transpose()?
            .unwrap_or(false);
    if keep_copy && kind.is_some_and(|kind| kind != SessionCutKind::Archive) {
        return Err(invalid_field("keepCopy"));
    }
    use hub_cut_jobs::archive;
    if method == "cut.seal" && params.get("archive").is_some() {
        if params.get("receiver").is_some() {
            return Err(invalid_field("receiver"));
        }
        return archive::seal(
            state,
            store(state)?,
            id,
            &parse_items(params)?,
            &params["archive"],
            owner.as_ref(),
        );
    }
    if matches!(
        kind,
        Some(SessionCutKind::Archive | SessionCutKind::Restore)
    ) && matches!(method, "cut.seal" | "cut.takeover")
        && params.get("archive").is_none()
    {
        return Err(refusal("id_reused"));
    }
    match kind {
        Some(SessionCutKind::Archive) => {
            return match method {
                "cut.status" => archive::status(store(state)?, id),
                "cut.release" => archive::release(state, store(state)?, id, keep_copy),
                "cut.abort" => archive::abort(state, store(state)?, id),
                "cut.read" => Err(refusal("cut_not_published")),
                _ => Err(archive::unavailable_step(method)),
            };
        }
        Some(SessionCutKind::Restore) if method == "cut.handoff" => {
            return Err(archive::unavailable_step(method));
        }
        _ => {}
    }
    if method == "cut.seal" {
        return seal(state, id, params, owner.as_ref(), own_box_id);
    }
    let store = store(state)?;
    if method == "cut.takeover" && params.get("sealedKey").is_some() {
        return crate::hub_cut_jobs::takeover::start(state, store, id, params, own_box_id);
    }
    if matches!(
        method,
        "cut.release"
            | "cut.abort"
            | "cut.handoff"
            | "cut.takeover"
            | "cut.accept"
            | "cut.read"
            | "cut.status"
    ) && matches!(kind, Some(SessionCutKind::Hub | SessionCutKind::Restore))
    {
        use crate::hub_cut_jobs::takeover;
        if let Some(job) = store.hub_takeover(id).map_err(storage)? {
            return match method {
                "cut.abort" => takeover::abort(state, store, id),
                "cut.accept" => {
                    with_cut_lanes(state, &job.items, || takeover::accept(state, store, &job))
                }
                "cut.release" => takeover::release(state, store, id),
                "cut.read" => takeover::manifest(store, &job),
                "cut.status" => Ok(takeover::status(&job)),
                _ => Err(hub_cut_jobs::step_unavailable()),
            };
        }
        if kind == Some(SessionCutKind::Restore) {
            return Err(refusal("not_found"));
        }
        return match method {
            "cut.abort" => hub_cut_jobs::abort_source(state, store, id),
            "cut.handoff" | "cut.release" => {
                let current = store
                    .session_cut(id)
                    .map_err(storage)?
                    .ok_or_else(|| refusal("not_found"))?;
                let items = items(&current)?;
                with_cut_lanes(state, &items, || {
                    let reply = if method == "cut.handoff" {
                        hub_cut_jobs::handoff_source(state, store, id)
                    } else {
                        hub_cut_jobs::release_source(state, store, id)
                    }?;
                    for item in &items {
                        state
                            .session_background
                            .verification
                            .cancel_waiting(item.session_ref);
                    }
                    Ok(reply)
                })
            }
            "cut.read" => {
                let source = hub_cut_jobs::sealed_source(store, id)?;
                let items = items(&source.row)?;
                let floors = items
                    .iter()
                    .map(|item| source.row.hub_manifest_floor(item))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(storage)?;
                Ok(read_view(source.row.author, items.iter().zip(floors)))
            }
            "cut.status" => hub_cut_jobs::source_status(store, id),
            _ => Err(hub_cut_jobs::step_unavailable()),
        };
    }
    match method {
        "cut.takeover" => Err(invalid_field("sealedKey")),
        "cut.release" | "cut.abort" | "cut.handoff" | "cut.accept" | "cut.read" | "cut.status" => {
            Err(refusal("not_found"))
        }
        _ => Err(unknown_method(crate::session_door::SERVICE_ID, method)),
    }
}

fn seal(
    state: &EngramState,
    id: [u8; 16],
    params: &Value,
    owner: Option<&engram_store::hub_cuts::owner::CutOwner>,
    own_box_id: impl FnOnce() -> Result<[u8; 16]>,
) -> Result<Value> {
    let receiver = params["receiver"]
        .as_str()
        .and_then(engram_core::wire_hex::decode)
        .ok_or_else(|| invalid_field("receiver"))?;
    let items = parse_items(params)?;
    let store = store(state)?;
    let replay = || -> Result<Option<Value>> {
        let Some(sealed) = store
            .replay_session_seal(id, &items, Some(receiver))
            .map_err(storage)?
        else {
            return Ok(None);
        };
        if matches!(&sealed.outcome, CutOutcome::Row(row) if row.state == engram_store::CutState::Pending)
        {
            state.hub_cuts.retry_upload_now(id);
        }
        seal_reply(store, sealed).map(Some)
    };
    if let Some(reply) = replay()? {
        return Ok(reply);
    }
    let author = own_box_id()?;
    if receiver == author {
        return Err(invalid_field("receiver"));
    }
    // Hold the session lanes so idle release cannot race the reservation.
    with_seal_lanes(state, &items, || {
        if let Some(reply) = replay()? {
            return Ok(reply);
        }
        let identity = CutIdentity {
            author_box: author,
            cut_id: id,
            receiver_box: receiver,
        };
        let limit = state.hub_cuts.seal_size_limit();
        let check_size = |size| {
            if size > limit {
                Err(move_too_large(size, limit))
            } else {
                Ok(())
            }
        };
        let sealed = transfer_start::seal(
            state,
            store,
            id,
            &items,
            |starts| {
                let Some(ranges) = store
                    .hub_move_source_ranges_at(&items, starts)
                    .map_err(storage)?
                else {
                    return Ok(None);
                };
                let manifest = move_manifest(identity, ranges);
                let Some(size) = manifest_size(&manifest) else {
                    return Ok(None);
                };
                check_size(size)?;
                #[cfg(test)]
                transfer_start::before_commit_test_hook(starts);
                transfer_start::with_coverage(state, |coverage| {
                    hub_cut_jobs::source::seal_store(state, store)?
                        .seal_hub_transfer(
                            identity,
                            &items,
                            starts,
                            &manifest.items,
                            coverage,
                            owner,
                        )
                        .map(Some)
                        .map_err(storage)
                })
            },
            || {
                if let Some(size) = estimate_hub_move(store, identity, &items)? {
                    check_size(size)?;
                }
                hub_cut_jobs::source::seal_store(state, store)?
                    .seal_owned_hub_session_cut(id, &items, author, receiver, owner)
                    .map_err(storage)
            },
        )?;
        if matches!(sealed.outcome, CutOutcome::Row(_)) {
            state.hub_cuts.wake_uploads();
        }
        seal_reply(store, sealed)
    })
}

/// The hub store bytes a move would occupy, from the record index alone, so a
/// move that can never fit is refused before the seal checks the full index.
fn estimate_hub_move(
    store: &EngramStore,
    identity: CutIdentity,
    items: &[CutItem],
) -> Result<Option<u64>> {
    let Some(ranges) = store.hub_move_source_ranges(items).map_err(storage)? else {
        return Ok(None);
    };
    Ok(manifest_size(&move_manifest(identity, ranges)))
}

fn move_manifest(
    identity: CutIdentity,
    ranges: Vec<(engram_core::cut::CutItem, engram_store::HubSourceRange)>,
) -> engram_core::hub_cut::Manifest {
    let indexed = ranges
        .into_iter()
        .enumerate()
        .map(|(index, (item, range))| crate::hub_cut_jobs::manifest_item(range, index, &item))
        .collect();
    engram_core::hub_cut::Manifest::new(identity, indexed)
}

fn manifest_size(manifest: &engram_core::hub_cut::Manifest) -> Option<u64> {
    manifest
        .encode()
        .ok()
        .map(|encoded| manifest.estimated_store_bytes(encoded.len() as u64))
}

fn move_too_large(size: u64, limit: u64) -> Value {
    let size_gb = size as f64 / 1_000_000_000.0;
    let limit_gb = limit as f64 / 1_000_000_000.0;
    // Keep the usual sentence short without rounding a close refusal to
    // identical displayed values.
    let precision = if format!("{size_gb:.2}") == format!("{limit_gb:.2}") {
        9
    } else {
        2
    };
    json!({
        "error": hub_cut_jobs::MOVE_TOO_LARGE,
        "message": format!("This Fonso's history is too large to move to another computer ({size_gb:.precision$} GB, limit {limit_gb:.precision$} GB)."),
        "sizeBytes": size,
        "limitBytes": limit,
    })
}

fn seal_reply(store: &EngramStore, sealed: engram_store::SealSessionCut) -> Result<Value> {
    let row = row(sealed.outcome)?;
    let mut reply = hub_cut_jobs::source_status(store, row.cut_id)?;
    reply["cancelledFloors"] = cancelled_floors(&sealed.cancelled_floors);
    Ok(reply)
}

pub(crate) fn cancelled_floors(floors: &[engram_store::CancelledSessionFloor]) -> Value {
    floors
        .iter()
        .map(|floor| {
            json!({
                "sessionRef": crate::hex16(&floor.session_ref),
                "stream": floor.stream,
                "cancelledFloor": floor.requested_floor,
                "committedFloor": floor.committed_floor,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn cut_items_validate_count_fields_and_empty_list() {
        let item = json!({"sessionRef":crate::hex16(&[1;16]),"stream":"reserved:mc","endOffset":3,"digest":crate::hex_bytes(&Sha256::digest(b"abc"))});
        assert_eq!(
            parse_items(&json!({"items":vec![item.clone();1025]})).unwrap_err()["error"],
            "too_large"
        );
        assert_eq!(
            parse_items(&json!({"items":[item.clone(),item.clone()]})).unwrap_err()["error"],
            "cut_item_duplicate"
        );
        let mut bad = item.clone();
        bad["stream"] = json!("host");
        let bad_item =
            crate::session_door::error_body(parse_items(&json!({"items":[bad]})).unwrap_err());
        assert_eq!(bad_item["code"], "invalid_request");
        assert_eq!(
            bad_item["detail"],
            json!({"field":"items.stream","index":0})
        );
        assert_eq!(parse_items(&json!({"items":[item]})).unwrap().len(), 1);
        assert_eq!(
            parse_items(&json!({"items":[]})).unwrap(),
            vec![],
            "an empty item list is a valid cut"
        );
        let missing = crate::session_door::error_body(parse_items(&json!({})).unwrap_err());
        assert_eq!(missing["detail"], json!({"field":"items"}));
    }
}
