//! Publish cut manifests that record session-stream ends, and move the named
//! session containers between devices using engram's session upload and lease
//! machinery.

use crate::cloud_cut::{invalid_field, unknown_method};
use crate::{cloud_cut, session, EngramState};
use engram_core::{
    agent_sync::{CutBody, CutKind},
    cut::{self, CutItem},
};
use engram_store::{CutOutcome, CutRow, CutState, EngramStore, LeaseState, ReleasedCutOutcome};
use serde_json::{json, Value};
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, Value>;
fn refusal(code: &str) -> Value {
    json!({"error":code})
}
fn storage(e: impl std::fmt::Display) -> Value {
    json!({"error":"unavailable","message":e.to_string()})
}
fn route((code, message): (String, String)) -> Value {
    json!({"error":code,"message":message})
}
fn store(state: &EngramState) -> Result<&EngramStore> {
    state.store.as_ref().ok_or_else(|| refusal("unavailable"))
}
fn row(outcome: CutOutcome) -> Result<CutRow> {
    match outcome {
        CutOutcome::Row(row) => Ok(row),
        CutOutcome::Refused { code, .. } if code == "invalid_request" => {
            // The store refuses `invalid_request` only when `cut.takeover`
            // names a cut this device sealed, so the refusal names `cutId`.
            Err(sealed_here())
        }
        CutOutcome::Refused {
            code,
            session_ref,
            stream,
            end,
        } => Err(
            json!({"error":code,"sessionRef":session_ref.map(|v|crate::hex16(&v)),"stream":stream,"endOffset":end}),
        ),
    }
}
/// `cut.takeover` and `cut.accept` take a cut another device sealed.
fn sealed_here() -> Value {
    let mut error = invalid_field("cutId");
    error["message"] =
        json!("this device sealed the cut; cut.takeover and cut.accept take a cut sealed by another device");
    error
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
/// `started` says whether the handoff or takeover has run. A cut naming no
/// containers has no per-container rows, so once started it is already done:
/// there is nothing to latch, fold, cover or take.
fn progress(values: &BTreeMap<String, String>, takeover: bool, started: bool) -> Value {
    if values.is_empty() {
        return json!({"state":match (started, takeover) {
            (false, _) => "not_started",
            (true, true) => "taken",
            (true, false) => "released",
        }});
    }
    if let Some((session, code)) = values.iter().find(|(_, v)| v.starts_with("failed:")) {
        return json!({"state":"failed","sessionRef":session,"code":code.trim_start_matches("failed:")});
    }
    let done = values.values().all(|v| {
        if takeover {
            v == "taken"
        } else {
            v == "released" || v == "taken_over"
        }
    });
    json!({"state":if !done { "in_progress" } else if takeover { "taken" } else if values.values().any(|v| v=="taken_over") { "taken_over" } else { "released" }})
}
fn status(row: &CutRow) -> Value {
    let mut result = json!({"state":row.state});
    if row.local {
        result["handoff"] = if row.abort_requested || row.state == CutState::Aborted {
            json!({"state":"aborted"})
        } else {
            progress(&row.handoff, false, row.handoff_started)
        };
    } else {
        // Only `cut.takeover` writes a row for a cut sealed elsewhere, so the
        // row's existence means the takeover started.
        result["takeover"] = progress(&row.takeover, true, true);
    }
    if let Some(failure) = &row.failure {
        result["failure"] =
            serde_json::from_str(failure).unwrap_or_else(|_| json!({"code":failure}));
    }
    result
}
fn view(body: &CutBody) -> Value {
    json!({"author":crate::hex16(&body.author),"items":body.items.iter().map(|i|json!({"sessionRef":crate::hex16(&i.session_ref),"stream":i.stream,"endOffset":i.end_offset,"digest":crate::hex_bytes(&i.digest)})).collect::<Vec<_>>()})
}
pub(crate) fn read_cloud(state: &EngramState, id: [u8; 16]) -> Result<CutBody> {
    match store(state)?.session_cut(id).map_err(storage)? {
        Some(row) if row.local && row.state != CutState::Published => {
            Err(refusal("cut_not_published"))
        }
        // A seal row, even with a publication flag, is not an authenticated manifest.
        Some(_) => cloud_cut::cut_read(state, id),
        None => cloud_cut::cut_read_unknown(state, id),
    }
}

/// `session.read` reports a cut the cloud doesn't hold as `cut_not_published`,
/// the same Stop it gives a local cut that never published. `cut.read`,
/// `cut.status` and `cut.abort` keep `not_found`, because Entorhinal's
/// receiver drops an inbox entry for good only on that code.
pub(crate) fn cut_not_published_on_miss(error: Value) -> Value {
    if error["error"] == "not_found" {
        refusal("cut_not_published")
    } else {
        error
    }
}

fn incoming(state: &EngramState, id: [u8; 16]) -> Result<CutBody> {
    incoming_with(state, id, || cloud_cut::cut_read(state, id))
}
/// `incoming` with the cloud manifest read supplied by the caller, so tests
/// can hand it a manifest without a Worker.
fn incoming_with(
    state: &EngramState,
    id: [u8; 16],
    read: impl FnOnce() -> Result<CutBody>,
) -> Result<CutBody> {
    if let Some(row) = store(state)?
        .session_cut(id)
        .map_err(storage)?
        .filter(|r| r.local)
    {
        return Err(if row.state == CutState::Published {
            sealed_here()
        } else {
            refusal("cut_not_published")
        });
    }
    let body = read()?;
    // The same-device check must not be skipped when this device's keys
    // cannot be read: that would let it take over or accept a cut it sealed
    // itself. A keystore or vault failure is retryable, so it answers
    // `unavailable`, never `key_unavailable` ("no engram enrollment here").
    let enrollment = state
        .enrollment_checked()
        .map_err(|_| refusal("unavailable"))?;
    if enrollment.is_some_and(|ks| ks.device_pseudonym == body.author) {
        return Err(sealed_here());
    }
    Ok(body)
}

pub fn execute(state: &EngramState, stream: &str, method: &str, params: &Value) -> Result<Value> {
    execute_with_identity(state, stream, method, params, || {
        crate::hub_cut_jobs::own_box_id(state)
    })
}

fn with_cut_lanes<T>(
    state: &EngramState,
    items: &[engram_core::cut::CutItem],
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let sessions: std::collections::BTreeSet<_> =
        items.iter().map(|item| item.session_ref).collect();
    let lanes: Vec<_> = sessions
        .into_iter()
        .map(|id| state.session_lane_for(id))
        .collect();
    let _guards = lanes
        .iter()
        .map(|lane| lane.lock().map_err(storage))
        .collect::<Result<Vec<_>>>()?;
    action()
}

pub(crate) fn execute_with_identity(
    state: &EngramState,
    stream: &str,
    method: &str,
    params: &Value,
    own_box_id: impl FnOnce() -> Result<[u8; 16]>,
) -> Result<Value> {
    if stream != "reserved:entorhinal" {
        return Err(refusal("caller_forbidden"));
    }
    let id = id(params)?;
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
    ) && store.session_cut_is_hub(id).map_err(storage)?
    {
        use crate::hub_cut_jobs::{self, takeover};
        if let Some(job) = store.hub_takeover(id).map_err(storage)? {
            return match method {
                "cut.abort" => takeover::abort(state, store, id),
                "cut.accept" => with_cut_lanes(state, &job.items, || takeover::accept(store, id)),
                "cut.release" => takeover::release(state, store, id),
                "cut.read" => takeover::manifest(job).map(|body| view(&body)),
                "cut.status" => Ok(takeover::status(&job)),
                _ => Err(hub_cut_jobs::step_unavailable()),
            };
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
                Ok(view(&CutBody {
                    author: source.row.author,
                    items: items(&source.row)?,
                }))
            }
            "cut.status" => hub_cut_jobs::source_status(store, id),
            _ => Err(hub_cut_jobs::step_unavailable()),
        };
    }
    match method {
        "cut.seal" => {
            let items = parse_items(params)?;
            let receiver = params
                .get("receiver")
                .map(|value| {
                    value
                        .as_str()
                        .and_then(engram_core::wire_hex::decode)
                        .ok_or_else(|| invalid_field("receiver"))
                })
                .transpose()?;
            if let Some(sealed) = store
                .replay_session_seal(id, &items, receiver)
                .map_err(storage)?
                .filter(|sealed| {
                    receiver.is_some() || !matches!(sealed.outcome, CutOutcome::Row(_))
                })
            {
                return seal_reply(store, sealed, receiver.is_some());
            }
            let hub_author = receiver
                .map(|receiver| {
                    let author = own_box_id()?;
                    if receiver == author {
                        return Err(invalid_field("receiver"));
                    }
                    Ok(author)
                })
                .transpose()?;
            // Reserve containers under their upload lanes, in canonical order,
            // so idle release cannot pass its reservation check during a seal.
            let sessions: std::collections::BTreeSet<_> =
                items.iter().map(|item| item.session_ref).collect();
            let lanes: Vec<_> = sessions
                .iter()
                .map(|id| state.session_lane_for(*id))
                .collect();
            let _lanes: Vec<_> = lanes
                .iter()
                .map(|lane| lane.lock().map_err(storage))
                .collect::<Result<_>>()?;
            if let (Some(author), Some(receiver)) = (hub_author, receiver) {
                let sealed = store
                    .seal_hub_session_cut(id, &items, author, receiver)
                    .map_err(storage)?;
                return seal_reply(store, sealed, true);
            }
            let author = state
                .enrollment()
                .ok_or_else(|| refusal("unavailable"))?
                .device_pseudonym;
            let reply = seal(store, id, &items, author)?;
            for session in sessions {
                crate::request_session_flush(state, session).map_err(storage)?;
            }
            Ok(reply)
        }
        "cut.release" => {
            let ks = state.enrollment().ok_or_else(|| refusal("unavailable"))?;
            let target = state
                .cloud_worker_target(&Value::Null, &ks, state.keystore.as_ref())
                .ok_or_else(|| refusal("unavailable"))?;
            // Probe the cloud plane before any local or cloud write. A Worker
            // below the retention plane answers with its version, which the
            // release refuses as `plane_version_unsupported`; no answer at
            // all is retryable.
            let plane = match target.ensure_cloud_plane_version() {
                Ok(version) => version,
                Err(crate::cloud::CloudError::CloudPlaneVersionMismatch { found }) => {
                    found.unwrap_or(0)
                }
                Err(_) => return Err(refusal("unavailable")),
            };
            release_with(
                store,
                id,
                plane,
                ks.device_pseudonym,
                || cloud_cut::cut_read(state, id),
                |author| cloud_cut::cut_write(state, id, CutKind::Abort, &[], author),
                |session| forced_fold(state, &target, &ks, session),
            )
        }
        "cut.read" => Ok(view(&read_cloud(state, id)?)),
        "cut.status" => match store.session_cut(id).map_err(storage)? {
            Some(row) => Ok(status(&row)),
            None => {
                cloud_cut::cut_read_unknown(state, id)?;
                Ok(json!({"state":"published"}))
            }
        },
        "cut.abort" => {
            let current = abort_with(store, id, |author| {
                cloud_cut::cut_write(state, id, CutKind::Abort, &[], author)
            })?;
            Ok(json!({"handoff":"aborted","state":current.state}))
        }
        "cut.handoff" => {
            let current = store
                .session_cut(id)
                .map_err(storage)?
                .ok_or_else(|| refusal("not_found"))?;
            let items = items(&current)?;
            with_cut_lanes(state, &items, || {
                let started = row(store.start_cut_handoff(id).map_err(storage)?)?;
                for item in &items {
                    state
                        .session_background
                        .verification
                        .cancel_waiting(item.session_ref);
                }
                Ok(status(&started)["handoff"].clone())
            })
        }
        "cut.takeover" => {
            let body = incoming(state, id)?;
            let row = row(store
                .start_cut_takeover(id, &body.items, body.author)
                .map_err(storage)?)?;
            let result = progress(&row.takeover, true, true);
            Ok(
                json!({"takeover":result["state"],"sessionRef":result["sessionRef"],"code":result["code"]}),
            )
        }
        "cut.accept" => {
            let body = incoming(state, id)?;
            with_cut_lanes(state, &body.items, || {
                let lifted = store.accept_cut_containers(&body.items).map_err(storage)?;
                Ok(json!({"lifted":lifted.iter().map(crate::hex16).collect::<Vec<_>>()}))
            })
        }
        _ => Err(unknown_method(crate::session_door::SERVICE_ID, method)),
    }
}

/// Seal a cut and name, in the reply, every trim request the seal cancelled.
/// The new cut reserves its containers, so a requested floor that no
/// persisted compaction plan carries yet falls back to the committed floor;
/// the participant asks again after the cut is released. While a compaction
/// plan is persisted the store refuses `cut_trim_in_flight` instead, because
/// that plan's CAS payload is frozen; the caller retries the seal later.
fn seal(store: &EngramStore, id: [u8; 16], items: &[CutItem], author: [u8; 16]) -> Result<Value> {
    let sealed = store
        .seal_session_cut_with_cancelled_floors(id, items, author)
        .map_err(storage)?;
    seal_reply(store, sealed, false)
}

fn seal_reply(
    store: &EngramStore,
    sealed: engram_store::SealSessionCut,
    hub: bool,
) -> Result<Value> {
    let row = row(sealed.outcome)?;
    let mut reply = if hub {
        crate::hub_cut_jobs::source_status(store, row.cut_id)?
    } else {
        status(&row)
    };
    reply["cancelledFloors"] = sealed
        .cancelled_floors
        .iter()
        .map(|floor| {
            json!({
                "sessionRef": crate::hex16(&floor.session_ref),
                "stream": floor.stream,
                "cancelledFloor": floor.requested_floor,
                "committedFloor": floor.committed_floor,
            })
        })
        .collect();
    Ok(reply)
}

/// The sessions whose confirmed-state mirror on this device lists `id` as a
/// reservation, each with whether this device holds that session's lease as
/// `Active`. Every session with a mirror has a lease row: the mirror is
/// written only by a completed fold or a takeover, both of which run under
/// the lease.
fn listing_containers(store: &EngramStore, id: [u8; 16]) -> Result<Vec<([u8; 16], bool)>> {
    let mut listing = Vec::new();
    for lease in store.lease_states().map_err(storage)? {
        if store
            .session_confirmed_state(lease.session_ref)
            .map_err(storage)?
            .is_some_and(|mirror| mirror.reservations.contains(&id))
        {
            listing.push((lease.session_ref, lease.state == LeaseState::Active));
        }
    }
    Ok(listing)
}

/// Pass a store refusal through only when `cut.release` documents it in
/// `session_door::RETENTION_REFUSALS`; anything else is `unavailable`, so the
/// method's refusal set stays closed.
fn release_error(error: engram_store::EngramStoreError) -> Value {
    match &error {
        engram_store::EngramStoreError::Conflict(conflict)
            if conflict.reason == "hub_cut_step_unavailable" =>
        {
            crate::hub_cut_jobs::step_unavailable()
        }
        engram_store::EngramStoreError::Conflict(conflict)
            if crate::session_door::RETENTION_REFUSALS
                .iter()
                .any(|r| r.code == conflict.reason && r.methods.contains(&"cut.release")) =>
        {
            refusal(conflict.reason)
        }
        _ => storage(error),
    }
}

/// `cut.release`: the mover tells engram a cut will never be needed again, so
/// its reservation may leave the signed commit and trim can proceed.
///
/// The device serves the call when it holds the `Active` lease of a session
/// whose confirmed commit lists the cut, when it holds a row for the cut, or
/// when it already released it. With no local row or listing container, a
/// verified empty published manifest also suffices: reservations live only in
/// the containers a cut names, so an empty cut has nothing to release. That
/// read-only path returns `published` with `reservationDropped: false`.
/// Otherwise it refuses before writing anything:
/// `lease_not_active` when a confirmed commit lists the cut but the lease is
/// not `Active`, else `cut_release_unknown`.
///
/// For an eligible call, unless already released or using the empty-manifest
/// path, the handler attempts to write an `Abort` receipt for the cut.
/// The cloud keeps the first receipt for a cut id forever, so the write is
/// also the probe: success or an existing abort means the cut is aborted (a
/// sealer that sends its manifest later gets `id_reused` and reconciles to
/// aborted), and an existing manifest receipt for the cut id gives the
/// `published` outcome. Its digest is not compared with a local row: a
/// manifest under this id is published, whoever's items it holds. The store then
/// updates any local row, and, only for a session whose lease is `Active` and
/// whose commit lists the cut, records the outcome in the released-cut set
/// that the fold planner subtracts from the reservations it signs.
///
/// `drive` then runs a forced fold for each such session, so the next signed
/// commit omits the cut. `reservationDropped` is true only when no confirmed
/// commit on this device still lists the cut: a fold that did not land
/// leaves it false, and the mover retries. A repeat returns the stored
/// outcome and reads `reservationDropped` the same way.
fn release_with(
    store: &EngramStore,
    id: [u8; 16],
    plane: u64,
    author: [u8; 16],
    read: impl FnOnce() -> Result<CutBody>,
    write: impl FnOnce([u8; 16]) -> Result<Value>,
    mut drive: impl FnMut([u8; 16]),
) -> Result<Value> {
    engram_core::session_plane::require_session_retention_plane(plane).map_err(refusal)?;
    let listing = listing_containers(store, id)?;
    let outcome = match store.released_session_cut(id).map_err(storage)? {
        Some(outcome) => outcome,
        None => {
            let held = store.session_cut(id).map_err(storage)?;
            if held.is_none() && !listing.iter().any(|(_, active)| *active) {
                if listing.is_empty() {
                    match read() {
                        Ok(body) if body.items.is_empty() => {
                            return Ok(json!({"outcome":"published","reservationDropped":false}));
                        }
                        Ok(_) => {}
                        Err(error) if error["error"] == "not_found" => {}
                        Err(_) => return Err(refusal("unavailable")),
                    }
                }
                return Err(refusal(if listing.is_empty() {
                    "cut_release_unknown"
                } else {
                    "lease_not_active"
                }));
            }
            // An abort receipt names the cut's sealer when this device knows
            // it, and this device otherwise.
            let outcome = match write(held.as_ref().map_or(author, |row| row.author)) {
                Ok(_) => ReleasedCutOutcome::Aborted,
                Err(error) if error["error"] == "id_reused" => match error["kind"].as_str() {
                    Some("abort") => ReleasedCutOutcome::Aborted,
                    Some("manifest") => ReleasedCutOutcome::Published,
                    _ => return Err(refusal("unavailable")),
                },
                Err(_) => return Err(refusal("unavailable")),
            };
            store
                .record_session_cut_release(id, outcome, plane)
                .map_err(release_error)?;
            outcome
        }
    };
    for (session, active) in &listing {
        if *active {
            drive(*session);
        }
    }
    let dropped = listing_containers(store, id)?.is_empty();
    Ok(json!({
        "outcome": match outcome {
            ReleasedCutOutcome::Aborted => "aborted",
            ReleasedCutOutcome::Published => "published",
        },
        "reservationDropped": dropped,
    }))
}

/// Run one forced writer pass for `session` under its upload lane. Failure is
/// not an error for the caller: the reservation simply stays listed until a
/// later fold, which the caller reports as `reservationDropped: false`.
fn forced_fold(
    state: &EngramState,
    target: &crate::cloud::CloudTarget,
    ks: &crate::keystore::Keystore,
    session: [u8; 16],
) {
    let lane = state.session_lane_for(session);
    let Ok(_lane) = lane.lock() else {
        return;
    };
    let Some(store) = state.store.as_ref() else {
        return;
    };
    let Ok(store) = store.enrollment_scope() else {
        return;
    };
    if let Err((code, message)) = drive_writer(state, target, ks, session, true, &store) {
        eprintln!(
            "cut.release: forced fold of session {} did not land: {code}: {message}",
            crate::hex16(&session)
        );
    }
}

#[cfg(test)]
type TestWriter =
    Box<dyn FnMut([u8; 16], bool) -> std::result::Result<session::WriterOutcome, (String, String)>>;
#[cfg(test)]
thread_local! {
    /// Stands in for the session writer in unit tests. It receives the
    /// session and the `force_fold` flag, and can change the store the way a
    /// completed fold would.
    static TEST_WRITER: std::cell::RefCell<Option<TestWriter>> =
        const { std::cell::RefCell::new(None) };
}

fn drive_writer(
    state: &EngramState,
    target: &crate::cloud::CloudTarget,
    ks: &crate::keystore::Keystore,
    session: [u8; 16],
    force_fold: bool,
    store: &EngramStore,
) -> std::result::Result<session::WriterOutcome, (String, String)> {
    #[cfg(test)]
    if let Some(outcome) = TEST_WRITER.with(|writer| {
        writer
            .borrow_mut()
            .as_mut()
            .map(|writer| writer(session, force_fold))
    }) {
        return outcome;
    }
    state.drive_session_writer_in_store(target, ks, session, force_fold, store)
}

/// Whether coverage must force a fold so that a confirmed commit lists the
/// cut before its manifest may be sent. That holds for a session whose
/// confirmed commit already carries a reservation table (it has a
/// confirmed-state mirror), and for any session once the cloud plane allows
/// such commits, since the next fold may write the first one. Without a
/// forced fold the writer returns early when nothing is pending, and the
/// reservation would never land.
fn reservation_needs_fold(
    store: &EngramStore,
    target: &crate::cloud::CloudTarget,
    session: [u8; 16],
) -> Result<bool> {
    Ok(store
        .session_confirmed_state(session)
        .map_err(storage)?
        .is_some()
        || crate::session_plane_version(target)
            >= engram_core::session_plane::SESSION_RETENTION_PLANE_VERSION)
}

/// A receipt records whether the cloud committed an abort or a cut manifest.
/// A failed PUT alone cannot distinguish an uncommitted write from a lost reply.
fn abort_with(
    store: &EngramStore,
    id: [u8; 16],
    write: impl FnOnce([u8; 16]) -> Result<Value>,
) -> Result<CutRow> {
    let mut current = row(store.abort_session_cut(id).map_err(storage)?)?;
    if current.state == CutState::Pending && current.publish_sent {
        match write(current.author) {
            Ok(_) => {
                current = row(store
                    .resolve_session_cut(id, CutState::Aborted, None)
                    .map_err(storage)?)?;
            }
            Err(error) if error["error"] == "id_reused" => {
                current = reconcile(store, id, &current, &error)?;
            }
            Err(_) => return Err(refusal("unavailable")),
        }
        // A committed manifest with this cut's digest preserves publication.
        // Abort only the associated container move; the cloud outcome is immutable.
        if current.state == CutState::Published {
            current = row(store.abort_session_cut(id).map_err(storage)?)?;
        }
    }
    Ok(current)
}

/// Resolve a row from the receipt the cloud already holds for its cut id.
/// An abort receipt resolves the row to `Aborted`, and the store adds every
/// cut resolved that way to the released-cut set, so the next fold drops its
/// reservation.
fn reconcile(
    store: &EngramStore,
    id: [u8; 16],
    current: &CutRow,
    receipt: &Value,
) -> Result<CutRow> {
    let (state, failure) = match receipt["kind"].as_str() {
        Some("abort") => (CutState::Aborted, None),
        Some("manifest") if receipt["digest"] == crate::hex_bytes(&current.digest) => {
            (CutState::Published, None)
        }
        Some("manifest") => (
            CutState::Failed,
            Some(json!({"code":"id_reused"}).to_string()),
        ),
        _ => return Err(refusal("unavailable")),
    };
    row(store
        .resolve_session_cut(id, state, failure)
        .map_err(storage)?)
}
fn fail(store: &EngramStore, row: &CutRow, session: [u8; 16], code: &str) -> Result<()> {
    store
        .resolve_session_cut(
            row.cut_id,
            CutState::Failed,
            Some(json!({"sessionRef":crate::hex16(&session),"code":code}).to_string()),
        )
        .map_err(storage)?;
    Ok(())
}

// One background driver per process; abort does not take this lane and can
// commit its receipt while the driver has an in-flight manifest PUT. Unenroll
// does not take it either, so a stuck job never holds up deleting the account.
pub(crate) static JOB_LANE: std::sync::Mutex<()> = std::sync::Mutex::new(());
pub(crate) fn tick(
    state: &EngramState,
    target: &crate::cloud::CloudTarget,
    ks: &crate::keystore::Keystore,
) {
    let Ok(_lane) = JOB_LANE.try_lock() else {
        return;
    };
    tick_in_lane(state, target, ks, lease_transport);
}

pub(crate) fn tick_in_lane<T: session::lease_driver::LeaseTransport>(
    state: &EngramState,
    target: &crate::cloud::CloudTarget,
    ks: &crate::keystore::Keystore,
    mut transport: impl FnMut(&crate::cloud::CloudTarget, &crate::keystore::Keystore, [u8; 16]) -> T,
) {
    let Ok(store) = store(state) else {
        return;
    };
    let Ok(store) = store.enrollment_scope() else {
        return;
    };
    let Ok(rows) = store.cloud_session_cuts() else {
        return;
    };
    for row in rows {
        let result = if row.state == CutState::Pending {
            cover(state, target, ks, &store, &row, &mut transport)
        } else if !row.handoff.is_empty() {
            move_containers(state, target, ks, &store, &row, false, &mut transport)
        } else if !row.takeover.is_empty() {
            move_containers(state, target, ks, &store, &row, true, &mut transport)
        } else {
            Ok(())
        };
        if let Err(error) = result {
            eprintln!("cut driver: {error}");
        }
    }
}
fn cover<T: session::lease_driver::LeaseTransport>(
    state: &EngramState,
    target: &crate::cloud::CloudTarget,
    ks: &crate::keystore::Keystore,
    store: &EngramStore,
    current: &CutRow,
    transport: &mut impl FnMut(&crate::cloud::CloudTarget, &crate::keystore::Keystore, [u8; 16]) -> T,
) -> Result<()> {
    if !current.publish_sent {
        let named = items(current)?;
        for session in named
            .iter()
            .map(|i| i.session_ref)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let lane = state.session_lane_for(session);
            let Ok(_lane) = lane.try_lock() else {
                return Ok(());
            };
            if store
                .session_hub_writer_refusal(session)
                .map_err(storage)?
                .is_some()
            {
                return Ok(());
            }
            if store
                .session_cut(current.cut_id)
                .map_err(storage)?
                .is_none()
            {
                return Ok(());
            }
            if store
                .get_lease_state(session)
                .map_err(storage)?
                .is_some_and(|r| {
                    matches!(
                        r.state,
                        LeaseState::Active | LeaseState::Uncertain | LeaseState::LocalOnly
                    )
                })
            {
                let signed = match transport(target, ks, session).signed_read(session) {
                    Ok(read) => read,
                    Err(_) => return Ok(()),
                };
                observe_lease(state, store, session, signed, ks.device_pseudonym)?;
                if signed.unexpired && signed.holder != ks.device_pseudonym {
                    return fail(store, current, session, "lease_held_elsewhere");
                }
            }
            if let Err(error) = crate::session_door::writable(state, session) {
                let code = error["error"].as_str().unwrap_or("lease_unavailable");
                if matches!(code, "lease_held_elsewhere" | "lease_not_writable") {
                    fail(store, current, session, code)?;
                }
                return Ok(());
            }
            // Coverage uploads the bytes named by the cut and confirms their cloud
            // heads; local admission only appends records and can work offline.
            // Resolve an in-flight renewal first, since uploads require a
            // confirmed active writer lease.
            let confirmed = state
                .session_writer_lease_row_in_store(target, ks, session, true, store)
                .map_err(route)?;
            if confirmed.state != LeaseState::Active {
                return Ok(());
            }
            let checked = row(store
                .prepare_session_cut(current.cut_id, false)
                .map_err(storage)?)?;
            if checked.state != CutState::Pending {
                return Ok(());
            }
            let lease = store
                .get_lease_state(session)
                .map_err(storage)?
                .ok_or_else(|| refusal("lease_unavailable"))?;
            if lease.pub_ok != engram_store::LeasePubOk::Ok {
                return fail(store, current, session, "publication_blocked");
            }
            let force_fold = reservation_needs_fold(store, target, session)?;
            match drive_writer(state, target, ks, session, force_fold, store)
                .map_err(route)?
                .require_upload()
            {
                Ok(_) => {}
                Err((code, _))
                    if matches!(
                        code.as_str(),
                        "batch_floor" | "lease_not_active" | "lease_acquiring"
                    ) =>
                {
                    return Ok(())
                }
                Err((code, _)) => {
                    return fail(store, current, session, &code);
                }
            }
            let last_seq = crate::read_fold_journal(store, session)
                .map_err(storage)?
                .confirmed_last_seq;
            for item in named.iter().filter(|i| i.session_ref == session) {
                let indexed = store
                    .session_stream_digest(session, &item.stream, item.end_offset)
                    .map_err(storage)?
                    .ok_or_else(|| refusal("cut_item_unknown"))?;
                if last_seq < indexed.seq {
                    return Ok(());
                }
            }
        }
        // The store sets `publish_sent` only when every named session's
        // confirmed commit lists the cut (a session with no confirmed-state
        // mirror carries no reservation table and needs none). The writer can
        // return without folding, for example when it resumed an older
        // pending plan, so a missing reservation means "try again on a later
        // pass": the cut stays `Pending` without `publish_sent`, still
        // reserves its containers locally, and is never failed for this.
        let ready = row(store
            .prepare_session_cut(current.cut_id, true)
            .map_err(storage)?)?;
        if ready.state != CutState::Pending || !ready.publish_sent {
            return Ok(());
        }
    }
    // Reload to check whether abort committed while uploads were finishing.
    // Without a persisted publish_sent reservation, no manifest may be sent.
    let Some(current) = store.session_cut(current.cut_id).map_err(storage)? else {
        return Ok(());
    };
    if current.state != CutState::Pending || !current.publish_sent {
        return Ok(());
    }
    match cloud_cut::cut_write(
        state,
        current.cut_id,
        CutKind::Manifest,
        &items(&current)?,
        current.author,
    ) {
        Ok(_) => match cloud_cut::cut_read(state, current.cut_id) {
            Ok(body) if cut::items_digest(&body.items).map_err(storage)? == current.digest => {
                store
                    .resolve_session_cut(current.cut_id, CutState::Published, None)
                    .map_err(storage)?;
            }
            Ok(_) => {
                store
                    .resolve_session_cut(
                        current.cut_id,
                        CutState::Failed,
                        Some(json!({"code":"id_reused"}).to_string()),
                    )
                    .map_err(storage)?;
            }
            Err(_) => {}
        },
        Err(error) if error["error"] == "id_reused" => {
            reconcile(store, current.cut_id, &current, &error)?;
        }
        Err(_) => {}
    }
    Ok(())
}

fn lease_transport(
    target: &crate::cloud::CloudTarget,
    ks: &crate::keystore::Keystore,
    session_ref: [u8; 16],
) -> session::lease_driver::CloudLeaseTransport {
    session::lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref,
        holder: ks.device_pseudonym,
    }
}
fn observe_lease(
    state: &EngramState,
    store: &EngramStore,
    session: [u8; 16],
    read: session::lease_driver::LeaseRead,
    holder: [u8; 16],
) -> Result<()> {
    if let Some(previous) = store.get_lease_state(session).map_err(storage)? {
        if (!read.unexpired
            || read.holder != holder
            || previous.classification_term != Some(read.term))
            && store
                .record_cut_lease_loss(
                    &previous,
                    read.term,
                    read.token_hash,
                    read.unexpired && read.holder != holder,
                )
                .map_err(storage)?
        {
            state
                .session_background
                .verification
                .cancel_waiting(session);
        }
    }
    Ok(())
}
fn move_containers<T: session::lease_driver::LeaseTransport>(
    state: &EngramState,
    target: &crate::cloud::CloudTarget,
    ks: &crate::keystore::Keystore,
    store: &EngramStore,
    current: &CutRow,
    takeover: bool,
    transport: &mut impl FnMut(&crate::cloud::CloudTarget, &crate::keystore::Keystore, [u8; 16]) -> T,
) -> Result<()> {
    let progress = if takeover {
        &current.takeover
    } else {
        &current.handoff
    };
    for (session, previous) in progress {
        if matches!(previous.as_str(), "released" | "taken_over" | "taken") {
            continue;
        }
        // A failed cut.handoff needs a new cut.handoff RPC to retry; receiver
        // cut.takeover work keeps retrying transient errors on writer ticks.
        if previous.starts_with("failed:") && !takeover {
            continue;
        }
        let session =
            engram_core::wire_hex::decode(session).ok_or_else(|| refusal("invalid_request"))?;
        let lane = state.session_lane_for(session);
        let Ok(_lane) = lane.try_lock() else {
            continue;
        };
        if store
            .session_hub_writer_refusal(session)
            .map_err(storage)?
            .is_some()
        {
            continue;
        }
        if store
            .session_cut(current.cut_id)
            .map_err(storage)?
            .is_none()
        {
            return Ok(());
        }
        // Accept and local lifecycle changes take this same session lane.
        // Do not let a delayed handoff act once the session is no longer
        // fenced by this cut, for example after an aborted move gave it back
        // to this computer.
        if !takeover
            && store.session_cut_fence(session).map_err(storage)? != Some((current.cut_id, true))
        {
            continue;
        }
        let result = (|| -> Result<&str> {
            let mut transport = transport(target, ks, session);
            let signed = transport
                .signed_read(session)
                .map_err(|e| storage(format!("{e:?}")))?;
            if !takeover {
                observe_lease(state, store, session, signed, ks.device_pseudonym)?;
                if signed.unexpired && signed.holder != ks.device_pseudonym {
                    return Ok("taken_over");
                }
                if !signed.unexpired {
                    return Ok("released");
                }
                if store
                    .get_lease_state(session)
                    .map_err(storage)?
                    .is_some_and(|row| {
                        matches!(
                            row.state,
                            LeaseState::Active
                                | LeaseState::Uncertain
                                | LeaseState::Handoff
                                | LeaseState::Ambiguous
                        )
                    })
                {
                    state.session_handoff_in_store(&json!({"sessionRef":crate::hex16(&session),"workerUrl":target.base_url,"accountJwt":target.jwt}),store).map_err(route)?;
                } else {
                    let (_, binding) = session::device_lease::read(target, ks.account_id, session)
                        .map_err(|error| storage(format!("{error:?}")))?;
                    if let Some(binding) =
                        binding.filter(|b| !b.released && b.holder_lease_unexpired)
                    {
                        if binding.holder_device.0 != ks.device_pseudonym {
                            return Ok("taken_over");
                        }
                        session::device_lease::release_observed(
                            target,
                            ks.account_id,
                            ks.device_pseudonym,
                            session,
                            &binding,
                            "cloud cut handoff",
                            session::device_lease::ObservedRelease::RebindOlderTerm,
                        )
                        .map_err(|error| {
                            state.log_session_recovery_failure(
                                session,
                                &format!("cloud cut handoff binding release: {error:?}"),
                            );
                            storage(format!("{error:?}"))
                        })?;
                    }
                }
                return Ok("released");
            }
            let lease = store.get_lease_state(session).map_err(storage)?;
            if lease
                .as_ref()
                .is_some_and(|r| r.state == LeaseState::TakeoverVerify)
            {
                if lease.as_ref().is_some_and(|r| r.acquire_id.is_some()) {
                    let mut driver =
                        session::lease_driver::LeaseDriver::load(store, session, transport)
                            .map_err(storage)?;
                    driver.resume_acquire().map_err(storage)?;
                }
                state
                    .complete_takeover_verify_in_store(target, ks, session, store)
                    .map_err(route)?;
            } else if !(signed.unexpired
                && signed.holder == ks.device_pseudonym
                && lease
                    .as_ref()
                    .is_some_and(|r| r.state == LeaseState::Active))
            {
                observe_lease(state, store, session, signed, ks.device_pseudonym)?;
                let mut driver =
                    session::lease_driver::LeaseDriver::load(store, session, transport)
                        .map_err(storage)?;
                if driver.state().lease
                    == engram_core::cloud::session_lease::LeaseState::AcquireAmbiguous
                {
                    driver.resume_acquire().map_err(storage)?;
                } else {
                    driver.acquire(true).map_err(storage)?;
                }
                // Verification stays on the background job, never on the RPC.
                state
                    .complete_takeover_verify_in_store(target, ks, session, store)
                    .map_err(route)?;
            }
            let ends = store.session_stream_offsets(session).map_err(storage)?;
            for item in items(current)?.iter().filter(|i| i.session_ref == session) {
                if ends.get(&item.stream) != Some(&item.end_offset) {
                    return Err(refusal("cut_end_stale"));
                }
            }
            Ok("taken")
        })();
        let next = match result {
            Ok(done) => done.to_string(),
            Err(error) => format!(
                "failed:{}",
                error["error"].as_str().unwrap_or("unavailable")
            ),
        };
        store
            .advance_cut_move(current.cut_id, takeover, session, previous, &next)
            .map_err(storage)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    const ID: [u8; 16] = [9; 16];
    fn descriptor(path: &std::path::Path) -> cortexkit_store_types::StorageDescriptor {
        cortexkit_store_types::StorageDescriptor {
            module_id: "cut-test".into(),
            storage_namespace: "engram".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: path.join("store.db").to_string_lossy().into(),
            },
        }
    }
    fn fixture() -> (session::TestDirectory, EngramStore, CutRow) {
        let mut unique = [0; 16];
        getrandom::getrandom(&mut unique).unwrap();
        let dir = session::TestDirectory(
            std::env::temp_dir().join(format!("cut-{}", crate::hex16(&unique))),
        );
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = EngramStore::open(&descriptor(&dir.0)).unwrap();
        store
            .append_session_record([1; 16], "reserved:mc", Some(0), 3, |offset| {
                session::records::encode(&session::records::Record {
                    stream: "reserved:mc".into(),
                    offset,
                    bytes: b"abc".to_vec(),
                })
            })
            .unwrap();
        let item = CutItem {
            session_ref: [1; 16],
            stream: "reserved:mc".into(),
            end_offset: 3,
            digest: Sha256::digest(b"abc").into(),
        };
        store.seal_session_cut(ID, &[item], [2; 16]).unwrap();
        let row = row(store.prepare_session_cut(ID, true).unwrap()).unwrap();
        (dir, store, row)
    }
    #[test]
    fn lost_abort_response_restart_reconciles_aborted() {
        let (dir, store, current) = fixture();
        let receipt = json!({"error":"id_reused","kind":"abort"});
        assert_eq!(
            abort_with(&store, ID, |_| Err(refusal("unavailable"))).unwrap_err()["error"],
            "unavailable"
        );
        assert_eq!(
            store.session_cut(ID).unwrap().unwrap().state,
            CutState::Pending
        );
        drop(store);
        let store = EngramStore::open(&descriptor(&dir.0)).unwrap();
        // Simulate resumed coverage after the cloud committed an abort but its
        // reply was lost; reconciliation must recognize the cut as aborted.
        let resolved = reconcile(&store, ID, &current, &receipt).unwrap();
        assert_eq!(
            resolved.state,
            CutState::Aborted,
            "abort receipt must reconcile to aborted"
        );
        assert_eq!(
            abort_with(&store, ID, |_| panic!(
                "terminal abort must not send another receipt"
            ))
            .unwrap()
            .state,
            CutState::Aborted
        );
        assert_eq!(status(&resolved)["state"], "aborted");
        assert_eq!(
            row(store
                .seal_session_cut(ID, &items(&current).unwrap(), current.author)
                .unwrap())
            .unwrap()
            .state,
            CutState::Aborted
        );
    }
    #[test]
    fn lost_manifest_response_restart_reconciles_published() {
        let (dir, store, current) = fixture();
        drop(store);
        let store = EngramStore::open(&descriptor(&dir.0)).unwrap();
        let receipt = json!({"error":"id_reused","kind":"manifest","digest":crate::hex_bytes(&current.digest)});
        let resolved = abort_with(&store, ID, |_| Err(receipt)).unwrap();
        assert_eq!(
            resolved.state,
            CutState::Published,
            "matching manifest receipt must reconcile to published"
        );
        assert!(resolved.abort_requested && !resolved.fenced);
        assert_eq!(status(&resolved)["handoff"]["state"], "aborted");
        assert_eq!(
            abort_with(&store, ID, |_| panic!("published abort is local"))
                .unwrap()
                .state,
            CutState::Published
        );
    }
    #[test]
    fn conflicting_manifest_receipt_fails_without_publication() {
        let (_dir, store, current) = fixture();
        let receipt = json!({"error":"id_reused","kind":"manifest","digest":"11".repeat(32)});
        assert_ne!(receipt["digest"], crate::hex_bytes(&current.digest));
        let resolved = abort_with(&store, ID, |_| Err(receipt)).unwrap();
        assert_eq!(
            resolved.state,
            CutState::Failed,
            "different manifest digest must fail, never publish"
        );
        assert_eq!(status(&resolved)["failure"]["code"], "id_reused");
        assert!(!resolved.fenced);
    }
    #[test]
    fn delayed_manifest_after_abort_never_overwrites_state() {
        let (_dir, store, current) = fixture();
        assert_eq!(
            abort_with(&store, ID, |_| Ok(json!({"kind":"abort"})))
                .unwrap()
                .state,
            CutState::Aborted
        );
        for receipt in [
            json!({"kind":"abort"}),
            json!({"kind":"manifest","digest":crate::hex_bytes(&current.digest)}),
            json!({"kind":"manifest","digest":"11".repeat(32)}),
        ] {
            assert_eq!(
                reconcile(&store, ID, &current, &receipt).unwrap().state,
                CutState::Aborted,
                "late receipt must not overwrite aborted"
            );
        }
    }
    #[test]
    fn cut_caller_item_validation_and_terminal_progress() {
        let (_dir, store, _) = fixture();
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        assert_eq!(
            execute(
                &state,
                "reserved:mc",
                "cut.read",
                &json!({"cutId":crate::hex16(&ID)})
            )
            .unwrap_err()["error"],
            "caller_forbidden"
        );
        assert_eq!(
            execute(
                &state,
                "reserved:entorhinal",
                "cut.takeover",
                &json!({"cutId":crate::hex16(&ID)})
            )
            .unwrap_err()["error"],
            "cut_not_published"
        );
        assert_eq!(
            execute(
                &state,
                "reserved:entorhinal",
                "cut.accept",
                &json!({"cutId":crate::hex16(&ID)})
            )
            .unwrap_err()["error"],
            "cut_not_published"
        );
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
            crate::cloud_cut::error_body(parse_items(&json!({"items":[bad]})).unwrap_err());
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
        let missing = crate::cloud_cut::error_body(parse_items(&json!({})).unwrap_err());
        assert_eq!(missing["detail"], json!({"field":"items"}));
        let progress_rows = BTreeMap::from([
            ("a".into(), "released".into()),
            ("b".into(), "taken_over".into()),
        ]);
        assert_eq!(progress(&progress_rows, false, true)["state"], "taken_over");
        assert_eq!(
            progress(&BTreeMap::from([("a".into(), "taken".into())]), true, true)["state"],
            "taken"
        );
        state
            .store
            .as_ref()
            .unwrap()
            .resolve_session_cut(ID, CutState::Published, None)
            .unwrap();
        for method in ["cut.takeover", "cut.accept"] {
            assert_eq!(
                execute(
                    &state,
                    "reserved:entorhinal",
                    method,
                    &json!({"cutId":crate::hex16(&ID)})
                )
                .unwrap_err()["error"],
                "invalid_request"
            );
        }
    }

    #[test]
    fn empty_cut_status_reaches_released_and_taken_without_containers() {
        let (_dir, store, _) = fixture();
        const EMPTY: [u8; 16] = [5; 16];
        let sealed = row(store.seal_session_cut(EMPTY, &[], [2; 16]).unwrap()).unwrap();
        assert_eq!(
            status(&sealed),
            json!({"state":"pending","handoff":{"state":"not_started"}})
        );
        store.prepare_session_cut(EMPTY, true).unwrap();
        let published = row(store
            .resolve_session_cut(EMPTY, CutState::Published, None)
            .unwrap())
        .unwrap();
        assert_eq!(
            status(&published)["handoff"]["state"],
            "not_started",
            "publication alone does not start the handoff"
        );
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        let cut = json!({"cutId":crate::hex16(&EMPTY)});
        assert_eq!(
            execute(&state, "reserved:entorhinal", "cut.handoff", &cut).unwrap(),
            json!({"state":"released"}),
            "a cut naming no containers is released as soon as handoff runs"
        );
        assert_eq!(
            execute(&state, "reserved:entorhinal", "cut.status", &cut).unwrap(),
            json!({"state":"published","handoff":{"state":"released"}})
        );
        assert_eq!(
            execute(&state, "reserved:entorhinal", "cut.abort", &cut).unwrap_err()["error"],
            "cut_handoff_started"
        );
        let store = state.store.as_ref().unwrap();
        let incoming = row(store.start_cut_takeover([6; 16], &[], [7; 16]).unwrap()).unwrap();
        assert_eq!(
            status(&incoming),
            json!({"state":"published","takeover":{"state":"taken"}}),
            "an incoming cut naming no containers has nothing left to take"
        );
    }

    #[test]
    fn cut_bound_reads_refuse_unverified_local_rows() {
        let (_dir, store, _) = fixture();
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        let params = json!({"sessionRef":crate::hex16(&[1;16]),"fromOffset":0,"limit":3,"cutId":crate::hex16(&ID)});
        for terminal in [None, Some(CutState::Aborted)] {
            if let Some(terminal) = terminal {
                state
                    .store
                    .as_ref()
                    .unwrap()
                    .resolve_session_cut(ID, terminal, None)
                    .unwrap();
            }
            assert_eq!(
                crate::session_door::execute(&state, "reserved:mc", "session.read", &params)
                    .unwrap_err()["error"],
                "cut_not_published",
                "a seal row is not a published manifest"
            );
        }
        // Even a local publication flag cannot substitute for a signed manifest.
        let (_dir, store, _) = fixture();
        store
            .resolve_session_cut(ID, CutState::Published, None)
            .unwrap();
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        assert!(
            crate::session_door::execute(&state, "reserved:mc", "session.read", &params).is_err(),
            "a publication flag alone must not authorize bytes"
        );
    }

    const SESSION: [u8; 16] = [1; 16];
    const MC: &str = "reserved:mc";

    /// A store holding `records` records of fifty `a` bytes each on SESSION's
    /// `reserved:mc` stream, with no lease row and no cut.
    fn container(records: usize) -> (session::TestDirectory, EngramStore) {
        let mut unique = [0; 16];
        getrandom::getrandom(&mut unique).unwrap();
        let dir = session::TestDirectory(
            std::env::temp_dir().join(format!("cut-{}", crate::hex16(&unique))),
        );
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = EngramStore::open(&descriptor(&dir.0)).unwrap();
        for _ in 0..records {
            store
                .append_session_record(SESSION, MC, None, 50, |offset| {
                    session::records::encode(&session::records::Record {
                        stream: MC.into(),
                        offset,
                        bytes: vec![b'a'; 50],
                    })
                })
                .unwrap();
        }
        (dir, store)
    }

    fn lease(store: &EngramStore, state: LeaseState) {
        store
            .put_lease_state(&engram_store::LeaseRow {
                session_ref: SESSION,
                state,
                classification_term: Some(1),
                classification_token_hash: Some([0; 32]),
                classification_cloud_durable: Some(true),
                last_token_hash: None,
                acquire_id: None,
                pub_ok: engram_store::LeasePubOk::Ok,
                renewal_deadline_unix_ms: None,
                ack_through_seq: 0,
            })
            .unwrap();
    }

    /// Record a confirmed commit for SESSION that signs `end` bytes of the
    /// stream at floor 0, covers `last_seq` records and lists `reservations`,
    /// the way a takeover writes it, then leave the lease in `after`. Tests
    /// use it to stand in for a fold that has just completed.
    fn confirm(
        store: &EngramStore,
        last_seq: u64,
        end: u64,
        reservations: &[[u8; 16]],
        after: LeaseState,
    ) {
        lease(store, LeaseState::TakeoverVerify);
        let empty = engram_core::session_index::RunningSha256::new();
        store
            .put_takeover_confirmed_state(
                SESSION,
                &engram_store::SessionConfirmedState {
                    last_seq,
                    streams: vec![engram_core::commit::SessionStream {
                        label: MC.into(),
                        floor: 0,
                        sha_chaining: empty.chaining_value(),
                        sha_tail: empty.tail().to_vec(),
                        end,
                    }],
                    reservations: reservations.to_vec(),
                },
            )
            .unwrap();
        lease(store, after);
    }

    fn item(store: &EngramStore) -> CutItem {
        let end = store.session_stream_offsets(SESSION).unwrap()[MC];
        CutItem {
            session_ref: SESSION,
            stream: MC.into(),
            end_offset: end,
            digest: store
                .session_stream_digest(SESSION, MC, end)
                .unwrap()
                .unwrap()
                .digest,
        }
    }

    fn code(result: Result<Value>) -> String {
        result.unwrap_err()["error"].as_str().unwrap().to_string()
    }

    fn listed(store: &EngramStore) -> Vec<[u8; 16]> {
        store
            .session_confirmed_state(SESSION)
            .unwrap()
            .map(|mirror| mirror.reservations)
            .unwrap_or_default()
    }

    /// A receipt write that a refused release must never reach.
    fn no_receipt(_: [u8; 16]) -> Result<Value> {
        panic!("a refused or repeated release must not write a receipt")
    }

    fn no_read() -> Result<CutBody> {
        panic!("a locally known cut must not need a cloud read")
    }

    #[test]
    fn cut_release_of_an_empty_published_cut_on_a_receiver_writes_nothing() {
        let (_dir, store) = container(0);
        let reply = release_with(
            &store,
            ID,
            3,
            [7; 16],
            || {
                Ok(CutBody {
                    author: [2; 16],
                    items: vec![],
                })
            },
            no_receipt,
            |_| panic!("an empty cut has no reservation to fold away"),
        );
        assert_eq!(
            reply,
            Ok(json!({"outcome":"published","reservationDropped":false}))
        );
        assert!(store.session_cut(ID).unwrap().is_none());
        assert!(store.released_session_cut(ID).unwrap().is_none());
        assert!(store.lease_states().unwrap().is_empty());
    }

    #[test]
    fn cut_release_of_a_published_cut_with_items_on_a_receiver_still_refuses() {
        let (_dir, store) = container(0);
        assert_eq!(
            code(release_with(
                &store,
                ID,
                3,
                [7; 16],
                || {
                    Ok(CutBody {
                        author: [2; 16],
                        items: vec![CutItem {
                            session_ref: SESSION,
                            stream: MC.into(),
                            end_offset: 50,
                            digest: Sha256::digest([b'a'; 50]).into(),
                        }],
                    })
                },
                no_receipt,
                |_| panic!("a refused release must not drive a fold"),
            )),
            "cut_release_unknown"
        );
        assert!(store.session_cut(ID).unwrap().is_none());
        assert!(store.released_session_cut(ID).unwrap().is_none());
    }

    #[test]
    fn cut_release_of_an_aborted_empty_cut_on_a_receiver_still_refuses() {
        let (_dir, store) = container(0);
        assert_eq!(
            code(release_with(
                &store,
                ID,
                3,
                [7; 16],
                // The cloud serves an Abort receipt as not_found, not as an
                // empty published manifest.
                || Err(refusal("not_found")),
                no_receipt,
                |_| panic!("a refused release must not drive a fold"),
            )),
            "cut_release_unknown"
        );
        assert!(store.session_cut(ID).unwrap().is_none());
        assert!(store.released_session_cut(ID).unwrap().is_none());
    }

    #[test]
    fn cut_release_on_a_receiver_maps_cloud_read_failures_to_unavailable() {
        let (_dir, store) = container(0);
        for error in ["unavailable", "verify_failed"] {
            assert_eq!(
                code(release_with(
                    &store,
                    ID,
                    3,
                    [7; 16],
                    || Err(refusal(error)),
                    no_receipt,
                    |_| panic!("an unanswered release must not drive a fold"),
                )),
                "unavailable"
            );
        }
        assert!(store.session_cut(ID).unwrap().is_none());
        assert!(store.released_session_cut(ID).unwrap().is_none());
    }

    #[test]
    fn release_refusals_are_documented_and_write_no_receipt() {
        let (_dir, store) = container(1);
        let mut codes = vec![
            code(release_with(
                &store,
                ID,
                2,
                [2; 16],
                no_read,
                no_receipt,
                |_| {},
            )),
            code(release_with(
                &store,
                ID,
                3,
                [2; 16],
                || Err(refusal("not_found")),
                no_receipt,
                |_| {},
            )),
        ];
        // A confirmed commit lists the cut, but this device neither holds
        // the lease as Active nor a row for the cut.
        confirm(&store, 1, 50, &[ID], LeaseState::LocalOnly);
        codes.push(code(release_with(
            &store,
            ID,
            3,
            [2; 16],
            no_read,
            no_receipt,
            |_| {},
        )));
        lease(&store, LeaseState::Active);
        codes.push(code(release_with(
            &store,
            ID,
            3,
            [2; 16],
            no_read,
            |_| Err(refusal("unavailable")),
            |_| panic!("no fold after an unanswered receipt"),
        )));
        codes.push(code(release_with(
            &store,
            ID,
            3,
            [2; 16],
            no_read,
            |_| Err(json!({"error":"id_reused"})),
            |_| panic!("no fold after an unreadable receipt"),
        )));
        assert_eq!(
            codes,
            [
                "plane_version_unsupported",
                "cut_release_unknown",
                "lease_not_active",
                "unavailable",
                "unavailable",
            ],
            "release refusals in order"
        );
        for code in &codes {
            assert!(
                crate::session_door::RETENTION_REFUSALS
                    .iter()
                    .any(|r| r.code == code.as_str() && r.methods.contains(&"cut.release")),
                "{code} is not documented for cut.release"
            );
        }
        assert!(store.released_session_cut(ID).unwrap().is_none());
        assert!(store.session_cut(ID).unwrap().is_none());
        assert_eq!(listed(&store), vec![ID]);
    }

    #[test]
    fn release_without_a_row_aborts_and_the_forced_fold_drops_the_reservation() {
        let (_dir, store) = container(1);
        confirm(&store, 1, 50, &[ID], LeaseState::Active);
        let mut driven = Vec::new();
        let reply = release_with(
            &store,
            ID,
            3,
            [2; 16],
            no_read,
            |author| {
                assert_eq!(author, [2; 16], "with no row the receipt names this device");
                Ok(json!({}))
            },
            |session| {
                driven.push(session);
                confirm(&store, 1, 50, &[], LeaseState::Active);
            },
        )
        .unwrap();
        assert_eq!(
            reply,
            json!({"outcome":"aborted","reservationDropped":true}),
            "the forced fold dropped the reservation"
        );
        assert_eq!(driven, vec![SESSION]);
        assert_eq!(
            store.released_session_cut(ID).unwrap(),
            Some(ReleasedCutOutcome::Aborted)
        );
        assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
        // A repeat after the dropping fold, still with no row, answers from
        // the released-cut set.
        assert_eq!(
            release_with(&store, ID, 3, [2; 16], no_read, no_receipt, |_| panic!(
                "nothing left to fold"
            ))
            .unwrap(),
            reply
        );
    }

    #[test]
    fn release_reports_the_reservation_kept_until_a_fold_omits_it() {
        let (_dir, store) = container(1);
        confirm(&store, 1, 50, &[ID], LeaseState::Active);
        // The forced fold does not land, as when the cloud is unreachable.
        let reply =
            release_with(&store, ID, 3, [2; 16], no_read, |_| Ok(json!({})), |_| {}).unwrap();
        assert_eq!(
            reply,
            json!({"outcome":"aborted","reservationDropped":false}),
            "a stored release is not a dropped reservation"
        );
        assert_eq!(
            store.released_session_cut(ID).unwrap(),
            Some(ReleasedCutOutcome::Aborted)
        );
        assert_eq!(listed(&store), vec![ID]);
        // The retry writes no second receipt and forces another fold.
        let reply = release_with(&store, ID, 3, [2; 16], no_read, no_receipt, |_| {
            confirm(&store, 1, 50, &[], LeaseState::Active)
        })
        .unwrap();
        assert_eq!(
            reply,
            json!({"outcome":"aborted","reservationDropped":true}),
            "the forced fold dropped the reservation"
        );
    }

    #[test]
    fn release_of_a_published_cut_keeps_publication_and_drops_its_reservation() {
        let (_dir, store) = container(1);
        let sealed = row(store
            .seal_session_cut(ID, &[item(&store)], [2; 16])
            .unwrap())
        .unwrap();
        store
            .resolve_session_cut(ID, CutState::Published, None)
            .unwrap();
        confirm(&store, 1, 50, &[ID], LeaseState::Active);
        let manifest = json!({"error":"id_reused","kind":"manifest","digest":crate::hex_bytes(&sealed.digest)});
        let reply = release_with(
            &store,
            ID,
            3,
            [7; 16],
            no_read,
            |author| {
                assert_eq!(author, [2; 16], "the receipt names the cut's sealer");
                Err(manifest)
            },
            |_| confirm(&store, 1, 50, &[], LeaseState::Active),
        )
        .unwrap();
        assert_eq!(
            reply,
            json!({"outcome":"published","reservationDropped":true}),
            "the forced fold dropped the reservation"
        );
        assert_eq!(
            store.session_cut(ID).unwrap().unwrap().state,
            CutState::Published
        );
        assert_eq!(
            store.released_session_cut(ID).unwrap(),
            Some(ReleasedCutOutcome::Published)
        );
        assert_eq!(
            release_with(&store, ID, 3, [7; 16], no_read, no_receipt, |_| {}).unwrap(),
            reply
        );
    }

    #[test]
    fn release_by_a_row_holder_without_the_lease_changes_only_the_row() {
        let (_dir, store) = container(1);
        store
            .seal_session_cut(ID, &[item(&store)], [2; 16])
            .unwrap();
        confirm(&store, 1, 50, &[ID], LeaseState::LocalOnly);
        for _ in 0..2 {
            assert_eq!(
                release_with(
                    &store,
                    ID,
                    3,
                    [7; 16],
                    no_read,
                    |_| Ok(json!({})),
                    |_| panic!("no forced fold without the active lease"),
                )
                .unwrap(),
                json!({"outcome":"aborted","reservationDropped":false})
            );
        }
        assert_eq!(
            store.session_cut(ID).unwrap().unwrap().state,
            CutState::Aborted
        );
        assert!(store.released_session_cut(ID).unwrap().is_none());
        assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));
    }

    #[test]
    fn abort_receipt_reconciliation_enters_the_released_set() {
        let (_dir, store, current) = fixture();
        assert!(store.released_session_cut(ID).unwrap().is_none());
        reconcile(
            &store,
            ID,
            &current,
            &json!({"error":"id_reused","kind":"abort"}),
        )
        .unwrap();
        assert_eq!(
            store.released_session_cut(ID).unwrap(),
            Some(ReleasedCutOutcome::Aborted)
        );
    }

    #[test]
    fn cut_release_is_a_declared_door_operation_served_only_to_entorhinal() {
        let _kdf_slot = crate::test_support::kdf();
        fn find_service<'a>(value: &'a Value, service: &str) -> Option<&'a Value> {
            match value {
                Value::Object(map) if map.get("service_id") == Some(&json!(service)) => Some(value),
                Value::Object(map) => map.values().find_map(|v| find_service(v, service)),
                Value::Array(items) => items.iter().find_map(|v| find_service(v, service)),
                _ => None,
            }
        }
        let wire = serde_json::to_value(crate::manifest(crate::DEFAULT_MODULE_ID)).unwrap();
        let door = find_service(&wire, crate::session_door::SERVICE_ID).unwrap();
        assert!(
            door["operations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|op| op == "cut.release" || op["name"] == "cut.release"),
            "the manifest declares cut.release: {door}"
        );
        let (_dir, store) = container(0);
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        let cut = json!({"cutId":crate::hex16(&ID)});
        let door = |stream: &str, params: &Value| {
            code(crate::session_door::execute(
                &state,
                stream,
                "cut.release",
                params,
            ))
        };
        assert_eq!(door("reserved:mc", &cut), "caller_forbidden");
        assert_eq!(door("reserved:entorhinal", &json!({})), "invalid_request");
        assert_eq!(
            door("reserved:entorhinal", &cut),
            "unavailable",
            "an unenrolled device cannot reach the cloud"
        );
    }

    #[test]
    fn seal_reply_names_cancelled_floors_and_refuses_while_a_compaction_is_planned() {
        let (_dir, store) = container(4);
        confirm(&store, 4, 200, &[], LeaseState::Active);
        store
            .declare_session_checkpoint(SESSION, MC, 100, 200, 3)
            .unwrap();
        store.request_session_trim(SESSION, MC, 100, 3).unwrap();
        let reply = seal(&store, ID, &[item(&store)], [2; 16]).unwrap();
        assert_eq!(reply["state"], "pending");
        let cancelled = json!([{"sessionRef":crate::hex16(&SESSION),"stream":MC,"cancelledFloor":100,"committedFloor":0}]);
        assert_eq!(
            reply["cancelledFloors"], cancelled,
            "the seal reply names the cancelled floor"
        );
        let trim = store.session_trim_status(SESSION, MC).unwrap();
        assert_eq!((trim.requested_floor, trim.committed_floor), (0, 0));
        assert_eq!(
            seal(&store, ID, &[item(&store)], [2; 16]).unwrap()["cancelledFloors"],
            cancelled,
            "an identical retry names the same cancellations"
        );

        store
            .record_session_cut_release(ID, ReleasedCutOutcome::Aborted, 3)
            .unwrap();
        store.request_session_trim(SESSION, MC, 100, 3).unwrap();
        let mut confirmed = store.session_confirmed_state(SESSION).unwrap().unwrap();
        let mut prefix = engram_core::session_index::RunningSha256::new();
        prefix.update(&[b'a'; 100]);
        confirmed.streams[0].floor = 100;
        confirmed.streams[0].sha_chaining = prefix.chaining_value();
        confirmed.streams[0].sha_tail = prefix.tail().to_vec();
        store
            .put_writer_compaction_plan(
                SESSION,
                &engram_store::WriterFoldPlan {
                    kind: engram_store::WriterFoldKind::Compaction,
                    plane_version: 3,
                    confirmed_state: Some(confirmed),
                    dropped_entries: vec![],
                    written_summaries: vec![],
                    bytes_verified: Default::default(),
                    next_compaction_seq: Some(7),
                    covered_through: 4,
                    last_seq: 4,
                    retention_floor: 3,
                    lease_term: 1,
                    account_generation: 1,
                    token_seq: 3,
                    token_header_hash: [9; 32],
                    signed_token_header: vec![7],
                    objects: vec![],
                    memberships: vec![],
                },
                b"publication",
            )
            .unwrap();
        assert_eq!(
            code(seal(&store, [3; 16], &[item(&store)], [2; 16])),
            "cut_trim_in_flight"
        );
        assert!(store.session_cut([3; 16]).unwrap().is_none());
        assert_eq!(
            store
                .session_trim_status(SESSION, MC)
                .unwrap()
                .requested_floor,
            100,
            "a refused seal cancels nothing"
        );
    }

    /// A lease transport whose signed read shows `holder` holding an
    /// unexpired lease at term 1; coverage needs nothing else from it.
    struct HeldLease([u8; 16]);
    impl session::lease_driver::LeaseTransport for HeldLease {
        fn holder(&self) -> [u8; 16] {
            self.0
        }
        fn acquire(
            &mut self,
            _: [u8; 16],
            _: [u8; 16],
            _: bool,
        ) -> std::result::Result<
            session::lease_driver::AcquireReply,
            session::lease_driver::TransportError,
        > {
            panic!("coverage of a held lease does not acquire")
        }
        fn renew(
            &mut self,
            _: [u8; 16],
            _: u64,
        ) -> std::result::Result<
            session::lease_driver::RenewReply,
            session::lease_driver::TransportError,
        > {
            panic!("coverage does not renew")
        }
        fn release(
            &mut self,
            _: [u8; 16],
            _: u64,
        ) -> std::result::Result<(), session::lease_driver::TransportError> {
            panic!("coverage does not release")
        }
        fn signed_read(
            &mut self,
            _: [u8; 16],
        ) -> std::result::Result<
            session::lease_driver::LeaseRead,
            session::lease_driver::TransportError,
        > {
            Ok(session::lease_driver::LeaseRead {
                term: 1,
                acquire_id: None,
                holder: self.0,
                released: false,
                unexpired: true,
                expiry_do_ms: u64::MAX,
                now_do_ms: 0,
                token_seq: 0,
                token_hash: [0; 32],
            })
        }
    }

    /// Replace the session writer with one that reports an upload and records
    /// each `force_fold` flag it was given.
    fn stub_writer() -> std::rc::Rc<std::cell::RefCell<Vec<bool>>> {
        let forced = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen = forced.clone();
        TEST_WRITER.with(|writer| {
            *writer.borrow_mut() = Some(Box::new(move |session, force| {
                assert_eq!(session, SESSION);
                seen.borrow_mut().push(force);
                Ok(session::WriterOutcome::Uploaded(0))
            }))
        });
        forced
    }

    /// An enrolled device with a pending cloud cut over one 50-byte record.
    /// The fold journal confirms coverage, but there is no manifest transport.
    fn covered_cut(with_mirror: bool) -> (session::TestDirectory, EngramState) {
        let _kdf_slot = crate::test_support::kdf();
        let (dir, store) = container(1);
        crate::write_fold_journal(
            &store,
            SESSION,
            &crate::FoldRecoveryJournal {
                confirmed_last_seq: 1,
                ..Default::default()
            },
        )
        .unwrap();
        store
            .seal_session_cut(ID, &[item(&store)], [2; 16])
            .unwrap();
        let keystore = crate::keystore::KeystoreFile::new(&dir.0);
        let state = EngramState {
            store: Some(store),
            keystore: Some(keystore),
            ..Default::default()
        };
        // A unique enrollment keeps this grant out of other tests' door cache.
        crate::test_support::enroll_local_only(&state);
        if with_mirror {
            confirm(
                state.store.as_ref().unwrap(),
                1,
                50,
                &[],
                LeaseState::Active,
            );
        }
        crate::test_support::activate_session_lease(&state, SESSION);
        (dir, state)
    }

    fn cover_pass(state: &EngramState, target: &crate::cloud::CloudTarget) -> CutRow {
        let store = state.store.as_ref().unwrap();
        let ks = state.enrollment_checked().unwrap().unwrap();
        let current = store.session_cut(ID).unwrap().unwrap();
        cover(
            state,
            target,
            &ks,
            store,
            &current,
            &mut |_: &crate::cloud::CloudTarget, ks: &crate::keystore::Keystore, _: [u8; 16]| {
                HeldLease(ks.device_pseudonym)
            },
        )
        .unwrap();
        store.session_cut(ID).unwrap().unwrap()
    }

    #[test]
    fn cover_publishes_only_after_a_forced_fold_lists_the_cut() {
        let (_dir, state) = covered_cut(true);
        let store = state.store.as_ref().unwrap();
        let server = crate::cloud::object_test_server::Server::new();
        let forced = stub_writer();
        // The writer reports a pass, but the confirmed commit still omits the
        // cut, as when it completed a fold planned before the seal.
        let current = cover_pass(&state, &server.target);
        assert_eq!(
            *forced.borrow(),
            vec![true],
            "coverage forces a fold exactly where a commit can carry reservations"
        );
        assert_eq!(current.state, CutState::Pending, "retried, never failed");
        assert!(!current.publish_sent && current.failure.is_none());
        assert!(
            store.released_session_cut(ID).unwrap().is_none(),
            "a cut no confirmed commit ever listed is not released by its omission"
        );
        assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));

        // The next fold lands the reservation, so coverage reserves the
        // manifest write. With no manifest transport configured, the cut
        // stays pending with publish_sent set.
        confirm(store, 1, 50, &[ID], LeaseState::Active);
        crate::test_support::activate_session_lease(&state, SESSION);
        let current = cover_pass(&state, &server.target);
        assert_eq!(*forced.borrow(), vec![true, true]);
        assert_eq!(current.state, CutState::Pending);
        assert!(current.publish_sent);

        // Once a commit has listed the cut, a later commit omitting it
        // releases it.
        confirm(store, 1, 50, &[], LeaseState::Active);
        assert_eq!(
            store.released_session_cut(ID).unwrap(),
            Some(ReleasedCutOutcome::Aborted)
        );
    }

    #[test]
    fn cover_forces_a_fold_only_where_a_commit_can_carry_reservations() {
        for (plane, force) in [(2u64, false), (3, true)] {
            let (_dir, state) = covered_cut(false);
            let server = crate::cloud::object_test_server::Server::new();
            server.objects.lock().unwrap().insert(
                "/health".into(),
                serde_json::to_vec(&json!({"status":"ok","version":plane})).unwrap(),
            );
            let forced = stub_writer();
            let current = cover_pass(&state, &server.target);
            assert_eq!(
                *forced.borrow(),
                vec![force],
                "coverage forces a fold exactly where a commit can carry reservations (plane {plane})"
            );
            assert!(
                current.publish_sent,
                "a session without a confirmed reservation table publishes once covered"
            );
        }
    }

    #[test]
    fn incoming_cut_refuses_unavailable_when_the_same_device_check_cannot_read_keys() {
        let _kdf_slot = crate::test_support::kdf();
        let (path, state) = crate::test_support::ceremony_test_state();
        let kf = state.keystore.as_ref().unwrap();
        kf.enroll_for_test();
        let own = state
            .enrollment_checked()
            .unwrap()
            .unwrap()
            .device_pseudonym;
        let manifest = |author: [u8; 16]| {
            move || {
                Ok::<_, Value>(CutBody {
                    author,
                    items: Vec::new(),
                })
            }
        };
        // With keys readable, a cut this device sealed is refused by name.
        assert_eq!(
            incoming_with(&state, ID, manifest(own)).unwrap_err(),
            sealed_here()
        );
        kf.simulate_vault_outage();
        // Without them the check cannot run, so neither this device's own cut
        // nor another device's may pass: both are retryable refusals.
        for author in [own, [0x77; 16]] {
            assert_eq!(
                incoming_with(&state, ID, manifest(author)).unwrap_err()["error"],
                "unavailable",
                "a key failure must refuse cut.takeover and cut.accept, not skip the same-device check"
            );
        }
        let _ = std::fs::remove_dir_all(path);
    }
    #[test]
    fn hub_and_cloud_cuts_agree_on_unsealed_handoff_and_abandonment_release() {
        let (_dir, store, cloud) = fixture();
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        let store = state.store.as_ref().unwrap();
        let hub = [211; 16];
        store
            .seal_hub_session_cut(hub, &[], cloud.author, [212; 16])
            .unwrap();
        let call = |method, id: [u8; 16]| {
            execute(
                &state,
                "reserved:entorhinal",
                method,
                &json!({"cutId":crate::hex16(&id)}),
            )
        };
        assert_eq!(
            call("cut.handoff", cloud.cut_id).unwrap_err()["error"],
            "cut_not_published"
        );
        assert_eq!(
            call("cut.handoff", hub).unwrap_err()["error"],
            "cut_not_published"
        );

        for failed in [false, true] {
            let cloud_id = [if failed { 213 } else { 214 }; 16];
            let hub_id = [if failed { 215 } else { 216 }; 16];
            store.seal_session_cut(cloud_id, &[], cloud.author).unwrap();
            store
                .seal_hub_session_cut(hub_id, &[], cloud.author, [212; 16])
                .unwrap();
            if failed {
                store
                    .resolve_session_cut(cloud_id, CutState::Failed, Some("unavailable".into()))
                    .unwrap();
                store
                    .fail_hub_source_upload(hub_id, "hub_unavailable")
                    .unwrap();
            }
            let legacy = release_with(
                store,
                cloud_id,
                engram_core::session_plane::SESSION_RETENTION_PLANE_VERSION,
                cloud.author,
                || panic!("a held cloud cut should not need a read"),
                |_| Ok(json!({})),
                |_| panic!("no reservations to fold"),
            )
            .unwrap();
            let expected = json!({"outcome":"aborted","reservationDropped":true});
            assert_eq!(legacy, expected);
            assert_eq!(call("cut.release", hub_id).unwrap(), legacy);
            assert_eq!(call("cut.release", hub_id).unwrap(), legacy);
        }
    }

    #[test]
    fn hub_receiver_handoff_refuses_as_an_unavailable_step() {
        let (_dir, store, _) = fixture();
        let receiver_cut = [217; 16];
        store
            .start_hub_takeover(
                receiver_cut,
                &engram_store::HubTakeoverRequest {
                    author: [2; 16],
                    manifest_sha256: [3; 32],
                    sealed_key: [4; 80],
                },
                [5; 16],
            )
            .unwrap();
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        assert_eq!(
            execute(
                &state,
                "reserved:entorhinal",
                "cut.handoff",
                &json!({"cutId":crate::hex16(&receiver_cut)}),
            )
            .unwrap_err(),
            json!({"error":"hub_cut_step_unavailable"})
        );
    }

    #[test]
    fn unknown_cut_is_not_found_without_enrollment_but_vault_outages_retry() {
        let _kdf_slot = crate::test_support::kdf();
        let (_, state) = crate::test_support::ceremony_test_state();
        let call = |method| {
            execute(
                &state,
                "reserved:entorhinal",
                method,
                &json!({"cutId":crate::hex16(&[42; 16])}),
            )
            .unwrap_err()
        };
        for method in ["cut.read", "cut.status", "cut.abort", "cut.handoff"] {
            assert_eq!(call(method)["error"], "not_found", "{method}");
        }
        assert_eq!(call("cut.release")["error"], "unavailable");
        let store = state.store.as_ref().unwrap();
        assert_eq!(
            release_with(
                store,
                [42; 16],
                engram_core::session_plane::SESSION_RETENTION_PLANE_VERSION,
                [1; 16],
                || Err(refusal("not_found")),
                |_| panic!("a missing cut should not be written"),
                |_| panic!("a missing cut is not folded")
            )
            .unwrap_err()["error"],
            "cut_release_unknown"
        );
        state.keystore.as_ref().unwrap().enroll_for_test();
        state.keystore.as_ref().unwrap().simulate_vault_outage();
        for method in ["cut.read", "cut.status"] {
            assert_eq!(call(method)["error"], "unavailable", "{method}");
        }
    }
}
