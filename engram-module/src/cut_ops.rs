//! Publish cut manifests that record session-stream ends, and move the named
//! session containers between devices using engram's session upload and lease
//! machinery.

use crate::agent_sync::{invalid_field, unknown_method};
use crate::{agent_sync, session, EngramState};
use engram_core::{
    agent_sync::{CutBody, CutKind},
    cut::{self, CutItem},
};
use engram_store::{CutOutcome, CutRow, CutState, EngramStore, LeaseState};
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
            // The store refuses `invalid_request` only for a takeover of a cut
            // this device sealed; name the parameter that pointed at it.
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
/// `invalid_request` for one field of `items[index]`, in the same shape the
/// device-streams service uses for a bad entry: `field` plus `index`.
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
pub(crate) fn read(state: &EngramState, id: [u8; 16]) -> Result<CutBody> {
    if let Some(row) = store(state)?
        .session_cut(id)
        .map_err(storage)?
        .filter(|r| r.local)
    {
        return Ok(CutBody {
            author: row.author,
            items: items(&row)?,
        });
    }
    agent_sync::cut_read(state, id)
}
fn incoming(state: &EngramState, id: [u8; 16]) -> Result<CutBody> {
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
    let body = agent_sync::cut_read(state, id)?;
    if state
        .enrollment()
        .is_some_and(|ks| ks.device_pseudonym == body.author)
    {
        return Err(sealed_here());
    }
    Ok(body)
}

pub fn execute(state: &EngramState, stream: &str, method: &str, params: &Value) -> Result<Value> {
    if stream != "reserved:entorhinal" {
        return Err(refusal("caller_forbidden"));
    }
    let id = id(params)?;
    let store = store(state)?;
    match method {
        "cut.seal" => {
            let items = parse_items(params)?;
            let author = state
                .enrollment()
                .ok_or_else(|| refusal("unavailable"))?
                .device_pseudonym;
            Ok(status(&row(store
                .seal_session_cut(id, &items, author)
                .map_err(storage)?)?))
        }
        "cut.read" => Ok(view(&read(state, id)?)),
        "cut.status" => match store.session_cut(id).map_err(storage)? {
            Some(row) => Ok(status(&row)),
            None => {
                agent_sync::cut_read(state, id)?;
                Ok(json!({"state":"published"}))
            }
        },
        "cut.abort" => {
            let current = abort_with(store, id, |author| {
                agent_sync::cut_write(state, id, CutKind::Abort, &[], author)
            })?;
            Ok(json!({"handoff":"aborted","state":current.state}))
        }
        "cut.handoff" => {
            Ok(status(&row(store.start_cut_handoff(id).map_err(storage)?)?)["handoff"].clone())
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
            let lifted = store.accept_cut_containers(&body.items).map_err(storage)?;
            Ok(json!({"lifted":lifted.iter().map(crate::hex16).collect::<Vec<_>>()}))
        }
        _ => Err(unknown_method(crate::session_door::SERVICE_ID, method)),
    }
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
    let Ok(rows) = store.session_cuts() else {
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
                observe_lease(store, session, signed, ks.device_pseudonym)?;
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
            match state
                .drive_session_writer_in_store(target, ks, session, false, store)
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
        let ready = row(store
            .prepare_session_cut(current.cut_id, true)
            .map_err(storage)?)?;
        if ready.state != CutState::Pending {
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
    match agent_sync::cut_write(
        state,
        current.cut_id,
        CutKind::Manifest,
        &items(&current)?,
        current.author,
    ) {
        Ok(_) => match agent_sync::cut_read(state, current.cut_id) {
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
    store: &EngramStore,
    session: [u8; 16],
    read: session::lease_driver::LeaseRead,
    holder: [u8; 16],
) -> Result<()> {
    if let Some(previous) = store.get_lease_state(session).map_err(storage)? {
        if !read.unexpired
            || read.holder != holder
            || previous.classification_term != Some(read.term)
        {
            store
                .record_cut_lease_loss(
                    &previous,
                    read.term,
                    read.token_hash,
                    read.unexpired && read.holder != holder,
                )
                .map_err(storage)?;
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
        let result = (|| -> Result<&str> {
            let mut transport = transport(target, ks, session);
            let signed = transport
                .signed_read(session)
                .map_err(|e| storage(format!("{e:?}")))?;
            if !takeover {
                observe_lease(store, session, signed, ks.device_pseudonym)?;
                if signed.unexpired && signed.holder != ks.device_pseudonym {
                    return Ok("taken_over");
                }
                if !signed.unexpired {
                    return Ok("released");
                }
                state.session_handoff_in_store(&json!({"sessionRef":crate::hex16(&session),"workerUrl":target.base_url,"accountJwt":target.jwt}),store).map_err(route)?;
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
                observe_lease(store, session, signed, ks.device_pseudonym)?;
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
            crate::agent_sync::error_body(parse_items(&json!({"items":[bad]})).unwrap_err());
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
        let missing = crate::agent_sync::error_body(parse_items(&json!({})).unwrap_err());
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
    fn cut_bound_reads_never_extend_to_the_live_end() {
        let (_dir, store, current) = fixture();
        store
            .resolve_session_cut(ID, CutState::Aborted, None)
            .unwrap();
        store
            .append_session_record([1; 16], "reserved:mc", Some(3), 2, |offset| {
                session::records::encode(&session::records::Record {
                    stream: "reserved:mc".into(),
                    offset,
                    bytes: b"de".to_vec(),
                })
            })
            .unwrap();
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        let bound=crate::session_door::execute(&state,"reserved:mc","session.read",&json!({"sessionRef":crate::hex16(&[1;16]),"fromOffset":1,"limit":4,"cutId":crate::hex16(&ID)})).unwrap();
        assert_eq!(bound["bytes"], crate::hex_bytes(b"bc"));
        assert_eq!(
            bound["streamEnd"], 3,
            "cut-bound reads must stop at the manifest end"
        );
        let sealed = items(&current)
            .unwrap()
            .into_iter()
            .find(|i| i.session_ref == [1; 16] && i.stream == "reserved:mc")
            .unwrap();
        assert_eq!(
            bound["digest"],
            crate::hex_bytes(&sealed.digest),
            "cut-bound reads must carry the sealed stream digest"
        );
        let unbound = crate::session_door::execute(
            &state,
            "reserved:mc",
            "session.read",
            &json!({"sessionRef":crate::hex16(&[1;16]),"fromOffset":1,"limit":4}),
        )
        .unwrap();
        assert!(
            unbound.get("digest").is_none(),
            "only cut-bound reads carry a digest: {unbound}"
        );
        assert_eq!(crate::session_door::execute(&state,"reserved:mc","session.read",&json!({"sessionRef":crate::hex16(&[1;16]),"fromOffset":4,"limit":1,"cutId":crate::hex16(&ID)})).unwrap_err()["error"],"offset_out_of_range");
        assert_eq!(read(&state, ID).unwrap().items, items(&current).unwrap());
    }
}
