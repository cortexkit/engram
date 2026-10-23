//! A participant stream is a module's opaque bytes within a session container,
//! formed by concatenating its admitted records. The daemon-attested caller
//! module ID names it (`reserved:<module_id>`), so a request cannot choose
//! another module's stream.

use crate::agent_sync::{invalid_field, unknown_method};
use crate::{session, EngramState};
use engram_store::{DoorAppend, LeaseState, SessionRecordAppend};
use serde_json::{json, Value};
use subc_protocol::Principal;

pub const SERVICE_ID: &str = "session-door";
// Hex doubles opaque bytes in JSON. Leave room for fields and routing metadata
// within the daemon's 4 MiB frame in either direction, for every stream label.
const MAX_CALL_BYTES: usize = 1_048_576;
// ESR1 framing adds magic, label length, offset and payload length to the label
// and bytes. The writer's MAX_RECORD_BYTES independently bounds stored records.
const STORED_RECORD_OVERHEAD_BYTES: usize = 17;
// Serialize the verifier's short lease-row updates with the independent
// timer's re-acquire, so a newer fencing term is never overwritten.
pub(crate) static VERIFY_LEASE_LANE: std::sync::Mutex<()> = std::sync::Mutex::new(());
pub const METHODS: &[&str] = &[
    "session.admit",
    "session.read",
    "session.cover",
    "session.offsets",
    "cut.seal",
    "cut.abort",
    "cut.handoff",
    "cut.takeover",
    "cut.accept",
    "cut.status",
    "cut.read",
];
type Result<T> = std::result::Result<T, Value>;
fn refusal(code: &str) -> Value {
    json!({"error":code})
}
fn storage(error: impl std::fmt::Display) -> Value {
    json!({"error":"unavailable","message":error.to_string()})
}
fn route_error((code, message): (String, String)) -> Value {
    json!({"error":code,"message":message})
}
fn number(params: &Value, name: &str) -> Result<u64> {
    params[name].as_u64().ok_or_else(|| invalid_field(name))
}

pub fn stream(principal: Option<&Principal>, scoped: bool) -> Result<String> {
    let Some(Principal::Reserved { module_id }) = principal.filter(|_| !scoped) else {
        return Err(refusal("caller_forbidden"));
    };
    let label = format!("reserved:{module_id}");
    if label.len() > 64 {
        return Err(json!({"error":"stream_label_too_long","cap":64}));
    }
    Ok(label)
}

pub fn is_target(target: &subc_protocol::RouteTarget) -> bool {
    let value = serde_json::to_value(target).unwrap_or(Value::Null);
    value["kind"] == "internal_service" && value["service_id"] == SERVICE_ID
}

fn stored_payload_cap(stream: &str) -> usize {
    session::writer::MAX_RECORD_BYTES - STORED_RECORD_OVERHEAD_BYTES - stream.len()
}

/// Directory holding the session read cache for a module whose keystore lives
/// in `data_dir`. Unenroll and purge delete this directory, so it must be the
/// same path `read_cache` fills.
pub(crate) fn read_cache_dir(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("session-read-cache")
}

pub(crate) fn read_cache(
    state: &EngramState,
    ks: &crate::keystore::Keystore,
    session_ref: [u8; 16],
) -> std::result::Result<session::read_cache::ReadCache, (String, String)> {
    let root = state
        .keystore
        .as_ref()
        .map(|kf| kf.data_dir().to_path_buf())
        .or_else(|| {
            state
                .connection_file_path
                .parent()
                .map(std::path::Path::to_path_buf)
        })
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("engram-cache-{}", std::process::id()))
        });
    Ok(session::read_cache::ReadCache::new(
        read_cache_dir(&root),
        ks.account_id,
        session_ref,
    ))
}

fn offsets(state: &EngramState, session_ref: [u8; 16], stream: &str) -> Result<Value> {
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    let end = store
        .session_stream_offsets(session_ref)
        .map_err(storage)?
        .get(stream)
        .copied()
        .unwrap_or(0);
    let confirmed = crate::read_fold_journal(store, session_ref)
        .map_err(storage)?
        .confirmed_last_seq;
    // Missing index history is unknown coverage, not an admission failure.
    // Zero is the conservative wire lower bound until an indexed end is confirmed.
    let cloud = store
        .session_stream_covered_offset(session_ref, stream, confirmed)
        .map_err(storage)?
        .unwrap_or(0);
    Ok(json!({"durableOffset":end,"cloudOffset":cloud}))
}

/// Acquire or resume `Inactive`, `LocalOnly` and `AcquireAmbiguous` leases;
/// `Active` and `Uncertain` holders remain locally writable offline. When an
/// acquired session has a cloud token, the scheduler verifies and imports its
/// records before allowing new appends.
pub(crate) fn writable(state: &EngramState, session_ref: [u8; 16]) -> Result<()> {
    let store = state
        .store
        .as_ref()
        .ok_or_else(|| refusal("lease_unavailable"))?;
    let lease = store
        .get_lease_state(session_ref)
        .map_err(storage)?
        .map_or(LeaseState::Inactive, |row| row.state);
    if lease_admits(lease)? {
        return Ok(());
    }
    let ks = state
        .enrollment()
        .ok_or_else(|| refusal("lease_unavailable"))?;
    let target = crate::cloud_worker_target(&Value::Null, &ks, state.keystore.as_ref())
        .ok_or_else(|| refusal("lease_unavailable"))?;
    let ks = state
        .enrollment()
        .ok_or_else(|| refusal("lease_unavailable"))?;
    let transport = session::lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref,
        holder: ks.device_pseudonym,
    };
    let mut driver =
        session::lease_driver::LeaseDriver::load(store, session_ref, transport).map_err(storage)?;
    let mut acquired = if lease == LeaseState::AcquireAmbiguous {
        driver.resume_acquire()
    } else {
        driver.acquire(false)
    };
    // A higher term in a signed cloud read supersedes our locally recorded
    // lease term, but a released or expired lease still leaves the container
    // free. The driver records foreign_holder only for another device's
    // unexpired lease, so retry once when no such loss was recorded.
    if acquired.is_err()
        && driver.state().lease == engram_core::cloud::session_lease::LeaseState::LocalOnly
        && store
            .lease_loss_cause(session_ref)
            .map_err(storage)?
            .is_none()
    {
        acquired = driver.acquire(false);
    }
    if acquired.is_err() {
        if matches!(
            acquired,
            Err(session::lease_driver::DriverError::ForeignHolder)
        ) {
            return Err(refusal("lease_held_elsewhere"));
        }
        return Err(refusal(
            if lease == LeaseState::AcquireAmbiguous
                || matches!(acquired, Err(session::lease_driver::DriverError::Ambiguous))
            {
                "lease_acquiring"
            } else {
                "lease_unavailable"
            },
        ));
    }
    let cache = read_cache(state, &ks, session_ref).map_err(route_error)?;
    match crate::read_current_session_token_cached(&target, &ks, session_ref, Some(&cache))
        .map_err(|_| refusal("lease_unavailable"))?
    {
        None => state
            .complete_takeover_verify(&target, &ks, session_ref)
            .map_err(route_error),
        Some(_) => Err(refusal("lease_acquiring")),
    }
}

/// Whether a session in `lease` admits records now (`true`), needs its lease
/// acquired or resumed from the cloud first (`false`), or refuses.
fn lease_admits(lease: LeaseState) -> Result<bool> {
    match lease {
        LeaseState::Active | LeaseState::Uncertain => Ok(true),
        LeaseState::TakeoverVerify => Err(refusal("lease_acquiring")),
        LeaseState::Inactive | LeaseState::LocalOnly | LeaseState::AcquireAmbiguous => Ok(false),
        _ => Err(json!({"error":"lease_not_writable","state":format!("{lease:?}")})),
    }
}

/// Admit one record using local store work only, under the session's handoff
/// fence and without the upload lane, so an admit never waits for a writer
/// pass. The cut fence, the stream offset and the writable lease are checked
/// first for the error a caller sees, then again inside the append
/// transaction, which is what makes them binding. Returns `None`, having
/// appended nothing, when the lease must first be acquired or resumed from
/// the cloud.
fn admit_locally(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    bytes: &[u8],
) -> Result<Option<Value>> {
    let fence = state.session_handoff_fence_for(session_ref);
    let _fence = fence.lock().unwrap_or_else(|error| {
        eprintln!("engram: recovering poisoned session handoff fence");
        fence.clear_poison();
        error.into_inner()
    });
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    if let Some((id, handed_off)) = store.session_cut_fence(session_ref).map_err(storage)? {
        return Err(
            json!({"error":if handed_off {"container_handed_off"} else {"cut_pending_handoff"},"cutId":crate::hex16(&id)}),
        );
    }
    let end = store
        .session_stream_offsets(session_ref)
        .map_err(storage)?
        .get(stream)
        .copied()
        .unwrap_or(0);
    if from != end {
        return Err(json!({"error":"offset_mismatch","expectedOffset":end}));
    }
    let lease = store
        .get_lease_state(session_ref)
        .map_err(storage)?
        .map_or(LeaseState::Inactive, |row| row.state);
    if !lease_admits(lease)? {
        return Ok(None);
    }
    match store
        .append_session_door_record(session_ref, stream, from, bytes.len() as u64, |offset| {
            session::records::encode(&session::records::Record {
                stream: stream.into(),
                offset,
                bytes: bytes.to_vec(),
            })
        })
        .map_err(storage)?
    {
        DoorAppend::Record(SessionRecordAppend::Appended { .. }) => {
            offsets(state, session_ref, stream).map(Some)
        }
        DoorAppend::Record(SessionRecordAppend::OffsetMismatch { expected_offset }) => {
            Err(json!({"error":"offset_mismatch","expectedOffset":expected_offset}))
        }
        DoorAppend::Fenced { cut_id, handed_off } => Err(
            json!({"error":if handed_off {"container_handed_off"} else {"cut_pending_handoff"},"cutId":crate::hex16(&cut_id)}),
        ),
        // The lease changed after the read above. The store returns this
        // only for a lease that is not Active or Uncertain, so this either
        // refuses or sends the caller to acquire the lease.
        DoorAppend::LeaseNotWritable(lease) => {
            lease_admits(lease.unwrap_or(LeaseState::Inactive)).map(|_| None)
        }
    }
}

pub fn execute(state: &EngramState, stream: &str, method: &str, params: &Value) -> Result<Value> {
    // An unknown method is refused before any parameter is read, so a call
    // sent to the wrong service is named as such rather than as a missing
    // parameter of a method this service never had.
    if !METHODS.contains(&method) {
        return Err(unknown_method(SERVICE_ID, method));
    }
    if method.starts_with("cut.") {
        return crate::cut_ops::execute(state, stream, method, params);
    }
    let session_ref = EngramState::session_ref(params).map_err(|_| invalid_field("sessionRef"))?;
    match method {
        "session.admit" => {
            let from = number(params, "fromOffset")?;
            let encoded = params["bytes"]
                .as_str()
                .ok_or_else(|| invalid_field("bytes"))?;
            if encoded.len() > MAX_CALL_BYTES * 2 {
                return Err(json!({"error":"record_too_large","cap":MAX_CALL_BYTES}));
            }
            if encoded.len() > stored_payload_cap(stream) * 2 {
                return Err(json!({"error":"record_too_large","cap":stored_payload_cap(stream)}));
            }
            let bytes = crate::hex_decode(encoded).ok_or_else(|| invalid_field("bytes"))?;
            if let Some(reply) = admit_locally(state, session_ref, stream, from, &bytes)? {
                return Ok(reply);
            }
            // Acquiring or resuming the lease is cloud work on the lease, so
            // it takes the upload lane like every other lease driver and may
            // wait for a writer pass. Only this path can.
            let lane = state.session_lane_for(session_ref);
            let _lane = lane.lock().map_err(storage)?;
            writable(state, session_ref)?;
            admit_locally(state, session_ref, stream, from, &bytes)?
                .ok_or_else(|| refusal("lease_unavailable"))
        }
        // Local store reads only: never the writer, never the upload lane, so
        // it answers while an upload of this session is in flight. Unlike
        // session.cover, it does not flush.
        "session.offsets" => offsets(state, session_ref, stream),
        "session.cover" => {
            let lane = state.session_lane_for(session_ref);
            let _lane = lane.lock().map_err(storage)?;
            let ks = state
                .enrollment()
                .ok_or_else(|| refusal("lease_unavailable"))?;
            let target = crate::cloud_worker_target(&Value::Null, &ks, state.keystore.as_ref())
                .ok_or_else(|| refusal("lease_unavailable"))?;
            state
                .drive_session_writer(&target, &ks, session_ref, false)
                .map_err(route_error)?;
            offsets(state, session_ref, stream)
        }
        "session.read" => read(state, session_ref, stream, params),
        _ => Err(unknown_method(SERVICE_ID, method)),
    }
}

fn copy_range(
    record: &session::records::Record,
    stream: &str,
    from: u64,
    limit: usize,
    out: &mut Vec<u8>,
) {
    if record.stream != stream || out.len() == limit {
        return;
    }
    let end = record.offset + record.bytes.len() as u64;
    let next = from + out.len() as u64;
    if next >= record.offset && next < end {
        let start = (next - record.offset) as usize;
        let count = (limit - out.len()).min(record.bytes.len() - start);
        out.extend_from_slice(&record.bytes[start..start + count]);
    }
}

/// Copy `stream`'s bytes from `from` into `out`, up to `limit`, out of every WAL
/// seq this device still holds through `through` (zero reads nothing).
///
/// A seq the store does not hold contributes nothing and is never an error: a
/// completed fold deletes the seqs below its retention floor, and the WAL
/// watermark also counts seqs uploaded from elsewhere. `copy_range` only
/// extends `out` contiguously, so a missing seq leaves `out` short and the
/// caller reads the rest from the cloud. WAL reads are slab-bounded: no read
/// allocates the container's backlog.
fn copy_held_wal(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    through: u64,
    stream: &str,
    from: u64,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    let Some((first, last)) = store.session_wal_held_range(session_ref).map_err(storage)? else {
        return Ok(());
    };
    for seq in first..=last.min(through) {
        let Some(raw) = store
            .read_held_session_wal(session_ref, seq)
            .map_err(storage)?
        else {
            continue;
        };
        for record in session::records::decode(&raw).map_err(storage)? {
            copy_range(&record, stream, from, limit, out);
        }
        if out.len() == limit {
            break;
        }
    }
    Ok(())
}

fn read(state: &EngramState, session_ref: [u8; 16], stream: &str, params: &Value) -> Result<Value> {
    let from = number(params, "fromOffset")?;
    let limit = usize::try_from(number(params, "limit")?).map_err(|_| invalid_field("limit"))?;
    if limit > MAX_CALL_BYTES {
        return Err(json!({"error":"record_too_large","cap":MAX_CALL_BYTES}));
    }
    let cut_end = if let Some(id) = params.get("cutId") {
        let id = id
            .as_str()
            .and_then(engram_core::wire_hex::decode)
            .ok_or_else(|| invalid_field("cutId"))?;
        // `cut_ops::read` returns only a published manifest that verified
        // against its signature, the roster at its own control head and the
        // cutId binding, so the digest returned below is one the participant
        // can trust; a pending or unknown cut is refused before this point.
        let cut = crate::cut_ops::read(state, id)?;
        let item = cut
            .items
            .iter()
            .find(|i| i.session_ref == session_ref && i.stream == stream)
            .ok_or_else(|| refusal("cut_item_missing"))?;
        Some((item.end_offset, item.digest))
    } else {
        None
    };
    let cut_digest = cut_end.map(|(_, digest)| digest);
    let cut_end = cut_end.map(|(end, _)| end);
    if let Some(end) = cut_end {
        if from > end {
            return Err(json!({"error":"offset_out_of_range","streamEnd":end}));
        }
    }
    let limit = cut_end.map_or(limit, |end| limit.min(end.saturating_sub(from) as usize));
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    let mut end = store
        .session_stream_offsets(session_ref)
        .map_err(storage)?
        .get(stream)
        .copied()
        .unwrap_or(0);
    if let Some(bound) = cut_end {
        end = bound;
    }
    let mut bytes = Vec::new();
    let local_end = store.session_wal_watermark(session_ref).map_err(storage)?;
    // Only an indexed prefix matching the manifest can authorize local cut bytes.
    // Missing legacy index history is unknown, so use the cloud in that case.
    let mut cut_verified = match cut_end.zip(cut_digest) {
        Some((0, digest)) => engram_core::session_index::RunningSha256::new().finish() == digest,
        Some((bound, digest)) => store
            .session_stream_digest(session_ref, stream, bound)
            .map_err(storage)?
            .is_some_and(|indexed| indexed.digest == digest),
        None => true,
    };
    let local_read_end = if cut_verified { local_end } else { 0 };
    copy_held_wal(
        store,
        session_ref,
        local_read_end,
        stream,
        from,
        limit,
        &mut bytes,
    )?;
    let requested = end.saturating_sub(from).min(limit as u64) as usize;
    if !cut_verified
        || bytes.len() != requested
        || (local_end == 0 && end == 0)
        || (from > end && state.enrollment().is_some())
    {
        let ks = state
            .enrollment()
            .ok_or_else(|| refusal("lease_unavailable"))?;
        let target = crate::cloud_worker_target(&Value::Null, &ks, state.keystore.as_ref())
            .ok_or_else(|| refusal("lease_unavailable"))?;
        let cache = read_cache(state, &ks, session_ref).map_err(route_error)?;
        if let Some((_, token)) =
            crate::read_current_session_token_cached(&target, &ks, session_ref, Some(&cache))
                .map_err(storage)?
        {
            let mut cloud_bytes = Vec::new();
            let mut prefix = engram_core::session_index::RunningSha256::new();
            let ends = session::state::visit_records(
                &target,
                &ks,
                &token.body,
                Some(&cache),
                |_, record| {
                    if let Some(bound) = cut_end {
                        if record.stream == stream && record.offset < bound {
                            if record.offset != prefix.len() {
                                return Err("cut stream prefix is not contiguous".into());
                            }
                            let take =
                                (bound - record.offset).min(record.bytes.len() as u64) as usize;
                            prefix.update(&record.bytes[..take]);
                        }
                    }
                    copy_range(&record, stream, from, limit, &mut cloud_bytes);
                    Ok(())
                },
            )
            .map_err(storage)?;
            end = end.max(ends.get(stream).copied().unwrap_or(0));
            if let Some(bound) = cut_end {
                end = bound;
            }
            if let Some((bound, digest)) = cut_end.zip(cut_digest) {
                if prefix.len() != bound || prefix.finish() != digest {
                    return Err(refusal("unavailable"));
                }
                cut_verified = true;
            }
            // Unbound reads may include offline appends. Cut reads use only the
            // cloud prefix just checked against the manifest, never a local suffix.
            let stitch_end = if cut_end.is_none() { local_end } else { 0 };
            copy_held_wal(
                store,
                session_ref,
                stitch_end,
                stream,
                from,
                limit,
                &mut cloud_bytes,
            )?;
            bytes = cloud_bytes;
        }
    }
    if from > end {
        return Err(json!({"error":"offset_out_of_range","streamEnd":end}));
    }
    if !cut_verified || bytes.len() as u64 != end.saturating_sub(from).min(limit as u64) {
        return Err(refusal("unavailable"));
    }
    let mut reply = json!({"bytes":crate::hex_bytes(&bytes),"fromOffset":from,"endOffset":from+bytes.len() as u64,"streamEnd":end});
    // A cut-bound read also carries the stream's sealed SHA-256 over
    // [0, streamEnd), so an importer can check what it read against it.
    if let Some(digest) = cut_digest {
        reply["digest"] = json!(crate::hex_bytes(&digest));
    }
    Ok(reply)
}

pub async fn serve(
    frame: subc_protocol::Frame,
    writer: &tokio::sync::mpsc::Sender<subc_protocol::Frame>,
    state: &std::sync::Arc<EngramState>,
) -> std::result::Result<(), crate::ModuleError> {
    let binding = state
        .agent_routes
        .lock()
        .ok()
        .and_then(|routes| routes.get(&frame.header.channel).cloned());
    let request = serde_json::from_slice::<crate::ManagementRequest>(&frame.body).ok();
    let result = match (binding, request) {
        (Some(binding), Some(request)) if binding.epoch == frame.header.epoch => {
            match stream(binding.principal.as_ref(), binding.scoped) {
                Ok(label) => {
                    let state = std::sync::Arc::clone(state);
                    tokio::task::spawn_blocking(move || {
                        execute(&state, &label, &request.method, &request.params)
                    })
                    .await
                    .map_err(|e| crate::ModuleError::Message(e.to_string()))?
                }
                Err(error) => Err(error),
            }
        }
        _ => Err(refusal("caller_forbidden")),
    };
    let (ty, body) = match result {
        Ok(value) => (subc_protocol::FrameType::Response, json!({"result":value})),
        Err(error) => (
            subc_protocol::FrameType::Error,
            crate::agent_sync::error_body(error),
        ),
    };
    let (ty, body) = crate::reply::body(ty, &body)?;
    let reply = subc_protocol::Frame::build_with_version(
        frame.header.ver,
        ty,
        frame.header.flags,
        frame.header.channel,
        frame.header.epoch,
        frame.header.corr,
        body,
    )
    .map_err(|e| crate::ModuleError::Message(e.to_string()))?;
    crate::send(writer, reply).await
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (session::TestDirectory, EngramState) {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id).unwrap();
        let unique = crate::hex16(&id);
        let dir = session::TestDirectory(std::env::temp_dir().join(format!("door-{unique}")));
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = engram_store::EngramStore::open(&cortexkit_store_types::StorageDescriptor {
            module_id: unique,
            storage_namespace: "engram".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: dir.0.join("store.db").to_string_lossy().into(),
            },
        })
        .unwrap();
        let state = EngramState {
            store: Some(store),
            connection_file_path: dir.0.join("connection.json"),
            ..Default::default()
        };
        (dir, state)
    }
    fn active(state: &EngramState, id: [u8; 16]) {
        state
            .store
            .as_ref()
            .unwrap()
            .put_lease_state(&engram_store::LeaseRow {
                session_ref: id,
                state: LeaseState::Active,
                pub_ok: engram_store::LeasePubOk::Ok,
                classification_term: Some(1),
                classification_token_hash: Some([0; 32]),
                classification_cloud_durable: Some(false),
                last_token_hash: None,
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: None,
            })
            .unwrap();
    }
    fn params(id: [u8; 16], from: u64, bytes: &[u8]) -> Value {
        json!({"sessionRef":crate::hex16(&id),"fromOffset":from,"bytes":crate::hex_bytes(bytes)})
    }

    #[test]
    fn principal_label_and_scope_are_checked_before_storage() {
        assert_eq!(
            stream(Some(&Principal::Direct), false).unwrap_err()["error"],
            "caller_forbidden"
        );
        let principal = Principal::Reserved {
            module_id: "mc".into(),
        };
        assert_eq!(
            stream(Some(&principal), true).unwrap_err()["error"],
            "caller_forbidden"
        );
        assert_eq!(stream(Some(&principal), false).unwrap(), "reserved:mc");
        let long = Principal::Reserved {
            module_id: "x".repeat(56),
        };
        assert_eq!(
            stream(Some(&long), false).unwrap_err(),
            json!({"error":"stream_label_too_long","cap":64})
        );
    }

    #[test]
    fn oversized_admission_does_not_acquire_or_append() {
        let (_dir, state) = fixture();
        let id = [8; 16];
        let error = execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 0, &vec![0; MAX_CALL_BYTES + 1]),
        )
        .unwrap_err();
        assert_eq!(error["error"], "record_too_large");
        assert_eq!(error["cap"], 1_048_576);
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .get_lease_state(id)
            .unwrap()
            .is_none());
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .session_wal_watermark(id)
                .unwrap(),
            0
        );
    }

    #[test]
    fn largest_door_calls_fit_daemon_json_body() {
        const MAX_JSON_BODY_BYTES: usize = 4_194_283;
        let (_dir, state) = fixture();
        let id = [9; 16];
        active(&state, id);
        let label = format!("reserved:{}", "x".repeat(55));
        assert_eq!(label.len(), 64);
        let mut admission = params(id, 0, &vec![0xff; MAX_CALL_BYTES]);
        // A supplied stream is ignored in favor of the attested caller label,
        // but still occupies space if a producer includes it on the wire.
        admission["stream"] = json!(label);
        let mut request = json!({"method":"session.admit","params":admission});
        request["params"]["fromOffset"] = json!(u64::MAX);
        let wire = serde_json::to_vec(&request).unwrap();
        assert!(
            wire.len() < MAX_JSON_BODY_BYTES,
            "admit JSON exceeds daemon body limit: {}",
            wire.len()
        );
        request["params"]["fromOffset"] = json!(0);
        let request: crate::ManagementRequest = serde_json::from_value(request).unwrap();
        execute(&state, &label, &request.method, &request.params).unwrap();
        let mut reply = execute(
            &state,
            &label,
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":0,"limit":MAX_CALL_BYTES}),
        )
        .unwrap();
        assert_eq!(reply["bytes"].as_str().unwrap().len(), MAX_CALL_BYTES * 2);
        // Include the optional cut digest and maximum-width numeric fields.
        reply["digest"] = json!("f".repeat(64));
        for field in ["fromOffset", "endOffset", "streamEnd"] {
            reply[field] = json!(u64::MAX);
        }
        let wire = serde_json::to_vec(&json!({"result":reply})).unwrap();
        assert!(
            wire.len() < MAX_JSON_BODY_BYTES,
            "read JSON exceeds daemon body limit: {}",
            wire.len()
        );
    }

    #[test]
    fn oversized_read_is_refused_before_storage_for_every_stream() {
        let state = EngramState::default();
        for label in ["reserved:mc".to_owned(), "x".repeat(64)] {
            let error = execute(
                &state,
                &label,
                "session.read",
                &json!({
                    "sessionRef":crate::hex16(&[0; 16]), "fromOffset":0, "limit":1_048_577
                }),
            )
            .unwrap_err();
            assert_eq!(error, json!({"error":"record_too_large","cap":1_048_576}));
        }
    }

    #[test]
    fn byte_ranges_ignore_record_boundaries_and_other_principals() {
        let (_dir, state) = fixture();
        let id = [4; 16];
        active(&state, id);
        execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 0, b"one\npar"),
        )
        .unwrap();
        execute(
            &state,
            "reserved:broca",
            "session.admit",
            &params(id, 0, b"secret"),
        )
        .unwrap();
        let admitted = execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 7, b"tial\n\0\xff"),
        )
        .unwrap();
        assert_eq!(admitted, json!({"durableOffset":14,"cloudOffset":0}));
        let other = execute(
            &state,
            "reserved:broca",
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":0,"limit":64}),
        )
        .unwrap();
        assert_eq!(other["bytes"], crate::hex_bytes(b"secret"));
        let read = execute(&state,"reserved:mc","session.read", &json!({"sessionRef":crate::hex16(&id),"fromOffset":5,"limit":6,"stream":"reserved:broca"})).unwrap();
        assert_eq!(
            read,
            json!({"bytes":crate::hex_bytes(b"artial"),"fromOffset":5,"endOffset":11,"streamEnd":14})
        );
        let read = execute(
            &state,
            "reserved:mc",
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":14,"limit":6}),
        )
        .unwrap();
        assert_eq!(read["bytes"], "");
        let error = execute(
            &state,
            "reserved:mc",
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":15,"limit":6}),
        )
        .unwrap_err();
        assert_eq!(error["error"], "offset_out_of_range");
        let mismatch =
            execute(&state, "reserved:mc", "session.admit", &params(id, 0, b"x")).unwrap_err();
        let body: subc_protocol::ErrorBody =
            serde_json::from_value(crate::agent_sync::error_body(mismatch)).unwrap();
        assert_eq!(body.code, "offset_mismatch");
        assert_eq!(body.detail.unwrap()["expectedOffset"], 14);
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 2).unwrap();
        assert_eq!(
            offsets(&state, id, "reserved:mc").unwrap()["cloudOffset"],
            7
        );
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 3).unwrap();
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 1).unwrap();
        assert_eq!(
            offsets(&state, id, "reserved:mc").unwrap()["cloudOffset"],
            14
        );
    }

    /// Delete WAL seqs below `floor` the way a completed fold does.
    fn prune_wal_below(state: &EngramState, id: [u8; 16], floor: u64, last_seq: u64) {
        let store = state.store.as_ref().unwrap();
        let plan = engram_store::WriterFoldPlan {
            kind: engram_store::WriterFoldKind::Fold,
            plane_version: 2,
            confirmed_state: None,
            dropped_entries: Vec::new(),
            written_summaries: Vec::new(),
            bytes_verified: Default::default(),
            next_compaction_seq: None,
            covered_through: 0,
            last_seq,
            retention_floor: floor,
            lease_term: 1,
            account_generation: 1,
            token_seq: 1,
            token_header_hash: [0x51; 32],
            signed_token_header: Vec::new(),
            objects: Vec::new(),
            memberships: Vec::new(),
        };
        store.put_writer_fold_plan(id, &plan, &[]).unwrap();
        store
            .complete_writer_fold_plan(id, plan.token_header_hash)
            .unwrap();
        assert_eq!(
            store.session_wal_held_range(id).unwrap(),
            Some((floor, last_seq))
        );
    }

    #[test]
    fn read_after_fold_pruning_serves_held_seqs_and_sends_pruned_ones_to_the_cloud() {
        let (_dir, state) = fixture();
        let id = [10; 16];
        active(&state, id);
        for (at, record) in [b"aaa", b"bbb", b"ccc", b"ddd"].into_iter().enumerate() {
            execute(
                &state,
                "reserved:mc",
                "session.admit",
                &params(id, at as u64 * 3, record),
            )
            .unwrap();
        }
        prune_wal_below(&state, id, 3, 4);
        let read = |from: u64, limit: u64| {
            execute(
                &state,
                "reserved:mc",
                "session.read",
                &json!({"sessionRef":crate::hex16(&id),"fromOffset":from,"limit":limit}),
            )
        };
        // Bytes in pruned seqs go to the cloud path. This fixture is not
        // enrolled, so that path answers `lease_unavailable`. A seq missing
        // from the local WAL must never surface as a storage error.
        for (from, limit) in [(0, 64), (4, 1), (5, 4)] {
            let error = read(from, limit).unwrap_err();
            assert_eq!(
                error,
                json!({"error":"lease_unavailable"}),
                "read from {from} must fall back to the cloud, not fail on a pruned seq"
            );
        }
        // Bytes wholly inside seqs still held are served from the local WAL.
        assert_eq!(
            read(6, 64).unwrap(),
            json!({"bytes":crate::hex_bytes(b"cccddd"),"fromOffset":6,"endOffset":12,"streamEnd":12})
        );
        assert_eq!(read(7, 4).unwrap()["bytes"], crate::hex_bytes(b"ccdd"));
        assert_eq!(read(12, 6).unwrap()["bytes"], "");
    }

    /// Run `call` on another thread while this thread holds the session's
    /// upload lane, as a writer pass does for its whole cloud upload, and
    /// return what the call answered within ten seconds (`None` if it waited).
    fn answered_while_lane_held(
        state: &EngramState,
        id: [u8; 16],
        call: impl FnOnce(&EngramState) -> Result<Value> + Send,
    ) -> Option<Result<Value>> {
        let lane = state.session_lane_for(id);
        let held = lane.lock().unwrap();
        std::thread::scope(|scope| {
            let (done, answered) = std::sync::mpsc::channel();
            scope.spawn(move || {
                let _ = done.send(call(state));
            });
            let outcome = answered
                .recv_timeout(std::time::Duration::from_secs(10))
                .ok();
            drop(held);
            outcome
        })
    }

    #[test]
    fn admit_does_not_wait_for_a_writer_pass_holding_the_upload_lane() {
        let (_dir, state) = fixture();
        let id = [5; 16];
        active(&state, id);
        execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 0, b"abc"),
        )
        .unwrap();
        let admitted = answered_while_lane_held(&state, id, |state| {
            execute(state, "reserved:mc", "session.admit", &params(id, 3, b"de"))
        })
        .expect("an admit on an active lease waited for the upload lane");
        assert_eq!(
            admitted.unwrap(),
            json!({"durableOffset":5,"cloudOffset":0})
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .session_wal_watermark(id)
                .unwrap(),
            2
        );
    }

    #[test]
    fn offsets_answer_while_a_writer_pass_holds_the_upload_lane() {
        let (_dir, state) = fixture();
        let id = [6; 16];
        active(&state, id);
        execute(
            &state,
            "reserved:mc",
            "session.admit",
            &params(id, 0, b"abc"),
        )
        .unwrap();
        execute(
            &state,
            "reserved:broca",
            "session.admit",
            &params(id, 0, b"z"),
        )
        .unwrap();
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 1).unwrap();
        let request = json!({"sessionRef":crate::hex16(&id)});
        let offsets = answered_while_lane_held(&state, id, |state| {
            execute(state, "reserved:mc", "session.offsets", &request)
        })
        .expect("session.offsets waited for the upload lane");
        assert_eq!(offsets.unwrap(), json!({"durableOffset":3,"cloudOffset":3}));
        assert_eq!(
            execute(&state, "reserved:broca", "session.offsets", &request).unwrap(),
            json!({"durableOffset":1,"cloudOffset":0}),
            "each caller sees only its own stream"
        );
        assert_eq!(
            execute(&state, "reserved:other", "session.offsets", &request).unwrap(),
            json!({"durableOffset":0,"cloudOffset":0})
        );
    }

    #[test]
    fn operator_admission_refuses_reserved_labels_without_advancing_end() {
        let (_dir, state) = fixture();
        let id = [7; 16];
        active(&state, id);
        let error = state.session_admit(&json!({"sessionRef":crate::hex16(&id),"stream":"reserved:mc","fromOffset":0,"walBytes":"ff"})).unwrap_err();
        assert_eq!(error.0, "invalid_request");
        assert!(error.1.contains("reserved:mc"));
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .session_stream_offsets(id)
            .unwrap()
            .is_empty());
        let own = state.session_admit(&json!({"sessionRef":crate::hex16(&id),"stream":"host","fromOffset":0,"walBytes":"ff"})).unwrap();
        assert_eq!(own["durableOffset"], 1);
    }

    /// Send one request through the service's real dispatch as
    /// `reserved:entorhinal` and decode the refusal it returns.
    async fn entorhinal_refusal(method: &str, params: Value) -> subc_protocol::ErrorBody {
        let state = std::sync::Arc::new(EngramState::default());
        state.agent_routes.lock().unwrap().insert(
            1,
            crate::agent_sync::Binding {
                epoch: 1,
                principal: Some(Principal::Reserved {
                    module_id: "entorhinal".into(),
                }),
                scoped: false,
                kind: crate::agent_sync::BindingKind::SessionDoor,
            },
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let frame = subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            crate::control_flags(),
            1,
            1,
            1,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .unwrap();
        serve(frame, &tx, &state).await.unwrap();
        let reply = rx.recv().await.unwrap();
        assert_eq!(reply.header.ty, subc_protocol::FrameType::Error);
        serde_json::from_slice(&reply.body).unwrap()
    }

    #[tokio::test]
    async fn session_door_refusals_name_the_unknown_method_or_missing_field() {
        for method in ["record.read", "cut.unknown", "identity_log.append"] {
            let error = entorhinal_refusal(method, json!({})).await;
            assert_eq!(error.code, "invalid_request");
            assert_eq!(
                error.detail,
                Some(json!({"method":method,"service":"session-door"})),
                "an unknown method names itself and the service"
            );
            assert!(error.message.contains(method), "{}", error.message);
        }
        for method in ["cut.seal", "cut.status", "cut.read", "cut.handoff"] {
            let error = entorhinal_refusal(method, json!({"items":[]})).await;
            assert_eq!(error.code, "invalid_request");
            assert_eq!(error.detail, Some(json!({"field":"cutId"})), "{method}");
            assert!(error.message.contains("cutId"), "{}", error.message);
        }
        let error = entorhinal_refusal("session.read", json!({"fromOffset":0,"limit":1})).await;
        assert_eq!(error.detail, Some(json!({"field":"sessionRef"})));
        let error = entorhinal_refusal(
            "session.read",
            json!({"sessionRef":"00".repeat(16),"limit":1}),
        )
        .await;
        assert_eq!(error.detail, Some(json!({"field":"fromOffset"})));
    }

    #[tokio::test]
    async fn offsets_refuse_callers_like_the_other_door_methods() {
        async fn refused(
            principal: Principal,
            scoped: bool,
            params: Value,
        ) -> subc_protocol::ErrorBody {
            let state = std::sync::Arc::new(EngramState::default());
            state.agent_routes.lock().unwrap().insert(
                1,
                crate::agent_sync::Binding {
                    epoch: 1,
                    principal: Some(principal),
                    scoped,
                    kind: crate::agent_sync::BindingKind::SessionDoor,
                },
            );
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            let frame = subc_protocol::Frame::build(
                subc_protocol::FrameType::Request,
                crate::control_flags(),
                1,
                1,
                1,
                serde_json::to_vec(&json!({"method":"session.offsets","params":params})).unwrap(),
            )
            .unwrap();
            serve(frame, &tx, &state).await.unwrap();
            let reply = rx.recv().await.unwrap();
            assert_eq!(reply.header.ty, subc_protocol::FrameType::Error);
            serde_json::from_slice(&reply.body).unwrap()
        }
        let session = json!({"sessionRef":"00".repeat(16)});
        assert_eq!(
            refused(Principal::Direct, false, session.clone())
                .await
                .code,
            "caller_forbidden"
        );
        let module = Principal::Reserved {
            module_id: "mc".into(),
        };
        assert_eq!(
            refused(module.clone(), true, session).await.code,
            "caller_forbidden",
            "a session-scoped caller is refused"
        );
        let missing = refused(module, false, json!({})).await;
        assert_eq!(missing.code, "invalid_request");
        assert_eq!(missing.detail, Some(json!({"field":"sessionRef"})));
        assert!(METHODS.contains(&"session.offsets"));
    }

    #[tokio::test]
    async fn direct_route_is_refused_caller_forbidden() {
        let state = std::sync::Arc::new(EngramState::default());
        state.agent_routes.lock().unwrap().insert(
            1,
            crate::agent_sync::Binding {
                epoch: 1,
                principal: Some(Principal::Direct),
                scoped: false,
                kind: crate::agent_sync::BindingKind::SessionDoor,
            },
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let frame = subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            crate::control_flags(),
            1,
            1,
            1,
            serde_json::to_vec(&json!({"method":"session.admit","params":{}})).unwrap(),
        )
        .unwrap();
        serve(frame, &tx, &state).await.unwrap();
        let reply = rx.recv().await.unwrap();
        let error: subc_protocol::ErrorBody = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(error.code, "caller_forbidden");
    }
}
