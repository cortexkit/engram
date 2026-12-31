use crate::session_runtime::signers::Signers;
use crate::*;

pub(crate) fn session_archive_ids(status: &serde_json::Value) -> Result<Vec<[u8; 16]>, String> {
    status["cumulativeArchiveIndex"]
        .as_array()
        .ok_or_else(|| "session status has no cumulative archive index".to_string())?
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(hex_to_16)
                .ok_or_else(|| "session status contains an invalid archive id".to_string())
        })
        .collect()
}

#[cfg(test)]
thread_local! {
    pub(crate) static TAKEOVER_VERIFY_BEFORE_IMPORT: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
    pub(crate) static TAKEOVER_VERIFY_BEFORE_RECORD: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
    pub(crate) static TAKEOVER_VERIFY_BEFORE_ACTIVATE: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
    pub(crate) static TAKEOVER_VERIFY_WRITE_AUTHORITY: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
    /// Runs after the final cloud authority checks and before the store's
    /// atomic comparison of the exact history receipt used for activation.
    pub(crate) static TAKEOVER_VERIFY_BEFORE_HISTORY_CHECK: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
}

/// Cloud objects are immutable, so history reads need no live lease. Fence
/// only local import writes, renewing near expiry or reacquiring a lapsed
/// grant, then compare the head under that term before using verified bytes.
pub(crate) struct TakeoverImportFence<'a> {
    pub(crate) store: &'a engram_store::EngramStore,
    pub(crate) target: &'a cloud::CloudTarget,
    pub(crate) ks: &'a keystore::Keystore,
    pub(crate) session_ref: [u8; 16],
    pub(crate) head: Option<(u64, [u8; 16], [u8; 32])>,
    pub(crate) checked: Option<(u64, std::time::Instant, u64)>,
    pub(crate) status: Option<serde_json::Value>,
}

pub(crate) fn takeover_import_now_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = cloud::SESSION_TEST_NOW_MS.with(|clock| clock.get()) {
        return now;
    }
    session_wall_now_ms()
}

impl<'a> TakeoverImportFence<'a> {
    pub(crate) fn new(
        store: &'a engram_store::EngramStore,
        target: &'a cloud::CloudTarget,
        ks: &'a keystore::Keystore,
        session_ref: [u8; 16],
        head: Option<(u64, [u8; 16], [u8; 32])>,
    ) -> Self {
        Self {
            store,
            target,
            ks,
            session_ref,
            head,
            checked: None,
            status: None,
        }
    }

    pub(crate) fn check(&mut self, force: bool) -> Result<(), (String, String)> {
        let row = self
            .store
            .get_lease_state(self.session_ref)
            .map_err(store_error)?;
        if !force
            && self.checked.is_some_and(|(term, deadline, wall_deadline)| {
                std::time::Instant::now() < deadline
                    && takeover_import_now_ms() < wall_deadline
                    && row.as_ref().is_some_and(|row| {
                        row.state == engram_store::LeaseState::TakeoverVerify
                            && row.acquire_id.is_none()
                            && row.classification_term == Some(term)
                    })
            })
        {
            return Ok(());
        }
        let _lease = session_door::VERIFY_LEASE_LANE
            .lock()
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        let transport = session::lease_driver::CloudLeaseTransport {
            target: self.target.clone(),
            account_id: self.ks.account_id,
            session_ref: self.session_ref,
            holder: self.ks.device_pseudonym,
        };
        let mut driver =
            session::lease_driver::LeaseDriver::load(self.store, self.session_ref, transport)
                .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        // Include request time in the local validity bound. Check both elapsed
        // and wall time: on platforms where Instant pauses during sleep, wall
        // time still forces a signed read before any more import writes.
        let started = std::time::Instant::now();
        let wall = takeover_import_now_ms();
        let term = driver
            .refresh_takeover_lease()
            .map_err(|error| ("takeover_verification_failed".into(), format!("{error:?}")))?;
        let status = self
            .target
            .session_status(self.ks.account_id, self.session_ref)
            .map_err(cloud_route_error)?;
        let changes =
            takeover_import_fence_changes(&status, term, self.ks.device_pseudonym, self.head);
        if !changes.is_empty() {
            return Err((
                "takeover_verification_failed".into(),
                format!(
                    "cloud head or acquired lease changed during takeover import: {}",
                    changes.join("; ")
                ),
            ));
        }
        // Refresh at most every five seconds while importing locally, leaving
        // a generous expiry margin. No lease lane is held during history reads.
        let remaining = status["expiryDoMs"]
            .as_u64()
            .unwrap()
            .saturating_sub(status["nowDoMs"].as_u64().unwrap())
            .saturating_sub(5_000);
        let duration = std::time::Duration::from_millis(remaining);
        let deadline = started + duration;
        let wall_deadline = wall.saturating_add(remaining);
        if remaining == 0
            || std::time::Instant::now() >= deadline
            || takeover_import_now_ms() >= wall_deadline
        {
            return Err((
                "takeover_verification_failed".into(),
                "takeover authority read exhausted its expiry margin".into(),
            ));
        }
        self.checked = Some((
            term,
            deadline.min(std::time::Instant::now() + std::time::Duration::from_secs(5)),
            wall_deadline.min(takeover_import_now_ms().saturating_add(5_000)),
        ));
        self.status = Some(status);
        Ok(())
    }
}

pub(crate) struct VerifiedSessionExtension {
    pub(crate) state: Option<engram_store::SessionConfirmedState>,
    pub(crate) last_seq: u64,
    pub(crate) streams: Vec<engram_store::SessionHistoryStream>,
}

/// A cloud head whose records agree with the local ones, as far as both exist.
pub(crate) struct ComparedSessionHistory {
    pub(crate) cloud: VerifiedSessionExtension,
    /// The head has records that are missing here.
    pub(crate) behind: bool,
}

/// The cloud head as a receipt, for a head that this computer may write after
/// without reading the history again once it has read it. The signer can be
/// another computer: a conversation that moved here keeps its last head until
/// somebody writes in it, and reading all of it at every start proves nothing
/// new. The receipt names the signer, and an exact match is still required of
/// the head, this computer's own lease and its local index.
pub(crate) fn history_head(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    blob: &engram_core::cloud::token::TokenBlob,
    token: &engram_core::cloud::token::SignedToken,
    status: &serde_json::Value,
) -> Result<engram_store::SessionHistoryReceipt, &'static str> {
    let signer = token.body.holder;
    Signers::new(target, ks)
        .check(
            signer,
            token.body.control_head,
            |key| token.verify(key),
            "bad head signature",
        )
        .map_err(|_| "head signed by a device outside the account")?;
    if !status["handoffTo"].is_null()
        || !status["cutId"].is_null()
        || status["parked"] == true
        || status["forked"] == true
    {
        return Err("cloud reports a handoff, cut or parked lease");
    }
    if status["holder"].as_str().and_then(hex_to_16) != Some(ks.device_pseudonym)
        || status["unexpired"] != true
    {
        return Err("cloud does not report a live own binding");
    }
    let token_hash = blob.object_b3();
    let token_seq = token.body.token_seq;
    if status["tokenSeq"].as_u64() != Some(token_seq)
        || status["currentBlobB3"].as_str().and_then(hex_to_32) != Some(token_hash)
        || status["currentObjectId"].as_str().and_then(hex_to_16) != Some(blob.object_id)
    {
        return Err("cloud head changed");
    }
    Ok(engram_store::SessionHistoryReceipt {
        token_id: blob.object_id,
        token_seq,
        token_hash,
        header_hash: status["currentHeaderHash"]
            .as_str()
            .and_then(hex_to_32)
            .ok_or("missing header hash")?,
        closure_digest: status["closureDigest"]
            .as_str()
            .and_then(hex_to_16)
            .ok_or("missing closure digest")?,
        device: signer,
        covered_seq: token.body.last_seq,
        streams: Vec::new(),
    })
}

pub(crate) fn exact_history_extension(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    token: &engram_core::cloud::token::SignedToken,
    cache: &session::read_cache::ReadCache,
    mut head: engram_store::SessionHistoryReceipt,
) -> Result<VerifiedSessionExtension, &'static str> {
    let receipt = store
        .session_history_receipt(token.body.session_ref)
        .map_err(|_| "receipt or local index unreadable")?
        .ok_or("missing receipt, local history differs, or local ownership changed")?;
    head.streams.clone_from(&receipt.streams);
    if receipt != head {
        return Err("receipt names a different cloud head");
    }
    if store
        .writer_uploaded_through(token.body.session_ref)
        .map_err(|_| "local upload coverage unreadable")?
        .is_some_and(|seq| seq > head.covered_seq)
    {
        return Err("local upload coverage exceeds the cloud head");
    }
    let state = verified_retention_state(target, ks, token, cache)
        .map_err(|_| "cannot authenticate folded stream floors")?;
    if state
        .as_ref()
        .is_some_and(|state| !state.reservations.is_empty())
    {
        return Err("head reserves a cut");
    }
    let has_tails = !token.body.tails.is_empty();
    if !has_tails
        && state
            .as_ref()
            .is_some_and(|state| state.streams.len() != head.streams.len())
    {
        return Err("local receipt disagrees with signed stream table");
    }
    for signed in state.iter().flat_map(|state| &state.streams) {
        let Some(recorded) = head
            .streams
            .iter()
            .find(|stream| stream.label == signed.label)
        else {
            return Err("local receipt disagrees with signed stream floor or end");
        };
        let matches_floor = recorded.floor.as_ref().is_some_and(|(floor, sha)| {
            *floor == signed.floor
                && sha.sha_chaining == signed.sha_chaining
                && sha.sha_tail == signed.sha_tail
        });
        let local_floor = recorded.floor.as_ref().map_or(0, |(floor, _)| *floor);
        if recorded.end < signed.end
            || (!has_tails && recorded.end != signed.end)
            || (!matches_floor
                && !(local_floor < signed.floor
                    && store
                        .session_has_confirmed_split_start(
                            token.body.session_ref,
                            local_floor,
                            signed,
                        )
                        .map_err(|_| "confirmed stream floor unreadable")?))
        {
            return Err("local receipt disagrees with signed stream floor or end");
        }
    }
    // An exact-head receipt proves the unchanged history agreed at its
    // confirmed boundary. It does not prove every slab is still intact in
    // cloud storage; scheduled cloud verification and restore check that.
    Ok(VerifiedSessionExtension {
        state: state
            .as_ref()
            .map(|state| confirmed_session_state(state, head.covered_seq)),
        last_seq: head.covered_seq,
        streams: head.streams,
    })
}

fn verified_retention_state(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    token: &engram_core::cloud::token::SignedToken,
    cache: &session::read_cache::ReadCache,
) -> Result<Option<engram_core::commit::SessionCommitV2>, (String, String)> {
    let Some(reference) = &token.body.folded_commit else {
        return Ok(None);
    };
    match session::state::read_authenticated_commit(
        target,
        ks,
        reference,
        Some(cache),
        ObjectReadCaller::LeaseVerify,
    )
    .map_err(takeover_mismatch)?
    {
        engram_core::commit::DecodedSessionCommit::V2(commit) => Ok(Some(commit.body)),
        engram_core::commit::DecodedSessionCommit::V1(_) => Ok(None),
    }
}

fn takeover_mismatch(detail: impl Into<String>) -> (String, String) {
    ("takeover_verification_failed".into(), detail.into())
}

#[cfg(test)]
fn before_takeover_record() {
    TAKEOVER_VERIFY_BEFORE_RECORD.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook();
        }
    });
}

/// Compare the authenticated cloud prefix without making any local writes.
/// A shorter history can still use the import path after its overlap agrees.
pub(crate) fn verify_local_session_extension(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    token: &engram_core::cloud::token::SignedToken,
    cache: &session::read_cache::ReadCache,
) -> Result<ComparedSessionHistory, (String, String)> {
    use engram_core::session_index::RunningSha256;
    use std::collections::BTreeMap;

    if store
        .writer_uploaded_through(session_ref)
        .map_err(store_error)?
        .unwrap_or(0)
        > token.body.last_seq
    {
        return Err(takeover_mismatch("cloud session coverage regressed"));
    }
    let retention = verified_retention_state(target, ks, token, cache)?;
    // An earlier import can have stopped before all its records were here. Those
    // are missing, not different, so the import has to run again.
    let local_ends = store
        .session_stream_arrived_ends(session_ref)
        .map_err(store_error)?;
    let mut local_floors = BTreeMap::new();
    for label in local_ends.keys() {
        if let Some((floor, state)) = store
            .session_stream_read_floor(session_ref, label)
            .map_err(store_error)?
        {
            local_floors.insert(label.as_str(), (floor, state));
        }
    }
    let mut running = BTreeMap::new();
    for stream in retention.iter().flat_map(|state| &state.streams) {
        let seed = RunningSha256::from_parts(stream.sha_chaining, &stream.sha_tail, stream.floor)
            .ok_or_else(|| takeover_mismatch("invalid signed stream floor"))?;
        if stream.floor > 0
            && local_floors
                .get(stream.label.as_str())
                .is_none_or(|(floor, _)| *floor <= stream.floor)
            && local_ends
                .get(&stream.label)
                .is_some_and(|end| *end >= stream.floor)
        {
            let local = store
                .session_stream_midstate(session_ref, &stream.label, stream.floor)
                .map_err(store_error)?;
            if local.is_none_or(|state| {
                state.sha_chaining != seed.chaining_value() || state.sha_tail != seed.tail()
            }) {
                return Err(takeover_mismatch(
                    "local prefix disagrees with the signed cloud floor",
                ));
            }
        }
        running.insert(stream.label.clone(), seed);
    }
    let mut matched_floors = std::collections::BTreeSet::new();
    for (label, (floor, local)) in &local_floors {
        if let Some(seed) = running.get(*label).filter(|seed| seed.len() == *floor) {
            if local.sha_chaining != seed.chaining_value() || local.sha_tail != seed.tail() {
                return Err(takeover_mismatch(
                    "local floor disagrees with the cloud floor",
                ));
            }
            matched_floors.insert((*label).to_owned());
        }
    }
    let heads = session::state::visit_records(
        target,
        ks,
        &token.body,
        Some(cache),
        ObjectReadCaller::LeaseVerify,
        |seq, record| {
            // A walk can run for many minutes; stop at the next record once
            // the module is shutting down rather than keep the store open.
            if crate::session_runtime::background::verification_stopping() {
                return Err("verification stopped: the module is shutting down".into());
            }
            let sha = running.entry(record.stream.clone()).or_default();
            sha.update(&record.bytes);
            let end = sha.len();
            let local_end = local_ends.get(&record.stream).copied().unwrap_or(0);
            if let Some((floor, state)) = local_floors.get(record.stream.as_str()) {
                if end == *floor {
                    if state.sha_chaining != sha.chaining_value() || state.sha_tail != sha.tail() {
                        return Err("local floor disagrees with cloud history".into());
                    }
                    matched_floors.insert(record.stream.clone());
                }
                if end <= *floor {
                    return Ok(());
                }
                if record.offset < *floor {
                    return Err("cloud record straddles the local floor".into());
                }
            }
            let held = store
                .read_held_session_wal(session_ref, seq)
                .map_err(|error| error.to_string())?;
            let agrees = if let Some(held) = held {
                held == session::records::encode(&record)?
            } else if local_end <= record.offset {
                return Ok(());
            } else {
                store
                    .session_record_index_matches(
                        session_ref,
                        seq,
                        &record.stream,
                        record.offset,
                        sha,
                    )
                    .map_err(|error| error.to_string())?
            };
            if !agrees {
                return Err("local session records diverge from cloud".into());
            }
            Ok(())
        },
    )
    .map_err(takeover_mismatch)?;
    let mut discard_above_head = false;
    for (label, (floor, _)) in local_floors {
        let cloud_end = heads.get(label).copied().unwrap_or(0);
        if floor > cloud_end {
            let cloud = running.get(label).cloned().unwrap_or_default();
            let local = store
                .session_discard_cloud_prefix(
                    session_ref,
                    label,
                    floor,
                    cloud_end,
                    token.body.last_seq,
                )
                .map_err(store_error)?;
            if local.is_none_or(|local| {
                local.sha_chaining != cloud.chaining_value() || local.sha_tail != cloud.tail()
            }) {
                return Err(takeover_mismatch(format!(
                    "local floor is above the cloud head for {label}: no matching discard and indexed cloud prefix"
                )));
            }
            discard_above_head = true;
            continue;
        }
        let cloud_floor = retention
            .iter()
            .flat_map(|state| &state.streams)
            .find(|stream| stream.label == label)
            .map_or(0, |stream| stream.floor);
        if floor > cloud_floor && !matched_floors.contains(label) {
            return Err(takeover_mismatch(
                "local floor is not a cloud record boundary",
            ));
        }
    }
    if discard_above_head
        && !store
            .session_discard_suffix_is_contiguous(session_ref, token.body.last_seq)
            .map_err(store_error)?
    {
        return Err(takeover_mismatch(
            "local discard is above the cloud head and unsent history is missing",
        ));
    }
    for label in local_ends.keys() {
        // A local suffix must start after the cloud sequence head, not occupy
        // a gap that the cloud has already signed as covered by its floors.
        let covered = store
            .session_stream_indexed_offset(session_ref, label, token.body.last_seq)
            .map_err(store_error)?
            .unwrap_or(0);
        if covered > heads.get(label).copied().unwrap_or(0) {
            return Err(takeover_mismatch("local suffix reuses a cloud sequence"));
        }
    }
    let behind = heads
        .iter()
        .any(|(label, head)| local_ends.get(label).copied().unwrap_or(0) < *head);
    let streams = heads
        .into_iter()
        .map(|(label, end)| {
            let digest = running.get(&label).cloned().unwrap_or_default().finish();
            let floor = retention
                .iter()
                .flat_map(|state| &state.streams)
                .find(|stream| stream.label == label)
                .map(|stream| {
                    (
                        stream.floor,
                        engram_store::SessionStreamMidstate {
                            sha_chaining: stream.sha_chaining,
                            sha_tail: stream.sha_tail.clone(),
                        },
                    )
                });
            engram_store::SessionHistoryStream {
                label,
                end,
                digest,
                floor,
            }
        })
        .collect();
    Ok(ComparedSessionHistory {
        cloud: VerifiedSessionExtension {
            state: retention
                .as_ref()
                .map(|state| confirmed_session_state(state, token.body.last_seq)),
            last_seq: token.body.last_seq,
            streams,
        },
        behind,
    })
}

/// Add the records that only the cloud has to a history here that starts
/// earlier, without adopting the cloud's floors or noting anything about its
/// copy: that copy is about to be replaced. An interrupted import only leaves a
/// longer history behind.
pub(crate) fn import_above_local_history(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    token: &engram_core::cloud::token::SignedToken,
    cache: &session::read_cache::ReadCache,
    before_write: &mut dyn FnMut(bool) -> Result<Option<serde_json::Value>, (String, String)>,
) -> Result<(), (String, String)> {
    let offsets = session::state::visit_records(
        target,
        ks,
        &token.body,
        Some(cache),
        ObjectReadCaller::LeaseVerify,
        |seq, record| {
            #[cfg(test)]
            before_takeover_record();
            before_write(false).map_err(|(_, detail)| detail)?;
            store
                .import_session_record(session_ref, seq, &session::records::encode(&record)?)
                .map_err(|error| error.to_string())
        },
    )
    .map_err(takeover_mismatch)?;
    before_write(true)?;
    store
        .import_session_stream_offsets(session_ref, &offsets)
        .map_err(store_error)
}

/// Import immutable authenticated records, fencing every local write batch.
/// Retention-aware session commits (ESC2) retain original sequences and signed
/// stream floors, including gaps left by compaction. Older commits (ESC1)
/// append only contiguous records beyond the already-uploaded sequence floor.
/// `ends` is where every stream of the verified history ends.
#[allow(clippy::too_many_arguments)]
pub(crate) fn import_verified_session_head(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    head: (
        &engram_core::cloud::token::TokenBlob,
        &engram_core::cloud::token::SignedToken,
    ),
    ends: &std::collections::BTreeMap<String, u64>,
    cache: &session::read_cache::ReadCache,
    before_write: &mut impl FnMut(bool) -> Result<Option<serde_json::Value>, (String, String)>,
) -> Result<(), (String, String)> {
    let (_, token) = head;
    let local_end = store
        .session_wal_watermark(session_ref)
        .map_err(store_error)?;
    let floor = store
        .writer_uploaded_through(session_ref)
        .map_err(store_error)?
        .unwrap_or(0);
    if floor > token.body.last_seq {
        return Err((
            "takeover_verification_failed".into(),
            "cloud session coverage regressed".into(),
        ));
    }
    // An ESC2 head carries signed stream floors and cut reservations. Save
    // them as the confirmed mirror and floor rows before importing, so
    // imported records chain from the signed floor state and trim refusals
    // work offline from the moment the lease is active.
    let retention = verified_retention_state(target, ks, token, cache)?;
    before_write(true)?;
    store
        .invalidate_session_history(session_ref)
        .map_err(store_error)?;
    let confirmed = retention
        .as_ref()
        .map(|state| confirmed_session_state(state, token.body.last_seq));
    let import = store
        .begin_takeover_import(session_ref, confirmed.as_ref(), ends)
        .map_err(store_error)?;
    EngramState::log_lost_records(session_ref, import.lost_bytes);
    if import.reopened {
        tracing::info!(
            session = %hex16(&session_ref),
            "another computer went on with a session that was deleted here before the cloud had \
             confirmed that; it is kept"
        );
    }
    let offsets = session::state::visit_records(
        target,
        ks,
        &token.body,
        Some(cache),
        ObjectReadCaller::LeaseVerify,
        |seq, record| {
            #[cfg(test)]
            before_takeover_record();
            before_write(false).map_err(|(_, detail)| detail)?;
            if store
                .get_lease_state(session_ref)
                .map_err(|error| error.to_string())?
                .is_none_or(|row| row.state != engram_store::LeaseState::TakeoverVerify)
            {
                return Err("session verification lost its lease".into());
            }
            let encoded = session::records::encode(&record).map_err(|error| error.to_string())?;
            if retention.is_some() || import.reopened {
                // Compaction may have dropped whole slabs, so the history can
                // have sequence gaps: import each record at its original seq.
                // A deletion that is taken back can have removed records here
                // that the cloud counts as uploaded.
                // The store compares held records and refuses divergent bytes
                // in the same transaction as any missing record/index writes.
                return store
                    .import_session_record(session_ref, seq, &encoded)
                    .map_err(|error| error.to_string());
            }
            if seq <= floor {
                return Ok(());
            }
            if seq <= local_end {
                if store
                    .read_session_wal(session_ref, seq, seq)
                    .map_err(|error| error.to_string())?
                    != encoded
                {
                    return Err("local session records diverge from cloud".into());
                }
            } else {
                store
                    .append_session_wal(session_ref, &encoded)
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        },
    )
    .map_err(|error| ("takeover_verification_failed".into(), error))?;
    before_write(true)?;
    store
        .import_session_stream_offsets(session_ref, &offsets)
        .map_err(store_error)?;
    store
        .put_writer_uploaded_through(session_ref, token.body.last_seq)
        .map_err(store_error)?;
    save_takeover_binding(store, target, ks, session_ref, head, cache, before_write)
}

pub(crate) fn save_takeover_binding(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    head: (
        &engram_core::cloud::token::TokenBlob,
        &engram_core::cloud::token::SignedToken,
    ),
    cache: &session::read_cache::ReadCache,
    before_write: &mut impl FnMut(bool) -> Result<Option<serde_json::Value>, (String, String)>,
) -> Result<(), (String, String)> {
    let (blob, token) = head;
    let mut union = engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
        &token.body,
        None,
    )
    .map_err(|error| ("takeover_verification_failed".into(), format!("{error:?}")))?;
    union.push(blob.object_id);
    if let Some(reference) = &token.body.folded_commit {
        union.extend(
            session::state::fold_refs_cached(
                target,
                ks,
                reference,
                cache,
                ObjectReadCaller::LeaseVerify,
            )
            .map_err(|error| ("takeover_verification_failed".into(), error))?
            .iter()
            .map(|reference| reference.object_id),
        );
    }
    // Resolve every cloud reference before fencing the final binding. If a
    // history read outlived the lease, the fence reuses those verified objects
    // after checking the unchanged head under the new term.
    let status = match before_write(true)? {
        Some(status) => status,
        None => target
            .session_status(ks.account_id, session_ref)
            .map_err(cloud_route_error)?,
    };
    let observed_union = store
        .session_protected_union(session_ref)
        .map_err(store_error)?;
    let restore_term = if observed_union
        .as_ref()
        .is_some_and(|row| row.token_seq > token.body.token_seq)
    {
        Some(
            store
                .get_lease_state(session_ref)
                .map_err(store_error)?
                .filter(|row| {
                    row.state == engram_store::LeaseState::TakeoverVerify
                        && row.acquire_id.is_none()
                })
                .and_then(|row| row.classification_term)
                .ok_or((
                    "takeover_verification_failed".into(),
                    "takeover import no longer holds a completed acquisition".into(),
                ))?,
        )
    } else {
        None
    };
    if let Some(term) = restore_term {
        // A signed old token alone cannot fence a delayed token compare-and-swap
        // (CAS) request sent under the old lease term. Re-read the
        // current head under the acquired successor lease before replacing a
        // speculative local binding; the store rechecks the local lease too.
        let changes = takeover_import_status_changes(
            &status,
            term,
            ks.device_pseudonym,
            token.body.token_seq,
            blob.object_id,
            blob.object_b3(),
        );
        if !changes.is_empty() {
            return Err((
                "takeover_verification_failed".into(),
                format!(
                    "cloud head or acquired lease changed during takeover import: {}",
                    changes.join("; ")
                ),
            ));
        }
    }
    union.extend(
        session_archive_ids(&status)
            .map_err(|error| ("takeover_verification_failed".into(), error))?,
    );
    union.sort_unstable();
    union.dedup();
    if let Some(term) = restore_term {
        store
            .restore_takeover_session_protected_union(
                observed_union
                    .as_ref()
                    .expect("restore requires an observed union"),
                term,
                blob.object_id,
                token.body.token_seq,
                &union,
            )
            .map_err(store_error)?;
    } else {
        store
            .put_session_protected_union(session_ref, blob.object_id, token.body.token_seq, &union)
            .map_err(store_error)?;
    }
    // The history up to here is stored on this computer and in the cloud. Only
    // the writer notes the first of the two otherwise, and it has nothing to do
    // for a conversation that moved here and is only read. Without the note its
    // lease would never be released, and every start would check it again.
    store
        .put_durable_watermark(session_ref, token.body.last_seq)
        .map_err(store_error)?;
    confirm_session_coverage(store, session_ref, token.body.last_seq)
        .map_err(|error| ("takeover_verification_failed".into(), error))
}

pub(crate) fn takeover_import_status_changes(
    status: &serde_json::Value,
    term: u64,
    holder: [u8; 16],
    token_seq: u64,
    object_id: [u8; 16],
    blob_b3: [u8; 32],
) -> Vec<String> {
    takeover_import_fence_changes(status, term, holder, Some((token_seq, object_id, blob_b3)))
}

pub(crate) fn takeover_import_fence_changes(
    status: &serde_json::Value,
    term: u64,
    holder: [u8; 16],
    head: Option<(u64, [u8; 16], [u8; 32])>,
) -> Vec<String> {
    let token_seq = head.map_or(0, |(seq, _, _)| seq);
    let mut changes = Vec::new();
    for (field, expected, agrees) in [
        ("term", json!(term), status["term"].as_u64() == Some(term)),
        (
            "holder",
            json!(hex16(&holder)),
            status["holder"].as_str().and_then(hex_to_16) == Some(holder),
        ),
        (
            "tokenSeq",
            json!(token_seq),
            status["tokenSeq"].as_u64() == Some(token_seq),
        ),
        (
            "currentObjectId",
            head.map(|(_, id, _)| json!(hex16(&id)))
                .unwrap_or(serde_json::Value::Null),
            head.map_or_else(
                || status["currentObjectId"].is_null(),
                |(_, id, _)| status["currentObjectId"].as_str().and_then(hex_to_16) == Some(id),
            ),
        ),
        (
            "currentBlobB3",
            head.map(|(_, _, hash)| json!(hex32(&hash)))
                .unwrap_or(serde_json::Value::Null),
            head.map_or_else(
                || status["currentBlobB3"].is_null(),
                |(_, _, hash)| status["currentBlobB3"].as_str().and_then(hex_to_32) == Some(hash),
            ),
        ),
    ] {
        if !agrees {
            changes.push(format!(
                "{field} expected={expected} observed={}",
                status[field]
            ));
        }
    }
    if !status["expiryDoMs"]
        .as_u64()
        .zip(status["nowDoMs"].as_u64())
        .is_some_and(|(expiry, now)| expiry > now)
    {
        changes.push(format!(
            "expiryDoMs expected=>nowDoMs (unsigned clock) observed={}; nowDoMs observed={}",
            status["expiryDoMs"], status["nowDoMs"]
        ));
    }
    changes
}

/// Whether the container's header interval already holds the most headers the
/// cloud accepts. Only a fold may be published then: its marker archives the
/// interval and starts a new one, while any other header would be refused.
pub(crate) fn header_interval_full(status: &serde_json::Value) -> bool {
    status["headerInterval"]
        .as_array()
        .is_some_and(|interval| interval.len() >= engram_core::cloud::token::HEADER_INTERVAL_LIMIT)
}

pub(crate) fn read_session_header_interval(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
    session_ref: [u8; 16],
) -> Result<Vec<Vec<u8>>, String> {
    let token = target
        .session_status(account_id, session_ref)
        .map_err(|error| format!("session token read failed: {error:?}"))?;
    session_header_interval(&token)
}

pub(crate) fn session_header_interval(status: &serde_json::Value) -> Result<Vec<Vec<u8>>, String> {
    status["headerInterval"]
        .as_array()
        .ok_or_else(|| "session token has no header interval".to_string())?
        .iter()
        .map(|value| {
            let bytes = value
                .as_str()
                .and_then(hex_decode)
                .ok_or_else(|| "session token contains an invalid header".to_string())?;
            engram_core::cloud::token::AncestryHeader::decode(&bytes)
                .map_err(|error| format!("session token header is malformed: {error:?}"))?;
            Ok(bytes)
        })
        .collect()
}

pub(crate) fn prepare_header_archive_upload(
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    key_epoch: u32,
    bmk: [u8; 32],
    session_ref: [u8; 16],
    claim_seq: u64,
    archive: &[u8],
) -> Result<
    (
        session::writer::TailUpload,
        engram_core::cloud::token::ObjRef,
    ),
    String,
> {
    let object_id = session::writer::fresh_object_id();
    let context = engram_core::envelope::ObjectContext {
        account_id,
        keyset_id,
        object_id,
        object_type: session::state::SESSION_ARCHIVE_OBJECT_TYPE,
        key_epoch,
        encoding: engram_core::envelope::Encoding::Raw,
    };
    let mut nonce_material = Vec::with_capacity(51);
    nonce_material.extend_from_slice(b"engram/header-archive-nonce");
    nonce_material.extend_from_slice(&object_id);
    nonce_material.extend_from_slice(&claim_seq.to_le_bytes());
    let nonce: [u8; 24] = blake3::hash(&nonce_material).as_bytes()[..24]
        .try_into()
        .unwrap();
    let sealed = engram_core::envelope::seal(&bmk, &context, &nonce, archive)
        .map_err(|error| format!("header archive sealing failed: {error:?}"))?;
    let reference = engram_core::cloud::token::ObjRef {
        object_id,
        digest: *blake3::hash(archive).as_bytes(),
        encoding_id: engram_core::envelope::Encoding::Raw as u8,
        key_epoch,
        raw_len: archive.len() as u64,
        wire_len: sealed.len() as u64,
        wire_b3: *blake3::hash(&sealed).as_bytes(),
    };
    Ok((
        session::writer::TailUpload {
            object_id,
            session_ref,
            claim_seq,
            first_seq: 0,
            last_seq: 0,
            bytes: sealed,
        },
        reference,
    ))
}

pub(crate) fn reconstruct_archive_index_cached(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    archive_ids: &[[u8; 16]],
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Vec<engram_core::cloud::token::ObjRef>, session::state::FoldReadError> {
    use session::state::FoldReadError::{Gone, Mismatch, Unavailable};
    let mut references = Vec::with_capacity(archive_ids.len());
    for object_id in archive_ids {
        let cached = cache
            .map(|cache| cache.get(*object_id))
            .transpose()
            .map_err(Unavailable)?
            .flatten();
        let was_cached = cached.is_some();
        let wire = match cached {
            Some(wire) => {
                target.object_read_metrics().cache_hit(caller);
                wire
            }
            None => target
                .read_session_history_object(object_id, caller)
                .map_err(|error| Unavailable(format!("header archive fetch failed: {error:?}")))?
                .ok_or_else(|| Gone("header archive is absent from object storage".into()))?,
        };
        let header = engram_core::envelope::parse_header(&wire)
            .map_err(|_| Mismatch("header archive envelope is malformed".into()))?;
        if header.object_type != session::state::SESSION_ARCHIVE_OBJECT_TYPE
            || header.encoding != engram_core::envelope::Encoding::Raw
        {
            return Err(Mismatch(
                "header archive has an unexpected envelope context".into(),
            ));
        }
        let bmk = ks
            .bmk_for_epoch(header.key_epoch)
            .ok_or_else(|| Unavailable("header archive key is unavailable".into()))?;
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: *object_id,
            object_type: header.object_type,
            key_epoch: header.key_epoch,
            encoding: header.encoding,
        };
        let raw = engram_core::envelope::open(&bmk, &context, &wire).map_err(|error| {
            Mismatch(format!("header archive authentication failed: {error:?}"))
        })?;
        if !was_cached {
            if let Some(cache) = cache {
                cache.put(*object_id, &wire).map_err(Unavailable)?;
            }
        }
        references.push(engram_core::cloud::token::ObjRef {
            object_id: *object_id,
            digest: *blake3::hash(&raw).as_bytes(),
            encoding_id: header.encoding as u8,
            key_epoch: header.key_epoch,
            raw_len: raw.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        });
    }
    references.sort_by_key(|reference| reference.object_id);
    Ok(references)
}
