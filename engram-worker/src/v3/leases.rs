use super::session_tails;
use super::{
    routes::Route,
    set_store::storage_error,
    store::{ReplacementOp, ReplacementReceipt, SqlStore},
};
use crate::account_do::{
    rows_sql::{AccountRows, SqlBackend, SqlParam, SqlRows},
    EngramAccountDo,
};
use engram_core::cloud::session_lease::{device_renewal_interval_ms, LEASE_TTL_MS};
use engram_core::cloud::v3::{
    decide,
    lease_wire::{DeviceLeaseRefusal, DeviceLeaseReply, DeviceLeaseRequest},
    refusal::Refusal,
    session::{Hex, SessionReply, SessionRequest},
    store::{Container, Effect, Lease, MemStore, Store, Writer},
};
use engram_core::cloud::v3::{decide::tails, journal_wire::TailOptions};
use std::sync::atomic::Ordering;
use worker::{Request, Response, Result};
type Decision<T> = std::result::Result<T, Refusal>;

#[derive(serde::Deserialize)]
struct LeaseRow {
    term: u64,
    #[serde(with = "serde_bytes")]
    instance_id: Vec<u8>,
    expires_at: u64,
    renewed_at: u64,
}

/// When `device` last renewed its lease or gave it back, or `None` if it has no
/// lease row. An account that never held a conversation may lack the table.
pub(crate) fn renewed_at<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: [u8; 16],
) -> crate::account_do::rows_sql::R<Option<u64>> {
    #[derive(serde::Deserialize)]
    struct Renewed {
        renewed_at: u64,
    }
    match rows.counting().query_typed::<Renewed>(
        "SELECT renewed_at FROM v3_device_leases WHERE device=?",
        &[SqlParam::Blob(device.to_vec())],
    ) {
        Ok(found) => Ok(found.first().map(|row| row.renewed_at)),
        Err(error) if error.contains("no such table: v3_device_leases") => Ok(None),
        Err(error) => Err(crate::account_do::rows_sql::RowsError::Storage(error)),
    }
}

/// The session entry point for the device fence and opportunistic renewal.
/// SessionCas, SessionClaimBatch, IndexDeclare/Chunk/Finalize and every Cut
/// mutation must call this before loading the container binding or checking
/// operation-specific preconditions. No caller may await between this fence
/// and its synchronous load/decide/apply transaction.
/// Only DeviceLeaseRenew sets `explicit`; other session requests renew only
/// after the cadence for the existing grant has elapsed.
pub(crate) fn fence_and_renew<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    writer: Writer,
    now: u64,
    explicit: bool,
) -> Decision<DeviceLeaseReply> {
    store.transaction(|| renew_in_transaction(store, writer, now, explicit))
}

pub(super) fn renew_in_transaction<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    writer: Writer,
    now: u64,
    explicit: bool,
) -> Decision<DeviceLeaseReply> {
    let row = store
        .rows()
        .counting()
        .query_typed::<LeaseRow>(
            "SELECT term,instance_id,expires_at,renewed_at FROM v3_device_leases WHERE device=?",
            &[SqlParam::Blob(writer.device.to_vec())],
        )
        .map_err(storage_error)?
        .into_iter()
        .next()
        .ok_or(Refusal::DeviceLeaseNotActive)?;
    let mut lease = Lease {
        term: row.term,
        instance: row
            .instance_id
            .as_slice()
            .try_into()
            .map_err(storage_error)?,
        expires_at: row.expires_at,
    };
    // Fence the same single-row snapshot used for renewal, through the core
    // decision, without reading the lease a second time.
    let mut snapshot = MemStore::default();
    snapshot.leases.insert(writer.device, lease.clone());
    decide::device_fence(&snapshot, writer, now)?;
    let mut renewed_at = row.renewed_at;
    let cadence = device_renewal_interval_ms(lease.expires_at.saturating_sub(renewed_at));
    if explicit || now.saturating_sub(renewed_at) > cadence {
        lease.expires_at = now.checked_add(LEASE_TTL_MS).ok_or(Refusal::InvalidInput)?;
        renewed_at = now;
        store.put_lease(writer.device, &lease, renewed_at)?;
    }
    Ok(lease_reply(lease, None, renewed_at))
}

fn release_device<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    writer: Writer,
    now: u64,
) -> Decision<()> {
    store.transaction(|| {
        decide::device_fence(store, writer, now)?;
        // Keep the term, but use an always-expired deadline. A delayed renew
        // may have sampled its request clock before the release committed.
        let expired = Lease {
            term: writer.term,
            instance: writer.instance,
            expires_at: 0,
        };
        store.put_lease(writer.device, &expired, now)
    })
}

fn refusal(code: Refusal) -> Result<Response> {
    crate::typed_error(code.http_status(), code.code())
}

// Registration selects on `operation`; the shared session wire tags on `op`.
// Adapt only the routing tag so the shared strict body decoder remains authoritative.
fn session_body(mut body: serde_json::Value, route: Route) -> Decision<SessionRequest> {
    let object = body.as_object_mut().ok_or(Refusal::InvalidInput)?;
    if object
        .remove("operation")
        .and_then(|v| v.as_str().map(str::to_owned))
        .as_deref()
        != Some(route.key().1)
        || object.contains_key("op")
    {
        return Err(Refusal::InvalidInput);
    }
    object.insert("op".into(), route.key().1.trim_start_matches("v3.").into());
    serde_json::from_value(body).map_err(|_| Refusal::InvalidInput)
}

fn lease_reply(lease: Lease, previous: Option<[u8; 16]>, renewed_at: u64) -> DeviceLeaseReply {
    DeviceLeaseReply {
        term: lease.term,
        instance_id: Hex(lease.instance),
        previous_instance_id: previous.map(Hex),
        renewed_at,
        expires_at: lease.expires_at,
    }
}

pub(crate) async fn handle<B: SqlBackend + 'static>(
    route: Route,
    body: Option<serde_json::Value>,
    req: &mut Request,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
) -> Result<Response> {
    if route == Route::ContainerRead {
        return super::sessions::handle(route, body, req, rows, account).await;
    }
    let Some(device) = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)?
        .and_then(|v| engram_core::wire_hex::decode::<16>(&v))
    else {
        return crate::typed_error(403, "device_token_required");
    };
    let Some(mut body) = super::session_request_body(req, body).await else {
        return refusal(Refusal::InvalidInput);
    };
    account.test_v3_body_pause().await?;
    if route == Route::ContainerRemove {
        let refuse_remove = SqlStore::existing(rows).transaction(|| {
            Ok(account
                .env
                .var("ENGRAM_REFUSE_CONTAINER_REMOVE")
                .is_ok_and(|value| value.to_string() == "1"))
        });
        match refuse_remove {
            Ok(true) => return Response::error("not found", 404),
            Ok(false) => (),
            Err(code) => return refusal(code),
        }
    }
    // No await follows until this request's transactions commit, so this
    // check is as current as one inside them; see `admission_refusal`.
    if let Some(refused) = super::admission_refusal(rows)? {
        return Ok(refused);
    }
    let now = rows.request_time();
    let store = match SqlStore::new(rows) {
        Ok(store) => store,
        Err(code) => return refusal(code),
    };
    if matches!(
        route,
        Route::DeviceLease | Route::DeviceLeaseRenew | Route::DeviceLeaseRelease
    ) {
        let request = match serde_json::from_value::<DeviceLeaseRequest>(body) {
            Ok(request) => request,
            Err(_) => return refusal(Refusal::InvalidInput),
        };
        return match request {
            DeviceLeaseRequest::Acquire {
                instance_id: Hex(instance),
            } if route == Route::DeviceLease => {
                let result = store.transaction(|| {
                    let old = store.lease(device)?;
                    if let Some(old) = old
                        .as_ref()
                        .filter(|l| l.expires_at > now && l.instance != instance)
                    {
                        return Ok(Err(old.instance));
                    }
                    let new_term = old.as_ref().is_none_or(|l| l.expires_at <= now);
                    let term = old
                        .as_ref()
                        .map_or(0, |l| l.term)
                        .checked_add(u64::from(new_term))
                        .ok_or(Refusal::InvalidInput)?;
                    let lease = Lease {
                        term,
                        instance,
                        expires_at: now.checked_add(LEASE_TTL_MS).ok_or(Refusal::InvalidInput)?,
                    };
                    store.put_lease(device, &lease, now)?;
                    Ok(Ok(lease_reply(
                        lease,
                        old.filter(|_| new_term).map(|l| l.instance),
                        now,
                    )))
                });
                match result {
                    Ok(Ok(reply)) => Response::from_json(&reply),
                    Ok(Err(instance)) => Response::from_json(&DeviceLeaseRefusal::OtherInstance {
                        instance_id: Hex(instance),
                    })
                    .map(|r| r.with_status(409)),
                    Err(code) => refusal(code),
                }
            }
            DeviceLeaseRequest::Renew {
                term,
                instance_id: Hex(instance),
            } if route == Route::DeviceLeaseRenew => {
                let result = fence_and_renew(
                    &store,
                    Writer {
                        device,
                        term,
                        instance,
                    },
                    now,
                    true,
                );
                match result {
                    Ok(reply) => {
                        let response = Response::from_json(&reply)?;
                        rows.counting()
                            .counters()
                            .usage
                            .lease_renewal_only
                            .store(true, Ordering::Relaxed);
                        Ok(response)
                    }
                    Err(code) => refusal(code),
                }
            }
            DeviceLeaseRequest::Release {
                term,
                instance_id: Hex(instance),
            } if route == Route::DeviceLeaseRelease => {
                match release_device(
                    &store,
                    Writer {
                        device,
                        term,
                        instance,
                    },
                    now,
                ) {
                    Ok(()) => {
                        Response::from_json(&serde_json::json!({"ok":"device_lease_released"}))
                    }
                    Err(code) => refusal(code),
                }
            }
            _ => refusal(Refusal::InvalidInput),
        };
    }
    let options = match session_tails::take_options(route, &mut body) {
        Ok(options) => options,
        Err(code) => return refusal(code),
    };
    let request = match session_body(body, route) {
        Ok(request) => request,
        Err(code) => return refusal(code),
    };
    let (term, instance) = match &request {
        SessionRequest::ContainerBind {
            term, instance_id, ..
        }
        | SessionRequest::ContainerRelease {
            term, instance_id, ..
        }
        | SessionRequest::ContainerRemove {
            term, instance_id, ..
        }
        | SessionRequest::ContainerReplace {
            term, instance_id, ..
        }
        | SessionRequest::ContainerReplaced {
            term, instance_id, ..
        }
        | SessionRequest::ContainerDiscard {
            term, instance_id, ..
        }
        | SessionRequest::ContainerTake {
            term, instance_id, ..
        } => (*term, instance_id.0),
        _ => return refusal(Refusal::InvalidInput),
    };
    let writer = Writer {
        device,
        term,
        instance,
    };
    if matches!(
        route,
        Route::ContainerReplace | Route::ContainerReplaced | Route::ContainerDiscard
    ) {
        return match store.transaction(|| {
            let selected = match &request {
                SessionRequest::ContainerReplace {
                    session_ref,
                    attempt_id,
                    ..
                } if options.with_tail => Some((session_ref.0, attempt_id.0)),
                _ => None,
            };
            let reply = replace(&store, request, writer, now, options)?;
            let tail = match selected {
                Some((session, attempt))
                    if store.replacement_attempt(session)? == Some(attempt) =>
                {
                    store.chat_tail(session)?.map(|t| t.view)
                }
                _ => None,
            };
            Ok((reply, tail))
        }) {
            Ok((reply, tail)) => session_tails::binding_reply(reply, tail, options),
            Err(code) => refusal(code),
        };
    }
    if let Err(code) = fence_and_renew(&store, writer, now, false) {
        return refusal(code);
    }
    let result = store.transaction(|| match request {
        SessionRequest::ContainerBind {
            session_ref,
            expected_head,
            expected_bind_gen,
            ..
        } => {
            let creating =
                expected_bind_gen == 0 && store.journal_container(session_ref.0)?.is_none();
            let effects = decide::container_bind(
                &store,
                session_ref.0,
                writer,
                &expected_head,
                expected_bind_gen,
                now,
            )?;
            store.apply(&effects)?;
            if creating {
                store.create_chat_tail(session_ref.0)?;
            }
            let c = store
                .container(session_ref.0)?
                .ok_or(Refusal::ContainerNotBound)?;
            let tail = if options.with_tail || options.tail_given_up.is_some() {
                session_tails::acquire(
                    &store,
                    &session_ref.0,
                    c.bind_gen,
                    options,
                    store.chat_tail(session_ref.0)?,
                )?
            } else {
                None
            };
            Ok((
                SessionReply::ContainerBound {
                    head: c.head,
                    bind_gen: c.bind_gen,
                },
                tail,
            ))
        }
        SessionRequest::ContainerRelease {
            session_ref,
            expected_seq,
            expected_bind_gen,
            moved,
            ..
        } => {
            let mut c = store
                .container(session_ref.0)?
                .ok_or(Refusal::ContainerNotBound)?;
            if moved {
                last_holder(&c, writer)?;
            } else {
                holder(&c, writer)?;
            }
            // A repeated request finds its own mark, and the generation that
            // the first one raised.
            if !moved || !super::sessions::moved(rows, session_ref.0)? {
                expected(&c, expected_seq, expected_bind_gen)?;
                c.released = true;
                c.bind_gen = c.bind_gen.checked_add(1).ok_or(Refusal::InvalidInput)?;
                store.apply(&[Effect::Container(c.clone())])?;
                if moved {
                    super::sessions::mark_moved(rows, session_ref.0)?;
                }
            }
            Ok((
                SessionReply::ContainerReleased {
                    head: c.head,
                    bind_gen: c.bind_gen,
                },
                None,
            ))
        }
        SessionRequest::ContainerRemove {
            session_ref,
            expected_head,
            expected_bind_gen,
            ..
        } => {
            if let Some(old) = store.set_aside(session_ref.0)? {
                let fence = decide::ReplacementFence {
                    session: session_ref.0,
                    writer,
                    head: &expected_head,
                    bind_gen: expected_bind_gen,
                };
                let current = fence.check(&store, now)?;
                fence.check_no_open_batch(&store)?;
                tails::compare(store.chat_tail(session_ref.0)?, options.tail)?;
                let (restored, drop) =
                    decide::restore_set_aside(&store, old, Some(&current), None)?;
                store.return_copy(restored, drop.as_ref())?;
                return Ok((SessionReply::ContainerRemoved {}, None));
            }
            let effects = decide::container_remove(
                &store,
                session_ref.0,
                writer,
                &expected_head,
                expected_bind_gen,
                now,
            )?;
            if !effects.is_empty() {
                tails::compare(store.chat_tail(session_ref.0)?, options.tail)?;
            }
            store.apply(&effects)?;
            super::sessions::forget_removed(rows, &effects)?;
            Ok((SessionReply::ContainerRemoved {}, None))
        }
        SessionRequest::ContainerTake {
            session_ref,
            expected_seq,
            expected_bind_gen,
            force,
            ..
        } => {
            let current = store.container(session_ref.0)?;
            if let Some(old) = store
                .set_aside(session_ref.0)?
                .filter(|old| old.holder_device != writer.device || current.is_none())
            {
                if let Some(current) = &current {
                    let live = store
                        .lease(current.holder_device)?
                        .is_some_and(|l| l.expires_at > now);
                    if !take_allowed(current, writer, live, force) {
                        return Err(Refusal::TakenOver);
                    }
                }
                expected(&old, expected_seq, expected_bind_gen)?;
                let key = super::store::set_aside_key(session_ref.0);
                let old_tail = store.chat_tail_key(&key)?;
                session_tails::compare_take(old_tail, options)?;
                let (restored, drop) =
                    decide::restore_set_aside(&store, old, current.as_ref(), Some(writer))?;
                let tail =
                    session_tails::acquire(&store, &key, restored.bind_gen, options, old_tail)?;
                let reply = SessionReply::ContainerTaken {
                    head: restored.head.clone(),
                    bind_gen: restored.bind_gen,
                };
                store.return_copy(restored, drop.as_ref())?;
                return Ok((reply, tail));
            }
            let c = current.ok_or(Refusal::ContainerNotBound)?;
            let holder_live = store
                .lease(c.holder_device)?
                .is_some_and(|l| l.expires_at > now);
            let c = take_binding(
                c,
                writer,
                holder_live,
                expected_seq,
                expected_bind_gen,
                force,
            )?;
            let old_tail = store.chat_tail(session_ref.0)?;
            session_tails::compare_take(old_tail, options)?;
            store.apply(&[Effect::Container(c.clone())])?;
            super::sessions::clear_taken_handoff(rows, session_ref.0)?;
            let tail =
                session_tails::acquire(&store, &session_ref.0, c.bind_gen, options, old_tail)?;
            Ok((
                SessionReply::ContainerTaken {
                    head: c.head,
                    bind_gen: c.bind_gen,
                },
                tail,
            ))
        }
        _ => Err(Refusal::InvalidInput),
    });
    match result {
        Ok((reply, tail)) => session_tails::binding_reply(reply, tail, options),
        Err(code) => refusal(code),
    }
}

fn replace<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    request: SessionRequest,
    writer: Writer,
    now: u64,
    options: TailOptions,
) -> Decision<SessionReply> {
    if let SessionRequest::ContainerDiscard {
        session_ref,
        expected_head,
        expected_bind_gen,
        attempt_id,
        ..
    } = &request
    {
        let session = session_ref.0;
        let fence = decide::ReplacementFence {
            session,
            writer,
            head: expected_head,
            bind_gen: *expected_bind_gen,
        };
        decide::device_fence(store, writer, now)?;
        let current = store.journal_container(session)?;
        let mut tail_only = false;
        if current.is_some() {
            // Only the saved copy can have a tail while replacement is open.
            let saved = store.has_set_aside(session)?;
            let tail = if saved {
                store.chat_tail_key(&super::store::set_aside_key(session))?
            } else {
                store.chat_tail(session)?
            };
            tails::compare(tail, options.tail)?;
            tail_only = !saved && tail.is_some_and(|t| t.view.object.is_some());
        }
        let open_attempt_matches = expected_head.token_object_id.is_none()
            && store.replacement_attempt(session)? == Some(attempt_id.0);
        if let Some((active, saved)) =
            decide::container_discard_with_tail(store, fence, open_attempt_matches, tail_only, now)?
        {
            fence_and_renew(store, writer, now, false)?;
            store.drop_copy(session, false, &active)?;
            if let Some(saved) = saved {
                store.drop_copy(session, true, &saved)?;
            }
        }
        return Ok(SessionReply::ContainerDiscarded {});
    }
    let (op, session, head, bind_gen, attempt) = match &request {
        SessionRequest::ContainerReplace {
            session_ref,
            expected_head,
            expected_bind_gen,
            attempt_id,
            ..
        } => (
            ReplacementOp::Start,
            session_ref.0,
            expected_head,
            *expected_bind_gen,
            attempt_id.0,
        ),
        SessionRequest::ContainerReplaced {
            session_ref,
            expected_head,
            expected_bind_gen,
            attempt_id,
            ..
        } => (
            ReplacementOp::Finish,
            session_ref.0,
            expected_head,
            *expected_bind_gen,
            attempt_id.0,
        ),
        _ => return Err(Refusal::InvalidInput),
    };
    decide::device_fence(store, writer, now)?;
    if let Some(receipt) = store.replacement_receipt(op, session, attempt)? {
        // The key already matches the operation, session and attempt. A new
        // lease or rebind does not change what the successful request did.
        let saved_head = match (op, &receipt.request) {
            (ReplacementOp::Start, SessionRequest::ContainerReplace { expected_head, .. })
            | (ReplacementOp::Finish, SessionRequest::ContainerReplaced { expected_head, .. }) => {
                Some(expected_head)
            }
            _ => None,
        };
        return if receipt.device.0 == writer.device && saved_head == Some(head) {
            Ok(receipt.reply)
        } else {
            Err(Refusal::ClaimBatchConflict)
        };
    }
    fence_and_renew(store, writer, now, false)?;
    let fence = decide::ReplacementFence {
        session,
        writer,
        head,
        bind_gen,
    };
    let reply = match op {
        ReplacementOp::Start => {
            let previous = match &request {
                SessionRequest::ContainerReplace {
                    previous_attempt, ..
                } => *previous_attempt,
                _ => None,
            };
            let replacing = |new: &Container| SessionReply::ContainerReplacing {
                head: new.head.clone(),
                bind_gen: new.bind_gen,
            };
            if let Some(previous) = previous {
                if store.replacement_attempt(session)? != Some(previous.0) {
                    return Err(Refusal::TakenOver);
                }
                let (new, drop) = decide::container_replace_again(store, fence, now)?;
                tails::compare(store.chat_tail(session)?, options.tail)?;
                let reply = replacing(&new);
                store.drop_copy(session, false, &drop)?;
                store.restart_replacement(new, attempt, now)?;
                reply
            } else {
                let new = decide::container_replace(store, fence, now)?;
                tails::compare(store.chat_tail(session)?, options.tail)?;
                let reply = replacing(&new);
                store.begin_replacement(new, attempt, now)?;
                reply
            }
        }
        ReplacementOp::Finish => {
            let saved = decide::container_replaced(store, fence, now)?;
            if store.replacement_attempt(session)? != Some(attempt) {
                return Err(Refusal::TakenOver);
            }
            store.drop_copy(session, true, &saved)?;
            SessionReply::ContainerReplaced {}
        }
    };
    store.save_replacement_receipt(
        op,
        session,
        attempt,
        &ReplacementReceipt {
            device: Hex(writer.device),
            request,
            reply: reply.clone(),
        },
        now,
    )?;
    Ok(reply)
}

fn holder(c: &Container, w: Writer) -> Decision<()> {
    if c.holder_device != w.device || c.holder_term != w.term || c.released {
        return Err(Refusal::TakenOver);
    }
    if c.handoff_to.is_some() {
        return Err(Refusal::ContainerHandedOff);
    }
    Ok(())
}

/// Whether `w` is still the device that the container names, also after it
/// released the container or its earlier lease ended. Nobody can have written
/// since, because everybody else has to take the container first.
fn last_holder(c: &Container, w: Writer) -> Decision<()> {
    if c.holder_device != w.device {
        return Err(Refusal::TakenOver);
    }
    if c.handoff_to.is_some() {
        return Err(Refusal::ContainerHandedOff);
    }
    Ok(())
}

fn expected(c: &Container, seq: u64, bind_gen: u64) -> Decision<()> {
    if c.head.seq != seq {
        return Err(Refusal::HeadConflict);
    }
    if c.bind_gen != bind_gen {
        return Err(Refusal::TakenOver);
    }
    Ok(())
}

fn take_binding(
    mut c: Container,
    writer: Writer,
    holder_live: bool,
    seq: u64,
    bind_gen: u64,
    force: bool,
) -> Decision<Container> {
    // session.force_take and session.park_repair obtain operator approval
    // in the daemon's operator_confirm gate before sending force=true.
    // The cloud trusts that assertion from an enrolled device token.
    if !take_allowed(&c, writer, holder_live, force) {
        return Err(Refusal::TakenOver);
    }
    expected(&c, seq, bind_gen)?;
    c.holder_device = writer.device;
    c.holder_term = writer.term;
    c.released = false;
    c.handoff_to = None;
    c.bind_gen = c.bind_gen.checked_add(1).ok_or(Refusal::InvalidInput)?;
    Ok(c)
}

fn take_allowed(c: &Container, writer: Writer, holder_live: bool, force: bool) -> bool {
    force || c.released || !holder_live || c.handoff_to == Some(writer.device)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handed_off_take_preserves_references_and_consumes_handoff() {
        let writer = Writer {
            device: [2; 16],
            term: 7,
            instance: [3; 16],
        };
        let c = Container {
            session_ref: [4; 16],
            holder_device: [1; 16],
            holder_term: 2,
            released: false,
            bind_gen: 8,
            head: decide::empty_head(),
            set: vec![[5; 16]],
            set_version: 9,
            closure_digest: [6; 16],
            handoff_to: Some(writer.device),
        };
        let mut foreign = c.clone();
        foreign.handoff_to = Some([8; 16]);
        assert_eq!(
            take_binding(foreign, writer, true, 0, 8, false),
            Err(Refusal::TakenOver)
        );
        let taken = take_binding(c.clone(), writer, true, 0, 8, false).unwrap();
        assert_eq!(taken.holder_device, writer.device);
        assert_eq!(taken.holder_term, writer.term);
        assert_eq!(taken.bind_gen, 9);
        assert!(!taken.released);
        assert_eq!(taken.handoff_to, None);
        assert_eq!(taken.head, c.head);
        assert_eq!(taken.set, c.set);
        assert_eq!(taken.set_version, c.set_version);
        assert_eq!(taken.closure_digest, c.closure_digest);
    }
}
