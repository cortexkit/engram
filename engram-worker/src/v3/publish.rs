//! Publication orchestration. All admission decisions run synchronously with
//! their SQL effects; the generation mirror is the only external commit await.

use super::{routes::Route, set_store::SetStore, store::SqlStore};
use crate::account_do::{
    rows_sql::{AccountRows, SqlBackend, SqlParam, SqlRows},
    EngramAccountDo,
};
use engram_core::client_ops::PublishClaim;
use engram_core::cloud::v3::{
    claim::{self, ReceiptContext, ReceiptKeys},
    decide::{self, ClaimRequest, Receipts, UploadProof},
    genset::{GenSet, Section},
    idset::OwnerKey,
    mirror::GenerationMirror,
    publication::{self, Counts, Declaration, Page},
    publish_wire::{self, Begin, Envelope, Reply, Request as PublishRequest},
    refusal::Refusal,
    session::Hex,
    store::*,
    Id,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use worker::{Request, Response, Result};

type Decision<T> = std::result::Result<T, Refusal>;
fn corrupt<T>(_: T) -> Refusal {
    Refusal::SetCorrupt
}
fn invalid<T>(_: T) -> Refusal {
    Refusal::InvalidInput
}
fn blob(value: impl AsRef<[u8]>) -> SqlParam {
    SqlParam::Blob(value.as_ref().to_vec())
}
fn number(value: u64) -> Decision<SqlParam> {
    i64::try_from(value).map(SqlParam::Integer).map_err(invalid)
}
fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, params: &[SqlParam]) -> Decision<()> {
    let before = super::store::read_count(rows);
    let written = rows.counting().exec_direct(sql, params).map_err(corrupt)?;
    super::store::note_write(rows, sql, written);
    super::store::note_reads(rows, sql, before);
    Ok(())
}
fn query<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    params: &[SqlParam],
) -> Decision<Vec<T>> {
    let before = super::store::read_count(rows);
    let result = rows
        .counting()
        .query_typed::<T>(sql, params)
        .map(|rows| rows.into_iter().map(|r| r.into_inner()).collect())
        .map_err(corrupt);
    super::store::note_reads(rows, sql, before);
    result
}
fn respond(result: Decision<Reply>) -> Result<Response> {
    match result {
        Ok(reply) => Response::from_json(&reply),
        Err(error) => Ok(
            Response::from_json(&serde_json::json!({"code":error.code()}))?
                .with_status(error.http_status()),
        ),
    }
}
fn fence<B: SqlBackend>(rows: &SqlRows<B>, expected: [u8; 32]) -> Decision<()> {
    super::admission_fence(rows)?;
    if rows.control_head().map_err(corrupt)? != expected {
        return Err(Refusal::HeadConflict);
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Header {
    control_head: Hex<32>,
    begin: Begin,
    published_at: u64,
}
#[derive(Deserialize)]
struct StageRow {
    page: i64,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
    #[serde(with = "serde_bytes")]
    running_hash: Vec<u8>,
}
fn header<B: SqlBackend>(rows: &SqlRows<B>, pub_id: Id) -> Decision<Header> {
    let row = query::<_, StageRow>(
        rows,
        "SELECT page,bytes,running_hash FROM v3_staging WHERE pub_id=? AND page=-1",
        &[blob(pub_id)],
    )?
    .pop()
    .ok_or(Refusal::InvalidInput)?;
    serde_json::from_slice(&row.bytes).map_err(corrupt)
}
fn open<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    pub_id: Id,
    device: Id,
    now: u64,
) -> Decision<Reservation> {
    let p = store.reservation(pub_id)?.ok_or(Refusal::ClaimExpired)?;
    if p.device != device || p.state != ReservationState::Open || p.expires_at <= now {
        return Err(Refusal::ClaimExpired);
    }
    Ok(p)
}
fn counts(begin: &Begin) -> Counts {
    Counts {
        entries: begin.entry_count,
        members: begin.member_count,
        uploads: begin.upload_count,
    }
}

fn same_begin(old: &Begin, new: &Begin) -> bool {
    let mut old = old.clone();
    // A daemon can resume a staged publication across an upgrade or rollback.
    // The logical size is advisory and not part of the declaration commitment.
    if old.size_bytes.is_none() || new.size_bytes.is_none() {
        old.size_bytes = new.size_bytes;
    }
    old == *new
}

fn may_replace_begin<B: SqlBackend>(
    rows: &SqlRows<B>,
    old: &Header,
    new: &Header,
) -> Decision<bool> {
    let mut old_begin = old.begin.clone();
    // The commitment binds the control head in the page framing. Everything
    // else identifies the same publication and must be unchanged.
    old_begin.commitment = new.begin.commitment;
    if old.control_head == new.control_head || !same_begin(&old_begin, &new.begin) {
        return Ok(false);
    }
    control_head_can_advance(rows, old.control_head.0, new.control_head.0)
}

fn control_head_can_advance<B: SqlBackend>(
    rows: &SqlRows<B>,
    old: [u8; 32],
    current: [u8; 32],
) -> Decision<bool> {
    // The caller read the current control head from SQL. A staged publication
    // can keep its uploads only if the original head is an ancestor at the
    // same backup-key epoch.
    use engram_core::control::{record_hash, RecordBody};
    let mut found_old = false;
    for record in crate::rows_sql::stored_control_chain(rows).map_err(corrupt)? {
        if found_old && matches!(record.body, RecordBody::KeyRotate { .. }) {
            return Ok(false);
        }
        let hash = record_hash(&record);
        if hash == current {
            return Ok(found_old);
        }
        found_old |= hash == old;
    }
    Ok(false)
}

fn staged_control_fence<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    pub_id: Id,
    device: Id,
    supplied: [u8; 32],
    now: u64,
    matches_stage: impl FnOnce(&Header) -> bool,
) -> Decision<()> {
    super::admission_fence(rows)?;
    let current = rows.control_head().map_err(corrupt)?;
    if current == supplied {
        return Ok(());
    }
    match open(store, pub_id, device, now) {
        Ok(_) => {}
        Err(Refusal::ClaimExpired) => return Err(Refusal::HeadConflict),
        Err(error) => return Err(error),
    }
    let h = match header(rows, pub_id) {
        Ok(h) => h,
        Err(Refusal::InvalidInput) => return Err(Refusal::HeadConflict),
        Err(error) => return Err(error),
    };
    if h.control_head.0 != supplied
        || h.begin.device.0 != device
        || !matches_stage(&h)
        || !same_device_head(store, &h.begin, device)?
        || !control_head_can_advance(rows, supplied, current)?
    {
        return Err(Refusal::HeadConflict);
    }
    Err(Refusal::StaleControlHead)
}

fn same_device_head<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    b: &Begin,
    device: Id,
) -> Decision<bool> {
    Ok(store.head(device)? == b.expected_manifest_id.map(|id| id.0)
        && store
            .generation_state(GenerationKey {
                device,
                rank: b.rank,
            })?
            .is_none())
}

fn begin<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    mut h: Header,
    device: Id,
    now: u64,
) -> Decision<Reply> {
    store.transaction(|| {
        super::admission_fence(rows)?;
        let current = rows.control_head().map_err(corrupt)?;
        let b = &h.begin;
        let valid = b.device.0 == device
            && b.page_count > 0
            && b.page_count <= publish_wire::MAX_PAGES
            && b.upload_count <= publish_wire::MAX_CLOSURE
            && b.entry_count <= publish_wire::MAX_ENTRIES
            && b.member_count <= publish_wire::MAX_MEMBERSHIPS
            && b.size_bytes.is_none_or(|size| i64::try_from(size).is_ok());
        if current != h.control_head.0 {
            // A newer record need not invalidate these uploads. Refuse to stage
            // under the old control head, but keep the reservation if a fresh Begin can
            // still name the same owner, predecessor and backup-key epoch.
            if !valid || !rows.device_enrolled(&device).map_err(corrupt)? {
                return Err(Refusal::HeadConflict);
            }
            match open(store, b.pub_id.0, device, now) {
                Ok(_) => {}
                Err(Refusal::ClaimExpired) => return Err(Refusal::HeadConflict),
                Err(error) => return Err(error),
            }
            return Err(
                if same_device_head(store, b, device)?
                    && control_head_can_advance(rows, h.control_head.0, current)?
                {
                    Refusal::StaleControlHead
                } else {
                    Refusal::HeadConflict
                },
            );
        }
        open(store, b.pub_id.0, device, now)?;
        if !valid {
            return Err(Refusal::InvalidInput);
        }
        if !same_device_head(store, b, device)? {
            return Err(Refusal::HeadConflict);
        }
        let existing = query::<_, StageRow>(
            rows,
            "SELECT page,bytes,running_hash FROM v3_staging WHERE pub_id=? AND page=-1",
            &[blob(b.pub_id.0)],
        )?;
        if let Some(old) = existing.first() {
            let old: Header = serde_json::from_slice(&old.bytes).map_err(corrupt)?;
            if same_begin(&old.begin, &h.begin) && old.control_head == h.control_head {
                if old.begin.size_bytes.is_none() && h.begin.size_bytes.is_some() {
                    // Enrich a compatible staged header without dropping its pages.
                    let bytes = serde_json::to_vec(&h).map_err(corrupt)?;
                    exec(
                        rows,
                        "UPDATE v3_staging SET bytes=? WHERE pub_id=? AND page=-1",
                        &[blob(bytes), blob(b.pub_id.0)],
                    )?;
                }
                return Ok(Reply::Staged);
            }
            if !may_replace_begin(rows, &old, &h)? {
                return Err(Refusal::ClaimBatchConflict);
            }
            exec(
                rows,
                "DELETE FROM v3_staging WHERE pub_id=?",
                &[blob(b.pub_id.0)],
            )?;
            h.begin.size_bytes = h.begin.size_bytes.or(old.begin.size_bytes);
        }
        let b = &h.begin;
        let bytes = serde_json::to_vec(&h).map_err(corrupt)?;
        exec(
            rows,
            "INSERT INTO v3_staging(pub_id,page,bytes,running_hash) VALUES(?,-1,?,?)",
            &[
                blob(b.pub_id.0),
                blob(bytes),
                blob(publication::chain_start(
                    b.pub_id.0,
                    device,
                    b.rank,
                    counts(b),
                )),
            ],
        )?;
        Ok(Reply::Staged)
    })
}
fn page<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    bytes: &[u8],
    device: Id,
    now: u64,
) -> Decision<Reply> {
    let p = Page::decode(bytes).map_err(invalid)?;
    store.transaction(|| {
        staged_control_fence(rows, store, p.pub_id, device, p.control_head, now, |h| {
            p.page_index < h.begin.page_count
        })?;
        let h = header(rows, p.pub_id)?;
        open(store, p.pub_id, device, now)?;
        if h.control_head.0 != p.control_head
            || h.begin.device.0 != device
            || p.page_index >= h.begin.page_count
        {
            return Err(Refusal::InvalidInput);
        }
        if let Some(old) = query::<_, StageRow>(
            rows,
            "SELECT page,bytes,running_hash FROM v3_staging WHERE pub_id=? AND page=?",
            &[blob(p.pub_id), number(p.page_index)?],
        )?
        .pop()
        {
            return if old.bytes == bytes {
                Ok(Reply::Staged)
            } else {
                Err(Refusal::ClaimBatchConflict)
            };
        }
        #[derive(Deserialize)]
        struct Size { bytes: usize }
        let used = query::<_,Size>(rows,
            "SELECT COALESCE(SUM(length(bytes)-60),0) AS bytes FROM v3_staging WHERE pub_id=? AND page>=0",
            &[blob(p.pub_id)])?.pop().ok_or(Refusal::SetCorrupt)?.bytes;
        if !publish_wire::declaration_size_allowed(used.saturating_add(p.payload.len())) {
            return Err(Refusal::InvalidInput);
        }
        let previous = if p.page_index == 0 {
            -1
        } else {
            i64::try_from(p.page_index - 1).map_err(invalid)?
        };
        let previous = query::<_, StageRow>(
            rows,
            "SELECT page,bytes,running_hash FROM v3_staging WHERE pub_id=? AND page=?",
            &[blob(p.pub_id), SqlParam::Integer(previous)],
        )?
        .pop()
        .ok_or(Refusal::InvalidInput)?;
        let running: [u8; 32] = previous.running_hash.try_into().map_err(corrupt)?;
        exec(
            rows,
            "INSERT INTO v3_staging(pub_id,page,bytes,running_hash) VALUES(?,?,?,?)",
            &[
                blob(p.pub_id),
                number(p.page_index)?,
                blob(bytes),
                blob(publication::fold_page(&running, p.page_index, bytes)),
            ],
        )?;
        Ok(Reply::Staged)
    })
}

pub(crate) async fn put_object(
    req: Request,
    env: &worker::Env,
    object_id: &str,
) -> Result<Response> {
    crate::objects::put_object_v3(req, env, object_id).await
}

/// Upload receipts the edge would mint after R2 accepted these claims.
/// A cost measurement uses them so commit can check the same message
/// authentication codes without one PUT per object; the Durable Object
/// writes do not depend on those PUTs.
#[cfg(feature = "test-hooks")]
pub(crate) fn upload_receipts<B: SqlBackend>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    pub_id: Id,
    batch_seq: u64,
) -> Decision<(String, Vec<String>)> {
    let store = SqlStore::new(rows)?;
    let batch = store
        .batch(BatchKey {
            domain: Domain::Publish,
            owner: pub_id,
            seq_key: SeqKey::BatchSeq(batch_seq),
        })?
        .ok_or(Refusal::AdditionWithoutClaim)?;
    let account_id = rows
        .account_identity()
        .map_err(corrupt)?
        .and_then(|id| crate::decode_hex::<16>(&id))
        .ok_or(Refusal::InvalidInput)?;
    let keys = ReceiptKeys::derive(&crate::receipt_key(&account.env).map_err(corrupt)?);
    let receipts = batch
        .claims
        .iter()
        .map(|claim| {
            crate::hex(&claim::mac(
                &keys.upload,
                &claim::upload_mac_input(account_id, batch.batch_id, claim),
            ))
        })
        .collect();
    Ok((crate::hex(&batch.batch_id), receipts))
}

pub(crate) async fn handle<B: SqlBackend + 'static>(
    route: Route,
    req: &mut Request,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
) -> Result<Response> {
    let device = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)?
        .and_then(|s| crate::decode_hex::<16>(&s));
    let receipt_context = req.headers().get(crate::V3_RECEIPT_CONTEXT_HEADER)?;
    let path_account = req.path().split('/').nth(2).unwrap_or_default().to_string();
    let trusted = receipt_context
        .as_deref()
        .and_then(|s| s.split_once(':'))
        .and_then(|(account, generation)| {
            if account != path_account {
                return None;
            }
            Some((
                crate::decode_hex::<16>(account)?,
                generation.parse::<u32>().ok()?,
            ))
        });
    let (Some(device), Some((account_id, generation))) = (device, trusted) else {
        return crate::typed_error(403, "device_token_required");
    };
    let store = match SqlStore::new(rows) {
        Ok(store) => store,
        Err(e) => return respond(Err(e)),
    };
    let now = rows.request_time();
    let keys = ReceiptKeys::derive(&crate::receipt_key(&account.env)?);
    if route == Route::CommitPage {
        let bytes = req.bytes().await?;
        let result = page(rows, &store, &bytes, device, now);
        // A malformed payload can still identify its owner. Refuse and expire
        // that owner's declaration even if the rest of the page cannot decode.
        let pub_id = bytes
            .strip_prefix(b"ECP3")
            .and_then(|b| b.get(..16))
            .and_then(|b| b.try_into().ok());
        return match (result, pub_id) {
            (Err(error), Some(pub_id)) => {
                respond_commit_error(rows, &store, pub_id, device, now, error)
            }
            (result, _) => respond(result),
        };
    }
    let envelope = match req.json::<Envelope>().await {
        Ok(e) => e,
        Err(_) => return crate::typed_error(400, "invalid_request"),
    };
    if matches!(
        &envelope.request,
        PublishRequest::Reserve { .. } | PublishRequest::ClaimBatch { .. }
    ) {
        let replay = || match &envelope.request {
            PublishRequest::Reserve { pub_id, .. } => Ok(store.reservation(pub_id.0)?.is_some()),
            PublishRequest::ClaimBatch {
                pub_id, batch_seq, ..
            } => Ok(store
                .batch(BatchKey {
                    domain: Domain::Publish,
                    owner: pub_id.0,
                    seq_key: SeqKey::BatchSeq(*batch_seq),
                })?
                .is_some()),
            _ => Ok(false),
        };
        if let Some(response) =
            crate::credit::upload_refusal(rows, &account.env, account_id, now, replay).await?
        {
            return Ok(response);
        }
    }
    match envelope.request {
        PublishRequest::Reserve {
            pub_id,
            bytes,
            expires_at,
            sources,
        } => respond(store.transaction(|| {
            fence(rows, envelope.control_head.0)?;
            let reservation = Reservation {
                pub_id: pub_id.0,
                device,
                expires_at,
                unspent: bytes,
                sources: sources
                    .into_iter()
                    .map(|s| GenerationKey {
                        device: s.device.0,
                        rank: s.rank,
                    })
                    .collect(),
                state: ReservationState::Open,
            };
            let effects = match decide::reserve(&store, reservation.clone(), now) {
                // The publication is stored with other values. A later expiry
                // extends it, and it already holds one of the open places.
                Err(Refusal::ClaimBatchConflict) => {
                    decide::extend_reservation(&store, &reservation, now)?
                }
                Err(refusal) => return Err(refusal),
                Ok(effects) => {
                    if !effects.is_empty()
                        && !super::settlement::reservation_capacity_available(rows)
                            .map_err(corrupt)?
                    {
                        return Err(Refusal::TooManyOpenReservations);
                    }
                    effects
                }
            };
            store.apply(&effects)?;
            super::settlement::arm(rows, now).map_err(corrupt)?;
            Ok(Reply::Reserved { pub_id })
        })),
        PublishRequest::ClaimBatch {
            pub_id,
            batch_seq,
            claims,
        } => respond(store.transaction(|| {
            fence(rows, envelope.control_head.0)?;
            let key = BatchKey {
                domain: Domain::Publish,
                owner: pub_id.0,
                seq_key: SeqKey::BatchSeq(batch_seq),
            };
            let mut batch_id = [0; 16];
            getrandom::getrandom(&mut batch_id).map_err(corrupt)?;
            let effects = decide::claim_admission(
                &store,
                ClaimRequest {
                    key,
                    batch_id,
                    device,
                    claims,
                    writer: None,
                },
                now,
            )?;
            store.apply(&effects)?;
            super::settlement::arm(rows, now).map_err(corrupt)?;
            let batch = store.batch(key)?.ok_or(Refusal::SetCorrupt)?;
            let context = ReceiptContext::from_verified_account(account_id, generation);
            Ok(Reply::Claimed {
                batch_id: Hex(batch.batch_id),
                expires_at: batch.expires_at,
                receipts: batch
                    .claims
                    .iter()
                    .map(|c| {
                        Hex(claim::mac(
                            &keys.claim,
                            &claim::claim_mac_input(context, batch.batch_id, c, batch.expires_at),
                        ))
                    })
                    .collect(),
            })
        })),
        PublishRequest::CommitBegin(b) => {
            let pub_id = b.pub_id.0;
            match begin(
                rows,
                &store,
                Header {
                    control_head: envelope.control_head,
                    begin: b,
                    published_at: now,
                },
                device,
                now,
            ) {
                Ok(reply) => respond(Ok(reply)),
                Err(error) => respond_commit_error(rows, &store, pub_id, device, now, error),
            }
        }
        request @ PublishRequest::Commit { .. } => {
            commit(
                rows,
                &store,
                account,
                account_id,
                device,
                envelope.control_head.0,
                request,
                &keys,
                now,
                || {
                    let now = crate::request_now(req, &account.env)?;
                    #[cfg(feature = "test-hooks")]
                    let now = account.v3_hooks.borrow().clock(&account.env, now);
                    Ok(now)
                },
            )
            .await
        }
    }
}

struct Prepared {
    header: Header,
    set: GenSet,
    generation: Generation,
    uploads: Vec<UploadProof>,
    new_bytes: u64,
    entries: Vec<(Id, u8)>,
}

// Scale tests seed acknowledged uploads instead of issuing one PUT per object.
// Commit still verifies every authentic upload receipt against persisted claims.
#[cfg(feature = "test-hooks")]
#[derive(Deserialize)]
pub(crate) struct FixtureBatch {
    pub_id: Hex<16>,
    device: Hex<16>,
    seq: u64,
}

#[cfg(feature = "test-hooks")]
pub(crate) fn fixture_batch<B: SqlBackend>(
    rows: &SqlRows<B>,
    fixture: FixtureBatch,
) -> Result<Response> {
    use engram_core::cloud::v3::store::{Batch, BatchKey, BatchState, Effect, SeqKey, Settlement};
    let store = SqlStore::new(rows).map_err(|e| worker::Error::RustError(e.code().into()))?;
    let result = store.transaction(|| {
        let mut reservation = open(
            &store,
            fixture.pub_id.0,
            fixture.device.0,
            rows.request_time(),
        )?;
        if fixture.seq >= OPEN_CLAIM_RESERVATION_CAP as u64 {
            return Err(Refusal::InvalidInput);
        }
        let key = BatchKey {
            domain: Domain::Publish,
            owner: fixture.pub_id.0,
            seq_key: SeqKey::BatchSeq(fixture.seq),
        };
        let claims = (fixture.seq * 4096 + 1..=(fixture.seq + 1) * 4096)
            .map(|n| engram_core::client_ops::PublishClaim {
                object_id: (n as u128).to_be_bytes(),
                object_type: if n == 1 { 2 } else { 0 },
                wire_len: 71 * 1024 * 1024 * 1024 / publish_wire::MAX_CLOSURE,
                wire_b3: [0x51; 32],
            })
            .collect::<Vec<_>>();
        let bytes: u64 = claims.iter().map(|c| c.wire_len).sum();
        let mut registers = store.registers()?;
        registers.unspent_allotment -= bytes;
        registers.claimed_bytes += bytes;
        registers.claimed_objects += claims.len() as u64;
        registers.pending_claim_bytes += bytes;
        registers.pending_claim_objects += claims.len() as u64;
        reservation.unspent -= bytes;
        let batch = Batch {
            key,
            batch_id: ((fixture.seq + 1) as u128).to_be_bytes(),
            device: fixture.device.0,
            expires_at: reservation.expires_at,
            settlements: vec![Settlement::Pending; claims.len()],
            claims,
            state: BatchState::Open,
            named_seq: 0,
        };
        let mut open = store.open_batches()?;
        open.insert(key);
        store.apply(&[
            Effect::Reservation(reservation),
            Effect::Registers(registers),
            Effect::Batches {
                put: vec![batch],
                remove: vec![],
                open,
            },
        ])?;
        Ok(Reply::Staged)
    });
    respond(result)
}
/// Whether a stored batch holds exactly this claim. Admission stores a batch
/// only with strictly increasing object ids. An upload that names a claimed id
/// with another type, length or digest was never claimed.
fn holds_claim(claims: &[PublishClaim], upload: &PublishClaim) -> bool {
    claims
        .binary_search_by_key(&upload.object_id, |claim| claim.object_id)
        .is_ok_and(|at| claims[at] == *upload)
}
fn prepare<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    pub_id: Id,
    device: Id,
    now: u64,
) -> Decision<Prepared> {
    open(store, pub_id, device, now)?;
    let h = header(rows, pub_id)?;
    let b = &h.begin;
    fence(rows, h.control_head.0)?;
    if b.device.0 != device {
        return Err(Refusal::HeadConflict);
    }
    #[derive(Deserialize)]
    struct PageCount {
        count: u64,
    }
    let staged = query::<_, PageCount>(
        rows,
        "SELECT COUNT(*) AS count FROM v3_staging WHERE pub_id=? AND page>=0",
        &[blob(pub_id)],
    )?;
    if staged.first().map(|r| r.count) != Some(b.page_count) {
        return Err(Refusal::InvalidInput);
    }
    let mut running = publication::chain_start(pub_id, device, b.rank, counts(b));
    // Counts are bounded at CommitBegin. Reserve the exact encoded length so
    // Vec growth cannot leave a second declaration-sized allocation live.
    let expected_bytes = b
        .entry_count
        .checked_mul(21)
        .and_then(|n| n.checked_add(b.member_count.checked_mul(16)?))
        .and_then(|n| n.checked_add(b.upload_count.checked_mul(89)?))
        .and_then(|n| n.checked_add(8))
        .ok_or(Refusal::InvalidInput)?;
    if !publish_wire::declaration_size_allowed(usize::try_from(expected_bytes).map_err(invalid)?) {
        return Err(Refusal::InvalidInput);
    }
    let mut payload = Vec::with_capacity(expected_bytes as usize);
    for index in 0..b.page_count {
        let row = query::<_, StageRow>(
            rows,
            "SELECT page,bytes,running_hash FROM v3_staging WHERE pub_id=? AND page=?",
            &[blob(pub_id), number(index)?],
        )?
        .pop()
        .ok_or(Refusal::InvalidInput)?;
        let p = Page::decode(&row.bytes).map_err(invalid)?;
        if row.page != index as i64
            || p.page_index != index
            || p.pub_id != pub_id
            || p.control_head != h.control_head.0
        {
            return Err(Refusal::InvalidInput);
        }
        running = publication::fold_page(&running, index, &row.bytes);
        if row.running_hash != running {
            return Err(Refusal::SetCorrupt);
        }
        if !publish_wire::declaration_size_allowed(payload.len().saturating_add(p.payload.len())) {
            return Err(Refusal::InvalidInput);
        }
        payload.extend(p.payload);
    }
    if running != b.commitment.0 {
        return Err(Refusal::InvalidInput);
    }
    let declaration = Declaration::decode(&payload).map_err(invalid)?;
    drop(payload);
    if declaration.entries.len() as u64 != b.entry_count
        || declaration.uploads.len() as u64 != b.upload_count
        || declaration
            .entries
            .iter()
            .map(|e| e.members.len() as u64)
            .sum::<u64>()
            != b.member_count
    {
        return Err(Refusal::InvalidInput);
    }
    // Entries can name the same object many times over. Insert the members one by
    // one: collecting into the set would first copy and sort every membership.
    let mut distinct = BTreeSet::from([b.manifest_id.0]);
    for entry in &declaration.entries {
        distinct.extend(entry.members.iter().copied());
    }
    let full: Vec<Id> = distinct.into_iter().collect();
    if full.len() as u64 > publish_wire::MAX_CLOSURE {
        return Err(Refusal::InvalidInput);
    }
    let positions = |ids: &[Id]| -> Decision<Vec<u32>> {
        ids.iter()
            .map(|id| full.binary_search(id).map(|p| p as u32).map_err(corrupt))
            .collect()
    };
    let mut sections = vec![Section {
        entry_pseudonym: [0; 16],
        disposition: 0,
        positions: positions(&[b.manifest_id.0])?,
    }];
    let mut captured = BTreeMap::new();
    let entries = declaration
        .entries
        .iter()
        .map(|e| (e.pseudonym, e.disposition))
        .collect();
    for entry in declaration.entries {
        sections.push(Section {
            entry_pseudonym: entry.pseudonym,
            disposition: entry.disposition,
            positions: positions(&entry.members)?,
        });
        if entry.disposition == 0 {
            captured.insert(entry.pseudonym, entry.members);
        }
    }
    let set = GenSet {
        manifest: b.manifest_id.0,
        full: full.clone(),
        sections,
    };
    set.validate().map_err(invalid)?;
    let batches: BTreeMap<_, _> = store
        .owner_batches(Domain::Publish, pub_id)?
        .into_iter()
        .map(|b| (b.batch_id, b))
        .collect();
    let mut uploads = Vec::with_capacity(declaration.uploads.len());
    let mut new_bytes = 0u64;
    for upload in declaration.uploads {
        let batch = batches
            .get(&upload.batch_id)
            .ok_or(Refusal::AdditionWithoutClaim)?;
        if !holds_claim(&batch.claims, &upload.claim) {
            return Err(Refusal::AdditionWithoutClaim);
        }
        new_bytes = new_bytes
            .checked_add(upload.claim.wire_len)
            .ok_or(Refusal::InvalidInput)?;
        uploads.push(UploadProof {
            key: batch.key,
            batch_id: upload.batch_id,
            object_id: upload.claim.object_id,
            receipt: upload.receipt,
        });
    }
    let generation = Generation {
        key: GenerationKey {
            device,
            rank: b.rank,
        },
        state: GenerationState::Retained,
        manifest: b.manifest_id.0,
        full,
        generation_section: vec![b.manifest_id.0],
        sections: captured,
        floors: BTreeSet::new(),
    };
    Ok(Prepared {
        header: h,
        set,
        generation,
        uploads,
        new_bytes,
        entries,
    })
}
fn commit_hash(request: &PublishRequest) -> Decision<[u8; 32]> {
    Ok(*blake3::hash(&serde_json::to_vec(request).map_err(corrupt)?).as_bytes())
}
fn committed<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    request: &PublishRequest,
    device: Id,
) -> Decision<Option<Reply>> {
    let PublishRequest::Commit {
        pub_id,
        device: claimed,
        rank,
        manifest_id,
        head_hash,
    } = request
    else {
        return Err(Refusal::InvalidInput);
    };
    if claimed.0 != device {
        return Err(Refusal::HeadConflict);
    }
    let reply = Reply::HeadCasCommitted {
        manifest_id: *manifest_id,
        rank: *rank,
    };
    let Some(p) = store.reservation(pub_id.0)? else {
        // The reservation can be pruned while the generation still records
        // the commit. The hash identifies the exact request, including pub_id.
        let rank = number(*rank).map_err(|_| Refusal::ClaimExpired)?;
        let matching = query::<_, serde::de::IgnoredAny>(
            rows,
            "SELECT 1 FROM v3_generations WHERE device=? AND rank=? AND commit_hash=? AND head_hash=? AND manifest_id=?",
            &[
                blob(device),
                rank,
                blob(commit_hash(request)?),
                blob(head_hash.0),
                blob(manifest_id.0),
            ],
        )?;
        return if matching.is_empty() {
            Err(Refusal::ClaimExpired)
        } else {
            Ok(Some(reply))
        };
    };
    if p.device != device {
        return Err(Refusal::HeadConflict);
    }
    if p.state != ReservationState::Committed {
        return Ok(None);
    }
    #[derive(Deserialize)]
    struct Row {
        #[serde(with = "serde_bytes")]
        commit_hash: Vec<u8>,
        #[serde(with = "serde_bytes")]
        head_hash: Vec<u8>,
        #[serde(with = "serde_bytes")]
        manifest_id: Vec<u8>,
    }
    let row = query::<_, Row>(
        rows,
        "SELECT commit_hash,head_hash,manifest_id FROM v3_generations WHERE device=? AND rank=?",
        &[blob(device), number(*rank)?],
    )?
    .pop()
    .ok_or(Refusal::HeadConflict)?;
    if row.commit_hash != commit_hash(request)?
        || row.head_hash != head_hash.0
        || row.manifest_id != manifest_id.0
    {
        return Err(Refusal::HeadConflict);
    }
    Ok(Some(reply))
}
#[allow(clippy::too_many_arguments)]
async fn commit<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    account: &EngramAccountDo,
    account_id: Id,
    device: Id,
    control_head: [u8; 32],
    request: PublishRequest,
    keys: &ReceiptKeys,
    now: u64,
    server_now: impl Fn() -> Result<u64>,
) -> Result<Response> {
    let PublishRequest::Commit {
        pub_id,
        device: claimed,
        rank,
        manifest_id,
        head_hash,
    } = &request
    else {
        return respond(Err(Refusal::InvalidInput));
    };
    if claimed.0 != device {
        return respond(Err(Refusal::HeadConflict));
    }
    let canonical_account = match rows.account_identity() {
        Ok(Some(identity)) if crate::decode_hex::<16>(&identity) == Some(account_id) => identity,
        _ => return respond(Err(Refusal::InvalidInput)),
    };
    match committed(rows, store, &request, device) {
        Ok(Some(reply)) => return respond(Ok(reply)),
        Err(e) => return respond(Err(e)),
        Ok(None) => {}
    }
    let check_control = |now| {
        staged_control_fence(rows, store, pub_id.0, device, control_head, now, |h| {
            h.begin.rank == *rank
                && h.begin.manifest_id == *manifest_id
                && h.begin.head_hash == *head_hash
        })
    };
    let prepare_checked = |now| -> Decision<Prepared> {
        let p = prepare(rows, store, pub_id.0, device, now)?;
        let b = &p.header.begin;
        if b.rank != *rank
            || b.manifest_id != *manifest_id
            || b.head_hash != *head_hash
            || p.header.control_head.0 != control_head
        {
            return Err(Refusal::HeadConflict);
        }
        Ok(p)
    };
    let prepared = match store.transaction(|| {
        check_control(now)?;
        let p = prepare_checked(now)?;
        // Validate receipts and membership before writing an unattached mirror.
        // Admission consumes the decoded generation; only the mirror set needs
        // to survive preflight. Reload durable state after the R2 await.
        decide::commit(
            store,
            decide::Commit {
                pub_id: pub_id.0,
                expected_manifest: p.header.begin.expected_manifest_id.map(|id| id.0),
                generation: p.generation,
                uploads: p.uploads,
            },
            Receipts {
                account: account_id,
                keys,
            },
            now,
        )?;
        Ok((p.header, p.set))
    }) {
        Ok(p) => p,
        Err(e) => return respond_commit_error(rows, store, pub_id.0, device, now, e),
    };
    let hash = match commit_hash(&request) {
        Ok(h) => h,
        Err(e) => return respond(Err(e)),
    };
    let bytes = {
        let mirror = GenerationMirror {
            device,
            rank: *rank,
            pub_id: pub_id.0,
            manifest_id: manifest_id.0,
            commit_hash: hash,
            head_hash: head_hash.0,
            published_at: prepared.0.published_at,
            state: 0,
            quarantined_at: None,
            set_version: 0,
            object_count: prepared.1.full.len() as u64,
            mirror_written: true,
            set: prepared.1,
        };
        match mirror.encode() {
            Ok(b) => b,
            Err(_) => return respond(Err(Refusal::InvalidInput)),
        }
    };
    let mirror_key = format!(
        "{}/gen/{}/{:016}/{}",
        canonical_account,
        crate::hex(&device),
        rank,
        crate::hex(&pub_id.0)
    );
    account
        .env
        .bucket("ENGRAM_OBJECTS")?
        .put(mirror_key, bytes)
        .execute()
        .await?;
    // The mirror is one Class A write. Record it on this request so the usage
    // hour shows the put the commit just performed.
    rows.counting()
        .counters()
        .add_usage(crate::metering::MeterDelta {
            r2_class_a_ops: 1,
            ..Default::default()
        });
    #[cfg(feature = "test-hooks")]
    super::hooks::after_await(account, super::hooks::CrashPoint::MirrorPut)?;
    let admission_now = std::cell::Cell::new(now);
    let result = store.transaction(|| {
        // R2 can take us past reservation or upload-proof expiry. Sample the
        // server clock inside admission, with no await before applying effects.
        let now = server_now().map_err(corrupt)?;
        admission_now.set(now);
        check_control(now)?;
        if let Some(reply) = committed(rows,store,&request,device)? { return Ok(reply); }
        // No await may split this reload, admission and effect application.
        let p = prepare_checked(now)?;
        let b = &p.header.begin;
        let effects=decide::commit(store,decide::Commit {pub_id:pub_id.0,expected_manifest:b.expected_manifest_id.map(|id|id.0),generation:p.generation,uploads:p.uploads},Receipts {account:account_id,keys},now)?;
        {
            let sets=SetStore::new(rows)?;
            let owner=OwnerKey::generation(device,*rank,0);
            let encoded=p.set.encode().map_err(invalid)?;
            drop(p.set);
            let chunks=encoded.chunks(512*1024).collect::<Vec<_>>();
            sets.put_chunks(owner,&chunks)?;
        }
        store.apply(&effects)?;
        let size_bytes = b.size_bytes.map(number).transpose()?.unwrap_or(SqlParam::Null);
        exec(rows,"UPDATE v3_generations SET commit_hash=?,head_hash=?,published_at=?,mirror_state=1,new_bytes=?,size_bytes=? WHERE device=? AND rank=?", &[blob(hash),blob(head_hash.0),number(p.header.published_at)?,number(p.new_bytes)?,size_bytes,blob(device),number(*rank)?])?;
        exec(rows,"UPDATE v2_registers SET current_rank=MAX(current_rank,?) WHERE id=1", &[number(*rank)?])?;
        // The legacy journal has no production writer or reader; commit leaves it empty.
        exec(rows,"DELETE FROM v3_staging WHERE pub_id=?", &[blob(pub_id.0)])?;
        super::retention::record_commit_floors(rows,&canonical_account,device,*rank,pub_id.0,&p.entries).map_err(corrupt)?;
        if super::retention::ready(rows).map_err(corrupt)? {
            super::retention::arm(rows,now).map_err(corrupt)?;
            // The daily sweep has nothing to reclaim before a first commit, so
            // it is armed here rather than on every new object instance, where
            // the extra read would change the cost of an ordinary request.
            super::sweep::arm(rows,now).map_err(corrupt)?;
        }
        super::settlement::arm(rows,now).map_err(corrupt)?;
        Ok(Reply::HeadCasCommitted {manifest_id:*manifest_id,rank:*rank})
    });
    match result {
        Ok(reply) => respond(Ok(reply)),
        Err(e) => respond_commit_error(rows, store, pub_id.0, device, admission_now.get(), e),
    }
}
fn respond_commit_error<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    pub_id: Id,
    device: Id,
    now: u64,
    error: Refusal,
) -> Result<Response> {
    if error == Refusal::StaleControlHead {
        // Keep the reservation for restaging. Older daemons still receive the
        // same head-conflict response, not a new publish refusal code.
        return respond(Err(Refusal::HeadConflict));
    }
    let missing = if error == Refusal::ReuseNotInSource {
        (|| -> Decision<Option<Id>> {
            let p = prepare(rows, store, pub_id, device, now)?;
            let reservation = store.reservation(pub_id)?.ok_or(Refusal::ClaimExpired)?;
            let full = p.generation.full;
            let in_source = decide::held_by_sources(store, &reservation.sources, &full)?;
            let uploaded: BTreeSet<Id> = p.uploads.iter().map(|u| u.object_id).collect();
            Ok(full
                .into_iter()
                .zip(in_source)
                .find(|(id, in_source)| !in_source && !uploaded.contains(id))
                .map(|(id, _)| id))
        })()
        .ok()
        .flatten()
    } else {
        None
    };
    let cleanup = store.transaction(|| {
        if let Some(p) = store.reservation(pub_id)? {
            if p.device == device
                && p.state == ReservationState::Open
                && (p.expires_at <= now
                    || matches!(
                        error,
                        Refusal::InvalidInput
                            | Refusal::HeadConflict
                            | Refusal::ClaimBatchConflict
                            | Refusal::ReuseNotInSource
                            | Refusal::ReuseBeingDeleted
                            | Refusal::AdditionWithoutClaim
                            | Refusal::ReceiptInvalid
                            | Refusal::SetDigestMismatch
                            | Refusal::ClosureDigestMismatch
                    ))
            {
                super::settlement::expire(rows, store, pub_id)?;
                super::settlement::arm(rows, now).map_err(corrupt)?;
            }
        }
        Ok(())
    });
    if let Err(e) = cleanup {
        return respond(Err(e));
    }
    if error == Refusal::ReuseNotInSource {
        return Ok(
            Response::from_json(&engram_core::cloud::v3::refusal::RefusalReply {
                code: error,
                object_id: missing,
            })?
            .with_status(error.http_status()),
        );
    }
    respond(Err(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        rows_sql::{CountingSql, InstanceGauge, RequestCounters},
        test_sqlite::Sqlite,
    };
    use std::sync::{atomic::Ordering, Arc};

    fn sqlite_rows() -> (Arc<Sqlite>, SqlRows<Sqlite>) {
        let backend = Arc::new(Sqlite::new());
        let counters = RequestCounters::new(Arc::new(InstanceGauge::new("publish".into())));
        let rows = SqlRows::new(CountingSql::new(backend.clone(), counters));
        (backend, rows)
    }

    fn reservation(sources: Vec<GenerationKey>) -> Reservation {
        Reservation {
            pub_id: [1; 16],
            device: [2; 16],
            expires_at: 100,
            unspent: 1,
            sources,
            state: ReservationState::Open,
        }
    }

    fn generation(key: GenerationKey, state: GenerationState) -> Generation {
        let manifest = [3; 16];
        Generation {
            key,
            state,
            manifest,
            full: vec![manifest],
            generation_section: vec![manifest],
            sections: BTreeMap::new(),
            floors: BTreeSet::new(),
        }
    }

    #[test]
    fn an_upload_matches_only_the_identical_claim() {
        let claim = |n: u8| PublishClaim {
            object_id: [n; 16],
            object_type: 0,
            wire_len: 64,
            wire_b3: [n; 32],
        };
        let claims = [claim(2), claim(4), claim(6)];
        for held in &claims {
            assert!(holds_claim(&claims, held));
        }
        for absent in [1, 3, 7] {
            assert!(!holds_claim(&claims, &claim(absent)));
        }
        for changed in [
            PublishClaim {
                object_type: 2,
                ..claim(4)
            },
            PublishClaim {
                wire_len: 65,
                ..claim(4)
            },
            PublishClaim {
                wire_b3: [6; 32],
                ..claim(4)
            },
        ] {
            assert!(!holds_claim(&claims, &changed), "{changed:?}");
        }
        assert!(!holds_claim(&[], &claim(2)));
    }

    #[test]
    fn reserve_rejects_33_sources_before_reading_any_generations() {
        let (backend, rows) = sqlite_rows();
        let store = SqlStore::new(&rows).unwrap();
        let sources = (0..33)
            .map(|rank| GenerationKey {
                device: [2; 16],
                rank,
            })
            .collect::<Vec<_>>();
        let mut with_duplicate = sources.clone();
        with_duplicate[32] = sources[0];
        for sources in [sources, with_duplicate] {
            let before = backend.query_vm_steps.load(Ordering::Relaxed);
            let result = decide::reserve(&store, reservation(sources), 0);
            assert_eq!(result.map_err(Refusal::code), Err("too_many_sources"));
            assert_eq!(backend.query_vm_steps.load(Ordering::Relaxed), before);
        }
    }

    #[test]
    fn reserve_rejects_a_duplicate_before_reading_any_generations() {
        let (backend, rows) = sqlite_rows();
        let store = SqlStore::new(&rows).unwrap();
        let source = GenerationKey {
            device: [2; 16],
            rank: 1,
        };
        let before = backend.query_vm_steps.load(Ordering::Relaxed);
        let result = decide::reserve(&store, reservation(vec![source, source]), 0);
        assert_eq!(result.map_err(Refusal::code), Err("duplicate_source"));
        assert_eq!(backend.query_vm_steps.load(Ordering::Relaxed), before);
    }

    #[test]
    fn reserve_with_32_sources_reads_only_generation_state() {
        let (_backend, rows) = sqlite_rows();
        let store = SqlStore::new(&rows).unwrap();
        let mut registers = store.registers().unwrap();
        registers.quota_bytes = 100;
        store.apply(&[Effect::Registers(registers)]).unwrap();
        let sources: Vec<_> = (0..32)
            .map(|i| GenerationKey {
                device: [2 + (i % 2) as u8; 16],
                rank: i / 2,
            })
            .collect();
        for &key in &sources {
            store
                .apply(&[Effect::Generation(generation(
                    key,
                    GenerationState::Retained,
                ))])
                .unwrap();
        }
        let reads = || rows.counting().counters().snapshot().rows_read;
        let start = reads();
        decide::reserve(&store, reservation(vec![]), 0).unwrap();
        let base_reads = reads() - start;

        let start = reads();
        decide::reserve(&store, reservation(sources.clone()), 0).unwrap();
        assert_eq!(reads() - start, base_reads + 32);

        let missing = GenerationKey {
            rank: 16,
            ..sources[0]
        };
        assert_eq!(
            decide::reserve(&store, reservation(vec![missing]), 0),
            Err(Refusal::SourceNotRetained)
        );
        store
            .apply(&[Effect::Generation(generation(
                sources[0],
                GenerationState::Quarantined(1),
            ))])
            .unwrap();
        assert_eq!(
            decide::reserve(&store, reservation(sources), 0),
            Err(Refusal::SourceNotRetained)
        );
    }

    #[test]
    fn commit_replay_after_reservation_pruning_requires_the_stored_hash() {
        let (_backend, rows) = sqlite_rows();
        let store = SqlStore::new(&rows).unwrap();
        let mut reservation = reservation(vec![]);
        reservation.state = ReservationState::Committed;
        let device = reservation.device;
        let pub_id = reservation.pub_id;
        let rank = 1;
        let generation = generation(GenerationKey { device, rank }, GenerationState::Retained);
        let manifest_id = Hex(generation.manifest);
        let head_hash = Hex([4; 32]);
        let request = |pub_id| PublishRequest::Commit {
            pub_id: Hex(pub_id),
            device: Hex(device),
            rank,
            manifest_id,
            head_hash,
        };
        let exact = request(pub_id);
        store
            .apply(&[
                Effect::Reservation(reservation),
                Effect::Generation(generation),
            ])
            .unwrap();
        exec(
            &rows,
            "UPDATE v3_generations SET commit_hash=?,head_hash=? WHERE device=? AND rank=?",
            &[
                blob(commit_hash(&exact).unwrap()),
                blob(head_hash.0),
                blob(device),
                number(rank).unwrap(),
            ],
        )
        .unwrap();
        let reply = Ok(Some(Reply::HeadCasCommitted { manifest_id, rank }));
        assert_eq!(committed(&rows, &store, &exact, device), reply);

        exec(
            &rows,
            "DELETE FROM v3_reservations WHERE pub_id=?",
            &[blob(pub_id)],
        )
        .unwrap();
        assert_eq!(committed(&rows, &store, &exact, device), reply);
        // All generation columns other than the commit hash match this request.
        assert_eq!(
            committed(&rows, &store, &request([5; 16]), device),
            Err(Refusal::ClaimExpired)
        );
    }
}
