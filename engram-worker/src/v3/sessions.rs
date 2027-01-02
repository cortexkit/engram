//! Account Durable Object session transactions. All awaits finish before checking
//! the writer's active device lease, term and instance. Closure admission and the
//! associated SQL writes after that check cannot suspend.

use super::{
    leases,
    routes::Route,
    session_tails,
    set_store::{storage_error, SetStore},
    store::SqlStore,
};
use crate::account_do::{
    rows_sql::{AccountRows, SqlBackend, SqlParam, SqlRows},
    EngramAccountDo,
};
use engram_core::cloud::v3::{
    claim::{self, ReceiptContext, ReceiptKeys},
    closure::{self, Index, IndexKind},
    decide::{self, Receipts, UploadProof},
    idset::{self, OwnerKey},
    journal_wire::{ReadContainerWithTail, ReadWithTail, TailOptions, WithTail},
    refusal::Refusal,
    session::{self, Head, Header, Hex, SessionReply, SessionRequest, SetUpdate, Uploaded},
    session_wire::{self as wire, Reply},
    store::*,
    Id,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use worker::{Request, Response, Result};

type Decision<T> = std::result::Result<T, Refusal>;
const DAY: u64 = 86_400_000;
const PAGE: usize = 256;
pub(crate) const SESSION_BATCH_EXPIRY: i64 = crate::rows_sql::task_kinds::SESSION_BATCH_EXPIRY;
pub(crate) const SESSION_INDEX_EXPIRY: i64 = crate::rows_sql::task_kinds::SESSION_INDEX_EXPIRY;
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS v3_session_headers (session_ref BLOB PRIMARY KEY, payload BLOB NOT NULL, replacement_receipt_due INTEGER) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_session_indexes (index_id BLOB PRIMARY KEY, session_ref BLOB NOT NULL, declared_at INTEGER NOT NULL, payload BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_session_index_chunks (index_id BLOB NOT NULL, chunk INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(index_id,chunk)) WITHOUT ROWID",
];
fn blob(v: impl AsRef<[u8]>) -> SqlParam {
    SqlParam::Blob(v.as_ref().to_vec())
}
fn number(v: u64) -> Decision<SqlParam> {
    i64::try_from(v)
        .map(SqlParam::Integer)
        .map_err(storage_error)
}
fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, params: &[SqlParam]) -> Decision<()> {
    let written = rows
        .counting()
        .exec_direct(sql, params)
        .map_err(storage_error)?;
    super::store::note_write(rows, sql, written);
    Ok(())
}
fn query<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    params: &[SqlParam],
) -> Decision<Vec<T>> {
    rows.counting()
        .query_typed::<T>(sql, params)
        .map(|rs| rs.into_iter().map(|r| r.into_inner()).collect())
        .map_err(storage_error)
}
#[derive(Deserialize)]
struct Payload {
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
}
fn load<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    params: &[SqlParam],
) -> Decision<Option<T>> {
    query::<_, Payload>(rows, sql, params)?
        .pop()
        .map(|r| serde_json::from_slice(&r.payload).map_err(storage_error))
        .transpose()
}
fn json<T: Serialize>(v: &T) -> Decision<SqlParam> {
    Ok(blob(serde_json::to_vec(v).map_err(storage_error)?))
}
fn schedule<B: SqlBackend>(
    rows: &SqlRows<B>,
    kind: i64,
    key: String,
    deadline: u64,
    payload: serde_json::Value,
) -> Decision<()> {
    exec(rows,"INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,?,?,?) ON CONFLICT(kind,task_key) DO NOTHING", &[SqlParam::Integer(kind),SqlParam::Text(key),SqlParam::Text(payload.to_string()),number(deadline)?])
}
fn response<T: Serialize>(r: Decision<T>) -> Result<Response> {
    match r {
        Ok(reply) => Response::from_json(&reply),
        Err(code) => {
            if matches!(
                code,
                Refusal::ObjectBeingDeleted | Refusal::ClosureDigestMismatch
            ) {
                worker::console_error!("v3 session invariant breach: {}", code.code());
            }
            crate::typed_error(code.http_status(), code.code())
        }
    }
}
fn bound<B: SqlBackend>(s: &SqlStore<'_, B>, id: Id, w: Writer) -> Decision<Container> {
    bound_for_sender(s, id, w, None)
}
fn bound_for_sender<B: SqlBackend>(
    s: &SqlStore<'_, B>,
    id: Id,
    w: Writer,
    sender: Option<Hex<16>>,
) -> Decision<Container> {
    let c = s.container(id)?.ok_or(Refusal::ContainerNotBound)?;
    if c.holder_device != w.device || c.holder_term != w.term || c.released {
        // A legacy header can still name the sender after the binding moved.
        if c.handoff_to.is_some() && sender == Some(Hex(w.device)) {
            return Err(Refusal::ContainerHandedOff);
        }
        return Err(Refusal::TakenOver);
    }
    if c.handoff_to.is_some() {
        return Err(Refusal::ContainerHandedOff);
    }
    Ok(c)
}
/// Finds the claim batch that each upload receipt names, so a session request
/// can hand the core decision an `UploadProof` per receipt.
///
/// The daemon resends every receipt it still holds for objects in the
/// container's closure, and a container keeps its committed claim batches
/// until the daily sweep removes them. Reading all of the session's batches
/// once per receipt therefore cost receipts × batches rows per request, which
/// grows with the session's age. Only an Open batch can admit a new object
/// (`decide::uploaded` refuses any other state), so receipts are first
/// resolved through the account's open-batch directory: one row plus one keyed
/// read per open batch of this session, at most `OPEN_CLAIM_ACCOUNT_CAP`. The
/// session's full batch list is read, once, only when a receipt is not found
/// there, which reproduces the previous lookup exactly.
struct BatchLookup<'s, 'a, B: SqlBackend> {
    store: &'s SqlStore<'a, B>,
    owner: Id,
    /// Batch id to key for this session's Open and Resolving batches.
    open: std::collections::BTreeMap<Id, BatchKey>,
    /// Batch id to key for every batch of this session, loaded on first need.
    all: std::cell::RefCell<Option<std::collections::BTreeMap<Id, BatchKey>>>,
}

impl<'s, 'a, B: SqlBackend> BatchLookup<'s, 'a, B> {
    fn new(store: &'s SqlStore<'a, B>, owner: Id) -> Decision<Self> {
        let mut open = std::collections::BTreeMap::new();
        for key in store.open_batches()? {
            if key.domain != Domain::Session || key.owner != owner {
                continue;
            }
            // The snapshot caches the batch, so the decision that follows
            // reads it again without another row read. A directory entry
            // without its row resolves nothing here; the full lookup below
            // then answers exactly as before.
            if let Some(batch) = store.batch_snapshot(key)? {
                open.entry(batch.batch_id).or_insert(key);
            }
        }
        Ok(Self {
            store,
            owner,
            open,
            all: std::cell::RefCell::new(None),
        })
    }

    fn upload_proof(&self, key: BatchKey, u: &Uploaded) -> UploadProof {
        UploadProof {
            key,
            batch_id: u.batch_id.0,
            object_id: u.object_id.0,
            receipt: u.receipt.0,
        }
    }

    /// The proof for one receipt, from any batch of this session, as the
    /// previous per-receipt scan found it: the first batch in key order with
    /// the receipt's batch id.
    fn proof(&self, u: &Uploaded) -> Decision<UploadProof> {
        if let Some(key) = self.open.get(&u.batch_id.0) {
            return Ok(self.upload_proof(*key, u));
        }
        let mut all = self.all.borrow_mut();
        if all.is_none() {
            let mut keys = std::collections::BTreeMap::new();
            for batch in self.store.owner_batches(Domain::Session, self.owner)? {
                keys.entry(batch.batch_id).or_insert(batch.key);
            }
            *all = Some(keys);
        }
        all.as_ref()
            .and_then(|keys| keys.get(&u.batch_id.0))
            .map(|key| self.upload_proof(*key, u))
            .ok_or(Refusal::AdditionWithoutClaim)
    }

    /// Proofs for every receipt that names an existing batch of this session,
    /// in request order. Unknown batches are skipped: the decision refuses an
    /// object that needs one with `AdditionWithoutClaim`.
    fn all_proofs<'u>(&self, receipts: impl IntoIterator<Item = &'u Uploaded>) -> Vec<UploadProof> {
        receipts
            .into_iter()
            .filter_map(|u| self.proof(u).ok())
            .collect()
    }

    /// Proofs that need no read beyond the open-batch directory. The decision
    /// uses the first proof in request order for each object, so an object
    /// whose first receipt does not name an open batch gets no proof here
    /// rather than a later one: if the decision needs that object it refuses,
    /// and `decide_with_proofs` repeats it with `all_proofs`.
    fn open_proofs<'u>(
        &self,
        receipts: impl IntoIterator<Item = &'u Uploaded>,
    ) -> Vec<UploadProof> {
        let mut seen = BTreeSet::new();
        receipts
            .into_iter()
            .filter(|u| seen.insert(u.object_id.0))
            .filter_map(|u| {
                self.open
                    .get(&u.batch_id.0)
                    .map(|key| self.upload_proof(*key, u))
            })
            .collect()
    }

    /// Run a read-only core decision with the open-batch proofs, and repeat
    /// it with every proof only when it refuses for a missing claim. Every
    /// proof the decision can use names an Open batch, so the first run
    /// succeeds exactly when the full run would, and a refusal is always the
    /// full run's refusal.
    fn decide_with_proofs<T>(
        &self,
        receipts: &[&Uploaded],
        decide: impl Fn(Vec<UploadProof>) -> Decision<T>,
    ) -> Decision<T> {
        match decide(self.open_proofs(receipts.iter().copied())) {
            Err(Refusal::AdditionWithoutClaim) => decide(self.all_proofs(receipts.iter().copied())),
            other => other,
        }
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Headers {
    interval: Vec<Header>,
    archives: Vec<Hex<16>>,
    last_fold: bool,
    cut_id: Option<Hex<16>>,
    sender: Option<Hex<16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<wire::HeadNote>,
}
impl Headers {
    fn clear_handoff(&mut self) -> bool {
        let cut_id = self.cut_id.take();
        let sender = self.sender.take();
        cut_id.is_some() || sender.is_some()
    }
}
fn headers<B: SqlBackend>(rows: &SqlRows<B>, id: impl AsRef<[u8]>) -> Decision<Headers> {
    Ok(load(
        rows,
        "SELECT payload FROM v3_session_headers WHERE session_ref=?",
        &[blob(id)],
    )?
    .unwrap_or_default())
}
fn save_headers<B: SqlBackend>(rows: &SqlRows<B>, id: Id, h: &Headers) -> Decision<()> {
    exec(rows,"INSERT INTO v3_session_headers(session_ref,payload) VALUES(?,?) ON CONFLICT(session_ref) DO UPDATE SET payload=excluded.payload", &[blob(id),json(h)?])
}
pub(super) fn clear_taken_handoff<B: SqlBackend>(rows: &SqlRows<B>, id: Id) -> Decision<()> {
    let mut h = headers(rows, id)?;
    if h.clear_handoff() {
        save_headers(rows, id, &h)?;
    }
    Ok(())
}
/// Delete what this module keeps beside a container that `effects` removed: its
/// signed header interval and the declarations of its indexes. Declarations
/// that its head no longer reached stay for `index_cleanup`, which finds them
/// unreachable after the next completed scan; looking for them here would read
/// every declaration in the account.
pub(super) fn forget_removed<B: SqlBackend>(rows: &SqlRows<B>, effects: &[Effect]) -> Decision<()> {
    for effect in effects {
        let Effect::RemoveContainer {
            session_ref,
            indexes,
            ..
        } = effect
        else {
            continue;
        };
        exec(
            rows,
            "DELETE FROM v3_session_headers WHERE session_ref=?",
            &[blob(session_ref)],
        )?;
        for id in indexes {
            forget_declaration(rows, *id)?;
        }
    }
    Ok(())
}
#[derive(Serialize, Deserialize)]
struct IndexMeta {
    #[serde(default)]
    declaration: Option<decide::IndexDeclaration>,
    session_ref: Hex<16>,
    index: Uploaded,
    count: u32,
    digest: Hex<16>,
    finalized: bool,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Chunk {
    members: Vec<Hex<16>>,
    receipts: Vec<Uploaded>,
}
fn index_meta<B: SqlBackend>(rows: &SqlRows<B>, id: Id, owner: Id) -> Decision<IndexMeta> {
    let m: IndexMeta = load(
        rows,
        "SELECT payload FROM v3_session_indexes WHERE index_id=?",
        &[blob(id)],
    )?
    .ok_or(Refusal::IndexExpired)?;
    if m.session_ref.0 != owner {
        return Err(Refusal::InvalidInput);
    }
    Ok(m)
}
fn closure_ids<B: SqlBackend>(store: &SqlStore<'_, B>, c: &Container) -> Decision<Vec<Id>> {
    let Some(token) = c.head.token_object_id else {
        return Ok(vec![]);
    };
    let mut error = None;
    let ids = closure::closure(c.session_ref, &c.set, token.0, |id| {
        match store.index(*id) {
            Ok(i) => i,
            Err(e) => {
                error = Some(e);
                None
            }
        }
    })
    .map_err(storage_error)?;
    if let Some(e) = error {
        return Err(e);
    }
    Ok(ids)
}
/// Whether the holder noted that the conversation moved to another computer.
pub(super) fn moved<B: SqlBackend>(rows: &SqlRows<B>, id: impl AsRef<[u8]>) -> Decision<bool> {
    #[derive(Deserialize)]
    struct Row {
        moved: Option<i64>,
    }
    Ok(query::<_, Row>(
        rows,
        "SELECT moved FROM v3_containers WHERE session_ref=?",
        &[blob(id)],
    )?
    .first()
    .is_some_and(|row| row.moved.is_some()))
}
pub(super) fn mark_moved<B: SqlBackend>(rows: &SqlRows<B>, id: Id) -> Decision<()> {
    exec(
        rows,
        "UPDATE v3_containers SET moved=1 WHERE session_ref=?",
        &[blob(id)],
    )
}
struct ReadOptions {
    moved: bool,
    note: bool,
    replacement: bool,
    tail: bool,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ReadReply {
    Legacy(wire::SessionNoteReply),
    WithTail(ReadWithTail),
}

fn read_container<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    id: Id,
    device: Id,
    options: ReadOptions,
    now: u64,
) -> Decision<ReadReply> {
    let mut tail = None;
    let mut set_aside_tail = None;
    let container = if let Some((c, saved)) = store.visible_container(id, device)? {
        let lease = store.lease(c.holder_device)?;
        let aside_key = super::store::set_aside_key(id);
        let key = if saved {
            aside_key.as_slice()
        } else {
            id.as_slice()
        };
        let h = headers(rows, key)?;
        if options.tail {
            tail = store.chat_tail_key(key)?.map(|t| t.view);
        }
        let replacement_attempt = if options.replacement {
            store.replacement_attempt_for(id, device)?.map(Hex)
        } else {
            None
        };
        if options.tail && !saved && replacement_attempt.is_some() {
            set_aside_tail = Some(
                store
                    .chat_tail_key(&aside_key)?
                    .and_then(|tail| tail.view.object_id())
                    .map(Hex),
            );
        }
        let container = session::Container {
            holder_device: Hex(c.holder_device),
            holder_term: c.holder_term,
            holder_instance_id: Hex(lease.as_ref().map_or([0; 16], |l| l.instance)),
            holder_lease_expires_at: lease.as_ref().map_or(0, |l| l.expires_at),
            holder_lease_unexpired: lease.is_some_and(|l| l.expires_at > now),
            released: c.released,
            bind_gen: c.bind_gen,
            head: c.head,
            set_version: c.set_version,
            set: c.set.into_iter().map(Hex).collect(),
            closure_digest: Hex(c.closure_digest),
            header_interval: h.interval,
            cumulative_archive_index: h.archives,
            last_cas_was_fold: h.last_fold,
            plane: 3,
            handoff_to: c.handoff_to.map(Hex),
            cut_id: h.cut_id,
            parked: false,
            forked: false,
            moved: if options.moved {
                Some(moved(rows, key)?)
            } else {
                None
            },
        };
        Some(wire::ContainerWithNote {
            note: if options.note { h.note } else { None },
            replacement_attempt,
            container,
        })
    } else {
        None
    };
    if options.tail {
        Ok(ReadReply::WithTail(ReadWithTail::ContainerRead {
            now_do_ms: now,
            container: container.map(|reply| ReadContainerWithTail {
                container: WithTail { reply, tail },
                set_aside_tail,
            }),
        }))
    } else {
        Ok(ReadReply::Legacy(wire::SessionNoteReply::ContainerRead {
            now_do_ms: now,
            container,
        }))
    }
}

fn cas<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    request: (wire::SessionNoteRequest, Option<Hex<16>>),
    writer: Writer,
    receipts: Receipts<'_>,
    generation: u32,
    now: u64,
) -> Decision<SessionReply> {
    let (request, tail_read) = request;
    let SessionRequest::SessionCas {
        session_ref,
        expected_seq,
        seq,
        token,
        header,
        fold_marker,
        set,
        receipts: uploaded,
        new_set_digest,
        closure_digest,
        ..
    } = request.request
    else {
        return Err(Refusal::InvalidInput);
    };
    let mut h = headers(rows, session_ref.0)?;
    let old = bound_for_sender(store, session_ref.0, writer, h.sender)?;
    #[derive(Deserialize)]
    struct Key {
        #[serde(with = "serde_bytes")]
        pubkey: Vec<u8>,
    }
    let key = query::<_, Key>(
        rows,
        "SELECT pubkey FROM v2_roster_keys WHERE device=?",
        &[blob(writer.device)],
    )?
    .into_iter()
    .any(|k| {
        k.pubkey
            .as_slice()
            .try_into()
            .ok()
            .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(b).ok())
            .is_some_and(|k| header.0.verify(&k))
    });
    let body = &header.0.body;
    let authentic = key
        && body.session_ref == session_ref.0
        && body.holder == writer.device
        && body.term == writer.term
        && body.token_seq == seq
        && body.account_id == receipts.account;
    // A control append fences even an authentic, otherwise unchanged CAS.
    // Answer that before reading claim-batch proofs or expanding the new set
    // and object closure, which cost rows in proportion to the receipts.
    // Only an authenticated header learns the head is stale; every other
    // refusal keeps its order below, so for example an expired claim still
    // answers claim_expired.
    if authentic && rows.control_head().map_err(storage_error)? != body.control_head {
        return Err(Refusal::StaleControlHead);
    }
    let tail_update = decide::tails::after_save(
        store.chat_tail(session_ref.0)?,
        old.bind_gen,
        tail_read,
        body.last_seq,
    )?;
    let set: Vec<Id> = match set {
        SetUpdate::Full(ids) => ids.into_iter().map(|id| id.0).collect(),
        SetUpdate::Delta { added, removed } => {
            if !added.windows(2).all(|w| w[0].0 < w[1].0)
                || !removed.windows(2).all(|w| w[0].0 < w[1].0)
            {
                return Err(Refusal::InvalidInput);
            }
            let mut set = old.set.iter().copied().collect::<BTreeSet<_>>();
            for id in removed {
                set.remove(&id.0);
            }
            for id in added {
                set.insert(id.0);
            }
            set.into_iter().collect()
        }
    };
    let head = Head {
        seq,
        token_object_id: Some(token.object_id),
        token_digest: Some(Hex(header.0.token_blob_b3)),
        header_hash: Some(Hex(header.0.hash().map_err(storage_error)?)),
    };
    let lookup = BatchLookup::new(store, session_ref.0)?;
    let offered: Vec<&Uploaded> = uploaded.iter().chain([&token]).collect();
    let effects = lookup.decide_with_proofs(&offered, |uploads| {
        decide::session_cas(
            store,
            decide::Cas {
                session_ref: session_ref.0,
                writer,
                expected_seq,
                head: head.clone(),
                set: set.clone(),
                set_digest: new_set_digest.0,
                closure_digest: closure_digest.0,
                uploads,
            },
            receipts,
            now,
        )
    })?;
    if !authentic || body.predecessor_header_hash != old.head.header_hash.map_or([0; 32], |h| h.0) {
        return Err(Refusal::InvalidInput);
    }
    let token_proof = lookup.proof(&token)?;
    let batch = store
        .batch(token_proof.key)?
        .ok_or(Refusal::AdditionWithoutClaim)?;
    if !batch.claims.iter().any(|c| {
        c.object_id == token.object_id.0
            && c.wire_b3 == header.0.token_blob_b3
            && c.object_type == engram_core::envelope::ObjectType::Token as u8
    }) {
        return Err(Refusal::InvalidInput);
    }
    if let Some(fold) = fold_marker {
        if fold.0.digest().map_err(storage_error)? != header.0.fold_b3 {
            return Err(Refusal::InvalidInput);
        }
        h.archives = fold
            .0
            .cumulative_index
            .iter()
            .map(|r| Hex(r.object_id))
            .collect();
        h.interval.clear();
        h.last_fold = true;
    } else {
        if header.0.fold_b3 != [0; 32] {
            return Err(Refusal::InvalidInput);
        }
        h.last_fold = false;
    }
    if h.interval.len() >= engram_core::cloud::token::HEADER_INTERVAL_LIMIT {
        return Err(Refusal::InvalidInput);
    }
    if body.account_generation != generation {
        return Err(Refusal::StaleAccountGeneration);
    }
    h.interval.push(*header);
    h.clear_handoff();
    h.note = request.note;
    store.apply(&effects)?;
    if let Some(tail) = tail_update {
        store.put_chat_tail(&session_ref.0, tail)?;
    }
    save_headers(rows, session_ref.0, &h)?;
    store.touch_replacement(session_ref.0, now)?;
    Ok(SessionReply::SessionCasCommitted {
        head,
        bind_gen: old.bind_gen,
    })
}

fn mutate<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    envelope: (wire::Envelope, TailOptions),
    writer: Writer,
    receipts: Receipts<'_>,
    context: ReceiptContext,
    now: u64,
) -> Decision<Reply> {
    let (e, options) = envelope;
    let owner = e.session_ref.0;
    match e.request {
        wire::Request::ClaimBatch { client_key, claims } => {
            let tail = store.chat_tail(owner)?;
            let tail_update = if options.tail_read.is_some()
                || tail.is_some_and(|t| t.unread_bind_gen.is_some())
            {
                let c = bound(store, owner, writer)?;
                decide::tails::acknowledge(tail, c.bind_gen, options.tail_read)?
            } else {
                None
            };
            let key = BatchKey {
                domain: Domain::Session,
                owner,
                seq_key: SeqKey::ClientKey(client_key.0),
            };
            let mut batch_id = [0; 16];
            getrandom::getrandom(&mut batch_id).map_err(storage_error)?;
            let effects = decide::claim_admission(
                store,
                decide::ClaimRequest {
                    key,
                    batch_id,
                    device: writer.device,
                    claims,
                    writer: Some(writer),
                },
                now,
            )?;
            store.apply(&effects)?;
            if let Some(tail) = tail_update {
                store.put_chat_tail(&owner, tail)?;
            }
            let b = store.batch(key)?.ok_or(Refusal::SetCorrupt)?;
            if b.state != BatchState::Open || b.expires_at <= now {
                return Err(Refusal::ClaimExpired);
            }
            super::settlement::arm_session_expiry(rows, b.expires_at).map_err(storage_error)?;
            Ok(Reply::Claimed {
                batch_id: Hex(b.batch_id),
                expires_at: b.expires_at,
                receipts: b
                    .claims
                    .iter()
                    .map(|c| {
                        Hex(claim::mac(
                            &receipts.keys.claim,
                            &claim::claim_mac_input(context, b.batch_id, c, b.expires_at),
                        ))
                    })
                    .collect(),
            })
        }
        wire::Request::IndexDeclare {
            index: upload,
            kind,
            count,
            digest,
        } => {
            bound(store, owner, writer)?;
            let declaration = decide::IndexDeclaration {
                session_ref: owner,
                device: writer.device,
                term: writer.term,
                instance: writer.instance,
                index: upload.clone(),
                super_index: kind == wire::IndexKind::Super,
                count,
                digest: digest.0,
            };
            let saved: Option<IndexMeta> = load(
                rows,
                "SELECT payload FROM v3_session_indexes WHERE index_id=?",
                &[blob(upload.object_id.0)],
            )?;
            if decide::index_declare_replay(
                store,
                saved.as_ref().and_then(|m| m.declaration.as_ref()),
                &declaration,
                writer,
                now,
            )? {
                return Ok(Reply::IndexDeclared);
            }
            let p = BatchLookup::new(store, owner)?.proof(&upload)?;
            let index = Index {
                session_ref: owner,
                kind: match kind {
                    wire::IndexKind::Leaf => IndexKind::Leaf,
                    wire::IndexKind::Super => IndexKind::Super,
                },
                finalized: false,
                members: vec![],
            };
            store.apply(&decide::index_declare(
                store,
                upload.object_id.0,
                index,
                writer,
                &p,
                receipts,
                now,
            )?)?;
            let m = IndexMeta {
                declaration: Some(declaration),
                session_ref: e.session_ref,
                index: upload,
                count,
                digest,
                finalized: false,
            };
            exec(rows,"INSERT INTO v3_session_indexes(index_id,session_ref,declared_at,payload) VALUES(?,?,?,?)", &[blob(m.index.object_id.0),blob(owner),number(now)?,json(&m)?])?;
            schedule(
                rows,
                SESSION_INDEX_EXPIRY,
                crate::hex(&m.index.object_id.0),
                now.checked_add(DAY).ok_or(Refusal::InvalidInput)?,
                serde_json::Value::Null,
            )?;
            Ok(Reply::IndexDeclared)
        }
        wire::Request::IndexChunk {
            index_id,
            chunk,
            members,
            receipts: uploads,
        } => {
            bound(store, owner, writer)?;
            let m = index_meta(rows, index_id.0, owner)?;
            if m.finalized || members.len() > idset::IDSET_CHUNK_IDS {
                return Err(Refusal::InvalidInput);
            }
            let c = Chunk {
                members,
                receipts: uploads,
            };
            if serde_json::to_vec(&c).map_err(storage_error)?.len() > 512 * 1024 {
                return Err(Refusal::InvalidInput);
            }
            let offered: Vec<&Uploaded> = c.receipts.iter().collect();
            BatchLookup::new(store, owner)?.decide_with_proofs(&offered, |proofs| {
                decide::index_finalize(
                    store,
                    index_id.0,
                    c.members.iter().map(|id| id.0).collect(),
                    writer,
                    &proofs,
                    receipts,
                    now,
                )
            })?;
            if let Some(old) = load::<_, Chunk>(
                rows,
                "SELECT payload FROM v3_session_index_chunks WHERE index_id=? AND chunk=?",
                &[blob(index_id.0), number(u64::from(chunk))?],
            )? {
                if old != c {
                    return Err(Refusal::InvalidInput);
                }
            } else {
                exec(
                    rows,
                    "INSERT INTO v3_session_index_chunks(index_id,chunk,payload) VALUES(?,?,?)",
                    &[blob(index_id.0), number(u64::from(chunk))?, json(&c)?],
                )?;
            }
            Ok(Reply::IndexChunkStored)
        }
        wire::Request::IndexFinalize { index_id } => {
            bound(store, owner, writer)?;
            let mut m = index_meta(rows, index_id.0, owner)?;
            if m.finalized {
                return Ok(Reply::IndexFinalized);
            }
            #[derive(Deserialize)]
            struct ChunkRow {
                chunk: u32,
                #[serde(with = "serde_bytes")]
                payload: Vec<u8>,
            }
            let mut chunks = Vec::new();
            let mut next = 0;
            loop {
                let page = query::<_,ChunkRow>(rows,"SELECT chunk,payload FROM v3_session_index_chunks WHERE index_id=? AND chunk>=? ORDER BY chunk LIMIT 256", &[blob(index_id.0),number(next)?])?;
                let len = page.len();
                for row in page {
                    if u64::from(row.chunk) != next {
                        return Err(Refusal::InvalidInput);
                    }
                    chunks.push(
                        serde_json::from_slice::<Chunk>(&row.payload).map_err(storage_error)?,
                    );
                    next += 1;
                }
                if len < PAGE {
                    break;
                }
            }
            let members = chunks
                .iter()
                .flat_map(|c| c.members.iter().map(|id| id.0))
                .collect::<Vec<_>>();
            if members.len() != m.count as usize || idset::content_digest(&members) != m.digest.0 {
                return Err(Refusal::SetDigestMismatch);
            }
            let offered: Vec<&Uploaded> = chunks.iter().flat_map(|c| &c.receipts).collect();
            let effects =
                BatchLookup::new(store, owner)?.decide_with_proofs(&offered, |proofs| {
                    decide::index_finalize(
                        store,
                        index_id.0,
                        members.clone(),
                        writer,
                        &proofs,
                        receipts,
                        now,
                    )
                })?;
            store.apply(&effects)?;
            m.finalized = true;
            exec(
                rows,
                "UPDATE v3_session_indexes SET payload=? WHERE index_id=?",
                &[json(&m)?, blob(index_id.0)],
            )?;
            exec(
                rows,
                "DELETE FROM v3_session_index_chunks WHERE index_id=?",
                &[blob(index_id.0)],
            )?;
            exec(
                rows,
                "DELETE FROM v2_tasks WHERE kind=? AND task_key=?",
                &[
                    SqlParam::Integer(SESSION_INDEX_EXPIRY),
                    SqlParam::Text(crate::hex(&index_id.0)),
                ],
            )?;
            Ok(Reply::IndexFinalized)
        }
        wire::Request::Handoff {
            receiver,
            cut_id,
            expected_seq,
            expected_bind_gen,
        } => {
            let mut c = bound(store, owner, writer)?;
            if c.head.seq != expected_seq {
                return Err(Refusal::HeadConflict);
            }
            if c.bind_gen != expected_bind_gen || receiver.0 == writer.device {
                return Err(Refusal::TakenOver);
            }
            if store.replacement_attempt(owner)?.is_some()
                || store
                    .chat_tail(owner)?
                    .is_some_and(|tail| tail.view.object.is_some())
            {
                return Err(Refusal::HeadConflict);
            }
            c.handoff_to = Some(receiver.0);
            let mut h = headers(rows, owner)?;
            h.cut_id = Some(cut_id);
            h.sender = Some(Hex(writer.device));
            store.apply(&[Effect::Container(c)])?;
            save_headers(rows, owner, &h)?;
            Ok(Reply::HandedOff)
        }
        wire::Request::Takeover {
            cut_id,
            expected_seq,
            expected_bind_gen,
        } => {
            let mut c = store.container(owner)?.ok_or(Refusal::ContainerNotBound)?;
            let mut h = headers(rows, owner)?;
            if c.handoff_to != Some(writer.device)
                || h.cut_id != Some(cut_id)
                || c.bind_gen != expected_bind_gen
            {
                return Err(Refusal::TakenOver);
            }
            if c.head.seq != expected_seq {
                return Err(Refusal::HeadConflict);
            }
            let tail = store.chat_tail(owner)?;
            session_tails::compare_take(tail, options)?;
            c.holder_device = writer.device;
            c.holder_term = writer.term;
            c.released = false;
            c.handoff_to = None;
            c.bind_gen = c.bind_gen.checked_add(1).ok_or(Refusal::InvalidInput)?;
            let bind_gen = c.bind_gen;
            store.apply(&[Effect::Container(c)])?;
            session_tails::acquire(store, &owner, bind_gen, options, tail)?;
            h.clear_handoff();
            save_headers(rows, owner, &h)?;
            Ok(Reply::TakenOver { bind_gen })
        }
    }
}

pub(crate) async fn handle<B: SqlBackend + 'static>(
    route: Route,
    body: Option<serde_json::Value>,
    req: &mut Request,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
) -> Result<Response> {
    let Some(mut body) = super::session_request_body(req, body).await else {
        return response::<Reply>(Err(Refusal::InvalidInput));
    };
    account.test_v3_body_pause().await?;
    // No await follows until this request's transactions commit, so this
    // check is as current as one inside them; see `admission_refusal`.
    if let Some(refused) = super::admission_refusal(rows)? {
        return Ok(refused);
    }
    let Some(device) = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)?
        .and_then(|v| crate::decode_hex::<16>(&v))
    else {
        return crate::typed_error(403, "device_token_required");
    };
    let store = match SqlStore::new(rows) {
        Ok(s) => s,
        Err(e) => return response::<Reply>(Err(e)),
    };
    let now = rows.request_time();
    let options = match session_tails::take_options(route, &mut body) {
        Ok(options) => options,
        Err(e) => return response::<Reply>(Err(e)),
    };
    if matches!(route, Route::ContainerRead | Route::SessionCas) {
        let mut body = body;
        let Some(object) = body.as_object_mut() else {
            return response::<Reply>(Err(Refusal::InvalidInput));
        };
        if object
            .remove("operation")
            .and_then(|v| v.as_str().map(str::to_owned))
            .as_deref()
            != Some(route.key().1)
            || object.contains_key("op")
        {
            return response::<Reply>(Err(Refusal::InvalidInput));
        }
        object.insert("op".into(), route.key().1.trim_start_matches("v3.").into());
        let request = match serde_json::from_value::<wire::SessionNoteRequest>(body) {
            Ok(r) => r,
            Err(_) => return response::<Reply>(Err(Refusal::InvalidInput)),
        };
        if let SessionRequest::ContainerRead {
            session_ref,
            with_moved,
        } = &request.request
        {
            if request.note.is_some() {
                return response::<Reply>(Err(Refusal::InvalidInput));
            }
            return response(store.transaction(|| {
                read_container(
                    rows,
                    &store,
                    session_ref.0,
                    device,
                    ReadOptions {
                        moved: *with_moved,
                        note: request.with_note,
                        replacement: request.with_replacement,
                        tail: options.with_tail,
                    },
                    now,
                )
            }));
        }
        let SessionRequest::SessionCas {
            term, instance_id, ..
        } = &request.request
        else {
            return response::<Reply>(Err(Refusal::InvalidInput));
        };
        if request.with_note || request.with_replacement {
            return response::<Reply>(Err(Refusal::InvalidInput));
        }
        let writer = Writer {
            device,
            term: *term,
            instance: instance_id.0,
        };
        let keys = ReceiptKeys::derive(&crate::receipt_key(&account.env)?);
        let Some((account_id, generation)) = trusted_context(req)? else {
            return crate::typed_error(403, "device_token_required");
        };
        if let Err(e) = leases::fence_and_renew(&store, writer, now, false) {
            return response::<Reply>(Err(e));
        }
        return response(store.transaction(|| {
            cas(
                rows,
                &store,
                (request, options.tail_read),
                writer,
                Receipts {
                    account: account_id,
                    keys: &keys,
                },
                generation,
                now,
            )
        }));
    }
    let envelope = match serde_json::from_value::<wire::Envelope>(body) {
        Ok(e) => e,
        Err(_) => return response::<Reply>(Err(Refusal::InvalidInput)),
    };
    if serde_json::to_value(&envelope.request)
        .map_err(|e| worker::Error::RustError(e.to_string()))?["operation"]
        != route.key().1
    {
        return response::<Reply>(Err(Refusal::InvalidInput));
    }
    let Some((account_id, generation)) = trusted_context(req)? else {
        return crate::typed_error(403, "device_token_required");
    };
    if let wire::Request::ClaimBatch { client_key, .. } = &envelope.request {
        if crate::credit::enabled(&account.env) {
            let replay = || {
                Ok(store
                    .batch(BatchKey {
                        domain: Domain::Session,
                        owner: envelope.session_ref.0,
                        seq_key: SeqKey::ClientKey(client_key.0),
                    })?
                    .is_some())
            };
            if let Some(response) =
                crate::credit::upload_refusal(rows, &account.env, account_id, now, replay).await?
            {
                return Ok(response);
            }
            // A wipe or purge can start while the direct credit read is pending.
            if let Some(refused) = super::admission_refusal(rows)? {
                return Ok(refused);
            }
        }
    }
    let keys = ReceiptKeys::derive(&crate::receipt_key(&account.env)?);
    let writer = Writer {
        device,
        term: envelope.term,
        instance: envelope.instance_id.0,
    };
    if let Err(e) = leases::fence_and_renew(&store, writer, now, false) {
        return response::<Reply>(Err(e));
    }
    let owner = envelope.session_ref.0;
    let result = store.transaction(|| {
        let reply = mutate(
            rows,
            &store,
            (envelope, options),
            writer,
            Receipts {
                account: account_id,
                keys: &keys,
            },
            ReceiptContext::from_verified_account(account_id, generation),
            now,
        )?;
        let tail = if options.with_tail {
            store.chat_tail(owner)?.map(|t| t.view)
        } else {
            None
        };
        Ok((reply, tail))
    });
    match result {
        Ok((reply, tail)) => session_tails::binding_reply(reply, tail, options),
        Err(e) => response::<Reply>(Err(e)),
    }
}
pub(super) fn trusted_context(req: &Request) -> Result<Option<(Id, u32)>> {
    let path = req.path();
    let owner = path.split('/').nth(2).unwrap_or_default();
    Ok(req
        .headers()
        .get(crate::V3_RECEIPT_CONTEXT_HEADER)?
        .as_deref()
        .and_then(|v| v.split_once(':'))
        .filter(|(id, _)| *id == owner)
        .and_then(|(id, generation)| {
            Some((crate::decode_hex::<16>(id)?, generation.parse().ok()?))
        }))
}

/// Called in the completed-scan transaction, never during an in-flight mark.
/// Completion is the reader fence: an unreachable, settled index can then be
/// removed without invalidating a mark's closure expansion. Expiry-only calls
/// pass false and remove only unfinished declarations older than one day.
pub(crate) fn index_cleanup<B: SqlBackend>(
    rows: &SqlRows<B>,
    now: u64,
    completed_scan: bool,
) -> Decision<()> {
    let store = SqlStore::new(rows)?;
    store.transaction(|| {
        let mut live = BTreeSet::new();
        if completed_scan {
            for c in store.containers()? { live.extend(closure_ids(&store,&c)?); }
        }
        #[derive(Deserialize)] struct Row { #[serde(with="serde_bytes")] index_id: Vec<u8>, declared_at: u64, #[serde(with="serde_bytes")] payload: Vec<u8> }
        let mut cursor = Vec::new();
        loop {
            let page = query::<_,Row>(rows,"SELECT index_id,declared_at,payload FROM v3_session_indexes WHERE index_id>? ORDER BY index_id LIMIT 256", &[blob(&cursor)])?;
            for row in &page {
                let id: Id = row.index_id.as_slice().try_into().map_err(storage_error)?;
                let m: IndexMeta = serde_json::from_slice(&row.payload).map_err(storage_error)?;
                let remove = if !m.finalized { now.saturating_sub(row.declared_at) >= DAY } else if completed_scan && !live.contains(&id) {
                    let b = store.owner_batches(Domain::Session,m.session_ref.0)?.into_iter().find(|b| b.batch_id == m.index.batch_id.0);
                    b.is_none_or(|b| b.claims.iter().position(|c| c.object_id == id).is_some_and(|p| b.settlements.get(p).is_some_and(|s| *s != Settlement::Pending)))
                } else { false };
                if remove { remove_index(rows, id)?; }
            }
            if page.len() < PAGE { return Ok(()); }
            cursor = page.last().ok_or(Refusal::SetCorrupt)?.index_id.clone();
        }
    })
}

pub(super) fn remove_index<B: SqlBackend>(rows: &SqlRows<B>, id: Id) -> Decision<()> {
    SetStore::prepared(rows).delete_set(OwnerKey::index(id))?;
    exec(
        rows,
        "DELETE FROM v3_index_sets WHERE index_id=?",
        &[blob(id)],
    )?;
    forget_declaration(rows, id)
}

fn forget_declaration<B: SqlBackend>(rows: &SqlRows<B>, id: Id) -> Decision<()> {
    exec(
        rows,
        "DELETE FROM v3_session_index_chunks WHERE index_id=?",
        &[blob(id)],
    )?;
    exec(
        rows,
        "DELETE FROM v3_session_indexes WHERE index_id=?",
        &[blob(id)],
    )
}

/// A stale deadline must not remove a newer declaration under the same key.
fn expire_index<B: SqlBackend>(rows: &SqlRows<B>, key: &str, now: u64) -> Decision<Option<u64>> {
    #[derive(Deserialize)]
    struct Declaration {
        declared_at: u64,
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    }
    let id = crate::decode_hex::<16>(key).ok_or(Refusal::SetCorrupt)?;
    let Some(row) = query::<_, Declaration>(
        rows,
        "SELECT declared_at,payload FROM v3_session_indexes WHERE index_id=?",
        &[blob(id)],
    )?
    .pop() else {
        return Ok(None);
    };
    let meta: IndexMeta = serde_json::from_slice(&row.payload).map_err(storage_error)?;
    if meta.finalized {
        return Ok(None);
    }
    let deadline = row
        .declared_at
        .checked_add(DAY)
        .ok_or(Refusal::SetCorrupt)?;
    if deadline > now {
        return Ok(Some(deadline));
    }
    remove_index(rows, id)?;
    Ok(None)
}

#[cfg(feature = "test-hooks")]
pub(crate) async fn alarm<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    let result = expiry_page(rows, now);
    if result.is_ok() {
        if let Some(deadline) = rows
            .earliest_alarm_deadline()
            .map_err(|e| worker::Error::RustError(e.to_string()))?
        {
            crate::do_rows::storage(&account.state)
                .set_alarm(
                    deadline
                        .saturating_sub(worker::Date::now().as_millis())
                        .max(1) as i64,
                )
                .await?;
        }
    }
    response(result)
}

#[derive(Deserialize)]
struct ExpiryTask {
    kind: i64,
    task_key: String,
    cursor: Option<String>,
}
pub(super) fn expiry_page<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> Decision<()> {
    let store = SqlStore::new(rows)?;
    store.transaction(|| {
        let tasks = query::<_,ExpiryTask>(rows,"SELECT kind,task_key,cursor FROM v2_tasks WHERE kind IN (?,?) AND deadline<=? ORDER BY deadline,kind,task_key LIMIT 256", &[SESSION_BATCH_EXPIRY.into(),SESSION_INDEX_EXPIRY.into(),number(now)?])?;
        for task in tasks {
            match task.kind {
                SESSION_BATCH_EXPIRY => {
                    #[derive(Deserialize)] struct Key { session_ref: Hex<16>, client_key: Hex<16> }
                    let key: Key = serde_json::from_str(task.cursor.as_deref().ok_or(Refusal::SetCorrupt)?).map_err(storage_error)?;
                    let key = BatchKey { domain: Domain::Session, owner: key.session_ref.0, seq_key: SeqKey::ClientKey(key.client_key.0) };
                    if let Some(b) = store.batch(key)? {
                        if b.state == BatchState::Open {
                            store.apply(&decide::expire_session_batch(&store,key,now)?)?;
                            // Expiry is per domain, resolution is shared: the
                            // settlement task resolves Resolving batches of both
                            // domains, so schedule it in this same transaction.
                            super::settlement::arm(rows, now).map_err(storage_error)?;
                        }
                    }
                }
                SESSION_INDEX_EXPIRY => {
                    if let Some(deadline) = expire_index(rows, &task.task_key, now)? {
                        exec(rows,"UPDATE v2_tasks SET deadline=? WHERE kind=? AND task_key=?",
                            &[number(deadline)?, SESSION_INDEX_EXPIRY.into(), task.task_key.into()])?;
                        continue;
                    }
                },
                _ => return Err(Refusal::SetCorrupt),
            }
            exec(rows,"DELETE FROM v2_tasks WHERE kind=? AND task_key=?", &[SqlParam::Integer(task.kind),SqlParam::Text(task.task_key)])?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
    use engram_core::client_ops::PublishClaim;
    use std::sync::Arc;
    type Sqlite = crate::test_sqlite::Sqlite;
    const OWNER: Id = [1; 16];
    const DEVICE: Id = [2; 16];
    const INDEX: Id = [3; 16];
    const CHILD: Id = [4; 16];
    const TOKEN: Id = [9; 16];
    fn writer() -> Writer {
        Writer {
            device: DEVICE,
            term: 1,
            instance: [5; 16],
        }
    }
    #[test]
    fn f2_index_declaration_replay_matches_memory_and_sql() {
        let rows = rows();
        let sql = SqlStore::new(&rows).unwrap();
        let mut mem = MemStore::default();
        mem.leases
            .insert(DEVICE, sql.lease(DEVICE).unwrap().unwrap());
        mem.containers
            .insert(OWNER, sql.container(OWNER).unwrap().unwrap());
        let declaration = decide::IndexDeclaration {
            session_ref: OWNER,
            device: DEVICE,
            term: 1,
            instance: writer().instance,
            index: Uploaded {
                object_id: Hex(INDEX),
                batch_id: Hex([6; 16]),
                receipt: Hex([7; 16]),
            },
            super_index: false,
            count: 2,
            digest: [8; 16],
        };
        assert_eq!(
            decide::index_declare_replay(&mem, None, &declaration, writer(), 1),
            Ok(false)
        );
        let effect = Effect::Index(
            INDEX,
            Index {
                session_ref: OWNER,
                kind: IndexKind::Leaf,
                finalized: false,
                members: vec![],
            },
        );
        mem.apply(std::slice::from_ref(&effect)).unwrap();
        sql.apply(&[effect]).unwrap();
        let mut cases = vec![declaration.clone(); 9];
        cases[1].session_ref = [10; 16];
        cases[2].device = [10; 16];
        cases[3].term += 1;
        cases[4].instance = [10; 16];
        cases[5].index.receipt = Hex([10; 16]);
        cases[6].super_index = true;
        cases[7].count += 1;
        cases[8].digest = [10; 16];
        for (i, request) in cases.iter().enumerate() {
            let expected =
                decide::index_declare_replay(&mem, Some(&declaration), request, writer(), 1);
            assert_eq!(
                decide::index_declare_replay(&sql, Some(&declaration), request, writer(), 1),
                expected
            );
            if i == 0 {
                assert_eq!(expected, Ok(true));
            } else {
                assert!(expected.is_err(), "case {i}");
            }
        }
        {
            let finalized = true;
            let effect = Effect::Index(
                INDEX,
                Index {
                    session_ref: OWNER,
                    kind: IndexKind::Leaf,
                    finalized,
                    members: vec![],
                },
            );
            mem.apply(std::slice::from_ref(&effect)).unwrap();
            sql.apply(&[effect]).unwrap();
            assert!(decide::index_declare_replay(
                &mem,
                Some(&declaration),
                &declaration,
                writer(),
                1
            )
            .is_err());
            assert!(decide::index_declare_replay(
                &sql,
                Some(&declaration),
                &declaration,
                writer(),
                1
            )
            .is_err());
        }
    }
    fn rows() -> SqlRows<Sqlite> {
        let backend = Arc::new(crate::test_sqlite::Sqlite::new());
        let counters = RequestCounters::new(Arc::new(InstanceGauge::new("d2-sessions".into())));
        let rows = SqlRows::new(CountingSql::new(backend, counters)).with_request_time(1);
        let s = SqlStore::new(&rows).unwrap();
        s.put_lease(
            DEVICE,
            &Lease {
                term: 1,
                instance: [5; 16],
                expires_at: DAY * 3,
            },
            1,
        )
        .unwrap();
        s.apply(&[Effect::Registers(Registers {
            quota_bytes: 1_000_000,
            ..Default::default()
        })])
        .unwrap();
        s.apply(&decide::container_bind(&s, OWNER, writer(), &decide::empty_head(), 0, 1).unwrap())
            .unwrap();
        rows
    }
    fn batch(id: Id, settlement: Settlement) -> Batch {
        Batch {
            key: BatchKey {
                domain: Domain::Session,
                owner: OWNER,
                seq_key: SeqKey::ClientKey(id),
            },
            batch_id: id,
            device: DEVICE,
            expires_at: DAY,
            claims: vec![PublishClaim {
                object_id: id,
                object_type: 1,
                wire_len: 100,
                wire_b3: [0; 32],
            }],
            settlements: vec![settlement],
            state: BatchState::Open,
            named_seq: 0,
        }
    }
    #[test]
    fn same_key_session_claim_refuses_closed_or_expired_batch() {
        let rows = rows();
        let store = SqlStore::new(&rows).unwrap();
        let writer = writer();
        let account = [7; 16];
        let keys = ReceiptKeys::derive(&[8; 32]);
        let mut batch = batch(CHILD, Settlement::Pending);
        let request = wire::Envelope {
            session_ref: Hex(OWNER),
            term: writer.term,
            instance_id: Hex(writer.instance),
            request: wire::Request::ClaimBatch {
                client_key: Hex(CHILD),
                claims: batch.claims.clone(),
            },
        };
        let replay = |now| {
            store.transaction(|| {
                mutate(
                    &rows,
                    &store,
                    (request.clone(), TailOptions::default()),
                    writer,
                    Receipts {
                        account,
                        keys: &keys,
                    },
                    ReceiptContext::from_verified_account(account, 1),
                    now,
                )
            })
        };
        let put_batch = |batch: Batch| {
            // Resolving batches still belong to the settlement set.
            let open = [batch.key].into_iter().collect();
            store
                .apply(&[Effect::Batches {
                    put: vec![batch],
                    remove: vec![],
                    open,
                }])
                .unwrap();
        };
        let expires_at = batch.expires_at;
        put_batch(batch.clone());
        let live = replay(expires_at - 1).unwrap();
        assert!(matches!(live, Reply::Claimed { batch_id, .. } if batch_id == Hex(CHILD)));
        assert_eq!(
            replay(expires_at),
            Err(Refusal::ClaimExpired),
            "Open at expiry"
        );

        batch.state = BatchState::Resolving;
        put_batch(batch);
        assert_eq!(
            replay(expires_at - 1),
            Err(Refusal::ClaimExpired),
            "non-Open before expiry"
        );
    }
    fn index(
        rows: &SqlRows<Sqlite>,
        id: Id,
        kind: IndexKind,
        finalized: bool,
        members: Vec<Id>,
        settlement: Settlement,
    ) {
        let s = SqlStore::new(rows).unwrap();
        let b = batch(id, settlement);
        let mut open = s.open_batches().unwrap();
        open.insert(b.key);
        s.apply(&[
            Effect::Batches {
                put: vec![b],
                remove: vec![],
                open,
            },
            Effect::Index(
                id,
                Index {
                    session_ref: OWNER,
                    kind,
                    finalized,
                    members: members.clone(),
                },
            ),
        ])
        .unwrap();
        let m = IndexMeta {
            declaration: None,
            session_ref: Hex(OWNER),
            index: Uploaded {
                object_id: Hex(id),
                batch_id: Hex(id),
                receipt: Hex([0; 16]),
            },
            count: members.len() as u32,
            digest: Hex(idset::content_digest(&members)),
            finalized,
        };
        exec(rows,"INSERT INTO v3_session_indexes(index_id,session_ref,declared_at,payload) VALUES(?,?,?,?)", &[blob(id),blob(OWNER),number(1).unwrap(),json(&m).unwrap()]).unwrap();
    }
    fn head(s: &SqlStore<'_, Sqlite>, set: Vec<Id>) {
        let mut c = s.container(OWNER).unwrap().unwrap();
        c.head = Head {
            seq: 1,
            token_object_id: Some(Hex(TOKEN)),
            token_digest: Some(Hex([0; 32])),
            header_hash: Some(Hex([0; 32])),
        };
        c.set = set;
        c.set_version += 1;
        c.closure_digest = idset::content_digest(&closure_ids(s, &c).unwrap());
        s.apply(&[Effect::Container(c)]).unwrap();
    }
    #[test]
    fn d2_index_cleanup_unfinished_exactly_twenty_four_hours() {
        let rows = rows();
        index(
            &rows,
            INDEX,
            IndexKind::Leaf,
            false,
            vec![],
            Settlement::Pending,
        );
        index_cleanup(&rows, DAY, false).unwrap();
        assert!(SqlStore::new(&rows)
            .unwrap()
            .index(INDEX)
            .unwrap()
            .is_some());
        index_cleanup(&rows, DAY + 1, false).unwrap();
        assert!(SqlStore::new(&rows)
            .unwrap()
            .index(INDEX)
            .unwrap()
            .is_none());
    }
    #[test]
    fn d2_index_cleanup_waits_for_own_settlement_completed_scan_and_transitive_reachability() {
        let rows = rows();
        let s = SqlStore::new(&rows).unwrap();
        index(
            &rows,
            INDEX,
            IndexKind::Leaf,
            true,
            vec![CHILD],
            Settlement::Pending,
        );
        index_cleanup(&rows, 2, true).unwrap();
        assert!(s.index(INDEX).unwrap().is_some());
        let mut b = batch(INDEX, Settlement::Named);
        b.named_seq = 1;
        s.apply(&[Effect::Batches {
            put: vec![b],
            remove: vec![],
            open: s.open_batches().unwrap(),
        }])
        .unwrap();
        index_cleanup(&rows, 3, false).unwrap();
        assert!(s.index(INDEX).unwrap().is_some());
        let super_id = [6; 16];
        index(
            &rows,
            super_id,
            IndexKind::Super,
            true,
            vec![INDEX],
            Settlement::Named,
        );
        head(&s, vec![super_id]);
        index_cleanup(&rows, 4, true).unwrap();
        assert!(s.index(INDEX).unwrap().is_some());
        assert!(s.index(super_id).unwrap().is_some());
        head(&s, vec![]);
        index_cleanup(&rows, 5, true).unwrap();
        assert!(s.index(INDEX).unwrap().is_none());
        assert!(s.index(super_id).unwrap().is_none());
    }
    fn corrupt_index(rows: &SqlRows<Sqlite>, missing: bool) {
        let key = OwnerKey::index(INDEX);
        if missing {
            SetStore::prepared(rows).delete_set(key).unwrap();
        } else {
            exec(
                rows,
                "UPDATE v3_set_chunks SET bytes=x'00' WHERE owner_key=?",
                &[blob(key.encode())],
            )
            .unwrap();
        }
    }
    #[test]
    fn d2_missing_or_corrupt_index_chunk_refuses_cas() {
        for missing in [true, false] {
            let rows = rows();
            let s = SqlStore::new(&rows).unwrap();
            index(
                &rows,
                INDEX,
                IndexKind::Leaf,
                true,
                vec![CHILD],
                Settlement::Named,
            );
            head(&s, vec![INDEX]);
            corrupt_index(&rows, missing);
            assert_eq!(s.index(INDEX), Err(Refusal::SetCorrupt));
            let c = s.container(OWNER).unwrap().unwrap();
            let keys = ReceiptKeys::derive(&[8; 32]);
            let mut next = c.head.clone();
            next.seq += 1;
            assert_eq!(
                decide::session_cas(
                    &s,
                    decide::Cas {
                        session_ref: OWNER,
                        writer: writer(),
                        expected_seq: 1,
                        head: next,
                        set: c.set.clone(),
                        set_digest: idset::content_digest(&c.set),
                        closure_digest: c.closure_digest,
                        uploads: vec![]
                    },
                    Receipts {
                        account: [7; 16],
                        keys: &keys
                    },
                    2
                ),
                Err(Refusal::SetCorrupt)
            );
        }
    }
    /// Almost every member of a long session is carried over unchanged. A CAS
    /// checks each of them against the index table, for the old set and for
    /// the new one, and must not send one statement for each.
    #[test]
    fn cas_checks_carried_members_in_batches() {
        let rows = rows();
        let s = SqlStore::new(&rows).unwrap();
        let member = |tag: u8, n: u8| {
            let mut id = [tag; 16];
            id[15] = n;
            id
        };
        index(
            &rows,
            INDEX,
            IndexKind::Leaf,
            true,
            (0..200).map(|n| member(0x20, n)).collect(),
            Settlement::Named,
        );
        let mut set = vec![INDEX];
        set.extend((0..100).map(|n| member(0x40, n)));
        head(&s, set);
        let c = s.container(OWNER).unwrap().unwrap();
        let keys = ReceiptKeys::derive(&[8; 32]);
        let mut next = c.head.clone();
        next.seq += 1;
        let statements = || {
            rows.counting()
                .counters()
                .phases
                .sql_statements
                .load(std::sync::atomic::Ordering::SeqCst)
        };
        let before = statements();
        s.transaction(|| {
            decide::session_cas(
                &s,
                decide::Cas {
                    session_ref: OWNER,
                    writer: writer(),
                    expected_seq: 1,
                    head: next,
                    set: c.set.clone(),
                    set_digest: idset::content_digest(&c.set),
                    closure_digest: c.closure_digest,
                    uploads: vec![],
                },
                Receipts {
                    account: [7; 16],
                    keys: &keys,
                },
                2,
            )
        })
        .unwrap();
        let used = statements() - before;
        assert!(used <= 20, "{used} statements for 300 carried members");
    }

    /// The batched lookup has to find every index, or the closure would leave
    /// out what a bad one names instead of refusing it.
    #[test]
    fn cas_in_a_transaction_refuses_unfinished_foreign_and_nested_indexes() {
        for variant in 0..3 {
            let rows = rows();
            let s = SqlStore::new(&rows).unwrap();
            let leaf = |members: Vec<Id>| Index {
                session_ref: OWNER,
                kind: IndexKind::Leaf,
                finalized: true,
                members,
            };
            let (bad, seen) = match variant {
                0 => (
                    Index {
                        finalized: false,
                        ..leaf(vec![])
                    },
                    vec![INDEX, TOKEN],
                ),
                1 => (
                    Index {
                        session_ref: [6; 16],
                        ..leaf(vec![])
                    },
                    vec![INDEX, TOKEN],
                ),
                _ => {
                    s.apply(&[Effect::Index(CHILD, leaf(vec![]))]).unwrap();
                    (leaf(vec![CHILD]), vec![INDEX, CHILD, TOKEN])
                }
            };
            s.apply(&[Effect::Index(INDEX, bad)]).unwrap();
            let keys = ReceiptKeys::derive(&[8; 32]);
            assert_eq!(
                s.transaction(|| decide::session_cas(
                    &s,
                    decide::Cas {
                        session_ref: OWNER,
                        writer: writer(),
                        expected_seq: 0,
                        head: Head {
                            seq: 1,
                            token_object_id: Some(Hex(TOKEN)),
                            token_digest: None,
                            header_hash: None,
                        },
                        set: vec![INDEX],
                        set_digest: idset::content_digest(&[INDEX]),
                        closure_digest: idset::content_digest(&seen),
                        uploads: vec![],
                    },
                    Receipts {
                        account: [7; 16],
                        keys: &keys,
                    },
                    2,
                )),
                Err(Refusal::SetCorrupt),
                "variant {variant}"
            );
        }
    }

    #[test]
    fn a_write_drops_what_an_earlier_index_lookup_found() {
        let rows = rows();
        let s = SqlStore::new(&rows).unwrap();
        let leaf = Index {
            session_ref: OWNER,
            kind: IndexKind::Leaf,
            finalized: true,
            members: vec![CHILD],
        };
        s.transaction(|| {
            s.prefetch_indexes(&[INDEX])?;
            assert_eq!(s.index(INDEX)?, None);
            s.apply(&[Effect::Index(INDEX, leaf.clone())])?;
            s.prefetch_indexes(&[INDEX])?;
            assert_eq!(s.index(INDEX)?, Some(leaf.clone()));
            assert_eq!(s.index(INDEX)?, Some(leaf.clone()), "from the snapshot");
            Ok(())
        })
        .unwrap();
    }
    #[test]
    fn d2_missing_or_corrupt_index_chunk_refuses_sweep() {
        for missing in [true, false] {
            let rows = rows();
            let s = SqlStore::new(&rows).unwrap();
            index(
                &rows,
                INDEX,
                IndexKind::Leaf,
                true,
                vec![CHILD],
                Settlement::Named,
            );
            head(&s, vec![INDEX]);
            corrupt_index(&rows, missing);
            assert_eq!(s.index(INDEX), Err(Refusal::SetCorrupt));
            assert_eq!(decide::live_contributors(&s, 2), Err(Refusal::SetCorrupt));
            s.apply(&decide::mark(&s, 2).unwrap()).unwrap();
            assert!(s.registers().unwrap().halted);
            assert!(s.mark().unwrap().is_none());
        }
    }
    fn deletion(s: &SqlStore<'_, Sqlite>, id: Id, state: DeleteState) {
        s.apply(&[Effect::Deletion(Deletion {
            batch_id: [8; 16],
            members: vec![Candidate {
                object: Object {
                    id,
                    wire_len: 100,
                    uploaded_at: 0,
                },
                first_seen: 0,
                uncharged: false,
                abandoned: false,
            }],
            state,
            decremented: false,
            deleted_at: None,
        })])
        .unwrap();
    }
    #[test]
    fn d2_deletion_fence_blocks_claim_cas_and_index_finalize() {
        for state in [DeleteState::Claimed, DeleteState::IntentWritten] {
            let rows = rows();
            let s = SqlStore::new(&rows).unwrap();
            deletion(&s, CHILD, state);
            assert_eq!(
                decide::claim_admission(
                    &s,
                    decide::ClaimRequest {
                        key: batch(CHILD, Settlement::Pending).key,
                        batch_id: CHILD,
                        device: DEVICE,
                        claims: batch(CHILD, Settlement::Pending).claims,
                        writer: Some(writer())
                    },
                    2
                ),
                Err(Refusal::ObjectBeingDeleted)
            );
            let keys = ReceiptKeys::derive(&[8; 32]);
            let receipts = Receipts {
                account: [7; 16],
                keys: &keys,
            };
            assert_eq!(
                decide::session_cas(
                    &s,
                    decide::Cas {
                        session_ref: OWNER,
                        writer: writer(),
                        expected_seq: 0,
                        head: Head {
                            seq: 1,
                            token_object_id: Some(Hex(CHILD)),
                            token_digest: None,
                            header_hash: None
                        },
                        set: vec![],
                        set_digest: idset::content_digest(&[]),
                        closure_digest: idset::content_digest(&[CHILD]),
                        uploads: vec![]
                    },
                    receipts,
                    2
                ),
                Err(Refusal::ObjectBeingDeleted)
            );
            index(
                &rows,
                INDEX,
                IndexKind::Leaf,
                false,
                vec![],
                Settlement::Pending,
            );
            assert_eq!(
                decide::index_finalize(&s, INDEX, vec![CHILD], writer(), &[], receipts, 2),
                Err(Refusal::ObjectBeingDeleted)
            );
        }
    }
    #[test]
    fn d2_cas_and_index_declare_reject_claims_from_wrong_owner_device_or_state() {
        for variant in 0..5 {
            let rows = rows();
            let s = SqlStore::new(&rows).unwrap();
            let keys = ReceiptKeys::derive(&[8; 32]);
            let account = [7; 16];
            let mut b = batch(CHILD, Settlement::Pending);
            match variant {
                0 => b.key.owner = [6; 16],
                1 => b.device = [6; 16],
                2 => b.state = BatchState::Committed,
                3 => b.settlements[0] = Settlement::Named,
                _ => b.expires_at = 2,
            }
            let p = UploadProof {
                key: b.key,
                batch_id: b.batch_id,
                object_id: CHILD,
                receipt: claim::mac(
                    &keys.upload,
                    &claim::upload_mac_input(account, b.batch_id, &b.claims[0]),
                ),
            };
            let open = if b.state == BatchState::Open {
                [b.key].into_iter().collect()
            } else {
                BTreeSet::new()
            };
            s.apply(&[Effect::Batches {
                put: vec![b],
                remove: vec![],
                open,
            }])
            .unwrap();
            let expected = if variant == 4 {
                Refusal::ClaimExpired
            } else {
                Refusal::AdditionWithoutClaim
            };
            let receipts = Receipts {
                account,
                keys: &keys,
            };
            assert_eq!(
                decide::session_cas(
                    &s,
                    decide::Cas {
                        session_ref: OWNER,
                        writer: writer(),
                        expected_seq: 0,
                        head: Head {
                            seq: 1,
                            token_object_id: Some(Hex(CHILD)),
                            token_digest: None,
                            header_hash: None
                        },
                        set: vec![],
                        set_digest: idset::content_digest(&[]),
                        closure_digest: idset::content_digest(&[CHILD]),
                        uploads: vec![p.clone()]
                    },
                    receipts,
                    2
                ),
                Err(expected)
            );
            assert_eq!(
                decide::index_declare(
                    &s,
                    CHILD,
                    Index {
                        session_ref: OWNER,
                        kind: IndexKind::Leaf,
                        finalized: false,
                        members: vec![]
                    },
                    writer(),
                    &p,
                    receipts,
                    2
                ),
                Err(expected)
            );
        }
    }

    #[test]
    fn d2_super_index_accepts_only_finalized_leaves_of_its_container() {
        for variant in 0..3 {
            let rows = rows();
            let s = SqlStore::new(&rows).unwrap();
            index(
                &rows,
                INDEX,
                IndexKind::Super,
                false,
                vec![],
                Settlement::Pending,
            );
            let child = Index {
                session_ref: if variant == 0 { [6; 16] } else { OWNER },
                kind: if variant == 1 {
                    IndexKind::Super
                } else {
                    IndexKind::Leaf
                },
                finalized: variant != 2,
                members: vec![],
            };
            s.apply(&[Effect::Index(CHILD, child)]).unwrap();
            let keys = ReceiptKeys::derive(&[8; 32]);
            assert_eq!(
                decide::index_finalize(
                    &s,
                    INDEX,
                    vec![CHILD],
                    writer(),
                    &[],
                    Receipts {
                        account: [7; 16],
                        keys: &keys
                    },
                    2
                ),
                Err(Refusal::InvalidInput)
            );
        }
    }

    #[test]
    fn d2_index_current_closure_handover_and_finalization_alone_create_no_reference() {
        let rows = rows();
        let s = SqlStore::new(&rows).unwrap();
        index(
            &rows,
            INDEX,
            IndexKind::Leaf,
            false,
            vec![],
            Settlement::Pending,
        );
        head(&s, vec![CHILD]);
        let keys = ReceiptKeys::derive(&[8; 32]);
        let receipts = Receipts {
            account: [7; 16],
            keys: &keys,
        };
        assert!(decide::index_finalize(&s, INDEX, vec![CHILD], writer(), &[], receipts, 2).is_ok());
        head(&s, vec![]);
        assert_eq!(
            decide::index_finalize(&s, INDEX, vec![CHILD], writer(), &[], receipts, 2),
            Err(Refusal::AdditionWithoutClaim)
        );
        head(&s, vec![CHILD]);
        s.apply(
            &decide::index_finalize(&s, INDEX, vec![CHILD], writer(), &[], receipts, 2).unwrap(),
        )
        .unwrap();
        head(&s, vec![]);
        let contributors = decide::live_contributors(&s, 2).unwrap();
        assert!(!contributors.iter().any(|c| c.ids.contains(&CHILD)));
        // The Pending upload claim protects the index object itself,
        // but finalization creates no container or index-member reference.
        assert!(!contributors
            .iter()
            .filter(|c| matches!(
                c.kind,
                decide::ContributorKind::C5 | decide::ContributorKind::C6
            ))
            .any(|c| c.ids.contains(&INDEX)));
        assert_eq!(
            s.batch(batch(INDEX, Settlement::Pending).key)
                .unwrap()
                .unwrap()
                .settlements,
            vec![Settlement::Pending]
        );
    }

    #[test]
    fn d2_cas_checks_sequence_digests_receipts_and_names_additions_atomically() {
        let rows = rows();
        let s = SqlStore::new(&rows).unwrap();
        let keys = ReceiptKeys::derive(&[8; 32]);
        let account = [7; 16];
        let mut b = batch(CHILD, Settlement::Pending);
        let mut token = b.claims[0].clone();
        token.object_id = TOKEN;
        b.claims.push(token);
        b.settlements.push(Settlement::Pending);
        s.apply(&[Effect::Batches {
            put: vec![b.clone()],
            remove: vec![],
            open: [b.key].into_iter().collect(),
        }])
        .unwrap();
        // The batch is seeded directly rather than through claim admission, so
        // seed the counters admission would have charged too: naming a claim
        // moves it out of the pending counters, which must already hold it.
        let bytes: u64 = b.claims.iter().map(|c| c.wire_len).sum();
        let count = b.claims.len() as u64;
        let mut r = s.registers().unwrap();
        r.used_bytes += bytes;
        r.claimed_bytes += bytes;
        r.claimed_objects += count;
        r.pending_claim_bytes += bytes;
        r.pending_claim_objects += count;
        s.apply(&[Effect::Registers(r)]).unwrap();
        let uploads = b
            .claims
            .iter()
            .map(|c| UploadProof {
                key: b.key,
                batch_id: b.batch_id,
                object_id: c.object_id,
                receipt: claim::mac(
                    &keys.upload,
                    &claim::upload_mac_input(account, b.batch_id, c),
                ),
            })
            .collect();
        let good = decide::Cas {
            session_ref: OWNER,
            writer: writer(),
            expected_seq: 0,
            head: Head {
                seq: 1,
                token_object_id: Some(Hex(TOKEN)),
                token_digest: None,
                header_hash: None,
            },
            set: vec![CHILD],
            set_digest: idset::content_digest(&[CHILD]),
            closure_digest: idset::content_digest(&[CHILD, TOKEN]),
            uploads,
        };
        for variant in 0..5 {
            let mut bad = good.clone();
            let expected = match variant {
                0 => {
                    bad.head.seq = 2;
                    Refusal::HeadConflict
                }
                1 => {
                    bad.set_digest = [0; 16];
                    Refusal::SetDigestMismatch
                }
                2 => {
                    bad.closure_digest = [0; 16];
                    Refusal::ClosureDigestMismatch
                }
                3 => {
                    bad.uploads.remove(0);
                    Refusal::AdditionWithoutClaim
                }
                _ => {
                    bad.uploads[0].receipt = [0; 16];
                    Refusal::ReceiptInvalid
                }
            };
            assert_eq!(
                decide::session_cas(
                    &s,
                    bad,
                    Receipts {
                        account,
                        keys: &keys
                    },
                    2
                ),
                Err(expected)
            );
            assert_eq!(s.registers().unwrap().event_seq, 0);
            assert_eq!(s.container(OWNER).unwrap().unwrap().head.seq, 0);
        }
        s.apply(
            &decide::session_cas(
                &s,
                good,
                Receipts {
                    account,
                    keys: &keys,
                },
                2,
            )
            .unwrap(),
        )
        .unwrap();
        let b = s.batch(b.key).unwrap().unwrap();
        assert_eq!(b.settlements, vec![Settlement::Named, Settlement::Named]);
        assert_eq!(b.named_seq, 1);
        assert_eq!(s.registers().unwrap().event_seq, 1);
        assert_eq!(s.container(OWNER).unwrap().unwrap().bind_gen, 1);
    }

    #[test]
    fn d2_claim_checks_id_overlap_retry_quota_and_fifteen_minute_expiry() {
        let rows = rows();
        let s = SqlStore::new(&rows).unwrap();
        s.apply(&[Effect::Registers(Registers {
            quota_bytes: 100,
            ..Default::default()
        })])
        .unwrap();
        let request = decide::ClaimRequest {
            key: batch(CHILD, Settlement::Pending).key,
            batch_id: CHILD,
            device: DEVICE,
            claims: batch(CHILD, Settlement::Pending).claims,
            writer: Some(writer()),
        };
        s.apply(&decide::claim_admission(&s, request.clone(), 2).unwrap())
            .unwrap();
        assert_eq!(s.batch(request.key).unwrap().unwrap().expires_at, 900_002);
        assert_eq!(s.registers().unwrap().used_bytes, 100);
        assert!(decide::claim_admission(&s, request.clone(), 3)
            .unwrap()
            .is_empty());
        let mut conflict = request.clone();
        conflict.claims[0].wire_len = 99;
        assert_eq!(
            decide::claim_admission(&s, conflict, 3),
            Err(Refusal::ClaimBatchConflict)
        );
        let mut overlap = request.clone();
        overlap.key.seq_key = SeqKey::ClientKey([6; 16]);
        assert_eq!(
            decide::claim_admission(&s, overlap.clone(), 3),
            Err(Refusal::ObjectExists)
        );
        overlap.claims[0].object_id = [7; 16];
        overlap.claims[0].wire_len = 1;
        assert_eq!(
            decide::claim_admission(&s, overlap, 3),
            Err(Refusal::PublishStorageCeilingExceeded)
        );
        assert_eq!(s.registers().unwrap().used_bytes, 100);
    }

    #[test]
    fn d2_session_claims_require_the_current_container_binding() {
        {
            let rows = rows();
            let s = SqlStore::new(&rows).unwrap();
            exec(
                &rows,
                "DELETE FROM v3_containers WHERE session_ref=?",
                &[blob(OWNER)],
            )
            .unwrap();
            assert_eq!(
                decide::claim_admission(
                    &s,
                    decide::ClaimRequest {
                        key: batch(CHILD, Settlement::Pending).key,
                        batch_id: CHILD,
                        device: DEVICE,
                        claims: batch(CHILD, Settlement::Pending).claims,
                        writer: Some(writer())
                    },
                    2
                ),
                Err(Refusal::ContainerNotBound)
            );
        }
        let rows = rows();
        let s = SqlStore::new(&rows).unwrap();
        let device = [6; 16];
        s.put_lease(
            device,
            &Lease {
                term: 1,
                instance: [5; 16],
                expires_at: DAY,
            },
            1,
        )
        .unwrap();
        let writer = Writer {
            device,
            term: 1,
            instance: [5; 16],
        };
        assert_eq!(
            decide::claim_admission(
                &s,
                decide::ClaimRequest {
                    key: batch(CHILD, Settlement::Pending).key,
                    batch_id: CHILD,
                    device,
                    claims: batch(CHILD, Settlement::Pending).claims,
                    writer: Some(writer)
                },
                2
            ),
            Err(Refusal::TakenOver)
        );
    }

    #[test]
    fn d2_expiry_task_moves_session_batch_to_resolving_without_refund() {
        let rows = rows();
        let s = SqlStore::new(&rows).unwrap();
        let b = batch(CHILD, Settlement::Pending);
        let expiry = b.expires_at;
        s.apply(&[
            Effect::Batches {
                put: vec![b.clone()],
                remove: vec![],
                open: [b.key].into_iter().collect(),
            },
            Effect::Registers(Registers {
                used_bytes: 100,
                quota_bytes: 1000,
                ..Default::default()
            }),
        ])
        .unwrap();
        schedule(
            &rows,
            SESSION_BATCH_EXPIRY,
            "claim".into(),
            expiry,
            serde_json::json!({"session_ref":Hex(OWNER),"client_key":Hex(CHILD)}),
        )
        .unwrap();
        exec(
            &rows,
            "INSERT INTO v3_session_indexes(index_id,session_ref,declared_at,payload) VALUES(?,?,0,x'00')",
            &[blob(INDEX), blob(OWNER)],
        )
        .unwrap();
        schedule(
            &rows,
            SESSION_INDEX_EXPIRY,
            crate::hex(&INDEX),
            expiry,
            serde_json::Value::Null,
        )
        .unwrap();
        assert!(expiry_page(&rows, expiry).is_err());
        assert_eq!(s.batch(b.key).unwrap().unwrap().state, BatchState::Open);
        exec(
            &rows,
            "DELETE FROM v2_tasks WHERE kind=?",
            &[SESSION_INDEX_EXPIRY.into()],
        )
        .unwrap();
        expiry_page(&rows, expiry).unwrap();
        assert_eq!(
            s.batch(b.key).unwrap().unwrap().state,
            BatchState::Resolving
        );
        assert_eq!(s.registers().unwrap().used_bytes, 100);
    }
}
