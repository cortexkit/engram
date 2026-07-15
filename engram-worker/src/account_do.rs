//! The ACCOUNT Durable Object: the §2A linearization point (REQ-2A-7).
//!
//! Wraps the SAME `engram_core::cloud::account::AccountDo` model the
//! suite-4 schedules exhaustively verified — the model IS the
//! authorization/effect logic; this shell adds (a) durable persistence
//! of the model state across DO restarts, (b) the §2A signed-request
//! decode + roster verification in front of it, (c) the read view.
//!
//! Persistence discipline: the model state serializes to DO storage
//! AFTER every effect, in the same await chain the response rides —
//! Cloudflare's DO storage writes are transactional per invocation, so
//! effect+ledger land together (the REQ-2A-7a executor exactly-once
//! contract carries through the model's own idempotency ledger, which
//! persists WITH the state it guards).

use engram_core::cloud::gateway::{
    ActiveGcPlan, BootstrapAuthz, DeleteConfirmOk, DeleteQueueEntry, Gateway, GatewayError,
    GatewayOk, GatewayState, GcLease, ObjectRow, ObjectState, PutClaimOk, RestorePinRow,
    SweepState, UploadBinding,
};
use serde::{Deserialize, Serialize};
use worker::*;

#[durable_object]
pub struct EngramAccountDo {
    state: State,
    #[allow(dead_code)] // env carried for bindings future ops need
    env: Env,
}

impl DurableObject for EngramAccountDo {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        match (req.method(), path.as_str()) {
            (Method::Post, p) if p.ends_with("/put-claim") => {
                self.handle_put_mutation(&mut req, false).await
            }
            (Method::Post, p) if p.ends_with("/put-finalize") => {
                self.handle_put_mutation(&mut req, true).await
            }
            (Method::Post, p) if p.ends_with("/delete-validate") => {
                self.handle_delete_mutation(&mut req, false).await
            }
            (Method::Post, p) if p.ends_with("/delete-confirm") => {
                self.handle_delete_mutation(&mut req, true).await
            }
            (Method::Post, p) if p.ends_with("/gc-delete") => {
                let account = p.trim_matches('/').split('/').nth(1).unwrap_or_default();
                self.execute_pending_deletes(account).await
            }
            (Method::Post, p) if p.ends_with("/op") => {
                // §2A.5a: verify any engram-enable attestation at the
                // edge (JWKS access lives here), pass the VERIFIED
                // genesis_hash + enforcement flag to the gateway, which
                // binds it to the genesis record. A present-but-invalid
                // attestation is a hard 401 before any state touch.
                let bootstrap = match crate::auth::verify_request_attestation(&req, &self.env).await
                {
                    Ok(att) => BootstrapAuthz {
                        enforce: crate::auth::attestation_enforced(&self.env),
                        verified_genesis_hash: att.map(|a| a.genesis_hash),
                    },
                    Err(resp) => return resp,
                };
                let account = p
                    .trim_matches('/')
                    .split('/')
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let body = req.bytes().await?;
                self.handle_op(&account, &body, bootstrap).await
            }
            (Method::Get, p) if p.contains("/authorize-upload/") => {
                // §2b: is this publication-class object authorized by an
                // open reservation? Path: /account/<id>/authorize-upload/<oid>.
                let oid = path
                    .trim_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or_default();
                self.authorize_upload(oid).await
            }
            (Method::Get, p) if p.ends_with("/state") => self.read_view().await,
            (Method::Get, p) if p.ends_with("/inventory") => {
                let lease = req
                    .url()?
                    .query_pairs()
                    .find(|(key, _)| key == "lease")
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default();
                self.read_inventory(&lease).await
            }
            (Method::Delete, p) if p.ends_with("/purge") => {
                // Path shape: /account/<hex>/purge — the account id is
                // the R2 key prefix (the Worker edge already verified
                // the JWT matches it).
                let account = path
                    .trim_matches('/')
                    .split('/')
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                self.execute_purge(&account).await
            }
            (Method::Get, p) if p.contains("/chain") => {
                let from_seq = req
                    .url()?
                    .query_pairs()
                    .find(|(k, _)| k == "from")
                    .and_then(|(_, v)| v.parse().ok())
                    .unwrap_or(0);
                self.read_chain(from_seq).await
            }
            _ => Response::error("not found", 404),
        }
    }
}

/// Storage keys for the gateway state. The chain is stored as one
/// value per record (append-mostly, bounded record size); nonces and
/// heads as JSON maps (small, rewritten per mutation — DO storage
/// writes within one invocation are transactional, so effect + ledger
/// land together, REQ-2A-7a).
const SCHEMA_VERSION: u64 = 2;
const KEY_SCHEMA_VERSION: &str = "SCHEMA_VERSION";
const KEY_CHAIN_LEN: &str = "chain_len";
const KEY_NONCES: &str = "nonces";
const KEY_HEADS: &str = "heads";
const KEY_GENERATION: &str = "generation";
const KEY_RESERVATIONS: &str = "reservations";

/// Storage row for one reservation: (intent_digest bytes, bytes,
/// pin hex ids, state, expires_do_ms) keyed "hex_pub_id:attempt".
// (intent, bytes, pin_hex, state, expires, upload_hex) keyed
// "hex_pub_id:attempt".
type StoredReservations =
    std::collections::BTreeMap<String, (Vec<u8>, u64, Vec<String>, u8, u64, Vec<String>)>;
const KEY_GC_STATE: &str = "gc_state";
const KEY_QUOTA: &str = "quota";

const KEY_INTENTS: &str = "journal_intents";
const KEY_PURGING: &str = "purging";
const KEY_RESEED_UNCONFIRMED: &str = "reseed_unconfirmed";

/// Storage rows: pin generation → (hex root ids, expires_do_ms) and
/// hex pseudonym → [(seq, hex object id, kind)].
type StoredIntents = std::collections::BTreeMap<String, Vec<(u64, String, u8)>>;

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredGcState {
    chain_committed_at: std::collections::BTreeMap<String, u64>,
    heads: std::collections::BTreeMap<String, (Vec<u8>, Vec<u8>, u32, u8)>,
    account_generation: u32,
    reservations: StoredReservations,
    quota: (u64, u64),
    journal_intents: StoredIntents,
    purging: bool,
    reseed_unconfirmed: Option<Vec<String>>,
    objects: std::collections::BTreeMap<String, StoredObject>,
    upload_bindings: std::collections::BTreeMap<String, StoredUploadBinding>,
    upload_seq_hi: u64,
    retired_ids: Vec<String>,
    pending_r2_delete: std::collections::BTreeMap<String, StoredDeleteEntry>,
    sweep_epoch: u64,
    lease: Option<StoredLease>,
    current_plan: Option<StoredPlan>,
    pin_generation: u64,
    gc_protection_generation: u64,
    restore_pins: std::collections::BTreeMap<String, (Vec<String>, u64)>,
    last_do_ms: u64,
    reseed_inventory_pending: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredObject {
    bytes: u64,
    pin_count: u32,
    object_type: u8,
    upload_seq: u64,
    wire_b3: String,
    state: u8,
    plan_digest: Option<String>,
    quarantined_at_ms: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredUploadBinding {
    pub_id: Option<String>,
    attempt: u32,
    object_type: u8,
    bytes: u64,
    wire_b3: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredDeleteEntry {
    account_generation: u32,
    delete_token: String,
    object_type: u8,
    bytes: u64,
    wire_b3: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredLease {
    lease_id: String,
    owner: String,
    sweep_epoch: u64,
    inventory_cutoff: u64,
    expires_do_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredPlan {
    phase: u8,
    plan_digest: String,
    signer: String,
    chain_seq: u64,
    chain_parent: String,
    q_plan_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutMutation {
    account_generation: u32,
    object_id: String,
    pub_id: Option<String>,
    attempt: u32,
    object_type: u8,
    bytes: u64,
    wire_b3: String,
    now_do_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteMutation {
    account_generation: u32,
    object_id: String,
    delete_token: String,
    object_type: u8,
    bytes: u64,
    wire_b3: String,
}

impl EngramAccountDo {
    async fn load_state(&self) -> Result<GatewayState> {
        let storage = self.state.storage();
        let stored_schema: Option<u64> = storage.get(KEY_SCHEMA_VERSION).await?;
        let chain_len_value: Option<u64> = storage.get(KEY_CHAIN_LEN).await?;
        match (stored_schema, chain_len_value) {
            (None, None) => {
                return Ok(GatewayState {
                    quota_bytes: 10 << 30,
                    ..Default::default()
                })
            }
            (Some(SCHEMA_VERSION), _) => {}
            (Some(_), _) => {
                return Err(Error::RustError(
                    "account DO schema version mismatch; purge and re-genesis required".into(),
                ))
            }
            (None, Some(_)) => {
                return Err(Error::RustError(
                    "unversioned account DO state refused; purge and re-genesis required".into(),
                ))
            }
        }
        let chain_len = chain_len_value.unwrap_or(0);
        let mut chain = Vec::with_capacity(chain_len as usize);
        for i in 0..chain_len {
            let record: Vec<u8> = storage
                .get(&format!("chain_{i}"))
                .await?
                .ok_or_else(|| Error::RustError("chain record missing".into()))?;
            chain.push(record);
        }
        let nonces: std::collections::BTreeMap<String, u64> =
            storage.get(KEY_NONCES).await?.unwrap_or_default();
        let stored_gc: StoredGcState = storage.get(KEY_GC_STATE).await?.ok_or_else(|| {
            Error::RustError("versioned account state is missing its atomic state".into())
        })?;
        let heads = stored_gc.heads;
        let account_generation = stored_gc.account_generation;
        let reservations = stored_gc.reservations;
        let (quota_bytes, used_bytes) = stored_gc.quota;
        let purging = stored_gc.purging;
        let reseed_unconfirmed = stored_gc
            .reseed_unconfirmed
            .as_ref()
            .map(|values| {
                values
                    .iter()
                    .map(|value| {
                        hex_to_array::<16>(value)
                            .ok_or_else(|| Error::RustError("bad reseed pseudonym".into()))
                    })
                    .collect::<Result<std::collections::BTreeSet<_>>>()
            })
            .transpose()?;

        let mut state = GatewayState {
            chain,
            account_generation,
            quota_bytes,
            used_bytes,
            purging,
            reseed_unconfirmed,
            upload_seq_hi: stored_gc.upload_seq_hi,
            pin_generation: stored_gc.pin_generation,
            gc_protection_generation: stored_gc.gc_protection_generation,
            last_do_ms: stored_gc.last_do_ms,
            reseed_inventory_pending: stored_gc.reseed_inventory_pending,
            ..Default::default()
        };
        for (seq, committed_at) in stored_gc.chain_committed_at {
            let seq = seq
                .parse::<u64>()
                .map_err(|_| Error::RustError("bad chain commit sequence".into()))?;
            state.chain_committed_at.insert(seq, committed_at);
        }
        for (object_id, stored) in stored_gc.objects {
            let object_id = required_hex::<16>(&object_id, "object id")?;
            let wire_b3 = required_hex::<32>(&stored.wire_b3, "object digest")?;
            let state_value = match stored.state {
                0 => ObjectState::UploadPending,
                1 => ObjectState::Live,
                2 => ObjectState::Quarantined {
                    plan_digest: required_hex::<32>(
                        stored.plan_digest.as_deref().unwrap_or_default(),
                        "quarantine digest",
                    )?,
                    quarantined_at_ms: stored
                        .quarantined_at_ms
                        .ok_or_else(|| Error::RustError("quarantine timestamp missing".into()))?,
                },
                3 => ObjectState::DeletePending,
                _ => return Err(Error::RustError("unknown object lifecycle".into())),
            };
            state.objects.insert(
                object_id,
                ObjectRow {
                    bytes: stored.bytes,
                    pin_count: stored.pin_count,
                    object_type: stored.object_type,
                    upload_seq: stored.upload_seq,
                    wire_b3,
                    state: state_value,
                },
            );
        }
        for (object_id, stored) in stored_gc.upload_bindings {
            state.upload_bindings.insert(
                required_hex::<16>(&object_id, "binding object id")?,
                UploadBinding {
                    pub_id: stored
                        .pub_id
                        .as_deref()
                        .map(|value| required_hex::<16>(value, "publication id"))
                        .transpose()?,
                    attempt: stored.attempt,
                    object_type: stored.object_type,
                    bytes: stored.bytes,
                    wire_b3: required_hex::<32>(&stored.wire_b3, "binding digest")?,
                },
            );
        }
        for object_id in stored_gc.retired_ids {
            state
                .retired_ids
                .insert(required_hex::<16>(&object_id, "retired id")?);
        }
        for (object_id, stored) in stored_gc.pending_r2_delete {
            state.pending_r2_delete.insert(
                required_hex::<16>(&object_id, "pending object id")?,
                DeleteQueueEntry {
                    account_generation: stored.account_generation,
                    delete_token: required_hex::<16>(&stored.delete_token, "delete token")?,
                    object_type: stored.object_type,
                    bytes: stored.bytes,
                    wire_b3: required_hex::<32>(&stored.wire_b3, "pending digest")?,
                },
            );
        }
        state.sweep = SweepState {
            sweep_epoch: stored_gc.sweep_epoch,
            lease: stored_gc
                .lease
                .map(|lease| {
                    Ok::<GcLease, Error>(GcLease {
                        lease_id: required_hex::<16>(&lease.lease_id, "lease id")?,
                        owner: required_hex::<32>(&lease.owner, "lease owner")?,
                        sweep_epoch: lease.sweep_epoch,
                        inventory_cutoff: lease.inventory_cutoff,
                        expires_do_ms: lease.expires_do_ms,
                    })
                })
                .transpose()?,
            current_plan: stored_gc
                .current_plan
                .map(|plan| {
                    Ok::<ActiveGcPlan, Error>(ActiveGcPlan {
                        phase: plan.phase,
                        plan_digest: required_hex::<32>(&plan.plan_digest, "plan digest")?,
                        signer: required_hex::<32>(&plan.signer, "plan signer")?,
                        chain_seq: plan.chain_seq,
                        chain_parent: required_hex::<32>(&plan.chain_parent, "plan parent")?,
                        q_plan_digest: plan
                            .q_plan_digest
                            .as_deref()
                            .map(|value| required_hex::<32>(value, "Q plan digest"))
                            .transpose()?,
                    })
                })
                .transpose()?,
        };
        for (pin_id, (object_ids, expires_do_ms)) in stored_gc.restore_pins {
            let object_ids = object_ids
                .iter()
                .map(|value| required_hex::<16>(value, "restore pin object"))
                .collect::<Result<std::collections::BTreeSet<_>>>()?;
            state.restore_pins.insert(
                required_hex::<16>(&pin_id, "restore pin id")?,
                RestorePinRow {
                    object_ids,
                    expires_do_ms,
                },
            );
        }
        for (key, (intent, bytes, pin_hex, row_state, expires, upload_hex)) in reservations {
            let (publication, attempt) = key
                .split_once(':')
                .ok_or_else(|| Error::RustError("bad reservation key".into()))?;
            let pub_id = required_hex::<16>(publication, "reservation publication")?;
            let attempt = attempt
                .parse::<u32>()
                .map_err(|_| Error::RustError("bad reservation attempt".into()))?;
            let intent_digest = <[u8; 32]>::try_from(intent.as_slice())
                .map_err(|_| Error::RustError("bad reservation digest".into()))?;
            let pins = pin_hex
                .iter()
                .map(|value| required_hex::<16>(value, "reservation pin"))
                .collect::<Result<Vec<_>>>()?;
            let upload_ids = upload_hex
                .iter()
                .map(|value| required_hex::<16>(value, "reservation upload"))
                .collect::<Result<Vec<_>>>()?;
            state.reservations.insert(
                (pub_id, attempt),
                engram_core::cloud::gateway::ReservationRow {
                    pub_id,
                    attempt,
                    intent_digest,
                    bytes,
                    pins,
                    upload_ids,
                    state: row_state,
                    expires_do_ms: expires,
                },
            );
        }
        for (nonce, expires) in nonces {
            state
                .nonces
                .insert(required_hex::<24>(&nonce, "nonce")?, expires);
        }
        for (pseudonym, (object_id, hash, epoch, encoding)) in heads {
            state.heads.insert(
                required_hex::<16>(&pseudonym, "head pseudonym")?,
                (
                    <[u8; 16]>::try_from(object_id.as_slice())
                        .map_err(|_| Error::RustError("bad head object id".into()))?,
                    <[u8; 32]>::try_from(hash.as_slice())
                        .map_err(|_| Error::RustError("bad head hash".into()))?,
                    epoch,
                    encoding,
                ),
            );
        }
        let intents = stored_gc.journal_intents;
        for (pseudonym, rows) in intents {
            let pseudonym = required_hex::<16>(&pseudonym, "intent pseudonym")?;
            let rows = rows
                .into_iter()
                .map(|(seq, object_id, kind)| {
                    Ok((seq, required_hex::<16>(&object_id, "intent object")?, kind))
                })
                .collect::<Result<Vec<_>>>()?;
            state.journal_intents.insert(pseudonym, rows);
        }
        Ok(state)
    }

    async fn persist_state(&self, state: &GatewayState) -> Result<()> {
        let storage = self.state.storage();
        let stored_len: u64 = storage.get(KEY_CHAIN_LEN).await?.unwrap_or(0);
        for (index, record) in state.chain.iter().enumerate().skip(stored_len as usize) {
            storage.put(&format!("chain_{index}"), record).await?;
        }
        storage.put(KEY_CHAIN_LEN, state.chain.len() as u64).await?;
        let nonces: std::collections::BTreeMap<String, u64> = state
            .nonces
            .iter()
            .map(|(nonce, expires)| (hex(nonce), *expires))
            .collect();
        storage.put(KEY_NONCES, nonces).await?;
        let heads: std::collections::BTreeMap<String, (Vec<u8>, Vec<u8>, u32, u8)> = state
            .heads
            .iter()
            .map(|(pseudonym, (object_id, hash, epoch, encoding))| {
                (
                    hex(pseudonym),
                    (object_id.to_vec(), hash.to_vec(), *epoch, *encoding),
                )
            })
            .collect();
        storage.put(KEY_HEADS, heads).await?;
        storage
            .put(KEY_GENERATION, state.account_generation)
            .await?;
        let reservations: StoredReservations = state
            .reservations
            .iter()
            .map(|((publication, attempt), reservation)| {
                (
                    format!("{}:{attempt}", hex(publication)),
                    (
                        reservation.intent_digest.to_vec(),
                        reservation.bytes,
                        reservation.pins.iter().map(|id| hex(id)).collect(),
                        reservation.state,
                        reservation.expires_do_ms,
                        reservation.upload_ids.iter().map(|id| hex(id)).collect(),
                    ),
                )
            })
            .collect();
        storage.put(KEY_RESERVATIONS, reservations).await?;
        storage
            .put(KEY_QUOTA, (state.quota_bytes, state.used_bytes))
            .await?;
        let intents: StoredIntents = state
            .journal_intents
            .iter()
            .map(|(pseudonym, rows)| {
                (
                    hex(pseudonym),
                    rows.iter()
                        .map(|(seq, object_id, kind)| (*seq, hex(object_id), *kind))
                        .collect(),
                )
            })
            .collect();
        storage.put(KEY_INTENTS, intents).await?;
        storage.put(KEY_PURGING, state.purging).await?;
        match state.reseed_unconfirmed.as_ref() {
            Some(set) => {
                storage
                    .put(
                        KEY_RESEED_UNCONFIRMED,
                        set.iter()
                            .map(|pseudonym| hex(pseudonym))
                            .collect::<Vec<_>>(),
                    )
                    .await?;
            }
            None => {
                storage.delete(KEY_RESEED_UNCONFIRMED).await.ok();
            }
        }

        // Object rows, lifecycle state, queue tokens, and sweep state are
        // one value. A single DO-storage write is the atomic commit for a
        // whole bounded DeletePending batch.
        let objects = state
            .objects
            .iter()
            .map(|(object_id, row)| {
                let (state_tag, plan_digest, quarantined_at_ms) = match row.state {
                    ObjectState::UploadPending => (0, None, None),
                    ObjectState::Live => (1, None, None),
                    ObjectState::Quarantined {
                        plan_digest,
                        quarantined_at_ms,
                    } => (2, Some(hex(&plan_digest)), Some(quarantined_at_ms)),
                    ObjectState::DeletePending => (3, None, None),
                };
                (
                    hex(object_id),
                    StoredObject {
                        bytes: row.bytes,
                        pin_count: row.pin_count,
                        object_type: row.object_type,
                        upload_seq: row.upload_seq,
                        wire_b3: hex(&row.wire_b3),
                        state: state_tag,
                        plan_digest,
                        quarantined_at_ms,
                    },
                )
            })
            .collect();
        let upload_bindings = state
            .upload_bindings
            .iter()
            .map(|(object_id, binding)| {
                (
                    hex(object_id),
                    StoredUploadBinding {
                        pub_id: binding.pub_id.map(|id| hex(&id)),
                        attempt: binding.attempt,
                        object_type: binding.object_type,
                        bytes: binding.bytes,
                        wire_b3: hex(&binding.wire_b3),
                    },
                )
            })
            .collect();
        let pending_r2_delete = state
            .pending_r2_delete
            .iter()
            .map(|(object_id, entry)| {
                (
                    hex(object_id),
                    StoredDeleteEntry {
                        account_generation: entry.account_generation,
                        delete_token: hex(&entry.delete_token),
                        object_type: entry.object_type,
                        bytes: entry.bytes,
                        wire_b3: hex(&entry.wire_b3),
                    },
                )
            })
            .collect();
        let lease = state.sweep.lease.as_ref().map(|lease| StoredLease {
            lease_id: hex(&lease.lease_id),
            owner: hex(&lease.owner),
            sweep_epoch: lease.sweep_epoch,
            inventory_cutoff: lease.inventory_cutoff,
            expires_do_ms: lease.expires_do_ms,
        });
        let current_plan = state.sweep.current_plan.as_ref().map(|plan| StoredPlan {
            phase: plan.phase,
            plan_digest: hex(&plan.plan_digest),
            signer: hex(&plan.signer),
            chain_seq: plan.chain_seq,
            chain_parent: hex(&plan.chain_parent),
            q_plan_digest: plan.q_plan_digest.map(|digest| hex(&digest)),
        });
        let restore_pins = state
            .restore_pins
            .iter()
            .map(|(pin_id, pin)| {
                (
                    hex(pin_id),
                    (
                        pin.object_ids
                            .iter()
                            .map(|object_id| hex(object_id))
                            .collect(),
                        pin.expires_do_ms,
                    ),
                )
            })
            .collect();
        let gc_state = StoredGcState {
            chain_committed_at: state
                .chain_committed_at
                .iter()
                .map(|(seq, committed_at)| (seq.to_string(), *committed_at))
                .collect(),
            heads: state
                .heads
                .iter()
                .map(|(pseudonym, (object_id, hash, epoch, encoding))| {
                    (
                        hex(pseudonym),
                        (object_id.to_vec(), hash.to_vec(), *epoch, *encoding),
                    )
                })
                .collect(),
            account_generation: state.account_generation,
            reservations: state
                .reservations
                .iter()
                .map(|((publication, attempt), reservation)| {
                    (
                        format!("{}:{attempt}", hex(publication)),
                        (
                            reservation.intent_digest.to_vec(),
                            reservation.bytes,
                            reservation.pins.iter().map(|id| hex(id)).collect(),
                            reservation.state,
                            reservation.expires_do_ms,
                            reservation.upload_ids.iter().map(|id| hex(id)).collect(),
                        ),
                    )
                })
                .collect(),
            quota: (state.quota_bytes, state.used_bytes),
            journal_intents: state
                .journal_intents
                .iter()
                .map(|(pseudonym, rows)| {
                    (
                        hex(pseudonym),
                        rows.iter()
                            .map(|(seq, object_id, kind)| (*seq, hex(object_id), *kind))
                            .collect(),
                    )
                })
                .collect(),
            purging: state.purging,
            reseed_unconfirmed: state
                .reseed_unconfirmed
                .as_ref()
                .map(|set| set.iter().map(|pseudonym| hex(pseudonym)).collect()),
            objects,
            upload_bindings,
            upload_seq_hi: state.upload_seq_hi,
            retired_ids: state.retired_ids.iter().map(|id| hex(id)).collect(),
            pending_r2_delete,
            sweep_epoch: state.sweep.sweep_epoch,
            lease,
            current_plan,
            pin_generation: state.pin_generation,
            gc_protection_generation: state.gc_protection_generation,
            restore_pins,
            last_do_ms: state.last_do_ms,
            reseed_inventory_pending: state.reseed_inventory_pending,
        };
        storage.put(KEY_GC_STATE, gc_state).await?;
        storage.put(KEY_SCHEMA_VERSION, SCHEMA_VERSION).await?;
        Ok(())
    }

    async fn handle_op(
        &self,
        account: &str,
        body: &[u8],
        bootstrap: BootstrapAuthz,
    ) -> Result<Response> {
        // The GC-plan preimage is a non-storage R2 write, which OPENS
        // the DO input gate (input gates only fence storage I/O). It
        // must happen BEFORE the state load so that the load → process →
        // persist sequence below has no gate-opening await between the
        // snapshot and its commit — otherwise a concurrent RESTORE_PIN
        // (or rescue/head move) landing during this R2 write would be
        // clobbered by the stale-snapshot overwrite, and the pinned
        // object could be quarantined and deleted. The preimage is a
        // write-once, self-keyed (digest = BLAKE3 of the body) read-only
        // visibility artifact never consulted for authorization, so
        // writing it before the request is signature-checked is inert:
        // process() below still rejects an unauthorized or stale plan.
        if let Some((digest, plan_body)) = gc_plan_body(body)? {
            self.persist_plan_preimage(account, digest, plan_body)
                .await?;
        }
        let mut gateway = match Gateway::load(self.load_state().await?) {
            Ok(gateway) => gateway.with_bootstrap(bootstrap),
            Err(GatewayError::CorruptState) => {
                return Response::error("account state failed verification", 500)
            }
            Err(_) => return Response::error("gateway load failed", 500),
        };
        let now = Date::now().as_millis();
        match gateway.process(body, now) {
            Ok(ok) => {
                if matches!(ok, GatewayOk::Reseeded { .. }) {
                    // Persist the generation fence and reconstruction
                    // freeze before the first R2 await. A crash or a
                    // concurrent request can therefore never observe an
                    // unfenced, partially rebuilt account.
                    self.persist_state(&gateway.state).await?;
                    self.reconstruct_r2_inventory(account, &mut gateway).await?;
                }
                self.persist_state(&gateway.state).await?;
                let payload = match ok {
                    GatewayOk::GenesisCreated { head } => {
                        serde_json::json!({"ok":"genesis_created","head":hex(&head)})
                    }
                    GatewayOk::ControlAppended { head, seq } => {
                        serde_json::json!({"ok":"control_appended","head":hex(&head),"seq":seq})
                    }
                    GatewayOk::HeadCasOk => serde_json::json!({"ok":"head_cas"}),
                    GatewayOk::Reserved => serde_json::json!({"ok":"reserved"}),
                    GatewayOk::ReservationState(state) => {
                        serde_json::json!({"ok":"reservation_state","state":state})
                    }
                    GatewayOk::PinSet {
                        pin_id,
                        pin_generation,
                    } => {
                        serde_json::json!({"ok":"pin_set","pinId":hex(&pin_id),"pinGeneration":pin_generation})
                    }
                    GatewayOk::PinReleased { pin_generation } => {
                        serde_json::json!({"ok":"pin_released","pinGeneration":pin_generation})
                    }
                    GatewayOk::LeaseAcquired {
                        sweep_epoch,
                        inventory_cutoff,
                    } => {
                        serde_json::json!({"ok":"lease_acquired","sweepEpoch":sweep_epoch,"inventoryCutoff":inventory_cutoff})
                    }
                    GatewayOk::LeaseRenewed => serde_json::json!({"ok":"lease_renewed"}),
                    GatewayOk::LeaseReleased => serde_json::json!({"ok":"lease_released"}),
                    GatewayOk::Quarantined { count, plan_digest } => {
                        serde_json::json!({"ok":"quarantined","count":count,"planDigest":hex(&plan_digest),"peerAlert":true})
                    }
                    GatewayOk::DeletePending { count, plan_digest } => {
                        serde_json::json!({"ok":"delete_pending","count":count,"planDigest":hex(&plan_digest),"retry":"POST /account/<id>/gc-delete"})
                    }
                    GatewayOk::Unquarantined { count } => {
                        serde_json::json!({"ok":"unquarantined","count":count})
                    }
                    GatewayOk::IntentRegistered { intent_seq } => {
                        serde_json::json!({"ok":"intent_registered","intentSeq":intent_seq})
                    }
                    GatewayOk::Reseeded {
                        account_generation,
                        heads,
                    } => {
                        serde_json::json!({"ok":"reseeded","accountGeneration":account_generation,"heads":heads,"inventoryRebuilt":true})
                    }
                    GatewayOk::ReseedConfirmed { writes_open } => {
                        serde_json::json!({"ok":"reseed_confirmed","writesOpen":writes_open})
                    }
                    GatewayOk::PurgeAccepted => {
                        serde_json::json!({"ok":"purge_accepted","status":"run DELETE /account/<id>/purge to execute; state is queryable until deletion completes"})
                    }
                };
                Response::from_json(&payload)
            }
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        }
    }

    async fn handle_put_mutation(&self, request: &mut Request, finalize: bool) -> Result<Response> {
        let mutation: PutMutation = request.json().await?;
        let object_id = required_hex::<16>(&mutation.object_id, "object id")?;
        let binding = UploadBinding {
            pub_id: mutation
                .pub_id
                .as_deref()
                .map(|value| required_hex::<16>(value, "publication id"))
                .transpose()?,
            attempt: mutation.attempt,
            object_type: mutation.object_type,
            bytes: mutation.bytes,
            wire_b3: required_hex::<32>(&mutation.wire_b3, "wire digest")?,
        };
        let mut gateway = Gateway::load(self.load_state().await?)
            .map_err(|_| Error::RustError("gateway load failed".into()))?;
        // This path is client-facing (the object PUT), so gateway
        // rejections carry typed HTTP status (a write-once/binding
        // conflict is a 409, not an opaque 500).
        let payload = if finalize {
            match gateway.put_finalize(mutation.account_generation, object_id, &binding) {
                Ok(upload_seq) => serde_json::json!({"ok":"registered","uploadSeq":upload_seq}),
                Err(error) => {
                    let (message, status) = gateway_error(&error);
                    return Response::error(message, status);
                }
            }
        } else {
            match gateway.put_claim(
                mutation.account_generation,
                object_id,
                binding,
                mutation.now_do_ms,
            ) {
                Ok(result) => serde_json::json!({
                    "ok": match result {
                        PutClaimOk::Claimed => "claimed",
                        PutClaimOk::RetryPending => "retry_pending",
                        PutClaimOk::AlreadyLive => "already_live",
                    }
                }),
                Err(error) => {
                    let (message, status) = gateway_error(&error);
                    return Response::error(message, status);
                }
            }
        };
        self.persist_state(&gateway.state).await?;
        Response::from_json(&payload)
    }

    async fn handle_delete_mutation(
        &self,
        request: &mut Request,
        confirm: bool,
    ) -> Result<Response> {
        let mutation: DeleteMutation = request.json().await?;
        let object_id = required_hex::<16>(&mutation.object_id, "object id")?;
        let entry = DeleteQueueEntry {
            account_generation: mutation.account_generation,
            delete_token: required_hex::<16>(&mutation.delete_token, "delete token")?,
            object_type: mutation.object_type,
            bytes: mutation.bytes,
            wire_b3: required_hex::<32>(&mutation.wire_b3, "wire digest")?,
        };
        let mut gateway = Gateway::load(self.load_state().await?)
            .map_err(|_| Error::RustError("gateway load failed".into()))?;
        let payload = if confirm {
            let result = gateway
                .confirm_r2_delete(mutation.account_generation, object_id, &entry)
                .map_err(internal_gateway_error)?;
            self.persist_state(&gateway.state).await?;
            match result {
                DeleteConfirmOk::Retired { freed_bytes } => {
                    serde_json::json!({"ok":"retired","freedBytes":freed_bytes})
                }
                DeleteConfirmOk::AlreadyRetired => serde_json::json!({"ok":"already_retired"}),
            }
        } else {
            gateway
                .validate_delete_token(mutation.account_generation, object_id, &entry)
                .map_err(internal_gateway_error)?;
            serde_json::json!({"ok":"validated"})
        };
        Response::from_json(&payload)
    }

    async fn persist_plan_preimage(
        &self,
        account: &str,
        digest: [u8; 32],
        body: &[u8],
    ) -> Result<()> {
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let key = format!("{account}/gc-plan/{}", hex(&digest));
        if let Some(existing) = bucket.get(&key).execute().await? {
            let existing = existing
                .body()
                .ok_or_else(|| Error::RustError("GC plan object has no body".into()))?
                .bytes()
                .await?;
            if existing != body {
                return Err(Error::RustError(
                    "GC plan key already bound differently".into(),
                ));
            }
            return Ok(());
        }
        let written = bucket
            .put(&key, body.to_vec())
            .only_if(Conditional {
                etag_does_not_match: Some("*".to_string()),
                ..Default::default()
            })
            .custom_metadata([
                ("plan_digest".to_string(), hex(&digest)),
                (
                    "wire_b3".to_string(),
                    blake3::hash(body).to_hex().to_string(),
                ),
            ])
            .execute()
            .await?;
        if written.is_none() {
            let existing = bucket
                .get(&key)
                .execute()
                .await?
                .ok_or_else(|| {
                    Error::RustError("GC plan create race lost without an object".into())
                })?
                .body()
                .ok_or_else(|| Error::RustError("GC plan object has no body".into()))?
                .bytes()
                .await?;
            if existing != body {
                return Err(Error::RustError(
                    "GC plan key already bound differently".into(),
                ));
            }
        }
        Ok(())
    }

    async fn reconstruct_r2_inventory(&self, account: &str, gateway: &mut Gateway) -> Result<()> {
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let prefix = format!("{account}/");
        let mut all_keys = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut request = bucket.list().prefix(prefix.clone());
            if let Some(value) = cursor.as_deref() {
                request = request.cursor(value.to_string());
            }
            let page = request.execute().await?;
            all_keys.extend(page.objects().iter().map(|object| object.key().to_string()));
            if !page.truncated() {
                break;
            }
            cursor = page.cursor();
            if cursor.is_none() {
                return Err(Error::RustError(
                    "R2 returned a truncated inventory page without a cursor".into(),
                ));
            }
        }
        let mut object_keys: Vec<String> = all_keys
            .iter()
            .filter(|key| {
                key.strip_prefix(&prefix).is_some_and(|suffix| {
                    suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            })
            .cloned()
            .collect();
        object_keys.sort();
        let generation = gateway.state.account_generation;
        let account_id = required_hex::<16>(account, "account id")?;
        let object_ids: std::collections::BTreeSet<[u8; 16]> = object_keys
            .iter()
            .map(|key| {
                required_hex::<16>(
                    key.strip_prefix(&prefix).unwrap_or_default(),
                    "inventory object id",
                )
            })
            .collect::<Result<_>>()?;
        let mut sequence = 0u64;
        let mut used_bytes = 0u64;
        for key in object_keys {
            let object_id = required_hex::<16>(
                key.strip_prefix(&prefix).unwrap_or_default(),
                "inventory object id",
            )?;
            let bytes = bucket
                .get(&key)
                .execute()
                .await?
                .ok_or_else(|| Error::RustError("R2 inventory object disappeared".into()))?
                .body()
                .ok_or_else(|| Error::RustError("R2 inventory object has no body".into()))?
                .bytes()
                .await?;
            // Reparse the public header rather than trusting metadata.
            // The prior lifecycle (Live/Q/DeletePending), however, is
            // not carried by the ciphertext. Fence the row as protected
            // unknown instead of guessing Live and silently making an
            // interrupted quarantine eligible after DO loss.
            engram_core::envelope::parse_header(&bytes)
                .map_err(|_| Error::RustError("R2 inventory header is malformed".into()))?;
            let object_type = None;
            sequence = sequence
                .checked_add(1)
                .ok_or_else(|| Error::RustError("upload sequence exhausted".into()))?;
            used_bytes = used_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| Error::RustError("quota accounting overflow".into()))?;
            gateway
                .reseed_register_object(
                    generation,
                    object_id,
                    object_type,
                    bytes.len() as u64,
                    *blake3::hash(&bytes).as_bytes(),
                    sequence,
                )
                .map_err(internal_gateway_error)?;
        }
        // A committed D-plan is durable outside the DO. If one of its
        // candidates is already absent from R2, retain its id forever
        // even when the callback was the cut point that lost the DO.
        // Present candidates stay protected-unknown: old-generation
        // delete authority is deliberately not reconstructed.
        let old_generation = generation.saturating_sub(1);
        let plan_prefix = format!("{account}/gc-plan/");
        for object_key in &all_keys {
            let Some(digest_hex) = object_key.strip_prefix(&plan_prefix) else {
                continue;
            };
            let expected_digest = required_hex::<32>(digest_hex, "plan object digest")?;
            let body = bucket
                .get(object_key)
                .execute()
                .await?
                .ok_or_else(|| Error::RustError("R2 plan object disappeared".into()))?
                .body()
                .ok_or_else(|| Error::RustError("R2 plan object has no body".into()))?
                .bytes()
                .await?;
            let plan = engram_core::cloud::gateway::GcPlan::from_body(&body)
                .map_err(internal_gateway_error)?;
            let Some(record_wire) = gateway.state.chain.get(plan.chain_seq as usize) else {
                continue;
            };
            let Some(record) = engram_core::control::record_from_bytes(record_wire) else {
                return Err(Error::RustError("reseed chain record malformed".into()));
            };
            let record_matches = record.seq == plan.chain_seq
                && record.parent == plan.chain_parent
                && matches!(
                    record.body,
                    engram_core::control::RecordBody::GcPlan { plan_digest, sweep_epoch, .. }
                        if plan_digest == expected_digest && sweep_epoch == plan.sweep_epoch
                )
                && plan.plan_digest == expected_digest
                && plan
                    .compute_digest(account_id, old_generation, record.signer_pubkey)
                    .is_ok_and(|digest| digest == expected_digest);
            if !record_matches || plan.phase != 2 {
                continue;
            }
            for candidate in plan.candidates {
                if !object_ids.contains(&candidate.object_id) {
                    gateway
                        .reseed_register_retired(generation, candidate.object_id)
                        .map_err(internal_gateway_error)?;
                }
            }
        }

        for object_key in &all_keys {
            let marker_prefix = format!("{account}/gc-retired/");
            if let Some(object_id) = object_key.strip_prefix(&marker_prefix) {
                gateway
                    .reseed_register_retired(
                        generation,
                        required_hex::<16>(object_id, "retired marker")?,
                    )
                    .map_err(internal_gateway_error)?;
            }
        }
        gateway.state.used_bytes = used_bytes;
        gateway
            .complete_reseed_inventory(generation)
            .map_err(internal_gateway_error)?;
        Ok(())
    }

    async fn execute_pending_deletes(&self, account: &str) -> Result<Response> {
        if account.len() != 32 || !account.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Response::error("malformed account id", 400);
        }
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let pending: Vec<([u8; 16], DeleteQueueEntry)> = self
            .load_state()
            .await?
            .pending_r2_delete
            .into_iter()
            .collect();
        let mut deleted = 0u64;
        for (object_id, entry) in pending {
            // Re-load and revalidate through the account's current
            // generation immediately before this exact-key delete.
            let gateway = Gateway::load(self.load_state().await?)
                .map_err(|_| Error::RustError("gateway load failed".into()))?;
            gateway
                .validate_delete_token(entry.account_generation, object_id, &entry)
                .map_err(internal_gateway_error)?;
            let key = format!("{account}/{}", hex(&object_id));
            if let Some(prefix_object) = bucket
                .get(&key)
                .range(Range::Prefix { length: 43 })
                .execute()
                .await?
            {
                let header_bytes = prefix_object
                    .body()
                    .ok_or_else(|| Error::RustError("R2 range read has no body".into()))?
                    .bytes()
                    .await?;
                let header = engram_core::envelope::parse_header(&header_bytes)
                    .map_err(|_| Error::RustError("delete header verification failed".into()))?;
                if header.object_type as u8 != entry.object_type {
                    return Err(Error::RustError("delete type binding mismatch".into()));
                }
                let full = bucket
                    .get(&key)
                    .execute()
                    .await?
                    .ok_or_else(|| Error::RustError("R2 object disappeared during verify".into()))?
                    .body()
                    .ok_or_else(|| Error::RustError("R2 object has no body".into()))?
                    .bytes()
                    .await?;
                if full.len() as u64 != entry.bytes
                    || *blake3::hash(&full).as_bytes() != entry.wire_b3
                {
                    return Err(Error::RustError("delete byte binding mismatch".into()));
                }
                // Verification performs R2 I/O, so re-read the DO state
                // once more immediately before exercising delete
                // authority. A reseed or rescue that won while bytes
                // were being hashed invalidates this exact token.
                let gateway = Gateway::load(self.load_state().await?)
                    .map_err(|_| Error::RustError("gateway load failed".into()))?;
                gateway
                    .validate_delete_token(entry.account_generation, object_id, &entry)
                    .map_err(internal_gateway_error)?;
                bucket.delete(&key).await?;
                deleted += 1;
            }
            // The marker survives DO loss between R2 delete and callback,
            // preserving permanent id retirement during reconstruction.
            let marker = format!("{account}/gc-retired/{}", hex(&object_id));
            bucket
                .put(&marker, entry.delete_token.to_vec())
                .only_if(Conditional {
                    etag_does_not_match: Some("*".to_string()),
                    ..Default::default()
                })
                .execute()
                .await?;
            let mut gateway = Gateway::load(self.load_state().await?)
                .map_err(|_| Error::RustError("gateway load failed".into()))?;
            gateway
                .confirm_r2_delete(entry.account_generation, object_id, &entry)
                .map_err(internal_gateway_error)?;
            self.persist_state(&gateway.state).await?;
        }
        Response::from_json(
            &serde_json::json!({"ok":"gc_delete_complete","objectsDeleted":deleted}),
        )
    }

    /// §2b upload authorization: does an OPEN reservation authorize a
    /// publication-class PUT of this object? Loads state, asks the pure
    /// gateway, answers {authorized: bool}. Read-only (no persist).
    async fn authorize_upload(&self, object_id_hex: &str) -> Result<Response> {
        let Some(oid) = hex_to_array::<16>(object_id_hex) else {
            return Response::error("bad object id", 400);
        };
        let gs = self.load_state().await?;
        let gateway = match Gateway::load(gs) {
            Ok(g) => g,
            Err(_) => return Response::error("gateway load failed", 500),
        };
        Response::from_json(&serde_json::json!({
            "authorized": gateway.is_upload_authorized(&oid)
        }))
    }

    /// §13 purge execution: DELETE every R2 object under the account
    /// prefix, then wipe DO storage. Retryable — a partial failure
    /// leaves `purging=true`, mutations stay fenced, and the next call
    /// resumes (R2 list is the ground truth, deletion is idempotent).
    /// Authorized by the purge flag itself: only ACCOUNT_PURGE_REQUEST
    /// (a signed op) sets it, so this route holds no extra authority.
    async fn execute_purge(&self, account: &str) -> Result<Response> {
        let storage = self.state.storage();
        if !self.load_state().await?.purging {
            return Response::error("account is not marked for purge", 412);
        }
        if account.len() != 32 || !account.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Response::error("malformed account id", 400);
        }
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let mut deleted = 0u64;
        loop {
            let listed = bucket
                .list()
                .prefix(format!("{account}/"))
                .execute()
                .await?;
            let objects = listed.objects();
            if objects.is_empty() {
                break;
            }
            for obj in &objects {
                bucket.delete(obj.key()).await?;
                deleted += 1;
            }
        }
        // Deletion completed: the flag is gone with the rest of the
        // state; a fresh GENESIS_CREATE can then re-create the account.
        storage.delete_all().await?;
        Response::from_json(&serde_json::json!({
            "ok": "purged",
            "objectsDeleted": deleted,
        }))
    }

    async fn read_inventory(&self, lease_hex: &str) -> Result<Response> {
        let lease_id = match hex_to_array::<16>(lease_hex) {
            Some(lease_id) => lease_id,
            None => return Response::error("lease must be 32 hex chars", 400),
        };
        let gateway = Gateway::load(self.load_state().await?)
            .map_err(|_| Error::RustError("gateway load failed".into()))?;
        let rows = gateway
            .inventory(lease_id)
            .map_err(internal_gateway_error)?
            .into_iter()
            .map(|(object_id, row)| {
                let lifecycle = match row.state {
                    ObjectState::UploadPending => "upload_pending",
                    ObjectState::Live => "live",
                    ObjectState::Quarantined { .. } => "quarantined",
                    ObjectState::DeletePending => "delete_pending",
                };
                serde_json::json!({
                    "objectId": hex(&object_id),
                    "objectType": row.object_type,
                    "uploadSeq": row.upload_seq,
                    "bytes": row.bytes,
                    "lifecycle": lifecycle,
                })
            })
            .collect::<Vec<_>>();
        Response::from_json(&serde_json::json!({"objects": rows}))
    }

    /// Read view: device heads (full CommitRef fields — a cold client
    /// starts traversal from here, gate-3 finding 7), the control
    /// chain's current head/seq (clients verify records themselves;
    /// this is the sync anchor), and quota. JWT-gated at the edge.
    async fn read_view(&self) -> Result<Response> {
        let gs = self.load_state().await?;
        let heads: std::collections::BTreeMap<String, serde_json::Value> = gs
            .heads
            .iter()
            .map(|(p, (o, h, epoch, enc))| {
                (
                    hex(p),
                    serde_json::json!({
                        "objectId": hex(o),
                        "commitHash": hex(h),
                        "keyEpoch": epoch,
                        "encodingId": enc,
                    }),
                )
            })
            .collect();
        // Chain entries are stored as raw wire records; decode the
        // tail for the head hash + seq (decode cannot fail here — the
        // gateway verified the chain on this same load).
        let control = gs.chain.last().and_then(|wire| {
            let r = engram_core::control::record_from_bytes(wire)?;
            Some(serde_json::json!({
                "head": hex(&engram_core::control::record_hash(&r)),
                "seq": r.seq,
            }))
        });
        let gateway =
            Gateway::load(gs).map_err(|_| Error::RustError("gateway load failed".into()))?;
        let plan_signers: std::collections::BTreeMap<[u8; 32], [u8; 32]> = gateway
            .state
            .chain
            .iter()
            .filter_map(|wire| {
                let record = engram_core::control::record_from_bytes(wire)?;
                match record.body {
                    engram_core::control::RecordBody::GcPlan { plan_digest, .. } => {
                        Some((plan_digest, record.signer_pubkey))
                    }
                    _ => None,
                }
            })
            .collect();
        let quarantines: Vec<serde_json::Value> = gateway
            .active_quarantines()
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "objectId": hex(&row.object_id),
                    "objectType": row.object_type,
                    "planDigest": hex(&row.plan_digest),
                    "planSigner": plan_signers.get(&row.plan_digest).map(|key| hex(key)),
                    "planPath": format!("/account/<account-id>/gc-plan/{}", hex(&row.plan_digest)),
                    "quarantinedAt": row.quarantined_at_ms,
                    "deleteNotBefore": row.delete_not_before_ms,
                    "lifecycle": row.lifecycle,
                })
            })
            .collect();
        let signer = gateway
            .state
            .sweep
            .current_plan
            .as_ref()
            .map(|plan| hex(&plan.signer));
        Response::from_json(&serde_json::json!({
            "chainLen": gateway.state.chain.len(),
            "control": control,
            "heads": heads,
            "generation": gateway.state.account_generation,
            "quotaBytes": gateway.state.quota_bytes,
            "usedBytes": gateway.state.used_bytes,
            "gcAlert": !quarantines.is_empty(),
            "gcPlanSigner": signer,
            "quarantines": quarantines,
            "pendingR2Deletes": gateway.state.pending_r2_delete.len(),
        }))
    }

    /// Serve the raw control chain from `seq` onward (wire records,
    /// length-prefixed). Plaintext by design (6.6): clients re-verify
    /// every record; the server cannot forge what it cannot sign. The
    /// chain is seq-ordered by construction, so `from_seq` is a skip.
    async fn read_chain(&self, from_seq: u64) -> Result<Response> {
        let gs = self.load_state().await?;
        let mut out = Vec::new();
        for wire in gs.chain.iter().skip(from_seq as usize) {
            out.extend_from_slice(&(wire.len() as u32).to_le_bytes());
            out.extend_from_slice(wire);
        }
        let mut response = Response::from_bytes(out)?;
        let quarantine_count = Gateway::load(gs)
            .map_err(|_| Error::RustError("gateway load failed".into()))?
            .active_quarantines()
            .len();
        response.headers_mut().set(
            "x-engram-gc-alert",
            if quarantine_count == 0 {
                "false"
            } else {
                "true"
            },
        )?;
        response
            .headers_mut()
            .set("x-engram-quarantine-count", &quarantine_count.to_string())?;
        Ok(response)
    }
}

fn gateway_error(e: &GatewayError) -> (String, u16) {
    match e {
        GatewayError::Malformed => ("malformed request".into(), 400),
        GatewayError::Req(_) => ("request verification failed".into(), 403),
        GatewayError::NonceReplayed => ("nonce replayed".into(), 409),
        GatewayError::Expired => ("envelope expired".into(), 401),
        GatewayError::Precondition(why @ "account is being purged") => ((*why).into(), 412),
        GatewayError::Precondition(why) => ((*why).into(), 409),
        GatewayError::NotImplemented(_) => ("operation not yet available".into(), 501),
        GatewayError::CorruptState => ("account state failed verification".into(), 500),
    }
}

fn gc_plan_body(body: &[u8]) -> Result<Option<([u8; 32], &[u8])>> {
    if body.len() < 4 {
        return Ok(None);
    }
    let request_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
    let request_wire = body
        .get(4..4 + request_len)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    let request = engram_core::signed_req::req_from_bytes(request_wire)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    if request.operation != engram_core::signed_req::Operation::GcPlanSubmit {
        return Ok(None);
    }
    let plan_body = body
        .get(4 + request_len..)
        .ok_or_else(|| Error::RustError("GC plan body missing".into()))?;
    let plan = engram_core::cloud::gateway::GcPlan::from_body(plan_body)
        .map_err(internal_gateway_error)?;
    Ok(Some((plan.plan_digest, plan_body)))
}

fn internal_gateway_error(error: GatewayError) -> Error {
    Error::RustError(format!("gateway rejected internal mutation: {error:?}"))
}

fn required_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    hex_to_array(value).ok_or_else(|| Error::RustError(format!("bad {label}")))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_to_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
