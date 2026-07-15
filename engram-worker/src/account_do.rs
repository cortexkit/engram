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
    BootstrapAuthz, Gateway, GatewayError, GatewayOk, GatewayState,
};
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
                let body = req.bytes().await?;
                self.handle_op(&body, bootstrap).await
            }
            (Method::Get, p) if p.contains("/authorize-upload/") => {
                // §2b: is this publication-class object authorized by an
                // open reservation? Path: /account/<id>/authorize-upload/<oid>.
                let oid = path.trim_matches('/').rsplit('/').next().unwrap_or_default();
                self.authorize_upload(oid).await
            }
            (Method::Get, p) if p.ends_with("/state") => self.read_view().await,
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
const KEY_OBJECTS: &str = "objects";
const KEY_QUOTA: &str = "quota";
const KEY_PINS: &str = "restore_pins";
const KEY_INTENTS: &str = "journal_intents";
const KEY_PURGING: &str = "purging";
const KEY_RESEED_UNCONFIRMED: &str = "reseed_unconfirmed";

/// Storage rows: pin generation → (hex root ids, expires_do_ms) and
/// hex pseudonym → [(seq, hex object id, kind)].
type StoredPins = std::collections::BTreeMap<String, (Vec<String>, u64)>;
type StoredIntents = std::collections::BTreeMap<String, Vec<(u64, String, u8)>>;

impl EngramAccountDo {
    async fn load_state(&self) -> Result<GatewayState> {
        let storage = self.state.storage();
        let chain_len: u64 = storage.get(KEY_CHAIN_LEN).await.ok().flatten().unwrap_or(0);
        let mut chain = Vec::with_capacity(chain_len as usize);
        for i in 0..chain_len {
            let rec: Vec<u8> = storage
                .get(&format!("chain_{i}"))
                .await
                .ok()
                .flatten()
                .ok_or_else(|| Error::RustError("chain record missing".into()))?;
            chain.push(rec);
        }
        let nonces: std::collections::BTreeMap<String, u64> =
            storage.get(KEY_NONCES).await.ok().flatten().unwrap_or_default();
        let heads: std::collections::BTreeMap<String, (Vec<u8>, Vec<u8>, u32, u8)> =
            storage.get(KEY_HEADS).await.ok().flatten().unwrap_or_default();
        let account_generation: u32 =
            storage.get(KEY_GENERATION).await.ok().flatten().unwrap_or(0);
        // (bytes, quarantined, pin_count) rows keyed by hex object id.
        let objects: std::collections::BTreeMap<String, (u64, bool, u32)> =
            storage.get(KEY_OBJECTS).await.ok().flatten().unwrap_or_default();
        // Serialized reservation rows keyed "hex_pub_id:attempt".
        let reservations: StoredReservations =
            storage.get(KEY_RESERVATIONS).await.ok().flatten().unwrap_or_default();
        // (quota_bytes, used_bytes); the quota default is the v1 free
        // tier until entitlements land (design §12.2).
        let (quota_bytes, used_bytes): (u64, u64) = storage
            .get(KEY_QUOTA)
            .await
            .ok()
            .flatten()
            .unwrap_or((10 << 30, 0));
        let purging: bool = storage.get(KEY_PURGING).await.ok().flatten().unwrap_or(false);
        // §12.4 REOPEN RULE: hex pseudonyms still awaiting post-reseed
        // confirmation. Absent key ⇒ None ⇒ writes open.
        let reseed_hex: Option<Vec<String>> =
            storage.get(KEY_RESEED_UNCONFIRMED).await.ok().flatten();
        let reseed_unconfirmed = reseed_hex.map(|v| {
            v.iter().filter_map(|h| hex_to_array::<16>(h)).collect::<std::collections::BTreeSet<_>>()
        });

        let mut gs = GatewayState {
            chain,
            account_generation,
            quota_bytes,
            used_bytes,
            purging,
            reseed_unconfirmed,
            ..Default::default()
        };
        for (hex_oid, row) in objects {
            if let Some(oid) = hex_to_array::<16>(&hex_oid) {
                gs.objects.insert(oid, row);
            }
        }
        for (key, (intent, bytes, pin_hex, st, exp, upload_hex)) in reservations {
            let Some((hex_pub, attempt_s)) = key.split_once(':') else { continue };
            let (Some(pub_id), Ok(attempt), Ok(intent_digest)) = (
                hex_to_array::<16>(hex_pub),
                attempt_s.parse::<u32>(),
                <[u8; 32]>::try_from(intent.as_slice()),
            ) else {
                continue;
            };
            let pins = pin_hex.iter().filter_map(|h| hex_to_array::<16>(h)).collect();
            let upload_ids = upload_hex.iter().filter_map(|h| hex_to_array::<16>(h)).collect();
            gs.reservations.insert(
                (pub_id, attempt),
                engram_core::cloud::gateway::ReservationRow {
                    pub_id,
                    attempt,
                    intent_digest,
                    bytes,
                    pins,
                    upload_ids,
                    state: st,
                    expires_do_ms: exp,
                },
            );
        }
        for (hex_nonce, exp) in nonces {
            if let Some(n) = hex_to_array::<24>(&hex_nonce) {
                gs.nonces.insert(n, exp);
            }
        }
        for (hex_pseudonym, (oid, hash, epoch, enc)) in heads {
            if let (Some(p), Ok(o), Ok(h)) = (
                hex_to_array::<16>(&hex_pseudonym),
                <[u8; 16]>::try_from(oid.as_slice()),
                <[u8; 32]>::try_from(hash.as_slice()),
            ) {
                gs.heads.insert(p, (o, h, epoch, enc));
            }
        }
        let pins: StoredPins = storage.get(KEY_PINS).await.ok().flatten().unwrap_or_default();
        for (gen_s, (roots_hex, exp)) in pins {
            let (Ok(generation), roots) = (
                gen_s.parse::<u64>(),
                roots_hex.iter().filter_map(|h| hex_to_array::<16>(h)).collect::<Vec<_>>(),
            ) else {
                continue;
            };
            gs.pin_generation = gs.pin_generation.max(generation);
            gs.restore_pins.insert(generation, (roots, exp));
        }
        let intents: StoredIntents =
            storage.get(KEY_INTENTS).await.ok().flatten().unwrap_or_default();
        for (hex_pseudonym, rows) in intents {
            let Some(p) = hex_to_array::<16>(&hex_pseudonym) else { continue };
            let chain: Vec<(u64, [u8; 16], u8)> = rows
                .into_iter()
                .filter_map(|(seq, oid_hex, kind)| {
                    hex_to_array::<16>(&oid_hex).map(|oid| (seq, oid, kind))
                })
                .collect();
            gs.journal_intents.insert(p, chain);
        }
        Ok(gs)
    }

    async fn persist_state(&self, gs: &GatewayState) -> Result<()> {
        let storage = self.state.storage();
        // Records are immutable once appended: write only the tail.
        let stored_len: u64 = storage.get(KEY_CHAIN_LEN).await.ok().flatten().unwrap_or(0);
        for (i, rec) in gs.chain.iter().enumerate().skip(stored_len as usize) {
            storage.put(&format!("chain_{i}"), rec).await?;
        }
        storage.put(KEY_CHAIN_LEN, gs.chain.len() as u64).await?;

        let nonces: std::collections::BTreeMap<String, u64> = gs
            .nonces
            .iter()
            .map(|(n, exp)| (hex(n), *exp))
            .collect();
        storage.put(KEY_NONCES, nonces).await?;
        let heads: std::collections::BTreeMap<String, (Vec<u8>, Vec<u8>, u32, u8)> = gs
            .heads
            .iter()
            .map(|(p, (o, h, e, enc))| (hex(p), (o.to_vec(), h.to_vec(), *e, *enc)))
            .collect();
        storage.put(KEY_HEADS, heads).await?;
        storage.put(KEY_GENERATION, gs.account_generation).await?;
        let objects: std::collections::BTreeMap<String, (u64, bool, u32)> =
            gs.objects.iter().map(|(o, row)| (hex(o), *row)).collect();
        storage.put(KEY_OBJECTS, objects).await?;
        let reservations: StoredReservations =
            gs.reservations
                .iter()
                .map(|((p, a), r)| {
                    (
                        format!("{}:{}", hex(p), a),
                        (
                            r.intent_digest.to_vec(),
                            r.bytes,
                            r.pins.iter().map(|x| hex(x)).collect(),
                            r.state,
                            r.expires_do_ms,
                            r.upload_ids.iter().map(|x| hex(x)).collect(),
                        ),
                    )
                })
                .collect();
        storage.put(KEY_RESERVATIONS, reservations).await?;
        storage.put(KEY_QUOTA, (gs.quota_bytes, gs.used_bytes)).await?;
        let pins: StoredPins = gs
            .restore_pins
            .iter()
            .map(|(generation, (roots, exp))| {
                (generation.to_string(), (roots.iter().map(|r| hex(r)).collect(), *exp))
            })
            .collect();
        storage.put(KEY_PINS, pins).await?;
        let intents: StoredIntents = gs
            .journal_intents
            .iter()
            .map(|(p, chain)| {
                (
                    hex(p),
                    chain.iter().map(|(seq, oid, kind)| (*seq, hex(oid), *kind)).collect(),
                )
            })
            .collect();
        storage.put(KEY_INTENTS, intents).await?;
        storage.put(KEY_PURGING, gs.purging).await?;
        // Store the frozen set only when frozen; DELETE the key when
        // open (a None/null put is invalid on Cloudflare DO storage).
        match gs.reseed_unconfirmed.as_ref() {
            Some(set) => {
                let hexed: Vec<String> = set.iter().map(|p| hex(p)).collect();
                storage.put(KEY_RESEED_UNCONFIRMED, hexed).await?;
            }
            None => {
                storage.delete(KEY_RESEED_UNCONFIRMED).await.ok();
            }
        }
        Ok(())
    }

    /// One signed mutating request (design §2A, engram-design-v3.md):
    /// load → verify-on-load → process → persist → respond. Any error
    /// leaves storage untouched.
    async fn handle_op(
        &self,
        body: &[u8],
        bootstrap: BootstrapAuthz,
    ) -> Result<Response> {
        let gs = self.load_state().await?;
        let mut gateway = match Gateway::load(gs) {
            Ok(g) => g.with_bootstrap(bootstrap),
            Err(GatewayError::CorruptState) => {
                // Refuse to serve corrupt state — loud, never a guess.
                return Response::error("account state failed verification", 500);
            }
            Err(_) => return Response::error("gateway load failed", 500),
        };
        let now = Date::now().as_millis();
        match gateway.process(body, now) {
            Ok(ok) => {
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
                    GatewayOk::ObjectCommitted => serde_json::json!({"ok":"object_committed"}),
                    GatewayOk::ReservationState(s) => {
                        serde_json::json!({"ok":"reservation_state","state":s})
                    }
                    GatewayOk::PinSet { pin_generation } => {
                        serde_json::json!({"ok":"pin_set","pinGeneration":pin_generation})
                    }
                    GatewayOk::Quarantined { count } => {
                        serde_json::json!({"ok":"quarantined","count":count})
                    }
                    GatewayOk::Deleted { count, freed_bytes } => {
                        serde_json::json!({"ok":"deleted","count":count,"freedBytes":freed_bytes})
                    }
                    GatewayOk::Unquarantined { count } => {
                        serde_json::json!({"ok":"unquarantined","count":count})
                    }
                    GatewayOk::IntentRegistered { intent_seq } => {
                        serde_json::json!({"ok":"intent_registered","intentSeq":intent_seq})
                    }
                    GatewayOk::Reseeded { account_generation, heads } => {
                        serde_json::json!({"ok":"reseeded","accountGeneration":account_generation,"heads":heads})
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
            Err(e) => {
                let (msg, code) = gateway_error(&e);
                Response::error(msg, code)
            }
        }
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
        let purging: bool = storage.get(KEY_PURGING).await.ok().flatten().unwrap_or(false);
        if !purging {
            return Response::error("account is not marked for purge", 412);
        }
        if account.len() != 32 || !account.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Response::error("malformed account id", 400);
        }
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let mut deleted = 0u64;
        loop {
            let listed = bucket.list().prefix(format!("{account}/")).execute().await?;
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
        Response::from_json(&serde_json::json!({
            "chainLen": gs.chain.len(),
            "control": control,
            "heads": heads,
            "generation": gs.account_generation,
            "quotaBytes": gs.quota_bytes,
            "usedBytes": gs.used_bytes,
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
        Response::from_bytes(out)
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
