//! Caller-facing identity log, claims and opaque records. A claim-mutation receipt
//! records the mutation's outcome, not who holds the claim; ownership comes from
//! the verified claim state.
mod records;
use engram_core::agent_sync::{self as wire, *};
pub use records::LocalRecords;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const SERVICE_ID: &str = "agent-sync";
pub const METHODS: &[&str] = &[
    "identity_log.append",
    "identity_log.read",
    "claim.read",
    "claim.move",
    "claim.force",
    "record.read",
    "record.read_many",
    "record.cas",
];
pub const REFUSALS: &[&str] = &[
    "invalid_request",
    "caller_forbidden",
    "too_large",
    "key_unavailable",
    "decrypt_failed",
    "verify_failed",
    "not_member",
    "unavailable",
    "head_moved",
    "epoch_moved",
    "version_moved",
    "not_holder",
    "invalid_target",
    "id_reused",
    "control_head_stale",
];
pub type Result<T> = std::result::Result<T, Value>;
fn refusal(code: &str) -> Value {
    json!({"error":code})
}
use crate::hex_bytes as hex;
fn invalid() -> Value {
    refusal("invalid_request")
}
fn crypto(error: wire::Error) -> Value {
    match error {
        wire::Error::TooLarge { field, cap } => {
            json!({"error":"too_large","field":field,"cap":cap})
        }
        wire::Error::KeyUnavailable => refusal("key_unavailable"),
        wire::Error::DecryptFailed => refusal("decrypt_failed"),
        _ => refusal("verify_failed"),
    }
}
fn number(v: &Value, field: &str) -> Result<u64> {
    v[field].as_u64().ok_or_else(invalid)
}
fn text<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v[field].as_str().ok_or_else(invalid)
}
fn bytes(v: &Value, field: &str) -> Result<Vec<u8>> {
    let s = text(v, field)?;
    if !s
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid());
    }
    crate::hex_decode(s).ok_or_else(invalid)
}
fn id(v: &Value, field: &str) -> Result<[u8; 16]> {
    bytes(v, field)?.try_into().map_err(|_| invalid())
}
fn capped(v: &Value, field: &str, cap: usize) -> Result<Vec<u8>> {
    let b = bytes(v, field)?;
    if b.len() > cap {
        return Err(json!({"error":"too_large","field":field,"cap":cap}));
    }
    Ok(b)
}

/// Principals come only from the daemon's route binding, never from params.
const CLAIM_CALLERS: &[(&str, &str)] = &[
    ("agent:", "prefrontal-core"),
    ("role:connector_home", "plexus"),
];
pub fn admit(
    principal: Option<&subc_protocol::Principal>,
    scoped: bool,
    method: &str,
    subject: Option<&str>,
) -> bool {
    let Some(principal) = principal else {
        return false;
    };
    if method == "claim.read" {
        return true;
    }
    if scoped {
        return false;
    }
    let subc_protocol::Principal::Reserved { module_id } = principal else {
        return false;
    };
    let expected = if method.starts_with("identity_log.") || method.starts_with("record.") {
        Some("entorhinal")
    } else if matches!(method, "claim.move" | "claim.force") {
        subject.and_then(|s| {
            CLAIM_CALLERS.iter().find_map(|(pattern, principal)| {
                let matches = if pattern.ends_with(':') {
                    s.strip_prefix(pattern).is_some_and(|id| !id.is_empty())
                } else {
                    s == *pattern
                };
                matches.then_some(*principal)
            })
        })
    } else {
        None
    };
    expected == Some(module_id.as_str())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Ownership {
    Held {
        epoch: u64,
    },
    Released {
        epoch: u64,
    },
    ReleasePending {
        epoch: u64,
        request_id: [u8; 16],
    },
    #[default]
    NotHeld,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Record {
    ownership: Ownership,
    floor: u64,
    confirmed_at: Option<u64>,
    view: Option<Value>,
}
impl Record {
    fn held(&self) -> bool {
        matches!(self.ownership, Ownership::Held { .. })
    }
}

/// The one verdict a fence needs, derived here so no caller re-derives it:
/// an absent claim (epoch 0) has `held_here: false` too, so a caller keying on
/// `held_here` alone would stop every agent that was never claimed. A move this
/// machine has dispatched also reads as held elsewhere, which is the safe side.
fn mark_held_elsewhere(view: &mut Value) {
    let claimed = view["epoch"].as_u64().unwrap_or(0) >= 1;
    let here = view["held_here"].as_bool().unwrap_or(false);
    view["held_elsewhere"] = json!(claimed && !here);
}

/// A short lock protects local read/modify/durable-write, never a network call.
#[derive(Default)]
pub struct LocalClaims {
    lane: Mutex<()>,
    /// The account's control chain as last read from the cloud. Every read
    /// and claim verifies against the whole chain, which only ever grows, so
    /// each call fetches just the records past the cached tail.
    chain: ChainCache,
}

#[derive(Default)]
pub struct ChainCache(Mutex<Option<CachedChain>>);

struct CachedChain {
    account_id: [u8; 16],
    records: Vec<engram_core::control::ControlRecord>,
}

impl ChainCache {
    /// The account's whole chain: the cached prefix plus whatever `fetch_from`
    /// returns past it. A tail that does not extend the cached prefix (the
    /// cloud's chain diverged from what was cached) discards the cache and
    /// reads the chain from genesis, so the caller always verifies a chain the
    /// cloud served as one piece. The result is verified by the caller either
    /// way; the cache saves only the download.
    fn read(
        &self,
        account_id: [u8; 16],
        fetch_from: impl Fn(u64) -> Result<Vec<engram_core::control::ControlRecord>>,
    ) -> Result<Vec<engram_core::control::ControlRecord>> {
        use engram_core::control::record_hash;
        let mut cache = self.0.lock().map_err(|_| refusal("unavailable"))?;
        if let Some(cached) = cache
            .as_mut()
            .filter(|cached| cached.account_id == account_id)
        {
            let next_seq = cached.records.len() as u64;
            let tail = fetch_from(next_seq)?;
            let extends = tail.first().is_none_or(|first| {
                first.seq == next_seq
                    && cached
                        .records
                        .last()
                        .is_some_and(|last| first.parent == record_hash(last))
            });
            if extends {
                cached.records.extend(tail);
                return Ok(cached.records.clone());
            }
        }
        let records = fetch_from(0)?;
        *cache = Some(CachedChain {
            account_id,
            records: records.clone(),
        });
        Ok(records)
    }
}

/// The rosters one call needs, from a single replay of the control chain.
///
/// Verifying an envelope needs the whole chain verified plus the roster at
/// two heads (the persisted one and the one the envelope was signed under).
/// Doing each as its own replay cost three full replays per envelope, 384 for
/// a full identity-log page; this replays once and keeps only the heads asked
/// for.
struct VerifiedChain {
    account_id: [u8; 16],
    rosters: BTreeMap<[u8; 32], RosterAtHead>,
}

/// A head's sequence number and its device key → pseudonym roster.
type RosterAtHead = (u64, BTreeMap<[u8; 32], [u8; 16]>);

#[cfg(test)]
thread_local! { static CHAIN_REPLAYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

impl VerifiedChain {
    fn replay(
        chain: &[engram_core::control::ControlRecord],
        heads: &BTreeSet<[u8; 32]>,
    ) -> Result<Self> {
        #[cfg(test)]
        CHAIN_REPLAYS.with(|count| count.set(count.get() + 1));
        let mut fold = engram_core::control::RosterFold::default();
        let mut rosters = BTreeMap::new();
        for record in chain {
            fold.push(record).map_err(|_| refusal("verify_failed"))?;
            let state = fold.state();
            if heads.contains(&state.head) {
                rosters.insert(state.head, (state.head_seq, state.devices.clone()));
            }
        }
        let live = fold.finish().map_err(|_| refusal("verify_failed"))?;
        Ok(Self {
            account_id: live.account_id,
            rosters,
        })
    }
}
impl LocalClaims {
    fn path(root: &Path, row: &[u8; 32]) -> PathBuf {
        root.join("claims").join(format!("{}.json", hex(row)))
    }
    fn load(root: &Path, row: &[u8; 32]) -> Result<Record> {
        match std::fs::read(Self::path(root, row)) {
            Ok(data) => serde_json::from_slice(&data).map_err(|_| refusal("unavailable")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Record::default()),
            Err(_) => Err(refusal("unavailable")),
        }
    }
    fn update<T>(
        &self,
        root: &Path,
        row: &[u8; 32],
        epoch: u64,
        change: impl FnOnce(&mut Record) -> Result<T>,
    ) -> Result<T> {
        let _guard = self.lane.lock().map_err(|_| refusal("unavailable"))?;
        let mut record = Self::load(root, row)?;
        let result = change(&mut record)?;
        record.floor = record.floor.max(epoch);
        let path = Self::path(root, row);
        let dir = path.parent().ok_or_else(|| refusal("unavailable"))?;
        let persist = || -> std::io::Result<()> {
            use std::io::Write;
            // Every directory created on the way is owner-only, not just the
            // last one; the claim records name which device holds an agent.
            engram_core::private_fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
            // A fresh temporary name per write: a fixed one is shared by any
            // other writer of the same row, and one writer's rename would then
            // publish the other's half-written file.
            let mut nonce = [0u8; 8];
            getrandom::getrandom(&mut nonce)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            let temp = path.with_extension(format!("tmp-{}-{}", std::process::id(), hex(&nonce)));
            let written = (|| {
                let mut file = engram_core::private_fs::open_options()
                    .create_new(true)
                    .open(&temp)?;
                file.write_all(&serde_json::to_vec(&record)?)?;
                file.sync_all()?;
                std::fs::rename(&temp, &path)
            })();
            if written.is_err() {
                let _ = std::fs::remove_file(&temp);
            }
            written?;
            #[cfg(unix)]
            std::fs::File::open(dir)?.sync_all()?;
            Ok(())
        };
        persist().map_err(|_| refusal("unavailable"))?;
        Ok(result)
    }
    fn cached(&self, root: &Path, row: &[u8; 32]) -> Result<Value> {
        let _guard = self.lane.lock().map_err(|_| refusal("unavailable"))?;
        let record = Self::load(root, row)?;
        let mut view = record
            .view
            .clone()
            .unwrap_or(json!({"absent":true,"epoch":0}));
        view["held_here"] = json!(record.held());
        mark_held_elsewhere(&mut view);
        view["source"] = json!("cached");
        view["confirmed_at"] = json!(record.confirmed_at);
        Ok(view)
    }
    /// Mark a move away from this device as in flight, and return what the
    /// record held before, for `refused` to put back.
    fn pending(
        &self,
        root: &Path,
        row: &[u8; 32],
        epoch: u64,
        request_id: [u8; 16],
    ) -> Result<Ownership> {
        self.update(root, row, epoch, |r| {
            let previous = r.ownership.clone();
            // A stale attempt must not replace a newer unresolved release.
            if !matches!(r.ownership, Ownership::ReleasePending { epoch: n, .. } if n > epoch) {
                r.ownership = Ownership::ReleasePending { epoch, request_id };
            }
            Ok(previous)
        })
    }
    /// The cloud answered this move with a refusal, so it did not apply: put
    /// back what the record held before it, unless a later attempt has since
    /// replaced the pending mark. Left in place, the mark would read as "held
    /// elsewhere" for a claim this device still holds.
    fn refused(
        &self,
        root: &Path,
        row: &[u8; 32],
        request_id: [u8; 16],
        previous: Ownership,
    ) -> Result<()> {
        self.update(root, row, 0, |r| {
            if matches!(r.ownership, Ownership::ReleasePending { request_id: pending, .. } if pending == request_id)
            {
                r.ownership = previous;
            }
            Ok(())
        })
    }
    fn outcome(&self, root: &Path, row: &[u8; 32], epoch: u64, request_id: [u8; 16]) -> Result<()> {
        self.update(root,row,epoch,|r| {
            if !matches!(r.ownership, Ownership::ReleasePending { request_id: pending, .. } if pending != request_id) {
                r.ownership = Ownership::Released { epoch };
            }
            Ok(())
        })
    }
    fn confirmed(
        &self,
        root: &Path,
        row: &[u8; 32],
        epoch: u64,
        here: bool,
        mut view: Value,
    ) -> Result<Value> {
        self.update(root,row,epoch,|r| {
            if epoch < r.floor { return Err(refusal("verify_failed")); }
            let pending = matches!(r.ownership, Ownership::ReleasePending { epoch: n, .. } if epoch <= n && here);
            if !pending { r.ownership = if here { Ownership::Held { epoch } } else { Ownership::NotHeld }; }
            r.confirmed_at = Some(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs());
            view["held_here"] = json!(r.held());
            mark_held_elsewhere(&mut view);
            view["source"] = json!("cloud");
            view["confirmed_at"] = json!(r.confirmed_at);
            r.view = Some(view.clone());
            Ok(view)
        })
    }
}

pub trait Transport {
    fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Value>;
    fn chain(&self) -> Result<Vec<engram_core::control::ControlRecord>>;
    fn prepare(&self) -> Result<Option<crate::keystore::Keystore>> {
        Ok(None)
    }
    fn resync(&self) -> Result<crate::keystore::Keystore> {
        Err(refusal("unavailable"))
    }
}
pub struct Context<'a> {
    pub ks: &'a crate::keystore::Keystore,
    pub root: &'a Path,
    pub local: &'a LocalClaims,
    pub records: &'a LocalRecords,
}
impl Context<'_> {
    fn stable(&self) -> Result<StableKeys> {
        StableKeys::from_epoch_zero(self.ks.bmk_for_epoch(0).as_ref()).map_err(crypto)
    }
    fn common(&self) -> Result<CommonHeader> {
        let (epoch, _) = self
            .ks
            .write_key()
            .ok_or_else(|| refusal("key_unavailable"))?;
        Ok(CommonHeader {
            envelope_version: ENVELOPE_VERSION,
            account_id: self.ks.account_id,
            signer: ed25519_dalek::SigningKey::from_bytes(&self.ks.device_seed)
                .verifying_key()
                .to_bytes(),
            control_head: self.ks.control_head,
            control_seq: self.ks.control_seq,
            key_id: KeyId { epoch },
            nonce: fresh_nonce().map_err(|_| refusal("unavailable"))?,
        })
    }
    /// Verify an envelope against the account's control chain and return the
    /// pseudonym its signing key belonged to at the head it was signed under.
    /// The pseudonym is stable across device key rotation, unlike the key.
    fn verify(&self, envelope: &Envelope, chain: &VerifiedChain) -> Result<[u8; 16]> {
        let common = envelope.header.common();
        let anchor = chain
            .rosters
            .get(&self.ks.control_head)
            .ok_or_else(|| refusal("verify_failed"))?;
        let (signed_seq, signed_devices) = chain
            .rosters
            .get(&common.control_head)
            .ok_or_else(|| refusal("verify_failed"))?;
        let signer_pseudonym = match signed_devices.get(&common.signer) {
            Some(pseudonym)
                if chain.account_id == self.ks.account_id
                    && anchor.0 == self.ks.control_seq
                    && common.account_id == self.ks.account_id
                    && *signed_seq == common.control_seq =>
            {
                *pseudonym
            }
            _ => return Err(refusal("verify_failed")),
        };
        envelope.verify_signature().map_err(crypto)?;
        Ok(signer_pseudonym)
    }
    pub fn execute(
        &self,
        transport: &dyn Transport,
        method: &str,
        params: &Value,
    ) -> Result<Value> {
        match self.execute_once(transport, method, params) {
            Err(error) if error["error"] == "control_head_stale" => {
                let ks = transport.resync()?;
                Context {
                    ks: &ks,
                    root: self.root,
                    local: self.local,
                    records: self.records,
                }
                .execute_once(transport, method, params)
            }
            result => result,
        }
    }
    fn execute_once(
        &self,
        transport: &dyn Transport,
        method: &str,
        params: &Value,
    ) -> Result<Value> {
        self.execute_prepared(transport, method, params, false)
    }
    fn execute_prepared(
        &self,
        transport: &dyn Transport,
        method: &str,
        params: &Value,
        prepared: bool,
    ) -> Result<Value> {
        match method {
            "identity_log.append" => {
                let expected_head = number(params, "expected_head")?;
                let id = id(params, "entry_id")?;
                let entry = Entry {
                    kind: match text(&params["entry"], "kind")? {
                        "change" => EntryKind::Change,
                        "snapshot" => EntryKind::Snapshot,
                        _ => return Err(invalid()),
                    },
                    data: capped(&params["entry"], "data", limits::ENTRY_DATA_CAP).map_err(
                        |mut e| {
                            if e["error"] == "too_large" {
                                e["field"] = json!("entry.data");
                            }
                            e
                        },
                    )?,
                };
                let digest = self
                    .stable()?
                    .request_digest(&DigestRequest::Append {
                        id: &id,
                        signer: &self.ks.device_pseudonym,
                        expected_head,
                        entry: &entry,
                    })
                    .map_err(crypto)?;
                if !prepared {
                    if let Some(ks) = transport.prepare()? {
                        return Context {
                            ks: &ks,
                            root: self.root,
                            local: self.local,
                            records: self.records,
                        }
                        .execute_prepared(transport, method, params, true);
                    }
                }
                let envelope = seal_log(
                    Header::Log {
                        common: self.common()?,
                        entry_id: id,
                        position: expected_head.checked_add(1).ok_or_else(invalid)?,
                    },
                    &entry,
                    &self
                        .ks
                        .write_key()
                        .ok_or_else(|| refusal("key_unavailable"))?
                        .1,
                    &ed25519_dalek::SigningKey::from_bytes(&self.ks.device_seed),
                )
                .map_err(crypto)?;
                let reply = transport.request(
                    "identity-log/append",
                    Some(
                        MutationRequest {
                            request_id: id,
                            digest,
                            envelope,
                        }
                        .encode(),
                    ),
                )?;
                Ok(json!({"position":number(&reply,"position")?}))
            }
            "identity_log.read" => {
                let after = number(params, "after")?;
                let limit = number(params, "limit")?;
                if !(1..=limits::PAGE_ENTRIES_CAP as u64).contains(&limit) {
                    return Err(invalid());
                }
                let reply = transport
                    .request(&format!("identity-log?after={after}&limit={limit}"), None)?;
                let chain = transport.chain()?;
                let mut entries = Vec::new();
                let mut previous = after;
                let rows = reply["entries"].as_array().ok_or_else(invalid)?;
                if rows.len() > limit as usize {
                    return Err(refusal("verify_failed"));
                }
                let with_position = |position: u64| {
                    move |mut e: Value| {
                        e["position"] = json!(position);
                        e
                    }
                };
                // Decode every envelope first, so one chain replay can serve
                // the heads all of them were signed under. A row that fails
                // here still fails in its own turn below.
                let decoded = rows
                    .iter()
                    .map(|row| {
                        let position = number(row, "position")?;
                        let envelope = bytes(row, "envelope")
                            .and_then(|wire| Envelope::decode_log(&wire).map_err(crypto))
                            .map_err(with_position(position));
                        Ok((position, envelope))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let mut heads = BTreeSet::from([self.ks.control_head]);
                heads.extend(decoded.iter().filter_map(|(_, envelope)| {
                    envelope
                        .as_ref()
                        .ok()
                        .map(|envelope| envelope.header.common().control_head)
                }));
                let verified = VerifiedChain::replay(&chain, &heads);
                for (position, envelope) in decoded {
                    let decode = || -> Result<Value> {
                        let envelope = envelope?;
                        let verified = verified.as_ref().map_err(Clone::clone)?;
                        let signer_pseudonym = self.verify(&envelope, verified)?;
                        let Header::Log {
                            common,
                            entry_id,
                            position: signed,
                        } = &envelope.header
                        else {
                            return Err(refusal("verify_failed"));
                        };
                        if *signed != position
                            || position != previous.checked_add(1).ok_or_else(invalid)?
                        {
                            return Err(refusal("verify_failed"));
                        }
                        let entry =
                            open_log(&envelope, |e| self.ks.bmk_for_epoch(e)).map_err(crypto)?;
                        // `signed_by_self` lets a caller recognise its own
                        // entries without comparing device ids; `author` is
                        // the same rotation-stable pseudonym, for comparing
                        // two entries' authors for equality.
                        Ok(
                            json!({"position":position,"entry_id":hex(entry_id),"signer":hex(&common.signer),"author":hex(&signer_pseudonym),"signed_by_self":signer_pseudonym == self.ks.device_pseudonym,"key_id":{"family":"bmk","epoch":common.key_id.epoch},"envelope_version":common.envelope_version,
                            "kind":match entry.kind { EntryKind::Change => "change", EntryKind::Snapshot => "snapshot" },"entry":hex(&entry.data)}),
                        )
                    };
                    entries.push(decode().map_err(with_position(position))?);
                    previous = position;
                }
                let head = number(&reply, "head")?;
                if !entries.is_empty() && head < previous {
                    return Err(refusal("verify_failed"));
                }
                Ok(json!({"head":head,"entries":entries}))
            }
            "claim.read" | "claim.move" | "claim.force" => {
                let subject = Subject::parse(text(params, "subject")?).map_err(|_| invalid())?;
                let row_key = self.stable()?.row_key(&subject);
                let result = self.claim(transport, method, params, &row_key, prepared);
                result.map_err(|mut e| {
                    e["subject"] = json!(subject.as_str());
                    e
                })
            }
            "record.read" | "record.read_many" | "record.cas" => {
                self.record(transport, method, params, prepared)
            }
            _ => Err(invalid()),
        }
    }
    fn claim(
        &self,
        transport: &dyn Transport,
        method: &str,
        params: &Value,
        row_key: &[u8; 32],
        prepared: bool,
    ) -> Result<Value> {
        if method == "claim.read" {
            let reply = match transport.request(&format!("claim/{}", hex(row_key)), None) {
                Err(e) if e["error"] == "unavailable" => {
                    return self.local.cached(self.root, row_key)
                }
                other => other?,
            };
            let epoch = number(&reply, "epoch")?;
            if epoch == 0 {
                return self.local.confirmed(
                    self.root,
                    row_key,
                    0,
                    false,
                    json!({"absent":true,"epoch":0}),
                );
            }
            let envelope = Envelope::decode_claim(&bytes(&reply, "envelope")?).map_err(crypto)?;
            let chain = match transport.chain() {
                Err(e) if e["error"] == "unavailable" => {
                    return self.local.cached(self.root, row_key)
                }
                other => other?,
            };
            let common = envelope.header.common();
            let heads = BTreeSet::from([self.ks.control_head, common.control_head]);
            self.verify(&envelope, &VerifiedChain::replay(&chain, &heads)?)?;
            let Header::Claim {
                common,
                row_key: signed_row,
                kind,
                epoch: signed_epoch,
                holder,
            } = &envelope.header
            else {
                return Err(refusal("verify_failed"));
            };
            if signed_row != row_key || *signed_epoch != epoch {
                return Err(refusal("verify_failed"));
            }
            let payload = open_claim(&envelope, |e| self.ks.bmk_for_epoch(e)).map_err(crypto)?;
            let mut view = json!({"epoch":epoch,"holder":hex(holder),"signer":hex(&common.signer),"kind":match kind { ClaimKind::Move => "move", ClaimKind::Force => "force" },"cut":hex(&payload.cut),"key_id":{"family":"bmk","epoch":common.key_id.epoch}});
            if let Some(reason) = payload.reason {
                view["reason"] = json!(reason);
            }
            return self.local.confirmed(
                self.root,
                row_key,
                epoch,
                *holder == self.ks.device_pseudonym,
                view,
            );
        }
        let request_id = id(params, "request_id")?;
        // "self" names this member, so a caller taking a claim for itself never
        // has to learn, store or copy its own device pseudonym.
        let holder = if params["to_device"] == "self" {
            self.ks.device_pseudonym
        } else {
            id(params, "to_device")?
        };
        let expected_epoch = number(params, "expected_epoch")?;
        let kind = if method == "claim.move" {
            ClaimKind::Move
        } else {
            ClaimKind::Force
        };
        let cut = capped(params, "cut", limits::CUT_CAP)?;
        let reason = if kind == ClaimKind::Force {
            Some(text(params, "reason")?.to_owned())
        } else {
            None
        };
        let payload = ClaimPayload { cut, reason };
        let digest = self
            .stable()?
            .request_digest(&DigestRequest::Claim {
                id: &request_id,
                signer: &self.ks.device_pseudonym,
                expected_epoch,
                row_key,
                holder: &holder,
                kind,
                payload: &payload,
            })
            .map_err(crypto)?;
        if !prepared {
            if let Some(ks) = transport.prepare()? {
                return Context {
                    ks: &ks,
                    root: self.root,
                    local: self.local,
                    records: self.records,
                }
                .execute_prepared(transport, method, params, true);
            }
        }
        let envelope = seal_claim(
            Header::Claim {
                common: self.common()?,
                row_key: *row_key,
                kind,
                epoch: expected_epoch.checked_add(1).ok_or_else(invalid)?,
                holder,
            },
            &payload,
            &self
                .ks
                .write_key()
                .ok_or_else(|| refusal("key_unavailable"))?
                .1,
            &ed25519_dalek::SigningKey::from_bytes(&self.ks.device_seed),
        )
        .map_err(crypto)?;
        let previous = if kind == ClaimKind::Move && holder != self.ks.device_pseudonym {
            Some(
                self.local
                    .pending(self.root, row_key, expected_epoch, request_id)?,
            )
        } else {
            None
        };
        let reply = transport.request(
            "claim/change",
            Some(
                MutationRequest {
                    request_id,
                    digest,
                    envelope,
                }
                .encode(),
            ),
        );
        let reply = match (reply, previous) {
            // `unavailable` is the one answer that leaves the outcome unknown
            // (a lost reply), so only it keeps the pending mark; every other
            // refusal is the cloud's verdict that the move did not apply.
            (Err(error), Some(previous)) if error["error"] != "unavailable" => {
                self.local
                    .refused(self.root, row_key, request_id, previous)?;
                return Err(error);
            }
            (reply, _) => reply?,
        };
        let epoch = number(&reply, "epoch")?;
        self.local.outcome(self.root, row_key, epoch, request_id)?;
        Ok(json!({"epoch":epoch}))
    }
}

struct CloudTransport<'a> {
    params: &'a Value,
    ks: &'a crate::keystore::Keystore,
    kf: &'a crate::keystore::KeystoreFile,
    target: std::cell::OnceCell<crate::cloud::CloudTarget>,
    chain: &'a ChainCache,
}
impl CloudTransport<'_> {
    fn target(&self) -> Result<&crate::cloud::CloudTarget> {
        if self.target.get().is_none() {
            let target = crate::cloud_worker_target_or_reason(self.params, self.ks, Some(self.kf))
                .map_err(|_| refusal("unavailable"))?;
            self.target
                .set(target)
                .map_err(|_| refusal("unavailable"))?;
        }
        self.target.get().ok_or_else(|| refusal("unavailable"))
    }
}
fn cloud_error(error: crate::cloud::CloudError) -> Value {
    if let crate::cloud::CloudError::Rejected(_, body) = error {
        if let Ok(value) = serde_json::from_str::<Value>(&body) {
            if value["error"].as_str().is_some_and(|code| {
                REFUSALS.contains(&code) || matches!(code, "id_reused" | "not_found")
            }) {
                return value;
            }
        }
    }
    refusal("unavailable")
}
impl Transport for CloudTransport<'_> {
    fn prepare(&self) -> Result<Option<crate::keystore::Keystore>> {
        // Mutation fields are validated before reaching this hook, so invalid input
        // needs no network access. Token minting may sync and persist a newer control
        // head; reload it before signing the mutation's envelope.
        self.target()?;
        self.kf
            .load()
            .map_err(|_| refusal("unavailable"))?
            .map(Some)
            .ok_or_else(|| refusal("unavailable"))
    }
    fn resync(&self) -> Result<crate::keystore::Keystore> {
        let current = self
            .kf
            .load()
            .map_err(|_| refusal("unavailable"))?
            .ok_or_else(|| refusal("unavailable"))?;
        crate::sync_chain_settling(self.target()?, &current, self.kf, None)
            .map_err(|_| refusal("unavailable"))?;
        self.kf
            .load()
            .map_err(|_| refusal("unavailable"))?
            .ok_or_else(|| refusal("unavailable"))
    }
    fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Value> {
        self.target()?
            .agent_sync_request(self.ks.account_id, path, body)
            .map_err(cloud_error)
    }
    fn chain(&self) -> Result<Vec<engram_core::control::ControlRecord>> {
        self.chain.read(self.ks.account_id, |from_seq| {
            self.target()?
                .get_chain(&self.ks.account_id, from_seq)
                .map_err(cloud_error)?
                .iter()
                .map(|wire| {
                    engram_core::control::record_from_bytes(wire)
                        .ok_or_else(|| refusal("verify_failed"))
                })
                .collect()
        })
    }
}
pub fn execute(state: &crate::EngramState, method: &str, params: &Value) -> Result<Value> {
    let ks = state.enrollment().ok_or_else(|| refusal("unavailable"))?;
    let kf = state
        .keystore
        .as_ref()
        .ok_or_else(|| refusal("unavailable"))?;
    let transport = CloudTransport {
        params,
        ks: &ks,
        kf,
        target: std::cell::OnceCell::new(),
        chain: &state.agent_claims.chain,
    };
    Context {
        ks: &ks,
        root: &kf.data_dir(),
        local: &state.agent_claims,
        records: &state.agent_records,
    }
    .execute(&transport, method, params)
}

/// A cut is a manifest of session-stream ends. Verify its signer against the
/// device roster at its control head, the identity-log position it records,
/// then decrypt with its backup master key (BMK) epoch, the key version used to
/// encrypt the envelope.
/// Later revocation does not invalidate that historical roster or past cuts,
/// provided the key for that epoch is still available.
pub(crate) fn cut_read(state: &crate::EngramState, cut_id: [u8; 16]) -> Result<wire::CutBody> {
    cut_cloud(state, |context, transport| {
        context.read_cut(transport, cut_id)
    })
}

pub(crate) fn cut_write(
    state: &crate::EngramState,
    cut_id: [u8; 16],
    kind: wire::CutKind,
    items: &[engram_core::cut::CutItem],
    author: [u8; 16],
) -> Result<Value> {
    cut_cloud(state, |context, transport| {
        let envelope = wire::seal_cut(
            Header::Cut {
                common: context.common()?,
                cut_id,
                kind,
            },
            &wire::CutBody {
                author,
                items: items.to_vec(),
            },
            &context
                .ks
                .write_key()
                .ok_or_else(|| refusal("key_unavailable"))?
                .1,
            &ed25519_dalek::SigningKey::from_bytes(&context.ks.device_seed),
        )
        .map_err(crypto)?;
        let digest = if kind == wire::CutKind::Abort {
            [0; 32]
        } else {
            engram_core::cut::items_digest(items).map_err(|_| invalid())?
        };
        transport.request(
            &format!("cut/{}", hex(&cut_id)),
            Some(wire::CutRequest { digest, envelope }.encode()),
        )
    })
}

fn cut_cloud<T>(
    state: &crate::EngramState,
    operation: impl Fn(&Context<'_>, &dyn Transport) -> Result<T>,
) -> Result<T> {
    let ks = state.enrollment().ok_or_else(|| refusal("unavailable"))?;
    let kf = state
        .keystore
        .as_ref()
        .ok_or_else(|| refusal("unavailable"))?;
    let transport = CloudTransport {
        params: &Value::Null,
        ks: &ks,
        kf,
        target: std::cell::OnceCell::new(),
        chain: &state.agent_claims.chain,
    };
    let prepared = transport.prepare()?;
    let context = Context {
        ks: prepared.as_ref().unwrap_or(&ks),
        root: &kf.data_dir(),
        local: &state.agent_claims,
        records: &state.agent_records,
    };
    match operation(&context, &transport) {
        Err(error) if error["error"] == "control_head_stale" => {
            let fresh = transport.resync()?;
            operation(
                &Context {
                    ks: &fresh,
                    ..context
                },
                &transport,
            )
        }
        result => result,
    }
}

impl Context<'_> {
    fn read_cut(&self, transport: &dyn Transport, id: [u8; 16]) -> Result<wire::CutBody> {
        let reply = transport.request(&format!("cut/{}", hex(&id)), None)?;
        let envelope = wire::Envelope::decode_cut(&bytes(&reply, "envelope")?)
            .map_err(|_| refusal("verify_failed"))?;
        let chain = transport.chain()?;
        let heads = BTreeSet::from([self.ks.control_head, envelope.header.common().control_head]);
        let verified = VerifiedChain::replay(&chain, &heads)?;
        let signer = self.verify(&envelope, &verified)?;
        let body = wire::open_cut(&envelope, &id, |e| self.ks.bmk_for_epoch(e))
            .map_err(|_| refusal("verify_failed"))?;
        if !matches!(
            envelope.header,
            Header::Cut {
                kind: wire::CutKind::Manifest,
                ..
            }
        ) || body.author != signer
            || reply["digest"]
                != engram_core::cut::items_digest_hex(&body.items)
                    .map_err(|_| refusal("verify_failed"))?
        {
            return Err(refusal("verify_failed"));
        }
        Ok(body)
    }
}

#[derive(Clone)]
pub struct Binding {
    pub epoch: u32,
    pub principal: Option<subc_protocol::Principal>,
    pub scoped: bool,
    pub session_door: bool,
}
/// The service id is the only routing distinction from management.
pub fn is_target(target: &subc_protocol::RouteTarget) -> bool {
    let value = serde_json::to_value(target).unwrap_or(Value::Null);
    value["kind"] == "internal_service" && value["service_id"] == SERVICE_ID
}
/// Renders an internal refusal as subc's `ErrorBody`. Fields beyond the code
/// (`head` on `head_moved`, `field` and `cap` on `too_large`, ...) go under
/// `detail`: `ErrorBody` has no catch-all, so a client decoding it would
/// silently drop them at top level.
pub(crate) fn error_body(error: Value) -> Value {
    let mut fields = match error {
        Value::Object(fields) => fields,
        _ => Default::default(),
    };
    let code = match fields.remove("error") {
        Some(Value::String(code)) => code,
        _ => "unavailable".to_owned(),
    };
    let body = subc_protocol::ErrorBody {
        message: code.clone(),
        code,
        detail: (!fields.is_empty()).then_some(Value::Object(fields)),
    };
    serde_json::to_value(body).unwrap_or(Value::Null)
}

pub async fn serve(
    frame: subc_protocol::Frame,
    writer: &tokio::sync::mpsc::Sender<subc_protocol::Frame>,
    state: &std::sync::Arc<crate::EngramState>,
) -> std::result::Result<(), crate::ModuleError> {
    let binding = state
        .agent_routes
        .lock()
        .ok()
        .and_then(|routes| routes.get(&frame.header.channel).cloned());
    let request = serde_json::from_slice::<crate::ManagementRequest>(&frame.body).ok();
    let result = match (binding, request) {
        (Some(binding), Some(request))
            if binding.epoch == frame.header.epoch
                && METHODS.contains(&request.method.as_str())
                && admit(
                    binding.principal.as_ref(),
                    binding.scoped,
                    &request.method,
                    request.params["subject"].as_str(),
                ) =>
        {
            let state = std::sync::Arc::clone(state);
            tokio::task::spawn_blocking(move || execute(&state, &request.method, &request.params))
                .await
                .map_err(|e| crate::ModuleError::Message(e.to_string()))?
        }
        _ => Err(refusal("caller_forbidden")),
    };
    let (ty, body) = match result {
        Ok(value) => (subc_protocol::FrameType::Response, json!({"result":value})),
        Err(error) => (subc_protocol::FrameType::Error, error_body(error)),
    };
    let reply = subc_protocol::Frame::build_with_version(
        frame.header.ver,
        ty,
        frame.header.flags,
        frame.header.channel,
        frame.header.epoch,
        frame.header.corr,
        serde_json::to_vec(&body).map_err(crate::ModuleError::Json)?,
    )
    .map_err(|e| crate::ModuleError::Message(e.to_string()))?;
    crate::send(writer, reply).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::control::{record_hash, sign_record, ControlRecord, RecordBody};
    pub(super) struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "engram-agent-sync-{}-{}",
                std::process::id(),
                hex(&fresh_nonce().unwrap())
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        pub(super) fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    pub(super) struct Fixture {
        pub(super) dir: TempDir,
        pub(super) ks: crate::keystore::Keystore,
        pub(super) chain: Vec<ControlRecord>,
        pub(super) local: LocalClaims,
        pub(super) records: LocalRecords,
    }
    impl Fixture {
        pub(super) fn new() -> Self {
            let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
            let genesis = sign_record(
                [0; 32],
                0,
                &key,
                RecordBody::Genesis {
                    account_id: [1; 16],
                    keyset_id: [2; 16],
                    device_pseudonym: [3; 16],
                    recovery_authority_pubkey: ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                        .verifying_key()
                        .to_bytes(),
                    bmk_commitment: engram_core::control::bmk_commitment(&[2; 16], 0, &[5; 32]),
                    wrapper_locator: [6; 32],
                    ts: 1,
                },
            );
            let ks = crate::keystore::Keystore {
                account_id: [1; 16],
                keyset_id: [2; 16],
                device_pseudonym: [3; 16],
                device_seed: [4; 32],
                pending_device_seed: None,
                bmks: vec![(0, [5; 32])],
                wrapper_locator: [6; 32],
                control_head: record_hash(&genesis),
                control_seq: 0,
                account_generation: 0,
                cloud_quota_bytes: None,
                genesis_wire: vec![],
                wrapper_wire: vec![],
                roster_devices: vec![(key.verifying_key().to_bytes(), [3; 16])],
                cloud_purged: false,
                genesis_recovery_confirmed: true,
                unknown: Default::default(),
            };
            Self {
                dir: TempDir::new(),
                ks,
                chain: vec![genesis],
                local: LocalClaims::default(),
                records: LocalRecords::default(),
            }
        }
        pub(super) fn context(&self) -> Context<'_> {
            Context {
                ks: &self.ks,
                root: self.dir.path(),
                local: &self.local,
                records: &self.records,
            }
        }
        fn row(&self) -> [u8; 32] {
            self.context()
                .stable()
                .unwrap()
                .row_key(&Subject::parse("agent:test").unwrap())
        }
        pub(super) fn claim(&self, epoch: u64, holder: [u8; 16]) -> Value {
            let envelope = seal_claim(
                Header::Claim {
                    common: self.context().common().unwrap(),
                    row_key: self.row(),
                    kind: ClaimKind::Force,
                    epoch,
                    holder,
                },
                &ClaimPayload {
                    cut: vec![8],
                    reason: Some("take".into()),
                },
                &[5; 32],
                &ed25519_dalek::SigningKey::from_bytes(&[4; 32]),
            )
            .unwrap();
            json!({"epoch":epoch,"envelope":hex(&envelope.encode())})
        }
    }
    type RequestHook<'a> = dyn Fn(&str, Option<Vec<u8>>) -> Result<Value> + 'a;
    struct Stub<'a> {
        chain: &'a [ControlRecord],
        request: Box<RequestHook<'a>>,
    }
    impl Transport for Stub<'_> {
        fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Value> {
            (self.request)(path, body)
        }
        fn chain(&self) -> Result<Vec<ControlRecord>> {
            Ok(self.chain.to_vec())
        }
    }

    #[test]
    fn cut_read_verifies_id_roster_author_and_receipt_digest() {
        let f = Fixture::new();
        let id = [7; 16];
        let item = engram_core::cut::CutItem {
            session_ref: [8; 16],
            stream: "reserved:mc".into(),
            end_offset: 3,
            digest: [9; 32],
        };
        let body = wire::CutBody {
            author: f.ks.device_pseudonym,
            items: vec![item],
        };
        let encode = |body: &wire::CutBody, foreign: bool| {
            let mut common = f.context().common().unwrap();
            let signer = ed25519_dalek::SigningKey::from_bytes(if foreign {
                &[99; 32]
            } else {
                &f.ks.device_seed
            });
            common.signer = signer.verifying_key().to_bytes();
            let envelope = wire::seal_cut(
                Header::Cut {
                    common,
                    cut_id: id,
                    kind: wire::CutKind::Manifest,
                },
                body,
                &[5; 32],
                &signer,
            )
            .unwrap();
            json!({"envelope":hex(&envelope.encode()),"digest":engram_core::cut::items_digest_hex(&body.items).unwrap()})
        };
        let valid = encode(&body, false);
        let reader = |reply: Value, requested| {
            f.context().read_cut(
                &Stub {
                    chain: &f.chain,
                    request: Box::new(move |_, _| Ok(reply.clone())),
                },
                requested,
            )
        };
        assert_eq!(reader(valid.clone(), id).unwrap(), body);
        assert_eq!(
            reader(valid.clone(), [6; 16]).unwrap_err()["error"],
            "verify_failed"
        );
        assert_eq!(
            reader(encode(&body, true), id).unwrap_err()["error"],
            "verify_failed"
        );
        let mut forged_author = body.clone();
        forged_author.author = [88; 16];
        assert_eq!(
            reader(encode(&forged_author, false), id).unwrap_err()["error"],
            "verify_failed",
            "cut author must match its historical roster signer"
        );
        let mut bad_digest = valid;
        bad_digest["digest"] = json!("00".repeat(32));
        assert_eq!(
            reader(bad_digest, id).unwrap_err()["error"],
            "verify_failed",
            "receipt digest must match authenticated items"
        );
    }
    struct ResyncStub<'a> {
        inner: Stub<'a>,
        kf: crate::keystore::KeystoreFile,
        resyncs: std::cell::Cell<usize>,
    }
    impl Transport for ResyncStub<'_> {
        fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Value> {
            self.inner.request(path, body)
        }
        fn chain(&self) -> Result<Vec<ControlRecord>> {
            self.inner.chain()
        }
        fn resync(&self) -> Result<crate::keystore::Keystore> {
            self.resyncs.set(self.resyncs.get() + 1);
            self.kf.advance_control_root([8; 32], 1).unwrap();
            Ok(self.kf.load().unwrap().unwrap())
        }
    }
    #[test]
    fn stale_control_head_resyncs_and_rebuilds_once() {
        for method in ["identity_log.append", "claim.force", "claim.move"] {
            let f = Fixture::new();
            let kf = crate::keystore::KeystoreFile::new(f.dir.path());
            kf.store_recovered(&f.ks).unwrap();
            let calls = std::cell::Cell::new(0);
            let first_digest = std::cell::Cell::new([0; 32]);
            let transport = ResyncStub {
                kf,
                resyncs: std::cell::Cell::new(0),
                inner: Stub {
                    chain: &f.chain,
                    request: Box::new(|_, body| {
                        let request = MutationRequest::decode(
                            &body.unwrap(),
                            method != "identity_log.append",
                        )
                        .unwrap();
                        request.envelope.verify_signature().unwrap();
                        calls.set(calls.get() + 1);
                        if calls.get() == 1 {
                            assert_eq!(
                                request.envelope.header.common().control_head,
                                f.ks.control_head
                            );
                            first_digest.set(request.digest);
                            Err(refusal("control_head_stale"))
                        } else {
                            assert_eq!(request.envelope.header.common().control_head, [8; 32]);
                            assert_eq!(request.envelope.header.common().control_seq, 1);
                            assert_eq!(request.digest, first_digest.get());
                            Ok(json!({"position":1,"epoch":1}))
                        }
                    }),
                },
            };
            let params = if method == "identity_log.append" {
                json!({"expected_head":0,"entry_id":hex(&[9;16]),"entry":{"kind":"change","data":"07"}})
            } else {
                change(method, 0, 9, [2; 16])
            };
            assert!(f.context().execute(&transport, method, &params).is_ok());
            assert_eq!(calls.get(), 2);
            assert_eq!(transport.resyncs.get(), 1);
        }
    }
    #[test]
    fn token_mint_resync_is_used_before_sealing() {
        let f = Fixture::new();
        struct MintStub<'a>(&'a Fixture);
        impl Transport for MintStub<'_> {
            fn prepare(&self) -> Result<Option<crate::keystore::Keystore>> {
                let kf = crate::keystore::KeystoreFile::new(self.0.dir.path());
                kf.advance_control_root([8; 32], 1).unwrap();
                Ok(kf.load().unwrap())
            }
            fn request(&self, _: &str, body: Option<Vec<u8>>) -> Result<Value> {
                let request = MutationRequest::decode(&body.unwrap(), false).unwrap();
                assert_eq!(request.envelope.header.common().control_head, [8; 32]);
                assert_eq!(request.envelope.header.common().control_seq, 1);
                Ok(json!({"position":1}))
            }
            fn chain(&self) -> Result<Vec<ControlRecord>> {
                unreachable!()
            }
        }
        crate::keystore::KeystoreFile::new(f.dir.path())
            .store_recovered(&f.ks)
            .unwrap();
        let params = json!({"expected_head":0,"entry_id":hex(&[9;16]),"entry":{"kind":"change","data":"07"}});
        assert_eq!(
            f.context()
                .execute(&MintStub(&f), "identity_log.append", &params)
                .unwrap()["position"],
            1
        );
    }
    #[test]
    fn second_stale_control_head_is_surfaced() {
        let f = Fixture::new();
        let kf = crate::keystore::KeystoreFile::new(f.dir.path());
        kf.store_recovered(&f.ks).unwrap();
        let calls = std::cell::Cell::new(0);
        let transport = ResyncStub {
            kf,
            resyncs: std::cell::Cell::new(0),
            inner: Stub {
                chain: &f.chain,
                request: Box::new(|_, _| {
                    calls.set(calls.get() + 1);
                    Err(refusal("control_head_stale"))
                }),
            },
        };
        assert_eq!(
            f.context()
                .execute(
                    &transport,
                    "claim.force",
                    &change("claim.force", 0, 9, [2; 16])
                )
                .unwrap_err()["error"],
            "control_head_stale"
        );
        assert_eq!(calls.get(), 2);
        assert_eq!(transport.resyncs.get(), 1);
    }
    fn read() -> Value {
        json!({"subject":"agent:test"})
    }
    fn change(method: &str, expected_epoch: u64, request: u8, holder: [u8; 16]) -> Value {
        let mut p = json!({"subject":"agent:test","expected_epoch":expected_epoch,"request_id":hex(&[request;16]),"to_device":hex(&holder),"cut":"08"});
        if method == "claim.force" {
            p["reason"] = json!("take");
        }
        p
    }
    #[test]
    fn caller_check_uniform_policy() {
        let reserved = |name: &str| subc_protocol::Principal::Reserved {
            module_id: name.into(),
        };
        let direct: subc_protocol::Principal =
            serde_json::from_value(json!({"kind":"direct"})).unwrap();
        for method in METHODS {
            assert!(!admit(None, false, method, Some("agent:test")));
            assert_eq!(
                admit(Some(&direct), false, method, Some("agent:test")),
                *method == "claim.read"
            );
        }
        assert!(admit(
            Some(&reserved("entorhinal")),
            false,
            "identity_log.append",
            None
        ));
        assert!(!admit(
            Some(&reserved("prefrontal-core")),
            false,
            "identity_log.append",
            None
        ));
        assert!(admit(
            Some(&reserved("prefrontal-core")),
            false,
            "claim.move",
            Some("agent:test")
        ));
        assert!(!admit(
            Some(&reserved("entorhinal")),
            false,
            "claim.move",
            Some("agent:test")
        ));
        assert!(admit(
            Some(&reserved("plexus")),
            false,
            "claim.force",
            Some("role:connector_home")
        ));
        assert!(!admit(
            Some(&reserved("prefrontal-core")),
            false,
            "claim.force",
            Some("role:connector_home")
        ));
        assert!(!admit(
            Some(&reserved("entorhinal")),
            true,
            "identity_log.read",
            None
        ));
        assert!(admit(Some(&direct), true, "claim.read", None));
    }
    #[tokio::test]
    async fn direct_caller_cannot_append_or_move() {
        let state = std::sync::Arc::new(crate::EngramState::default());
        state.agent_routes.lock().unwrap().insert(
            9,
            Binding {
                session_door: false,
                epoch: 1,
                principal: Some(serde_json::from_value(json!({"kind":"direct"})).unwrap()),
                scoped: false,
            },
        );
        for method in ["identity_log.append", "claim.move"] {
            let frame = subc_protocol::Frame::build(
                subc_protocol::FrameType::Request,
                subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
                9,
                1,
                42,
                serde_json::to_vec(&json!({"method":method,"params":{"subject":"agent:test"}}))
                    .unwrap(),
            )
            .unwrap();
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            serve(frame, &tx, &state).await.unwrap();
            let reply = rx.try_recv().expect("direct caller receives a refusal");
            assert_eq!(reply.header.ty, subc_protocol::FrameType::Error);
            let error: subc_protocol::ErrorBody = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(
                error.code, "caller_forbidden",
                "direct {method} must stop at caller authorization"
            );
            assert!(
                rx.try_recv().is_err(),
                "refusal cannot also produce a result"
            );
        }
    }
    #[test]
    fn decoded_caps_before_network_io() {
        let f = Fixture::new();
        let stub = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| panic!("over-cap request reached network")),
        };
        let mut p = json!({"expected_head":0,"entry_id":hex(&[1;16]),"entry":{"kind":"snapshot","data":hex(&vec![7;limits::ENTRY_DATA_CAP+1])}});
        assert_eq!(
            f.context()
                .execute(&stub, "identity_log.append", &p)
                .unwrap_err()["error"],
            "too_large"
        );
        p = change("claim.force", 0, 1, [3; 16]);
        p["cut"] = json!(hex(&vec![0; limits::CUT_CAP + 1]));
        assert_eq!(
            f.context().execute(&stub, "claim.force", &p).unwrap_err()["error"],
            "too_large"
        );
        p["cut"] = json!("");
        p["reason"] = json!("x".repeat(limits::REASON_CAP + 1));
        assert_eq!(
            f.context().execute(&stub, "claim.force", &p).unwrap_err()["error"],
            "too_large"
        );
    }
    #[test]
    fn both_log_kinds_round_trip_at_decoded_cap() {
        let f = Fixture::new();
        for kind in ["change", "snapshot"] {
            let saved = std::cell::RefCell::new(None);
            let stub = Stub {
                chain: &f.chain,
                request: Box::new(|path, body| {
                    if path == "identity-log/append" {
                        let request = MutationRequest::decode(&body.unwrap(), false).unwrap();
                        *saved.borrow_mut() = Some(request.envelope);
                        Ok(json!({"position":1,"replayed":false}))
                    } else {
                        Ok(
                            json!({"head":1,"entries":[{"position":1,"envelope":hex(&saved.borrow().as_ref().unwrap().encode())}]}),
                        )
                    }
                }),
            };
            let data = hex(&vec![7; limits::ENTRY_DATA_CAP]);
            assert_eq!(f.context().execute(&stub,"identity_log.append",&json!({"expected_head":0,"entry_id":hex(&[1;16]),"entry":{"kind":kind,"data":data}})).unwrap(),json!({"position":1}));
            let result = f
                .context()
                .execute(&stub, "identity_log.read", &json!({"after":0,"limit":128}))
                .unwrap();
            assert_eq!(result["entries"][0]["kind"], kind);
            assert_eq!(result["entries"][0]["entry"], data);
            assert_eq!(result["entries"][0]["signed_by_self"], true);
        }
    }
    /// `signed_by_self` compares the pseudonym the roster binds to the
    /// entry's signing key with this device's pseudonym. A reader whose own
    /// pseudonym differs (another member) must see `false` for the same entry.
    #[test]
    fn signed_by_self_follows_the_roster_pseudonym() {
        let mut f = Fixture::new();
        let saved = std::cell::RefCell::new(None);
        let stub = Stub {
            chain: &f.chain.clone(),
            request: Box::new(|path, body| {
                if path == "identity-log/append" {
                    let request = MutationRequest::decode(&body.unwrap(), false).unwrap();
                    *saved.borrow_mut() = Some(request.envelope);
                    Ok(json!({"position":1,"replayed":false}))
                } else {
                    Ok(
                        json!({"head":1,"entries":[{"position":1,"envelope":hex(&saved.borrow().as_ref().unwrap().encode())}]}),
                    )
                }
            }),
        };
        let read = json!({"after":0,"limit":128});
        f.context()
            .execute(&stub,"identity_log.append",&json!({"expected_head":0,"entry_id":hex(&[1;16]),"entry":{"kind":"snapshot","data":"01"}}))
            .unwrap();
        let own = f
            .context()
            .execute(&stub, "identity_log.read", &read)
            .unwrap();
        assert_eq!(own["entries"][0]["signed_by_self"], true);
        assert_eq!(own["entries"][0]["author"], hex(&[3; 16]));
        f.ks.device_pseudonym = [8; 16];
        let other = f
            .context()
            .execute(&stub, "identity_log.read", &read)
            .unwrap();
        assert_eq!(other["entries"][0]["signed_by_self"], false);
        // The author is the entry's, not the reader's.
        assert_eq!(other["entries"][0]["author"], hex(&[3; 16]));
    }
    #[test]
    fn self_target_resolves_to_this_device_inside_engram() {
        let f = Fixture::new();
        let sent = std::cell::RefCell::new(Vec::new());
        let stub = Stub {
            chain: &f.chain,
            request: Box::new(|_, body| {
                let request = MutationRequest::decode(&body.unwrap(), true).unwrap();
                sent.borrow_mut().push(request.envelope);
                Ok(json!({"epoch":1,"replayed":false}))
            }),
        };
        // A bootstrap take carries no state, so its cut is empty.
        let mut p = change("claim.force", 0, 1, [9; 16]);
        p["to_device"] = json!("self");
        p["cut"] = json!("");
        f.context().execute(&stub, "claim.force", &p).unwrap();
        let holders: Vec<[u8; 16]> = sent
            .borrow()
            .iter()
            .map(|envelope| match &envelope.header {
                Header::Claim { holder, .. } => *holder,
                _ => panic!("claim change must carry a claim envelope"),
            })
            .collect();
        assert_eq!(holders, vec![f.ks.device_pseudonym]);
        // Only the exact literal is special; anything else must be a pseudonym.
        p["to_device"] = json!("SELF");
        assert_eq!(
            f.context().execute(&stub, "claim.force", &p).unwrap_err()["error"],
            "invalid_request"
        );
        assert_eq!(sent.borrow().len(), 1);
    }
    #[test]
    fn held_elsewhere_is_false_for_absent_and_here_true_only_when_another_holds() {
        let f = Fixture::new();
        let saved = std::cell::RefCell::new(None::<Envelope>);
        let stub = Stub {
            chain: &f.chain,
            request: Box::new(|path, body| {
                if path == "claim/change" {
                    let request = MutationRequest::decode(&body.unwrap(), true).unwrap();
                    let epoch = match &request.envelope.header {
                        Header::Claim { epoch, .. } => *epoch,
                        _ => unreachable!(),
                    };
                    *saved.borrow_mut() = Some(request.envelope);
                    Ok(json!({"epoch":epoch,"replayed":false}))
                } else {
                    Ok(match saved.borrow().as_ref() {
                        None => json!({"epoch":0}),
                        Some(envelope) => match &envelope.header {
                            Header::Claim { epoch, .. } => {
                                json!({"epoch":epoch,"envelope":hex(&envelope.encode())})
                            }
                            _ => unreachable!(),
                        },
                    })
                }
            }),
        };
        let read_flags = || {
            let v = f.context().execute(&stub, "claim.read", &read()).unwrap();
            (v["held_here"].clone(), v["held_elsewhere"].clone())
        };
        // Never claimed: not here, and not elsewhere either, so a fence continues.
        assert_eq!(read_flags(), (json!(false), json!(false)));
        f.context()
            .execute(&stub, "claim.force", &change("claim.force", 0, 1, [9; 16]))
            .unwrap();
        assert_eq!(read_flags(), (json!(false), json!(true)));
        let mut p = change("claim.force", 1, 2, [0; 16]);
        p["to_device"] = json!("self");
        f.context().execute(&stub, "claim.force", &p).unwrap();
        assert_eq!(read_flags(), (json!(true), json!(false)));
    }
    #[test]
    fn claim_caps_round_trip_and_row_binding_is_verified() {
        let f = Fixture::new();
        let saved = std::cell::RefCell::new(None);
        let stub = Stub {
            chain: &f.chain,
            request: Box::new(|path, body| {
                if path == "claim/change" {
                    let request = MutationRequest::decode(&body.unwrap(), true).unwrap();
                    *saved.borrow_mut() = Some(request.envelope);
                    Ok(json!({"epoch":1,"replayed":false}))
                } else {
                    Ok(
                        json!({"epoch":1,"envelope":hex(&saved.borrow().as_ref().unwrap().encode())}),
                    )
                }
            }),
        };
        let mut p = change("claim.force", 0, 1, [3; 16]);
        p["cut"] = json!(hex(&vec![7; limits::CUT_CAP]));
        p["reason"] = json!("x".repeat(limits::REASON_CAP));
        f.context().execute(&stub, "claim.force", &p).unwrap();
        assert_eq!(
            f.local.cached(f.dir.path(), &f.row()).unwrap()["held_here"],
            false
        );
        let result = f.context().execute(&stub, "claim.read", &read()).unwrap();
        assert_eq!(result["cut"], p["cut"]);
        assert_eq!(result["reason"], p["reason"]);
        assert_eq!(result["held_here"], true);
        let error = f
            .context()
            .execute(&stub, "claim.read", &json!({"subject":"agent:another"}))
            .unwrap_err();
        assert_eq!(error["error"], "verify_failed");
        assert_eq!(error["subject"], "agent:another");
        saved.borrow_mut().as_mut().unwrap().ciphertext[0] ^= 1;
        assert_eq!(
            f.context()
                .execute(&stub, "claim.read", &read())
                .unwrap_err()["error"],
            "verify_failed"
        );
    }
    #[test]
    fn cached_hold_after_confirmed_read() {
        let f = Fixture::new();
        let stub = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Ok(f.claim(1, [3; 16]))),
        };
        assert_eq!(
            f.context().execute(&stub, "claim.read", &read()).unwrap()["held_here"],
            true
        );
        let offline = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Err(refusal("unavailable"))),
        };
        let result = f
            .context()
            .execute(&offline, "claim.read", &read())
            .unwrap();
        assert_eq!(result["held_here"], true);
        assert_eq!(result["source"], "cached");
    }
    #[test]
    fn release_pending_in_flight_probe_and_restart() {
        let f = Fixture::new();
        let cloud = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Ok(f.claim(1, [3; 16]))),
        };
        f.context().execute(&cloud, "claim.read", &read()).unwrap();
        let in_flight = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| {
                // This probe runs inside send, before a reply or transport error exists.
                assert_eq!(
                    f.context().execute(&cloud, "claim.read", &read()).unwrap()["held_here"],
                    false
                );
                let restarted = LocalClaims::default();
                let context = Context {
                    ks: &f.ks,
                    root: f.dir.path(),
                    local: &restarted,
                    records: &f.records,
                };
                assert_eq!(
                    context.execute(&cloud, "claim.read", &read()).unwrap()["held_here"],
                    false
                );
                Err(refusal("unavailable"))
            }),
        };
        assert!(f
            .context()
            .execute(
                &in_flight,
                "claim.move",
                &change("claim.move", 1, 2, [9; 16])
            )
            .is_err());
        let retry = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Ok(json!({"epoch":2,"replayed":true}))),
        };
        f.context()
            .execute(&retry, "claim.move", &change("claim.move", 1, 2, [9; 16]))
            .unwrap();
        assert!(matches!(
            LocalClaims::load(f.dir.path(), &f.row()).unwrap().ownership,
            Ownership::Released { epoch: 2 }
        ));
    }
    /// A move the cloud refused did not apply, so the claim goes back to
    /// what it was rather than staying marked as moving away (which reads as
    /// held elsewhere). A lost reply is not a refusal and keeps the mark.
    #[test]
    fn a_refused_move_puts_the_claim_back() {
        let f = Fixture::new();
        let cloud = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Ok(f.claim(1, [3; 16]))),
        };
        f.context().execute(&cloud, "claim.read", &read()).unwrap();
        let refusing = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Err(refusal("not_holder"))),
        };
        assert_eq!(
            f.context()
                .execute(
                    &refusing,
                    "claim.move",
                    &change("claim.move", 1, 2, [9; 16])
                )
                .unwrap_err()["error"],
            "not_holder"
        );
        assert!(matches!(
            LocalClaims::load(f.dir.path(), &f.row()).unwrap().ownership,
            Ownership::Held { epoch: 1 }
        ));
        let offline = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Err(refusal("unavailable"))),
        };
        assert_eq!(
            f.context()
                .execute(&offline, "claim.read", &read())
                .unwrap()["held_here"],
            true
        );
    }

    /// Claim records and every directory created to hold them are
    /// owner-only, including parents that did not exist yet.
    #[cfg(unix)]
    #[test]
    fn claim_record_directories_are_private_from_the_first_one_created() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        let root = f.dir.path().join("fresh/data");
        let context = Context {
            ks: &f.ks,
            root: &root,
            local: &f.local,
            records: &f.records,
        };
        let cloud = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Ok(f.claim(1, [3; 16]))),
        };
        context.execute(&cloud, "claim.read", &read()).unwrap();
        for dir in [
            f.dir.path().join("fresh"),
            root.clone(),
            root.join("claims"),
        ] {
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                dir.display()
            );
        }
        let names: Vec<_> = std::fs::read_dir(root.join("claims"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            names.len(),
            1,
            "no temporary file is left behind: {names:?}"
        );
    }

    /// The cached chain is extended by its tail on each call, and a tail that
    /// does not continue it sends the read back to genesis.
    #[test]
    fn the_chain_cache_reads_only_the_tail_and_restarts_on_divergence() {
        let f = Fixture::new();
        let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
        let body = || RecordBody::RosterRevoke {
            revoked_pubkey: [7; 32],
            reason_class: 0,
            ts: 2,
        };
        let next = sign_record(record_hash(&f.chain[0]), 1, &key, body());
        let forked = sign_record([0xEE; 32], 1, &key, body());
        let cache = ChainCache::default();
        let asked = std::cell::RefCell::new(Vec::new());
        let serve = |records: Vec<ControlRecord>| {
            let asked = &asked;
            move |from: u64| {
                asked.borrow_mut().push(from);
                Ok(records[from as usize..].to_vec())
            }
        };
        let first = cache
            .read([1; 16], serve(vec![f.chain[0].clone()]))
            .unwrap();
        assert_eq!(first.len(), 1);
        let grown = cache
            .read([1; 16], serve(vec![f.chain[0].clone(), next.clone()]))
            .unwrap();
        assert_eq!(grown, vec![f.chain[0].clone(), next.clone()]);
        assert_eq!(*asked.borrow(), vec![0, 1]);
        // A record at the next sequence that does not name the cached head as
        // its parent: the cache is dropped and the chain read whole.
        asked.borrow_mut().clear();
        let mut diverged = vec![f.chain[0].clone(), next, forked.clone()];
        diverged[2] = sign_record([0xEE; 32], 2, &key, body());
        let reread = cache.read([1; 16], serve(diverged.clone())).unwrap();
        assert_eq!(reread, diverged);
        assert_eq!(*asked.borrow(), vec![2, 0]);
        // Another account never reuses the cache.
        asked.borrow_mut().clear();
        cache.read([2; 16], serve(vec![forked])).unwrap();
        assert_eq!(*asked.borrow(), vec![0]);
    }

    #[test]
    fn lost_reply_force_never_establishes_cached_hold() {
        let f = Fixture::new();
        let lost = Stub {
            chain: &f.chain,
            request: Box::new(|_, body| {
                assert!(body.is_some());
                Err(refusal("unavailable"))
            }),
        };
        assert!(f
            .context()
            .execute(&lost, "claim.force", &change("claim.force", 0, 1, [3; 16]))
            .is_err());
        let restarted = LocalClaims::default();
        let context = Context {
            ks: &f.ks,
            root: f.dir.path(),
            local: &restarted,
            records: &f.records,
        };
        let retry = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Ok(json!({"epoch":1,"replayed":true}))),
        };
        context
            .execute(&retry, "claim.force", &change("claim.force", 0, 1, [3; 16]))
            .unwrap();
        let offline = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Err(refusal("unavailable"))),
        };
        assert_eq!(
            context.execute(&offline, "claim.read", &read()).unwrap()["held_here"],
            false
        );
    }
    #[test]
    fn floor_kept_across_stale_writes_and_restart() {
        let f = Fixture::new();
        let receipt = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Ok(json!({"epoch":1,"replayed":true}))),
        };
        f.context()
            .execute(
                &receipt,
                "claim.force",
                &change("claim.force", 0, 1, [3; 16]),
            )
            .unwrap();
        let newer = Stub {
            chain: &f.chain,
            request: Box::new(|_, _| Ok(f.claim(2, [9; 16]))),
        };
        f.context().execute(&newer, "claim.read", &read()).unwrap();
        f.context()
            .execute(
                &receipt,
                "claim.force",
                &change("claim.force", 0, 1, [3; 16]),
            )
            .unwrap();
        for stale_move in [false, true] {
            if stale_move {
                let refused = Stub {
                    chain: &f.chain,
                    request: Box::new(|_, _| {
                        Err(json!({"error":"epoch_moved","epoch":2,"holder":hex(&[9;16])}))
                    }),
                };
                assert!(f
                    .context()
                    .execute(&refused, "claim.move", &change("claim.move", 1, 2, [9; 16]))
                    .is_err());
            }
            for response in [f.claim(1, [3; 16]), json!({"epoch":0})] {
                let stale = Stub {
                    chain: &f.chain,
                    request: Box::new(|_, _| Ok(response.clone())),
                };
                assert_eq!(
                    f.context()
                        .execute(&stale, "claim.read", &read())
                        .unwrap_err()["error"],
                    "verify_failed"
                );
                let restarted = LocalClaims::default();
                assert_eq!(
                    Context {
                        ks: &f.ks,
                        root: f.dir.path(),
                        local: &restarted,
                        records: &f.records,
                    }
                    .execute(&stale, "claim.read", &read())
                    .unwrap_err()["error"],
                    "verify_failed"
                );
            }
        }
    }
}

#[cfg(test)]
mod daemon_tests {
    use super::*;
    use std::{sync::Arc, time::Duration};
    use subc_protocol::{
        BindIdentity, Flags, Frame, FrameType, ModuleHelloBody, Priority, PROTOCOL_VERSION,
    };
    use subc_transport::{
        authenticate_client, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
        SCHEMA_VERSION,
    };
    use tokio::net::{TcpListener, TcpStream};
    async fn connect(path: &Path) -> TcpStream {
        let conn = connection_file::read(path).unwrap();
        let endpoint = &conn.endpoints[0];
        let mut stream = tokio::time::timeout(
            Duration::from_secs(30),
            TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
        )
        .await
        .expect("agent client connection must not hang")
        .unwrap();
        authenticate_client(&mut stream, &conn, Duration::from_secs(5))
            .await
            .unwrap();
        stream
    }
    async fn receive(stream: &mut TcpStream) -> Frame {
        tokio::time::timeout(Duration::from_secs(30), read_frame(stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }
    async fn rpc(
        stream: &mut TcpStream,
        channel: u16,
        epoch: u32,
        corr: u64,
        body: Value,
    ) -> Frame {
        tokio::time::timeout(Duration::from_secs(30), async {
            write_frame(
                stream,
                &Frame::build(
                    FrameType::Request,
                    Flags::new(false, Priority::Interactive, false),
                    channel,
                    epoch,
                    corr,
                    serde_json::to_vec(&body).unwrap(),
                )
                .unwrap(),
            )
            .await
            .unwrap();
            loop {
                let frame = receive(stream).await;
                if frame.header.corr == corr
                    && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
                {
                    return frame;
                }
            }
        })
        .await
        .expect("agent RPC never received its correlated reply")
    }
    async fn open(stream: &mut TcpStream, path: &Path, consumer: Option<Value>) -> (u16, u32) {
        let mut body = json!({"op":"route.open","target":{"kind":"internal_service","module_id":"engram","service_id":SERVICE_ID},"identity":BindIdentity::new(path,"agent-sync-test","direct")});
        if let Some(value) = consumer {
            body["consumer_identity"] = value;
        }
        let frame = rpc(stream, 0, 0, 2, body).await;
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "{}",
            String::from_utf8_lossy(&frame.body)
        );
        let value: Value = serde_json::from_slice(&frame.body).unwrap();
        (
            value["route_channel"].as_u64().unwrap() as u16,
            value["route_epoch"].as_u64().unwrap() as u32,
        )
    }
    async fn record_client_checks(
        stream: &mut TcpStream,
        channel: u16,
        epoch: u32,
        url: &str,
        module_id: &str,
    ) {
        let request = |method: &str, mut params: Value| {
            params["workerUrl"] = json!(url);
            json!({"method":method,"params":params})
        };
        let create = json!({"subject":"agent:test","expected_version":0,"write_id":hex(&[1;16]),"body":hex(b"first")});
        if module_id != "entorhinal" {
            for (i, method) in ["record.read", "record.read_many", "record.cas"]
                .iter()
                .enumerate()
            {
                let frame = rpc(
                    stream,
                    channel,
                    epoch,
                    30 + i as u64,
                    request(method, create.clone()),
                )
                .await;
                let body: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
                assert_eq!(body.code, "caller_forbidden");
            }
            return;
        }
        write_frame(
            stream,
            &Frame::build(
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                channel,
                epoch,
                10,
                serde_json::to_vec(&request("record.cas", create.clone())).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let frame = rpc(
            stream,
            channel,
            epoch,
            11,
            request("record.read", json!({"subject":"agent:test"})),
        )
        .await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(frame.header.ty, FrameType::Response, "{body}");
        assert_eq!(body["result"]["body"], hex(b"first"));
        assert_eq!(body["result"]["version"], 1);
        assert_eq!(body["result"]["author"], body["result"]["self_author"]);
        assert_eq!(body["result"]["stale"], false);
        let frame = rpc(stream,channel,epoch,12,request("record.cas",json!({"subject":"agent:test","expected_version":1,"write_id":hex(&[2;16]),"body":""}))).await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["result"]["version"], 2, "{body}");
        let frame = rpc(
            stream,
            channel,
            epoch,
            13,
            request("record.cas", create.clone()),
        )
        .await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["result"]["version"], 1, "{body}");
        let mut changed = create.clone();
        changed["body"] = json!(hex(b"changed"));
        let frame = rpc(stream, channel, epoch, 14, request("record.cas", changed)).await;
        let body: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body.code, "id_reused");
        let mut moved = create;
        moved["write_id"] = json!(hex(&[3; 16]));
        let frame = rpc(stream, channel, epoch, 15, request("record.cas", moved)).await;
        let body: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body.code, "version_moved");
        let detail = body.detail.unwrap();
        assert_eq!(detail["current_version"], 2);
        let frame = rpc(
            stream,
            channel,
            epoch,
            16,
            request(
                "record.read_many",
                json!({"subjects":["agent:test","absent"]}),
            ),
        )
        .await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["result"]["entries"][0]["version"], 2, "{body}");
        assert_eq!(body["result"]["entries"][0]["body"], "");
        assert_eq!(body["result"]["entries"][1]["absent"], true);
        assert_eq!(detail["author"], body["result"]["entries"][0]["author"]);
        assert_eq!(body["result"]["next"], Value::Null);
    }
    #[tokio::test]
    #[ignore = "subprocess entry point, exercised by real_daemon_reserved_and_direct_routes"]
    async fn reserved_client_child() {
        let path = PathBuf::from(std::env::var("AGENT_SYNC_TEST_CONNECTION").unwrap());
        let nonce = crate::StartupLaunchNonce::read().unwrap().unwrap();
        let mut stream = connect(&path).await;
        let module_id =
            std::env::var("AGENT_SYNC_TEST_MODULE").unwrap_or_else(|_| "entorhinal".into());
        let mut manifest = crate::manifest(&module_id);
        manifest.provenance.as_mut().unwrap().launch_nonce_source = Some(nonce.source.clone());
        let hello = ModuleHelloBody {
            manifest,
            protocol_ver: PROTOCOL_VERSION,
            control_ops: None,
            launch_nonce: Some(nonce.value.clone()),
        };
        write_frame(
            &mut stream,
            &Frame::build(
                FrameType::Hello,
                crate::control_flags(),
                0,
                0,
                1,
                serde_json::to_vec(&hello).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(receive(&mut stream).await.header.ty, FrameType::HelloAck);
        let _module_connection = stream;
        let mut stream = connect(&path).await;
        let (channel, epoch) = open(
            &mut stream,
            &path,
            Some(json!({"kind":"module","module_id":module_id,"launch_nonce":nonce.value})),
        )
        .await;
        if let Ok(url) = std::env::var("AGENT_SYNC_TEST_WORKER") {
            record_client_checks(&mut stream, channel, epoch, &url, &module_id).await;
            std::fs::write(
                path.with_extension(if module_id == "entorhinal" {
                    "reserved-ok"
                } else {
                    "other-ok"
                }),
                b"ok",
            )
            .unwrap();
            return;
        }
        let reply = rpc(
            &mut stream,
            channel,
            epoch,
            3,
            json!({"method":"claim.read","params":{"subject":"agent:test","captureOnly":true}}),
        )
        .await;
        assert_eq!(
            reply.header.ty,
            FrameType::Response,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["result"]["held_here"], false);
        let reply = rpc(&mut stream,channel,epoch,4,json!({"method":"identity_log.append","params":{"expected_head":0,"entry_id":hex(&[1;16]),"entry":{"kind":"change","data":hex(&vec![0;limits::ENTRY_DATA_CAP+1])}}})).await;
        // Decode as the subc client does, so a field outside `detail` would be lost here too.
        let body: subc_protocol::ErrorBody = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body.code, "too_large");
        let detail = body.detail.expect("too_large carries its field and cap");
        assert_eq!(detail["field"], "entry.data");
        assert_eq!(detail["cap"], limits::ENTRY_DATA_CAP);
        std::fs::write(path.with_extension("reserved-ok"), b"ok").unwrap();
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_daemon_reserved_and_direct_routes() {
        run_daemon(false).await;
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_daemon_records_create_read_cas_batch_and_lost_reply_worker() {
        run_daemon(true).await;
    }
    async fn run_daemon(real_worker: bool) {
        use subc_daemon::{
            serve_listener, ControlHandler, ModuleSpec, Registry, RestartPolicy, Router,
            ServerAuth, Supervisor, SupervisorHandle,
        };
        let worker_fixture = if real_worker {
            let wrangler = match engram_worker_harness::runtime_availability() {
                engram_worker_harness::RuntimeAvailability::Available(path) => path,
                engram_worker_harness::RuntimeAvailability::Missing(reason) => {
                    assert!(
                        !engram_worker_harness::worker_runtime_required(),
                        "real Worker runtime is required: {reason}; install it with `npm ci --prefix engram-worker --ignore-scripts`, or set `ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1` to explicitly allow this test to skip"
                    );
                    eprintln!("SKIP real daemon record Worker test: {reason}");
                    return;
                }
            };
            Some(
                tokio::task::spawn_blocking(move || {
                    use engram_worker_harness::{V2Credential, WorkerHarness};
                    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
                    let mut fixture = super::tests::Fixture::new();
                    fixture.ks.account_generation = 1;
                    let client = worker.client_for_account(fixture.ks.account_id).unwrap();
                    let created = client.post_v2(fixture.ks.account_id, "lifecycle", &json!({
                    "operation":"genesis_create", "account_generation":1, "quota_bytes":1_000_000,
                    "control_head":fixture.ks.control_head,
                    "control_record":engram_core::control::record_to_bytes(&fixture.chain[0]),
                    "device":fixture.ks.device_pseudonym,
                }), V2Credential::AccountJwt).unwrap();
                    assert_eq!(created.status, 200, "{}", created.text());
                    (worker, fixture)
                })
                .await
                .unwrap(),
            )
        } else {
            None
        };
        let root = std::env::temp_dir().join(format!(
            "engram-agent-daemon-{}-{}",
            std::process::id(),
            hex(&fresh_nonce().unwrap())
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("connection.json");
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let conn = ConnectionInfo {
            schema: SCHEMA_VERSION,
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: subc_transport::generate_key().unwrap(),
            daemon_id: subc_transport::generate_daemon_id().unwrap(),
            pid: std::process::id(),
            daemon_ver: "agent-sync-test".into(),
            wire_version: Some(PROTOCOL_VERSION),
        };
        subc_transport::write_atomic(&path, &conn).unwrap();
        let registry = Arc::new(Registry::default());
        let handle = SupervisorHandle::new();
        let control = ControlHandler::new(registry.clone()).with_supervisor(handle.clone());
        let daemon = tokio::spawn(serve_listener(
            listener,
            Arc::new(Router::with_control_handler(Arc::new(control))),
            ServerAuth::new(conn.key, conn.daemon_id, conn.daemon_ver),
        ));
        let mut module = connect(&path).await;
        let hello = ModuleHelloBody {
            manifest: crate::manifest("engram"),
            protocol_ver: PROTOCOL_VERSION,
            control_ops: None,
            launch_nonce: None,
        };
        write_frame(
            &mut module,
            &Frame::build(
                FrameType::Hello,
                crate::control_flags(),
                0,
                0,
                1,
                serde_json::to_vec(&hello).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(receive(&mut module).await.header.ty, FrameType::HelloAck);
        let fallback = super::tests::Fixture::new();
        let fixture = worker_fixture
            .as_ref()
            .map_or(&fallback, |(_, fixture)| fixture);
        let kf = crate::keystore::KeystoreFile::new(&root.join("data"));
        kf.store_recovered(&fixture.ks).unwrap();
        let state = Arc::new(crate::EngramState {
            keystore: Some(kf),
            ..Default::default()
        });
        let (mut reader, mut writer) = module.into_split();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Frame>(32);
        let writes = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                // Drop only the first CAS reply after real execution. The client
                // advances the row and retries without ever receiving that reply.
                if real_worker && frame.header.corr == 10 {
                    continue;
                }
                write_frame(&mut writer, &frame).await.unwrap();
            }
        });
        let module_task = tokio::spawn(async move {
            while let Some(frame) = read_frame(&mut reader).await.unwrap() {
                crate::handle_frame(frame, &tx, &state).await.unwrap();
            }
        });
        let executable = std::env::current_exe().unwrap();
        let script = format!("exec '{}' --exact agent_sync::daemon_tests::reserved_client_child --ignored --nocapture",executable.display());
        let mut spec = ModuleSpec {
            module_id: "entorhinal".into(),
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script],
            env: vec![
                (
                    "AGENT_SYNC_TEST_CONNECTION".into(),
                    path.display().to_string(),
                ),
                (
                    "XDG_DATA_HOME".into(),
                    root.join("data").display().to_string(),
                ),
                (
                    "XDG_RUNTIME_DIR".into(),
                    root.join("runtime").display().to_string(),
                ),
                (
                    "XDG_CONFIG_HOME".into(),
                    root.join("config").display().to_string(),
                ),
            ],
            reserved: true,
            reserved_prefixes: vec![],
            protocol: Default::default(),
            overlap: Default::default(),
        };
        if let Some((worker, _)) = &worker_fixture {
            spec.env
                .push(("AGENT_SYNC_TEST_WORKER".into(), worker.base_url()));
        }
        let other = if real_worker {
            let mut other = spec.clone();
            other.module_id = "plexus".into();
            other
                .env
                .push(("AGENT_SYNC_TEST_MODULE".into(), "plexus".into()));
            Some(
                Supervisor::new(
                    registry.clone(),
                    RestartPolicy::new(0, Duration::from_millis(50)),
                )
                .with_handle(handle.clone())
                .with_connection_file_path(&path)
                .spawn(other)
                .unwrap(),
            )
        } else {
            None
        };
        let child = Supervisor::new(
            registry.clone(),
            RestartPolicy::new(0, Duration::from_millis(50)),
        )
        .with_handle(handle)
        .with_connection_file_path(&path)
        .spawn(spec)
        .unwrap();
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                if path.with_extension("reserved-ok").exists()
                    && (!real_worker || path.with_extension("other-ok").exists())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("reserved client must finish its real route assertions");
        let mut direct = connect(&path).await;
        let (channel, epoch) = open(&mut direct, &path, None).await;
        let frame = rpc(
            &mut direct,
            channel,
            epoch,
            3,
            json!({"method":"identity_log.append","params":{"principal":"reserved:entorhinal"}}),
        )
        .await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["code"], "caller_forbidden");
        let frame = rpc(
            &mut direct,
            channel,
            epoch,
            4,
            json!({"method":"claim.read","params":{"subject":"agent:test","captureOnly":true}}),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Response);
        if real_worker {
            for (i, method) in ["record.read", "record.read_many", "record.cas"]
                .iter()
                .enumerate()
            {
                let frame = rpc(
                    &mut direct,
                    channel,
                    epoch,
                    20 + i as u64,
                    json!({"method":method,"params":{"principal":"reserved:entorhinal"}}),
                )
                .await;
                let body: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
                assert_eq!(body.code, "caller_forbidden");
            }
        }
        drop(child);
        drop(other);
        module_task.abort();
        writes.abort();
        daemon.abort();
        std::fs::remove_dir_all(root).unwrap();
    }
}
