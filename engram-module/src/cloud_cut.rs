//! Read and write encrypted cloud cut receipts for the session door.
use engram_core::agent_sync::{self as wire, *};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

const REFUSALS: &[&str] = &[
    "invalid_request",
    "caller_forbidden",
    "too_large",
    "key_unavailable",
    "decrypt_failed",
    "verify_failed",
    "not_member",
    "unavailable",
    "id_reused",
    "control_head_stale",
];
pub type Result<T> = std::result::Result<T, Value>;
fn refusal(code: &str) -> Value {
    json!({"error":code})
}
use crate::hex_bytes as hex;
/// `invalid_request` for a missing or malformed parameter; `field` names it
/// (dotted for a nested field) and lands in the reply's
/// `detail.field`.
pub(crate) fn invalid_field(field: &str) -> Value {
    json!({"error":"invalid_request","message":format!("parameter {field} is missing or malformed"),"field":field})
}
/// Refuse a method the service does not serve, naming both in the wire reply.
pub(crate) fn unknown_method(service: &str, method: &str) -> Value {
    json!({"error":"invalid_request","message":format!("service {service} does not serve method {method}"),"method":method,"service":service})
}
/// Reword an `invalid_request` produced while reading a field of the cloud's
/// reply (not of the caller's request) and mark it `source: cloud_reply`, so
/// the caller does not look for that field among its own parameters.
fn from_reply(mut error: Value) -> Value {
    if error["error"] == "invalid_request" {
        let field = error["field"].as_str().unwrap_or("reply").to_owned();
        error["message"] = json!(format!("the cloud reply's {field} is missing or malformed"));
        error["source"] = json!("cloud_reply");
    }
    error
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
fn text<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v[field].as_str().ok_or_else(|| invalid_field(field))
}
fn bytes(v: &Value, field: &str) -> Result<Vec<u8>> {
    let s = text(v, field)?;
    if !s
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid_field(field));
    }
    crate::hex_decode(s).ok_or_else(|| invalid_field(field))
}
/// Cache the control-chain prefix between cut reads. Its contents are verified
/// against the caller's persisted head before use.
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

/// Historical signer rosters at the persisted head and the envelope's head.
pub struct VerifiedChain {
    account_id: [u8; 16],
    rosters: BTreeMap<[u8; 32], RosterAtHead>,
}

/// A head's sequence number and its device key → pseudonym roster.
type RosterAtHead = (u64, BTreeMap<[u8; 32], [u8; 16]>);

impl VerifiedChain {
    fn replay(
        chain: &[engram_core::control::ControlRecord],
        heads: &BTreeSet<[u8; 32]>,
    ) -> Result<Self> {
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
}
impl Context<'_> {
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
}
struct CloudTransport<'a> {
    state: &'a crate::EngramState,
    params: &'a Value,
    ks: &'a crate::keystore::Keystore,
    kf: &'a crate::keystore::KeystoreFile,
    target: std::cell::OnceCell<crate::cloud::CloudTarget>,
    chain: &'a ChainCache,
}
impl CloudTransport<'_> {
    fn target(&self) -> Result<&crate::cloud::CloudTarget> {
        if self.target.get().is_none() {
            let target = self
                .state
                .cloud_target(self.params)
                .ok_or_else(|| refusal("unavailable"))?;
            crate::ensure_worker_token_resyncing(&target, self.ks, Some(self.kf))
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
                // The cloud's own malformed-request refusal names no caller
                // parameter; say where it came from instead of passing it on bare.
                if value["error"] == "invalid_request" && value.get("field").is_none() {
                    let mut value = value;
                    value["message"] = json!("the cloud refused the request as malformed");
                    value["source"] = json!("cloud");
                    return value;
                }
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
        crate::sync_chain_settling(self.target()?, &current, self.kf)
            .map_err(|_| refusal("unavailable"))?;
        self.kf
            .load()
            .map_err(|_| refusal("unavailable"))?
            .ok_or_else(|| refusal("unavailable"))
    }
    fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Value> {
        self.target()?
            .cut_request(self.ks.account_id, path, body)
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
/// This device's enrollment. No enrollment answers `key_unavailable` (this
/// machine holds no engram enrollment; stop). A keystore or vault failure
/// answers `unavailable` (retry later), so a caller can tell an outage from
/// "no engram here". The vault's own codes stay on the management surface.
fn checked_enrollment(state: &crate::EngramState) -> Result<crate::keystore::Keystore> {
    match state.enrollment_checked() {
        Ok(Some(ks)) => Ok(ks),
        Ok(None) => Err(refusal("key_unavailable")),
        Err(_) => Err(refusal("unavailable")),
    }
}

/// A cut is a manifest of session-stream ends. Verify its signer against the
/// device roster at its control head,
/// then decrypt with its backup master key (BMK) epoch, the key version used to
/// encrypt the envelope.
/// Later revocation does not invalidate that historical roster or past cuts,
/// provided the key for that epoch is still available.
pub(crate) fn cut_read(state: &crate::EngramState, cut_id: [u8; 16]) -> Result<wire::CutBody> {
    cut_cloud(state, |context, transport| {
        context.read_cut(transport, cut_id)
    })
}

pub(crate) fn cut_read_unknown(
    state: &crate::EngramState,
    cut_id: [u8; 16],
) -> Result<wire::CutBody> {
    // Only a definitely absent enrollment is a miss. A failure to load keys
    // or to read an enrolled cloud remains a failure, not a missing cut.
    let ks = checked_enrollment(state).map_err(|error| {
        if error["error"] == "key_unavailable" {
            refusal("not_found")
        } else {
            error
        }
    })?;
    cut_cloud_enrolled(state, ks, |context, transport| {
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
            engram_core::cut::items_digest(items).map_err(|_| invalid_field("items"))?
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
    let ks = checked_enrollment(state)?;
    cut_cloud_enrolled(state, ks, operation)
}

fn cut_cloud_enrolled<T>(
    state: &crate::EngramState,
    ks: crate::keystore::Keystore,
    operation: impl Fn(&Context<'_>, &dyn Transport) -> Result<T>,
) -> Result<T> {
    let kf = state
        .keystore
        .as_ref()
        .ok_or_else(|| refusal("unavailable"))?;
    let transport = CloudTransport {
        state,
        params: &Value::Null,
        ks: &ks,
        kf,
        target: std::cell::OnceCell::new(),
        chain: &state.cut_chain,
    };
    let prepared = transport.prepare()?;
    let context = Context {
        ks: prepared.as_ref().unwrap_or(&ks),
    };
    match operation(&context, &transport) {
        Err(error) if error["error"] == "control_head_stale" => {
            let fresh = transport.resync()?;
            operation(&Context { ks: &fresh }, &transport)
        }
        result => result,
    }
}

impl Context<'_> {
    fn read_cut(&self, transport: &dyn Transport, id: [u8; 16]) -> Result<wire::CutBody> {
        let reply = transport.request(&format!("cut/{}", hex(&id)), None)?;
        let envelope = wire::Envelope::decode_cut(&bytes(&reply, "envelope").map_err(from_reply)?)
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

/// Renders an internal refusal as subc's `ErrorBody`. Fields beyond the code
/// (`field` and `cap` on `too_large`, for example) go under
/// `detail`: `ErrorBody` has no catch-all, so a client decoding it would
/// silently drop them at top level.
/// A string `message` becomes the body's human-readable `message`; without
/// one, the message repeats the code.
pub(crate) fn error_body(error: Value) -> Value {
    let mut fields = match error {
        Value::Object(fields) => fields,
        _ => Default::default(),
    };
    let code = match fields.remove("error") {
        Some(Value::String(code)) => code,
        _ => "unavailable".to_owned(),
    };
    let message = match fields.remove("message") {
        Some(Value::String(message)) => message,
        Some(other) => {
            fields.insert("message".into(), other);
            code.clone()
        }
        None => code.clone(),
    };
    let body = subc_protocol::ErrorBody {
        message,
        code,
        detail: (!fields.is_empty()).then_some(Value::Object(fields)),
    };
    serde_json::to_value(body).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::control::{record_hash, sign_record, ControlRecord, RecordBody};
    pub(super) struct Fixture {
        pub(super) ks: crate::keystore::Keystore,
        pub(super) chain: Vec<ControlRecord>,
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
                verified_key_epoch: None,
                account_generation: 0,
                cloud_quota_bytes: None,
                cloud_account: false,
                genesis_wire: vec![],
                wrapper_wire: vec![],
                roster_devices: vec![(key.verifying_key().to_bytes(), [3; 16])],
                cloud_purged: false,
                genesis_recovery_confirmed: true,
                unknown: Default::default(),
            };
            Self {
                ks,
                chain: vec![genesis],
            }
        }
        pub(super) fn context(&self) -> Context<'_> {
            Context { ks: &self.ks }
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
}

#[cfg(test)]
mod enrollment_refusal_tests {
    use super::*;

    fn code(state: &crate::EngramState) -> Value {
        checked_enrollment(state).err().unwrap()["error"].clone()
    }
    #[test]
    fn no_enrollment_is_key_unavailable_and_a_vault_outage_is_unavailable() {
        let _kdf_slot = crate::test_support::kdf();
        let (_, state) = crate::test_support::ceremony_test_state();
        assert_eq!(code(&state), "key_unavailable");

        let kf = state.keystore.as_ref().unwrap();
        kf.enroll_for_test();
        kf.simulate_vault_outage();
        assert_eq!(code(&state), "unavailable");
        assert!(cut_cloud(&state, |_, _| Ok(())).unwrap_err()["error"] == "unavailable");
    }

    #[test]
    fn an_unreadable_keystore_is_unavailable() {
        let _kdf_slot = crate::test_support::kdf();
        let (path, state) = crate::test_support::ceremony_test_state();
        std::fs::write(path.join("keystore.json"), b"{not json").unwrap();
        assert_eq!(code(&state), "unavailable");
        assert!(cut_cloud(&state, |_, _| Ok(())).unwrap_err()["error"] == "unavailable");
    }
}
