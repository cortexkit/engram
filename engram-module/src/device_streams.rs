//! Stateless device-owned streams for the daemon-attested Magic Context caller.
use crate::agent_sync::{error_body, Result};
use crate::hex_bytes as hex;
use engram_core::agent_sync::{RecordSubject, StableKeys};
use engram_core::cloud::rows::MAX_SQL_INTEGER;
use engram_core::control::{ControlRecord, RosterFold};
use engram_core::device_stream::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const SERVICE_ID: &str = "device-streams";
pub const METHODS: &[&str] = &["stream.append", "stream.read", "stream.heads"];
pub const ALLOWED_MODULE: &str = "magic-context";

fn refusal(code: &str) -> Value {
    json!({"error": code})
}
fn invalid(field: &str) -> Value {
    json!({"error": "invalid", "field": field})
}
fn malformed() -> Value {
    json!({"error": "verify_failed", "cloud": "malformed_reply"})
}
fn crypto(error: Error) -> Value {
    match error {
        Error::KeyUnavailable => refusal("key_unavailable"),
        _ => refusal("verify_failed"),
    }
}
fn bounded_sql_integer(value: u64) -> bool {
    value <= MAX_SQL_INTEGER
}
fn integer(params: &Value, field: &str, minimum: u64) -> Result<u64> {
    params[field]
        .as_u64()
        .filter(|n| *n >= minimum && bounded_sql_integer(*n))
        .ok_or_else(|| invalid(field))
}
fn unhex(value: &Value, field: &str) -> Result<Vec<u8>> {
    let text = value.as_str().ok_or_else(|| invalid(field))?;
    if text.len() % 2 != 0
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid(field));
    }
    crate::hex_decode(text).ok_or_else(|| invalid(field))
}

pub fn admit(principal: Option<&subc_protocol::Principal>, scoped: bool) -> bool {
    !scoped
        && matches!(principal, Some(subc_protocol::Principal::Reserved { module_id }) if module_id == ALLOWED_MODULE)
}
pub fn is_target(target: &subc_protocol::RouteTarget) -> bool {
    let value = serde_json::to_value(target).unwrap_or(Value::Null);
    value["kind"] == "internal_service" && value["service_id"] == SERVICE_ID
}

// Parsing is deliberately separate from preparation: even token minting and chain
// downloads must not run for a request that can be refused using only its JSON.
enum Request {
    Append {
        seq: u64,
        entries: Vec<Vec<u8>>,
        fence: Option<(RecordSubject, u64)>,
    },
    Read {
        device: [u8; 16],
        after: u64,
        limit: usize,
    },
    Heads,
}
impl Request {
    fn parse(method: &str, params: &Value) -> Result<Self> {
        match method {
            "stream.append" => {
                let seq = integer(params, "seq", 1)?;
                let values = params["entries"]
                    .as_array()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| invalid("entries"))?;
                if values.len() > STREAM_COUNT_CAP {
                    return Err(
                        json!({"error":"too_large", "field":"count", "cap":STREAM_COUNT_CAP}),
                    );
                }
                if !bounded_sql_integer(seq + values.len() as u64 - 1) {
                    return Err(invalid("seq"));
                }
                let mut entries = Vec::with_capacity(values.len());
                let mut total = 0;
                for (index, value) in values.iter().enumerate() {
                    let bytes = unhex(value, "entries").map_err(|mut e| {
                        e["index"] = json!(index);
                        e
                    })?;
                    if bytes.is_empty() {
                        return Err(json!({"error":"invalid", "field":"entries", "index":index}));
                    }
                    if bytes.len() > STREAM_ENTRY_CAP {
                        return Err(
                            json!({"error":"too_large", "field":"entry", "cap":STREAM_ENTRY_CAP, "index":index}),
                        );
                    }
                    total += bytes.len();
                    if total > STREAM_BATCH_DATA_CAP {
                        return Err(
                            json!({"error":"too_large", "field":"batch", "cap":STREAM_BATCH_DATA_CAP}),
                        );
                    }
                    entries.push(bytes);
                }
                let fence = if let Some(fence) = params.get("fence") {
                    let subject = fence["subject"]
                        .as_str()
                        .ok_or_else(|| invalid("subject"))?;
                    let subject = RecordSubject::parse(subject).map_err(|_| invalid("subject"))?;
                    if !subject.as_str().starts_with("role:") {
                        return Err(invalid("subject"));
                    }
                    Some((subject, integer(fence, "version", 1)?))
                } else {
                    None
                };
                Ok(Self::Append {
                    seq,
                    entries,
                    fence,
                })
            }
            "stream.read" => {
                let device = unhex(&params["device"], "device")?
                    .try_into()
                    .map_err(|_| invalid("device"))?;
                let after = integer(params, "after", 0)?;
                let limit = integer(params, "limit", 1)?;
                if limit > STREAM_COUNT_CAP as u64 {
                    return Err(invalid("limit"));
                }
                Ok(Self::Read {
                    device,
                    after,
                    limit: limit as usize,
                })
            }
            "stream.heads" => Ok(Self::Heads),
            _ => Err(crate::agent_sync::unknown_method(SERVICE_ID, method)),
        }
    }
}

trait Transport {
    fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>>;
    fn chain(&self) -> Result<Vec<ControlRecord>>;
    fn prepare(&self) -> Result<Option<crate::keystore::Keystore>> {
        Ok(None)
    }
}

type Roster = (u64, BTreeMap<[u8; 32], [u8; 16]>);
struct History {
    devices: BTreeSet<[u8; 16]>,
    rosters: BTreeMap<[u8; 32], Roster>,
}
impl History {
    fn replay(
        ks: &crate::keystore::Keystore,
        chain: &[ControlRecord],
        heads: &BTreeSet<[u8; 32]>,
    ) -> Result<Self> {
        let mut fold = RosterFold::default();
        let mut devices = BTreeSet::new();
        let mut rosters = BTreeMap::new();
        for record in chain {
            fold.push(record).map_err(|_| refusal("verify_failed"))?;
            let state = fold.state();
            devices.extend(state.devices.values().copied());
            if heads.contains(&state.head) || state.head == ks.control_head {
                rosters.insert(state.head, (state.head_seq, state.devices.clone()));
            }
        }
        let state = fold.finish().map_err(|_| refusal("verify_failed"))?;
        if state.account_id != ks.account_id
            || rosters.get(&ks.control_head).map(|r| r.0) != Some(ks.control_seq)
        {
            return Err(refusal("verify_failed"));
        }
        Ok(Self { devices, rosters })
    }
}

struct Context<'a> {
    ks: &'a crate::keystore::Keystore,
}
impl Context<'_> {
    fn execute(&self, transport: &dyn Transport, method: &str, params: &Value) -> Result<Value> {
        let request = Request::parse(method, params)?;
        let prepared = transport.prepare()?;
        Context {
            ks: prepared.as_ref().unwrap_or(self.ks),
        }
        .run(transport, request)
    }
    fn run(&self, transport: &dyn Transport, request: Request) -> Result<Value> {
        // Load the chain before sealing or attempting an append. There is no local
        // outbox or fallback that could acknowledge a write while offline.
        let chain = transport.chain()?;
        let stable =
            StreamStableKeys::from_epoch_zero(self.ks.bmk_for_epoch(0).as_ref()).map_err(crypto)?;
        let tag = stable.module_tag(ALLOWED_MODULE);
        match request {
            Request::Append {
                seq,
                entries,
                fence,
            } => {
                History::replay(self.ks, &chain, &BTreeSet::new())?;
                let (epoch, bmk) = self
                    .ks
                    .write_key()
                    .ok_or_else(|| refusal("key_unavailable"))?;
                let signer = ed25519_dalek::SigningKey::from_bytes(&self.ks.device_seed);
                let fence = fence
                    .map(|(subject, version)| -> Result<StreamFence> {
                        let keys = StableKeys::from_epoch_zero(self.ks.bmk_for_epoch(0).as_ref())
                            .map_err(crypto)?;
                        Ok(StreamFence {
                            row_key: keys.record_row_key(&subject),
                            version,
                        })
                    })
                    .transpose()?;
                let seq_end = seq + entries.len() as u64 - 1;
                let entries = entries
                    .iter()
                    .enumerate()
                    .map(|(index, bytes)| {
                        let seq = seq + index as u64;
                        let header = StreamHeader {
                            common: CommonHeader {
                                envelope_version: STREAM_VERSION,
                                account_id: self.ks.account_id,
                                signer: signer.verifying_key().to_bytes(),
                                control_head: self.ks.control_head,
                                control_seq: self.ks.control_seq,
                                key_id: KeyId { epoch },
                                nonce: fresh_nonce().map_err(|_| refusal("unavailable"))?,
                            },
                            writer: self.ks.device_pseudonym,
                            module_tag: tag,
                            seq,
                            entry_digest: stable
                                .entry_digest(&self.ks.device_pseudonym, &tag, seq, bytes)
                                .map_err(crypto)?,
                        };
                        Ok(seal_stream(header, bytes, &bmk, &signer)
                            .map_err(crypto)?
                            .encode())
                    })
                    .collect::<Result<Vec<_>>>()?;
                let body = StreamAppendRequest {
                    module_tag: tag,
                    seq,
                    fence,
                    entries,
                }
                .encode()
                .map_err(crypto)?;
                let bytes = transport
                    .request("stream/append", Some(body))
                    .map_err(cloud_refusal)?;
                let reply: Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
                if reply["seq_end"].as_u64() != Some(seq_end) {
                    return Err(malformed());
                }
                Ok(json!({"seq_end":seq_end}))
            }
            Request::Read {
                device,
                after,
                limit,
            } => {
                let history = History::replay(self.ks, &chain, &BTreeSet::new())?;
                if !history.devices.contains(&device) {
                    return Err(json!({"error":"unknown_device", "device":hex(&device)}));
                }
                let path = format!(
                    "stream/{}?tag={}&after={after}&limit={limit}",
                    hex(&device),
                    hex(&tag)
                );
                let bytes = transport.request(&path, None).map_err(|e| {
                    if e["error"] == "invalid_request" && e["field"] == "after" {
                        invalid("after")
                    } else {
                        cloud_refusal(e)
                    }
                })?;
                let page = StreamPage::decode(&bytes).map_err(|_| malformed())?;
                if after > page.head {
                    return Err(invalid("after"));
                }
                page.validate_range(after, limit).map_err(|_| malformed())?;
                let decoded = page
                    .entries
                    .iter()
                    .map(|row| StreamEnvelope::decode(&row.wire))
                    .collect::<Vec<_>>();
                let heads = decoded
                    .iter()
                    .filter_map(|env| env.as_ref().ok().map(|env| env.header.common.control_head))
                    .collect();
                let history = History::replay(self.ks, &chain, &heads)?;
                let mut entries = Vec::new();
                let mut invalid_entry = None;
                let mut expected = after + 1;
                for (row, envelope) in page.entries.iter().zip(decoded) {
                    let reason = if row.seq != expected {
                        Some("gap")
                    } else {
                        match envelope {
                            Err(_) => Some("open_failed"),
                            Ok(envelope) => {
                                match self
                                    .open(&envelope, &history, &stable, &device, &tag, expected)
                                {
                                    Ok(bytes) => {
                                        entries.push(json!({"seq":expected, "bytes":hex(&bytes)}));
                                        None
                                    }
                                    Err("key_unavailable") => {
                                        if entries.is_empty() {
                                            return Err(refusal("key_unavailable"));
                                        }
                                        break;
                                    }
                                    Err(reason) => Some(reason),
                                }
                            }
                        }
                    };
                    if let Some(reason) = reason {
                        invalid_entry = Some(json!({"seq":expected, "reason":reason}));
                        break;
                    }
                    expected += 1;
                }
                // A nonempty short cloud page is a byte/count cut, not evidence
                // that the next stored sequence is missing.
                if page.entries.is_empty() && after < page.head {
                    invalid_entry = Some(json!({"seq":expected, "reason":"gap"}));
                }
                let mut result = json!({"entries":entries, "head":page.head});
                if let Some(invalid_entry) = invalid_entry {
                    result["invalid"] = invalid_entry;
                }
                Ok(result)
            }
            Request::Heads => {
                let history = History::replay(self.ks, &chain, &BTreeSet::new())?;
                let writers = history.devices.into_iter().collect::<Vec<_>>();
                let mut devices = Vec::new();
                for writers in writers.chunks(STREAM_HEADS_CAP) {
                    let request = StreamHeadsRequest {
                        module_tag: tag,
                        writers: writers.to_vec(),
                    };
                    let bytes = transport
                        .request("stream-heads", Some(request.encode().map_err(crypto)?))
                        .map_err(cloud_refusal)?;
                    let reply = StreamHeadsResponse::decode(&bytes).map_err(|_| malformed())?;
                    reply.validate_request(&request).map_err(|_| malformed())?;
                    devices.extend(reply.heads.into_iter().map(|row| json!({
                        "device":hex(&row.writer), "head":row.head, "self":row.writer == self.ks.device_pseudonym
                    })));
                }
                Ok(json!({
                    "account":hex(&self.ks.account_id),
                    "device":hex(&self.ks.device_pseudonym),
                    "devices":devices
                }))
            }
        }
    }
    fn open(
        &self,
        envelope: &StreamEnvelope,
        history: &History,
        stable: &StreamStableKeys,
        device: &[u8; 16],
        tag: &[u8; 32],
        seq: u64,
    ) -> std::result::Result<Vec<u8>, &'static str> {
        let h = &envelope.header;
        let c = &h.common;
        if c.account_id != self.ks.account_id
            || &h.writer != device
            || &h.module_tag != tag
            || h.seq != seq
        {
            return Err("metadata_mismatch");
        }
        let bound = history
            .rosters
            .get(&c.control_head)
            .is_some_and(|(control_seq, roster)| {
                *control_seq == c.control_seq && roster.get(&c.signer) == Some(device)
            });
        if !bound || envelope.verify_signature().is_err() {
            return Err("signature_invalid");
        }
        if self.ks.bmk_for_epoch(c.key_id.epoch).is_none() {
            return Err("key_unavailable");
        }
        let bytes = open_stream(envelope, |epoch| self.ks.bmk_for_epoch(epoch))
            .map_err(|_| "open_failed")?;
        if stable
            .entry_digest(device, tag, seq, &bytes)
            .map_err(|_| "metadata_mismatch")?
            != h.entry_digest
        {
            return Err("metadata_mismatch");
        }
        Ok(bytes)
    }
}

fn cloud_refusal(error: Value) -> Value {
    let code = error["error"].as_str().unwrap_or("malformed_reply");
    if [
        "seq_moved",
        "seq_reused",
        "fence_stale",
        "storage_ceiling_exceeded",
        "verify_failed",
        "control_head_stale",
        "not_member",
        "unavailable",
    ]
    .contains(&code)
    {
        error
    } else {
        json!({"error":"verify_failed", "cloud":code})
    }
}
fn cloud_error(error: crate::cloud::CloudError) -> Value {
    match error {
        crate::cloud::CloudError::Rejected(500..=599, _) => refusal("unavailable"),
        crate::cloud::CloudError::Rejected(_, body) => {
            serde_json::from_str(&body).unwrap_or_else(|_| malformed())
        }
        _ => refusal("unavailable"),
    }
}
fn target_refusal(error: crate::WorkerTargetUnavailable) -> Value {
    match error {
        crate::WorkerTargetUnavailable::MintFailed(error)
            if error.is_device_not_enrolled_refusal() =>
        {
            refusal("not_member")
        }
        crate::WorkerTargetUnavailable::ConfigInvalid(reason) => {
            eprintln!("engram: cloud config invalid: {reason}");
            refusal("unavailable")
        }
        _ => refusal("unavailable"),
    }
}
struct CloudTransport<'a> {
    state: &'a crate::EngramState,
    params: &'a Value,
    ks: &'a crate::keystore::Keystore,
    kf: &'a crate::keystore::KeystoreFile,
    target: std::cell::OnceCell<crate::cloud::CloudTarget>,
}
impl CloudTransport<'_> {
    fn target(&self) -> Result<&crate::cloud::CloudTarget> {
        if self.target.get().is_none() {
            let target = self
                .state
                .cloud_worker_target_or_reason(self.params, self.ks, Some(self.kf))
                .map_err(target_refusal)?;
            self.target
                .set(target)
                .map_err(|_| refusal("unavailable"))?;
        }
        self.target.get().ok_or_else(|| refusal("unavailable"))
    }
}
impl Transport for CloudTransport<'_> {
    fn prepare(&self) -> Result<Option<crate::keystore::Keystore>> {
        // Token minting can settle the control head. Seal with the reloaded
        // keystore rather than the one from before that network operation.
        self.target()?;
        // A keystore or vault failure is an outage (`unavailable`, retry);
        // only a missing enrollment is `key_unavailable`.
        self.kf
            .load()
            .map_err(|_| refusal("unavailable"))?
            .map(Some)
            .ok_or_else(|| refusal("key_unavailable"))
    }
    fn chain(&self) -> Result<Vec<ControlRecord>> {
        self.target()?
            .get_chain(&self.ks.account_id, 0)
            .map_err(cloud_error)?
            .iter()
            .map(|bytes| {
                engram_core::control::record_from_bytes(bytes)
                    .ok_or_else(|| refusal("verify_failed"))
            })
            .collect()
    }
    fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>> {
        self.target()?
            .device_stream_request(self.ks.account_id, path, body)
            .map_err(cloud_error)
    }
}
fn execute(state: &crate::EngramState, method: &str, params: &Value) -> Result<Value> {
    Request::parse(method, params)?;
    let kf = state
        .keystore
        .as_ref()
        .ok_or_else(|| refusal("key_unavailable"))?;
    // No enrollment is `key_unavailable` (this machine holds no engram
    // enrollment; stop). A keystore or vault failure is `unavailable` (retry),
    // so a caller can tell an outage from "no engram here".
    let ks = kf
        .load()
        .map_err(|_| refusal("unavailable"))?
        .ok_or_else(|| refusal("key_unavailable"))?;
    let transport = CloudTransport {
        state,
        params,
        ks: &ks,
        kf,
        target: Default::default(),
    };
    Context { ks: &ks }.execute(&transport, method, params)
}

fn authorize(binding: Option<&crate::agent_sync::Binding>, epoch: u32, method: &str) -> Result<()> {
    let binding = binding
        .filter(|b| b.epoch == epoch)
        .ok_or_else(|| refusal("caller_forbidden"))?;
    if !METHODS.contains(&method) {
        return Err(crate::agent_sync::unknown_method(SERVICE_ID, method));
    }
    if !admit(binding.principal.as_ref(), binding.scoped) {
        return Err(refusal("caller_forbidden"));
    }
    Ok(())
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
    let result = match request {
        Some(request) => match authorize(binding.as_ref(), frame.header.epoch, &request.method) {
            Ok(()) => {
                let state = std::sync::Arc::clone(state);
                tokio::task::spawn_blocking(move || {
                    execute(&state, &request.method, &request.params)
                })
                .await
                .map_err(|e| crate::ModuleError::Message(e.to_string()))?
            }
            Err(error) => Err(error),
        },
        None => Err(refusal("caller_forbidden")),
    };
    let (ty, body) = match result {
        Ok(value) => (subc_protocol::FrameType::Response, json!({"result":value})),
        Err(error) => (subc_protocol::FrameType::Error, error_body(error)),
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
    use ed25519_dalek::{Signer, SigningKey};
    use engram_core::control::{record_hash, sign_record, RecordBody};
    use std::cell::{Cell, RefCell};

    struct Fixture {
        ks: crate::keystore::Keystore,
        chain: Vec<ControlRecord>,
    }
    impl Fixture {
        fn new() -> Self {
            let signer = SigningKey::from_bytes(&[4; 32]);
            let genesis = sign_record(
                [0; 32],
                0,
                &signer,
                RecordBody::Genesis {
                    account_id: [1; 16],
                    keyset_id: [2; 16],
                    device_pseudonym: [3; 16],
                    recovery_authority_pubkey: SigningKey::from_bytes(&[9; 32])
                        .verifying_key()
                        .to_bytes(),
                    bmk_commitment: engram_core::control::bmk_commitment(&[2; 16], 0, &[5; 32]),
                    wrapper_locator: [6; 32],
                    ts: 1,
                },
            );
            Self {
                ks: crate::keystore::Keystore {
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
                    cloud_account: false,
                    genesis_wire: vec![],
                    wrapper_wire: vec![],
                    roster_devices: vec![(signer.verifying_key().to_bytes(), [3; 16])],
                    cloud_purged: false,
                    genesis_recovery_confirmed: true,
                    unknown: Default::default(),
                },
                chain: vec![genesis],
            }
        }
        fn push(&mut self, signer: &SigningKey, body: RecordBody) {
            let record = sign_record(
                record_hash(self.chain.last().unwrap()),
                self.chain.len() as u64,
                signer,
                body,
            );
            self.ks.control_head = record_hash(&record);
            self.ks.control_seq = record.seq;
            self.chain.push(record);
        }
        fn tag(&self) -> [u8; 32] {
            self.stable().module_tag(ALLOWED_MODULE)
        }
        fn stable(&self) -> StreamStableKeys {
            StreamStableKeys::from_epoch_zero(self.ks.bmk_for_epoch(0).as_ref()).unwrap()
        }
        fn envelope(&self, seq: u64, plaintext: &[u8]) -> StreamEnvelope {
            let signer = SigningKey::from_bytes(&self.ks.device_seed);
            seal_stream(
                StreamHeader {
                    common: CommonHeader {
                        envelope_version: STREAM_VERSION,
                        account_id: self.ks.account_id,
                        signer: signer.verifying_key().to_bytes(),
                        control_head: self.ks.control_head,
                        control_seq: self.ks.control_seq,
                        key_id: KeyId { epoch: 0 },
                        nonce: [7; 24],
                    },
                    writer: self.ks.device_pseudonym,
                    module_tag: self.tag(),
                    seq,
                    entry_digest: self
                        .stable()
                        .entry_digest(&self.ks.device_pseudonym, &self.tag(), seq, plaintext)
                        .unwrap(),
                },
                plaintext,
                &[5; 32],
                &signer,
            )
            .unwrap()
        }
        fn read(&self, spy: &Spy<'_>, after: u64, limit: u64) -> Result<Value> {
            Context { ks: &self.ks }.execute(
                spy,
                "stream.read",
                &json!({"device":hex(&self.ks.device_pseudonym), "after":after, "limit":limit}),
            )
        }
    }
    type Hook<'a> = dyn Fn(&str, Option<Vec<u8>>) -> Result<Vec<u8>> + 'a;
    struct Spy<'a> {
        chain: &'a [ControlRecord],
        calls: Cell<usize>,
        requests: Cell<usize>,
        offline: bool,
        hook: Box<Hook<'a>>,
    }
    impl<'a> Spy<'a> {
        fn new(
            chain: &'a [ControlRecord],
            hook: impl Fn(&str, Option<Vec<u8>>) -> Result<Vec<u8>> + 'a,
        ) -> Self {
            Self {
                chain,
                calls: Cell::new(0),
                requests: Cell::new(0),
                offline: false,
                hook: Box::new(hook),
            }
        }
        fn page(chain: &'a [ControlRecord], page: StreamPage) -> Self {
            let bytes = page.encode().unwrap();
            Self::new(chain, move |_, _| Ok(bytes.clone()))
        }
    }
    impl Transport for Spy<'_> {
        fn prepare(&self) -> Result<Option<crate::keystore::Keystore>> {
            self.calls.set(self.calls.get() + 1);
            Ok(None)
        }
        fn chain(&self) -> Result<Vec<ControlRecord>> {
            self.calls.set(self.calls.get() + 1);
            if self.offline {
                Err(refusal("unavailable"))
            } else {
                Ok(self.chain.to_vec())
            }
        }
        fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>> {
            self.calls.set(self.calls.get() + 1);
            self.requests.set(self.requests.get() + 1);
            (self.hook)(path, body)
        }
    }
    fn page(head: u64, envelopes: Vec<StreamEnvelope>) -> StreamPage {
        StreamPage {
            head,
            entries: envelopes
                .into_iter()
                .map(|e| StreamPageEntry {
                    seq: e.header.seq,
                    wire: e.encode(),
                })
                .collect(),
        }
    }
    fn resign(e: &mut StreamEnvelope, seed: u8) {
        e.signature = SigningKey::from_bytes(&[seed; 32])
            .sign(&e.signing_bytes())
            .to_bytes();
    }
    fn principal(module: &str) -> subc_protocol::Principal {
        subc_protocol::Principal::Reserved {
            module_id: module.to_owned(),
        }
    }

    #[test]
    fn local_validation_refuses_without_any_transport_calls() {
        let f = Fixture::new();
        let spy = Spy::new(&f.chain, |_, _| panic!("local refusal reached cloud"));
        let append = json!({"seq":1,"entries":["ff00fe"]});
        let read = json!({"device":hex(&f.ks.device_pseudonym),"after":0,"limit":1});
        let mut cases = Vec::new();
        for seq in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!(1.0),
            json!(MAX_SQL_INTEGER + 1),
            Value::Null,
            json!("1"),
        ] {
            let mut p = append.clone();
            p["seq"] = seq;
            cases.push(("stream.append", p, invalid("seq")));
        }
        let mut p = append.clone();
        p["seq"] = json!(MAX_SQL_INTEGER);
        p["entries"] = json!(["00", "00"]);
        cases.push(("stream.append", p, invalid("seq")));
        for field in ["after", "limit"] {
            for n in [
                json!(-1),
                json!(0.5),
                json!(1.0),
                json!(MAX_SQL_INTEGER + 1),
                Value::Null,
                json!("1"),
            ] {
                let mut p = read.clone();
                p[field] = n;
                cases.push(("stream.read", p, invalid(field)));
            }
        }
        for n in [0, 257] {
            let mut p = read.clone();
            p["limit"] = json!(n);
            cases.push(("stream.read", p, invalid("limit")));
        }
        for device in [
            "AA".repeat(16),
            "a".repeat(31),
            "gg".repeat(16),
            "00".repeat(15),
            String::new(),
        ] {
            let mut p = read.clone();
            p["device"] = json!(device);
            cases.push(("stream.read", p, invalid("device")));
        }
        for entry in [
            json!("FF"),
            json!("0"),
            json!("gg"),
            json!(false),
            json!(""),
        ] {
            let mut p = append.clone();
            p["entries"] = json!([entry]);
            cases.push((
                "stream.append",
                p,
                json!({"error":"invalid","field":"entries","index":0}),
            ));
        }
        for entries in [json!([]), Value::Null, json!("00")] {
            let mut p = append.clone();
            p["entries"] = entries;
            cases.push(("stream.append", p, invalid("entries")));
        }
        for subject in [
            "role".to_owned(),
            "other:mc_curator".to_owned(),
            "".to_owned(),
            "role:".to_owned() + &"a".repeat(252),
        ] {
            let mut p = append.clone();
            p["fence"] = json!({"subject":subject,"version":1});
            cases.push(("stream.append", p, invalid("subject")));
        }
        for version in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!(1.0),
            json!(MAX_SQL_INTEGER + 1),
            Value::Null,
            json!("1"),
        ] {
            let mut p = append.clone();
            p["fence"] = json!({"subject":"role:mc_curator","version":version});
            cases.push(("stream.append", p, invalid("version")));
        }
        for method in ["record.read", "identity_log.read", "door.read", "unknown"] {
            cases.push((
                method,
                json!({}),
                crate::agent_sync::unknown_method(SERVICE_ID, method),
            ));
        }
        for (method, params, expected) in &cases {
            assert_eq!(
                Context { ks: &f.ks }.execute(&spy, method, params),
                Err(expected.clone()),
                "local validation: {method} {params}"
            );
            assert_eq!(spy.calls.get(), 0, "local refusal used transport");
        }
        assert!(cases.len() >= 50);
    }

    #[test]
    fn caps_are_checked_locally_and_boundaries_are_admitted() {
        let f = Fixture::new();
        let spy = Spy::new(&f.chain, |_, _| panic!("oversize reached cloud"));
        for (entries, field, cap, index) in [
            (
                vec!["00".repeat(STREAM_ENTRY_CAP + 1)],
                "entry",
                STREAM_ENTRY_CAP,
                Some(0),
            ),
            (
                vec!["00".repeat(STREAM_ENTRY_CAP); 17],
                "batch",
                STREAM_BATCH_DATA_CAP,
                None,
            ),
            (vec!["00".to_owned(); 257], "count", STREAM_COUNT_CAP, None),
        ] {
            let mut expected = json!({"error":"too_large","field":field,"cap":cap});
            if let Some(index) = index {
                expected["index"] = json!(index);
            }
            let error = Context { ks: &f.ks }
                .execute(&spy, "stream.append", &json!({"seq":1,"entries":entries}))
                .unwrap_err();
            assert_eq!(error, expected, "decoded cap");
            assert_eq!(spy.calls.get(), 0);
        }
        let mut entries = vec!["00".repeat(STREAM_ENTRY_CAP); 16];
        entries.push("00".to_owned());
        assert_eq!(
            Context { ks: &f.ks }
                .execute(&spy, "stream.append", &json!({"seq":1,"entries":entries}))
                .unwrap_err(),
            json!({"error":"too_large","field":"batch","cap":STREAM_BATCH_DATA_CAP})
        );
        assert_eq!(spy.calls.get(), 0);
        for entries in [
            vec!["ff".repeat(STREAM_ENTRY_CAP)],
            vec!["ff".repeat(STREAM_ENTRY_CAP); 16],
            vec!["01".to_owned(); 256],
        ] {
            let n = entries.len();
            let spy = Spy::new(&f.chain, move |path, body| {
                assert_eq!(path, "stream/append");
                let request = StreamAppendRequest::decode(&body.unwrap()).unwrap();
                assert_eq!(request.entries.len(), n);
                Ok(serde_json::to_vec(&json!({"seq_end":n})).unwrap())
            });
            assert_eq!(
                Context { ks: &f.ks }
                    .execute(&spy, "stream.append", &json!({"seq":1,"entries":entries}))
                    .unwrap(),
                json!({"seq_end":n})
            );
            assert_eq!(spy.requests.get(), 1);
        }
    }

    #[test]
    fn append_seals_and_hashes_the_fence_without_sending_its_subject() {
        let f = Fixture::new();
        let spy = Spy::new(&f.chain, |path, body| {
            assert_eq!(path, "stream/append");
            let body = body.unwrap();
            assert!(!body.windows(15).any(|w| w == b"role:mc_curator"));
            let request = StreamAppendRequest::decode(&body).unwrap();
            assert_eq!(
                request.module_tag,
                StreamStableKeys::from_epoch_zero(Some(&[5; 32]))
                    .unwrap()
                    .module_tag("magic-context")
            );
            assert_eq!(request.seq, 7);
            let expected = StableKeys::from_epoch_zero(Some(&[5; 32]))
                .unwrap()
                .record_row_key(&RecordSubject::parse("role:mc_curator").unwrap());
            assert_eq!(
                request.fence,
                Some(StreamFence {
                    row_key: expected,
                    version: 3
                })
            );
            let e = StreamEnvelope::decode(&request.entries[0]).unwrap();
            assert_eq!(e.header.writer, f.ks.device_pseudonym);
            assert_eq!(e.header.seq, 7);
            assert_eq!(e.header.common.control_head, f.ks.control_head);
            assert_eq!(
                e.header.entry_digest,
                f.stable()
                    .entry_digest(&f.ks.device_pseudonym, &f.tag(), 7, &[255, 0, 254])
                    .unwrap()
            );
            assert_eq!(
                open_stream(&e, |_| Some([5; 32])).unwrap(),
                vec![255, 0, 254]
            );
            Ok(br#"{"seq_end":7}"#.to_vec())
        });
        assert_eq!(Context{ks:&f.ks}.execute(&spy,"stream.append",&json!({"seq":7,"entries":["ff00fe"],"fence":{"subject":"role:mc_curator","version":3}})).unwrap(),json!({"seq_end":7}));
    }

    #[test]
    fn token_preparation_reloads_signing_keys_before_sealing() {
        let old = Fixture::new();
        let mut fresh = Fixture::new();
        let old_signer = SigningKey::from_bytes(&[4; 32]);
        fresh.push(
            &old_signer,
            RecordBody::RosterRekey {
                old_pubkey: old_signer.verifying_key().to_bytes(),
                new_pubkey: SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
                device_pseudonym: [3; 16],
                ts: 2,
            },
        );
        fresh.ks.device_seed = [7; 32];
        fresh.ks.bmks.push((1, [6; 32]));
        struct Prepared {
            ks: RefCell<Option<crate::keystore::Keystore>>,
            chain: Vec<ControlRecord>,
        }
        impl Transport for Prepared {
            fn prepare(&self) -> Result<Option<crate::keystore::Keystore>> {
                Ok(self.ks.borrow_mut().take())
            }
            fn chain(&self) -> Result<Vec<ControlRecord>> {
                Ok(self.chain.clone())
            }
            fn request(&self, _: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>> {
                let request = StreamAppendRequest::decode(&body.unwrap()).unwrap();
                let e = StreamEnvelope::decode(&request.entries[0]).unwrap();
                assert_eq!(
                    e.header.common.control_head,
                    record_hash(self.chain.last().unwrap()),
                    "prepared control head"
                );
                assert_eq!(
                    e.header.common.signer,
                    SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
                    "prepared signer"
                );
                assert_eq!(e.header.common.key_id.epoch, 1, "prepared write epoch");
                assert_eq!(open_stream(&e, |_| Some([6; 32])).unwrap(), vec![255]);
                Ok(br#"{"seq_end":1}"#.to_vec())
            }
        }
        let spy = Prepared {
            ks: RefCell::new(Some(fresh.ks)),
            chain: fresh.chain,
        };
        Context { ks: &old.ks }
            .execute(&spy, "stream.append", &json!({"seq":1,"entries":["ff"]}))
            .unwrap();
    }

    #[test]
    fn unverified_chains_and_unavailable_epoch_zero_never_reach_stream_routes() {
        let mut f = Fixture::new();
        let mut broken = f.chain.clone();
        broken[0].sig[0] ^= 1;
        let spy = Spy::new(&broken, |_, _| {
            panic!("unverified chain reached stream route")
        });
        assert_eq!(
            Context { ks: &f.ks }.execute(
                &spy,
                "stream.append",
                &json!({"seq":1,"entries":["ff"]})
            ),
            Err(refusal("verify_failed"))
        );
        assert_eq!(spy.requests.get(), 0);
        f.ks.bmks.clear();
        let spy = Spy::new(&f.chain, |_, _| {
            panic!("missing epoch zero reached stream route")
        });
        assert_eq!(
            Context { ks: &f.ks }.execute(
                &spy,
                "stream.append",
                &json!({"seq":1,"entries":["ff"]})
            ),
            Err(refusal("key_unavailable"))
        );
        assert_eq!(spy.requests.get(), 0);
    }

    #[test]
    fn chain_failure_prevents_append_and_every_operation_is_offline_unavailable() {
        let f = Fixture::new();
        for (method, params) in [
            ("stream.append", json!({"seq":1,"entries":["00"]})),
            (
                "stream.read",
                json!({"device":hex(&f.ks.device_pseudonym),"after":0,"limit":1}),
            ),
            ("stream.heads", json!({})),
        ] {
            let mut spy = Spy::new(&f.chain, |_, _| {
                panic!("unreachable chain must prevent cloud calls")
            });
            spy.offline = true;
            assert_eq!(
                Context { ks: &f.ks }.execute(&spy, method, &params),
                Err(refusal("unavailable"))
            );
            assert_eq!(spy.requests.get(), 0, "chain failure sent request");
            let spy = Spy::new(&f.chain, |_, _| Err(refusal("unavailable")));
            assert_eq!(
                Context { ks: &f.ks }.execute(&spy, method, &params),
                Err(refusal("unavailable"))
            );
        }
        for status in [500, 502, 503, 504] {
            assert_eq!(
                cloud_error(crate::cloud::CloudError::Rejected(
                    status,
                    "bad gateway".into()
                )),
                refusal("unavailable")
            );
        }
        assert_eq!(
            cloud_error(crate::cloud::CloudError::Http("timed out".into())),
            refusal("unavailable")
        );
    }

    #[test]
    fn mint_refusals_require_the_explicit_non_member_code() {
        use crate::{cloud::CloudError, WorkerTargetUnavailable};

        for body in [
            r#"{"code":"access_denied"}"#,
            r#"{"code":"account_mismatch"}"#,
            r#"{"code":"sync_verification_failed"}"#,
            r#"{"code":"access_denied","detail":"device_not_enrolled"}"#,
            r#"{"error":"device_not_enrolled"}"#,
            "device_not_enrolled",
            "<html>Forbidden</html>",
        ] {
            assert_eq!(
                target_refusal(WorkerTargetUnavailable::MintFailed(CloudError::Rejected(
                    403,
                    body.into(),
                ))),
                refusal("unavailable"),
                "unrelated 403 must remain retryable: {body}"
            );
        }
        let body = r#"{"code":"device_not_enrolled"}"#;
        assert_eq!(
            target_refusal(WorkerTargetUnavailable::MintFailed(CloudError::Rejected(
                403,
                body.into(),
            ))),
            refusal("not_member")
        );
        for status in [401, 409, 500, 503] {
            assert_eq!(
                target_refusal(WorkerTargetUnavailable::MintFailed(CloudError::Rejected(
                    status,
                    body.into(),
                ))),
                refusal("unavailable")
            );
        }
        assert_eq!(
            target_refusal(WorkerTargetUnavailable::NotConfigured),
            refusal("unavailable")
        );
        assert_eq!(
            target_refusal(WorkerTargetUnavailable::MintFailed(CloudError::Http(
                "connection refused".into(),
            ))),
            refusal("unavailable")
        );
    }

    #[test]
    fn cloud_refusals_keep_metadata_under_error_body_detail_and_reject_other_codes() {
        let f = Fixture::new();
        for code in [
            "seq_moved",
            "seq_reused",
            "fence_stale",
            "storage_ceiling_exceeded",
            "verify_failed",
            "control_head_stale",
            "not_member",
        ] {
            let cloud = json!({"error":code,"head":42,"version":3});
            let spy = Spy::new(&f.chain, |_, _| Err(cloud.clone()));
            let error = Context { ks: &f.ks }
                .execute(&spy, "stream.append", &json!({"seq":1,"entries":["00"]}))
                .unwrap_err();
            let body: subc_protocol::ErrorBody = serde_json::from_value(error_body(error)).unwrap();
            assert_eq!(body.code, code);
            assert_eq!(body.detail, Some(json!({"head":42,"version":3})));
        }
        let spy = Spy::new(&f.chain, |_, _| {
            Err(json!({"error":"invalid_request","field":"after","head":0}))
        });
        assert_eq!(
            f.read(&spy, 1, 1),
            Err(invalid("after")),
            "after refusal maps locally"
        );
        assert_eq!(
            cloud_refusal(json!({"error":"unknown_remote"})),
            json!({"error":"verify_failed","cloud":"unknown_remote"})
        );
        for bytes in [
            b"not json".to_vec(),
            br#"{"seq_end":2}"#.to_vec(),
            br#"{"seq_end":1.0}"#.to_vec(),
            b"{}".to_vec(),
        ] {
            let spy = Spy::new(&f.chain, |_, _| Ok(bytes.clone()));
            assert_eq!(
                Context { ks: &f.ks }.execute(
                    &spy,
                    "stream.append",
                    &json!({"seq":1,"entries":["00"]})
                ),
                Err(malformed()),
                "malformed append reply"
            );
        }
    }

    #[test]
    fn read_returns_the_valid_prefix_and_pins_first_failure_order() {
        let f = Fixture::new();
        let good = f.envelope(2, b"second");
        let check = |bad: StreamEnvelope, reason: &str| {
            let spy = Spy::page(
                &f.chain,
                StreamPage {
                    head: 3,
                    entries: vec![
                        StreamPageEntry {
                            seq: 1,
                            wire: f.envelope(1, b"first").encode(),
                        },
                        StreamPageEntry {
                            seq: 2,
                            wire: bad.encode(),
                        },
                        StreamPageEntry {
                            seq: 3,
                            wire: f.envelope(3, b"third").encode(),
                        },
                    ],
                },
            );
            assert_eq!(
                f.read(&spy, 0, 3).unwrap(),
                json!({"entries":[{"seq":1,"bytes":hex(b"first")}],"head":3,"invalid":{"seq":2,"reason":reason}}),
                "first failure: {reason}"
            );
            assert_eq!(
                f.read(
                    &Spy::page(&f.chain, page(3, vec![f.envelope(3, b"third")])),
                    2,
                    1
                )
                .unwrap(),
                json!({"entries":[{"seq":3,"bytes":hex(b"third")}],"head":3})
            );
        };
        for field in ["account", "writer", "tag", "seq"] {
            let mut bad = good.clone();
            match field {
                "account" => bad.header.common.account_id = [8; 16],
                "writer" => bad.header.writer = [8; 16],
                "tag" => bad.header.module_tag = [8; 32],
                _ => bad.header.seq = 3,
            }
            // Leave the signature broken too: metadata must win over signature.
            check(bad, "metadata_mismatch");
        }
        let mut bad = good.clone();
        bad.signature[0] ^= 1;
        check(bad, "signature_invalid");
        let mut bad = good.clone();
        bad.header.common.control_head = [8; 32];
        resign(&mut bad, 4);
        check(bad, "signature_invalid");
        let mut bad = good.clone();
        bad.header.common.control_seq += 1;
        resign(&mut bad, 4);
        check(bad, "signature_invalid");
        let mut bad = good.clone();
        bad.ciphertext[0] ^= 1;
        resign(&mut bad, 4);
        check(bad, "open_failed");
        let mut bad = good.clone();
        bad.header.entry_digest = [8; 32];
        let bad = seal_stream(
            bad.header,
            b"second",
            &[5; 32],
            &SigningKey::from_bytes(&[4; 32]),
        )
        .unwrap();
        check(bad, "metadata_mismatch");
        let mut bad = good.clone();
        bad.header.common.key_id.epoch = 99;
        resign(&mut bad, 4);
        bad.signature[0] ^= 1;
        check(bad, "signature_invalid");
        let spy = Spy::page(
            &f.chain,
            StreamPage {
                head: 3,
                entries: vec![
                    StreamPageEntry {
                        seq: 1,
                        wire: f.envelope(1, b"first").encode(),
                    },
                    StreamPageEntry {
                        seq: 2,
                        wire: vec![0],
                    },
                    StreamPageEntry {
                        seq: 3,
                        wire: f.envelope(3, b"third").encode(),
                    },
                ],
            },
        );
        assert_eq!(
            f.read(&spy, 0, 3).unwrap()["invalid"],
            json!({"seq":2,"reason":"open_failed"}),
            "decode failure precedes metadata"
        );
        let spy = Spy::page(
            &f.chain,
            StreamPage {
                head: 3,
                entries: vec![StreamPageEntry {
                    seq: 2,
                    wire: vec![0],
                }],
            },
        );
        assert_eq!(
            f.read(&spy, 0, 3).unwrap(),
            json!({"entries":[],"head":3,"invalid":{"seq":1,"reason":"gap"}}),
            "gap precedes decode"
        );
    }

    #[test]
    fn missing_epoch_key_cuts_a_page_without_marking_an_invalid_entry() {
        let f = Fixture::new();
        let mut missing = f.envelope(2, b"second");
        missing.header.common.key_id.epoch = 1;
        resign(&mut missing, 4);
        let spy = Spy::page(
            &f.chain,
            page(2, vec![f.envelope(1, b"first"), missing.clone()]),
        );
        assert_eq!(
            f.read(&spy, 0, 2).unwrap(),
            json!({"entries":[{"seq":1,"bytes":hex(b"first")}],"head":2}),
            "missing key must cut cleanly"
        );
        let spy = Spy::page(&f.chain, page(2, vec![missing]));
        assert_eq!(
            f.read(&spy, 1, 1),
            Err(refusal("key_unavailable")),
            "first missing key must refuse"
        );
    }

    #[test]
    fn read_gaps_cuts_and_end_positions_are_distinct() {
        let f = Fixture::new();
        for (after, head) in [(0, 0), (2, 2), (MAX_SQL_INTEGER, MAX_SQL_INTEGER)] {
            assert_eq!(
                f.read(&Spy::page(&f.chain, page(head, vec![])), after, 1)
                    .unwrap(),
                json!({"entries":[],"head":head})
            );
        }
        assert_eq!(
            f.read(&Spy::page(&f.chain, page(1, vec![])), 2, 1),
            Err(invalid("after"))
        );
        for (after, head) in [(0, 3), (2, 3)] {
            assert_eq!(
                f.read(&Spy::page(&f.chain, page(head, vec![])), after, 1)
                    .unwrap(),
                json!({"entries":[],"head":head,"invalid":{"seq":after+1,"reason":"gap"}}),
                "empty page before head is a gap"
            );
        }
        assert_eq!(
            f.read(
                &Spy::page(&f.chain, page(3, vec![f.envelope(1, b"a")])),
                0,
                3
            )
            .unwrap(),
            json!({"entries":[{"seq":1,"bytes":"61"}],"head":3}),
            "short nonempty page is a cut"
        );
        assert_eq!(
            f.read(
                &Spy::page(
                    &f.chain,
                    page(3, vec![f.envelope(1, b"a"), f.envelope(3, b"c")])
                ),
                0,
                3
            )
            .unwrap()["invalid"],
            json!({"seq":2,"reason":"gap"})
        );
    }

    #[test]
    fn malformed_or_out_of_window_pages_are_whole_call_refusals() {
        let f = Fixture::new();
        let good = page(3, vec![f.envelope(1, b"a")]).encode().unwrap();
        let mut trailing = good.clone();
        trailing.push(0);
        let mut truncated = good.clone();
        truncated.pop();
        let mut descending = page(3, vec![f.envelope(1, b"a"), f.envelope(2, b"b")])
            .encode()
            .unwrap();
        let second = 13 + 12 + f.envelope(1, b"a").encode().len();
        descending[second..second + 8].copy_from_slice(&1u64.to_le_bytes());
        for (bytes, after, limit) in [
            (trailing, 0, 1),
            (truncated, 0, 1),
            (descending, 0, 2),
            (
                page(3, vec![f.envelope(1, b"a"), f.envelope(2, b"b")])
                    .encode()
                    .unwrap(),
                0,
                1,
            ),
            (page(3, vec![f.envelope(2, b"b")]).encode().unwrap(), 0, 1),
            (good, 1, 1),
        ] {
            let spy = Spy::new(&f.chain, |_, _| Ok(bytes.clone()));
            assert_eq!(
                f.read(&spy, after, limit),
                Err(malformed()),
                "page framing or request window was accepted"
            );
        }
    }

    #[test]
    fn reads_bind_the_writer_to_historical_rosters_across_rekey_and_revocation() {
        let mut f = Fixture::new();
        let before = f.envelope(1, b"before");
        let original = SigningKey::from_bytes(&[4; 32]);
        let other = SigningKey::from_bytes(&[8; 32]);
        f.push(
            &original,
            RecordBody::RosterAdd {
                new_pubkey: other.verifying_key().to_bytes(),
                device_pseudonym: [8; 16],
                ts: 2,
            },
        );
        let mut impersonated = f.envelope(2, b"impersonated");
        impersonated.header.common.signer = other.verifying_key().to_bytes();
        let impersonated =
            seal_stream(impersonated.header, b"impersonated", &[5; 32], &other).unwrap();
        let spy = Spy::page(&f.chain, page(2, vec![before.clone(), impersonated]));
        assert_eq!(
            f.read(&spy, 0, 2).unwrap()["invalid"],
            json!({"seq":2,"reason":"signature_invalid"}),
            "another member cannot sign for the writer"
        );
        drop(spy);
        let rekeyed = SigningKey::from_bytes(&[7; 32]);
        f.push(
            &original,
            RecordBody::RosterRekey {
                old_pubkey: original.verifying_key().to_bytes(),
                new_pubkey: rekeyed.verifying_key().to_bytes(),
                device_pseudonym: [3; 16],
                ts: 3,
            },
        );
        f.ks.device_seed = [7; 32];
        let after = f.envelope(2, b"after");
        f.push(
            &other,
            RecordBody::RosterRevoke {
                revoked_pubkey: rekeyed.verifying_key().to_bytes(),
                reason_class: 0,
                ts: 4,
            },
        );
        let spy = Spy::page(&f.chain, page(2, vec![before, after]));
        assert_eq!(
            f.read(&spy, 0, 2).unwrap(),
            json!({"entries":[{"seq":1,"bytes":hex(b"before")},{"seq":2,"bytes":hex(b"after")}],"head":2}),
            "historical entries survive revocation and rekey"
        );
    }

    #[test]
    fn heads_identifies_the_account_and_self_device() {
        let f = Fixture::new();
        let spy = Spy::new(&f.chain, |_, body| {
            let request = StreamHeadsRequest::decode(&body.unwrap()).unwrap();
            StreamHeadsResponse {
                heads: request
                    .writers
                    .iter()
                    .map(|writer| StreamHead {
                        writer: *writer,
                        head: 0,
                    })
                    .collect(),
            }
            .encode()
            .map_err(crypto)
        });
        let result = Context { ks: &f.ks }
            .execute(&spy, "stream.heads", &json!({}))
            .unwrap();
        assert_eq!(
            result["account"],
            hex(&f.ks.account_id),
            "heads must expose the keystore account"
        );
        assert_eq!(
            result["device"],
            hex(&f.ks.device_pseudonym),
            "heads must expose the keystore device"
        );
        let devices = result["devices"].as_array().unwrap();
        let self_row = devices.iter().find(|row| row["self"] == true).unwrap();
        assert_eq!(result["device"], self_row["device"]);
    }

    #[test]
    fn heads_replay_all_rosters_sort_deduplicate_and_chunk_at_64() {
        let mut f = Fixture::new();
        let original = SigningKey::from_bytes(&[4; 32]);
        for i in 10..75u8 {
            f.push(
                &original,
                RecordBody::RosterAdd {
                    new_pubkey: SigningKey::from_bytes(&[i; 32]).verifying_key().to_bytes(),
                    device_pseudonym: [i; 16],
                    ts: i as u64,
                },
            );
        }
        f.push(
            &original,
            RecordBody::RosterRevoke {
                revoked_pubkey: SigningKey::from_bytes(&[10; 32]).verifying_key().to_bytes(),
                reason_class: 0,
                ts: 80,
            },
        );
        let chunks = RefCell::new(Vec::new());
        let spy = Spy::new(&f.chain, |path, body| {
            assert_eq!(path, "stream-heads");
            let request = StreamHeadsRequest::decode(&body.unwrap()).unwrap();
            assert_eq!(request.module_tag, f.tag());
            chunks.borrow_mut().push(request.writers.len());
            StreamHeadsResponse {
                heads: request
                    .writers
                    .iter()
                    .map(|writer| StreamHead {
                        writer: *writer,
                        head: if *writer == [10; 16] { 9 } else { 0 },
                    })
                    .collect(),
            }
            .encode()
            .map_err(crypto)
        });
        let result = Context { ks: &f.ks }
            .execute(&spy, "stream.heads", &json!({}))
            .unwrap();
        assert_eq!(*chunks.borrow(), vec![64, 2], "heads must chunk at 64");
        let devices = result["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 66, "roster history union");
        assert_eq!(
            devices[0],
            json!({"device":hex(&[3;16]),"head":0,"self":true})
        );
        assert_eq!(
            devices[1],
            json!({"device":hex(&[10;16]),"head":9,"self":false}),
            "revoked writer must remain in heads"
        );
        assert!(
            devices
                .windows(2)
                .all(|d| d[0]["device"].as_str() < d[1]["device"].as_str()),
            "heads order"
        );
        assert_eq!(
            devices.iter().filter(|d| d["self"] == true).count(),
            1,
            "only caller is self"
        );
        let spy = Spy::new(&f.chain, |_, _| panic!("unknown device created a head"));
        let error = Context { ks: &f.ks }
            .execute(
                &spy,
                "stream.read",
                &json!({"device":hex(&[99;16]),"after":0,"limit":1}),
            )
            .unwrap_err();
        assert_eq!(
            error,
            json!({"error":"unknown_device","device":hex(&[99;16])})
        );
        assert_eq!(spy.requests.get(), 0);
    }

    #[test]
    fn byte_bounded_pages_resume_through_256_maximum_entries_without_a_cache() {
        let f = Fixture::new();
        let wires = (1..=256)
            .map(|seq| f.envelope(seq, &vec![seq as u8; 65_536]).encode())
            .collect::<Vec<_>>();
        let spy = Spy::new(&f.chain, |path, body| {
            assert!(body.is_none());
            let after = path
                .split("after=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            let mut size = 0;
            let entries = wires
                .iter()
                .enumerate()
                .skip(after)
                .take_while(|(_, wire)| {
                    size += wire.len();
                    size <= 1_048_576
                })
                .map(|(index, wire)| StreamPageEntry {
                    seq: index as u64 + 1,
                    wire: wire.clone(),
                })
                .collect();
            StreamPage { head: 256, entries }.encode().map_err(crypto)
        });
        let mut after = 0;
        while after < 256 {
            let reply = f.read(&spy, after, 256).unwrap();
            assert_eq!(reply["head"], 256);
            assert!(reply.get("invalid").is_none(), "a byte cut is not a gap");
            let entries = reply["entries"].as_array().unwrap();
            assert!(!entries.is_empty(), "read page must make progress");
            let mut size = 0;
            for entry in entries {
                after += 1;
                assert_eq!(entry["seq"], after, "resumed page sequence");
                assert_eq!(
                    crate::hex_decode(entry["bytes"].as_str().unwrap()).unwrap(),
                    vec![after as u8; 65_536]
                );
                size += 65_536;
            }
            assert!(size <= 1_048_576);
            assert!(serde_json::to_vec(&json!({"result":reply})).unwrap().len() <= 4_194_283);
        }
        let calls = spy.requests.get();
        f.read(&spy, 0, 256).unwrap();
        assert_eq!(
            spy.requests.get(),
            calls + 1,
            "a repeated read must reach the cloud"
        );
    }

    #[test]
    fn heads_refuse_malformed_or_substituted_responses() {
        let f = Fixture::new();
        for bytes in [
            vec![0],
            StreamHeadsResponse {
                heads: vec![StreamHead {
                    writer: [99; 16],
                    head: 0,
                }],
            }
            .encode()
            .unwrap(),
        ] {
            let spy = Spy::new(&f.chain, |_, _| Ok(bytes.clone()));
            assert_eq!(
                Context { ks: &f.ks }.execute(&spy, "stream.heads", &json!({})),
                Err(malformed()),
                "heads reply binding"
            );
        }
    }

    #[test]
    fn maximum_json_append_request_and_read_reply_fit_daemon_body() {
        let f = Fixture::new();
        // Split the full raw-byte budget over the maximum count. The longest
        // valid subject and exact SQL positions bound JSON's variable fields.
        let entries = vec!["ff".repeat(STREAM_BATCH_DATA_CAP / STREAM_COUNT_CAP); STREAM_COUNT_CAP];
        let request = json!({"method":"stream.append","params":{"seq":MAX_SQL_INTEGER-255,"entries":entries,
            "fence":{"subject":format!("role:{}","a".repeat(251)),"version":MAX_SQL_INTEGER}}});
        assert!(
            serde_json::to_vec(&request).unwrap().len() <= 4_194_283,
            "maximal append JSON exceeded daemon body"
        );
        Request::parse("stream.append", &request["params"])
            .unwrap_or_else(|_| panic!("maximal append rejected"));
        let spy = Spy::new(&f.chain, |_, body| {
            assert_eq!(
                body.unwrap().len(),
                STREAM_APPEND_BODY_CAP,
                "maximal append wire"
            );
            Ok(serde_json::to_vec(&json!({"seq_end":MAX_SQL_INTEGER})).unwrap())
        });
        Context { ks: &f.ks }
            .execute(&spy, "stream.append", &request["params"])
            .unwrap();
        // Using 256 sequence fields and the full raw-byte budget is an upper
        // bound even though envelope overhead makes that combination impossible.
        let upper = json!({"result":{"entries":(0..256).map(|i|json!({"seq":MAX_SQL_INTEGER-i,"bytes":"ff".repeat(4096)})).collect::<Vec<_>>(),
            "head":MAX_SQL_INTEGER,"invalid":{"seq":MAX_SQL_INTEGER,"reason":"metadata_mismatch"}}});
        assert!(
            serde_json::to_vec(&upper).unwrap().len() <= 4_194_283,
            "maximal read JSON exceeded daemon body"
        );
        let n = STREAM_PAGE_DATA_CAP / STREAM_COUNT_CAP - STREAM_ENVELOPE_OVERHEAD;
        let envelopes = (0..256)
            .map(|i| f.envelope(MAX_SQL_INTEGER - 255 + i, &vec![255; n]))
            .collect();
        let maximal = page(MAX_SQL_INTEGER, envelopes);
        assert_eq!(
            maximal
                .entries
                .iter()
                .map(|row| row.wire.len())
                .sum::<usize>(),
            STREAM_PAGE_DATA_CAP
        );
        let spy = Spy::page(&f.chain, maximal);
        let reply = json!({"result":f.read(&spy,MAX_SQL_INTEGER-256,256).unwrap()});
        assert_eq!(reply["result"]["entries"].as_array().unwrap().len(), 256);
        assert!(serde_json::to_vec(&reply).unwrap().len() <= 4_194_283);
    }

    fn frame(channel: u16, epoch: u32, body: Value) -> subc_protocol::Frame {
        subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            crate::control_flags(),
            channel,
            epoch,
            42,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap()
    }
    #[tokio::test]
    async fn callers_methods_and_epochs_are_isolated_at_the_service_boundary() {
        let f = Fixture::new();
        let spy = Spy::new(&f.chain, |_, _| panic!("forbidden caller used transport"));
        for caller in [
            None,
            Some(serde_json::from_value(json!({"kind":"direct"})).unwrap()),
            Some(principal("entorhinal")),
            Some(principal("another-module")),
            Some(principal(ALLOWED_MODULE)),
        ] {
            for scoped in [false, true] {
                if caller == Some(principal(ALLOWED_MODULE)) && !scoped {
                    continue;
                }
                for method in METHODS {
                    assert!(!admit(caller.as_ref(), scoped), "caller admission");
                    let binding = crate::agent_sync::Binding {
                        kind: crate::agent_sync::BindingKind::DeviceStreams,
                        epoch: 1,
                        principal: caller.clone(),
                        scoped,
                    };
                    let result = authorize(Some(&binding), 1, method)
                        .and_then(|()| Context { ks: &f.ks }.execute(&spy, method, &json!({})));
                    assert_eq!(result, Err(refusal("caller_forbidden")));
                    assert_eq!(spy.calls.get(), 0, "forbidden caller reached transport");
                    let state = std::sync::Arc::new(crate::EngramState::default());
                    state.agent_routes.lock().unwrap().insert(
                        9,
                        crate::agent_sync::Binding {
                            kind: crate::agent_sync::BindingKind::DeviceStreams,
                            epoch: 1,
                            principal: caller.clone(),
                            scoped,
                        },
                    );
                    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
                    serve(
                        frame(9, 1, json!({"method":method,"params":{}})),
                        &tx,
                        &state,
                    )
                    .await
                    .unwrap();
                    let response = rx.recv().await.unwrap();
                    let error: subc_protocol::ErrorBody =
                        serde_json::from_slice(&response.body).unwrap();
                    assert_eq!(error.code, "caller_forbidden", "wire caller refusal");
                }
            }
        }
        assert!(admit(Some(&principal("magic-context")), false));
        let state = std::sync::Arc::new(crate::EngramState::default());
        state.agent_routes.lock().unwrap().insert(
            9,
            crate::agent_sync::Binding {
                kind: crate::agent_sync::BindingKind::DeviceStreams,
                epoch: 1,
                principal: Some(principal(ALLOWED_MODULE)),
                scoped: false,
            },
        );
        for method in ["record.read", "identity_log.read", "session.read"] {
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            serve(
                frame(9, 1, json!({"method":method,"params":{}})),
                &tx,
                &state,
            )
            .await
            .unwrap();
            let response = rx.recv().await.unwrap();
            let error: subc_protocol::ErrorBody = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(
                error.code, "invalid_request",
                "device streams unknown method"
            );
            assert_eq!(
                error.detail,
                Some(json!({"method":method,"service":"device-streams"})),
                "device streams unknown method names the method and service"
            );
            assert!(error.message.contains(method), "{}", error.message);
        }
        state
            .agent_routes
            .lock()
            .unwrap()
            .get_mut(&9)
            .unwrap()
            .principal = None;
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        serve(
            frame(9, 1, json!({"method":"record.read","params":{}})),
            &tx,
            &state,
        )
        .await
        .unwrap();
        let error: subc_protocol::ErrorBody =
            serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        assert_eq!(
            error.code, "invalid_request",
            "device streams unknown method precedes caller admission"
        );
        state
            .agent_routes
            .lock()
            .unwrap()
            .get_mut(&9)
            .unwrap()
            .principal = Some(principal(ALLOWED_MODULE));
        serve(
            frame(9, 2, json!({"method":"stream.heads","params":{}})),
            &tx,
            &state,
        )
        .await
        .unwrap();
        let error: subc_protocol::ErrorBody =
            serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        assert_eq!(error.code, "caller_forbidden", "stale binding epoch");
        for method in METHODS {
            assert!(
                !crate::agent_sync::METHODS.contains(method),
                "stream methods leaked to agent sync"
            );
            crate::agent_sync::serve(
                frame(9, 1, json!({"method":method,"params":{}})),
                &tx,
                &state,
            )
            .await
            .unwrap();
            let error: subc_protocol::ErrorBody =
                serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
            assert_eq!(error.code, "invalid_request", "agent sync unknown method");
        }
    }

    #[tokio::test]
    async fn manifest_bind_frame_dispatch_and_goodbye_use_the_device_streams_kind() {
        assert_eq!(SERVICE_ID, "device-streams");
        assert_eq!(METHODS, &["stream.append", "stream.read", "stream.heads"]);
        let manifest = serde_json::to_value(crate::manifest("engram")).unwrap();
        let providers = manifest["provides"].as_array().unwrap();
        let service = providers
            .iter()
            .find(|p| p["service_id"] == SERVICE_ID)
            .expect("device streams manifest provider");
        assert_eq!(service["operations"], json!(METHODS));
        let state = std::sync::Arc::new(crate::EngramState::default());
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let bind: crate::ModuleControlRequest = serde_json::from_value(json!({
            "op":"route.bind","route_channel":9,"epoch":3,
            "target":{"kind":"internal_service","module_id":"engram","service_id":SERVICE_ID},
            "identity":subc_protocol::BindIdentity::new("stream-test","session-1"),
            "principal":{"kind":"reserved","module_id":ALLOWED_MODULE},"scope":null
        }))
        .unwrap();
        crate::handle_frame(
            frame(0, 0, serde_json::to_value(bind).unwrap()),
            &tx,
            &state,
        )
        .await
        .unwrap();
        assert_eq!(
            rx.recv().await.unwrap().header.ty,
            subc_protocol::FrameType::Response,
            "device streams bind ack"
        );
        assert_eq!(
            state.agent_routes.lock().unwrap()[&9].kind,
            crate::agent_sync::BindingKind::DeviceStreams,
            "binding kind"
        );
        // No keystore is installed. Only device-stream dispatch can answer this
        // locally invalid stream request with its typed field metadata.
        crate::handle_frame(
            frame(
                9,
                3,
                json!({"method":"stream.append","params":{"seq":0,"entries":["00"]}}),
            ),
            &tx,
            &state,
        )
        .await
        .unwrap();
        let response = rx.recv().await.unwrap();
        let error: subc_protocol::ErrorBody = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            error.code, "invalid",
            "frame dispatch must reach device streams"
        );
        assert_eq!(
            error.detail,
            Some(json!({"field":"seq"})),
            "frame dispatch must reach device streams"
        );
        let goodbye = subc_protocol::Frame::build(
            subc_protocol::FrameType::Goodbye,
            crate::control_flags(),
            9,
            3,
            43,
            vec![],
        )
        .unwrap();
        crate::handle_frame(goodbye, &tx, &state).await.unwrap();
        assert!(!state.agent_routes.lock().unwrap().contains_key(&9));
    }
}

/// Entorhinal tells "no engram here" (`key_unavailable`, stop) from an outage
/// (`unavailable`, retry) by these codes, so a vault or keystore failure must
/// never read as a missing enrollment, and the vault's own codes stay off this
/// service.
#[cfg(test)]
mod enrollment_refusal_tests {
    use super::*;

    fn code(state: &crate::EngramState) -> Value {
        execute(state, "stream.heads", &json!({})).unwrap_err()["error"].clone()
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
    }

    #[test]
    fn an_unreadable_keystore_is_unavailable() {
        let _kdf_slot = crate::test_support::kdf();
        let (path, state) = crate::test_support::ceremony_test_state();
        std::fs::write(path.join("keystore.json"), b"{not json").unwrap();
        assert_eq!(code(&state), "unavailable");
    }
}
