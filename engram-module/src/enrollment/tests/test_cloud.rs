use crate::test_support::{mock_read_request_with_headers, mock_respond};
use engram_core::device_name::{DeviceNameRecord, MAX_SEALED_LEN, MIN_SEALED_LEN};
use engram_core::{cloud::sync, control, jwt::b64url_encode};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

type AfterAnswer = Box<dyn FnOnce(&mut Vec<control::ControlRecord>) + Send>;
type ObserveControlSend = Box<dyn FnMut(&[u8]) + Send>;
type CompetingRotation =
    Box<dyn FnOnce(&[control::ControlRecord]) -> control::ControlRecord + Send>;

pub(crate) struct CloudState {
    pub chain: Vec<control::ControlRecord>,
    /// What happens to the history right after the next "sync", "auth" or
    /// "chain" was answered, as by another computer.
    pub after_answer: Option<(&'static str, AfterAnswer)>,
    pub sent: Vec<Vec<u8>>,
    pub refuse_append: bool,
    pub refuse_rotation: bool,
    pub refuse_rekey: bool,
    pub unreadable: bool,
    pub before_append: Option<control::ControlRecord>,
    pub before_rotation: Option<CompetingRotation>,
    pub after_reset: Option<control::ControlRecord>,
    pub wrappers: std::collections::BTreeMap<String, Vec<u8>>,
    /// How many of the next rotations find the copy they name gone.
    pub lose_copies: u32,
    pub drop_append_and_readback: bool,
    pub drop_rekey_and_readback: bool,
    pub enforce_capacity: bool,
    pub observe_send: Option<ObserveControlSend>,
    pub sync_fault: Option<SyncFault>,
    pub requests: Vec<(String, String)>,
    pub refuse_device_name: bool,
    /// Computers reported as not yet reading RecoveryRenew. A RecoveryRenew
    /// append is refused `readers_not_ready` while any are listed.
    pub readers_pending: Vec<[u8; 16]>,
    pub setup_permit: Option<SetupPermit>,
    pub setup_drop_genesis_reply: bool,
    /// Serve every computer at this one address and judge each by its own key,
    /// as the Worker does: a sign-in at an old head is stale, and a key that the
    /// history no longer lists is refused.
    pub judge_by_key: bool,
    /// Answer everything with this status and body, as for an account that
    /// doesn't exist.
    pub answer_all: Option<(u16, &'static str)>,
    /// The rows of the list of backups. `None` refuses it.
    pub generations: Option<Vec<Value>>,
    /// The cloud's clock, if it isn't the one of the test.
    pub now_ms: Option<u64>,
    /// When a computer last renewed its lease or gave it back.
    pub contacts: BTreeMap<[u8; 16], u64>,
    /// Changes what a read of the list says about the last contact.
    pub contact_reply: Option<fn(&mut Value)>,
    device_names: BTreeMap<[u8; 16], DeviceNameRecord>,
}

#[derive(Clone, Copy)]
pub(crate) enum SyncFault {
    NotEnrolled,
    Auth,
    Transport,
    Malformed,
    RouteMissing,
}

impl CloudState {
    fn answered(&mut self, family: &str) {
        if let Some((_, change)) = self.after_answer.take_if(|(after, _)| *after == family) {
            change(&mut self.chain);
        }
    }
}

pub(crate) struct TestCloud {
    pub url: String,
    pub state: Arc<Mutex<CloudState>>,
    stop: std::sync::mpsc::Sender<()>,
    addr: SocketAddr,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TestCloud {
    pub fn start(chain: Vec<control::ControlRecord>, joiner: Option<[u8; 32]>) -> Self {
        let state = Arc::new(Mutex::new(CloudState {
            chain,
            after_answer: None,
            sent: Vec::new(),
            refuse_append: false,
            refuse_rotation: false,
            refuse_rekey: false,
            unreadable: false,
            before_append: None,
            before_rotation: None,
            after_reset: None,
            wrappers: Default::default(),
            lose_copies: 0,
            drop_append_and_readback: false,
            drop_rekey_and_readback: false,
            enforce_capacity: false,
            observe_send: None,
            sync_fault: None,
            requests: Vec::new(),
            refuse_device_name: false,
            readers_pending: Vec::new(),
            setup_permit: None,
            setup_drop_genesis_reply: false,
            judge_by_key: false,
            answer_all: None,
            generations: Some(Vec::new()),
            now_ms: None,
            contacts: BTreeMap::new(),
            contact_reply: None,
            device_names: BTreeMap::new(),
        }));
        Self::serve_device(state, joiner)
    }

    pub fn for_device(&self, device: [u8; 32]) -> Self {
        Self::serve_device(self.state.clone(), Some(device))
    }

    fn serve_device(state: Arc<Mutex<CloudState>>, joiner: Option<[u8; 32]>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = state.clone();
        let (stop, stopping) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut sync_key = Zeroizing::new([0; 32]);
            getrandom::getrandom(&mut *sync_key).unwrap();
            for stream in listener.incoming() {
                if stopping.try_recv().is_ok() {
                    break;
                }
                serve(
                    &mut stream.unwrap(),
                    &mut worker.lock().unwrap(),
                    joiner,
                    &sync_key,
                );
            }
        });
        Self {
            url: format!("http://{addr}"),
            state,
            stop,
            addr,
            thread: Some(thread),
        }
    }
}

impl Drop for TestCloud {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        let _ = TcpStream::connect(self.addr);
        let finished = self.thread.take().unwrap().join();
        if !std::thread::panicking() {
            finished.unwrap();
        }
    }
}

fn serve(
    stream: &mut TcpStream,
    state: &mut CloudState,
    joiner: Option<[u8; 32]>,
    sync_key: &[u8; 32],
) {
    let (method, path, body, headers) = mock_read_request_with_headers(stream);
    state.requests.push((method.clone(), path.clone()));
    if let Some((status, body)) = state.answer_all {
        let now = state
            .setup_permit
            .as_ref()
            .map_or(1_797_930_000_000, |permit| permit.now_ms);
        write!(
            stream,
            "HTTP/1.1 {status} Refused\r\nDate: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            http_date(now),
            body.len()
        )
        .unwrap();
        return;
    }
    let family = path.rsplit('/').next().unwrap();
    let mut joiner = joiner;
    if state.judge_by_key && matches!(family, "sync-challenge" | "sync" | "auth") {
        let roster = control::verify_chain(&state.chain).unwrap();
        let key = match family {
            "sync-challenge" => crate::hex_to_32(&headers["x-engram-device-key"]).unwrap(),
            "sync" => {
                serde_json::from_slice::<sync::SyncRequest>(&body)
                    .unwrap()
                    .device_public
            }
            _ => {
                let end = 4 + u32::from_le_bytes(body[..4].try_into().unwrap()) as usize;
                let signed = engram_core::signed_req::req_from_bytes(&body[4..end]).unwrap();
                if signed.control_head != roster.head {
                    return reject(stream, 409, "device_auth_account_mismatch");
                }
                signed.signer_pubkey
            }
        };
        if !roster.devices.contains_key(&key) {
            return reject(stream, 403, "device_not_enrolled");
        }
        joiner = Some(key);
    }
    if let Some(permit) = &state.setup_permit {
        let token = headers.get("x-engram-enable-attestation");
        let wrapper = method == "PUT" && path.starts_with("/wrapper/");
        let lifecycle = method == "POST" && family == "lifecycle";
        if token.is_some() || wrapper || lifecycle {
            if token != Some(&permit.jwt) || permit.now_ms >= permit.expiry_ms {
                return reject(stream, 401, "unauthorized");
            }
            if headers.contains_key("authorization") {
                return reject(stream, 403, "unexpected_credential");
            }
            if wrapper {
                if family != permit.locator || *blake3::hash(&body).as_bytes() != permit.copy_hash {
                    return reject(stream, 403, "attestation_binding");
                }
                if !state.chain.is_empty() {
                    return reject(stream, 403, "wrapper_signature_required");
                }
                state.wrappers.insert(family.to_owned(), body);
                return mock_respond(stream, "application/json", br#"{"status":"created"}"#);
            }
            if !lifecycle {
                return reject(stream, 403, "attestation_forbidden");
            }
            if path != format!("/a/{}/lifecycle", permit.account) {
                return reject(stream, 401, "unauthorized");
            }
            let request: Value = serde_json::from_slice(&body).unwrap();
            if request["operation"] != "genesis_create" {
                return reject(stream, 403, "attestation_forbidden");
            }
            let wire: Vec<u8> = serde_json::from_value(request["control_record"].clone()).unwrap();
            let record = control::record_from_bytes(&wire).unwrap();
            if control::record_hash(&record) != permit.genesis_hash {
                return reject(stream, 403, "attestation_binding");
            }
            if let Some(first) = state.chain.first() {
                if control::record_to_bytes(first) != wire {
                    return reject(stream, 409, "genesis_exists");
                }
            } else {
                if !state.wrappers.contains_key(&permit.locator) {
                    return reject(stream, 409, "recovery_copy_missing");
                }
                state.chain.push(record);
                if state.setup_drop_genesis_reply {
                    state.setup_drop_genesis_reply = false;
                    return;
                }
            }
            return mock_respond(stream, "application/json", br#"{"applied":true}"#);
        }
        if family == "sync-challenge" {
            let enrolled = control::verify_chain(&state.chain)
                .ok()
                .is_some_and(|roster| {
                    joiner.is_some_and(|device| roster.devices.contains_key(&device))
                });
            if !enrolled {
                let date = http_date(permit.now_ms);
                let body = br#"{"code":"device_not_enrolled"}"#;
                write!(stream, "HTTP/1.1 403 Forbidden\r\nDate: {date}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                stream.write_all(body).unwrap();
                return;
            }
        }
    }
    if family == "sync-challenge" {
        if state.chain.is_empty() {
            stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\naccount not found").unwrap();
            return;
        }
        match state.sync_fault {
            Some(SyncFault::Transport) => return,
            Some(SyncFault::Auth) => return reject(stream, 401, "unauthorized"),
            Some(SyncFault::NotEnrolled) => return reject(stream, 403, "device_not_enrolled"),
            Some(SyncFault::RouteMissing) => {
                stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found").unwrap();
                return;
            }
            Some(SyncFault::Malformed) => {
                mock_respond(stream, "application/json", b"{");
                return;
            }
            None => {}
        }
    }
    if let Some(locator) = path.strip_prefix("/wrapper/").filter(|_| method == "PUT") {
        if state
            .wrappers
            .get(locator)
            .is_some_and(|existing| existing != &body)
        {
            return reject(stream, 409, "wrapper_conflict");
        }
        state.wrappers.insert(locator.to_owned(), body);
        mock_respond(stream, "application/json", br#"{"status":"created"}"#);
        return;
    }
    if let Some(locator) = path.strip_prefix("/wrapper/").filter(|_| method == "GET") {
        match state.wrappers.get(locator) {
            Some(wire) => mock_respond(stream, "application/octet-stream", wire),
            None => reject(stream, 404, "wrapper_missing"),
        }
        return;
    }
    if method == "POST" && family == "lifecycle" {
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["operation"], "genesis_create");
        if !state.chain.is_empty() {
            return reject(stream, 409, "genesis_exists");
        }
        let wire: Vec<u8> = serde_json::from_value(body["control_record"].clone()).unwrap();
        state.chain.push(control::record_from_bytes(&wire).unwrap());
        mock_respond(stream, "application/json", b"{}");
        return;
    }
    let now = crate::now_micros() / 1_000;
    if family == "health" {
        mock_respond(stream, "application/json", br#"{"version":2}"#);
        return;
    }
    let roster = control::verify_chain(&state.chain).unwrap();
    state
        .device_names
        .retain(|device, _| roster.devices.values().any(|enrolled| enrolled == device));
    let response = match (method.as_str(), family) {
        ("GET", "sync-challenge") => {
            // A recovery identity is not known when the fixture starts. Like
            // the Worker, bind the challenge to the device the caller names.
            let Some(device) = headers
                .get("x-engram-device-key")
                .and_then(|key| crate::hex_to_32(key))
            else {
                return reject(stream, 400, "invalid_device_key");
            };
            if !roster.devices.contains_key(&device) {
                return reject(stream, 403, "device_not_enrolled");
            }
            json!(sync::issue_challenge(
                sync_key,
                roster.account_id,
                device,
                now,
                [18; 16]
            ))
        }
        ("POST", "sync") => {
            let request: sync::SyncRequest = serde_json::from_slice(&body).unwrap();
            if let Some(joiner) = joiner {
                assert_eq!(request.device_public, joiner);
            }
            assert!(roster.devices.contains_key(&request.device_public));
            let mut ephemeral = Zeroizing::new([0; 32]);
            getrandom::getrandom(&mut *ephemeral).unwrap();
            let reply = json!(sync::verify_and_seal(
                sync_key,
                &[sync::device_pseudonym(&request.device_public)].into(),
                &request,
                now,
                &sync::SyncStateView {
                    account_generation: 0,
                    current_head: roster.head,
                    chain_tail: vec![roster.head.to_vec()],
                },
                *ephemeral,
            )
            .unwrap());
            state.answered("sync");
            reply
        }
        ("POST", "auth") => {
            let claims = b64url_encode(
                json!({"exp": now / 1_000 + 900, "sub": crate::hex16(&roster.account_id)})
                    .to_string()
                    .as_bytes(),
            );
            state.answered("auth");
            json!({"token": format!("test.{claims}.test")})
        }
        ("GET", path) if path == "roster" || path.starts_with("roster?") => {
            let mut reply = json!({
                "head": crate::hex32(&roster.head),
                "generation": 0,
                "devices": roster.devices.values().map(crate::hex16).collect::<Vec<_>>(),
            });
            if !state.device_names.is_empty() {
                reply["names"] = json!(state.device_names.values().collect::<Vec<_>>());
            }
            if let Some(id) = path.strip_prefix("roster?contact=") {
                let device = crate::hex_to_16(id).unwrap();
                assert!(roster.devices.values().any(|listed| *listed == device));
                reply["contact"] = json!({
                    "device": id,
                    "now_ms": state.now_ms.unwrap_or(now),
                    "renewed_at_ms": state.contacts.get(&device),
                });
                if let Some(change) = state.contact_reply {
                    change(&mut reply);
                }
            }
            reply
        }
        ("PUT", "device-name") => {
            if state.refuse_device_name {
                return reject(stream, 404, "not_found");
            }
            let Ok(record) = serde_json::from_slice::<DeviceNameRecord>(&body) else {
                return reject(stream, 400, "malformed_device_name");
            };
            if !roster
                .devices
                .values()
                .any(|device| device == &record.device)
            {
                return reject(stream, 403, "device_not_enrolled");
            }
            if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&record.sealed.len()) {
                return reject(stream, 400, "invalid_sealed_device_name_size");
            }
            state.device_names.insert(record.device, record);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
            return;
        }
        ("GET", "state") => json!({
            "calling_device_head": null,
            "roster": roster.devices.values().map(crate::hex16).collect::<Vec<_>>(),
            "used_bytes": 0,
            "quota_bytes": 10_000_000,
            "recovery_renew_readers_pending": state.readers_pending.iter().map(crate::hex16).collect::<Vec<_>>(),
        }),
        ("GET", "generations") => match &state.generations {
            Some(rows) => json!({"rows": rows, "next": null}),
            None => return reject(stream, 409, "backup_wipe_required"),
        },
        // Record publication attempts but stop before the upload protocol:
        // the fixture tests admission, not a successful v3 commit.
        ("POST", "publish") => return reject(stream, 400, "not_served_by_fixture"),
        ("GET", path) if path.starts_with("chain?from=") => {
            let mut bytes = Vec::new();
            if state.unreadable {
                bytes.push(0);
            } else {
                let from: usize = path.trim_start_matches("chain?from=").parse().unwrap();
                for record in state.chain.iter().skip(from) {
                    let wire = control::record_to_bytes(record);
                    bytes.extend_from_slice(&(wire.len() as u32).to_le_bytes());
                    bytes.extend(wire);
                }
            }
            mock_respond(stream, "application/octet-stream", &bytes);
            state.answered("chain");
            return;
        }
        ("POST", "roster" | "recovery") => {
            let body: Value = serde_json::from_slice(&body).unwrap();
            let wire: Vec<u8> = serde_json::from_value(body["record"].clone()).unwrap();
            if let Some(observe) = &mut state.observe_send {
                observe(&wire);
            }
            state.sent.push(wire.clone());
            let record = control::record_from_bytes(&wire).unwrap();
            if let Some(other) = state.before_append.take() {
                state.chain.push(other);
            }
            if matches!(record.body, control::RecordBody::KeyRotate { .. }) {
                if let Some(compete) = state.before_rotation.take() {
                    let other = compete(&state.chain);
                    state.chain.push(other);
                    control::verify_chain(&state.chain).unwrap();
                }
            }
            if record.seq != state.chain.len() as u64 {
                return reject(stream, 409, "control_head_mismatch");
            }
            if !state.readers_pending.is_empty()
                && matches!(record.body, control::RecordBody::RecoveryRenew { .. })
            {
                let body = json!({
                    "code": "readers_not_ready",
                    "detail": {"computers": state.readers_pending.iter().map(crate::hex16).collect::<Vec<_>>()},
                })
                .to_string();
                write!(
                    stream,
                    "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                return;
            }
            if state.enforce_capacity
                && state.chain.len() >= 4_088
                && !matches!(record.body, control::RecordBody::KeyRotate { .. })
            {
                return reject(stream, 409, "control_chain_full");
            }
            if state.refuse_append
                || (state.refuse_rotation
                    && matches!(record.body, control::RecordBody::KeyRotate { .. }))
                || (state.refuse_rekey
                    && matches!(record.body, control::RecordBody::RosterRekey { .. }))
            {
                stream
                    .write_all(
                        b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                return;
            }
            if let control::RecordBody::KeyRotate {
                new_wrapper_locator,
                new_wrapper_ct_hash,
                ..
            } = &record.body
            {
                if state.lose_copies > 0 {
                    state.lose_copies -= 1;
                    state.wrappers.remove(&crate::hex32(new_wrapper_locator));
                }
                match state.wrappers.get(&crate::hex32(new_wrapper_locator)) {
                    None => return reject(stream, 409, "wrapper_missing"),
                    Some(wire) if blake3::hash(wire).as_bytes() != new_wrapper_ct_hash => {
                        return reject(stream, 409, "wrapper_hash_mismatch");
                    }
                    Some(_) => {}
                }
            }
            let drop_rekey = state.drop_rekey_and_readback
                && matches!(record.body, control::RecordBody::RosterRekey { .. });
            state.chain.push(record);
            control::verify_chain(&state.chain).unwrap();
            if family == "recovery" {
                if let Some(rotation) = state.after_reset.take() {
                    state.chain.push(rotation);
                    control::verify_chain(&state.chain).unwrap();
                }
            }
            if state.drop_append_and_readback || drop_rekey {
                state.drop_append_and_readback = false;
                state.drop_rekey_and_readback = false;
                state.unreadable = true;
                return;
            }
            json!({})
        }
        _ => panic!("unexpected cloud request {method} {path}"),
    };
    mock_respond(stream, "application/json", response.to_string().as_bytes());
}

pub(crate) struct SetupPermit {
    pub jwt: String,
    pub account: String,
    pub locator: String,
    pub copy_hash: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub now_ms: u64,
    pub expiry_ms: u64,
}

fn http_date(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(ms as i64)
        .unwrap()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

fn reject(stream: &mut TcpStream, status: u16, code: &str) {
    let body = json!({"code":code}).to_string();
    write!(
        stream,
        "HTTP/1.1 {status} Refused\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}
