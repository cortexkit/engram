//! In-memory object storage for reader and fold-planner unit tests.
//! Session writes use native claim/index replies; authority rules are exercised
//! separately against the real Worker.

use super::*;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

type Requests = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

pub(crate) struct Server {
    pub target: CloudTarget,
    pub objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    pub requests: Requests,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    pub fn new() -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let objects = Arc::new(Mutex::new(BTreeMap::<String, Vec<u8>>::from([(
            "/health".into(),
            br#"{"status":"ok","version":2}"#.to_vec(),
        )])));
        let requests: Requests = Default::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (data, seen, stopping) = (objects.clone(), requests.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut declared = std::collections::BTreeSet::new();
            while !stopping.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                };
                let Some((method, path, body)) = read_request(&mut stream) else {
                    continue;
                };
                seen.lock()
                    .unwrap()
                    .push((method.clone(), path.clone(), body.clone()));
                let (status, bytes) = match method.as_str() {
                    "GET" => match data.lock().unwrap().get(&path).cloned() {
                        Some(bytes) => (200, bytes),
                        None => (404, Vec::new()),
                    },
                    "PUT" => {
                        data.lock().unwrap().insert(path, body);
                        (
                            200,
                            serde_json::to_vec(&engram_core::cloud::v3::publish_wire::Stored {
                                stored: true,
                                receipt: engram_core::cloud::v3::session::Hex([0; 16]),
                            })
                            .unwrap(),
                        )
                    }
                    "POST" => native_reply(&body, &mut declared),
                    _ => (400, Vec::new()),
                };
                if write!(
                    stream,
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                )
                .is_ok()
                {
                    let _ = stream.write_all(&bytes);
                }
            }
        });
        let target = CloudTarget::new(format!("http://{address}"), "fixture".into(), None);
        let credentials = MintCreds {
            device_seed: [4; 32].into(),
            account_id: [1; 16],
            control_head: [0; 32],
            account_generation: 1,
            device_pseudonym: [3; 16],
        };
        *target.mint_creds.lock().unwrap() = Some(credentials.clone());
        *target.worker_tokens.token.lock().unwrap() = Some(TokenState {
            token: "fixture-worker-token".into(),
            exp_unix: u64::MAX,
            credentials,
        });
        crate::session::device_lease::bind_fixture(&target, [1; 16], [3; 16], [5; 16]);
        Self {
            target,
            objects,
            requests,
            stop,
            thread: Some(thread),
        }
    }
}

fn native_reply(body: &[u8], declared: &mut std::collections::BTreeSet<String>) -> (u16, Vec<u8>) {
    use engram_core::cloud::v3::{session::Hex, session_wire::Reply};
    let value: serde_json::Value = serde_json::from_slice(body).unwrap();
    let reply = match value["operation"].as_str() {
        Some("v3.session_claim_batch") => Reply::Claimed {
            batch_id: Hex([0; 16]),
            expires_at: now_ms() + 900_000,
            receipts: vec![Hex([0; 16]); value["claims"].as_array().unwrap().len()],
        },
        Some("v3.index_declare") => {
            declared.insert(value["index"]["object_id"].as_str().unwrap().into());
            Reply::IndexDeclared
        }
        Some("v3.index_chunk") => Reply::IndexChunkStored,
        Some("v3.index_finalize") if declared.contains(value["index_id"].as_str().unwrap()) => {
            Reply::IndexFinalized
        }
        Some("v3.index_finalize") => return (409, br#"{"code":"invalid_input"}"#.to_vec()),
        _ => return (400, Vec::new()),
    };
    (200, serde_json::to_vec(&reply).unwrap())
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    // On macOS, a connection takes this over from the listener.
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut bytes = Vec::new();
    let mut byte = [0];
    while !bytes.ends_with(b"\r\n\r\n") {
        if stream.read_exact(&mut byte).is_err() {
            return None;
        }
        bytes.push(byte[0]);
    }
    let headers = String::from_utf8(bytes).unwrap();
    let mut first = headers.lines().next().unwrap().split_whitespace();
    let (method, path) = (first.next()?.into(), first.next()?.into());
    let length = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, size)| size.trim().parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    Some((method, path, body))
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}
