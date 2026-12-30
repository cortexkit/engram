use crate::{hex16, test_support::mock_read_request_with_headers};
use engram_core::{backup_source, cloud::v3::publish_wire::Stored};
use reqwest::blocking::Client;
use std::{
    io::Write as _,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[derive(Default)]
struct State {
    stop: AtomicBool,
    receipts: Mutex<Vec<(String, Stored)>>,
}

/// Emulates an older worker by dropping the optional request header only.
/// The real Worker still validates claims and issues receipts.
pub(super) struct LegacyWorker {
    address: SocketAddr,
    state: Arc<State>,
    thread: Option<JoinHandle<()>>,
}

impl LegacyWorker {
    pub(super) fn start(upstream: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::<State>::default();
        let shared = state.clone();
        let thread = thread::spawn(move || {
            let client = Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap();
            for stream in listener.incoming() {
                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
                forward(stream.unwrap(), &client, &upstream, &shared);
            }
        });
        Self {
            address,
            state,
            thread: Some(thread),
        }
    }

    pub(super) fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub(super) fn assert_receipt(&self, manifest: &[u8; 16]) {
        let receipts = self.state.receipts.lock().unwrap();
        let [(path, body)] = receipts.as_slice() else {
            panic!(
                "expected one successful manifest PUT carrying a source, got {}",
                receipts.len()
            );
        };
        assert_eq!(path.rsplit('/').next().unwrap(), hex16(manifest));
        assert!(body.stored);
    }
}

impl Drop for LegacyWorker {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let joined = thread.join();
            if !std::thread::panicking() {
                joined.unwrap();
            }
        }
    }
}

fn forward(mut stream: TcpStream, client: &Client, upstream: &str, state: &State) {
    let (method, path, body, mut headers) = mock_read_request_with_headers(&mut stream);
    let dropped = headers.remove(backup_source::HEADER_NAME);
    if let Some(value) = dropped.as_deref() {
        assert_eq!(method, "PUT");
        assert!(backup_source::is_valid_transport(value));
    }
    let mut request = client.request(method.parse().unwrap(), format!("{upstream}{path}"));
    for (name, value) in headers {
        if !matches!(name.as_str(), "host" | "connection" | "content-length") {
            request = request.header(name, value);
        }
    }
    if !body.is_empty() || method == "PUT" || method == "POST" {
        request = request.body(body);
    }
    let reply = request.send().unwrap();
    let status = reply.status();
    let headers = reply.headers().clone();
    let body = reply.bytes().unwrap();
    if dropped.is_some() && status.is_success() {
        state
            .receipts
            .lock()
            .unwrap()
            .push((path, serde_json::from_slice(&body).unwrap()));
    }
    write!(
        stream,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    )
    .unwrap();
    for (name, value) in headers.iter() {
        if !matches!(
            name.as_str(),
            "connection" | "content-length" | "transfer-encoding"
        ) {
            write!(stream, "{name}: {}\r\n", value.to_str().unwrap()).unwrap();
        }
    }
    stream.write_all(b"\r\n").unwrap();
    stream.write_all(&body).unwrap();
}
