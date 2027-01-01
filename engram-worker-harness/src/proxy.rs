//! A recording, fault-injecting HTTP proxy for the real-Worker tests.
//!
//! A client under test is pointed at the proxy instead of the Worker. The proxy
//! forwards every request unchanged, keeps a log of what was sent, and can
//! refuse chosen requests with a 503 instead of forwarding them. Tests use the
//! log to count requests at the wire (for example, which objects were PUT) rather
//! than trusting a counter the client reports about itself, and use refusals to
//! interrupt a client at an exact point in a multi-request operation.
//!
//! Each connection carries one request and is closed after the response
//! (`Connection: close`), so the proxy needs no keep-alive handling. Request
//! bodies must carry a Content-Length; a chunked request is answered 501 so a
//! client that changes framing fails loudly instead of being forwarded wrong.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use reqwest::blocking::Client;
use serde_json::Value;

/// Largest request head the proxy accepts before refusing the connection.
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// The body a refused request is answered with.
pub const PROXY_REFUSAL_BODY: &str = "recording proxy refused this request";

/// One request the proxy received, whether forwarded or refused.
#[derive(Debug, Clone)]
pub struct ProxiedRequest {
    pub method: String,
    /// Request target as sent: path plus any query string.
    pub path: String,
    /// The request body parsed as JSON, when it is JSON. Object PUT bodies are
    /// ciphertext and are not kept.
    pub json_body: Option<Value>,
    /// Bounded ECP3 declaration pages only. Object PUT ciphertext is never kept.
    pub binary_publish_page: Option<Vec<u8>>,
    /// Request body bytes, including ciphertext PUTs, excluding HTTP headers.
    pub request_body_bytes: u64,
    /// Record the presence of the credential, never its value.
    pub has_backup_account_token: bool,
    /// Buffered response body bytes, excluding HTTP headers. Includes local
    /// errors and upstream responses even when delivery is dropped or delayed.
    /// None means no response body has been obtained (or the request was dropped).
    pub response_body_bytes: Option<u64>,
    /// Upstream status, even if a transport fault prevents delivery.
    pub upstream_status: Option<u16>,
    /// Test-only SQL headers returned by the real Worker: (reads, writes, trace ID).
    pub upstream_sql: Option<(u64, u64, u64)>,
    /// True when the refusal rule answered this request instead of the Worker.
    pub refused: bool,
    /// Transport fault selected for this request, if any.
    pub fault: Option<ProxyFault>,
}

/// Inject an answered refusal, transport failure, or request timing change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyFault {
    /// Answer with the Worker's storage-error envelope without forwarding.
    InternalError,
    /// Answer with `409 claim_expired` without forwarding the request.
    ClaimExpired,
    DropRequest,
    DropResponse,
    DelayResponse(Duration),
    /// Forward a request at this test-only Worker clock, in Unix milliseconds.
    ForwardAt(u64),
    /// Answer with this status and a typed `injected_fault` body without
    /// forwarding the request.
    Status(u16),
    /// Answer as a Worker does that has no such operation, without forwarding.
    UnknownOperation,
    /// Answer as a Worker does that doesn't know a member of the request,
    /// without forwarding.
    UnknownMember,
    /// Answer a health read as a Worker does that accepts backups of this many
    /// objects, or as one from before Workers named their limit.
    ObjectLimit(Option<u64>),
}

pub type FaultRule = Box<dyn FnMut(&ProxiedRequest) -> Option<ProxyFault> + Send>;

pub type ResponseHold = Box<dyn FnOnce() + Send>;
pub type ResponseHoldRule = Box<dyn FnMut(&ProxiedRequest) -> Option<ResponseHold> + Send>;

enum TransportRule {
    Fault(FaultRule),
    Hold(ResponseHoldRule),
}

/// Decides, per request, whether the proxy refuses it. The rule sees requests
/// in arrival order and may keep its own state (e.g. "refuse the third PUT
/// after the second claim batch").
pub type RefusalRule = Box<dyn FnMut(&ProxiedRequest) -> bool + Send>;

pub struct RecordingProxy {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    log: Arc<Mutex<Vec<Arc<Mutex<ProxiedRequest>>>>>,
    rule: Arc<Mutex<Option<RefusalRule>>>,
    transport_rule: Arc<Mutex<Option<TransportRule>>>,
    /// Lets tests observe that the accept thread released the listening
    /// socket, without reconnecting to a port another test may have reused.
    #[cfg(test)]
    pub(crate) listener: std::sync::Weak<TcpListener>,
}

impl RecordingProxy {
    /// Start a proxy forwarding to `upstream` (a base URL such as
    /// `http://127.0.0.1:8787`, without a trailing slash).
    pub fn start(upstream: String) -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|error| format!("bind recording proxy: {error}"))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("read recording proxy address: {error}"))?;
        let client = crate::local_http_client()
            .no_proxy()
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|error| format!("build recording proxy client: {error}"))?;
        let listener = Arc::new(listener);
        #[cfg(test)]
        let listener_probe = Arc::downgrade(&listener);
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let rule: Arc<Mutex<Option<RefusalRule>>> = Arc::new(Mutex::new(None));
        let transport_rule = Arc::new(Mutex::new(None));
        let thread = {
            let stop = Arc::clone(&stop);
            let log = Arc::clone(&log);
            let rule = Arc::clone(&rule);
            let transport_rule = Arc::clone(&transport_rule);
            thread::Builder::new()
                .name("engram-e2e-proxy".into())
                .spawn(move || {
                    while let Ok((stream, _)) = listener.accept() {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        let client = client.clone();
                        let upstream = upstream.clone();
                        let log = Arc::clone(&log);
                        let rule = Arc::clone(&rule);
                        let transport_rule = Arc::clone(&transport_rule);
                        thread::spawn(move || {
                            let _ =
                                serve_one(stream, &client, &upstream, &log, &rule, &transport_rule);
                        });
                    }
                })
                .map_err(|error| format!("start recording proxy thread: {error}"))?
        };
        Ok(Self {
            address,
            stop,
            thread: Some(thread),
            log,
            rule,
            transport_rule,
            #[cfg(test)]
            listener: listener_probe,
        })
    }

    /// Base URL to hand the client under test in place of the Worker's.
    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    /// Install (or with `None`, remove) the refusal rule for later requests.
    pub fn set_refusal(&self, rule: Option<RefusalRule>) {
        *self.rule.lock().expect("proxy rule lock") = rule;
    }

    /// Install a transport fault rule independently of answered refusals.
    pub fn set_fault(&self, rule: Option<FaultRule>) {
        *self
            .transport_rule
            .lock()
            .expect("proxy transport rule lock") = rule.map(TransportRule::Fault);
    }

    /// Replace the transport rule with a request-arrival rule that can hold
    /// individual replies. Each hold runs after the upstream reply is buffered
    /// and outside the rule locks, so other requests can signal its release.
    pub fn hold_responses(&self, rule: ResponseHoldRule) {
        *self
            .transport_rule
            .lock()
            .expect("proxy transport rule lock") = Some(TransportRule::Hold(rule));
    }

    /// Remove and return a snapshot of every request logged so far. Requests
    /// still waiting for a response body have `response_body_bytes: None`.
    pub fn take_requests(&self) -> Vec<ProxiedRequest> {
        std::mem::take(&mut *self.log.lock().expect("proxy log lock"))
            .into_iter()
            .map(|record| record.lock().expect("proxy record lock").clone())
            .collect()
    }

    /// Observe responses without discarding in-flight entries from the log.
    pub fn snapshot_requests(&self) -> Vec<ProxiedRequest> {
        self.log
            .lock()
            .expect("proxy log lock")
            .iter()
            .map(|record| record.lock().expect("proxy record lock").clone())
            .collect()
    }
}

impl Drop for RecordingProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Publish shutdown before waking the blocking accept.
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = crate::join_test_thread(thread);
        }
    }
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn write_simple(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

fn serve_one(
    mut stream: TcpStream,
    client: &Client,
    upstream: &str,
    log: &Mutex<Vec<Arc<Mutex<ProxiedRequest>>>>,
    rule: &Mutex<Option<RefusalRule>>,
    transport_rule: &Mutex<Option<TransportRule>>,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let head_end = loop {
        if let Some(end) = find_head_end(&buffer) {
            break end;
        }
        if buffer.len() > MAX_HEAD_BYTES {
            write_simple(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "head too large",
            );
            return Ok(());
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "transfer-encoding" {
            write_simple(
                &mut stream,
                501,
                "Not Implemented",
                "chunked requests are not proxied",
            );
            return Ok(());
        }
        if name == "content-length" {
            content_length = value.parse().unwrap_or(0);
        }
        headers.push((name, value));
    }
    let mut body = buffer[head_end + 4..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);

    let mut record = ProxiedRequest {
        binary_publish_page: (method == "POST"
            && path.ends_with("/publish")
            && headers
                .iter()
                .any(|(name, value)| name == "x-engram-operation" && value == "v3.commit_page")
            && body.len() <= engram_core::cloud::v3::publication::PAGE_MAX
            && body.starts_with(b"ECP3"))
        .then(|| body.clone()),
        json_body: if method == "PUT" {
            None
        } else {
            serde_json::from_slice(&body).ok()
        },
        method,
        path,
        request_body_bytes: body.len() as u64,
        has_backup_account_token: headers
            .iter()
            .any(|(name, _)| name == "x-engram-account-token"),
        response_body_bytes: None,
        upstream_status: None,
        upstream_sql: None,
        refused: false,
        fault: None,
    };
    // Decide and log under the rule lock, so the log order is the order the
    // rule saw requests in.
    let logged_record;
    let response_hold;
    {
        let mut rule = rule.lock().expect("proxy rule lock");
        record.refused = rule.as_mut().is_some_and(|rule| rule(&record));
        response_hold = match transport_rule
            .lock()
            .expect("proxy transport rule lock")
            .as_mut()
        {
            Some(TransportRule::Fault(rule)) => {
                record.fault = rule(&record);
                None
            }
            Some(TransportRule::Hold(rule)) => rule(&record),
            None => None,
        };
        logged_record = Arc::new(Mutex::new(record.clone()));
        log.lock()
            .expect("proxy log lock")
            .push(Arc::clone(&logged_record));
    }
    // Update the same entry rather than appending on completion: concurrent
    // responses may finish in a different order than the rules saw requests.
    let record_response = |bytes: usize| {
        logged_record
            .lock()
            .expect("proxy record lock")
            .response_body_bytes = Some(bytes as u64);
    };
    if record.refused {
        record_response(PROXY_REFUSAL_BODY.len());
        write_simple(&mut stream, 503, "Service Unavailable", PROXY_REFUSAL_BODY);
        return Ok(());
    }

    if record.fault == Some(ProxyFault::DropRequest) {
        return Ok(());
    }
    if record.fault == Some(ProxyFault::InternalError) {
        let body = r#"{"code":"internal_error"}"#;
        record_response(body.len());
        write_simple(&mut stream, 500, "Internal Server Error", body);
        return Ok(());
    }
    if record.fault == Some(ProxyFault::ClaimExpired) {
        let body = r#"{"code":"claim_expired"}"#;
        record_response(body.len());
        write_simple(&mut stream, 409, "Conflict", body);
        return Ok(());
    }
    if let Some(ProxyFault::Status(status)) = record.fault {
        let body = r#"{"code":"injected_fault"}"#;
        record_response(body.len());
        write_simple(&mut stream, status, "Injected Fault", body);
        return Ok(());
    }
    if let Some(ProxyFault::ObjectLimit(limit)) = record.fault {
        let mut body = serde_json::json!({"status": "ok", "version": 3});
        if let Some(limit) = limit {
            body["backup_object_limit"] = limit.into();
        }
        let body = body.to_string();
        record_response(body.len());
        write_simple(&mut stream, 200, "OK", &body);
        return Ok(());
    }
    if record.fault == Some(ProxyFault::UnknownMember) {
        let body = r#"{"code":"invalid_input"}"#;
        record_response(body.len());
        write_simple(&mut stream, 400, "Bad Request", body);
        return Ok(());
    }
    if record.fault == Some(ProxyFault::UnknownOperation) {
        let body = "not found";
        record_response(body.len());
        write_simple(&mut stream, 404, "Not Found", body);
        return Ok(());
    }
    let method = match reqwest::Method::from_bytes(record.method.as_bytes()) {
        Ok(method) => method,
        Err(_) => {
            record_response("invalid method".len());
            write_simple(&mut stream, 400, "Bad Request", "invalid method");
            return Ok(());
        }
    };
    let mut forwarded = client.request(method, format!("{upstream}{}", record.path));
    if let Some(ProxyFault::ForwardAt(now_ms)) = record.fault {
        headers.retain(|(name, _)| name != "x-engram-test-now-ms");
        headers.push(("x-engram-test-now-ms".into(), now_ms.to_string()));
    }
    for (name, value) in &headers {
        if matches!(
            name.as_str(),
            "host" | "connection" | "content-length" | "keep-alive" | "proxy-connection"
        ) {
            continue;
        }
        forwarded = forwarded.header(name.as_str(), value.as_str());
    }
    let response = match forwarded.body(body).send() {
        Ok(response) => response,
        Err(error) => {
            let body = error.to_string();
            record_response(body.len());
            write_simple(&mut stream, 502, "Bad Gateway", &body);
            return Ok(());
        }
    };
    let status = response.status();
    {
        let counter = |name| response.headers().get(name)?.to_str().ok()?.parse().ok();
        let sql = || {
            Some((
                counter("x-engram-rows-read")?,
                counter("x-engram-rows-written")?,
                counter("x-engram-v3-trace-id")?,
            ))
        };
        let mut record = logged_record.lock().expect("proxy record lock");
        record.upstream_status = Some(status.as_u16());
        record.upstream_sql = sql();
    }
    let mut out = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Status")
    );
    for (name, value) in response.headers() {
        if matches!(
            name.as_str(),
            "connection" | "content-length" | "transfer-encoding" | "keep-alive"
        ) {
            continue;
        }
        if let Ok(value) = value.to_str() {
            out.push_str(&format!("{}: {value}\r\n", name.as_str()));
        }
    }
    let body = match response.bytes() {
        Ok(body) => body,
        Err(error) => {
            let body = error.to_string();
            record_response(body.len());
            write_simple(&mut stream, 502, "Bad Gateway", &body);
            return Ok(());
        }
    };
    record_response(body.len());
    match record.fault {
        Some(ProxyFault::DropResponse) => return Ok(()),
        Some(ProxyFault::DelayResponse(delay)) => thread::sleep(delay),
        _ => {}
    }
    if let Some(hold) = response_hold {
        hold();
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(out.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream(expected_body: Vec<u8>, response_body: Vec<u8>) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 4096];
            loop {
                let read = stream.read(&mut chunk).unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&chunk[..read]);
                if let Some(end) = find_head_end(&request) {
                    if request.len() >= end + 4 + expected_body.len() {
                        assert_eq!(&request[end + 4..], expected_body.as_slice());
                        break;
                    }
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            )
            .unwrap();
            stream.write_all(&response_body).unwrap();
        });
        (url, thread)
    }

    fn client() -> Client {
        crate::local_http_client()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    #[test]
    fn counts_binary_put_and_response_bodies() {
        let request = vec![0, 255, 128, 42, 0];
        let response = vec![255, 0, 128];
        let (url, worker) = upstream(request.clone(), response.clone());
        let proxy = RecordingProxy::start(url).unwrap();
        let received = client()
            .put(format!("{}/objects/id", proxy.url()))
            .body(request)
            .send()
            .unwrap()
            .bytes()
            .unwrap();
        assert_eq!(received.as_ref(), response.as_slice());
        crate::join_test_thread(worker).unwrap();
        let records = proxy.take_requests();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].request_body_bytes, 5);
        assert_eq!(records[0].response_body_bytes, Some(3));
        assert!(records[0].json_body.is_none());
        assert!(records[0].binary_publish_page.is_none());
        assert!(!records[0].refused);
        assert_eq!(records[0].fault, None);
    }

    #[test]
    fn records_only_bounded_publish_pages_never_object_ciphertext() {
        use engram_core::cloud::v3::publication::PAGE_MAX;
        for (method, path, operation, len, kept) in [
            ("POST", "/a/account/publish", true, 80, true),
            ("POST", "/a/account/publish", true, PAGE_MAX, true),
            ("POST", "/a/account/publish", true, PAGE_MAX + 1, false),
            ("POST", "/a/account/publish", false, 80, false),
            ("PUT", "/o/id", true, 80, false),
            ("POST", "/other", true, 80, false),
        ] {
            let mut body = vec![0; len];
            body[..4].copy_from_slice(b"ECP3");
            let (url, worker) = upstream(body.clone(), Vec::new());
            let proxy = RecordingProxy::start(url).unwrap();
            let mut request = client()
                .request(method.parse().unwrap(), format!("{}{path}", proxy.url()))
                .body(body.clone());
            if operation {
                request = request.header("x-engram-operation", "v3.commit_page");
            }
            request.send().unwrap().bytes().unwrap();
            crate::join_test_thread(worker).unwrap();
            let records = proxy.take_requests();
            assert_eq!(records.len(), 1);
            assert_eq!(
                records[0].binary_publish_page,
                kept.then_some(body),
                "{method} {path} with {len} bytes"
            );
        }
    }

    #[test]
    fn counts_empty_get_and_empty_response() {
        let (url, worker) = upstream(Vec::new(), Vec::new());
        let proxy = RecordingProxy::start(url).unwrap();
        assert!(client()
            .get(proxy.url())
            .send()
            .unwrap()
            .bytes()
            .unwrap()
            .is_empty());
        crate::join_test_thread(worker).unwrap();
        let records = proxy.take_requests();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].request_body_bytes, 0);
        assert_eq!(records[0].response_body_bytes, Some(0));
    }

    #[test]
    fn counts_refusal_body_without_forwarding() {
        let proxy = RecordingProxy::start("http://127.0.0.1:1".into()).unwrap();
        proxy.set_refusal(Some(Box::new(|request| {
            assert_eq!(request.request_body_bytes, 7);
            assert_eq!(request.response_body_bytes, None);
            true
        })));
        let response = client().post(proxy.url()).body("{\"a\":1}").send().unwrap();
        assert_eq!(response.status(), 503);
        assert_eq!(response.text().unwrap(), PROXY_REFUSAL_BODY);
        let records = proxy.take_requests();
        assert_eq!(records.len(), 1);
        assert!(records[0].refused);
        assert_eq!(records[0].json_body, Some(serde_json::json!({"a": 1})));
        assert_eq!(
            records[0].response_body_bytes,
            Some(PROXY_REFUSAL_BODY.len() as u64)
        );
    }

    #[test]
    fn internal_error_is_a_500_without_forwarding() {
        let proxy = RecordingProxy::start("http://127.0.0.1:1".into()).unwrap();
        proxy.set_fault(Some(Box::new(|_| Some(ProxyFault::InternalError))));
        let response = client().put(proxy.url()).body("wire").send().unwrap();
        assert_eq!(response.status(), 500);
        let body = response.text().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["code"],
            "internal_error"
        );
        let records = proxy.take_requests();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].fault, Some(ProxyFault::InternalError));
        assert_eq!(records[0].response_body_bytes, Some(body.len() as u64));
        assert!(!records[0].refused);
    }

    #[test]
    fn dropped_request_has_no_response_body() {
        let proxy = RecordingProxy::start("http://127.0.0.1:1".into()).unwrap();
        proxy.set_fault(Some(Box::new(|_| Some(ProxyFault::DropRequest))));
        assert!(client().put(proxy.url()).body("abc").send().is_err());
        let records = proxy.take_requests();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].request_body_bytes, 3);
        assert_eq!(records[0].response_body_bytes, None);
        assert_eq!(records[0].fault, Some(ProxyFault::DropRequest));
    }

    #[test]
    fn counts_response_body_before_transport_fault() {
        for fault in [
            ProxyFault::DropResponse,
            ProxyFault::DelayResponse(Duration::from_millis(20)),
        ] {
            let (url, worker) = upstream(b"abc".to_vec(), b"response".to_vec());
            let proxy = RecordingProxy::start(url).unwrap();
            proxy.set_fault(Some(Box::new(move |_| Some(fault))));
            let response = client().put(proxy.url()).body("abc").send();
            match fault {
                ProxyFault::DropResponse => assert!(response.is_err()),
                ProxyFault::DelayResponse(_) => {
                    assert_eq!(response.unwrap().text().unwrap(), "response")
                }
                _ => unreachable!(),
            }
            crate::join_test_thread(worker).unwrap();
            let records = proxy.take_requests();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].request_body_bytes, 3);
            assert_eq!(records[0].response_body_bytes, Some(8));
            assert_eq!(records[0].fault, Some(fault));
        }
    }
}
