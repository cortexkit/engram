//! A small proxy and an HTTPS server behind it, for tests of the internet clients.
//!
//! Connections to this computer never take a proxy, so the server is called
//! `backup.example`, a name that only the proxy knows. The proxy settings belong to the
//! whole process, so the client part of a test runs in a child process with an
//! environment of its own.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering::SeqCst},
    Arc, Mutex,
};
use std::thread::JoinHandle;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::{
    crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer, ServerConfig, ServerConnection, StreamOwned,
};

mod fixtures;

pub(crate) const SERVER: &str = "backup.example";
/// The sign-in in the proxy's address. Nothing but the proxy may ever see it.
pub(crate) const NAME: &str = "proxy-person";
pub(crate) const PASSWORD: &str = "proxy-secret";

/// Neither the sign-in itself nor what the proxy gets of it.
pub(crate) fn assert_no_sign_in(text: &str) {
    let sent = STANDARD.encode(format!("{NAME}:{PASSWORD}"));
    for secret in [NAME, PASSWORD, &sent] {
        assert!(!text.contains(secret), "{text}");
    }
}

/// How the parent tells its child the server's address.
const SERVER_ADDRESS: &str = "ENGRAM_TEST_PROXIED_SERVER";
pub(crate) const EXPECTED_CODE: &str = "ENGRAM_TEST_PROXY_CODE";

const TIMEOUT: Duration = Duration::from_secs(20);

/// Takes connections on this computer until it's dropped, and keeps what each of them
/// asked for first.
pub(crate) struct Listener {
    pub(crate) address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

type Requests = Arc<Mutex<Vec<String>>>;

impl Listener {
    fn start(serve: impl Fn(TcpStream, &Requests) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Requests::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (seen, stopped) = (Arc::clone(&requests), Arc::clone(&stop));
        let serve = Arc::new(serve);
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stopped.load(SeqCst) {
                    return;
                }
                let stream = stream.unwrap();
                stream.set_read_timeout(Some(TIMEOUT)).unwrap();
                let (serve, seen) = (Arc::clone(&serve), Arc::clone(&seen));
                std::thread::spawn(move || serve(stream, &seen));
            }
        });
        Self {
            address,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    pub(crate) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    /// Its address as a proxy, with a sign-in.
    pub(crate) fn proxy_url(&self, scheme: &str) -> String {
        format!("{scheme}://{NAME}:{PASSWORD}@{}", self.address)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The head of an HTTP message, up to and with the empty line.
fn read_head(stream: &mut impl Read) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    Some(String::from_utf8(head).unwrap())
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(": ")?;
        key.eq_ignore_ascii_case(name).then_some(value)
    })
}

/// The HTTPS server `backup.example`. It keeps every connection, also one that never
/// gets as far as a request, and answers each request with a body that both the backup
/// service's health check and the account service's client take.
pub(crate) fn server() -> Listener {
    let mut tls = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![STANDARD.decode(fixtures::SERVER_DER).unwrap().into()],
            PrivatePkcs8KeyDer::from(STANDARD.decode(fixtures::SERVER_KEY).unwrap()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = Arc::new(tls);
    Listener::start(move |stream, seen| {
        let at = {
            let mut seen = seen.lock().unwrap();
            seen.push(String::new());
            seen.len() - 1
        };
        let tls = ServerConnection::new(Arc::clone(&tls)).unwrap();
        let mut stream = StreamOwned::new(tls, stream);
        let Some(head) = read_head(&mut stream) else {
            return;
        };
        let length = header(&head, "content-length").map_or(0, |n| n.parse().unwrap());
        stream.read_exact(&mut vec![0; length]).unwrap();
        seen.lock().unwrap()[at] = head;
        let body = r#"{"version":1000000,"refusal":null,"first_computer":null}"#;
        // The server closes each connection after one request, so the client has to
        // open a new one, and choose a proxy again, for the next request.
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        stream.conn.send_close_notify();
        let _ = stream.flush();
    })
}

/// Send everything both ways until one side ends.
fn tunnel(client: TcpStream, server: TcpStream) {
    let copy = |mut from: TcpStream, mut to: TcpStream| {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(std::net::Shutdown::Write);
    };
    let back = (server.try_clone().unwrap(), client.try_clone().unwrap());
    let thread = std::thread::spawn(move || copy(back.0, back.1));
    copy(client, server);
    let _ = thread.join();
}

/// An HTTP proxy that connects every request to `server`.
pub(crate) fn proxy_to(server: SocketAddr) -> Listener {
    Listener::start(move |mut stream, seen| {
        let Some(head) = read_head(&mut stream) else {
            return;
        };
        seen.lock().unwrap().push(head);
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        tunnel(stream, TcpStream::connect(server).unwrap());
    })
}

/// A cleartext tunnel that closes only after part of the object has arrived.
pub(crate) fn proxy_that_loses_the_body() -> Listener {
    Listener::start(move |mut stream, seen| {
        let mut requests = Vec::new();
        requests.push(read_head(&mut stream).unwrap());
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        requests.push(read_head(&mut stream).unwrap());
        let mut piece = [0; 8];
        stream.read_exact(&mut piece).unwrap();
        requests.push(String::from_utf8(piece.to_vec()).unwrap());
        seen.lock().unwrap().extend(requests);
    })
}

/// Stands before the plain HTTP `server` and passes everything on, but answers that
/// what has `missing` in its address isn't there.
pub(crate) fn server_without(server: SocketAddr, missing: String) -> Listener {
    Listener::start(move |mut stream, seen| {
        let Some(head) = read_head(&mut stream) else {
            return;
        };
        let (request, headers) = head.split_once("\r\n").unwrap();
        seen.lock().unwrap().push(request.into());
        if request.contains(&missing) {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        // One request for each connection, or the next one would pass unseen.
        let mut server = TcpStream::connect(server).unwrap();
        write!(server, "{request}\r\nConnection: close\r\n{headers}").unwrap();
        tunnel(stream, server);
    })
}

/// An HTTP proxy that answers every request with this status.
pub(crate) fn refusing_proxy(status: &'static str) -> Listener {
    Listener::start(move |mut stream, seen| {
        let Some(head) = read_head(&mut stream) else {
            return;
        };
        seen.lock().unwrap().push(head);
        // In one piece, as proxies send it: `hyper-util` judges the answer by what the
        // first read gives, and would take half a status line for a plain refusal.
        let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
        let _ = stream.write_all(answer.as_bytes());
    })
}

/// A SOCKS5 proxy without a sign-in that connects every request to `server`.
pub(crate) fn socks_proxy_to(server: SocketAddr) -> Listener {
    Listener::start(move |mut stream, seen| {
        let mut read = |size: usize, answer: &[u8]| {
            let mut bytes = vec![0; size];
            stream.read_exact(&mut bytes).unwrap();
            stream.write_all(answer).unwrap();
            bytes
        };
        let greeting = read(2, b"");
        read(greeting[1].into(), &[5, 0]);
        // The request: version, connect, reserved, a name, and how long it is.
        let request = read(5, b"");
        assert_eq!(request[..4], [5, 1, 0, 3], "the proxy resolves the name");
        let name = read(request[4].into(), b"");
        let port = read(2, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        seen.lock().unwrap().push(format!(
            "{}:{}",
            String::from_utf8(name).unwrap(),
            u16::from_be_bytes([port[0], port[1]])
        ));
        tunnel(stream, TcpStream::connect(server).unwrap());
    })
}

/// An address on this computer where nobody listens. The process keeps the port, because
/// one that is given back can become that of a proxy or server in another test.
pub(crate) fn nobody() -> SocketAddr {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let address = socket.local_addr().unwrap();
    std::mem::forget(socket);
    address
}

/// Run an ignored test in a child that trusts the fixture's server certificate.
/// Clear the inherited environment so only `variables` can set proxy behavior.
pub(crate) fn run_child(test: &str, server: SocketAddr, variables: &[(&str, &str)]) {
    let temp = tempfile::tempdir().unwrap();
    let authority = temp.path().join("authority.pem");
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in fixtures::CA_DER.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    std::fs::write(&authority, pem).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", test])
        .env_clear()
        // Winsock needs SystemRoot even in the isolated child.
        .envs(std::env::var_os("SystemRoot").map(|folder| ("SystemRoot", folder)))
        .env("SSL_CERT_FILE", &authority)
        .env(SERVER_ADDRESS, server.to_string())
        .envs(variables.iter().copied())
        // Otherwise Windows may fall back to its unwritable system directory.
        .env("TEMP", temp.path())
        .env("TMP", temp.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test} with {variables:?}: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

/// In a child: where the server really listens.
pub(crate) fn server_address() -> SocketAddr {
    std::env::var(SERVER_ADDRESS).unwrap().parse().unwrap()
}

/// In a child: the server's address as clients use it.
pub(crate) fn server_url() -> String {
    format!("https://{SERVER}:{}", server_address().port())
}
