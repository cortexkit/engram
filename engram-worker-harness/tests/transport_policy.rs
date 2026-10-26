//! Rust runtime tests must build HTTP clients through local_http_client.
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn check_tree(directory: &Path, sites: &mut Vec<String>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            check_tree(&path, sites);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            // The boundary experiment and this file's reuse comparison
            // deliberately build pooled clients, and this file also contains
            // the Client construction search strings.
            if matches!(
                path.file_name().unwrap().to_str().unwrap(),
                "idle_boundary.rs" | "transport_policy.rs"
            ) {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (index, line) in text.lines().enumerate() {
                if line.contains("Client::builder()")
                    || line.contains("reqwest::blocking::Client::new()")
                {
                    sites.push(format!("{}:{}:{}", path.display(), index + 1, line.trim()));
                }
            }
        }
    }
}

#[test]
fn local_test_clients_use_the_shared_transport_builder() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut sites = Vec::new();
    check_tree(&root.join("src"), &mut sites);
    check_tree(&root.join("tests"), &mut sites);
    check_tree(
        &root.parent().unwrap().join("engram-worker/tests"),
        &mut sites,
    );
    // The one permitted construction is `local_http_client` itself; its
    // no-reuse behaviour is checked by the test below rather than by text.
    let builder_file = root.join("src").join("lib.rs").display().to_string();
    assert!(
        sites.len() == 1 && sites[0].starts_with(&format!("{builder_file}:")),
        "HTTP clients outside the shared builder: {sites:#?}"
    );
}

/// Serves every request on `listener` with a small keep-alive response and
/// returns the accepted-connection count and every request head received.
fn serve(listener: TcpListener) -> (Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
    let accepted = Arc::new(AtomicUsize::new(0));
    let heads = Arc::new(Mutex::new(Vec::new()));
    let (accept_count, request_heads) = (Arc::clone(&accepted), Arc::clone(&heads));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            accept_count.fetch_add(1, Ordering::SeqCst);
            let request_heads = Arc::clone(&request_heads);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut head = String::new();
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => return,
                            Ok(_) if line == "\r\n" => break,
                            Ok(_) => head.push_str(&line),
                        }
                    }
                    request_heads
                        .lock()
                        .unwrap()
                        .push(head.to_ascii_lowercase());
                    let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    if stream.write_all(reply.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (accepted, heads)
}

/// Sends `REQUESTS` sequential GETs through `client` to a fresh local server
/// and returns how many connections the server accepted and the request heads.
fn connections_for_requests(client: &reqwest::blocking::Client) -> (usize, Vec<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let (accepted, heads) = serve(listener);
    for _ in 0..REQUESTS {
        let response = client.get(&url).send().unwrap();
        assert_eq!(response.text().unwrap(), "ok");
    }
    let heads = heads.lock().unwrap().clone();
    (accepted.load(Ordering::SeqCst), heads)
}

const REQUESTS: usize = 5;

/// workerd can reset a reused socket after refusing an unread request body,
/// so local-runtime clients must never reuse one. The shared client sends
/// `Connection: close` and opens a new connection per request, while a
/// default pooled client reuses one: the comparison shows the server can
/// observe reuse, so one connection per request from the shared client is
/// not an accident of the fixture.
#[test]
fn the_shared_client_opens_a_new_connection_for_every_request() {
    let timeout = Duration::from_secs(10);
    let shared = engram_worker_harness::local_http_client()
        .timeout(timeout)
        .build()
        .unwrap();
    let (connections, heads) = connections_for_requests(&shared);
    assert_eq!(
        connections, REQUESTS,
        "the shared client reused a connection"
    );
    assert!(
        heads
            .iter()
            .all(|head| head.contains("\r\nconnection: close\r\n")),
        "every request must ask the server to close: {heads:#?}"
    );

    let pooled = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
        .unwrap();
    let (connections, _) = connections_for_requests(&pooled);
    // Fewer connections than requests is enough: a pooled connection can
    // occasionally return to the pool after the next request has started.
    assert!(
        connections < REQUESTS,
        "a default pooled client must reuse a connection, or this fixture cannot detect reuse"
    );
}
