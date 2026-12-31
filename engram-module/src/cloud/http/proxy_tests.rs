//! The clients for the backup service behind a proxy. Each test starts the proxy and
//! the server, and runs the client in a child process with the proxy in its
//! environment.

use super::client_builder;
use crate::cloud::cut_off::CutOffClient;
use crate::cloud::{
    exchange, retry_on_upload, retrying, AttemptError, CloudError, CloudTarget, TRANSPORT_ATTEMPTS,
};
use crate::https::{name_local_fault, test_proxy::*, LocalFault};
use base64::{engine::general_purpose::STANDARD, Engine as _};

const CHILDREN: &str = "cloud::http::proxy_tests";

fn child(test: &str, server: &Listener, variables: &[(&str, &str)]) {
    run_child(&format!("{CHILDREN}::{test}"), server.address, variables);
}

fn target(base: String) -> CloudTarget {
    CloudTarget::new(base, String::new(), None)
}

/// Upload something once.
fn put(wire: &CutOffClient, base: &str) -> Result<u16, AttemptError> {
    let request = wire.client().put(format!("{base}/upload")).body("object");
    let reply = wire.send(request).expect("nothing cuts it off");
    reply.map(|reply| reply.status)
}

#[test]
fn requests_and_uploads_go_through_the_proxy() {
    for authenticated in [false, true] {
        let server = server();
        let proxy = proxy_to(server.address);
        let url = if authenticated {
            proxy.proxy_url("http")
        } else {
            format!("http://{}", proxy.address)
        };
        child("reaches_the_server", &server, &[("HTTPS_PROXY", &url)]);

        let place = format!("{SERVER}:{}", server.address.port());
        let asked = proxy.requests();
        assert_eq!(asked.len(), 2, "{asked:?}");
        for head in &asked {
            assert!(
                head.starts_with(&format!("CONNECT {place} HTTP/1.1\r\n")),
                "{head}"
            );
            if authenticated {
                let auth = STANDARD.encode(format!("{NAME}:{PASSWORD}"));
                assert!(head.contains(&format!("\r\nProxy-Authorization: Basic {auth}\r\n")));
            } else {
                assert!(!head.to_ascii_lowercase().contains("proxy-authorization:"));
            }
        }
        let got = server.requests();
        assert!(got[0].starts_with("GET /health HTTP/1.1\r\n"), "{got:?}");
        assert!(got[1].starts_with("PUT /upload HTTP/1.1\r\n"), "{got:?}");
        assert_eq!(got.len(), 2);
        got.iter().for_each(|head| assert_no_sign_in(head));
    }
}

/// Without its support for SOCKS, `reqwest` would leave such a proxy out and connect
/// directly.
#[test]
fn requests_and_uploads_go_through_a_socks_proxy() {
    let server = server();
    let proxy = socks_proxy_to(server.address);
    let url = format!("socks5://{}", proxy.address);
    child("reaches_the_server", &server, &[("ALL_PROXY", &url)]);
    let place = format!("{SERVER}:{}", server.address.port());
    assert_eq!(proxy.requests(), [place.clone(), place]);
    assert_eq!(server.requests().len(), 2);
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn reaches_the_server() {
    target(server_url()).ensure_cloud_plane_version().unwrap();
    let status = put(&CutOffClient::new().unwrap(), &server_url()).unwrap();
    assert_eq!(status, 200);
}

#[test]
fn a_proxy_lost_mid_upload_is_one_transport_loss() {
    let server = server();
    let proxy = proxy_that_loses_the_body();
    let url = proxy.proxy_url("http");
    child("loses_an_upload_body", &server, &[("HTTP_PROXY", &url)]);
    let requests = proxy.requests();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with(&format!(
        "CONNECT {SERVER}:{} HTTP/1.1\r\n",
        server.address.port()
    )));
    assert!(requests[1].starts_with("PUT /upload HTTP/1.1\r\n"));
    assert_no_sign_in(&requests[1]);
    assert_eq!(requests[2], "xxxxxxxx");
    assert!(server.requests().is_empty());
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn loses_an_upload_body() {
    let wire = CutOffClient::new().unwrap();
    let url = server_url().replace("https://", "http://") + "/upload";
    let request = wire
        .client()
        .put(url)
        .timeout(std::time::Duration::from_secs(8))
        .body(vec![b'x'; 32 * 1024 * 1024]);
    let loss = wire
        .send(request)
        .unwrap()
        .map(|reply| reply.status)
        .unwrap_err();
    assert!(matches!(loss, AttemptError::Transport(_)), "{loss:?}");
    let detail = format!("{loss:?}");
    assert_no_sign_in(&detail);
    assert_eq!(LocalFault::marked_in(&detail), None);
}

#[test]
fn a_proxy_that_does_not_answer_is_named_and_never_gone_around() {
    let server = server();
    let url = format!("http://{NAME}:{PASSWORD}@{}", nobody());
    let code = LocalFault::Unreachable.code();
    child(
        "says_whose_fault_it_was",
        &server,
        &[("HTTPS_PROXY", &url), (EXPECTED_CODE, code)],
    );
    assert_eq!(server.requests(), [""; 0]);
}

/// The server's certificate is for `backup.example`, so nobody may trust it as a proxy
/// with another name. That says nothing about the backup service's certificate.
#[test]
fn a_proxy_with_a_wrong_certificate_is_named_and_not_the_server() {
    let (server, proxy) = (server(), server());
    let url = format!(
        "https://{NAME}:{PASSWORD}@localhost:{}",
        proxy.address.port()
    );
    let variables = [
        ("HTTPS_PROXY", url.as_str()),
        (EXPECTED_CODE, LocalFault::Unreachable.code()),
    ];
    child("says_whose_fault_it_was", &server, &variables);
    assert!(!proxy.requests().is_empty());
    assert_eq!(server.requests(), [""; 0]);
}

#[test]
fn a_proxy_that_refuses_or_wants_a_sign_in_is_named() {
    for (status, fault) in [
        ("403 Forbidden", LocalFault::Refused),
        ("407 Proxy Authentication Required", LocalFault::SignIn),
    ] {
        let server = server();
        let proxy = refusing_proxy(status);
        let url = proxy.proxy_url("http");
        child(
            "says_whose_fault_it_was",
            &server,
            &[("HTTPS_PROXY", &url), (EXPECTED_CODE, fault.code())],
        );
        assert!(!proxy.requests().is_empty(), "{status}");
        assert_eq!(server.requests(), [""; 0], "{status}");
    }
}

/// How often a read and an upload are tried, and how they end.
fn attempts(base: &str) -> [(u32, CloudError); 2] {
    let target = target(base.into());
    let mut reads = 0;
    let read = retrying("test read", || {
        reads += 1;
        exchange(target.client().get(format!("{base}/health")))
    });
    let wire = CutOffClient::new().unwrap();
    let mut uploads = 0;
    let upload = retry_on_upload(
        "test upload",
        |_| Ok(()),
        || {
            uploads += 1;
            put(&wire, base)
        },
    );
    [
        (reads, read.err().unwrap()),
        (uploads, upload.err().unwrap()),
    ]
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn says_whose_fault_it_was() {
    let code = std::env::var(EXPECTED_CODE).unwrap();
    let fault = LocalFault::from_code(&code).unwrap();
    let named = (code.clone(), fault.message().to_owned());
    let mut texts = Vec::new();
    let log = crate::test_support::captured_log(|| {
        // The name leads to the server here. So a client that went around the proxy
        // would reach it.
        let client = client_builder()
            .resolve(SERVER, server_address())
            .build()
            .unwrap();
        assert!(client.get(server_url()).send().is_err());

        // A server on this computer that isn't there: no proxy, so an ordinary outage.
        let outage = attempts(&format!("https://{}", nobody()));
        let proxied = attempts(&server_url());
        for ((tries, error), (usual_tries, usual)) in proxied.iter().zip(&outage) {
            assert_eq!(tries, usual_tries);
            assert_eq!(*tries, TRANSPORT_ATTEMPTS);
            assert_eq!(
                std::mem::discriminant(error),
                std::mem::discriminant(usual),
                "{error:?}"
            );
            let detail = format!("{error:?}");
            assert_eq!(LocalFault::marked_in(&detail), Some(fault), "{detail}");
            assert_eq!(LocalFault::marked_in(&format!("{usual:?}")), None);
            texts.push(detail);
        }

        // An upload counts as interrupted, not as a failed backup: that would stop the
        // schedule after three of them.
        use crate::publication::recovery::{
            classify_publish_recovery, publish_phase_error, PublishRecoveryAction,
        };
        let [_, (_, upload)] = &proxied;
        let PublishRecoveryAction::TransientUpload { detail } =
            classify_publish_recovery(upload, 0)
        else {
            panic!("an upload that didn't get past the proxy can't go on later");
        };
        let transient = engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE;
        let failure = publish_phase_error((transient.into(), detail));
        assert_eq!(failure.0, transient);
        assert_eq!(name_local_fault(failure), named);

        // The first request of an upload, with the code that an outage has there too.
        let phase = |base| {
            let failure =
                crate::enrollment::cloud_target::ensure_cloud_plane_version(&target(base))
                    .unwrap_err();
            assert!(failure.is_outage());
            publish_phase_error(failure.reason)
        };
        let failure = phase(server_url());
        assert_eq!(failure.0, phase(format!("https://{}", nobody())).0);
        texts.push(failure.1.clone());
        assert_eq!(name_local_fault(failure), named);

        // A restore names the proxy too, and one that needs no cloud goes on without it.
        use crate::restore_runtime::source;
        let target = target(server_url());
        let Err(failure) = source::fetch_manifest_verifier(Some(&target), &[0; 16]) else {
            panic!("the account's history came from nowhere");
        };
        texts.push(failure.1.clone());
        assert_eq!(name_local_fault(failure), named);
        let offline = source::manifest_verifier_for_local_read(Some(&target), &[0; 16], "test");
        assert!(matches!(offline, Ok(None)));
    });

    let line = log
        .iter()
        .find(|line| line.contains("a request did not get past the proxy"))
        .unwrap_or_else(|| panic!("{log:#?}"));
    let proxy = std::env::var("HTTPS_PROXY").unwrap();
    let address = proxy.rsplit('@').next().unwrap();
    assert!(line.contains(&code) && line.contains(address), "{line}");
    assert!(
        !texts.iter().any(|text| text.contains(address)),
        "{texts:?}"
    );
    for text in log.iter().chain(&texts) {
        assert_no_sign_in(text);
    }
}

/// The proxy's refusal proves that the server got nothing. That is still no reason to
/// send a request again that is sent once otherwise.
#[test]
fn a_refused_request_is_not_repeated_by_itself() {
    let server = server();
    let proxy = refusing_proxy("403 Forbidden");
    let url = proxy.proxy_url("http");
    child("sends_two_requests_once", &server, &[("HTTPS_PROXY", &url)]);
    assert_eq!(proxy.requests().len(), 2);
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn sends_two_requests_once() {
    let request = target(server_url()).client().get(server_url());
    assert!(matches!(exchange(request), Err(AttemptError::Transport(_))));
    let upload = put(&CutOffClient::new().unwrap(), &server_url());
    assert!(matches!(upload, Err(AttemptError::Transport(_))));
}

#[test]
fn this_computer_is_reached_without_the_proxy() {
    let server = server();
    let proxy = proxy_to(server.address);
    let url = proxy.proxy_url("http");
    let variables = [
        ("HTTP_PROXY", url.as_str()),
        ("HTTPS_PROXY", &url),
        ("ALL_PROXY", &url),
    ];
    child("reaches_this_computer", &server, &variables);
    assert_eq!(proxy.requests(), [""; 0]);
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn reaches_this_computer() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..4 {
            let mut stream = crate::cloud::accept_test_connection(&listener);
            crate::test_support::mock_read_request(&mut stream);
            crate::test_support::mock_respond(&mut stream, "text/plain", b"here");
        }
    });
    for host in ["127.0.0.1", "localhost"] {
        let base = format!("http://{host}:{port}");
        let client = target(base.clone()).client();
        assert_eq!(exchange(client.get(&base)).ok().unwrap().body, b"here");
        assert_eq!(put(&CutOffClient::new().unwrap(), &base).unwrap(), 200);
    }
    server.join().unwrap();
}

/// A laptop that leaves the office in the middle of an upload, and one that comes
/// back. The client is the same all the time.
#[test]
fn a_running_upload_follows_a_change_of_the_settings() {
    let server = server();
    let proxy = proxy_to(server.address);
    let away = format!("http://{}", nobody());
    let back = proxy.proxy_url("http");
    let variables = [("HTTPS_PROXY", away.as_str()), ("NEXT_PROXY", &back)];
    child("goes_on_with_the_new_settings", &server, &variables);
    assert_eq!(proxy.requests().len(), 1);
    assert_eq!(server.requests().len(), 1);
}

#[test]
#[ignore = "runs in a child process that changes its own environment"]
fn goes_on_with_the_new_settings() {
    let next = std::env::var("NEXT_PROXY").unwrap();
    let wire = CutOffClient::new().unwrap();
    let mut tries = 0;
    let (status, retries) = retry_on_upload(
        "test upload",
        |_| Ok(()),
        || {
            tries += 1;
            if tries == 2 {
                std::env::set_var("HTTPS_PROXY", &next);
            }
            put(&wire, &server_url())
        },
    )
    .unwrap();
    assert_eq!((status, retries), (200, 1));
}
