use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::process::Command;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig, ServerConnection, StreamOwned};

use super::{client_builder, CloudTarget};
use crate::cloud::cut_off::CutOffClient;
use crate::https::{
    client_config, name_local_fault, LocalFault, CERTIFICATE_UNVERIFIED_CODE,
    CERTIFICATE_UNVERIFIED_MESSAGE,
};
use rustls::crypto::aws_lc_rs;

mod fixtures;
use fixtures::{CA_DER, EXPIRED_DER, SERVER_DER, SERVER_KEY};

const TIMEOUT: Duration = Duration::from_secs(8);

fn start_server(
    cert: &str,
    expected_method: &'static [u8; 4],
) -> (SocketAddr, JoinHandle<Option<Vec<u8>>>) {
    let mut tls = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![STANDARD.decode(cert).unwrap().into()],
            PrivatePkcs8KeyDer::from(STANDARD.decode(SERVER_KEY).unwrap()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TIMEOUT;
        let tcp = loop {
            match listener.accept() {
                Ok((tcp, _)) => break tcp,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "no loopback connection");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("loopback accept failed: {error}"),
            }
        };
        tcp.set_nonblocking(false).unwrap();
        tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
        tcp.set_write_timeout(Some(TIMEOUT)).unwrap();
        let mut socket = StreamOwned::new(ServerConnection::new(Arc::new(tls)).unwrap(), tcp);
        let mut method = [0; 4];
        socket.read_exact(&mut method).ok()?;
        assert_eq!(&method, expected_method);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        socket.flush().unwrap();
        Some(socket.conn.alpn_protocol().unwrap_or_default().to_vec())
    });
    (address, server)
}

#[test]
fn shared_https_config_offers_hybrid_key_exchange_first() {
    let config = client_config();
    let groups = &config.crypto_provider().kx_groups;
    assert_eq!(groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    assert!(groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::X25519));
}

#[test]
fn cloud_https_only_accepts_a_valid_name_and_date_from_a_trusted_authority() {
    let temp = tempfile::tempdir().unwrap();
    let trusted = temp.path().join("trusted.pem");
    let empty = temp.path().join("empty.pem");
    let pem = ["-----BEGIN CERTIFICATE-----"]
        .into_iter()
        .chain(
            CA_DER
                .as_bytes()
                .chunks(64)
                .map(|s| std::str::from_utf8(s).unwrap()),
        )
        .chain(["-----END CERTIFICATE-----", ""])
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&trusted, pem).unwrap();
    std::fs::write(&empty, "").unwrap();

    // cortexkit-tls caches the computer's list process-wide. Set its
    // documented override before startup instead of changing the test runner's
    // environment or modifying the computer's trust store.
    for (scenario, roots) in [
        ("trusted", &trusted),
        ("untrusted", &empty),
        ("wrong-name", &trusted),
        ("wrong-name", &empty),
        ("expired", &trusted),
    ] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "cloud::http::tls_tests::cloud_https_child",
            ])
            .env_clear()
            // Windows opens no socket without its own folder.
            .envs(std::env::var_os("SystemRoot").map(|folder| ("SystemRoot", folder)))
            .env("ENGRAM_TEST_HTTPS_SCENARIO", scenario)
            .env("SSL_CERT_FILE", roots)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{scenario} with {roots:?}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

fn loopback_client(address: SocketAddr) -> reqwest::blocking::Client {
    client_builder()
        .no_proxy()
        .resolve("localhost", address)
        .timeout(TIMEOUT)
        .build()
        .unwrap()
}

#[test]
#[ignore = "spawned separately with a controlled SSL_CERT_FILE"]
fn cloud_https_child() {
    let scenario = std::env::var("ENGRAM_TEST_HTTPS_SCENARIO").unwrap();
    if scenario == "untrusted" {
        check_untrusted_certificate_messages();
        return;
    }

    let certificate = if scenario == "expired" {
        EXPIRED_DER
    } else {
        SERVER_DER
    };
    let (address, server) = start_server(certificate, b"GET ");
    let host = if scenario == "wrong-name" {
        "127.0.0.1"
    } else {
        "localhost"
    };
    let reply = loopback_client(address)
        .get(format!("https://{host}:{}", address.port()))
        .send();
    let alpn = server.join().unwrap();

    // Uploads have a client of their own, which has to judge the same way.
    let (address, server) = start_server(certificate, b"PUT ");
    let uploads = CutOffClient::new().unwrap();
    let upload = uploads
        .send(
            uploads
                .client()
                .put(format!("https://{host}:{}", address.port()))
                .body("object"),
        )
        .unwrap();
    assert_eq!(server.join().unwrap(), alpn);

    match scenario.as_str() {
        "trusted" => {
            assert_eq!(upload.unwrap().status, 200);
            assert_eq!(reply.unwrap().text().unwrap(), "ok");
            assert_eq!(alpn.as_deref(), Some(b"http/1.1".as_slice()));
            assert!(cortexkit_tls::used_computer_list());
        }
        // By this computer's clock. The certificate may be fine, so this doesn't stop
        // the schedule, and the sentence names the clock.
        "expired" => {
            let upload = upload.map(|reply| reply.status).unwrap_err();
            let mut observed = None;
            let failure = super::classify_send_error_with_fault(reply.unwrap_err(), &mut observed);
            assert_eq!(observed, Some(LocalFault::CertificateDate));
            assert_eq!(
                observed.unwrap().tls_cause().unwrap().to_json_value(),
                serde_json::json!({
                    "code":"certificate_expired", "group":"connection", "module":"cortexkit-tls"
                })
            );
            for failure in [upload, failure] {
                let error = failure.into_cloud_error();
                assert!(error.is_outage(), "{error:?}");
                let refusal = ("cloud_unreachable".into(), format!("{error:?}"));
                let (code, message) = name_local_fault(refusal);
                assert_eq!(code, LocalFault::CertificateDate.code());
                assert_eq!(message, LocalFault::CertificateDate.message());
            }
            assert_eq!(alpn, None);
            assert!(!cortexkit_tls::used_computer_list());
        }
        "wrong-name" => {
            let mut observed = None;
            assert!(matches!(
                upload.map(|reply| reply.status),
                Err(super::AttemptError::Answered(
                    super::CloudError::CertificateUnverified
                ))
            ));
            assert!(matches!(
                super::classify_send_error_with_fault(reply.unwrap_err(), &mut observed),
                super::AttemptError::Answered(super::CloudError::CertificateUnverified)
            ));
            assert_eq!(observed, None);
            assert_eq!(alpn, None);
            assert!(!cortexkit_tls::used_computer_list());
        }
        _ => panic!("unknown HTTPS scenario: {scenario}"),
    }
}

fn check_untrusted_certificate_messages() {
    let start = || {
        let (address, server) = start_server(SERVER_DER, b"GET ");
        let target = CloudTarget::new(
            format!("https://localhost:{}", address.port()),
            String::new(),
            None,
        );
        assert!(target.client.set(loopback_client(address)).is_ok());
        (target, server)
    };
    let (target, server) = start();
    let failure = crate::enrollment::cloud_target::ensure_cloud_plane_version(&target).unwrap_err();
    assert_eq!(server.join().unwrap(), None);
    let failure = crate::publication::recovery::publish_phase_error(failure.reason);
    assert_eq!(failure.0, CERTIFICATE_UNVERIFIED_CODE);
    assert_eq!(
        crate::health::backup_run_failure_sentence(&failure.0, 0, true),
        CERTIFICATE_UNVERIFIED_MESSAGE,
    );

    let (target, server) = start();
    let failure =
        match crate::restore_runtime::source::fetch_manifest_verifier(Some(&target), &[0; 16]) {
            Err(failure) => failure,
            Ok(_) => panic!("restore accepted an untrusted cloud certificate"),
        };
    assert_eq!(server.join().unwrap(), None);
    assert_eq!(
        (failure.0.as_str(), failure.1.as_str()),
        (CERTIFICATE_UNVERIFIED_CODE, CERTIFICATE_UNVERIFIED_MESSAGE)
    );
    assert!(!cortexkit_tls::used_computer_list());

    let (address, server) = start_server(SERVER_DER, b"PUT ");
    let uploads = CutOffClient::new().unwrap();
    let request = uploads
        .client()
        .put(format!("https://localhost:{}", address.port()))
        .body("object");
    assert!(matches!(
        uploads.send(request),
        Some(Err(super::AttemptError::Answered(
            super::CloudError::CertificateUnverified
        )))
    ));
    assert_eq!(server.join().unwrap(), None);
}
