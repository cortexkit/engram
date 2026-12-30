use super::*;
use crate::cloud::tests::{json_step, scripted_server, with_cached_worker_token, Step};
use crate::test_support::manifest_cloud;

#[test]
fn manifest_read_uses_only_the_successful_reply_and_keeps_its_pin() {
    let header = engram_core::backup_source::encode_transport(
        &[0xa6; engram_core::backup_source::SEALED_LEN],
    );
    let object_id = [0x0B; 16];
    let wire = b"manifest wire".to_vec();
    for (failure_header, success_header) in [(Some(header.clone()), None), (None, Some(header))] {
        let (mut target, server) = manifest_cloud::serve(vec![
            (
                500,
                br#"{"code":"internal_error"}"#.to_vec(),
                failure_header,
            ),
            (200, wire.clone(), success_header.clone()),
        ]);
        target.isolate_object_read_metrics();
        with_cached_worker_token(&target);
        let pin_id = [0x0C; 16];
        let pin = CloudRestorePin {
            pin_id,
            account_id: [2; 16],
            device: [5; 16],
            rank: 7,
            last_renewed: std::sync::Arc::new(std::sync::Mutex::new(Some(PinRenewal::now()))),
            released: std::sync::Arc::new(RestorePinRelease {
                target: None,
                account_id: [2; 16],
                pin_id,
                finished: std::sync::atomic::AtomicBool::new(false),
                on_drop: true,
            }),
        };
        assert_eq!(
            target
                .get_manifest_with_restore_pin(&object_id, Some(&pin))
                .unwrap(),
            Some((wire.clone(), success_header)),
        );
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 2);
        for (method, path, body, headers) in requests {
            assert_eq!(method, "GET");
            assert_eq!(path, format!("/o/{}", hex(&object_id)));
            assert!(body.is_empty());
            assert_eq!(headers["x-engram-restore-pin"], hex(&pin_id));
            assert_eq!(headers["authorization"], "Bearer worker-token");
        }
        assert_eq!(
            target.object_read_metrics().json()["restore"],
            serde_json::json!({"getAttempts": 2, "cacheHits": 0, "bytes": wire.len()}),
        );
    }
}

#[test]
fn manifest_read_keeps_missing_and_unavailable_verdicts_even_with_a_header() {
    let header = engram_core::backup_source::encode_transport(
        &[0xb7; engram_core::backup_source::SEALED_LEN],
    );
    for status in [404, 503] {
        let (mut target, server) = manifest_cloud::serve(vec![
            (
                status,
                br#"{"code":"unavailable"}"#.to_vec(),
                Some(header.clone()),
            ),
            (200, b"unexpected manifest wire".to_vec(), None),
        ]);
        target.isolate_object_read_metrics();
        with_cached_worker_token(&target);
        let result = target.get_manifest_with_restore_pin(&[0x0B; 16], None);
        if status == 404 {
            assert!(result.unwrap().is_none());
        } else {
            assert!(matches!(result, Err(CloudError::Rejected(503, _))));
        }
        assert_eq!(server.join().unwrap().len(), 1);
        assert_eq!(
            target.object_read_metrics().json()["restore"],
            serde_json::json!({"getAttempts": 1, "cacheHits": 0, "bytes": 0}),
        );
    }
}

#[test]
fn object_read_retries_internal_error_then_returns_bytes() {
    let (mut target, server) = scripted_server(vec![
        json_step(500, serde_json::json!({"code": "internal_error"})),
        Step::Reply(200, b"object wire".to_vec()),
    ]);
    target.isolate_object_read_metrics();
    with_cached_worker_token(&target);
    let result = target.get_object(&[0x0B; 16], ObjectReadCaller::ManualVerify);
    let requests = server.join().unwrap();
    assert_eq!(result.unwrap().as_deref(), Some(&b"object wire"[..]));
    assert_eq!(requests.len(), 2);
    assert_eq!(
        target.object_read_metrics().json()["manual_verify"],
        serde_json::json!({"getAttempts": 2, "cacheHits": 0, "bytes": 11})
    );
}

#[test]
fn object_read_preserves_the_last_server_error_after_all_attempts() {
    let bodies = (1..=TRANSPORT_ATTEMPTS)
        .map(|attempt| serde_json::json!({"code": "internal_error", "attempt": attempt}))
        .collect::<Vec<_>>();
    let (target, server) = scripted_server(
        bodies
            .iter()
            .map(|body| json_step(500, body.clone()))
            .collect(),
    );
    with_cached_worker_token(&target);
    let error = target
        .get_object(&[0x0B; 16], ObjectReadCaller::Other)
        .unwrap_err();
    assert!(
        matches!(&error, CloudError::Rejected(500, body) if body == &bodies.last().unwrap().to_string()),
        "{error:?}"
    );
    assert_eq!(server.join().unwrap().len(), TRANSPORT_ATTEMPTS as usize);
}

#[test]
fn object_read_missing_is_not_retried() {
    let (mut target, server) = scripted_server(vec![
        json_step(404, serde_json::json!({"code": "not_found"})),
        Step::Reply(200, b"object wire".to_vec()),
    ]);
    target.isolate_object_read_metrics();
    with_cached_worker_token(&target);
    assert!(target
        .get_object(&[0x0B; 16], ObjectReadCaller::Browse)
        .unwrap()
        .is_none());
    assert_eq!(server.join().unwrap().len(), 1);
    assert_eq!(
        target.object_read_metrics().json()["browse"],
        serde_json::json!({"getAttempts": 1, "cacheHits": 0, "bytes": 0})
    );
}

/// A gateway error on a read says the Worker's answer never arrived, not
/// that the read was refused, so the read is asked again. The Worker's own
/// 503 is an answer and is not.
#[test]
fn a_read_answered_by_a_gateway_error_is_asked_again() {
    for status in [502, 504] {
        let (target, server) = scripted_server(vec![
            Step::Reply(status, b"<html>bad gateway</html>".to_vec()),
            Step::Reply(200, b"object wire".to_vec()),
        ]);
        with_cached_worker_token(&target);
        assert_eq!(
            target
                .get_object(&[0x0B; 16], ObjectReadCaller::Other)
                .unwrap()
                .as_deref(),
            Some(&b"object wire"[..])
        );
        assert_eq!(server.join().unwrap().len(), 2, "{status}");
    }
    let (target, server) = scripted_server(vec![
        json_step(503, serde_json::json!({"error": "unavailable"})),
        Step::Reply(200, b"object wire".to_vec()),
    ]);
    with_cached_worker_token(&target);
    assert!(matches!(
        target.get_object(&[0x0B; 16], ObjectReadCaller::Other),
        Err(CloudError::Rejected(503, _))
    ));
    assert_eq!(server.join().unwrap().len(), 1);
}

/// A run over thousands of objects would otherwise spend the full retry time of one
/// read on each of them.
#[test]
fn a_run_stops_asking_a_cloud_that_does_not_answer() {
    let limit = std::time::Duration::from_millis(10);
    let gateway_error = || Step::Reply(502, b"<html>bad gateway</html>".to_vec());
    let (mut target, server) =
        scripted_server((0..TRANSPORT_ATTEMPTS).map(|_| gateway_error()).collect());
    target.isolate_object_read_metrics();
    let target = target.with_read_run(ReadRun::bounded_by(limit));
    with_cached_worker_token(&target);
    let read = |object| target.get_object(&[object; 16], ObjectReadCaller::Export);
    // The first read has all its attempts, and the answer to the last one stays the
    // reason.
    assert!(matches!(read(1), Err(CloudError::Rejected(502, _))));
    let asked = target.object_read_metrics().json()["export"]["getAttempts"].clone();
    assert_eq!(asked, u64::from(TRANSPORT_ATTEMPTS));
    for object in 2..100 {
        assert!(matches!(read(object), Err(CloudError::NotAsked)));
    }
    // Neither does a clone of the target, which another thread would use.
    let other = target.clone();
    assert!(matches!(
        other.get_object(&[100; 16], ObjectReadCaller::Export),
        Err(CloudError::NotAsked)
    ));
    assert_eq!(
        target.object_read_metrics().json()["export"]["getAttempts"],
        asked
    );
    assert_eq!(
        Some(server.join().unwrap().len() as u64),
        asked.as_u64(),
        "every attempt reached the cloud"
    );
}

/// One object with a bad connection has all its attempts, and the answers to the
/// others keep the run going.
#[test]
fn answers_in_between_keep_a_run_going() {
    let mut script = vec![Step::Reply(200, b"first".to_vec())];
    script.extend((1..TRANSPORT_ATTEMPTS).map(|_| Step::Drop));
    script.push(Step::Reply(200, b"second".to_vec()));
    script.push(json_step(404, serde_json::json!({"code": "not_found"})));
    let (target, server) = scripted_server(script);
    let target = target.with_read_run(ReadRun::bounded());
    with_cached_worker_token(&target);
    let read = |object| target.get_object(&[object; 16], ObjectReadCaller::Export);
    assert_eq!(read(1).unwrap().as_deref(), Some(&b"first"[..]));
    assert_eq!(read(2).unwrap().as_deref(), Some(&b"second"[..]));
    assert!(read(3).unwrap().is_none());
    assert_eq!(
        server.join().unwrap().len(),
        TRANSPORT_ATTEMPTS as usize + 2
    );
}

#[test]
fn a_cancelled_run_does_not_try_again() {
    use std::io::Write as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let stop = tokio_util::sync::CancellationToken::new();
    let cancel = stop.clone();
    // The person cancels while the first read waits for its answer.
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        crate::test_support::mock_read_request(&mut stream);
        cancel.cancel();
        stream
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        drop(stream);
        listener
    });
    let target =
        CloudTarget::new(url, String::new(), None).with_read_run(ReadRun::default().until(stop));
    with_cached_worker_token(&target);
    let read = |object| target.get_object(&[object; 16], ObjectReadCaller::Restore);
    assert!(matches!(read(1), Err(CloudError::Rejected(502, _))));
    assert!(matches!(read(2), Err(CloudError::NotAsked)));
    let listener = server.join().unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a cancelled run sent another request"
    );
}
