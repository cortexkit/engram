use super::*;
use crate::https::{test_proxy, LocalFault};
use crate::management::started::Stage;

fn tls(code: &str) -> Value {
    json!({"module":"cortexkit-tls", "code":code, "group":"connection"})
}

fn cloud_unreachable() -> Value {
    json!({"code":"cloud_unreachable", "group":"connection"})
}

async fn verify_from_cloud(worker_url: &str) -> Value {
    let _kdf = kdf();
    let (path, state, generation, _) = backup_verification_fixture();
    let state = Arc::new(state);
    bind_operator(&state, 9, 3);
    let (tx, mut rx) = mpsc::channel(1);
    handle_frame(
        call(
            3,
            VERIFY_OP,
            json!({"source":"cloud", "generation": generation, "workerUrl":worker_url}),
        ),
        &tx,
        &state,
    )
    .await
    .unwrap();
    let error = decode_error(&rx.recv().await.unwrap());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
    error
}

#[test]
fn verify_mint_routes_typed_proxy_failures() {
    let origin = test_proxy::server();
    let refused = test_proxy::refusing_proxy("403 Forbidden");
    let wants_sign_in = test_proxy::refusing_proxy("407 Proxy Authentication Required");
    for (proxy, old_code, tls_code) in [
        (
            format!("http://{}", test_proxy::nobody()),
            "cloud_proxy_unreachable",
            "proxy_unreachable",
        ),
        (
            refused.proxy_url("http"),
            "cloud_proxy_refused",
            "proxy_refused",
        ),
        (
            wants_sign_in.proxy_url("http"),
            "cloud_proxy_sign_in",
            "proxy_needs_sign_in",
        ),
    ] {
        test_proxy::run_child(
            "management::tests::refusal_causes::tls::verify_mint_proxy_child",
            origin.address,
            &[
                ("HTTPS_PROXY", &proxy),
                (test_proxy::EXPECTED_CODE, old_code),
                ("ENGRAM_TEST_TLS_CAUSE", tls_code),
            ],
        );
    }
    assert!(origin.requests().is_empty());
}

#[tokio::test]
#[ignore = "runs with a proxy in a child process"]
async fn verify_mint_proxy_child() {
    let error = verify_from_cloud(&test_proxy::server_url()).await;
    assert_eq!(
        error["code"],
        std::env::var(test_proxy::EXPECTED_CODE).unwrap()
    );
    assert_eq!(
        error["detail"]["causes"],
        json!([
            tls(&std::env::var("ENGRAM_TEST_TLS_CAUSE").unwrap()),
            cloud_unreachable()
        ]),
    );
}

#[tokio::test]
async fn signed_mint_clock_check_is_not_the_same_as_a_worker_marker() {
    use std::{io::Write, net::TcpListener};

    for (body, code, causes) in [
        (
            json!({"code":"device_auth_fence:Expired"}),
            "clock_wrong",
            Some(json!([{"code":"clock_wrong", "group":"settings"}])),
        ),
        (
            json!({"code":"clock_wrong", "detail":"[clock_wrong]"}),
            "clock_wrong",
            None,
        ),
        (
            json!({"code":"proxy_refused", "detail":"[cloud_proxy_refused]"}),
            "cloud_proxy_refused",
            None,
        ),
    ] {
        let worker = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", worker.local_addr().unwrap());
        let serve = std::thread::spawn(move || {
            let (mut socket, _) = worker.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let (method, path, request) = mock_read_request(&mut socket);
            assert_eq!(method, "POST");
            assert!(path.ends_with("/auth"), "{path}");
            assert!(!request.is_empty());
            let body = body.to_string();
            write!(socket, "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        let error = verify_from_cloud(&url).await;
        assert_eq!(error["code"], code);
        assert_eq!(
            error.get("detail").and_then(|detail| detail.get("causes")),
            causes.as_ref()
        );
        serve.join().unwrap();
    }
}

fn staged_context(state: &EngramState, stage: Option<Stage>) -> AppContext {
    bind_operator(state, 9, 3);
    AppContext::for_request(
        &request(3, vec![]).header,
        Some(BACKUP_PUBLISH_OP),
        state.management_routes.lock().unwrap().get(&9),
    )
    .unwrap()
    .with_stage(stage)
}

#[test]
fn typed_tls_cause_arrays_keep_library_identity_and_use_operation_stage() {
    let state = EngramState::default();
    for (fault, library_code) in [
        (LocalFault::Unreachable, "proxy_unreachable"),
        (LocalFault::Refused, "proxy_refused"),
        (LocalFault::SignIn, "proxy_needs_sign_in"),
        (LocalFault::CertificateDate, "certificate_expired"),
    ] {
        for (stage, wire_stage) in [
            (None, None),
            (Some(Stage::Before), Some("no")),
            (Some(Stage::Uncertain), Some("unknown")),
            (Some(Stage::Begun), Some("yes")),
        ] {
            let app = staged_context(&state, stage);
            let original = json!({"code":fault.code(), "message":fault.message()});
            let enriched = app
                .classify("cloud_unreachable")
                .with_local_fault(Some(fault))
                .enrich(&original, Some(fault))
                .unwrap();
            let (mut tls, mut own) = (tls(library_code), cloud_unreachable());
            if let Some(stage) = wire_stage {
                tls["started"] = json!(stage);
                own["started"] = json!(stage);
            }
            assert_eq!(
                enriched,
                json!({"code":fault.code(), "message":fault.message(), "detail":{"causes":[tls, own]}})
            );
        }
    }

    let app = staged_context(&state, None);
    let (code, message) = crate::https::certificate_refusal();
    assert!(app
        .classify(&code)
        .enrich(&json!({"code":code,"message":message}), None)
        .is_none());
    assert!(app
        .classify("certificate_expired")
        .enrich(
            &json!({"code":"certificate_expired","message":"untrusted"}),
            None
        )
        .is_none());
}

#[tokio::test]
async fn tls_at_the_front_replaces_duplicates_and_cuts_only_the_end() {
    let state = EngramState::default();
    let (tx, mut rx) = mpsc::channel(1);
    let origins: Vec<_> = (1..=8)
        .map(|i| json!({"module":"peer", "code":format!("other_{i}"), "group":"other"}))
        .collect();
    let own = json!({"module":"engram", "code":"cloud_unreachable", "group":"connection", "started":"no", "values":{}, "extension":"keep"});
    let mut existing_tls = tls("proxy_refused");
    existing_tls["started"] = json!("no");
    existing_tls["values"] = json!({"host":"private-proxy.example:1234"});
    let mut canonical_tls = tls("proxy_refused");
    canonical_tls["started"] = json!("unknown");
    let mut begun_tls = tls("proxy_refused");
    begun_tls["started"] = json!("yes");

    for (stage, code, existing, expected) in [
        (
            Stage::Uncertain,
            "cloud_unreachable",
            [&origins[..7], std::slice::from_ref(&own)].concat(),
            [&[canonical_tls.clone(), own.clone()][..], &origins[..6]].concat(),
        ),
        (
            Stage::Begun,
            "cloud_unreachable",
            [
                &origins[..3],
                &[existing_tls],
                &origins[3..6],
                std::slice::from_ref(&own),
            ]
            .concat(),
            [&[begun_tls, own][..], &origins[..6]].concat(),
        ),
        (
            Stage::Uncertain,
            "gateway_refused",
            origins.clone(),
            [std::slice::from_ref(&canonical_tls), &origins[..7]].concat(),
        ),
    ] {
        let app = staged_context(&state, Some(stage));
        let fault = LocalFault::Refused;
        let original = json!({"code":code, "message":fault.mark("transport stopped"),
            "detail":{"causes":existing, "legacy":true}});
        send_route_error_body(&tx, 1, 9, 3, 43, original.clone(), None)
            .await
            .unwrap();
        let legacy = decode_error(&rx.recv().await.unwrap());
        send_route_error_body(
            &tx,
            1,
            9,
            3,
            43,
            original,
            Some(app.classify(code).with_local_fault(Some(fault))),
        )
        .await
        .unwrap();
        let mut enriched = decode_error(&rx.recv().await.unwrap());
        assert_eq!(enriched["detail"]["causes"], json!(expected));
        enriched["detail"]["causes"] = json!(existing);
        assert_eq!(enriched, legacy);
    }
}
