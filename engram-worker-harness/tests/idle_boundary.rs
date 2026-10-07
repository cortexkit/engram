//! On-demand transport experiment; no account, DO mutation, or injected failure.
use engram_worker_harness::{runtime_or_skip, WorkerHarness};
use reqwest::blocking::Client;
use std::time::Duration;

#[test]
#[ignore = "takes about 18 minutes; run with --ignored --nocapture"]
fn body_bearing_posts_across_idle_close_boundary() {
    let Some(wrangler) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(wrangler, &[]).expect("start real runtime");
    // Disable test-client pooling to isolate Wrangler's proxy-to-user-runtime
    // socket reuse when ENGRAM_RUNTIME_PROXY is enabled.
    let client = engram_worker_harness::local_http_client()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let repetitions: usize = std::env::var("ENGRAM_BOUNDARY_REPETITIONS")
        .map(|value| value.parse().expect("integer repetitions"))
        .unwrap_or(30);
    assert!(repetitions >= 29, "at least 203 spacing pairs are required");
    let mut total_lost = 0;
    for spacing_ms in [2000, 4900, 4950, 5000, 5050, 5100, 8000] {
        let mut lost = 0;
        for _ in 0..repetitions {
            for pause in [false, true] {
                if pause {
                    std::thread::sleep(Duration::from_millis(spacing_ms));
                }
                let response = client
                    .post(format!("{}/idle-boundary-probe", harness.base_url()))
                    .body("body-bearing probe")
                    .send()
                    .expect("client-to-entry request");
                let status = response.status().as_u16();
                let body = response.text().expect("read probe response");
                if status == 500 && body.contains("Network connection lost") {
                    lost += 1;
                } else {
                    assert_eq!(status, 404, "unexpected response: {body}");
                }
            }
        }
        total_lost += lost;
        eprintln!("idle-boundary spacing_ms={spacing_ms} pairs={repetitions} requests={} network_lost={lost}", repetitions * 2);
    }
    eprintln!("idle-boundary total_network_lost={total_lost}");
    if total_lost > 0 {
        eprintln!(
            "{}",
            harness.preserve_scenario_failure("idle-boundary probe observed transport resets")
        );
    }
    if std::env::var_os("ENGRAM_BOUNDARY_EXPECT_CLEAN").is_some() {
        assert_eq!(total_lost, 0, "runtime forwarding lost body-bearing POSTs");
    }
}

#[test]
fn refused_body_bearing_posts_do_not_lose_transport() {
    let Some(wrangler) = runtime_or_skip() else {
        return;
    };
    let harness = WorkerHarness::start(wrangler, &[]).expect("start real runtime");
    if std::env::var_os("ENGRAM_RUNTIME_PROXY").is_none() {
        let log = harness.logs();
        assert!(log.contains("starting direct Miniflare"));
        assert_eq!(
            log.lines()
                .filter(|line| line.starts_with("=== ")
                    && line.contains(" workerd pid ")
                    && line.contains(" starting: "))
                .count(),
            1,
            "direct mode must have no forwarding workerd"
        );
    }
    // ENGRAM_REFUSAL_POOLED deliberately enables client socket reuse to
    // reproduce the refused-body reset; normal runs use the no-reuse builder.
    let builder = if std::env::var_os("ENGRAM_REFUSAL_POOLED").is_some() {
        Client::builder().no_proxy()
    } else {
        engram_worker_harness::local_http_client()
    };
    let client = builder.timeout(Duration::from_secs(15)).build().unwrap();
    for iteration in 0..100 {
        let response = client
            .post(format!(
                "{}/a/ABCDEF0123456789ABCDEF0123456789/sync",
                harness.base_url()
            ))
            .body(vec![b'x'; 128 * 1024])
            .send()
            .unwrap_or_else(|error| {
                panic!("refused POST transport iteration={iteration}: {error:?}")
            });
        assert_eq!(response.status().as_u16(), 400);
        response.bytes().expect("refusal response body");
    }
}
