use engram_worker_harness::{pooled_local_http_client, runtime_or_skip, WorkerHarness};
use std::time::Duration;

#[test]
fn refused_body_bearing_posts_do_not_lose_transport() {
    let Some(wrangler) = runtime_or_skip() else {
        return;
    };
    let harness = WorkerHarness::start(wrangler, &[]).expect("start real runtime");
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
    // ENGRAM_REFUSAL_POOLED deliberately enables client socket reuse to
    // reproduce the refused-body reset; normal runs use the no-reuse builder.
    let builder = if std::env::var_os("ENGRAM_REFUSAL_POOLED").is_some() {
        pooled_local_http_client()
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
