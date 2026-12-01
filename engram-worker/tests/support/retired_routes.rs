use super::{assert_equal, hex, Account, ScenarioMutex, WorkerHarness};

pub(super) fn retired_agent_sync_paths_are_not_served(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = Account::create(&harness, 0xb7, 1_000_000)?;
    let token = account
        .client
        .worker_token()
        .ok_or("missing device token")?;
    let http = engram_worker_harness::local_http_client()
        .build()
        .map_err(|error| error.to_string())?;
    let key = "81".repeat(32);
    for (method, route) in [
        (reqwest::Method::GET, "identity-log?after=0&limit=128"),
        (reqwest::Method::POST, "identity-log/append"),
        (reqwest::Method::GET, &format!("record/{key}")),
        (reqwest::Method::POST, "record/read_many"),
        (reqwest::Method::POST, "record/cas"),
        (reqwest::Method::GET, &format!("claim/{key}")),
        (reqwest::Method::POST, "claim/change"),
    ] {
        let url = format!("{}/a/{}/{route}", harness.base_url(), hex(&account.id));
        let reply = http
            .request(method, url)
            .bearer_auth(token)
            .send()
            .map_err(|error| error.to_string())?;
        assert_equal(reply.status().as_u16(), 404, route)?;
    }
    Ok(())
}

pub(super) fn retired_cut_paths_return_typed_not_found(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let http = engram_worker_harness::local_http_client()
        .build()
        .map_err(|error| error.to_string())?;
    let prefix = format!("{}/a/{}/cut", harness.base_url(), hex(&[0xb7; 16]));
    let keyed = format!("{prefix}/{}", hex(&[0x19; 16]));
    for (method, url) in [
        (reqwest::Method::GET, keyed.as_str()),
        (reqwest::Method::PUT, keyed.as_str()),
        (reqwest::Method::GET, prefix.as_str()),
    ] {
        let context = format!("{method} {url}");
        let reply = http
            .request(method, url)
            .send()
            .map_err(|error| error.to_string())?;
        assert_equal(reply.status().as_u16(), 404, &context)?;
        let bytes = reply.bytes().map_err(|error| error.to_string())?;
        let body: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("{context}: expected a typed JSON refusal: {error}"))?;
        assert_equal(body, serde_json::json!({"error":"not_found"}), &context)?;
    }
    Ok(())
}
