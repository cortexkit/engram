use super::*;
use crate::backup_enable::AccountServer;

fn configure(
    mut state: EngramState,
    url: String,
    delay: Duration,
) -> (Arc<EngramState>, Arc<RecordedVault>) {
    let vault = RecordedVault::new();
    vault.key_mode.store(4, Ordering::SeqCst);
    *vault.read_account.lock().unwrap() = Some((account_id(), delay));
    state.restore_preview.enabled = true;
    state.restore_preview.account_url = Some(url);
    state.restore_preview.recorded_vault = Some(vault.clone());
    (Arc::new(state), vault)
}

async fn sources(state: &Arc<EngramState>) -> Value {
    let (frame, reply) = dispatch(state, binding(Principal::Direct), SOURCES, json!({})).await;
    assert_eq!(frame, FrameType::Error);
    reply
}

fn legacy_refusal() -> Value {
    json!({"code":"needs_recovery_key","message":"Enter your recovery words to see your backups."})
}

fn found(name: Option<&str>, since: Option<u64>) -> Value {
    json!({"refusal":"backup_exists","first_computer":{"name":name,"at_ms":since}})
}

#[tokio::test]
async fn missing_key_reports_only_known_safe_backup_details() {
    let at = 1_798_286_400_000u64;
    let at_limit = "é".repeat(64);
    let over_limit = "z".repeat(65);
    let mut replies = serde_json::Map::new();
    for (case, input, detail) in [
        (
            "both",
            found(Some("Study Computer"), Some(at)),
            json!({"startedBy":"Study Computer","sinceMs":at}),
        ),
        (
            "since_only",
            found(Some("Study\nComputer"), Some(at)),
            json!({"sinceMs":at}),
        ),
        (
            "name_only",
            found(Some(&at_limit), None),
            json!({"startedBy":at_limit}),
        ),
        ("over_limit", found(Some(&over_limit), None), json!({})),
        ("empty_name", found(Some(""), None), json!({})),
        (
            "unknown",
            json!({"refusal":"backup_exists","first_computer":null}),
            json!({}),
        ),
    ] {
        let account = AccountServer::start("GET", "200 OK", &input.to_string()).await;
        let (state, vault) = configure(EngramState::default(), account.url.clone(), Duration::ZERO);
        let reply = sources(&state).await;
        let mut expected = legacy_refusal();
        expected["detail"] = json!({"backup":detail});
        assert_eq!(reply, expected, "{case}");
        assert_eq!(vault.account_reads.load(Ordering::SeqCst), 1);
        assert_eq!(account.requests.load(Ordering::SeqCst), 1);
        if matches!(case, "both" | "since_only") {
            replies.insert(case.into(), reply);
        }
    }
    let account =
        AccountServer::start("GET", "200 OK", r#"{"refusal":null,"first_computer":null}"#).await;
    let (state, _) = configure(EngramState::default(), account.url.clone(), Duration::ZERO);
    let reply = sources(&state).await;
    assert_eq!(
        reply,
        json!({"code":"no_backup","message":"There is no backup set up for this account.",
        "detail":{"causes":[{"code":"no_backup","group":"settings"}]}})
    );
    replies.insert("no_backup".into(), reply);
    call_vectors("before-key", &Value::Object(replies));
}

#[tokio::test]
async fn missing_key_preserves_the_refusal_on_inconclusive_eligibility() {
    for (status, body) in [
        (
            "200 OK",
            r#"{"refusal":"not_invited","first_computer":null}"#,
        ),
        (
            "200 OK",
            r#"{"refusal":"out_of_credit","first_computer":null}"#,
        ),
        ("503 Service Unavailable", r#"{"error":"unavailable"}"#),
    ] {
        let account = AccountServer::start("GET", status, body).await;
        let (state, _) = configure(EngramState::default(), account.url.clone(), Duration::ZERO);
        assert_eq!(sources(&state).await, legacy_refusal(), "{body}");
        assert_eq!(account.requests.load(Ordering::SeqCst), 1);
    }
}

/// An account that may not turn on backup can have one all the same.
#[test]
fn missing_key_asks_the_backup_service_when_the_account_service_names_another_refusal() {
    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let mut empty = WorkerHarness::start(worker::runtime_or_skip().unwrap(), &[]).unwrap();
    std::fs::write(empty.persist_dir().join("restore-preview-enabled"), []).unwrap();
    empty.restart().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        for (status, body) in [
            (
                "200 OK",
                r#"{"refusal":"not_invited","first_computer":null}"#,
            ),
            (
                "200 OK",
                r#"{"refusal":"out_of_credit","first_computer":null}"#,
            ),
            ("503 Service Unavailable", "{}"),
        ] {
            let account = AccountServer::start("GET", status, body).await;
            let answer = |url: String| {
                let state = EngramState::default();
                state.settings.test_cloud_url(&url);
                let (state, _) = configure(state, account.url.clone(), Duration::ZERO);
                async move { sources(&state).await }
            };
            let mut expected = legacy_refusal();
            expected["detail"] = json!({"backup":{"sinceMs":0}});
            assert_eq!(answer(fixture.worker.base_url()).await, expected, "{body}");
            assert_eq!(
                answer(empty.base_url()).await["code"],
                "no_backup",
                "{body}"
            );
        }
    });
}

#[test]
fn a_backup_starts_with_the_first_entry_of_its_own_account() {
    let (mut first, _, _) = genesis();
    let control::RecordBody::Genesis { ts, .. } = &mut first.body else {
        unreachable!()
    };
    *ts = 1_798_286_400_000_999;
    let started = |account| missing_key::started_ms(std::slice::from_ref(&first), account);
    assert_eq!(started(account_id()), Some(1_798_286_400_000));
    assert_eq!(started([0x66; 16]), None);
    assert_eq!(missing_key::started_ms(&[], account_id()), None);
}

#[tokio::test]
async fn missing_key_never_replaces_a_refusal_using_another_account() {
    let (directory, state) = crate::test_support::ceremony_test_state();
    let keystore = state.keystore.as_ref().unwrap();
    keystore.enroll_for_test();
    let mut keys = state.enrollment().unwrap();
    keys.cloud_account = true;
    keystore.write_legacy_for_test(&keys);
    let account =
        AccountServer::start("GET", "200 OK", r#"{"refusal":null,"first_computer":null}"#).await;
    let (state, _) = configure(state, account.url.clone(), Duration::ZERO);
    assert_eq!(sources(&state).await, legacy_refusal());
    assert_eq!(account.requests.load(Ordering::SeqCst), 0);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();

    let state = EngramState::default();
    state.settings.test_cloud_url("http://127.0.0.1:1");
    let (state, vault) = configure(state, account.url.clone(), Duration::ZERO);
    vault.key_mode.store(0, Ordering::SeqCst);
    vault.token_mode.store(3, Ordering::SeqCst);
    *vault.read_account.lock().unwrap() = Some(([0x66; 16], Duration::ZERO));
    assert_eq!(sources(&state).await, legacy_refusal());
    assert_eq!(vault.account_reads.load(Ordering::SeqCst), 1);
    assert_eq!(account.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn missing_key_eligibility_deadline_includes_the_token_read() {
    let account =
        AccountServer::start("GET", "200 OK", r#"{"refusal":null,"first_computer":null}"#).await;
    let (state, vault) = configure(
        EngramState::default(),
        account.url.clone(),
        Duration::from_secs(6),
    );
    assert_eq!(sources(&state).await, legacy_refusal());
    assert_eq!(vault.account_reads.load(Ordering::SeqCst), 1);
    assert_eq!(account.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn eligibility_is_not_consulted_for_other_preview_results() {
    let (state, vault) = configure(EngramState::default(), String::new(), Duration::ZERO);
    vault.key_mode.store(3, Ordering::SeqCst);
    assert_eq!(sources(&state).await["code"], "vault_update_required");
    vault.key_mode.store(4, Ordering::SeqCst);
    let (frame, reply) = dispatch(&state, binding(claustrum()), TRY, json!({"try":TRY_ID})).await;
    assert_eq!(frame, FrameType::Response);
    assert_eq!(reply["result"]["state"], "unreachable");
    assert_eq!(vault.account_reads.load(Ordering::SeqCst), 0);
}
