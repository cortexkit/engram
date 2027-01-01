use super::*;
use crate::backup_enable::contract_samples::Route;
use crate::test_support::{desktop_management_bind_frame, operator_app_bind_frame};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const OVERVIEW: &str = "backup.overview";
const WATCH: &str = "backup.overview_watch";
const INVITED: &str = r#"{"refusal":null,"first_computer":null}"#;
const DENIED: &str = r#"{"refusal":"not_invited","first_computer":null}"#;

pub(crate) struct AccountServer {
    client: account::Client,
    pub(crate) url: String,
    pub(crate) requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl AccountServer {
    pub(crate) async fn start(method: &str, status: &str, reply: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let client = account::Client::new(url.clone()).unwrap();
        let expected = format!("{method} /v1/machine/backup-enable HTTP/1.1\r\n");
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",
            reply.len()
        );
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                assert_eq!(line, expected);
                let mut len = 0;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(size) = line.strip_prefix("content-length: ") {
                        len = size.trim().parse().unwrap();
                    }
                }
                reader.read_exact(&mut vec![0; len]).await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        Self {
            client,
            url,
            requests,
            task,
        }
    }
}

impl Drop for AccountServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn answer_get(state: &EngramState, read_id: u64, status: &str, body: &str) {
    let server = AccountServer::start("GET", status, body).await;
    let token = vault::test_token();
    state.backup_setup.scope_read(read_id, token.account_id);
    let eligibility = server.client.eligibility(&token).await;
    assert_eq!(server.requests.load(Ordering::SeqCst), 1);
    let seal = RecoverySealKey {
        id: [4; 16],
        key: zeroize::Zeroizing::new([5; 32]),
    };
    let check = preflight_answer(state, token.account_id, Ok(seal), eligibility);
    finish_early_read(state, read_id, Some(check));
}

fn assert_invitation(frame: &Value, path: &str, expected: Option<&str>) {
    assert_eq!(
        frame.pointer(path),
        expected.map(|value| json!(value)).as_ref(),
        "{frame}"
    );
}

const REPLY_INVITATION: &str = "/reply/result/setup/invitation";
const WATCH_INVITATION: &str = "/reply/setup/invitation";

#[tokio::test]
async fn invitation_evidence_matches_management_recording() {
    let mut replies = BTreeMap::new();
    for (sample, status, body, setup, expected) in [
        ("invited", "200 OK", INVITED, "off", Some("invited")),
        ("not_invited", "200 OK", DENIED, "off", Some("not_invited")),
        (
            "missing_refusal",
            "200 OK",
            r#"{"first_computer":null}"#,
            "off",
            Some("unknown"),
        ),
        (
            "malformed",
            "200 OK",
            r#"{"refusal":false,"first_computer":null}"#,
            "off",
            Some("unknown"),
        ),
        (
            "old_unknown",
            "200 OK",
            r#"{"refusal":"unknown","first_computer":null}"#,
            "off",
            Some("unknown"),
        ),
        (
            "unavailable",
            "503 Service Unavailable",
            INVITED,
            "off",
            Some("unknown"),
        ),
        (
            "backup_exists",
            "200 OK",
            r#"{"refusal":"backup_exists","first_computer":null}"#,
            "needs_approval",
            None,
        ),
        (
            "out_of_credit",
            "200 OK",
            r#"{"refusal":"out_of_credit","first_computer":null}"#,
            "needs_credit",
            Some("invited"),
        ),
    ] {
        let mut desktop = Route::new(EngramState::default(), desktop_management_bind_frame()).await;
        let read = desktop.state.backup_setup.start_read().unwrap();
        answer_get(&desktop.state, read, status, body).await;
        let reply = desktop.send(OVERVIEW, json!({})).await;
        assert_eq!(reply["reply"]["result"]["setup"]["state"], setup);
        assert_invitation(&reply, REPLY_INVITATION, expected);
        replies.insert(sample, reply);
        desktop.state.backup_setup.stop();
    }

    let mut desktop = Route::new(EngramState::default(), desktop_management_bind_frame()).await;
    let read = desktop.state.backup_setup.start_read().unwrap();
    let reply = desktop.send(OVERVIEW, json!({})).await;
    assert_eq!(reply["reply"]["result"]["setup"]["checking"], true);
    assert_invitation(&reply, REPLY_INVITATION, Some("unknown"));
    replies.insert("pending", reply);
    desktop
        .state
        .backup_setup
        .transition(Setup::new(State::Off));
    let pending = desktop.send(WATCH, json!({})).await;
    assert_invitation(&pending, WATCH_INVITATION, Some("unknown"));
    answer_get(&desktop.state, read, "200 OK", INVITED).await;
    let invited = desktop.next(WATCH).await;
    assert_invitation(&invited, WATCH_INVITATION, Some("invited"));
    let mut projected = pending.clone();
    *projected.pointer_mut(WATCH_INVITATION).unwrap() = json!("invited");
    assert_eq!(
        invited, projected,
        "the open watch sent an invitation-only update"
    );
    replies.insert("watch_unknown", pending);
    replies.insert("watch_invited", invited);
    desktop.state.backup_setup.stop();
    drop(desktop);

    // The initial invitation check succeeded, but the account withdrew permission before POST.
    let mut desktop = Route::new(EngramState::default(), desktop_management_bind_frame()).await;
    let read = desktop.state.backup_setup.start_read().unwrap();
    answer_get(&desktop.state, read, "200 OK", INVITED).await;
    assert_invitation(
        &desktop.send(OVERVIEW, json!({})).await,
        REPLY_INVITATION,
        Some("invited"),
    );
    let refused = post_denial(&desktop.state).await;
    desktop
        .state
        .backup_setup
        .finished(refused.request("example", 1_000_000_000));
    let reply = desktop.send(OVERVIEW, json!({})).await;
    assert_invitation(&reply, REPLY_INVITATION, Some("unknown"));
    assert_eq!(reply["reply"]["result"]["setup"]["reason"], "not_invited");
    replies.insert("post_not_invited", reply);
    desktop.state.backup_setup.stop();

    record("invitation.json", replies);
}

/// What the app's backup page reads on a computer whose account may turn on
/// backup and never did. The page has to offer the first backup although most
/// of its questions are refused.
#[tokio::test]
async fn a_computer_before_its_first_backup_matches_management_recording() {
    let mut desktop = Route::new(EngramState::default(), desktop_management_bind_frame()).await;
    let read = desktop.state.backup_setup.start_read().unwrap();
    answer_get(&desktop.state, read, "200 OK", INVITED).await;
    let mut replies = BTreeMap::new();
    for method in [
        OVERVIEW,
        "backup.list",
        "backup.computers",
        "backup.history",
        "backup.usage",
    ] {
        replies.insert(method, desktop.send(method, json!({})).await);
    }
    assert_invitation(&replies[OVERVIEW], REPLY_INVITATION, Some("invited"));
    assert_eq!(replies["backup.list"]["reply"]["code"], "not_enrolled");
    desktop.state.backup_setup.stop();
    record("before-the-first-backup.json", replies);
}

async fn post_denial(state: &Arc<EngramState>) -> Setup {
    let cancel = state
        .backup_setup
        .begin("example", 1_000_000_000)
        .unwrap_or_else(|_| panic!("setup starts"));
    let server = AccountServer::start("POST", "403 Forbidden", r#"{"error":"not_invited"}"#).await;
    let binding = account::FirstWrite {
        wrapper_locator: "a".into(),
        wrapper_ct_hash: "b".into(),
        genesis_hash: "c".into(),
    };
    let token = vault::test_token();
    let refused = request_enable(state, &server.client, &token, &binding, &cancel)
        .await
        .err()
        .expect("the POST was refused");
    assert_eq!(
        server.requests.load(Ordering::SeqCst),
        1,
        "not_invited must not repeat POST"
    );
    refused
}

fn record(file: &str, replies: BTreeMap<&str, Value>) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract-samples/engram-backup-enable-v1")
        .join(file);
    let actual = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "contract":"engram-backup-enable-v1", "replies":replies,
        }))
        .unwrap()
    );
    if std::env::var_os("UPDATE_ENGRAM_BACKUP_ENABLE_SAMPLES").is_some() {
        std::fs::write(&path, &actual).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), actual);
}

#[tokio::test]
async fn invitation_evidence_is_not_visible_on_phone_routes() {
    let mut phone = Route::new(
        EngramState::default(),
        operator_app_bind_frame("alfonso-ios"),
    )
    .await;
    let read = phone.state.backup_setup.start_read().unwrap();
    answer_get(&phone.state, read, "200 OK", INVITED).await;
    assert_eq!(phone.state.backup_setup.invitation(), Some("invited"));
    let overview = phone.send(OVERVIEW, json!({})).await;
    assert_eq!(overview["frame"], "response");
    assert_invitation(&overview, REPLY_INVITATION, None);
    let watch = phone.send(WATCH, json!({})).await;
    assert_eq!(watch["frame"], "stream_data");
    assert_invitation(&watch, WATCH_INVITATION, None);
    drop(phone);

    let mut phone = Route::new(
        EngramState::default(),
        operator_app_bind_frame("alfonso-ios"),
    )
    .await;
    phone
        .state
        .management_routes
        .lock()
        .unwrap()
        .get_mut(&9)
        .unwrap()
        .scoped = true;
    for (method, code) in [
        (OVERVIEW, "caller_forbidden"),
        (WATCH, "caller_forbidden"),
        (super::super::calls::ENABLE, "caller_forbidden"),
    ] {
        let frame = phone.send(method, json!({})).await;
        assert_eq!(frame["frame"], "error");
        assert_eq!(frame["reply"]["code"], code);
    }
}

#[tokio::test(start_paused = true)]
async fn invitation_evidence_expires_and_cannot_follow_a_changed_account() {
    let state = super::super::SetupCoordinator::default();
    let first = state.start_read().unwrap();
    let account_a = [1; 16];
    let account_b = [2; 16];
    state.scope_read(first, account_a);
    state.finish_read(
        first,
        Setup::new(State::Off),
        Some((account_a, Invitation::Invited)),
    );
    assert_eq!(state.invitation(), Some("invited"));
    tokio::time::advance(Duration::from_secs(300)).await;
    assert_eq!(
        state.invitation(),
        Some("unknown"),
        "an expired answer is never shown"
    );

    let second = state.start_read().unwrap();
    state.scope_read(second, account_b);
    assert_eq!(
        state.invitation(),
        Some("unknown"),
        "the new account is pending"
    );
    state.finish_read(
        first,
        Setup::new(State::Off),
        Some((account_a, Invitation::Invited)),
    );
    assert_eq!(
        state.invitation(),
        Some("unknown"),
        "a superseded read cannot replace pending evidence"
    );
    state.finish_read(
        second,
        Setup::new(State::Off),
        Some((account_a, Invitation::Invited)),
    );
    assert_eq!(
        state.invitation(),
        Some("unknown"),
        "another account cannot prove invitation"
    );

    tokio::time::advance(Duration::from_secs(300)).await;
    let third = state.start_read().unwrap();
    state.scope_read(third, account_b);
    state.finish_read(
        third,
        Setup::new(State::Off),
        Some((account_b, Invitation::Invited)),
    );
    assert_eq!(state.invitation(), Some("invited"));
    tokio::time::advance(Duration::from_secs(300)).await;
    let fourth = state.start_read().unwrap();
    state.finish_read(fourth, Setup::new(State::Off), None);
    assert_eq!(
        state.invitation(),
        Some("unknown"),
        "an unavailable read does not keep a grant"
    );
}
