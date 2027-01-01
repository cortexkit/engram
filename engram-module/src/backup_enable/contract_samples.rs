use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

use serde_json::{json, Value};
use subc_protocol::{Frame, FrameType};
use tokio::sync::mpsc;

use crate::{
    handle_frame,
    https::LocalFault,
    test_support::{ceremony_test_state, desktop_management_bind_frame, management_bind_frame},
    EngramState,
};

use super::{
    calls,
    coordinator::{Setup, State},
    flow, vault,
};

const QUOTA: u64 = 50_000_000_000;
const ENABLE: &str = calls::ENABLE;
const CANCEL: &str = calls::CANCEL;
const OVERVIEW: &str = "backup.overview";
const WATCH: &str = "backup.overview_watch";

pub(super) struct Route {
    pub(super) state: Arc<EngramState>,
    tx: mpsc::Sender<Frame>,
    rx: mpsc::Receiver<Frame>,
    corr: u64,
}

impl Route {
    pub(super) async fn new(state: EngramState, binding: Frame) -> Self {
        let state = Arc::new(state);
        let (tx, mut rx) = mpsc::channel(16);
        handle_frame(binding, &tx, &state).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
        Self {
            state,
            tx,
            rx,
            corr: 100,
        }
    }

    pub(super) async fn send(&mut self, method: &str, params: Value) -> Value {
        let reply = self.exchange(method, params).await;
        Self::recorded_body(method, &reply)
    }

    async fn exchange(&mut self, method: &str, params: Value) -> Frame {
        self.corr += 1;
        let mut flags = crate::control_flags();
        if method == WATCH {
            flags.0 |= subc_protocol::FLAG_SUBSCRIPTION;
        }
        let frame = Frame::build(
            FrameType::Request,
            flags,
            9,
            3,
            self.corr,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .unwrap();
        handle_frame(frame, &self.tx, &self.state).await.unwrap();
        self.next_frame().await
    }

    pub(super) async fn next(&mut self, method: &str) -> Value {
        let reply = self.next_frame().await;
        Self::recorded_body(method, &reply)
    }

    async fn next_frame(&mut self) -> Frame {
        // In tests, the page waits up to a minute for the cloud's answer. A refused
        // connection alone takes seconds on Windows.
        let reply = tokio::time::timeout(Duration::from_secs(90), self.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.header.corr, self.corr);
        reply
    }

    fn recorded_body(method: &str, reply: &Frame) -> Value {
        let frame = match reply.header.ty {
            FrameType::Response => "response",
            FrameType::Error => "error",
            FrameType::StreamData => "stream_data",
            FrameType::StreamEnd => "stream_end",
            _ => panic!("a setup reply never opens an operator prompt"),
        };
        let mut body: Value = serde_json::from_slice(&reply.body).unwrap();
        // The schedule depends on the wall clock, not on the setup shape.
        if let Some(next) = body.pointer_mut("/result/nextBackupAt") {
            assert!(next.is_u64());
            *next = json!(1_797_930_000_000_u64);
        }
        json!({"method":method,"frame":frame,"reply":body})
    }
}

fn vault_refused(code: &str, reason: Option<&str>) -> Setup {
    flow::vault_failure(vault::Error::Refused {
        code: code.into(),
        reason: reason.map(str::to_owned),
        retry_after_ms: None,
    })
}

#[tokio::test]
async fn overview_causes_record_setup_update_on_reply_and_watch() {
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LegacySetup {
        reason: String,
        quota_bytes: u64,
        request_key: String,
        state: String,
    }

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct LegacyOverview {
        sentence: String,
        setup: LegacySetup,
        state: String,
    }

    #[derive(serde::Deserialize)]
    struct LegacyResponse {
        result: LegacyOverview,
    }

    let (path, state) = ceremony_test_state();
    let mut app = Route::new(state, desktop_management_bind_frame()).await;
    assert!(app.state.backup_setup.begin("example-setup", QUOTA).is_ok());
    app.state
        .backup_setup
        .transition(flow::account_failure(super::account::Error::Refused {
            status: 401,
            code: "auth_failed".into(),
            retry_after_s: None,
        }));
    let response_frame = app.exchange(OVERVIEW, json!({})).await;
    let watch_frame = app.exchange(WATCH, json!({})).await;
    let mut reply = Route::recorded_body(OVERVIEW, &response_frame);
    let mut event = Route::recorded_body(WATCH, &watch_frame);
    let expected = json!([{"code":"update_required", "group":"update"}]);
    assert_eq!(reply["reply"]["result"]["setup"]["causes"], expected);
    assert_eq!(event["reply"]["setup"]["causes"], expected);
    let recording: Value = serde_json::from_str(include_str!(
        "../../contract-samples/engram-causes-v1/overview.json"
    ))
    .unwrap();
    undo_invitation(&mut reply, Some("unknown"));
    undo_invitation(&mut event, Some("unknown"));
    assert_eq!(
        json!({"setup-update-reply":reply, "setup-update-watch":event}),
        recording
    );
    let setup = serde_json::to_value(calls::overview_setup(&app.state)).unwrap();
    assert_eq!(setup["reason"], "update_required");
    assert!(setup.get("causes").is_none());

    let expected = LegacyOverview {
        sentence: "Backup is off on this computer.".into(),
        setup: serde_json::from_value(setup).unwrap(),
        state: "off".into(),
    };
    let legacy_reply: LegacyResponse = serde_json::from_slice(&response_frame.body).unwrap();
    let legacy_event: LegacyOverview = serde_json::from_slice(&watch_frame.body).unwrap();
    assert_eq!(legacy_reply.result, expected);
    assert_eq!(legacy_event, expected);
    crate::test_support::close_watched_route(Arc::clone(&app.state), app, &path).await;
}

#[tokio::test]
async fn backup_enable_samples_match_management_frames() {
    let mut replies = BTreeMap::new();
    let mut untrusted = Route::new(
        EngramState::default(),
        management_bind_frame(json!({"kind":"direct"}), Value::Null),
    )
    .await;
    for (name, method) in [("enable_untrusted", ENABLE), ("cancel_untrusted", CANCEL)] {
        replies.insert(name, untrusted.send(method, json!({})).await);
    }
    let mut module = Route::new(
        EngramState::default(),
        management_bind_frame(
            json!({"kind":"reserved","module_id":"callosum"}),
            Value::Null,
        ),
    )
    .await;
    replies.insert(
        "enable_module_forbidden",
        module.send(ENABLE, json!({})).await,
    );

    let mut off = Route::new(EngramState::default(), desktop_management_bind_frame()).await;
    let read = off.state.backup_setup.start_read().unwrap();
    replies.insert("overview_checking", off.send(OVERVIEW, json!({})).await);
    off.state
        .backup_setup
        .finish_read(read, Setup::new(State::Off), None);
    replies.insert("overview_off", off.send(OVERVIEW, json!({})).await);
    replies.insert("watch_off", off.send(WATCH, json!({})).await);
    assert!(off.state.backup_setup.begin("watch-setup", QUOTA).is_ok());
    replies.insert("watch_setting_up", off.next(WATCH).await);
    off.state
        .backup_setup
        .transition(Setup::new(State::NeedsRecoveryKey));
    replies.insert("watch_needs_recovery_key", off.next(WATCH).await);
    off.state.backup_setup.stop();
    drop(off);

    let (path, mut state) = ceremony_test_state();
    let args = json!({"requestKey":"example-setup","quotaBytes":QUOTA});
    let mut no_identity = Route::new(EngramState::default(), desktop_management_bind_frame()).await;
    replies.insert(
        "enable_no_identity",
        no_identity.send(ENABLE, args.clone()).await,
    );
    state.keystore.as_mut().unwrap().machine =
        Some("0123456789abcdef0123456789abcdef".parse().unwrap());
    let mut no_store = Route::new(
        EngramState {
            keystore: state.keystore.clone(),
            ..EngramState::default()
        },
        desktop_management_bind_frame(),
    )
    .await;
    replies.insert(
        "enable_no_storage",
        no_store.send(ENABLE, args.clone()).await,
    );
    let mut app = Route::new(state, desktop_management_bind_frame()).await;
    let (release, locked) = std::sync::mpsc::channel();
    let (ready, claimed) = tokio::sync::oneshot::channel();
    let ceremony = std::thread::spawn(move || {
        let _guard = crate::keystore::ceremony::lock();
        let _ = ready.send(());
        let _ = locked.recv();
    });
    claimed.await.unwrap();
    replies.insert("enable_busy", app.send(ENABLE, args.clone()).await);
    let _ = release.send(());
    ceremony.join().unwrap();
    assert!(app.state.backup_setup.begin("price-check", QUOTA).is_ok());
    app.state.backup_setup.transition(Setup {
        offer: Some(Box::new(super::account::recorded_offer())),
        ..Setup::new(State::Off)
    });
    replies.insert("overview_offer", app.send(OVERVIEW, json!({})).await);
    app.state.backup_setup.finished(Setup::new(State::On));
    let behind_proxy = |fault| flow::account_failure(super::account::Error::Proxy(fault));
    for (name, setup) in [
        ("needs_credit", vault_refused("out_of_credit", None)),
        (
            "needs_account",
            vault_refused("account_login_required", None),
        ),
        ("needs_recovery_key", Setup::new(State::NeedsRecoveryKey)),
        (
            "needs_approval",
            Setup {
                first_computer: Some(Box::new(super::account::FirstComputer {
                    name: Some("Study computer".into()),
                    since_ms: Some(1_797_930_000_000),
                    fingerprint: None,
                })),
                ..vault_refused("backup_exists", None)
            },
        ),
        (
            "needs_approval_with_fingerprint",
            Setup {
                first_computer: Some(Box::new(
                    serde_json::from_value(json!({
                        "name":"Studio", "at_ms":1_797_930_000_000_u64,
                        "fingerprint":"28dd3344abcdef000000000000000000"
                    }))
                    .unwrap(),
                )),
                ..vault_refused("backup_exists", None)
            },
        ),
        (
            "needs_approval_unknown",
            vault_refused("backup_exists", None),
        ),
        (
            "off_declined",
            vault_refused("approval_declined", Some("person")),
        ),
        (
            "off_timed_out",
            vault_refused("approval_unavailable", Some("timeout")),
        ),
        (
            "off_nobody_can_confirm",
            vault_refused("approval_unavailable", Some("no_presence")),
        ),
        (
            "off_cancelled",
            flow::vault_failure(vault::Error::Cancelled),
        ),
        ("off_interrupted", Setup::stopped("interrupted")),
        (
            "failed_update_required",
            flow::vault_failure(vault::Error::UpdateRequired),
        ),
        (
            "failed_account_not_active",
            vault_refused("account_not_active", None),
        ),
        (
            "failed_vault_unavailable",
            flow::vault_failure(vault::Error::Unavailable),
        ),
        (
            "failed_cloud_unavailable",
            flow::account_failure(super::account::Error::Unavailable),
        ),
        (
            "failed_cloud_proxy_unreachable",
            behind_proxy(LocalFault::Unreachable),
        ),
        (
            "failed_cloud_proxy_refused",
            behind_proxy(LocalFault::Refused),
        ),
        (
            "failed_cloud_proxy_sign_in",
            behind_proxy(LocalFault::SignIn),
        ),
        ("failed_internal", Setup::failure("internal")),
        (
            "failed_old_backup_cleanup",
            Setup::old_backup_cleanup(Some(1_798_100_000_000)),
        ),
    ] {
        // Use the same state transitions that the background setup task uses.
        // An in-flight attempt prevents an unrelated eligibility refresh.
        assert!(app.state.backup_setup.begin("example-setup", QUOTA).is_ok());
        app.state.backup_setup.transition(setup);
        replies.insert(name, app.send(OVERVIEW, json!({})).await);
        app.state.backup_setup.finished(Setup::new(State::Off));
    }

    assert!(app.state.backup_setup.begin("example-setup", QUOTA).is_ok());
    replies.insert("enable_setting_up", app.send(ENABLE, args.clone()).await);
    replies.insert(
        "enable_invalid_limit",
        app.send(
            ENABLE,
            json!({"requestKey":"example-setup","quotaBytes":50000000001_u64}),
        )
        .await,
    );
    replies.insert(
        "enable_reused_key_different_limit",
        app.send(
            ENABLE,
            json!({"requestKey":"example-setup","quotaBytes":1000000000}),
        )
        .await,
    );
    replies.insert(
        "enable_already_running",
        app.send(ENABLE, json!({"requestKey":"other-key","quotaBytes":QUOTA}))
            .await,
    );
    app.state.backup_setup.transition(Setup {
        confirm_by_ms: std::num::NonZeroU64::new(1_797_930_290_000),
        ..Setup::new(State::WaitingForPerson)
    });
    replies.insert(
        "enable_waiting_for_person",
        app.send(ENABLE, args.clone()).await,
    );
    replies.insert(
        "cancel_other_key",
        app.send(CANCEL, json!({"requestKey":"other-key"})).await,
    );
    replies.insert("cancel_valid", app.send(CANCEL, json!({})).await);
    replies.insert(
        "cancel_invalid_request",
        app.send(CANCEL, json!({"requestKey":7})).await,
    );
    app.state
        .backup_setup
        .finished(Setup::stopped("cancelled").request("example-setup", QUOTA));
    replies.insert("cancel_idle", app.send(CANCEL, json!({})).await);
    assert!(app
        .state
        .backup_setup
        .begin("not-cancellable", QUOTA)
        .is_ok());
    assert!(app.state.backup_setup.mark_uploading());
    replies.insert("cancel_too_late", app.send(CANCEL, json!({})).await);
    app.state.backup_setup.finished(Setup::new(State::Off));

    let file = app.state.keystore.as_ref().unwrap();
    let keys = crate::enrollment::recovery_seal::vault_genesis(
        [2; 16],
        Some(QUOTA),
        crate::enrollment::recovery_seal::RecoverySealKey {
            id: [4; 16],
            key: zeroize::Zeroizing::new([5; 32]),
        },
    )
    .unwrap();
    file.install(&keys).unwrap();
    replies.insert("enable_already_on", app.send(ENABLE, args).await);
    // The cloud address only makes the account count as set up; nobody listens
    // there, so the reply has no usage figures.
    replies.insert(
        "overview_on",
        app.send(OVERVIEW, json!({"workerUrl": "http://127.0.0.1:9"}))
            .await,
    );

    let (local_path, local) = ceremony_test_state();
    crate::test_support::enroll_local_only(&local);
    let mut local = Route::new(local, desktop_management_bind_frame()).await;
    replies.insert(
        "enable_local_only",
        local
            .send(
                ENABLE,
                json!({"requestKey":"example-setup","quotaBytes":QUOTA}),
            )
            .await,
    );

    record("replies.json", &replies);

    app.state.backup_setup.stop();
    drop(local);
    drop(no_store);
    drop(app);
    let _ = std::fs::remove_dir_all(local_path);
    let _ = std::fs::remove_dir_all(path);
}

/// Compare the replies with the recorded ones, or record them.
pub(super) fn record(file: &str, replies: &BTreeMap<&str, Value>) {
    let dest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("contract-samples/engram-backup-enable-v1")
        .join(file);
    let expected = std::fs::read_to_string(&dest).unwrap();
    let legacy: Value = serde_json::from_str(&expected).unwrap();
    let mut replies = replies.clone();
    let enriched: &[(&str, &str)] = match file {
        "replies.json" => &[
            ("cancel_invalid_request", "invalid_request"),
            ("cancel_untrusted", "operator_carrier_required"),
            ("enable_busy", "busy"),
            ("enable_invalid_limit", "invalid_request"),
            ("enable_reused_key_different_limit", "invalid_request"),
            ("enable_untrusted", "operator_carrier_required"),
        ],
        "way-back.json" => &[("enable_replacing", "busy")],
        _ => &[],
    };
    for &(sample, code) in enriched {
        crate::management::app_causes::undo_refusal_cause(
            &mut replies.get_mut(sample).unwrap()["reply"],
            &legacy["replies"][sample]["reply"],
            code,
            (sample == "enable_busy").then_some(crate::management::started::Stage::Before),
        );
    }
    for (sample, reply) in &mut replies {
        let adds_unknown = match file {
            "replies.json" => matches!(
                *sample,
                "overview_checking"
                    | "overview_off"
                    | "overview_offer"
                    | "watch_off"
                    | "watch_setting_up"
                    | "watch_needs_recovery_key"
                    | "needs_account"
                    | "needs_recovery_key"
                    | "off_declined"
                    | "off_timed_out"
                    | "off_nobody_can_confirm"
                    | "off_cancelled"
                    | "off_interrupted"
                    | "failed_update_required"
                    | "failed_account_not_active"
                    | "failed_vault_unavailable"
                    | "failed_cloud_unavailable"
                    | "failed_cloud_proxy_unreachable"
                    | "failed_cloud_proxy_refused"
                    | "failed_cloud_proxy_sign_in"
                    | "failed_internal"
            ),
            "account-gone.json" => matches!(
                *sample,
                "overview_checking"
                    | "overview_off"
                    | "overview_needs_account"
                    | "overview_needs_recovery_key"
                    | "overview_setting_up"
                    | "overview_waiting_for_person"
                    | "overview_declined"
                    | "overview_cloud_unavailable"
                    | "overview_setting_up_after_yes"
                    | "overview_interrupted_after_yes"
            ),
            _ => false,
        };
        undo_invitation(reply, adds_unknown.then_some("unknown"));
        crate::backup_app::overview_tests::undo_setup_overview_causes(
            reply,
            &legacy["replies"][*sample],
        );
    }
    let output = serde_json::to_string_pretty(
        &json!({"contract":"engram-backup-enable-v1","replies":replies}),
    )
    .unwrap()
        + "\n";
    if std::env::var_os("UPDATE_ENGRAM_BACKUP_ENABLE_SAMPLES").is_some() {
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::write(&dest, output.as_bytes()).unwrap();
    }
    assert_eq!(std::fs::read_to_string(dest).unwrap(), output);
}

fn undo_invitation(frame: &mut Value, expected: Option<&str>) {
    let path = if frame["frame"] == "stream_data" {
        "/reply/setup"
    } else {
        "/reply/result/setup"
    };
    let invitation = frame
        .pointer_mut(path)
        .and_then(Value::as_object_mut)
        .and_then(|setup| setup.remove("invitation"));
    assert_eq!(invitation, expected.map(|value| json!(value)), "{frame}");
}
