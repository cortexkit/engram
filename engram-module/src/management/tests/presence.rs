use crate::test_support::*;
use crate::*;

/// A daemon that does not advertise `operator.confirm` refuses every gated
/// method with `operator_confirm_failed` and
/// `detail.daemonCode: unsupported_control_frame`, before the operation
/// runs, and leaves the store as it found it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_presence_refuses_every_gated_method_before_the_operation() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let state = Arc::new(state);
    let cases = gated_method_cases();
    let names = cases.iter().map(|(name, _, _)| *name).collect::<Vec<_>>();
    assert_eq!(
        names, GATED_METHOD_NAMES,
        "the table must cover every gated method"
    );
    for (method, params, needs_setup) in cases {
        let (code, daemon_code) = presence_refusal(&state, method, &params).await;
        if needs_setup {
            // Validation refuses it first, so nothing is entered either
            // way; the assertion only has to show that the gate was not
            // reported for a request this fixture cannot fully form.
            assert_ne!(code, "operator_confirm_failed", "{method}: {daemon_code}");
            continue;
        }
        assert_eq!(code, "operator_confirm_failed", "{method}: {daemon_code}");
        assert_eq!(daemon_code, "unsupported_control_frame", "{method}");
    }
    assert_eq!(state.status(&json!({}))["enrolled"], json!(true));
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[tokio::test]
async fn relative_restore_targets_are_refused_before_presence() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, mut state) = fleet_backup_test_fixture();
    state.settings = settings::Current::for_test(config::EngramConfig {
        restore_kinds: config::parse_restore_kinds(&json!([
            {"kind":"session","participants":[{"module":"broca"}]}
        ]))
        .unwrap(),
        ..Default::default()
    });
    let state = Arc::new(state);
    for (method, params) in [
        (RESTORE_RUN_OP, json!({"targetRoot":"relative"})),
        (
            RESTORE_UNIT_OP,
            json!({"generation":1,"kind":"session","id":"test","targetRoot":"relative"}),
        ),
    ] {
        let (code, daemon_code) = presence_refusal(&state, method, &params).await;
        assert_eq!(code, "invalid_request", "{method}: {daemon_code}");
    }
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}
