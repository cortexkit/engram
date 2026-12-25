use crate::test_support::*;
use crate::*;

/// The cloud address is not a setting: a cloud enrollment targets it, a
/// local-only enrollment makes no cloud requests, and a computer with no
/// enrollment can still reach it for the ceremonies that join or recover an
/// account, while it does not count as set up for cloud backup.
#[test]
fn the_cloud_target_follows_the_enrollment_not_a_setting() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let _home = crate::session::TestDirectory(path);
    state.settings.test_cloud_url("https://worker.example/");
    let target = |params: &serde_json::Value| {
        state
            .cloud_target_for_publish(params)
            .unwrap()
            .map(|target| (target.base_url, target.jwt, target.attestation))
    };
    let cloud = Some(("https://worker.example".to_owned(), String::new(), None));
    let no_credentials = json!({});
    let credentials =
        json!({"accountJwt": "fresh-account-token", "enableAttestation": "attestation"});
    let authorized = Some((
        "https://worker.example".to_owned(),
        "fresh-account-token".to_owned(),
        Some("attestation".to_owned()),
    ));

    assert_eq!(
        target(&no_credentials),
        cloud,
        "a ceremony before enrollment needs the cloud"
    );
    assert_eq!(target(&credentials), authorized);
    assert!(!state.cloud_configured(&no_credentials));
    assert!(!state.cloud_configured(&credentials));

    enroll_local_only(&state);
    assert_eq!(
        target(&no_credentials),
        None,
        "a local-only enrollment makes no cloud requests"
    );
    assert_eq!(target(&credentials), None);
    assert!(!state.cloud_configured(&credentials));
    let refusal = state.unenroll(&json!({
        "confirmPhrase": "delete my local engram enrollment", "accountJwt": credentials["accountJwt"],
    })).unwrap_err();
    assert_eq!(refusal.0, "account_still_live");
    assert!(!refusal.1.contains("fresh-account-token"));
    let status = state.status(&json!({}));
    assert_eq!(status["enrolled"], json!(true), "{status}");
    assert_eq!(state.health_report().2["cloudConfigured"], json!(false));

    let ks = state.enrollment().unwrap();
    state
        .keystore
        .as_ref()
        .unwrap()
        .mark_cloud_account(ks.account_id)
        .unwrap();
    assert_eq!(target(&credentials), authorized);
    assert_eq!(
        target(&no_credentials),
        cloud,
        "a call without credentials does not reuse an account JWT"
    );
    assert!(state.cloud_configured(&no_credentials));
    assert!(state.cloud_configured(&credentials));
    assert_eq!(state.health_report().2["cloudConfigured"], json!(true));
    assert_eq!(
        state
            .cloud_target_for_publish(&json!({"captureOnly": true}))
            .unwrap()
            .map(|target| target.base_url.clone()),
        None
    );
}

#[test]
#[cfg(debug_assertions)]
fn a_development_request_can_override_the_cloud_address() {
    let state = EngramState::default();
    state.settings.test_cloud_url("https://default.example");
    let target = state
        .cloud_target_for_publish(&json!({
            "workerUrl": "https://worker.example/", "accountJwt": "fresh-account-token"
        }))
        .unwrap()
        .unwrap();
    assert_eq!(target.base_url, "https://worker.example");
    assert_eq!(target.jwt, "fresh-account-token");
}

#[test]
fn an_unanswered_version_preflight_is_re_asked_and_a_refusal_is_not() {
    let _kdf_slot = crate::test_support::kdf();
    // Arm 1: two transport-level failures then a good answer. The publish
    // behind this must proceed -- a dropped connection says nothing about
    // the worker's version, so treating it as a refusal loses a whole
    // publish cycle to a blip.
    let (base, seen) = health_double(vec![
        (500, "Error: Network connection lost".to_string()),
        (503, "upstream unavailable".to_string()),
        (200, "{\"version\":2}".to_string()),
    ]);
    let target = cloud::CloudTarget::new(base, String::new(), None);
    assert!(
        ensure_cloud_plane_version(&target).is_ok(),
        "a preflight that eventually gets an answer must admit the publish"
    );
    assert_eq!(
        seen.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "the two unanswered attempts must both have been re-asked"
    );

    // Arm 2: the worker ANSWERS, and the answer is a version too old. That
    // is a verdict, not a missing reply, so it must be taken on the first
    // response -- re-asking a refusal would be the softening this loop must
    // not become. The request count is what proves it.
    let (base, seen) = health_double(vec![
        (200, "{\"version\":1}".to_string()),
        (200, "{\"version\":2}".to_string()),
        (200, "{\"version\":2}".to_string()),
    ]);
    let target = cloud::CloudTarget::new(base, String::new(), None);
    let refused = ensure_cloud_plane_version(&target)
        .expect_err("a worker below the required version must refuse the publish");
    assert!(!refused.is_outage());
    assert_eq!(refused.reason.0, cloud::cloud_plane_version_mismatch_code());
    assert_eq!(
        seen.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a version verdict must be taken on the first answer, never re-asked"
    );

    // Arm 3: the edge answers a definite 4xx. That is a refusal with a
    // reason, not a missing reply, so it must be taken once. This arm is
    // what actually exercises the answered/unanswered discriminator: the
    // version-mismatch arm returns before reaching it, so without a 4xx
    // case the branch that declines to re-ask is never run at all.
    let (base, seen) = health_double(vec![
        (400, "malformed".to_string()),
        (200, "{\"version\":2}".to_string()),
        (200, "{\"version\":2}".to_string()),
    ]);
    let target = cloud::CloudTarget::new(base, String::new(), None);
    let refused = ensure_cloud_plane_version(&target)
        .expect_err("a 4xx from the edge is an answer and must not be re-asked into a pass");
    assert!(!refused.is_outage(), "a refusal counts as a failed backup");
    assert_eq!(refused.reason.0, "cloud_health_failed");
    assert_eq!(
        seen.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a definite refusal must be taken on the first answer, never re-asked"
    );

    // Arm 4: never answered. Fail closed, and say how many times we asked --
    // without the count a reader cannot tell a worker that is down from one
    // that blipped once.
    let (base, seen) = health_double(vec![
        (500, "a".to_string()),
        (500, "b".to_string()),
        (500, "c".to_string()),
    ]);
    let target = cloud::CloudTarget::new(base, String::new(), None);
    let failed = ensure_cloud_plane_version(&target)
        .expect_err("a preflight that never gets an answer must fail closed");
    assert!(failed.is_outage(), "the same code, but nobody has to act");
    assert_eq!(failed.reason.0, "cloud_health_failed");
    assert!(
        failed.reason.1.contains("3 attempt(s)"),
        "the failure must carry how many times it asked: {}",
        failed.reason.1
    );
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 3);
}
