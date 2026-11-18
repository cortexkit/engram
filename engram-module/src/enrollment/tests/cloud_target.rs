use crate::test_support::*;
use crate::*;

#[test]
fn configured_worker_url_builds_an_empty_bearer_target() {
    let state = EngramState::default();
    let config_path = config::default_path().unwrap();
    std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
    std::fs::write(
        &config_path,
        json!({"workerUrl": "https://worker.example/", "jwtPath": "/missing/account.jwt"})
            .to_string(),
    )
    .unwrap();
    settings::config_files(&state.settings, Some(&config_path));
    std::fs::remove_file(config_path).unwrap();
    let target = state.cloud_target_for_publish(&json!({})).unwrap().unwrap();
    assert_eq!(target.base_url, "https://worker.example");
    assert!(target.jwt.is_empty());
}

#[test]
fn account_jwt_is_supplied_per_call_with_worker_url() {
    let state = EngramState::default();
    let target = state
        .cloud_target_for_publish(&json!({
            "workerUrl": "https://worker.example/", "accountJwt": "fresh-account-token"
        }))
        .unwrap()
        .unwrap();
    assert_eq!(target.base_url, "https://worker.example");
    assert_eq!(target.jwt, "fresh-account-token");
    let error = state
        .cloud_target_for_publish(&json!({"accountJwt": "fresh-account-token"}))
        .err()
        .expect("accountJwt without workerUrl must refuse");
    assert_eq!(error.0, "cloud_config_invalid");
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
    assert_eq!(refused.0, cloud::cloud_plane_version_mismatch_code());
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
    assert_eq!(refused.0, "cloud_health_failed");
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
    assert_eq!(failed.0, "cloud_health_failed");
    assert!(
        failed.1.contains("3 attempt(s)"),
        "the failure must carry how many times it asked: {}",
        failed.1
    );
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 3);
}
