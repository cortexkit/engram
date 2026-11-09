// The Worker is a cdylib. Import the pure registration inventory so this host
// test needs no JavaScript runtime and checks the same parser as dispatch.
#[path = "../src/v3/routes.rs"]
#[allow(dead_code)]
mod routes;

use routes::{reference_kind, selected_route, ReferenceKind, Route};

const FIXTURE: &[(&str, &str, ReferenceKind)] = &[
    ("o", "", ReferenceKind::BindingOnly),
    ("publish", "v3.reserve", ReferenceKind::None),
    ("publish", "v3.claim_batch", ReferenceKind::None),
    ("publish", "v3.commit_begin", ReferenceKind::None),
    ("publish", "v3.commit_page", ReferenceKind::None),
    ("publish", "v3.commit", ReferenceKind::Event),
    ("publish", "v3.journal_append", ReferenceKind::None),
    ("restore", "pin_set", ReferenceKind::Event),
    ("restore", "pin_renew", ReferenceKind::Event),
    ("restore", "pin_release", ReferenceKind::None),
    ("generations", "", ReferenceKind::None),
    ("session", "v3.device_lease", ReferenceKind::BindingOnly),
    (
        "session",
        "v3.device_lease_renew",
        ReferenceKind::BindingOnly,
    ),
    ("session", "v3.container_bind", ReferenceKind::BindingOnly),
    (
        "session",
        "v3.container_release",
        ReferenceKind::BindingOnly,
    ),
    ("session", "v3.container_take", ReferenceKind::BindingOnly),
    ("session", "v3.container_read", ReferenceKind::None),
    ("session", "v3.session_claim_batch", ReferenceKind::None),
    ("session", "v3.session_cas", ReferenceKind::Event),
    ("session", "v3.index_declare", ReferenceKind::None),
    ("session", "v3.index_chunk", ReferenceKind::None),
    ("session", "v3.index_finalize", ReferenceKind::None),
    ("session", "v3.cut.seal", ReferenceKind::Handover),
    ("session", "v3.cut.handoff", ReferenceKind::BindingOnly),
    ("session", "v3.cut.takeover", ReferenceKind::BindingOnly),
    ("session", "v3.cut.accept", ReferenceKind::BindingOnly),
    ("session", "v3.cut.abort", ReferenceKind::None),
    ("session", "v3.cut.release", ReferenceKind::None),
    ("lifecycle", "release_entry_floors", ReferenceKind::None),
    ("lifecycle", "retention_policy_set", ReferenceKind::None),
    ("lifecycle", "backup_wipe", ReferenceKind::None),
];

fn fixture_reference(endpoint: &str, operation: &str) -> Result<ReferenceKind, String> {
    Route::from_key(endpoint, operation)
        .map(reference_kind)
        .ok_or_else(|| format!("missing reference_kind for {endpoint}/{operation}"))
}

#[test]
fn t_i1_enum_matches_served_paths_and_reference_kinds() {
    assert_eq!(Route::ALL.len(), FIXTURE.len());
    let mut seen = Vec::new();
    for &(endpoint, operation, expected) in FIXTURE {
        let path = if endpoint == "o" {
            "/o/01010101010101010101010101010101".to_string()
        } else {
            format!("/a/01010101010101010101010101010101/{endpoint}")
        };
        let method = if endpoint == "o" {
            "PUT"
        } else if endpoint == "generations" {
            "GET"
        } else {
            "POST"
        };
        let route = selected_route(method, &path, operation, Some("3"))
            .expect("fixture route must be served");
        assert!(!seen.contains(&route), "duplicate registration: {route:?}");
        seen.push(route);
        assert_eq!(fixture_reference(endpoint, operation).unwrap(), expected);
        assert_eq!(route.key(), (endpoint, operation));
        assert!(selected_route("DELETE", &path, operation, Some("3")).is_none());
    }
    assert!(Route::ALL.iter().all(|route| seen.contains(route)));
}

#[test]
fn t_i1_object_put_selects_only_one_claim_family() {
    use routes::object_put_route;
    assert_eq!(object_put_route(true, false), Ok(Some(Route::ObjectPut)));
    assert_eq!(object_put_route(true, true), Err("invalid_request"));
    assert_eq!(object_put_route(false, true), Ok(None));
    assert_eq!(object_put_route(false, false), Ok(None));
}

#[test]
fn t_i1_fixture_without_reference_kind_fails() {
    let error = fixture_reference("session", "v3.fixture_adds_reference").unwrap_err();
    assert_eq!(
        error,
        "missing reference_kind for session/v3.fixture_adds_reference"
    );
}

#[test]
fn t_i1_no_reconstruction_or_v2_session_routes() {
    for forbidden in [
        "container_import",
        "move_fence",
        "lease_acquire",
        "lease_read",
        "lease_renew",
        "lease_release",
        "token_head_cas",
        "outbox_read",
        "session_settle",
        "session_roots_attest",
        "session_claim_batch",
        "session_claim_watermark",
    ] {
        assert!(Route::from_key("session", forbidden).is_none());
        assert!(
            Route::from_key("session", &format!("v3.{forbidden}")).is_none()
                || forbidden == "session_claim_batch"
        );
    }
    for route in Route::ALL {
        assert!(!route.key().1.contains("container_import"));
        assert!(!route.key().1.contains("move_fence"));
    }
    for op in [
        "reserve",
        "claim_batch",
        "head_cas_begin",
        "head_cas_page",
        "head_cas_commit",
    ] {
        assert!(Route::from_key("publish", op).is_none());
    }
    for (suffix, expected) in [
        ("declare", Route::IndexDeclare),
        ("chunk", Route::IndexChunk),
        ("finalize", Route::IndexFinalize),
    ] {
        let path = format!("/a/01010101010101010101010101010101/session-index/02020202020202020202020202020202/03030303030303030303030303030303/{suffix}");
        assert_eq!(selected_route("POST", &path, "", Some("3")), Some(expected));
        assert_eq!(selected_route("POST", &path, "", None), None);
    }
}

#[test]
fn t_i1_commit_page_has_exactly_one_binary_carrier() {
    use routes::{header_route, OPERATION_HEADER};
    assert_eq!(OPERATION_HEADER, "x-engram-operation");
    assert_eq!(
        header_route(
            "publish",
            Some("v3.commit_page"),
            Some("application/octet-stream")
        ),
        Ok(Some(Route::CommitPage))
    );
    for (endpoint, operation, content_type) in [
        ("publish", Some("v3.commit_page"), Some("application/json")),
        (
            "publish",
            Some("v3.unknown"),
            Some("application/octet-stream"),
        ),
        (
            "session",
            Some("v3.commit_page"),
            Some("application/octet-stream"),
        ),
        ("publish", Some("v3.commit_page"), None),
    ] {
        assert_eq!(
            header_route(endpoint, operation, content_type),
            Err("invalid_request")
        );
    }
    assert_eq!(
        header_route("publish", None, Some("application/json")),
        Ok(None)
    );
    // Legacy publish envelopes contain JSON even when their media type is
    // octet-stream. Only the operation header identifies a v3 binary page.
    assert_eq!(
        header_route("publish", None, Some("application/octet-stream")),
        Ok(None)
    );
}

#[test]
fn t_i1_shared_paths_require_the_temporary_v3_selector() {
    for (method, endpoint, operation, route) in [
        ("GET", "generations", "", Route::Generations),
        ("POST", "restore", "pin_set", Route::PinSet),
        ("POST", "restore", "pin_renew", Route::PinRenew),
        ("POST", "restore", "pin_release", Route::PinRelease),
    ] {
        let path = format!("/a/01010101010101010101010101010101/{endpoint}");
        assert_eq!(selected_route(method, &path, operation, None), None);
        assert_eq!(selected_route(method, &path, operation, Some("2")), None);
        assert_eq!(
            selected_route(method, &path, operation, Some("3")),
            Some(route)
        );
    }
    assert_eq!(
        selected_route(
            "POST",
            "/a/01010101010101010101010101010101/session",
            "v3.session_cas",
            None
        ),
        Some(Route::SessionCas)
    );
}
