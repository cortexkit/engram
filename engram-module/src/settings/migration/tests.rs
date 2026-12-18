use serde_json::Value;
use subc_protocol::config::{ConfigLayer, ConfigLayerSnapshot, ConfigReviewRequest};

use super::*;
use crate::settings::{config_review, schema_json, Schema};

const RESTORE_MAP: (&str, &str) = (
    include_str!("../fixtures/legacy-restore-map.json"),
    include_str!("../fixtures/legacy-restore-map.converted.json"),
);
const JWT: (&str, &str) = (
    include_str!("../fixtures/legacy-jwt.json"),
    include_str!("../fixtures/legacy-jwt.converted.json"),
);
const ROOTS: (&str, &str) = (
    include_str!("../fixtures/legacy-roots.json"),
    include_str!("../fixtures/legacy-roots.converted.json"),
);
/// The shape of a settings file written while the cloud address and restore
/// steps were still settings.
const WORKER_URL: (&str, &str) = (
    include_str!("../fixtures/legacy-worker-url.json"),
    include_str!("../fixtures/legacy-worker-url.converted.json"),
);

#[test]
fn drops_removed_restore_kinds_in_either_shape() {
    assert_conversion(RESTORE_MAP, &["/restoreKinds"]);
    assert_eq!(
        convert(
            &serde_json::json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca"}]}]})
        ),
        Ok(vec![Edit::Remove {
            pointer: "/restoreKinds".into()
        }])
    );
}

#[test]
fn drops_removed_worker_url_and_restore_kinds() {
    assert_conversion(WORKER_URL, &["/workerUrl", "/restoreKinds"]);
}

#[test]
fn a_file_with_only_removed_settings_converts_to_an_empty_object() {
    let mut candidate = serde_json::json!({"workerUrl": "", "restoreKinds": []});
    let edits = convert(&candidate).unwrap();
    apply(&mut candidate, edits);
    assert_eq!(candidate, serde_json::json!({}));
}

#[test]
fn drops_deprecated_jwt_path() {
    assert_conversion(JWT, &["/jwtPath"]);
}

#[test]
fn drops_removed_workspace_roots() {
    assert_conversion(ROOTS, &["/workspaceRoots"]);
}

#[test]
fn refuses_unrecognized_file_without_partial_edits() {
    let bad = decode(include_str!("../fixtures/unrecognized.json"));
    assert_eq!(convert(&bad), Err(Unrecognized));
    assert_eq!(
        convert(&serde_json::json!({"unknown":true})),
        Err(Unrecognized)
    );
    assert_eq!(
        convert(&serde_json::json!({"workerUrl":"","meteredUploadOptin":"yes"})),
        Err(Unrecognized)
    );
}

#[test]
fn new_shape_is_left_unchanged() {
    for (_, expected) in [RESTORE_MAP, JWT, ROOTS, WORKER_URL] {
        assert!(convert(&decode(expected)).unwrap().is_empty());
    }
}

fn decode(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn apply(candidate: &mut Value, edits: Vec<Edit>) {
    let object = candidate.as_object_mut().unwrap();
    for edit in edits {
        // All Engram edits address top-level keys without pointer escapes.
        match edit {
            Edit::Set { pointer, value } => {
                object.insert(pointer[1..].into(), value);
            }
            Edit::Remove { pointer } => {
                object.remove(&pointer[1..]).unwrap();
            }
            Edit::Rename { .. } => panic!("Engram's legacy keys are removed, not renamed"),
        }
    }
}

fn assert_conversion((old, expected): (&str, &str), removed: &[&str]) {
    let mut candidate = decode(old);
    let edits = convert(&candidate).unwrap();
    let mut pointers: Vec<_> = edits
        .iter()
        .map(|edit| match edit {
            Edit::Remove { pointer } => pointer.as_str(),
            other => panic!("legacy keys are only removed: {other:?}"),
        })
        .collect();
    pointers.sort_unstable();
    let mut wanted = removed.to_vec();
    wanted.sort_unstable();
    assert_eq!(pointers, wanted);
    apply(&mut candidate, edits);
    assert_eq!(candidate, decode(expected));
    let schema = Schema::new(schema_json()).unwrap();
    let module = crate::DEFAULT_MODULE_ID;
    schema
        .validate_layer(
            Layer::User,
            &candidate,
            &ValidationContext::new(module, None),
        )
        .unwrap();
    let snapshot = ConfigLayerSnapshot::file(
        module,
        ConfigLayer::User,
        "/isolated/engram.jsonc",
        Some(serde_json::to_vec(&candidate).unwrap()),
    );
    let reply = config_review(module, ConfigReviewRequest::new(0, vec![snapshot], None));
    assert!(reply.refusals.is_empty(), "{:?}", reply.refusals);
}
