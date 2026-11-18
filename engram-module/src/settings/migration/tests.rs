use serde_json::Value;
use subc_protocol::config::{ConfigLayer, ConfigLayerSnapshot, ConfigReviewRequest};

use super::*;
use crate::settings::{config_review, schema_json, Schema};

const MAP: (&str, &str) = (
    include_str!("../fixtures/legacy-map.json"),
    include_str!("../fixtures/legacy-map.converted.json"),
);
const JWT: (&str, &str) = (
    include_str!("../fixtures/legacy-jwt.json"),
    include_str!("../fixtures/legacy-jwt.converted.json"),
);
const ROOTS: (&str, &str) = (
    include_str!("../fixtures/legacy-roots.json"),
    include_str!("../fixtures/legacy-roots.converted.json"),
);

#[test]
fn rewrites_restore_map_with_ordered_participants() {
    assert_conversion(
        MAP,
        |edit| matches!(edit, Edit::Set { pointer, .. } if pointer == "/restoreKinds"),
    );
}

#[test]
fn drops_deprecated_jwt_path() {
    assert_conversion(
        JWT,
        |edit| matches!(edit, Edit::Remove { pointer } if pointer == "/jwtPath"),
    );
}

#[test]
fn drops_removed_workspace_roots() {
    assert_conversion(
        ROOTS,
        |edit| matches!(edit, Edit::Remove { pointer } if pointer == "/workspaceRoots"),
    );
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
        convert(&serde_json::json!({"restoreKinds":[],"jwtPath":"old.jwt"})),
        Err(Unrecognized)
    );
}

#[test]
fn new_shape_is_left_unchanged() {
    for (_, expected) in [MAP, JWT, ROOTS] {
        assert!(convert(&decode(expected)).unwrap().is_empty());
    }
}

fn decode(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn assert_conversion((old, expected): (&str, &str), wanted: impl FnOnce(&Edit) -> bool) {
    let mut candidate = decode(old);
    let edits = convert(&candidate).unwrap();
    assert_eq!(edits.len(), 1);
    assert!(wanted(&edits[0]), "{edits:?}");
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
