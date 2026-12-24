use super::*;
use crate::{handle_frame, manifest, test_support::management_bind_frame, EngramState};
use std::sync::Arc;
use subc_protocol::{Flags, Frame, FrameType, Priority};
use tokio::sync::mpsc;

fn stamp(peer: &str) -> Value {
    let stamps: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/backup-join-upstream/callosum-provider-route-binds.json"
    ))
    .unwrap();
    let mut stamp = stamps["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == peer)
        .unwrap()["binds"][0]
        .clone();
    if peer == "computer" {
        let relay: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/backup-join-upstream/callosum-fleet-share-relay.json"
        ))
        .unwrap();
        let mut origin = relay["cases"][0]["bind"]["scope"]["attributes"]["federated"]
            ["origin_principal"]
            .clone();
        origin["module_id"] = json!("engram");
        // A call that names its caller has a scope of its own, by Connected
        // Devices' contract also when the caller makes no claim.
        stamp["scope"]["ref"] = json!("fed-claim:00000000-0000-4000-8000-000000000002");
        stamp["scope"]["attributes"]["federated"]["origin_principal"] = origin;
        stamp["scope"]["attributes"]["federated"]["stamp_required"] = json!(true);
    }
    stamp
}

#[test]
fn backup_join_stamp_requires_the_computer_its_engram_and_no_claim() {
    let admitted = |stamp: Value| {
        let principal: Principal = serde_json::from_value(stamp["principal"].clone()).unwrap();
        let scope: ScopeStamp = serde_json::from_value(stamp["scope"].clone()).unwrap();
        peer_computer(Some(&principal), Some(&scope)).is_some()
    };
    let computer = stamp("computer");
    assert!(admitted(computer.clone()));
    assert!(!admitted(stamp("app")));
    assert!(!admitted(stamp("phone_production")));
    for (field, invalid) in [
        (
            "origin_principal",
            json!({"kind":"reserved", "module_id":"other"}),
        ),
        // A program that the person starts on the other computer.
        ("origin_principal", json!({"kind":"direct"})),
        ("peer_box_id", Value::Null),
        ("peer_class", json!("app")),
        ("remote_claim", json!({"kind":"agent", "agent_id":"one"})),
    ] {
        let mut invalid_stamp = computer.clone();
        invalid_stamp["scope"]["attributes"]["federated"][field] = invalid;
        assert!(!admitted(invalid_stamp), "{field}");
    }
    let mut local = computer;
    local["principal"]["module_id"] = json!("engram");
    assert!(!admitted(local));
}

#[tokio::test]
async fn backup_join_management_routes_admit_only_the_shared_operations() {
    let state = Arc::new(EngramState::default());
    assert_admission(&state, "unavailable").await;
    let state = Arc::new(EngramState::default());
    state
        .unrecovered_restore_runs
        .store(1, std::sync::atomic::Ordering::Relaxed);
    assert_admission(&state, "restore_recovery_pending").await;
}

async fn assert_admission(state: &Arc<EngramState>, admitted: &str) {
    let (writer, mut reader) = mpsc::channel(8);
    for (peer, method, code) in [
        ("computer", REQUEST, admitted),
        ("computer", STATUS, admitted),
        (
            "computer",
            crate::management::BACKUP_OVERVIEW_OP,
            "caller_forbidden",
        ),
        (
            "computer",
            crate::management::ENROLL_APPROVE_OP,
            "caller_forbidden",
        ),
        ("app", REQUEST, "caller_forbidden"),
        ("app", STATUS, "caller_forbidden"),
        ("local", REQUEST, "caller_forbidden"),
    ] {
        let bind = if peer == "local" {
            management_bind_frame(
                json!({"kind":"reserved", "module_id":"engram"}),
                Value::Null,
            )
        } else {
            let stamp = stamp(peer);
            management_bind_frame(stamp["principal"].clone(), stamp["scope"].clone())
        };
        handle_frame(bind, &writer, state).await.unwrap();
        assert_eq!(reader.recv().await.unwrap().header.ty, FrameType::Response);
        let request = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            9,
            3,
            43,
            serde_json::to_vec(&json!({"method":method, "params":{}})).unwrap(),
        )
        .unwrap();
        handle_frame(request, &writer, state).await.unwrap();
        let reply = reader.recv().await.unwrap();
        let error: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            reply.header.ty,
            FrameType::Error,
            "{peer} {method}: {error}"
        );
        assert_eq!(error["code"], code, "{peer} {method}");
    }
}

#[test]
fn backup_join_share_declaration_matches_connected_devices_contract() {
    let manifest = serde_json::to_value(manifest("engram")).unwrap();
    assert_eq!(
        manifest.pointer("/role_declarations/peer-sharing~1v1"),
        Some(&json!({"shares":[{
            "id":"backup-join", "label":"Ask to use this computer's backups",
            "operations":["engram.join_request","engram.join_status"], "peer_classes":["computer"]
        }]}))
    );
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("scope-federated/v1")));
}
