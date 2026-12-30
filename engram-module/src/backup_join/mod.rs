mod ceremony;
mod consent;
mod incoming;
pub(crate) mod ports;

pub(crate) use ceremony::{is_permanent, scrub_reply};
pub(crate) use incoming::{handle, left_on_list, run, IncomingCoordinator};

use engram_core::wire_hex;
use serde_json::{json, Map, Value};
use subc_protocol::{
    scope::{FederatedPeerClass, ScopeKind, ScopeStamp},
    Principal,
};

pub(crate) const REQUEST: &str = "engram.join_request";
pub(crate) const STATUS: &str = "engram.join_status";
const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
pub(crate) const RETENTION_MS: u64 = 7 * DAY_MS;

pub(crate) fn share_declaration() -> Map<String, Value> {
    let Value::Object(declaration) = json!({"shares": [{
        "id": "backup-join",
        "label": "Ask to use this computer's backups",
        "operations": [REQUEST, STATUS],
        "peer_classes": ["computer"]
    }]}) else {
        unreachable!("share declaration is an object")
    };
    declaration
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Computer {
    id: String,
    fingerprint: String,
}

fn is_reserved(principal: Option<&Principal>, module: &str) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id, .. }) if module_id == module)
}

pub(crate) fn peer_computer(
    principal: Option<&Principal>,
    scope: Option<&ScopeStamp>,
) -> Option<Computer> {
    let scope = scope?;
    let peer = scope.attributes.federated.as_ref()?;
    let id = peer.peer_box_id.as_deref()?;
    if scope.kind != ScopeKind::Federated
        || !is_reserved(principal, "callosum")
        || peer.peer_class != FederatedPeerClass::Computer
        || !is_reserved(peer.origin_principal.as_ref(), "engram")
        || peer.remote_claim.is_some()
        || wire_hex::decode::<16>(id).is_none()
        || peer.peer_fingerprint.is_empty()
    {
        return None;
    }
    Some(Computer {
        id: id.into(),
        fingerprint: peer.peer_fingerprint.clone(),
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) fn record_samples(file: &str, mut replies: std::collections::BTreeMap<&str, Value>) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract-samples/engram-backup-join-v1")
        .join(file);
    let legacy: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    if file == "app.json" {
        for (sample, code) in [
            ("join_invalid", "invalid_request"),
            ("join_untrusted", "operator_carrier_required"),
        ] {
            crate::management::app_causes::undo_refusal_cause(
                &mut replies.get_mut(sample).unwrap()["reply"],
                &legacy[sample]["reply"],
                code,
                None,
            );
        }
    }
    for (sample, reply) in &mut replies {
        crate::backup_app::overview_tests::undo_setup_overview_causes(reply, &legacy[*sample]);
    }
    let actual = format!("{}\n", serde_json::to_string_pretty(&replies).unwrap());
    if std::env::var_os("UPDATE_ENGRAM_BACKUP_JOIN_SAMPLES").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, actual).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), actual);
    }
}
