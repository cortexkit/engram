use std::{collections::BTreeSet, path::Path};

use cortexkit_bus_naming::federation::BoxId;
use engram_store::EngramStore;
use serde::Deserialize;
use serde_json::json;

use super::LiveModules;

#[derive(Deserialize)]
struct Roster {
    #[serde(rename = "self")]
    here: Computer,
    computers: Vec<Computer>,
    removed: Option<Vec<Computer>>,
}

#[derive(Deserialize)]
struct Computer {
    fingerprint: Option<String>,
    machine_id: Option<String>,
    same_account: Option<bool>,
}

pub(crate) struct FragmentRoster {
    pub(crate) alone: bool,
    pub(crate) boxes: Option<BTreeSet<BoxId>>,
}

pub(crate) async fn fragment_boxes(path: &Path, store: &EngramStore) -> Option<FragmentRoster> {
    let reply = LiveModules::at(path)
        .call("callosum", "callosum.computers_read", json!({}))
        .await
        .ok()?;
    let roster = serde_json::from_value::<Roster>(reply).ok()?;
    Some(FragmentRoster {
        alone: roster.alone(),
        boxes: roster.boxes(store),
    })
}

impl Roster {
    fn alone(&self) -> bool {
        // A paired computer of somebody else has none of this account's chats.
        self.computers
            .iter()
            .all(|row| row.same_account == Some(false))
            && self.removed.as_ref().is_some_and(Vec::is_empty)
    }

    fn boxes(&self, store: &EngramStore) -> Option<BTreeSet<BoxId>> {
        // A computer that shares the account may have published deletions
        // even if it is no longer paired here.
        let members = std::iter::once(&self.here)
            .chain(
                self.computers
                    .iter()
                    .filter(|row| row.same_account == Some(true)),
            )
            .chain(self.removed.iter().flatten());
        let pairs = members
            .clone()
            .filter_map(|row| {
                let fingerprint = row.fingerprint.as_ref().filter(|fp| !fp.is_empty())?;
                let machine = row
                    .machine_id
                    .as_ref()
                    .filter(|id| BoxId::parse(id).is_ok())?;
                Some((fingerprint.clone(), machine.clone()))
            })
            .collect::<Vec<_>>();
        if !pairs.is_empty() {
            store.remember_fragment_boxes(&pairs).ok()?;
        }
        if self.removed.is_none() || self.computers.iter().any(|row| row.same_account.is_none()) {
            return None;
        }
        members
            .map(|row| {
                let fingerprint = row.fingerprint.as_deref().filter(|fp| !fp.is_empty())?;
                let known = store.fragment_box_for(fingerprint).ok()??;
                if row.machine_id.as_ref().is_some_and(|id| id != &known) {
                    return None;
                }
                BoxId::parse(&known).ok()
            })
            .collect()
    }
}

#[cfg(test)]
mod fragment_roster_tests {
    use super::*;

    #[test]
    fn fragment_roster_requires_current_and_removed_boxes_without_guessing() {
        let (_dir, state) = crate::session_door::tests::local_fixture();
        let store = state.store.as_ref().unwrap();
        let own = json!({"fingerprint":"one","machine_id":"01".repeat(16)});
        let peer = json!({"fingerprint":"two","machine_id":"02".repeat(16),"same_account":true});
        let boxes = |computers, removed| {
            serde_json::from_value::<Roster>(
                json!({"self":own,"computers":computers,"removed":removed}),
            )
            .unwrap()
            .boxes(store)
        };
        assert!(boxes(json!([]), json!([{"fingerprint":"two"}])).is_none());
        assert_eq!(boxes(json!([peer]), json!([])).unwrap().len(), 2);
        assert_eq!(
            boxes(json!([]), json!([{"fingerprint":"two"}]))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            boxes(
                json!([{"fingerprint":"two","same_account":true}]),
                json!([])
            )
            .unwrap()
            .len(),
            2
        );
        assert!(boxes(json!([]), json!([{"machine_id":"02".repeat(16)}])).is_none());
        assert!(boxes(json!([]), serde_json::Value::Null).is_none());
        assert!(boxes(json!([{"fingerprint":"two"}]), json!([])).is_none());
    }
}
