use super::list::{GenerationPage, GenerationState};
use super::{EngramState, Refusal};
use crate::enrollment::{device_name, ensure_worker_token_resyncing};
use crate::{hex16, store_error};
use engram_core::device_name::ComputerMetadata;
use engram_store::EngramStore;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const BEHIND_MS: u64 = 36 * 3_600_000;

#[derive(Default)]
struct Summary {
    last_backup: Option<u64>,
    last_generation: Option<u64>,
    /// Restore points the cloud still keeps; `None` when it could not be read.
    kept: Option<usize>,
}

impl Summary {
    fn local(store: &EngramStore) -> Result<Self, Refusal> {
        let stats = store.generation_stats().map_err(store_error)?;
        Ok(Self {
            last_backup: stats.last_publish_unix.and_then(|ts| ts.checked_mul(1000)),
            last_generation: stats.last_published,
            // This computer's own records also list backups the cloud has
            // since deleted, so they cannot tell how many are kept.
            kept: None,
        })
    }

    fn add_state_to(&self, item: &mut Value, now: u64) {
        item["state"] = json!(if self
            .last_backup
            .is_some_and(|at| now.saturating_sub(at) < BEHIND_MS)
        {
            "up_to_date"
        } else {
            "behind"
        });
    }

    fn add_to(&self, item: &mut Value) {
        if let Some(kept) = self.kept {
            item["restorePoints"] = json!(kept);
        }
        if let Some(at) = self.last_backup {
            item["lastBackupAt"] = json!(at);
        }
        if let Some(generation) = self.last_generation {
            item["lastGeneration"] = json!(generation);
        }
    }
}

/// The computers in `metadata` that were removed from the backup. The cloud
/// keeps a removed computer's name for as long as it has a backup of it.
///
/// `reply` is the answer that the names came with. A computer that joined a
/// moment ago isn't in the local `roster` yet, but the cloud's own list has it.
/// Without that list nobody counts as removed.
fn removed(
    roster: &BTreeSet<[u8; 16]>,
    reply: Option<&Value>,
    metadata: BTreeMap<[u8; 16], ComputerMetadata>,
) -> BTreeMap<[u8; 16], String> {
    let Some(listed) = reply.and_then(|reply| reply["devices"].as_array()) else {
        return BTreeMap::new();
    };
    metadata
        .into_iter()
        .filter(|(device, _)| {
            !roster.contains(device) && !listed.iter().any(|id| *id == hex16(device))
        })
        .map(|(device, computer)| (device, computer.name))
        .collect()
}

fn cloud_summaries(
    roster: &BTreeSet<[u8; 16]>,
    page: GenerationPage,
) -> BTreeMap<[u8; 16], Summary> {
    let incomplete_from = page.incomplete_from();
    let mut summaries: BTreeMap<_, _> = roster
        .iter()
        .copied()
        .filter(|device| incomplete_from.is_none_or(|first| *device < first))
        .map(|device| {
            let summary = Summary {
                kept: Some(0),
                ..Summary::default()
            };
            (device, summary)
        })
        .collect();
    // A first page proves a device's full range only if the page reaches a
    // later device or ends the listing. Incomplete ranges do not prove counts
    // or the latest publication, even if they include some kept rows.
    for row in page.rows {
        if let Some(summary) = summaries.get_mut(&row.device) {
            if let Some(kept) = &mut summary.kept {
                *kept += usize::from(row.state == GenerationState::Retained);
            }
            summary.last_generation = Some(row.rank);
            summary.last_backup = summary.last_backup.max(Some(row.captured_at));
        }
    }
    summaries
}

impl EngramState {
    pub(crate) fn backup_computers(&self, params: &Value) -> Result<Value, Refusal> {
        // An app that doesn't know such rows would show them as ordinary
        // computers, with everything that belongs to one.
        let include_removed = crate::approval::optional_bool(params, "includeRemoved")?;
        let ks = self.enrollment_checked()?.ok_or_else(super::not_enrolled)?;
        let own = ks.device_pseudonym;
        let target = self.cloud_target_for_publish(params);
        let target = if ks.roster_devices.iter().any(|(_, device)| *device != own) {
            target?
        } else {
            target.ok().flatten()
        };
        let target = target.filter(|target| {
            ks.is_cloud_enrollment()
                && ensure_worker_token_resyncing(target, &ks, self.keystore.as_ref()).is_ok()
        });
        let names_reply = target
            .as_ref()
            .and_then(|target| target.get_roster(&ks.account_id).ok());
        // Refreshing a token at a stale head may have verified and saved a new roster.
        // Only the local, verified membership selects the rows of its members,
        // never the name reply.
        let ks = target
            .as_ref()
            .and_then(|_| self.enrollment_checked().ok().flatten())
            .filter(|current| {
                current.account_id == ks.account_id
                    && current.keyset_id == ks.keyset_id
                    && current.device_pseudonym == own
            })
            .unwrap_or(ks);
        let mut metadata = names_reply
            .as_ref()
            .map(|reply| device_name::roster_metadata(&ks, reply))
            .unwrap_or_default();
        if let Some(kf) = self.keystore.as_ref() {
            if crate::enrollment::account_removal::remember_registrations(kf, &ks, &metadata)
                .is_err()
            {
                tracing::warn!(
                    "could not keep the account registrations of other backup computers"
                );
            }
        }
        let roster: BTreeSet<_> = ks
            .roster_devices
            .iter()
            .map(|(_, device)| *device)
            .collect();
        let mut members: BTreeMap<_, _> = roster
            .iter()
            .filter_map(|device| Some((*device, metadata.remove(device)?)))
            .collect();
        let account_removals = ks.persisted().own_account_removals();
        let removed_rows = if include_removed {
            let mut rows: BTreeMap<_, _> = removed(&roster, names_reply.as_ref(), metadata)
                .into_iter()
                .map(|(id, name)| (id, Some(name)))
                .collect();
            for id in account_removals.keys().filter(|id| !roster.contains(*id)) {
                rows.entry(*id).or_insert_with(|| device_name::known(id));
            }
            rows
        } else {
            BTreeMap::new()
        };
        let added_at = self
            .keystore
            .as_ref()
            .map(|kf| kf.roster_added_at(&ks))
            .unwrap_or_default();
        // The local verified roster is still useful if the Worker cannot
        // supply optional publication summaries.
        let cloud = target
            .as_ref()
            .and_then(|target| {
                GenerationPage::read_with(None, |after| {
                    target.authenticated_generation_page(&ks, after)
                })
                .ok()
            })
            .map(|page| {
                let named = roster.iter().chain(removed_rows.keys()).copied().collect();
                cloud_summaries(&named, page)
            })
            .unwrap_or_default();
        // Only this computer knows it: nothing in the account's history says that
        // the two entries are one computer.
        let own_old_entry = ks.old_entry().and_then(|old| {
            let listed = ks.roster_devices.iter().find(|(key, _)| *key == old);
            listed.map(|(_, device)| *device).filter(|id| *id != own)
        });
        let mut local = self.store.as_ref().map(Summary::local).transpose()?;
        if let Some(local) = &mut local {
            local.kept = cloud.get(&own).and_then(|summary| summary.kept);
        }
        let now = super::now_ms();
        let mut items = Vec::with_capacity(roster.len());
        for computer in roster {
            let this = computer == own;
            let record = members.remove(&computer);
            let machine = record.as_ref().and_then(|record| record.machine.as_deref());
            let mut item =
                json!({"computer": hex16(&computer), "thisComputer": this, "machine": machine});
            if !this {
                let leaving = record
                    .as_ref()
                    .and_then(|record| record.registration.as_ref())
                    .filter(|registration| {
                        self.account_removal.leaves_with_account(&ks, registration)
                    });
                item["leavesWithAccount"] = json!(leaving.is_some());
                // An app that removes a computer from the account knows it only
                // by this, and must not go by the name. The enrollment ID isn't
                // for it: that one proves which joining of the account is meant.
                if let Some(registration) = leaving {
                    item["fingerprint"] = json!(registration.fingerprint);
                }
            }
            if let Some(at) = added_at.get(&computer) {
                item["addedAt"] = json!(at);
            }
            if own_old_entry == Some(computer) {
                item["replacedBy"] = json!(hex16(&own));
            }
            let name = record.map(|record| record.name).or_else(|| {
                (this && !ks.is_cloud_enrollment())
                    .then(device_name::system_name)
                    .flatten()
            });
            if let Some(name) = name {
                item["name"] = json!(name);
            }
            if let Some(summary) = if this {
                local.as_ref()
            } else {
                cloud.get(&computer)
            } {
                summary.add_state_to(&mut item, now);
                summary.add_to(&mut item);
            }
            items.push(item);
        }
        // A person who looks for a backup of a removed computer, or deletes it,
        // has to see whose it is. Such a computer makes no more backups, so it
        // has no `state`, and it needs no `machine`: nothing goes on with it.
        for (computer, name) in removed_rows {
            let mut item = json!({
                "computer": hex16(&computer), "thisComputer": false, "machine": null,
                "removed": true,
            });
            if let Some(name) = name {
                item["name"] = json!(name);
            }
            if account_removals.contains_key(&computer) {
                item["removedBecause"] = json!("account");
            }
            if let Some(summary) = cloud.get(&computer) {
                summary.add_to(&mut item);
            }
            items.push(item);
        }
        // A person has to repeat this removal, so the app needs a row to do it
        // with, also when the computer is off the list already.
        let repeat = self
            .owed_key_change(&ks.persisted())
            .filter(|change| change.needs_person && change.is_news(now));
        if let Some(change) = repeat {
            let computer = hex16(&change.device);
            if let Some(row) = items.iter_mut().find(|row| row["computer"] == computer) {
                row["keyChangeOwed"] = json!(true);
            } else {
                let mut row = json!({
                    "computer": computer, "thisComputer": false, "machine": null,
                    "removed": true, "keyChangeOwed": true,
                });
                if let Some(name) = device_name::known(&change.device) {
                    row["name"] = json!(name);
                }
                if account_removals.contains_key(&change.device) {
                    row["removedBecause"] = json!("account");
                }
                items.push(row);
            }
        }
        Ok(json!({"items": items}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_computer_that_no_list_has_counts_as_removed() {
        let [here, joined, gone] = [[1u8; 16], [2; 16], [3; 16]];
        let names = || {
            let name = |id: [u8; 16]| {
                let name = format!("Computer {}", id[0]);
                (
                    id,
                    ComputerMetadata {
                        name,
                        machine: None,
                        registration: None,
                    },
                )
            };
            BTreeMap::from([here, joined, gone].map(name))
        };
        let roster = BTreeSet::from([here]);
        // `joined` was added a moment ago, and only the cloud knows it so far.
        let reply = json!({"devices": [hex16(&here), hex16(&joined)]});
        assert_eq!(
            removed(&roster, Some(&reply), names()),
            BTreeMap::from([(gone, "Computer 3".into())])
        );
        // An answer that doesn't say who is on the list proves nothing.
        assert!(removed(&roster, Some(&json!({})), names()).is_empty());
        assert!(removed(&roster, None, names()).is_empty());
    }
}
