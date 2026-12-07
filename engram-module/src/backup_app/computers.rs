use super::list::{GenerationPage, GenerationState};
use super::{EngramState, Refusal};
use crate::{hex16, store_error};
use engram_store::EngramStore;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const BEHIND_MS: u64 = 36 * 3_600_000;

#[derive(Default)]
struct Summary {
    last_backup: Option<u64>,
    last_generation: Option<u64>,
    kept: usize,
}

impl Summary {
    fn local(store: &EngramStore) -> Result<Self, Refusal> {
        let stats = store.generation_stats().map_err(store_error)?;
        let history = store.published_history(0).map_err(store_error)?;
        Ok(Self {
            last_backup: stats.last_publish_unix.and_then(|ts| ts.checked_mul(1000)),
            last_generation: stats.last_published,
            kept: history.sample_count,
        })
    }

    fn add_to(&self, item: &mut Value, now: u64) {
        item["state"] = json!(if self
            .last_backup
            .is_some_and(|at| now.saturating_sub(at) < BEHIND_MS)
        {
            "up_to_date"
        } else {
            "behind"
        });
        item["restorePoints"] = json!(self.kept);
        if let Some(at) = self.last_backup {
            item["lastBackupAt"] = json!(at);
        }
        if let Some(generation) = self.last_generation {
            item["lastGeneration"] = json!(generation);
        }
    }
}

fn remote_summaries(
    roster: &BTreeSet<[u8; 16]>,
    own: [u8; 16],
    page: GenerationPage,
) -> BTreeMap<[u8; 16], Summary> {
    let incomplete_from = page.incomplete_from();
    let mut summaries: BTreeMap<_, _> = roster
        .iter()
        .copied()
        .filter(|device| *device != own && incomplete_from.is_none_or(|first| *device < first))
        .map(|device| (device, Summary::default()))
        .collect();
    // A first page proves a device's full range only if the page reaches a
    // later device or ends the listing. Incomplete ranges do not prove counts
    // or the latest publication, even if they include some kept rows.
    for row in page.rows {
        if let Some(summary) = summaries.get_mut(&row.device) {
            summary.kept += usize::from(row.state == GenerationState::Retained);
            summary.last_generation = Some(row.rank);
            summary.last_backup = summary.last_backup.max(Some(row.captured_at));
        }
    }
    summaries
}

pub(super) fn system_name() -> Option<String> {
    #[cfg(target_os = "macos")]
    let name = {
        let read = |command: &str, args: &[&str]| {
            let output = std::process::Command::new(command)
                .env_clear()
                .args(args)
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            String::from_utf8(output.stdout).ok()
        };
        read("/usr/sbin/scutil", &["--get", "ComputerName"]).or_else(|| read("/bin/hostname", &[]))
    };
    #[cfg(target_os = "linux")]
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let name: Option<String> = None;
    name.map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
}

impl EngramState {
    pub(crate) fn backup_computers(&self, params: &Value) -> Result<Value, Refusal> {
        let ks = self.enrollment_checked()?.ok_or_else(super::not_enrolled)?;
        let own = ks.device_pseudonym;
        let roster: BTreeSet<_> = ks
            .roster_devices
            .iter()
            .map(|(_, device)| *device)
            .collect();
        let added_at = self
            .keystore
            .as_ref()
            .map(|kf| kf.roster_added_at(&ks))
            .unwrap_or_default();
        let local = self.store.as_ref().map(Summary::local).transpose()?;
        let remote = if roster.iter().any(|device| *device != own) {
            // The local verified roster is still useful if the Worker cannot
            // supply optional publication summaries.
            self.cloud_target_for_publish(params)?
                .and_then(|target| GenerationPage::read(&target, &ks, None).ok())
                .map(|page| remote_summaries(&roster, own, page))
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        let now = super::now_ms();
        let name = system_name();
        let mut items = Vec::with_capacity(roster.len());
        for computer in roster {
            let this = computer == own;
            let mut item = json!({"computer": hex16(&computer), "thisComputer": this});
            if let Some(at) = added_at.get(&computer) {
                item["addedAt"] = json!(at);
            }
            if this {
                if let Some(name) = &name {
                    item["name"] = json!(name);
                }
            }
            if let Some(summary) = if this {
                local.as_ref()
            } else {
                remote.get(&computer)
            } {
                summary.add_to(&mut item, now);
            }
            items.push(item);
        }
        Ok(json!({"items": items}))
    }
}
