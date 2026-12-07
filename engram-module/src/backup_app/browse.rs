use super::{EngramState, Refusal};
use crate::cloud;
use engram_core::commit::{Entry, ItemKind, Selection};
use engram_core::jwt::{b64url_decode, b64url_encode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf};

mod source;
pub(crate) use source::BrowseCache;
use source::{Account, GenerationKey};

fn invalid(message: &str) -> Refusal {
    ("invalid_request".into(), message.into())
}

fn invalid_cursor() -> Refusal {
    (
        "invalid_cursor".into(),
        "The cursor is not valid for this backup browse query.".into(),
    )
}

fn path_not_found() -> Refusal {
    (
        "browse_path_not_found".into(),
        "No backup directory matches this path.".into(),
    )
}

fn optional_str<'a>(params: &'a Value, key: &str) -> Result<Option<&'a str>, Refusal> {
    params
        .get(key)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| invalid(&format!("{key} must be a string.")))
        })
        .transpose()
}

#[derive(Serialize, Deserialize)]
struct Cursor {
    query: [u8; 32],
    object: [u8; 16],
    commit: [u8; 32],
    after: String,
}

struct Browse<'a> {
    computer: [u8; 16],
    rank: u64,
    entry: Option<&'a str>,
    path: &'a str,
    limit: usize,
    query: [u8; 32],
    cursor: Option<Cursor>,
}

impl<'a> Browse<'a> {
    fn new(params: &'a Value, account: Account, own: [u8; 16]) -> Result<Self, Refusal> {
        let computer = optional_str(params, "computer")?
            .map(|value| {
                cloud::hex_array(value)
                    .ok_or_else(|| invalid("computer must be a 32-character hex pseudonym."))
            })
            .transpose()?
            .unwrap_or(own);
        let rank = params["generation"]
            .as_u64()
            .filter(|rank| (1..=i64::MAX as u64).contains(rank))
            .ok_or_else(|| invalid("generation must be a positive generation number."))?;
        let entry = optional_str(params, "entry")?;
        let path = optional_str(params, "path")?;
        if entry.is_none() && path.is_some() {
            return Err(invalid("path requires an entry."));
        }
        let path = path.unwrap_or_default();
        if !path.is_empty() && path.split('/').any(|name| matches!(name, "" | "." | "..")) {
            return Err(path_not_found());
        }
        let limit = match params.get("limit") {
            None => 50,
            Some(limit) => limit
                .as_u64()
                .filter(|n| (1..=100).contains(n))
                .ok_or_else(|| invalid("limit must be an integer from 1 to 100."))?
                as usize,
        };
        let query = *blake3::hash(
            &serde_json::to_vec(&(account, computer, rank, entry, path, limit))
                .expect("a browse query contains only identifiers and numbers"),
        )
        .as_bytes();
        let cursor = params
            .get("cursor")
            .map(|cursor| {
                // A manifest entry ID or item path is at most 4096 bytes. Bound
                // the encoded JSON as well, including escaped characters.
                cursor
                    .as_str()
                    .filter(|value| value.len() <= 34_000)
                    .and_then(b64url_decode)
                    .and_then(|bytes| serde_json::from_slice::<Cursor>(&bytes).ok())
                    .filter(|cursor| cursor.query == query && cursor.after.len() <= 4096)
                    .ok_or_else(invalid_cursor)
            })
            .transpose()?;
        Ok(Self {
            computer,
            rank,
            entry,
            path,
            limit,
            query,
            cursor,
        })
    }

    fn after(&self) -> &str {
        self.cursor.as_ref().map_or("", |cursor| &cursor.after)
    }

    fn reply(&self, key: GenerationKey, items: Vec<Value>, next: Option<&str>) -> Value {
        let mut reply = json!({"items":items});
        if let Some(after) = next {
            let cursor = Cursor {
                query: self.query,
                object: key.object_id,
                commit: key.commit_hash,
                after: after.into(),
            };
            reply["nextCursor"] = json!(b64url_encode(
                &serde_json::to_vec(&cursor)
                    .expect("a browse cursor contains only identifiers and numbers")
            ));
        }
        reply
    }
}

impl EngramState {
    pub(crate) fn backup_browse(&self, params: &Value) -> Result<Value, Refusal> {
        let enrollment = self.enrollment_checked()?;
        let account = enrollment
            .as_ref()
            .map(|ks| (ks.account_id, ks.account_generation));
        self.backup_browse_cache.for_account(account);
        let (Some(ks), Some(account)) = (enrollment, account) else {
            return Err(super::not_enrolled());
        };
        let browse = Browse::new(params, account, ks.device_pseudonym)?;
        let target = self
            .cloud_target_for_publish(params)?
            .ok_or_else(super::no_cloud)?;
        let key = GenerationKey::read(&target, &ks, browse.computer, browse.rank)?;
        if browse.cursor.as_ref().is_some_and(|cursor| {
            cursor.object != key.object_id || cursor.commit != key.commit_hash
        }) {
            return Err(invalid_cursor());
        }
        let root = self.backup_browse_cache.root(&target, &ks, account, key)?;
        let mut ids = root.entry_ids();
        if let Some(entry) = browse.entry {
            if !ids.contains(&entry) {
                return Err(path_not_found());
            }
            let mut selected = source::read_entries(
                &target,
                &ks,
                &root,
                Selection::Subset([entry.to_owned()].into()),
            )?;
            let entry = selected.pop().ok_or_else(path_not_found)?;
            let roots =
                original_roots(self, key, ks.device_pseudonym, std::slice::from_ref(&entry));
            return children_page(&browse, key, &entry, &roots);
        }

        // The root names entries but does not carry their logical sizes.
        // Choose the page before loading any index pieces.
        ids.sort_unstable();
        let start = ids.partition_point(|id| *id <= browse.after());
        let end = (start + browse.limit).min(ids.len());
        let selected = ids[start..end].iter().map(|id| (*id).into()).collect();
        let entries = source::read_entries(&target, &ks, &root, Selection::Subset(selected))?;
        let options = RestoreOptions::new(self, key, ks.device_pseudonym, &entries);
        let items = entries
            .iter()
            .map(|entry| options.node(key, entry))
            .collect::<Result<_, _>>()?;
        Ok(browse.reply(key, items, (end < ids.len()).then(|| ids[end - 1])))
    }
}

fn entry_kind(entry: &Entry) -> &'static str {
    if entry.entry_id.starts_with("repo/") {
        "repo"
    } else if entry.entry_id == "engram/settings" {
        "settings"
    } else if entry.items.iter().any(|item| item.kind == ItemKind::Db) {
        "module_database"
    } else {
        // WholeDb snapshots are encoded as ordinary files, with no signed
        // marker to distinguish them from filetree entries.
        "folder"
    }
}

fn children_page(
    browse: &Browse<'_>,
    key: GenerationKey,
    entry: &Entry,
    roots: &[PathBuf],
) -> Result<Value, Refusal> {
    if entry_kind(entry) == "module_database" {
        return Err((
            "browse_not_directory".into(),
            "A database entry has no browsable directories.".into(),
        ));
    }
    let prefix = if browse.path.is_empty() {
        String::new()
    } else {
        format!("{}/", browse.path)
    };
    let mut found = prefix.is_empty();
    let mut children = BTreeMap::new();
    for item in entry
        .items
        .iter()
        .filter(|item| item.kind != ItemKind::Tombstone)
    {
        if !browse.path.is_empty() && item.path == browse.path {
            return Err(path_not_found());
        }
        let Some(relative) = item.path.strip_prefix(&prefix) else {
            continue;
        };
        let (name, leaf) = match relative.split_once('/') {
            Some((name, _)) => (name, None),
            None => (relative, Some((item.kind, item.raw_len))),
        };
        if name.is_empty() {
            continue;
        }
        found = true;
        if name <= browse.after() {
            continue;
        }
        // Keep only the next page plus one lookahead. Several files under
        // the same subdirectory contribute just one child.
        children
            .entry(name)
            .and_modify(|previous| {
                if leaf.is_none() {
                    *previous = None;
                }
            })
            .or_insert(leaf);
        if children.len() > browse.limit + 1 {
            children.pop_last();
        }
    }
    if !found {
        return Err(path_not_found());
    }
    let next = if children.len() > browse.limit {
        children.pop_last();
        children.last_key_value().map(|(&name, _)| name)
    } else {
        None
    };
    let id = &entry.entry_id;
    let to_original =
        entry_kind(entry) == "repo" && crate::repos::original_target(id, roots).is_ok();
    let items = children
        .into_iter()
        .map(|(name, leaf)| {
            let selector = format!("{id}/{prefix}{name}");
            let (kind, original) = match leaf {
                Some((ItemKind::Symlink, _)) => ("symlink", None),
                Some(_) => ("file", Some("this file in the original checkout")),
                None => ("folder", Some("this folder in the original checkout, including files added since this restore point")),
            };
            let options = original.map_or_else(Vec::new, |description| {
                path_options(key, &selector, to_original.then_some(description))
            });
            let mut item = json!({"name":name, "kind":kind, "restoreOptions":options});
            if let Some((_, size)) = leaf.filter(|(kind, _)| *kind != ItemKind::Symlink) {
                item["size"] = json!(size);
            }
            item
        })
        .collect();
    // The index records capture time, not file or folder modification times.
    Ok(browse.reply(key, items, next))
}

#[derive(Default)]
struct RestoreOptions {
    roots: Vec<PathBuf>,
    kinds: crate::config::RestoreKinds,
}

fn original_roots(
    state: &EngramState,
    key: GenerationKey,
    own: [u8; 16],
    entries: &[Entry],
) -> Vec<PathBuf> {
    if key.computer == own
        && entries
            .iter()
            .any(|entry| entry.entry_id.starts_with("repo/"))
    {
        state.repo_roots().unwrap_or_default()
    } else {
        Vec::new()
    }
}

fn path_options(key: GenerationKey, selector: &str, original: Option<&str>) -> Vec<Value> {
    let computer = crate::hex16(&key.computer);
    let params = json!({"device": computer, "generation": key.rank, "paths": [selector]});
    let mut to_folder = params.clone();
    to_folder["targetRoot"] = json!("<chosen>");
    let mut options = vec![json!({
        "kind":"to_folder", "title":"Restore to a folder", "overwrites":"nothing outside that folder",
        "operation":"restore.start", "params":to_folder,
    })];
    if let Some(original) = original {
        options.push(json!({
            "kind":"to_original", "title":"Restore to the original location", "overwrites":original,
            "operation":"restore.start", "params":params,
        }));
    }
    options
}

impl RestoreOptions {
    fn new(state: &EngramState, key: GenerationKey, own: [u8; 16], entries: &[Entry]) -> Self {
        if key.computer != own {
            return Self::default();
        }
        let roots = original_roots(state, key, own, entries);
        // restore.unit still uses a local generation number. A recovered
        // computer or reused rank must not offer a unit restore for a different root.
        let local = state
            .store
            .as_ref()
            .and_then(|store| store.generation(Some(key.rank)).ok().flatten())
            .is_some_and(|row| {
                row.manifest_object_id == key.object_id && row.commit_hash == key.commit_hash
            });
        let kinds = if local {
            state
                .settings
                .get()
                .map(|settings| settings.restore_kinds.clone())
                .unwrap_or_default()
        } else {
            Default::default()
        };
        Self { roots, kinds }
    }

    fn node(&self, key: GenerationKey, entry: &Entry) -> Result<Value, Refusal> {
        let id = &entry.entry_id;
        let kind = entry_kind(entry);
        let computer = crate::hex16(&key.computer);
        let to_original = kind == "repo" && crate::repos::original_target(id, &self.roots).is_ok();
        let mut options = path_options(
            key,
            id,
            to_original.then_some("the backed-up path in the original checkout"),
        );
        if matches!(kind, "module_database" | "folder") {
            if let Some((owner, _)) = id.split_once('/') {
                for (kind, participants) in &self.kinds.0 {
                    if participants
                        .iter()
                        .any(|participant| participant.module == owner)
                    {
                        options.push(json!({
                            "kind":"into_module", "title":format!("Restore {kind} into its modules"),
                            "overwrites":participants.iter().map(|p| p.module.as_str()).collect::<Vec<_>>().join(", "),
                            "operation":"restore.unit", "params":{
                                "kind":kind, "id":"<chosen>", "device":computer, "generation":key.rank,
                            },
                        }));
                    }
                }
            }
        }
        let items = entry
            .items
            .iter()
            .filter(|item| item.kind != ItemKind::Tombstone);
        let size = items
            .clone()
            .try_fold(0u64, |sum, item| sum.checked_add(item.raw_len))
            .ok_or_else(|| {
                (
                    "object_corrupt".into(),
                    "The published index contains an invalid entry size.".into(),
                )
            })?;
        Ok(
            json!({"entry":id, "kind":kind, "size":size, "items":items.count(), "restoreOptions":options}),
        )
    }
}

#[cfg(test)]
mod tests;
