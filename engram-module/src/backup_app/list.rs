use super::{EngramState, Refusal};
use crate::{cloud, keystore, store_error};
use engram_core::cloud::rows::{
    decode_generation_cursor, generation_key_cursor, GENERATIONS_PAGE_ROWS,
};
use engram_core::cloud::v3::decide::quarantine_deadline;
use engram_core::jwt::{b64url_decode, b64url_encode};
use engram_store::EngramStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

type Key = ([u8; 16], u64);

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum GenerationState {
    Retained,
    Quarantined,
    Retired,
    Removing,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
// Matches the Worker's refusal precedence, from highest to lowest.
pub(super) enum Blocker {
    Changed,
    Removing,
    Newest,
    InUse,
    HoldsLastCopy,
}

impl Blocker {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Changed => "restore_point_changed",
            Self::Removing => "restore_point_deleted",
            Self::Newest => "restore_point_is_newest",
            Self::InUse => "restore_point_in_use",
            Self::HoldsLastCopy => "restore_point_holds_last_copy",
        }
    }
}

#[derive(Clone, Deserialize)]
pub(super) struct Generation {
    #[serde(deserialize_with = "hex_id")]
    pub(super) device: [u8; 16],
    pub(super) rank: u64,
    #[serde(deserialize_with = "hex_id")]
    pub(super) manifest_id: [u8; 16],
    pub(super) commit_hash: Option<Value>,
    pub(super) captured_at: u64,
    pub(super) state: GenerationState,
    object_count: Option<u64>,
    pub(super) new_bytes: Option<u64>,
    size_bytes: Option<u64>,
    #[serde(default, deserialize_with = "read_blocked")]
    pub(super) blocked: Option<Option<Blocker>>,
    quarantined_at: Option<u64>,
    restorable_until: Option<u64>,
}

fn read_blocked<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<Blocker>>, D::Error> {
    Option::deserialize(d).map(Some)
}

fn hex_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
    cloud::hex_array(&String::deserialize(d)?)
        .ok_or_else(|| serde::de::Error::custom("expected a 16-byte hex identifier"))
}

impl Generation {
    fn key(&self) -> Key {
        (self.device, self.rank)
    }

    fn reply(self, own: [u8; 16], store: Option<&EngramStore>) -> Result<Value, Refusal> {
        let is_own = self.device == own;
        let mut row = json!({
            "computer": crate::hex16(&self.device),
            "thisComputer": is_own,
            "generation": self.rank,
            // The number alone can mean another backup later.
            "manifestId": crate::hex16(&self.manifest_id),
            "capturedAt": self.captured_at,
            "state": match self.state {
                GenerationState::Retained => "kept",
                GenerationState::Quarantined => "restorable_until",
                GenerationState::Retired | GenerationState::Removing => "removing",
            },
            "deletable": self.blocked == Some(None),
            "deletableReason": match self.blocked {
                Some(blocker) => json!(blocker),
                // Older Workers omit the field. Keep their rows visible without offering deletion.
                None => json!("not_available"),
            },
        });
        if self.state == GenerationState::Quarantined {
            let until = self
                .restorable_until
                .or_else(|| self.quarantined_at.map(quarantine_deadline));
            if let Some(until) = until {
                row["restorableUntil"] = json!(until);
            }
        }
        if let Some(objects) = self.object_count {
            row["objects"] = json!(objects);
        }
        if let Some(bytes) = self.size_bytes {
            row["sizeBytes"] = json!(bytes);
        }
        let mut new_bytes = self.new_bytes;
        if let Some(store) = store.filter(|_| is_own) {
            if let Some((local, trigger)) = store
                .generation_with_trigger(self.rank)
                .map_err(store_error)?
                // A rank can be reused after a wipe. Do not mix in data for a different root.
                .filter(|(local, _)| local.manifest_object_id == self.manifest_id)
            {
                row["stagedBytes"] = json!(local.staged_bytes);
                row["entries"] = json!(local.entry_count);
                if let Some(bytes) = local.uploaded_bytes {
                    row["uploadedBytes"] = json!(bytes);
                }
                new_bytes = new_bytes.or(local.new_bytes);
                if let Some(trigger) = trigger {
                    row["kind"] = json!(trigger.as_str());
                    if let Some(entries) = local.generation_closure_entries {
                        // Index pieces are shared storage, not a browsable entry.
                        row["covers"] = json!(entries
                            .into_keys()
                            .filter(|entry| entry != "(index pieces)")
                            .collect::<Vec<_>>());
                    }
                }
            }
        }
        if let Some(bytes) = new_bytes {
            row["newBytes"] = json!(bytes);
        }
        Ok(row)
    }
}

#[derive(Deserialize)]
pub(super) struct GenerationPage {
    pub(super) rows: Vec<Generation>,
    next: Option<String>,
}

impl GenerationPage {
    pub(super) fn read(
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        after: Option<Key>,
    ) -> Result<Self, Refusal> {
        Self::read_with(after, |after| target.backup_generation_page(ks, after))
    }

    pub(super) fn read_with(
        after: Option<Key>,
        fetch: impl FnOnce(Option<&str>) -> Result<Value, cloud::CloudError>,
    ) -> Result<Self, Refusal> {
        const SENTENCE: &str = "Cloud restore points could not be read.";
        let failure = || ("cloud_read_error".into(), SENTENCE.into());
        let cursor = after.map(|(device, rank)| generation_key_cursor(&device, rank));
        let response = fetch(cursor.as_deref())
            .map_err(|error| (failure().0, crate::https::read_failure(&error, SENTENCE)))?;
        let page: Self = serde_json::from_value(response).map_err(|_| failure())?;
        let mut prev = after;
        for row in &page.rows {
            let key = row.key();
            if row.rank == 0 || row.rank > i64::MAX as u64 || prev.is_some_and(|p| p >= key) {
                return Err(failure());
            }
            prev = Some(key);
        }
        if page.rows.len() > GENERATIONS_PAGE_ROWS
            || page.next.as_ref().is_some_and(|cursor| {
                decode_generation_cursor(cursor).ok() != page.rows.last().map(Generation::key)
                    || page.rows.is_empty()
            })
        {
            return Err(failure());
        }
        Ok(page)
    }

    /// With a continuation, the last device's range may extend past this page.
    pub(super) fn incomplete_from(&self) -> Option<[u8; 16]> {
        self.next.as_ref()?;
        self.rows.last().map(|row| row.device)
    }

    pub(super) fn continuation(&self) -> Option<Key> {
        self.next.as_ref()?;
        self.rows.last().map(Generation::key)
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct Query {
    account: [u8; 16],
    account_generation: u32,
    computer: Option<[u8; 16]>,
    limit: usize,
}

#[derive(Deserialize, Serialize)]
struct Cursor {
    query: Query,
    after: Key,
}

fn invalid_cursor() -> Refusal {
    (
        "invalid_cursor".into(),
        "The cursor is not valid for this backup list query.".into(),
    )
}

impl Query {
    fn new(params: &Value, ks: &keystore::Keystore) -> Result<Self, Refusal> {
        let invalid = |field: &str, description: &str| {
            ("invalid_request".into(), format!("{field} {description}"))
        };
        let computer = params
            .get("computer")
            .map(|computer| {
                computer
                    .as_str()
                    .and_then(cloud::hex_array)
                    .ok_or_else(|| invalid("computer", "must be a 32-character hex pseudonym."))
            })
            .transpose()?;
        let limit = match params.get("limit") {
            None => 50,
            Some(limit) => limit
                .as_u64()
                .filter(|limit| (1..=100).contains(limit))
                .ok_or_else(|| invalid("limit", "must be an integer from 1 to 100."))?
                as usize,
        };
        Ok(Self {
            account: ks.account_id,
            account_generation: ks.account_generation,
            computer,
            limit,
        })
    }

    fn after(&self, params: &Value) -> Result<Option<Key>, Refusal> {
        let Some(cursor) = params.get("cursor") else {
            // Publication ranks start at 1. Seek to the selected device rather
            // than asking the app to walk earlier devices' history.
            return Ok(self.computer.map(|device| (device, 0)));
        };
        let cursor = cursor
            .as_str()
            .filter(|text| text.len() <= 512)
            .and_then(b64url_decode)
            .and_then(|bytes| serde_json::from_slice::<Cursor>(&bytes).ok())
            .filter(|cursor| {
                cursor.query == *self
                    && (1..=i64::MAX as u64).contains(&cursor.after.1)
                    && self.computer.is_none_or(|device| device == cursor.after.0)
            })
            .ok_or_else(invalid_cursor)?;
        Ok(Some(cursor.after))
    }

    fn reply(
        self,
        page: GenerationPage,
        own: [u8; 16],
        store: Option<&EngramStore>,
    ) -> Result<Value, Refusal> {
        let continuation = page
            .incomplete_from()
            .filter(|device| self.computer.is_none_or(|filter| filter == *device))
            .and_then(|_| page.rows.last().map(Generation::key));
        let mut rows = page
            .rows
            .into_iter()
            .filter(|row| self.computer.is_none_or(|device| row.device == device));
        let mut items = Vec::new();
        let mut last = None;
        for row in rows.by_ref().take(self.limit) {
            last = Some(row.key());
            items.push(row.reply(own, store)?);
        }
        // The Worker page may be larger than the management page. Continue
        // after the last row delivered, rather than skipping the unread tail.
        let next = if rows.next().is_some() {
            last
        } else {
            continuation
        };
        let mut reply = json!({"items": items});
        if let Some(after) = next {
            let cursor = serde_json::to_vec(&Cursor { query: self, after })
                .expect("a cursor contains only fixed-size numbers and identifiers");
            reply["nextCursor"] = json!(b64url_encode(&cursor));
        }
        Ok(reply)
    }
}

impl EngramState {
    pub(crate) fn backup_list(&self, params: &Value) -> Result<Value, Refusal> {
        let ks = self.enrollment_checked()?.ok_or_else(super::not_enrolled)?;
        let query = Query::new(params, &ks)?;
        let after = query.after(params)?;
        let target = self.backup_read_target(params)?;
        let page = GenerationPage::read(&target, &ks, after)
            .map_err(|refusal| self.explain_read_refusal(ks.device_pseudonym, refusal))?;
        query.reply(page, ks.device_pseudonym, self.store.as_ref())
    }

    /// The cloud for a list or a browse, which signs in with its first request.
    pub(super) fn backup_read_target(&self, params: &Value) -> Result<cloud::CloudTarget, Refusal> {
        let target = self
            .cloud_target_for_publish(params)?
            .ok_or_else(super::no_cloud)?;
        if let Some(kf) = &self.keystore {
            crate::enrollment::install_stale_head_resync(&target, kf);
        }
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_names_a_proxy_that_kept_it_from_the_cloud() {
        let read = |text: String| {
            let failure = GenerationPage::read_with(None, |_| Err(cloud::CloudError::Http(text)));
            crate::https::name_local_fault(failure.err().unwrap()).0
        };
        let fault = crate::https::LocalFault::Refused;
        assert_eq!(read(fault.mark("no tunnel")), fault.code());
        assert_eq!(read("reset".into()), "cloud_read_error");
    }

    #[test]
    fn list_row_uses_worker_blocker_independently_of_display_state() {
        for (state, blocked, display_state, deletable) in [
            ("removing", json!("removing"), "removing", false),
            ("retired", Value::Null, "removing", true),
            ("retained", json!("newest"), "kept", false),
            ("quarantined", json!("in_use"), "restorable_until", false),
            ("retained", json!("holds_last_copy"), "kept", false),
        ] {
            let row = serde_json::from_value::<Generation>(json!({
                "device": "11".repeat(16), "rank": 1,
                "manifest_id": "22".repeat(16), "captured_at": 10,
                "state": state, "blocked": blocked,
            }))
            .unwrap()
            .reply([0; 16], None)
            .unwrap();
            assert_eq!(row["state"], display_state, "{state}: {blocked}");
            assert_eq!(row["manifestId"], "22".repeat(16));
            assert_eq!(row["deletable"], deletable, "{state}: {blocked}");
            assert_eq!(
                row.get("deletableReason"),
                Some(&blocked),
                "{state}: {blocked}"
            );
        }
    }

    #[test]
    fn quarantine_deadline_uses_worker_time_only_for_quarantined_rows() {
        let older_worker = json!({
            "device": "11".repeat(16), "rank": 1,
            "manifest_id": "22".repeat(16), "captured_at": 10,
            "state": "quarantined",
            "object_count": 0, "new_bytes": 0,
        });
        let render = |row| {
            serde_json::from_value::<Generation>(row)
                .unwrap()
                .reply([0; 16], None)
                .unwrap()
        };
        let legacy = render(older_worker.clone());
        assert!(legacy.get("restorableUntil").is_none());
        assert_eq!(legacy["deletable"], false);
        assert_eq!(legacy["deletableReason"], "not_available");
        assert!(legacy.get("sizeBytes").is_none());
        let mut worker_row = older_worker;
        worker_row["quarantined_at"] = json!(1_000);
        assert_eq!(render(worker_row.clone())["restorableUntil"], 172_801_000);

        worker_row["restorable_until"] = json!(172_801_123);
        worker_row["size_bytes"] = json!(12_345);
        let quarantined = render(worker_row.clone());
        assert_eq!(quarantined["restorableUntil"], 172_801_123);
        assert_eq!(quarantined["objects"], 0);
        assert_eq!(quarantined["newBytes"], 0);
        assert_eq!(quarantined["sizeBytes"], 12_345);
        let mut retired = worker_row;
        retired["state"] = json!("retired");
        assert!(render(retired).get("restorableUntil").is_none());
    }
}
