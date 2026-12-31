//! Durable fragment deletions follow the personal hub, not cloud backup.

use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};

use async_nats::jetstream::{
    self, kv,
    message::StreamMessage,
    stream::{LastRawMessageErrorKind, Stream},
};
use cortexkit_bus_client::{
    BucketItem, ConnectionState, CreateOutcome, Error, HubClient, HubUnavailableReason,
};
use cortexkit_bus_naming::federation::{BoxId, ENGRAM_DELETIONS_BUCKET, ENGRAM_DELETIONS_STREAM};
use engram_store::EngramStore;
use futures_util::{stream, StreamExt, TryStreamExt};
use tokio::sync::{watch, Notify};

use crate::{backup_join::ports::fragment_boxes, EngramState};

const MARKER: &[u8] = b"";
const DEADLINE: Duration = Duration::from_secs(2);
const FIRST_PAUSE: Duration = Duration::from_millis(250);
const MAX_PAUSE: Duration = Duration::from_secs(60);
const SNAPSHOT_BATCH: usize = 128;
type Key = [u8; 32];

#[cfg(test)]
mod fragment_hub_tests;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Decision {
    Allowed,
    Deleted,
    Unknown,
}

#[derive(Default)]
pub(crate) struct Runtime {
    ready: watch::Sender<Option<Ready>>,
    wake: Notify,
    #[cfg(test)]
    override_check: std::sync::Mutex<Option<TestHub>>,
    #[cfg(test)]
    seed_counts: std::sync::Mutex<SeedCounts>,
}

#[derive(Default)]
struct SeedCounts {
    attempts: usize,
    imported: usize,
    import_batches: usize,
    cleared: usize,
    #[cfg(test)]
    hub_saved: bool,
}

#[derive(Clone)]
struct Ready {
    hub: Arc<HubClient>,
    generation: u64,
    bucket_birth: i128,
}

impl Ready {
    fn current(&self) -> bool {
        let changes = self.hub.connection_changes();
        *changes.borrow() == self.generation
            && matches!(
                *self.hub.connection_state().borrow(),
                ConnectionState::Connected
            )
    }
}

async fn connect(path: &Path) -> Result<HubClient, Error> {
    let consumer = crate::hub_keys::connect_claimed(path)
        .await
        .map_err(|_| Error::Reply("daemon unavailable"))?;
    HubClient::connect(consumer, crate::hub_objects::nats::bus_client_options()?).await
}

fn delete_name(key: Key) -> String {
    format!("d.{}", crate::hex_bytes(&key))
}
fn seed_name(id: &BoxId) -> String {
    format!("s.{id}")
}

impl Runtime {
    pub(crate) fn has_work(&self) {
        self.wake.notify_one();
    }

    fn did_seed(&self, counts: SeedCounts, hub_saved: bool) {
        #[cfg(test)]
        {
            *self.seed_counts.lock().unwrap() = SeedCounts {
                hub_saved,
                ..counts
            };
        }
        #[cfg(not(test))]
        let _ = (counts, hub_saved);
    }

    pub(crate) async fn check(
        &self,
        store: &EngramStore,
        path: &Path,
        keys: &[Key],
    ) -> Vec<Decision> {
        let mut results = Vec::with_capacity(keys.len());
        let mut unknown = Vec::new();
        for (index, key) in keys.iter().copied().enumerate() {
            results.push(match store.knows_fragment_deletion(key) {
                Ok(true) => Decision::Deleted,
                Ok(false) => {
                    unknown.push((index, key));
                    Decision::Unknown
                }
                Err(_) => Decision::Unknown,
            });
        }
        if unknown.is_empty() {
            return results;
        }
        let ready = self.ready.borrow().clone();
        #[cfg(test)]
        let test = self.override_check.lock().unwrap().clone();
        let mut checked = results.clone();
        let remote = async {
            #[cfg(test)]
            if let Some(test) = test {
                return test.check(store, &unknown, &mut checked).await;
            }
            let roster = fragment_boxes(path, store).await;
            if roster.as_ref().is_some_and(|roster| roster.alone) {
                for (index, _) in &unknown {
                    checked[*index] = Decision::Allowed;
                }
                return Some(());
            }
            let Some(ready) = ready.filter(Ready::current) else {
                self.has_work();
                return Some(());
            };
            let own = ready.hub.box_id()?;
            let boxes = roster.and_then(|roster| roster.boxes);
            // All KV operations for this answer use this one NATS connection.
            let js = ready.hub.jetstream().ok()?;
            check_bucket(
                &js,
                ready.bucket_birth,
                &own,
                boxes.as_ref(),
                store,
                &unknown,
                &mut checked,
            )
            .await?;
            ready.current().then_some(())
        };
        if matches!(tokio::time::timeout(DEADLINE, remote).await, Ok(Some(()))) {
            results = checked;
        }
        // A watch or a local deletion can commit while the network check runs.
        for (index, key) in unknown {
            match store.knows_fragment_deletion(key) {
                Ok(true) => results[index] = Decision::Deleted,
                Ok(false) => (),
                Err(_) => results[index] = Decision::Unknown,
            }
        }
        results
    }
}

async fn bucket(js: &jetstream::Context) -> Option<(kv::Store, i128, bool)> {
    let kv = js.get_key_value(ENGRAM_DELETIONS_BUCKET).await.ok()?;
    let info = kv.status().await.ok()?.info;
    // Nothing in this bucket can legitimately expire, be overwritten or be
    // deleted. Detect missing revisions even before the watch gets to them.
    let intact = info.state.messages == info.state.last_sequence;
    Some((kv, info.created.unix_timestamp_nanos(), intact))
}

async fn leader_entry(stream: &Stream<()>, key: String) -> Option<Option<StreamMessage>> {
    // KV's direct get can answer from a replica that has not seen a deletion
    // yet. Only the stream leader can establish that a key is absent.
    let subject = format!("$KV.{ENGRAM_DELETIONS_BUCKET}.{key}");
    match stream.get_last_raw_message_by_subject(&subject).await {
        Ok(entry) => Some(Some(entry)),
        Err(error) if error.kind() == LastRawMessageErrorKind::NoMessageFound => Some(None),
        Err(_) => None,
    }
}

async fn check_bucket(
    js: &jetstream::Context,
    birth: i128,
    own: &BoxId,
    boxes: Option<&BTreeSet<BoxId>>,
    store: &EngramStore,
    unknown: &[(usize, Key)],
    results: &mut [Decision],
) -> Option<()> {
    let (_, found, intact) = bucket(js).await?;
    if found != birth || !intact {
        return None;
    }
    let leader = js.get_stream_no_info(ENGRAM_DELETIONS_STREAM).await.ok()?;
    let leader = &leader;
    let all_seeded = if let Some(boxes) = boxes.filter(|boxes| boxes.contains(own)) {
        let names = boxes.iter().map(seed_name).collect::<Vec<_>>();
        stream::iter(names.into_iter().map(|name| async move {
            leader_entry(leader, name)
                .await
                .flatten()
                .is_some_and(|entry| is_seed_marker(&entry))
        }))
        .buffer_unordered(8)
        .all(std::future::ready)
        .await
    } else {
        false
    };
    let mut replies = stream::iter(unknown.iter().copied().map(|(index, key)| async move {
        (index, key, leader_entry(leader, delete_name(key)).await)
    }))
    .buffer_unordered(8);
    while let Some((index, key, reply)) = replies.next().await {
        results[index] = match reply {
            Some(Some(_)) => {
                store.remember_fragment_deletion(key).ok()?;
                Decision::Deleted
            }
            Some(None) if all_seeded => Decision::Allowed,
            _ => Decision::Unknown,
        };
    }
    let (_, found, intact) = bucket(js).await?;
    (found == birth && intact).then_some(())
}

fn is_seed_marker(entry: &StreamMessage) -> bool {
    entry.payload.as_ref() == MARKER
        && entry
            .headers
            .get("KV-Operation")
            .is_none_or(|value| value.as_str() == "PUT")
}

pub(crate) async fn run(state: Arc<EngramState>) {
    let Some(store) = state.store.as_ref() else {
        return;
    };
    let lane = &state.fragment_deletions;
    let path = &state.connection_file_path;
    let mut pause = FIRST_PAUSE;
    loop {
        let session = match connect(path).await {
            Ok(hub) => {
                // Learn the box ids of today's computers while they are listed
                // with one: a removed computer's row has only its fingerprint.
                let _ = tokio::time::timeout(DEADLINE, fragment_boxes(path, store)).await;
                live_watch(store, lane, Arc::new(hub)).await
            }
            Err(Error::HubUnavailable(HubUnavailableReason::NotSetUp) | Error::HubNotGranted) => {
                // In the absence of a hub there is no connection to keep
                // alive. A later fragment read can check again.
                lane.wake.notified().await;
                pause = FIRST_PAUSE;
                continue;
            }
            Err(_) => None,
        };
        let was_ready = lane.ready.send_replace(None).is_some();
        if session.is_some() || was_ready {
            pause = FIRST_PAUSE;
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(MAX_PAUSE);
    }
}

async fn live_watch(store: &EngramStore, lane: &Runtime, hub: Arc<HubClient>) -> Option<()> {
    let mut changes = hub.connection_changes();
    let mut state = hub.connection_state();
    let generation = *changes.borrow_and_update();
    let id = hub.hub()?;
    let own = hub.box_id()?;
    let js = hub.jetstream().ok()?;
    let (_, bucket_birth, intact) = bucket(&js).await?;
    if !intact {
        return None;
    }
    let ready = Ready {
        hub: Arc::clone(&hub),
        generation,
        bucket_birth,
    };
    let result = async {
        let mut watch = hub
            .watch_bucket(ENGRAM_DELETIONS_BUCKET)
            .await
            .ok()?
            .report_missing();
        let marker = seed_name(&own);
        let snapshot = snapshot(&mut watch, &marker).await?;
        let mut revision = snapshot.revision;
        let mut counts = SeedCounts::default();
        let mut seen = snapshot.keys;
        import_snapshot(store, &seen, &mut counts)?;
        reconcile_keys(store, &ready, &mut seen, false, &mut counts).await?;
        // A deletion made during the full scan can sort before its cursor.
        reconcile_keys(store, &ready, &mut seen, true, &mut counts).await?;
        drop(seen);
        if !snapshot.has_marker {
            let (kv, found, intact) = bucket(&js).await?;
            if !ready.current() || found != bucket_birth || !intact {
                return None;
            }
            counts.attempts += 1;
            create_marker(&kv, &js, marker).await?;
        }
        let (_, found, intact) = bucket(&js).await?;
        if !ready.current() || found != bucket_birth || !intact {
            return None;
        }
        let hub_saved = store.set_fragment_seeded_hub(Some(id.id())).ok()?;
        lane.did_seed(counts, hub_saved);
        lane.ready.send_replace(Some(ready.clone()));
        loop {
            tokio::select! {
                ev = watch.next() => match ev {
                    Ok(BucketItem::Put { key, revision: next, .. }) => {
                        if let Some(key) = parse_delete_name(&key) {
                            store.remember_fragment_deletion(key).ok()?;
                        }
                        if next != revision + 1 { return None; }
                        revision = next;
                    }
                    Ok(BucketItem::CaughtUp) => continue,
                    Ok(BucketItem::Delete { key, .. }) => {
                        if let Some(key) = parse_delete_name(&key) {
                            store.remember_fragment_deletion(key).ok()?;
                        }
                        return None;
                    }
                    Err(Error::BucketReset { .. }) | Ok(BucketItem::Missing) => return None,
                    _ => return None,
                },
                () = lane.wake.notified() => {
                    reconcile_keys(store, &ready, &mut BTreeSet::new(), true, &mut SeedCounts::default()).await?;
                },
            }
        }
    };
    tokio::select! {
        out = result => out,
        _ = changes.changed() => Some(()),
        _ = state.changed() => None,
    }
}

fn parse_delete_name(name: &str) -> Option<Key> {
    engram_core::wire_hex::decode::<32>(name.strip_prefix("d.")?)
}

#[derive(Default)]
struct SeedSnapshot {
    keys: BTreeSet<Key>,
    revision: u64,
    has_marker: bool,
}

async fn snapshot(
    watch: &mut cortexkit_bus_client::BucketWatch,
    marker: &str,
) -> Option<SeedSnapshot> {
    let mut snapshot = SeedSnapshot::default();
    loop {
        match watch.next().await {
            Ok(BucketItem::Put {
                key,
                revision,
                value,
                ..
            }) if revision == snapshot.revision + 1 => {
                snapshot.revision = revision;
                if key == marker {
                    snapshot.has_marker = value.as_ref() == MARKER;
                }
                if let Some(key) = parse_delete_name(&key) {
                    snapshot.keys.insert(key);
                }
            }
            Ok(BucketItem::CaughtUp) => return Some(snapshot),
            _ => return None,
        }
    }
}

fn import_snapshot(
    store: &EngramStore,
    keys: &BTreeSet<Key>,
    counts: &mut SeedCounts,
) -> Option<()> {
    let mut batch = Vec::with_capacity(SNAPSHOT_BATCH);
    let mut save = |batch: &[Key]| {
        let added = store.remember_fragment_deletions(batch).ok()?;
        counts.imported += added;
        counts.import_batches += usize::from(added != 0);
        Some(())
    };
    for key in keys {
        batch.push(*key);
        if batch.len() == SNAPSHOT_BATCH {
            save(&batch)?;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        save(&batch)?;
    }
    Some(())
}

async fn reconcile_keys(
    store: &EngramStore,
    ready: &Ready,
    seen: &mut BTreeSet<Key>,
    owed_only: bool,
    counts: &mut SeedCounts,
) -> Option<()> {
    let bucket_api = ready.hub.bucket(ENGRAM_DELETIONS_BUCKET);
    let mut after = None;
    loop {
        let keys = store.fragment_deletion_keys(owed_only, after).ok()?;
        let Some(last) = keys.last().copied() else {
            break;
        };
        if !ready.current() {
            return None;
        }
        let missing: Vec<_> = keys
            .iter()
            .copied()
            .filter(|key| !seen.contains(key))
            .collect();
        counts.attempts += missing.len();
        let bucket_api = &bucket_api;
        let sent: Vec<_> = stream::iter(missing.into_iter().map(|key| async move {
            matches!(
                bucket_api.create_or_same(&delete_name(key), MARKER).await,
                Ok(CreateOutcome::Created { .. } | CreateOutcome::AlreadyPresent { .. })
            )
            .then_some(key)
            .ok_or(())
        }))
        .buffer_unordered(16)
        .try_collect()
        .await
        .ok()?;
        if !ready.current() {
            return None;
        }
        seen.extend(sent);
        counts.cleared += store.fragment_deletions_written(&keys).ok()?;
        after = Some(last);
    }
    Some(())
}

async fn create_marker(kv: &kv::Store, js: &jetstream::Context, name: String) -> Option<()> {
    // Revision zero means create only. Confirm the marker on the leader,
    // including the case where this computer already seeded this bucket.
    let _ = kv.update(&name, MARKER.into(), 0).await;
    let leader = js.get_stream_no_info(ENGRAM_DELETIONS_STREAM).await.ok()?;
    let entry = leader_entry(&leader, name).await??;
    is_seed_marker(&entry).then_some(())
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) enum TestHub {
    Alone,
    Unknown,
    Direct {
        js: Arc<jetstream::Context>,
        birth: i128,
        own: BoxId,
        boxes: BTreeSet<BoxId>,
    },
}

#[cfg(test)]
impl TestHub {
    async fn check(
        &self,
        store: &EngramStore,
        keys: &[(usize, Key)],
        results: &mut [Decision],
    ) -> Option<()> {
        match self {
            Self::Alone => {
                for (index, _) in keys {
                    results[*index] = Decision::Allowed;
                }
                Some(())
            }
            Self::Unknown => Some(()),
            Self::Direct {
                js,
                birth,
                own,
                boxes,
            } => check_bucket(js, *birth, own, Some(boxes), store, keys, results).await,
        }
    }
}

#[cfg(test)]
impl Runtime {
    pub(crate) fn set_test_hub(&self, hub: TestHub) {
        *self.override_check.lock().unwrap() = Some(hub);
    }
}

#[cfg(test)]
#[tokio::test]
async fn fragment_former_hub_is_not_required_for_a_confirmed_standalone_computer() {
    use crate::backup_join::ports::computers_test_transport::Computers;
    use serde_json::json;

    let (_dir, state) = crate::session_door::tests::local_fixture();
    let store = state.store.as_ref().unwrap();
    store.set_fragment_seeded_hub(Some("old-hub")).unwrap();
    let computers = Computers::install();
    let scope = [4; 16];
    let deleted = engram_store::fragments::deletion_key("harness", scope, "one");
    let untouched = engram_store::fragments::deletion_key("harness", scope, "two");
    store
        .delete_fragment_lifetime("harness", scope, "one")
        .unwrap();
    let keys = [deleted, untouched];
    let own = json!({"fingerprint":"one","machine_id":"01".repeat(16)});
    computers.answer(json!({"self":own,"computers":[],"removed":[]}));
    assert_eq!(
        state
            .fragment_deletions
            .check(store, &state.connection_file_path, &keys)
            .await,
        [Decision::Deleted, Decision::Allowed]
    );
    for (same_account, expected) in [
        (json!(false), Decision::Allowed),
        (json!(true), Decision::Unknown),
        (json!(null), Decision::Unknown),
    ] {
        let other = json!({"fingerprint":"two","same_account":same_account});
        computers.answer(json!({"self":own,"computers":[other],"removed":[]}));
        assert_eq!(
            state
                .fragment_deletions
                .check(store, &state.connection_file_path, &keys)
                .await,
            [Decision::Deleted, expected]
        );
    }
    computers.answer(json!({"self":own,"computers":[],"removed":[{"fingerprint":"two"}]}));
    assert_eq!(
        state
            .fragment_deletions
            .check(store, &state.connection_file_path, &keys)
            .await,
        [Decision::Deleted, Decision::Unknown]
    );
    computers.answer(json!({"self":own,"computers":[]}));
    assert_eq!(
        state
            .fragment_deletions
            .check(store, &state.connection_file_path, &keys)
            .await,
        [Decision::Deleted, Decision::Unknown]
    );
    assert_eq!(computers.calls(), 6);
}
