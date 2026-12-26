//! Releases this computer owes the hub, and the space they hold until then.

use super::{lifecycle::call, *};
use crate::hub_objects::RELEASE_DEADLINE;

const CLOCK_SLACK: Duration = Duration::from_millis(100);

fn release_calls(access: &FixtureHub) -> usize {
    let calls = access.objects.calls();
    calls.iter().filter(|&&op| op == Operation::Release).count()
}

/// A hub that nothing may ask.
struct NoHub;

#[async_trait::async_trait]
impl HubAccess for NoHub {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        panic!("these rows need no hub")
    }

    async fn receiver_key(&self, _: [u8; 16]) -> Result<[u8; 32], hub_keys::PeerKeyError> {
        panic!("these rows need no key")
    }
}

#[tokio::test]
async fn rows_of_an_older_version_end_without_a_request() {
    let (_dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let cut = crate::hex16(&ID);
    let queue_old_rows = || {
        for (index, held) in [("0", 0), ("1", 1), ("manifest", 0)] {
            db(&descriptor)
                .execute(
                    "INSERT INTO session_hub_outstanding_deletes(cut_id,name,chunk_token,complete,held)
                     VALUES(?1,?2,'1234567890123456789012',1,?3)",
                    rusqlite::params![ID, format!("{cut}/{index}"), held],
                )
                .unwrap();
        }
    };
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    queue_old_rows();
    let mut changed = false;
    release_objects_observed(store, &NoHub, &mut changed)
        .await
        .unwrap();
    assert!(changed);
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 1, "held row");
    store.recover_hub_source_uploads().unwrap();
    release_objects(store, &NoHub).await.unwrap();
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);

    // They also end while the hub answers nothing about newer files.
    let access = FixtureHub::default();
    let next = [5; 16];
    seal(&state, next, &[]).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    call(&state, "cut.abort", next).unwrap();
    queue_old_rows();
    store.recover_hub_source_uploads().unwrap();
    access
        .objects
        .inject(Operation::Release, Fault::Fail(HubError::Unavailable));
    assert!(release_objects(store, &access).await.is_err());
    assert_eq!(owed_objects(store).len(), 1);
}

#[tokio::test]
async fn an_invalid_release_ends_its_row_and_not_the_pass() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    call(&state, "cut.abort", ID).unwrap();
    let refused = owed_objects(store).remove(0);
    access.objects.refuse_release(refused.clone());
    release_objects(store, &access).await.unwrap();
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
    assert_eq!(release_calls(&access), 2);
    assert!(access.objects.has_chunks(&refused));
}

#[tokio::test(start_paused = true)]
async fn hundreds_of_releases_against_a_silent_hub_cost_one_deadline_per_pass() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let items: Vec<_> = (0..300u128)
        .map(|session| append_to(store, session.to_le_bytes(), A, b"a"))
        .collect();
    seal(&state, ID, &items).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    call(&state, "cut.abort", ID).unwrap();
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 301);

    access.objects.set_silent_releases(true);
    for pass in 1..=2 {
        let started = tokio::time::Instant::now();
        assert!(release_objects(store, &access).await.is_err());
        let waited = started.elapsed();
        assert!(
            (RELEASE_DEADLINE..RELEASE_DEADLINE + CLOCK_SLACK).contains(&waited),
            "{waited:?}"
        );
        assert_eq!(release_calls(&access), pass * MAX_PENDING_RELEASES);
        assert_eq!(store.hub_outstanding_delete_count().unwrap(), 301);
    }

    access.objects.set_silent_releases(false);
    release_objects(store, &access).await.unwrap();
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
    assert!(access.objects.is_empty());
}

/// What an upload leaves behind when a history read fails in the middle, on a
/// hub that has no room for a second copy.
async fn leave_partial_copy(state: &EngramState, access: &FixtureHub) {
    let store = state.store.as_ref().unwrap();
    seal(state, ID, &[append(store, A, b"abc")]).unwrap();
    let interruption = UploadStop::Retry {
        step: "source read",
        cause: "injected".into(),
    };
    let frames = stream::iter([Ok(vec![9; 100_000]), Err(interruption)]);
    let partial = crate::hub_objects::tests::object(9);
    let result = write_object(store, &access.objects, ID, partial, frames).await;
    assert!(matches!(result, Err(UploadStop::Retry { .. })));
    store
        .reset_hub_source_upload(ID, "source read", Duration::ZERO)
        .unwrap();
    access.objects.set_max_bytes(101_000);
}

fn space_checks(access: &FixtureHub) -> usize {
    let calls = access.objects.calls();
    calls
        .iter()
        .filter(|&&op| op == Operation::StreamInfo)
        .count()
}

#[tokio::test(start_paused = true)]
async fn an_upload_waits_for_the_space_of_its_own_released_files() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    leave_partial_copy(&state, &access).await;

    let mut driver = Driver::default();
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "pending");
    assert_eq!(status["upload"]["detail"], "stream capacity");
    assert!(status.get("failure").is_none());
    assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));

    release_objects(store, &access).await.unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "sealed");
    assert_eq!(
        access.objects.published(),
        sealed_objects(ID, &status, 1),
        "nothing of the first attempt is left"
    );
}

#[tokio::test(start_paused = true)]
async fn an_upload_fails_after_a_minute_when_its_released_files_stay() {
    for asks_again in [false, true] {
        let (_dir, _, state) = setup();
        let store = state.store.as_ref().unwrap();
        let access = FixtureHub::default();
        access.objects.set_silent_releases(true);
        leave_partial_copy(&state, &access).await;
        // Interruptions before this one use up none of the minute.
        for _ in 0..10 {
            state.hub_cuts.upload_retries.lock().unwrap().defer(ID);
        }
        tokio::time::advance(Duration::from_secs(5 * 60)).await;

        let mut driver = Driver::default();
        for (attempt, seconds) in [1, 2, 4, 8, 16, 32].into_iter().enumerate() {
            driver
                .uploads(store, &access, &state.hub_cuts)
                .await
                .unwrap();
            assert_eq!(space_checks(&access), attempt + 1);
            assert_eq!(source_status(store, ID).unwrap()["state"], "pending");
            assert!(release_objects(store, &access).await.is_err());
            let waited = RELEASE_DEADLINE;
            if seconds == 32 && asks_again {
                // Asking for the same move again skips the wait. It does not
                // start another minute.
                assert_eq!(
                    seal(&state, ID, &[append_item(b"abc")]).unwrap()["state"],
                    "pending"
                );
                continue;
            }
            if let Some(rest) = Duration::from_secs(seconds).checked_sub(waited) {
                tokio::time::advance(rest - CLOCK_SLACK).await;
                driver
                    .uploads(store, &access, &state.hub_cuts)
                    .await
                    .unwrap();
                assert_eq!(space_checks(&access), attempt + 1, "after {seconds} s");
                tokio::time::advance(CLOCK_SLACK).await;
            }
        }
        driver
            .uploads(store, &access, &state.hub_cuts)
            .await
            .unwrap();
        let status = source_status(store, ID).unwrap();
        assert_eq!(status["state"], "failed");
        assert_eq!(
            status["failure"],
            json!({"code":"cut_store_full","detail":"stream capacity"})
        );
        assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    }
}

fn append_item(bytes: &[u8]) -> CutItem {
    CutItem {
        session_ref: SESSION,
        stream: A.into(),
        end_offset: bytes.len() as u64,
        digest: Sha256::digest(bytes).into(),
    }
}
