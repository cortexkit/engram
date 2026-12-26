//! Uploads that lose the hub: they go on by themselves, and end after a day.

use super::{lifecycle::call, *};
use crate::hub_cut_jobs::upload_retry::MAX_HUB_SILENCE;

const HOUR: Duration = Duration::from_secs(60 * 60);

fn lose_hub_at(access: &FixtureHub, operation: Operation) {
    let fault = Fault::Fail(HubError::Unavailable);
    access.objects.inject(operation, fault);
}

#[tokio::test(start_paused = true)]
async fn an_upload_that_loses_the_hub_starts_again_with_new_files() {
    for (operation, step, files) in [
        (Operation::StreamInfo, "stream info", 0),
        (Operation::Chunk, "object write", 1),
        (Operation::Meta, "object write", 1),
    ] {
        let (_dir, _, state) = setup();
        let store = state.store.as_ref().unwrap();
        let access = FixtureHub::default();
        let mut driver = Driver::default();
        seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
        lose_hub_at(&access, operation);
        for _ in 0..2 {
            // The second pass comes before the pause is over.
            driver
                .uploads(store, &access, &state.hub_cuts)
                .await
                .unwrap();
            assert_eq!(
                call(&state, "cut.status", ID).unwrap(),
                json!({"state":"pending","handoff":{"state":"not_started"},"upload":{"state":"queued","objects":0,"objectCount":2,"bytes":0,"detail":step}}),
                "{operation:?}"
            );
        }
        assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));
        let left = owed_objects(store);
        assert_eq!(left.len(), files, "{operation:?}");

        tokio::time::advance(Duration::from_secs(1)).await;
        driver
            .uploads(store, &access, &state.hub_cuts)
            .await
            .unwrap();
        let status = call(&state, "cut.status", ID).unwrap();
        assert_eq!(status["state"], "sealed", "{status}");
        let sent = sealed_objects(ID, &status, 1);
        assert!(left.iter().all(|file| !sent.contains(file)));
        assert_eq!(access.objects.published(), sent);
        release_objects(store, &access).await.unwrap();
        assert!(left.iter().all(|file| !access.objects.has_chunks(file)));
        assert!(sent.iter().all(|file| access.objects.has_chunks(file)));
    }
}

#[tokio::test(start_paused = true)]
async fn an_abort_while_an_upload_waits_for_the_hub_works_at_once() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let mut driver = Driver::default();
    let items = [append(store, A, b"abc")];
    seal(&state, ID, &items).unwrap();
    lose_hub_at(&access, Operation::Meta);
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert_eq!(
        call(&state, "cut.abort", ID).unwrap(),
        json!({"outcome":"aborted","reservationDropped":true})
    );
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    assert_eq!(owed_objects(store).len(), 1);
    release_objects(store, &access).await.unwrap();
    assert!(access.objects.is_empty());

    let calls = access.objects.calls();
    tokio::time::advance(HOUR).await;
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert_eq!(access.objects.calls(), calls, "nothing is sent again");
    let next = [0x55; 16];
    seal(&state, next, &items).unwrap();
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert_eq!(call(&state, "cut.status", next).unwrap()["state"], "sealed");
}

#[tokio::test]
async fn what_cannot_pass_ends_the_upload_at_once() {
    for (error, code) in [
        (HubError::NotGranted, "hub_not_granted"),
        (HubError::MessageTooLarge, "hub_message_too_large"),
        (HubError::StorageRefused, "cut_store_full"),
    ] {
        let (_dir, _, state) = setup();
        let store = state.store.as_ref().unwrap();
        let access = FixtureHub::default();
        seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
        access.objects.inject(Operation::Chunk, Fault::Fail(error));
        Driver::default().tick(store, &access).await.unwrap();
        let status = source_status(store, ID).unwrap();
        assert_eq!(
            status["failure"],
            json!({"code":code,"detail":"object write"})
        );
    }
}

/// Lets an upload meet a hub that doesn't answer until `time` has passed or the
/// upload has failed. Returns the time that has passed.
async fn stay_silent(
    state: &EngramState,
    access: &FixtureHub,
    driver: &mut Driver,
    time: Duration,
) -> Duration {
    let store = state.store.as_ref().unwrap();
    let began = tokio::time::Instant::now();
    while began.elapsed() < time {
        lose_hub_at(access, Operation::StreamInfo);
        driver
            .uploads(store, access, &state.hub_cuts)
            .await
            .unwrap();
        if !store.hub_source_upload_pending(ID).unwrap() {
            break;
        }
        let pause = state.hub_cuts.upload_retries.lock().unwrap().until_next();
        tokio::time::advance(pause.unwrap()).await;
    }
    began.elapsed()
}

fn assert_ended_by_silence(state: &EngramState) {
    let status = call(state, "cut.status", ID).unwrap();
    assert_eq!(status["state"], "failed", "{status}");
    assert_eq!(
        status["failure"],
        json!({"code":"hub_unavailable","detail":"stream info"})
    );
}

#[tokio::test(start_paused = true)]
async fn a_hub_that_stays_silent_for_a_day_ends_the_upload_also_across_a_restart() {
    let (_dir, descriptor, state) = setup();
    let access = FixtureHub::default();
    let item = append(state.store.as_ref().unwrap(), A, b"abc");
    seal(&state, ID, &[item]).unwrap();
    let before = stay_silent(&state, &access, &mut Driver::default(), 12 * HOUR).await;
    let status = call(&state, "cut.status", ID).unwrap();
    assert_eq!(status["state"], "pending", "{status}");
    drop(state);

    // The hub couldn't answer while Engram didn't run.
    tokio::time::advance(30 * HOUR).await;
    let state = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    let store = state.store.as_ref().unwrap();
    store.recover_hub_source_uploads().unwrap();
    assert_eq!(call(&state, "cut.status", ID).unwrap(), status);
    let after = stay_silent(&state, &access, &mut Driver::default(), 24 * HOUR).await;
    assert_ended_by_silence(&state);
    let silent = before + after;
    // The pause that the restart cut short is not counted.
    let slack = Duration::from_secs(15 * 60);
    assert!(
        (MAX_HUB_SILENCE..MAX_HUB_SILENCE + slack).contains(&silent),
        "{silent:?}"
    );
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_answer_starts_the_day_again_and_sleep_is_not_silence() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let mut driver = Driver::default();
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    stay_silent(&state, &access, &mut driver, 23 * HOUR).await;
    // The hub takes the chunk, and the link is lost before the next message.
    lose_hub_at(&access, Operation::Meta);
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert!(!owed_objects(store).is_empty(), "the hub answered");

    // On Windows, the clock goes on while the computer sleeps.
    tokio::time::advance(100 * HOUR).await;
    stay_silent(&state, &access, &mut driver, 23 * HOUR).await;
    let status = call(&state, "cut.status", ID).unwrap();
    assert_eq!(status["state"], "pending", "{status}");
    stay_silent(&state, &access, &mut driver, 2 * HOUR).await;
    assert_ended_by_silence(&state);
}
