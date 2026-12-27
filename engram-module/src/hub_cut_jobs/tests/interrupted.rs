//! Uploads that lose the hub: they go on by themselves until somebody aborts
//! them.

use super::{lifecycle::call, *};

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
                json!({"state":"pending","handoff":{"state":"not_started"},"upload":{"state":"queued","objects":0,"objectCount":2,"bytes":0,"code":"hub_unavailable","detail":step}}),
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

/// Lets an upload meet a hub that doesn't answer until `time` has passed.
async fn stay_silent(state: &EngramState, access: &FixtureHub, time: Duration) {
    let store = state.store.as_ref().unwrap();
    let mut driver = Driver::default();
    let began = tokio::time::Instant::now();
    while began.elapsed() < time {
        lose_hub_at(access, Operation::StreamInfo);
        driver
            .uploads(store, access, &state.hub_cuts)
            .await
            .unwrap();
        assert!(store.hub_source_upload_pending(ID).unwrap());
        let pause = state.hub_cuts.upload_retries.lock().unwrap().until_next();
        let pause = pause.unwrap();
        assert!(pause <= Duration::from_secs(5 * 60), "{pause:?}");
        tokio::time::advance(pause).await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_upload_waits_for_a_silent_hub_without_an_end_also_across_a_restart() {
    let (_dir, descriptor, state) = setup();
    let access = FixtureHub::default();
    let item = append(state.store.as_ref().unwrap(), A, b"abc");
    seal(&state, ID, &[item]).unwrap();
    stay_silent(&state, &access, 36 * HOUR).await;
    let status = call(&state, "cut.status", ID).unwrap();
    assert_eq!(status["state"], "pending", "{status}");
    assert_eq!(status["upload"]["code"], "hub_unavailable", "{status}");
    drop(state);

    let state = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    let store = state.store.as_ref().unwrap();
    store.recover_hub_source_uploads().unwrap();
    assert_eq!(call(&state, "cut.status", ID).unwrap(), status);
    stay_silent(&state, &access, 36 * HOUR).await;
    assert_eq!(call(&state, "cut.status", ID).unwrap(), status);
    assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));

    Driver::default()
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert_eq!(call(&state, "cut.status", ID).unwrap()["state"], "sealed");
}
