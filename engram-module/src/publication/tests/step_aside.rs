use crate::test_support::*;
use crate::*;
use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault, RecordingProxy};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

fn object_uploads(requests: &[ProxiedRequest]) -> BTreeMap<&str, usize> {
    let mut uploads = BTreeMap::new();
    for request in requests {
        if request.method == "PUT" && request.path.starts_with("/o/") {
            *uploads.entry(request.path.as_str()).or_default() += 1;
        }
    }
    uploads
}

/// The upload of a first backup can take days. Somebody who deleted a folder
/// can't wait for it, and the upload must not lose what it has done.
#[test]
fn a_restore_during_an_upload_works_and_the_upload_goes_on_where_it_stopped() {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0xea; 16]) else {
        return;
    };
    let state = Arc::new(state);
    let first = state.backup_run_management(&params).unwrap();
    assert_eq!(first["published"], true);
    let source = path.join("upload-source/tree");
    let earlier = std::fs::read(source.join("data.bin")).unwrap();
    let mut large = Vec::new();
    for block in 0..750_000u32 {
        large.extend_from_slice(blake3::hash(&block.to_le_bytes()).as_bytes());
    }
    std::fs::write(source.join("large.bin"), large).unwrap();

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    proxy.set_fault(Some(Box::new(|request| {
        (request.method == "PUT" && request.path.starts_with("/o/"))
            .then_some(ProxyFault::DelayResponse(Duration::from_millis(300)))
    })));
    params["workerUrl"] = json!(proxy.url());
    let upload = {
        let (state, params) = (Arc::clone(&state), params.clone());
        bind_operator(&state, 9, 3);
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let request = Frame::build(
                    FrameType::Request,
                    control_flags(),
                    9,
                    3,
                    43,
                    serde_json::to_vec(&json!({"method": BACKUP_RUN_OP, "params": params}))
                        .unwrap(),
                )
                .unwrap();
                let (tx, mut rx) = mpsc::channel(1);
                handle_frame(request, &tx, &state).await.unwrap();
                let reply = rx.recv().await.unwrap();
                assert_eq!(reply.header.ty, FrameType::Response);
                serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["result"].clone()
            })
        })
    };
    let mut requests = Vec::new();
    while object_uploads(&requests).len() < 3 {
        assert!(!upload.is_finished(), "the upload ended before the restore");
        requests.extend(proxy.take_requests());
        std::thread::sleep(Duration::from_millis(10));
    }

    let target = path.join("restored");
    let mut restore = params.clone();
    restore["generation"] = first["generation"].clone();
    restore["targetRoot"] = json!(target);
    let asked = Instant::now();
    state
        .restore_run(&restore)
        .expect("a restore must not wait for the end of an upload");
    assert_eq!(
        std::fs::read(target.join("configs_tree/data.bin")).unwrap(),
        earlier
    );

    let reply = upload.join().unwrap();
    // On a slow computer, the objects on their way don't all arrive within the
    // time that they get. Each lane then sends its one again later.
    let cut_off = if asked.elapsed() < Duration::from_secs(3) {
        0
    } else {
        8
    };
    assert_eq!(reply["published"], false);
    assert_eq!(reply["uploadSteppedAside"], true);
    assert_eq!(
        reply["causes"],
        json!([{"code":"upload_yielded","group":"wait"}])
    );
    requests.extend(proxy.take_requests());
    let before = object_uploads(&requests).len();
    let snapshot = state.health_cache.read().unwrap().clone();
    assert_eq!(snapshot.last_publish_failure, None, "it is no failure");
    let history = state.backup_history(&json!({"limit": 1})).unwrap();
    assert_eq!(history["items"][0]["outcome"], "staged");
    assert_eq!(history["items"][0]["code"], "upload_stepped_aside");

    let uploaded = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(drain_staged_backlog(Arc::clone(&state), params));
    assert!(uploaded, "the scheduler finishes the upload");
    requests.extend(proxy.take_requests());
    let uploads = object_uploads(&requests);
    assert!(uploads.len() > before, "it stopped before the end");
    let sent_again = uploads.values().map(|&times| times - 1).sum::<usize>();
    assert!(
        sent_again <= cut_off,
        "{sent_again} objects were sent again: {uploads:?}"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
