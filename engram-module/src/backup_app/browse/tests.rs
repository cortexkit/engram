use super::super::list_computers_tests::assert_page_sql_rows;
use super::*;
use crate::management::{dispatch_management_op, BACKUP_BROWSE_OP};
use crate::test_support::{
    add_small_repo_for_pieced_two_gen, kdf, pieced_root_rows, upload_retry_fixture,
};
use engram_worker_harness::{proxy::RecordingProxy, V2Credential};
use std::fs;

fn assert_cloud_reads(proxy: &RecordingProxy, ids: &[[u8; 16]], chain: bool) {
    let requests = proxy.take_requests();
    let mut objects = Vec::new();
    let mut mint = 0;
    let mut generations = 0;
    let mut chains = 0;
    for request in &requests {
        match (request.method.as_str(), request.path.as_str()) {
            ("POST", path) if path.ends_with("/auth") => mint += 1,
            ("GET", path) if path.contains("/generations?after=") => generations += 1,
            ("GET", path) if path.contains("/chain?from=") => chains += 1,
            ("GET", path) if path.starts_with("/o/") => objects.push(path[3..].to_owned()),
            _ => panic!("unexpected browse request: {requests:?}"),
        }
    }
    objects.sort_unstable();
    let mut expected = ids.iter().map(crate::hex16).collect::<Vec<_>>();
    expected.sort_unstable();
    assert_eq!(
        objects, expected,
        "only the required root and pieces are read"
    );
    assert_eq!((mint, generations, chains), (1, 1, usize::from(chain)));
}

#[test]
fn browse_reads_only_selected_cloud_pieces_under_the_capture_guard() {
    let _kdf = kdf();
    let (worker, path, state, params) =
        upload_retry_fixture([0x95; 16]).expect("browse needs a real local Worker");
    let (repo_ids, _) = add_small_repo_for_pieced_two_gen(&path, &state);
    let source = path.join("upload-source");
    fs::create_dir_all(source.join("tree/dir/nested")).unwrap();
    fs::write(source.join("tree/dir/Z"), b"ZA").unwrap();
    fs::write(source.join("tree/dir/a"), b"a").unwrap();
    fs::write(source.join("tree/dir/nested/payload"), b"not downloaded").unwrap();
    let db = rusqlite::Connection::open(source.join("state.db")).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE note (id INTEGER PRIMARY KEY); INSERT INTO note VALUES (1);")
        .unwrap();
    rusqlite::Connection::open(source.join("whole.db"))
        .unwrap()
        .execute_batch("CREATE TABLE note (id INTEGER PRIMARY KEY); INSERT INTO note VALUES (1);")
        .unwrap();
    fs::write(params["descriptorPath"].as_str().unwrap(), r#"{"schema_version":1,"module_id":"configs","entries":[
        {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
        {"entry_id":"configs/database","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"},
        {"entry_id":"configs/whole","class":"portable","mechanism":"whole-db","path":"whole.db","writer_interaction":"backup-api-live"}
    ]}"#).unwrap();
    let captured = state.backup_run_management(&params).unwrap();
    assert_eq!(captured["published"], true, "{captured}");
    let row = state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap();
    let pieces = pieced_root_rows(&state, &row);
    assert_eq!(pieces.len(), 2, "module and repo occupy different pieces");
    // Neither the root nor any piece can be served from staging now.
    fs::remove_dir_all(path.join("staging")).unwrap();
    let ks = state.enrollment().unwrap();
    let own = crate::hex16(&ks.device_pseudonym);
    let mut client = worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    let hook = |request| {
        let response = client
            .post_v2(
                ks.account_id,
                "test-v3",
                &request,
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null)
    };
    let trace = |data| hook(json!({"operation":"sweep_fixture", "data":data}));
    hook(json!({"operation":"manual_alarms", "paused":true}));

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let browse = |mut query: Value| {
        query["workerUrl"] = json!(proxy.url());
        query["generation"] = json!(row.device_seq);
        dispatch_management_op(&state, BACKUP_BROWSE_OP, &query)
    };
    let guard = crate::RunGuard::acquire(&state, crate::RunKind::Backup).unwrap();
    trace(json!({"action":"trace_clear"}));
    let first = browse(json!({"limit":3})).unwrap();
    assert_cloud_reads(
        &proxy,
        &[row.manifest_object_id, pieces[0].object_id],
        false,
    );
    assert_page_sql_rows(&trace, 1);
    assert_eq!(first["items"].as_array().unwrap().len(), 3);
    assert_eq!(first["items"][0]["entry"], "configs/database");
    assert_eq!(first["items"][0]["kind"], "module_database");
    assert_eq!(first["items"][2]["entry"], "configs/whole");
    assert_eq!(first["items"][2]["kind"], "folder");
    assert_eq!(first["items"][2]["items"], 1);
    let manifest = crate::hex16(&row.manifest_object_id);
    let folder = &first["items"][1];
    assert_eq!(folder["entry"], "configs/tree");
    assert_eq!(folder["kind"], "folder");
    assert_eq!(folder["items"], 4);
    assert_eq!(folder["size"], 96_017);
    assert_eq!(
        folder["restoreOptions"][0],
        json!({
            "kind":"to_folder", "title":"Restore to a folder", "overwrites":"nothing outside that folder",
            "operation":"restore.start", "params":{
                "device":own, "generation":row.device_seq, "manifestId":manifest,
                "entry":"configs/tree", "paths":["configs/tree"],
                "targetRoot":"<chosen>",
            },
        })
    );
    assert_eq!(folder["restoreOptions"].as_array().unwrap().len(), 1);

    let second = browse(json!({"limit":3, "cursor":first["nextCursor"]})).unwrap();
    assert_cloud_reads(&proxy, &[pieces[1].object_id], false);
    assert!(second.get("nextCursor").is_none());
    for repo in second["items"].as_array().unwrap() {
        assert!(repo_ids.iter().any(|id| *id == repo["entry"]));
        assert_eq!(repo["kind"], "repo");
        assert_eq!(repo["restoreOptions"][1]["kind"], "to_original");
        assert_eq!(repo["restoreOptions"][1]["operation"], "restore.start");
        assert_eq!(
            repo["restoreOptions"][1]["params"],
            json!({
                "device":own, "generation":row.device_seq, "manifestId":manifest,
                "entry":repo["entry"], "paths":[repo["entry"]],
            })
        );
        let children = browse(json!({"entry":repo["entry"]})).unwrap();
        assert_cloud_reads(&proxy, &[pieces[1].object_id], false);
        assert_eq!(browse(json!({"entry":repo["entry"]})).unwrap(), children);
        assert_cloud_reads(&proxy, &[], false);
        for child in children["items"].as_array().unwrap() {
            let options = child["restoreOptions"].as_array().unwrap();
            assert_eq!(options.len(), 2);
            assert_eq!(options[0]["kind"], "to_folder");
            assert_eq!(options[1]["kind"], "to_original");
            let selector = format!(
                "{}/{}",
                repo["entry"].as_str().unwrap(),
                child["name"].as_str().unwrap()
            );
            assert_eq!(options[1]["params"]["paths"], json!([selector]));
            assert_eq!(options[1]["params"]["entry"], repo["entry"]);
            assert!(options[1]["params"].get("targetRoot").is_none());
        }
    }

    let child_options = |path: &str| {
        json!([{
            "kind":"to_folder", "title":"Restore to a folder", "overwrites":"nothing outside that folder",
            "operation":"restore.start", "params":{
                "device":own, "generation":row.device_seq, "manifestId":manifest,
                "entry":"configs/tree", "paths":[path],
                "targetRoot":"<chosen>",
            },
        }])
    };
    let page = browse(json!({"entry":"configs/tree", "path":"dir", "limit":1})).unwrap();
    assert_cloud_reads(&proxy, &[pieces[0].object_id], false);
    assert_eq!(
        page["items"],
        json!([{"name":"Z", "kind":"file", "size":2,
            "restoreOptions":child_options("configs/tree/dir/Z")}])
    );
    let cursor = &page["nextCursor"];
    assert_eq!(
        browse(json!({"entry":"configs/tree", "path":"dir/nested", "limit":1, "cursor":cursor}))
            .unwrap_err()
            .0,
        "invalid_cursor"
    );
    assert!(proxy.take_requests().is_empty());
    let page =
        browse(json!({"entry":"configs/tree", "path":"dir", "limit":1, "cursor":cursor})).unwrap();
    assert_cloud_reads(&proxy, &[], false);
    assert_eq!(
        page["items"],
        json!([{"name":"a", "kind":"file", "size":1,
            "restoreOptions":child_options("configs/tree/dir/a")}])
    );
    let page = browse(
        json!({"entry":"configs/tree", "path":"dir", "limit":1, "cursor":page["nextCursor"]}),
    )
    .unwrap();
    assert_cloud_reads(&proxy, &[], false);
    assert_eq!(
        page,
        json!({"items":[{"name":"nested", "kind":"folder",
        "restoreOptions":child_options("configs/tree/dir/nested")}]})
    );
    for missing in ["missing", "dir/a"] {
        assert_eq!(
            browse(json!({"entry":"configs/tree", "path":missing}))
                .unwrap_err()
                .0,
            "browse_path_not_found"
        );
        assert_cloud_reads(&proxy, &[], false);
    }
    assert_eq!(
        browse(json!({"entry":"configs/database"})).unwrap_err().0,
        "browse_not_directory"
    );
    assert_cloud_reads(&proxy, &[pieces[0].object_id], false);
    assert_eq!(
        browse(json!({"entry":"unknown"})).unwrap_err().0,
        "browse_path_not_found"
    );
    assert_cloud_reads(&proxy, &[], false);

    // Another account's session must not see the names, and must not leave
    // them behind for the first account either.
    let kf = state.keystore.as_ref().unwrap();
    let cached = json!({"entry":"configs/tree", "path":"dir"});
    let shown = browse(cached.clone()).unwrap();
    assert_cloud_reads(&proxy, &[], false);
    let mut later = kf.load().unwrap().unwrap();
    later.account_generation += 1;
    kf.write_legacy_for_test(&later);
    browse(cached.clone()).unwrap_err();
    kf.write_legacy_for_test(&ks);
    proxy.take_requests();
    assert_eq!(browse(cached.clone()).unwrap(), shown);
    assert_cloud_reads(
        &proxy,
        &[row.manifest_object_id, pieces[0].object_id],
        false,
    );

    // The entry is cached again. Deleting the restore point must still win.
    // Deletion first marks the generation retired, which is state 2.
    trace(json!({"action":"sql", "sql":format!(
        "UPDATE v3_generations SET state=2 WHERE device=X'{own}' AND rank={}", row.device_seq
    )}));
    assert_eq!(browse(cached).unwrap_err().0, "not_found");
    drop(db);
    drop(guard);
    drop(state);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn browse_caches_historical_roots_even_after_the_signing_device_is_removed() {
    let _kdf = kdf();
    let (worker, path, state, target_params) =
        upload_retry_fixture([0x97; 16]).expect("historical browse needs a real local Worker");
    let own_backup = state.backup_run_management(&target_params).unwrap();
    assert_eq!(own_backup["published"], true, "{own_backup}");
    let own = state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap();
    let own_piece = pieced_root_rows(&state, &own)[0].object_id;

    // Adding the peer moves the control head without changing the backup.
    let peer = crate::fold_scale_worker::second_device(&worker, &state);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let browse = |mut params: Value| {
        params["workerUrl"] = json!(proxy.url());
        dispatch_management_op(&state, BACKUP_BROWSE_OP, &params).unwrap()
    };
    let request = json!({"generation":own.device_seq});
    assert_eq!(browse(request.clone())["items"][0]["entry"], "configs/tree");
    assert_cloud_reads(&proxy, &[own.manifest_object_id, own_piece], true);
    assert_eq!(browse(request)["items"][0]["entry"], "configs/tree");
    assert_cloud_reads(&proxy, &[own_piece], false);

    let (peer_path, peer_state) = crate::test_support::ceremony_test_state();
    peer_state
        .keystore
        .as_ref()
        .unwrap()
        .write_legacy_for_test(&peer);
    let peer_backup = peer_state.backup_run_management(&target_params).unwrap();
    assert_eq!(peer_backup["published"], true, "{peer_backup}");
    let peer_generation = peer_state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap();
    let peer_piece = pieced_root_rows(&peer_state, &peer_generation)[0].object_id;
    let peer_id = crate::hex16(&peer.device_pseudonym);
    let revoked = state
        .revoke(&json!({
            "confirm":true, "devicePseudonym":peer_id, "workerUrl":worker.base_url(),
            "accountJwt":target_params["accountJwt"],
        }))
        .unwrap();
    assert_eq!(revoked["rotation"], "landed", "{revoked}");
    assert_eq!(revoked["complete"], true);
    assert!(!state
        .enrollment()
        .unwrap()
        .roster_devices
        .iter()
        .any(|(_, id)| *id == peer.device_pseudonym));

    let request = json!({"computer":peer_id, "generation":peer_generation.device_seq});
    let result = browse(request.clone());
    assert_eq!(result["items"][0]["entry"], "configs/tree");
    assert_eq!(
        result["items"][0]["restoreOptions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_cloud_reads(
        &proxy,
        &[peer_generation.manifest_object_id, peer_piece],
        true,
    );
    assert_eq!(browse(request), result);
    assert_cloud_reads(&proxy, &[peer_piece], false);
    let restore = state.restore_run(&json!({
        "device":peer_id, "generation":peer_generation.device_seq, "targetRoot":path.join("preview"),
        "dryRun":true, "workerUrl":worker.base_url(), "paths":["configs/tree"],
    })).unwrap();
    assert_eq!(restore["dryRun"], true);
    drop(peer_state);
    drop(state);
    fs::remove_dir_all(peer_path).unwrap();
    fs::remove_dir_all(path).unwrap();
}
