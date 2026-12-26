use super::*;
use crate::{EXPORT_GENERATION_OP, RESTORE_RUN_OP, VERIFY_OP};
use engram_core::control::{self, record_hash};

fn peer_deletes_first_generation(
    state: &EngramState,
    worker: &WorkerHarness,
    first: &engram_store::GenerationRow,
) -> [u8; 32] {
    let ks = state.enrollment().unwrap();
    let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let peer = ed25519_dalek::SigningKey::from_bytes(&[0x47; 32]);
    let peer_id = engram_core::cloud::sync::device_pseudonym(peer.verifying_key().as_bytes());
    // The Worker admits deletion only after both computers have reported
    // they can read a chain containing the new deletion record.
    let target = cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    target.ensure_worker_token(&ks).unwrap();
    let roster_add = control::sign_record(
        ks.control_head,
        ks.control_seq + 1,
        &own_key,
        RecordBody::RosterAdd {
            new_pubkey: peer.verifying_key().to_bytes(),
            device_pseudonym: peer_id,
            ts: 2,
        },
    );
    target
        .control_append(
            ks.account_id,
            &own_key,
            ks.control_head,
            control::record_to_bytes(&roster_add),
        )
        .unwrap();

    let target = cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    let mut peer_ks = ks;
    peer_ks.device_seed = peer.to_bytes();
    let device = peer_ks.device_pseudonym;
    peer_ks.device_pseudonym = peer_id;
    peer_ks.control_head = record_hash(&roster_add);
    peer_ks.control_seq = roster_add.seq;
    target.ensure_worker_token(&peer_ks).unwrap();
    let deletion = control::sign_record(
        peer_ks.control_head,
        peer_ks.control_seq + 1,
        &peer,
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
            device,
            ranks: vec![(first.device_seq, first.manifest_object_id)],
        }),
    );
    target
        .post_signed_lifecycle_act(&peer_ks.account_id, &control::record_to_bytes(&deletion))
        .unwrap();
    record_hash(&deletion)
}

fn purge_deleted_row(worker: &WorkerHarness, account: [u8; 16], rank: u64) {
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    let client = worker.client_for_account(account).unwrap();
    let hook = |request| {
        let response = client
            .post_v2(account, "test-v3", &request, V2Credential::AccountJwt)
            .unwrap();
        assert_eq!(response.status, 200, "{request}: {}", response.text());
        serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null)
    };
    let query = |sql: String| {
        hook(json!({"operation":"sweep_fixture", "data":{"action":"query", "sql":sql}}))
    };
    let rows = || {
        query(format!(
            "SELECT state FROM v3_generations WHERE rank={rank}"
        ))
    };
    assert_eq!(
        rows(),
        json!([{"state":3}]),
        "the peer act must land before maintenance runs"
    );
    let completed_scan = || {
        hook(json!({"operation":"retention_fixture", "data":{"action":"inspect"}}))["scan"]
            .as_u64()
            .unwrap()
    };
    let before = completed_scan();
    for day in 1..=4 {
        hook(json!({"operation":"clock_offset", "offset_ms":day * DAY_MS}));
        hook(json!({"operation":"run_alarm", "task":"Retention"}));
        // A Removing row cannot be purged until a whole object scan has
        // completed since the act stamped it with the previous scan number.
        for phase in ["Mark", "Scan", "Delete", "Verify"] {
            hook(json!({"operation":"run_sweep_phase", "phase":phase}));
        }
        hook(json!({"operation":"run_alarm", "task":"GenerationRemoval"}));
        if rows() == json!([]) {
            assert!(completed_scan() > before);
            hook(json!({"operation":"clock_offset", "offset_ms":0}));
            return;
        }
    }
    panic!("retention did not purge the Removing generation");
}

#[test]
fn peer_deletion_refuses_every_reader_even_after_retention_purged_the_row() {
    let _kdf = test_support::kdf();
    let (worker, path, state, capture) = test_support::upload_retry_fixture([0xD2; 16]).unwrap();
    let _home = crate::session::TestDirectory(path.clone());
    assert_eq!(
        state.backup_run_management(&capture).unwrap()["published"],
        true
    );
    let first = state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap();
    std::fs::write(path.join("upload-source/tree/data.bin"), vec![0x34; 96_000]).unwrap();
    assert_eq!(
        state.backup_run_management(&capture).unwrap()["published"],
        true
    );
    let ks = state.enrollment().unwrap();
    let client = worker.client_for_account(ks.account_id).unwrap();
    let paused = client
        .post_v2(
            ks.account_id,
            "test-v3",
            &json!({"operation":"manual_alarms", "paused":true}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(paused.status, 200, "{}", paused.text());
    let deletion_head = peer_deletes_first_generation(&state, &worker, &first);
    purge_deleted_row(&worker, ks.account_id, first.device_seq);

    let stage = path.join("staging").join(hex16(&first.pub_id));
    std::fs::create_dir_all(&stage).unwrap();
    std::fs::write(stage.join("test-staging"), "cached staging").unwrap();
    let state = with_operator(state);
    let store = state.store.as_ref().unwrap();
    let rank = first.device_seq;
    let marked = || {
        store
            .restore_point_marked_deleted(
                ks.account_id,
                ks.device_pseudonym,
                rank,
                first.manifest_object_id,
            )
            .unwrap()
    };

    // The local daemon has not refreshed since the peer appended the act.
    assert_eq!(state.enrollment().unwrap().control_head, ks.control_head);
    assert!(!marked());
    let worker_url = worker.base_url();
    let target_root = path.join("restore-target");
    let export_dir = path.join("export-target");
    let restore = json!({"workerUrl":worker_url,"generation":rank,"targetRoot":target_root});
    let export = json!({"workerUrl":worker_url,"generationSeq":rank,"dir":export_dir});
    let mut dry_run = restore.clone();
    dry_run["dryRun"] = json!(true);
    for (method, params) in [
        (RESTORE_RUN_OP, dry_run),
        (RESTORE_RUN_OP, restore.clone()),
        (VERIFY_OP, json!({"workerUrl":worker_url,"generation":rank})),
        (EXPORT_GENERATION_OP, export.clone()),
    ] {
        let refused = crate::dispatch_management_op(&state, method, &params).unwrap_err();
        assert_eq!(refused.0, "restore_point_deleted", "{method}: {refused:?}");
    }
    assert!(
        !stage.exists(),
        "refresh must remove the matching staged generation"
    );
    assert!(marked());
    assert_eq!(state.enrollment().unwrap().control_head, deletion_head);
    assert!(!target_root.exists());
    assert!(!export_dir.exists());

    runtime().block_on(async {
        for (method, mut params) in [("restore.start", restore.clone()), ("export.start", export)] {
            params["requestKey"] = json!(method);
            let mut call = Call::route_method(&state, method, params, false).await;
            let (corr, prompt) = call.next(FrameType::Request).await;
            assert_eq!(prompt["op"], "operator.confirm");
            approve(&state, corr);
            assert_eq!(
                call.reply(FrameType::Error).await["code"],
                "restore_point_deleted",
                "{method}"
            );
        }
    });
    assert!(store
        .backup_jobs(ks.account_id, crate::backup_app::now_ms())
        .unwrap()
        .is_empty());

    // A daemon with no local ledger still distinguishes a signed deletion
    // from an ordinary missing row after both generation lookups come back empty.
    let (_, mut cold) = test_support::ceremony_test_state_at(path.join("cold"));
    cold.keystore = state.keystore.clone();
    let mut request = restore;
    request["dryRun"] = json!(true);
    assert_eq!(
        cold.restore_run(&request).unwrap_err().0,
        "restore_point_deleted"
    );
    request["generation"] = json!(rank + 100);
    assert_eq!(cold.restore_run(&request).unwrap_err().0, "not_found");
}

/// A computer can sleep for longer than its hold on a backup lasts. The restore
/// goes on afterwards if the cloud still has the backup, and only then.
#[test]
fn a_hold_that_ran_out_is_set_again_only_for_a_backup_that_is_still_there() {
    let _kdf = test_support::kdf();
    let (worker, path, state, capture) = test_support::upload_retry_fixture([0xD3; 16]).unwrap();
    let _home = crate::session::TestDirectory(path.clone());
    let newest = |content: u8| {
        std::fs::write(
            path.join("upload-source/tree/data.bin"),
            vec![content; 96_000],
        )
        .unwrap();
        let run = state.backup_run_management(&capture).unwrap();
        assert_eq!(run["published"], true, "{run}");
        let store = state.store.as_ref().unwrap();
        store.newest_published_generation().unwrap().unwrap()
    };
    let (removed, kept) = (newest(0x33), newest(0x34));
    let ks = state.enrollment().unwrap();
    let target = cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    target.ensure_worker_token(&ks).unwrap();
    let ends = crate::session_wall_now_ms() + 2_000;
    let hold = |rank| {
        cloud::CloudRestorePin::acquire_until(
            target.clone(),
            ks.account_id,
            ks.device_pseudonym,
            rank,
            ends,
        )
        .unwrap()
    };
    let (on_removed, on_kept) = (hold(removed.device_seq), hold(kept.device_seq));
    while crate::session_wall_now_ms() <= ends {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    on_kept.ensure_valid().unwrap();
    peer_deletes_first_generation(&state, &worker, &removed);
    let refused = on_removed.ensure_valid();
    let Err(cloud::CloudError::Rejected(409, body)) = &refused else {
        panic!("the backup is gone: {refused:?}");
    };
    assert!(body.contains("generation_not_restorable"), "{body}");
}

#[test]
fn local_only_readers_keep_their_unknown_generation_errors() {
    let _kdf = test_support::kdf();
    let (path, state) = test_support::ceremony_test_state();
    let _home = crate::session::TestDirectory(path.clone());
    state.enroll(&json!({"localOnly":true})).unwrap();
    let state = with_operator(state);
    let restore = json!({"generation":99,"targetRoot":path.join("restore-target")});
    let export = json!({"generationSeq":99,"dir":path.join("export-target")});
    for (method, params, code) in [
        (RESTORE_RUN_OP, restore.clone(), "not_found"),
        (VERIFY_OP, json!({"generation":99}), "not_found"),
        (
            VERIFY_OP,
            json!({"generation":99,"source":"cloud"}),
            "not_found",
        ),
        (
            EXPORT_GENERATION_OP,
            export.clone(),
            "export_cloud_not_configured",
        ),
    ] {
        let refused = crate::dispatch_management_op(&state, method, &params).unwrap_err();
        assert_eq!(refused.0, code, "{method}: {refused:?}");
    }

    runtime().block_on(async {
        let mut export = export;
        export["requestKey"] = json!("missing-export");
        let call = Call::route_method(&state, "export.start", export, false).await;
        assert_eq!(call.reply(FrameType::Error).await["code"], "export_failed");

        let mut restore = restore;
        restore["requestKey"] = json!("missing-restore");
        let mut call = Call::route_method(&state, "restore.start", restore, false).await;
        let (corr, prompt) = call.next(FrameType::Request).await;
        assert_eq!(prompt["op"], "operator.confirm");
        approve(&state, corr);
        let started = call.reply(FrameType::Response).await;
        // restore.start returns a job ID; the missing rank is reported by the job.
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let call = Call::route_method(
                    &state,
                    "restore.status",
                    json!({"jobId":started["jobId"]}),
                    false,
                )
                .await;
                let status = call.reply(FrameType::Response).await;
                if status["phase"] != "planning" {
                    assert_eq!(status["phase"], "failed", "{status}");
                    assert_eq!(status["refusal"]["code"], "not_found", "{status}");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("restore job did not finish");
    });
}

#[test]
fn offline_restore_can_use_the_published_head_but_not_older_published_staging() {
    let _kdf = test_support::kdf();
    let (path, state, _, head) = test_support::staged_successor_after_published_head();
    let _home = crate::session::TestDirectory(path.clone());
    let store = state.store.as_ref().unwrap();
    let older = store.newest_published_generation().unwrap().unwrap();
    store
        .complete_publication(
            head.device_seq,
            head.staged_bytes,
            head.entry_count,
            1,
            [0xA2; 16],
        )
        .unwrap();
    assert!(path
        .join("staging")
        .join(hex16(&older.pub_id))
        .join(hex16(&older.manifest_object_id))
        .is_file());
    let target_root = path.join("offline-restore");
    let request =
        json!({"targetRoot":target_root, "workerUrl":test_support::UNREACHABLE_WORKER_URL});
    let mut older_request = request.clone();
    older_request["generation"] = json!(older.device_seq);
    older_request["dryRun"] = json!(true);
    assert_eq!(
        state.restore_run(&older_request).unwrap_err().0,
        "cloud_unreachable"
    );
    assert!(!target_root.exists());

    let mut head_request = request;
    head_request["generation"] = json!(head.device_seq);
    let result = state.restore_run(&head_request).unwrap();
    assert_eq!(result["restored"], json!(["configs/tree"]));
}

#[test]
fn offline_restore_fails_closed_if_a_lost_publication_reply_may_have_advanced_the_head() {
    let _kdf = test_support::kdf();
    let (path, state, _, successor) = test_support::staged_successor_after_published_head();
    let _home = crate::session::TestDirectory(path.clone());
    state
        .settings
        .test_cloud_url(test_support::UNREACHABLE_WORKER_URL);
    test_support::mark_cloud_enrollment(&state);
    let store = state.store.as_ref().unwrap();
    let head = store.newest_published_generation().unwrap().unwrap();
    let target_root = path.join("offline-restore");
    let mut request = json!({"targetRoot":target_root, "dryRun":true, "workerUrl":test_support::UNREACHABLE_WORKER_URL});

    for rank in [head.device_seq, successor.device_seq] {
        request["generation"] = json!(rank);
        state
            .restore_run(&request)
            .expect("an unattempted capture cannot move the cloud head");
    }
    // This is the durable state after a crash between sending a publication
    // and recording its result: the Worker may have committed the successor.
    store
        .put_publication_attempt(&engram_store::PublicationAttemptRow {
            generation_seq: successor.device_seq,
            pub_id: successor.pub_id,
            attempt: 0,
        })
        .unwrap();
    for rank in [head.device_seq, successor.device_seq] {
        request["generation"] = json!(rank);
        assert_eq!(
            state.restore_run(&request).unwrap_err().0,
            "cloud_unreachable"
        );
    }
    let implicit = json!({"targetRoot":target_root, "dryRun":true});
    assert_eq!(
        state.restore_run(&implicit).unwrap_err().0,
        "cloud_unreachable"
    );
    for flag in ["stageOnly", "captureOnly"] {
        let mut read = implicit.clone();
        read[flag] = json!(true);
        assert_eq!(state.restore_run(&read).unwrap_err().0, "cloud_unreachable");
    }
    assert!(!target_root.exists());
}
