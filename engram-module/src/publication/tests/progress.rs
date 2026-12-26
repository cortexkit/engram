use crate::test_support::*;
use crate::*;

/// The live path: a running publish folds each durable transition into
/// the health snapshot as it happens, so the probe lane reports real
/// progress mid-upload while performing no store reads of its own. A
/// scripted v3 server parks the second claim batch; while the publish
/// is parked, the health line and backup.status must agree with the
/// durable rows. Non-vacuous: dropping the Uploaded event at the batch
/// marker leaves the snapshot at 0 and the uploaded assertions fail.
#[test]
fn an_in_flight_publish_reports_loop_progress_matching_the_store() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({ "localOnly": true })).unwrap();
    let store = state.store.as_ref().unwrap();
    let pub_id = [0x5E; 16];
    let manifest_id = [0xAA; 16];
    let generation = store
        .record_generation_full(
            store.reserve_generation().unwrap(),
            pub_id,
            [0x72; 32],
            manifest_id,
            0,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            4096,
            &[],
            None,
        )
        .unwrap();

    // 4,096 closure claims + the manifest = two claim batches at the
    // 4,096-claim cap, so the upload marker for batch 0 exists while
    // batch 1 is still unclaimed.
    let staging_dir = path.join("mock-staging");
    std::fs::create_dir_all(&staging_dir).unwrap();
    let mut closure = Vec::new();
    for index in 0..4096u128 {
        let object_id = (index + 1).to_be_bytes();
        let wire = format!("object-{index}").into_bytes();
        closure.push(engram_core::client_ops::PublishClaim {
            object_id,
            object_type: engram_core::envelope::ObjectType::Slab as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        });
        std::fs::write(staging_dir.join(hex16(&object_id)), wire).unwrap();
    }
    std::fs::write(staging_dir.join(hex16(&manifest_id)), b"mock manifest").unwrap();
    let declaration = engram_core::client_ops::PublicationDeclaration {
        entries: vec![engram_core::client_ops::PublicationEntry {
            entry_pseudonym: [0xEE; 16],
            disposition: engram_core::client_ops::PublicationDisposition::Captured,
            object_count: 4096,
        }],
        support: closure
            .iter()
            .map(|claim| engram_core::client_ops::PublicationSupport {
                entry_pseudonym: [0xEE; 16],
                object_id: claim.object_id,
            })
            .collect(),
        closure,
    };
    declaration.validate().unwrap();

    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let mut declaration = declaration;
    declaration.closure.reverse();
    declaration.support.reverse();
    let url = mock_publish_server(release_rx);
    let target = cloud::CloudTarget::new(url, "mock-jwt".to_string(), None);
    let sink = |event| state.record_publish_progress(event);
    let sink = &sink;
    std::thread::scope(|scope| {
        let publish = scope.spawn(move || {
            cloud::publish_blocking(
                &target,
                cloud::PublishArgs {
                    size_bytes: None,
                    account_id: [0xA0; 16],
                    journal_cursor: (0, [0; 16]),
                    commit_hash: [0xC0; 32],
                    control_head: [0xC1; 32],
                    device_pseudonym: [0xE0; 16],
                    pub_id,
                    rank: generation,
                    declaration: &declaration,
                    reused_object_ids: &[],
                    store,
                    staging_dir,
                    expected_head: None,
                    head_checked_before_attempt: false,
                    new_head: cloud::WireRefOwned {
                        object_id: manifest_id,
                    },
                    authenticate_manifest: &|_| Ok(()),
                    test_expire_after_reserve: false,
                    test_lapse_stored_reservation: false,
                    test_stop_after_first_upload: false,
                    progress: Some(sink),
                    activity: None,
                    refresh_control_head: None,
                    step_aside: None,
                },
            )
        });

        // Batch 0 confirms (durable marker, snapshot event) and the
        // publish parks on the batch-1 claim. Poll the probe view until
        // the marker event lands, with a deadline so a broken loop
        // fails instead of hanging.
        // The v3 batch has sixteen times as many objects as the old
        // 256-object fixture, each with a durable per-object receipt.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let (_, _, metrics) = state.health_report();
            if metrics["publishing"]["uploadedBatches"] == json!(1) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the publish did not reach the batch-1 hold: {metrics}"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let (_, detail, metrics) = state.health_report();
        assert!(
            detail.contains(&format!(
                "uploading generation {generation} (1 of 2 batches)"
            )),
            "{detail}"
        );
        assert!((172_000..=172_200).contains(
            &metrics["publishing"]["reservationExpiresInSeconds"]
                .as_u64()
                .unwrap()
        ));
        assert_eq!(metrics["publishing"]["state"], json!("in_flight"));
        assert_eq!(metrics["publishing"]["claimedBatches"], json!(1));
        assert_eq!(metrics["publishing"]["uploadedBatches"], json!(1));
        assert_eq!(metrics["publishing"]["totalBatches"], json!(2));
        // The live report must equal the durable rows, not merely look
        // plausible.
        assert_eq!(store.publication_claim_batches(pub_id).unwrap().len(), 1);
        assert_eq!(
            store
                .publication_uploaded_claim_batches(pub_id)
                .unwrap()
                .len(),
            1
        );
        let reservation = store
            .publication_reservation(pub_id)
            .unwrap()
            .expect("the reservation row exists");
        assert_eq!(
            metrics["publishing"]["reservationExpiresAtUnixMs"],
            json!(reservation.expires_at)
        );

        let status = state.status(&json!({}));
        assert_eq!(
            status["publishing"]["state"],
            json!("in_flight"),
            "{status}"
        );
        assert_eq!(status["publishing"]["claimedBatches"], json!(1));
        assert_eq!(status["publishing"]["uploadedBatches"], json!(1));
        assert_eq!(
            status["publishing"]["totalBatches"],
            json!(2),
            "status overlays the live snapshot's batch total: {status}"
        );
        assert_eq!(
            status["publishing"]["reservationExpiresAtUnixMs"],
            json!(reservation.expires_at)
        );

        release_tx.send(()).unwrap();
        let (response, _) = publish.join().unwrap().unwrap();
        assert_eq!(
            response["ok"],
            json!("head_cas_committed"),
            "the released publish completes against the mock: {response}"
        );
    });

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn v3_already_landed_head_ignores_expired_local_authority() {
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let pub_id = [0x51; 16];
    let manifest = [0x52; 16];
    let hash = [0x53; 32];
    let dir = path.join("landed-staging");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(hex16(&manifest)), b"manifest").unwrap();
    store
        .put_publication_reservation(&engram_store::PublicationReservationRow {
            pub_id,
            bytes: 8,
            expires_at: 1,
        })
        .unwrap();
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (method, path, _) = mock_read_request(&mut stream);
        assert_eq!(method, "GET");
        assert!(path.ends_with("/state"));
        mock_respond(&mut stream,"application/json",&serde_json::to_vec(&json!({"calling_device_head":{"manifest_id":hex16(&manifest),"head_hash":hex32(&hash)}})).unwrap());
    });
    let result = cloud::publish_blocking(
        &cloud::CloudTarget::new(url, "jwt".into(), None),
        cloud::PublishArgs {
            size_bytes: None,
            account_id: [1; 16],
            journal_cursor: (0, [0; 16]),
            commit_hash: hash,
            control_head: [0; 32],
            device_pseudonym: [3; 16],
            pub_id,
            rank: 1,
            declaration: &engram_core::client_ops::PublicationDeclaration {
                entries: vec![],
                closure: vec![],
                support: vec![],
            },
            reused_object_ids: &[],
            store,
            staging_dir: dir,
            expected_head: None,
            head_checked_before_attempt: false,
            new_head: cloud::WireRefOwned {
                object_id: manifest,
            },
            authenticate_manifest: &|_| {
                panic!("a landed publication needs no local authentication")
            },
            test_expire_after_reserve: false,
            test_lapse_stored_reservation: false,
            test_stop_after_first_upload: false,
            progress: None,
            activity: None,
            refresh_control_head: None,
            step_aside: None,
        },
    )
    .unwrap();
    assert_eq!(result.0["resumedObjects"], 1);
    server.join().unwrap();
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn v3_recapture_drops_refused_piece_rows_only() {
    let first = engram_core::commit::ObjRef {
        object_id: [1; 16],
        digest: [2; 32],
        encoding_id: 1,
        key_epoch: 0,
        raw_len: 5,
        wire_len: 10,
        wire_b3: [3; 32],
    };
    let second = engram_core::commit::ObjRef {
        object_id: [4; 16],
        digest: [5; 32],
        ..first.clone()
    };
    let mut rows = std::collections::BTreeMap::from([
        (first.digest, first.clone()),
        (second.digest, second.clone()),
    ]);
    exclude_refused_piece_rows(&mut rows, &[first.object_id]);
    assert_eq!(
        rows,
        std::collections::BTreeMap::from([(second.digest, second)])
    );
}
