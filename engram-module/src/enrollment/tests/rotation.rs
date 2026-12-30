use crate::test_support::*;
use crate::*;

#[test]
fn adopting_an_account_prunes_previous_backup_app_rows() {
    let _kdf_slot = kdf();
    let (path, state) = ceremony_test_state();
    let old_account = [0x2a; 16];
    let store = state.store.as_ref().unwrap();
    store
        .with_backup_app_write(old_account, |write| {
            write.record_usage_sample(engram_store::BackupUsageSample {
                read_at_ms: 10,
                used_bytes: 42,
            })?;
            write.record_recovery_code_set_at(10)
        })
        .unwrap();
    assert_eq!(
        store.backup_usage_samples(old_account, 10).unwrap().len(),
        1
    );
    assert_eq!(store.recovery_code_set_at(old_account).unwrap(), Some(10));

    state.enroll(&json!({"localOnly": true})).unwrap();
    assert_ne!(state.enrollment().unwrap().account_id, old_account);
    assert!(store
        .backup_usage_samples(old_account, 10)
        .unwrap()
        .is_empty());
    assert_eq!(store.recovery_code_set_at(old_account).unwrap(), None);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn lost_genesis_response_retries_with_identical_recovery_code() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let params = json!({ "localOnly": true });

    // Treat the first successful return as the response that was lost after
    // the keystore commit. A retry must reproduce that wrapper's exact code.
    let first = state.enroll_legacy(&params).unwrap();
    let first_code = first["recoveryCode"].as_str().unwrap().to_string();
    let pending = state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .unwrap();
    assert_eq!(pending.key_epoch, 0);
    assert!(pending.derivation_seed.is_some());
    let retry = state.enroll(&params).unwrap();
    assert_eq!(retry["recoveryCode"], json!(first_code));
    assert_eq!(retry["engramBinding"], first["engramBinding"]);

    let ks = state.enrollment().unwrap();
    engram_core::wrapper::open_wrapper(
        &first_code,
        &ks.account_id,
        &ks.keyset_id,
        &ks.wrapper_wire,
    )
    .unwrap();
    let confirmed = state
        .recovery_confirm(&json!({ "recoveryCode": first_code }))
        .unwrap();
    assert_eq!(confirmed["complete"], json!(true));
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
    assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
    assert_eq!(state.enroll(&params).unwrap_err().0, "already_enrolled");

    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn publish_refusal_recovery_is_bounded_and_terminal_by_default() {
    let _kdf_slot = crate::test_support::kdf();
    let refusal = |kind, code: &str, ids: Vec<[u8; 16]>| {
        cloud::CloudError::PublishRefusal(cloud::PublishRefusal {
            kind,
            status: 409,
            code: code.into(),
            detail: format!("conflict: {code}"),
            candidate_object_ids: ids,
        })
    };
    assert_eq!(
        classify_publish_recovery(
            &refusal(
                cloud::PublishRefusalKind::ReservationExpired,
                "reservation_expired",
                vec![],
            ),
            0,
        ),
        PublishRecoveryAction::RefreshReservation
    );
    assert!(matches!(
        classify_publish_recovery(
            &refusal(
                cloud::PublishRefusalKind::ReservationExpired,
                "reservation_expired",
                vec![],
            ),
            1,
        ),
        PublishRecoveryAction::Terminal { ref code, .. } if code == "reservation_expired"
    ));
    assert_eq!(
        classify_publish_recovery(
            &refusal(
                cloud::PublishRefusalKind::StaleObjectId,
                "object_exists",
                vec![[0xA1; 16]],
            ),
            0,
        ),
        PublishRecoveryAction::ReplanObjectIds {
            code: "object_exists".into(),
            object_ids: vec![[0xA1; 16]],
        }
    );
    assert_eq!(
        classify_publish_recovery(
            &refusal(
                cloud::PublishRefusalKind::StaleObjectId,
                "reuse_not_in_source",
                vec![[0xB2; 16]],
            ),
            0,
        ),
        PublishRecoveryAction::ReplanObjectIds {
            code: "reuse_not_in_source".into(),
            object_ids: vec![[0xB2; 16]],
        }
    );
    assert!(matches!(
        classify_publish_recovery(
            &refusal(
                cloud::PublishRefusalKind::Terminal,
                "unclassified_publish_refusal",
                vec![],
            ),
            0,
        ),
        PublishRecoveryAction::Terminal { ref code, .. } if code == "cloud_publish_terminal"
    ));
    // Both the current and the legacy ceiling code stop the publish with
    // the ceiling's own code and message, never as an unclassified refusal.
    for body in [
        r#"{"code":"storage_ceiling_exceeded"}"#,
        r#"{"code":"quota_exceeded"}"#,
    ] {
        let error = cloud::CloudError::PublishRefusal(cloud::classify_publish_refusal(
            409,
            body.to_string(),
        ));
        let PublishRecoveryAction::Terminal { code, detail } = classify_publish_recovery(&error, 0)
        else {
            panic!("ceiling refusal must stop the publish: {body}");
        };
        assert_eq!(code, "storage_ceiling_exceeded", "{body}");
        assert!(
            detail.starts_with("the account's storage safety ceiling was reached"),
            "{detail}"
        );
        let (code, detail) = cloud_route_error(cloud::CloudError::Rejected(409, body.to_string()));
        assert_eq!(code, "storage_ceiling_exceeded", "{body}");
        assert!(
            detail.starts_with("the account's storage safety ceiling was reached"),
            "{detail}"
        );
        let (code, detail) = session_upload_error(
            session::writer::UploadError::from_status_body(409, body),
            "session_claim_failed",
        );
        assert_eq!(code, "storage_ceiling_exceeded", "{body}");
        assert_eq!(detail, "the account's storage safety ceiling was reached");
    }
}

/// The cloud refuses nearly every request while it deletes the account's
/// backups. A person reads why, and not the cloud's own answer.
#[test]
fn a_request_during_a_wipe_is_refused_in_plain_words() {
    let refused = cloud::CloudError::Rejected(409, r#"{"error":"backup_wipe_in_progress"}"#.into());
    assert_eq!(
        cloud_route_error(refused),
        (
            "backup_wipe_in_progress".into(),
            "The backups of this account are being deleted. Try again in a few minutes.".into()
        )
    );
}

/// Making reuse_not_in_source recoverable must not turn a wedged generation
/// into an unbounded re-capture loop: every re-plan returns stale_dedup_plan,
/// and backup.run's consecutive-self-heal ceiling still stops the sequence.
#[test]
fn reuse_not_in_source_recovery_stays_under_the_self_heal_ceiling() {
    let _kdf_slot = crate::test_support::kdf();
    let error = cloud::CloudError::PublishRefusal(cloud::PublishRefusal {
        kind: cloud::PublishRefusalKind::StaleObjectId,
        status: 409,
        code: "reuse_not_in_source".into(),
        detail: "conflict: reuse_not_in_source".into(),
        candidate_object_ids: vec![[0xD4; 16]],
    });
    assert!(matches!(
        classify_publish_recovery(&error, 0),
        PublishRecoveryAction::ReplanObjectIds { .. }
    ));
    let counter = std::sync::atomic::AtomicU32::new(0);
    for expected in 1..=MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS {
        assert_eq!(next_stale_dedup_self_heal(&counter), Ok(expected));
    }
    assert_eq!(
        next_stale_dedup_self_heal(&counter),
        Err(MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS + 1)
    );
}

#[test]
fn rotation_resume_after_append_reproduces_identical_bmk_and_code() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = enrolled_local_state();
    let keystore = state.enrollment().unwrap();
    let chain = decode_verified_chain(std::slice::from_ref(&keystore.genesis_wire)).unwrap();
    let seed = [0x71; 32];
    let first = derive_rotation_payload(&keystore, &chain, &seed, 1).unwrap();
    let second = derive_rotation_payload(&keystore, &chain, &seed, 1).unwrap();
    assert_eq!(first.bmk, second.bmk);
    assert_eq!(first.code, second.code);
    assert_eq!(first.wrapper_locator, second.wrapper_locator);
    assert_eq!(first.wrapper_wire, second.wrapper_wire);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn lost_recovery_reset_response_retries_with_all_identity_material_and_wire_equal() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let enrollment = state.enroll(&json!({ "localOnly": true })).unwrap();
    let code = enrollment["recoveryCode"].as_str().unwrap();
    let keystore = state.enrollment().unwrap();
    let chain = decode_verified_chain(std::slice::from_ref(&keystore.genesis_wire)).unwrap();
    let first = engram_core::account::recover_account(
        &chain,
        &keystore.wrapper_wire,
        code,
        keystore.account_id,
        None,
        1,
    )
    .unwrap();
    let second = engram_core::account::recover_account_with_nonce(
        &chain,
        &keystore.wrapper_wire,
        code,
        keystore.account_id,
        Some((&first.reset_record, first.reset_nonce.as_ref())),
        1,
    )
    .unwrap();
    assert!(first.device_key.to_bytes() == second.device_key.to_bytes());
    assert_eq!(first.device_pseudonym, second.device_pseudonym);
    assert!(first.reset_record == second.reset_record);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn interrupted_recovery_rekey_reuses_exact_random_key_and_confirmation_clears_witnesses() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = enrolled_local_state();
    let keystore_file = state.keystore.as_ref().unwrap();
    let store = state.store.as_ref().unwrap();
    let account_id = state.enrollment().unwrap().account_id;
    let operational_seed = [0x72; 32];
    let bootstrap_seed = state.enrollment().unwrap().device_seed;
    keystore_file
        .prepare_device_rekey(bootstrap_seed, operational_seed)
        .unwrap();
    store
        .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
            account_id,
            code_hash: [0x73; 32],
            key_epoch: 1,
            derivation_seed: None,
            reset_record: Some(vec![1]),
            rekey_record: None,
        })
        .unwrap();
    let record = vec![0x74; 96];
    store.put_pending_recovery_rekey_record(&record).unwrap();
    store.put_pending_recovery_rekey_record(&record).unwrap();
    assert_eq!(
        state.enrollment().unwrap().pending_device_seed,
        Some(operational_seed)
    );
    assert_eq!(
        store
            .pending_recovery_confirm()
            .unwrap()
            .unwrap()
            .rekey_record,
        Some(record)
    );
    store.complete_recovery_confirmation().unwrap();
    assert!(store.pending_recovery_confirm().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn legacy_state_rotation_confirmation_requires_recovery_code_field() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let code = engram_core::wrapper::generate_code(&[0xA5; 16]);
    let normalized = engram_core::wrapper::normalize_code(&code).unwrap();
    let store = state.store.as_ref().unwrap();
    store
        .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
            account_id: [0xAA; 16],
            code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
            key_epoch: 4,
            derivation_seed: None,
            reset_record: None,
            rekey_record: None,
        })
        .unwrap();
    let alias = state.recovery_confirm(&json!({ "code": code.as_str() }));
    assert_eq!(alias.unwrap_err().0, "invalid_request");
    assert!(store.pending_recovery_confirm().unwrap().is_some());
    let wrong = state.recovery_confirm(&json!({ "recoveryCode": "00000000" }));
    assert_eq!(wrong.unwrap_err().0, "recovery_code_invalid");
    assert!(store.pending_recovery_confirm().unwrap().is_some());
    let right = state.recovery_confirm(&json!({ "recoveryCode": code.as_str() }));
    assert_eq!(right.unwrap()["complete"], json!(true));
    assert!(store.pending_recovery_confirm().unwrap().is_none());
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn export_reaches_a_generation_signed_by_a_since_revoked_device() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = staged_local_publication();
    let (chain, successor_keystore) = chain_with_signer_revoked(&state);
    let result = export::export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &successor_keystore,
        &ChainExportReader {
            chain,
            wrapper: (
                successor_keystore.wrapper_locator,
                successor_keystore.wrapper_wire.clone(),
            ),
        },
        generation.device_seq,
        &path.join("revoked-signer-export"),
    )
    .expect("the historical roster authorizes the revoked device's generation");
    assert!(result.missing.is_empty());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn unjournaled_revoke_reports_degraded_protection_until_rotation() {
    let _kdf_slot = crate::test_support::kdf();
    let device = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
    let genesis = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: [0xAA; 16],
            keyset_id: [0xBB; 16],
            device_pseudonym: [0x01; 16],
            recovery_authority_pubkey: device.verifying_key().to_bytes(),
            bmk_commitment: [0xCC; 32],
            wrapper_locator: [0xDD; 32],
            ts: 1,
        },
    );
    let revoke = engram_core::control::sign_record(
        engram_core::control::record_hash(&genesis),
        1,
        &device,
        engram_core::control::RecordBody::RosterRevoke {
            revoked_pubkey: [0x22; 32],
            reason_class: 1,
            ts: 2,
        },
    );
    let blocker = degraded_rotation_blocker(&[genesis.clone(), revoke.clone()], &[]).unwrap();
    assert_eq!(
        blocker["message"],
        json!("revoked device may retain pre-rotation keys; rotate to restore full protection")
    );
    let rotate = engram_core::control::sign_record(
        engram_core::control::record_hash(&revoke),
        2,
        &device,
        engram_core::control::RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [0xEE; 32],
            new_wrapper_ct_hash: [0xEF; 32],
            new_recovery_authority_pubkey: device.verifying_key().to_bytes(),
            bmk_commitment: [0xF0; 32],
            ts: 3,
        },
    );
    assert!(degraded_rotation_blocker(&[genesis, revoke, rotate], &[]).is_none());
}
