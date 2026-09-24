use engram_worker_harness as real_worker;

use ed25519_dalek::SigningKey;
use engram_core::client_ops::{
    ClaimReceipt, PublicationDeclaration, PublicationDisposition, PublicationEntry,
    PublicationSupport, PublishClaim, PublishRequest, PublishRouteReply,
};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use libtest_mimic::{Arguments, Failed, Trial};
use real_worker::{runtime_availability, RuntimeAvailability, V2Credential, WorkerHarness};
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

type Scenario = fn(&Mutex<WorkerHarness>) -> Result<(), String>;

const ROUTE_TRIALS: &[(&str, Scenario, &[&str])] = &[
    (
        "reserve_abandon_alarm_refunds_without_head_cas",
        reserve_abandon_alarm_refunds_without_head_cas,
        &["publish", "state"],
    ),
    (
        "lifecycle_write_is_observed_by_state_and_has_bidirectional_fences",
        lifecycle_write_is_observed_by_state_and_has_bidirectional_fences,
        &["lifecycle", "state"],
    ),
    (
        "roster_write_is_observed_by_chain_and_has_bidirectional_fences",
        roster_write_is_observed_by_chain_and_has_bidirectional_fences,
        &["roster", "chain"],
    ),
    (
        "restore_write_is_observed_by_renew_and_has_bidirectional_fences",
        restore_write_is_observed_by_renew_and_has_bidirectional_fences,
        &["restore"],
    ),
    (
        "auth_nonce_write_is_observed_by_replay_and_bearers_are_refused",
        auth_nonce_write_is_observed_by_replay_and_bearers_are_refused,
        &["auth"],
    ),
    (
        "put_object_write_is_observed_by_get_and_has_bidirectional_fences",
        put_object_write_is_observed_by_get_and_has_bidirectional_fences,
        &["object"],
    ),
    (
        "oversize_object_gets_typed_edge_buffer_refusal_and_ordinary_objects_stay_whole",
        oversize_object_gets_typed_edge_buffer_refusal_and_ordinary_objects_stay_whole,
        &["object"],
    ),
    (
        "resent_stored_object_is_answered_without_writing_r2_again",
        resent_stored_object_is_answered_without_writing_r2_again,
        &["object"],
    ),
    (
        "purge_write_is_observed_by_object_absence_and_has_bidirectional_fences",
        purge_write_is_observed_by_object_absence_and_has_bidirectional_fences,
        &["purge"],
    ),
    (
        "purge_clears_every_v2_row_family_and_leaves_the_account_enrollable",
        purge_clears_every_v2_row_family_and_leaves_the_account_enrollable,
        &["purge"],
    ),
    (
        "wrapper_write_is_observed_by_get_and_has_bidirectional_fences",
        wrapper_write_is_observed_by_get_and_has_bidirectional_fences,
        &["wrapper"],
    ),
    (
        "sync_write_is_observed_by_challenge_replay",
        sync_write_is_observed_by_challenge_replay,
        &["sync"],
    ),
    (
        "reclamation_write_is_observed_by_delete_claim",
        reclamation_write_is_observed_by_delete_claim,
        &["reclamation"],
    ),
    (
        "a1_grading_at_scale_and_size_invariance",
        a1_grading_at_scale_and_size_invariance,
        &["publish", "session", "generations"],
    ),
    (
        "write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry",
        write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry,
        &["object", "publish"],
    ),
    (
        "canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes",
        canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes,
        &["object"],
    ),
    (
        "expired_unfinalized_reservation_removes_bytes_and_refuses_late_put",
        expired_unfinalized_reservation_removes_bytes_and_refuses_late_put,
        &["publish", "object"],
    ),
    (
        "concurrent_abandoned_publications_all_release_quota",
        concurrent_abandoned_publications_all_release_quota,
        &["publish", "object"],
    ),
    (
        "edge_forwards_the_enable_attestation_header_to_the_account_do",
        edge_forwards_the_enable_attestation_header_to_the_account_do,
        &["lifecycle"],
    ),
    (
        "stale_roster_projection_rebuilds_before_rekeyed_device_auth",
        stale_roster_projection_rebuilds_before_rekeyed_device_auth,
        &["roster", "auth"],
    ),
    (
        "device_auth_cold_backfill_does_not_hydrate_populated_objects",
        device_auth_cold_backfill_does_not_hydrate_populated_objects,
        &["auth"],
    ),
    (
        "recovery_write_is_observed_by_chain_and_has_bidirectional_fences",
        recovery_write_is_observed_by_chain_and_has_bidirectional_fences,
        &["recovery", "chain"],
    ),
    (
        "chain_bound_identity_governs_mint_and_sync_across_add_and_rekey",
        chain_bound_identity_governs_mint_and_sync_across_add_and_rekey,
        &["auth", "sync"],
    ),
    (
        "roster_key_bindings_backfill_from_the_stored_chain",
        roster_key_bindings_backfill_from_the_stored_chain,
        &["auth"],
    ),
    (
        "production_sized_declaration_is_stored_and_validates_head_pages",
        production_sized_declaration_is_stored_and_validates_head_pages,
        &["publish"],
    ),
];

enum SuiteFixture {
    Available(Box<Mutex<WorkerHarness>>),
    Missing(String),
    Failed(String),
}

pub const REQUIRED_RUNTIME_ENV: &str = "ENGRAM_REQUIRE_WORKER_RUNTIME";

pub fn is_required_runtime_active() -> bool {
    std::env::var(REQUIRED_RUNTIME_ENV).is_ok_and(|value| !value.is_empty() && value != "0")
}

pub fn evaluate_runtime_entry(
    require_env_set: bool,
    availability: &RuntimeAvailability,
) -> Result<(), String> {
    if require_env_set {
        if let RuntimeAvailability::Missing(reason) = availability {
            return Err(reason.clone());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let arguments = Arguments::from_args();
    let availability = runtime_availability();
    if let Err(reason) = evaluate_runtime_entry(is_required_runtime_active(), &availability) {
        eprintln!("{reason}");
        return ExitCode::FAILURE;
    }
    let fixture = Arc::new(match availability {
        RuntimeAvailability::Missing(reason) => SuiteFixture::Missing(reason),
        RuntimeAvailability::Available(wrangler) => match WorkerHarness::start(wrangler, &[]) {
            Ok(harness) => SuiteFixture::Available(Box::new(Mutex::new(harness))),
            Err(error) => SuiteFixture::Failed(format!(
                "real Worker runtime was present but failed to start: {error}"
            )),
        },
    });
    let mut trials = vec![
        trial(
            "required_runtime_mode_missing_exits_nonzero",
            Arc::clone(&fixture),
            required_runtime_mode_missing_exits_nonzero,
        ),
        #[cfg(unix)]
        trial(
            "orphan_reaper_kills_dead_owners_and_spares_live_ones",
            Arc::clone(&fixture),
            orphan_reaper_kills_dead_owners_and_spares_live_ones,
        ),
        trial(
            "negative_trial_retaining_row_fails_residual_assertion",
            Arc::clone(&fixture),
            negative_trial_retaining_row_fails_residual_assertion,
        ),
        trial(
            "a_panic_inside_the_account_object_reaches_the_log",
            Arc::clone(&fixture),
            a_panic_inside_the_account_object_reaches_the_log,
        ),
        trial(
            "negative_trial_forced_restart_fails_with_nonce_mismatch",
            Arc::clone(&fixture),
            negative_trial_forced_restart_fails_with_nonce_mismatch,
        ),
        trial(
            "a2a_local_row_proxy_gate_at_scale",
            Arc::clone(&fixture),
            a2a_local_row_proxy_gate_at_scale,
        ),
        trial(
            "enumerated_op_coverage_check",
            Arc::clone(&fixture),
            enumerated_op_coverage_check,
        ),
    ];
    trials.extend(
        ROUTE_TRIALS
            .iter()
            .map(|(name, scenario, _)| trial(name, Arc::clone(&fixture), *scenario)),
    );
    libtest_mimic::run(&arguments, trials).exit_code()
}

fn trial(name: &'static str, fixture: Arc<SuiteFixture>, scenario: Scenario) -> Trial {
    Trial::test(name, move || match fixture.as_ref() {
        SuiteFixture::Available(harness) => scenario(harness).map_err(Failed::from),
        SuiteFixture::Missing(reason) => Err(Failed::from(format!(
            "real Worker runtime unavailable: {reason}"
        ))),
        SuiteFixture::Failed(reason) => Err(Failed::from(reason.clone())),
    })
}

struct V2Account {
    id: [u8; 16],
    device: SigningKey,
    pseudonym: [u8; 16],
    control_head: [u8; 32],
    client: real_worker::WorkerClient,
}

impl V2Account {
    fn create(harness: &WorkerHarness, marker: u8, quota_bytes: u64) -> Result<Self, String> {
        let id = [marker; 16];
        let device = SigningKey::from_bytes(&[marker.wrapping_add(1); 32]);
        let pseudonym =
            engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &device,
            engram_core::control::RecordBody::Genesis {
                account_id: id,
                keyset_id: [marker.wrapping_add(2); 16],
                device_pseudonym: pseudonym,
                recovery_authority_pubkey: [marker.wrapping_add(3); 32],
                bmk_commitment: [marker.wrapping_add(4); 32],
                wrapper_locator: [marker.wrapping_add(5); 32],
                ts: 1,
            },
        );
        let control_head = engram_core::control::record_hash(&record);
        let record = engram_core::control::record_to_bytes(&record);
        let mut client = harness.client_for_account(id)?;
        let created = client.post_v2(
            id,
            "lifecycle",
            &serde_json::json!({
                "operation": "genesis_create",
                "account_generation": 1,
                "quota_bytes": quota_bytes,
                "control_head": control_head,
                "control_record": record,
                "device": pseudonym,
            }),
            V2Credential::AccountJwt,
        )?;
        assert_status(created.status, 200, "v2 account genesis")?;
        client.mint_worker_token(id, &device, control_head, 1)?;
        Ok(Self {
            id,
            device,
            pseudonym,
            control_head,
            client,
        })
    }

    fn publish(&mut self, request: &PublishRequest) -> Result<real_worker::HttpResponse, String> {
        let wire = serde_json::to_vec(&engram_core::client_ops::PublishEnvelope {
            control_head: self.control_head,
            request: request.clone(),
        })
        .map_err(|error| error.to_string())?;
        self.client
            .post_v2_bytes(self.id, "publish", wire, V2Credential::WorkerToken)
    }

    fn publish_skipped_generation(
        &mut self,
        rank: u64,
        expected_manifest_id: Option<[u8; 16]>,
    ) -> Result<[u8; 16], String> {
        self.publish_skipped_batch(rank, expected_manifest_id, 1)
    }

    fn publish_skipped_batch(
        &mut self,
        rank: u64,
        expected_manifest_id: Option<[u8; 16]>,
        entry_count: usize,
    ) -> Result<[u8; 16], String> {
        if entry_count == 0 || entry_count > 4_096 {
            return Err("scale publication batch is outside the roster bound".into());
        }
        let marker = u8::try_from(rank).map_err(|_| "rank fixture overflow".to_string())?;
        let pub_id = [marker.wrapping_add(0x90); 16];
        let manifest_id = [marker.wrapping_add(0xa0); 16];
        let manifest = object_wire(
            self.id,
            manifest_id,
            marker.wrapping_add(0xb0),
            ObjectType::Manifest,
        );
        let claims = vec![claim_for(manifest_id, ObjectType::Manifest, &manifest)];
        let receipt =
            self.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
        let stored = self.client.put_object(
            &real_worker::hex(&manifest_id),
            &manifest,
            Some((&receipt, &claims)),
        )?;
        assert_status(stored.status, 200, "generation manifest PUT")?;
        let declaration = PublicationDeclaration {
            entries: (0..entry_count)
                .map(|index| {
                    let mut entry_pseudonym = [0u8; 16];
                    entry_pseudonym[..8].copy_from_slice(&rank.to_le_bytes());
                    entry_pseudonym[8..].copy_from_slice(&(index as u64).to_le_bytes());
                    PublicationEntry {
                        entry_pseudonym,
                        disposition: PublicationDisposition::Skipped("scale fixture".into()),
                        object_count: 0,
                    }
                })
                .collect(),
            closure: Vec::new(),
            support: Vec::new(),
        };
        let head_hash = [marker.wrapping_add(0xd0); 32];
        let begun = self.publish(&PublishRequest::HeadCasBegin {
            declaration: declaration.clone(),
            pub_id,
            device: self.pseudonym,
            rank,
            manifest_id,
            expected_manifest_id,
            head_hash,
        })?;
        assert_status(begun.status, 200, "generation begin")?;
        let mut cursor = 0u64;
        while cursor < declaration.len() as u64 {
            let records = declaration.page(cursor).map_err(str::to_owned)?;
            let page_len = records.len() as u64;
            let paged = self.publish(&PublishRequest::HeadCasPage {
                pub_id,
                cursor,
                records,
            })?;
            assert_status(paged.status, 200, "generation declaration page")?;
            cursor = cursor.saturating_add(page_len);
        }
        let committed = self.publish(&PublishRequest::HeadCasCommit {
            pub_id,
            device: self.pseudonym,
            rank,
            manifest_id,
            head_hash,
        })?;
        assert_status(committed.status, 200, "generation commit")?;
        Ok(manifest_id)
    }

    fn publish_captured_generation(
        &mut self,
        rank: u64,
        expected_manifest_id: Option<[u8; 16]>,
        marker: u8,
    ) -> Result<([u8; 16], [u8; 16]), String> {
        let pub_id = [marker; 16];
        let manifest_id = [marker.wrapping_add(1); 16];
        let object_id = [marker.wrapping_add(2); 16];
        let entry = [marker.wrapping_add(3); 16];
        let manifest = object_wire(
            self.id,
            manifest_id,
            marker.wrapping_add(4),
            ObjectType::Manifest,
        );
        let object = object_wire(
            self.id,
            object_id,
            marker.wrapping_add(5),
            ObjectType::Chunk,
        );
        let claims = vec![
            claim_for(manifest_id, ObjectType::Manifest, &manifest),
            claim_for(object_id, ObjectType::Chunk, &object),
        ];
        let receipt =
            self.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
        for (id, wire) in [(manifest_id, &manifest), (object_id, &object)] {
            let stored =
                self.client
                    .put_object(&real_worker::hex(&id), wire, Some((&receipt, &claims)))?;
            assert_status(stored.status, 200, "captured generation object PUT")?;
        }
        let declaration = PublicationDeclaration {
            entries: vec![PublicationEntry {
                entry_pseudonym: entry,
                disposition: PublicationDisposition::Captured,
                object_count: 1,
            }],
            closure: vec![claim_for(object_id, ObjectType::Chunk, &object)],
            support: vec![PublicationSupport {
                entry_pseudonym: entry,
                object_id,
            }],
        };
        let head_hash = [marker.wrapping_add(6); 32];
        assert_status(
            self.publish(&PublishRequest::HeadCasBegin {
                declaration: declaration.clone(),
                pub_id,
                device: self.pseudonym,
                rank,
                manifest_id,
                expected_manifest_id,
                head_hash,
            })?
            .status,
            200,
            "captured generation begin",
        )?;
        assert_status(
            self.publish(&PublishRequest::HeadCasPage {
                pub_id,
                cursor: 0,
                records: declaration.page(0).map_err(str::to_owned)?,
            })?
            .status,
            200,
            "captured generation page",
        )?;
        assert_status(
            self.publish(&PublishRequest::HeadCasCommit {
                pub_id,
                device: self.pseudonym,
                rank,
                manifest_id,
                head_hash,
            })?
            .status,
            200,
            "captured generation commit",
        )?;
        Ok((entry, object_id))
    }

    fn begin_empty_publication(
        &mut self,
        pub_id: [u8; 16],
        rank: u64,
        marker: u8,
        expires_at: u64,
    ) -> Result<usize, String> {
        let manifest_id = [marker; 16];
        let manifest = object_wire(
            self.id,
            manifest_id,
            marker.wrapping_add(1),
            ObjectType::Manifest,
        );
        let claims = vec![claim_for(manifest_id, ObjectType::Manifest, &manifest)];
        let receipt = self.reserve_and_claim(pub_id, expires_at, claims.clone())?;
        let stored = self.client.put_object(
            &real_worker::hex(&manifest_id),
            &manifest,
            Some((&receipt, &claims)),
        )?;
        assert_status(stored.status, 200, "abandoned publication manifest PUT")?;
        let begun = self.publish(&PublishRequest::HeadCasBegin {
            declaration: PublicationDeclaration {
                entries: Vec::new(),
                closure: Vec::new(),
                support: Vec::new(),
            },
            pub_id,
            device: self.pseudonym,
            rank,
            manifest_id,
            expected_manifest_id: None,
            head_hash: [marker.wrapping_add(2); 32],
        })?;
        assert_status(begun.status, 200, "abandoned publication head CAS begin")?;
        Ok(manifest.len())
    }

    fn reserve_and_claim(
        &mut self,
        pub_id: [u8; 16],
        expires_at: u64,
        claims: Vec<PublishClaim>,
    ) -> Result<ClaimReceipt, String> {
        let bytes = claims.iter().map(|claim| claim.wire_len).sum();
        let reserve = self.publish(&PublishRequest::Reserve {
            pub_id,
            bytes,
            expires_at,
        })?;
        assert_status(reserve.status, 200, "v2 reserve")?;
        let claim = self.publish(&PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id,
            claims,
        })?;
        assert_status(claim.status, 200, "v2 claim batch")?;
        match serde_json::from_slice::<PublishRouteReply>(&claim.body)
            .map_err(|error| format!("decode v2 claim reply: {error}"))?
        {
            PublishRouteReply::Claimed { claim_receipt, .. } => Ok(claim_receipt),
            other => Err(format!("unexpected v2 claim reply: {other:?}")),
        }
    }
}

fn claim_for(object_id: [u8; 16], object_type: ObjectType, wire: &[u8]) -> PublishClaim {
    PublishClaim {
        object_id,
        object_type: object_type as u8,
        wire_len: wire.len() as u64,
        wire_b3: *blake3::hash(wire).as_bytes(),
    }
}

fn object_wire(
    account_id: [u8; 16],
    object_id: [u8; 16],
    marker: u8,
    object_type: ObjectType,
) -> Vec<u8> {
    let context = ObjectContext {
        account_id,
        keyset_id: [0xB2; 16],
        key_epoch: 0,
        object_type,
        object_id,
        encoding: Encoding::Raw,
    };
    envelope::seal(&[0x42; 32], &context, &[marker; 24], &[marker; 96])
        .expect("fixed real-Worker envelope seals")
}

fn raw_sized_object_wire(
    account_id: [u8; 16],
    object_id: [u8; 16],
    marker: u8,
    object_type: ObjectType,
    raw_bytes: usize,
) -> Vec<u8> {
    let context = ObjectContext {
        account_id,
        keyset_id: [0xB2; 16],
        key_epoch: 0,
        object_type,
        object_id,
        encoding: Encoding::Raw,
    };
    envelope::seal(
        &[0x42; 32],
        &context,
        &[marker; 24],
        &vec![marker; raw_bytes],
    )
    .expect("sized real-Worker envelope seals")
}

fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock after epoch")
        .as_millis() as u64
}

fn lifecycle_write_is_observed_by_state_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let account = [0x31; 16];
    let device = SigningKey::from_bytes(&[0x32; 32]);
    let device_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x33; 16],
            device_pseudonym,
            recovery_authority_pubkey: [0x34; 32],
            bmk_commitment: [0x35; 32],
            wrapper_locator: [0x36; 32],
            ts: 1,
        },
    );
    let control_head = engram_core::control::record_hash(&record);
    let record = engram_core::control::record_to_bytes(&record);
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut client = harness.client_for_account(account)?;
    let request = serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1_000_000,
        "control_head": control_head,
        "control_record": record,
        "device": device_pseudonym,
    });
    let created = client.post_v2(account, "lifecycle", &request, V2Credential::AccountJwt)?;
    assert_status(created.status, 200, "lifecycle genesis")?;
    assert_bounded(created.row_counters(), 32, 128, "lifecycle genesis")?;

    let state = client.state(account)?;
    assert_status(state.status, 200, "state after genesis")?;
    let state_json = state.json()?;
    assert_equal(
        state_json["quota_bytes"].as_u64(),
        Some(1_000_000),
        "state observes quota",
    )?;
    assert_equal(
        state_json["control_head"].as_str(),
        Some(real_worker::hex(&control_head).as_str()),
        "state observes control head",
    )?;

    client.mint_worker_token(account, &device, control_head, 1)?;
    let denied = client.post_v2(account, "lifecycle", &request, V2Credential::WorkerToken)?;
    assert_status(denied.status, 403, "worker token lifecycle denial")?;
    Ok(())
}

fn roster_write_is_observed_by_chain_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let account = [0x41; 16];
    let device = SigningKey::from_bytes(&[0x42; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let genesis_record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x44; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: [0x45; 32],
            bmk_commitment: [0x46; 32],
            wrapper_locator: [0x47; 32],
            ts: 1,
        },
    );
    let genesis_head = engram_core::control::record_hash(&genesis_record);
    let genesis_record = engram_core::control::record_to_bytes(&genesis_record);
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut client = harness.client_for_account(account)?;
    let genesis = serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1_000_000,
        "control_head": genesis_head,
        "control_record": genesis_record,
        "device": pseudonym,
    });
    assert_status(
        client
            .post_v2(account, "lifecycle", &genesis, V2Credential::AccountJwt)?
            .status,
        200,
        "roster account genesis",
    )?;
    client.mint_worker_token(account, &device, genesis_head, 1)?;

    let second_key = SigningKey::from_bytes(&[0x43; 32]);
    let second_device =
        engram_core::cloud::sync::device_pseudonym(&second_key.verifying_key().to_bytes());
    let roster_record = engram_core::control::sign_record(
        genesis_head,
        1,
        &device,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: second_key.verifying_key().to_bytes(),
            device_pseudonym: second_device,
            ts: 2,
        },
    );
    let roster_head = engram_core::control::record_hash(&roster_record);
    let roster_record = engram_core::control::record_to_bytes(&roster_record);
    let raw_wire_hash = *blake3::hash(&roster_record).as_bytes();
    if raw_wire_hash == roster_head {
        return Err("control record_hash unexpectedly equals blake3(wire)".into());
    }
    let request = serde_json::json!({
        "operation": "control_head_cas",
        "expected_head": genesis_head,
        "new_head": roster_head,
        "seq": 1,
        "record": roster_record,
        "devices": [pseudonym, second_device],
    });
    let account_denied = client.post_v2(account, "roster", &request, V2Credential::AccountJwt)?;
    assert_status(account_denied.status, 403, "account JWT roster denial")?;
    let updated = client.post_v2(account, "roster", &request, V2Credential::WorkerToken)?;
    assert_status(updated.status, 200, "worker roster update")?;
    assert_bounded(updated.row_counters(), 32, 128, "roster update")?;

    // The account JWT reads the chain too: total-loss recovery has no device
    // to mint a worker token with, and must read the chain to build its reset.
    // Both credentials must see the same records.
    let account_chain = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_status(account_chain.status, 200, "account JWT chain read")?;
    let chain = client.get_v2(account, "chain?from=0", V2Credential::WorkerToken)?;
    assert_status(chain.status, 200, "worker chain read")?;
    assert_equal(
        account_chain.body.clone(),
        chain.body.clone(),
        "account JWT and worker token read the same chain",
    )?;
    if chain.body.len() <= 8 {
        return Err("chain read did not expose both committed control records".into());
    }
    if chain.header("x-engram-gc-alert").is_some()
        || chain.header("x-engram-quarantine-count").is_some()
    {
        return Err("retired v1 GC headers appeared on /chain".into());
    }
    let mut at = 0usize;
    let mut tail = None;
    while at < chain.body.len() {
        let len = u32::from_le_bytes(
            chain.body[at..at + 4]
                .try_into()
                .map_err(|_| "malformed chain frame")?,
        ) as usize;
        at += 4;
        tail = Some(chain.body[at..at + len].to_vec());
        at += len;
    }
    let tail = engram_core::control::record_from_bytes(tail.as_deref().ok_or("chain had no tail")?)
        .ok_or("chain tail was malformed")?;
    assert_equal(
        engram_core::control::record_hash(&tail),
        roster_head,
        "chain tail authenticates roster head",
    )?;

    let device_public = device.verifying_key().to_bytes();
    let challenge = client.get_v2_with_header(
        account,
        "sync-challenge",
        V2Credential::None,
        "x-engram-device-key",
        &real_worker::hex(&device_public),
    )?;
    let challenge: engram_core::cloud::sync::SyncChallenge =
        serde_json::from_slice(&challenge.body).map_err(|error| error.to_string())?;
    let secret = x25519_dalek::StaticSecret::from([0xA5; 32]);
    let request = engram_core::cloud::sync::sign_request(
        &device,
        challenge,
        now_ms(),
        x25519_dalek::PublicKey::from(&secret).to_bytes(),
    );
    let sealed = client.post_v2(
        account,
        "sync",
        &serde_json::to_value(request).map_err(|error| error.to_string())?,
        V2Credential::None,
    )?;
    let sealed: engram_core::cloud::sync::SealedSyncResponse =
        serde_json::from_slice(&sealed.body).map_err(|error| error.to_string())?;
    let synced = engram_core::cloud::sync::open_sync_response(&account, secret.to_bytes(), &sealed)
        .map_err(|error| format!("open sync response: {error:?}"))?;
    assert_equal(
        synced.current_head,
        roster_head,
        "sealed sync head equals canonical chain tail",
    )
    .map(|_| ())
}

fn required_runtime_mode_missing_exits_nonzero(
    _harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let missing = RuntimeAvailability::Missing("SKIPPED: wrangler missing".into());
    if evaluate_runtime_entry(true, &missing).is_ok() {
        return Err("required runtime mode must fail when runtime is missing".into());
    }
    if evaluate_runtime_entry(false, &missing).is_err() {
        return Err("normal mode must permit an ignored runtime trial".into());
    }
    Ok(())
}

/// The reaper must kill a runtime whose owning test process is gone and must
/// leave a runtime whose owner is alive untouched. Both arms use `sleep`
/// processes in their own process groups standing in for workerd, and the
/// dead owner is a real pid that has exited, not a made-up number.
#[cfg(unix)]
fn orphan_reaper_kills_dead_owners_and_spares_live_ones(
    _harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    fn spawn_group() -> Result<std::process::Child, String> {
        let mut command = Command::new("sleep");
        command.arg("300").process_group(0);
        command
            .spawn()
            .map_err(|error| format!("spawn sleep: {error}"))
    }
    fn alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    fn harness_dir(tag: &str) -> Result<std::path::PathBuf, String> {
        let dir = std::env::temp_dir().join(format!(
            "engram-real-worker-e2e-reaper-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)
            .map_err(|error| format!("create {}: {error}", dir.display()))?;
        Ok(dir)
    }

    // A pid that has genuinely exited: spawn and wait a trivial process.
    let mut exited = Command::new("true")
        .spawn()
        .map_err(|error| format!("spawn true: {error}"))?;
    let dead_owner = exited.id();
    exited
        .wait()
        .map_err(|error| format!("wait true: {error}"))?;

    let mut orphan = spawn_group()?;
    let orphan_dir = harness_dir("orphan")?;
    std::fs::write(
        orphan_dir.join("owner.json"),
        format!(
            r#"{{"owner_pid":{dead_owner},"worker_pgid":{}}}"#,
            orphan.id()
        ),
    )
    .map_err(|error| format!("write orphan record: {error}"))?;

    let mut live = spawn_group()?;
    let live_dir = harness_dir("live")?;
    std::fs::write(
        live_dir.join("owner.json"),
        format!(
            r#"{{"owner_pid":{},"worker_pgid":{}}}"#,
            std::process::id(),
            live.id()
        ),
    )
    .map_err(|error| format!("write live record: {error}"))?;

    if !alive(orphan.id()) || !alive(live.id()) {
        return Err("precondition: both stand-in runtimes must be alive before reaping".into());
    }

    let reaped = real_worker::reap_orphaned_harnesses();

    let orphan_gone = orphan
        .try_wait()
        .map_err(|error| format!("poll orphan: {error}"))?
        .is_some();
    let live_alive = alive(live.id());
    let _ = live.kill();
    let _ = live.wait();
    let _ = std::fs::remove_dir_all(&live_dir);

    if reaped < 1 {
        return Err(format!(
            "expected at least one reaped harness, got {reaped}"
        ));
    }
    if !orphan_gone {
        let _ = orphan.kill();
        return Err("runtime with a dead owner survived the reaper".into());
    }
    if orphan_dir.exists() {
        return Err("orphan harness directory was not removed".into());
    }
    if !live_alive {
        return Err("runtime with a live owner was killed by the reaper".into());
    }
    Ok(())
}

fn a_panic_inside_the_account_object_reaches_the_log(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    // A panic aborts the object: the caller sees only "instance no longer
    // active" and analytics records a bare `scriptThrewException`. The
    // runtime logs the panic's message ("Rust panic: ..."), so with
    // observability enabled in wrangler.toml the cause survives in the
    // retained logs. This trial pins that the message reaches the log.
    const MARK: &str = "Rust panic";
    const MESSAGE: &str = "deliberate test panic inside the account object";
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    // Every trial shares one runtime, so the account seed must be unique.
    let account = V2Account::create(&harness, 0x7c, 1_000_000)?;
    if harness.logs().contains(MESSAGE) {
        return Err("precondition: the log already holds the deliberate panic".into());
    }
    // The panic may surface as an error status or as a dropped connection,
    // depending on how the local runtime tears the object down. Either is a
    // failed request; only a 200 means the panic never happened.
    let outcome = match account.client.panic_test_object(account.id) {
        Ok(response) if response.status == 200 => {
            return Err("the deliberate panic did not fail the request".into())
        }
        Ok(response) => format!("status {}", response.status),
        Err(error) => format!("transport error: {error}"),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let logs = harness.logs();
        if logs.contains(MARK) && logs.contains(MESSAGE) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            let tail: Vec<&str> = logs
                .lines()
                .filter(|line| line.contains("panic") || line.contains("deliberate"))
                .take(30)
                .collect();
            return Err(format!(
                "a panic in the account object did not log '{MARK}' with its message \
                 ({outcome}); log lines mentioning a panic:\n{}",
                tail.join("\n")
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

fn negative_trial_retaining_row_fails_residual_assertion(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let account = V2Account::create(&harness, 0x51, 1_000_000)?;
    let retained = account.client.post_v2(
        account.id,
        "test-retain-row",
        &serde_json::json!({}),
        V2Credential::AccountJwt,
    )?;
    assert_status(retained.status, 200, "retain-row negative control")?;
    let sampler = account.client.state(account.id)?;
    let counters = sampler
        .row_counters()
        .ok_or_else(|| "retain-row sampler omitted counters".to_string())?;
    if counters.residual_live_rows == 0 {
        return Err("negative control failed to retain a materialised row".into());
    }
    Ok(())
}

fn negative_trial_forced_restart_fails_with_nonce_mismatch(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let account = V2Account::create(&harness, 0x52, 1_000_000)?;
    let graded = account.client.state(account.id)?;
    let before = graded
        .row_counters()
        .ok_or_else(|| "graded request omitted counters".to_string())?;
    harness.restart()?;
    let sampler = harness.client_for_account(account.id)?.state(account.id)?;
    let after = sampler
        .row_counters()
        .ok_or_else(|| "restart sampler omitted counters".to_string())?;
    if before.instance_nonce == after.instance_nonce {
        return Err("restart negative control did not change the instance nonce".into());
    }
    Ok(())
}

fn write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x53, 1_000_000)?;
    let object_id = [0x21; 16];
    let pub_id = [0x31; 16];
    let original = object_wire(account.id, object_id, 0x41, ObjectType::Chunk);
    let changed = object_wire(account.id, object_id, 0x42, ObjectType::Chunk);
    assert_equal(
        original.len(),
        changed.len(),
        "equal-length R2 control wires",
    )?;
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &original)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let first = account.client.put_object(
        &real_worker::hex(&object_id),
        &original,
        Some((&receipt, &claims)),
    )?;
    assert_status(
        first.status,
        200,
        &format!("initial object PUT: {}", first.text()),
    )?;
    let conflict = account.client.put_object(
        &real_worker::hex(&object_id),
        &changed,
        Some((&receipt, &claims)),
    )?;
    assert_status(conflict.status, 409, "changed-byte retry")?;
    let identical = account.client.put_object(
        &real_worker::hex(&object_id),
        &original,
        Some((&receipt, &claims)),
    )?;
    assert_status(identical.status, 200, "identical-byte retry")?;
    let after = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_status(after.status, 200, "object GET after retries")?;
    assert_equal(after.body, original, "write-once bytes remain unchanged")
}

fn canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x54, 1_000_000)?;
    let object_id = [0xAB; 16];
    let pub_id = [0x32; 16];
    let wire = object_wire(account.id, object_id, 0x51, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let lowercase = real_worker::hex(&object_id);
    let uppercase = lowercase.to_ascii_uppercase();
    assert_status(
        account
            .client
            .put_object(&uppercase, &wire, Some((&receipt, &claims)))?
            .status,
        400,
        "uppercase object PUT",
    )?;
    assert_status(
        account.client.get_object(&uppercase)?.status,
        400,
        "uppercase object GET",
    )?;
    let stored = account
        .client
        .put_object(&lowercase, &wire, Some((&receipt, &claims)))?;
    assert_status(
        stored.status,
        200,
        &format!("lowercase object PUT: {}", stored.text()),
    )?;
    let read = account.client.get_object(&lowercase)?;
    assert_status(read.status, 200, "lowercase object GET")?;
    assert_equal(read.body, wire, "lowercase exact-byte round trip")
}

fn expired_unfinalized_reservation_removes_bytes_and_refuses_late_put(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x55, 1_000_000)?;
    let pub_id = [0x71; 16];
    let object_id = [0x72; 16];
    let manifest_id = [0x73; 16];
    let object = object_wire(account.id, object_id, 0x74, ObjectType::Chunk);
    let manifest = object_wire(account.id, manifest_id, 0x75, ObjectType::Manifest);
    let claims = vec![
        claim_for(object_id, ObjectType::Chunk, &object),
        claim_for(manifest_id, ObjectType::Manifest, &manifest),
    ];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    for (id, wire) in [(object_id, &object), (manifest_id, &manifest)] {
        let stored =
            account
                .client
                .put_object(&real_worker::hex(&id), wire, Some((&receipt, &claims)))?;
        assert_status(stored.status, 200, "expiry fixture PUT")?;
    }
    let declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: [0x76; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 1,
        }],
        closure: vec![claim_for(object_id, ObjectType::Chunk, &object)],
        support: vec![PublicationSupport {
            entry_pseudonym: [0x76; 16],
            object_id,
        }],
    };
    let begun = account.publish(&PublishRequest::HeadCasBegin {
        pub_id,
        device: account.pseudonym,
        expected_manifest_id: None,
        rank: 1,
        manifest_id,
        head_hash: [0x77; 32],
        declaration,
    })?;
    assert_status(begun.status, 200, "staged publication before expiry")?;

    let key = format!(
        "{}/{}",
        real_worker::hex(&account.id),
        real_worker::hex(&object_id)
    );
    harness.land_claimed_bytes_and_expire_reservation(account.id, &key, &object, pub_id, 0)?;
    let mut observed_zero = false;
    for _ in 0..40 {
        let state = account.client.state(account.id)?;
        if state.json()?["used_bytes"].as_u64() == Some(0) {
            observed_zero = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !observed_zero {
        return Err("expired v2 reservation did not release charged bytes".into());
    }
    Ok(())
}

fn concurrent_abandoned_publications_all_release_quota(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x6f, 1_000_000)?;
    let deadline = now_ms().saturating_add(600_000);
    let mut charged = 0usize;
    let publications = [[0xa1; 16], [0xa2; 16], [0xa3; 16]];
    for (index, pub_id) in publications.into_iter().enumerate() {
        charged += account.begin_empty_publication(
            pub_id,
            index as u64 + 1,
            0xb1 + index as u8 * 3,
            deadline,
        )?;
    }
    let before_expiry = account.client.state(account.id)?.json()?;
    assert_equal(
        before_expiry["used_bytes"].as_u64(),
        Some(charged as u64),
        "all abandoned publications charge quota before expiry",
    )?;

    harness.with_worker_stopped(|persist_dir| {
        let (connection, file) = real_worker::open_account_do(persist_dir, account.id)?;
        let mut updated = 0;
        for pub_id in publications {
            updated += connection
                .execute(
                    "UPDATE v2_reservations SET expires_at=0 WHERE pub_id=?1",
                    rusqlite::params![pub_id.to_vec()],
                )
                .map_err(|error| {
                    format!(
                        "expire concurrent reservation in {}: {error}",
                        file.display()
                    )
                })?;
        }
        if updated != 3 {
            return Err(format!(
                "expected three concurrent reservations, updated {updated}"
            ));
        }
        connection
            .execute("UPDATE v2_tasks SET deadline=0 WHERE kind=11", [])
            .map_err(|error| {
                format!(
                    "make concurrent publication tasks due in {}: {error}",
                    file.display()
                )
            })?;
        Ok(())
    })?;

    for _ in 0..80 {
        let used = account.client.state(account.id)?.json()?["used_bytes"].as_u64();
        if used == Some(0) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let remaining = account.client.state(account.id)?.json()?["used_bytes"]
        .as_u64()
        .unwrap_or_default();
    Err(format!(
        "three abandoned publications did not all release quota: {remaining} bytes remain; the single-row task table leaves two reservations unreclaimed"
    ))
}

fn edge_forwards_the_enable_attestation_header_to_the_account_do(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let account = [0x56; 16];
    let device = SigningKey::from_bytes(&[0x57; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x58; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: [0x59; 32],
            bmk_commitment: [0x5A; 32],
            wrapper_locator: [0x5B; 32],
            ts: 1,
        },
    );
    let control_head = engram_core::control::record_hash(&record);
    let record = engram_core::control::record_to_bytes(&record);
    let client = harness.client_for_account(account)?;
    let request = serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1_000_000,
        "control_head": control_head,
        "control_record": record,
        "device": pseudonym,
    });
    let refused = client.post_v2_with_header(
        account,
        "lifecycle",
        &request,
        V2Credential::AccountJwt,
        "x-engram-enable-attestation",
        "not.a.valid.attestation",
    )?;
    assert_status(refused.status, 401, "forwarded malformed attestation")?;
    let control = client.post_v2(account, "lifecycle", &request, V2Credential::AccountJwt)?;
    assert_status(control.status, 200, "same genesis without attestation")
}

fn device_auth_request(
    account: &mut V2Account,
    device: &SigningKey,
    control_head: [u8; 32],
    marker: u8,
) -> Vec<u8> {
    let context = engram_core::client_ops::OpContext {
        account_id: account.id,
        control_head,
        account_generation: 1,
        expiry_do_ms: now_ms().saturating_add(120_000),
    };
    engram_core::client_ops::device_auth(
        device,
        &context,
        "engram-worker",
        900,
        [marker; 16],
        account.client.next_nonce(),
    )
}

fn auth_nonce_write_is_observed_by_replay_and_bearers_are_refused(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x58, 1_000_000)?;
    let device = account.device.clone();
    let control_head = account.control_head;
    let request = device_auth_request(&mut account, &device, control_head, 0x59);
    let bearer_refused = account.client.post_v2_bytes(
        account.id,
        "auth",
        request.clone(),
        V2Credential::AccountJwt,
    )?;
    assert_status(
        bearer_refused.status,
        403,
        "account JWT on bearer-less auth",
    )?;
    let minted = account
        .client
        .post_device_auth(account.id, request.clone())?;
    assert_status(minted.status, 200, "bearer-less DeviceAuth")?;
    let replay = account.client.post_device_auth(account.id, request)?;
    assert_status(replay.status, 409, "DeviceAuth nonce replay observes write")
}

fn stale_roster_projection_rebuilds_before_rekeyed_device_auth(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x59, 1_000_000)?;
    let rotated = SigningKey::from_bytes(&[0x6a; 32]);
    let rotated_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&rotated.verifying_key().to_bytes());
    let added = engram_core::control::sign_record(
        account.control_head,
        1,
        &account.device,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: rotated.verifying_key().to_bytes(),
            device_pseudonym: rotated_pseudonym,
            ts: 2,
        },
    );
    let added_head = engram_core::control::record_hash(&added);
    let added_response = account.client.post_v2(
        account.id,
        "roster",
        &serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": account.control_head,
            "new_head": added_head,
            "seq": 1,
            "record": engram_core::control::record_to_bytes(&added),
            "devices": [account.pseudonym, rotated_pseudonym],
        }),
        V2Credential::WorkerToken,
    )?;
    assert_status(added_response.status, 200, "v2 roster add before rekey")?;
    account
        .client
        .mint_worker_token(account.id, &account.device, added_head, 1)?;

    let removed = engram_core::control::sign_record(
        added_head,
        2,
        &account.device,
        engram_core::control::RecordBody::RosterRevoke {
            revoked_pubkey: account.device.verifying_key().to_bytes(),
            reason_class: 1,
            ts: 3,
        },
    );
    let new_head = engram_core::control::record_hash(&removed);
    let changed = account.client.post_v2(
        account.id,
        "roster",
        &serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": added_head,
            "new_head": new_head,
            "seq": 2,
            "record": engram_core::control::record_to_bytes(&removed),
            "devices": [rotated_pseudonym],
        }),
        V2Credential::WorkerToken,
    )?;
    if changed.status != 200 {
        return Err(format!("v2 roster rekey: {}", changed.text()));
    }

    let old = account.device.clone();
    let retired_request = device_auth_request(&mut account, &old, new_head, 0x5b);
    let retired = account
        .client
        .post_device_auth(account.id, retired_request)?;
    assert_status(retired.status, 403, "retired device auth")?;
    let rotated_request = device_auth_request(&mut account, &rotated, new_head, 0x5c);
    let accepted = account
        .client
        .post_device_auth(account.id, rotated_request.clone())?;
    assert_status(accepted.status, 200, "rekeyed device auth")?;
    let replay = account
        .client
        .post_device_auth(account.id, rotated_request)?;
    assert_status(replay.status, 409, "rekeyed auth durable nonce")
}

fn device_auth_cold_backfill_does_not_hydrate_populated_objects(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x5a, 1_000_000)?;
    let pub_id = [0x81; 16];
    let object_id = [0x82; 16];
    let wire = object_wire(account.id, object_id, 0x83, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let stored = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_status(stored.status, 200, "populated object before auth restart")?;
    harness.restart()?;

    let device = account.device.clone();
    let control_head = account.control_head;
    let request = device_auth_request(&mut account, &device, control_head, 0x84);
    let minted = account
        .client
        .post_device_auth(account.id, request.clone())?;
    assert_status(minted.status, 200, "cold row-backed DeviceAuth")?;
    let replay = account.client.post_device_auth(account.id, request)?;
    assert_status(replay.status, 409, "cold DeviceAuth nonce replay")
}

/// A typed refusal: the HTTP status and the `code` the Worker names.
fn assert_refusal(
    response: &real_worker::HttpResponse,
    status: u16,
    code: &str,
    label: &str,
) -> Result<(), String> {
    let named = response
        .json()
        .ok()
        .and_then(|value| value["code"].as_str().map(str::to_owned));
    if response.status == status && named.as_deref() == Some(code) {
        Ok(())
    } else {
        Err(format!(
            "{label}: expected HTTP {status} {code}, got {} {}",
            response.status,
            response.text()
        ))
    }
}

/// Decode the length-prefixed record stream `GET /a/:id/chain` serves.
fn decode_chain(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut records = Vec::new();
    let mut at = 0usize;
    while at < body.len() {
        let len = body
            .get(at..at + 4)
            .and_then(|prefix| prefix.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or("malformed chain frame")? as usize;
        at += 4;
        records.push(
            body.get(at..at + len)
                .ok_or("truncated chain frame")?
                .to_vec(),
        );
        at += len;
    }
    Ok(records)
}

/// Run the sync challenge and signed sync request for `key`, returning the
/// sync POST's status.
fn sync_status(
    client: &real_worker::WorkerClient,
    account: [u8; 16],
    key: &SigningKey,
) -> Result<u16, String> {
    let challenge = client.get_v2_with_header(
        account,
        "sync-challenge",
        V2Credential::None,
        "x-engram-device-key",
        &real_worker::hex(&key.verifying_key().to_bytes()),
    )?;
    assert_status(challenge.status, 200, "sync challenge")?;
    let challenge: engram_core::cloud::sync::SyncChallenge =
        serde_json::from_slice(&challenge.body).map_err(|error| error.to_string())?;
    let secret = x25519_dalek::StaticSecret::from([0xA6; 32]);
    let request = engram_core::cloud::sync::sign_request(
        key,
        challenge,
        now_ms(),
        x25519_dalek::PublicKey::from(&secret).to_bytes(),
    );
    Ok(client
        .post_v2(
            account,
            "sync",
            &serde_json::to_value(request).map_err(|error| error.to_string())?,
            V2Credential::None,
        )?
        .status)
}

/// Land `record` through the roster CAS with the client's worker token.
fn roster_append(
    account: &V2Account,
    record: &engram_core::control::ControlRecord,
    devices: &[[u8; 16]],
) -> Result<real_worker::HttpResponse, String> {
    account.client.post_v2(
        account.id,
        "roster",
        &serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": record.parent,
            "new_head": engram_core::control::record_hash(record),
            "seq": record.seq,
            "record": engram_core::control::record_to_bytes(record),
            "devices": devices,
        }),
        V2Credential::WorkerToken,
    )
}

/// The recovery route: a RECOVERY_RESET under the account JWT from a caller
/// that is not on the roster. Every refusal names its reason, nothing moves
/// until the genuine reset lands, and the recovered key then identifies as the
/// pseudonym its reset bound, which is not derived from the key.
fn recovery_write_is_observed_by_chain_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
    let account = [0xC1; 16];
    let device = SigningKey::from_bytes(&[0xC2; 32]);
    let recovery = SigningKey::from_bytes(&[0xC3; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let genesis = sign_record(
        [0; 32],
        0,
        &device,
        RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x64; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
            bmk_commitment: [0x65; 32],
            wrapper_locator: [0x66; 32],
            ts: 1,
        },
    );
    let head = record_hash(&genesis);
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut client = harness.client_for_account(account)?;
    let created = client.post_v2(
        account,
        "lifecycle",
        &serde_json::json!({
            "operation": "genesis_create",
            "account_generation": 1,
            "quota_bytes": 1_000_000,
            "control_head": head,
            "control_record": record_to_bytes(&genesis),
            "device": pseudonym,
        }),
        V2Credential::AccountJwt,
    )?;
    assert_status(created.status, 200, "recovery account genesis")?;

    // The recovered identity, as the recovery derivation produces it: a
    // pseudonym that is not the key's derived pseudonym.
    let recovered = SigningKey::from_bytes(&[0x67; 32]);
    let recovered_pseudonym = [0x68; 16];
    if recovered_pseudonym
        == engram_core::cloud::sync::device_pseudonym(&recovered.verifying_key().to_bytes())
    {
        return Err("the fixture pseudonym must not be the derived one".into());
    }
    let reset_signed_by = |signer: &SigningKey| {
        record_to_bytes(&sign_record(
            head,
            1,
            signer,
            RecordBody::RecoveryReset {
                new_device_pubkey: recovered.verifying_key().to_bytes(),
                device_pseudonym: recovered_pseudonym,
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                wrapper_epoch: 0,
                ts: 2,
            },
        ))
    };
    let reset = reset_signed_by(&recovery);
    let body = |wire: &[u8]| serde_json::json!({ "record": wire });

    let before = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_status(before.status, 200, "account JWT chain read before recovery")?;

    let unauthenticated = client.post_v2(account, "recovery", &body(&reset), V2Credential::None)?;
    assert_status(unauthenticated.status, 401, "recovery with no credential")?;
    client.mint_worker_token(account, &device, head, 1)?;
    let by_token = client.post_v2(
        account,
        "recovery",
        &body(&reset),
        V2Credential::WorkerToken,
    )?;
    assert_refusal(
        &by_token,
        403,
        "worker_token_forbidden",
        "recovery under a worker token",
    )?;
    let forged = client.post_v2(
        account,
        "recovery",
        &body(&reset_signed_by(&device)),
        V2Credential::AccountJwt,
    )?;
    assert_refusal(
        &forged,
        403,
        "recovery_reset_unauthorized",
        "reset signed by a key that is not the recovery authority",
    )?;
    // Valid for the chain fold (the enrolled device may add a device), so only
    // the record-type restriction can refuse it here.
    let add = record_to_bytes(&sign_record(
        head,
        1,
        &device,
        RecordBody::RosterAdd {
            new_pubkey: SigningKey::from_bytes(&[0x69; 32])
                .verifying_key()
                .to_bytes(),
            device_pseudonym: [0x6a; 16],
            ts: 2,
        },
    ));
    let wrong_type = client.post_v2(account, "recovery", &body(&add), V2Credential::AccountJwt)?;
    assert_refusal(
        &wrong_type,
        403,
        "recovery_reset_required",
        "a ROSTER_ADD on the recovery path",
    )?;
    let unchanged = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_equal(
        unchanged.body,
        before.body,
        "refused recovery appends leave the chain unchanged",
    )?;

    let landed = client.post_v2(account, "recovery", &body(&reset), V2Credential::AccountJwt)?;
    assert_status(landed.status, 200, "genuine RECOVERY_RESET")?;
    let chain = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_status(chain.status, 200, "account JWT chain read after recovery")?;
    let chain = decode_chain(&chain.body)?;
    assert_equal(chain.len(), 2, "genesis and the reset")?;
    assert_equal(
        chain[1].clone(),
        reset.clone(),
        "served chain ends with the reset",
    )?;
    let new_head = record_hash(
        &engram_core::control::record_from_bytes(&reset).ok_or("reset does not decode")?,
    );
    let state = client
        .get_v2(account, "state", V2Credential::AccountJwt)?
        .json()?;
    assert_equal(
        state["control_head"].as_str().map(str::to_owned),
        Some(real_worker::hex(&new_head)),
        "Worker head is the reset's record hash",
    )?;
    let mut roster: Vec<String> =
        serde_json::from_value(state["roster"].clone()).map_err(|error| error.to_string())?;
    roster.sort();
    let mut expected = vec![
        real_worker::hex(&pseudonym),
        real_worker::hex(&recovered_pseudonym),
    ];
    expected.sort();
    assert_equal(roster, expected, "roster holds the recovered device")?;

    let replay = client.post_v2(account, "recovery", &body(&reset), V2Credential::AccountJwt)?;
    assert_refusal(
        &replay,
        409,
        "control_head_mismatch",
        "a reset whose parent is no longer the head",
    )?;

    let context = engram_core::client_ops::OpContext {
        account_id: account,
        control_head: new_head,
        account_generation: 1,
        expiry_do_ms: now_ms().saturating_add(120_000),
    };
    let nonce = client.next_nonce();
    let minted = client.post_device_auth(
        account,
        engram_core::client_ops::device_auth(
            &recovered,
            &context,
            "engram-worker",
            900,
            [0x6b; 16],
            nonce,
        ),
    )?;
    assert_status(minted.status, 200, "recovered key mints a worker token")?;
    assert_status(
        sync_status(&client, account, &recovered)?,
        200,
        "recovered key syncs",
    )
}

/// Identity is the chain's binding, not a derivation from the key. A
/// ROSTER_ADD may bind a key under any pseudonym; a key whose derived
/// pseudonym happens to be on the roster, but which no record bound, must be
/// refused. After a ROSTER_REKEY the pseudonym belongs to the new key and the
/// old key is refused.
fn chain_bound_identity_governs_mint_and_sync_across_add_and_rekey(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{record_hash, sign_record, RecordBody};
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    // V2Account::create uses the marker for the account and marker+1..=5 for
    // its own fixtures, so these keys start past that range.
    let mut account = V2Account::create(&harness, 0xC5, 1_000_000)?;
    let bound = SigningKey::from_bytes(&[0xD1; 32]);
    let squatter = SigningKey::from_bytes(&[0xD2; 32]);
    let squatted = engram_core::cloud::sync::device_pseudonym(&squatter.verifying_key().to_bytes());
    let add = sign_record(
        account.control_head,
        1,
        &account.device,
        RecordBody::RosterAdd {
            new_pubkey: bound.verifying_key().to_bytes(),
            device_pseudonym: squatted,
            ts: 2,
        },
    );
    let added = roster_append(&account, &add, &[account.pseudonym, squatted])?;
    assert_status(
        added.status,
        200,
        "ROSTER_ADD under another key's pseudonym",
    )?;
    let added_head = record_hash(&add);

    let request = device_auth_request(&mut account, &squatter, added_head, 0x70);
    let refused = account.client.post_device_auth(account.id, request)?;
    assert_refusal(
        &refused,
        403,
        "device_not_enrolled",
        "a key the chain never bound, whose derived pseudonym is on the roster",
    )?;
    assert_status(
        sync_status(&account.client, account.id, &squatter)?,
        403,
        "unbound key sync",
    )?;
    let request = device_auth_request(&mut account, &bound, added_head, 0x71);
    let minted = account.client.post_device_auth(account.id, request)?;
    assert_status(minted.status, 200, "the bound key mints")?;
    assert_status(
        sync_status(&account.client, account.id, &bound)?,
        200,
        "the bound key syncs",
    )?;

    let fresh = SigningKey::from_bytes(&[0xD3; 32]);
    let rekey = sign_record(
        added_head,
        2,
        &bound,
        RecordBody::RosterRekey {
            old_pubkey: bound.verifying_key().to_bytes(),
            new_pubkey: fresh.verifying_key().to_bytes(),
            device_pseudonym: squatted,
            ts: 3,
        },
    );
    account
        .client
        .mint_worker_token(account.id, &account.device, added_head, 1)?;
    let rekeyed = roster_append(&account, &rekey, &[account.pseudonym, squatted])?;
    assert_status(rekeyed.status, 200, "ROSTER_REKEY")?;
    let rekey_head = record_hash(&rekey);
    let request = device_auth_request(&mut account, &bound, rekey_head, 0x72);
    let retired = account.client.post_device_auth(account.id, request)?;
    assert_refusal(
        &retired,
        403,
        "device_not_enrolled",
        "the pre-rekey key after its binding moved",
    )?;
    assert_status(
        sync_status(&account.client, account.id, &bound)?,
        403,
        "the pre-rekey key syncs",
    )?;
    let request = device_auth_request(&mut account, &fresh, rekey_head, 0x73);
    let minted = account.client.post_device_auth(account.id, request)?;
    assert_status(minted.status, 200, "the rekeyed key mints")?;
    assert_status(
        sync_status(&account.client, account.id, &fresh)?,
        200,
        "the rekeyed key syncs",
    )
}

/// An account created before key bindings were stored has roster rows and no
/// bindings. The first identity lookup that misses rebuilds them from the
/// stored chain, so enrolled keys keep minting and unbound keys stay refused.
fn roster_key_bindings_backfill_from_the_stored_chain(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{record_hash, sign_record, RecordBody};
    let mut harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0xD5, 1_000_000)?;
    let added = SigningKey::from_bytes(&[0xE1; 32]);
    let added_pseudonym = [0xE2; 16];
    let add = sign_record(
        account.control_head,
        1,
        &account.device,
        RecordBody::RosterAdd {
            new_pubkey: added.verifying_key().to_bytes(),
            device_pseudonym: added_pseudonym,
            ts: 2,
        },
    );
    let appended = roster_append(&account, &add, &[account.pseudonym, added_pseudonym])?;
    assert_status(appended.status, 200, "ROSTER_ADD before the backfill")?;
    let head = record_hash(&add);
    let mut expected = vec![
        (account.device.verifying_key().to_bytes(), account.pseudonym),
        (added.verifying_key().to_bytes(), added_pseudonym),
    ];
    expected.sort();
    assert_equal(
        harness.roster_key_bindings(account.id)?,
        expected.clone(),
        "bindings written with the append",
    )?;

    assert_equal(
        harness.clear_roster_key_bindings(account.id)?,
        2,
        "pre-binding account fixture",
    )?;
    let stranger = SigningKey::from_bytes(&[0xE3; 32]);
    let request = device_auth_request(&mut account, &stranger, head, 0x78);
    let refused = account.client.post_device_auth(account.id, request)?;
    assert_refusal(
        &refused,
        403,
        "device_not_enrolled",
        "an unbound key after the backfill",
    )?;
    assert_equal(
        harness.roster_key_bindings(account.id)?,
        expected,
        "the missing lookup rebuilt every binding from the chain",
    )?;

    assert_equal(
        harness.clear_roster_key_bindings(account.id)?,
        2,
        "pre-binding account fixture again",
    )?;
    let request = device_auth_request(&mut account, &added, head, 0x79);
    let minted = account.client.post_device_auth(account.id, request)?;
    assert_status(
        minted.status,
        200,
        "an enrolled key mints on a pre-binding account",
    )
}

fn restore_write_is_observed_by_renew_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x5b, 1_000_000)?;
    account.publish_skipped_generation(1, None)?;
    let pin_id = [0x91; 16];
    let set = serde_json::json!({
        "operation": "pin_set",
        "pin_id": pin_id,
        "device": account.pseudonym,
        "rank": 1,
        "expires_at": now_ms().saturating_add(600_000),
    });
    let denied = account
        .client
        .post_v2(account.id, "restore", &set, V2Credential::AccountJwt)?;
    assert_status(denied.status, 403, "account JWT restore denial")?;
    let pinned = account
        .client
        .post_v2(account.id, "restore", &set, V2Credential::WorkerToken)?;
    assert_status(pinned.status, 200, "restore pin set")?;
    let renewed = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({
            "operation": "pin_renew",
            "pin_id": pin_id,
            "expires_at": now_ms().saturating_add(900_000),
        }),
        V2Credential::WorkerToken,
    )?;
    assert_status(renewed.status, 200, "pin renew observes existing pin")?;
    let released = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({"operation": "pin_release", "pin_id": pin_id}),
        V2Credential::WorkerToken,
    )?;
    assert_status(released.status, 200, "pin release")
}

fn oversize_object_gets_typed_edge_buffer_refusal_and_ordinary_objects_stay_whole(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x70, 32 * 1024 * 1024)?;
    let safe_ciphertext_bytes = 5 * 1024 * 1024 / 4;

    for (marker, object_type) in [(0x71, ObjectType::Chunk), (0x72, ObjectType::Slab)] {
        let object_id = [marker; 16];
        let wire = raw_sized_object_wire(
            account.id,
            object_id,
            marker,
            object_type,
            safe_ciphertext_bytes - 32,
        );
        assert_equal(
            wire.len(),
            safe_ciphertext_bytes + engram_core::fmt::OBJECT_HEADER_LEN,
            "ordinary object remains one measured-safe wire body",
        )?;
        let claims = vec![claim_for(object_id, object_type, &wire)];
        let receipt = account.reserve_and_claim(
            [marker.wrapping_add(0x40); 16],
            now_ms().saturating_add(600_000),
            claims.clone(),
        )?;
        let stored = account.client.put_object(
            &real_worker::hex(&object_id),
            &wire,
            Some((&receipt, &claims)),
        )?;
        assert_status(stored.status, 200, "ordinary object at safe class")?;
        let fetched = account.client.get_object(&real_worker::hex(&object_id))?;
        assert_status(fetched.status, 200, "ordinary object GET")?;
        assert_equal(fetched.body, wire, "ordinary object exact bytes")?;
    }

    let marker = 0x73;
    let object_id = [marker; 16];
    let wire = raw_sized_object_wire(
        account.id,
        object_id,
        marker,
        ObjectType::Chunk,
        engram_core::chunker::MAX_CHUNK,
    );
    assert_equal(
        wire.len() as u64,
        engram_core::envelope::wire_cap(ObjectType::Chunk),
        "maximum legal chunk wire size",
    )?;
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt = account.reserve_and_claim(
        [marker.wrapping_add(0x40); 16],
        now_ms().saturating_add(600_000),
        claims.clone(),
    )?;
    let stored = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_status(stored.status, 200, "maximum legal chunk edge admission")?;
    let fetched = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_status(fetched.status, 200, "maximum legal chunk GET")?;
    assert_equal(fetched.body, wire, "maximum legal chunk exact bytes")?;

    let object_id = [0x74; 16];
    // Opaque bytes exercise the Content-Length guard before envelope parsing;
    // uploaded producers cannot seal a body above this limit.
    let body = vec![0x74; engram_core::envelope::EDGE_OBJECT_WIRE_LIMIT as usize + 1];
    let refused = account
        .client
        .put_object(&real_worker::hex(&object_id), &body, None)?;
    assert_status(refused.status, 413, "edge buffer limit")?;
    assert_equal(
        refused.json()?["code"].as_str(),
        Some("object_exceeds_edge_buffer_limit"),
        "edge buffer refusal code",
    )
}

fn resent_stored_object_is_answered_without_writing_r2_again(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    // Production evidence this pins: re-sending an object R2 already held, at
    // 1,835,051 bytes, made the conditional put throw "Network connection
    // lost" on every attempt, which blocked a resumed publication. The local
    // runtime does not reproduce that transport failure, so the test asserts
    // the property that removes it: a re-send never reaches the R2 write.
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x75, 32 * 1024 * 1024)?;
    let marker = 0x76;
    let object_id = [marker; 16];
    // The size class that failed in production, not a toy body.
    let wire = raw_sized_object_wire(
        account.id,
        object_id,
        marker,
        ObjectType::Chunk,
        1_835_051 - engram_core::fmt::OBJECT_HEADER_LEN - 32,
    );
    assert_equal(wire.len(), 1_835_051, "fixture is the production size")?;
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt = account.reserve_and_claim(
        [marker.wrapping_add(0x40); 16],
        now_ms().saturating_add(600_000),
        claims.clone(),
    )?;
    let put = |label: &str| -> Result<Option<String>, String> {
        let response = account.client.put_object(
            &real_worker::hex(&object_id),
            &wire,
            Some((&receipt, &claims)),
        )?;
        assert_status(response.status, 200, label)?;
        Ok(response.header("x-engram-test-r2-put").map(str::to_string))
    };

    // Control: the first send writes R2. Without this arm, a handler that
    // never wrote at all would satisfy the re-send assertion below.
    assert_equal(
        put("first send")?.as_deref(),
        Some("attempted"),
        "first send writes R2",
    )?;
    for attempt in 0..2 {
        assert_equal(
            put("re-send")?.as_deref(),
            Some("skipped"),
            &format!("re-send {attempt} is answered from the stored object"),
        )?;
    }
    let fetched = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_status(fetched.status, 200, "stored object GET")?;
    assert_equal(fetched.body, wire, "stored object exact bytes")
}

fn put_object_write_is_observed_by_get_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x5c, 1_000_000)?;
    let pub_id = [0x92; 16];
    let object_id = [0x93; 16];
    let wire = object_wire(account.id, object_id, 0x94, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let account_client = harness.client_for_account(account.id)?;
    let denied = account_client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_status(denied.status, 403, "account JWT object PUT denial")?;

    let mut forged = receipt.clone();
    forged.mac[0] ^= 1;
    let refused = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&forged, &claims)),
    )?;
    assert_status(refused.status, 403, "forged claim receipt")?;
    assert_equal(
        refused.json()?["code"].as_str(),
        Some("claim_receipt_invalid"),
        "forged receipt status code",
    )?;
    let cross_domain = account.client.put_object_with_domain(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
        Some("session"),
    )?;
    assert_status(cross_domain.status, 403, "cross-domain receipt forgery")?;
    assert_equal(
        cross_domain.json()?["code"].as_str(),
        Some("claim_receipt_domain_mismatch"),
        "cross-domain receipt status code",
    )?;

    let expiring_id = [0x95; 16];
    let expiring_wire = object_wire(account.id, expiring_id, 0x96, ObjectType::Chunk);
    let expiring_claims = vec![claim_for(expiring_id, ObjectType::Chunk, &expiring_wire)];
    let expiring_receipt = account.reserve_and_claim(
        [0x97; 16],
        now_ms().saturating_add(1_000),
        expiring_claims.clone(),
    )?;
    let expired = account.client.put_object(
        &real_worker::hex(&expiring_id),
        &expiring_wire,
        Some((&expiring_receipt, &expiring_claims)),
    )?;
    assert_status(expired.status, 409, "expiring claim receipt")?;
    assert_equal(
        expired.json()?["code"].as_str(),
        Some("claim_receipt_expired"),
        "expired receipt status code",
    )?;

    let stored = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_status(stored.status, 200, "worker object PUT")?;
    let counters = stored
        .row_counters()
        .ok_or_else(|| "edge-only PUT omitted row counters".to_string())?;
    assert_equal(counters.rows_read, 0, "edge-only PUT account rows read")?;
    assert_equal(
        counters.rows_written,
        0,
        "edge-only PUT account rows written",
    )?;
    let observed = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_status(observed.status, 200, "object GET observes PUT")?;
    assert_equal(observed.body, wire, "object GET exact bytes")
}

fn purge_write_is_observed_by_object_absence_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x5d, 1_000_000)?;
    let pub_id = [0x95; 16];
    let object_id = [0x96; 16];
    let wire = object_wire(account.id, object_id, 0x97, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    assert_status(
        account
            .client
            .put_object(
                &real_worker::hex(&object_id),
                &wire,
                Some((&receipt, &claims)),
            )?
            .status,
        200,
        "purge fixture PUT",
    )?;
    let requested = account.client.post_v2(
        account.id,
        "lifecycle",
        &serde_json::json!({"operation": "purge_request"}),
        V2Credential::AccountJwt,
    )?;
    assert_status(requested.status, 200, "account purge request")?;
    let denied = account
        .client
        .delete_v2(account.id, "purge", V2Credential::AccountJwt)?;
    assert_status(denied.status, 403, "account JWT purge execution denial")?;
    let executed = account
        .client
        .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
    assert_status(executed.status, 200, "worker purge execution")?;
    let observed = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_status(observed.status, 404, "purge removes object bytes")
}

/// The purge trial above observes R2 object absence, which is what a client
/// can see. It says nothing about the Durable Object's own rows, and a purge
/// that clears the table families its code happens to name would pass it while
/// leaving state behind — state that resurfaces at the next enrolment looking
/// like a fresh defect rather than an incomplete purge. So: populate several
/// row families, purge, then count rows in every `v2_` table the database
/// actually holds (enumerated from `sqlite_master`, not from a list written
/// beside the purge), and require the account to be genesis-able afterwards.
/// The second half is what catches a surviving `purging` register, which would
/// refuse every write on a freshly enrolled account.
fn purge_clears_every_v2_row_family_and_leaves_the_account_enrollable(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x6e, 4_000_000)?;
    populate_v2_entries(&mut account, 26)?;
    let object_id = [0x6f; 16];
    let pub_id = [0x70; 16];
    let wire = object_wire(account.id, object_id, 0x71, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    assert_status(
        account
            .client
            .put_object(
                &real_worker::hex(&object_id),
                &wire,
                Some((&receipt, &claims)),
            )?
            .status,
        200,
        "purge residue fixture PUT",
    )?;
    let before = harness
        .v2_row_residue(account.id)?
        .ok_or_else(|| "populated account has no Durable Object database".to_string())?;
    let populated: Vec<&(String, i64)> = before.iter().filter(|(_, count)| *count > 0).collect();
    if populated.len() < 4 {
        return Err(format!(
            "fixture did not populate enough row families to make the residue check meaningful: {populated:?}"
        ));
    }
    let requested = account.client.post_v2(
        account.id,
        "lifecycle",
        &serde_json::json!({"operation": "purge_request"}),
        V2Credential::AccountJwt,
    )?;
    assert_status(requested.status, 200, "purge request")?;
    loop {
        let executed = account
            .client
            .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
        assert_status(executed.status, 200, "purge execution slice")?;
        let body: serde_json::Value = serde_json::from_slice(&executed.body)
            .map_err(|error| format!("purge slice body: {error}"))?;
        if body["complete"].as_bool() == Some(true) {
            break;
        }
    }
    if let Some(after) = harness.v2_row_residue(account.id)? {
        let residue: Vec<&(String, i64)> = after.iter().filter(|(_, count)| *count > 0).collect();
        if !residue.is_empty() {
            return Err(format!("purge left rows behind: {residue:?}"));
        }
        if after.is_empty() {
            return Err("residue reader found no v2 tables to count, so it proved nothing".into());
        }
    }
    let reenrolled = V2Account::create(&harness, 0x6e, 4_000_000)?;
    let state = reenrolled.client.state(reenrolled.id)?;
    assert_status(state.status, 200, "state read after re-enrolment")?;
    Ok(())
}

fn wrapper_write_is_observed_by_get_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let account = V2Account::create(&harness, 0x5e, 1_000_000)?;
    let locator = [0x98; 32];
    let mut wire = vec![0x99; 96];
    wire[..4].copy_from_slice(b"ENGW");
    let denied = account
        .client
        .put_wrapper(&locator, &wire, V2Credential::WorkerToken)?;
    assert_status(denied.status, 403, "worker token wrapper denial")?;
    let stored = account
        .client
        .put_wrapper(&locator, &wire, V2Credential::AccountJwt)?;
    assert_status(stored.status, 200, "account wrapper PUT")?;
    let observed = account
        .client
        .get_wrapper(&locator, V2Credential::AccountJwt)?;
    assert_status(observed.status, 200, "wrapper GET observes PUT")?;
    assert_equal(observed.body, wire, "wrapper GET exact bytes")
}

fn perform_sync(account: &mut V2Account) -> Result<real_worker::HttpResponse, String> {
    let device_public = account.device.verifying_key().to_bytes();
    let challenge_response = account.client.get_v2_with_header(
        account.id,
        "sync-challenge",
        V2Credential::None,
        "x-engram-device-key",
        &real_worker::hex(&device_public),
    )?;
    assert_status(challenge_response.status, 200, "sync challenge")?;
    let challenge: engram_core::cloud::sync::SyncChallenge =
        serde_json::from_slice(&challenge_response.body).map_err(|error| error.to_string())?;
    let request =
        engram_core::cloud::sync::sign_request(&account.device, challenge, now_ms(), [0xa5; 32]);
    account.client.post_v2(
        account.id,
        "sync",
        &serde_json::to_value(request).map_err(|error| error.to_string())?,
        V2Credential::None,
    )
}

fn sync_write_is_observed_by_challenge_replay(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x63, 1_000_000)?;
    let first = perform_sync(&mut account)?;
    assert_status(first.status, 200, "signed sync")?;
    let replay = perform_sync(&mut account)?;
    assert_status(replay.status, 200, "fresh sync after nonce write")
}

fn reclamation_write_is_observed_by_delete_claim(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x64, 1_000_000)?;
    let (entry, object_id) = account.publish_captured_generation(1, None, 0xa6)?;
    let now = now_ms().saturating_add(400_000);
    let demote = serde_json::json!({
        "operation": "demote",
        "device": account.pseudonym,
        "rank": 1,
        "entry": entry,
        "now_ms": now,
    });
    let denied =
        account
            .client
            .post_v2(account.id, "reclamation", &demote, V2Credential::AccountJwt)?;
    assert_status(denied.status, 403, "account JWT reclamation denial")?;
    let demoted = account.client.post_v2(
        account.id,
        "reclamation",
        &demote,
        V2Credential::WorkerToken,
    )?;
    assert_status(demoted.status, 200, "entry demotion")?;
    let claimed = account.client.post_v2(
        account.id,
        "reclamation",
        &serde_json::json!({
            "operation": "delete_claim",
            "object_id": object_id,
            "now_ms": now.saturating_add(400_000),
        }),
        V2Credential::WorkerToken,
    )?;
    assert_status(claimed.status, 200, "delete claim observes demotion")
}

fn populate_v2_entries(account: &mut V2Account, total: usize) -> Result<(), String> {
    const GENERATIONS: usize = 13;
    if !(GENERATIONS..=GENERATIONS * 4_096).contains(&total) {
        return Err("scale fixture is outside the thirteen-generation envelope".into());
    }
    let base = total / GENERATIONS;
    let remainder = total % GENERATIONS;
    let mut expected = None;
    for generation in 0..GENERATIONS {
        let batch = base + usize::from(generation < remainder);
        let rank = generation as u64 + 1;
        expected = Some(account.publish_skipped_batch(rank, expected, batch)?);
    }
    Ok(())
}

fn require_counters(
    response: &real_worker::HttpResponse,
    label: &str,
) -> Result<real_worker::ResponseRowCounters, String> {
    response
        .row_counters()
        .ok_or_else(|| format!("{label}: missing row counters"))
}

fn grade_row_families(
    account: &mut V2Account,
) -> Result<BTreeMap<&'static str, real_worker::ResponseRowCounters>, String> {
    let mut graded = BTreeMap::new();
    let state = account.client.state(account.id)?;
    graded.insert("state", require_counters(&state, "state")?);

    let lifecycle = account.client.post_v2(
        account.id,
        "lifecycle",
        &serde_json::json!({"operation": "quota_set", "quota_bytes": 2_000_000}),
        V2Credential::AccountJwt,
    )?;
    assert_status(lifecycle.status, 200, "graded lifecycle")?;
    graded.insert("lifecycle", require_counters(&lifecycle, "lifecycle")?);

    let pin_id = [0xeeu8; 16];
    let pin = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({
            "operation": "pin_set",
            "pin_id": pin_id,
            "device": account.pseudonym,
            "rank": 1,
            "expires_at": now_ms().saturating_add(600_000),
        }),
        V2Credential::WorkerToken,
    )?;
    assert_status(pin.status, 200, "graded restore")?;
    graded.insert("restore", require_counters(&pin, "restore")?);

    let second = SigningKey::from_bytes(&[account.id[0].wrapping_add(3); 32]);
    let second_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&second.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        account.control_head,
        1,
        &account.device,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: second.verifying_key().to_bytes(),
            device_pseudonym: second_pseudonym,
            ts: 2,
        },
    );
    let new_head = engram_core::control::record_hash(&record);
    let record = engram_core::control::record_to_bytes(&record);
    let roster = account.client.post_v2(
        account.id,
        "roster",
        &serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": account.control_head,
            "new_head": new_head,
            "seq": 1,
            "record": record,
            "devices": [account.pseudonym, second_pseudonym],
        }),
        V2Credential::WorkerToken,
    )?;
    assert_status(roster.status, 200, "graded roster")?;
    graded.insert("roster", require_counters(&roster, "roster")?);
    account.control_head = new_head;

    let chain = account
        .client
        .get_v2(account.id, "chain?from=0", V2Credential::WorkerToken)?;
    assert_status(chain.status, 200, "graded chain")?;
    graded.insert("chain", require_counters(&chain, "chain")?);
    let generations =
        account
            .client
            .get_v2(account.id, "generations", V2Credential::WorkerToken)?;
    assert_status(generations.status, 200, "graded generations")?;
    graded.insert(
        "generations",
        require_counters(&generations, "generations")?,
    );

    let device = account.device.clone();
    let request = device_auth_request(account, &device, new_head, 0xe1);
    let auth = account.client.post_device_auth(account.id, request)?;
    assert_status(auth.status, 200, "graded auth")?;
    graded.insert("auth", require_counters(&auth, "auth")?);

    let object_id = [account.id[0].wrapping_add(1); 16];
    let wire_b3 = [account.id[0].wrapping_add(2); 32];
    let session_ref = [account.id[0].wrapping_add(3); 16];
    let session = account.client.post_v2(
        account.id,
        "session",
        &serde_json::json!({
            "operation": "session_claim_batch",
            "claim": {
                "object_id": object_id,
                "object_type": ObjectType::Token as u8,
                "state": "Claimed",
                "wire_len": 1,
                "wire_b3": wire_b3,
                "upload_seq": 0,
                "refcount": 0,
                "unreferenced_since": null,
                "session_provenance": {
                    "session_ref": session_ref,
                    "claim_seq": 1,
                    "first_seq": 0,
                    "last_seq": 0,
                    "account_generation": 1,
                    "key_epoch": 0
                },
                "claim_expiry": now_ms().saturating_add(600_000)
            }
        }),
        V2Credential::WorkerToken,
    )?;
    assert_status(session.status, 200, "graded session")?;
    graded.insert("session", require_counters(&session, "session")?);

    let sync = perform_sync(account)?;
    assert_status(sync.status, 200, "graded sync")?;
    graded.insert("sync", require_counters(&sync, "sync")?);

    let reclamation = account.client.post_v2(
        account.id,
        "reclamation",
        &serde_json::json!({"operation": "reconstruction_unfreeze"}),
        V2Credential::WorkerToken,
    )?;
    assert_status(
        reclamation.status,
        200,
        &format!("graded reclamation: {}", reclamation.text()),
    )?;
    graded.insert(
        "reclamation",
        require_counters(&reclamation, "reclamation")?,
    );

    let publish = account.publish(&PublishRequest::Reserve {
        pub_id: [0xf0; 16],
        bytes: 0,
        expires_at: now_ms().saturating_add(600_000),
    })?;
    assert_status(publish.status, 200, "graded publish")?;
    graded.insert("publish", require_counters(&publish, "publish")?);

    let object_id = [0xf1; 16];
    let pub_id = [0xf2; 16];
    let object = object_wire(account.id, object_id, 0xf3, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &object)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let put = account.client.put_object(
        &real_worker::hex(&object_id),
        &object,
        Some((&receipt, &claims)),
    )?;
    assert_status(put.status, 200, "graded object PUT")?;
    graded.insert("object", require_counters(&put, "object")?);

    let locator = [0xf4; 32];
    let mut wrapper = vec![0xf5; 96];
    wrapper[..4].copy_from_slice(b"ENGW");
    let wrapper_put = account
        .client
        .put_wrapper(&locator, &wrapper, V2Credential::AccountJwt)?;
    assert_status(wrapper_put.status, 200, "graded wrapper")?;
    graded.insert("wrapper", require_counters(&wrapper_put, "wrapper")?);

    let purge_request = account.client.post_v2(
        account.id,
        "lifecycle",
        &serde_json::json!({"operation": "purge_request"}),
        V2Credential::AccountJwt,
    )?;
    assert_status(purge_request.status, 200, "graded purge request")?;
    let purge = account
        .client
        .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
    assert_status(purge.status, 200, "graded purge execution")?;
    graded.insert("purge", require_counters(&purge, "purge")?);
    Ok(graded)
}

fn a1_grading_at_scale_and_size_invariance(harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut small = V2Account::create(&harness, 0x60, 2_000_000)?;
    let mut large = V2Account::create(&harness, 0x61, 2_000_000)?;
    populate_v2_entries(&mut small, 5_000)?;
    populate_v2_entries(&mut large, 50_000)?;
    let small_grades = grade_row_families(&mut small)?;
    let large_grades = grade_row_families(&mut large)?;
    for (family, small_counter) in &small_grades {
        let large_counter = large_grades
            .get(family)
            .ok_or_else(|| format!("missing 50k grade for {family}"))?;
        assert_equal(
            large_counter.rows_read,
            small_counter.rows_read,
            &format!("{family} rows-read size invariance"),
        )?;
        assert_equal(
            large_counter.rows_written,
            small_counter.rows_written,
            &format!("{family} rows-written size invariance"),
        )?;
        let diff = large_counter
            .peak_rows_materialised
            .abs_diff(small_counter.peak_rows_materialised);
        let allowed = 2u64.max(small_counter.peak_rows_materialised / 10);
        if diff > allowed {
            return Err(format!(
                "{family} materialisation peak differs by {diff}, allowed {allowed}"
            ));
        }
    }
    Ok(())
}

fn a2a_local_row_proxy_gate_at_scale(harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x62, 2_000_000)?;
    populate_v2_entries(&mut account, 50_000)?;
    let response = account.client.state(account.id)?;
    assert_status(response.status, 200, "A2a 50k state")?;
    let counters = require_counters(&response, "A2a 50k state")?;
    if counters.rows_read == 0 || counters.rows_read > 256 {
        return Err(format!(
            "A2a 50k row proxy read {} rows; expected 1..=256",
            counters.rows_read
        ));
    }
    let sampler = account.client.state(account.id)?;
    let sampled = require_counters(&sampler, "A2a sampler")?;
    assert_equal(
        counters.instance_nonce,
        sampled.instance_nonce,
        "A2a sampler instance nonce",
    )?;
    assert_equal(sampled.residual_live_rows, 0, "A2a residual rows")
}

fn enumerated_op_coverage_check(_harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    let expected = BTreeSet::from([
        "lifecycle",
        "roster",
        "restore",
        "auth",
        "session",
        "state",
        "chain",
        "generations",
        "publish",
        "object",
        "purge",
        "wrapper",
        "sync",
        "reclamation",
        "recovery",
    ]);
    let covered = ROUTE_TRIALS
        .iter()
        .flat_map(|(_, _, families)| families.iter().copied())
        .collect::<BTreeSet<_>>();
    assert_equal(covered, expected, "v2 route-family trial coverage")?;
    let names = ROUTE_TRIALS
        .iter()
        .map(|(name, _, _)| *name)
        .collect::<BTreeSet<_>>();
    assert_equal(
        names.len(),
        ROUTE_TRIALS.len(),
        "route trial names are unique",
    )
}

fn assert_bounded(
    counters: Option<real_worker::ResponseRowCounters>,
    read_max: u64,
    write_max: u64,
    label: &str,
) -> Result<(), String> {
    let counters = counters.ok_or_else(|| format!("{label}: missing row counters"))?;
    if counters.rows_read > read_max || counters.rows_written > write_max {
        return Err(format!(
            "{label}: rows exceeded bound: read={} write={}",
            counters.rows_read, counters.rows_written
        ));
    }
    Ok(())
}

/// Require a status and, for a refusal, the reason the route named in its body.
fn assert_reply(
    response: &real_worker::HttpResponse,
    status: u16,
    body_contains: &str,
    label: &str,
) -> Result<(), String> {
    let body = response.text();
    if response.status != status || !body.contains(body_contains) {
        return Err(format!(
            "{label}: expected HTTP {status} naming {body_contains:?}, got {} {body:?}",
            response.status
        ));
    }
    Ok(())
}

/// A declaration in the shape of a production generation (~30k closure
/// members, one support edge each) is far larger than the Durable Object's
/// 2 MB per-value SQL cap, which is the `SQLITE_TOOBIG` production hit on
/// HeadCasBegin. Begin must store it, and later page and commit requests must
/// read it back and validate against it.
///
/// Long skipped-entry reasons push the entry records past the first 512 KiB
/// stored slice, so the accepted entry pages are checked against bytes that
/// only a correct reassembly of more than one slice can produce.
fn production_sized_declaration_is_stored_and_validates_head_pages(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    const MEMBERS: u32 = 30_000;
    const CAPTURED_ENTRIES: u32 = 256;
    const SKIPPED_ENTRIES: u32 = 1_024;
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x7a, 1_000_000)?;
    let pub_id = [0x7b; 16];
    let manifest_id = [0x7c; 16];
    let manifest = object_wire(account.id, manifest_id, 0x7d, ObjectType::Manifest);
    let claims = vec![claim_for(manifest_id, ObjectType::Manifest, &manifest)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let stored = account.client.put_object(
        &real_worker::hex(&manifest_id),
        &manifest,
        Some((&receipt, &claims)),
    )?;
    assert_status(stored.status, 200, "production-sized manifest PUT")?;

    let id_with = |tag: u8, index: u32| {
        let mut id = [tag; 16];
        id[..4].copy_from_slice(&index.to_be_bytes());
        id
    };
    let skipped = (0..SKIPPED_ENTRIES).map(|index| PublicationEntry {
        entry_pseudonym: id_with(0x5e, index),
        disposition: PublicationDisposition::Skipped(format!("{index:04} {}", "s".repeat(700))),
        object_count: 0,
    });
    let captured = (0..CAPTURED_ENTRIES).map(|index| PublicationEntry {
        entry_pseudonym: id_with(0xce, index),
        disposition: PublicationDisposition::Captured,
        object_count: u64::from(MEMBERS / CAPTURED_ENTRIES)
            + u64::from(index < MEMBERS % CAPTURED_ENTRIES),
    });
    let declaration = PublicationDeclaration {
        entries: skipped.chain(captured).collect(),
        closure: (0..MEMBERS)
            .map(|index| PublishClaim {
                object_id: id_with(0x0b, index),
                object_type: ObjectType::Chunk as u8,
                wire_len: 4_096 + u64::from(index),
                wire_b3: *blake3::hash(&index.to_be_bytes()).as_bytes(),
            })
            .collect(),
        support: (0..MEMBERS)
            .map(|index| PublicationSupport {
                entry_pseudonym: id_with(0xce, index % CAPTURED_ENTRIES),
                object_id: id_with(0x0b, index),
            })
            .collect(),
    };
    declaration.validate().map_err(str::to_owned)?;
    let serialized = serde_json::to_vec(&declaration)
        .map_err(|error| error.to_string())?
        .len();
    if serialized <= 2 * 1024 * 1024 {
        return Err(format!(
            "fixture must exceed the 2 MB SQL value cap, serialized {serialized} bytes"
        ));
    }

    let head_hash = [0x7e; 32];
    let begun = account.publish(&PublishRequest::HeadCasBegin {
        declaration: declaration.clone(),
        pub_id,
        device: account.pseudonym,
        rank: 1,
        manifest_id,
        expected_manifest_id: None,
        head_hash,
    })?;
    assert_reply(&begun, 200, "", "production-sized head CAS begin")?;

    // Every entry page is compared with the stored declaration's records at
    // that cursor: a copy whose last record is altered is refused as a
    // mismatch, and only the genuine page is accepted and advances staging.
    // Object pages are not driven because the route first requires every
    // named object to be uploaded, which this fixture deliberately skips.
    let mut cursor = 0u64;
    while cursor < declaration.entries.len() as u64 {
        let genuine = declaration.page(cursor).map_err(str::to_owned)?;
        let page_len = genuine.len() as u64;
        let mut altered = genuine.clone();
        match altered.last_mut() {
            Some(engram_core::client_ops::PublicationRecord::Entry(entry)) => {
                entry.object_count += 1
            }
            other => return Err(format!("expected an entry record, got {other:?}")),
        }
        let refused = account.publish(&PublishRequest::HeadCasPage {
            pub_id,
            cursor,
            records: altered,
        })?;
        assert_reply(
            &refused,
            409,
            "publication_page_mismatch",
            &format!("altered entry page at cursor {cursor}"),
        )?;
        let paged = account.publish(&PublishRequest::HeadCasPage {
            pub_id,
            cursor,
            records: genuine,
        })?;
        assert_reply(
            &paged,
            200,
            "",
            &format!("genuine entry page at cursor {cursor}"),
        )?;
        cursor += page_len;
    }

    // Commit reads the stored declaration's length and sees staging stopped short.
    let commit = account.publish(&PublishRequest::HeadCasCommit {
        pub_id,
        device: account.pseudonym,
        rank: 1,
        manifest_id,
        head_hash,
    })?;
    assert_reply(
        &commit,
        409,
        "publication_incomplete",
        "commit of a partially staged declaration",
    )
}

fn assert_status(actual: u16, expected: u16, label: &str) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected HTTP {expected}, got {actual}"))
    }
}

fn assert_equal<T: std::fmt::Debug + PartialEq>(
    actual: T,
    expected: T,
    label: &str,
) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

fn reserve_abandon_alarm_refunds_without_head_cas(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut account = V2Account::create(&harness, 0x48, 1_000_000)?;
    for backfill in [false, true] {
        let pub_id = [if backfill { 0x49 } else { 0x4a }; 16];
        let response = account.publish(&PublishRequest::Reserve {
            pub_id,
            bytes: 1234,
            expires_at: now_ms() + if backfill { 600_000 } else { 3000 },
        })?;
        assert_status(response.status, 200, "reserve without HeadCas")?;
        assert_equal(
            account.client.state(account.id)?.json()?["used_bytes"].as_u64(),
            Some(1234),
            "reservation charges quota",
        )?;
        if backfill {
            harness.with_worker_stopped(|persist_dir| {
                let (connection, _) = real_worker::open_account_do(persist_dir, account.id)?;
                connection
                    .execute("DELETE FROM v2_tasks WHERE kind=14", [])
                    .map_err(|e| e.to_string())?;
                connection
                    .execute(
                        "UPDATE v2_reservations SET expires_at=0 WHERE pub_id=?",
                        rusqlite::params![pub_id.to_vec()],
                    )
                    .map_err(|e| e.to_string())?;
                Ok(())
            })?;
        }
        let mut refunded = false;
        for _ in 0..120 {
            if account.client.state(account.id)?.json()?["used_bytes"].as_u64() == Some(0) {
                refunded = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if !refunded {
            return Err(format!(
                "abandoned reservation remains charged (backfill={backfill})"
            ));
        }
    }
    Ok(())
}
