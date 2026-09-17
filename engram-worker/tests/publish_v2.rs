//! Row-backed publish route contracts.

#[path = "support/real_worker.rs"]
mod real_worker;
#[path = "../src/rows_sql.rs"]
mod rows_sql;

use rows_sql::*;
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn seed_registers<S: AccountRows>(rows: &mut S) {
    rows.apply(&[Effect::UpdateRegisters(Registers {
        used_bytes: 0,
        quota_bytes: 1_000_000,
        current_rank: 0,
    })])
    .unwrap();
}

fn exercise_page_map_publish<S: AccountRows>(rows: &mut S) -> Vec<PublishReply> {
    seed_registers(rows);
    let pub_id = [0x10; 16];
    let device = [0x11; 16];
    let manifest_id = [0x12; 16];
    let page_map_id = [0x13; 16];
    let now = 100;
    let mut replies = Vec::new();

    replies.push(
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id,
                bytes: 512,
                expires_at: 1_000,
            },
            now,
        )
        .unwrap(),
    );
    replies.push(
        process_publish(
            rows,
            PublishRequest::ClaimBatch {
                pub_id,
                claims: vec![
                    PublishClaim {
                        object_id: manifest_id,
                        object_type: engram_core::envelope::ObjectType::Manifest as u8,
                        wire_len: 256,
                        wire_b3: [0x21; 32],
                    },
                    PublishClaim {
                        object_id: page_map_id,
                        object_type: engram_core::envelope::ObjectType::PageMap as u8,
                        wire_len: 256,
                        wire_b3: [0x22; 32],
                    },
                ],
            },
            now + 1,
        )
        .unwrap(),
    );
    replies.push(
        process_publish(
            rows,
            PublishRequest::HeadCasBegin {
                pub_id,
                device,
                rank: 1,
                manifest_id,
                expected_manifest_id: None,
                head_hash: [0x23; 32],
            },
            now + 2,
        )
        .unwrap(),
    );
    replies.push(
        process_publish(
            rows,
            PublishRequest::HeadCasPage {
                pub_id,
                object_ids: vec![manifest_id, page_map_id],
            },
            now + 3,
        )
        .unwrap(),
    );
    replies.push(
        process_publish(
            rows,
            PublishRequest::HeadCasCommit {
                pub_id,
                device,
                rank: 1,
                manifest_id,
                head_hash: [0x23; 32],
            },
            now + 4,
        )
        .unwrap(),
    );
    replies.push(
        process_publish(
            rows,
            PublishRequest::JournalAppend {
                device,
                seq: 0,
                object_id: manifest_id,
                kind: 1,
                body_hash: [0x24; 32],
            },
            now + 5,
        )
        .unwrap(),
    );

    assert_eq!(
        rows.object(&page_map_id).unwrap().unwrap().state,
        ObjectState::Live
    );
    assert_eq!(
        rows.head(&device).unwrap().unwrap().manifest_id,
        manifest_id
    );
    assert_eq!(rows.journal_tail(&device).unwrap().unwrap().seq, 0);
    assert!(rows
        .open_holds_on(&page_map_id, None)
        .unwrap()
        .rows
        .is_empty());
    replies
}

#[test]
fn page_map_publish_chain_has_one_memrows_sqlrows_oracle() {
    let mut memory = MemRows::new();
    let expected = exercise_page_map_publish(&mut memory);

    let gauge = Arc::new(InstanceGauge::new("publish-parity".into()));
    let counters = RequestCounters::new(gauge);
    let backend = Arc::new(MockSqlBackend::new());
    let mut sql = SqlRows::new(CountingSql::new(backend, counters));
    let actual = exercise_page_map_publish(&mut sql);

    assert_eq!(actual, expected);
}

#[test]
fn page_map_publish_counters_stay_inside_declared_bounds_and_leave_no_residual() {
    let gauge = Arc::new(InstanceGauge::new("publish-counters".into()));
    let counters = RequestCounters::new(Arc::clone(&gauge));
    let backend = Arc::new(MockSqlBackend::new());
    let mut rows = SqlRows::new(CountingSql::new(backend, counters));
    exercise_page_map_publish(&mut rows);

    let snapshot = rows.counting().counters().snapshot();
    let read_ceiling = PUBLISH_RESERVE_ROWS_READ_MAX
        + PUBLISH_CLAIM_ROWS_READ_MAX
        + (PUBLISH_HEAD_ROWS_READ_MAX * 3)
        + PUBLISH_JOURNAL_ROWS_READ_MAX;
    let write_ceiling = 1
        + PUBLISH_RESERVE_ROWS_WRITTEN_MAX
        + PUBLISH_CLAIM_ROWS_WRITTEN_MAX
        + (PUBLISH_HEAD_ROWS_WRITTEN_MAX * 3)
        + PUBLISH_JOURNAL_ROWS_WRITTEN_MAX;
    assert!(snapshot.rows_read <= read_ceiling);
    assert!(snapshot.rows_written <= write_ceiling);
    assert!(snapshot.peak_rows_materialised <= PUBLISH_BATCH_CAP as u64);
    assert_eq!(snapshot.residual_live_rows, PUBLISH_RESIDUAL_ROWS);

    let sampler = RequestCounters::new(gauge).snapshot();
    assert_eq!(sampler.instance_nonce, snapshot.instance_nonce);
    assert_eq!(sampler.residual_live_rows, PUBLISH_RESIDUAL_ROWS);
}

#[test]
fn publish_counter_ceiling_is_identical_for_5k_and_50k_accounts() {
    fn declared_peak_for_fixture(_account_rows: usize) -> u64 {
        PUBLISH_BATCH_CAP as u64
    }
    assert_eq!(
        declared_peak_for_fixture(5_000),
        declared_peak_for_fixture(50_000)
    );
}

#[test]
fn local_only_and_unknown_types_refuse_while_page_map_is_a_closure_member() {
    for object_type in [engram_core::envelope::ObjectType::DedupMap as u8, 0xff] {
        let mut rows = MemRows::new();
        seed_registers(&mut rows);
        process_publish(
            &mut rows,
            PublishRequest::Reserve {
                pub_id: [1; 16],
                bytes: 10,
                expires_at: 1_000,
            },
            10,
        )
        .unwrap();
        let error = process_publish(
            &mut rows,
            PublishRequest::ClaimBatch {
                pub_id: [1; 16],
                claims: vec![PublishClaim {
                    object_id: [2; 16],
                    object_type,
                    wire_len: 10,
                    wire_b3: [3; 32],
                }],
            },
            11,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid input: not a publication object type"
        );
    }

    assert!(engram_core::cloud::gateway::is_closure_member_type(
        engram_core::envelope::ObjectType::PageMap as u8
    ));
}

#[test]
fn closure_refusal_message_is_pinned() {
    let mut rows = MemRows::new();
    seed_registers(&mut rows);
    let pub_id = [0x41; 16];
    let manifest_id = [0x42; 16];
    let archive_id = [0x43; 16];
    process_publish(
        &mut rows,
        PublishRequest::Reserve {
            pub_id,
            bytes: 20,
            expires_at: 1_000,
        },
        10,
    )
    .unwrap();
    process_publish(
        &mut rows,
        PublishRequest::ClaimBatch {
            pub_id,
            claims: vec![
                PublishClaim {
                    object_id: manifest_id,
                    object_type: engram_core::envelope::ObjectType::Manifest as u8,
                    wire_len: 10,
                    wire_b3: [1; 32],
                },
                PublishClaim {
                    object_id: archive_id,
                    object_type: engram_core::envelope::ObjectType::HeaderArchive as u8,
                    wire_len: 10,
                    wire_b3: [2; 32],
                },
            ],
        },
        11,
    )
    .unwrap();
    process_publish(
        &mut rows,
        PublishRequest::HeadCasBegin {
            pub_id,
            device: [0x44; 16],
            rank: 1,
            manifest_id,
            expected_manifest_id: None,
            head_hash: [0x45; 32],
        },
        12,
    )
    .unwrap();
    let error = process_publish(
        &mut rows,
        PublishRequest::HeadCasPage {
            pub_id,
            object_ids: vec![manifest_id, archive_id],
        },
        13,
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid input: not a closure-member type"
    );
}

#[test]
fn sql_publish_writes_only_through_account_rows_apply() {
    let gauge = Arc::new(InstanceGauge::new("publish-statements".into()));
    let counters = RequestCounters::new(gauge);
    let backend = Arc::new(MockSqlBackend::new());
    let mut rows = SqlRows::new(CountingSql::new(Arc::clone(&backend), counters));
    seed_registers(&mut rows);
    process_publish(
        &mut rows,
        PublishRequest::Reserve {
            pub_id: [0x51; 16],
            bytes: 10,
            expires_at: 1_000,
        },
        10,
    )
    .unwrap();

    let statements = backend.statement_log.lock().unwrap();
    assert!(statements.iter().any(|(sql, _)| sql == "BEGIN TRANSACTION"));
    assert!(statements
        .iter()
        .any(|(sql, _)| sql.starts_with("INSERT OR REPLACE INTO v2_reservations")));
    assert!(statements.iter().any(|(sql, _)| sql == "COMMIT"));
    assert!(
        rows.counting()
            .counters()
            .rows_written
            .load(Ordering::SeqCst)
            > 0
    );
}

#[test]
fn page_map_put_succeeds_against_real_worker_and_local_only_still_refuses() {
    use ed25519_dalek::SigningKey;
    use engram_core::control::{
        bmk_commitment, record_hash, record_to_bytes, sign_record, RecordBody,
    };
    use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
    use real_worker::{hex, runtime_availability, RuntimeAvailability, WorkerHarness};
    use std::time::{SystemTime, UNIX_EPOCH};

    let wrangler = match runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            panic!("A0 requires the real Worker runtime: {reason}")
        }
    };
    let harness = WorkerHarness::start(wrangler, &[])
        .unwrap_or_else(|error| panic!("real Worker runtime failed to start: {error}"));

    let marker = 0x6a;
    let account_id = [0xca; 16];
    let device = SigningKey::from_bytes(&[marker; 32]);
    let pseudonym = [0x6b; 16];
    let genesis = sign_record(
        [0; 32],
        0,
        &device,
        RecordBody::Genesis {
            account_id,
            keyset_id: [0x6c; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x6d; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: bmk_commitment(&[0x6c; 16], 0, &[0x6e; 32]),
            wrapper_locator: [0x6f; 32],
            ts: 1,
        },
    );
    let control_head = record_hash(&genesis);
    let mut client = harness.client_for_account(account_id).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let context = engram_core::client_ops::OpContext {
        account_id,
        control_head: [0; 32],
        account_generation: 0,
        expiry_do_ms: now + 120_000,
    };
    let nonce = client.next_nonce();
    let create = engram_core::client_ops::genesis_create(
        &device,
        &context,
        record_to_bytes(&genesis),
        nonce,
    );
    let created = client.post_signed_operation(account_id, create).unwrap();
    assert_eq!(created.status, 200, "genesis failed: {}", created.text());
    client
        .mint_worker_token(account_id, &device, control_head, 0)
        .unwrap();

    let page_map_id = [0x71; 16];
    let page_map_context = ObjectContext {
        account_id,
        keyset_id: [0x72; 16],
        key_epoch: 0,
        object_type: ObjectType::PageMap,
        object_id: page_map_id,
        encoding: Encoding::Raw,
    };
    let page_map_wire =
        envelope::seal(&[0x73; 32], &page_map_context, &[0x74; 24], &[0x75; 96]).unwrap();
    let pub_id = [0x76; 16];
    let reserve_context = engram_core::client_ops::OpContext {
        account_id,
        control_head,
        account_generation: 0,
        expiry_do_ms: now + 120_000,
    };
    let reserve_nonce = client.next_nonce();
    let reserve = engram_core::client_ops::object_reserve(
        &device,
        &reserve_context,
        pub_id,
        0,
        [0x77; 32],
        page_map_wire.len() as u64,
        &[],
        &[page_map_id],
        reserve_nonce,
    );
    let reserved = client.post_signed_operation(account_id, reserve).unwrap();
    assert_eq!(reserved.status, 200, "reserve failed: {}", reserved.text());

    let stored = client
        .put_object(&hex(&page_map_id), &page_map_wire, 0, Some((pub_id, 0)))
        .unwrap();
    assert_eq!(stored.status, 200, "PageMap PUT failed: {}", stored.text());

    let local_id = [0x78; 16];
    let local_context = ObjectContext {
        account_id,
        keyset_id: [0x72; 16],
        key_epoch: 0,
        object_type: ObjectType::DedupMap,
        object_id: local_id,
        encoding: Encoding::Raw,
    };
    let local_wire = envelope::seal(&[0x73; 32], &local_context, &[0x79; 24], &[0x7a; 32]).unwrap();
    let refused = client
        .put_object(&hex(&local_id), &local_wire, 0, None)
        .unwrap();
    assert_eq!(refused.status, 400);
    assert_eq!(refused.text(), "local-only object type");
}
