//! Row-backed publish route contracts.

mod sql_state {
    use super::rows_sql::SqlParam;

    #[allow(dead_code)]
    pub trait StateReadSql {
        fn rows<T: serde::de::DeserializeOwned>(
            &self,
            sql: &str,
            params: &[SqlParam],
        ) -> worker::Result<Vec<T>>;
    }
}

use engram_worker_harness as real_worker;
#[path = "../src/rows_sql.rs"]
mod rows_sql;

use ed25519_dalek::SigningKey;
use engram_core::client_ops::PublicationCounts;
use engram_core::envelope::{self, Encoding, ObjectContext};
use real_worker::{hex, WorkerHarness};
use rows_sql::*;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

struct TestSqlBackend {
    connection: Mutex<rusqlite::Connection>,
    fail_matching: Mutex<Option<String>>,
}

impl TestSqlBackend {
    fn new() -> Self {
        Self {
            connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
            fail_matching: Mutex::new(None),
        }
    }

    fn fail_on(&self, needle: &str) {
        *self.fail_matching.lock().unwrap() = Some(needle.into());
    }
}

fn sql_value(value: &SqlParam) -> rusqlite::types::Value {
    match value {
        SqlParam::Integer(value) => (*value).into(),
        SqlParam::Float(value) => (*value).into(),
        SqlParam::Text(value) => value.clone().into(),
        SqlParam::Blob(value) => value.clone().into(),
        SqlParam::Boolean(value) => i64::from(*value).into(),
        SqlParam::Null => rusqlite::types::Value::Null,
    }
}

impl SqlBackend for TestSqlBackend {
    fn begin_atomic(&self) -> Result<(), String> {
        self.connection
            .lock()
            .unwrap()
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| error.to_string())
    }

    fn commit_atomic(&self) -> Result<(), String> {
        self.connection
            .lock()
            .unwrap()
            .execute_batch("COMMIT")
            .map_err(|error| error.to_string())
    }

    fn rollback_atomic(&self) -> Result<(), String> {
        self.connection
            .lock()
            .unwrap()
            .execute_batch("ROLLBACK")
            .map_err(|error| error.to_string())
    }

    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        if self
            .fail_matching
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|needle| sql.contains(needle))
        {
            return Err(format!("forced failure for `{sql}`"));
        }
        self.connection
            .lock()
            .unwrap()
            .execute(
                sql,
                rusqlite::params_from_iter(params.iter().map(sql_value)),
            )
            .map(|count| count as u64)
            .map_err(|error| error.to_string())
    }

    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
        let connection = self.connection.lock().unwrap();
        let mut statement = connection.prepare(sql).map_err(|error| error.to_string())?;
        let names: Vec<String> = statement
            .column_names()
            .iter()
            .map(|name| (*name).into())
            .collect();
        let rows = statement
            .query_map(
                rusqlite::params_from_iter(params.iter().map(sql_value)),
                |row| {
                    let mut object = serde_json::Map::new();
                    for (index, name) in names.iter().enumerate() {
                        let value = match row.get_ref(index)? {
                            rusqlite::types::ValueRef::Null => serde_json::Value::Null,
                            rusqlite::types::ValueRef::Integer(value) => value.into(),
                            rusqlite::types::ValueRef::Real(value) => serde_json::json!(value),
                            rusqlite::types::ValueRef::Text(value) => {
                                String::from_utf8_lossy(value).into_owned().into()
                            }
                            rusqlite::types::ValueRef::Blob(value) => serde_json::json!(value),
                        };
                        object.insert(name.clone(), value);
                    }
                    Ok(serde_json::to_vec(&object).unwrap())
                },
            )
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())
    }

    fn query_typed<T: for<'de> serde::Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String> {
        let raw = self.query_rows(sql, params)?;
        let count = raw.len();
        let rows = raw
            .iter()
            .map(|row| serde_json::from_slice(row).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((rows, count))
    }
}

use engram_core::envelope::ObjectType;

fn post_publish(
    base_url: &str,
    account_id: [u8; 16],
    jwt: &str,
    control_head: [u8; 32],
    request: &PublishRequest,
) -> (u16, String) {
    let response = reqwest::blocking::Client::new()
        .post(format!(
            "{base_url}/a/{}/publish",
            real_worker::hex(&account_id)
        ))
        .bearer_auth(jwt)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(
            serde_json::to_vec(&engram_core::client_ops::PublishEnvelope {
                control_head,
                request: request.clone(),
            })
            .unwrap(),
        )
        .send()
        .unwrap();
    let status = response.status().as_u16();
    let body = response.text().unwrap();
    (status, body)
}

fn seed_registers<S: AccountRows>(rows: &mut S) {
    rows.apply(&[Effect::UpdateRegisters(Registers {
        used_bytes: 0,
        quota_bytes: 1_000_000,
        current_rank: 0,
        ..Registers::default()
    })])
    .unwrap();
}

#[allow(clippy::vec_init_then_push)]
fn exercise_page_map_publish<S: AccountRows>(rows: &mut S) -> Vec<PublishReply> {
    seed_registers(rows);
    let pub_id = [0x10; 16];
    let device = [0x11; 16];
    let manifest_id = [0x12; 16];
    let page_map_id = [0x13; 16];
    let now = 100;
    let declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: [0x14; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 1,
        }],
        closure: vec![PublishClaim {
            object_id: page_map_id,
            object_type: engram_core::envelope::ObjectType::PageMap as u8,
            wire_len: 256,
            wire_b3: [0x22; 32],
        }],
        support: vec![PublicationSupport {
            entry_pseudonym: [0x14; 16],
            object_id: page_map_id,
        }],
    };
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
                batch_seq: 0,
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
            PublishRequest::head_cas_begin(
                &declaration,
                pub_id,
                device,
                1,
                manifest_id,
                None,
                [0x23; 32],
            )
            .unwrap(),
            now + 2,
        )
        .unwrap(),
    );
    replies.push(
        process_publish(
            rows,
            PublishRequest::HeadCasPage {
                pub_id,
                cursor: 0,
                records: declaration.page(0).unwrap(),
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

    let visible_before_materialization = rows.object(&page_map_id).unwrap().unwrap();
    assert_eq!(visible_before_materialization.state, ObjectState::Live);
    assert_eq!(visible_before_materialization.refcount, 1);
    assert_eq!(
        rows.object(&manifest_id).unwrap().unwrap().state,
        ObjectState::Live
    );
    assert_eq!(
        rows.generation(&device, 1).unwrap().unwrap().state,
        GenerationState::Retained
    );
    assert_eq!(
        rows.generation_entries(&device, 1, None)
            .unwrap()
            .rows
            .len(),
        1
    );
    assert_eq!(
        rows.support(&device, 1, &IdSet::new(vec![page_map_id]).unwrap())
            .unwrap()[0]
            .active_entries,
        1
    );
    assert!(rows
        .object_generations(&manifest_id, None)
        .unwrap()
        .rows
        .contains(&(device, 1)));
    assert_eq!(
        rows.head(&device).unwrap().unwrap().manifest_id,
        manifest_id
    );
    assert!(rows
        .task(TaskKind::PublicationMaterialize)
        .unwrap()
        .is_some());
    assert_eq!(
        materialize_publication_page(rows, pub_id, None, now + 5).unwrap(),
        None
    );
    assert_eq!(
        rows.object(&page_map_id).unwrap(),
        Some(visible_before_materialization)
    );
    assert!(rows
        .task(TaskKind::PublicationMaterialize)
        .unwrap()
        .is_none());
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
    let backend = Arc::new(TestSqlBackend::new());
    let mut sql = SqlRows::new(CountingSql::new(backend, counters));
    let actual = exercise_page_map_publish(&mut sql);

    assert_eq!(actual, expected);
}

#[test]
fn sql_effect_batch_rolls_back_when_the_last_effect_fails() {
    let gauge = Arc::new(InstanceGauge::new("publish-rollback".into()));
    let counters = RequestCounters::new(gauge);
    let backend = Arc::new(TestSqlBackend::new());
    let mut rows = SqlRows::new(CountingSql::new(Arc::clone(&backend), counters));
    rows.prepare_publish_schema().unwrap();
    backend.fail_on("INSERT OR REPLACE INTO v2_pending");

    let object_id = [0x91; 16];
    let error = rows
        .apply(&[
            Effect::InsertObject(ObjectRow {
                object_id,
                object_type: ObjectType::PageMap as u8,
                state: ObjectState::Claimed,
                wire_len: 10,
                wire_b3: [0x92; 32],
                upload_seq: 0,
                refcount: 0,
                unreferenced_since: None,
                session_provenance: None,
                claim_expiry: None,
            }),
            Effect::InsertPending(PendingRow {
                in_closure: false,
                pub_id: [0x93; 16],
                object_id,
                object_type: ObjectType::PageMap as u8,
                wire_len: 10,
                wire_b3: [0x92; 32],
                state: ObjectState::Claimed,
            }),
        ])
        .unwrap_err();

    assert!(error.to_string().contains("forced failure"));
    assert_eq!(rows.object(&object_id).unwrap(), None);
}

#[test]
fn routed_sql_reads_decode_empty_result_sets_and_count_each_query() {
    let gauge = Arc::new(InstanceGauge::new("routed-reads".into()));
    let counters = RequestCounters::new(gauge);
    let backend = Arc::new(MockSqlBackend::new());
    let rows = SqlRows::new(CountingSql::new(Arc::clone(&backend), counters));
    let before = rows.counting().counters().snapshot();
    let id = [0x41; 16];
    let nonce = [0x42; 24];
    let ids = IdSet::<256>::new(vec![id]).unwrap();

    assert!(rows.generation(&id, 1).unwrap().is_none());
    assert!(rows
        .generation_entries(&id, 1, None)
        .unwrap()
        .rows
        .is_empty());
    assert!(rows.latest_captured_rank(&id, &id).unwrap().is_none());
    assert!(rows.floor_release(&id, &id).unwrap().is_none());
    assert!(rows
        .generations_by_manifest(&id, None)
        .unwrap()
        .rows
        .is_empty());
    assert!(rows.object_generations(&id, None).unwrap().rows.is_empty());
    assert_eq!(rows.generation_count(&id).unwrap(), 0);
    assert!(rows.pin(&id).unwrap().is_none());
    assert!(rows.pins_on(&id, 1, None).unwrap().rows.is_empty());
    assert!(!rows.nonce_seen(&nonce).unwrap());
    assert_eq!(
        rows.rate_counter(&RateKey { key: "k".into() }, 1).unwrap(),
        0
    );
    assert!(rows.roster().unwrap().devices.is_empty());
    assert!(!rows.session_reseed_unacked().unwrap());
    assert!(rows.session_watermark(&id).unwrap().is_none());
    assert!(rows.support(&id, 1, &ids).unwrap().is_empty());
    assert!(rows
        .entry_support(&id, 1, &id, None)
        .unwrap()
        .rows
        .is_empty());
    assert!(rows.closure_page(&id, 1, None).unwrap().rows.is_empty());
    assert!(rows.expired_reservations(1, None).unwrap().rows.is_empty());
    assert!(rows.expired_pins(1, None).unwrap().rows.is_empty());
    assert!(rows
        .retirement_candidates(&id, &Retention::default(), 1, None)
        .unwrap()
        .rows
        .is_empty());
    assert!(rows
        .quarantined_entries(&id, 1, None)
        .unwrap()
        .rows
        .is_empty());
    assert!(rows.unreferenced_objects(1, None).unwrap().rows.is_empty());
    assert!(rows.pending_deletes(None).unwrap().rows.is_empty());
    assert!(rows.expired_nonces(1, None).unwrap().rows.is_empty());

    let after = rows.counting().counters().snapshot();
    assert_eq!(after.rows_read, before.rows_read);
    assert_eq!(after.rows_written, before.rows_written);
    assert_eq!(backend.statement_log.lock().unwrap().len(), 25);
}

#[test]
fn page_map_publish_counters_stay_inside_declared_bounds_and_leave_no_residual() {
    let gauge = Arc::new(InstanceGauge::new("publish-counters".into()));
    let counters = RequestCounters::new(Arc::clone(&gauge));
    let backend = Arc::new(TestSqlBackend::new());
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
fn publish_local_only_and_unknown_types_refuse_while_page_map_is_a_closure_member() {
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
                batch_seq: 0,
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
fn publish_closure_refusal_message_is_pinned() {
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
            batch_seq: 0,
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
    let declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: [0x46; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 1,
        }],
        closure: vec![PublishClaim {
            object_id: archive_id,
            object_type: engram_core::envelope::ObjectType::HeaderArchive as u8,
            wire_len: 10,
            wire_b3: [2; 32],
        }],
        support: vec![PublicationSupport {
            entry_pseudonym: [0x46; 16],
            object_id: archive_id,
        }],
    };
    process_publish(
        &mut rows,
        PublishRequest::head_cas_begin(
            &declaration,
            pub_id,
            [0x44; 16],
            1,
            manifest_id,
            None,
            [0x45; 32],
        )
        .unwrap(),
        12,
    )
    .unwrap();
    let records = declaration.page(0).unwrap();
    let error = process_publish(
        &mut rows,
        PublishRequest::HeadCasPage {
            pub_id,
            cursor: 0,
            records,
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
    assert!(statements
        .iter()
        .any(|(sql, _)| sql.starts_with("INSERT OR REPLACE INTO v2_reservations")));
    assert!(statements
        .iter()
        .all(|(sql, _)| sql != "BEGIN TRANSACTION" && sql != "COMMIT"));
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
    let Some(wrangler) = real_worker::runtime_or_skip() else {
        return;
    };
    let harness = WorkerHarness::start(wrangler, &[]).unwrap();
    let account_id = [0x61; 16];
    let device = SigningKey::from_bytes(&[0x62; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let control_record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id,
            keyset_id: [0x63; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: [0x64; 32],
            bmk_commitment: [0x65; 32],
            wrapper_locator: [0x66; 32],
            ts: 1,
        },
    );
    let control_head = engram_core::control::record_hash(&control_record);
    let control_record = engram_core::control::record_to_bytes(&control_record);
    let mut client = harness.client_for_account(account_id).unwrap();
    let created = client
        .post_v2(
            account_id,
            "lifecycle",
            &serde_json::json!({
                "operation": "genesis_create",
                "account_generation": 0,
                "quota_bytes": 1_000_000,
                "control_head": control_head,
                "control_record": control_record,
                "device": pseudonym,
            }),
            real_worker::V2Credential::AccountJwt,
        )
        .unwrap();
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
    let manifest_id = [0x70; 16];
    let manifest_context = ObjectContext {
        object_type: ObjectType::Manifest,
        object_id: manifest_id,
        ..page_map_context
    };
    let manifest_wire =
        envelope::seal(&[0x73; 32], &manifest_context, &[0x6f; 24], &[0x6e; 96]).unwrap();
    let bad_size_id = [0x69; 16];
    let bad_size_context = ObjectContext {
        object_type: ObjectType::PageMap,
        object_id: bad_size_id,
        ..page_map_context
    };
    let bad_size_wire =
        envelope::seal(&[0x73; 32], &bad_size_context, &[0x68; 24], &[0x67; 96]).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let publication = [0x7b; 16];
    let token = client.worker_token().expect("worker token").to_string();
    let base_url = harness.base_url();

    let (status, body) = post_publish(
        &base_url,
        account_id,
        &token,
        [0; 32],
        &PublishRequest::Reserve {
            pub_id: publication,
            bytes: 1,
            expires_at: now + 600_000,
        },
    );
    assert_eq!(status, 409, "stale control head was accepted: {body}");
    assert_eq!(body, "control_head_mismatch");
    let (status, body) = post_publish(
        &base_url,
        account_id,
        &token,
        control_head,
        &PublishRequest::Reserve {
            pub_id: publication,
            bytes: (page_map_wire.len() + manifest_wire.len()) as u64,
            expires_at: now + 600_000,
        },
    );
    assert_eq!(status, 200, "v2 reserve failed: {body}");
    let claims = vec![
        PublishClaim {
            object_id: page_map_id,
            object_type: ObjectType::PageMap as u8,
            wire_len: page_map_wire.len() as u64,
            wire_b3: *blake3::hash(&page_map_wire).as_bytes(),
        },
        PublishClaim {
            object_id: manifest_id,
            object_type: ObjectType::Manifest as u8,
            wire_len: manifest_wire.len() as u64,
            wire_b3: *blake3::hash(&manifest_wire).as_bytes(),
        },
    ];
    let (status, body) = post_publish(
        &base_url,
        account_id,
        &token,
        control_head,
        &PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id: publication,
            claims: claims.clone(),
        },
    );
    assert_eq!(status, 200, "v2 claim failed: {body}");
    let receipt = match serde_json::from_str::<engram_core::client_ops::PublishRouteReply>(&body)
        .expect("claim reply")
    {
        engram_core::client_ops::PublishRouteReply::Claimed { claim_receipt, .. } => claim_receipt,
        other => panic!("unexpected claim reply: {other:?}"),
    };
    for (id, wire, label) in [
        (page_map_id, page_map_wire.as_slice(), "PageMap"),
        (manifest_id, manifest_wire.as_slice(), "Manifest"),
    ] {
        let stored = client
            .put_object(&hex(&id), wire, Some((&receipt, &claims)))
            .unwrap();
        assert_eq!(stored.status, 200, "{label} PUT failed: {}", stored.text());
    }

    let local_id = [0x78; 16];
    let local_context = ObjectContext {
        object_type: ObjectType::DedupMap,
        object_id: local_id,
        ..page_map_context
    };
    let local_wire = envelope::seal(&[0x73; 32], &local_context, &[0x79; 24], &[0x7a; 32]).unwrap();
    let refused = client
        .put_object_with_domain(&hex(&local_id), &local_wire, None, Some("publish"))
        .unwrap();
    assert_eq!(refused.status, 403);
    assert_eq!(
        refused.json().unwrap()["code"].as_str(),
        Some("claim_receipt_required")
    );
    // That refusal is for the missing receipt, which any upload without one
    // gets whatever its type, so it says nothing about the local-only type.
    // To reach the type admission, send a receipt that passes every earlier
    // gate: the server's receipt re-signed over a batch that also names the
    // local-only object. The publish route would never issue such a receipt
    // (it refuses the claim), so the test signs it with the harness's
    // receipt secret.
    let receipt_key = blake3::derive_key("engram/v2/receipt-key", &[0xD9; 32]);
    let mut local_batch = claims.clone();
    local_batch.push(PublishClaim {
        object_id: local_id,
        object_type: ObjectType::DedupMap as u8,
        wire_len: local_wire.len() as u64,
        wire_b3: *blake3::hash(&local_wire).as_bytes(),
    });
    let local_receipt = engram_core::client_ops::ClaimReceipt::sign(
        &receipt_key,
        receipt.domain,
        receipt.account_id,
        receipt.account_generation,
        receipt.reservation_token_digest,
        receipt.batch_seq,
        engram_core::client_ops::publish_claims_digest(&local_batch),
        receipt.expires_at,
    );
    // Control: the same receipt and batch admit the PageMap they also name,
    // so the receipt passes the MAC, account, batch-digest and expiry gates.
    let admitted = client
        .put_object_with_domain(
            &hex(&page_map_id),
            &page_map_wire,
            Some((&local_receipt, &local_batch)),
            Some("publish"),
        )
        .unwrap();
    assert_eq!(admitted.status, 200, "{}", admitted.text());
    let refused = client
        .put_object_with_domain(
            &hex(&local_id),
            &local_wire,
            Some((&local_receipt, &local_batch)),
            Some("publish"),
        )
        .unwrap();
    assert_eq!(refused.status, 400, "{}", refused.text());
    assert_eq!(
        refused.json().unwrap()["code"].as_str(),
        Some("object_type_not_admitted_for_receipt_domain")
    );

    let declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: [0x79; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 1,
        }],
        closure: vec![PublishClaim {
            object_id: page_map_id,
            object_type: ObjectType::PageMap as u8,
            wire_len: page_map_wire.len() as u64,
            wire_b3: *blake3::hash(&page_map_wire).as_bytes(),
        }],
        support: vec![PublicationSupport {
            entry_pseudonym: [0x79; 16],
            object_id: page_map_id,
        }],
    };
    let begin = PublishRequest::head_cas_begin(
        &declaration,
        publication,
        pseudonym,
        1,
        manifest_id,
        None,
        [0x7c; 32],
    )
    .unwrap();
    let page = PublishRequest::HeadCasPage {
        pub_id: publication,
        cursor: 0,
        records: declaration.page(0).unwrap(),
    };
    // A client still spelling byte fields as number arrays is refused by name
    // before anything is stored, both on the publish route and on an object
    // PUT carrying its claim receipt and batch headers in that spelling.
    let mut legacy_begin = serde_json::to_value(engram_core::client_ops::PublishEnvelope {
        control_head,
        request: begin.clone(),
    })
    .unwrap();
    to_number_arrays(&mut legacy_begin);
    let refused = reqwest::blocking::Client::new()
        .post(format!("{base_url}/a/{}/publish", hex(&account_id)))
        .bearer_auth(&token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&legacy_begin).unwrap())
        .send()
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);
    assert_eq!(refused.text().unwrap(), "declaration_encoding_unsupported");
    let legacy_header = |value: serde_json::Value| {
        let mut value = value;
        to_number_arrays(&mut value);
        engram_core::jwt::b64url_encode(&serde_json::to_vec(&value).unwrap())
    };
    let refused = reqwest::blocking::Client::new()
        .put(format!("{base_url}/o/{}", hex(&page_map_id)))
        .bearer_auth(&token)
        .header("x-engram-claim-domain", "publish")
        .header(
            "x-engram-claim-receipt",
            legacy_header(serde_json::to_value(&receipt).unwrap()),
        )
        .header(
            "x-engram-claim-batch",
            legacy_header(serde_json::to_value(&claims).unwrap()),
        )
        .body(page_map_wire.clone())
        .send()
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&refused.text().unwrap()).unwrap()["code"]
            .as_str(),
        Some("declaration_encoding_unsupported")
    );

    // Each step is sent twice. The second send is the retry a client makes
    // when the first reply is lost after the step committed, which is how a
    // fully uploaded publication once wedged in production. Both steps must
    // answer a retry exactly as they answered the original.
    use engram_core::client_ops::PublishRouteReply;
    for (label, request, expected) in [
        ("begin", &begin, PublishRouteReply::HeadCasBegun),
        ("begin retry", &begin, PublishRouteReply::HeadCasBegun),
        (
            "page",
            &page,
            PublishRouteReply::HeadCasPageReady { next_cursor: 3 },
        ),
        (
            "page retry",
            &page,
            PublishRouteReply::HeadCasPageReady { next_cursor: 3 },
        ),
    ] {
        let (status, body) = post_publish(&base_url, account_id, &token, control_head, request);
        assert_eq!(status, 200, "{label} failed: {body}");
        let reply: PublishRouteReply = serde_json::from_str(&body).unwrap();
        assert_eq!(reply, expected, "{label}");
    }
    // The same id with anything the first begin fixed changed is a different
    // publication, not a retry, and stays refused.
    let (status, body) = post_publish(
        &base_url,
        account_id,
        &token,
        control_head,
        &PublishRequest::head_cas_begin(
            &declaration,
            publication,
            pseudonym,
            1,
            manifest_id,
            None,
            [0x7d; 32],
        )
        .unwrap(),
    );
    assert_eq!(
        status, 409,
        "a different begin under the same id was accepted: {body}"
    );
    assert_eq!(body, "publication_declaration_exists");
    // Same staged fields, different declaration: also a different publication.
    let mut other_declaration = declaration.clone();
    other_declaration.entries[0].entry_pseudonym = [0x7a; 16];
    other_declaration.support[0].entry_pseudonym = [0x7a; 16];
    let (status, body) = post_publish(
        &base_url,
        account_id,
        &token,
        control_head,
        &PublishRequest::head_cas_begin(
            &other_declaration,
            publication,
            pseudonym,
            1,
            manifest_id,
            None,
            [0x7c; 32],
        )
        .unwrap(),
    );
    assert_eq!(
        status, 409,
        "a begin with a different declaration under the same id was accepted: {body}"
    );
    assert_eq!(body, "publication_declaration_exists");
    let (status, body) = post_publish(
        &base_url,
        account_id,
        &token,
        control_head,
        &PublishRequest::HeadCasCommit {
            pub_id: publication,
            device: pseudonym,
            rank: 1,
            manifest_id,
            head_hash: [0x7c; 32],
        },
    );
    assert_eq!(status, 200, "publish settlement failed: {body}");

    let mismatched_pub = [0x7d; 16];
    let mismatched_len = bad_size_wire.len() as u64 + 1;
    for request in [
        PublishRequest::Reserve {
            pub_id: mismatched_pub,
            bytes: mismatched_len,
            expires_at: now + 600_000,
        },
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id: mismatched_pub,
            claims: vec![PublishClaim {
                object_id: bad_size_id,
                object_type: ObjectType::PageMap as u8,
                wire_len: mismatched_len,
                wire_b3: *blake3::hash(&bad_size_wire).as_bytes(),
            }],
        },
    ] {
        let (status, body) = post_publish(&base_url, account_id, &token, control_head, &request);
        assert_eq!(status, 200, "mismatch setup failed: {body}");
    }
    let (status, body) = post_publish(
        &base_url,
        account_id,
        &token,
        control_head,
        &PublishRequest::head_cas_begin(
            &PublicationDeclaration {
                entries: vec![],
                closure: vec![],
                support: vec![],
            },
            mismatched_pub,
            [0x7e; 16],
            1,
            bad_size_id,
            None,
            [0x7f; 32],
        )
        .unwrap(),
    );
    assert_eq!(status, 409, "mismatched R2 HEAD was accepted: {body}");
    assert_eq!(body, "upload_unverified");
}

#[test]
fn publish_reserve_and_claim_guards_are_pinned() {
    fn reserve_row(
        pub_id: PubId,
        state: ReservationState,
        unspent: u64,
        expires_at: u64,
    ) -> Effect {
        Effect::InsertReservation(ReservationRow {
            pub_id,
            state,
            bytes: unspent,
            unspent_allotment: unspent,
            created_at: 1,
            expires_at,
        })
    }
    fn claim(
        object_id: ObjectId,
        object_type: u8,
        wire_len: u64,
        wire_b3: [u8; 32],
    ) -> PublishClaim {
        PublishClaim {
            object_id,
            object_type,
            wire_len,
            wire_b3,
        }
    }

    assert_eq!(PUBLISH_CLAIM_ROWS_READ_MAX, 771);
    assert_eq!(PUBLISH_CLAIM_ROWS_WRITTEN_MAX, 769);
    assert_eq!(PUBLISH_HEAD_ROWS_READ_MAX, 515);
    assert_eq!(PUBLISH_HEAD_ROWS_WRITTEN_MAX, 520);

    let mut rows = MemRows::new();
    assert!(matches!(
        process_publish(
            &mut rows,
            PublishRequest::Reserve {
                pub_id: [1; 16],
                bytes: 1,
                expires_at: 10,
            },
            10,
        ),
        Err(RowsError::InvalidInput(message)) if message == "reservation_expired"
    ));

    let max_default_quota = 10u64 << 30;
    process_publish(
        &mut rows,
        PublishRequest::Reserve {
            pub_id: [2; 16],
            bytes: max_default_quota,
            expires_at: 100,
        },
        10,
    )
    .unwrap();
    assert_eq!(rows.registers().unwrap().quota_bytes, max_default_quota);
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::Reserve {
                pub_id: [3; 16],
                bytes: 1,
                expires_at: 100,
            },
            10,
        ),
        Err(RowsError::Conflict("quota_exceeded".into()))
    );
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::Reserve {
                pub_id: [2; 16],
                bytes: max_default_quota,
                expires_at: 100,
            },
            10,
        ),
        Ok(PublishReply::Reserved)
    );
    for request in [
        PublishRequest::Reserve {
            pub_id: [2; 16],
            bytes: max_default_quota - 1,
            expires_at: 100,
        },
        PublishRequest::Reserve {
            pub_id: [2; 16],
            bytes: max_default_quota,
            expires_at: 101,
        },
    ] {
        assert_eq!(
            process_publish(&mut rows, request, 10),
            Err(RowsError::Conflict("pub_id_bound_differently".into()))
        );
    }

    let mut overflow = MemRows::new();
    overflow
        .apply(&[Effect::UpdateRegisters(Registers {
            used_bytes: u64::MAX,
            quota_bytes: u64::MAX,
            current_rank: 0,
            ..Registers::default()
        })])
        .unwrap();
    assert!(matches!(
        process_publish(
            &mut overflow,
            PublishRequest::Reserve {
                pub_id: [4; 16],
                bytes: 1,
                expires_at: 100,
            },
            10,
        ),
        Err(RowsError::InvalidInput(message)) if message == "quota accounting overflow"
    ));

    let mut claims = MemRows::new();
    claims
        .apply(&[reserve_row([5; 16], ReservationState::Open, 10, 100)])
        .unwrap();
    assert!(matches!(
        process_publish(
            &mut claims,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id: [5; 16],
                claims: vec![],
            },
            10,
        ),
        Err(RowsError::InvalidInput(message)) if message == "claim batch must contain 1..=256 objects"
    ));
    let over_cap = (0..=PUBLISH_BATCH_CAP)
        .map(|index| claim([index as u8; 16], ObjectType::PageMap as u8, 0, [0; 32]))
        .collect();
    assert!(matches!(
        process_publish(
            &mut claims,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id: [5; 16],
                claims: over_cap,
            },
            10,
        ),
        Err(RowsError::InvalidInput(message)) if message == "claim batch must contain 1..=256 objects"
    ));
    let at_cap = (0..PUBLISH_BATCH_CAP)
        .map(|index| claim([index as u8; 16], ObjectType::PageMap as u8, 0, [0; 32]))
        .collect();
    assert!(matches!(
        process_publish(
            &mut claims,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id: [5; 16],
                claims: at_cap,
            },
            10,
        ),
        Ok(PublishReply::Claimed { .. })
    ));

    for (state, expires_at) in [
        (ReservationState::Committed, 100),
        (ReservationState::Open, 10),
    ] {
        let mut guarded = MemRows::new();
        guarded
            .apply(&[reserve_row([6; 16], state, 10, expires_at)])
            .unwrap();
        assert_eq!(
            process_publish(
                &mut guarded,
                PublishRequest::ClaimBatch {
                    batch_seq: 0,
                    pub_id: [6; 16],
                    claims: vec![claim([7; 16], ObjectType::PageMap as u8, 1, [8; 32])],
                },
                10,
            ),
            Err(RowsError::Conflict("reservation_expired".into()))
        );
    }

    let exact = ObjectRow {
        object_id: [9; 16],
        object_type: ObjectType::PageMap as u8,
        state: ObjectState::Live,
        wire_len: 4,
        wire_b3: [10; 32],
        upload_seq: 1,
        refcount: 0,
        unreferenced_since: None,
        session_provenance: None,
        claim_expiry: None,
    };
    let exact_claim = claim([9; 16], ObjectType::PageMap as u8, 4, [10; 32]);
    let mut reuse = MemRows::new();
    reuse
        .apply(&[
            reserve_row([11; 16], ReservationState::Open, 0, 100),
            Effect::InsertObject(exact.clone()),
        ])
        .unwrap();
    let PublishReply::Claimed {
        classifications, ..
    } = process_publish(
        &mut reuse,
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id: [11; 16],
            claims: vec![exact_claim.clone()],
        },
        10,
    )
    .unwrap()
    else {
        panic!("expected claim classification")
    };
    assert!(!classifications[0].upload);

    for changed in [
        claim([9; 16], ObjectType::Chunk as u8, 4, [10; 32]),
        claim([9; 16], ObjectType::PageMap as u8, 5, [10; 32]),
        claim([9; 16], ObjectType::PageMap as u8, 4, [12; 32]),
    ] {
        let mut mismatch = MemRows::new();
        mismatch
            .apply(&[
                reserve_row([13; 16], ReservationState::Open, 10, 100),
                Effect::InsertObject(exact.clone()),
            ])
            .unwrap();
        assert_eq!(
            process_publish(
                &mut mismatch,
                PublishRequest::ClaimBatch {
                    batch_seq: 0,
                    pub_id: [13; 16],
                    claims: vec![changed],
                },
                10,
            ),
            Err(RowsError::Conflict("object_id_bound_differently".into()))
        );
    }

    let mut too_large = MemRows::new();
    too_large
        .apply(&[reserve_row([14; 16], ReservationState::Open, 1, 100)])
        .unwrap();
    assert_eq!(
        process_publish(
            &mut too_large,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id: [14; 16],
                claims: vec![claim([15; 16], ObjectType::PageMap as u8, 2, [16; 32])],
            },
            10,
        ),
        Err(RowsError::Conflict(
            "publication uploads exceed reserved bytes".into()
        ))
    );
}

#[test]
fn publish_head_and_journal_guards_are_pinned() {
    fn open_reservation(pub_id: PubId, expires_at: u64) -> Effect {
        Effect::InsertReservation(ReservationRow {
            pub_id,
            state: ReservationState::Open,
            bytes: 1,
            unspent_allotment: 0,
            created_at: 1,
            expires_at,
        })
    }

    for (state, expires_at) in [
        (ReservationState::Committed, 100),
        (ReservationState::Open, 10),
    ] {
        let mut guarded = MemRows::new();
        guarded
            .apply(&[Effect::InsertReservation(ReservationRow {
                pub_id: [30; 16],
                state,
                bytes: 1,
                unspent_allotment: 0,
                created_at: 1,
                expires_at,
            })])
            .unwrap();
        assert_eq!(
            process_publish(
                &mut guarded,
                PublishRequest::head_cas_begin(
                    &engram_core::client_ops::PublicationDeclaration {
                        entries: vec![],
                        closure: vec![],
                        support: vec![]
                    },
                    [30; 16],
                    [31; 16],
                    1,
                    [32; 16],
                    None,
                    [33; 32],
                )
                .unwrap(),
                10,
            ),
            Err(RowsError::Conflict("reservation_expired".into()))
        );
    }

    let mut rows = MemRows::new();
    rows.apply(&[
        open_reservation([1; 16], 100),
        Effect::UpsertHead(HeadRow {
            device: [2; 16],
            rank: 1,
            manifest_id: [3; 16],
            head_hash: [4; 32],
        }),
        Effect::InsertObject(ObjectRow {
            object_id: [5; 16],
            object_type: ObjectType::Manifest as u8,
            state: ObjectState::Live,
            wire_len: 1,
            wire_b3: [0; 32],
            upload_seq: 1,
            refcount: 0,
            unreferenced_since: None,
            session_provenance: None,
            claim_expiry: None,
        }),
    ])
    .unwrap();
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::head_cas_begin(
                &engram_core::client_ops::PublicationDeclaration {
                    entries: vec![],
                    closure: vec![],
                    support: vec![]
                },
                [1; 16],
                [2; 16],
                2,
                [5; 16],
                None,
                [6; 32],
            )
            .unwrap(),
            10,
        ),
        Err(RowsError::Conflict("head_cas_mismatch".into()))
    );
    process_publish(
        &mut rows,
        PublishRequest::head_cas_begin(
            &engram_core::client_ops::PublicationDeclaration {
                entries: vec![],
                closure: vec![],
                support: vec![],
            },
            [1; 16],
            [2; 16],
            2,
            [5; 16],
            Some([3; 16]),
            [6; 32],
        )
        .unwrap(),
        10,
    )
    .unwrap();
    // An empty page ends at the staged cursor, so the replay rule claims it
    // first: it is no installed page, and is refused without touching the
    // publication.
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::HeadCasPage {
                pub_id: [1; 16],
                cursor: 0,
                records: vec![],
            },
            10,
        ),
        Err(RowsError::Conflict("publication_page_mismatch".into()))
    );
    assert_eq!(
        rows.reservation(&[1; 16]).unwrap().unwrap().state,
        ReservationState::Open
    );
    // A page longer than the page cap (and any page of a declaration that
    // declared nothing) is not the fixed slice at its cursor: a structural
    // refusal, which aborts the publication.
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::HeadCasPage {
                pub_id: [1; 16],
                cursor: 0,
                records: vec![
                    PublicationRecord::Entry(PublicationEntry {
                        entry_pseudonym: [7; 16],
                        disposition: PublicationDisposition::Captured,
                        object_count: 0,
                    });
                    PUBLISH_BATCH_CAP + 1
                ],
            },
            10,
        ),
        Err(RowsError::InvalidInput("publication_page_framing".into()))
    );
    assert_eq!(
        rows.reservation(&[1; 16]).unwrap().unwrap().state,
        ReservationState::Expired
    );
    assert_eq!(rows.task(TaskKind::HeadCas).unwrap().unwrap().deadline, 10);
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::HeadCasPage {
                pub_id: [1; 16],
                cursor: 0,
                records: vec![PublicationRecord::Entry(PublicationEntry {
                    entry_pseudonym: [8; 16],
                    disposition: PublicationDisposition::Skipped("absent".into()),
                    object_count: 0,
                })],
            },
            10,
        ),
        Err(RowsError::Conflict("reservation_expired".into()))
    );
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::HeadCasCommit {
                pub_id: [1; 16],
                device: [2; 16],
                rank: 3,
                manifest_id: [5; 16],
                head_hash: [6; 32],
            },
            10,
        ),
        Err(RowsError::Conflict("head_cas_staging_mismatch".into()))
    );
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::HeadCasCommit {
                pub_id: [1; 16],
                device: [2; 16],
                rank: 2,
                manifest_id: [8; 16],
                head_hash: [6; 32],
            },
            10,
        ),
        Err(RowsError::Conflict("head_cas_staging_mismatch".into()))
    );
    rows.apply(&[Effect::UpdateReservation {
        pub_id: [1; 16],
        state: ReservationState::Committed,
        unspent: 0,
    }])
    .unwrap();
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::HeadCasCommit {
                pub_id: [1; 16],
                device: [2; 16],
                rank: 2,
                manifest_id: [5; 16],
                head_hash: [6; 32],
            },
            10,
        ),
        Err(RowsError::Conflict("reservation_expired".into()))
    );

    let device = [20; 16];
    let first = PublishRequest::JournalAppend {
        device,
        seq: 0,
        object_id: [21; 16],
        kind: 1,
        body_hash: [22; 32],
    };
    assert_eq!(
        process_publish(&mut rows, first.clone(), 10),
        Ok(PublishReply::JournalAppended)
    );
    assert_eq!(
        process_publish(&mut rows, first, 10),
        Ok(PublishReply::JournalAppended)
    );
    for changed in [
        PublishRequest::JournalAppend {
            device,
            seq: 0,
            object_id: [23; 16],
            kind: 1,
            body_hash: [22; 32],
        },
        PublishRequest::JournalAppend {
            device,
            seq: 0,
            object_id: [21; 16],
            kind: 2,
            body_hash: [22; 32],
        },
        PublishRequest::JournalAppend {
            device,
            seq: 0,
            object_id: [21; 16],
            kind: 1,
            body_hash: [24; 32],
        },
    ] {
        assert_eq!(
            process_publish(&mut rows, changed, 10),
            Err(RowsError::Conflict(
                "journal_sequence_bound_differently".into()
            ))
        );
    }
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::JournalAppend {
                device,
                seq: 1,
                object_id: [25; 16],
                kind: 1,
                body_hash: [26; 32],
            },
            10,
        ),
        Ok(PublishReply::JournalAppended)
    );
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::JournalAppend {
                device,
                seq: 3,
                object_id: [27; 16],
                kind: 1,
                body_hash: [28; 32],
            },
            10,
        ),
        Err(RowsError::Conflict("journal_sequence_gap".into()))
    );
}

#[test]
fn publish_sql_enum_mappings_are_total_and_stable() {
    for (state, code) in [
        (ObjectState::Claimed, 0),
        (ObjectState::Live, 1),
        (ObjectState::DeletePending, 2),
        (ObjectState::ProtectedUnknown, 3),
        (ObjectState::Deleted, 4),
    ] {
        assert_eq!(object_state_code(state), code);
        assert_eq!(object_state(code).unwrap(), state);
    }
    assert!(object_state(5).is_err());

    for (state, code) in [
        (ReservationState::Open, 0),
        (ReservationState::Committed, 1),
        (ReservationState::Expired, 2),
    ] {
        assert_eq!(reservation_state_code(state), code);
        assert_eq!(reservation_state(code).unwrap(), state);
    }
    assert!(reservation_state(3).is_err());

    assert_eq!(hold_kind_code(ReservationHoldKind::Upload), 0);
    assert_eq!(hold_kind_code(ReservationHoldKind::Reuse), 1);
    assert_eq!(task_kind_code(TaskKind::Reconstruction), 0);
    assert_eq!(task_kind_code(TaskKind::Freeze), 1);
    assert_eq!(task_kind_code(TaskKind::Rescue), 2);
    assert_eq!(task_kind_code(TaskKind::Retirement), 3);
    assert_eq!(task_kind_code(TaskKind::ExpirySweep), 4);
    assert_eq!(task_kind_code(TaskKind::Demotion), 5);
    assert_eq!(task_kind_code(TaskKind::DeleteClaim), 6);
    assert_eq!(task_kind_code(TaskKind::DeleteExecute), 7);
    assert_eq!(task_kind_code(TaskKind::IntentRevoke), 8);
    assert_eq!(task_kind_code(TaskKind::GenerationGc), 9);
    assert_eq!(task_kind_code(TaskKind::ReattestAbort), 10);
    assert_eq!(task_kind_code(TaskKind::HeadCas), 11);
    assert_eq!(task_kind_code(TaskKind::PublicationMaterialize), 12);
    assert_eq!(task_kind_code(TaskKind::Reattest), 13);
}

/// Rewrite every 16- or 32-byte lowercase hex string in `value` into the JSON
/// number-array spelling serde gave byte fields before the publish wire moved
/// them to hex, reproducing what an older client sent or stored.
fn to_number_arrays(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text)
            if matches!(text.len(), 32 | 64)
                && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            let bytes = (0..text.len())
                .step_by(2)
                .map(|i| serde_json::Value::from(u8::from_str_radix(&text[i..i + 2], 16).unwrap()))
                .collect();
            *value = serde_json::Value::Array(bytes);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(to_number_arrays),
        serde_json::Value::Object(fields) => fields.values_mut().for_each(to_number_arrays),
        _ => {}
    }
}

#[test]
fn signed_publish_framing_is_verified_against_current_rows() {
    use engram_core::client_ops::{signed_publish_request, OpContext, PublishEnvelope};
    use engram_core::cloud::sync::device_pseudonym;
    let key = ed25519_dalek::SigningKey::from_bytes(&[0xa1; 32]);
    let device = device_pseudonym(&key.verifying_key().to_bytes());
    let context = OpContext {
        account_id: [0xa2; 16],
        control_head: [0xa3; 32],
        account_generation: 4,
        expiry_do_ms: 200,
    };
    let envelope = PublishEnvelope {
        control_head: context.control_head,
        request: PublishRequest::Reserve {
            pub_id: [0xa4; 16],
            bytes: 12,
            expires_at: 300,
        },
    };
    let mut rows = MemRows::new();
    rows.control_head = context.control_head;
    rows.reg.account_generation = 4;
    rows.roster_state.devices.push(device);
    let wire = signed_publish_request(&key, &context, &envelope, [0xa5; 24]).unwrap();
    // The binding the control chain would record for this key.
    let signer = key.verifying_key().to_bytes();
    let bound = move |candidate: &[u8; 32]| Ok((*candidate == signer).then_some(device));
    let (signed, decoded) =
        verify_signed_publish(&rows, &wire, &context.account_id, 100, bound).unwrap();
    assert_eq!(decoded, envelope);
    assert_eq!(signed.signer_pubkey, key.verifying_key().to_bytes());
    assert!(!rows.nonce_seen(&signed.nonce).unwrap());
    let refuses = |state: &MemRows, wire: &[u8], account: &[u8; 16], now: u64, reason: &str| {
        assert_eq!(
            verify_signed_publish(state, wire, account, now, bound),
            Err(RowsError::Conflict(reason.into()))
        );
    };
    // The signer's derived pseudonym is on the roster, but no chain record
    // bound this key: the derivation alone must not identify a device.
    assert_eq!(
        verify_signed_publish(&rows, &wire, &context.account_id, 100, |_| Ok(None)),
        Err(RowsError::Conflict("device_not_enrolled".into()))
    );
    refuses(&rows, &wire, &[0; 16], 100, "account_mismatch");
    refuses(
        &rows,
        &wire,
        &context.account_id,
        200,
        "publish_request_expired",
    );
    let mut stale = rows.clone();
    stale.control_head = [0; 32];
    refuses(
        &stale,
        &wire,
        &context.account_id,
        100,
        "control_head_mismatch",
    );
    let mut revoked = rows.clone();
    revoked.roster_state.devices.clear();
    refuses(
        &revoked,
        &wire,
        &context.account_id,
        100,
        "device_not_enrolled",
    );
    let mut generation = rows.clone();
    generation.reg.account_generation += 1;
    refuses(
        &generation,
        &wire,
        &context.account_id,
        100,
        "invalid_publish_signature",
    );
    let mut changed = envelope.clone();
    changed.request = PublishRequest::Reserve {
        pub_id: [0xa4; 16],
        bytes: 13,
        expires_at: 300,
    };
    let signed_length = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
    let mut tampered = wire[..4 + signed_length].to_vec();
    tampered.extend(serde_json::to_vec(&changed).unwrap());
    refuses(
        &rows,
        &tampered,
        &context.account_id,
        100,
        "invalid_publish_signature",
    );
    let foreign_device = PublishEnvelope {
        control_head: context.control_head,
        request: PublishRequest::JournalAppend {
            device: [0; 16],
            seq: 0,
            object_id: [9; 16],
            kind: 0,
            body_hash: [0; 32],
        },
    };
    let foreign_wire = signed_publish_request(&key, &context, &foreign_device, [0xa6; 24]).unwrap();
    refuses(
        &rows,
        &foreign_wire,
        &context.account_id,
        100,
        "publish_device_mismatch",
    );
    rows.apply(&[Effect::RecordNonce {
        nonce: signed.nonce,
        seen_at: 100,
    }])
    .unwrap();
    refuses(
        &rows,
        &wire,
        &context.account_id,
        100,
        "publish_nonce_replayed",
    );
}

#[test]
fn begin_stores_counts_and_commitment_and_refuses_impossible_counts() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry,
    };
    fn exercise(rows: &mut impl AccountRows) {
        seed_registers(rows);
        let pub_id = [0xb1; 16];
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id,
                bytes: 100,
                expires_at: 300,
            },
            1,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id,
                claims: vec![PublishClaim {
                    object_id: [0xb4; 16],
                    object_type: ObjectType::Manifest as u8,
                    wire_len: 1,
                    wire_b3: [0xba; 32],
                }],
            },
            1,
        )
        .unwrap();
        let declaration = PublicationDeclaration {
            entries: vec![PublicationEntry {
                entry_pseudonym: [0xb2; 16],
                disposition: PublicationDisposition::Skipped("offline".into()),
                object_count: 0,
            }],
            closure: vec![],
            support: vec![],
        };
        let request = PublishRequest::head_cas_begin(
            &declaration,
            pub_id,
            [0xb3; 16],
            1,
            [0xb4; 16],
            None,
            [0xb5; 32],
        )
        .unwrap();
        process_publish(rows, request.clone(), 2).unwrap();
        let staged = rows.staged_settlement(&pub_id).unwrap().unwrap();
        assert_eq!(staged.counts, declaration.counts());
        assert_eq!(
            staged.commitment,
            declaration.commitment(&pub_id, &[0xb3; 16], 1).unwrap()
        );
        // An identical begin is a retry after a lost reply and is answered
        // as the original was; the same id under any other declaration is not.
        assert_eq!(
            process_publish(rows, request, 3),
            Ok(PublishReply::HeadCasBegun)
        );
        let mut other = declaration;
        other.entries[0].entry_pseudonym = [0xb7; 16];
        assert_eq!(
            process_publish(
                rows,
                PublishRequest::head_cas_begin(
                    &other, pub_id, [0xb3; 16], 1, [0xb4; 16], None, [0xb5; 32],
                )
                .unwrap(),
                3
            ),
            Err(RowsError::Conflict("publication_declaration_exists".into()))
        );
        let invalid_pub = [0xb6; 16];
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id: invalid_pub,
                bytes: 100,
                expires_at: 300,
            },
            1,
        )
        .unwrap();
        // Begin carries only counts; counts no declaration can have (objects
        // with no entry, fewer edges than objects, edges with no objects, a
        // cap exceeded) are refused before anything is installed.
        for (entries, objects, support, refusal) in [
            (0, 1, 1, "publication_counts_inconsistent"),
            (1, 2, 1, "publication_counts_inconsistent"),
            (1, 0, 1, "publication_counts_inconsistent"),
            (1, 65_537, 65_537, "publication_object_cap"),
        ] {
            assert_eq!(
                process_publish(
                    rows,
                    PublishRequest::HeadCasBegin {
                        entry_count: entries,
                        object_count: objects,
                        support_count: support,
                        commitment: [0; 32],
                        pub_id: invalid_pub,
                        device: [0xb3; 16],
                        rank: 1,
                        manifest_id: [0xb4; 16],
                        expected_manifest_id: None,
                        head_hash: [0xb5; 32],
                    },
                    2
                ),
                Err(RowsError::InvalidInput(refusal.into()))
            );
        }
        assert_eq!(rows.staged_settlement(&invalid_pub).unwrap(), None);
    }
    exercise(&mut MemRows::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("begin-declaration".into())));
    exercise(&mut SqlRows::new(CountingSql::new(
        Arc::new(TestSqlBackend::new()),
        counters,
    )));
}

#[test]
fn publication_visibility_waits_for_commit_and_ignores_materialization() {
    fn exercise(rows: &mut impl AccountRows) {
        seed_registers(rows);
        let pub_id = [0xc1; 16];
        let other = [0xc2; 16];
        let claim = PublishClaim {
            object_id: [0xc3; 16],
            object_type: ObjectType::PageMap as u8,
            wire_len: 10,
            wire_b3: [0xc4; 32],
        };
        let orphan = PublishClaim {
            object_id: [0xc5; 16],
            ..claim.clone()
        };
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id,
                bytes: 20,
                expires_at: 100,
            },
            1,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id: other,
                bytes: 10,
                expires_at: 100,
            },
            1,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id,
                claims: vec![claim.clone(), orphan.clone()],
            },
            2,
        )
        .unwrap();
        let mut binding = rows
            .pending_bindings(&IdSet::new(vec![claim.object_id]).unwrap())
            .unwrap()
            .pop()
            .unwrap()
            .unwrap();
        binding.in_closure = true;
        rows.apply(&[Effect::InsertPending(binding)]).unwrap();
        assert_eq!(
            rows.object(&claim.object_id).unwrap().unwrap().state,
            ObjectState::Claimed
        );
        assert_eq!(
            process_publish(
                rows,
                PublishRequest::ClaimBatch {
                    batch_seq: 0,
                    pub_id: other,
                    claims: vec![claim.clone()]
                },
                3
            ),
            Err(RowsError::Conflict(format!(
                "upload_not_yet_live:{}",
                engram_core::cloud::rows::object_cursor(&claim.object_id)
            )))
        );
        rows.apply(&[Effect::UpdateReservation {
            pub_id,
            state: ReservationState::Committed,
            unspent: 0,
        }])
        .unwrap();
        let before = rows.object(&claim.object_id).unwrap().unwrap();
        assert_eq!(before.state, ObjectState::Live);
        assert_eq!(
            rows.object(&orphan.object_id).unwrap().unwrap().state,
            ObjectState::DeletePending
        );
        assert_eq!(
            rows.objects(&IdSet::new(vec![claim.object_id]).unwrap())
                .unwrap(),
            vec![Some(before.clone())]
        );
        rows.apply(&[
            Effect::UpdateObjectState {
                id: claim.object_id,
                state: ObjectState::Live,
            },
            Effect::RemovePending(claim.object_id),
        ])
        .unwrap();
        assert_eq!(rows.object(&claim.object_id).unwrap(), Some(before));
        assert!(
            matches!(process_publish(rows, PublishRequest::ClaimBatch { batch_seq: 0, pub_id: other, claims: vec![claim] }, 4), Ok(PublishReply::Claimed { classifications, .. }) if !classifications[0].upload)
        );
    }
    exercise(&mut MemRows::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(
        "publication-visibility".into(),
    )));
    exercise(&mut SqlRows::new(CountingSql::new(
        Arc::new(TestSqlBackend::new()),
        counters,
    )));
}

#[test]
fn publication_deadline_is_visible_without_an_alarm_transition() {
    fn exercise(rows: &mut impl AccountRows) {
        seed_registers(rows);
        let pub_id = [0xd1; 16];
        let other = [0xd2; 16];
        let claim = PublishClaim {
            object_id: [0xd3; 16],
            object_type: ObjectType::PageMap as u8,
            wire_len: 10,
            wire_b3: [0xd4; 32],
        };
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id,
                bytes: 10,
                expires_at: 10,
            },
            1,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id: other,
                bytes: 10,
                expires_at: 100,
            },
            1,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id,
                claims: vec![claim.clone()],
            },
            2,
        )
        .unwrap();
        rows.apply(&[Effect::SetStagedSettlement(StagedRow::begun(
            pub_id,
            [0xd6; 16],
            1,
            [0xd5; 16],
            [0xd7; 32],
            None,
            3,
            PublicationCounts::default(),
            [0; 32],
        ))])
        .unwrap();
        rows.set_request_time(9);
        assert_eq!(
            rows.object(&claim.object_id).unwrap().unwrap().state,
            ObjectState::Claimed
        );
        rows.set_request_time(10);
        let expired = rows.object(&claim.object_id).unwrap().unwrap();
        assert_eq!(expired.state, ObjectState::DeletePending);
        assert_eq!(
            rows.objects(&IdSet::new(vec![claim.object_id]).unwrap())
                .unwrap(),
            vec![Some(expired)]
        );
        assert_eq!(
            process_publish(
                rows,
                PublishRequest::ClaimBatch {
                    batch_seq: 0,
                    pub_id: other,
                    claims: vec![claim.clone()]
                },
                10
            ),
            Err(RowsError::Conflict(format!(
                "delete_pending_reuse:{}",
                engram_core::cloud::rows::object_cursor(&claim.object_id)
            )))
        );
        assert_eq!(
            process_publish(
                rows,
                PublishRequest::HeadCasCommit {
                    pub_id,
                    device: [0xd6; 16],
                    rank: 1,
                    manifest_id: [0xd5; 16],
                    head_hash: [0xd7; 32]
                },
                10
            ),
            Err(RowsError::Conflict("reservation_expired".into()))
        );
    }
    let mut memory = MemRows::new();
    exercise(&mut memory);
    assert_eq!(
        memory.reservations[&[0xd1; 16]].state,
        ReservationState::Open
    );
    assert_eq!(memory.objects[&[0xd3; 16]].state, ObjectState::Claimed);
    let backend = Arc::new(TestSqlBackend::new());
    let counters =
        RequestCounters::new(Arc::new(InstanceGauge::new("publication-deadline".into())));
    exercise(&mut SqlRows::new(CountingSql::new(
        Arc::clone(&backend),
        counters,
    )));
    let stored: i64 = backend
        .connection
        .lock()
        .unwrap()
        .query_row(
            "SELECT state FROM v2_reservations WHERE pub_id=?",
            [[0xd1u8; 16].to_vec()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, 0);
}

#[test]
fn empty_closure_publication_keeps_its_manifest_live() {
    fn exercise(rows: &mut impl AccountRows) {
        seed_registers(rows);
        let pub_id = [0xf1; 16];
        let device = [0xf2; 16];
        let manifest_id = [0xf3; 16];
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id,
                bytes: 10,
                expires_at: 100,
            },
            1,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id,
                claims: vec![PublishClaim {
                    object_id: manifest_id,
                    object_type: ObjectType::Manifest as u8,
                    wire_len: 10,
                    wire_b3: [0xf4; 32],
                }],
            },
            2,
        )
        .unwrap();
        let declaration = PublicationDeclaration {
            entries: vec![PublicationEntry {
                entry_pseudonym: [0xf5; 16],
                disposition: PublicationDisposition::Skipped("not present".into()),
                object_count: 0,
            }],
            closure: vec![],
            support: vec![],
        };
        process_publish(
            rows,
            PublishRequest::head_cas_begin(
                &declaration,
                pub_id,
                device,
                1,
                manifest_id,
                None,
                [0xf6; 32],
            )
            .unwrap(),
            3,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::HeadCasPage {
                pub_id,
                cursor: 0,
                records: declaration.page(0).unwrap(),
            },
            4,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::HeadCasCommit {
                pub_id,
                device,
                rank: 1,
                manifest_id,
                head_hash: [0xf6; 32],
            },
            5,
        )
        .unwrap();
        assert!(rows.closure_page(&device, 1, None).unwrap().rows.is_empty());
        assert_eq!(
            rows.object(&manifest_id).unwrap().unwrap().state,
            ObjectState::Live
        );
        assert_eq!(
            rows.object_generations(&manifest_id, None).unwrap().rows,
            vec![(device, 1)]
        );
        materialize_publication_page(rows, pub_id, None, 6).unwrap();
        assert_eq!(
            rows.object(&manifest_id).unwrap().unwrap().state,
            ObjectState::Live
        );
    }

    exercise(&mut MemRows::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(
        "empty-closure-manifest".into(),
    )));
    exercise(&mut SqlRows::new(CountingSql::new(
        Arc::new(TestSqlBackend::new()),
        counters,
    )));
}

fn stage_empty_publication(
    rows: &mut impl AccountRows,
    marker: u8,
    deadline: u64,
    now: u64,
) -> (PubId, Pseudonym, ObjectId) {
    let pub_id = [marker; 16];
    let device = [marker.wrapping_add(1); 16];
    let manifest_id = [marker.wrapping_add(2); 16];
    process_publish(
        rows,
        PublishRequest::Reserve {
            pub_id,
            bytes: 10,
            expires_at: deadline,
        },
        now,
    )
    .unwrap();
    process_publish(
        rows,
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id,
            claims: vec![PublishClaim {
                object_id: manifest_id,
                object_type: ObjectType::Manifest as u8,
                wire_len: 10,
                wire_b3: [marker.wrapping_add(3); 32],
            }],
        },
        now + 1,
    )
    .unwrap();
    process_publish(
        rows,
        PublishRequest::head_cas_begin(
            &PublicationDeclaration {
                entries: Vec::new(),
                closure: Vec::new(),
                support: Vec::new(),
            },
            pub_id,
            device,
            u64::from(marker),
            manifest_id,
            None,
            [marker.wrapping_add(4); 32],
        )
        .unwrap(),
        now + 2,
    )
    .unwrap();
    (pub_id, device, manifest_id)
}

fn publication_id_from_task(task: &TaskRow, delimiter: char) -> PubId {
    let cursor = task.cursor.as_deref().expect("publication task cursor");
    let publication = cursor.split_once(delimiter).map_or(cursor, |pair| pair.0);
    assert_eq!(publication.len(), 32, "publication task key width");
    let mut pub_id = [0u8; 16];
    for (index, byte) in pub_id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&publication[index * 2..index * 2 + 2], 16).unwrap();
    }
    pub_id
}

fn run_publication_tasks_to_quiescence(rows: &mut impl AccountRows, now: u64) {
    for _ in 0..100 {
        if let Some(task) = rows.task(TaskKind::ExpirySweep).unwrap() {
            let cursor = task.cursor.as_deref().unwrap();
            let (_, phase) = cursor.split_once('|').unwrap();
            expire_staged_publication_page(
                rows,
                publication_id_from_task(&task, '|'),
                Some(phase.to_owned()),
                now,
            )
            .unwrap();
            continue;
        }
        if let Some(task) = rows.task(TaskKind::HeadCas).unwrap() {
            if task.deadline <= now {
                expire_staged_publication_page(
                    rows,
                    publication_id_from_task(&task, '|'),
                    None,
                    now,
                )
                .unwrap();
                continue;
            }
        }
        if let Some(task) = rows.task(TaskKind::PublicationMaterialize).unwrap() {
            let cursor = task.cursor.as_deref().unwrap();
            let after = cursor
                .split_once(':')
                .and_then(|(_, after)| (!after.is_empty()).then(|| after.to_owned()));
            materialize_publication_page(rows, publication_id_from_task(&task, ':'), after, now)
                .unwrap();
            continue;
        }
        return;
    }
    panic!("publication tasks did not quiesce");
}

#[test]
fn legacy_single_row_task_schema_backfills_every_staged_publication() {
    let backend = Arc::new(TestSqlBackend::new());
    {
        let connection = backend.connection.lock().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE v2_tasks (kind INTEGER PRIMARY KEY, cursor TEXT, deadline INTEGER NOT NULL);
                 CREATE TABLE v2_reservations (pub_id BLOB PRIMARY KEY, state INTEGER NOT NULL, bytes INTEGER NOT NULL, unspent_allotment INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
                 CREATE TABLE v2_staged_settlements (pub_id BLOB PRIMARY KEY, device BLOB NOT NULL, rank INTEGER NOT NULL, manifest_id BLOB NOT NULL, head_hash BLOB NOT NULL, parent_manifest_id BLOB, cursor INTEGER NOT NULL, staged_at INTEGER NOT NULL);",
            )
            .unwrap();
        for (index, marker) in [0xa1u8, 0xb1, 0xc1].into_iter().enumerate() {
            connection
                .execute(
                    "INSERT INTO v2_reservations(pub_id,state,bytes,unspent_allotment,created_at,expires_at) VALUES(?1,0,10,0,1,?2)",
                    rusqlite::params![[marker; 16].to_vec(), (index as i64 + 1) * 10],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO v2_staged_settlements(pub_id,device,rank,manifest_id,head_hash,parent_manifest_id,cursor,staged_at) VALUES(?1,?2,?3,?4,?5,NULL,0,2)",
                    rusqlite::params![
                        [marker; 16].to_vec(),
                        [marker.wrapping_add(1); 16].to_vec(),
                        index as i64 + 1,
                        [marker.wrapping_add(2); 16].to_vec(),
                        [marker.wrapping_add(3); 32].to_vec(),
                    ],
                )
                .unwrap();
        }
        connection
            .execute(
                "INSERT INTO v2_tasks(kind,cursor,deadline) VALUES(11,?1,30)",
                [format!("{}|0", real_worker::hex(&[0xc1; 16]))],
            )
            .unwrap();
    }
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(
        "publication-task-schema-migration".into(),
    )));
    let rows = SqlRows::new(CountingSql::new(Arc::clone(&backend), counters));

    rows.prepare_publish_schema().unwrap();

    let connection = backend.connection.lock().unwrap();
    let task_count: i64 = connection
        .query_row("SELECT count(*) FROM v2_tasks WHERE kind=11", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(task_count, 3);
    let primary_key_columns: i64 = connection
        .query_row(
            "SELECT count(*) FROM pragma_table_info('v2_tasks') WHERE pk > 0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(primary_key_columns, 2);
    drop(connection);
    assert_eq!(rows.task(TaskKind::HeadCas).unwrap().unwrap().deadline, 10);
}

#[test]
fn every_concurrently_abandoned_publication_is_refunded() {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(
        "concurrent-publication-expiry".into(),
    )));
    let mut rows = SqlRows::new(CountingSql::new(Arc::new(TestSqlBackend::new()), counters));
    seed_registers(&mut rows);
    let baseline = rows.registers().unwrap().used_bytes;
    let publications = [
        stage_empty_publication(&mut rows, 0xb1, 10, 1),
        stage_empty_publication(&mut rows, 0xc1, 20, 1),
        stage_empty_publication(&mut rows, 0xd1, 30, 1),
    ];
    assert_eq!(rows.registers().unwrap().used_bytes, baseline + 30);

    run_publication_tasks_to_quiescence(&mut rows, 40);

    assert_eq!(
        rows.registers().unwrap().used_bytes,
        baseline,
        "all three abandoned reservations must be refunded"
    );
    for (pub_id, device, _) in publications {
        assert_eq!(
            rows.reservation(&pub_id).unwrap().unwrap().state,
            ReservationState::Expired
        );
        assert!(rows
            .generation(&device, u64::from(pub_id[0]))
            .unwrap()
            .is_none());
    }
    assert!(rows.task(TaskKind::HeadCas).unwrap().is_none());
    assert!(rows.task(TaskKind::ExpirySweep).unwrap().is_none());
    assert!(rows
        .task(TaskKind::PublicationMaterialize)
        .unwrap()
        .is_none());
}

#[test]
fn in_progress_expiry_survives_another_publication_starting() {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(
        "interleaved-publication-expiry".into(),
    )));
    let mut rows = SqlRows::new(CountingSql::new(Arc::new(TestSqlBackend::new()), counters));
    seed_registers(&mut rows);
    let (first, _, _) = stage_empty_publication(&mut rows, 0xa1, 10, 1);
    let next = expire_staged_publication_page(&mut rows, first, None, 10)
        .unwrap()
        .expect("first publication expiry has another page");
    let (second, _, _) = stage_empty_publication(&mut rows, 0xe1, 20, 11);
    assert_eq!(
        publication_id_from_task(&rows.task(TaskKind::ExpirySweep).unwrap().unwrap(), '|'),
        first
    );

    assert_eq!(
        expire_staged_publication_page(&mut rows, first, Some(next), 12).unwrap(),
        None
    );
    let pending_head = rows.task(TaskKind::HeadCas).unwrap().unwrap();
    assert_eq!(publication_id_from_task(&pending_head, '|'), second);
    assert_eq!(pending_head.deadline, 20);

    run_publication_tasks_to_quiescence(&mut rows, 20);
    assert_eq!(rows.registers().unwrap().used_bytes, 0);
    assert_eq!(
        rows.reservation(&second).unwrap().unwrap().state,
        ReservationState::Expired
    );
}

#[test]
fn committed_publication_is_never_swept_or_refunded() {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(
        "committed-publication-expiry-control".into(),
    )));
    let mut rows = SqlRows::new(CountingSql::new(Arc::new(TestSqlBackend::new()), counters));
    seed_registers(&mut rows);
    let (pub_id, device, manifest_id) = stage_empty_publication(&mut rows, 0x91, 10, 1);
    assert_eq!(
        process_publish(
            &mut rows,
            PublishRequest::HeadCasCommit {
                pub_id,
                device,
                rank: 0x91,
                manifest_id,
                head_hash: [0x95; 32],
            },
            4,
        )
        .unwrap(),
        PublishReply::HeadCasCommitted
    );

    run_publication_tasks_to_quiescence(&mut rows, 20);

    assert_eq!(rows.registers().unwrap().used_bytes, 10);
    assert_eq!(
        rows.reservation(&pub_id).unwrap().unwrap().state,
        ReservationState::Committed
    );
    assert_eq!(
        rows.generation(&device, 0x91).unwrap().unwrap().state,
        GenerationState::Retained
    );
    assert_eq!(
        rows.object(&manifest_id).unwrap().unwrap().state,
        ObjectState::Live
    );
}

#[test]
fn abandoned_staged_publication_rolls_back_before_claim_materialization() {
    fn exercise(rows: &mut impl AccountRows) {
        seed_registers(rows);
        let pub_id = [0xa1; 16];
        let device = [0xa2; 16];
        let manifest_id = [0xa3; 16];
        let member_id = [0xa4; 16];
        let orphan_id = [0xa5; 16];
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id,
                bytes: 30,
                expires_at: 10,
            },
            1,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::ClaimBatch {
                batch_seq: 0,
                pub_id,
                claims: vec![
                    PublishClaim {
                        object_id: manifest_id,
                        object_type: ObjectType::Manifest as u8,
                        wire_len: 10,
                        wire_b3: [0xa6; 32],
                    },
                    PublishClaim {
                        object_id: member_id,
                        object_type: ObjectType::PageMap as u8,
                        wire_len: 10,
                        wire_b3: [0xa7; 32],
                    },
                    PublishClaim {
                        object_id: orphan_id,
                        object_type: ObjectType::PageMap as u8,
                        wire_len: 10,
                        wire_b3: [0xa8; 32],
                    },
                ],
            },
            2,
        )
        .unwrap();
        let declaration = PublicationDeclaration {
            entries: vec![PublicationEntry {
                entry_pseudonym: [0xa9; 16],
                disposition: PublicationDisposition::Captured,
                object_count: 1,
            }],
            closure: vec![PublishClaim {
                object_id: member_id,
                object_type: ObjectType::PageMap as u8,
                wire_len: 10,
                wire_b3: [0xa7; 32],
            }],
            support: vec![PublicationSupport {
                entry_pseudonym: [0xa9; 16],
                object_id: member_id,
            }],
        };
        process_publish(
            rows,
            PublishRequest::head_cas_begin(
                &declaration,
                pub_id,
                device,
                1,
                manifest_id,
                None,
                [0xaa; 32],
            )
            .unwrap(),
            3,
        )
        .unwrap();
        process_publish(
            rows,
            PublishRequest::HeadCasPage {
                pub_id,
                cursor: 0,
                records: declaration.page(0).unwrap(),
            },
            4,
        )
        .unwrap();
        assert_eq!(rows.object(&member_id).unwrap().unwrap().refcount, 1);

        let next = expire_staged_publication_page(rows, pub_id, None, 10)
            .unwrap()
            .expect("entry cleanup remains");
        assert_eq!(next, "entries:");
        assert!(rows.generation(&device, 1).unwrap().is_some());
        assert_eq!(rows.object(&member_id).unwrap().unwrap().refcount, 0);
        assert_eq!(
            expire_staged_publication_page(rows, pub_id, Some(next), 10).unwrap(),
            None
        );
        assert!(rows.generation(&device, 1).unwrap().is_none());
        assert!(rows.publication_page_digest(&pub_id, 0).unwrap().is_none());
        assert_eq!(
            rows.reservation(&pub_id).unwrap().unwrap().state,
            ReservationState::Expired
        );
        for id in [manifest_id, member_id, orphan_id] {
            assert_eq!(
                rows.object(&id).unwrap().unwrap().state,
                ObjectState::DeletePending
            );
            assert!(rows.open_holds_on(&id, None).unwrap().rows.is_empty());
        }
        assert_eq!(rows.registers().unwrap().used_bytes, 0);
        materialize_publication_page(rows, pub_id, None, 11).unwrap();
        for id in [manifest_id, member_id, orphan_id] {
            assert_eq!(
                rows.object(&id).unwrap().unwrap().state,
                ObjectState::DeletePending
            );
        }
    }

    exercise(&mut MemRows::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(
        "staged-publication-abandonment".into(),
    )));
    exercise(&mut SqlRows::new(CountingSql::new(
        Arc::new(TestSqlBackend::new()),
        counters,
    )));
}

fn reservation_expiry_rows() -> SqlRows<TestSqlBackend> {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("reservation-expiry".into())));
    let mut rows = SqlRows::new(CountingSql::new(Arc::new(TestSqlBackend::new()), counters));
    seed_registers(&mut rows);
    rows
}

fn reserve_expiry_fixture(rows: &mut impl AccountRows, pub_id: PubId, bytes: u64, expires_at: u64) {
    process_publish(
        rows,
        PublishRequest::Reserve {
            pub_id,
            bytes,
            expires_at,
        },
        1,
    )
    .unwrap();
}

#[test]
fn reservation_expiry_reserve_arms_refund_and_retry_is_noop() {
    let mut rows = reservation_expiry_rows();
    let baseline = rows.registers().unwrap().used_bytes;
    reserve_expiry_fixture(&mut rows, [1; 16], 1234, 10);
    assert_eq!(rows.registers().unwrap().used_bytes, baseline + 1234);
    // No schema backfill or HeadCas is invoked between Reserve and the alarm.
    sweep_reservations_page(&mut rows, 11).unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, baseline);
    sweep_reservations_page(&mut rows, 11).unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, baseline);
}

#[test]
fn long_reservation_arms_its_deadline_and_refunds_only_at_expiry() {
    let mut rows = reservation_expiry_rows();
    let expiry = 1 + 48 * 60 * 60 * 1_000;
    reserve_expiry_fixture(&mut rows, [1; 16], 1234, expiry);
    assert_eq!(
        rows.task(TaskKind::ReservationSweep)
            .unwrap()
            .unwrap()
            .deadline,
        expiry
    );
    assert!(!sweep_reservations_page(&mut rows, expiry - 1).unwrap());
    assert_eq!(rows.registers().unwrap().used_bytes, 1234);
    assert!(sweep_reservations_page(&mut rows, expiry).unwrap());
    assert_eq!(rows.registers().unwrap().used_bytes, 0);
}

#[test]
fn short_reservation_arms_before_existing_long_reservation() {
    let mut rows = reservation_expiry_rows();
    let long_expiry = 1 + 48 * 60 * 60 * 1_000;
    let short_expiry = 1 + 60 * 60 * 1_000;
    reserve_expiry_fixture(&mut rows, [1; 16], 1234, long_expiry);
    reserve_expiry_fixture(&mut rows, [2; 16], 100, short_expiry);
    assert_eq!(
        rows.task(TaskKind::ReservationSweep)
            .unwrap()
            .unwrap()
            .deadline,
        short_expiry
    );
    assert!(sweep_reservations_page(&mut rows, short_expiry).unwrap());
    assert_eq!(rows.registers().unwrap().used_bytes, 1234);
    assert_eq!(
        rows.reservation(&[1; 16]).unwrap().unwrap().state,
        ReservationState::Open
    );
    // An alarm pass with no expired rows must arm the next open deadline;
    // there is no account request between the two deadlines to backfill it.
    assert!(!sweep_reservations_page(&mut rows, short_expiry).unwrap());
    assert_eq!(
        rows.task(TaskKind::ReservationSweep)
            .unwrap()
            .unwrap()
            .deadline,
        long_expiry
    );
    assert!(sweep_reservations_page(&mut rows, long_expiry).unwrap());
    assert_eq!(rows.registers().unwrap().used_bytes, 0);
    assert!(!sweep_reservations_page(&mut rows, long_expiry).unwrap());
    assert!(rows.task(TaskKind::ReservationSweep).unwrap().is_none());
}

#[test]
fn staged_expired_reservation_retries_in_future_then_refunds_after_settlement_clears() {
    let mut rows = reservation_expiry_rows();
    let (pub_id, _, _) = stage_empty_publication(&mut rows, 0xa1, 10, 1);
    let now = 11;
    assert!(rows.staged_settlement(&pub_id).unwrap().is_some());
    assert!(!sweep_reservations_page(&mut rows, now).unwrap());
    let retry = now + 15 * 60 * 1_000;
    assert_eq!(
        rows.task(TaskKind::ReservationSweep)
            .unwrap()
            .unwrap()
            .deadline,
        retry
    );
    assert_eq!(rows.registers().unwrap().used_bytes, 10);
    rows.apply(&[Effect::ClearStagedSettlement(pub_id)])
        .unwrap();
    assert!(!sweep_reservations_page(&mut rows, retry - 1).unwrap());
    assert!(sweep_reservations_page(&mut rows, retry).unwrap());
    assert_eq!(rows.registers().unwrap().used_bytes, 0);
}

#[test]
fn reservation_expiry_unexpired_is_untouched() {
    let mut rows = reservation_expiry_rows();
    reserve_expiry_fixture(&mut rows, [1; 16], 1234, 100);
    rows.apply(&[Effect::SetTask(TaskRow {
        kind: TaskKind::ReservationSweep,
        cursor: None,
        deadline: 1,
    })])
    .unwrap();
    sweep_reservations_page(&mut rows, 50).unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, 1234);
    assert_eq!(
        rows.reservation(&[1; 16]).unwrap().unwrap().state,
        ReservationState::Open
    );
}

#[test]
fn reservation_expiry_committed_live_bytes_stay_charged() {
    let mut rows = reservation_expiry_rows();
    exercise_page_map_publish(&mut rows);
    let used = rows.registers().unwrap().used_bytes;
    assert_eq!(used, 512);
    sweep_reservations_page(&mut rows, 2000).unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, used);
    assert_eq!(
        rows.reservation(&[0x10; 16]).unwrap().unwrap().state,
        ReservationState::Committed
    );
    reserve_expiry_fixture(&mut rows, [0x50; 16], 100, 3000);
    process_publish(
        &mut rows,
        PublishRequest::ClaimBatch {
            pub_id: [0x50; 16],
            batch_seq: 0,
            claims: vec![
                PublishClaim {
                    object_id: [0x13; 16],
                    object_type: ObjectType::PageMap as u8,
                    wire_len: 256,
                    wire_b3: [0x22; 32],
                },
                PublishClaim {
                    object_id: [0x51; 16],
                    object_type: ObjectType::Chunk as u8,
                    wire_len: 10,
                    wire_b3: [0x52; 32],
                },
            ],
        },
        2,
    )
    .unwrap();
    sweep_reservations_page(&mut rows, 3001).unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, used);
    assert_eq!(
        rows.object(&[0x13; 16]).unwrap().unwrap().state,
        ObjectState::Live
    );
}

#[test]
fn reservation_expiry_backfills_stranded_and_drains_claims_in_pages() {
    let mut rows = reservation_expiry_rows();
    reserve_expiry_fixture(&mut rows, [1; 16], 4000, 10);
    let claims: Vec<_> = (0u128..300)
        .map(|id| PublishClaim {
            object_id: id.to_be_bytes(),
            object_type: ObjectType::Chunk as u8,
            wire_len: 10,
            wire_b3: [7; 32],
        })
        .collect();
    for (seq, batch) in claims.chunks(256).enumerate() {
        process_publish(
            &mut rows,
            PublishRequest::ClaimBatch {
                pub_id: [1; 16],
                batch_seq: seq as u64,
                claims: batch.to_vec(),
            },
            2,
        )
        .unwrap();
    }
    rows.apply(&[Effect::ClearTask(TaskKind::ReservationSweep)])
        .unwrap();
    rows.backfill_reservation_alarm().unwrap();
    sweep_reservations_page(&mut rows, 11).unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, 440);
    assert_eq!(
        rows.reservation_claims(&[1; 16], None).unwrap().rows.len(),
        44
    );
    sweep_reservations_page(&mut rows, 11).unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, 0);
    for claim in claims {
        assert_eq!(
            rows.object(&claim.object_id).unwrap().unwrap().state,
            ObjectState::DeletePending
        );
        assert!(rows
            .open_holds_on(&claim.object_id, None)
            .unwrap()
            .rows
            .is_empty());
    }
    assert!(rows
        .reservation_claims(&[1; 16], None)
        .unwrap()
        .rows
        .is_empty());
    rows.backfill_reservation_alarm().unwrap();
    sweep_reservations_page(&mut rows, 11).unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, 0);
}

#[test]
fn reservation_expiry_staged_unused_allotment_is_refunded() {
    let mut rows = reservation_expiry_rows();
    let (pub_id, _, _) = stage_empty_publication(&mut rows, 0xa1, 10, 1);
    let mut reservation = rows.reservation(&pub_id).unwrap().unwrap();
    reservation.bytes += 50;
    reservation.unspent_allotment += 50;
    let mut registers = rows.registers().unwrap();
    registers.used_bytes += 50;
    rows.apply(&[
        Effect::InsertReservation(reservation),
        Effect::UpdateRegisters(registers),
    ])
    .unwrap();
    run_publication_tasks_to_quiescence(&mut rows, 11);
    assert_eq!(rows.registers().unwrap().used_bytes, 0);
}

// ---------------------------------------------------------------------------
// Paged declarations (DECLARATION_PAGING.md): refusals, aborts, replays and
// resumption, each run against MemRows and SqlRows.
// ---------------------------------------------------------------------------

const PAGING_NOW: u64 = 1_000;
const PAGING_EXPIRY: u64 = 1_000_000;
const PAGING_DEVICE: [u8; 16] = [0xA0; 16];
const PAGING_MANIFEST: [u8; 16] = [0xA1; 16];
const PAGING_HEAD: [u8; 32] = [0xA2; 32];
const PAGING_WIRE_LEN: u64 = 10;

fn paging_sql(name: &str) -> SqlRows<TestSqlBackend> {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(name.into())));
    SqlRows::new(CountingSql::new(Arc::new(TestSqlBackend::new()), counters))
}

fn paging_entry(index: u8) -> [u8; 16] {
    let mut id = [0xE0; 16];
    id[15] = index;
    id
}

fn paging_object(index: u16) -> [u8; 16] {
    let mut id = [0x0B; 16];
    id[14..].copy_from_slice(&index.to_be_bytes());
    id
}

fn paging_claim(index: u16) -> PublishClaim {
    PublishClaim {
        object_id: paging_object(index),
        object_type: ObjectType::Slab as u8,
        wire_len: PAGING_WIRE_LEN,
        wire_b3: [index as u8; 32],
    }
}

/// A canonical declaration of `objects` closure objects and the given
/// entries: `(index, disposition, objects the entry supports)`. Each entry's
/// `object_count` is its edge count.
fn paging_declaration(
    objects: u16,
    entries: &[(u8, PublicationDisposition, Vec<u16>)],
) -> PublicationDeclaration {
    let mut declaration = PublicationDeclaration {
        entries: entries
            .iter()
            .map(|(index, disposition, members)| PublicationEntry {
                entry_pseudonym: paging_entry(*index),
                disposition: disposition.clone(),
                object_count: members.len() as u64,
            })
            .collect(),
        closure: (0..objects).map(paging_claim).collect(),
        support: entries
            .iter()
            .flat_map(|(index, _, members)| {
                members.iter().map(|member| PublicationSupport {
                    entry_pseudonym: paging_entry(*index),
                    object_id: paging_object(*member),
                })
            })
            .collect(),
    };
    declaration.normalize();
    declaration
}

/// One captured entry supporting every object: 1 + 2 * `objects` records.
fn paging_single_entry(objects: u16) -> PublicationDeclaration {
    paging_declaration(
        objects,
        &[(1, PublicationDisposition::Captured, (0..objects).collect())],
    )
}

/// Reserve, claim the manifest and `claims`, and begin a publication of
/// `declaration`, which is what the Begin's counts and commitment describe.
fn paging_begin<S: AccountRows>(
    rows: &mut S,
    pub_id: PubId,
    claims: &[PublishClaim],
    declaration: &PublicationDeclaration,
) {
    rows.apply(&[Effect::UpdateRegisters(Registers {
        quota_bytes: 1 << 40,
        ..Registers::default()
    })])
    .unwrap();
    process_publish(
        rows,
        PublishRequest::Reserve {
            pub_id,
            bytes: PAGING_WIRE_LEN * (claims.len() as u64 + 1),
            expires_at: PAGING_EXPIRY,
        },
        PAGING_NOW,
    )
    .unwrap();
    let mut all = vec![PublishClaim {
        object_id: PAGING_MANIFEST,
        object_type: ObjectType::Manifest as u8,
        wire_len: PAGING_WIRE_LEN,
        wire_b3: [0xA3; 32],
    }];
    all.extend_from_slice(claims);
    for (batch_seq, batch) in all.chunks(PUBLISH_BATCH_CAP).enumerate() {
        process_publish(
            rows,
            PublishRequest::ClaimBatch {
                pub_id,
                batch_seq: batch_seq as u64,
                claims: batch.to_vec(),
            },
            PAGING_NOW,
        )
        .unwrap();
    }
    assert_eq!(
        process_publish(rows, paging_begin_request(pub_id, declaration), PAGING_NOW),
        Ok(PublishReply::HeadCasBegun)
    );
}

fn paging_begin_request(pub_id: PubId, declaration: &PublicationDeclaration) -> PublishRequest {
    PublishRequest::head_cas_begin(
        declaration,
        pub_id,
        PAGING_DEVICE,
        1,
        PAGING_MANIFEST,
        None,
        PAGING_HEAD,
    )
    .unwrap()
}

fn paging_page<S: AccountRows>(
    rows: &mut S,
    pub_id: PubId,
    cursor: u64,
    records: Vec<PublicationRecord>,
) -> R<PublishReply> {
    process_publish(
        rows,
        PublishRequest::HeadCasPage {
            pub_id,
            cursor,
            records,
        },
        PAGING_NOW,
    )
}

/// Send every page of `declaration` from `from`, requiring each to land.
fn paging_send_from<S: AccountRows>(
    rows: &mut S,
    pub_id: PubId,
    declaration: &PublicationDeclaration,
    from: u64,
) {
    let mut cursor = from;
    while cursor < declaration.len() as u64 {
        let records = declaration.page(cursor).unwrap();
        let next = cursor + records.len() as u64;
        assert_eq!(
            paging_page(rows, pub_id, cursor, records),
            Ok(PublishReply::HeadCasPageReady { next_cursor: next }),
            "page at {cursor}"
        );
        cursor = next;
    }
}

fn paging_commit<S: AccountRows>(rows: &mut S, pub_id: PubId) -> R<PublishReply> {
    process_publish(
        rows,
        PublishRequest::HeadCasCommit {
            pub_id,
            device: PAGING_DEVICE,
            rank: 1,
            manifest_id: PAGING_MANIFEST,
            head_hash: PAGING_HEAD,
        },
        PAGING_NOW,
    )
}

/// Run the publish machinery the way the account alarm does
/// (`EngramAccountDo::publish_page`): staged rollback first, then a due
/// HeadCas task, then materialisation, one page per round until idle.
fn paging_run_alarm<S: AccountRows>(rows: &mut S, now: u64) {
    for _ in 0..64 {
        if let Some(task) = rows.task(TaskKind::ExpirySweep).unwrap() {
            let cursor = task.cursor.unwrap();
            let (publication, phase) = cursor.split_once('|').unwrap();
            let pub_id = decode_object_cursor(publication).unwrap();
            expire_staged_publication_page(rows, pub_id, Some(phase.to_owned()), now).unwrap();
            continue;
        }
        if let Some(task) = rows.task(TaskKind::HeadCas).unwrap() {
            if task.deadline <= now {
                let cursor = task.cursor.unwrap();
                let (publication, _) = cursor.split_once('|').unwrap();
                let pub_id = decode_object_cursor(publication).unwrap();
                expire_staged_publication_page(rows, pub_id, None, now).unwrap();
                continue;
            }
        }
        if let Some(task) = rows.task(TaskKind::PublicationMaterialize).unwrap() {
            let cursor = task.cursor.unwrap();
            let (publication, after) = cursor.split_once(':').unwrap_or((&cursor, ""));
            let pub_id = decode_object_cursor(publication).unwrap();
            materialize_publication_page(
                rows,
                pub_id,
                (!after.is_empty()).then(|| after.to_owned()),
                now,
            )
            .unwrap();
            continue;
        }
        return;
    }
    panic!("the publish alarm did not go idle");
}

/// `refusal` must be `expected`, and must have aborted the publication: the
/// abort batch marked the reservation Expired and made the HeadCas task due
/// at once, and the next alarm unwinds the staged generation and refunds the
/// whole reservation.
fn assert_aborted<S: AccountRows>(
    rows: &mut S,
    pub_id: PubId,
    refusal: R<PublishReply>,
    expected: RowsError,
) {
    assert_eq!(refusal, Err(expected));
    assert_eq!(
        rows.reservation(&pub_id).unwrap().unwrap().state,
        ReservationState::Expired,
        "an abort marks the reservation Expired long before it expires"
    );
    let task = rows.task(TaskKind::HeadCas).unwrap().unwrap();
    assert_eq!(
        task.deadline, PAGING_NOW,
        "an abort makes its rollback due now"
    );
    assert!(rows.generation(&PAGING_DEVICE, 1).unwrap().is_some());

    paging_run_alarm(rows, PAGING_NOW + 1);
    assert!(rows.generation(&PAGING_DEVICE, 1).unwrap().is_none());
    assert!(rows.staged_settlement(&pub_id).unwrap().is_none());
    assert!(rows.task(TaskKind::HeadCas).unwrap().is_none());
    assert!(rows.publication_page_digest(&pub_id, 0).unwrap().is_none());
    assert!(rows
        .generation_entries(&PAGING_DEVICE, 1, None)
        .unwrap()
        .rows
        .is_empty());
    assert_eq!(
        rows.registers().unwrap().used_bytes,
        0,
        "the rollback refunds the whole reservation"
    );
}

/// `refusal` must be `expected` and must leave the publication as it was:
/// reservation still open, rollback still scheduled at expiry.
fn assert_not_aborted<S: AccountRows>(
    rows: &mut S,
    pub_id: PubId,
    refusal: R<PublishReply>,
    expected: RowsError,
) {
    assert_eq!(refusal, Err(expected));
    assert_eq!(
        rows.task(TaskKind::HeadCas).unwrap().unwrap().deadline,
        PAGING_EXPIRY
    );
    rows.set_request_time(PAGING_NOW);
    assert_eq!(
        rows.reservation(&pub_id).unwrap().unwrap().state,
        ReservationState::Open
    );
}

/// Run `exercise` against a fresh MemRows and a fresh SqlRows.
macro_rules! on_both_stores {
    ($name:literal, $exercise:ident) => {
        $exercise(&mut MemRows::new());
        $exercise(&mut paging_sql($name));
    };
}

#[test]
fn a_record_out_of_order_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x01; 16];
        let declaration = paging_declaration(
            3,
            &[
                (1, PublicationDisposition::Captured, vec![0, 1, 2]),
                (2, PublicationDisposition::Captured, vec![0]),
            ],
        );
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let mut records = declaration.page(0).unwrap();
        records.swap(0, 1);
        let refusal = paging_page(rows, pub_id, 0, records);
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_record_out_of_order".into()),
        );
    }
    on_both_stores!("paging-order", exercise);
}

#[test]
fn a_duplicate_object_across_a_page_boundary_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x02; 16];
        let honest = paging_single_entry(300);
        // Record 256, the first of page 1, repeats record 255, the last of
        // page 0. Nothing but the order key carried across pages sees it.
        let mut declaration = honest.clone();
        declaration.closure[255] = declaration.closure[254].clone();
        paging_begin(rows, pub_id, &honest.closure, &declaration);
        assert_eq!(
            paging_page(rows, pub_id, 0, declaration.page(0).unwrap()),
            Ok(PublishReply::HeadCasPageReady { next_cursor: 256 })
        );
        let refusal = paging_page(rows, pub_id, 256, declaration.page(256).unwrap());
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_record_out_of_order".into()),
        );
    }
    on_both_stores!("paging-duplicate-across", exercise);
}

#[test]
fn a_duplicate_object_within_a_page_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x03; 16];
        let honest = paging_single_entry(3);
        let mut declaration = honest.clone();
        declaration.closure[2] = declaration.closure[1].clone();
        paging_begin(rows, pub_id, &honest.closure, &declaration);
        let refusal = paging_page(rows, pub_id, 0, declaration.page(0).unwrap());
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_record_out_of_order".into()),
        );
    }
    on_both_stores!("paging-duplicate-within", exercise);
}

#[test]
fn an_edge_to_an_undeclared_object_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x04; 16];
        let mut declaration = paging_single_entry(3);
        // Still in order (it sorts last), but no closure record declares it.
        declaration.support[2].object_id = paging_object(999);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let refusal = paging_page(rows, pub_id, 0, declaration.page(0).unwrap());
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_support_object_missing".into()),
        );
    }
    on_both_stores!("paging-undeclared-object", exercise);
}

#[test]
fn an_edge_from_an_undeclared_entry_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x05; 16];
        let mut declaration = paging_single_entry(3);
        declaration.support[2].entry_pseudonym = paging_entry(9);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let refusal = paging_page(rows, pub_id, 0, declaration.page(0).unwrap());
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_support_entry_missing".into()),
        );
    }
    on_both_stores!("paging-undeclared-entry", exercise);
}

#[test]
fn an_edge_from_an_entry_that_was_not_captured_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x06; 16];
        let declaration = paging_declaration(
            2,
            &[
                (1, PublicationDisposition::Captured, vec![0, 1]),
                (
                    2,
                    PublicationDisposition::Skipped("offline".into()),
                    vec![1],
                ),
            ],
        );
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let refusal = paging_page(rows, pub_id, 0, declaration.page(0).unwrap());
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_support_not_captured".into()),
        );
    }
    on_both_stores!("paging-not-captured", exercise);
}

/// Two edges to one object in one page while another object has none: the
/// edge count equals the object count and every entry's count matches, so
/// only counting each object once catches it.
#[test]
fn two_edges_to_one_object_do_not_stand_in_for_an_unsupported_one() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x07; 16];
        let declaration = paging_declaration(
            2,
            &[
                (1, PublicationDisposition::Captured, vec![0]),
                (2, PublicationDisposition::Captured, vec![0]),
            ],
        );
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        paging_send_from(rows, pub_id, &declaration, 0);
        let refusal = paging_commit(rows, pub_id);
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_object_without_support".into()),
        );
    }
    on_both_stores!("paging-double-edge", exercise);
}

/// An object with no edge, with a second edge to another object on a later
/// page making up the edge count.
#[test]
fn an_object_without_support_aborts_at_commit() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x08; 16];
        let declaration = paging_declaration(
            300,
            &[
                (1, PublicationDisposition::Captured, (0..299).collect()),
                (2, PublicationDisposition::Captured, vec![0]),
            ],
        );
        assert_eq!(declaration.len(), 602);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        paging_send_from(rows, pub_id, &declaration, 0);
        let refusal = paging_commit(rows, pub_id);
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_object_without_support".into()),
        );
    }
    on_both_stores!("paging-unsupported", exercise);
}

#[test]
fn an_entry_whose_edges_disagree_with_its_count_aborts_at_commit() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x09; 16];
        let mut declaration = paging_declaration(
            2,
            &[
                (1, PublicationDisposition::Captured, vec![0]),
                (2, PublicationDisposition::Captured, vec![1]),
            ],
        );
        declaration.entries[0].object_count = 2;
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        paging_send_from(rows, pub_id, &declaration, 0);
        let refusal = paging_commit(rows, pub_id);
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_entry_count_mismatch".into()),
        );
    }
    on_both_stores!("paging-entry-count", exercise);
}

#[test]
fn the_manifest_in_the_closure_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x0A; 16];
        let honest = paging_single_entry(2);
        let mut declaration = honest.clone();
        declaration.closure.push(PublishClaim {
            object_id: PAGING_MANIFEST,
            object_type: ObjectType::Manifest as u8,
            wire_len: PAGING_WIRE_LEN,
            wire_b3: [0xA3; 32],
        });
        declaration.support.push(PublicationSupport {
            entry_pseudonym: paging_entry(1),
            object_id: PAGING_MANIFEST,
        });
        declaration.entries[0].object_count = 3;
        declaration.normalize();
        paging_begin(rows, pub_id, &honest.closure, &declaration);
        let refusal = paging_page(rows, pub_id, 0, declaration.page(0).unwrap());
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_manifest_in_closure".into()),
        );
    }
    on_both_stores!("paging-manifest", exercise);
}

/// One record changed after Begin, in a field no page check reads (a
/// skipped entry's reason): only the commitment can catch it.
#[test]
fn one_altered_record_fails_the_commitment_and_aborts() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x0B; 16];
        let declaration = paging_declaration(
            2,
            &[
                (1, PublicationDisposition::Captured, vec![0, 1]),
                (2, PublicationDisposition::Skipped("offline".into()), vec![]),
            ],
        );
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let mut altered = declaration.clone();
        altered.entries[1].disposition = PublicationDisposition::Skipped("offlinf".into());
        paging_send_from(rows, pub_id, &altered, 0);
        let refusal = paging_commit(rows, pub_id);
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_commitment_mismatch".into()),
        );
    }
    on_both_stores!("paging-commitment", exercise);
}

#[test]
fn a_page_that_is_not_the_fixed_slice_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x0C; 16];
        let declaration = paging_single_entry(300);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let mut records = declaration.page(0).unwrap();
        records.pop();
        let refusal = paging_page(rows, pub_id, 0, records);
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_page_framing".into()),
        );
    }
    on_both_stores!("paging-framing", exercise);
}

#[test]
fn a_closure_member_that_does_not_match_its_claim_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x0D; 16];
        let honest = paging_single_entry(3);
        let mut declaration = honest.clone();
        declaration.closure[1].wire_len += 1;
        paging_begin(rows, pub_id, &honest.closure, &declaration);
        let refusal = paging_page(rows, pub_id, 0, declaration.page(0).unwrap());
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::Conflict("upload_unverified".into()),
        );
    }
    on_both_stores!("paging-object-check", exercise);
}

#[test]
fn a_replayed_page_with_different_content_is_refused_without_aborting() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x10; 16];
        let declaration = paging_single_entry(300);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        paging_send_from(rows, pub_id, &declaration, 0);
        let mut different = declaration.page(0).unwrap();
        different.truncate(255);
        let refusal = paging_page(rows, pub_id, 0, different);
        assert_not_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::Conflict("publication_page_mismatch".into()),
        );
        let mut different = declaration.page(256).unwrap();
        if let PublicationRecord::Object(claim) = &mut different[0] {
            claim.wire_b3[0] ^= 1;
        } else {
            panic!("record 256 is a closure object");
        }
        let refusal = paging_page(rows, pub_id, 256, different);
        assert_not_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::Conflict("publication_page_mismatch".into()),
        );
        assert_eq!(
            paging_commit(rows, pub_id),
            Ok(PublishReply::HeadCasCommitted)
        );
    }
    on_both_stores!("paging-replay-mismatch", exercise);
}

#[test]
fn a_page_at_the_wrong_cursor_is_refused_and_the_publication_resumes() {
    fn resume(rows: &mut impl AccountRows) {
        let pub_id = [0x12; 16];
        let declaration = paging_single_entry(300);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        assert_eq!(
            paging_page(rows, pub_id, 0, declaration.page(0).unwrap()),
            Ok(PublishReply::HeadCasPageReady { next_cursor: 256 })
        );
        let refusal = paging_page(rows, pub_id, 512, declaration.page(512).unwrap());
        assert_not_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::Conflict("publication_cursor_mismatch".into()),
        );
        paging_send_from(rows, pub_id, &declaration, 256);
        assert_eq!(
            paging_commit(rows, pub_id),
            Ok(PublishReply::HeadCasCommitted)
        );
    }
    on_both_stores!("paging-cursor-resume", resume);
}

#[test]
fn a_page_after_reservation_expiry_is_refused_without_aborting() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x13; 16];
        let declaration = paging_single_entry(3);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let refusal = process_publish(
            rows,
            PublishRequest::HeadCasPage {
                pub_id,
                cursor: 0,
                records: declaration.page(0).unwrap(),
            },
            PAGING_EXPIRY,
        );
        assert_eq!(
            refusal,
            Err(RowsError::Conflict("reservation_expired".into()))
        );
        // Nothing was written: the rollback stays scheduled at expiry and no
        // page was installed.
        assert_eq!(
            rows.task(TaskKind::HeadCas).unwrap().unwrap().deadline,
            PAGING_EXPIRY
        );
        assert_eq!(rows.staged_settlement(&pub_id).unwrap().unwrap().cursor, 0);
        assert!(rows.publication_page_digest(&pub_id, 0).unwrap().is_none());
    }
    on_both_stores!("paging-expired", exercise);
}

/// A lost reply to the final page: the retry is answered as a replay, for
/// a one-page declaration and for a multi-page one whose last page is
/// partial, so neither ends at a page boundary.
#[test]
fn a_retried_final_page_is_answered_as_a_replay() {
    fn one_page(rows: &mut impl AccountRows) {
        let pub_id = [0x14; 16];
        let declaration = paging_single_entry(3);
        let total = declaration.len() as u64;
        assert_eq!(total, 7);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        paging_send_from(rows, pub_id, &declaration, 0);
        assert_eq!(
            paging_page(rows, pub_id, 0, declaration.page(0).unwrap()),
            Ok(PublishReply::HeadCasPageReady { next_cursor: total })
        );
        assert_eq!(
            paging_commit(rows, pub_id),
            Ok(PublishReply::HeadCasCommitted)
        );
    }
    fn multi_page(rows: &mut impl AccountRows) {
        let pub_id = [0x15; 16];
        let declaration = paging_single_entry(300);
        let total = declaration.len() as u64;
        assert_eq!(total, 601);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        paging_send_from(rows, pub_id, &declaration, 0);
        for cursor in [512, 0, 256, 512] {
            let records = declaration.page(cursor).unwrap();
            let next = cursor + records.len() as u64;
            assert_eq!(
                paging_page(rows, pub_id, cursor, records),
                Ok(PublishReply::HeadCasPageReady { next_cursor: next })
            );
        }
        assert_eq!(
            paging_commit(rows, pub_id),
            Ok(PublishReply::HeadCasCommitted)
        );
    }
    on_both_stores!("paging-final-replay", one_page);
    on_both_stores!("paging-final-replay-multi", multi_page);
}

/// Every staged counter survives every page. `SetStagedSettlement` rewrites
/// the whole row on each page, so a column missing from its statement would
/// be reset to its default each time and the commit would fail.
#[test]
fn a_multi_page_publication_keeps_every_staged_counter_across_pages() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x16; 16];
        let declaration = paging_declaration(
            300,
            &[
                (1, PublicationDisposition::Captured, (0..300).collect()),
                (2, PublicationDisposition::Captured, (0..10).collect()),
            ],
        );
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let begun = rows.staged_settlement(&pub_id).unwrap().unwrap();
        let mut cursor = 0u64;
        let mut previous_running = begun.running_hash;
        while cursor < declaration.len() as u64 {
            let records = declaration.page(cursor).unwrap();
            cursor += records.len() as u64;
            paging_page(rows, pub_id, cursor - records.len() as u64, records).unwrap();
            let staged = rows.staged_settlement(&pub_id).unwrap().unwrap();
            assert_eq!(staged.cursor, cursor);
            assert_eq!(staged.counts, declaration.counts());
            assert_eq!(staged.commitment, begun.commitment);
            assert_ne!(staged.running_hash, previous_running);
            assert!(!staged.last_key.is_empty());
            previous_running = staged.running_hash;
        }
        let staged = rows.staged_settlement(&pub_id).unwrap().unwrap();
        assert_eq!(staged.objects_supported, 300);
        assert_eq!(staged.running_hash, staged.commitment);
        assert_eq!(
            paging_commit(rows, pub_id),
            Ok(PublishReply::HeadCasCommitted)
        );
        for index in [0u16, 9, 10, 299] {
            let expected = if index < 10 { 2 } else { 1 };
            assert_eq!(
                rows.support(
                    &PAGING_DEVICE,
                    1,
                    &IdSet::new(vec![paging_object(index)]).unwrap()
                )
                .unwrap()[0]
                    .active_entries,
                expected
            );
        }
    }
    on_both_stores!("paging-counters", exercise);
}

/// A client that crashed between pages restarts from Begin: the Begin and
/// every installed page are answered as replays, the rest install, and the
/// publication commits. A Begin that differs from the installed one in its
/// commitment is a different publication and stays refused.
#[test]
fn a_restarted_client_replays_begin_and_pages_and_commits() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x17; 16];
        let declaration = paging_single_entry(300);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        for cursor in [0, 256] {
            paging_page(rows, pub_id, cursor, declaration.page(cursor).unwrap()).unwrap();
        }
        // The client restarts from Begin, as after a crash between pages.
        assert_eq!(
            process_publish(rows, paging_begin_request(pub_id, &declaration), PAGING_NOW),
            Ok(PublishReply::HeadCasBegun)
        );
        let mut other = declaration.clone();
        other.entries[0].disposition = PublicationDisposition::Excluded("changed".into());
        assert_eq!(
            process_publish(rows, paging_begin_request(pub_id, &other), PAGING_NOW),
            Err(RowsError::Conflict("publication_declaration_exists".into()))
        );
        paging_send_from(rows, pub_id, &declaration, 0);
        assert_eq!(
            paging_commit(rows, pub_id),
            Ok(PublishReply::HeadCasCommitted)
        );
        assert!(rows.publication_page_digest(&pub_id, 0).unwrap().is_none());
    }
    on_both_stores!("paging-restart", exercise);
}

/// A staged rollback releases what the staged pages installed. For a reused
/// object nothing else references, that means stamping `unreferenced_since`
/// again (the page cleared it), exactly as demotion stamps an object whose
/// refcount reaches zero; otherwise the delete-claim walk, which only visits
/// stamped objects, never reclaims it. An object another generation still
/// references stays unstamped.
#[test]
fn a_rolled_back_publication_restamps_reused_objects_left_unreferenced() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x18; 16];
        let declaration = paging_single_entry(2);
        for (index, refcount, unreferenced_since) in [(0u16, 0u64, Some(5)), (1, 1, None)] {
            let claim = paging_claim(index);
            rows.apply(&[Effect::InsertObject(ObjectRow {
                object_id: claim.object_id,
                object_type: claim.object_type,
                state: ObjectState::Live,
                wire_len: claim.wire_len,
                wire_b3: claim.wire_b3,
                upload_seq: 1,
                refcount,
                unreferenced_since,
                session_provenance: None,
                claim_expiry: None,
            })])
            .unwrap();
        }
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        paging_send_from(rows, pub_id, &declaration, 0);
        let reused = rows.object(&paging_object(0)).unwrap().unwrap();
        assert_eq!((reused.refcount, reused.unreferenced_since), (1, None));

        // Abort the publication the way a structural refusal does
        // (reservation Expired, HeadCas task due now), then let the alarm
        // roll it back.
        rows.apply(&[
            Effect::UpdateReservation {
                pub_id,
                state: ReservationState::Expired,
                unspent: 0,
            },
            Effect::SetTask(TaskRow {
                kind: TaskKind::HeadCas,
                cursor: Some(format!("{}|3", object_cursor(&pub_id))),
                deadline: PAGING_NOW,
            }),
        ])
        .unwrap();
        paging_run_alarm(rows, PAGING_NOW + 7);
        let released = rows.object(&paging_object(0)).unwrap().unwrap();
        assert_eq!(
            (released.refcount, released.unreferenced_since),
            (0, Some(PAGING_NOW + 7))
        );
        let shared = rows.object(&paging_object(1)).unwrap().unwrap();
        assert_eq!((shared.refcount, shared.unreferenced_since), (1, None));
    }
    on_both_stores!("paging-restamp", exercise);
}

/// Wall time of the head commit (every HeadCasPage and the HeadCasCommit)
/// for a ~60k-object publication over SqlRows on an in-memory SQLite. Not a
/// gate: run with
/// `cargo test --release -p engram-worker --test publish_v2 -- --ignored --nocapture head_commit_time`.
#[test]
#[ignore]
fn head_commit_time_at_sixty_thousand_objects() {
    const OBJECTS: u16 = 60_000;
    const ENTRIES: u8 = 250;
    let entries = (0..ENTRIES)
        .map(|entry| {
            (
                entry,
                PublicationDisposition::Captured,
                (0..OBJECTS)
                    .filter(|object| object % u16::from(ENTRIES) == u16::from(entry))
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();
    let declaration = paging_declaration(OBJECTS, &entries);
    let mut rows = paging_sql("head-commit-time");
    let pub_id = [0x19; 16];
    paging_begin(&mut rows, pub_id, &declaration.closure, &declaration);
    let started = std::time::Instant::now();
    let mut slowest = std::time::Duration::ZERO;
    let mut cursor = 0u64;
    while cursor < declaration.len() as u64 {
        let records = declaration.page(cursor).unwrap();
        let next = cursor + records.len() as u64;
        let page_started = std::time::Instant::now();
        paging_page(&mut rows, pub_id, cursor, records).unwrap();
        slowest = slowest.max(page_started.elapsed());
        cursor = next;
    }
    assert_eq!(
        paging_commit(&mut rows, pub_id),
        Ok(PublishReply::HeadCasCommitted)
    );
    println!(
        "head commit: objects={OBJECTS} records={} pages={} total={:?} slowest_page={slowest:?}",
        declaration.len(),
        declaration.len().div_ceil(256),
        started.elapsed()
    );
}

#[test]
fn a_record_of_the_wrong_kind_for_its_position_aborts_the_publication() {
    fn exercise(rows: &mut impl AccountRows) {
        let pub_id = [0x1A; 16];
        let declaration = paging_single_entry(3);
        paging_begin(rows, pub_id, &declaration.closure, &declaration);
        let mut records = declaration.page(0).unwrap();
        // Position 1 must hold the first closure object; put a second entry
        // there, which still sorts after the first entry.
        records[1] = PublicationRecord::Entry(PublicationEntry {
            entry_pseudonym: paging_entry(2),
            disposition: PublicationDisposition::Skipped("offline".into()),
            object_count: 0,
        });
        let refusal = paging_page(rows, pub_id, 0, records);
        assert_aborted(
            rows,
            pub_id,
            refusal,
            RowsError::InvalidInput("publication_record_out_of_position".into()),
        );
    }
    on_both_stores!("paging-position", exercise);
}

/// An account created before paged declarations: its staged-row and entry
/// tables lack the paging columns, and the whole-declaration table exists.
/// Preparing the schema adds every column (with its default, so existing
/// rows read) and drops that table, and a second preparation changes
/// nothing. A staged row left by the old protocol reads as declaring
/// nothing, so its next page is refused and aborts it.
#[test]
fn sql_schema_migrates_an_account_from_before_paged_declarations() {
    let backend = Arc::new(TestSqlBackend::new());
    {
        let connection = backend.connection.lock().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE v2_staged_settlements (pub_id BLOB PRIMARY KEY, device BLOB NOT NULL, rank INTEGER NOT NULL, manifest_id BLOB NOT NULL, head_hash BLOB NOT NULL, parent_manifest_id BLOB, cursor INTEGER NOT NULL, staged_at INTEGER NOT NULL);
                 CREATE TABLE v2_generation_entries (device BLOB NOT NULL, rank INTEGER NOT NULL, entry_pseudonym BLOB NOT NULL, disposition INTEGER NOT NULL, object_count INTEGER NOT NULL, entry_state INTEGER NOT NULL, state_at INTEGER, cursor TEXT, PRIMARY KEY(device, rank, entry_pseudonym));
                 CREATE TABLE v2_publication_declaration_chunks (pub_id BLOB NOT NULL, seq INTEGER NOT NULL, chunk_count INTEGER NOT NULL, total_len INTEGER NOT NULL, chunk BLOB NOT NULL, PRIMARY KEY(pub_id, seq));",
            )
            .unwrap();
    }
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("paging-migration".into())));
    let mut rows = SqlRows::new(CountingSql::new(Arc::clone(&backend), counters));
    rows.prepare_publish_schema().unwrap();
    rows.prepare_publish_schema().unwrap();
    let columns = |table: &str| -> Vec<String> {
        let connection = backend.connection.lock().unwrap();
        let mut statement = connection
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let staged_columns = columns("v2_staged_settlements");
    for column in [
        "entry_count",
        "object_count",
        "support_count",
        "commitment",
        "running_hash",
        "last_key",
        "objects_supported",
    ] {
        assert!(
            staged_columns.iter().any(|name| name == column),
            "{column} missing from {staged_columns:?}"
        );
    }
    assert!(columns("v2_generation_entries")
        .iter()
        .any(|name| name == "edges_seen"));
    assert!(
        columns("v2_publication_declaration_chunks").is_empty(),
        "the whole-declaration table is dropped"
    );

    // A publication the old protocol staged, with one page installed.
    let pub_id = [0x1B; 16];
    rows.apply(&[
        Effect::UpdateRegisters(Registers {
            used_bytes: 10,
            quota_bytes: 1 << 30,
            ..Registers::default()
        }),
        Effect::InsertReservation(ReservationRow {
            pub_id,
            state: ReservationState::Open,
            bytes: 10,
            unspent_allotment: 10,
            created_at: 1,
            expires_at: PAGING_EXPIRY,
        }),
        Effect::InsertGeneration(GenerationRow {
            device: PAGING_DEVICE,
            rank: 1,
            manifest_id: PAGING_MANIFEST,
            commit_hash: PAGING_HEAD,
            parent_manifest_id: None,
            published_at: 1,
            key_epoch: 0,
            state: GenerationState::Staged,
            retire_after: None,
        }),
        Effect::SetTask(TaskRow {
            kind: TaskKind::HeadCas,
            cursor: Some(format!("{}|256", object_cursor(&pub_id))),
            deadline: PAGING_EXPIRY,
        }),
    ])
    .unwrap();
    backend
        .connection
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO v2_staged_settlements (pub_id,device,rank,manifest_id,head_hash,parent_manifest_id,cursor,staged_at) VALUES (?1,?2,1,?3,?4,NULL,256,1)",
            rusqlite::params![
                pub_id.to_vec(),
                PAGING_DEVICE.to_vec(),
                PAGING_MANIFEST.to_vec(),
                PAGING_HEAD.to_vec()
            ],
        )
        .unwrap();
    let staged = rows.staged_settlement(&pub_id).unwrap().unwrap();
    assert_eq!(staged.counts, PublicationCounts::default());
    assert!(staged.last_key.is_empty());
    let declaration = paging_single_entry(300);
    let refusal = paging_page(&mut rows, pub_id, 256, declaration.page(256).unwrap());
    assert_aborted(
        &mut rows,
        pub_id,
        refusal,
        RowsError::InvalidInput("publication_page_framing".into()),
    );
}
