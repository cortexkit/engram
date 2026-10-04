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

#[path = "../../src/rows_sql.rs"]
mod rows_sql;

use engram_core::cloud::reclamation::{
    assert_quota_invariant, claim_delete, confirm_delete, delete_generation, demote_entry,
    quota_observation, PAGE_MAP_OBJECT_TYPE,
};
use engram_core::cloud::reconstruction::{DeleteIntent, ReconstructionState, SurvivingPayload};
use rows_sql::*;
use std::sync::{Arc, Mutex};

/// Grace window every non-session delete claim must be past.
const G: u64 = engram_core::cloud::reclamation::RECLAMATION_GRACE_MS;

struct C9SqlEnvironment {
    connection: Mutex<rusqlite::Connection>,
    fail_refund_reads: bool,
}

impl C9SqlEnvironment {
    fn new() -> Self {
        Self {
            connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
            fail_refund_reads: false,
        }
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

impl SqlBackend for C9SqlEnvironment {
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
        if self.fail_refund_reads
            && sql.starts_with("SELECT object_id FROM v2_refunded_objects WHERE")
        {
            return Err("injected refund read failure".into());
        }
        let connection = self.connection.lock().unwrap();
        let mut statement = connection.prepare(sql).map_err(|error| error.to_string())?;
        let names = statement
            .column_names()
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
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
        let decoded = raw
            .iter()
            .map(|row| serde_json::from_slice(row).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((decoded, count))
    }
}

fn page_map(id: u8, wire_len: u64) -> ObjectRow {
    ObjectRow {
        object_id: [id; 16],
        object_type: PAGE_MAP_OBJECT_TYPE,
        state: ObjectState::Live,
        wire_len,
        wire_b3: [id; 32],
        upload_seq: u64::from(id),
        refcount: 1,
        unreferenced_since: Some(0),
        session_provenance: None,
        claim_expiry: None,
    }
}

struct PublicationFixture<'a> {
    pub_id: [u8; 16],
    device: [u8; 16],
    rank: u64,
    manifest_id: [u8; 16],
    head_hash: [u8; 32],
    expected: Option<[u8; 16]>,
    entry: [u8; 16],
    closure: &'a [ObjectRow],
}

fn publish_generation<S: AccountRows>(rows: &mut S, fixture: PublicationFixture<'_>) {
    let PublicationFixture {
        pub_id,
        device,
        rank,
        manifest_id,
        head_hash,
        expected,
        entry,
        closure,
    } = fixture;
    let declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: entry,
            disposition: PublicationDisposition::Captured,
            object_count: closure.len() as u64,
        }],
        closure: closure
            .iter()
            .map(|row| PublishClaim {
                object_id: row.object_id,
                object_type: row.object_type,
                wire_len: row.wire_len,
                wire_b3: row.wire_b3,
            })
            .collect(),
        support: closure
            .iter()
            .map(|row| PublicationSupport {
                entry_pseudonym: entry,
                object_id: row.object_id,
            })
            .collect(),
    };
    let mut claims = declaration.closure.clone();
    claims.push(PublishClaim {
        object_id: manifest_id,
        object_type: engram_core::envelope::ObjectType::Manifest as u8,
        wire_len: 0,
        wire_b3: head_hash,
    });
    let reserved_bytes = claims.iter().map(|claim| claim.wire_len).sum();
    process_publish(
        rows,
        PublishRequest::Reserve {
            pub_id,
            bytes: reserved_bytes,
            expires_at: 1_000,
        },
        rank,
    )
    .unwrap();
    process_publish(
        rows,
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id,
            claims,
        },
        rank,
    )
    .unwrap();
    process_publish(
        rows,
        PublishRequest::head_cas_begin(
            &declaration,
            pub_id,
            device,
            rank,
            manifest_id,
            expected,
            head_hash,
        )
        .unwrap(),
        rank,
    )
    .unwrap();
    process_publish(
        rows,
        PublishRequest::HeadCasPage {
            pub_id,
            cursor: 0,
            records: declaration.page(0).unwrap(),
        },
        rank,
    )
    .unwrap();
    process_publish(
        rows,
        PublishRequest::HeadCasCommit {
            pub_id,
            device,
            rank,
            manifest_id,
            head_hash,
        },
        rank,
    )
    .unwrap();
}

fn run_map_chain_schedule<S: AccountRows>(rows: &mut S) {
    let device = [1; 16];
    let old_entry = [2; 16];
    let new_entry = [3; 16];
    let old_base = page_map(10, 101);
    let old_patch = page_map(11, 47);
    let new_base = page_map(12, 53);
    let objects = [old_base.clone(), old_patch.clone(), new_base.clone()];
    let ids = IdSet::new(objects.iter().map(|row| row.object_id).collect()).unwrap();
    let old_ids = [old_base.object_id, old_patch.object_id];
    let old_wire_bytes = old_base.wire_len + old_patch.wire_len;
    let total = old_wire_bytes + new_base.wire_len;
    rows.apply(&[Effect::UpdateRegisters(Registers {
        quota_bytes: 100_000,
        ..Registers::default()
    })])
    .unwrap();
    publish_generation(
        rows,
        PublicationFixture {
            pub_id: [0x31; 16],
            device,
            rank: 1,
            manifest_id: [20; 16],
            head_hash: [21; 32],
            expected: None,
            entry: old_entry,
            closure: &[old_base.clone(), old_patch.clone()],
        },
    );
    publish_generation(
        rows,
        PublicationFixture {
            pub_id: [0x32; 16],
            device,
            rank: 2,
            manifest_id: [22; 16],
            head_hash: [23; 32],
            expected: Some([20; 16]),
            entry: new_entry,
            closure: std::slice::from_ref(&new_base),
        },
    );
    assert_quota_invariant(rows, &ids).unwrap();

    let mut checkpoints = vec![("new_base", rows.registers().unwrap().used_bytes)];
    let effects = demote_entry(rows, device, 1, old_entry, 10).unwrap();
    rows.apply(&effects).unwrap();
    checkpoints.push(("quarantine", rows.registers().unwrap().used_bytes));
    // A Quarantined entry is still in the protective set: its objects become
    // claimable only once it is Retired (§4, §7.3).
    for id in old_ids {
        assert_eq!(
            claim_delete(rows, id, G + 10),
            Err(RowsError::Conflict("object_protectively_referenced".into()))
        );
    }
    rows.apply(&[Effect::UpdateEntryState {
        dev: device,
        rank: 1,
        entry: old_entry,
        state: EntryState::Retired,
    }])
    .unwrap();
    for id in old_ids {
        let effects = claim_delete(rows, id, G + 10).unwrap();
        rows.apply(&effects).unwrap();
        checkpoints.push(("delete_claim", rows.registers().unwrap().used_bytes));
    }
    checkpoints.push(("delete_execute", rows.registers().unwrap().used_bytes));

    let before_base_confirm = rows.registers().unwrap().used_bytes;
    rows.apply(
        &confirm_delete(
            rows,
            &rows
                .delete_claim(&old_base.object_id)
                .unwrap()
                .unwrap()
                .token,
            G + 200_011,
        )
        .unwrap(),
    )
    .unwrap();
    let after_base_confirm = rows.registers().unwrap().used_bytes;
    assert_eq!(before_base_confirm - after_base_confirm, old_base.wire_len);
    let before_patch_confirm = after_base_confirm;
    rows.apply(
        &confirm_delete(
            rows,
            &rows
                .delete_claim(&old_patch.object_id)
                .unwrap()
                .unwrap()
                .token,
            G + 200_012,
        )
        .unwrap(),
    )
    .unwrap();
    let after_patch_confirm = rows.registers().unwrap().used_bytes;
    assert_eq!(
        before_patch_confirm - after_patch_confirm,
        old_patch.wire_len
    );
    checkpoints.push(("delete_confirm", after_patch_confirm));
    checkpoints.push(("intent_revoke", rows.registers().unwrap().used_bytes));

    rows.apply(&[
        Effect::UpdateEntryState {
            dev: device,
            rank: 1,
            entry: old_entry,
            state: EntryState::Retired,
        },
        Effect::UpdateGenerationState {
            dev: device,
            rank: 1,
            state: GenerationState::Deleting(None),
        },
    ])
    .unwrap();
    let effects = delete_generation(rows, device, 1).unwrap();
    rows.apply(&effects).unwrap();
    checkpoints.push(("generation_delete", rows.registers().unwrap().used_bytes));

    assert!(checkpoints[..5].iter().all(|(_, used)| *used == total));
    assert!(checkpoints[5..]
        .iter()
        .all(|(_, used)| *used == new_base.wire_len));
    assert_eq!(after_patch_confirm, total - old_wire_bytes);
    assert_eq!(rows.registers().unwrap().used_bytes, new_base.wire_len);
    assert_eq!(
        rows.object(&old_base.object_id).unwrap().unwrap().refcount,
        0
    );
    assert_eq!(
        rows.object(&old_patch.object_id).unwrap().unwrap().refcount,
        0
    );
    assert_eq!(
        rows.object(&new_base.object_id).unwrap().unwrap().state,
        ObjectState::Live
    );
    assert!(rows.generation(&device, 1).unwrap().is_none());
    assert_eq!(
        rows.object(&[20; 16]).unwrap().unwrap().state,
        ObjectState::DeletePending
    );
    assert_eq!(
        rows.object(&[22; 16]).unwrap().unwrap().state,
        ObjectState::Live
    );
    assert!(rows.generation(&device, 2).unwrap().is_some());
    assert_quota_invariant(rows, &ids).unwrap();
}

fn run_random_reconstruction_sequences<S: AccountRows>(
    rows: &mut S,
    scenario_seed: u64,
) -> Vec<(u64, u64)> {
    rows.apply(&[Effect::UpdateRegisters(Registers::default())])
        .unwrap();
    let mut random = scenario_seed;
    let mut reconstruction = ReconstructionState::begin([]);
    let mut admitted_ids = Vec::new();
    let mut claimable = Vec::new();
    let mut claimed = Vec::new();
    let mut admitted_bytes = 0u64;
    let mut used_bytes = 0u64;
    let mut trace = Vec::new();

    for step in 0..96u64 {
        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
        let action = random % 3;
        if admitted_ids.len() < 32 && (action == 0 || claimable.is_empty() && claimed.is_empty()) {
            let ordinal = admitted_ids.len() as u64;
            let mut object_id = [0u8; 16];
            object_id[..8].copy_from_slice(&scenario_seed.to_be_bytes());
            object_id[8..].copy_from_slice(&ordinal.to_be_bytes());
            let wire_len = 1 + (random.rotate_left(17) % 4096);
            let wire_b3 = [ordinal as u8; 32];
            if random & 4 != 0 {
                reconstruction.replay_intent(DeleteIntent {
                    object_id,
                    wire_b3,
                    episode_seq: ordinal + 1,
                });
            }
            let state = reconstruction
                .admit_payload(SurvivingPayload {
                    object_id,
                    object_type: PAGE_MAP_OBJECT_TYPE,
                    wire_len,
                    wire_b3,
                })
                .unwrap();
            admitted_bytes += wire_len;
            used_bytes += wire_len;
            rows.apply(&[
                Effect::InsertObject(ObjectRow {
                    object_id,
                    object_type: PAGE_MAP_OBJECT_TYPE,
                    state,
                    wire_len,
                    wire_b3,
                    upload_seq: ordinal,
                    refcount: 0,
                    unreferenced_since: Some(step),
                    session_provenance: None,
                    claim_expiry: None,
                }),
                Effect::UpdateRegisters(Registers {
                    used_bytes,
                    // SQLite stores signed integers, so use its maximum quota
                    // for the shared MemRows/SqlRows property input. It remains
                    // larger than every byte total generated by this suite.
                    quota_bytes: i64::MAX as u64,
                    current_rank: 0,
                    ..rows.registers().unwrap()
                }),
            ])
            .unwrap();
            if state == ObjectState::ProtectedUnknown {
                // No device attested a referencing generation, so only a human
                // reclaim decision may nominate this reconstructed payload.
                assert!(
                    matches!(claim_delete(rows, object_id, G + step + 100), Err(RowsError::Conflict(code)) if code == "unknown_requires_human_reclaim")
                );
            } else {
                claimable.push(object_id);
            }
            admitted_ids.push(object_id);
            assert_eq!(reconstruction.used_bytes(), admitted_bytes);
        } else if action == 1 && !claimable.is_empty() {
            let index = random as usize % claimable.len();
            let object_id = claimable.swap_remove(index);
            rows.apply(&claim_delete(rows, object_id, G + step + 100).unwrap())
                .unwrap();
            claimed.push(object_id);
        } else if !claimed.is_empty() {
            let index = random as usize % claimed.len();
            let object_id = claimed.swap_remove(index);
            let wire_len = rows.object(&object_id).unwrap().unwrap().wire_len;
            rows.apply(
                &confirm_delete(
                    rows,
                    &rows.delete_claim(&object_id).unwrap().unwrap().token,
                    G + step + 100,
                )
                .unwrap(),
            )
            .unwrap();
            used_bytes -= wire_len;
        } else if !claimable.is_empty() {
            let index = random as usize % claimable.len();
            let object_id = claimable.swap_remove(index);
            rows.apply(&claim_delete(rows, object_id, G + step + 100).unwrap())
                .unwrap();
            claimed.push(object_id);
        }

        let ids = IdSet::new(admitted_ids.clone()).unwrap();
        assert_quota_invariant(rows, &ids).unwrap();
        let observation = quota_observation(rows, &ids).unwrap();
        assert_eq!(observation.used_bytes, used_bytes);
        trace.push((observation.used_bytes, observation.invariant_bytes));
    }
    trace
}

#[test]
fn c9_shared_property_suite_runs_memrows_and_sqlrows() {
    let mut mem = MemRows::new();
    run_map_chain_schedule(&mut mem);
    let backend = Arc::new(C9SqlEnvironment::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("c9-sqlrows".into())));
    let mut sql = SqlRows::new(CountingSql::new(backend, counters));
    run_map_chain_schedule(&mut sql);

    for seed in [0x5eed_u64, 0xc10d, 0x51a7, 0xdead_beef] {
        let mut mem = MemRows::new();
        let mem_trace = run_random_reconstruction_sequences(&mut mem, seed);

        let backend = Arc::new(C9SqlEnvironment::new());
        let counters =
            RequestCounters::new(Arc::new(InstanceGauge::new(format!("c9-random-{seed:x}"))));
        let mut sql = SqlRows::new(CountingSql::new(backend, counters));
        let sql_trace = run_random_reconstruction_sequences(&mut sql, seed);
        assert_eq!(
            sql_trace, mem_trace,
            "row backends diverged for seed {seed:#x}"
        );
    }
}

/// `demote_entry` returns one effect batch for one page of the entry's
/// support. An entry supporting more than a page of objects must be refused
/// by name, not demoted with only its first page released: the objects past
/// that page would stay counted as supported forever. SqlRows is the store
/// that pages this read (MemRows refuses an oversized page on its own), so
/// that is where the refusal is observable.
#[test]
fn demote_entry_refuses_an_entry_whose_support_spans_more_than_one_page() {
    let device = [0x61; 16];
    let entry = [0x62; 16];
    let small_entry = [0x63; 16];
    let backend = Arc::new(C9SqlEnvironment::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("demote-pages".into())));
    let mut rows = SqlRows::new(CountingSql::new(backend, counters));
    rows.prepare_publish_schema().unwrap();
    let object = |index: u16| {
        let mut id = [0x64; 16];
        id[14..].copy_from_slice(&index.to_be_bytes());
        id
    };
    let mut effects = vec![Effect::InsertGeneration(GenerationRow {
        device,
        rank: 1,
        manifest_id: [0x65; 16],
        commit_hash: [0x66; 32],
        parent_manifest_id: None,
        published_at: 1,
        key_epoch: 0,
        state: GenerationState::Retained,
        retire_after: None,
    })];
    for (member, count) in [(entry, 257u16), (small_entry, 256u16)] {
        effects.push(Effect::InsertGenerationEntry(GenerationEntryRow {
            device,
            rank: 1,
            entry_pseudonym: member,
            disposition: 0,
            object_count: u64::from(count),
            entry_state: EntryState::Retained,
        }));
        for index in 0..count {
            effects.push(Effect::InsertEntrySupport {
                dev: device,
                rank: 1,
                entry: member,
                id: object(index),
            });
        }
    }
    for index in 0..257 {
        effects.push(Effect::InsertSupport(SupportRow {
            device,
            rank: 1,
            object_id: object(index),
            active_entries: 2,
        }));
    }
    rows.apply(&effects).unwrap();

    assert_eq!(
        demote_entry(&rows, device, 1, entry, 10),
        Err(RowsError::CapacityExceeded {
            cap: PAGE_CAP,
            actual: 257
        })
    );
    // One full page is still one batch, and is demoted whole.
    let demoted = demote_entry(&rows, device, 1, small_entry, 10).unwrap();
    assert_eq!(
        demoted
            .iter()
            .filter(|effect| matches!(effect, Effect::UpdateSupportActiveEntries { .. }))
            .count(),
        256
    );
}

fn paired_stores() -> (MemRows, SqlRows<C9SqlEnvironment>) {
    let counters =
        RequestCounters::new(Arc::new(InstanceGauge::new("audit-read-comparison".into())));
    let sql = SqlRows::new(CountingSql::new(
        Arc::new(C9SqlEnvironment::new()),
        counters,
    ));
    sql.prepare_publish_schema().unwrap();
    (MemRows::new(), sql)
}
fn paired_key(n: u16) -> [u8; 16] {
    let mut key = [0; 16];
    key[..2].copy_from_slice(&n.to_be_bytes());
    key
}
#[test]
fn backends_agree_on_latest_captured_rank() {
    let (mut mem, mut sql) = paired_stores();
    for rank in 1..=4 {
        let row = GenerationEntryRow {
            device: [1; 16],
            rank,
            entry_pseudonym: [2; 16],
            disposition: if rank == 3 { 1 } else { 0 },
            object_count: 0,
            entry_state: if rank == 4 {
                EntryState::Lost
            } else {
                EntryState::Retained
            },
        };
        let effects = [Effect::InsertGenerationEntry(row)];
        mem.apply(&effects).unwrap();
        sql.apply(&effects).unwrap();
    }
    assert_eq!(
        mem.latest_captured_rank(&[1; 16], &[2; 16]).unwrap(),
        sql.latest_captured_rank(&[1; 16], &[2; 16]).unwrap()
    );
}

#[test]
fn backends_agree_on_unreferenced_objects_states_and_paging() {
    let (mut mem, mut sql) = paired_stores();
    for n in 0..600 {
        let mut row = page_map(1, 1);
        row.object_id = paired_key(n);
        row.refcount = 0;
        row.unreferenced_since = Some(1);
        row.state = match n % 5 {
            0 => ObjectState::Deleted,
            1 => ObjectState::Claimed,
            2 => ObjectState::ProtectedUnknown,
            3 => ObjectState::DeletePending,
            _ => ObjectState::Live,
        };
        let effects = [Effect::InsertObject(row)];
        mem.apply(&effects).unwrap();
        sql.apply(&effects).unwrap();
    }
    let mut cursor = None;
    let mut actual = Vec::new();
    loop {
        let a = mem.unreferenced_objects(2, cursor.clone()).unwrap();
        let b = sql.unreferenced_objects(2, cursor).unwrap();
        assert_eq!(a, b);
        actual.extend(a.rows);
        match a.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    let expected: Vec<_> = (0..600).filter(|n| n % 5 >= 2).map(paired_key).collect();
    assert_eq!(actual, expected);
}
#[test]
fn backends_agree_on_entry_support_pages() {
    let (mut mem, mut sql) = paired_stores();
    for n in 0..300 {
        let effects = [Effect::InsertEntrySupport {
            dev: [1; 16],
            rank: 1,
            entry: [2; 16],
            id: paired_key(n),
        }];
        mem.apply(&effects).unwrap();
        sql.apply(&effects).unwrap();
    }
    let mut cursor = None;
    loop {
        let a = mem
            .entry_support(&[1; 16], 1, &[2; 16], cursor.clone())
            .unwrap();
        let b = sql.entry_support(&[1; 16], 1, &[2; 16], cursor).unwrap();
        assert_eq!(a, b);
        match a.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
}
#[test]
fn backends_agree_on_pins_on_pages() {
    let (mut mem, mut sql) = paired_stores();
    for n in 0..300 {
        let effects = [Effect::InsertPin(PinRow {
            pin_id: paired_key(n),
            device: [1; 16],
            rank: 1,
            created_at: 1,
            expires_at: 100,
        })];
        mem.apply(&effects).unwrap();
        sql.apply(&effects).unwrap();
    }
    let mut cursor = None;
    loop {
        let a = mem.pins_on(&[1; 16], 1, cursor.clone()).unwrap();
        let b = sql.pins_on(&[1; 16], 1, cursor).unwrap();
        assert_eq!(a, b);
        match a.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
}
#[test]
fn backends_agree_on_retirement_candidates_filter_state_and_deadline() {
    let (mut mem, mut sql) = paired_stores();
    for rank in 1..=600 {
        let effects = [Effect::InsertGeneration(GenerationRow {
            device: [1; 16],
            rank,
            manifest_id: [2; 16],
            commit_hash: [0; 32],
            parent_manifest_id: None,
            published_at: 1,
            key_epoch: 0,
            state: if rank == 1 {
                GenerationState::Staged
            } else {
                GenerationState::Retained
            },
            retire_after: if rank == 2 { Some(200) } else { None },
        })];
        mem.apply(&effects).unwrap();
        sql.apply(&effects).unwrap();
    }
    let effects = [Effect::UpsertHead(HeadRow {
        device: [1; 16],
        rank: 600,
        manifest_id: [2; 16],
        head_hash: [0; 32],
    })];
    mem.apply(&effects).unwrap();
    sql.apply(&effects).unwrap();
    let policy = Retention {
        keep_generations: 1,
        ..Retention::default()
    };
    let mut cursor = None;
    let mut ranks = Vec::new();
    loop {
        let a = mem
            .retirement_candidates(&[1; 16], &policy, 100, cursor.clone())
            .unwrap();
        let b = sql
            .retirement_candidates(&[1; 16], &policy, 100, cursor)
            .unwrap();
        assert_eq!(a, b);
        ranks.extend(a.rows.iter().map(|row| row.rank));
        match a.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(ranks, (3..600).collect::<Vec<_>>());
}

#[test]
fn backends_agree_on_rate_counter_uses_absolute_cutoff() {
    let (mut mem, mut sql) = paired_stores();
    let key = RateKey { key: "sync".into() };
    let effects = [
        Effect::RecordRate {
            key: key.clone(),
            timestamp: 95,
        },
        Effect::RecordRate {
            key: key.clone(),
            timestamp: 85,
        },
    ];
    mem.apply(&effects).unwrap();
    sql.apply(&effects).unwrap();
    assert_eq!(mem.rate_counter(&key, 90).unwrap(), 1);
    assert_eq!(
        mem.rate_counter(&key, 90).unwrap(),
        sql.rate_counter(&key, 90).unwrap()
    );
}

#[test]
fn quota_observation_propagates_failed_refund_read() {
    let backend = Arc::new(C9SqlEnvironment {
        fail_refund_reads: true,
        ..C9SqlEnvironment::new()
    });
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new(
        "audit-failed-refund-read".into(),
    )));
    let mut sql = SqlRows::new(CountingSql::new(backend, counters));
    sql.apply(&[Effect::InsertObject(page_map(1, 10))]).unwrap();
    assert!(
        matches!(quota_observation(&sql, &IdSet::new(vec![[1;16]]).unwrap()), Err(RowsError::Storage(message)) if message == "injected refund read failure")
    );
}

#[test]
fn audit_manifest_cursor_keeps_same_device_ranks() {
    let (mut mem, mut sql) = paired_stores();
    for rank in 0..600 {
        let effects = [Effect::InsertGeneration(GenerationRow {
            device: [1; 16],
            rank,
            manifest_id: [2; 16],
            commit_hash: [3; 32],
            parent_manifest_id: None,
            published_at: 1,
            key_epoch: 0,
            state: GenerationState::Retained,
            retire_after: None,
        })];
        mem.apply(&effects).unwrap();
        sql.apply(&effects).unwrap();
    }
    let mut cursor = None;
    let mut ranks = Vec::new();
    loop {
        let memory_page = mem
            .generations_by_manifest(&[2; 16], cursor.clone())
            .unwrap();
        let page = sql.generations_by_manifest(&[2; 16], cursor).unwrap();
        assert_eq!(memory_page, page);
        ranks.extend(page.rows.into_iter().map(|(_, rank)| rank));
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(ranks, (0..600).collect::<Vec<_>>());
}

#[test]
fn audit_sql_expiry_signed_boundaries() {
    let (_, mut sql) = paired_stores();
    for expiry in [i64::MAX as u64, i64::MAX as u64 + 1, u64::MAX] {
        let reservation = Effect::InsertReservation(ReservationRow {
            pub_id: [4; 16],
            state: ReservationState::Open,
            bytes: 0,
            unspent_allotment: 0,
            created_at: 0,
            expires_at: expiry,
        });
        let pin = Effect::InsertPin(PinRow {
            pin_id: [5; 16],
            device: [1; 16],
            rank: 0,
            created_at: 0,
            expires_at: expiry,
        });
        let mut object = page_map(6, 1);
        object.claim_expiry = Some(expiry);
        for effect in [reservation, pin, Effect::InsertObject(object)] {
            let result = sql.apply(&[effect]);
            if expiry <= i64::MAX as u64 {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(RowsError::InvalidInput(_))),
                    "{expiry}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn audit_rate_check_prunes_bounded_expired_rows_and_nonces() {
    let backend = Arc::new(C9SqlEnvironment::new());
    let mut sql = SqlRows::new(CountingSql::new(
        backend.clone(),
        RequestCounters::new(Arc::new(InstanceGauge::new("prune".into()))),
    ))
    .with_request_time(1_000_000);
    sql.prepare_publish_schema().unwrap();
    let key = RateKey {
        key: "sync:test".into(),
    };
    for n in 0..300_u16 {
        let mut nonce = [0; 24];
        nonce[..2].copy_from_slice(&n.to_be_bytes());
        sql.apply(&[
            Effect::RecordRate {
                key: if n < 150 {
                    RateKey {
                        key: "sync:inactive-source".into(),
                    }
                } else {
                    key.clone()
                },
                timestamp: 1,
            },
            Effect::RecordNonce { nonce, seen_at: 1 },
        ])
        .unwrap();
    }
    sql.apply(&[
        Effect::RecordRate {
            key: key.clone(),
            timestamp: 999_999,
        },
        Effect::RecordNonce {
            nonce: [255; 24],
            seen_at: 999_999,
        },
    ])
    .unwrap();
    assert_eq!(sql.rate_counter(&key, 940_000).unwrap(), 1);
    let connection = backend.connection.lock().unwrap();
    let rates: i64 = connection
        .query_row("SELECT count(*) FROM v2_rates", [], |r| r.get(0))
        .unwrap();
    let nonces: i64 = connection
        .query_row("SELECT count(*) FROM v2_nonces", [], |r| r.get(0))
        .unwrap();
    assert_eq!((rates, nonces), (45, 45));
}

#[test]
fn audit_schema_prepares_once_and_recreates_after_storage_reset() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let backend = Arc::new(C9SqlEnvironment::new());
    let ready = Arc::new(AtomicBool::new(false));
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("schema".into())));
    let make_rows = || {
        SqlRows::new(CountingSql::new(backend.clone(), counters.clone()))
            .with_schema_state(ready.clone())
    };
    let mut rows = make_rows();
    rows.prepare_publish_schema().unwrap();
    let before = counters.phases.sql_statements.load(Ordering::SeqCst);
    rows.apply(&[Effect::RecordRate {
        key: RateKey { key: "test".into() },
        timestamp: 1,
    }])
    .unwrap();
    make_rows().prepare_publish_schema().unwrap();
    assert_eq!(
        counters.phases.sql_statements.load(Ordering::SeqCst) - before,
        1
    );
    backend.execute("DROP TABLE v2_rates", &[]).unwrap();
    ready.store(false, Ordering::Release);
    let mut reenrolled = make_rows();
    reenrolled.prepare_publish_schema().unwrap();
    reenrolled
        .apply(&[Effect::RecordRate {
            key: RateKey { key: "test".into() },
            timestamp: 2,
        }])
        .unwrap();
    assert_eq!(
        reenrolled
            .rate_counter(&RateKey { key: "test".into() }, 0)
            .unwrap(),
        1
    );
}

#[test]
fn audit_objects_page_uses_batched_reads() {
    use std::sync::atomic::Ordering;
    let (_, mut sql) = paired_stores();
    let ids = (0..256).map(paired_key).collect::<Vec<_>>();
    for id in &ids {
        let mut object = page_map(1, 1);
        object.object_id = *id;
        sql.apply(&[Effect::InsertObject(object)]).unwrap();
    }
    let expected = ids
        .iter()
        .map(|id| sql.object(id).unwrap())
        .collect::<Vec<_>>();
    let before = sql
        .counting()
        .counters()
        .phases
        .sql_statements
        .load(Ordering::SeqCst);
    assert_eq!(sql.objects(&IdSet::new(ids).unwrap()).unwrap(), expected);
    assert_eq!(
        sql.counting()
            .counters()
            .phases
            .sql_statements
            .load(Ordering::SeqCst)
            - before,
        3
    );
}
