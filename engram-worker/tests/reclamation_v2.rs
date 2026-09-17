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

#[path = "../src/rows_sql.rs"]
mod rows_sql;

use engram_core::cloud::reclamation::{
    assert_quota_invariant, claim_delete, confirm_delete, delete_generation, demote_entry,
    PAGE_MAP_OBJECT_TYPE,
};
use rows_sql::*;
use std::sync::{Arc, Mutex};

struct C9SqlEnvironment {
    connection: Mutex<rusqlite::Connection>,
}

impl C9SqlEnvironment {
    fn new() -> Self {
        Self {
            connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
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
    }
}

fn run_map_chain_schedule<S: AccountRows>(rows: &mut S) {
    let device = [1; 16];
    let entry = [2; 16];
    let objects = [page_map(10, 101), page_map(11, 47), page_map(12, 53)];
    let ids = IdSet::new(objects.iter().map(|row| row.object_id).collect()).unwrap();
    let total = objects.iter().map(|row| row.wire_len).sum::<u64>();
    let mut setup = objects
        .iter()
        .cloned()
        .map(Effect::InsertObject)
        .collect::<Vec<_>>();
    setup.extend([
        Effect::InsertGeneration(GenerationRow {
            device,
            rank: 1,
            manifest_id: [20; 16],
            commit_hash: [21; 32],
            parent_manifest_id: None,
            published_at: 1,
            key_epoch: 1,
            state: GenerationState::Retained,
            retire_after: Some(2),
        }),
        Effect::InsertGenerationEntry(GenerationEntryRow {
            device,
            rank: 1,
            entry_pseudonym: entry,
            disposition: 0,
            object_count: 3,
            entry_state: EntryState::Retained,
        }),
        Effect::UpdateRegisters(Registers {
            used_bytes: total,
            quota_bytes: 100_000,
            current_rank: 2,
        }),
    ]);
    for object in &objects {
        setup.push(Effect::InsertSupport(SupportRow {
            device,
            rank: 1,
            object_id: object.object_id,
            active_entries: 1,
        }));
        setup.push(Effect::InsertEntrySupport {
            dev: device,
            rank: 1,
            entry,
            id: object.object_id,
        });
    }
    rows.apply(&setup).unwrap();
    assert_quota_invariant(rows, &ids).unwrap();

    let mut observed = Vec::new();
    let effects = demote_entry(rows, device, 1, entry, 10).unwrap();
    rows.apply(&effects).unwrap();
    observed.push(rows.registers().unwrap().used_bytes);
    for id in ids.iter() {
        let effects = claim_delete(rows, *id, 10).unwrap();
        rows.apply(&effects).unwrap();
    }
    observed.push(rows.registers().unwrap().used_bytes);
    observed.push(rows.registers().unwrap().used_bytes); // delete execute
    for id in ids.iter() {
        let effects = confirm_delete(rows, *id, 11).unwrap();
        rows.apply(&effects).unwrap();
    }
    observed.push(rows.registers().unwrap().used_bytes);
    observed.push(rows.registers().unwrap().used_bytes); // intent revoke
    rows.apply(&[
        Effect::UpdateEntryState {
            dev: device,
            rank: 1,
            entry,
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
    observed.push(rows.registers().unwrap().used_bytes);

    assert_eq!(observed, [total, total, total, 0, 0, 0]);
    assert_quota_invariant(rows, &ids).unwrap();
}

fn run_random_reconstruction_sequences<S: AccountRows>(rows: &mut S) {
    let mut seed = 0x5eed_u64;
    let mut ids = Vec::new();
    let mut expected = 0u64;
    for index in 0..64u8 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let wire_len = 1 + (seed % 4096);
        let id = [index.wrapping_add(64); 16];
        ids.push(id);
        expected += wire_len;
        rows.apply(&[
            Effect::InsertObject(ObjectRow {
                object_id: id,
                object_type: PAGE_MAP_OBJECT_TYPE,
                state: ObjectState::ProtectedUnknown,
                wire_len,
                wire_b3: [index; 32],
                upload_seq: u64::from(index),
                refcount: 0,
                unreferenced_since: Some(0),
            }),
            Effect::UpdateRegisters(Registers {
                used_bytes: expected,
                quota_bytes: u64::MAX,
                current_rank: 0,
            }),
        ])
        .unwrap();
        assert_quota_invariant(rows, &IdSet::new(ids.clone()).unwrap()).unwrap();
    }
}

#[test]
fn c9_shared_property_suite_runs_memrows_and_sqlrows() {
    let mut mem = MemRows::new();
    run_map_chain_schedule(&mut mem);
    let mut mem_random = MemRows::new();
    run_random_reconstruction_sequences(&mut mem_random);

    let backend = Arc::new(C9SqlEnvironment::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("c9-sqlrows".into())));
    let mut sql = SqlRows::new(CountingSql::new(backend, counters));
    run_map_chain_schedule(&mut sql);

    let backend = Arc::new(C9SqlEnvironment::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("c9-random".into())));
    let mut sql_random = SqlRows::new(CountingSql::new(backend, counters));
    run_random_reconstruction_sequences(&mut sql_random);
}
