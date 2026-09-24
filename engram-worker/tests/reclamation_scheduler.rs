//! Host tests of the reclamation scheduler pages (`src/reclamation_tasks.rs`)
//! over a real SQLite database, driving the task kinds in the same priority
//! order the account Durable Object's alarm does. R2 is simulated: an
//! executor "delete" is the row decision followed by the confirm, which is
//! all the Durable Object adds besides the R2 calls themselves.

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

use rows_sql::reclamation_tasks::{self as tasks, ExecuteDecision, RECLAMATION_GRACE_MS};
use rows_sql::*;
use std::sync::{Arc, Mutex};

struct Sqlite {
    connection: Mutex<rusqlite::Connection>,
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

impl SqlBackend for Sqlite {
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

const DEVICE: [u8; 16] = [0xd1; 16];
const T0: u64 = 10_000_000;
/// One grace window plus a day: every window opened before it has closed.
const PAST_GRACE: u64 = RECLAMATION_GRACE_MS + 24 * 60 * 60 * 1000;
const ACCOUNT: &str = "00112233445566778899aabbccddeeff";

fn account_rows() -> SqlRows<Sqlite> {
    let backend = Arc::new(Sqlite {
        connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
    });
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("scheduler".into())));
    let mut rows = SqlRows::new(CountingSql::new(backend, counters)).with_request_time(T0);
    rows.prepare_publish_schema().unwrap();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        quota_bytes: 10_000_000,
        account_generation: 1,
        ..Registers::default()
    })])
    .unwrap();
    rows
}

fn chunk(marker: u8, index: u8, wire_len: u64) -> PublishClaim {
    let mut object_id = [marker; 16];
    object_id[1] = index;
    PublishClaim {
        object_id,
        object_type: engram_core::envelope::ObjectType::Chunk as u8,
        wire_len,
        wire_b3: [marker ^ index; 32],
    }
}

type Roster = Vec<([u8; 16], PublicationDisposition, Vec<PublishClaim>)>;

/// Publish and commit one generation through the real publish path, then
/// materialize it the way the alarm would. Returns the manifest claim.
fn publish(
    rows: &mut SqlRows<Sqlite>,
    rank: u64,
    expected: Option<[u8; 16]>,
    roster: Roster,
    now: u64,
) -> PublishClaim {
    let marker = 0x40 + rank as u8;
    let mut pub_id = [marker; 16];
    pub_id[1] = 0xbb;
    let manifest = PublishClaim {
        object_id: [marker; 16],
        object_type: engram_core::envelope::ObjectType::Manifest as u8,
        wire_len: 7,
        wire_b3: [marker; 32],
    };
    let mut closure: Vec<PublishClaim> = Vec::new();
    for (_, _, objects) in &roster {
        for object in objects {
            if !closure
                .iter()
                .any(|known| known.object_id == object.object_id)
            {
                closure.push(object.clone());
            }
        }
    }
    let declaration = PublicationDeclaration {
        entries: roster
            .iter()
            .map(|(entry, disposition, objects)| PublicationEntry {
                entry_pseudonym: *entry,
                disposition: disposition.clone(),
                object_count: objects.len() as u64,
            })
            .collect(),
        closure: closure.clone(),
        support: roster
            .iter()
            .flat_map(|(entry, _, objects)| {
                objects.iter().map(move |object| PublicationSupport {
                    entry_pseudonym: *entry,
                    object_id: object.object_id,
                })
            })
            .collect(),
    };
    let mut claims = closure.clone();
    claims.push(manifest.clone());
    let expires_at = now + 600_000;
    process_publish(
        rows,
        PublishRequest::Reserve {
            pub_id,
            bytes: claims.iter().map(|claim| claim.wire_len).sum(),
            expires_at,
        },
        now,
    )
    .unwrap();
    process_publish(
        rows,
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id,
            claims,
        },
        now,
    )
    .unwrap();
    process_publish(
        rows,
        PublishRequest::HeadCasBegin {
            pub_id,
            device: DEVICE,
            expected_manifest_id: expected,
            rank,
            manifest_id: manifest.object_id,
            head_hash: [marker; 32],
            declaration: declaration.clone(),
        },
        now,
    )
    .unwrap();
    let mut cursor = 0;
    while cursor < declaration.len() as u64 {
        let records = declaration.page(cursor).unwrap();
        let next = cursor + records.len() as u64;
        process_publish(
            rows,
            PublishRequest::HeadCasPage {
                pub_id,
                cursor,
                records,
            },
            now,
        )
        .unwrap();
        cursor = next;
    }
    process_publish(
        rows,
        PublishRequest::HeadCasCommit {
            pub_id,
            device: DEVICE,
            rank,
            manifest_id: manifest.object_id,
            head_hash: [marker; 32],
        },
        now,
    )
    .unwrap();
    let mut after = None;
    loop {
        match materialize_publication_page(rows, pub_id, after, now).unwrap() {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    manifest
}

fn set_retention(rows: &mut SqlRows<Sqlite>, keep_generations: u64, now: u64) {
    let mut registers = rows.registers().unwrap();
    registers.retention_keep_generations = keep_generations;
    rows.apply(&[
        Effect::UpdateRegisters(registers),
        Effect::SetTask(TaskRow {
            kind: TaskKind::Demotion,
            cursor: None,
            deadline: now,
        }),
    ])
    .unwrap();
}

/// Run every due reclamation task at `now` until none is due, as the alarm
/// would (one page per iteration, arming after each).
fn drive(rows: &mut SqlRows<Sqlite>, now: u64) {
    for _ in 0..500 {
        tasks::ensure_reclamation_tasks(rows, now).unwrap();
        let Some(kind) = tasks::due_reclamation_task(rows, now).unwrap() else {
            return;
        };
        match kind {
            TaskKind::Retirement => {
                tasks::retirement_page(rows, now).unwrap();
            }
            TaskKind::Demotion => {
                tasks::demotion_page(rows, now).unwrap();
            }
            TaskKind::DeleteClaim => {
                tasks::delete_claim_page(rows, now).unwrap();
            }
            TaskKind::GenerationGc => {
                tasks::generation_gc_page(rows, now).unwrap();
            }
            TaskKind::DeleteExecute => execute_page(rows, now),
            TaskKind::IntentRevoke => {
                let keys = tasks::intent_revoke_candidates(rows).unwrap();
                tasks::intent_revoke_done(rows, &keys, now).unwrap();
            }
            other => panic!("unexpected task {other:?}"),
        }
    }
    panic!("scheduler did not go idle");
}

/// The Durable Object's executor page without R2: decide, then confirm.
fn execute_page(rows: &mut SqlRows<Sqlite>, now: u64) {
    let after = rows
        .task(TaskKind::DeleteExecute)
        .unwrap()
        .and_then(|task| task.cursor);
    let page = tasks::delete_execute_candidates(rows, after).unwrap();
    let full = page.len() == tasks::EXECUTE_PAGE_ROWS;
    let mut last = None;
    for row in page {
        last = Some(row.object_id);
        match tasks::delete_execute_decision(rows, &row.token, now) {
            ExecuteDecision::Delete => {
                assert!(tasks::delete_execute_confirm(rows, &row.token, now).unwrap());
            }
            ExecuteDecision::Wait => {}
            ExecuteDecision::Frozen => break,
            ExecuteDecision::Void(_) => {
                tasks::delete_execute_void(rows, ACCOUNT, &row.token, now).unwrap();
            }
        }
    }
    tasks::delete_execute_finish(rows, last, full, now).unwrap();
}

fn state_of(rows: &SqlRows<Sqlite>, claim: &PublishClaim) -> ObjectState {
    rows.object(&claim.object_id).unwrap().unwrap().state
}

fn entry_state(rows: &SqlRows<Sqlite>, rank: u64, entry: [u8; 16]) -> EntryState {
    rows.generation_entries(&DEVICE, rank, None)
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.entry_pseudonym == entry)
        .unwrap()
        .entry_state
}

#[test]
fn scheduler_retires_outside_policy_and_deletes_only_unshared_objects() {
    let mut rows = account_rows();
    let entry = [0xe1; 16];
    let shared = chunk(0x10, 1, 1_000);
    let first_only = chunk(0x10, 2, 200);
    let second_only = chunk(0x10, 3, 30);
    let third_only = chunk(0x10, 4, 4);
    let captured = PublicationDisposition::Captured;
    let first = publish(
        &mut rows,
        1,
        None,
        vec![(
            entry,
            captured.clone(),
            vec![shared.clone(), first_only.clone()],
        )],
        T0,
    );
    let second = publish(
        &mut rows,
        2,
        Some(first.object_id),
        vec![(
            entry,
            captured.clone(),
            vec![shared.clone(), second_only.clone()],
        )],
        T0,
    );
    let third = publish(
        &mut rows,
        3,
        Some(second.object_id),
        vec![(entry, captured, vec![shared.clone(), third_only.clone()])],
        T0,
    );
    let before = rows.registers().unwrap().used_bytes;

    set_retention(&mut rows, 1, T0);
    drive(&mut rows, T0);
    assert!(matches!(
        entry_state(&rows, 1, entry),
        EntryState::Quarantined(_)
    ));
    assert!(matches!(
        entry_state(&rows, 2, entry),
        EntryState::Quarantined(_)
    ));
    assert_eq!(entry_state(&rows, 3, entry), EntryState::Retained);
    assert_eq!(rows.object(&shared.object_id).unwrap().unwrap().refcount, 1);
    assert_eq!(
        rows.object(&shared.object_id)
            .unwrap()
            .unwrap()
            .unreferenced_since,
        None,
        "a still-shared object is not stamped unreferenced"
    );
    assert_eq!(
        rows.registers().unwrap().used_bytes,
        before,
        "nothing moves inside grace"
    );

    drive(&mut rows, T0 + PAST_GRACE);
    assert_eq!(state_of(&rows, &first_only), ObjectState::Deleted);
    assert_eq!(state_of(&rows, &second_only), ObjectState::Deleted);
    assert_eq!(state_of(&rows, &shared), ObjectState::Live);
    assert_eq!(state_of(&rows, &third_only), ObjectState::Live);
    assert!(rows.generation(&DEVICE, 1).unwrap().is_none());
    assert!(rows.generation(&DEVICE, 2).unwrap().is_none());
    assert_eq!(state_of(&rows, &first), ObjectState::DeletePending);
    assert_eq!(state_of(&rows, &second), ObjectState::DeletePending);

    drive(&mut rows, T0 + 2 * PAST_GRACE);
    assert_eq!(state_of(&rows, &first), ObjectState::Deleted);
    assert_eq!(state_of(&rows, &second), ObjectState::Deleted);
    assert_eq!(state_of(&rows, &third), ObjectState::Live);
    assert!(rows.generation(&DEVICE, 3).unwrap().is_some());
    let reclaimed = first_only.wire_len + second_only.wire_len + first.wire_len + second.wire_len;
    assert_eq!(rows.registers().unwrap().used_bytes, before - reclaimed);
    let counts = rows.read_state_counts().unwrap().unwrap();
    assert_eq!(counts["object_states"]["Deleted"]["objects"], 4);
    assert_eq!(counts["object_states"]["Deleted"]["bytes"], reclaimed);
    assert_eq!(counts["object_states"]["Live"]["objects"], 3);
}

#[test]
fn pinned_generation_is_neither_demoted_nor_retired() {
    let mut rows = account_rows();
    let entry = [0xe2; 16];
    let captured = PublicationDisposition::Captured;
    let pinned_early = chunk(0x20, 1, 10);
    let pinned_late = chunk(0x20, 2, 10);
    let newest = chunk(0x20, 3, 10);
    let first = publish(
        &mut rows,
        1,
        None,
        vec![(entry, captured.clone(), vec![pinned_early.clone()])],
        T0,
    );
    let second = publish(
        &mut rows,
        2,
        Some(first.object_id),
        vec![(entry, captured.clone(), vec![pinned_late.clone()])],
        T0,
    );
    publish(
        &mut rows,
        3,
        Some(second.object_id),
        vec![(entry, captured, vec![newest])],
        T0,
    );
    let pin = |rank: u64, id: u8| {
        Effect::InsertPin(PinRow {
            pin_id: [id; 16],
            device: DEVICE,
            rank,
            created_at: T0,
            expires_at: T0 + 10 * PAST_GRACE,
        })
    };
    // Generation 1 is pinned before retention is set: never demoted.
    rows.apply(&[pin(1, 0x71)]).unwrap();
    set_retention(&mut rows, 1, T0);
    drive(&mut rows, T0);
    assert_eq!(entry_state(&rows, 1, entry), EntryState::Retained);
    assert!(matches!(
        entry_state(&rows, 2, entry),
        EntryState::Quarantined(_)
    ));

    // Generation 2 is pinned after its demotion: never retired, so its object
    // is never claimed however long the grace window has been closed.
    rows.apply(&[pin(2, 0x72)]).unwrap();
    drive(&mut rows, T0 + PAST_GRACE);
    drive(&mut rows, T0 + 2 * PAST_GRACE);
    assert_eq!(entry_state(&rows, 1, entry), EntryState::Retained);
    assert!(matches!(
        entry_state(&rows, 2, entry),
        EntryState::Quarantined(_)
    ));
    assert_eq!(state_of(&rows, &pinned_early), ObjectState::Live);
    assert_eq!(state_of(&rows, &pinned_late), ObjectState::Live);
    assert!(rows.generation(&DEVICE, 1).unwrap().is_some());
    assert!(rows.generation(&DEVICE, 2).unwrap().is_some());
}

#[test]
fn last_captured_copy_of_an_entry_is_never_quarantined() {
    let mut rows = account_rows();
    let stopped = [0xe3; 16];
    let kept = [0xe4; 16];
    let captured = PublicationDisposition::Captured;
    let excluded = PublicationDisposition::Excluded("module removed".into());
    let last_copy = chunk(0x30, 1, 10);
    let kept_first = chunk(0x30, 2, 10);
    let kept_second = chunk(0x30, 3, 10);
    let kept_third = chunk(0x30, 4, 10);
    let first = publish(
        &mut rows,
        1,
        None,
        vec![
            (stopped, captured.clone(), vec![last_copy.clone()]),
            (kept, captured.clone(), vec![kept_first.clone()]),
        ],
        T0,
    );
    let second = publish(
        &mut rows,
        2,
        Some(first.object_id),
        vec![
            (stopped, excluded.clone(), vec![]),
            (kept, captured.clone(), vec![kept_second.clone()]),
        ],
        T0,
    );
    publish(
        &mut rows,
        3,
        Some(second.object_id),
        vec![
            (stopped, excluded, vec![]),
            (kept, captured, vec![kept_third]),
        ],
        T0,
    );
    set_retention(&mut rows, 1, T0);
    drive(&mut rows, T0);
    drive(&mut rows, T0 + PAST_GRACE);
    drive(&mut rows, T0 + 2 * PAST_GRACE);
    // Retention says generation 1 goes, but it holds the newest (and only)
    // Captured copy of the stopped entry: that entry and its object stay.
    assert_eq!(entry_state(&rows, 1, stopped), EntryState::Retained);
    assert_eq!(state_of(&rows, &last_copy), ObjectState::Live);
    assert_eq!(entry_state(&rows, 1, kept), EntryState::Retired);
    assert_eq!(state_of(&rows, &kept_first), ObjectState::Deleted);
    assert_eq!(state_of(&rows, &kept_second), ObjectState::Deleted);
    assert!(
        rows.generation(&DEVICE, 1).unwrap().is_some(),
        "a generation holding a floor is not deleted"
    );
    assert_eq!(state_of(&rows, &first), ObjectState::Live);
}

#[test]
fn executor_voids_a_token_whose_episode_no_longer_matches_the_row() {
    let mut rows = account_rows();
    let entry = [0xe5; 16];
    let captured = PublicationDisposition::Captured;
    let old = chunk(0x50, 1, 10);
    let first = publish(
        &mut rows,
        1,
        None,
        vec![(entry, captured.clone(), vec![old.clone()])],
        T0,
    );
    publish(
        &mut rows,
        2,
        Some(first.object_id),
        vec![(entry, captured, vec![chunk(0x50, 2, 10)])],
        T0,
    );
    set_retention(&mut rows, 1, T0);
    drive(&mut rows, T0);
    let now = T0 + PAST_GRACE;
    tasks::retirement_page(&mut rows, now).unwrap();
    tasks::delete_claim_page(&mut rows, now).unwrap();
    let claimed = rows.delete_claim(&old.object_id).unwrap().expect("claimed");
    assert_eq!(claimed.token.account_generation, 1);

    // A reseed between claim and execute moves the account generation: the
    // token is from an episode the account no longer recognises.
    let mut registers = rows.registers().unwrap();
    registers.account_generation = 2;
    rows.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
    assert!(matches!(
        tasks::delete_execute_decision(&rows, &claimed.token, now),
        ExecuteDecision::Void(_)
    ));
    execute_page(&mut rows, now);
    assert_eq!(
        state_of(&rows, &old),
        ObjectState::DeletePending,
        "not deleted under a stale token"
    );
    assert!(
        rows.delete_claim(&old.object_id).unwrap().is_none(),
        "stale token voided"
    );
    let queued = tasks::intent_revoke_candidates(&rows).unwrap();
    assert_eq!(queued, vec![tasks::intent_key(ACCOUNT, &claimed.token)]);

    // The next claim walk issues a token under the current generation, and
    // that one executes.
    drive(&mut rows, now);
    assert_eq!(state_of(&rows, &old), ObjectState::Deleted);
    assert!(tasks::intent_revoke_candidates(&rows).unwrap().is_empty());
}

#[test]
fn state_counts_track_every_object_state_write() {
    let mut rows = account_rows();
    let entry = [0xe6; 16];
    let object = chunk(0x60, 1, 123);
    let manifest = publish(
        &mut rows,
        1,
        None,
        vec![(
            entry,
            PublicationDisposition::Captured,
            vec![object.clone()],
        )],
        T0,
    );
    let counts = rows.read_state_counts().unwrap().unwrap();
    assert_eq!(counts["object_states"]["Live"]["objects"], 2);
    assert_eq!(
        counts["object_states"]["Live"]["bytes"],
        object.wire_len + manifest.wire_len
    );
    assert_eq!(counts["pending_deletion"], 0);
    rows.apply(&[Effect::UpdateObjectState {
        id: object.object_id,
        state: ObjectState::DeletePending,
    }])
    .unwrap();
    let counts = rows.read_state_counts().unwrap().unwrap();
    assert_eq!(counts["object_states"]["Live"]["objects"], 1);
    assert_eq!(
        counts["object_states"]["DeletePending"]["bytes"],
        object.wire_len
    );
    assert_eq!(counts["pending_deletion"], 1);
}
