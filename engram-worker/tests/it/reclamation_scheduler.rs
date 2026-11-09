//! Host tests of the reclamation scheduler pages (`src/reclamation_tasks.rs`)
//! over a real SQLite database, driving the task kinds in the same priority
//! order the account Durable Object's alarm does. R2 is simulated: an
//! executor "delete" is the row decision followed by the confirm, which is
//! all the Durable Object adds besides the R2 calls themselves.

use super::rows_sql;
use super::sqlite::process_publish;
use super::sqlite::Sqlite;

use engram_core::client_ops::{
    PublicationDeclaration, PublicationEntry, PublicationSupport, PublishClaim,
};
use rows_sql::reclamation_tasks::{self as tasks, ExecuteDecision, RECLAMATION_GRACE_MS};
use rows_sql::*;
use std::sync::Arc;

const DEVICE: [u8; 16] = [0xd1; 16];
const T0: u64 = 10_000_000;
/// One grace window plus a day: every window opened before it has closed.
const PAST_GRACE: u64 = RECLAMATION_GRACE_MS + 24 * 60 * 60 * 1000;
const ACCOUNT: &str = "00112233445566778899aabbccddeeff";

fn account_rows() -> SqlRows<Sqlite> {
    account_rows_on(Arc::new(Sqlite::new()))
}

fn account_rows_on(backend: Arc<Sqlite>) -> SqlRows<Sqlite> {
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
        PublishRequest::head_cas_begin(
            &declaration,
            pub_id,
            DEVICE,
            rank,
            manifest.object_id,
            expected,
            [marker; 32],
        )
        .unwrap(),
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
    while let Some(next) = materialize_publication_page(rows, pub_id, after, now).unwrap() {
        after = Some(next);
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
    tasks::ensure_reclamation_tasks(rows, now).unwrap();
    for _ in 0..500 {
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

fn grace_deadline_fixture(rows: &mut SqlRows<Sqlite>) {
    for marker in [0x31, 0x32] {
        rows.apply(&[Effect::InsertObject(ObjectRow {
            object_id: [marker; 16],
            object_type: 1,
            state: ObjectState::Live,
            wire_len: 1,
            wire_b3: [marker; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: Some(T0 + u64::from(marker - 0x31) * 1000),
            claim_expiry: None,
            session_provenance: None,
        })])
        .unwrap();
    }
    rows.apply(&[Effect::InsertGenerationEntry(GenerationEntryRow {
        device: DEVICE,
        rank: 1,
        entry_pseudonym: [0x31; 16],
        disposition: 0,
        object_count: 0,
        entry_state: EntryState::Quarantined(T0),
    })])
    .unwrap();
}

#[test]
fn shorter_grace_pulls_reclamation_deadlines_earlier_and_claims_at_the_new_due_time() {
    let backend = Arc::new(Sqlite::new());
    let mut rows = account_rows_on(Arc::clone(&backend));
    grace_deadline_fixture(&mut rows);
    let day = 24 * 60 * 60 * 1000;
    let new_due = T0 + 7 * day;
    // Persist the schedule a deployment with a 21-day grace left behind.
    for kind in [TaskKind::DeleteClaim, TaskKind::Retirement] {
        rows.apply(&[Effect::SetTask(TaskRow {
            kind,
            cursor: None,
            deadline: T0 + 21 * day,
        })])
        .unwrap();
    }
    // The old index contains a long prefix of referenced objects. Neither
    // that prefix nor retained entries may turn deadline repair into a scan.
    rows.counting().exec_direct(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<4096) INSERT INTO v2_objects SELECT CAST(printf('%016d',i) AS BLOB),1,1,1,zeroblob(32),0,1,1,NULL,NULL,0 FROM n",
        &[],
    ).unwrap();
    rows.counting().exec_direct(
        "WITH RECURSIVE n(i) AS (VALUES(2) UNION ALL SELECT i+1 FROM n WHERE i<4097) INSERT INTO v2_generation_entries(device,rank,entry_pseudonym,disposition,object_count,entry_state,state_at) SELECT zeroblob(16),i,zeroblob(16),0,0,0,1 FROM n",
        &[],
    ).unwrap();
    let steps = backend
        .query_vm_steps
        .load(std::sync::atomic::Ordering::Relaxed);
    tasks::ensure_reclamation_tasks(&rows, new_due - 1).unwrap();
    let steps = backend
        .query_vm_steps
        .load(std::sync::atomic::Ordering::Relaxed)
        - steps;
    assert!(
        steps < 150,
        "deadline repair must seek indexed minima, used {steps} VM steps"
    );
    for kind in [TaskKind::DeleteClaim, TaskKind::Retirement] {
        assert_eq!(
            rows.task(kind).unwrap().unwrap().deadline,
            new_due,
            "a shorter grace must pull the persisted deadline to the current grace end"
        );
    }
    assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(new_due));
    assert_eq!(
        tasks::due_reclamation_task(&rows, new_due - 1).unwrap(),
        None
    );
    assert!(rows.delete_claim(&[0x31; 16]).unwrap().is_none());
    assert_eq!(
        tasks::due_reclamation_task(&rows, new_due).unwrap(),
        Some(TaskKind::Retirement)
    );
    assert_eq!(
        tasks::retirement_page(&mut rows, new_due).unwrap().changed,
        1
    );
    assert_eq!(entry_state(&rows, 1, [0x31; 16]), EntryState::Retired);
    assert_eq!(
        tasks::due_reclamation_task(&rows, new_due).unwrap(),
        Some(TaskKind::DeleteClaim)
    );
    assert_eq!(
        tasks::delete_claim_page(&mut rows, new_due)
            .unwrap()
            .changed,
        1
    );
    assert!(
        rows.delete_claim(&[0x31; 16]).unwrap().is_some(),
        "claim must run at the new deadline, not the old 21-day deadline"
    );
    assert!(
        rows.delete_claim(&[0x32; 16]).unwrap().is_none(),
        "a younger object must still receive its full grace"
    );
}

#[test]
fn earlier_reclamation_deadlines_and_cursors_are_preserved() {
    let mut rows = account_rows();
    grace_deadline_fixture(&mut rows);
    for kind in [TaskKind::DeleteClaim, TaskKind::Retirement] {
        let earlier = TaskRow {
            kind,
            cursor: Some("in-progress page".into()),
            deadline: T0 + 1,
        };
        rows.apply(&[Effect::SetTask(earlier.clone())]).unwrap();
        tasks::ensure_reclamation_tasks(&rows, T0).unwrap();
        assert_eq!(rows.task(kind).unwrap(), Some(earlier));
    }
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

/// The count window never reaches a device's newest generation. The entry
/// floor cannot stand in for it there: an entry the newest generation did not
/// capture (here, skipped while its module was offline) has its floor in an
/// older generation, so only the count window keeps the newest generation's
/// own entry from being quarantined and later retired.
#[test]
fn the_newest_generation_is_never_demoted_even_where_no_entry_floor_holds() {
    let mut rows = account_rows();
    let entry = [0xe7; 16];
    let first = publish(
        &mut rows,
        1,
        None,
        vec![(
            entry,
            PublicationDisposition::Captured,
            vec![chunk(0x38, 1, 10)],
        )],
        T0,
    );
    publish(
        &mut rows,
        2,
        Some(first.object_id),
        vec![(
            entry,
            PublicationDisposition::Skipped("offline".into()),
            vec![],
        )],
        T0,
    );
    set_retention(&mut rows, 1, T0);
    drive(&mut rows, T0);
    drive(&mut rows, T0 + PAST_GRACE);
    drive(&mut rows, T0 + 2 * PAST_GRACE);
    assert_eq!(
        entry_state(&rows, 2, entry),
        EntryState::Retained,
        "the newest generation stays whole under keep_generations = 1"
    );
    // Generation 1 is outside the window but holds the entry's last captured
    // copy, so the entry floor keeps it.
    assert_eq!(entry_state(&rows, 1, entry), EntryState::Retained);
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

// ---------------------------------------------------------------------------
// Concurrency fences around the delete executor. The Durable Object admits
// other requests while the executor awaits R2, so these tests run the real
// executor (`execute_delete_page`) over a fake R2 whose every await first runs
// an injected request against the same rows.

use rows_sql::reclamation_tasks::{DeleteExecutorIo, TokenOutcome};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

type Hook = Box<dyn FnMut(&str)>;
type Guard = Box<dyn Fn(&str) -> Option<String>>;

struct FakeR2 {
    objects: RefCell<BTreeMap<String, usize>>,
    deletes: RefCell<Vec<String>>,
    awaits: Cell<usize>,
    inject_at: usize,
    hook: RefCell<Hook>,
    /// Checked as each payload delete executes; `Some` is a violation.
    guard: Guard,
    violations: RefCell<Vec<String>>,
    /// The next head of a payload reports it present once (a late write).
    late_landing: Cell<bool>,
}

impl FakeR2 {
    fn new(inject_at: usize, hook: Hook, guard: Guard) -> Self {
        Self {
            objects: RefCell::new(BTreeMap::new()),
            deletes: RefCell::new(Vec::new()),
            awaits: Cell::new(0),
            inject_at,
            hook: RefCell::new(hook),
            guard,
            violations: RefCell::new(Vec::new()),
            late_landing: Cell::new(false),
        }
    }

    /// Every await is a point where another request may run.
    fn tick(&self, label: &str) {
        let count = self.awaits.get() + 1;
        self.awaits.set(count);
        if count == self.inject_at {
            (self.hook.borrow_mut())(label);
        }
    }
}

impl DeleteExecutorIo<Sqlite> for FakeR2 {
    async fn put(&self, key: &str, body: Vec<u8>) -> R<()> {
        self.tick("put");
        self.objects.borrow_mut().insert(key.to_owned(), body.len());
        Ok(())
    }

    async fn delete(&self, key: &str) -> R<()> {
        self.tick("delete");
        if let Some(violation) = (self.guard)(key) {
            self.violations.borrow_mut().push(violation);
        }
        self.deletes.borrow_mut().push(key.to_owned());
        self.objects.borrow_mut().remove(key);
        Ok(())
    }

    async fn exists(&self, key: &str) -> R<bool> {
        self.tick("exists");
        if !key.contains("/retired/") && self.late_landing.replace(false) {
            return Ok(true);
        }
        Ok(self.objects.borrow().contains_key(key))
    }

    async fn transact<T, F>(&self, rows: &SqlRows<Sqlite>, work: F) -> R<T>
    where
        T: 'static,
        F: FnOnce(&mut SqlRows<Sqlite>) -> R<T> + 'static,
    {
        self.tick("transact");
        let mut page = rows.fork();
        work(&mut page)
    }
}

/// An account whose generation 1 is fully retired and whose only object in
/// it, `victim`, carries a live delete claim; generation 2 is the head.
fn claimed_retired_object() -> (SqlRows<Sqlite>, PublishClaim, u64) {
    let mut rows = account_rows();
    let entry = [0xf1; 16];
    let captured = PublicationDisposition::Captured;
    let victim = chunk(0x70, 1, 40);
    let first = publish(
        &mut rows,
        1,
        None,
        vec![(entry, captured.clone(), vec![victim.clone()])],
        T0,
    );
    publish(
        &mut rows,
        2,
        Some(first.object_id),
        vec![(entry, captured, vec![chunk(0x70, 2, 40)])],
        T0,
    );
    set_retention(&mut rows, 1, T0);
    drive(&mut rows, T0);
    let now = T0 + PAST_GRACE;
    tasks::retirement_page(&mut rows, now).unwrap();
    tasks::delete_claim_page(&mut rows, now).unwrap();
    assert!(rows.delete_claim(&victim.object_id).unwrap().is_some());
    (rows, victim, now)
}

/// A retired generation with either a still-shared object or an object row
/// reflecting a later sharer having released its last reference. In the latter
/// case the entry grace has ended, but the object's grace has just started.
fn retired_generation_with_recent_release(
    shared_with_head: bool,
) -> (SqlRows<Sqlite>, PublishClaim, PublishClaim, u64) {
    let mut rows = account_rows();
    let entry = [0xf1; 16];
    let victim = chunk(0x70, 1, 40);
    let manifest = publish(
        &mut rows,
        1,
        None,
        vec![(
            entry,
            PublicationDisposition::Captured,
            vec![victim.clone()],
        )],
        T0,
    );
    publish(
        &mut rows,
        2,
        Some(manifest.object_id),
        vec![(
            entry,
            PublicationDisposition::Captured,
            vec![if shared_with_head {
                victim.clone()
            } else {
                chunk(0x70, 2, 40)
            }],
        )],
        T0,
    );
    set_retention(&mut rows, 1, T0);
    drive(&mut rows, T0);
    let now = T0 + PAST_GRACE;
    tasks::retirement_page(&mut rows, now).unwrap();
    if !shared_with_head {
        rows.apply(&[Effect::UpdateObjectUnreferencedSince {
            id: victim.object_id,
            at: Some(now),
        }])
        .unwrap();
    }
    assert_eq!(entry_state(&rows, 1, entry), EntryState::Retired);
    assert_eq!(state_of(&rows, &victim), ObjectState::Live);
    assert_eq!(
        rows.object(&victim.object_id).unwrap().unwrap().refcount,
        u64::from(shared_with_head)
    );
    (rows, victim, manifest, now)
}

fn finish_generation_gc_walk(rows: &mut SqlRows<Sqlite>, now: u64) {
    for _ in 0..10 {
        if tasks::generation_gc_page(rows, now).unwrap().complete {
            return;
        }
    }
    panic!("GC walk did not finish");
}

#[test]
fn generation_gc_removes_retired_membership_without_shortening_object_grace() {
    let (mut rows, victim, manifest, now) = retired_generation_with_recent_release(false);
    let ids = IdSet::new(vec![victim.object_id]).unwrap();
    tasks::generation_gc_page(&mut rows, now).unwrap(); // Scan
    tasks::generation_gc_page(&mut rows, now).unwrap(); // Check
    assert!(
        matches!(
            rows.generation(&DEVICE, 1).unwrap().unwrap().state,
            GenerationState::Deleting(_)
        ),
        "inactive Live support inside object grace must not block generation GC"
    );
    finish_generation_gc_walk(&mut rows, now);
    assert!(rows.generation(&DEVICE, 1).unwrap().is_none());
    assert!(rows.support(&DEVICE, 1, &ids).unwrap().is_empty());
    assert!(rows.closure_page(&DEVICE, 1, None).unwrap().rows.is_empty());
    assert!(rows
        .generation_entries(&DEVICE, 1, None)
        .unwrap()
        .rows
        .is_empty());
    assert!(rows
        .entry_support(&DEVICE, 1, &[0xf1; 16], None)
        .unwrap()
        .rows
        .is_empty());
    let released = rows.object(&victim.object_id).unwrap().unwrap();
    assert_eq!(released.state, ObjectState::Live);
    assert_eq!(released.refcount, 0);
    assert_eq!(released.unreferenced_since, Some(now));
    let nominated = rows.object(&manifest.object_id).unwrap().unwrap();
    assert_eq!(nominated.state, ObjectState::DeletePending);
    assert_eq!(nominated.unreferenced_since, Some(now));
    for object_id in [victim.object_id, manifest.object_id] {
        assert!(matches!(
            engram_core::cloud::reclamation::claim_delete(
                &rows, object_id, now + RECLAMATION_GRACE_MS - 1
            ),
            Err(RowsError::Conflict(code)) if code == "delete_grace_not_elapsed"
        ));
    }
    tasks::delete_claim_page(&mut rows, now + RECLAMATION_GRACE_MS - 1).unwrap();
    assert!(rows.delete_claim(&victim.object_id).unwrap().is_none());
    assert!(rows.delete_claim(&manifest.object_id).unwrap().is_none());
    let due = now + RECLAMATION_GRACE_MS;
    tasks::delete_claim_page(&mut rows, due).unwrap();
    assert!(rows.delete_claim(&victim.object_id).unwrap().is_some());
    assert!(rows.delete_claim(&manifest.object_id).unwrap().is_some());
    execute_page(&mut rows, due);
    assert_eq!(state_of(&rows, &victim), ObjectState::Deleted);
    assert_eq!(state_of(&rows, &manifest), ObjectState::Deleted);
    assert_eq!(
        rows.generation(&DEVICE, 2).unwrap().unwrap().state,
        GenerationState::Retained
    );

    for state in [ObjectState::DeletePending, ObjectState::Deleted] {
        let (mut rows, victim, _, now) = retired_generation_with_recent_release(false);
        rows.apply(&[Effect::UpdateObjectState {
            id: victim.object_id,
            state,
        }])
        .unwrap();
        finish_generation_gc_walk(&mut rows, now);
        assert!(rows.generation(&DEVICE, 1).unwrap().is_none());
        assert_eq!(state_of(&rows, &victim), state);
    }

    // Even positive refcount cannot make unknown or unfinished support safe
    // to unlink; a missing joined object must also fail closed.
    for state in [
        Some(ObjectState::ProtectedUnknown),
        Some(ObjectState::Claimed),
        None,
    ] {
        let (mut rows, victim, _, now) = retired_generation_with_recent_release(false);
        if let Some(state) = state {
            rows.apply(&[
                Effect::UpdateObjectState {
                    id: victim.object_id,
                    state,
                },
                Effect::UpdateObjectRefcount {
                    id: victim.object_id,
                    delta: 1,
                },
            ])
            .unwrap();
        } else {
            rows.counting()
                .exec_direct(
                    "DELETE FROM v2_objects WHERE object_id=?",
                    &[SqlParam::Blob(victim.object_id.to_vec())],
                )
                .unwrap();
        }
        finish_generation_gc_walk(&mut rows, now);
        assert_eq!(
            rows.generation(&DEVICE, 1).unwrap().unwrap().state,
            GenerationState::Retained,
            "blocked object state: {state:?}"
        );
        assert_eq!(rows.support(&DEVICE, 1, &ids).unwrap().len(), 1);
    }

    for expires_at in [now, now + PAST_GRACE] {
        let (mut rows, _, _, now) = retired_generation_with_recent_release(false);
        rows.apply(&[Effect::InsertPin(PinRow {
            pin_id: [0x77; 16],
            device: DEVICE,
            rank: 1,
            created_at: T0,
            expires_at,
        })])
        .unwrap();
        finish_generation_gc_walk(&mut rows, now);
        assert_eq!(
            rows.generation(&DEVICE, 1).unwrap().unwrap().state,
            GenerationState::Retained,
            "even an expired pin row blocks GC"
        );
    }

    let (mut rows, victim, _, now) = retired_generation_with_recent_release(false);
    rows.apply(&[Effect::UpdateSupportActiveEntries {
        dev: DEVICE,
        rank: 1,
        id: victim.object_id,
        delta: 1,
    }])
    .unwrap();
    finish_generation_gc_walk(&mut rows, now);
    assert_eq!(
        rows.generation(&DEVICE, 1).unwrap().unwrap().state,
        GenerationState::Retained
    );

    // A newer Retained generation keeps its own support and object protection.
    let (mut rows, victim, _, now) = retired_generation_with_recent_release(true);
    let newer_support = rows.support(&DEVICE, 2, &ids).unwrap();
    let newer_entries = rows
        .entry_support(&DEVICE, 2, &[0xf1; 16], None)
        .unwrap()
        .rows;
    finish_generation_gc_walk(&mut rows, now);
    assert!(rows.generation(&DEVICE, 1).unwrap().is_none());
    assert_eq!(rows.support(&DEVICE, 2, &ids).unwrap(), newer_support);
    assert_eq!(
        rows.entry_support(&DEVICE, 2, &[0xf1; 16], None)
            .unwrap()
            .rows,
        newer_entries
    );
    assert!(rows.protective_reference(&victim.object_id).unwrap());
    tasks::delete_claim_page(&mut rows, now + PAST_GRACE).unwrap();
    assert!(rows.delete_claim(&victim.object_id).unwrap().is_none());
    assert_eq!(state_of(&rows, &victim), ObjectState::Live);
    assert_eq!(rows.object(&victim.object_id).unwrap().unwrap().refcount, 1);
}

#[test]
fn generation_gc_logs_blocked_page_once_per_walk_and_not_ready_generation() {
    let (mut rows, victim, now) = claimed_retired_object();
    let mut other = unreferenced_live_object(0x71, T0);
    other.state = ObjectState::Claimed;
    let mut effects = vec![
        Effect::UpdateObjectState {
            id: victim.object_id,
            state: ObjectState::ProtectedUnknown,
        },
        Effect::SetSessionClaimFate {
            id: victim.object_id,
            fate: SessionClaimFate::HeadNamed,
        },
        Effect::InsertObject(other.clone()),
        Effect::InsertSupport(SupportRow {
            device: DEVICE,
            rank: 1,
            object_id: other.object_id,
            active_entries: 0,
        }),
    ];
    // A whole ready page must be traversed before the two blockers. The
    // generation's continuation spans alarms, not just one function call.
    for n in 0..256_u64 {
        let mut object = unreferenced_live_object(0, T0);
        object.object_id[8..].copy_from_slice(&n.to_be_bytes());
        object.state = ObjectState::Deleted;
        effects.push(Effect::InsertSupport(SupportRow {
            device: DEVICE,
            rank: 1,
            object_id: object.object_id,
            active_entries: 0,
        }));
        effects.push(Effect::InsertObject(object));
    }
    rows.apply(&effects).unwrap();

    for _ in 0..2 {
        let (_, lines) = crate::do_rows::capture_logs(|| {
            for _ in 0..10 {
                if tasks::generation_gc_page(&mut rows, now).unwrap().complete {
                    return;
                }
            }
            panic!("GC walk did not finish");
        });
        assert_eq!(lines.len(), 1, "one event per generation per walk");
        let event: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(event["engram_generation_gc_blocked"], 1);
        assert_eq!(event["device"], "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1");
        assert_eq!(event["rank"], 1);
        assert_eq!(event["blocking_support_rows_on_page"], 2);
        let first = &event["first_blocker"];
        assert_eq!(first["object_id"], "70017070707070707070707070707070");
        assert_eq!(first["state"], "ProtectedUnknown");
        assert_eq!(
            first["state_code"],
            object_state_code(ObjectState::ProtectedUnknown)
        );
        assert_eq!(first["refcount"], 0);
        assert_eq!(first["active_entries"], 0);
        assert_eq!(first["unreferenced_since"], T0);
        assert_eq!(first["claim_fate"], "HeadNamed");
        assert_eq!(first["claim_fate_code"], 1);
        assert_eq!(
            first["object_type"],
            engram_core::envelope::ObjectType::Chunk as u8
        );
        assert_eq!(
            rows.generation(&DEVICE, 1).unwrap().unwrap().state,
            GenerationState::Retained
        );
    }

    rows.apply(&[
        Effect::UpdateObjectState {
            id: victim.object_id,
            state: ObjectState::Deleted,
        },
        Effect::UpdateObjectState {
            id: other.object_id,
            state: ObjectState::Live,
        },
    ])
    .unwrap();
    let (_, lines) = crate::do_rows::capture_logs(|| {
        for _ in 0..10 {
            tasks::generation_gc_page(&mut rows, now).unwrap();
            if matches!(
                rows.generation(&DEVICE, 1).unwrap().unwrap().state,
                GenerationState::Deleting(_)
            ) {
                return;
            }
        }
        panic!("ready generation did not enter Deleting");
    });
    assert!(lines.is_empty(), "ready generations must not log a blocker");
}

fn payload_key(object: &PublishClaim) -> String {
    tasks::payload_key(ACCOUNT, &object.object_id)
}

/// Run one executor page with an injection at await number `inject_at`.
fn execute_with(rows: &SqlRows<Sqlite>, io: &FakeR2, now: u64) -> Vec<TokenOutcome> {
    futures_executor::block_on(tasks::execute_delete_page(io, rows, ACCOUNT, now))
        .unwrap()
        .1
}

/// How many awaits one executor page makes for the claimed object.
fn awaits_in_one_page() -> usize {
    let (rows, victim, now) = claimed_retired_object();
    let io = FakeR2::new(0, Box::new(|_| {}), Box::new(|_| None));
    io.objects.borrow_mut().insert(payload_key(&victim), 40);
    execute_with(&rows, &io, now);
    io.awaits.get()
}

#[test]
fn a_pin_set_at_any_executor_await_never_coexists_with_the_delete() {
    let total = awaits_in_one_page();
    assert!(total >= 4, "the executor made only {total} awaits");
    for inject_at in 1..=total {
        let (rows, victim, now) = claimed_retired_object();
        let pin_rows = RefCell::new(rows.fork());
        let guard_rows = rows.fork();
        let admitted = std::rc::Rc::new(Cell::new(false));
        let admitted_in_hook = std::rc::Rc::clone(&admitted);
        let io = FakeR2::new(
            inject_at,
            Box::new(move |_| {
                // The restore route: admission check, then the pin row.
                let mut pin_rows = pin_rows.borrow_mut();
                if tasks::pin_set_admission(&pin_rows, &DEVICE, 1).is_ok() {
                    pin_rows
                        .apply(&[Effect::InsertPin(PinRow {
                            pin_id: [0x5a; 16],
                            device: DEVICE,
                            rank: 1,
                            created_at: now,
                            expires_at: now + PAST_GRACE,
                        })])
                        .unwrap();
                    admitted_in_hook.set(true);
                }
            }),
            {
                let victim_key = payload_key(&victim);
                Box::new(move |key| {
                    (key == victim_key
                        && !guard_rows
                            .pins_on(&DEVICE, 1, None)
                            .unwrap()
                            .rows
                            .is_empty())
                    .then(|| "payload deleted while a pin covered its generation".to_owned())
                })
            },
        );
        io.objects.borrow_mut().insert(payload_key(&victim), 40);
        execute_with(&rows, &io, now);
        assert_eq!(
            io.violations.borrow().clone(),
            Vec::<String>::new(),
            "injection at await {inject_at}"
        );
        if admitted.get() {
            // Only once the delete has settled may a pin be admitted.
            assert_eq!(
                state_of(&rows, &victim),
                ObjectState::Deleted,
                "injection at await {inject_at}"
            );
        }
    }
}

#[test]
fn a_pin_refuses_an_in_flight_manifest_delete() {
    let mut rows = account_rows();
    let manifest = publish(&mut rows, 1, None, vec![], T0);
    rows.apply(&[Effect::InsertDelete(DeleteRow {
        object_id: manifest.object_id,
        scheduled_at: T0,
        token: DeleteToken {
            object_id: manifest.object_id,
            wire_b3: manifest.wire_b3,
            account_generation: 1,
            episode_seq: 1,
        },
    })])
    .unwrap();
    assert!(
        tasks::pin_set_admission(&rows, &DEVICE, 1).is_err(),
        "pins must fence manifest deletes as well as support objects"
    );
    rows.apply(&[Effect::InsertPin(PinRow {
        pin_id: [1; 16],
        device: DEVICE,
        rank: 1,
        created_at: T0,
        expires_at: T0 + PAST_GRACE,
    })])
    .unwrap();
    assert!(tasks::pin_renew_admission(&rows, &[1; 16], T0 + 1).is_err());
}

#[test]
fn a_session_root_attestation_at_any_executor_await_never_coexists_with_the_delete() {
    let session_ref = [0x5e; 16];
    let object_id = [0x77; 16];
    let setup = || {
        let mut rows = account_rows();
        let mut registers = rows.registers().unwrap();
        registers.used_bytes = 40;
        rows.apply(&[
            Effect::UpdateRegisters(registers),
            Effect::InsertObject(ObjectRow {
                object_id,
                object_type: engram_core::envelope::ObjectType::Chunk as u8,
                state: ObjectState::DeletePending,
                wire_len: 40,
                wire_b3: [0x77; 32],
                upload_seq: 1,
                refcount: 0,
                unreferenced_since: Some(T0),
                session_provenance: Some(SessionProvenance {
                    session_ref,
                    claim_seq: 1,
                    first_seq: 1,
                    last_seq: 1,
                    account_generation: 1,
                    key_epoch: 0,
                }),
                claim_expiry: Some(T0),
            }),
        ])
        .unwrap();
        let now = T0 + PAST_GRACE;
        tasks::delete_claim_page(&mut rows, now).unwrap();
        assert!(rows.delete_claim(&object_id).unwrap().is_some());
        (rows, now)
    };
    let key = tasks::payload_key(ACCOUNT, &object_id);
    let total = {
        let (rows, now) = setup();
        let io = FakeR2::new(0, Box::new(|_| {}), Box::new(|_| None));
        io.objects.borrow_mut().insert(key.clone(), 40);
        execute_with(&rows, &io, now);
        io.awaits.get()
    };
    for inject_at in 1..=total {
        let (rows, now) = setup();
        let attest_rows = RefCell::new(rows.fork());
        let guard_rows = rows.fork();
        let attested = std::rc::Rc::new(Cell::new(false));
        let attested_in_hook = std::rc::Rc::clone(&attested);
        let guarded_key = key.clone();
        let io = FakeR2::new(
            inject_at,
            Box::new(move |_| {
                // The SessionRootsAttest route's transaction.
                let mut attest_rows = attest_rows.borrow_mut();
                if let Ok(effects) = tasks::session_roots_attest_effects(
                    &*attest_rows,
                    &session_ref,
                    &DEVICE,
                    &[object_id],
                    0,
                ) {
                    attest_rows.apply(&effects).unwrap();
                    attested_in_hook.set(true);
                }
            }),
            Box::new(move |deleted| {
                (deleted == guarded_key && guard_rows.session_root_protected(&object_id).unwrap())
                    .then(|| "payload deleted while attested as a session root".to_owned())
            }),
        );
        io.objects.borrow_mut().insert(key.clone(), 40);
        execute_with(&rows, &io, now);
        assert_eq!(
            io.violations.borrow().clone(),
            Vec::<String>::new(),
            "injection at await {inject_at}"
        );
        assert!(
            !attested.get(),
            "attestation of a claimed or deleted root was admitted at await {inject_at}"
        );
    }
}

#[test]
fn an_index_child_attestation_at_any_executor_await_never_coexists_with_the_delete() {
    let session_ref = [0x5e; 16];
    let index_id = [0x78; 16];
    let setup = || {
        let (mut rows, victim, now) = claimed_retired_object();
        let provenance = SessionProvenance {
            session_ref,
            claim_seq: 1,
            first_seq: 1,
            last_seq: 1,
            account_generation: 1,
            key_epoch: 0,
        };
        // A foreign child is refused before the delete fence, which would hide
        // whether an in-flight delete blocks an otherwise valid attestation.
        let mut child = rows.object(&victim.object_id).unwrap().unwrap();
        child.session_provenance = Some(provenance.clone());
        rows.apply(&[
            Effect::InsertObject(child),
            Effect::InsertObject(ObjectRow {
                object_id: index_id,
                object_type: engram_core::envelope::ObjectType::Slab as u8,
                state: ObjectState::Live,
                wire_len: 40,
                wire_b3: [0x78; 32],
                upload_seq: 1,
                refcount: 0,
                unreferenced_since: None,
                claim_expiry: None,
                session_provenance: Some(provenance),
            }),
            Effect::UpsertIndexRegistration(IndexRegistration {
                index_id,
                declared_by: DEVICE,
                declared_at: T0,
                level: IndexLevel::Leaf,
                child_count: 1,
                set_digest: *blake3::hash(&victim.object_id).as_bytes(),
                finalized: true,
            }),
            Effect::InsertIndexChild {
                index_id,
                child: IndexChild {
                    child_id: victim.object_id,
                    kind: IndexChildKind::Slab,
                },
            },
        ])
        .unwrap();
        engram_core::cloud::rows::session_union_provenance_admission(
            &rows,
            &session_ref,
            &[index_id],
        )
        .unwrap();
        (rows, victim, now)
    };
    for inject_at in 1..=awaits_in_one_page() {
        let (rows, victim, now) = setup();
        let attest_rows = RefCell::new(rows.fork());
        let guard_rows = rows.fork();
        let refused = std::rc::Rc::new(Cell::new(false));
        let hook_refused = std::rc::Rc::clone(&refused);
        let key = payload_key(&victim);
        let guarded_key = key.clone();
        let child = victim.object_id;
        let io = FakeR2::new(
            inject_at,
            Box::new(move |_| {
                let mut page = attest_rows.borrow_mut();
                let result = engram_core::cloud::rows::session_settle(
                    &*page,
                    &session_ref,
                    &DEVICE,
                    &[index_id],
                    &[],
                    now,
                )
                .and_then(|(mut effects, _)| {
                    effects.extend(tasks::session_roots_attest_effects(
                        &*page,
                        &session_ref,
                        &DEVICE,
                        &[index_id],
                        0,
                    )?);
                    page.apply(&effects)
                });
                hook_refused.set(matches!(
                    result,
                    Err(RowsError::Conflict(ref code))
                        if code == "session_root_delete_claimed"
                            || code == "session_index_child_deleted"
                ));
            }),
            Box::new(move |deleted| {
                (deleted == guarded_key && guard_rows.session_root_protected(&child).unwrap())
                    .then(|| "payload deleted while reachable through a rooted index".into())
            }),
        );
        io.objects.borrow_mut().insert(key, 40);
        execute_with(&rows, &io, now);
        assert!(
            refused.get(),
            "index-child attestation admitted at await {inject_at}"
        );
        assert!(
            io.violations.borrow().is_empty(),
            "index child deleted while reachable at await {inject_at}"
        );
    }
}

#[test]
fn unsettled_head_hold_survives_expiry_and_protects_index_descendants() {
    let mut rows = account_rows();
    let session = [0x59; 16];
    let index = [0x5a; 16];
    let child = [0x5b; 16];
    for (seq, id) in [index, child].into_iter().enumerate() {
        let effects = session_claim(
            &rows,
            ObjectRow {
                object_id: id,
                object_type: engram_core::envelope::ObjectType::Slab as u8,
                state: ObjectState::Claimed,
                wire_len: 40,
                wire_b3: [id[0]; 32],
                upload_seq: 0,
                refcount: 0,
                unreferenced_since: None,
                claim_expiry: Some(T0 + 1),
                session_provenance: Some(SessionProvenance {
                    session_ref: session,
                    claim_seq: seq as u64 + 1,
                    first_seq: 1,
                    last_seq: 1,
                    account_generation: 1,
                    key_epoch: 0,
                }),
            },
            T0,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
    }
    rows.apply(&[
        Effect::UpsertIndexRegistration(IndexRegistration {
            index_id: index,
            declared_by: DEVICE,
            declared_at: T0,
            level: IndexLevel::Leaf,
            child_count: 1,
            set_digest: *blake3::hash(&child).as_bytes(),
            finalized: true,
        }),
        Effect::InsertIndexChild {
            index_id: index,
            child: IndexChild {
                child_id: child,
                kind: IndexChildKind::Slab,
            },
        },
    ])
    .unwrap();
    let effects =
        prepare_session_settle_hold(&rows, session, DEVICE, 1, [1; 32], &[index]).unwrap();
    rows.apply(&effects).unwrap();
    let now = T0 + PAST_GRACE;
    assert!(
        sweep_expired_session_claims(&rows, now)
            .unwrap()
            .unwrap_or_default()
            .iter()
            .all(|effect| !matches!(effect, Effect::UpdateObjectState { .. })),
        "a head hold must prevent claim expiry"
    );
    for id in [index, child] {
        assert!(rows.session_hold_protected(&id).unwrap());
        assert!(engram_core::cloud::reclamation::claim_delete(&rows, id, now).is_err());
    }
    let heads = session_settle_heads_needed(&rows, &session, &[index], now)
        .unwrap()
        .into_iter()
        .map(|binding| SessionSettleHead {
            binding,
            matched: true,
        })
        .collect::<Vec<_>>();
    let (mut effects, report) =
        session_settle(&rows, &session, &DEVICE, &[index], &heads, now).unwrap();
    assert!(report.refused.is_empty());
    effects.extend(clear_settled_session_hold(&rows, &session, &DEVICE, (1, [1; 32])).unwrap());
    rows.apply(&effects).unwrap();
    assert!(rows.session_root_protected(&child).unwrap());
    assert!(!rows.session_hold_protected(&child).unwrap());
}

#[test]
fn session_hold_adapters_protect_both_index_hops_until_atomic_settlement() {
    let mut sql = account_rows();
    let mut mem = MemRows::new();
    mem.set_request_time(T0);
    mem.apply(&[Effect::UpdateRegisters(sql.registers().unwrap())])
        .unwrap();
    let session = [0x6a; 16];
    let super_id = [0x6b; 16];
    let leaf = [0x6c; 16];
    let child = [0x6d; 16];
    for (seq, id) in [super_id, leaf, child].into_iter().enumerate() {
        let effects = session_claim(
            &sql,
            ObjectRow {
                object_id: id,
                object_type: engram_core::envelope::ObjectType::Slab as u8,
                state: ObjectState::Claimed,
                wire_len: 40,
                wire_b3: [id[0]; 32],
                upload_seq: 0,
                refcount: 0,
                unreferenced_since: None,
                claim_expiry: Some(T0 + 1),
                session_provenance: Some(SessionProvenance {
                    session_ref: session,
                    claim_seq: seq as u64 + 1,
                    first_seq: 1,
                    last_seq: 1,
                    account_generation: 1,
                    key_epoch: 0,
                }),
            },
            T0,
        )
        .unwrap();
        sql.apply(&effects).unwrap();
        mem.apply(&effects).unwrap();
    }
    for (index, level, member, kind) in [
        (leaf, IndexLevel::Leaf, child, IndexChildKind::Slab),
        (super_id, IndexLevel::Super, leaf, IndexChildKind::LeafIndex),
    ] {
        let effects = [
            Effect::UpsertIndexRegistration(IndexRegistration {
                index_id: index,
                declared_by: DEVICE,
                declared_at: T0,
                level,
                child_count: 1,
                set_digest: *blake3::hash(&member).as_bytes(),
                finalized: true,
            }),
            Effect::InsertIndexChild {
                index_id: index,
                child: IndexChild {
                    child_id: member,
                    kind,
                },
            },
        ];
        sql.apply(&effects).unwrap();
        mem.apply(&effects).unwrap();
    }
    let effects =
        prepare_session_settle_hold(&sql, session, DEVICE, 1, [1; 32], &[super_id]).unwrap();
    assert_eq!(
        effects,
        prepare_session_settle_hold(&mem, session, DEVICE, 1, [1; 32], &[super_id]).unwrap()
    );
    sql.apply(&effects).unwrap();
    mem.apply(&effects).unwrap();
    let now = T0 + PAST_GRACE;
    for id in [super_id, leaf, child] {
        assert!(sql.session_hold_protected(&id).unwrap());
        assert!(mem.session_hold_protected(&id).unwrap());
    }
    assert_eq!(sql.earliest_session_claim_expiry().unwrap(), Some(T0 + 1));
    assert_eq!(mem.earliest_session_claim_expiry().unwrap(), Some(T0 + 1));
    let effects = sweep_expired_session_claims(&sql, now).unwrap().unwrap();
    assert_eq!(
        sweep_expired_session_claims(&mem, now).unwrap(),
        Some(effects.clone())
    );
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::UpdateObjectState { .. })),
        "a bounded held page advances only expiry progress"
    );
    let heads = session_settle_heads_needed(&sql, &session, &[super_id], now)
        .unwrap()
        .into_iter()
        .map(|binding| SessionSettleHead {
            binding,
            matched: true,
        })
        .collect::<Vec<_>>();
    let (mut effects, report) =
        session_settle(&sql, &session, &DEVICE, &[super_id], &heads, now).unwrap();
    assert_eq!(
        (effects.clone(), report.clone()),
        session_settle(&mem, &session, &DEVICE, &[super_id], &heads, now).unwrap()
    );
    assert!(report.refused.is_empty());
    effects.extend(clear_settled_session_hold(&sql, &session, &DEVICE, (1, [1; 32])).unwrap());
    sql.apply(&effects).unwrap();
    mem.apply(&effects).unwrap();
    for id in [super_id, leaf, child] {
        assert!(!sql.session_hold_protected(&id).unwrap());
        assert!(!mem.session_hold_protected(&id).unwrap());
        assert!(sql.session_root_protected(&id).unwrap());
        assert!(mem.session_root_protected(&id).unwrap());
    }
}

fn held_closure_fixture(
    leaves: usize,
) -> (SqlRows<Sqlite>, Arc<Sqlite>, ObjectId, ObjectId, ObjectId) {
    let backend = Arc::new(Sqlite::new());
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::clone(&backend),
        RequestCounters::new(Arc::new(InstanceGauge::new("held-closure-work".into()))),
    ))
    .with_request_time(T0);
    rows.prepare_publish_schema().unwrap();
    let root = [0x7e; 16];
    let session = [0x7f; 16];
    let id = |prefix: u8, n: usize| {
        let mut id = [prefix; 16];
        id[8..].copy_from_slice(&(n as u64).to_be_bytes());
        id
    };
    let mut root_hash = blake3::Hasher::new();
    let mut effects = Vec::new();
    for n in 0..leaves {
        let leaf = id(0x6e, n);
        root_hash.update(&leaf);
        let mut hash = blake3::Hasher::new();
        for c in 0..256 {
            let child = id(0x5e, n * 256 + c);
            hash.update(&child);
            effects.push(Effect::InsertIndexChild {
                index_id: leaf,
                child: IndexChild {
                    child_id: child,
                    kind: IndexChildKind::Slab,
                },
            });
        }
        effects.push(Effect::UpsertIndexRegistration(IndexRegistration {
            index_id: leaf,
            declared_by: DEVICE,
            declared_at: T0,
            level: IndexLevel::Leaf,
            child_count: 256,
            set_digest: *hash.finalize().as_bytes(),
            finalized: true,
        }));
        effects.push(Effect::InsertIndexChild {
            index_id: root,
            child: IndexChild {
                child_id: leaf,
                kind: IndexChildKind::LeafIndex,
            },
        });
    }
    // Register the root index first, so the index membership tables exist
    // before the child rows are inserted. Every registration and member row
    // stays within the real limits: at most 448 children per index, two
    // levels (a super index over leaf indexes).
    rows.apply(&[Effect::UpsertIndexRegistration(IndexRegistration {
        index_id: root,
        declared_by: DEVICE,
        declared_at: T0,
        level: IndexLevel::Super,
        child_count: leaves as u64,
        set_digest: *root_hash.finalize().as_bytes(),
        finalized: true,
    })])
    .unwrap();
    rows.apply(&effects).unwrap();
    rows.counting().exec_direct("INSERT INTO v2_objects(object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since,session_provenance,claim_expiry) SELECT child_id,1,1,1,zeroblob(32),0,0,NULL,NULL,NULL FROM v2_index_members", &[]).unwrap();
    let held = id(0x5e, 0);
    let unheld = [0x4e; 16];
    let mut object = ObjectRow {
        object_id: root,
        object_type: engram_core::envelope::ObjectType::Slab as u8,
        state: ObjectState::Claimed,
        wire_len: 1,
        wire_b3: [0; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: None,
        session_provenance: Some(SessionProvenance {
            session_ref: session,
            claim_seq: 1,
            first_seq: 1,
            last_seq: 1,
            account_generation: 1,
            key_epoch: 0,
        }),
        claim_expiry: Some(T0 + 1),
    };
    rows.apply(&[Effect::InsertObject(object.clone())]).unwrap();
    object.object_id = unheld;
    object.claim_expiry = Some(T0);
    rows.apply(&[
        Effect::InsertObject(object),
        Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: session,
            holder: DEVICE,
            committed: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 1,
                blob_b3: [1; 32],
                roots: vec![root],
            }),
            provisional: None,
        }),
    ])
    .unwrap();
    (rows, backend, root, held, unheld)
}

#[test]
fn session_hold_lookup_work_is_bounded_by_candidate_not_held_closure() {
    use std::sync::atomic::Ordering;
    for leaves in [1, 256] {
        let (rows, backend, root, held, unheld) = held_closure_fixture(leaves);
        for (id, expected) in [(root, true), (held, true), (unheld, false)] {
            let before = backend.query_vm_steps.load(Ordering::Relaxed);
            let scans = backend.query_fullscan_steps.load(Ordering::Relaxed);
            let reads = rows.counting().counters().snapshot().rows_read;
            assert_eq!(rows.session_hold_protected(&id).unwrap(), expected);
            let work = backend.query_vm_steps.load(Ordering::Relaxed) - before;
            let scans = backend.query_fullscan_steps.load(Ordering::Relaxed) - scans;
            let reads = rows.counting().counters().snapshot().rows_read - reads;
            eprintln!("held lookup: leaves={leaves}, held={expected}, vm_steps={work}, fullscan_steps={scans}, returned_rows={reads}");
            assert!(work > 0 && work < 500, "held-object lookup must be keyed: leaves={leaves}, vm_steps={work}, fullscan_steps={scans}, returned_rows={reads}");
            assert!(scans < 10 && reads <= 1, "held-object lookup scanned unrelated held rows: leaves={leaves}, fullscan_steps={scans}, returned_rows={reads}");
        }
        let before = backend.query_vm_steps.load(Ordering::Relaxed);
        assert_eq!(rows.earliest_session_claim_expiry().unwrap(), Some(T0));
        assert_eq!(rows.expired_session_claims(T0).unwrap().rows, vec![unheld]);
        let work = backend.query_vm_steps.load(Ordering::Relaxed) - before;
        eprintln!("held expiry probes: leaves={leaves}, vm_steps={work}");
        assert!(
            work > 0 && work < 1000,
            "expiry checks must not enumerate the held closure: leaves={leaves}, vm_steps={work}"
        );
    }
}

#[test]
fn generation_delete_claim_admission_is_joined_and_matches_memory() {
    use std::sync::atomic::Ordering;
    let backend = Arc::new(Sqlite::new());
    let mut sql = SqlRows::new(CountingSql::new(
        Arc::clone(&backend),
        RequestCounters::new(Arc::new(InstanceGauge::new(
            "generation-delete-probe".into(),
        ))),
    ));
    sql.prepare_publish_schema().unwrap();
    let mut mem = MemRows::new();
    let manifest = [0x6a; 16];
    let generation = Effect::InsertGeneration(GenerationRow {
        device: DEVICE,
        rank: 1,
        manifest_id: manifest,
        commit_hash: [0; 32],
        parent_manifest_id: None,
        published_at: T0,
        key_epoch: 0,
        state: GenerationState::Retained,
        retire_after: None,
    });
    sql.apply(std::slice::from_ref(&generation)).unwrap();
    mem.apply(&[generation]).unwrap();
    let mut last = [0; 16];
    let mut effects = Vec::new();
    for n in 0..65_536u64 {
        last[8..].copy_from_slice(&n.to_be_bytes());
        effects.push(Effect::InsertSupport(SupportRow {
            device: DEVICE,
            rank: 1,
            object_id: last,
            active_entries: 0,
        }));
    }
    sql.apply(&effects).unwrap();
    mem.apply(&effects).unwrap();
    let unrelated = Effect::InsertDelete(DeleteRow {
        object_id: [0x6b; 16],
        scheduled_at: T0,
        token: DeleteToken {
            object_id: [0x6b; 16],
            wire_b3: [0; 32],
            account_generation: 1,
            episode_seq: 1,
        },
    });
    sql.apply(std::slice::from_ref(&unrelated)).unwrap();
    mem.apply(&[unrelated]).unwrap();
    let before = backend.query_vm_steps.load(Ordering::Relaxed);
    assert!(!sql.generation_has_delete_claim(&DEVICE, 1).unwrap());
    assert_eq!(
        sql.generation_has_delete_claim(&DEVICE, 1).unwrap(),
        mem.generation_has_delete_claim(&DEVICE, 1).unwrap()
    );
    let work = backend.query_vm_steps.load(Ordering::Relaxed) - before;
    eprintln!(
        "generation admission: supported_objects=65536, unrelated_deletes=1, vm_steps={work}"
    );
    assert!(
        work > 0 && work < 200,
        "generation admission must not read each supported object: vm_steps={work}"
    );
    for id in [last, manifest, [0x6b; 16]] {
        let effect = Effect::InsertDelete(DeleteRow {
            object_id: id,
            scheduled_at: T0,
            token: DeleteToken {
                object_id: id,
                wire_b3: [0; 32],
                account_generation: 1,
                episode_seq: 1,
            },
        });
        sql.apply(std::slice::from_ref(&effect)).unwrap();
        mem.apply(&[effect]).unwrap();
        let expected = id != [0x6b; 16];
        assert_eq!(
            sql.generation_has_delete_claim(&DEVICE, 1).unwrap(),
            expected,
            "joined generation probe must match supported-object and manifest delete claims"
        );
        assert_eq!(
            mem.generation_has_delete_claim(&DEVICE, 1).unwrap(),
            expected
        );
        sql.apply(&[Effect::RemoveDelete(id)]).unwrap();
        mem.apply(&[Effect::RemoveDelete(id)]).unwrap();
    }
}

fn session_live_object(id: ObjectId, session: SessionRef) -> ObjectRow {
    ObjectRow {
        object_id: id,
        object_type: engram_core::envelope::ObjectType::Slab as u8,
        state: ObjectState::Live,
        wire_len: 40,
        wire_b3: [id[0]; 32],
        upload_seq: 1,
        refcount: 0,
        unreferenced_since: Some(T0),
        claim_expiry: Some(T0),
        session_provenance: Some(SessionProvenance {
            session_ref: session,
            claim_seq: 1,
            first_seq: 1,
            last_seq: 1,
            account_generation: 1,
            key_epoch: 0,
        }),
    }
}

#[test]
fn stale_attestation_cannot_release_a_later_committed_head() {
    let mut rows = account_rows();
    let session = [0x71; 16];
    let old = [0x72; 16];
    let current = [0x73; 16];
    rows.apply(&[
        Effect::InsertObject(session_live_object(old, session)),
        Effect::InsertObject(session_live_object(current, session)),
    ])
    .unwrap();
    rows.apply(&tasks::session_roots_attest_effects(&rows, &session, &DEVICE, &[old], 1).unwrap())
        .unwrap();
    rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
        session_ref: session,
        holder: DEVICE,
        committed: Some(SessionHoldToken {
            candidate_generation: 1,
            seq: 2,
            blob_b3: [2; 32],
            roots: vec![current],
        }),
        provisional: None,
    })])
    .unwrap();
    let (mut effects, report) =
        session_settle(&rows, &session, &DEVICE, &[current], &[], T0).unwrap();
    assert!(report.refused.is_empty());
    effects.extend(clear_settled_session_hold(&rows, &session, &DEVICE, (2, [2; 32])).unwrap());
    rows.apply(&effects).unwrap();
    assert!(
        matches!(tasks::session_roots_attest_effects(&rows,&session,&DEVICE,&[old],1), Err(RowsError::Conflict(code)) if code == "session_attestation_stale"),
        "committed head sequence must fence stale attestation before a new attestation arrives"
    );
    rows.apply(
        &tasks::session_roots_attest_effects(&rows, &session, &DEVICE, &[current], 2).unwrap(),
    )
    .unwrap();
    assert!(
        matches!(tasks::session_roots_attest_effects(&rows,&session,&DEVICE,&[old],1), Err(RowsError::Conflict(code)) if code == "session_attestation_stale"),
        "stale attestation must not replace newer roots"
    );
    assert!(rows.session_root_protected(&current).unwrap());
    assert!(!rows.session_root_protected(&old).unwrap());
}

#[test]
fn mixed_provenance_attestation_refuses_without_replacing_previous_roots() {
    let mut rows = account_rows();
    let session = [0x74; 16];
    let old = [0x75; 16];
    let current = [0x76; 16];
    let foreign = [0x77; 16];
    let mut publication = session_live_object(foreign, session);
    publication.session_provenance = None;
    rows.apply(&[
        Effect::InsertObject(session_live_object(old, session)),
        Effect::InsertObject(session_live_object(current, session)),
        Effect::InsertObject(publication),
    ])
    .unwrap();
    rows.apply(&tasks::session_roots_attest_effects(&rows, &session, &DEVICE, &[old], 1).unwrap())
        .unwrap();
    assert_eq!(
        tasks::session_roots_attest_effects(&rows, &session, &DEVICE, &[current, foreign], 2),
        Err(RowsError::SessionUnionForeignObject { object_id: foreign }),
        "publish-owned union ids must refuse attestation"
    );
    assert_eq!(
        rows.session_roots(&session, &DEVICE)
            .unwrap()
            .unwrap()
            .roots,
        vec![old]
    );
    assert!(!rows.session_root_protected(&foreign).unwrap());
}

#[test]
fn superseded_index_delivery_with_deleted_child_is_terminal_not_retried() {
    let mut rows = account_rows();
    let session = [0x78; 16];
    let index = [0x79; 16];
    let child = [0x7a; 16];
    let mut dead = session_live_object(child, session);
    dead.state = ObjectState::Deleted;
    rows.apply(&[
        Effect::InsertObject(session_live_object(index, session)),
        Effect::InsertObject(dead),
        Effect::UpsertIndexRegistration(IndexRegistration {
            index_id: index,
            declared_by: DEVICE,
            declared_at: T0,
            level: IndexLevel::Leaf,
            child_count: 1,
            set_digest: *blake3::hash(&child).as_bytes(),
            finalized: true,
        }),
        Effect::InsertIndexChild {
            index_id: index,
            child: IndexChild {
                child_id: child,
                kind: IndexChildKind::Slab,
            },
        },
    ])
    .unwrap();
    assert!(session_settle_heads_needed(&rows, &session, &[index], T0)
        .unwrap()
        .is_empty());
    let (effects, report) = session_settle(&rows, &session, &DEVICE, &[index], &[], T0)
        .expect("superseded deletion must be a terminal report, not a transient delivery error");
    assert_eq!(
        report.refused,
        vec![SessionSettleRefusal {
            object_id: index,
            code: "claim_expired".into()
        }]
    );
    rows.apply(&effects).unwrap();
    assert!(!rows.session_root_protected(&index).unwrap());
}

/// The routes' admission checks refuse a pin or a session-root attestation
/// on an object that carries a delete claim, so the injections above are
/// stopped before the executor's own re-validation ever matters. That
/// re-validation, run immediately before the R2 delete, is what stops the
/// delete when a protection reaches the rows by any other path. Here the
/// protection rows are written directly while the delete-intent PUT is in
/// flight: the token must be voided and the payload never deleted.
#[test]
fn a_protection_written_during_the_intent_put_stops_the_delete() {
    for protection in ["pin", "session root"] {
        let (rows, victim, now) = claimed_retired_object();
        let protect_rows = RefCell::new(rows.fork());
        let object_id = victim.object_id;
        let io = FakeR2::new(
            1,
            Box::new(move |label| {
                assert_eq!(label, "put");
                let effect = if protection == "pin" {
                    Effect::InsertPin(PinRow {
                        pin_id: [0x5b; 16],
                        device: DEVICE,
                        rank: 1,
                        created_at: now,
                        expires_at: now + PAST_GRACE,
                    })
                } else {
                    Effect::InsertSessionRoot {
                        session_ref: [0x5f; 16],
                        device: DEVICE,
                        object_id,
                    }
                };
                protect_rows.borrow_mut().apply(&[effect]).unwrap();
            }),
            Box::new(|_| None),
        );
        io.objects.borrow_mut().insert(payload_key(&victim), 40);
        let outcomes = execute_with(&rows, &io, now);
        assert!(
            matches!(outcomes.as_slice(), [TokenOutcome::Voided(_)]),
            "{protection}: the token must be voided before the delete, got {outcomes:?}"
        );
        assert!(
            !io.deletes.borrow().contains(&payload_key(&victim)),
            "{protection}: the payload was deleted under a protection"
        );
        assert!(
            io.objects.borrow().contains_key(&payload_key(&victim)),
            "{protection}: the payload is still in R2"
        );
        assert_eq!(state_of(&rows, &victim), ObjectState::DeletePending);
    }
}

#[test]
fn a_late_payload_is_deleted_again_only_after_revalidation() {
    let (rows, victim, now) = claimed_retired_object();
    let reseed_rows = RefCell::new(rows.fork());
    // Await 3 is the head after the first delete (put, delete, exists).
    let io = FakeR2::new(
        3,
        Box::new(move |label| {
            assert_eq!(label, "exists");
            // A reseed during the head: the token's episode is now stale.
            let mut reseed_rows = reseed_rows.borrow_mut();
            let mut registers = reseed_rows.registers().unwrap();
            registers.account_generation += 1;
            reseed_rows
                .apply(&[Effect::UpdateRegisters(registers)])
                .unwrap();
        }),
        Box::new(|_| None),
    );
    io.objects.borrow_mut().insert(payload_key(&victim), 40);
    io.late_landing.set(true);
    let outcomes = execute_with(&rows, &io, now);
    assert!(
        matches!(outcomes.as_slice(), [TokenOutcome::Voided(_)]),
        "{outcomes:?}"
    );
    assert_eq!(
        io.deletes
            .borrow()
            .iter()
            .filter(|key| **key == payload_key(&victim))
            .count(),
        1,
        "no second delete under a token that failed re-validation"
    );
    assert!(rows.delete_claim(&victim.object_id).unwrap().is_none());
}

#[test]
fn delete_confirm_reads_registers_after_the_r2_awaits() {
    let (rows, victim, now) = claimed_retired_object();
    let before = rows.registers().unwrap().used_bytes;
    let reserve_rows = RefCell::new(rows.fork());
    // Await 2 is the payload delete: a reservation lands meanwhile.
    let io = FakeR2::new(
        2,
        Box::new(move |label| {
            assert_eq!(label, "delete");
            let mut reserve_rows = reserve_rows.borrow_mut();
            let mut registers = reserve_rows.registers().unwrap();
            registers.used_bytes += 1_000;
            registers.delete_episode_seq += 5;
            reserve_rows
                .apply(&[Effect::UpdateRegisters(registers)])
                .unwrap();
        }),
        Box::new(|_| None),
    );
    io.objects.borrow_mut().insert(payload_key(&victim), 40);
    let episode_before = rows.registers().unwrap().delete_episode_seq;
    assert_eq!(execute_with(&rows, &io, now), vec![TokenOutcome::Deleted]);
    let after = rows.registers().unwrap();
    assert_eq!(after.used_bytes, before + 1_000 - victim.wire_len);
    assert_eq!(after.delete_episode_seq, episode_before + 5);
}

#[test]
fn a_pin_past_the_first_object_generations_page_blocks_the_claim() {
    let mut rows = account_rows();
    let object_id = [0x99; 16];
    let first_device = [0xa0; 16];
    let second_device = [0xb0; 16];
    let mut effects = vec![Effect::InsertObject(ObjectRow {
        object_id,
        object_type: engram_core::envelope::ObjectType::Chunk as u8,
        state: ObjectState::Live,
        wire_len: 10,
        wire_b3: [0x99; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: Some(T0),
        session_provenance: None,
        claim_expiry: None,
    })];
    // 250 generations on one device and 60 on another: the first 256-row
    // page ends inside the second device's ranks.
    for (device, ranks) in [(first_device, 1..=250u64), (second_device, 1..=60u64)] {
        for rank in ranks {
            let mut manifest_id = device;
            manifest_id[14] = (rank >> 8) as u8;
            manifest_id[15] = rank as u8;
            effects.push(Effect::InsertGeneration(GenerationRow {
                device,
                rank,
                manifest_id,
                commit_hash: [0; 32],
                parent_manifest_id: None,
                published_at: T0,
                key_epoch: 0,
                state: GenerationState::Retained,
                retire_after: None,
            }));
            effects.push(Effect::InsertSupport(SupportRow {
                device,
                rank,
                object_id,
                active_entries: 0,
            }));
        }
    }
    effects.push(Effect::InsertPin(PinRow {
        pin_id: [0x31; 16],
        device: second_device,
        rank: 30,
        created_at: T0,
        expires_at: T0 + 10 * PAST_GRACE,
    }));
    rows.apply(&effects).unwrap();
    assert_eq!(
        engram_core::cloud::reclamation::claim_delete(&rows, object_id, T0 + PAST_GRACE),
        Err(RowsError::Conflict("object_generation_pinned".into()))
    );
}

#[test]
fn a_failed_commit_is_not_reported_as_success() {
    assert_eq!(tasks::transaction_outcome(Ok(()), Some(Ok(7))), Ok(7));
    assert!(tasks::transaction_outcome(Err("commit failed".into()), Some(Ok(7))).is_err());
    assert_eq!(
        tasks::transaction_outcome::<u8>(
            Err("rolled back".into()),
            Some(Err(RowsError::Conflict("x".into())))
        ),
        Err(RowsError::Conflict("x".into()))
    );
}

#[test]
fn a_pin_renew_at_any_executor_await_is_refused_while_the_delete_runs() {
    let total = awaits_in_one_page();
    for inject_at in 1..=total {
        for leftover_expired in [true, false] {
            let (rows, victim, now) = claimed_retired_object();
            let renew_rows = RefCell::new(rows.fork());
            let renewed = std::rc::Rc::new(Cell::new(false));
            let renewed_in_hook = std::rc::Rc::clone(&renewed);
            let io = FakeR2::new(
                inject_at,
                Box::new(move |_| {
                    let mut renew_rows = renew_rows.borrow_mut();
                    // A pin row for the generation that some earlier path left
                    // behind: expired, or (bypassing PinSet) still live.
                    let pin = PinRow {
                        pin_id: [0x6b; 16],
                        device: DEVICE,
                        rank: 1,
                        created_at: now - 10,
                        expires_at: if leftover_expired {
                            now - 1
                        } else {
                            now + 1_000
                        },
                    };
                    renew_rows.apply(&[Effect::InsertPin(pin.clone())]).unwrap();
                    // The PinRenew route: admission, then the extended pin.
                    if tasks::pin_renew_admission(&renew_rows, &pin.pin_id, now).is_ok() {
                        renew_rows
                            .apply(&[Effect::InsertPin(PinRow {
                                expires_at: now + PAST_GRACE,
                                ..pin
                            })])
                            .unwrap();
                        renewed_in_hook.set(true);
                    }
                }),
                Box::new(|_| None),
            );
            io.objects.borrow_mut().insert(payload_key(&victim), 40);
            execute_with(&rows, &io, now);
            let deleted = state_of(&rows, &victim) == ObjectState::Deleted;
            assert!(
                !renewed.get() || deleted && inject_at == total,
                "renew admitted while the delete was live (await {inject_at}, expired leftover {leftover_expired})"
            );
        }
    }
}

#[test]
fn a_wrong_refund_marker_only_over_charges_and_never_advances_deletion() {
    // The backfill marks existing DeletePending rows whose
    // unreferenced_since >= claim_expiry as refunded. A committed upload that
    // was materialized after its reservation expiry matches that too, and
    // is still charged: this is the wrong mark.
    let mut rows = account_rows();
    let wrongly_marked = [0x88; 16];
    let unmarked = [0x89; 16];
    let row = |object_id: [u8; 16]| ObjectRow {
        object_id,
        object_type: engram_core::envelope::ObjectType::Chunk as u8,
        state: ObjectState::DeletePending,
        wire_len: 25,
        wire_b3: [object_id[0]; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: Some(T0 + 5),
        session_provenance: None,
        claim_expiry: if object_id == wrongly_marked {
            Some(T0)
        } else {
            Some(T0 + 10)
        },
    };
    let mut registers = rows.registers().unwrap();
    registers.used_bytes = 50; // both are charged
    rows.apply(&[
        Effect::UpdateRegisters(registers),
        Effect::InsertObject(row(wrongly_marked)),
        Effect::InsertObject(row(unmarked)),
    ])
    .unwrap();
    // A legacy account first runs the one-time backfill on a fresh object
    // instance. Clear the instance-local flag recording completed schema
    // preparation, as well as the persisted marker, to simulate that restart.
    rows.counting()
        .exec_direct("DELETE FROM v2_reclamation_meta", &[])
        .unwrap();
    rows = rows.with_schema_state(Arc::new(std::sync::atomic::AtomicBool::new(false)));
    rows.prepare_publish_schema().unwrap();
    assert!(rows.object_refunded(&wrongly_marked).unwrap());
    assert!(!rows.object_refunded(&unmarked).unwrap());
    // The backfill writes only markers and totals: the object rows, and so
    // every claim input, are untouched.
    assert_eq!(
        rows.object(&wrongly_marked).unwrap().unwrap(),
        row(wrongly_marked)
    );

    // Claim eligibility ignores the marker: both refused inside grace and
    // both admitted at the same instant after it.
    let inside = T0 + 5 + RECLAMATION_GRACE_MS - 1;
    for id in [wrongly_marked, unmarked] {
        assert_eq!(
            engram_core::cloud::reclamation::claim_delete(&rows, id, inside),
            Err(RowsError::Conflict("delete_grace_not_elapsed".into()))
        );
    }
    let past = T0 + 5 + RECLAMATION_GRACE_MS;
    for id in [wrongly_marked, unmarked] {
        let effects = engram_core::cloud::reclamation::claim_delete(&rows, id, past).unwrap();
        rows.apply(&effects).unwrap();
    }
    // Confirm: the unmarked row is subtracted, the wrongly marked one is not,
    // so the account stays over-charged by exactly its bytes.
    for id in [wrongly_marked, unmarked] {
        let token = rows.delete_claim(&id).unwrap().unwrap().token;
        assert_eq!(
            tasks::delete_execute_decision(&rows, &token, past + 200_000),
            ExecuteDecision::Delete
        );
        assert!(tasks::delete_execute_confirm(&mut rows, &token, past + 200_000).unwrap());
    }
    assert_eq!(rows.registers().unwrap().used_bytes, 25);
}

// ------------------------------------------------------------ pin sweep

const DAY: u64 = 24 * 60 * 60 * 1000;

/// What the `/restore` route does for `pin_set` and `pin_renew`: write the
/// pin row and arm the expired-pin sweep for its expiry.
fn set_pin(rows: &mut SqlRows<Sqlite>, id: u8, rank: u64, expires_at: u64) {
    rows.apply(&[Effect::InsertPin(PinRow {
        pin_id: [id; 16],
        device: DEVICE,
        rank,
        created_at: T0,
        expires_at,
    })])
    .unwrap();
    tasks::arm_pin_sweep(rows, expires_at).unwrap();
}

fn pin_ids(rows: &SqlRows<Sqlite>) -> Vec<u8> {
    [0x11u8, 0x12, 0x13]
        .into_iter()
        .filter(|id| rows.pin(&[*id; 16]).unwrap().is_some())
        .collect()
}

#[test]
fn pin_sweep_removes_only_expired_pins_and_rearms_for_the_next_expiry() {
    let mut rows = account_rows();
    let short = T0 + 1_000;
    let live = T0 + 10 * DAY;
    let renewed = T0 + 5 * DAY;
    set_pin(&mut rows, 0x11, 1, short);
    set_pin(&mut rows, 0x12, 1, live);
    set_pin(&mut rows, 0x13, 1, short);
    // Renewed while still live: admitted, and its row now lapses later.
    tasks::pin_renew_admission(&rows, &[0x13; 16], short - 1).unwrap();
    set_pin(&mut rows, 0x13, 1, renewed);
    assert_eq!(tasks::pin_sweep_deadline(&rows).unwrap(), Some(short));

    // One millisecond before expiry nothing is swept.
    assert!(!tasks::pin_sweep_due(&rows, short - 1).unwrap());
    let early = tasks::pin_sweep_page(&mut rows, short - 1).unwrap();
    assert_eq!(early.changed, 0);
    assert_eq!(pin_ids(&rows), vec![0x11, 0x12, 0x13]);
    assert_eq!(tasks::pin_sweep_deadline(&rows).unwrap(), Some(short));

    // Expired but not yet swept: counted, and renewing it is still refused.
    assert_eq!(tasks::expired_unswept_pins(&rows, short).unwrap(), 1);
    assert_eq!(
        tasks::pin_renew_admission(&rows, &[0x11; 16], short),
        Err(RowsError::Conflict("pin_expired_renew_refused".into()))
    );

    // At expiry the lapsed pin goes; the live and the renewed pin stay, and
    // the sweep re-arms for the renewed pin's expiry.
    assert!(tasks::pin_sweep_due(&rows, short).unwrap());
    let swept = tasks::pin_sweep_page(&mut rows, short).unwrap();
    assert_eq!(swept.changed, 1);
    assert_eq!(pin_ids(&rows), vec![0x12, 0x13]);
    assert_eq!(tasks::pin_sweep_deadline(&rows).unwrap(), Some(renewed));
    assert_eq!(tasks::expired_unswept_pins(&rows, short).unwrap(), 0);
    assert_eq!(
        tasks::pin_renew_admission(&rows, &[0x11; 16], short),
        Err(RowsError::NotFound("pin".into())),
        "a swept pin can never be renewed back to life"
    );

    tasks::pin_sweep_page(&mut rows, renewed).unwrap();
    assert_eq!(pin_ids(&rows), vec![0x12]);
    assert_eq!(tasks::pin_sweep_deadline(&rows).unwrap(), Some(live));
    tasks::pin_sweep_page(&mut rows, live).unwrap();
    assert!(pin_ids(&rows).is_empty());
    assert_eq!(tasks::pin_sweep_deadline(&rows).unwrap(), None);
}

#[test]
fn pin_sweep_pages_a_large_backlog_and_rearms_immediately_while_it_lasts() {
    let mut rows = account_rows();
    let expiry = T0 + 1_000;
    let mut effects = Vec::new();
    for index in 0..300u16 {
        let mut pin_id = [0x40; 16];
        pin_id[0..2].copy_from_slice(&index.to_be_bytes());
        effects.push(Effect::InsertPin(PinRow {
            pin_id,
            device: DEVICE,
            rank: 1,
            created_at: T0,
            expires_at: expiry,
        }));
    }
    rows.apply(&effects).unwrap();
    tasks::arm_pin_sweep(&rows, expiry).unwrap();
    let now = expiry + 5;
    let first = tasks::pin_sweep_page(&mut rows, now).unwrap();
    assert_eq!(first.changed, 256, "one page is at most 256 rows");
    assert!(!first.complete);
    assert_eq!(tasks::expired_unswept_pins(&rows, now).unwrap(), 44);
    assert_eq!(
        tasks::pin_sweep_deadline(&rows).unwrap(),
        Some(now),
        "the rest of the backlog is due at once"
    );
    let second = tasks::pin_sweep_page(&mut rows, now).unwrap();
    assert_eq!(second.changed, 44);
    assert!(second.complete);
    assert_eq!(tasks::pin_sweep_deadline(&rows).unwrap(), None);
}

/// Generation 1 holds `victim` alone; retention 1 quarantines it at `T0`, so
/// `victim` is unreferenced from `T0`. A restore pin on generation 1 is set
/// afterwards and lapses at `pin_expiry`, never released.
fn quarantined_generation_with_lapsing_pin(pin_expiry: u64) -> (SqlRows<Sqlite>, PublishClaim) {
    let mut rows = account_rows();
    let entry = [0xf5; 16];
    let captured = PublicationDisposition::Captured;
    let victim = chunk(0x75, 1, 40);
    let first = publish(
        &mut rows,
        1,
        None,
        vec![(entry, captured.clone(), vec![victim.clone()])],
        T0,
    );
    publish(
        &mut rows,
        2,
        Some(first.object_id),
        vec![(entry, captured, vec![chunk(0x75, 2, 40)])],
        T0,
    );
    set_retention(&mut rows, 1, T0);
    drive(&mut rows, T0);
    assert!(matches!(
        entry_state(&rows, 1, entry),
        EntryState::Quarantined(_)
    ));
    set_pin(&mut rows, 0x11, 1, pin_expiry);
    (rows, victim)
}

#[test]
fn an_expired_pin_does_not_extend_protection_even_before_its_sweep() {
    let (mut rows, victim) = quarantined_generation_with_lapsing_pin(T0 + DAY);
    let now = T0 + PAST_GRACE;
    // Protection expires on the server clock, not on the cleanup schedule.
    // Keeping the expired evidence row must not extend the object's grace.
    drive(&mut rows, now);
    assert_eq!(state_of(&rows, &victim), ObjectState::Deleted);
    assert!(rows.delete_claim(&victim.object_id).unwrap().is_none());
    // Generation metadata cleanup still waits for removal of pin evidence;
    // that bookkeeping does not extend protection of the expired object.
    assert!(rows.generation(&DEVICE, 1).unwrap().is_some());

    // The later sweep removes only expired evidence; retrying the scheduler
    // must neither recreate the generation nor shorten another object's grace.
    assert!(tasks::pin_sweep_due(&rows, now).unwrap());
    tasks::pin_sweep_page(&mut rows, now).unwrap();
    assert!(rows.pin(&[0x11; 16]).unwrap().is_none());
    drive(&mut rows, now);
    assert_eq!(state_of(&rows, &victim), ObjectState::Deleted);
    assert!(rows.generation(&DEVICE, 1).unwrap().is_none());
}

#[test]
fn a_still_live_pin_at_the_delete_recheck_keeps_the_object() {
    let now = T0 + PAST_GRACE;
    let (mut rows, victim) = quarantined_generation_with_lapsing_pin(now + 1);
    drive(&mut rows, now);
    assert_eq!(state_of(&rows, &victim), ObjectState::Live);
    assert!(rows.delete_claim(&victim.object_id).unwrap().is_none());
    assert!(rows.generation(&DEVICE, 1).unwrap().is_some());
}

#[test]
fn sweeping_a_lapsed_pin_does_not_shorten_the_grace_window() {
    let pin_expiry = T0 + DAY;
    let (mut rows, victim) = quarantined_generation_with_lapsing_pin(pin_expiry);
    tasks::pin_sweep_page(&mut rows, pin_expiry).unwrap();
    assert!(rows.pin(&[0x11; 16]).unwrap().is_none());
    drive(&mut rows, pin_expiry);
    assert_eq!(state_of(&rows, &victim), ObjectState::Live);
    assert!(rows.delete_claim(&victim.object_id).unwrap().is_none());

    drive(&mut rows, T0 + PAST_GRACE);
    assert_eq!(state_of(&rows, &victim), ObjectState::Deleted);
}

#[test]
fn demotion_skipped_generations_consume_a_page_budget() {
    let mut rows = account_rows();
    rows.apply(&[
        Effect::UpdateRegisters(Registers {
            retention_keep_generations: 1,
            ..rows.registers().unwrap()
        }),
        Effect::SetTask(TaskRow {
            kind: TaskKind::Demotion,
            cursor: None,
            deadline: T0,
        }),
    ])
    .unwrap();
    for rank in 0..128 {
        rows.counting().exec_direct("INSERT INTO v2_generations(device,rank,manifest_id,commit_hash,published_at,key_epoch,state) VALUES(?,?,?,?,?,?,1)", &[SqlParam::Blob(DEVICE.to_vec()), SqlParam::Integer(rank), SqlParam::Blob(vec![1;16]), SqlParam::Blob(vec![2;32]), SqlParam::Integer(0), SqlParam::Integer(0)]).unwrap();
        rows.counting()
            .exec_direct(
                "INSERT INTO v2_pins(pin_id,device,rank,created_at,expires_at) VALUES(?,?,?,?,?)",
                &[
                    SqlParam::Blob((rank as u128).to_be_bytes().to_vec()),
                    SqlParam::Blob(DEVICE.to_vec()),
                    SqlParam::Integer(rank),
                    SqlParam::Integer(0),
                    SqlParam::Integer((T0 + 1) as i64),
                ],
            )
            .unwrap();
    }
    let before = rows
        .counting()
        .counters()
        .phases
        .sql_statements
        .load(std::sync::atomic::Ordering::SeqCst);
    let report = tasks::demotion_page(&mut rows, T0).unwrap();
    let used = rows
        .counting()
        .counters()
        .phases
        .sql_statements
        .load(std::sync::atomic::Ordering::SeqCst)
        - before;
    assert!(
        used <= 150,
        "one alarm used {used} SQL statements on skipped generations"
    );
    assert!(
        !report.complete,
        "a skipped generation must leave a persisted continuation"
    );
}

#[test]
fn demotion_defers_an_entry_that_would_exceed_remaining_support_budget() {
    let mut rows = account_rows();
    let first = (0..200).map(|n| chunk(1, n, 1)).collect::<Vec<_>>();
    let second = first.clone();
    let manifest = publish(
        &mut rows,
        0,
        None,
        vec![
            ([1; 16], PublicationDisposition::Captured, first),
            ([2; 16], PublicationDisposition::Captured, second),
        ],
        T0,
    );
    publish(
        &mut rows,
        1,
        Some(manifest.object_id),
        vec![([3; 16], PublicationDisposition::Captured, vec![])],
        T0,
    );
    rows.apply(&[
        Effect::UpdateRegisters(Registers {
            retention_keep_generations: 1,
            ..rows.registers().unwrap()
        }),
        Effect::SetFloorRelease {
            dev: DEVICE,
            entry: [1; 16],
            release: FloorRelease { rank: 0, at: T0 },
        },
        Effect::SetFloorRelease {
            dev: DEVICE,
            entry: [2; 16],
            release: FloorRelease { rank: 0, at: T0 },
        },
    ])
    .unwrap();
    let report = tasks::demotion_page(&mut rows, T0).unwrap();
    assert_eq!(
        report.changed, 1,
        "one alarm must not demote 400 support edges under a 256-edge budget"
    );
    assert_eq!(
        rows.generation_entry(&DEVICE, 0, &[2; 16])
            .unwrap()
            .unwrap()
            .entry_state,
        EntryState::Retained
    );
}

#[test]
fn expired_held_claim_prefix_has_bounded_pages_and_eventually_reaches_unheld_claim() {
    let mut sql = account_rows();
    let mut mem = MemRows::new();
    let session = [0x6e; 16];
    let id = |n: u32| {
        let mut id = [0x6e; 16];
        id[12..].copy_from_slice(&n.to_be_bytes());
        id
    };
    let object = |n: u32| ObjectRow {
        object_id: id(n),
        object_type: 1,
        state: ObjectState::Claimed,
        wire_len: 1,
        wire_b3: [1; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: None,
        claim_expiry: Some(T0),
        session_provenance: Some(SessionProvenance {
            session_ref: session,
            claim_seq: n as u64 + 1,
            first_seq: 1,
            last_seq: 1,
            account_generation: 1,
            key_epoch: 0,
        }),
    };
    for batch in 0..8u32 {
        let mut effects = (batch * 512..(batch + 1) * 512)
            .map(|n| Effect::InsertObject(object(n)))
            .collect::<Vec<_>>();
        let mut holder = [0x6f; 16];
        holder[0] = batch as u8;
        effects.push(Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: session,
            holder,
            committed: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 1,
                blob_b3: [1; 32],
                roots: (batch * 512..(batch + 1) * 512).map(id).collect(),
            }),
            provisional: None,
        }));
        sql.apply(&effects).unwrap();
        mem.apply(&effects).unwrap();
    }
    let eligible = id(4096);
    let effects = [
        Effect::InsertObject(object(4096)),
        Effect::SetSessionClaimExpirySweep(SessionClaimExpirySweep {
            after: None,
            held_seen: false,
            wake_at: Some(T0),
        }),
        Effect::SetTask(TaskRow {
            kind: TaskKind::ReservationSweep,
            cursor: None,
            deadline: T0,
        }),
    ];
    sql.apply(&effects).unwrap();
    mem.apply(&effects).unwrap();
    let mut pages = 0;
    for _ in 0..64 {
        let after = sql.session_claim_expiry_sweep().unwrap().unwrap().after;
        let reads = sql.counting().counters().snapshot().rows_read;
        let page = sql.session_claim_expiry_candidates(after).unwrap();
        let candidate_reads = sql.counting().counters().snapshot().rows_read - reads;
        assert!(
            candidate_reads <= 90 && page.rows.len() <= 90,
            "expiry candidate page must respect examine budget: {candidate_reads}"
        );
        assert_eq!(page, mem.session_claim_expiry_candidates(after).unwrap());
        let reads = sql.counting().counters().snapshot().rows_read;
        assert_eq!(
            sweep_reservations_page(&mut sql, T0).unwrap(),
            sweep_reservations_page(&mut mem, T0).unwrap()
        );
        let reads = sql.counting().counters().snapshot().rows_read - reads;
        assert!(
            reads <= 256,
            "a sweep page must not read the held prefix: {reads}"
        );
        assert_eq!(
            sql.session_claim_expiry_sweep().unwrap(),
            mem.session_claim_expiry_sweep().unwrap()
        );
        pages += 1;
        if sql.object(&eligible).unwrap().unwrap().state == ObjectState::DeletePending {
            break;
        }
    }
    assert_eq!(
        sql.object(&eligible).unwrap().unwrap().state,
        ObjectState::DeletePending,
        "cursor must eventually reach the unheld claim behind the held prefix"
    );
    assert!(pages > 1 && pages <= 46);
    for n in 0..4096 {
        assert_eq!(
            sql.object(&id(n)).unwrap().unwrap().state,
            ObjectState::Claimed
        );
    }
    let wake = sql
        .task(TaskKind::ReservationSweep)
        .unwrap()
        .unwrap()
        .deadline;
    assert!(wake > T0, "a completed held pass must not spin the alarm");
    assert!(!sweep_reservations_page(&mut sql, T0).unwrap());
    eprintln!(
        "held expiry: examined at most 90 candidate rows per page, {pages} pages, next wake {wake}"
    );
    let hold = Effect::SetSessionSettleHold(SessionSettleHold {
        session_ref: session,
        holder: [
            0, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f, 0x6f,
            0x6f,
        ],
        committed: None,
        provisional: None,
    });
    sql.apply(std::slice::from_ref(&hold)).unwrap();
    mem.apply(&[hold]).unwrap();
    assert_eq!(
        sweep_reservations_page(&mut sql, wake).unwrap(),
        sweep_reservations_page(&mut mem, wake).unwrap()
    );
    assert_eq!(
        sql.object(&id(0)).unwrap().unwrap().state,
        ObjectState::DeletePending,
        "released held claims must be reconsidered"
    );
}

#[test]
fn session_candidate_generations_increase_across_holders_and_reconstruction() {
    fn check(rows: &mut impl AccountRows) {
        let session = [0x91; 16];
        let first = [0x92; 16];
        let second = [0x93; 16];
        let effects = prepare_session_settle_hold(rows, session, first, 1, [1; 32], &[]).unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.session_candidate_generation(&session).unwrap(), 1);
        assert!(
            prepare_session_settle_hold(rows, session, first, 1, [1; 32], &[])
                .unwrap()
                .is_empty()
        );
        let effects = prepare_session_settle_hold(rows, session, second, 1, [2; 32], &[]).unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(
            rows.session_settle_hold(&session, &second)
                .unwrap()
                .unwrap()
                .provisional
                .unwrap()
                .candidate_generation,
            2,
            "candidate generations must increase across holders"
        );
        let mut hold = rows.session_settle_hold(&session, &first).unwrap().unwrap();
        hold.provisional = None;
        rows.apply(&[Effect::SetSessionSettleHold(hold)]).unwrap();
        let effects = prepare_session_settle_hold(rows, session, first, 1, [3; 32], &[]).unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.session_candidate_generation(&session).unwrap(), 3);
    }
    check(&mut MemRows::new());
    let backend = Arc::new(Sqlite::new());
    let make_rows = || {
        SqlRows::new(CountingSql::new(
            Arc::clone(&backend),
            RequestCounters::new(Arc::new(InstanceGauge::new("generations".into()))),
        ))
    };
    let mut rows = make_rows();
    rows.prepare_publish_schema().unwrap();
    check(&mut rows);
    let reconstructed = make_rows();
    assert_eq!(
        reconstructed
            .session_candidate_generation(&[0x91; 16])
            .unwrap(),
        3
    );
}

#[test]
fn cancelled_refusal_releases_only_exact_provisional_even_with_lower_head() {
    fn check(rows: &mut impl AccountRows) {
        let session = [0x94; 16];
        let holder = [0x95; 16];
        let committed = SessionHoldToken {
            candidate_generation: 1,
            seq: 1,
            blob_b3: [1; 32],
            roots: vec![[1; 16]],
        };
        rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: session,
            holder,
            committed: Some(committed.clone()),
            provisional: Some(SessionHoldToken {
                candidate_generation: 2,
                seq: 2,
                blob_b3: [2; 32],
                roots: vec![[2; 16]],
            }),
        })])
        .unwrap();
        assert!(clear_refused_session_hold(
            rows,
            &session,
            &holder,
            (2, [3; 32]),
            Some((1, [1; 32])),
            true
        )
        .unwrap()
        .is_empty());
        let effects = clear_refused_session_hold(
            rows,
            &session,
            &holder,
            (2, [2; 32]),
            Some((1, [1; 32])),
            true,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        let hold = rows
            .session_settle_hold(&session, &holder)
            .unwrap()
            .unwrap();
        assert!(
            hold.provisional.is_none(),
            "cancelled refusal must release exact provisional with lower head"
        );
        assert_eq!(hold.committed, Some(committed));
    }
    check(&mut MemRows::new());
    check(&mut account_rows());
}

#[test]
fn reconstructed_unknown_without_session_provenance_remains_protected() {
    use engram_core::cloud::reconstruction::{
        admit_reconstructed_payload, reclaim_after_reconstruction, ReconstructionError,
        SurvivingPayload,
    };
    fn check(rows: &mut impl AccountRows) {
        let id = [0xea; 16];
        let effects = admit_reconstructed_payload(
            rows,
            SurvivingPayload {
                object_id: id,
                object_type: 1,
                wire_len: 40,
                wire_b3: [7; 32],
            },
            None,
            T0,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        // An inactive generation support row supplies the generation reference
        // required by claim_delete, but no recovered session ownership. With
        // no active references or pins, ordinary deletion is otherwise allowed;
        // that does not prove a surviving session no longer needs the object.
        rows.apply(&[Effect::InsertSupport(SupportRow {
            device: DEVICE,
            rank: 1,
            object_id: id,
            active_entries: 0,
        })])
        .unwrap();
        assert!(engram_core::cloud::reclamation::claim_delete(rows, id, T0 + PAST_GRACE).is_ok());
        let before = rows.object(&id).unwrap();
        let bytes = rows.registers().unwrap().used_bytes;
        assert!(
            matches!(reclaim_after_reconstruction(rows, id, T0 + PAST_GRACE), Err(ReconstructionError::Rows(RowsError::Conflict(code))) if code == "reconstruction_session_provenance_unknown"),
            "missing session provenance must preserve reconstructed inventory"
        );
        assert_eq!(rows.object(&id).unwrap(), before);
        assert!(rows.delete_claim(&id).unwrap().is_none());
        assert_eq!(rows.registers().unwrap().used_bytes, bytes);
    }
    check(&mut MemRows::new());
    check(&mut account_rows());
}

#[test]
fn reseed_does_not_retire_a_claim_held_by_a_committed_head() {
    fn check(rows: &mut impl AccountRows) {
        let session = [0xe1; 16];
        let id = [0xe2; 16];
        let mut object = session_live_object(id, session);
        object.state = ObjectState::Claimed;
        rows.apply(&[
            Effect::InsertObject(object),
            Effect::SetSessionSettleHold(SessionSettleHold {
                session_ref: session,
                holder: DEVICE,
                committed: Some(SessionHoldToken {
                    candidate_generation: 1,
                    seq: 1,
                    blob_b3: [1; 32],
                    roots: vec![id],
                }),
                provisional: None,
            }),
        ])
        .unwrap();
        let mut registers = rows.registers().unwrap();
        registers.account_generation = 2;
        rows.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
        let now = T0 + PAST_GRACE;
        let sweep = sweep_expired_session_claims(rows, now)
            .unwrap()
            .unwrap_or_default();
        rows.apply(&sweep).unwrap();
        let heads = session_settle_heads_needed(rows, &session, &[id], now)
            .unwrap()
            .into_iter()
            .map(|binding| SessionSettleHead {
                binding,
                matched: true,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            heads.len(),
            1,
            "reseed must not revoke an accepted-head claim"
        );
        let (effects, report) =
            session_settle(rows, &session, &DEVICE, &[id], &heads, now).unwrap();
        assert!(
            report.refused.is_empty(),
            "reseed must not retire held claims"
        );
        rows.apply(&effects).unwrap();
        assert_eq!(rows.object(&id).unwrap().unwrap().state, ObjectState::Live);
        assert!(rows.session_hold_protected(&id).unwrap());
        assert!(rows.session_root_protected(&id).unwrap());
        assert!(engram_core::cloud::reclamation::claim_delete(rows, id, now).is_err());
    }
    let mut mem = MemRows::new();
    mem.apply(&[Effect::UpdateRegisters(Registers {
        account_generation: 1,
        ..Default::default()
    })])
    .unwrap();
    check(&mut mem);
    check(&mut account_rows());
}

#[test]
fn hold_admission_does_not_revive_expired_or_superseded_claims() {
    fn check<R: AccountRows>(rows: &mut R) {
        let session = [0xc1; 16];
        let other = [0xc2; 16];
        let claimed = |id: ObjectId, expiry: u64, generation: u64| {
            let mut object = session_live_object(id, session);
            object.state = ObjectState::Claimed;
            object.unreferenced_since = None;
            object.claim_expiry = Some(expiry);
            object
                .session_provenance
                .as_mut()
                .unwrap()
                .account_generation = generation;
            object
        };
        let fresh = [0xc3; 16];
        let expired = [0xc4; 16];
        let superseded = [0xc5; 16];
        let held = [0xc6; 16];
        let index = [0xc7; 16];
        let expired_child = [0xc8; 16];
        rows.set_request_time(T0);
        rows.apply(&[
            Effect::InsertObject(claimed(fresh, T0 + 1, 1)),
            Effect::InsertObject(claimed(expired, T0, 1)),
            Effect::InsertObject(claimed(superseded, T0 + 1, 0)),
            Effect::InsertObject(claimed(held, T0 + 1, 1)),
            Effect::InsertObject(claimed(index, T0 + 1, 1)),
            Effect::InsertObject(claimed(expired_child, T0, 1)),
            Effect::UpsertIndexRegistration(IndexRegistration {
                index_id: index,
                declared_by: DEVICE,
                declared_at: T0,
                level: IndexLevel::Leaf,
                child_count: 1,
                set_digest: *blake3::hash(&expired_child).as_bytes(),
                finalized: true,
            }),
            Effect::InsertIndexChild {
                index_id: index,
                child: IndexChild {
                    child_id: expired_child,
                    kind: IndexChildKind::Slab,
                },
            },
        ])
        .unwrap();
        let refusal = |rows: &R, ids: &[ObjectId]| match prepare_session_settle_hold(
            rows, session, DEVICE, 1, [1; 32], ids,
        ) {
            Err(RowsError::Conflict(code)) => Some(code),
            _ => None,
        };
        assert_eq!(
            refusal(rows, &[fresh, expired]).as_deref(),
            Some("claim_expired"),
            "an expired unheld claim must not be held again"
        );
        assert_eq!(
            refusal(rows, &[fresh, superseded]).as_deref(),
            Some("claim_generation_superseded"),
            "a claim from before a reseed must not be held again"
        );
        assert_eq!(
            refusal(rows, &[index]).as_deref(),
            Some("claim_expired"),
            "an index must not revive its expired child"
        );
        assert_eq!(rows.session_settle_hold(&session, &DEVICE).unwrap(), None);
        for id in [expired, superseded, expired_child] {
            assert!(!rows.session_hold_protected(&id).unwrap());
        }

        // A claim already covered by a hold placed before its expiry and before
        // a reseed (an account key reset that bumps account_generation) may
        // still be named by a new hold: this holder's next token update, and
        // another holder's token update in the same session, both admit it.
        let effects =
            prepare_session_settle_hold(&*rows, session, DEVICE, 1, [1; 32], &[fresh, held])
                .unwrap();
        rows.apply(&effects).unwrap();
        let mut hold = rows
            .session_settle_hold(&session, &DEVICE)
            .unwrap()
            .unwrap();
        hold.resolve(&session, Some((1, [1; 32]))).unwrap();
        rows.apply(&[Effect::SetSessionSettleHold(hold)]).unwrap();
        let mut registers = rows.registers().unwrap();
        registers.account_generation = 2;
        rows.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
        rows.set_request_time(T0 + PAST_GRACE);
        let effects =
            prepare_session_settle_hold(&*rows, session, DEVICE, 2, [2; 32], &[held]).unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(
            rows.session_settle_hold(&session, &DEVICE)
                .unwrap()
                .unwrap()
                .provisional
                .map(|token| token.roots),
            Some(vec![held]),
            "a claim already held across the reseed must stay admissible"
        );
        let effects =
            prepare_session_settle_hold(&*rows, session, other, 1, [3; 32], &[held]).unwrap();
        rows.apply(&effects).unwrap();
        assert!(rows
            .session_settle_hold(&session, &other)
            .unwrap()
            .is_some());
        let third = [0xc9; 16];
        assert!(matches!(
            prepare_session_settle_hold(&*rows, session, third, 1, [4; 32], &[expired]),
            Err(RowsError::Conflict(code)) if code == "claim_generation_superseded"
        ));
    }
    let mut mem = MemRows::new();
    mem.apply(&[Effect::UpdateRegisters(Registers {
        quota_bytes: 10_000_000,
        account_generation: 1,
        ..Default::default()
    })])
    .unwrap();
    check(&mut mem);
    check(&mut account_rows());
}

#[test]
fn a_1024_id_hold_write_binds_at_most_90_parameters_per_statement() {
    let backend = Arc::new(Sqlite::new());
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::clone(&backend),
        RequestCounters::new(Arc::new(InstanceGauge::new("hold-bind-cap".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    let ids = (0u64..1024)
        .map(|n| {
            let mut id = [0; 16];
            id[..8].copy_from_slice(&n.to_be_bytes());
            id
        })
        .collect::<Vec<_>>();
    let hold = SessionSettleHold {
        session_ref: [0xe3; 16],
        holder: DEVICE,
        committed: Some(SessionHoldToken {
            candidate_generation: 1,
            seq: 1,
            blob_b3: [1; 32],
            roots: ids[..512].to_vec(),
        }),
        provisional: Some(SessionHoldToken {
            candidate_generation: 2,
            seq: 2,
            blob_b3: [2; 32],
            roots: ids[512..].to_vec(),
        }),
    };
    backend.executed.lock().unwrap().clear();
    rows.apply(&[Effect::SetSessionSettleHold(hold.clone())])
        .unwrap();
    let statements = backend.executed.lock().unwrap().clone();
    let inserts = statements
        .iter()
        .filter(|sql| sql.starts_with("INSERT OR IGNORE INTO v2_session_hold_roots"))
        .collect::<Vec<_>>();
    assert_eq!(
        inserts.len(),
        35,
        "1024 hold roots must be split into 30-row writes"
    );
    assert!(
        statements.iter().all(|sql| sql.matches('?').count() <= 90),
        "every hold write must respect the SQL bind cap"
    );
    assert_eq!(
        inserts
            .iter()
            .map(|sql| sql.matches('?').count())
            .sum::<usize>(),
        3072
    );
    assert_eq!(
        rows.session_settle_hold(&hold.session_ref, &DEVICE)
            .unwrap(),
        Some(hold)
    );
    for id in ids {
        assert!(rows.session_hold_protected(&id).unwrap());
    }
}

// ------------------------------------------------- grace-change deploy backlog

/// Shortening the grace makes every object that lost its last reference
/// between the old and the new grace ago claimable at once. That cohort must
/// drain in the same bounded pages as everyday work: no claim page examines
/// more than `CLAIM_PAGE_ROWS` candidates, no executor page touches R2 for
/// more than `EXECUTE_PAGE_ROWS` tokens, and no page's row reads grow with
/// the size of the backlog. Objects still inside the new grace are untouched.
#[test]
fn a_30k_object_backlog_released_by_a_shorter_grace_drains_in_bounded_pages() {
    // The grace before it was shortened, kept here only to place the cohort
    // that the shorter grace releases on deploy.
    const PREVIOUS_GRACE_MS: u64 = 21 * DAY;
    const BACKLOG: u32 = 30_000;
    const INSIDE_GRACE: u32 = 3;
    let mut rows = account_rows();
    let now = T0 + PREVIOUS_GRACE_MS + 2 * DAY;
    let object = |marker: u8, index: u32, since: u64| {
        let mut object_id = [marker; 16];
        object_id[1..5].copy_from_slice(&index.to_be_bytes());
        ObjectRow {
            object_id,
            object_type: engram_core::envelope::ObjectType::Chunk as u8,
            state: ObjectState::Live,
            wire_len: 1,
            wire_b3: [marker; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: Some(since),
            session_provenance: None,
            claim_expiry: None,
        }
    };
    // Spread the cohort over (now - previous grace, now - grace]: the newest
    // sits exactly on the new boundary, the oldest one millisecond inside
    // the previous one, so none of it was claimable before the change.
    let span = PREVIOUS_GRACE_MS - RECLAMATION_GRACE_MS - 1;
    let mut effects: Vec<Effect> = (0..BACKLOG)
        .map(|index| {
            let age = RECLAMATION_GRACE_MS + u64::from(index) * span / u64::from(BACKLOG - 1);
            Effect::InsertObject(object(0xb0, index, now - age))
        })
        .collect();
    let fresh: Vec<ObjectRow> = (0..INSIDE_GRACE)
        .map(|index| object(0xb1, index, now - RECLAMATION_GRACE_MS + 1))
        .collect();
    effects.extend(fresh.iter().cloned().map(Effect::InsertObject));
    let mut registers = rows.registers().unwrap();
    registers.used_bytes = u64::from(BACKLOG + INSIDE_GRACE);
    effects.push(Effect::UpdateRegisters(registers));
    for batch in effects.chunks(1_000) {
        rows.apply(batch).unwrap();
    }

    // Claim walk: one page per alarm, each continuing at once while full.
    tasks::ensure_reclamation_tasks(&rows, now).unwrap();
    let mut claim_pages = 0;
    let mut claimed = 0;
    let mut max_claim_reads = 0;
    loop {
        assert_eq!(
            tasks::due_reclamation_task(&rows, now).unwrap(),
            Some(TaskKind::DeleteClaim)
        );
        let reads = rows.counting().counters().snapshot().rows_read;
        let report = tasks::delete_claim_page(&mut rows, now).unwrap();
        let reads = rows.counting().counters().snapshot().rows_read - reads;
        max_claim_reads = max_claim_reads.max(reads);
        claim_pages += 1;
        assert!(
            report.examined <= tasks::CLAIM_PAGE_ROWS,
            "claim page {claim_pages} examined {}",
            report.examined
        );
        claimed += report.changed;
        if report.complete {
            break;
        }
        assert_eq!(
            rows.task(TaskKind::DeleteClaim).unwrap().unwrap().deadline,
            now,
            "a full claim page continues at the next alarm"
        );
    }
    eprintln!("backlog claim walk: pages={claim_pages}, max_rows_read_per_page={max_claim_reads}");
    assert_eq!(
        claimed, BACKLOG as usize,
        "the whole released cohort is claimed"
    );
    assert_eq!(
        claim_pages,
        BACKLOG as usize / tasks::CLAIM_PAGE_ROWS + 1,
        "full pages of CLAIM_PAGE_ROWS, then one short page that ends the walk"
    );
    // A page's reads are a fixed handful per candidate: the 30k-row backlog
    // behind the cursor is never read by any one page.
    assert!(
        max_claim_reads <= 8 * tasks::CLAIM_PAGE_ROWS as u64,
        "a claim page read {max_claim_reads} rows: its work must not scale with the backlog"
    );
    assert!(
        rows.task(TaskKind::DeleteClaim).unwrap().unwrap().deadline > now,
        "a finished claim walk sleeps instead of spinning"
    );

    // Executor: one page per alarm through the real executor, R2 faked.
    let io = FakeR2::new(0, Box::new(|_| {}), Box::new(|_| None));
    let intents = |io: &FakeR2| {
        io.objects
            .borrow()
            .keys()
            .filter(|key| key.contains("/retired/"))
            .count()
    };
    let mut execute_pages = 0;
    let mut deleted = 0;
    let mut max_execute_reads = 0;
    loop {
        assert_eq!(
            tasks::due_reclamation_task(&rows, now).unwrap(),
            Some(TaskKind::DeleteExecute)
        );
        let payload_deletes = io.deletes.borrow().len();
        let intent_puts = intents(&io);
        let reads = rows.counting().counters().snapshot().rows_read;
        let (report, _) =
            futures_executor::block_on(tasks::execute_delete_page(&io, &rows, ACCOUNT, now))
                .unwrap();
        let reads = rows.counting().counters().snapshot().rows_read - reads;
        max_execute_reads = max_execute_reads.max(reads);
        execute_pages += 1;
        let payload_deletes = io.deletes.borrow().len() - payload_deletes;
        let intent_puts = intents(&io) - intent_puts;
        assert!(
            report.examined <= tasks::EXECUTE_PAGE_ROWS
                && payload_deletes <= tasks::EXECUTE_PAGE_ROWS
                && intent_puts <= tasks::EXECUTE_PAGE_ROWS,
            "executor page {execute_pages}: examined {}, payload deletes {payload_deletes}, intent puts {intent_puts}",
            report.examined
        );
        deleted += report.changed;
        if report.complete {
            break;
        }
    }
    eprintln!(
        "backlog executor: pages={execute_pages}, max_rows_read_per_page={max_execute_reads}"
    );
    assert_eq!(deleted, BACKLOG as usize);
    assert_eq!(
        execute_pages,
        BACKLOG as usize / tasks::EXECUTE_PAGE_ROWS + 1,
        "full pages of EXECUTE_PAGE_ROWS, then one short page that ends the drain"
    );
    assert!(
        max_execute_reads <= 16 * tasks::EXECUTE_PAGE_ROWS as u64,
        "an executor page read {max_execute_reads} rows: its work must not scale with the backlog"
    );

    // Objects still inside the new grace were never claimed.
    for row in &fresh {
        assert_eq!(rows.object(&row.object_id).unwrap().as_ref(), Some(row));
        assert!(rows.delete_claim(&row.object_id).unwrap().is_none());
    }
    assert_eq!(
        rows.registers().unwrap().used_bytes,
        u64::from(INSIDE_GRACE)
    );
    let counts = rows.read_state_counts().unwrap().unwrap();
    assert_eq!(counts["object_states"]["Deleted"]["objects"], BACKLOG);
    assert_eq!(counts["object_states"]["Live"]["objects"], INSIDE_GRACE);
}

// ------------------------------------------ abandoned session claims, no grace

/// Past one grace window, so a fixture can hold objects on both sides of it.
const AFTER_GRACE: u64 = T0 + PAST_GRACE;
const ABANDONED_SESSION: SessionRef = [0x93; 16];

/// A session claim that lapsed unsettled, as the expiry sweep leaves it:
/// `DeletePending`, stamped at the moment it expired, provenance kept. Insert
/// it with [`insert_abandoned`] to give it the sweep's abandoned record too.
fn abandoned_session_object(marker: u8, expired_at: u64) -> ObjectRow {
    ObjectRow {
        object_id: [marker; 16],
        object_type: engram_core::envelope::ObjectType::Slab as u8,
        state: ObjectState::DeletePending,
        wire_len: 40,
        wire_b3: [marker; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: Some(expired_at),
        claim_expiry: Some(expired_at),
        session_provenance: Some(SessionProvenance {
            session_ref: ABANDONED_SESSION,
            claim_seq: u64::from(marker),
            first_seq: 1,
            last_seq: 1,
            account_generation: 1,
            key_epoch: 0,
        }),
    }
}

/// Insert a lapsed session claim with the record the expiry sweep writes when
/// no head ever named it.
fn insert_abandoned(object: &ObjectRow) -> [Effect; 2] {
    [
        Effect::InsertObject(object.clone()),
        Effect::SetSessionClaimFate {
            id: object.object_id,
            fate: SessionClaimFate::Abandoned,
        },
    ]
}

/// An ordinary (non-session) object that lost its last reference at `since`.
fn unreferenced_live_object(marker: u8, since: u64) -> ObjectRow {
    ObjectRow {
        object_id: [marker; 16],
        object_type: engram_core::envelope::ObjectType::Chunk as u8,
        state: ObjectState::Live,
        wire_len: 1,
        wire_b3: [marker; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: Some(since),
        claim_expiry: None,
        session_provenance: None,
    }
}

/// The same fixture in a MemRows and a SqlRows with the same registers.
fn paired_reclamation_stores(effects: &[Effect]) -> (MemRows, SqlRows<Sqlite>) {
    let mut sql = account_rows();
    let mut mem = MemRows::new();
    mem.set_request_time(T0);
    mem.apply(&[Effect::UpdateRegisters(sql.registers().unwrap())])
        .unwrap();
    sql.apply(effects).unwrap();
    mem.apply(effects).unwrap();
    (mem, sql)
}

/// What core `claim_delete` accepts at `now`, asked object by object.
fn core_claimable(
    mem: &MemRows,
    ids: &[ObjectId],
    now: u64,
) -> std::collections::BTreeSet<ObjectId> {
    ids.iter()
        .copied()
        .filter(|id| engram_core::cloud::reclamation::claim_delete(mem, *id, now).is_ok())
        .collect()
}

/// What the Worker's delete-claim walk tokens at `now`, run to completion.
fn worker_claimed(
    sql: &mut SqlRows<Sqlite>,
    ids: &[ObjectId],
    now: u64,
) -> std::collections::BTreeSet<ObjectId> {
    sql.apply(&[Effect::SetTask(TaskRow {
        kind: TaskKind::DeleteClaim,
        cursor: None,
        deadline: now,
    })])
    .unwrap();
    while !tasks::delete_claim_page(sql, now).unwrap().complete {}
    ids.iter()
        .copied()
        .filter(|id| sql.delete_claim(id).unwrap().is_some())
        .collect()
}

/// The Worker's SQL candidate walk and core `claim_delete` agree on the same
/// rows: a never-named session claim that lapsed is claimable as soon as its
/// claim expired, an ordinary object only after grace. A lapsed claim a
/// superseded head named, and one with no record from the sweep (a row this
/// fixture writes directly), are claimable only after grace as well: neither
/// was abandoned by the sweep.
#[test]
fn the_delete_claim_walk_tokens_exactly_what_core_claim_delete_accepts() {
    let now = AFTER_GRACE;
    let abandoned = abandoned_session_object(0xa1, now - DAY);
    let in_grace = unreferenced_live_object(0xa2, now - DAY);
    let past_grace = unreferenced_live_object(0xa3, T0);
    let head_named = abandoned_session_object(0xa4, now - DAY);
    let unrecorded = abandoned_session_object(0xa5, now - DAY);
    let ids = [
        abandoned.object_id,
        in_grace.object_id,
        past_grace.object_id,
        head_named.object_id,
        unrecorded.object_id,
    ];
    let mut effects = insert_abandoned(&abandoned).to_vec();
    effects.extend([
        Effect::InsertObject(in_grace.clone()),
        Effect::InsertObject(past_grace.clone()),
        Effect::InsertObject(head_named.clone()),
        Effect::SetSessionClaimFate {
            id: head_named.object_id,
            fate: SessionClaimFate::HeadNamed,
        },
        Effect::InsertObject(unrecorded.clone()),
    ]);
    let (mem, mut sql) = paired_reclamation_stores(&effects);
    let core = core_claimable(&mem, &ids, now);
    assert_eq!(
        core,
        [abandoned.object_id, past_grace.object_id].into(),
        "core claims the lapsed never-named session claim without grace and the old object after it"
    );
    assert_eq!(
        worker_claimed(&mut sql, &ids, now),
        core,
        "the SQL candidate walk must select every row core claim_delete accepts, and only those get tokens"
    );
}

/// Waiving grace is for abandoned session claims only. A session object a
/// head hold names, one an open reservation holds, one attested as a session
/// root, one whose claim has not yet expired, and a settled `Live` session
/// object inside grace are never tokened early, by core or by the walk.
#[test]
fn protected_or_settled_session_objects_are_never_claimed_early() {
    let now = AFTER_GRACE;
    let head_held = abandoned_session_object(0xb1, now - DAY);
    let reserved = abandoned_session_object(0xb2, now - DAY);
    let rooted = abandoned_session_object(0xb3, now - DAY);
    let mut unexpired = abandoned_session_object(0xb4, now - DAY);
    unexpired.claim_expiry = Some(now + 1);
    let mut settled = abandoned_session_object(0xb5, now - DAY);
    settled.state = ObjectState::Live;
    let objects = [&head_held, &reserved, &rooted, &unexpired, &settled];
    let ids = objects.map(|object| object.object_id);
    let mut effects: Vec<Effect> = objects
        .iter()
        .flat_map(|object| insert_abandoned(object))
        .collect();
    effects.extend([
        Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: ABANDONED_SESSION,
            holder: DEVICE,
            committed: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 1,
                blob_b3: [1; 32],
                roots: vec![head_held.object_id],
            }),
            provisional: None,
        }),
        Effect::InsertReservationHold(ReservationHoldRow {
            pub_id: [0xbb; 16],
            object_id: reserved.object_id,
            kind: ReservationHoldKind::Reuse,
        }),
        Effect::InsertSessionRoot {
            session_ref: ABANDONED_SESSION,
            device: DEVICE,
            object_id: rooted.object_id,
        },
    ]);
    let (mem, mut sql) = paired_reclamation_stores(&effects);
    for (object, code) in [
        (&head_held, "session_settle_held"),
        (&reserved, "object_has_open_hold"),
        (&rooted, "session_root_protected"),
        (&unexpired, "session_claim_unexpired"),
        (&settled, "delete_grace_not_elapsed"),
    ] {
        match engram_core::cloud::reclamation::claim_delete(&mem, object.object_id, now) {
            Err(RowsError::Conflict(refusal)) => assert_eq!(
                refusal, code,
                "core refusal for {:02x}",
                object.object_id[0]
            ),
            other => panic!(
                "core must refuse {:02x} with {code}, got {other:?}",
                object.object_id[0]
            ),
        }
    }
    assert!(core_claimable(&mem, &ids, now).is_empty());
    assert!(
        worker_claimed(&mut sql, &ids, now).is_empty(),
        "no protected or settled session object may be tokened early"
    );
    // The walk is total over unclaimed DeletePending rows: the rooted one is
    // referenced, so it returns to Live; the others stay as they were.
    assert_eq!(
        sql.object(&rooted.object_id).unwrap().unwrap().state,
        ObjectState::Live
    );
    for object in [&head_held, &reserved, &unexpired, &settled] {
        assert_eq!(
            sql.object(&object.object_id).unwrap().as_ref(),
            Some(object)
        );
    }
}

/// The expiry sweep turns a lapsed session claim into a claimable
/// `DeletePending` row and must wake the delete-claim walk now, even when the
/// task already waits for an ordinary object's grace end days away. One alarm
/// cycle at that moment then deletes it and charges its bytes off, and leaves
/// the object still inside grace alone.
#[test]
fn an_expired_session_claim_wakes_the_delete_claim_walk_and_is_deleted_in_one_cycle() {
    let mut rows = account_rows();
    let expiry = T0 + 1;
    let mut tail = abandoned_session_object(0xc1, expiry);
    tail.state = ObjectState::Claimed;
    tail.unreferenced_since = None;
    let in_grace = unreferenced_live_object(0xc2, T0);
    let mut registers = rows.registers().unwrap();
    registers.used_bytes = tail.wire_len + in_grace.wire_len;
    rows.apply(&[
        Effect::UpdateRegisters(registers),
        Effect::InsertObject(tail.clone()),
        Effect::InsertObject(in_grace.clone()),
        Effect::SetTask(TaskRow {
            kind: TaskKind::DeleteClaim,
            cursor: None,
            deadline: T0 + RECLAMATION_GRACE_MS,
        }),
        Effect::SetTask(TaskRow {
            kind: TaskKind::ReservationSweep,
            cursor: None,
            deadline: expiry,
        }),
    ])
    .unwrap();
    // Past the edge upload window too, so delete-confirm may run at once.
    let now = expiry + engram_core::cloud::reclamation::EDGE_UPLOAD_WINDOW_MS;
    assert!(sweep_reservations_page(&mut rows, now).unwrap());
    assert_eq!(
        state_of_id(&rows, &tail.object_id),
        ObjectState::DeletePending
    );
    assert_eq!(
        rows.registers().unwrap().used_bytes,
        tail.wire_len + in_grace.wire_len,
        "the expiry sweep refunds nothing: only delete-confirm charges the bytes off"
    );
    assert_eq!(
        rows.task(TaskKind::DeleteClaim).unwrap().unwrap().deadline,
        now,
        "an expired session claim must pull the delete-claim walk forward to now"
    );
    drive(&mut rows, now);
    assert_eq!(state_of_id(&rows, &tail.object_id), ObjectState::Deleted);
    assert_eq!(
        rows.registers().unwrap().used_bytes,
        in_grace.wire_len,
        "the deleted tail's bytes are charged off exactly once"
    );
    assert_eq!(
        rows.object(&in_grace.object_id).unwrap().as_ref(),
        Some(&in_grace)
    );
    assert!(rows.delete_claim(&in_grace.object_id).unwrap().is_none());
    assert!(
        rows.task(TaskKind::DeleteClaim).unwrap().unwrap().deadline > now,
        "a finished claim walk sleeps instead of spinning"
    );
}

fn state_of_id(rows: &SqlRows<Sqlite>, id: &ObjectId) -> ObjectState {
    rows.object(id).unwrap().unwrap().state
}

/// The first alarm after a deploy reconciles stored deadlines: an abandoned
/// session claim already waiting behind a grace-based deadline is due at its
/// own stamp, not a week later.
#[test]
fn deadline_repair_pulls_the_delete_claim_walk_to_the_oldest_abandoned_session_claim() {
    let mut rows = account_rows();
    let mut effects = insert_abandoned(&abandoned_session_object(0xd1, T0)).to_vec();
    effects.push(Effect::SetTask(TaskRow {
        kind: TaskKind::DeleteClaim,
        cursor: None,
        deadline: T0 + RECLAMATION_GRACE_MS,
    }));
    rows.apply(&effects).unwrap();
    tasks::ensure_reclamation_tasks(&rows, T0 + 1).unwrap();
    assert_eq!(
        rows.task(TaskKind::DeleteClaim).unwrap().unwrap().deadline,
        T0,
        "deadline repair must make an abandoned session claim due at its own stamp"
    );
    assert_eq!(
        tasks::due_reclamation_task(&rows, T0 + 1).unwrap(),
        Some(TaskKind::DeleteClaim)
    );
}

/// The abandoned-session lane reads its own index: a claim page's work does
/// not grow with the number of ordinary objects still inside grace, which
/// sort before the abandoned claims by stamp but are not candidates.
#[test]
fn abandoned_session_lane_does_not_walk_objects_still_inside_grace() {
    use std::sync::atomic::Ordering;
    let now = AFTER_GRACE;
    let page_steps = |in_grace: u32| {
        let backend = Arc::new(Sqlite::new());
        let mut rows = account_rows_on(Arc::clone(&backend));
        let mut effects: Vec<Effect> = (0..in_grace)
            .map(|index| {
                let mut object = unreferenced_live_object(0xe1, now - DAY + u64::from(index));
                object.object_id[1..5].copy_from_slice(&index.to_be_bytes());
                Effect::InsertObject(object)
            })
            .collect();
        // Stamped after every in-grace object, so a walk in stamp order
        // over all unreferenced rows would pass each of them first.
        effects.extend(
            (0..3u8).flat_map(|n| insert_abandoned(&abandoned_session_object(0xe2 + n, now - 1))),
        );
        for batch in effects.chunks(1_000) {
            rows.apply(batch).unwrap();
        }
        rows.apply(&[Effect::SetTask(TaskRow {
            kind: TaskKind::DeleteClaim,
            cursor: None,
            deadline: now,
        })])
        .unwrap();
        let before = backend.query_vm_steps.load(Ordering::Relaxed);
        let report = tasks::delete_claim_page(&mut rows, now).unwrap();
        let steps = backend.query_vm_steps.load(Ordering::Relaxed) - before;
        assert_eq!(report.changed, 3, "the three abandoned claims are tokened");
        steps
    };
    let small = page_steps(0);
    let large = page_steps(4_000);
    eprintln!("claim page vm steps: in_grace=0 -> {small}, in_grace=4000 -> {large}");
    assert!(
        large < small + 1_000,
        "a claim page must not walk objects inside grace: {small} vs {large} VM steps"
    );
}

// --------------------------------- upgrade of an account older than the fate

/// `v2_objects` and its indexes exactly as `ensure_publish_schema` created
/// them before `session_claim_fate` existed (commit ee3373cc), which is what
/// every account enrolled before this column carries.
const PRE_FATE_OBJECT_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS v2_objects (object_id BLOB PRIMARY KEY, object_type INTEGER NOT NULL, state INTEGER NOT NULL, wire_len INTEGER NOT NULL, wire_b3 BLOB NOT NULL, upload_seq INTEGER NOT NULL, refcount INTEGER NOT NULL, unreferenced_since INTEGER, session_provenance TEXT, claim_expiry INTEGER)",
    "CREATE INDEX IF NOT EXISTS v2_objects_unreferenced ON v2_objects(unreferenced_since, object_id) WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3)",
    "CREATE INDEX IF NOT EXISTS v2_objects_reclamation_due ON v2_objects(unreferenced_since) WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3) AND refcount=0",
    "CREATE INDEX IF NOT EXISTS v2_objects_session_claim_expiry ON v2_objects(claim_expiry, object_id) WHERE state=0 AND session_provenance IS NOT NULL",
];

/// One seeded pre-upgrade object: `(object_id, state, refcount,
/// unreferenced_since, session_provenance, claim_expiry)`.
type PreFateRow = ([u8; 16], i64, i64, Option<i64>, Option<String>, Option<i64>);

/// A request-scoped `SqlRows` as a fresh account Durable Object instance builds
/// one: its own publish-schema state, so the first request runs the schema step.
fn new_instance_rows(backend: &Arc<Sqlite>, now: u64) -> SqlRows<Sqlite> {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("upgrade".into())));
    SqlRows::new(CountingSql::new(Arc::clone(backend), counters)).with_request_time(now)
}

fn object_columns(backend: &Sqlite) -> Vec<String> {
    let connection = backend.connection.lock().unwrap();
    let mut statement = connection
        .prepare("SELECT name FROM pragma_table_info('v2_objects')")
        .unwrap();
    let names = statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    names
}

fn fates(backend: &Sqlite) -> Vec<(Vec<u8>, i64)> {
    let connection = backend.connection.lock().unwrap();
    let mut statement = connection
        .prepare("SELECT object_id,session_claim_fate FROM v2_objects ORDER BY object_id")
        .unwrap();
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    rows
}

/// An account whose `v2_objects` predates `session_claim_fate` gets the column
/// and the abandoned-session lane index from the same schema step every
/// request runs. Rows it already had read as having no fate, so a session
/// claim the sweep expired before the upgrade is not taken by the lane and
/// waits out its grace. Running the step again (a new Durable Object instance
/// does) changes nothing, and a claim the sweep expires after the upgrade is
/// recorded abandoned and taken at once.
#[test]
fn an_account_older_than_the_session_claim_fate_upgrades_conservatively() {
    let now = AFTER_GRACE;
    let backend = Arc::new(Sqlite::new());
    let provenance = |seq: u64| {
        serde_json::to_string(&SessionProvenance {
            session_ref: ABANDONED_SESSION,
            claim_seq: seq,
            first_seq: seq,
            last_seq: seq,
            account_generation: 1,
            key_epoch: 0,
        })
        .unwrap()
    };
    let swept_before = [0xf1; 16];
    let claimed_before = [0xf2; 16];
    let seeded: [PreFateRow; 6] = [
        // Swept before the upgrade: DeletePending, claim long expired, no fate.
        (
            swept_before,
            2,
            0,
            Some((now - DAY) as i64),
            Some(provenance(1)),
            Some((now - DAY) as i64),
        ),
        // A session claim still Claimed and unexpired.
        (
            claimed_before,
            0,
            0,
            None,
            Some(provenance(2)),
            Some((now + 12 * 60 * 60 * 1000) as i64),
        ),
        // A settled session object, still referenced by its root (no stamp).
        (
            [0xf3; 16],
            1,
            0,
            None,
            Some(provenance(3)),
            Some((now - DAY) as i64),
        ),
        // An ordinary Live object, an expired publish upload, an unknown one
        // and a deleted one.
        ([0xf4; 16], 1, 1, None, None, None),
        (
            [0xf5; 16],
            2,
            0,
            Some((now - DAY) as i64),
            None,
            Some((now - DAY) as i64),
        ),
        ([0xf6; 16], 3, 0, Some((now - DAY) as i64), None, None),
    ];
    {
        let connection = backend.connection.lock().unwrap();
        for statement in PRE_FATE_OBJECT_SCHEMA {
            connection.execute(statement, []).unwrap();
        }
        for (id, state, refcount, since, session, expiry) in &seeded {
            connection
                .execute(
                    "INSERT INTO v2_objects (object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since,session_provenance,claim_expiry) VALUES (?1,?2,?3,40,?4,0,?5,?6,?7,?8)",
                    rusqlite::params![
                        id.to_vec(),
                        engram_core::envelope::ObjectType::Slab as u8,
                        state,
                        [id[0]; 32].to_vec(),
                        refcount,
                        since,
                        session,
                        expiry
                    ],
                )
                .unwrap();
        }
        connection
            .execute(
                "INSERT INTO v2_objects (object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since,session_provenance,claim_expiry) VALUES (?1,1,4,40,?2,0,0,?3,NULL,NULL)",
                rusqlite::params![[0xf7u8; 16].to_vec(), [0xf7u8; 32].to_vec(), (now - DAY) as i64],
            )
            .unwrap();
    }
    assert!(!object_columns(&backend).contains(&"session_claim_fate".to_owned()));

    let mut rows = new_instance_rows(&backend, now);
    let prepared = rows.prepare_publish_schema();
    assert!(
        prepared.is_ok(),
        "the upgrade must add the column before the lane index: {prepared:?}"
    );
    rows.apply(&[Effect::UpdateRegisters(Registers {
        quota_bytes: 10_000_000,
        account_generation: 1,
        ..Registers::default()
    })])
    .unwrap();

    // (1) The column exists. The still-Claimed session row is marked
    // head-named, since nothing recorded before the upgrade whether a
    // superseded head named it; every other pre-existing row has no fate.
    let columns = object_columns(&backend);
    assert_eq!(
        columns
            .iter()
            .filter(|name| name.as_str() == "session_claim_fate")
            .count(),
        1
    );
    let stored = fates(&backend);
    assert_eq!(stored.len(), 7, "every pre-existing row survives");
    for (id, fate) in &stored {
        let expected = if id.as_slice() == claimed_before {
            1
        } else {
            0
        };
        assert_eq!(*fate, expected, "stored fate of {id:02x?}");
    }
    for (id, ..) in &seeded {
        let expected = (*id == claimed_before).then_some(SessionClaimFate::HeadNamed);
        assert_eq!(rows.session_claim_fate(id).unwrap(), expected);
    }

    // (2) The lane index exists with the abandoned-fate predicate.
    let index_sql: String = backend
        .connection
        .lock()
        .unwrap()
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='index' AND name='v2_objects_session_abandoned'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        index_sql.contains("state=2 AND session_claim_fate=2"),
        "{index_sql}"
    );

    // (3) The claim swept before the upgrade is not selected by either lane
    // (its stamp is inside grace) and core still requires the grace for it.
    rows.apply(&[Effect::SetTask(TaskRow {
        kind: TaskKind::DeleteClaim,
        cursor: None,
        deadline: now,
    })])
    .unwrap();
    let report = tasks::delete_claim_page(&mut rows, now).unwrap();
    assert_eq!(
        report.examined, 0,
        "no lane may select the claim swept before the upgrade"
    );
    assert!(rows.delete_claim(&swept_before).unwrap().is_none());
    assert_eq!(
        engram_core::cloud::reclamation::claim_delete(&rows, swept_before, now),
        Err(RowsError::Conflict("delete_grace_not_elapsed".into()))
    );

    // (4) The schema step runs again on every new instance and changes
    // nothing: neither the column nor the backfill of Claimed rows repeats.
    let upgrade_statements = |backend: &Sqlite| {
        let executed = backend.executed.lock().unwrap();
        let count = |prefix: &str| {
            executed
                .iter()
                .filter(|sql| sql.starts_with(prefix))
                .count()
        };
        (
            count("ALTER TABLE v2_objects"),
            count("UPDATE v2_objects INDEXED BY v2_objects_session_claim_expiry SET session_claim_fate"),
        )
    };
    assert_eq!(
        upgrade_statements(&backend),
        (1, 1),
        "the first schema step on the old account adds the column and backfills once"
    );
    rows.prepare_publish_schema().unwrap();
    assert_eq!(
        upgrade_statements(&backend),
        (1, 1),
        "the same instance must not alter or backfill again"
    );
    backend.executed.lock().unwrap().clear();
    let mut again = new_instance_rows(&backend, now);
    again.prepare_publish_schema().unwrap();
    assert_eq!(
        upgrade_statements(&backend),
        (0, 0),
        "a new instance must not alter or backfill an upgraded account again"
    );
    assert_eq!(object_columns(&backend), columns);
    assert_eq!(fates(&backend), stored);

    // (5) A claim the sweep expires after the upgrade is recorded abandoned
    // and taken by the lane as soon as its claim has expired.
    let fresh = abandoned_session_object(0xf8, now + 60_000);
    let mut claim = fresh.clone();
    claim.state = ObjectState::Claimed;
    claim.unreferenced_since = None;
    claim.session_provenance.as_mut().unwrap().claim_seq = 9;
    again
        .apply(&engram_core::cloud::rows::session_claim(&again, claim, now).unwrap())
        .unwrap();
    let expired = now + 60_000;
    assert!(sweep_reservations_page(&mut again, expired).unwrap());
    assert_eq!(
        state_of_id(&again, &fresh.object_id),
        ObjectState::DeletePending
    );
    assert_eq!(
        again.session_claim_fate(&fresh.object_id).unwrap(),
        Some(SessionClaimFate::Abandoned)
    );
    assert_eq!(
        worker_claimed(&mut again, &[fresh.object_id, swept_before], expired),
        [fresh.object_id].into(),
        "the post-upgrade abandoned claim is taken at once; the pre-upgrade one is not"
    );

    // The pre-upgrade Claimed row lapses later: the sweep keeps its
    // head-named record, the abandoned lane does not hold it, and core makes
    // it wait out the grace.
    let lapsed = now + 12 * 60 * 60 * 1000;
    assert!(sweep_reservations_page(&mut again, lapsed).unwrap());
    assert_eq!(
        state_of_id(&again, &claimed_before),
        ObjectState::DeletePending
    );
    assert_eq!(
        again.session_claim_fate(&claimed_before).unwrap(),
        Some(SessionClaimFate::HeadNamed)
    );
    let in_lane: Vec<Vec<u8>> = {
        let connection = backend.connection.lock().unwrap();
        let mut statement = connection
            .prepare("SELECT object_id FROM v2_objects INDEXED BY v2_objects_session_abandoned WHERE state=2 AND session_claim_fate=2 AND session_provenance IS NOT NULL AND claim_expiry IS NOT NULL AND unreferenced_since IS NOT NULL AND refcount=0")
            .unwrap();
        let ids = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        ids
    };
    assert_eq!(
        in_lane,
        vec![fresh.object_id.to_vec()],
        "only the post-upgrade abandoned claim is in the lane"
    );
    assert!(worker_claimed(&mut again, &[claimed_before], lapsed).is_empty());
    assert_eq!(
        engram_core::cloud::reclamation::claim_delete(&again, claimed_before, lapsed),
        Err(RowsError::Conflict("delete_grace_not_elapsed".into()))
    );

    // The pre-upgrade swept claim is taken once its own grace has run out.
    let after_grace = now - DAY + RECLAMATION_GRACE_MS;
    assert!(worker_claimed(&mut again, &[swept_before], after_grace).contains(&swept_before));
}
