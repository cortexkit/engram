//! Losses that need a particular combination of otherwise readable rows.

use engram_core::{
    cloud::v3::session::{Head, Hex},
    commit::SessionStream,
    session_prefix_note::PrefixProof,
};

use super::{
    damage::{ended, repair, repair_with, repaired, Pages},
    sample::{chat, digest, ends, floor, read, words, Sample, A, B},
    *,
};
use crate::{
    project_files::{FileBaseline, ProjectFileSource},
    session_history::ORIGINAL,
    ComparedCloudCopy, HubImportItem, HubManifestInstall, HubTakeoverRequest, LeaseState,
    PublicationClaimBatchRow, ReplacementFence, ReplacementOutcome, SessionConfirmedState,
    SessionRootRow,
};

const LONG: usize = 2500;

fn long(nth: usize) -> Vec<u8> {
    words(chat(1), nth, LONG)
}

fn local(records: usize) -> Sample {
    let mut sample = Sample::new();
    for nth in 0..records {
        sample.say(chat(1), A, &long(nth));
    }
    sample
}

fn break_row(sample: &Sample, table: &str, marker: &[u8]) {
    let mut pages = Pages::of(sample);
    let found = pages.with(table, marker);
    assert_eq!(found.len(), 1, "{table}: {found:?}");
    pages.break_row(table, found[0], marker);
}

#[test]
fn settling_a_backup_cannot_change_another_backups_tombstone() {
    let mut sample = Sample::new();
    let allowed = sample.back_up(false);
    let other = sample.back_up(false);
    let store = sample.store();
    let before = store.inner.with_conn(guarded::Snapshot::take).unwrap();
    store
        .delete_generation(allowed, "database_repaired")
        .unwrap();
    store.delete_generation(other, "database_repaired").unwrap();
    let mut settling = guarded::Settling::default();
    settling.backups.insert(allowed);

    // A repair must not change which backups the next cloud check recognizes as ours.
    let result = store
        .inner
        .with_conn(|conn| Ok(before.check(conn, &settling)))
        .unwrap()
        .unwrap_err();
    assert_eq!(result.code, refusal::PROMISE_CHANGED);
    assert_eq!(
        result.table.as_deref(),
        Some("generation_retirement_tombstones")
    );
}

#[test]
fn a_doubtful_bring_baseline_is_not_used_to_overwrite_a_project_file() {
    use cortexkit_store::repair::kit::{Damager, PageUse};

    const ROOT: &str = "/home/me/a-project";
    const TABLE: &str = "project_file_baselines";
    const CHANGED: &str = "file-to-protect.txt";
    const OTHER: &str = "unchanged.txt";
    let mut sample = Sample::new();
    let source = ProjectFileSource {
        target_root: ROOT.into(),
        project_id: "project".into(),
        computer: [3; 16],
        machine: None,
        name: None,
        path: "/home/them/a-project".into(),
        generation: 1,
        brought_at_ms: 10,
        outcome: serde_json::Value::Null,
    };
    let bring = |store: &crate::EngramStore, path, byte| {
        store
            .record_project_file(
                &source,
                path,
                &FileBaseline {
                    digest: Some([byte; 32]),
                    ..FileBaseline::default()
                },
            )
            .unwrap();
    };
    bring(sample.store(), CHANGED, 7);
    sample.close(false);
    let pages = Damager::new(&sample.path(), 1).unwrap();
    let old = pages.read(pages.pages_of(TABLE, PageUse::Leaf)[0]).unwrap();

    sample.store =
        Some(crate::EngramStore::open(&crate::tests::descriptor_at(&sample.dir)).unwrap());
    bring(sample.store(), CHANGED, 8);
    bring(sample.store(), OTHER, 9);
    sample.close(false);

    // Leave the older baseline on a page that no table points to.
    let pages = Damager::new(&sample.path(), 1).unwrap();
    let bytes = std::fs::metadata(sample.path()).unwrap().len();
    let extra = u32::try_from(bytes / old.len() as u64 + 1).unwrap();
    let mut header = pages.read(1).unwrap();
    header[28..32].copy_from_slice(&extra.to_be_bytes());
    pages.write(extra, &old).unwrap();
    pages.write(1, &header).unwrap();

    // With no trusted baseline, the next bring puts the incoming file beside ours.
    repaired(&mut sample);
    let baselines = sample.store().project_file_baselines(ROOT).unwrap();
    assert!(!baselines.contains_key(CHANGED), "{baselines:?}");
    assert_eq!(baselines[OTHER].digest, Some([9; 32]));
}

#[test]
fn a_claim_without_its_backup_is_discarded_instead_of_resuming_half_an_upload() {
    let mut sample = Sample::new();
    sample.back_up(true);
    let lost = sample.back_up(false);
    sample.back_up(false);
    let pub_id = [lost as u8; 16];
    sample
        .store()
        .put_publication_claim_batch(&PublicationClaimBatchRow {
            pub_id,
            batch_seq: 1,
            claims_json: b"[]".to_vec(),
            reply_json: b"[]".to_vec(),
        })
        .unwrap();
    sample.close(false);
    break_row(&sample, "generations", &[100 + lost as u8; 16]);

    // The next backup starts fresh, without treating an old claim as an upload it can finish.
    let counts = repaired(&mut sample);
    assert_eq!(counts.retired_backups, 1);
    assert!(sample
        .store()
        .publication_claim_batches(pub_id)
        .unwrap()
        .is_empty());
}

#[test]
fn a_new_backup_rebuilds_the_object_map_after_an_upload_is_abandoned() {
    let mut sample = Sample::new();
    let waiting = sample.back_up(false);
    sample
        .store()
        .put_dedup_map_chunks([8; 16], &[vec![1; 64], vec![2; 64]], [3; 32])
        .unwrap();
    sample
        .store()
        .put_publication_replan_exclusions(&[[9; 16]])
        .unwrap();
    sample.close(false);
    Pages::of(&sample).destroy("publication_sources", &[waiting as u8; 16]);

    // Without the abandoned upload's exclusions, the map could tell the next backup to skip needed objects.
    assert_eq!(repaired(&mut sample).retired_backups, 1);
    for table in ["dedup_map_meta", "dedup_map_chunks"] {
        let rows: i64 = sample
            .store()
            .inner
            .with_conn(|conn| {
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
            })
            .unwrap();
        assert_eq!(rows, 0, "{table}");
    }
}

#[test]
fn a_computer_outside_the_backup_account_keeps_its_readable_chat() {
    let mut sample = local(3);
    sample.lease(chat(1), LeaseState::Active);
    sample.upload(chat(1), 1, &[]);
    sample.say(chat(1), A, &long(3));
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.records, &long(3));

    // Old upload markers don't give this computer a cloud copy it can fetch.
    let StoreRepair::Repaired { counts, .. } = repair_with(&sample, Circumstances::default())
    else {
        panic!("the local chat should be repaired and kept here");
    };
    assert_eq!(counts.sent_again, 1, "{counts:?}");
    let store = crate::EngramStore::open(&crate::tests::descriptor_at(&sample.dir)).unwrap();
    assert_eq!(ends(&store, chat(1))[A], (3 * LONG) as u64);
    assert_eq!(read(&store, chat(1), A).len(), 3);
}

fn signed_stream(prefix: &[u8], last_seq: u64) -> SessionConfirmedState {
    let state = digest(prefix);
    SessionConfirmedState {
        last_seq,
        streams: vec![SessionStream {
            label: A.into(),
            floor: state.len(),
            end: last_seq * LONG as u64,
            sha_chaining: state.chaining_value(),
            sha_tail: state.tail().to_vec(),
        }],
        reservations: Vec::new(),
    }
}

fn confirm_import(sample: &Sample, prefix: &[u8], last_seq: u64) {
    let store = sample.store();
    let signed = signed_stream(prefix, last_seq);
    sample.lease(chat(1), LeaseState::TakeoverVerify);
    store
        .put_session_root(&SessionRootRow {
            session_ref: chat(1),
            last_verified_token_hash: [2; 32],
            token_seq: 2,
        })
        .unwrap();
    store
        .begin_takeover_import(
            chat(1),
            Some(&signed),
            &[(A.into(), signed.streams[0].end)].into(),
        )
        .unwrap();
}

#[test]
fn a_text_older_than_the_signed_cloud_start_is_not_recoverable_from_the_cloud() {
    let mut sample = local(4);
    sample.lease(chat(1), LeaseState::TakeoverVerify);
    let prefix = [long(0), long(1)].concat();
    let signed = signed_stream(&prefix, 4);
    let start = signed.streams[0].floor;
    let token = [8; 16];
    let cloud = ComparedCloudCopy {
        token_object_id: token,
        last_seq: signed.last_seq,
        state: &signed,
        ends: &[(A.into(), signed.streams[0].end)].into(),
        proofs: &[(
            A.into(),
            PrefixProof {
                deliberate: digest(&[]),
                readable_from: start,
            },
        )]
        .into(),
    };
    let fence = ReplacementFence {
        journal_tail: None,
        head: Head {
            seq: 1,
            token_object_id: Some(Hex(token)),
            token_digest: Some(Hex([4; 32])),
            header_hash: Some(Hex([5; 32])),
        },
        bind_gen: 1,
    };
    assert!(sample
        .store()
        .begin_container_replacement(chat(1), 1, &cloud, &fence, [9; 16])
        .unwrap());
    // The provisional upload records the cloud start without moving the local start.
    sample.upload(chat(1), 3, &[(A, start)]);
    let store = sample.store();
    let pending = store.session_replacement_intent(chat(1)).unwrap().unwrap();
    let mut verified = pending.clone();
    verified.started = true;
    verified.finish = Some(fence);
    assert!(store
        .update_session_replacement(chat(1), &pending, &verified, false)
        .unwrap());
    assert!(store
        .close_session_replacement(chat(1), &verified, ReplacementOutcome::Confirmed)
        .unwrap());
    assert_eq!(floor(store, chat(1), A), 0);
    assert_eq!(store.session_wal_held_range(chat(1)).unwrap(), Some((1, 4)));
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.records, &long(0));

    // Knowing which records can be pruned is not enough: this message predates the cloud copy.
    let counts = repaired(&mut sample);
    assert_eq!(counts.only_in_cloud, 1, "{counts:?}");
}

#[test]
fn a_lost_stream_end_does_not_make_an_interrupted_import_look_finished() {
    let mut sample = local(1);
    confirm_import(&sample, &[], 3);
    assert_eq!(ends(sample.store(), chat(1))[A], (3 * LONG) as u64);
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.offsets, &chat(1));

    // If repair calls the first record the end, the person won't see the rest of the chat.
    assert_eq!(repaired(&mut sample).only_in_cloud, 1);
    assert!(ends(sample.store(), chat(1)).is_empty());
}

#[test]
fn an_interrupted_import_is_fetched_again_when_its_upload_state_is_lost() {
    let mut sample = local(1);
    confirm_import(&sample, &[], 3);
    sample.close(false);
    Pages::of(&sample).destroy("lease_state", &chat(1));

    // A surviving first record isn't a whole chat that somebody can continue here.
    assert_eq!(repaired(&mut sample).only_in_cloud, 1);
    assert!(ends(sample.store(), chat(1)).is_empty());
}

#[test]
fn a_candidate_stream_start_must_agree_with_the_next_record() {
    let mut sample = local(2);
    sample.lease(chat(1), LeaseState::Active);
    sample.upload(chat(1), 2, &[]);
    // The local second record follows the original first record; the import knows a different prefix.
    confirm_import(&sample, &vec![b'x'; LONG], 2);
    assert_eq!(floor(sample.store(), chat(1), A), LONG as u64);
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.floors, &chat(1));

    // Trusting the wrong start would leave the chat with conflicting history across computers.
    let counts = repaired(&mut sample);
    assert_eq!(counts.only_in_cloud, 1, "{counts:?}");
    assert!(ends(sample.store(), chat(1)).is_empty());
}

#[test]
fn a_live_chat_used_for_an_arriving_move_is_not_rewritten_even_exactly() {
    let mut sample = local(1);
    let cut = [7; 16];
    let store = sample.store();
    store
        .start_hub_takeover(
            cut,
            &HubTakeoverRequest {
                author: [2; 16],
                manifest_sha256: [2; 32],
                sealed_key: vec![3; 81],
            },
            [1; 16],
        )
        .unwrap();
    let start = digest(&[]);
    let end = LONG as u64;
    let item = HubImportItem {
        index: 0,
        session_ref: chat(1),
        stream: A,
        end_offset: end,
        digest: digest(&long(0)).finish(),
        floor: 0,
        chaining: start.chaining_value(),
        tail: &[],
        records: &[(1, end)],
        seq_head: 1,
    };
    assert_eq!(
        store.install_hub_manifest(cut, &[item], None).unwrap(),
        HubManifestInstall::Ready
    );
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.index, &chat(1));

    // An arriving move relies on the live revision it compared with. Repair must leave it alone.
    assert_eq!(ended(repair(&sample)), CHAT_IS_BEING_MOVED);
}

#[test]
fn a_deletion_is_not_requeued_by_the_computer_that_handed_off_the_chat() {
    let mut sample = local(3);
    sample.say(chat(1), B, b"a stream that will stay readable");
    sample.lease(chat(1), LeaseState::Active);
    sample.upload(chat(1), 1, &[]);
    let store = sample.store();
    store
        .discard_session_stream(chat(1), A, true, false)
        .unwrap();
    sample.seal(chat(1), [7; 16]);
    sample.hand_over([7; 16], true);
    sample.close(false);
    break_row(&sample, "session_trim_requests", A.as_bytes());

    // The old computer must not send a deletion for the copy now held by the new one.
    let counts = repaired(&mut sample);
    assert_eq!(counts.compared_with_cloud, 1, "{counts:?}");
    let store = sample.store();
    assert!(store
        .session_cut_fence(chat(1))
        .unwrap()
        .is_some_and(|(_, handed_off)| handed_off));
    let queued: bool = store.inner.with_conn(|conn| {
        conn.query_row("SELECT EXISTS(SELECT 1 FROM session_trim_requests WHERE session_ref=?1 AND stream=?2)", (chat(1), A), |row| row.get(0))
    }).unwrap();
    assert!(!queued);
}

#[test]
fn losing_text_hidden_by_a_local_discard_does_not_change_the_chat() {
    let mut sample = local(3);
    sample
        .store()
        .discard_session_stream(chat(1), A, false, false)
        .unwrap();
    sample.say(chat(1), A, &long(3));
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.records, &long(1));

    // A gap in discarded text must not be reported as a new loss to the person who deleted it.
    assert_eq!(repaired(&mut sample), Counts::default());
    assert_eq!(
        read(sample.store(), chat(1), A),
        [((3 * LONG) as u64, long(3))]
    );
}

#[test]
fn a_possible_last_commit_loss_does_not_stop_an_approved_repair() {
    use cortexkit_store::repair::kit::{damage_wal, wal_entries, Random};

    let mut sample = local(2);
    sample.close(true);
    let entries = wal_entries(&sample.path()).unwrap();
    let [.., damaged, commit] = entries.as_slice() else {
        panic!("the last append has no WAL transaction")
    };
    assert!(!damaged.commits && commit.commits);
    damage_wal(
        &sample.path(),
        damaged.content.start..damaged.content.start + 64,
        &mut Random::new(1),
    )
    .unwrap();

    // After a power cut, a person who approved repair can get their earlier chat back.
    let end = repair(&sample);
    assert!(
        matches!(end, StoreRepair::Repaired { .. } | StoreRepair::NotDamaged),
        "{end:?}"
    );
    let store = crate::EngramStore::open(&crate::tests::descriptor_at(&sample.dir)).unwrap();
    assert_eq!(read(&store, chat(1), A), [(0, long(0))]);
}
