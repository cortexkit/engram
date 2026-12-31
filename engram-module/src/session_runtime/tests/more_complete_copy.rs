//! Two computers have a conversation, and one of them has more of it than the
//! cloud, because the other one made the cloud's first copy.
use super::container_removal::{is_remove, operation, serial, unknown_operation, Computer, Rig};
use super::scheduler::RecoveryClock;
use crate::session_runtime::container_replacement::BEFORE_REPLACEMENT;
use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;
use engram_worker_harness::{
    proxy::{FaultRule, ProxyFault},
    V2Credential,
};
use std::{cell::RefCell, rc::Rc};

/// The length of every record.
const LEN: usize = 60;
/// How many records the conversation has before its cloud copy is lost.
const OLD: usize = 6;

/// Every record gets a slab of its own, and a fold keeps only the last one here.
struct SmallFolds;

impl SmallFolds {
    fn new() -> Self {
        WRITER_FOLD_LIMITS.set(Some(session::state::FoldLimits {
            tail_byte_budget: 128,
            fanout: 64,
            slots: 128,
        }));
        Self
    }
}

impl Drop for SmallFolds {
    fn drop(&mut self) {
        WRITER_FOLD_LIMITS.set(None);
        BEFORE_REPLACEMENT.with(|hook| hook.borrow_mut().take());
    }
}

/// Records `from..to` of the conversation.
fn said(from: usize, to: usize) -> Vec<u8> {
    (from..to)
        .flat_map(|n| std::iter::repeat_n(b'a' + n as u8, LEN))
        .collect()
}

mod room;

macro_rules! computers {
    ($id:expr) => {{
        let Some(rig) = Rig::new($id) else {
            return;
        };
        let second = rig.second_computer();
        (rig, second)
    }};
}

mod lapsed_deletion;
mod lapsed_idle;
mod staged_return;
mod stopped_import;
mod unconfirmed_deletion;

impl Rig {
    /// Simulate waking after expiry, with renewal noticing the lapse before the writer.
    fn lapse(&self) {
        let account = self.ks().account_id;
        let status = self.target.session_status(account, self.id).unwrap();
        let expiry = status["expiryDoMs"].as_u64().unwrap();
        cloud::SESSION_TEST_NOW_MS.set(Some(expiry + 1_000));
        let runtime = self.target.session_runtime(account).unwrap();
        runtime.lock().unwrap().expire_for_test();
        self.state
            .session_scheduler_tick_with_target(|| Some(self.target.clone()));
        assert_eq!(self.lease(), Some(engram_store::LeaseState::LocalOnly));
    }
}

impl Rig {
    /// Go on with the conversation as its module does, up to record `to`, and
    /// fold everything.
    fn goes_on(&self, from: usize, to: usize) {
        if self.lease() != Some(engram_store::LeaseState::Active) {
            self.bound();
        }
        for n in from..to {
            self.admit(n * LEN, &said(n, n + 1));
            session_fix_pub(&self.state, self.id, engram_store::LeasePubOk::Ok);
        }
        self.settle();
        self.assert_healthy();
    }

    #[track_caller]
    fn released(&self) {
        session_fix_pub(&self.state, self.id, engram_store::LeasePubOk::Ok);
        assert_eq!(self.idle_pass().unwrap(), IdleSessionRelease::Released);
    }

    fn ticks_until(&self, done: impl Fn() -> bool) {
        for _ in 0..8 {
            if done() {
                return;
            }
            self.tick();
            if self.lease().is_none() && !done() {
                self.asks_to_write();
            }
        }
        panic!("nothing came of it: {:?}", self.lease());
    }

    /// Let the background work run until this computer may write. A module here
    /// asks for that with the next message after what this computer has.
    fn bound(&self) {
        for _ in 0..8 {
            self.tick();
            if self.lease() == Some(engram_store::LeaseState::Active) {
                session_fix_pub(&self.state, self.id, engram_store::LeasePubOk::Ok);
                return;
            }
            self.asks_to_write();
        }
        panic!("never bound: {:?}", self.lease());
    }

    fn asks_to_write(&self) {
        let end = self.door("session.offsets", json!({}))["durableOffset"].clone();
        let refused = door_admit(&self.state, self.id, end.as_u64().unwrap(), b"x").unwrap_err();
        assert_eq!(refused["error"], "lease_acquiring", "{refused}");
    }

    /// The conversation up to record `to` as a module on this computer reads it.
    fn assert_whole(&self, to: usize) {
        assert_eq!(
            self.door("session.read", json!({"fromOffset":0,"limit":to * LEN}))["bytes"],
            hex_bytes(&said(0, to))
        );
    }

    fn floor(&self) -> usize {
        self.store()
            .session_stream_read_floor(self.id, "reserved:mc")
            .unwrap()
            .map_or(0, |(floor, _)| floor as usize / LEN)
    }

    fn signed_floor(&self) -> usize {
        let state = self.store().session_confirmed_state(self.id).unwrap();
        state.unwrap().streams[0].floor as usize / LEN
    }

    fn held(&self) -> Option<(u64, u64)> {
        self.store().session_wal_held_range(self.id).unwrap()
    }

    fn lost(&self) -> usize {
        rusqlite::Connection::open(self.path.join("store.db"))
            .unwrap()
            .query_row(
                "SELECT COALESCE(SUM(lost_through),0) FROM session_lost_prefixes",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap() as usize
            / LEN
    }

    /// First writes the conversation and keeps only its end. Second has all of
    /// it, because it arrived there and nobody wrote there.
    fn on_both(&mut self, second: &mut Computer) {
        session_fix_acquire(&self.state, &self.target, self.id);
        session_fix_pub(&self.state, self.id, engram_store::LeasePubOk::Ok);
        self.goes_on(0, OLD);
        assert_eq!(self.held(), Some((OLD as u64, OLD as u64)));
        self.released();
        self.switch(second);
        session_fix_acquire(&self.state, &self.target, self.id);
        self.released();
        assert_eq!(self.held(), Some((1, OLD as u64)));
        self.switch(second);
    }

    /// Delete everything in the cloud from this computer. The other one learns
    /// of it from the signed history, as it does once a day.
    fn wipes(&self, other: &EngramState) {
        let account = self.ks().account_id;
        let ask = |fresh: bool| {
            dispatch_management_op(
                &self.state,
                BACKUP_WIPE_OP,
                &json!({"workerUrl":self.proxy.url(),"accountJwt":self.target.jwt.clone(),"fresh":fresh}),
            )
            .unwrap()
        };
        let reply = ask(true);
        if reply["complete"] != true {
            let ready = reply["readyAtMs"].as_u64().unwrap().to_string();
            let client = self.worker.client_for_account(account).unwrap();
            assert!((0..16).any(|_| {
                client
                    .post_v2_with_header(
                        account,
                        "test-v3?quiet_wipe=1",
                        &json!({"operation":"wipe_fixture","data":{"action":"drain"}}),
                        V2Credential::AccountJwt,
                        "x-engram-test-now-ms",
                        &ready,
                    )
                    .unwrap()
                    .json()
                    .unwrap()["drained"]
                    == true
            }));
            assert_eq!(ask(false)["complete"], true);
        }
        // Without a vault, the recovery key part of the check can fail. It comes
        // after the signed history was read.
        let _ = enrollment::recovery_renewal::check_enrollment(other);
    }

    /// Both computers leave the account and are set up in another one.
    fn new_account(&mut self, second: &mut Computer) {
        let account = [0xc7; 16];
        let jwt = self
            .worker
            .client_for_account(account)
            .unwrap()
            .account_jwt()
            .to_owned();
        let (path, fresh) = ceremony_test_state();
        let quota = 1_000_000_000u64;
        let enrolled = fresh
            .enroll_legacy(&json!({"accountJwt":jwt,"quotaBytes":quota}))
            .unwrap();
        fresh
            .recovery_confirm(&json!({"recoveryCode":enrolled["recoveryCode"]}))
            .unwrap();
        let ks = fresh.enrollment().unwrap();
        let target = cloud::CloudTarget::new(self.proxy.url(), jwt, None);
        target
            .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
            .unwrap();
        cloud::publish_genesis_blocking(
            &target,
            ks.account_id,
            ks.device_seed,
            ks.genesis_wire.clone(),
            quota,
        )
        .unwrap();
        close_state_and_remove_dir(fresh, &path);
        let enter = |state: &EngramState, keys: &keystore::Keystore| {
            release_store_device_leases(state);
            let store = state.store.as_ref().unwrap();
            state
                .with_session_clear(store, || store.clear_for_unenroll())
                .unwrap();
            state.keystore.as_ref().unwrap().write_legacy_for_test(keys);
            let target = target.clone();
            target
                .ensure_worker_token(&state.enrollment().unwrap())
                .unwrap();
            target
        };
        self.target = enter(&self.state, &ks);
        let keys = super::fold::fold_scale_worker::second_device(&self.worker, &self.state);
        second.target = enter(&second.state, &keys);
    }

    /// First, which has only the end, makes the cloud's new first copy.
    fn makes_a_short_copy(&self, second: &Computer) -> usize {
        self.bound();
        self.settle();
        self.released();
        let floor = self.signed_floor();
        assert!(floor > 0 && floor == self.floor(), "{floor}");
        assert_eq!(self.lost(), floor);
        assert_eq!(
            self.door("session.read", json!({"fromOffset":0,"limit":LEN}))["error"],
            "below_floor"
        );
        assert_eq!(
            second
                .state
                .store
                .as_ref()
                .unwrap()
                .session_wal_held_range(self.id)
                .unwrap(),
            Some((1, OLD as u64))
        );
        floor
    }

    /// Both computers write and fold in turns, and both read everything. Nothing
    /// is replaced any more.
    fn assert_stays_whole(&mut self, second: &mut Computer, mut end: usize) {
        for _ in 0..2 {
            self.released();
            self.switch(second);
            let sent = self.requests(|| self.goes_on(end, end + 2));
            assert!(!sent.iter().any(is_remove), "replaced again");
            end += 2;
            self.assert_whole(end);
            assert_eq!((self.floor(), self.signed_floor()), (0, 0));
            assert_eq!(self.lost(), 0);
            assert!(!self.removal_pending());
        }
        assert_eq!(
            self.read_from_cloud(0)["bytes"],
            hex_bytes(&said(0, end))[..200]
        );
    }
}

/// The last complete copy of a long conversation is on the computer that didn't
/// make the cloud's new first copy.
#[test]
fn the_older_part_survives_a_short_first_copy_by_the_other_computer_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Lost {
        WipedByFirst,
        WipedBySecond,
        NewAccount,
    }
    for (n, (how, behind)) in [
        (Lost::WipedByFirst, false),
        (Lost::WipedBySecond, false),
        (Lost::NewAccount, false),
        (Lost::WipedByFirst, true),
        (Lost::NewAccount, true),
    ]
    .into_iter()
    .enumerate()
    {
        let mut id = *b"more-complete--0";
        id[15] += n as u8;
        let (mut rig, mut second) = computers!(id);
        rig.on_both(&mut second);
        match how {
            Lost::WipedByFirst => rig.wipes(&second.state),
            Lost::WipedBySecond => {
                rig.switch(&mut second);
                rig.wipes(&second.state);
                rig.switch(&mut second);
            }
            Lost::NewAccount => rig.new_account(&mut second),
        }
        rig.makes_a_short_copy(&second);
        let mut end = OLD;
        if behind {
            // Second hasn't heard of the newest messages.
            rig.goes_on(end, end + 2);
            rig.released();
            end += 2;
        }

        rig.switch(&mut second);
        let sent = rig.requests(|| rig.bound());
        assert_eq!(rig.floor(), 0, "{how:?} behind={behind}");
        assert_eq!(rig.held(), Some((1, end as u64)), "{how:?} behind={behind}");
        assert!(sent.iter().any(is_remove));
        rig.assert_whole(end);
        rig.goes_on(end, end + 2);
        end += 2;
        rig.assert_whole(end);
        rig.assert_stays_whole(&mut second, end);
        second.close();
        rig.close();
    }
}

/// A module's own trim stays, also in a container that starts again. What was
/// trimmed on the other computer comes back once, because it is still here.
#[test]
fn a_trim_here_stays_and_one_elsewhere_comes_back_until_the_next_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let trim = |rig: &Rig, records: usize, end: usize| {
        let checkpoint = json!({"start":records * LEN,"end":end * LEN});
        assert_eq!(
            rig.door("session.checkpoint", checkpoint.clone())["error"],
            json!(null)
        );
        let trimmed = rig.door("session.trim", json!({"floor":records * LEN}));
        assert_eq!(trimmed["requestedFloor"], records * LEN, "{trimmed}");
        rig.settle();
        assert_eq!((rig.floor(), rig.signed_floor()), (records, records));
    };
    let (mut rig, mut second) = computers!(*b"more-trimmed-her");
    rig.on_both(&mut second);
    // Second trims, and everything goes on in the same container.
    rig.switch(&mut second);
    rig.goes_on(OLD, OLD + 2);
    trim(&rig, 3, OLD + 2);
    rig.released();
    // First has nothing older any more, so nothing comes back.
    rig.switch(&mut second);
    let sent = rig.requests(|| rig.goes_on(OLD + 2, OLD + 3));
    assert!(!sent.iter().any(is_remove));
    assert_eq!((rig.floor(), rig.signed_floor()), (3, 3));
    rig.released();
    rig.switch(&mut second);
    rig.wipes(&second.state);
    rig.bound();
    rig.settle();
    assert!(rig.floor() >= 3);
    second.close();
    rig.close();

    // First trims, while Second still has everything.
    let (mut rig, mut second) = computers!(*b"more-trimmed-els");
    rig.on_both(&mut second);
    rig.goes_on(OLD, OLD + 2);
    trim(&rig, 3, OLD + 2);
    rig.released();
    rig.switch(&mut second);
    rig.bound();
    rig.goes_on(OLD + 2, OLD + 3);
    rig.assert_whole(OLD + 3);
    assert_eq!(rig.signed_floor(), 0);
    rig.released();
    // First's own trim holds there, and the cloud follows with the next one.
    rig.switch(&mut second);
    rig.goes_on(OLD + 3, OLD + 4);
    assert_eq!((rig.floor(), rig.signed_floor()), (3, 0));
    trim(&rig, 5, OLD + 4);
    second.close();
    rig.close();
}

/// Neither copy can take the other one's place, so the cloud's stays, once and
/// for all, and the loss is on record.
#[test]
fn copies_that_cannot_be_joined_keep_the_clouds_and_note_the_loss_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    for gap in [true, false] {
        let (mut rig, mut second) = computers!(if gap {
            *b"more-with-a-gap-"
        } else {
            *b"more-each-lacks-"
        });
        rig.on_both(&mut second);
        if gap {
            // Second never got the newer part, which First then dropped.
            rig.goes_on(OLD, OLD + 4);
            rig.released();
        } else {
            // Second lost a record in the middle.
            rusqlite::Connection::open(second.path.join("store.db"))
                .unwrap()
                .execute(
                    &format!(
                        "DELETE FROM {records} WHERE seq=5",
                        records = engram_store::test_history_tables().records
                    ),
                    [],
                )
                .unwrap();
        }
        rig.wipes(&second.state);
        let end = if gap { OLD + 4 } else { OLD };
        rig.bound();
        rig.settle();
        rig.released();
        let floor = rig.signed_floor();
        rig.switch(&mut second);
        if !gap {
            // Forgetting the wiped copy raised the floor over the hole. Take
            // that back, so that there are older records here, with a hole.
            let db = rusqlite::Connection::open(rig.path.join("store.db")).unwrap();
            for table in [
                engram_store::test_history_tables().floors,
                "session_local_only_floors",
                "session_lost_prefixes",
            ] {
                db.execute(&format!("DELETE FROM {table}"), []).unwrap();
            }
        }
        let sent = rig.requests(|| {
            rig.bound();
            rig.tick();
        });
        assert!(!sent.iter().any(is_remove), "gap={gap}");
        assert_eq!(rig.lease(), Some(engram_store::LeaseState::Active));
        assert_eq!((rig.floor(), rig.lost()), (floor, floor), "gap={gap}");
        session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
        rig.goes_on(end, end + 1);
        let item = json!({"cutId":hex16(&[0xd1; 16]),"items":[{
            "sessionRef":hex16(&rig.id),"stream":"reserved:mc","endOffset":(end + 1) * LEN,
            "digest":rig.door("session.digest", json!({}))["digest"]}],
            "archive":{"label":{"agentId":"agent-1","name":"Casey","computerName":"Desk","participants":[]}}});
        let refused = session_door::execute(&rig.state, "reserved:entorhinal", "cut.seal", &item)
            .unwrap_err();
        assert_eq!(refused["error"], "cut_history_lost", "{refused}");
        second.close();
        rig.close();
    }
}

/// Whatever happens between the comparison and the new first copy, this
/// computer has every record, and the conversation ends up whole.
#[test]
fn an_interrupted_replacement_loses_nothing_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    // Where the process ends, counted from the removal of the old container.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Stop {
        BeforeRemoval,
        AnswerLost,
        AfterRemoval,
        AfterBind,
    }
    for (n, stop) in [
        Stop::BeforeRemoval,
        Stop::AnswerLost,
        Stop::AfterRemoval,
        Stop::AfterBind,
    ]
    .into_iter()
    .enumerate()
    {
        let mut id = *b"more-stopped---0";
        id[15] += n as u8;
        let started = session_wall_now_ms();
        cloud::SESSION_TEST_NOW_MS.set(Some(started));
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x71; 16]));
        let (mut rig, mut second) = computers!(id);
        rig.on_both(&mut second);
        rig.wipes(&second.state);
        rig.makes_a_short_copy(&second);
        rig.switch(&mut second);
        // The first removal only asks whether the Worker knows the operation.
        let mut removals = 0;
        let fault: FaultRule = Box::new(move |request| {
            removals += u32::from(is_remove(request));
            (is_remove(request) && removals > 1)
                .then_some(match stop {
                    Stop::BeforeRemoval => Some(ProxyFault::DropRequest),
                    Stop::AnswerLost => Some(ProxyFault::DropResponse),
                    Stop::AfterRemoval | Stop::AfterBind => None,
                })
                .flatten()
        });
        rig.proxy.set_fault(Some(fault));
        // Bind the short copy and compare it.
        rig.ticks_until(|| rig.removal_recorded());
        rig.proxy.set_fault(None);
        let pending = matches!(stop, Stop::BeforeRemoval | Stop::AnswerLost);
        assert_eq!(rig.removal_pending(), pending, "{stop:?}");
        assert_eq!(rig.container().is_some(), stop == Stop::BeforeRemoval);
        assert_eq!(rig.held(), Some((1, OLD as u64)), "{stop:?}");
        rig.assert_whole(OLD);
        if pending {
            // Nobody binds the old copy again, neither a module nor the tick.
            assert_eq!(
                door_admit(&rig.state, rig.id, (OLD * LEN) as u64, b"x").unwrap_err()["error"],
                "lease_acquiring"
            );
            assert_eq!(rig.lease(), None);
            // Its turn hasn't come again, so there is nothing to do and nothing
            // to report.
            let sent = rig.requests(|| {
                for _ in 0..3 {
                    rig.tick();
                }
            });
            let sent: Vec<_> = sent.iter().filter_map(operation).collect();
            assert!(sent.is_empty(), "{stop:?}: {sent:?}");
            rig.assert_healthy();
        }
        if stop == Stop::AfterBind {
            // The upload of the new first copy doesn't arrive either.
            rig.proxy.set_fault(Some(Box::new(|request| {
                (operation(request) == Some("v3.session_cas")).then_some(ProxyFault::DropRequest)
            })));
            rig.tick();
            rig.proxy.set_fault(None);
            assert_eq!(rig.container().unwrap().head.seq, 0);
            assert_eq!(rig.held(), Some((1, OLD as u64)));
        }

        session::device_lease::TEST_INSTANCE_ID.set(Some([0x72; 16]));
        cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 60_000));
        // The next process, on what the last one had on the disk.
        let mut ended = rig.copy(Some(&rig.snapshot()));
        rig.switch(&mut ended);
        rig.assert_whole(OLD);
        rig.bound();
        assert!(!rig.removal_pending());
        rig.goes_on(OLD, OLD + 2);
        rig.assert_whole(OLD + 2);
        assert_eq!(rig.signed_floor(), 0, "{stop:?}");
        rig.assert_stays_whole(&mut second, OLD + 2);
        ended.close();
        second.close();
        rig.close();
        cloud::SESSION_TEST_NOW_MS.set(None);
        session::device_lease::TEST_INSTANCE_ID.set(None);
    }
}

impl Rig {
    fn removal_recorded(&self) -> bool {
        rusqlite::Connection::open(self.path.join("store.db"))
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM session_container_removals)",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }
}

/// Somebody goes on in the old container after it was compared. The Worker
/// deletes only the head that was compared.
#[test]
fn a_container_that_changed_after_the_comparison_is_compared_again_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"more-changed----");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    rig.makes_a_short_copy(&second);
    rig.switch(&mut second);
    let first = Rc::new(RefCell::new(Some(second)));
    let taken = Rc::new(RefCell::new(None));
    let (hook, head, id) = (Rc::clone(&first), Rc::clone(&taken), rig.id);
    BEFORE_REPLACEMENT.with(|before| {
        *before.borrow_mut() = Some(Box::new(move || {
            if head.borrow().is_some() {
                return;
            }
            let first = hook.borrow();
            let Computer { state, target, .. } = first.as_ref().unwrap();
            let forced = state
                .session_force_take(&json!({"sessionRef":hex16(&id),"confirm":true}))
                .unwrap();
            assert_eq!(forced["leaseState"], "active", "{forced}");
            session_fix_pub(state, id, engram_store::LeasePubOk::Ok);
            door_admit(state, id, (OLD * LEN) as u64, &said(OLD, OLD + 1)).unwrap();
            session_idle_settle(state, target, id);
            let account = state.enrollment().unwrap().account_id;
            *head.borrow_mut() = session::device_lease::read(target, account, id).unwrap().1;
        }));
    });
    rig.ticks_until(|| taken.borrow().is_some());
    BEFORE_REPLACEMENT.with(|hook| hook.borrow_mut().take());
    let newer = taken.borrow_mut().take().unwrap();
    assert_eq!(rig.container().unwrap().head, newer.head);
    assert!(!rig.removal_pending(), "the removal is called off");
    assert_eq!(rig.held(), Some((1, OLD as u64)));

    let mut second = first.borrow_mut().take().unwrap();
    rig.switch(&mut second);
    rig.settle();
    rig.released();
    rig.switch(&mut second);
    rig.bound();
    rig.goes_on(OLD + 1, OLD + 2);
    rig.assert_whole(OLD + 2);
    rig.assert_stays_whole(&mut second, OLD + 2);
    second.close();
    rig.close();
}

/// Without the operation, adopting the short copy would delete the older part.
#[test]
fn a_worker_that_cannot_delete_containers_makes_the_session_wait_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"more-old-worker-");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    rig.makes_a_short_copy(&second);
    rig.switch(&mut second);
    session::device_lease::worker_features::forget_answers();
    rig.proxy.set_fault(Some(unknown_operation()));
    for _ in 0..4 {
        rig.tick();
        if rig.lease() != Some(engram_store::LeaseState::TakeoverVerify) {
            rig.asks_to_write();
        }
    }
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::TakeoverVerify));
    assert_eq!(rig.held(), Some((1, OLD as u64)));
    rig.assert_whole(OLD);
    let sentence =
        "New messages in 1 conversation aren't saved until the backup service is updated.";
    let summary = |rig: &Rig| rig.state.health_report_with_summary().3.unwrap_or_default();
    assert!(!summary(&rig).contains(sentence));
    let age = |rig: &Rig| {
        *rig.state
            .session_progress_health
            .lock()
            .unwrap()
            .recovery_retries
            .get_mut(&rig.id)
            .expect("the wait is on record") -= std::time::Duration::from_secs(10 * 60);
    };
    age(&rig);
    rig.tick();
    let (_, detail, metrics) = rig.state.health_report();
    assert!(
        detail.starts_with("1 session waiting for an update"),
        "{detail}"
    );
    assert!(summary(&rig).contains(sentence), "{}", summary(&rig));
    assert_eq!(metrics["sessionBackupBlocked"], true);

    // The Worker is asked again after minutes, not only after six hours.
    let asked = rig.requests(|| rig.tick());
    assert!(!asked.iter().any(is_remove));
    rig.proxy.set_fault(None);
    session::device_lease::worker_features::age_answers(std::time::Duration::from_secs(3 * 60));
    rig.bound();
    assert!(!summary(&rig).contains(sentence));
    rig.goes_on(OLD, OLD + 2);
    rig.assert_whole(OLD + 2);
    rig.assert_stays_whole(&mut second, OLD + 2);
    second.close();
    rig.close();
}

/// The Worker is put back to an older version after it said that it knows the
/// operation. The conversation waits as if it had never known it, not for the
/// hours after which a removal that nobody waits for is tried again.
#[test]
fn a_worker_rolled_back_before_the_removal_makes_the_session_wait_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"more-rolled-back");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    rig.makes_a_short_copy(&second);
    rig.switch(&mut second);
    // The first removal only asks whether the Worker knows the operation.
    session::device_lease::worker_features::forget_answers();
    let mut removals = 0;
    rig.proxy.set_fault(Some(Box::new(move |request| {
        removals += u32::from(is_remove(request));
        (is_remove(request) && removals > 1).then_some(ProxyFault::UnknownOperation)
    })));
    rig.ticks_until(|| rig.removal_recorded());
    assert!(!rig.removal_pending(), "the next bind decides again");
    assert!(rig.container().is_some());
    assert_eq!(rig.held(), Some((1, OLD as u64)));
    rig.assert_whole(OLD);

    rig.ticks_until(|| rig.lease() == Some(engram_store::LeaseState::TakeoverVerify));
    rig.tick();
    assert_eq!(
        rig.lease(),
        Some(engram_store::LeaseState::TakeoverVerify),
        "the short copy isn't adopted"
    );
    rig.assert_whole(OLD);
    rig.proxy.set_fault(None);
    session::device_lease::worker_features::age_answers(std::time::Duration::from_secs(3 * 60));
    rig.bound();
    rig.goes_on(OLD, OLD + 2);
    rig.assert_stays_whole(&mut second, OLD + 2);
    second.close();
    rig.close();
}

/// Both computers have the same as the cloud, or less.
#[test]
fn an_ordinary_takeover_asks_the_cloud_nothing_more_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"more-ordinary---");
    rig.on_both(&mut second);
    rig.goes_on(OLD, OLD + 2);
    rig.released();
    rig.switch(&mut second);
    let sent = rig.requests(|| rig.bound());
    let operations: Vec<_> = sent
        .iter()
        .map(|request| operation(request).unwrap_or(&request.method).to_owned())
        .collect();
    assert!(!sent.iter().any(is_remove));
    assert!(
        operations.len() <= ORDINARY_TAKEOVER,
        "{} {operations:?}",
        operations.len()
    );
    second.close();
    rig.close();
}

/// How many requests the same takeover took before computers compared which copy
/// is the more complete one.
const ORDINARY_TAKEOVER: usize = 32;
