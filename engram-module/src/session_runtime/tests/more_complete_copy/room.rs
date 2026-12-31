//! A replacement deletes the old container before it uploads the new copy. While
//! the cloud wouldn't take that upload, the old container has to stay.
use super::*;
use crate::session_runtime::container_replacement::room::upload_bytes;

const MINUTE: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Refused {
    Credit,
    Limit,
}

impl Rig {
    /// What the account service says about the account's credit, and the hourly
    /// exchange by which the Worker hears of it.
    fn has_credit(&self, credit: bool, version: u64) {
        let now = session_wall_now_ms();
        let state = if credit { "ok" } else { "out_of_credit" };
        let client = self.worker.client_for_account(self.ks().account_id);
        let client = client.unwrap();
        set_ledger_credit(
            &client,
            self.ks().account_id,
            json!({
                "mode":"prepaid","state":state,"version":version,
                "since_ms":(!credit).then_some(now),
                "delete_after_ms":(!credit).then_some(now + 30 * 24 * 60 * MINUTE),
            }),
        );
        let drained = client
            .post_v2(
                self.ks().account_id,
                "test-usage",
                &json!({"op":"drain","now":now + version * 60 * MINUTE}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(drained.status, 200, "{}", drained.text());
        assert_eq!(
            self.target.get_state(&self.ks().account_id).unwrap()["credit"]["state"],
            state
        );
    }

    pub(super) fn limit(&self, bytes: u64) {
        self.change_cloud(&format!(
            "UPDATE v2_registers SET quota_bytes={bytes} WHERE id=1"
        ));
    }

    fn held_bytes(&self) -> u64 {
        rusqlite::Connection::open(self.path.join("store.db"))
            .unwrap()
            .query_row(
                &format!(
                    "SELECT SUM(length(bytes)) FROM {records}",
                    records = engram_store::test_history_tables().records
                ),
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap() as u64
    }

    fn fits(&self, session: u8, held: u64) -> bool {
        self.state
            .first_copy_fits(&self.target, &self.ks(), self.store(), [session; 16], held)
            .unwrap()
    }
}

fn asks_for_room(sent: &[engram_worker_harness::proxy::ProxiedRequest]) -> usize {
    sent.iter()
        .filter(|request| request.method == "GET" && request.path.ends_with("/state"))
        .count()
}

fn reads_history(sent: &[engram_worker_harness::proxy::ProxiedRequest]) -> bool {
    sent.iter()
        .any(|request| request.method == "GET" && request.path.contains("/o/"))
}

/// The older part stays here and the short copy stays in the cloud until the
/// cloud takes uploads again, and then the replacement comes by itself.
#[test]
fn a_replacement_waits_until_the_cloud_takes_the_new_copy_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    for refused in [Refused::Credit, Refused::Limit] {
        let started = session_wall_now_ms();
        let clock = |minutes: u64| {
            cloud::SESSION_TEST_NOW_MS.set(Some(started + minutes * MINUTE));
        };
        clock(0);
        let Some(mut rig) = Rig::with_credit(match refused {
            Refused::Credit => *b"more-no-credit--",
            Refused::Limit => *b"more-limit-full-",
        }) else {
            return;
        };
        let mut second = rig.second_computer();
        rig.on_both(&mut second);
        rig.wipes(&second.state);
        rig.makes_a_short_copy(&second);
        rig.switch(&mut second);
        let short = rig.container().unwrap().head;
        let needed = upload_bytes(rig.held_bytes());
        match refused {
            Refused::Credit => rig.has_credit(false, 2),
            Refused::Limit => rig.limit(rig.used() + needed - 1),
        }

        // An hour, with several ticks in each step.
        for minutes in [0, 1, 2, 4, 7, 12, 61] {
            clock(minutes);
            // A history longer than this cache is read from the cloud each time.
            let _ = std::fs::remove_dir_all(session_door::read_cache_dir(&rig.path));
            let sent = rig.requests(|| {
                for _ in 0..3 {
                    rig.tick();
                    rig.asks_to_write();
                }
            });
            assert!(
                !sent.iter().any(super::replacement::is_replace),
                "{refused:?} {minutes}"
            );
            // In the first step, this computer also catches up with the account.
            if minutes > 0 {
                let expected = usize::from(minutes > 1);
                assert_eq!(asks_for_room(&sent), expected, "{refused:?} {minutes}");
            }
            // The cloud's copy is read at first and then once an hour.
            let compared = [0, 61].contains(&minutes);
            assert_eq!(reads_history(&sent), compared, "{refused:?} {minutes}");
            assert_eq!(
                rig.lease(),
                Some(engram_store::LeaseState::TakeoverVerify),
                "{refused:?} {minutes}"
            );
            assert_eq!(
                rig.container().unwrap().head.token_object_id,
                short.token_object_id
            );
            assert_eq!(rig.held(), Some((1, OLD as u64)));
            assert_eq!((rig.floor(), rig.lost()), (0, 0));
            rig.assert_whole(OLD);

            // No failure, and nothing that an update would solve.
            rig.assert_healthy();
            let (_, detail, _, summary) = rig.state.health_report_with_summary();
            assert!(
                detail.contains("waiting for credit or free space"),
                "{detail}"
            );
            let summary = summary.unwrap_or_default();
            assert!(!summary.contains("backup service is updated"), "{summary}");
            assert!(!summary.contains("Session"), "{summary}");
        }

        // Just enough, which the Worker itself checks when the copy arrives.
        match refused {
            Refused::Credit => rig.has_credit(true, 3),
            Refused::Limit => rig.limit(rig.used() + needed),
        }
        clock(63);
        let sent = rig.requests(|| {
            rig.bound();
            rig.settle();
        });
        assert!(
            sent.iter().any(super::replacement::is_replace),
            "{refused:?}"
        );
        assert!(rig.container().unwrap().head.seq > 0);
        assert_eq!((rig.floor(), rig.signed_floor()), (0, 0), "{refused:?}");
        rig.assert_whole(OLD);
        assert!(!rig
            .state
            .health_report()
            .1
            .contains("waiting for credit or free space"));

        rig.limit(1_000_000_000);
        rig.goes_on(OLD, OLD + 2);
        rig.assert_stays_whole(&mut second, OLD + 2);
        second.close();
        rig.close();
    }
}

/// Every conversation of a computer can need a new copy at once, for example
/// after a wipe. One answer serves them all, but each byte only once.
#[test]
fn one_answer_is_shared_and_its_room_is_given_out_once_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(rig) = Rig::new(*b"more-shared-room") else {
        return;
    };
    let started = session_wall_now_ms();
    let clock = |ms: u64| cloud::SESSION_TEST_NOW_MS.set(Some(started + ms));
    clock(0);
    rig.limit(rig.used() + 2 * upload_bytes(1_000) - 1);

    let sent = rig.requests(|| {
        assert!(rig.fits(1, 1_000));
        assert!(!rig.fits(2, 1_000), "the first one has that room");
        assert!(rig.fits(3, 900), "a smaller one still fits");
    });
    assert_eq!(asks_for_room(&sent), 1);
    // A session that waits looks again after two minutes, others at once.
    rig.limit(1_000_000_000);
    clock(MINUTE + 1);
    let sent = rig.requests(|| {
        assert!(!rig.fits(2, 1_000));
        assert!(rig.fits(4, 1_000));
    });
    assert_eq!(asks_for_room(&sent), 1);
    clock(2 * MINUTE);
    let sent = rig.requests(|| assert!(rig.fits(2, 1_000)));
    assert_eq!(
        asks_for_room(&sent),
        0,
        "the last answer is a minute old at most"
    );

    // Without an answer, everything waits.
    clock(4 * MINUTE);
    rig.proxy.set_fault(Some(Box::new(|request| {
        request
            .path
            .ends_with("/state")
            .then_some(ProxyFault::Status(400))
    })));
    let sent = rig.requests(|| {
        assert!(!rig.fits(5, 1));
        assert!(!rig.fits(6, 1));
    });
    assert_eq!(asks_for_room(&sent), 1);
    rig.proxy.set_fault(None);
    clock(6 * MINUTE);
    assert!(rig.fits(5, 1));

    // The room of a copy that has arrived since then isn't free any more.
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, 2);
    assert!(rig
        .state
        .first_copy_fits(&rig.target, &rig.ks(), rig.store(), rig.id, 1)
        .unwrap());
    rig.limit(rig.used());
    assert!(!rig.fits(7, 1), "the answer is from before the upload");
    rig.close();
}
