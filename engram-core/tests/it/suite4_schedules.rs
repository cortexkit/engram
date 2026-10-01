//! §18 suite 4 — model-checked DO schedules (first slice).
//!
//! Each test drives client protocol logic against the in-memory DOs
//! under the exhaustive delivery explorer. These are the closure-
//! evidence properties the design's final gate assigned to the spike:
//!
//! - REQ-2A-27: executor effect+crash+replay never double-executes.
//! - §7 AMBIGUOUS: a publication whose CAS response was lost reconciles
//!   to exactly-once publication (cursor never advances past truth).
//! - §16.2 ACQUIRE_AMBIGUOUS: lost-response self-succession never forks
//!   against itself.
//! - V18: reservation expiry + re-reserve(attempt+1) never double-counts
//!   quota.

use std::collections::BTreeSet;

use engram_core::cloud::account::{AccountDo, OpResult};
use engram_core::cloud::explore::{explore, Delivery, Schedule};
use engram_core::cloud::session_gateway::{
    AcquireResult, LeaseClient, LeaseState, SessionDo, Token,
};
use engram_core::cloud::types::{CommitRef, Envelope};

const DEV_A: u64 = 1;

fn enrolled_account() -> AccountDo {
    let mut acc = AccountDo::new(1_000_000);
    acc.roster.insert(DEV_A, false);
    acc
}

/// Deliver one modeled call: applies `effect` on Ok/ResponseLost,
/// returns the result only on Ok.
fn call<T>(schedule: &mut Schedule, effect: impl FnOnce() -> T) -> Option<T> {
    match schedule.next() {
        Delivery::Ok => Some(effect()),
        Delivery::ResponseLost => {
            let _ = effect();
            None
        }
        Delivery::Dropped => None,
    }
}

/// §7 publication: RESERVED → head CAS → (on timeout) reconcile by
/// idempotent replay. Property: after the client's retry loop
/// terminates, the head cell moved exactly once and the client KNOWS it.
#[test]
fn publication_exactly_once_under_all_schedules() {
    explore(3, |schedule| {
        let mut acc = enrolled_account();
        let intent = 0xD1;
        let new_head = CommitRef {
            object_id: 100,
            commit_hash: 0xC1,
        };
        let mut published = false;

        // Reserve (idem = pub_id ⊕ attempt tag).
        let env_r = Envelope {
            device: DEV_A,
            account_generation: 0,
            idem: 0x10,
            attempt: 0,
        };
        let mut reserved = false;
        for _ in 0..3 {
            if reserved {
                break;
            }
            match call(schedule, || {
                acc.reserve(&env_r, 1, intent, 500, &BTreeSet::new())
            }) {
                Some(OpResult::Reserved { ok }) => {
                    assert!(ok, "first reservation must admit");
                    reserved = true;
                }
                Some(other) => panic!("unexpected reserve result {other:?}"),
                None => {
                    // Timeout: retry SAME idem — replay must be safe.
                }
            }
        }
        // Even if we never saw the response, the effect may exist. The
        // retry loop's idempotency makes both worlds equivalent; proceed
        // as the client would after a successful re-query.
        let env_c = Envelope {
            device: DEV_A,
            account_generation: 0,
            idem: 0x11,
            attempt: 0,
        };
        for _ in 0..3 {
            if published {
                break;
            }
            match call(schedule, || acc.head_cas(&env_c, 1, None, new_head)) {
                Some(OpResult::HeadCasOk { .. }) => published = true,
                Some(OpResult::HeadCasConflict { current }) => {
                    // Only possible if OUR earlier lost-response CAS
                    // landed: §7 AMBIGUOUS reconcile — current must be
                    // our own new head, never a third value.
                    assert_eq!(current, Some(new_head), "head moved by someone else?");
                    published = true;
                }
                Some(OpResult::Denied(_)) if !acc.reservations.contains_key(&(1, 0)) => {
                    // Every reserve delivery was dropped before the DO.
                    // Finalize must fail loudly rather than publish a
                    // head whose upload set was never protected.
                    break;
                }
                Some(other) => panic!("unexpected CAS result {other:?}"),
                None => {}
            }
        }

        // Terminal truth: quota counted exactly once; head correct.
        assert!(acc.used_bytes == 500 || !reserved && acc.used_bytes <= 500);
        if published {
            assert_eq!(acc.heads[&DEV_A].0, Some(new_head));
        }
        // The ledger holds exactly one result per idem key — replay
        // returned the recorded value rather than re-applying (REQ-2A-27).
        assert!(acc.exec_ledger.len() <= 2);
    });
}

/// §16.2: self-succession with a lost acquire response. Property: the
/// device reconciles via its persisted acquire_id and NEVER concludes
/// FORKED against itself (closure finding: lost `t→t+1` + retry at `t`
/// must not fabricate a fork).
#[test]
fn self_succession_never_forks_against_itself() {
    explore(2, |schedule| {
        let mut sdo = SessionDo::default();
        let mut client = LeaseClient::new(DEV_A);

        // Setup: client held term 1 and went LOCAL_ONLY (expiry passed).
        let base = Token {
            term: 1,
            token_seq: 5,
            holder: DEV_A,
            predecessor_hash: 0,
            last_seq: 50,
            hash: 0xA5,
        };
        sdo.term = 1;
        sdo.holder = Some(DEV_A);
        sdo.current = Some(base);
        sdo.tick(10); // expiry long past
        client.state = LeaseState::LocalOnly;
        client.term = 1;
        client.last_token = Some(base);
        client.local_seq = 60; // unpublished tail 51..60

        // Exit from LOCAL_ONLY: acquire term+1 (self-succession). The
        // acquire_id is persisted BEFORE the call (durable), so a lost
        // response is retried with the SAME id.
        client.inflight_acquire = Some(0xACE);
        let mut acquired_term = None;
        for _ in 0..2 {
            if acquired_term.is_some() {
                break;
            }
            client.state = LeaseState::AcquireAmbiguous; // durable pre-call
            match call(schedule, || sdo.acquire(0xACE, DEV_A, false)) {
                Some(AcquireResult::Ok { term }) => acquired_term = Some(term),
                Some(AcquireResult::HeldUnexpired) => {
                    panic!("expiry passed; must not be held")
                }
                None => {}
            }
        }

        match acquired_term {
            Some(term) => {
                // Reconciled: the SAME term both times (idempotent), and
                // since we succeeded ourselves, our tail publishes
                // normally — no fork.
                assert_eq!(term, 2, "self-succession must land exactly one term bump");
                assert_eq!(sdo.term, 2);
                assert_eq!(sdo.holder, Some(DEV_A));
                client.state = LeaseState::Active;
                assert!(client.unpublished_tail(), "tail publishes, not forks");
            }
            None => {
                // Both deliveries failed entirely: still ACQUIRE_AMBIGUOUS,
                // nothing observable happened OR the term moved under a
                // lost response — but never a double bump.
                assert!(sdo.term == 1 || sdo.term == 2);
                assert_eq!(client.state, LeaseState::AcquireAmbiguous);
            }
        }
        // The critical invariant either way: at most ONE term advance.
        assert!(sdo.term <= 2, "acquire replay double-bumped the term");
    });
}

/// V18: reservation expires, client re-reserves attempt+1 with the same
/// intent. Property: quota is never double-counted; the expired
/// reservation's bytes returned.
#[test]
fn expiry_re_reserve_never_double_counts_quota() {
    explore(2, |schedule| {
        let mut acc = enrolled_account();

        let env0 = Envelope {
            device: DEV_A,
            account_generation: 0,
            idem: 0x20,
            attempt: 0,
        };
        let _ = call(schedule, || {
            acc.reserve(&env0, 7, 0xD7, 400, &BTreeSet::new())
        });

        // Clock passes the 24-tick expiry.
        acc.tick(25);

        // Re-reserve attempt 1, same intent (V18 EXPIRED exit).
        let env1 = Envelope {
            device: DEV_A,
            account_generation: 0,
            idem: 0x21,
            attempt: 1,
        };
        let _ = call(schedule, || {
            acc.reserve(&env1, 7, 0xD7, 400, &BTreeSet::new())
        });

        // Whatever the delivery pattern: used_bytes is 0 (nothing
        // admitted), or 400 (exactly one live reservation) — never 800.
        assert!(
            acc.used_bytes == 0 || acc.used_bytes == 400,
            "double-counted quota: {}",
            acc.used_bytes
        );
    });
}

/// Revoked device: every mutating op fails closed at the authorization
/// gate regardless of delivery pattern (REQ-2A-1's model half).
#[test]
fn revoked_device_cannot_mutate() {
    explore(1, |schedule| {
        let mut acc = enrolled_account();
        acc.roster.insert(DEV_A, true); // revoked

        let env = Envelope {
            device: DEV_A,
            account_generation: 0,
            idem: 0x30,
            attempt: 0,
        };
        let r = call(schedule, || {
            acc.reserve(&env, 9, 0xD9, 100, &BTreeSet::new())
        });
        if let Some(result) = r {
            assert!(matches!(result, OpResult::Denied(_)));
        }
        assert_eq!(acc.used_bytes, 0, "revoked device changed quota state");
        assert!(acc.heads.is_empty());
    });
}
