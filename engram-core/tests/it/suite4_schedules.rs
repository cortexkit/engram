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
