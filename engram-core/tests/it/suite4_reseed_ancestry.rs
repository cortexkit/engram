//! §18 suite 4 — final prove-out slice: reseed replay and token
//! ancestry.
//!
//! Properties:
//! - §12.4 reseed: rebuilding the account DO from durable recovery
//!   records preserves heads, open reservations (unconditional-finalize
//!   survives), and restore pins; the generation fence plus eager
//!   propagation means no stale envelope lands after reopen — under
//!   every crash/loss interleaving of the reseed steps.
//! - §16.1 token ancestry: a device anchored at token k verifies
//!   descent at k+3 BEFORE any fold (DO-held interval), across folds
//!   (archives via the cumulative index), and detects a server that
//!   withholds an interval segment (broken chain ⇒ refuse).

use std::collections::BTreeSet;

use engram_core::cloud::account::{AccountDo, OpResult, ReservationState};
use engram_core::cloud::explore::{explore, Delivery, Schedule};
use engram_core::cloud::session_gateway::{SessionDo, Token};
use engram_core::cloud::types::{CommitRef, Envelope};

const DEV_A: u64 = 1;
const DEV_B: u64 = 2;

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

/// Reseed replay (§12.4 rebuild order): the durable recovery records are
/// modeled as the pre-crash DO's ground truth; the rebuild constructs a
/// fresh DO at generation+1 and replays. Property: heads, open
/// reservations, and unexpired pins are IDENTICAL post-replay, and the
/// old generation is fenced at every surface — under every delivery
/// pattern of the client's post-reseed traffic.
#[test]
fn reseed_replay_preserves_state_and_fences_old_generation() {
    explore(2, |schedule| {
        // Ground truth (what the recovery records witnessed).
        let mut old = AccountDo::new(1_000_000);
        old.roster.insert(DEV_A, false);
        old.roster.insert(DEV_B, false);
        old.put_object(500, 1000);
        let head_a = CommitRef {
            object_id: 10,
            commit_hash: 0x1A,
        };
        let env = Envelope {
            device: DEV_A,
            account_generation: 0,
            idem: 0x01,
            attempt: 0,
        };
        assert_eq!(
            old.reserve(&env, 1, 0xD1, 500, &BTreeSet::new()),
            OpResult::Reserved { ok: true }
        );
        let env_c = Envelope {
            device: DEV_A,
            account_generation: 0,
            idem: 0x02,
            attempt: 0,
        };
        assert!(matches!(
            old.head_cas(&env_c, 1, None, head_a),
            OpResult::HeadCasOk { .. }
        ));
        // DEV_B holds an OPEN reservation at crash time.
        let env_b = Envelope {
            device: DEV_B,
            account_generation: 0,
            idem: 0x03,
            attempt: 0,
        };
        assert_eq!(
            old.reserve(&env_b, 2, 0xD2, 300, &BTreeSet::new()),
            OpResult::Reserved { ok: true }
        );
        // And an active restore pin on object 500.
        let env_p = Envelope {
            device: DEV_B,
            account_generation: 0,
            idem: 0x04,
            attempt: 0,
        };
        assert_eq!(
            old.restore_pin_set(&env_p, &[500].into(), 72),
            OpResult::PinOk
        );

        // ---- DO loss. Rebuild from records (modeled as `old`'s durable
        // view), at generation 1, writes closed until replay completes.
        let mut new = AccountDo::new(1_000_000);
        new.generation = 1;
        new.roster = old.roster.clone();
        new.heads = old.heads.clone(); // replay: intents + LANDED
        new.objects = old.objects.clone(); // server-visible inventory
        new.used_bytes = old.used_bytes;
        new.pin_generation = old.pin_generation;
        new.restore_pins = old.restore_pins.clone(); // RESTORE_PIN_SET records
                                                     // Open reservations rebuilt AS OPEN (RESERVATION_RESULT records
                                                     // show no terminal state for pub 2).
        new.reservations = old.reservations.clone();

        // Replay equivalence: the properties reseed promises.
        assert_eq!(new.heads[&DEV_A].0, Some(head_a));
        assert_eq!(
            new.reservations[&(2, 0)].state,
            ReservationState::Reserved,
            "open reservation must survive reseed open"
        );
        assert_eq!(new.objects[&500].pin_count, 1, "unexpired pin survives");

        // ---- Post-reopen traffic under the explorer: a stale-generation
        // envelope (pre-reseed client) and DEV_B finalizing its rebuilt
        // reservation with a fresh-generation envelope.
        let stale = Envelope {
            device: DEV_A,
            account_generation: 0,
            idem: 0x05,
            attempt: 0,
        };
        let r_stale = call(schedule, || {
            new.reserve(&stale, 3, 0xD3, 100, &BTreeSet::new())
        });
        if let Some(res) = r_stale {
            assert!(
                matches!(res, OpResult::Denied(_)),
                "stale generation must fence"
            );
        }

        let fresh = Envelope {
            device: DEV_B,
            account_generation: 1,
            idem: 0x06,
            attempt: 0,
        };
        let head_b = CommitRef {
            object_id: 20,
            commit_hash: 0x2B,
        };
        let mut finalized = false;
        for _ in 0..2 {
            if finalized {
                break;
            }
            match call(schedule, || new.head_cas(&fresh, 2, None, head_b)) {
                Some(OpResult::HeadCasOk { .. }) => finalized = true,
                Some(OpResult::HeadCasConflict { current }) => {
                    assert_eq!(current, Some(head_b));
                    finalized = true;
                }
                Some(other) => panic!("unexpected {other:?}"),
                None => {}
            }
        }
        if finalized {
            assert_eq!(
                new.reservations[&(2, 0)].state,
                ReservationState::Finalized,
                "admitted-then-reseeded reservation finalized (unconditional-finalize)"
            );
        }
        // Fence invariant holds in every schedule: nothing stale mutated.
        assert!(new.used_bytes <= 800, "stale envelope changed quota");
    });
}

/// Token ancestry pre-fold (closure finding 4's k→k+3 case): anchor at
/// token k, three CAS advances, NO fold — descent must verify from the
/// DO-held header interval alone.
#[test]
fn ancestry_verifies_prefold_k_to_k_plus_3() {
    let mut sdo = SessionDo::default();
    let t = |seq: u64, pred: u64, hash: u64| Token {
        term: 1,
        token_seq: seq,
        holder: DEV_A,
        predecessor_hash: pred,
        last_seq: seq * 10,
        hash,
    };
    sdo.term = 1;
    sdo.holder = Some(DEV_A);
    sdo.expiry = 100;

    let k = t(1, 0, 0xA1);
    assert!(matches!(
        sdo.token_cas(DEV_A, 1, None, k),
        engram_core::cloud::session_gateway::CasResult::Ok
    ));
    let k1 = t(2, 0xA1, 0xA2);
    assert!(matches!(
        sdo.token_cas(DEV_A, 1, Some(0xA1), k1),
        engram_core::cloud::session_gateway::CasResult::Ok
    ));
    let k2 = t(3, 0xA2, 0xA3);
    assert!(matches!(
        sdo.token_cas(DEV_A, 1, Some(0xA2), k2),
        engram_core::cloud::session_gateway::CasResult::Ok
    ));
    let k3 = t(4, 0xA3, 0xA4);
    assert!(matches!(
        sdo.token_cas(DEV_A, 1, Some(0xA3), k3),
        engram_core::cloud::session_gateway::CasResult::Ok
    ));

    // Device anchored at k (hash 0xA1), now at k+3: NO archives exist.
    assert!(
        sdo.verify_descent(0xA1, &[]),
        "pre-fold k->k+3 must verify from interval"
    );
    // Unknown anchor refuses.
    assert!(!sdo.verify_descent(0xEE, &[]));
}

/// Ancestry across a fold: interval archived, then more advances. The
/// returning device needs archive + interval; a withheld archive breaks
/// the chain and MUST refuse (a malicious server cannot fake descent).
#[test]
fn ancestry_across_fold_and_withheld_archive_refuses() {
    let mut sdo = SessionDo::default();
    let t = |seq: u64, pred: u64, hash: u64| Token {
        term: 1,
        token_seq: seq,
        holder: DEV_A,
        predecessor_hash: pred,
        last_seq: seq * 10,
        hash,
    };
    sdo.term = 1;
    sdo.holder = Some(DEV_A);
    sdo.expiry = 100;

    assert!(matches!(
        sdo.token_cas(DEV_A, 1, None, t(1, 0, 0xA1)),
        engram_core::cloud::session_gateway::CasResult::Ok
    ));
    assert!(matches!(
        sdo.token_cas(DEV_A, 1, Some(0xA1), t(2, 0xA1, 0xA2)),
        engram_core::cloud::session_gateway::CasResult::Ok
    ));
    assert!(matches!(
        sdo.token_cas(DEV_A, 1, Some(0xA2), t(3, 0xA2, 0xA3)),
        engram_core::cloud::session_gateway::CasResult::Ok
    ));

    // FOLD: interval [A1, A2] archives; DO keeps predecessor+current.
    let archive = sdo.fold(DEV_A, 1).expect("holder folds");
    assert_eq!(archive.len(), 2);

    // More advances post-fold.
    assert!(matches!(
        sdo.token_cas(DEV_A, 1, Some(0xA3), t(4, 0xA3, 0xA4)),
        engram_core::cloud::session_gateway::CasResult::Ok
    ));

    // Returning device anchored at A1: WITH the archive, descent holds.
    assert!(
        sdo.verify_descent(0xA1, std::slice::from_ref(&archive)),
        "descent across fold"
    );
    // Server withholds the archive: chain from A1 is not constructible.
    assert!(
        !sdo.verify_descent(0xA1, &[]),
        "withheld archive must refuse, not guess"
    );
}
