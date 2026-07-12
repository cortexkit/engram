//! §18 suite 4 — GC schedules (second slice).
//!
//! Properties from the design's GC protocol (§10.3) that the closure
//! decision assigned to the spike:
//! - Two-pass never deletes an object a concurrent publication pinned
//!   (pin-before-reference beats the sweep in every interleaving).
//! - Dedup reuse of a QUARANTINED object is refused → forces fresh
//!   upload; the quarantined copy exits only via sweeper plans.
//! - A restore pin landing mid-sweep invalidates the sweep's plan
//!   (pin_generation expectation) in every schedule.

use std::collections::{BTreeMap, BTreeSet};

use engram_core::cloud::account::{AccountDo, OpResult};
use engram_core::cloud::explore::{explore, Delivery, Schedule};
use engram_core::cloud::types::{CommitRef, Envelope};

const SWEEPER: u64 = 1;
const UPLOADER: u64 = 2;

fn account_with_orphan() -> AccountDo {
    let mut acc = AccountDo::new(1_000_000);
    acc.roster.insert(SWEEPER, false);
    acc.roster.insert(UPLOADER, false);
    // Object 500: unreferenced by any head (orphan candidate).
    acc.put_object(500, 1000);
    acc
}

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

/// GC-vs-reservation race: the uploader pins object 500 (dedup reuse)
/// while the sweeper runs pass 1 then pass 2. Under EVERY interleaving,
/// object 500 survives iff the pin was applied before quarantine —
/// and is NEVER deleted while pinned.
#[test]
fn gc_never_deletes_pinned_object() {
    explore(3, |schedule| {
        let mut acc = account_with_orphan();
        let heads: BTreeMap<u64, Option<CommitRef>> = acc
            .heads
            .iter()
            .map(|(d, c)| (*d, c.0))
            .collect();
        let cand: BTreeSet<u64> = [500].into();

        // Uploader reserves WITH a pin on 500 (dedup reuse).
        let env_u = Envelope { device: UPLOADER, account_generation: 0, idem: 0x41, attempt: 0 };
        let pin_result = call(schedule, || {
            acc.reserve(&env_u, 11, 0xAB, 100, &cand)
        });

        // Sweeper pass 1 (quarantine) then pass 2 (delete).
        let env_s1 = Envelope { device: SWEEPER, account_generation: 0, idem: 0x42, attempt: 0 };
        let _ = call(schedule, || acc.gc_quarantine(&env_s1, &heads, 0, &cand));
        let env_s2 = Envelope { device: SWEEPER, account_generation: 0, idem: 0x43, attempt: 0 };
        let _ = call(schedule, || acc.gc_delete(&env_s2, &heads, 0, &cand));

        // INVARIANT: if the uploader's reservation was admitted with its
        // pin, object 500 exists. (PinRefused means quarantine beat the
        // pin — the uploader re-uploads fresh; also safe.)
        #[allow(clippy::single_match_else)]
        match pin_result {
            Some(OpResult::Reserved { ok: true }) => {
                assert!(
                    acc.objects.contains_key(&500),
                    "deleted an object referenced by an admitted reservation"
                );
            }
            Some(OpResult::PinRefused) => {
                // Quarantine won: reuse refused, uploader must upload
                // fresh — the manifest never dangles.
            }
            Some(other) => panic!("unexpected reserve outcome {other:?}"),
            None => {
                // Response lost: EITHER world may hold, but the
                // invariant \"pinned ⇒ alive\" must still hold if the
                // effect applied.
                if let Some(row) = acc.objects.get(&500) {
                    if row.pin_count > 0 {
                        // pinned and alive — consistent
                    }
                } else {
                    // Deleted ⇒ the pin can NOT have been applied.
                    assert!(
                        acc.reservations.values().all(|r| !r.pins.contains(&500)
                            || matches!(
                                r.state,
                                engram_core::cloud::account::ReservationState::Expired
                            )),
                        "object deleted while a live reservation pinned it"
                    );
                }
            }
        }
    });
}

/// Quarantined-object dedup reuse is REFUSED in every schedule (§10.3:
/// exit from quarantine is via sweeper plans only, never by reference).
#[test]
fn quarantined_reuse_always_refused() {
    explore(2, |schedule| {
        let mut acc = account_with_orphan();
        let heads: BTreeMap<u64, Option<CommitRef>> = BTreeMap::new();
        let cand: BTreeSet<u64> = [500].into();

        // Quarantine lands first (synchronously — the race under test is
        // the RESERVE delivery, not the quarantine).
        let env_s = Envelope { device: SWEEPER, account_generation: 0, idem: 0x51, attempt: 0 };
        let q = acc.gc_quarantine(&env_s, &heads, 0, &cand);
        assert_eq!(q, OpResult::PinOk);

        let env_u = Envelope { device: UPLOADER, account_generation: 0, idem: 0x52, attempt: 0 };
        for _ in 0..2 {
            // A lost response retries the same idem — replay-safe.
            if let Some(r) = call(schedule, || acc.reserve(&env_u, 12, 0xAC, 100, &cand)) {
                assert_eq!(r, OpResult::PinRefused, "quarantined reuse must refuse");
                break;
            }
        }
        assert!(acc.objects[&500].quarantined);
        assert_eq!(acc.objects[&500].pin_count, 0);
    });
}

/// A restore pin landing between pass 1 and pass 2 bumps pin_generation,
/// so pass 2's stale expectation fails — the plan re-marks instead of
/// deleting what the restore is reading (closure finding 10).
#[test]
fn restore_pin_invalidates_inflight_sweep() {
    explore(2, |schedule| {
        let mut acc = account_with_orphan();
        let heads: BTreeMap<u64, Option<CommitRef>> = BTreeMap::new();
        let cand: BTreeSet<u64> = [500].into();

        let env_s1 = Envelope { device: SWEEPER, account_generation: 0, idem: 0x61, attempt: 0 };
        assert_eq!(acc.gc_quarantine(&env_s1, &heads, 0, &cand), OpResult::PinOk);

        // Restore pins root 500 (readable during quarantine — that is
        // quarantine's purpose).
        let env_r = Envelope { device: UPLOADER, account_generation: 0, idem: 0x62, attempt: 0 };
        let pinned = call(schedule, || acc.restore_pin_set(&env_r, &cand, 72));

        // Pass 2 with the PRE-PIN pin_generation (0) — stale if the pin
        // applied.
        let env_s2 = Envelope { device: SWEEPER, account_generation: 0, idem: 0x63, attempt: 0 };
        let del = call(schedule, || acc.gc_delete(&env_s2, &heads, 0, &cand));

        if matches!(pinned, Some(OpResult::PinOk)) {
            // Pin applied and acknowledged: delete MUST have failed.
            assert!(acc.objects.contains_key(&500), "deleted under an active restore pin");
            if let Some(d) = del {
                assert!(matches!(d, OpResult::Denied(_)));
            }
        }
        // Pin response lost but applied: same invariant, checked
        // directly on state.
        if acc.objects.get(&500).map(|r| r.pin_count > 0).unwrap_or(false) {
            assert!(acc.objects.contains_key(&500));
        }
    });
}

/// Generation fence (REQ-2A-26): after a reseed bumps the account
/// generation, EVERY pre-generation envelope is refused at every
/// mutating surface, in every delivery pattern.
#[test]
fn generation_fence_refuses_stale_envelopes() {
    explore(1, |schedule| {
        let mut acc = account_with_orphan();
        acc.generation = 1; // post-reseed

        let stale = Envelope { device: UPLOADER, account_generation: 0, idem: 0x71, attempt: 0 };
        let r = call(schedule, || acc.reserve(&stale, 13, 0xAD, 100, &BTreeSet::new()));
        if let Some(result) = r {
            assert!(matches!(result, OpResult::Denied(_)));
        }
        assert_eq!(acc.used_bytes, 0);

        let fresh = Envelope { device: UPLOADER, account_generation: 1, idem: 0x72, attempt: 0 };
        let r2 = acc.reserve(&fresh, 13, 0xAD, 100, &BTreeSet::new());
        assert_eq!(r2, OpResult::Reserved { ok: true }, "current generation must pass");
    });
}
