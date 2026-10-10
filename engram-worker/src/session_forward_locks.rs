//! In-memory locks that order the account object's forwards to its session
//! objects.
//!
//! A Durable Object runs one request at a time but interleaves requests at
//! every await, so a forward that awaits a session object's reply can overlap
//! other requests of the same account. Two orderings matter:
//!
//! - Within one session, a token CAS reads that session's settlement hold,
//!   forwards, and then updates the hold from the reply. A second CAS for the
//!   same session must not run in between, or its head read could drop the
//!   protection of a forward still in flight. `SessionForwardLocks` gives each
//!   session its own lock, so different sessions do not wait on each other.
//! - Purge erases every session store. It must wait for forwards already
//!   sent, and no forward may start while it runs. `SessionPurgeGate` lets
//!   any number of forwards run together and gives purge exclusive use.
//!
//! Both are lost when the object restarts; that is safe because nothing they
//! order outlives the restart (see `forward_session` in `session_routes.rs`).
//!
//! # Lock order
//!
//! Every request that takes more than one of the account object's in-memory
//! locks takes them in this order, so no two requests can each hold one and
//! wait for the other:
//!
//! 1. `purge_finish_writer` (purge route, purge alarm, wipe resume);
//! 2. one session's `SessionForwardLocks` entry (token CAS only);
//! 3. `SessionPurgeGate`: shared by `forward`, exclusive by `purge`.
//!
//! Purge takes 1 and then 3; it never takes 2 and never forwards through
//! `forward_session`, so it waits only for `ForwardPass`es to drop. A token
//! CAS takes 2 and then 3 once per forward, and its `ForwardPass` is dropped
//! when `forward_session` returns, before the next forward asks the gate
//! again. While a `ForwardPass` is held, the request awaits only its own
//! storage transaction and the session object's reply. Neither takes any of
//! these locks: the session object answers a forward without calling this
//! account object (it returns its usage in a reply header), and its
//! settlement delivery runs from its own alarm through `/session-settle`,
//! which takes none of them. So a forward that holds a pass always finishes,
//! and purge, which waits only for passes, always gets the gate. While purge
//! holds the gate it awaits each session object's purge reply; that handler
//! reports usage through `/session-meter`, which also takes none of these
//! locks. A token CAS waiting at the gate while purge runs holds lock 2,
//! which purge never asks for.

use futures_util::lock::{Mutex, MutexGuard, OwnedMutexGuard};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Arc;
use std::task::{Poll, Waker};

/// One lock per session, created on first use and dropped once no request
/// holds or awaits it, so the map holds only sessions with forwards running
/// or waiting. A request that is cancelled while it waits (its client went
/// away) counts as no longer waiting.
#[derive(Default)]
pub struct SessionForwardLocks {
    locks: RefCell<HashMap<[u8; 16], SessionLock>>,
}

#[derive(Default)]
struct SessionLock {
    lock: Arc<Mutex<()>>,
    /// Requests that hold this lock or wait for it. Counted separately from
    /// the `Arc` because a cancelled wait drops its `Arc` clone with no hook
    /// that could then remove the entry.
    users: usize,
}

/// Holds one session's forward lock until dropped. While the lock is still
/// being awaited, `guard` is empty and dropping this ends the wait.
pub struct SessionForwardGuard<'a> {
    locks: &'a SessionForwardLocks,
    session: [u8; 16],
    guard: Option<OwnedMutexGuard<()>>,
}

impl SessionForwardLocks {
    pub async fn lock(&self, session: [u8; 16]) -> SessionForwardGuard<'_> {
        let lock = {
            let mut locks = self.locks.borrow_mut();
            let entry = locks.entry(session).or_default();
            entry.users += 1;
            Arc::clone(&entry.lock)
        };
        // Built before the wait, so if this request is cancelled while it
        // waits, dropping `held` still takes its count back out of the map.
        let mut held = SessionForwardGuard {
            locks: self,
            session,
            guard: None,
        };
        held.guard = Some(lock.lock_owned().await);
        held
    }

    /// How many sessions have a forward holding or waiting for their lock.
    pub fn tracked(&self) -> usize {
        self.locks.borrow().len()
    }
}

impl Drop for SessionForwardGuard<'_> {
    fn drop(&mut self) {
        // Release first (if held), then remove the entry once no request
        // holds or waits for it.
        drop(self.guard.take());
        let mut locks = self.locks.locks.borrow_mut();
        if let Some(entry) = locks.get_mut(&self.session) {
            entry.users -= 1;
            if entry.users == 0 {
                locks.remove(&self.session);
            }
        }
    }
}

/// Shared passage for forwards, exclusive passage for purge.
#[derive(Default)]
pub struct SessionPurgeGate {
    /// Held by purge for its whole session wipe. A forward takes it only
    /// for the moment it needs to register itself.
    entry: Mutex<()>,
    in_flight: Cell<usize>,
    drained: RefCell<Vec<Waker>>,
}

/// Marks one forward as running until dropped.
pub struct ForwardPass<'a> {
    gate: &'a SessionPurgeGate,
}

impl SessionPurgeGate {
    /// Admit one forward. Waits while a purge holds the gate.
    pub async fn forward(&self) -> ForwardPass<'_> {
        let _entry = self.entry.lock().await;
        self.in_flight.set(self.in_flight.get() + 1);
        ForwardPass { gate: self }
    }

    /// Take the gate exclusively: no forward starts until the returned
    /// guard is dropped, and this returns only after every forward that had
    /// already started has finished.
    pub async fn purge(&self) -> MutexGuard<'_, ()> {
        let entry = self.entry.lock().await;
        futures_util::future::poll_fn(|cx| {
            if self.in_flight.get() == 0 {
                return Poll::Ready(());
            }
            let mut drained = self.drained.borrow_mut();
            if !drained.iter().any(|waker| waker.will_wake(cx.waker())) {
                drained.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await;
        entry
    }

    /// How many forwards are running, and whether purge holds the gate.
    pub fn state(&self) -> (usize, bool) {
        (self.in_flight.get(), self.entry.try_lock().is_none())
    }
}

impl Drop for ForwardPass<'_> {
    fn drop(&mut self) {
        let remaining = self.gate.in_flight.get() - 1;
        self.gate.in_flight.set(remaining);
        if remaining == 0 {
            for waker in self.gate.drained.take() {
                waker.wake();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::pin::pin;

    const ONE: [u8; 16] = [1; 16];
    const TWO: [u8; 16] = [2; 16];

    #[test]
    fn different_sessions_hold_their_locks_together_and_one_session_waits() {
        let locks = SessionForwardLocks::default();
        let first = locks.lock(ONE).now_or_never().expect("free lock");
        let other = locks
            .lock(TWO)
            .now_or_never()
            .expect("another session's forward must not wait for this one");
        let mut same = pin!(locks.lock(ONE));
        assert!(
            same.as_mut().now_or_never().is_none(),
            "a second forward for the same session must wait"
        );
        drop(first);
        let again = same
            .now_or_never()
            .expect("the waiting forward runs once the first is done");
        drop((again, other));
        assert_eq!(locks.tracked(), 0, "unused locks are dropped");
    }

    #[test]
    fn a_cancelled_wait_leaves_no_lock_behind() {
        let locks = SessionForwardLocks::default();
        // The last waiter is cancelled after the holder released the lock.
        let first = locks.lock(ONE).now_or_never().expect("free lock");
        let mut waiting = Box::pin(locks.lock(ONE));
        assert!(waiting.as_mut().now_or_never().is_none());
        drop(first);
        assert_eq!(locks.tracked(), 1, "the waiter still counts");
        drop(waiting);
        assert_eq!(
            locks.tracked(),
            0,
            "a cancelled last waiter must not leave its session in the map"
        );
        // The waiter is cancelled while the holder still has the lock.
        let first = locks.lock(TWO).now_or_never().expect("free lock");
        let mut waiting = Box::pin(locks.lock(TWO));
        assert!(waiting.as_mut().now_or_never().is_none());
        drop(waiting);
        drop(first);
        assert_eq!(locks.tracked(), 0);
        // The session's lock still works afterwards.
        let again = locks.lock(ONE).now_or_never().expect("free lock");
        drop(again);
        assert_eq!(locks.tracked(), 0);
    }

    #[test]
    fn purge_waits_for_running_forwards_and_holds_new_ones_back() {
        let gate = SessionPurgeGate::default();
        let one = gate.forward().now_or_never().expect("no purge running");
        let two = gate
            .forward()
            .now_or_never()
            .expect("forwards run together");
        let mut purge = pin!(gate.purge());
        assert!(purge.as_mut().now_or_never().is_none());
        drop(one);
        assert!(
            purge.as_mut().now_or_never().is_none(),
            "purge waits for every running forward"
        );
        drop(two);
        let held = purge.now_or_never().expect("purge runs once forwards end");
        let mut late = pin!(gate.forward());
        assert!(
            late.as_mut().now_or_never().is_none(),
            "no forward starts while purge runs"
        );
        drop(held);
        assert!(late.now_or_never().is_some());
    }
}
