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

use futures_util::lock::{Mutex, MutexGuard, OwnedMutexGuard};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Arc;
use std::task::{Poll, Waker};

/// One lock per session, created on first use and dropped once no request
/// holds or awaits it, so the map holds only sessions with forwards running.
#[derive(Default)]
pub struct SessionForwardLocks {
    locks: RefCell<HashMap<[u8; 16], Arc<Mutex<()>>>>,
}

/// Holds one session's forward lock until dropped.
pub struct SessionForwardGuard<'a> {
    locks: &'a SessionForwardLocks,
    session: [u8; 16],
    guard: Option<OwnedMutexGuard<()>>,
}

impl SessionForwardLocks {
    pub async fn lock(&self, session: [u8; 16]) -> SessionForwardGuard<'_> {
        let lock = Arc::clone(self.locks.borrow_mut().entry(session).or_default());
        let guard = lock.lock_owned().await;
        SessionForwardGuard {
            locks: self,
            session,
            guard: Some(guard),
        }
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.locks.borrow().len()
    }
}

impl Drop for SessionForwardGuard<'_> {
    fn drop(&mut self) {
        // Release first, which also drops this guard's reference. A request
        // still waiting for the lock holds its own reference, so the entry
        // is removed only when the map's reference is the last one.
        drop(self.guard.take());
        let mut locks = self.locks.locks.borrow_mut();
        if locks
            .get(&self.session)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            locks.remove(&self.session);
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
