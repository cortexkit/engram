//! Process-local commit signals. Subscribers re-read state; signals carry no data.

use std::sync::{Arc, Mutex, Weak};

type Signal = dyn Fn() + Send + Sync;

#[derive(Default)]
pub(crate) struct SessionChanges(Mutex<Vec<([u8; 16], Weak<Signal>)>>);

/// Keeps a session commit signal registered until the subscription is dropped.
pub struct SessionChangeSubscription {
    _signal: Arc<Signal>,
}

impl SessionChanges {
    pub(crate) fn subscribe(
        &self,
        session: [u8; 16],
        signal: Arc<Signal>,
    ) -> SessionChangeSubscription {
        let mut entries = self.0.lock().unwrap_or_else(|error| error.into_inner());
        entries.retain(|(_, signal)| signal.strong_count() != 0);
        entries.push((session, Arc::downgrade(&signal)));
        SessionChangeSubscription { _signal: signal }
    }

    pub(crate) fn notify(&self, session: Option<[u8; 16]>) {
        let signals = {
            let mut entries = self.0.lock().unwrap_or_else(|error| error.into_inner());
            let mut signals = Vec::new();
            entries.retain(|(id, signal)| {
                let Some(signal) = signal.upgrade() else {
                    return false;
                };
                if session.is_none_or(|session| session == *id) {
                    signals.push(signal);
                }
                true
            });
            signals
        };
        for signal in signals {
            // A subscriber must never turn an already committed write into an
            // error or poison the registry. No lock is held while it runs.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| signal()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_subscriptions_prune_closed_watches_and_isolate_panics() {
        let changes = SessionChanges::default();
        for _ in 0..1000 {
            drop(changes.subscribe([1; 16], Arc::new(|| {})));
        }
        assert_eq!(changes.0.lock().unwrap().len(), 1);
        changes.notify(None);
        assert!(changes.0.lock().unwrap().is_empty());
        let _panic = changes.subscribe([1; 16], Arc::new(|| panic!("subscriber panic")));
        changes.notify(Some([1; 16]));
        let _healthy = changes.subscribe([1; 16], Arc::new(|| {}));
        assert_eq!(changes.0.lock().unwrap().len(), 2);
    }
}
