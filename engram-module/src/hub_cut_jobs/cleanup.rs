use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use engram_store::{
    hub_cuts::cleanup::{HistoryCleanup, HistoryCleanupStep},
    EngramStore, EngramStoreError,
};
use tokio::sync::Notify;

const BATCH_PAUSE: std::time::Duration = std::time::Duration::from_millis(5);

#[derive(Default)]
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

pub(super) async fn run(store: &EngramStore) {
    let wake = Arc::new(Notify::new());
    let stop = StopOnDrop::default();
    let _subscription = store.subscribe_history_cleanup({
        let wake = Arc::clone(&wake);
        move || wake.notify_one()
    });
    loop {
        match crate::backup_thread::spawn({
            let store = store.clone();
            let stop = Arc::clone(&stop.0);
            move || sweep(&store, &stop)
        })
        .await
        {
            Ok(Ok(())) => (),
            Ok(Err(error)) => tracing::warn!(%error, "could not reclaim old session history"),
            Err(error) => tracing::warn!(%error, "session history cleanup stopped"),
        }
        // Subscribe before the first pass; a commit during the sweep leaves
        // a permit for another pass, even if the current pass found no work.
        wake.notified().await;
    }
}

fn sweep(store: &EngramStore, stop: &AtomicBool) -> Result<(), EngramStoreError> {
    loop {
        let mut cursor = HistoryCleanup::default();
        let mut removed = false;
        let mut unexplained_copies = 0;
        loop {
            // Blocking work can outlive its Tokio task during shutdown. Stop
            // between transactions, leaving any committed work in place.
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            let HistoryCleanupStep::More {
                deleted,
                unexplained,
            } = store.clean_session_history_step(&mut cursor)?
            else {
                break;
            };
            removed |= deleted != 0;
            unexplained_copies += usize::from(unexplained);
            // The database lock is not fair: without a pause, the next step can
            // take it again before a chat that waits to write gets its turn.
            if deleted != 0 {
                std::thread::sleep(BATCH_PAUSE);
            }
        }
        if !removed {
            if unexplained_copies != 0 {
                tracing::warn!(
                    unexplained_copies,
                    "kept session history with unknown cleanup eligibility"
                );
            }
            return Ok(());
        }
    }
}
