use std::{collections::BTreeMap, time::Duration};

use engram_store::HubTakeover;
use tokio::time::Instant;

const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(5 * 60);

struct Retry {
    delay: Duration,
    due: Instant,
}

#[derive(Default)]
pub(super) struct StreamRetries(BTreeMap<[u8; 16], BTreeMap<usize, Retry>>);

impl StreamRetries {
    pub(super) fn due(&self, id: [u8; 16], index: usize) -> bool {
        self.0
            .get(&id)
            .and_then(|streams| streams.get(&index))
            .is_none_or(|retry| Instant::now() >= retry.due)
    }

    pub(super) fn has_due(&self, job: &HubTakeover) -> bool {
        job.imported
            .iter()
            .enumerate()
            .any(|(index, imported)| !imported && self.due(job.id, index))
    }

    pub(super) fn defer(&mut self, id: [u8; 16], index: usize) {
        let streams = self.0.entry(id).or_default();
        let delay = streams
            .get(&index)
            .map_or(FIRST_DELAY, |retry| (retry.delay * 2).min(MAX_DELAY));
        streams.insert(
            index,
            Retry {
                delay,
                due: Instant::now() + delay,
            },
        );
    }

    pub(super) fn progress(&mut self, id: [u8; 16], index: usize) {
        if let Some(streams) = self.0.get_mut(&id) {
            streams.remove(&index);
            if streams.is_empty() {
                self.0.remove(&id);
            }
        }
    }

    pub(super) fn forget_cut(&mut self, id: [u8; 16]) {
        self.0.remove(&id);
    }
}
