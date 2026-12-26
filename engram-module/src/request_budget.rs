use std::sync::Arc;
use subc_protocol::HEADER_LEN;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const INPUT_BYTES: usize = 128 * 1024 * 1024;

/// Counts admitted route request bytes across the module, not the current
/// frame being read, decoded allocations, or reply bytes.
pub(crate) struct RequestBudget(Arc<Semaphore>);

impl RequestBudget {
    fn new(bytes: usize) -> Self {
        Self(Arc::new(Semaphore::new(bytes)))
    }

    pub(crate) fn try_admit(&self, body_len: usize) -> Option<OwnedSemaphorePermit> {
        let bytes = u32::try_from(body_len.checked_add(HEADER_LEN)?).ok()?;
        Arc::clone(&self.0).try_acquire_many_owned(bytes).ok()
    }
}

impl Default for RequestBudget {
    fn default() -> Self {
        Self::new(INPUT_BYTES)
    }
}

#[cfg(test)]
mod tests;
