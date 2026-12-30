use super::{cloud::Gateway, Failure, Result};
use engram_core::control::{self, ControlRecord, RosterState};
use std::sync::{Arc, Mutex};

/// A verified public prefix saves rereading hundreds of pages on large
/// accounts. The last cached record is read from the Worker on every use;
/// neither the existence of this prefix nor its age proves current standing.
#[derive(Default)]
pub(super) struct History(Mutex<Option<Cached>>);

type Records = Arc<Vec<ControlRecord>>;
type Cached = ([u8; 16], Records);

impl History {
    pub(super) fn clear(&self) {
        *self.0.lock().unwrap() = None;
    }

    pub(super) fn retain_account(&self, account: [u8; 16]) {
        let mut slot = self.0.lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|(cached_account, _)| *cached_account != account)
        {
            *slot = None;
        }
    }

    pub(super) async fn latest(
        &self,
        gateway: &Gateway,
        account: [u8; 16],
    ) -> Result<(Records, RosterState)> {
        let cached = self
            .0
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(cached_account, _)| *cached_account == account)
            .map(|(_, history)| Arc::clone(history));
        let chain = if let Some(prefix) = cached {
            let tip = prefix.last().ok_or(Failure::Unreachable)?;
            let tail = gateway
                .chain(tip.seq)
                .await
                .inspect_err(|error| self.clear_unless_limited(error))?;
            if tail.first().is_some_and(|record| record == tip) {
                if tail.len() == 1 {
                    prefix
                } else {
                    let mut joined = prefix.as_ref().clone();
                    joined.extend(tail.into_iter().skip(1));
                    match verify(account, &joined) {
                        Ok(_) => Arc::new(joined),
                        Err(_) => self.read_full(gateway).await?,
                    }
                }
            } else {
                self.read_full(gateway).await?
            }
        } else {
            self.read_full(gateway).await?
        };
        let roster = verify(account, &chain).inspect_err(|_| self.clear())?;
        *self.0.lock().unwrap() = Some((account, Arc::clone(&chain)));
        Ok((chain, roster))
    }

    async fn read_full(&self, gateway: &Gateway) -> Result<Records> {
        self.clear();
        gateway.chain(0).await.map(Arc::new)
    }

    pub(super) async fn verify_tip(&self, gateway: &Gateway, roster: &RosterState) -> Result<()> {
        let current = gateway
            .chain(roster.head_seq)
            .await
            .inspect_err(|error| self.clear_unless_limited(error))?;
        match current.as_slice() {
            [tip] if control::record_hash(tip) == roster.head => Ok(()),
            [tip, ..] if control::record_hash(tip) == roster.head => Err(Failure::Head),
            _ => {
                self.clear();
                Err(Failure::Head)
            }
        }
    }

    fn clear_unless_limited(&self, error: &Failure) {
        if !matches!(error, Failure::RateLimited(_)) {
            self.clear();
        }
    }
}

fn verify(account: [u8; 16], chain: &[ControlRecord]) -> Result<RosterState> {
    control::verify_chain(chain)
        .ok()
        .filter(|roster| roster.account_id == account)
        .ok_or(Failure::Unreachable)
}
