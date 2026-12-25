use std::{collections::BTreeMap, ops::Range};

use engram_store::{hub_cuts::HubSourceReadError as Error, EngramStore, HubFrameRange};
use serde_json::Value;

use crate::{
    cloud::CloudTarget,
    keystore::Keystore,
    session::{
        read_cache::ReadCache,
        state::{FoldReadError, FoldedRange},
    },
    session_door, EngramState, TokenReadError,
};

pub(crate) fn seal_store(state: &EngramState, store: &EngramStore) -> Result<EngramStore, Value> {
    // Sealing needs the enrollment on disk, not a vault lookup or sign-in.
    let enrolled = state
        .reporting_enrollment(false)
        .map_err(|message| serde_json::json!({"error":"unavailable","message":message}))?;
    if enrolled.is_some_and(|enrollment| {
        !enrollment.state.cloud_purged
            && (enrollment.state.cloud_account || enrollment.state.cloud_quota_bytes.is_some())
    }) {
        store.enrollment_scope().map_err(super::door_store)
    } else {
        Ok(store.clone())
    }
}

struct Cloud {
    target: CloudTarget,
    cache: ReadCache,
    account: [u8; 16],
    device: [u8; 16],
    records: FoldedRange,
}

/// A reader for one source stream, with no cloud work unless a record is
/// missing from the WAL. Keep the same authenticated fold across its pages.
#[derive(Default)]
pub(super) struct Reader(Option<Cloud>);

impl Reader {
    pub(super) fn frame(
        &mut self,
        state: Option<&EngramState>,
        store: &EngramStore,
        session: [u8; 16],
        stream: &str,
        indexed: HubFrameRange<'_>,
        take: Range<u64>,
    ) -> Result<Vec<u8>, Error> {
        let frame = store.read_hub_source_frame(session, stream, indexed, take, |missing| {
            self.fetch(state.ok_or(Error::Gone)?, session, stream, missing)
        });
        // The cloud backup can end after the seal, and with it the only copy of
        // the older part. A person can understand that, unlike a missing range.
        if matches!(frame, Err(Error::Gone)) && store.session_history_is_lost(session, stream)? {
            return Err(Error::Lost);
        }
        frame
    }

    fn fetch(
        &mut self,
        state: &EngramState,
        session: [u8; 16],
        stream: &str,
        seqs: &[u64],
    ) -> Result<BTreeMap<u64, Vec<u8>>, Error> {
        let ks = state
            .enrollment_checked()
            .map_err(|(_, message)| Error::Unavailable(message))?
            .filter(|ks| ks.is_cloud_enrollment() && !ks.cloud_purged)
            .ok_or(Error::Gone)?;
        if self.0.is_none() {
            self.0 = Some(Cloud::open(state, &ks, session, stream)?);
        }
        let cloud = self.0.as_mut().expect("opened on first use");
        if (ks.account_id, ks.device_pseudonym) != (cloud.account, cloud.device) {
            return Err(Error::Gone);
        }
        cloud
            .records
            .read(&cloud.target, &ks, stream, Some(&cloud.cache), seqs)
            .map_err(fold_error)
    }
}

impl Cloud {
    fn open(
        state: &EngramState,
        ks: &Keystore,
        session: [u8; 16],
        stream: &str,
    ) -> Result<Self, Error> {
        let target = state
            .session_door_cloud_target(ks)
            .ok_or_else(|| Error::Unavailable("cloud target is unavailable".into()))?;
        let cache = session_door::read_cache(state, ks, session)
            .map_err(|(_, message)| Error::Unavailable(message))?;
        let (_, token) = crate::read_current_session_token_classified(
            &target,
            ks,
            session,
            Some(&cache),
            crate::ObjectReadCaller::CutMove,
        )
        .map_err(|error| match error {
            TokenReadError::Gone(_) => Error::Gone,
            TokenReadError::Untrusted(_) => Error::Untrusted,
            TokenReadError::Unavailable(message) => Error::Unavailable(message),
        })?
        .ok_or(Error::Gone)?;
        if token.body.holder != ks.device_pseudonym {
            return Err(Error::Gone);
        }
        let records = FoldedRange::open(
            &target,
            ks,
            &token.body,
            stream,
            Some(&cache),
            crate::ObjectReadCaller::CutMove,
        )
        .map_err(fold_error)?;
        Ok(Self {
            target,
            cache,
            account: ks.account_id,
            device: ks.device_pseudonym,
            records,
        })
    }
}

fn fold_error(error: FoldReadError) -> Error {
    match error {
        FoldReadError::Gone(_) => Error::Gone,
        FoldReadError::Mismatch(_) => Error::Mismatch,
        FoldReadError::Unavailable(message) => Error::Unavailable(message),
    }
}

pub(super) fn door_error(error: Error) -> Value {
    match error {
        // The computer that reads a sealed cut doesn't act on the reason.
        Error::Gone | Error::Lost => serde_json::json!({"error":"cut_range_not_local"}),
        Error::Untrusted => {
            let mut refusal = serde_json::json!({"error":"cut_history_untrusted"});
            crate::cut_ops::add_sentence(&mut refusal, "cut_history_untrusted");
            refusal
        }
        Error::Mismatch => serde_json::json!({"error":"cut_digest_mismatch"}),
        Error::Unavailable(message) => serde_json::json!({"error":"unavailable","message":message}),
        Error::Store(error) => super::door_store(error),
    }
}
