use engram_core::cloud::v3::refusal::{Refusal as WorkerRefusal, RefusalReply};
use engram_store::{EngramStore, GenerationRow};

use crate::{
    cloud::{CloudTarget, PublishRefusal},
    keystore::{Keystore, KeystoreFile},
    restore_runtime::confirmed::reuse::{self, ReadError, RestoreReuse, SavedSource},
    store_error, EngramState,
};

use super::recovery::finish_staged_plan_retirement;

type Refusal = (String, String);

pub(super) struct CapturedSources {
    pub bytes: Vec<u8>,
    restored: RestoreReuse,
}

pub(super) fn is_source_refusal(refusal: &PublishRefusal) -> bool {
    refusal.code == "reuse_not_in_source"
        || RefusalReply::decode(refusal.status, refusal.detail.as_bytes()).is_some_and(|reply| {
            matches!(
                reply.code,
                WorkerRefusal::SourceNotRetained | WorkerRefusal::ReuseNotInSource
            )
        })
}

impl CapturedSources {
    pub fn read(store: &EngramStore, attempt: [u8; 16]) -> Result<Option<Self>, Refusal> {
        let Some(bytes) = store.publication_sources(attempt).map_err(store_error)? else {
            return Ok(None);
        };
        let sources: Vec<SavedSource> = serde_json::from_slice(&bytes)
            .map_err(|error| ("cloud_publish_failed".into(), error.to_string()))?;
        Ok(sources
            .into_iter()
            .find_map(|source| source.restored)
            .map(|restored| Self { bytes, restored }))
    }

    pub fn note(
        &self,
        state: &EngramState,
        ks: &Keystore,
    ) -> Result<Option<RestoreReuse>, Refusal> {
        // A rank can identify different contents after a wipe. Compare the
        // complete identity that the staged generation actually relied on.
        Ok(reuse::read(state)?.filter(|note| note.belongs_to(ks) && note == &self.restored))
    }
}

pub(super) fn source_lost(
    state: &EngramState,
    target: &CloudTarget,
    ks: &Keystore,
    note: &RestoreReuse,
) -> Result<bool, Refusal> {
    // Neither refusal names the offending source. A refusal about our own
    // prior backup must not discard the restored one.
    match note.check_retained(target, ks) {
        Ok(()) => Ok(false),
        Err(ReadError::Missing | ReadError::Damaged) => {
            reuse::forget(state, Some(note))?;
            Ok(true)
        }
        Err(ReadError::Unanswered) => Err((
            engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE.into(),
            "Cloud storage did not answer whether the restored backup is still available.".into(),
        )),
    }
}

pub(super) fn retire(
    store: &EngramStore,
    kf: &KeystoreFile,
    generation: &GenerationRow,
) -> Result<Refusal, Refusal> {
    store
        .delete_generation(generation.device_seq, "stale_publication_base")
        .map_err(store_error)?;
    finish_staged_plan_retirement(
        kf,
        generation.device_seq,
        generation.pub_id,
        "the backup restored here is no longer available for reuse",
    );
    Ok(("stale_publication_base".into(),
        "The backup restored here is no longer available for reuse. The backup must be captured again.".into()))
}
