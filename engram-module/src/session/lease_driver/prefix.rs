use super::super::device_lease::{
    self,
    worker_features::{known, note, unknown_member, Feature},
};
use super::{CloudTokenCasPublisher, UploadError};
use crate::{
    cloud::{CloudError, CloudTarget},
    keystore::Keystore,
};
use engram_core::cloud::session_gateway::TokenCasRequest;
use engram_core::cloud::token::TokenBlob;
use engram_core::cloud::v3::session::{Container, Head, Hex, SessionReply, SessionRequest};
use engram_core::cloud::v3::session_wire::{HeadNote, SessionNoteReply};
use engram_core::session_prefix_note::{note_epoch, NoteBinding, PrefixProofs};
use engram_store::EngramStore;

#[cfg(test)]
thread_local! {
    pub(crate) static LEGACY_WITHOUT_NOTE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn binding(ks: &Keystore, session: [u8; 16], token: [u8; 16], epoch: u32) -> NoteBinding {
    NoteBinding {
        account: ks.account_id,
        keyset: ks.keyset_id,
        epoch,
        session,
        token,
    }
}

fn open(ks: &Keystore, session: [u8; 16], token: [u8; 16], note: &[u8]) -> Option<PrefixProofs> {
    let epoch = note_epoch(note)?;
    binding(ks, session, token, epoch).open(ks.bmk_ref_for_epoch(epoch)?, note)
}

/// A takeover has independently verified the token. Fetch its optional note
/// once and don't let malformed optional data invalidate the ordinary head.
pub(crate) fn for_verified_head(
    target: &CloudTarget,
    ks: &Keystore,
    store: &EngramStore,
    session: [u8; 16],
    blob: &TokenBlob,
    expected: &Head,
) -> Result<PrefixProofs, HeadNoteError> {
    let token = blob.object_id;
    if let Some(note) = store
        .session_prefix_note(session, token)
        .map_err(HeadNoteError::Store)?
    {
        return Ok(note
            .and_then(|bytes| open_for_blob(ks, session, blob, &bytes))
            .unwrap_or_default());
    }
    let (proofs, note) = verified_note(target, ks, session, blob, expected)
        .map_err(|_| HeadNoteError::Unavailable)?;
    store
        .remember_session_prefix_note(session, token, note.as_deref())
        .map_err(HeadNoteError::Store)?;
    Ok(proofs)
}

pub(crate) enum HeadNoteError {
    Store(engram_store::EngramStoreError),
    Unavailable,
}

pub(crate) fn verified_note(
    target: &CloudTarget,
    ks: &Keystore,
    session: [u8; 16],
    blob: &TokenBlob,
    expected: &Head,
) -> Result<(PrefixProofs, Option<Vec<u8>>), CloudError> {
    let (container, wire) = if known(target, Feature::PrefixNote) == Some(false) {
        (device_lease::read(target, ks.account_id, session)?.1, None)
    } else {
        match read_note_reply(target, ks.account_id, session)? {
            Some(answer) => answer,
            None => (device_lease::read(target, ks.account_id, session)?.1, None),
        }
    };
    if !container.is_some_and(|c| &c.head == expected) {
        return Err(CloudError::Http(
            "cloud head changed during prefix proof read".into(),
        ));
    }
    Ok(verified_note_bytes(ks, session, blob, wire))
}

fn verified_note_bytes(
    ks: &Keystore,
    session: [u8; 16],
    blob: &TokenBlob,
    note: Option<Vec<u8>>,
) -> (PrefixProofs, Option<Vec<u8>>) {
    if let Some(note) = note {
        if let Some(proofs) = open_for_blob(ks, session, blob, &note) {
            return (proofs, Some(note));
        }
    }
    (PrefixProofs::new(), None)
}

fn open_for_blob(
    ks: &Keystore,
    session: [u8; 16],
    blob: &TokenBlob,
    note: &[u8],
) -> Option<PrefixProofs> {
    let epoch = engram_core::envelope::parse_header(&blob.wire)
        .ok()?
        .key_epoch;
    binding(ks, session, blob.object_id, epoch).open(ks.bmk_ref_for_epoch(epoch)?, note)
}

type NoteReply = (Option<Container>, Option<Vec<u8>>);

/// `Ok(None)` means the Worker rejected the optional member, not that the
/// request failed. The caller verifies the exact head even on that path.
fn read_note_reply(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<Option<NoteReply>, CloudError> {
    let mut reply = match target.v3_session_request_once(
        account,
        &serde_json::json!({
            "operation":"v3.container_read", "session_ref":Hex(session), "with_note":true,
        }),
    ) {
        Ok(reply) => reply,
        Err(error) if unknown_member(&error) => {
            note(target, Feature::PrefixNote, false);
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let wire = reply
        .get_mut("container")
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|c| c.remove("note"));
    let SessionNoteReply::ContainerRead { container, .. } = serde_json::from_value(reply)
        .map_err(|_| CloudError::Http("invalid prefix proof read reply".into()))?;
    note(target, Feature::PrefixNote, true);
    Ok(Some((
        container.map(|c| c.container),
        wire.and_then(|wire| serde_json::from_value::<HeadNote>(wire).ok())
            .map(HeadNote::into_bytes),
    )))
}

pub(super) fn send_cas(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
    request: SessionRequest,
    proof: Option<HeadNote>,
    tail_read: Option<Hex<16>>,
) -> Result<SessionReply, CloudError> {
    let proof = proof.filter(|_| known(target, Feature::PrefixNote) != Some(false));
    if let Some(proof) = proof {
        match device_lease::send_note(target, account, request.clone(), Some(proof), tail_read) {
            Err(error) if unknown_member(&error) => {
                if read_note_reply(target, account, session)?.is_some() {
                    return Err(error);
                }
            }
            reply => return reply,
        }
    }
    device_lease::send_note(target, account, request, None, tail_read)
}

impl CloudTokenCasPublisher<'_> {
    pub(super) fn prepare_prefix_note(
        &self,
        request: &TokenCasRequest,
        encoded: &[u8],
        previous: Option<&Container>,
    ) -> Result<Option<HeadNote>, UploadError> {
        fn store_error(error: engram_store::EngramStoreError) -> UploadError {
            UploadError::Rejected(error.to_string())
        }
        let session = self.session_ref;
        let token = request.new_blob.object_id;
        let trim_revision = self
            .store
            .session_prefix_note_refresh(session)
            .map_err(store_error)?;
        let previous = previous
            .filter(|c| {
                c.head.token_digest.map(|d| d.0) == Some(request.expected_blob_b3)
                    && c.head.seq.checked_add(1) == Some(request.ancestry_header.body.token_seq)
            })
            .and_then(|c| c.head.token_object_id)
            .map(|id| id.0);
        let note = match self
            .store
            .session_prefix_note(session, token)
            .map_err(store_error)?
        {
            Some(saved) => saved,
            None => self.build_prefix_note(request, previous)?,
        };
        self.store
            .put_noted_session_cas_intent_v3(
                session,
                encoded,
                token,
                previous,
                note.as_deref(),
                trim_revision,
            )
            .map_err(store_error)?;
        Ok(note.and_then(HeadNote::new))
    }

    fn build_prefix_note(
        &self,
        request: &TokenCasRequest,
        previous: Option<[u8; 16]>,
    ) -> Result<Option<Vec<u8>>, UploadError> {
        #[cfg(test)]
        if LEGACY_WITHOUT_NOTE.get() {
            return Ok(None);
        }
        fn store_error(error: engram_store::EngramStoreError) -> UploadError {
            UploadError::Rejected(error.to_string())
        }
        let session = self.session_ref;
        let mut proofs = PrefixProofs::new();
        if let Some(previous) = previous {
            if let Some(Some(note)) = self
                .store
                .session_prefix_note(session, previous)
                .map_err(store_error)?
            {
                proofs = open(self.keystore, session, previous, &note).unwrap_or_default();
            }
        }
        let first = if request.ancestry_header.body.token_seq == 1 {
            self.store
                .pending_writer_fold_plan(session)
                .map_err(store_error)?
                .filter(|plan| Some(plan.token_header_hash) == request.ancestry_header.hash().ok())
                .and_then(|plan| plan.confirmed_state)
        } else {
            None
        };
        if proofs.is_empty() && first.is_none() {
            return Ok(None);
        }
        let proofs = self
            .store
            .session_prefix_proofs_for_commit(session, proofs, first.as_ref())
            .map_err(store_error)?;
        if proofs.is_empty() {
            return Ok(None);
        }
        let epoch = engram_core::envelope::parse_header(&request.new_blob.wire)
            .map_err(|_| UploadError::Rejected("invalid token envelope".into()))?
            .key_epoch;
        let bmk = self
            .keystore
            .bmk_ref_for_epoch(epoch)
            .ok_or_else(|| UploadError::Rejected("missing token key epoch".into()))?;
        let mut nonce = [0; 24];
        crate::enrollment::fill_random(&mut nonce)
            .map_err(|(_, message)| UploadError::Rejected(message))?;
        Ok(
            binding(self.keystore, session, request.new_blob.object_id, epoch)
                .seal(bmk, nonce, &proofs),
        )
    }
}
