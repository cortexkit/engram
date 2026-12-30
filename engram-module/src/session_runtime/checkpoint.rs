use crate::*;
use engram_core::cloud::{session_gateway::TokenCasRequest, v3::session::Uploaded};
use engram_store::CompletedTailUploadRow;
use session::writer::TailUpload;

#[cfg(test)]
mod tests;

type WriterResult<T> = Result<T, (String, String)>;

/// A pre-CAS checkpoint lives only in the journal until all PUTs have receipts.
/// A downgraded writer ignores this field and starts from the confirmed cloud
/// head and retained WAL. It never tries to claim a subset of this batch.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CheckpointBatch {
    request: Vec<u8>,
    tails: Vec<CompletedTailUploadRow>,
    token_claim_seq: u64,
    grant: Option<cloud::SessionUploadBatch>,
    proofs: Vec<Uploaded>,
    #[serde(default)]
    replace_token: bool,
    /// The local history that `tails` name records of.
    #[serde(default)]
    history: engram_store::SessionHistoryGeneration,
}

pub(crate) fn seal_prepared_tail(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    tail: &CompletedTailUploadRow,
) -> WriterResult<TailUpload> {
    let claim = &tail.claim;
    let epoch = u32::try_from(claim.key_epoch)
        .map_err(|e| ("writer_upload_failed".into(), e.to_string()))?;
    let uploader = session::lease_driver::CloudTailUploader {
        target: target.clone(),
        account_id: ks.account_id,
        account_generation: ks.account_generation,
        keyset_id: ks.keyset_id,
        key_epoch: epoch,
        bmk: ks
            .bmk_for_epoch(epoch)
            .ok_or(("keystore_corrupt".into(), "tail key unavailable".into()))?,
    };
    let mut upload = TailUpload {
        object_id: claim.object_id,
        session_ref: claim.session_ref,
        claim_seq: claim.claim_seq,
        first_seq: claim.first_seq,
        last_seq: claim.last_seq,
        bytes: store
            .read_session_wal(claim.session_ref, claim.first_seq, claim.last_seq)
            .map_err(store_error)?,
    };
    upload.bytes = uploader.seal_tail(&upload).map_err(upload_error)?;
    if upload.bytes.len() as u64 != tail.wire_len
        || *blake3::hash(&upload.bytes).as_bytes() != tail.wire_b3
    {
        return Err(failed("prepared tail binding changed".into()));
    }
    Ok(upload)
}

pub(super) fn freeze_checkpoint(
    store: &engram_store::EngramStore,
    session: [u8; 16],
    request: &TokenCasRequest,
    token_claim_seq: u64,
    tails: Vec<CompletedTailUploadRow>,
) -> WriterResult<()> {
    let _lane = FOLD_RECOVERY_LANE
        .lock()
        .map_err(|e| failed(e.to_string()))?;
    let mut journal = read_fold_journal(store, session).map_err(failed)?;
    let batch = CheckpointBatch {
        request: request.encode().map_err(|e| failed(format!("{e:?}")))?,
        tails,
        token_claim_seq,
        grant: None,
        proofs: Vec::new(),
        replace_token: false,
        history: store
            .session_history_generation(session)
            .map_err(store_error)?,
    };
    if journal.checkpoint_batch.replace(batch).is_some() {
        return Err(failed("another checkpoint is pending".into()));
    }
    let tails = &journal.checkpoint_batch.as_ref().unwrap().tails;
    let bytes = serde_json::to_vec(&journal).map_err(|e| failed(e.to_string()))?;
    store
        .freeze_checkpoint_batch(session, tails, &bytes)
        .map_err(store_error)
}

pub(super) fn resume_checkpoint(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    base: &VerifiedSessionHead,
) -> WriterResult<Option<TokenCasRequest>> {
    let Some(batch) = read_fold_journal(store, session)
        .map_err(failed)?
        .checkpoint_batch
    else {
        return Ok(None);
    };
    let request = TokenCasRequest::decode(&batch.request).map_err(|e| failed(format!("{e:?}")))?;
    let signed = &request.ancestry_header.body;
    if base.status["tokenSeq"].as_u64().unwrap_or(0).checked_add(1) != Some(signed.token_seq)
        || base
            .token
            .as_ref()
            .map_or([0; 32], |(blob, _)| blob.object_b3())
            != request.expected_blob_b3
        || signed.account_generation != ks.account_generation
        || signed.holder != ks.device_pseudonym
        || store.writer_claim_seq(session).map_err(store_error)? != Some(batch.token_claim_seq)
        || store
            .session_history_generation(session)
            .map_err(store_error)?
            != batch.history
    {
        // No CAS can have left while the checkpoint is here. A changed head,
        // account generation or local history needs a new proposal from
        // retained WAL.
        edit_batch(store, session, |journal| {
            journal.checkpoint_batch = None;
            Ok(())
        })?;
        return Ok(None);
    }
    if base.status["unexpired"] != true {
        return Err((
            "lease_acquiring".into(),
            "checkpoint lease is not active".into(),
        ));
    }
    // The writer cannot send a token signed for a different term or control
    // head. The slab bindings do not depend on either and can still be saved
    // under the original claim. Leave the old token for abandoned-claim cleanup.
    let keep_token = !batch.replace_token
        && base.status["term"].as_u64() == Some(request.expected_term)
        && signed.control_head == ks.control_head;
    upload_checkpoint(store, target, ks, batch, &request, keep_token)?;
    Ok(keep_token.then_some(request))
}

pub(super) fn upload_frozen_checkpoint(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    request: &TokenCasRequest,
) -> WriterResult<()> {
    let batch = read_fold_journal(store, session)
        .map_err(failed)?
        .checkpoint_batch
        .ok_or_else(|| failed("checkpoint batch missing".into()))?;
    upload_checkpoint(store, target, ks, batch, request, true)
}

fn upload_checkpoint(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    batch: CheckpointBatch,
    request: &TokenCasRequest,
    keep_token: bool,
) -> WriterResult<()> {
    let session = request.ancestry_header.body.session_ref;
    let mut uploads = batch
        .tails
        .iter()
        .map(|tail| seal_prepared_tail(store, target, ks, tail))
        .collect::<Result<Vec<_>, _>>()?;
    uploads.push(TailUpload {
        object_id: request.new_blob.object_id,
        session_ref: session,
        claim_seq: batch.token_claim_seq,
        first_seq: 0,
        last_seq: 0,
        bytes: request.new_blob.wire.clone(),
    });
    let grant = match batch.grant {
        Some(grant) => grant,
        None => match target.claim_session_objects(ks.account_id, &uploads) {
            Ok(grant) => {
                edit_batch(store, session, |journal| {
                    live_batch(journal, &batch.request)?.grant = Some(grant.clone());
                    Ok(())
                })?;
                writer_fold_crash_point("after_checkpoint_claim")?;
                grant
            }
            Err(error) => return checkpoint_refusal(store, session, error),
        },
    };
    let pending: Vec<_> = uploads
        .iter()
        .filter(|upload| keep_token || upload.object_id != request.new_blob.object_id)
        .filter(|upload| {
            !batch
                .proofs
                .iter()
                .any(|proof| proof.object_id.0 == upload.object_id)
        })
        .collect();
    if let Err((replace_token, error)) =
        target.put_checkpoint_objects(&grant, &pending, |upload, result| {
            let proof = match result {
                Ok(proof) => proof,
                Err(error) => {
                    let replace_token = upload.object_id == request.new_blob.object_id
                        && is_object_collision(&error);
                    if replace_token {
                        edit_batch(store, session, |journal| {
                            live_batch(journal, &batch.request)?.replace_token = true;
                            Ok(())
                        })
                        .map_err(|(_, msg)| (false, cloud::CloudError::Http(msg)))?;
                    }
                    return Err((replace_token, error));
                }
            };
            edit_batch(store, session, |journal| {
                live_batch(journal, &batch.request)?.proofs.push(proof);
                Ok(())
            })
            .map_err(|(_, message)| (false, cloud::CloudError::Http(message)))
        })
    {
        if replace_token {
            return Err(upload_error(session::lease_driver::upload_cloud_error(
                error,
            )));
        }
        return checkpoint_refusal(store, session, error);
    }
    writer_fold_crash_point("after_tail")?;
    let _lane = FOLD_RECOVERY_LANE
        .lock()
        .map_err(|e| failed(e.to_string()))?;
    let mut journal = read_fold_journal(store, session).map_err(failed)?;
    let mut saved = journal
        .checkpoint_batch
        .take()
        .filter(|saved| saved.request == batch.request)
        .ok_or_else(|| failed("checkpoint batch changed".into()))?;
    if !keep_token {
        saved
            .proofs
            .retain(|proof| proof.object_id.0 != request.new_blob.object_id);
        uploads.pop();
    }
    if saved.proofs.len() != uploads.len()
        || uploads.iter().any(|upload| {
            !saved.proofs.iter().any(|proof| {
                proof.object_id.0 == upload.object_id && proof.batch_id == grant.batch_id
            })
        })
    {
        return Err(failed(
            "checkpoint upload receipts do not cover the claimed objects".into(),
        ));
    }
    let bytes = serde_json::to_vec(&journal).map_err(|e| failed(e.to_string()))?;
    store
        .promote_checkpoint_batch(
            session,
            keep_token.then_some(saved.request.as_slice()),
            &saved.tails,
            &saved.proofs,
            &bytes,
        )
        .map_err(store_error)?;
    if keep_token {
        writer_fold_crash_point("before_checkpoint_cas")?;
    }
    Ok(())
}

fn is_object_collision(error: &cloud::CloudError) -> bool {
    use session::writer::UploadError;
    matches!(error, cloud::CloudError::Rejected(status, body) if matches!(
        UploadError::from_status_body(*status, body),
        UploadError::ObjectExists | UploadError::ObjectBeingDeleted
    ))
}

fn checkpoint_refusal(
    store: &engram_store::EngramStore,
    session: [u8; 16],
    error: cloud::CloudError,
) -> WriterResult<()> {
    let error = session::lease_driver::upload_cloud_error(error);
    if error.claim_needs_fresh_id() {
        // The rejected object cannot be replaced inside the same claim. No
        // object in this batch was published; replay from WAL with new IDs.
        edit_batch(store, session, |journal| {
            journal.checkpoint_batch = None;
            Ok(())
        })?;
    }
    Err(upload_error(error))
}

fn live_batch<'a>(
    journal: &'a mut FoldRecoveryJournal,
    request: &[u8],
) -> WriterResult<&'a mut CheckpointBatch> {
    journal
        .checkpoint_batch
        .as_mut()
        .filter(|batch| batch.request == request)
        .ok_or_else(|| failed("checkpoint batch changed".into()))
}

fn failed(error: String) -> (String, String) {
    ("writer_upload_failed".into(), error)
}

fn upload_error(error: session::writer::UploadError) -> (String, String) {
    session_upload_error(error, "writer_upload_failed")
}

fn edit_batch<T>(
    store: &engram_store::EngramStore,
    session: [u8; 16],
    change: impl FnOnce(&mut FoldRecoveryJournal) -> WriterResult<T>,
) -> WriterResult<T> {
    let _lane = FOLD_RECOVERY_LANE
        .lock()
        .map_err(|e| failed(e.to_string()))?;
    let mut journal = read_fold_journal(store, session).map_err(failed)?;
    let result = change(&mut journal)?;
    write_fold_journal(store, session, &journal).map_err(failed)?;
    Ok(result)
}
