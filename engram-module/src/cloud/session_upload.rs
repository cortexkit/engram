use super::*;
use crate::session::writer::{session_claim_client_key, TailUpload};
use engram_core::client_ops::PublishClaim;
use engram_core::cloud::v3::{
    claim::{ClaimHeader, CLAIM_HEADER},
    session::{Hex, Uploaded},
    session_wire::{Envelope, Reply, Request},
};

/// The Worker's claim MACs are positional, in sorted object ID order. Bind each
/// to the exact claimed object before any PUT; PUT replies can arrive in any order.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct SessionUploadBatch {
    pub(crate) batch_id: Hex<16>,
    pub(crate) expires_at: u64,
    claims: Vec<PublishClaim>,
    macs: Vec<Hex<16>>,
}

fn binding(upload: &TailUpload) -> Result<PublishClaim, CloudError> {
    let metadata = engram_core::envelope::parse_header(&upload.bytes)
        .map_err(|_| CloudError::Http("invalid session object envelope".into()))?;
    Ok(PublishClaim {
        object_id: upload.object_id,
        object_type: metadata.object_type as u8,
        wire_len: upload.bytes.len() as u64,
        wire_b3: *blake3::hash(&upload.bytes).as_bytes(),
    })
}

impl CloudTarget {
    pub fn put_session_tail(
        &self,
        account: [u8; 16],
        generation: u32,
        upload: TailUpload,
    ) -> Result<(), CloudError> {
        self.put_session_fold_batch(account, generation, std::slice::from_ref(&upload))
    }

    pub fn put_session_fold_batch(
        &self,
        account: [u8; 16],
        _generation: u32,
        uploads: &[TailUpload],
    ) -> Result<(), CloudError> {
        let batch = self.claim_session_objects(account, uploads)?;
        let mut ordered: Vec<_> = uploads.iter().collect();
        ordered.sort_unstable_by_key(|upload| upload.object_id);
        for upload in ordered {
            let proof = self.put_claimed_session_object(&batch, upload)?;
            self.remember_session_upload(account, upload, proof)?;
        }
        Ok(())
    }

    pub(crate) fn claim_session_objects(
        &self,
        account: [u8; 16],
        uploads: &[TailUpload],
    ) -> Result<SessionUploadBatch, CloudError> {
        let session = uploads
            .first()
            .ok_or_else(|| CloudError::Http("empty session batch".into()))?
            .session_ref;
        if uploads.iter().any(|upload| upload.session_ref != session) {
            return Err(CloudError::Http("mixed session batch".into()));
        }
        let mut claims = uploads.iter().map(binding).collect::<Result<Vec<_>, _>>()?;
        claims.sort_unstable_by_key(|claim| claim.object_id);
        let runtime = self.session_runtime(account)?;
        let (term, instance, device) = {
            let runtime = runtime.lock().expect("device lease");
            let (term, instance) = runtime.writer()?;
            let device = runtime
                .device()
                .ok_or_else(|| CloudError::Http("session requires device credentials".into()))?;
            (term, instance, device)
        };
        // The key leaves out the term and process so that a restarted daemon
        // replays its own open batch after an ambiguous claim response.
        let client_key = session_claim_client_key(session, device, &claims);
        let body = serde_json::to_value(Envelope {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance),
            request: Request::ClaimBatch {
                client_key: Hex(client_key),
                claims: claims.clone(),
            },
        })
        .map_err(|e| CloudError::Http(e.to_string()))?;
        let started = crate::session::device_lease::GrantTime::now();
        let reply: Reply = serde_json::from_value(self.v3_session_request(account, &body)?)
            .map_err(|_| CloudError::Http("invalid session claim reply".into()))?;
        runtime.lock().expect("device lease").traffic(term, started);
        let Reply::Claimed {
            batch_id,
            expires_at,
            receipts: macs,
        } = reply
        else {
            return Err(CloudError::Http("unexpected claim reply".into()));
        };
        if macs.len() != claims.len() {
            return Err(CloudError::Http("invalid claim receipt count".into()));
        }
        Ok(SessionUploadBatch {
            batch_id,
            expires_at,
            claims,
            macs,
        })
    }

    pub(crate) fn put_claimed_session_object(
        &self,
        batch: &SessionUploadBatch,
        upload: &TailUpload,
    ) -> Result<Uploaded, CloudError> {
        let index = batch
            .claims
            .binary_search_by_key(&upload.object_id, |claim| claim.object_id)
            .map_err(|_| CloudError::Http("object missing from its session claim".into()))?;
        let claim = &batch.claims[index];
        if *claim != binding(upload)? {
            return Err(CloudError::Http("session claim binding changed".into()));
        }
        let mac = batch
            .macs
            .get(index)
            .ok_or_else(|| CloudError::Http("session claim MAC missing".into()))?;
        let header = ClaimHeader {
            batch_id: batch.batch_id.0,
            object_type: claim.object_type,
            wire_len: claim.wire_len,
            wire_b3: claim.wire_b3,
            expires_at: batch.expires_at,
            mac: mac.0,
        }
        .encode();
        let stoppable = self
            .upload_stop
            .as_ref()
            .map(|stop| Ok::<_, CloudError>((stop, cut_off::CutOffClient::new()?)))
            .transpose()?;
        let bytes = Bytes::copy_from_slice(&upload.bytes);
        let (stored, _) = retry_on_upload(
            "v3 session upload",
            |_| Ok(()),
            || {
                let url = format!("{}/o/{}", self.base_url, hex(&upload.object_id));
                let reply = if let Some((stop, wire)) = &stoppable {
                    // A partial request is sent again on the next pass.
                    self.refuse_stopped_upload()?;
                    let request = wire
                        .client()
                        .put(url)
                        .bearer_auth(self.bearer()?)
                        .header(CLAIM_HEADER, &header)
                        .body(bytes.clone());
                    wire.send_unless_stopped(request, || stop.since())
                        .ok_or(CloudError::SteppedAside)?
                        .and_then(refuse_edge_loss)?
                } else {
                    exchange(
                        self.client()
                            .put(url)
                            .bearer_auth(self.bearer()?)
                            .header(CLAIM_HEADER, &header)
                            .body(bytes.clone()),
                    )?
                };
                if reply.status != 200 {
                    return Err(AttemptError::UploadReply(CloudError::Rejected(
                        reply.status,
                        reply.error_text(),
                    )));
                }
                serde_json::from_slice::<engram_core::cloud::v3::publish_wire::Stored>(&reply.body)
                    .map_err(|e| CloudError::Http(e.to_string()).into())
            },
        )?;
        if !stored.stored {
            return Err(CloudError::Http("session object was not stored".into()));
        }
        Ok(Uploaded {
            object_id: Hex(upload.object_id),
            batch_id: batch.batch_id,
            receipt: stored.receipt,
        })
    }

    /// Upload the ordinary slab/token pair concurrently and persist each result
    /// as it arrives, even if its sibling failed. Wider folds upload serially.
    pub(crate) fn put_checkpoint_objects<E>(
        &self,
        batch: &SessionUploadBatch,
        pending: &[&TailUpload],
        mut completed: impl FnMut(&TailUpload, Result<Uploaded, CloudError>) -> Result<(), E>,
    ) -> Result<(), E> {
        if pending.len() != 2 {
            for upload in pending {
                completed(upload, self.put_claimed_session_object(batch, upload))?;
            }
            return Ok(());
        }
        std::thread::scope(|scope| {
            let (send, receive) = std::sync::mpsc::channel();
            for &upload in pending {
                let send = send.clone();
                scope.spawn(move || {
                    let _ = send.send((upload, self.put_claimed_session_object(batch, upload)));
                });
            }
            drop(send);
            let mut first_error = None;
            for (upload, result) in receive {
                if let Err(error) = completed(upload, result) {
                    first_error.get_or_insert(error);
                }
            }
            first_error.map_or(Ok(()), Err)
        })
    }

    pub(crate) fn remember_session_upload(
        &self,
        account: [u8; 16],
        upload: &TailUpload,
        proof: Uploaded,
    ) -> Result<(), CloudError> {
        let runtime = self.session_runtime(account)?;
        let mut runtime = runtime.lock().expect("device lease");
        runtime.receipts.insert(upload.session_ref, proof);
        // The CAS derives its full protected object set from commit and index
        // bytes. Keep those, without caching the record slab bytes here.
        if upload.first_seq == 0 {
            runtime
                .upload_metadata
                .insert(upload.object_id, (upload.session_ref, upload.bytes.clone()));
        }
        Ok(())
    }
}
