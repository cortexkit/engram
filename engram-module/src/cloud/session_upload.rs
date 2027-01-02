use super::*;
use crate::session::writer::{session_claim_client_key, TailUpload};
use cut_off::CutOffClient;
use engram_core::client_ops::PublishClaim;
use engram_core::cloud::v3::{
    claim::{ClaimHeader, CLAIM_HEADER},
    journal_wire::JournalRequest,
    session::{Hex, Uploaded},
    session_wire::{Envelope, Reply, Request},
};
use std::sync::{Arc, OnceLock};

const BACKGROUND_CHAT_BYTES: u64 = 1024 * 1024;

/// The Worker's claim MACs are positional, in sorted object ID order. Bind each
/// to the exact claimed object before any PUT; PUT replies can arrive in any order.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct SessionUploadBatch {
    pub(crate) batch_id: Hex<16>,
    pub(crate) expires_at: u64,
    claims: Vec<PublishClaim>,
    macs: Vec<Hex<16>>,
    // Replayed claims keep the same receipts, not an old connection or runtime.
    #[serde(skip)]
    wire: Arc<OnceLock<Result<CutOffClient, String>>>,
}

impl SessionUploadBatch {
    fn from_reply(reply: serde_json::Value, claims: Vec<PublishClaim>) -> Result<Self, CloudError> {
        let reply: Reply = serde_json::from_value(reply)
            .map_err(|_| CloudError::Http("invalid session claim reply".into()))?;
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
        Ok(Self {
            batch_id,
            expires_at,
            claims,
            macs,
            wire: Default::default(),
        })
    }

    fn wire(&self, stoppable: bool) -> Result<Option<&CutOffClient>, CloudError> {
        // A batch can reach the background-upload threshold even when each
        // of its objects is small.
        let total = self
            .claims
            .iter()
            .map(|claim| claim.wire_len)
            .fold(0, u64::saturating_add);
        let background = total >= BACKGROUND_CHAT_BYTES;
        if !background && !stoppable {
            // Small saves can reuse the ordinary cloud client's connections.
            return Ok(None);
        }
        self.wire
            .get_or_init(|| CutOffClient::start(background))
            .as_ref()
            .map(Some)
            .map_err(|detail| CloudError::Http(detail.clone()))
    }
}

#[cfg(test)]
mod tests;

fn binding(upload: &TailUpload) -> Result<PublishClaim, CloudError> {
    wire_binding(upload.object_id, &upload.bytes)
}

fn wire_binding(object_id: [u8; 16], wire: &[u8]) -> Result<PublishClaim, CloudError> {
    let metadata = engram_core::envelope::parse_header(wire)
        .map_err(|_| CloudError::Http("invalid session object envelope".into()))?;
    Ok(PublishClaim {
        object_id,
        object_type: metadata.object_type as u8,
        wire_len: wire.len() as u64,
        wire_b3: *blake3::hash(wire).as_bytes(),
    })
}

impl CloudTarget {
    pub(crate) fn claim_session_journal(
        &self,
        account: [u8; 16],
        request: JournalRequest,
    ) -> Result<SessionUploadBatch, CloudError> {
        let JournalRequest::Claim { claim, .. } = &request else {
            return Err(CloudError::Http("expected journal claim request".into()));
        };
        let body = serde_json::to_value(&request).map_err(|e| CloudError::Http(e.to_string()))?;
        SessionUploadBatch::from_reply(
            self.v3_session_request(account, &body)?,
            vec![claim.clone()],
        )
    }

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
        let (term, instance, device, tail_read) = {
            let runtime = runtime.lock().expect("device lease");
            let (term, instance) = runtime.writer()?;
            let device = runtime
                .device()
                .ok_or_else(|| CloudError::Http("session requires device credentials".into()))?;
            (term, instance, device, runtime.verified_tail(session, term))
        };
        // The key leaves out the term and process so that a restarted daemon
        // replays its own open batch after an ambiguous claim response.
        let client_key = session_claim_client_key(session, device, &claims);
        let mut body = serde_json::to_value(Envelope {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance),
            request: Request::ClaimBatch {
                client_key: Hex(client_key),
                claims: claims.clone(),
            },
        })
        .map_err(|e| CloudError::Http(e.to_string()))?;
        if let Some((_, tail_read)) = tail_read {
            body["tail_read"] =
                serde_json::to_value(tail_read).map_err(|e| CloudError::Http(e.to_string()))?;
        }
        let started = crate::session::device_lease::GrantTime::now();
        let batch =
            SessionUploadBatch::from_reply(self.v3_session_request(account, &body)?, claims)?;
        runtime.lock().expect("device lease").traffic(term, started);
        runtime
            .lock()
            .expect("device lease")
            .acknowledged_tail(session, term, tail_read);
        Ok(batch)
    }

    pub(crate) fn put_claimed_session_object(
        &self,
        batch: &SessionUploadBatch,
        upload: &TailUpload,
    ) -> Result<Uploaded, CloudError> {
        self.put_claimed_object(batch, upload.object_id, &upload.bytes)
    }

    pub(crate) fn put_claimed_object(
        &self,
        batch: &SessionUploadBatch,
        object_id: [u8; 16],
        object_wire: &[u8],
    ) -> Result<Uploaded, CloudError> {
        let index = batch
            .claims
            .binary_search_by_key(&object_id, |claim| claim.object_id)
            .map_err(|_| CloudError::Http("object missing from its session claim".into()))?;
        let claim = &batch.claims[index];
        if *claim != wire_binding(object_id, object_wire)? {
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
        let wire = batch.wire(self.upload_stop.is_some())?;
        let bytes = Bytes::copy_from_slice(object_wire);
        let (stored, _) = retry_on_upload(
            "v3 session upload",
            |_| Ok(()),
            || {
                let url = format!("{}/o/{}", self.base_url, hex(&object_id));
                // A partial request is sent again on the next pass.
                self.refuse_stopped_upload()?;
                let bearer = self.bearer()?;
                let reply = if let Some(wire) = wire {
                    let request = wire
                        .client()
                        .put(url)
                        .bearer_auth(bearer)
                        .header(CLAIM_HEADER, &header)
                        .body(bytes.clone());
                    let reply = if let Some(stop) = &self.upload_stop {
                        wire.send_unless_stopped(request, || stop.since())
                    } else {
                        wire.send(request)
                    };
                    refuse_edge_loss(reply.ok_or(CloudError::SteppedAside)??)?
                } else {
                    exchange(
                        self.client()
                            .put(url)
                            .bearer_auth(bearer)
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
            object_id: Hex(object_id),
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
