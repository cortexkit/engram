use super::reservation_extension::{
    is_head_conflict, receipts_outlast_an_extension, reservation_may_still_be_open,
    reservation_now_ms, ExtensionTimer,
};
use super::upload_lanes::{Pause, PendingUpload, Sent, UploadLanes, UploadPolicy};
use super::*;

type RefreshPublishControlHead<'a> = dyn Fn() -> Result<Option<[u8; 32]>, CloudError> + 'a;
type AuthenticateManifest<'a> = dyn Fn(&[u8]) -> Result<(), CloudError> + 'a;

pub(crate) struct PublishArgs<'a> {
    pub size_bytes: Option<u64>,
    pub account_id: [u8; 16],
    pub journal_cursor: (u64, [u8; 16]),
    pub commit_hash: [u8; 32],
    pub control_head: [u8; 32],
    pub device_pseudonym: [u8; 16],
    pub pub_id: [u8; 16],
    pub rank: u64,
    /// Borrowed, because every attempt of an upload sends the same one and it can
    /// be megabytes.
    pub declaration: &'a client_ops::PublicationDeclaration,
    /// Reused objects are not locally staged and cost the reservation nothing.
    pub reused_object_ids: &'a [[u8; 16]],
    pub store: &'a engram_store::EngramStore,
    pub staging_dir: std::path::PathBuf,
    pub expected_head: Option<WireRefOwned>,
    pub new_head: WireRefOwned,
    /// Authenticate the exact bytes that will be claimed and uploaded.
    pub authenticate_manifest: &'a AuthenticateManifest<'a>,
    /// The caller just checked that the cloud still names the expected base.
    pub head_checked_before_attempt: bool,
    /// Test-only setting: expire the initial reservation before its first claim.
    pub test_expire_after_reserve: bool,
    /// Test-only flag that treats the stored reservation as lapsed after a simulated restart.
    pub test_lapse_stored_reservation: bool,
    /// Simulate a crash after a newly uploaded object has a durable receipt.
    pub test_stop_after_first_upload: bool,
    /// Optional sink for durable publish progress. The module wires this to
    /// its in-memory health snapshot; the publish loop is the only caller,
    /// so the health probe path itself never touches the store or the wire.
    pub progress: Option<&'a dyn Fn(PublishProgress)>,
    pub(crate) activity: Option<&'a crate::backup_app::progress::BackupActivity>,
    /// Fetch and verify a new control head, returning none if the staged
    /// publication can no longer use the current backup key.
    pub refresh_control_head: Option<&'a RefreshPublishControlHead<'a>>,
    /// Since when the upload has been asked to stop, by a person's request that
    /// waits for it or by a pause.
    pub step_aside: Option<cut_off::StepAside<'a>>,
}

/// The declaration in the one order that the Worker accepts. Only one that an older
/// version saved can need a copy.
fn in_order(
    declaration: &client_ops::PublicationDeclaration,
) -> std::borrow::Cow<'_, client_ops::PublicationDeclaration> {
    if declaration.check_canonical_order().is_ok() {
        return std::borrow::Cow::Borrowed(declaration);
    }
    let mut sorted = declaration.clone();
    sorted.normalize();
    std::borrow::Cow::Owned(sorted)
}

/// Every entry with its objects, for a declaration that is in order and has passed
/// `validate`. So the objects of one entry stand together, sorted, and none twice.
fn declared_entries(
    declaration: &client_ops::PublicationDeclaration,
) -> Vec<engram_core::cloud::v3::publication::Entry> {
    let support = declaration.support.as_slice();
    declaration
        .entries
        .iter()
        .map(|entry| {
            let pseudonym = entry.entry_pseudonym;
            let first = support.partition_point(|edge| edge.entry_pseudonym < pseudonym);
            let end = support.partition_point(|edge| edge.entry_pseudonym <= pseudonym);
            engram_core::cloud::v3::publication::Entry {
                pseudonym,
                disposition: match &entry.disposition {
                    client_ops::PublicationDisposition::Captured => 0,
                    client_ops::PublicationDisposition::Skipped(_) => 1,
                    client_ops::PublicationDisposition::Excluded(_) => 2,
                },
                members: support[first..end]
                    .iter()
                    .map(|edge| edge.object_id)
                    .collect(),
            }
        })
        .collect()
}

/// Publish on the module's blocking pool.
pub(crate) fn publish_blocking(
    target: &CloudTarget,
    args: PublishArgs<'_>,
) -> Result<(serde_json::Value, (u64, [u8; 16])), CloudError> {
    target.publish(&args)
}

impl CloudTarget {
    /// Publish only new objects; reuse is proved against the reserved sources.
    /// Exact claim replies and individual upload receipts survive interruption.
    pub(super) fn publish(
        &self,
        p: &PublishArgs<'_>,
    ) -> Result<(serde_json::Value, (u64, [u8; 16])), CloudError> {
        use engram_core::cloud::v3::{
            claim::ClaimHeader,
            publication::{self, Counts, Declaration, Page, Upload},
            publish_wire::{self, Begin, Envelope, Reply, Request, Source},
            session::Hex,
        };
        let started = std::time::Instant::now();
        let control_head = std::cell::Cell::new(p.control_head);
        let commit_started = std::cell::Cell::new(false);
        let commit_requests = std::cell::Cell::new(0u64);
        let commit_pages = std::cell::Cell::new(0u64);
        let commit_round_trip_ms = std::cell::Cell::new(0u128);
        let log_success = |counts: &PublishUploadCounts| {
            tracing::info!(
                n_requests = commit_requests.get(),
                n_pages = commit_pages.get(),
                uploaded_bytes = counts.transferred_bytes,
                elapsed_ms = started.elapsed().as_millis() as u64,
                round_trip_ms = commit_round_trip_ms.get() as u64,
                "uploaded a backup"
            );
        };
        let invalid = |error: &dyn std::fmt::Display| CloudError::Http(error.to_string());
        let declaration = in_order(p.declaration);
        v3_publication_bounds(&declaration, p.new_head.object_id)?;
        declaration
            .validate()
            .map_err(|e| CloudError::Http(e.into()))?;
        let manifest_wire = std::fs::read(p.staging_dir.join(hex(&p.new_head.object_id)))
            .map(Bytes::from)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    CloudError::StagingRootMissing
                } else {
                    CloudError::StagingMissing(error.to_string())
                }
            })?;
        let manifest_claim = client_ops::PublishClaim {
            object_id: p.new_head.object_id,
            object_type: engram_core::envelope::ObjectType::Manifest as u8,
            wire_len: manifest_wire.len() as u64,
            wire_b3: *blake3::hash(&manifest_wire).as_bytes(),
        };
        let all_claims = || declaration.closure.iter().chain([&manifest_claim]);
        let plan = publication_upload_plan(all_claims(), p.reused_object_ids)?;
        let mut claims: Vec<_> = all_claims()
            .filter(|c| plan.object_ids.contains(&c.object_id))
            .cloned()
            .collect();
        claims.sort_by_key(|c| c.object_id);
        let batches = claims.len().div_ceil(V3_PUBLISH_CLAIM_CAP) as u64;
        // Upload-receipt data has a fixed-width encoding, so commit work can
        // be calculated before any PUT returns its upload receipt.
        let head_pages =
            (8 + declaration.entries.len() * 21
                + declaration.support.len() * 16
                + claims.len() * 89)
                .div_ceil(publication::PAGE_MAX - publication::PAGE_HEADER) as u64;
        let mut counts = PublishUploadCounts {
            reused_objects: p.reused_object_ids.len() as u64,
            ..Default::default()
        };
        let head_landing = || {
            let (manifest, hash) = self.read_publish_head(&p.account_id, &p.device_pseudonym)?;
            match classify_head_readback(
                p.expected_head.as_ref().map(|h| h.object_id),
                p.new_head.object_id,
                p.commit_hash,
                manifest,
                hash,
            ) {
                HeadReadbackClassification::Landed => Ok(Landing::Landed),
                HeadReadbackClassification::NotLanded => Ok(Landing::NotLanded),
                HeadReadbackClassification::Equivocation => Err(CloudError::Equivocation(
                    "unexpected publication head".into(),
                )),
            }
        };
        if !p.head_checked_before_attempt && matches!(head_landing()?, Landing::Landed) {
            counts.resumed_objects = claims.len() as u64;
            counts.resumed_bytes = plan.bytes;
            log_success(&counts);
            return Ok((publish_success_response(p.rank, counts), p.journal_cursor));
        }
        (p.authenticate_manifest)(&manifest_wire)?;
        let asked_to_stop = || p.step_aside.and_then(|asked| asked());
        if asked_to_stop().is_some() {
            return Err(CloudError::SteppedAside);
        }
        let wire = cut_off::CutOffClient::new()?;
        // Set for the one request that must not be cut off: once the commit is
        // on its way, its answer decides whether this backup is in the cloud.
        let committing = std::cell::Cell::new(false);
        let url = format!("{}/a/{}/publish", self.base_url, hex(&p.account_id));
        let once = |body: Bytes, binary: bool| -> Result<Reply, AttemptError> {
            let mut request = wire.client().post(&url).bearer_auth(self.bearer()?);
            request = if binary {
                request
                    .header("content-type", "application/octet-stream")
                    .header(
                        publish_wire::PAGE_OPERATION_HEADER,
                        publish_wire::PAGE_OPERATION,
                    )
            } else {
                request.header("content-type", "application/json")
            };
            let at = std::time::Instant::now();
            let exchanged = wire
                .send_unless_stopped(request.body(body), || {
                    asked_to_stop().filter(|_| !committing.get())
                })
                .unwrap_or_else(|| Err(CloudError::SteppedAside.into()))
                .and_then(refuse_edge_loss);
            if commit_started.get() {
                commit_requests.set(commit_requests.get() + 1);
                commit_pages.set(commit_pages.get() + u64::from(binary));
                commit_round_trip_ms.set(commit_round_trip_ms.get() + at.elapsed().as_millis());
            }
            let reply = exchanged?;
            if reply.status != 200 {
                let text = reply.error_text();
                self.maybe_discard_stale_token(reply.status, &text);
                return Err(CloudError::PublishRefusal(classify_publish_refusal(
                    reply.status,
                    text,
                ))
                .into());
            }
            serde_json::from_slice(&reply.body)
                .map_err(|e| CloudError::Http(format!("invalid v3 publish reply: {e}")).into())
        };
        let encode = |request: Request| {
            serde_json::to_vec(&Envelope {
                control_head: Hex(control_head.get()),
                request,
            })
            .map(Bytes::from)
            .map_err(|e| invalid(&e))
        };
        let post_as = |request: Request, known_claims: bool| {
            // The cloud answers claims it already holds even when the credit has
            // run out, so asking for them again needs no credit check.
            let upload_permission = !known_claims
                && matches!(
                    &request,
                    Request::Reserve { .. } | Request::ClaimBatch { .. }
                );
            let candidates = match &request {
                Request::ClaimBatch { claims, .. } => claims.iter().map(|c| c.object_id).collect(),
                _ => p.reused_object_ids.to_vec(),
            };
            if upload_permission {
                self.admit_credit_upload(p.account_id)?;
            }
            let body = encode(request)?;
            let result = retrying("v3 publish", || once(body.clone(), false));
            if upload_permission {
                self.observe_credit_upload(p.account_id, &result);
            }
            result.map_err(|e| e.with_publish_candidates(candidates))
        };
        let post = |request: Request| post_as(request, false);
        let sources: Vec<Source> = match p
            .store
            .publication_sources(p.pub_id)
            .map_err(|e| invalid(&e))?
        {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| invalid(&e))?,
            None => {
                let sources = p
                    .store
                    .newest_publication_head()
                    .map_err(|e| invalid(&e))?
                    .map(|h| Source {
                        device: Hex(p.device_pseudonym),
                        rank: h.device_seq,
                    })
                    .into_iter()
                    .collect::<Vec<_>>();
                p.store
                    .put_publication_sources(
                        p.pub_id,
                        &serde_json::to_vec(&sources).map_err(|e| invalid(&e))?,
                    )
                    .map_err(|e| invalid(&e))?;
                sources
            }
        };
        let mut receipts = p
            .store
            .publication_upload_receipts(p.pub_id)
            .map_err(|e| invalid(&e))?;
        if let Some(activity) = p.activity {
            activity.upload_totals(claims.iter().filter_map(|claim| {
                (!receipts.contains_key(&claim.object_id))
                    .then_some((claim.object_id, claim.wire_len))
            }));
        }
        // Another computer may have added a record to the account's signed
        // history since this upload began, and the cloud accepts only requests
        // that name the newest record. Then read the history and ask once more.
        let extend = |reservation: &engram_store::PublicationReservationRow| {
            let ask = || {
                self.extend_publication_reservation(
                    p.account_id,
                    control_head.get(),
                    p.store,
                    reservation,
                    &sources,
                )
            };
            let answer = ask();
            let moved = answer.as_ref().err().is_some_and(is_head_conflict);
            let Some(refresh) = p.refresh_control_head.filter(|_| moved) else {
                return answer;
            };
            match refresh()? {
                Some(fresh) if fresh != control_head.get() => {
                    control_head.set(fresh);
                    ask()
                }
                _ => answer,
            }
        };
        let reserved_before = p
            .store
            .publication_reserved(p.pub_id)
            .map_err(|e| invalid(&e))?;
        let timer;
        let reservation = match p
            .store
            .publication_reservation(p.pub_id)
            .map_err(|e| invalid(&e))?
        {
            Some(mut r) => {
                timer = ExtensionTimer::new(r.expires_at);
                let mut unanswered = None;
                let at = if p.test_lapse_stored_reservation {
                    r.expires_at
                } else {
                    // A lost answer may explain a stale local expiry. Once even
                    // that extension would have expired, Reserve could create an
                    // empty reservation that knows none of our saved receipts.
                    if reserved_before
                        && timer.due()
                        && reservation_may_still_be_open(r.expires_at, reservation_now_ms())
                    {
                        let answer = extend(&r);
                        if timer.answered(&answer) {
                            r.expires_at = timer.expires_at();
                        }
                        unanswered = answer.err();
                    }
                    reservation_now_ms()
                };
                let replayable = replayable_publication_reservation(
                    r,
                    at,
                    unconfirmed_publication_objects(&claims, &receipts),
                    head_pages,
                );
                match (replayable, unanswered) {
                    // Without an answer it isn't known that the place is lost, so
                    // keep what is uploaded and ask again on the next attempt.
                    (Err(_), Some(error)) => return Err(error),
                    (replayable, _) => replayable?,
                }
            }
            None => {
                let r = engram_store::PublicationReservationRow {
                    pub_id: p.pub_id,
                    bytes: plan.bytes,
                    expires_at: reservation_now_ms().saturating_add(
                        if p.test_expire_after_reserve {
                            100
                        } else {
                            publication_reservation_lifetime_ms(claims.len() as u64, head_pages)?
                        },
                    ),
                };
                p.store
                    .put_publication_reservation(&r)
                    .map_err(|e| invalid(&e))?;
                timer = ExtensionTimer::new(r.expires_at);
                r
            }
        };
        v3_reservation_matches_plan(reservation.bytes, plan.bytes)?;
        if !reserved_before {
            if post(Request::Reserve {
                pub_id: Hex(p.pub_id),
                bytes: reservation.bytes,
                expires_at: reservation.expires_at,
                sources: sources.clone(),
            })? != (Reply::Reserved {
                pub_id: Hex(p.pub_id),
            }) {
                return Err(CloudError::Http("invalid reserve reply".into()));
            }
            p.store
                .mark_publication_reserved(p.pub_id)
                .map_err(|e| invalid(&e))?;
        }
        if let Some(progress) = p.progress {
            progress(PublishProgress::Reserved {
                generation: p.rank,
                expires_at_ms: reservation.expires_at,
                total_batches: batches,
            });
        }
        if p.test_expire_after_reserve {
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
        let durable = p
            .store
            .publication_claim_batches(p.pub_id)
            .map_err(|e| invalid(&e))?
            .into_iter()
            .map(|b| (b.batch_seq, b))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut policy = UploadPolicy::current();
        if p.test_stop_after_first_upload {
            // Only one lane can promise that exactly one object was confirmed.
            policy.lanes = 1;
        }
        let mut lanes = UploadLanes::new(
            self,
            &wire,
            &p.staging_dir,
            (p.new_head.object_id, manifest_wire),
            policy,
        );
        let mut uploads = Vec::new();
        let claimed = |reply: Reply, objects: usize| match reply {
            Reply::Claimed {
                batch_id,
                expires_at,
                receipts,
            } if receipts.len() == objects => Ok((batch_id, expires_at, receipts)),
            Reply::Claimed { .. } => Err(CloudError::Http("claim receipt count differs".into())),
            _ => Err(CloudError::Http("invalid claim reply".into())),
        };
        for (seq, batch) in claims.chunks(V3_PUBLISH_CLAIM_CAP).enumerate() {
            if asked_to_stop().is_some() {
                return Err(CloudError::SteppedAside);
            }
            let seq = seq as u64;
            let ask_claims = |known_claims: bool| {
                let reply = post_as(
                    Request::ClaimBatch {
                        pub_id: Hex(p.pub_id),
                        batch_seq: seq,
                        claims: batch.to_vec(),
                    },
                    known_claims,
                )?;
                let row = engram_store::PublicationClaimBatchRow {
                    pub_id: p.pub_id,
                    batch_seq: seq,
                    claims_json: serde_json::to_vec(batch).map_err(|e| invalid(&e))?,
                    reply_json: serde_json::to_vec(&reply).map_err(|e| invalid(&e))?,
                };
                if known_claims {
                    p.store.refresh_publication_claim_batch(&row)
                } else {
                    p.store.put_publication_claim_batch(&row)
                }
                .map_err(|e| invalid(&e))?;
                claimed(reply, batch.len())
            };
            let (batch_id, mut expires_at, mut claim_receipts) = match durable.get(&seq) {
                Some(row) => {
                    let saved: Vec<client_ops::PublishClaim> =
                        serde_json::from_slice(&row.claims_json).map_err(|e| invalid(&e))?;
                    if saved != batch {
                        return Err(CloudError::Http("durable claims differ from plan".into()));
                    }
                    let reply = serde_json::from_slice(&row.reply_json).map_err(|e| invalid(&e))?;
                    claimed(reply, batch.len())?
                }
                None => ask_claims(false)?,
            };
            if let Some(progress) = p.progress {
                progress(PublishProgress::Claimed {
                    generation: p.rank,
                    claimed: seq + 1,
                });
            }
            for claim in batch {
                if receipts.contains_key(&claim.object_id) {
                    counts.resumed_objects += 1;
                    counts.resumed_bytes += claim.wire_len;
                }
            }
            // One round for each time the reservation is extended meanwhile.
            loop {
                let unsent = batch
                    .iter()
                    .any(|claim| !receipts.contains_key(&claim.object_id));
                // Claim receipts end with the reservation they were made for, so
                // an extension calls for new ones. The old ones still serve
                // until they end.
                if unsent && expires_at < timer.expires_at() {
                    match ask_claims(true) {
                        Ok((_, later, fresh)) => (expires_at, claim_receipts) = (later, fresh),
                        Err(error) if !receipts_outlast_an_extension(expires_at) => {
                            return Err(error)
                        }
                        Err(error) => {
                            tracing::debug!(error = ?error, "could not renew the upload permissions yet")
                        }
                    }
                }
                let mut pending = Vec::new();
                for (claim, mac) in batch.iter().zip(&claim_receipts) {
                    if receipts.contains_key(&claim.object_id) {
                        continue;
                    }
                    let claim_header = ClaimHeader {
                        batch_id: batch_id.0,
                        object_type: claim.object_type,
                        wire_len: claim.wire_len,
                        wire_b3: claim.wire_b3,
                        expires_at,
                        mac: mac.0,
                    }
                    .encode();
                    pending.push(PendingUpload {
                        claim,
                        claim_header,
                        claim_expires_at: expires_at,
                    });
                }
                // Receipts are stored one by one as uploads are confirmed, so a
                // crash loses only those of the uploads in flight. Those objects
                // are sent again on resume, and the edge answers an identical
                // stored object with its receipt.
                let sent = lanes.send(
                    &pending,
                    |confirmed| {
                        let claim = confirmed.claim;
                        p.store
                            .put_publication_upload_receipt(
                                p.pub_id,
                                claim.object_id,
                                confirmed.receipt,
                            )
                            .map_err(|e| invalid(&e))?;
                        receipts.insert(claim.object_id, confirmed.receipt);
                        counts.transferred_objects += 1;
                        counts.transferred_bytes += claim.wire_len;
                        if let Some(activity) = p.activity {
                            activity.uploaded(claim.object_id, claim.wire_len);
                        }
                        counts.object_upload_retries += u64::from(confirmed.retries);
                        if p.test_stop_after_first_upload {
                            return Err(CloudError::Http(
                                "test stop after first confirmed upload".into(),
                            ));
                        }
                        Ok(())
                    },
                    || Pause {
                        stop_since: asked_to_stop(),
                        now: timer.due(),
                    },
                )?;
                if sent == Sent::Everything {
                    break;
                }
                if asked_to_stop().is_some() {
                    return Err(CloudError::SteppedAside);
                }
                if timer.answered(&extend(&reservation)) {
                    if let Some(progress) = p.progress {
                        progress(PublishProgress::Extended {
                            generation: p.rank,
                            expires_at_ms: timer.expires_at(),
                        });
                    }
                }
            }
            // Lanes finish in any order; the declaration follows the claims.
            for claim in batch {
                let receipt = receipts
                    .get(&claim.object_id)
                    .ok_or_else(|| CloudError::Http("uploaded object has no receipt".into()))?;
                uploads.push(Upload {
                    claim: claim.clone(),
                    batch_id: batch_id.0,
                    receipt: *receipt,
                });
            }
            p.store
                .mark_publication_claim_batch_uploaded(p.pub_id, seq, now_ms())
                .map_err(|e| invalid(&e))?;
            if let Some(progress) = p.progress {
                progress(PublishProgress::Uploaded {
                    generation: p.rank,
                    uploaded: seq + 1,
                });
            }
        }
        if let Some(activity) = p.activity {
            activity.finishing();
        }
        uploads.sort_by_key(|u| u.claim.object_id);
        let entries = declared_entries(&declaration);
        let counts_wire = Counts {
            entries: entries.len() as u64,
            members: entries.iter().map(|e| e.members.len() as u64).sum(),
            uploads: uploads.len() as u64,
        };
        let stream = Declaration { entries, uploads }
            .encode()
            .map_err(|_| CloudError::Http("invalid declaration".into()))?;
        let restage = |error: CloudError| -> Result<bool, CloudError> {
            let CloudError::PublishRefusal(ref refusal) = error else {
                return Err(error);
            };
            let Some(refresh) = p.refresh_control_head.filter(|_| {
                refusal.status == 409 && publish_refusal_token(&refusal.detail, "head_conflict")
            }) else {
                return Err(error);
            };
            match head_landing() {
                Ok(Landing::Landed) => return Ok(false),
                Ok(Landing::NotLanded) => {}
                Err(CloudError::Equivocation(_)) => return Err(error),
                Err(readback) => return Err(readback),
            }
            let Some(fresh) = refresh()?.filter(|head| *head != control_head.get()) else {
                return Err(error);
            };
            control_head.set(fresh);
            Ok(true)
        };
        'stage: loop {
            committing.set(false);
            let pages = stream
                .chunks(publication::PAGE_MAX - publication::PAGE_HEADER)
                .enumerate()
                .map(|(i, chunk)| {
                    Page {
                        pub_id: p.pub_id,
                        page_index: i as u64,
                        control_head: control_head.get(),
                        payload: chunk.to_vec(),
                    }
                    .encode()
                    .map_err(|_| CloudError::Http("invalid page".into()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let commitment = publication::commitment(
                p.pub_id,
                p.device_pseudonym,
                p.rank,
                counts_wire,
                control_head.get(),
                &pages,
            )
            .map_err(|_| CloudError::Http("invalid commitment".into()))?;
            commit_started.set(true);
            match post(Request::CommitBegin(Begin {
                pub_id: Hex(p.pub_id),
                device: Hex(p.device_pseudonym),
                rank: p.rank,
                manifest_id: Hex(p.new_head.object_id),
                expected_manifest_id: p.expected_head.as_ref().map(|h| Hex(h.object_id)),
                head_hash: Hex(p.commit_hash),
                entry_count: counts_wire.entries,
                member_count: counts_wire.members,
                upload_count: counts_wire.uploads,
                page_count: pages.len() as u64,
                commitment: Hex(commitment),
                size_bytes: p.size_bytes,
            })) {
                Ok(Reply::Staged) => {}
                Ok(_) => return Err(CloudError::Http("invalid begin reply".into())),
                Err(error) => {
                    if restage(error)? {
                        continue 'stage;
                    }
                    break 'stage;
                }
            }
            for page in pages {
                match retrying("v3 commit page", || once(Bytes::from(page.clone()), true)) {
                    Ok(Reply::Staged) => {}
                    Ok(_) => return Err(CloudError::Http("invalid page reply".into())),
                    Err(error) => {
                        if restage(error)? {
                            continue 'stage;
                        }
                        break 'stage;
                    }
                }
            }
            let commit = encode(Request::Commit {
                pub_id: Hex(p.pub_id),
                device: Hex(p.device_pseudonym),
                rank: p.rank,
                manifest_id: Hex(p.new_head.object_id),
                head_hash: Hex(p.commit_hash),
            })?;
            committing.set(true);
            match fenced_write("v3 commit", || once(commit.clone(), false), head_landing)
                .map_err(|e| e.with_publish_candidates(p.reused_object_ids.to_vec()))
            {
                Ok(Fenced::Answered(Reply::HeadCasCommitted { manifest_id, rank }))
                    if manifest_id.0 == p.new_head.object_id && rank == p.rank => {}
                Ok(Fenced::LandedUnanswered) => {}
                Ok(_) => return Err(CloudError::Http("invalid commit reply".into())),
                Err(error) => {
                    if restage(error)? {
                        continue 'stage;
                    }
                    break 'stage;
                }
            }
            if !matches!(head_landing()?, Landing::Landed) {
                return Err(CloudError::CasNotLanded);
            }
            break;
        }
        log_success(&counts);
        let mut response = publish_success_response(p.rank, counts);
        response["reservedBytes"] = serde_json::json!(reservation.bytes);
        Ok((response, p.journal_cursor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::cloud::v3::publication::{Declaration, Entry};

    /// Journals of older versions hold the declaration in the order in which the
    /// backup was made, and the upload that a restart resumes must send the same
    /// bytes for them.
    #[test]
    fn a_declaration_in_any_order_becomes_the_same_bytes() {
        use client_ops::{
            PublicationDisposition, PublicationEntry, PublicationSupport, PublishClaim,
        };
        // Entry 3 has no objects, and 1 shares some with 2.
        let members: [&[u8]; 4] = [&[1, 5, 9], &[2, 5], &[], &[3, 4, 9]];
        let sorted = client_ops::PublicationDeclaration {
            entries: (1..)
                .zip(members)
                .map(|(entry, objects)| PublicationEntry {
                    entry_pseudonym: [entry; 16],
                    disposition: if objects.is_empty() {
                        PublicationDisposition::Skipped("absent".into())
                    } else {
                        PublicationDisposition::Captured
                    },
                    object_count: objects.len() as u64,
                })
                .collect(),
            closure: [1, 2, 3, 4, 5, 9]
                .map(|object| PublishClaim {
                    object_id: [object; 16],
                    object_type: 0,
                    wire_len: 1,
                    wire_b3: [0; 32],
                })
                .into(),
            support: (1..)
                .zip(members)
                .flat_map(|(entry, objects)| {
                    objects.iter().map(move |&object| PublicationSupport {
                        entry_pseudonym: [entry; 16],
                        object_id: [object; 16],
                    })
                })
                .collect(),
        };
        sorted.validate().unwrap();
        assert!(matches!(in_order(&sorted), std::borrow::Cow::Borrowed(_)));

        let encode = |entries| {
            Declaration {
                entries,
                uploads: vec![],
            }
            .encode()
            .unwrap()
        };
        let expected = encode(
            (1..)
                .zip(members)
                .map(|(entry, objects)| Entry {
                    pseudonym: [entry; 16],
                    disposition: u8::from(objects.is_empty()),
                    members: objects.iter().map(|&object| [object; 16]).collect(),
                })
                .collect(),
        );
        for turn in 0..4 {
            let mut shuffled = sorted.clone();
            shuffled.entries.rotate_left(turn % 4);
            shuffled.support.rotate_left(turn * 3 % 8);
            shuffled.closure.reverse();
            let sent = in_order(&shuffled);
            assert_eq!(*sent, sorted, "turn {turn}");
            assert_eq!(encode(declared_entries(&sent)), expected, "turn {turn}");
        }
    }
}
