use crate::*;

pub(crate) const STAGED_GENERATION_RETIRED: &str = "staged_generation_retired";

pub(crate) enum UnusableStaging {
    MissingDirectory,
    MissingJournal,
    MissingPiece,
    LegacyJournal,
    DamagedJournal,
    MissingManifest,
    DamagedManifest,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct StagedRetirement {
    pub(crate) generation: u64,
    pub(crate) reason: &'static str,
}

pub(super) fn read_unconfirmed_pieces(
    store: &engram_store::EngramStore,
    pub_id: [u8; 16],
    dir: &Path,
) -> Result<std::io::Result<()>, (String, String)> {
    let receipts = store
        .publication_upload_receipts(pub_id)
        .map_err(store_error)?;
    for batch in store
        .publication_claim_batches(pub_id)
        .map_err(store_error)?
    {
        let claims: Vec<engram_core::client_ops::PublishClaim> =
            serde_json::from_slice(&batch.claims_json)
                .map_err(|error| ("publication_attempt_failed".into(), error.to_string()))?;
        for claim in claims {
            if !receipts.contains_key(&claim.object_id) {
                let result = std::fs::File::open(dir.join(hex16(&claim.object_id)))
                    .and_then(|mut file| std::io::copy(&mut file, &mut std::io::sink()));
                if let Err(error) = result {
                    return Ok(Err(error));
                }
            }
        }
    }
    Ok(Ok(()))
}

impl EngramState {
    pub(crate) fn recover_unusable_staging(
        &self,
        params: &serde_json::Value,
        generation: &engram_store::GenerationRow,
        staging: UnusableStaging,
    ) -> Result<Option<serde_json::Value>, (String, String)> {
        let (code, reason) = match staging {
            UnusableStaging::MissingDirectory => {
                ("staging_missing", "The staged backup directory is missing")
            }
            UnusableStaging::MissingJournal => {
                ("staging_missing", "The staged backup journal is missing")
            }
            UnusableStaging::MissingPiece => {
                ("staging_missing", "A piece of the staged backup is missing")
            }
            UnusableStaging::LegacyJournal => (
                "staging_incompatible",
                "The staged backup uses an older format that cannot be uploaded",
            ),
            UnusableStaging::DamagedJournal => (
                "staging_missing",
                "The staged backup journal could not be authenticated",
            ),
            UnusableStaging::MissingManifest => {
                ("staging_missing", "The staged backup manifest is missing")
            }
            UnusableStaging::DamagedManifest => (
                "staging_missing",
                "The staged backup manifest could not be authenticated",
            ),
        };
        let seq = generation.device_seq;
        let Some(target) = self.cloud_target_for_publish(params)? else {
            return Err((
                code.into(),
                format!("{reason} for generation {seq}; re-run backup.run"),
            ));
        };
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let attempt = store.publication_attempt(seq).map_err(store_error)?;
        let pub_id = attempt
            .as_ref()
            .map_or(generation.pub_id, |attempt| attempt.pub_id);
        let attempted = attempt.is_some()
            || !store
                .publication_claim_batches(pub_id)
                .map_err(store_error)?
                .is_empty();
        let check_absence = matches!(
            staging,
            UnusableStaging::MissingDirectory
                | UnusableStaging::MissingJournal
                | UnusableStaging::MissingManifest
                | UnusableStaging::MissingPiece
        );
        if attempted || check_absence {
            let mut ks = self.enrollment_checked()?.ok_or((
                "not_enrolled".into(),
                crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
            ))?;
            ensure_cloud_plane_version(&target).map_err(|failure| self.upload_failed(failure))?;
            let local = store.newest_publication_head().map_err(store_error)?;
            let observed = match sync_chain_settling_with_cause(&target, &ks, kf) {
                Ok(_) => {
                    ks = self.enrollment_checked()?.ok_or((
                        "keystore_corrupt".into(),
                        "keystore vanished during cloud sync".into(),
                    ))?;
                    target
                        .read_publish_head(&ks.account_id, &ks.device_pseudonym)
                        .map_err(|error| {
                            self.upload_request_failed("cloud_head_read_failed", error)
                        })?
                }
                Err(failure)
                    if !attempted
                        && local.is_none()
                        && super::can_publish_local_genesis(&ks)
                        && failure.reason.0 == "cloud_sync_failed"
                        && failure
                            .cloud
                            .as_deref()
                            .is_some_and(cloud::CloudError::is_sync_account_missing) =>
                {
                    // This device has not created its cloud account yet, and
                    // this backup has never asked for a place to upload.
                    (None, None)
                }
                Err(failure) => return Err(self.upload_failed(failure)),
            };
            if observed
                == (
                    Some(generation.manifest_object_id),
                    Some(generation.commit_hash),
                )
            {
                return self.adopt_landed_publication(generation, pub_id, &ks, &target, None);
            }
            let expected = (
                local.as_ref().map(|head| head.object_id),
                local.as_ref().map(|head| head.commit_hash),
            );
            if observed != expected {
                if let Some(known) = store
                    .list_unpublished_generations()
                    .map_err(store_error)?
                    .into_iter()
                    .find(|row| observed == (Some(row.manifest_object_id), Some(row.commit_hash)))
                {
                    // The cloud head matches another unpublished row. Reconcile that row first.
                    self.publish_generation(params, &known)?;
                } else {
                    return Err((
                        "cloud_equivocation_detected".into(),
                        "calling device head is not a known local publication".into(),
                    ));
                }
            }
        }

        // Publishing the other generation may already have retired this one.
        if store.generation(Some(seq)).map_err(store_error)?.is_some() {
            store.delete_generation(seq, code).map_err(store_error)?;
            finish_staged_plan_retirement(kf, seq, generation.pub_id, reason);
        }
        if let Ok(mut health) = self.health_cache.write() {
            health.last_staged_retirement = Some(StagedRetirement {
                generation: seq,
                reason,
            });
        }
        Err((
            STAGED_GENERATION_RETIRED.into(),
            format!("Generation {seq} was retired: {reason}"),
        ))
    }

    /// An exact remote head is sufficient to finish an attempted publication.
    /// A readable journal also preserves the recorded age of outdated database pages.
    pub(crate) fn adopt_landed_publication(
        &self,
        generation: &engram_store::GenerationRow,
        pub_id: [u8; 16],
        ks: &keystore::Keystore,
        target: &cloud::CloudTarget,
        journal: Option<&engram_core::staging::Journal>,
    ) -> Result<Option<serde_json::Value>, (String, String)> {
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let reservation = store.publication_reservation(pub_id).map_err(store_error)?;
        let receipts = store
            .publication_upload_receipts(pub_id)
            .map_err(store_error)?;
        let uploads = reservation
            .filter(|_| !receipts.is_empty())
            .map(|reservation| (reservation.bytes, receipts.len() as u64));
        let cursor = store.journal_cursor().map_err(store_error)?;
        super::newest_backup::remember(store, kf, ks, generation, uploads);
        if let Some(((bytes, objects), journal)) = uploads.zip(journal) {
            store
                .complete_publication_with_page_db_deaths(
                    generation.device_seq,
                    bytes,
                    objects,
                    cursor.0,
                    cursor.1,
                    Some(&page_db_head_deaths(journal)),
                )
                .map_err(store_error)?;
        } else {
            store
                .complete_observed_publication(generation.device_seq, uploads, cursor)
                .map_err(store_error)?;
        }
        self.finish_landed_publication(kf, ks, generation, target);
        Ok(Some(json!({
            "ok": "head_cas_committed",
            "rank": generation.device_seq,
            "uploadedBytes": uploads.map(|u| u.0),
            "uploadedObjects": uploads.map(|u| u.1),
            "resumedBytes": uploads.map(|u| u.0),
            "resumedObjects": uploads.map(|u| u.1),
            "reusedObjects": journal.and_then(|j| j.publication.as_ref()).map(|plan| plan.pin_ids.len()),
            "transferredObjects": 0,
            "transferredBytes": 0,
            "objectUploadRetries": 0,
            "reservationRetries": 0,
        })))
    }
}

/// How many consecutive stale-dedup-plan self-heal recaptures backup.run may
/// take before it stops recapturing and reports a degraded state. Three rides
/// out a transient reserve race (a pin momentarily delete-pending) while still
/// halting a genuinely stale map within a handful of cadence ticks instead of
/// recapturing forever — a backup that quietly recaptures on every attempt is
/// indistinguishable from one that is working, which is the failure this bound
/// exists to prevent.
pub(crate) const MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS: u32 = 3;

pub(crate) fn evict_dedup_object_ids(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    object_ids: &[[u8; 16]],
) -> Result<usize, String> {
    evict_durable_dedup_rows(store, ks, |_| {
        object_ids
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    })
}

/// Evict every object the durable dedup map names. For a cloud device with no
/// published head nothing in the cloud can be a reuse source, so each row in
/// the map is an object the cloud will refuse to see reused.
pub(crate) fn evict_every_dedup_row(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
) -> Result<usize, String> {
    evict_durable_dedup_rows(store, ks, |map| {
        map.rows.values().map(|row| row.object_id).collect()
    })
}

pub(crate) fn evict_durable_dedup_rows(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    select: impl FnOnce(&engram_core::dedup::DedupMap) -> std::collections::BTreeSet<[u8; 16]>,
) -> Result<usize, String> {
    let mut map = read_dedup_map(store, ks)
        .map_err(|reason| format!("the durable dedup map is unreadable: {reason}"))?
        .ok_or_else(|| "the durable dedup map is absent".to_string())?;
    let candidates = select(&map);
    // Chunk and page rows and filetree member rows alike. The durable map
    // holds no member rows (they are never persisted); the next capture
    // rebuilds them from the published head and then evicts these same ids
    // again, because the caller also records them as re-plan exclusions.
    let removed = map.evict_object_ids(&candidates);
    if removed == 0 {
        return Ok(0);
    }

    let mut object_id = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut object_id).map_err(|error| error.to_string())?;
    getrandom::getrandom(&mut nonce).map_err(|error| error.to_string())?;
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id,
        object_type: engram_core::envelope::ObjectType::DedupMap,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let body = serde_json::to_vec(&map).map_err(|error| error.to_string())?;
    persist_dedup_map(store, ks, object_id, &context, &nonce, Some(body))
        .ok_or_else(|| "persisting the repaired dedup map failed".to_string())?;
    Ok(removed)
}

pub(crate) fn publication_upload_object_ids(
    store: &engram_store::EngramStore,
    pub_id: [u8; 16],
) -> Result<Vec<[u8; 16]>, String> {
    let batches = store
        .publication_claim_batches(pub_id)
        .map_err(|e| e.to_string())?;
    let mut ids = std::collections::BTreeSet::new();
    for batch in batches {
        let claims: Vec<engram_core::client_ops::PublishClaim> =
            serde_json::from_slice(&batch.claims_json).map_err(|e| e.to_string())?;
        let reply: engram_core::cloud::v3::publish_wire::Reply =
            serde_json::from_slice(&batch.reply_json).map_err(|e| e.to_string())?;
        let engram_core::cloud::v3::publish_wire::Reply::Claimed { receipts, .. } = reply else {
            return Err("durable claim batch does not contain a Claimed reply".into());
        };
        if receipts.len() != claims.len() {
            return Err("durable claim receipts do not match their claims".into());
        }
        ids.extend(claims.into_iter().map(|c| c.object_id));
    }
    Ok(ids.into_iter().collect())
}

/// How a publication whose reservation has lapsed can go forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LapsedReservationRecovery {
    /// The worker cannot be holding a claim bound to this publication id, so a
    /// fresh id may claim the same staged objects and the publish continues.
    RotatePublicationId,
    /// The worker may already hold claims bound to this publication id. Delete
    /// the staged plan and re-capture, naming whichever object ids are known
    /// locally to be condemned so the re-capture mints fresh ones for them.
    RecaptureGeneration {
        code: &'static str,
        condemned_object_ids: Vec<[u8; 16]>,
    },
}

/// Decide whether a lapsed publication reservation may be recovered by rotating
/// to a fresh publication id.
///
/// The worker binds every Upload claim to one publication id and condemns the
/// uncommitted ones when the reservation expires, so a second publication id
/// can never adopt them: claiming such an object is refused while its pending
/// binding names the first id. Rotation is therefore safe only when the worker
/// holds no claim bound to the previous id, and the question this answers is
/// the pessimistic one - can it be holding one - not the optimistic one.
///
/// The durable claim-batch rows answer the optimistic question only. They are
/// written AFTER the worker has already claimed, and they are deleted whenever
/// a publication is retired or superseded, so an empty table means "this device
/// recorded no claim", never "no claim exists". Reading it as the latter is how
/// a publication with live cloud claims rotated into an id that could not
/// re-adopt them and wedged the generation.
///
/// `reservation_predates_attempt` is the evidence that survives that table
/// being cleared. The local reservation row is written BEFORE the reserve
/// request that first tells the worker a publication id exists, and it lives
/// until the publication is finished or retired. So a reservation row this
/// attempt did not mint means an earlier attempt had already announced the id
/// to the worker and may have gone on to claim under it, whatever the batch
/// table now says. Only when this attempt minted the reservation itself is the
/// batch table a complete account of that id's claims: within a single attempt
/// a claim the worker accepted is recorded before anything else runs, and a
/// failure to record it aborts the publish rather than reaching this decision.
pub(crate) fn lapsed_reservation_recovery(
    store: &engram_store::EngramStore,
    pub_id: [u8; 16],
    reservation_predates_attempt: bool,
) -> Result<LapsedReservationRecovery, String> {
    let upload_ids = publication_upload_object_ids(store, pub_id)?;
    if !upload_ids.is_empty() {
        return Ok(LapsedReservationRecovery::RecaptureGeneration {
            code: "reservation_expired_after_upload",
            condemned_object_ids: upload_ids,
        });
    }
    if reservation_predates_attempt {
        // Which object ids that earlier attempt claimed is exactly what is not
        // knowable here, so the re-capture is told none of them. It still makes
        // progress: every object the worker still holds is named one refusal at
        // a time by reuse_not_in_source or object_being_deleted, both of which
        // re-plan the named id, and the consecutive-self-heal bound stops the
        // sequence if it does not converge.
        return Ok(LapsedReservationRecovery::RecaptureGeneration {
            code: "reservation_expired_after_reserve",
            condemned_object_ids: Vec::new(),
        });
    }
    Ok(LapsedReservationRecovery::RotatePublicationId)
}

pub(crate) fn recover_stale_publish_plan(
    store: &engram_store::EngramStore,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    generation: &engram_store::GenerationRow,
    code: &str,
    object_ids: &[[u8; 16]],
) -> Result<String, (String, String)> {
    let repair_failed = |detail: String| {
        (
            "stale_dedup_repair_failed".to_string(),
            format!("{code}: {detail}"),
        )
    };
    store
        .put_publication_replan_exclusions(object_ids)
        .map_err(|error| {
            repair_failed(format!("recording refused object ids failed: {error:?}"))
        })?;
    // A cloud device with no published head reserves with no reuse source,
    // so the worker refuses every reused object, one per publish attempt.
    // Evicting only the named id then costs a full re-capture per stale row,
    // and the capture failure gate halts the device long before the map is
    // clean. Every row is stale in that case, so all of them go at once. A
    // local-only device's rows name its own staging, which stays reusable.
    let no_reuse_source = ks.is_cloud_enrollment()
        && store
            .newest_published_generation()
            .map_err(|error| {
                repair_failed(format!("reading the published head failed: {error:?}"))
            })?
            .is_none();
    let removed = if no_reuse_source {
        evict_every_dedup_row(store, ks)
    } else {
        evict_dedup_object_ids(store, ks, object_ids)
    }
    .map_err(repair_failed)?;
    let recovery_detail = if removed == 0 {
        tracing::info!(
            "the cloud no longer has some data of a waiting backup; making the backup again"
        );
        "no dedup-map entry matched because the condemned id is staged-local".to_string()
    } else {
        tracing::info!(
            n_objects = removed,
            "the cloud no longer has some data that was already backed up; making the backup again"
        );
        format!("evicted {removed} matching dedup-map entries")
    };

    store
        .delete_generation(generation.device_seq, "stale_dedup_plan")
        .map_err(|error| repair_failed(format!("deleting staged generation failed: {error:?}")))?;
    finish_staged_plan_retirement(
        kf,
        generation.device_seq,
        generation.pub_id,
        &format!("{code}; {recovery_detail}; re-capture will mint fresh object ids"),
    );

    Ok(format!(
        "the worker refused {code} for ids {}; {recovery_detail}, and the broken staged generation was deleted. Re-run backup.run to seal the same bytes under fresh object ids",
        object_ids.iter().map(hex16).collect::<Vec<_>>().join(",")
    ))
}

pub(crate) fn publish_phase_error(error: (String, String)) -> (String, String) {
    let (code, detail) = error;
    if code == crate::backup_app::credit::CHECK_UNAVAILABLE {
        return ("unavailable".into(), detail);
    }
    if code == "nothing_to_publish"
        || code == STAGED_GENERATION_RETIRED
        || code == "keys_out_of_date"
        || code == "staging_missing"
        || code == "stale_dedup_plan"
        || code == "stale_publication_base"
        || code == crate::backup_app::credit::REFUSAL
        || code == crate::https::CERTIFICATE_UNVERIFIED_CODE
        || code.ends_with("_version_mismatch")
        || code.starts_with("publish_")
    {
        (code, detail)
    } else {
        let code = format!("publish_{code}");
        let detail = match cloud::backup_wipe_ready_at_ms(&detail) {
            Some(at) if code == engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE => {
                crate::health::wipe_draining_sentence(Some(at), crate::backup_app::now_ms())
            }
            _ => detail,
        };
        (code, detail)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublishRecoveryAction {
    RefreshReservation,
    TransientUpload {
        detail: String,
    },
    ReplanObjectIds {
        code: String,
        object_ids: Vec<[u8; 16]>,
    },
    Terminal {
        code: String,
        detail: String,
    },
}

pub(crate) fn next_stale_dedup_self_heal(
    counter: &std::sync::atomic::AtomicU32,
) -> Result<u32, u32> {
    let attempt = counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
    if attempt > MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS {
        Err(attempt)
    } else {
        Ok(attempt)
    }
}

pub(crate) fn classify_publish_recovery(
    error: &cloud::CloudError,
    reservation_refreshes: u32,
) -> PublishRecoveryAction {
    if matches!(error, cloud::CloudError::UploadTransport { .. }) {
        return PublishRecoveryAction::TransientUpload {
            detail: format!("{error:?}"),
        };
    }
    if error.is_account_gone_refusal() {
        return PublishRecoveryAction::Terminal {
            code: crate::backup_app::PURGED_CODE.into(),
            detail: crate::backup_app::PURGED_SENTENCE.into(),
        };
    }
    let cloud::CloudError::PublishRefusal(refusal) = error else {
        return PublishRecoveryAction::Terminal {
            code: "cloud_publish_failed".into(),
            detail: format!("{error:?}"),
        };
    };
    // Claim admission hasn't changed this publication's reservation or plan.
    // Wait for a slot instead of treating the refusal as terminal or replanning.
    use crate::session::writer::UploadError;
    if matches!(
        UploadError::from_status_body(refusal.status, &refusal.detail),
        UploadError::TooManyOpenClaims
    ) {
        return PublishRecoveryAction::TransientUpload {
            detail: "the cloud has too many open claim batches; resume the staged publication after settlement".into(),
        };
    }
    if refusal.status == 409
        && serde_json::from_str::<serde_json::Value>(&refusal.detail)
            .is_ok_and(|body| body["code"].as_str() == Some("too_many_open_reservations"))
    {
        return PublishRecoveryAction::TransientUpload {
            detail: "the cloud has too many open reservations; resume the staged publication after settlement".into(),
        };
    }
    match refusal.kind {
        cloud::PublishRefusalKind::ReservationExpired if reservation_refreshes == 0 => {
            PublishRecoveryAction::RefreshReservation
        }
        cloud::PublishRefusalKind::ReservationExpired => PublishRecoveryAction::Terminal {
            code: "reservation_expired".into(),
            detail: format!(
                "fresh publication reservation also expired: {}",
                refusal.detail
            ),
        },
        cloud::PublishRefusalKind::StaleObjectId => PublishRecoveryAction::ReplanObjectIds {
            code: refusal.code.clone(),
            object_ids: refusal.candidate_object_ids.clone(),
        },
        cloud::PublishRefusalKind::BackupWipeDraining => PublishRecoveryAction::Terminal {
            code: "backup_wipe_draining".into(),
            detail: format!(
                "the cloud is finishing a backup wipe and reopens backups later; the staged generation publishes then (HTTP {}): {}",
                refusal.status, refusal.detail
            ),
        },
        cloud::PublishRefusalKind::BackupWipePending => PublishRecoveryAction::Terminal {
            code: "backup_wipe_pending".into(),
            detail: format!(
                "the cloud refuses backups until a backup wipe finishes; the staged generation publishes after engram.backup_wipe completes (HTTP {}): {}",
                refusal.status, refusal.detail
            ),
        },
        cloud::PublishRefusalKind::StorageCeiling => PublishRecoveryAction::Terminal {
            code: refusal.code.clone(),
            detail: format!(
                "{} (HTTP {}): {}",
                engram_core::cloud::rows::STORAGE_CEILING_MESSAGE,
                refusal.status,
                refusal.detail
            ),
        },
        cloud::PublishRefusalKind::Terminal => PublishRecoveryAction::Terminal {
            code: "cloud_publish_terminal".into(),
            detail: format!(
                "unclassified publish refusal {} (HTTP {}): {}",
                refusal.code, refusal.status, refusal.detail
            ),
        },
    }
}

#[cfg(test)]
#[test]
fn open_claim_cap_defers_publication_without_refresh_or_replan() {
    let body = r#"{"code":"too_many_open_claims"}"#;
    let error =
        cloud::CloudError::PublishRefusal(cloud::classify_publish_refusal(409, body.into()));
    assert!(matches!(
        classify_publish_recovery(&error, 0),
        PublishRecoveryAction::TransientUpload { .. }
    ));
    let wrong_status =
        cloud::CloudError::PublishRefusal(cloud::classify_publish_refusal(400, body.into()));
    assert!(matches!(
        classify_publish_recovery(&wrong_status, 0),
        PublishRecoveryAction::Terminal { .. }
    ));
}

#[cfg(test)]
#[test]
fn open_reservation_cap_defers_publication_without_refresh_or_replan() {
    let body = r#"{"code":"too_many_open_reservations"}"#;
    let classify = |status| {
        let error =
            cloud::CloudError::PublishRefusal(cloud::classify_publish_refusal(status, body.into()));
        classify_publish_recovery(&error, 0)
    };
    assert!(matches!(
        classify(409),
        PublishRecoveryAction::TransientUpload { .. }
    ));
    assert!(matches!(
        classify(400),
        PublishRecoveryAction::Terminal { .. }
    ));
}

pub(crate) fn finish_staged_plan_retirement(
    kf: &keystore::KeystoreFile,
    device_seq: u64,
    pub_id: [u8; 16],
    reason: &str,
) {
    let staging_dir = kf.data_dir().join("staging").join(hex16(&pub_id));
    match std::fs::remove_dir_all(&staging_dir) {
        Ok(()) => {
            tracing::info!(
                generation_ref = device_seq,
                pub_id = %hex16(&pub_id),
                detail = reason,
                "gave up a waiting backup that can no longer be uploaded"
            )
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(
                generation_ref = device_seq,
                pub_id = %hex16(&pub_id),
                detail = reason,
                "gave up a waiting backup that can no longer be uploaded; its files were already \
                gone"
            )
        }
        Err(error) => {
            tracing::warn!(
                generation_ref = device_seq,
                pub_id = %hex16(&pub_id),
                detail = reason,
                error = %error,
                "gave up a waiting backup that can no longer be uploaded, but could not remove \
                its files"
            )
        }
    }
}
