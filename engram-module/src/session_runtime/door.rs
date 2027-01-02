use crate::*;

fn operator_admit_error(error: serde_json::Value) -> (String, String) {
    let code = error["error"].as_str().unwrap_or("unavailable").to_owned();
    (code, error.to_string())
}

fn operator_offset_mismatch(stream: &str, offset: impl serde::Serialize) -> (String, String) {
    (
        "offset_mismatch".into(),
        json!({"expectedOffset": offset, "stream": stream}).to_string(),
    )
}

impl EngramState {
    pub(crate) fn session_ref(params: &serde_json::Value) -> Result<[u8; 16], (String, String)> {
        params
            .get("sessionRef")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_16)
            .ok_or((
                "invalid_request".into(),
                "sessionRef must be a 16-byte hex value".into(),
            ))
    }

    pub(crate) fn session_admit(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session admission requires the module store".into(),
        ))?;
        // Read before anything is written. A keystore or vault failure refuses
        // under its own code: reading it as "not enrolled" would skip the
        // device-lease check below, admitting bytes to a session another
        // device may hold, and would mark the session `cloud_unconfigured`.
        let isolated = store
            .session_has_old_container(session_ref)
            .map_err(store_error)?;
        let (enrollment, mut target) = if isolated {
            (None, None)
        } else {
            (self.enrollment_for_writing()?, self.cloud_target(params))
        };
        let wal_bytes = params.get("walBytes").and_then(serde_json::Value::as_str);
        match (&enrollment, &target) {
            (Some(ks), Some(worker)) => {
                match worker.ensure_worker_token(ks) {
                    Ok(_) if wal_bytes.is_none() => {
                        session_door::require_admit_lease(self, session_ref, Some(worker.clone()))
                            .map_err(operator_admit_error)?;
                    }
                    Ok(_) => {}
                    Err(cloud::CloudError::SteppedAside)
                        if self
                            .membership
                            .left_backup_as(ks.account_id, ks.device_pseudonym) =>
                    {
                        // The first refusal can arrive on the mint for this very record.
                        // Admit it under local authority, just like the next record.
                        target = None;
                    }
                    Err(error) => return Err(cloud_route_error(error)),
                }
            }
            (Some(ks), None)
                if wal_bytes.is_none()
                    && !session::device_lease::admits(
                        ks.account_id,
                        ks.device_pseudonym,
                        session_ref,
                    ) =>
            {
                return Err((
                    "lease_acquiring".into(),
                    "a current-term cloud bind is required before admission".into(),
                ));
            }
            _ => {}
        }
        let stream = params.get("stream").map_or(Ok("host"), |value| {
            value
                .as_str()
                .ok_or(("invalid_request".into(), "stream must be a string".into()))
        })?;
        if stream.starts_with("reserved:") {
            return Err((
                "invalid_request".into(),
                format!("operator admission refuses stream label {stream}"),
            ));
        }
        let local_end = store
            .session_wal_watermark(session_ref)
            .map_err(store_error)?;
        let offset = store
            .session_stream_offsets(session_ref)
            .map_err(store_error)?
            .get(stream)
            .copied()
            .unwrap_or(0);
        let from = params.get("fromOffset").and_then(serde_json::Value::as_u64);
        if params.get("fromOffset").is_some()
            && (from.is_none() || (wal_bytes.is_none() && from != Some(offset)))
        {
            return Err(operator_offset_mismatch(stream, offset));
        }
        let (admitted_wal_seq, durable_offset) = if let Some(encoded) = wal_bytes {
            let bytes = hex_decode(encoded).ok_or((
                "invalid_request".into(),
                "walBytes must be hexadecimal".into(),
            ))?;
            // Producer records are length-framed by engram; opaque payloads
            // need not be self-delimiting for another device to replay them.
            let record = session::records::Record {
                stream: stream.into(),
                offset,
                bytes,
            };
            let encoded = session::records::encode(&record)
                .map_err(|error| ("invalid_request".into(), error))?;
            if encoded.len() > session::writer::MAX_RECORD_BYTES {
                return Err((
                    "record_too_large".into(),
                    "record exceeds the slab plaintext ceiling".into(),
                ));
            }
            let acquiring = || {
                (
                    "lease_acquiring".into(),
                    "a current-term cloud bind is required before admission".into(),
                )
            };
            if !isolated && self.session_verification_pending(session_ref) {
                return Err(acquiring());
            }
            let append = || {
                session_door::append_admitted_record(
                    self,
                    session_ref,
                    stream,
                    from,
                    &record.bytes,
                    Ok,
                )
                .map_err(|error| {
                    if error["error"] == "offset_mismatch" {
                        operator_offset_mismatch(stream, &error["expectedOffset"])
                    } else {
                        operator_admit_error(error)
                    }
                })
            };
            let admitted = match append()? {
                Some(admitted) => admitted,
                None => {
                    let target = target.ok_or_else(acquiring)?;
                    // Leave an earlier takeover's verification to the scheduler
                    // rather than importing history during this record append.
                    if store
                        .get_lease_state(session_ref)
                        .map_err(store_error)?
                        .is_some_and(|row| row.state == engram_store::LeaseState::TakeoverVerify)
                    {
                        return Err(acquiring());
                    }
                    session_door::require_admit_lease(self, session_ref, Some(target))
                        .map_err(operator_admit_error)?;
                    append()?.ok_or_else(acquiring)?
                }
            };
            (Some(admitted.seq), admitted.end_offset)
        } else {
            (None, offset)
        };
        if isolated {
            return Ok(json!({
                "sessionRef": hex16(&session_ref),
                "classification": { "term": 0, "baseTokenHash": hex32(&[0; 32]), "cloudDurable": false },
                "durableWatermark": store.durable_watermark(session_ref).map_err(store_error)?,
                "tokenSeq": 0,
                "admittedWalSeq": admitted_wal_seq,
                "stream": stream,
                "durableOffset": durable_offset,
                "writerUpload": { "uploaded": 0, "deferred": "cloud_unconfigured" },
            }));
        }
        let row = store.get_lease_state(session_ref).map_err(store_error)?;
        let mut row = match row {
            Some(row) => row,
            None => {
                let row = engram_store::LeaseRow {
                    session_ref,
                    state: engram_store::LeaseState::Inactive,
                    classification_term: Some(0),
                    classification_token_hash: Some([0; 32]),
                    classification_cloud_durable: Some(false),
                    pub_ok: engram_store::LeasePubOk::QuotaBlocked,
                    last_token_hash: Some([0; 32]),
                    acquire_id: None,
                    ack_through_seq: 0,
                    renewal_deadline_unix_ms: None,
                };
                store.put_lease_state(&row).map_err(store_error)?;
                row
            }
        };
        if wal_bytes.is_none()
            && idle_released(store, &row).map_err(|error| ("writer_fold_failed".into(), error))?
        {
            let (ks, target) = self
                .enrollment_for_writing()?
                .zip(self.cloud_target(params))
                .ok_or((
                    "lease_unavailable".into(),
                    "the idle writer lease must be acquired before admission".into(),
                ))?;
            ensure_worker_token_resyncing(&target, &ks, self.keystore.as_ref())
                .map_err(|error| ("lease_unavailable".into(), format!("{error:?}")))?;
            let transport = session::lease_driver::CloudLeaseTransport {
                target: target.clone(),
                account_id: ks.account_id,
                session_ref,
                holder: ks.device_pseudonym,
            };
            let mut driver =
                session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                    .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            driver.acquire(false).map_err(|error| {
                (
                    if matches!(error, session::lease_driver::DriverError::ForeignHolder) {
                        "lease_held_elsewhere".into()
                    } else {
                        "lease_unavailable".into()
                    },
                    format!("{error:?}"),
                )
            })?;
            self.complete_takeover_verify(&target, &ks, session_ref)?;
            row = store
                .get_lease_state(session_ref)
                .map_err(store_error)?
                .ok_or((
                    "not_found".into(),
                    "session lease missing after acquisition".into(),
                ))?;
        }
        let token_seq = store
            .session_root(session_ref)
            .map_err(store_error)?
            .map(|root| root.token_seq)
            .unwrap_or(0);
        let cloud = self
            .enrollment_for_writing()?
            .zip(self.cloud_target(params));
        let worker_token = cloud
            .as_ref()
            .map(|(ks, target)| ensure_worker_token_resyncing(target, ks, self.keystore.as_ref()));
        let token_last_seq = cloud
            .as_ref()
            .and_then(|(ks, target)| {
                read_session_token_fields(target, ks, session_ref, ObjectReadCaller::SessionAdmin)
                    .ok()
            })
            .map(|(_, last_seq)| last_seq);
        // token_seq is a chain counter and is not comparable to the local
        // write-ahead log's sequence. Only the decrypted token's last_seq is
        // in that domain.
        let required_seq = admitted_wal_seq.unwrap_or(local_end);
        let covered =
            required_seq == 0 || token_last_seq.is_some_and(|last_seq| last_seq >= required_seq);
        let lease_is_current = cloud.as_ref().is_some_and(|(ks, target)| {
            target
                .session_status(ks.account_id, session_ref)
                .is_ok_and(|view| {
                    view["unexpired"] == true
                        && view["holder"].as_str() == Some(hex16(&ks.device_pseudonym).as_str())
                })
        });
        let cloud_durable = row.state == engram_store::LeaseState::Active
            && row.pub_ok == engram_store::LeasePubOk::Ok
            && covered
            && lease_is_current;
        let term = row.classification_term.unwrap_or(0);
        let base_token_hash = row
            .classification_token_hash
            .or(row.last_token_hash)
            .unwrap_or([0; 32]);
        let pub_ok = if row.pub_ok == engram_store::LeasePubOk::EntitlementBlocked {
            // Preserve the existing admission transition: an entitlement lapse
            // clears here, while quota and corruption blocks remain durable.
            engram_store::LeasePubOk::Ok
        } else {
            row.pub_ok
        };
        store
            .put_classification_axis(session_ref, term, base_token_hash, pub_ok, cloud_durable)
            .map_err(store_error)?;
        let writer_upload = match (cloud, worker_token) {
            (Some((ks, target)), Some(Ok(_))) => {
                let due = read_fold_journal(store, session_ref)
                    .map(|journal| session_flush_due(&journal, true, session_wall_now_ms()))
                    .map_err(|e| ("writer_fold_failed".into(), e))?;
                let hold = due
                    .then(|| self.upload_gate().hold(ks.account_id))
                    .flatten();
                match if let Some(hold) = hold {
                    Ok(session::WriterOutcome::Held(hold))
                } else if due {
                    self.drive_session_writer(&target, &ks, session_ref, false)
                } else if let Some(reason) =
                    session::WriterDeferral::for_row(&engram_store::LeaseRow {
                        pub_ok,
                        ..row.clone()
                    })
                {
                    Ok(session::WriterOutcome::Deferred(reason))
                } else {
                    Ok(session::WriterOutcome::Uploaded(0))
                } {
                    Ok(outcome) => outcome.json(),
                    Err((code, detail)) => json!({"error": code, "detail": detail}),
                }
            }
            (Some(_), Some(Err(error))) => {
                json!({"error": "cloud_credential_failed", "detail": format!("{error:?}")})
            }
            _ => json!({"uploaded": 0, "deferred": "cloud_unconfigured"}),
        };
        let durable_watermark = store.durable_watermark(session_ref).map_err(store_error)?;
        let finished = store
            .session_has_finished_cloud_copy(session_ref)
            .map_err(store_error)?;
        let token_seq = store
            .session_root(session_ref)
            .map_err(store_error)?
            .map(|root| root.token_seq)
            .unwrap_or(token_seq);
        Ok(json!({
            "sessionRef": hex16(&session_ref),
            "classification": { "term": term, "baseTokenHash": hex32(&base_token_hash), "cloudDurable": finished && cloud_durable },
            "durableWatermark": durable_watermark,
            "tokenSeq": token_seq,
            "admittedWalSeq": admitted_wal_seq,
            "stream": stream,
            "durableOffset": durable_offset,
            "writerUpload": writer_upload,
        }))
    }

    pub(crate) fn session_read(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        if let Some(store) = self.store.as_ref() {
            return crate::state::with_session_history(store, session_ref, |store| {
                if store
                    .session_has_old_container(session_ref)
                    .map_err(store_error)?
                {
                    self.read_isolated_session(store, session_ref, params)
                } else {
                    self.read_cloud_session(session_ref, params)
                }
            });
        }
        self.read_cloud_session(session_ref, params)
    }

    fn read_isolated_session(
        &self,
        store: &engram_store::EngramStore,
        session: [u8; 16],
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let offsets = store.session_stream_offsets(session).map_err(store_error)?;
        let filter = params.get("stream").and_then(serde_json::Value::as_str);
        let mut records = Vec::new();
        for (stream, &end) in &offsets {
            if filter.is_some_and(|filter| stream != filter) {
                continue;
            }
            let position = store
                .session_read_position(session, stream)
                .map_err(store_error)?;
            let mut at = position.floor.as_ref().map_or(0, |(floor, _)| *floor);
            while at < end {
                store.visit_isolated_session_range(
                    session, stream, &position, at..end.min(at + 1024 * 1024),
                    |seqs| crate::hub_cut_jobs::source::read_old_container_records(self, session, stream, seqs),
                    |seq, offset, bytes| {
                        records.push((seq, json!({"stream":stream,"offset":offset,"walBytes":hex_bytes(bytes)})));
                        at = offset + bytes.len() as u64;
                    },
                ).map_err(|error| ("unavailable".into(), error.to_string()))?;
            }
        }
        records.sort_by_key(|(seq, _)| *seq);
        Ok(
            json!({"sessionRef":hex16(&session),"durableOffsets":offsets,
            "records":records.into_iter().map(|(_, record)| record).collect::<Vec<_>>()}),
        )
    }

    fn read_cloud_session(
        &self,
        session_ref: [u8; 16],
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        // A keystore or vault failure is passed through under its own code:
        // reading it as `not_enrolled` would tell the operator this device was
        // never set up while its keys are only out of reach for now.
        let ks = self.enrollment_checked()?.ok_or((
            "not_enrolled".into(),
            "session read requires enrollment".into(),
        ))?;
        let target = self
            .cloud_worker_target(params, &ks, self.keystore.as_ref())
            .ok_or((
                "cloud_target_required".into(),
                "session read requires cloud credentials".into(),
            ))?;
        let checked = read_verified_session_head(
            &target,
            &ks,
            session_ref,
            self.store.as_ref(),
            None,
            ObjectReadCaller::SessionRead,
        )
        .map_err(|error| ("session_read_failed".into(), error.into_message()))?;
        let (mut records, mut offsets) = match checked.token.as_ref() {
            None => (Vec::new(), Default::default()),
            Some((_, token)) => session::state::read_records(
                &target,
                &ks,
                &token.body,
                ObjectReadCaller::SessionRead,
            )
            .map_err(|error| ("session_read_failed".into(), error))?,
        };
        let tail = serde_json::from_value(checked.status["tail"].clone())
            .map_err(|error| ("session_read_failed".into(), error.to_string()))?;
        if let Some(tail) = tail {
            if let Some(read) = super::session_tail::read(
                &target,
                &ks,
                None,
                session_ref,
                tail,
                &checked,
                None,
                ObjectReadCaller::SessionRead,
            )
            .map_err(|error| ("session_read_failed".into(), error.to_string()))?
            {
                records.extend(read.records.into_iter().map(|(_, record)| record));
                offsets = read.stream_ends;
            }
        }
        let filter = params.get("stream").and_then(serde_json::Value::as_str);
        Ok(
            json!({"sessionRef": hex16(&session_ref), "durableOffsets": offsets,
            "records": records.into_iter().filter(|record| filter.is_none_or(|stream| stream == record.stream)).map(|record| json!({"stream": record.stream, "offset": record.offset, "walBytes": record.bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()})).collect::<Vec<_>>() }),
        )
    }

    pub(crate) fn session_status(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session status requires the module store".into(),
        ))?;
        let requested = params
            .get("sessionRef")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_16);
        let rows = store.lease_states().map_err(store_error)?;
        let mut sessions = Vec::new();
        let isolated = store
            .session_old_container_statuses_for_display()
            .map_err(store_error)?;
        for (&session, &older_copy) in &isolated {
            let Some(older_copy) = older_copy else {
                continue;
            };
            if requested.is_none_or(|value| value == session) {
                sessions.push(json!({
                    "sessionRef": hex16(&session),
                    "cloudBackup": false,
                    "olderCopyInBackup": older_copy,
                }));
            }
        }
        for row in rows.into_iter().filter(|row| {
            !isolated.contains_key(&row.session_ref)
                && requested.is_none_or(|value| value == row.session_ref)
        }) {
            let journal = read_fold_journal(store, row.session_ref)
                .map_err(|error| ("writer_fold_failed".into(), error))?;
            let root = store.session_root(row.session_ref).map_err(store_error)?;
            let watermark = store
                .durable_watermark(row.session_ref)
                .map_err(store_error)?;
            let replacement = store
                .session_replacement_intent(row.session_ref)
                .map_err(store_error)?;
            let writer_error = replacement.and_then(|intent| intent.failure)
                .map(|message| json!({"code":"replacement_readback_failed","message":message}))
                .or_else(|| journal.writer_stop().map(|message| json!({"code":session_writer_stop_code(message),"message":message})));
            sessions.push(json!({
                "sessionRef": hex16(&row.session_ref),
                "leaseState": row.state.as_str(),
                "pubOk": row.pub_ok.as_str(),
                "writerUpload": session::WriterDeferral::for_row(&row).map(|reason| reason.json()),
                "writerError": writer_error,
                "leaseLossCause": store.lease_loss_cause(row.session_ref).map_err(store_error)?.map(|cause| cause.as_str()),
                "term": row.classification_term.unwrap_or(0),
                "tokenLastSeq": root.as_ref().map(|root| root.token_seq).unwrap_or(0),
                "tokenLastHash": root.as_ref().map(|root| hex32(&root.last_verified_token_hash)),
                "durableWatermark": watermark,
                "ackThroughSeq": row.ack_through_seq,
                "acquireId": row.acquire_id.map(|value| hex16(&value)),
            }));
            let losses = store
                .session_journal_losses(row.session_ref)
                .map_err(store_error)?;
            if !losses.is_empty() {
                sessions.last_mut().unwrap()["journalLosses"] = json!(losses
                    .into_iter()
                    .map(|loss| {
                        json!({
                            "objectId": hex16(&loss.object_id),
                            "copyId": loss.copy_id.map(|id| hex16(&id)),
                            "firstSeq": loss.first_seq,
                            "lastSeq": loss.last_seq,
                            "reason": loss.reason,
                            "timeMs": loss.time_ms,
                        })
                    })
                    .collect::<Vec<_>>());
            }
            // Cloud archive inspection is opt-in: normal local status reads
            // must not walk a long session's index metadata or need a network.
            if params["includeCloudArchives"].as_bool() == Some(true) {
                let ks = self.enrollment_checked()?.ok_or((
                    "not_enrolled".into(),
                    "cloud archive inspection requires enrollment".into(),
                ))?;
                let target = self.cloud_target(params).ok_or((
                    "cloud_target_required".into(),
                    "cloud archive inspection requires a Worker target".into(),
                ))?;
                target.ensure_worker_token(&ks).map_err(cloud_route_error)?;
                let status = target
                    .session_status(ks.account_id, row.session_ref)
                    .map_err(cloud_route_error)?;
                let direct = session_archive_ids(&status)
                    .map_err(|e| ("session_archive_failed".into(), e))?;
                if !status["tail"]["object"].is_null() {
                    let checked = read_verified_session_head(
                        &target,
                        &ks,
                        row.session_ref,
                        Some(store),
                        None,
                        ObjectReadCaller::SessionAdmin,
                    )
                    .map_err(|error| ("session_archive_failed".into(), error.into_message()))?;
                    let tail_row = serde_json::from_value(checked.status["tail"].clone())
                        .map_err(|error| ("session_archive_failed".into(), error.to_string()))?;
                    if let Some(tail) = super::session_tail::read(
                        &target,
                        &ks,
                        None,
                        row.session_ref,
                        tail_row,
                        &checked,
                        None,
                        ObjectReadCaller::SessionAdmin,
                    )
                    .map_err(|error| ("session_archive_failed".into(), error.to_string()))?
                    {
                        sessions.last_mut().unwrap()["cloudStreamEnds"] = json!(tail.stream_ends);
                        sessions.last_mut().unwrap()["cloudLastSeq"] = json!(tail_row.last_seq);
                    }
                }
                let current = read_current_session_token(
                    &target,
                    &ks,
                    row.session_ref,
                    ObjectReadCaller::SessionAdmin,
                )
                .map_err(|e| ("session_archive_failed".into(), e))?;
                let indexed = current
                    .and_then(|(_, token)| token.body.folded_commit)
                    .map(|reference| {
                        session::state::archive_refs(
                            &target,
                            &ks,
                            &reference,
                            ObjectReadCaller::SessionAdmin,
                        )
                    })
                    .transpose()
                    .map_err(|e| ("session_archive_failed".into(), e))?
                    .unwrap_or_default();
                sessions.last_mut().unwrap()["cloudArchives"] = json!({
                    "direct": direct.iter().map(hex16).collect::<Vec<_>>(),
                    "indexed": indexed.iter().map(|reference| hex16(&reference.object_id)).collect::<Vec<_>>(),
                });
            }
        }
        Ok(json!({ "sessions": sessions }))
    }
}
