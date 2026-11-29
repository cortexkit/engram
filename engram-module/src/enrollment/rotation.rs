use super::{genesis_confirmation, has_recovery_witness};
use crate::keystore::ceremony::lock as ceremony_lock;
use crate::*;

pub(crate) fn derive_rotation_bytes<const N: usize>(
    ks: &keystore::Keystore,
    derivation_seed: &[u8; 32],
    new_epoch: u32,
    label: &[u8],
) -> [u8; N] {
    derive_device_keyed_bytes(
        ROTATION_DERIVATION_CONTEXT,
        &ks.device_seed,
        &ks.account_id,
        &ks.keyset_id,
        derivation_seed,
        new_epoch,
        label,
    )
}

pub(crate) fn derived_rotation_code(
    ks: &keystore::Keystore,
    derivation_seed: &[u8; 32],
    new_epoch: u32,
) -> zeroize::Zeroizing<String> {
    engram_core::wrapper::generate_code(&derive_rotation_bytes(
        ks,
        derivation_seed,
        new_epoch,
        b"recovery-code",
    ))
}

pub(crate) fn pending_rotation_response(
    ks: &keystore::Keystore,
    pending: &engram_store::PendingRecoveryConfirm,
) -> Result<serde_json::Value, (String, String)> {
    if pending.account_id != ks.account_id {
        return Err((
            "rotation_state_invalid".into(),
            "pending recovery confirmation belongs to another account".into(),
        ));
    }
    let mut response = json!({
        "revoked": true,
        "rotation": "landed",
        "keyEpoch": pending.key_epoch,
        "complete": false,
        "recoveryConfirmationRequired": true,
        "detail": "type the recovery code again with engram.recovery_confirm before treating rotation as complete",
    });
    if let Some(seed) = pending.derivation_seed {
        let code = derived_rotation_code(ks, &seed, pending.key_epoch);
        let normalized = engram_core::wrapper::normalize_code(&code)
            .map_err(|error| ("rotation_state_invalid".into(), format!("{error:?}")))?;
        if *blake3::hash(normalized.as_bytes()).as_bytes() != pending.code_hash {
            return Err((
                "rotation_state_invalid".into(),
                "pending recovery code no longer matches its derivation".into(),
            ));
        }
        response["recoveryCode"] = json!(code.as_str());
    }
    Ok(response)
}

pub(crate) struct DerivedRotationPayload {
    pub(crate) bmk: [u8; 32],
    pub(crate) code: zeroize::Zeroizing<String>,
    pub(crate) recovery_authority: [u8; 32],
    pub(crate) wrapper_locator: [u8; 32],
    pub(crate) wrapper_wire: Vec<u8>,
}

impl Drop for DerivedRotationPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bmk.zeroize();
        self.code.zeroize();
    }
}

pub(crate) fn derive_rotation_payload(
    ks: &keystore::Keystore,
    chain: &[engram_core::control::ControlRecord],
    derivation_seed: &[u8; 32],
    new_epoch: u32,
) -> Result<DerivedRotationPayload, (String, String)> {
    if let Some(previous_epoch) = new_epoch.checked_sub(1) {
        // The payload below keeps every earlier epoch and adds the derived
        // key for new_epoch. Refuse before sealing (and therefore uploading)
        // if that recipe would leave any committed epoch out of the wrapper.
        ks.require_bmks_through(previous_epoch)?;
    }
    let genesis_hash = chain
        .first()
        .map(engram_core::control::record_hash)
        .ok_or(("chain_invalid".into(), "empty chain".into()))?;
    let bmk = derive_rotation_bytes(ks, derivation_seed, new_epoch, b"backup-master-key");
    let mut recovery_seed =
        derive_rotation_bytes(ks, derivation_seed, new_epoch, b"recovery-signing-seed");
    let code = derived_rotation_code(ks, derivation_seed, new_epoch);
    let wrapper_salt = derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-salt");
    let wrapper_nonce = derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-nonce");
    let locator_salt: [u8; 32] =
        derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-locator");
    let recovery_key = ed25519_dalek::SigningKey::from_bytes(&recovery_seed);
    use zeroize::Zeroize;
    recovery_seed.zeroize();

    let mut bmks = ks
        .bmks
        .iter()
        .filter(|(epoch, _)| *epoch < new_epoch)
        .copied()
        .collect::<Vec<_>>();
    bmks.push((new_epoch, bmk));
    let mut payload = engram_core::account::build_wrapper_payload(
        &ks.keyset_id,
        &bmks,
        &recovery_key,
        &genesis_hash,
    );
    let wrapper_result = engram_core::wrapper::seal_wrapper(
        &code,
        &ks.account_id,
        &ks.keyset_id,
        new_epoch,
        engram_core::wrapper::ArgonParams::default(),
        wrapper_salt,
        wrapper_nonce,
        &payload,
    );
    payload.zeroize();
    for (_, stored_bmk) in &mut bmks {
        stored_bmk.zeroize();
    }
    let wrapper_wire = wrapper_result
        .map_err(|error| ("rotation_failed".into(), format!("wrapper: {error:?}")))?;
    let mut locator_material = Vec::with_capacity(48);
    locator_material.extend_from_slice(&locator_salt);
    locator_material.extend_from_slice(b"engram/v1/wrapper");

    Ok(DerivedRotationPayload {
        bmk,
        code,
        recovery_authority: recovery_key.verifying_key().to_bytes(),
        wrapper_locator: *blake3::hash(&locator_material).as_bytes(),
        wrapper_wire,
    })
}

pub(crate) fn rotation_material_from_wal(
    ks: &keystore::Keystore,
    chain: &[engram_core::control::ControlRecord],
    row: &engram_store::RotationWalRow,
) -> Result<RotationMaterial, (String, String)> {
    let derived = derive_rotation_payload(ks, chain, &row.derivation_seed, row.new_epoch)?;
    let stored = engram_core::control::record_from_bytes(&row.control_record).ok_or((
        "rotation_wal_invalid".into(),
        "stored KEY_ROTATE record is undecodable".into(),
    ))?;
    let ts = match stored.body {
        engram_core::control::RecordBody::KeyRotate {
            new_key_epoch,
            new_wrapper_locator,
            new_wrapper_ct_hash,
            new_recovery_authority_pubkey,
            bmk_commitment,
            ts,
        } if new_key_epoch == row.new_epoch
            && new_wrapper_locator == derived.wrapper_locator
            && new_wrapper_ct_hash == *blake3::hash(&derived.wrapper_wire).as_bytes()
            && new_recovery_authority_pubkey == derived.recovery_authority
            && bmk_commitment
                == engram_core::control::bmk_commitment(
                    &ks.keyset_id,
                    row.new_epoch,
                    &derived.bmk,
                ) =>
        {
            ts
        }
        _ => {
            return Err((
                "rotation_wal_invalid".into(),
                "stored KEY_ROTATE does not match its device-keyed derivation".into(),
            ))
        }
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let expected = engram_core::control::sign_record(
        stored.parent,
        stored.seq,
        &signer,
        engram_core::control::RecordBody::KeyRotate {
            new_key_epoch: row.new_epoch,
            new_wrapper_locator: derived.wrapper_locator,
            new_wrapper_ct_hash: *blake3::hash(&derived.wrapper_wire).as_bytes(),
            new_recovery_authority_pubkey: derived.recovery_authority,
            bmk_commitment: engram_core::control::bmk_commitment(
                &ks.keyset_id,
                row.new_epoch,
                &derived.bmk,
            ),
            ts,
        },
    );
    if engram_core::control::record_to_bytes(&expected) != row.control_record {
        return Err((
            "rotation_wal_invalid".into(),
            "stored KEY_ROTATE signature or chain position changed".into(),
        ));
    }

    Ok(RotationMaterial {
        bmk: derived.bmk,
        code: derived.code.clone(),
        wrapper_locator: derived.wrapper_locator,
        wrapper_wire: derived.wrapper_wire.clone(),
        control_record: row.control_record.clone(),
    })
}

pub(crate) fn degraded_rotation_blocker(
    chain: &[engram_core::control::ControlRecord],
) -> Option<serde_json::Value> {
    let mut latest_revoke = None;
    for record in chain {
        if let engram_core::control::RecordBody::RosterRevoke { .. } = record.body {
            latest_revoke = Some(record.seq);
        }
    }
    let revoke_seq = latest_revoke?;
    let rotated = chain.iter().any(|record| {
        record.seq > revoke_seq
            && matches!(
                record.body,
                engram_core::control::RecordBody::KeyRotate { .. }
            )
    });
    (!rotated).then(|| json!({
        "name": "revocation_rotation_required",
        "severity": "loud",
        "message": "revoked device may retain pre-rotation keys; rotate to restore full protection",
        "revokeSeq": revoke_seq,
    }))
}

impl EngramState {
    pub(crate) fn revoke(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if params["confirm"].as_bool() != Some(true) {
            return Err((
                "confirmation_required".into(),
                "confirm:true is required".into(),
            ));
        }
        // Revocation rotates the account keyset; a capture or publish running
        // beside it would keep sealing and uploading under the retiring epoch.
        let _guard = RunGuard::acquire(self, RunKind::Lifecycle)?;
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let ks = self
            .enrollment_checked()?
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        if let Some(wal) = store.rotation_wal().map_err(store_error)? {
            // The keystore file is deliberately withheld, so a stale-head mint
            // refusal is not re-synced here. A resumed rotation instead mints
            // at the head its saved KEY_ROTATE record produces once it has
            // landed (that record's hash, below), and `resume_rotation` reads
            // the chain itself to learn whether it did.
            let target = self
                .cloud_worker_target(params, &ks, None)
                .or_else(|| self.cloud_target(params))
                .ok_or((
                    "cloud_required".into(),
                    "resuming key rotation requires the cloud control plane".into(),
                ))?;
            if target.ensure_worker_token(&ks).is_err() {
                if let Some(record) = engram_core::control::record_from_bytes(&wal.control_record) {
                    let projected = engram_core::control::record_hash(&record);
                    // Best effort: the resume reads the chain itself and the
                    // append is refused if no usable token exists, so the
                    // mint failure is logged rather than raised here.
                    if let Err(error) =
                        target.mint_with_synced_head(&ks, projected, ks.account_generation)
                    {
                        eprintln!(
                            "engram revoke: worker token mint at the rotation's projected head failed: {error:?}"
                        );
                    }
                }
            }
            return self.resume_rotation(&ks, kf, store, &target, wal, None);
        }
        ks.require_current_bmks()?;
        if let Some(pending) = store.pending_recovery_confirm().map_err(store_error)? {
            if has_recovery_witness(&pending)
                || !ks.genesis_recovery_confirmed
                || genesis_confirmation(&ks, &pending).is_some()
            {
                return Err((
                    "recovery_confirmation_pending".into(),
                    "finish the pending recovery confirmation before rotating account keys".into(),
                ));
            }
            return pending_rotation_response(&ks, &pending);
        }
        if ks.cloud_purged && self.cloud_target(params).is_some() {
            return Err((
                "cloud_purged".into(),
                "cloud backups were purged; this operation is local-only".into(),
            ));
        }
        let pseudonym = params["devicePseudonym"]
            .as_str()
            .and_then(hex_to_16)
            .ok_or((
                "invalid_request".into(),
                "devicePseudonym must be 32 hex chars".into(),
            ))?;
        let target = self.cloud_target(params).ok_or((
            "cloud_credential_failed".into(),
            "revocation requires the cloud control plane".into(),
        ))?;
        let ks = sync_cloud(self, &target, kf)?;
        ks.require_current_bmks()?;
        let mut chain = decode_verified_chain(
            &target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)?,
        )?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
        require_verified_roster_bmks(&ks, kf, &roster)?;
        let revoked_pubkey = roster
            .devices
            .iter()
            .find(|(_, value)| **value == pseudonym)
            .map(|(key, _)| *key)
            .ok_or((
                "device_not_found".into(),
                "device pseudonym is not in the current roster".into(),
            ))?;
        let current_pubkey = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes();
        if revoked_pubkey == current_pubkey {
            return Err((
                "invalid_request".into(),
                "a remaining device cannot revoke itself".into(),
            ));
        }
        let mut prior_revoke = chain.iter().find_map(|record| match record.body {
            engram_core::control::RecordBody::RosterRevoke {
                revoked_pubkey: key,
                ..
            } if key == revoked_pubkey => Some(record.seq),
            _ => None,
        });
        if prior_revoke.is_none() {
            let reason_class = params["reasonClass"]
                .as_u64()
                .unwrap_or(1)
                .min(u8::MAX as u64) as u8;
            let revoke = engram_core::control::sign_record(
                roster.head,
                roster.head_seq + 1,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                engram_core::control::RecordBody::RosterRevoke {
                    revoked_pubkey,
                    reason_class,
                    ts: now_micros(),
                },
            );
            let revoke_wire = engram_core::control::record_to_bytes(&revoke);
            // Read back after every send outcome. Rotation is permitted only by
            // the verified chain, never by an HTTP success or failure alone.
            let append_error = target
                .control_append(
                    ks.account_id,
                    &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                    revoke.parent,
                    revoke_wire.clone(),
                )
                .err()
                .map(|error| format!("{error:?}"));
            let reconciliation = target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)
                .and_then(|wires| {
                    let chain = decode_verified_chain(&wires)?;
                    let roster = engram_core::control::verify_chain(&chain)
                        .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
                    Ok((chain, roster))
                });
            let (fresh_chain, fresh_roster) = reconciliation.map_err(|error| {
                (
                    "revoke_reconcile_failed".into(),
                    match append_error.as_deref() {
                        Some(append) => format!(
                            "ROSTER_REVOKE send was uncertain ({append}) and chain readback failed: {}: {}",
                            error.0, error.1
                        ),
                        None => format!(
                            "ROSTER_REVOKE send succeeded but chain readback failed: {}: {}",
                            error.0, error.1
                        ),
                    },
                )
            })?;
            chain = fresh_chain;
            roster = fresh_roster;
            require_verified_roster_bmks(&ks, kf, &roster)?;
            let landed = chain
                .iter()
                .any(|record| engram_core::control::record_to_bytes(record) == revoke_wire);
            if !landed {
                if roster.head_seq > ks.control_seq {
                    persist_verified_roster(kf, &roster)?;
                }
                return Err((
                    "revoke_not_committed".into(),
                    append_error.map_or_else(
                        || {
                            "the server acknowledged ROSTER_REVOKE but verified chain readback did not contain it"
                                .into()
                        },
                        |append| {
                            format!(
                                "ROSTER_REVOKE send failed ({append}) and verified chain readback confirms it did not land"
                            )
                        },
                    ),
                ));
            }
            prior_revoke = Some(revoke.seq);
        }

        let rotation_after = prior_revoke.is_some_and(|seq| {
            chain.iter().any(|record| {
                record.seq > seq
                    && matches!(
                        record.body,
                        engram_core::control::RecordBody::KeyRotate { .. }
                    )
            })
        });
        if params["declineRotation"].as_bool() == Some(true) || rotation_after {
            persist_verified_roster(kf, &roster)?;
            if params["declineRotation"].as_bool() == Some(true) {
                return Ok(json!({
                    "revoked": true,
                    "rotationDeclined": true,
                    "complete": true,
                    "degraded": "revoked device may retain pre-rotation keys; rotate to restore full protection",
                    "controlSeq": roster.head_seq,
                }));
            }
            return Ok(
                json!({ "revoked": true, "rotation": "already_complete", "complete": true }),
            );
        }

        self.rotate_after_revoke(&ks, kf, store, &target, &chain, &roster)
    }

    pub(crate) fn rotate_after_revoke(
        &self,
        ks: &keystore::Keystore,
        kf: &keystore::KeystoreFile,
        store: &engram_store::EngramStore,
        target: &cloud::CloudTarget,
        chain: &[engram_core::control::ControlRecord],
        roster: &engram_core::control::RosterState,
    ) -> Result<serde_json::Value, (String, String)> {
        require_verified_roster_bmks(ks, kf, roster)?;
        let new_epoch = roster
            .key_epoch
            .checked_add(1)
            .ok_or(("rotation_failed".into(), "key epoch is exhausted".into()))?;
        let mut derivation_seed = [0u8; 32];
        getrandom::getrandom(&mut derivation_seed)
            .map_err(|error| ("entropy_failed".into(), error.to_string()))?;
        let derived = derive_rotation_payload(ks, chain, &derivation_seed, new_epoch)?;
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let rotate = engram_core::control::sign_record(
            roster.head,
            roster.head_seq + 1,
            &signer,
            engram_core::control::RecordBody::KeyRotate {
                new_key_epoch: new_epoch,
                new_wrapper_locator: derived.wrapper_locator,
                new_wrapper_ct_hash: *blake3::hash(&derived.wrapper_wire).as_bytes(),
                new_recovery_authority_pubkey: derived.recovery_authority,
                bmk_commitment: engram_core::control::bmk_commitment(
                    &ks.keyset_id,
                    new_epoch,
                    &derived.bmk,
                ),
                ts: now_micros(),
            },
        );
        admit_control_record(
            chain,
            &rotate,
            "rotation_key_refused",
            "the KEY_ROTATE recovery authority",
        )?;
        let wal = engram_store::RotationWalRow {
            derivation_seed,
            new_epoch,
            control_record: engram_core::control::record_to_bytes(&rotate),
            state: engram_store::RotationWalState::Prepared,
        };
        // The current keystore is a 0600 plaintext custodian, not encryption
        // under a separate device key, so putting a BMK or recovery code in
        // SQLite would create another plaintext secret copy. The WAL stores
        // only a random, non-secret PRF input; reproducing the rotation also
        // requires the device signing seed already held by the keystore.
        store.put_rotation_wal(&wal).map_err(store_error)?;
        // The material was just derived from this WAL's seed; handing it on
        // spares the resume a second Argon2id wrapper seal. A resume from a
        // stored WAL (after a crash) re-derives it instead.
        let prepared = RotationMaterial {
            bmk: derived.bmk,
            code: derived.code.clone(),
            wrapper_locator: derived.wrapper_locator,
            wrapper_wire: derived.wrapper_wire.clone(),
            control_record: wal.control_record.clone(),
        };
        drop(derived);
        self.resume_rotation(ks, kf, store, target, wal, Some(prepared))
    }

    pub(crate) fn resume_rotation(
        &self,
        ks: &keystore::Keystore,
        kf: &keystore::KeystoreFile,
        store: &engram_store::EngramStore,
        target: &cloud::CloudTarget,
        mut wal: engram_store::RotationWalRow,
        prepared: Option<RotationMaterial>,
    ) -> Result<serde_json::Value, (String, String)> {
        let mut chain = decode_verified_chain(
            &target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)?,
        )?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
        let hashes: Vec<_> = chain
            .iter()
            .map(engram_core::control::record_hash)
            .collect();
        check_persisted_root(&hashes, ks.control_seq, ks.control_head)?;
        let mut landed = chain
            .iter()
            .any(|record| engram_core::control::record_to_bytes(record) == wal.control_record);
        // Only the exact journaled record proves that this device can derive
        // the missing current key. Any earlier gap still refuses the resume.
        if landed && roster.key_epoch == wal.new_epoch {
            if let Some(previous_epoch) = wal.new_epoch.checked_sub(1) {
                ks.require_bmks_through(previous_epoch)?;
            }
        } else {
            require_verified_roster_bmks(ks, kf, &roster)?;
        }
        let material = match prepared {
            Some(material) => material,
            None => rotation_material_from_wal(ks, &chain, &wal)?,
        };
        let stored = engram_core::control::record_from_bytes(&material.control_record).ok_or((
            "rotation_wal_invalid".into(),
            "stored KEY_ROTATE record is undecodable".into(),
        ))?;
        if !landed && wal.state == engram_store::RotationWalState::Prepared {
            if roster.head != stored.parent || roster.head_seq + 1 != stored.seq {
                persist_verified_roster(kf, &roster)?;
                store
                    .clear_rotation_wal(wal.derivation_seed)
                    .map_err(store_error)?;
                return Err((
                    "rotation_conflict".into(),
                    "the prepared KEY_ROTATE no longer names the cloud head; no rotation landed"
                        .into(),
                ));
            }
            // A WAL written before admission existed may hold a record that
            // admission now refuses. Retrying it would refuse forever, so the
            // WAL is cleared and the refusal named; the next revoke prepares a
            // fresh rotation.
            if let Err(refusal) = admit_control_record(
                &chain,
                &stored,
                "rotation_key_refused",
                "the prepared KEY_ROTATE recovery authority",
            ) {
                store
                    .clear_rotation_wal(wal.derivation_seed)
                    .map_err(store_error)?;
                return Err(refusal);
            }
            target
                .put_wrapper(&material.wrapper_locator, &material.wrapper_wire)
                .map_err(cloud_route_error)?;
            let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            let append_error = target
                .control_append(
                    ks.account_id,
                    &signer,
                    stored.parent,
                    material.control_record.clone(),
                )
                .err()
                .map(|error| format!("{error:?}"));

            let readback = target.get_chain(&ks.account_id, 0).map_err(|error| {
                (
                    "rotation_reconcile_failed".into(),
                    match append_error.as_deref() {
                        Some(append) => format!(
                            "KEY_ROTATE send was uncertain ({append}) and chain readback failed: {error:?}"
                        ),
                        None => format!(
                            "KEY_ROTATE send succeeded but chain readback failed: {error:?}"
                        ),
                    },
                )
            })?;
            chain = decode_verified_chain(&readback)?;
            roster = engram_core::control::verify_chain(&chain)
                .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
            landed = chain.iter().any(|record| {
                engram_core::control::record_to_bytes(record) == material.control_record
            });
            if !landed || roster.key_epoch != wal.new_epoch {
                require_verified_roster_bmks(ks, kf, &roster)?;
            }
            if !landed {
                persist_verified_roster(kf, &roster)?;
                return Err((
                    "rotation_not_committed".into(),
                    append_error.unwrap_or_else(|| {
                        "the server acknowledged KEY_ROTATE but readback did not contain it".into()
                    }),
                ));
            }
        }

        if !landed {
            return Err((
                "rotation_wal_invalid".into(),
                "rotation WAL says the record committed, but chain readback does not contain it"
                    .into(),
            ));
        }
        if wal.state == engram_store::RotationWalState::Prepared {
            store
                .advance_rotation_wal(
                    wal.derivation_seed,
                    engram_store::RotationWalState::RecordCommitted,
                )
                .map_err(store_error)?;
            wal.state = engram_store::RotationWalState::RecordCommitted;
        }

        kf.update_after_rotation(
            wal.new_epoch,
            material.bmk,
            material.wrapper_locator,
            material.wrapper_wire.clone(),
            roster.head,
            roster.head_seq,
            roster
                .devices
                .iter()
                .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                .collect(),
        )
        .map_err(crate::keystore::ceremony_failure)?;
        let normalized = engram_core::wrapper::normalize_code(&material.code)
            .map_err(|error| ("rotation_failed".into(), format!("{error:?}")))?;
        store
            .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
                account_id: ks.account_id,
                code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
                key_epoch: wal.new_epoch,
                derivation_seed: Some(wal.derivation_seed),
                reset_record: None,
                rekey_record: None,
            })
            .map_err(store_error)?;
        if wal.state != engram_store::RotationWalState::Applied {
            store
                .advance_rotation_wal(wal.derivation_seed, engram_store::RotationWalState::Applied)
                .map_err(store_error)?;
        }
        store
            .clear_rotation_wal(wal.derivation_seed)
            .map_err(store_error)?;

        Ok(json!({
            "revoked": true,
            "rotation": "landed",
            "keyEpoch": wal.new_epoch,
            "recoveryCode": material.code.as_str(),
            "complete": false,
            "recoveryConfirmationRequired": true,
            "detail": "type the recovery code again with engram.recovery_confirm before treating rotation as complete",
        }))
    }

    pub(crate) fn recovery_confirm(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _ceremony_guard = ceremony_lock();
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let value = params["code"]
            .as_str()
            .or_else(|| params["recoveryCode"].as_str())
            .ok_or(("invalid_request".into(), "code is required".into()))?;
        let normalized = engram_core::wrapper::normalize_code(value)
            .map_err(|error| ("recovery_code_invalid".into(), format!("{error:?}")))?;
        let pending = store.pending_recovery_confirm().map_err(store_error)?;
        let ks = kf.load().map_err(crate::keystore::ceremony_failure)?;

        let Some(pending) = pending else {
            let Some(ks) = ks else {
                return Err((
                    "no_confirmation_pending".into(),
                    "no recovery-code confirmation is pending".into(),
                ));
            };
            if ks.genesis_recovery_confirmed {
                return Err((
                    "no_confirmation_pending".into(),
                    "no recovery-code confirmation is pending".into(),
                ));
            }
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the legacy genesis wrapper; enrollment remains unconfirmed"
                        .into(),
                )
            })?;
            kf.confirm_genesis_recovery(ks.account_id)
                .map_err(crate::keystore::ceremony_failure)?;
            return Ok(json!({
                "complete": true,
                "keyEpoch": 0,
                "detail": "genesis recovery code confirmed",
            }));
        };

        if *blake3::hash(normalized.as_bytes()).as_bytes() != pending.code_hash {
            return Err((
                "recovery_code_mismatch".into(),
                "recovery code re-entry did not match; recovery remains unconfirmed".into(),
            ));
        }
        if let Some(reset_wire) = pending.reset_record.clone() {
            let reset = engram_core::control::record_from_bytes(&reset_wire)
                .filter(|record| {
                    matches!(
                        record.body,
                        engram_core::control::RecordBody::RecoveryReset { .. }
                    )
                })
                .ok_or((
                    "recovery_rekey_invalid".into(),
                    "the durable RECOVERY_RESET witness is malformed".into(),
                ))?;
            let ks = ks.ok_or((
                "enrollment_state_invalid".into(),
                "recovery confirmation exists without its keystore".into(),
            ))?;
            if ks.account_id != pending.account_id {
                return Err((
                    "enrollment_state_invalid".into(),
                    "recovery confirmation belongs to another account".into(),
                ));
            }
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the recovery wrapper; recovery remains unconfirmed"
                        .into(),
                )
            })?;
            let target = self.cloud_worker_target(params, &ks, Some(kf))
                .or_else(|| self.cloud_target(params))
                .ok_or((
                    "cloud_required".into(),
                    "confirming a recovered device requires the cloud control plane so its bootstrap key can be replaced"
                        .into(),
                ))?;
            return self.finish_recovery_rekey(
                store,
                kf,
                &target,
                ks,
                reset,
                reset_wire,
                pending.rekey_record.clone(),
                pending.key_epoch,
            );
        }

        if pending.rekey_record.is_some() {
            return Err((
                "recovery_rekey_invalid".into(),
                "the durable ROSTER_REKEY witness has no RECOVERY_RESET".into(),
            ));
        }
        let genesis = ks
            .as_ref()
            .filter(|ks| genesis_confirmation(ks, &pending).is_some());
        if let Some(ks) = genesis {
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the genesis wrapper; enrollment remains unconfirmed"
                        .into(),
                )
            })?;
            // Write the durable confirmation marker first. If SQLite cleanup
            // fails, re-entry is idempotent and can finish deleting the row.
            kf.confirm_genesis_recovery(ks.account_id)
                .map_err(crate::keystore::ceremony_failure)?;
        } else if ks.as_ref().is_some_and(|ks| !ks.genesis_recovery_confirmed)
            || (ks.is_none() && pending.derivation_seed.is_some())
        {
            return Err((
                "enrollment_state_invalid".into(),
                "the pending row does not match this device's unconfirmed genesis".into(),
            ));
        }
        store
            .clear_pending_recovery_confirm()
            .map_err(store_error)?;
        Ok(json!({
            "complete": true,
            "keyEpoch": pending.key_epoch,
            "detail": if genesis.is_some() {
                "genesis recovery code confirmed"
            } else {
                "revocation and key rotation confirmed"
            },
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_recovery_rekey(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        target: &cloud::CloudTarget,
        ks: keystore::Keystore,
        reset: engram_core::control::ControlRecord,
        reset_wire: Vec<u8>,
        rekey_record: Option<Vec<u8>>,
        key_epoch: u32,
    ) -> Result<serde_json::Value, (String, String)> {
        let (bootstrap_pubkey, pseudonym) = match reset.body {
            engram_core::control::RecordBody::RecoveryReset {
                new_device_pubkey,
                device_pseudonym,
                ..
            } => (new_device_pubkey, device_pseudonym),
            _ => unreachable!("caller selected a RECOVERY_RESET"),
        };
        if ks.device_pseudonym != pseudonym {
            return Err((
                "recovery_rekey_invalid".into(),
                "the recovery witness pseudonym does not match the keystore".into(),
            ));
        }

        let wires = target
            .get_chain(&ks.account_id, 0)
            .map_err(cloud_route_error)?;
        let mut chain = decode_verified_chain(&wires)?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
        if !wires.contains(&reset_wire) {
            return Err((
                "recovery_reset_conflict".into(),
                "the exact witnessed RECOVERY_RESET is absent from the verified chain".into(),
            ));
        }

        let (witnessed_rekey, superseded) = if let Some(wire) = rekey_record {
            let record = engram_core::control::record_from_bytes(&wire)
                .filter(|record| {
                    matches!(record.body, engram_core::control::RecordBody::RosterRekey {
                    old_pubkey, device_pseudonym, ..
                } if old_pubkey == bootstrap_pubkey && device_pseudonym == pseudonym)
                })
                .ok_or((
                    "recovery_rekey_invalid".into(),
                    "the durable ROSTER_REKEY witness does not match the recovery reset".into(),
                ))?;
            // A verified competitor at the signed position rules out a late
            // commit. Prepare a replacement only while the bootstrap key can
            // still sign for this roster identity.
            if chain.iter().any(|landed| landed.seq == record.seq)
                && roster.devices.get(&bootstrap_pubkey) == Some(&pseudonym)
                && !wires.contains(&wire)
            {
                (None, Some(wire))
            } else {
                (Some((record, wire)), None)
            }
        } else {
            (None, None)
        };

        let current_pubkey = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes();
        let (rekey, rekey_wire, operational_seed) = if let Some((record, wire)) = witnessed_rekey {
            let new_pubkey = match record.body {
                engram_core::control::RecordBody::RosterRekey { new_pubkey, .. } => new_pubkey,
                _ => unreachable!("witness was filtered by type"),
            };
            let seed = ks
                .pending_device_seed
                .filter(|seed| {
                    ed25519_dalek::SigningKey::from_bytes(seed)
                        .verifying_key()
                        .to_bytes()
                        == new_pubkey
                })
                .or_else(|| (current_pubkey == new_pubkey).then_some(ks.device_seed))
                .ok_or((
                    "recovery_rekey_invalid".into(),
                    "the witnessed operational public key has no private seed in the keystore"
                        .into(),
                ))?;
            (record, wire, seed)
        } else {
            if current_pubkey != bootstrap_pubkey
                || roster.devices.get(&bootstrap_pubkey) != Some(&pseudonym)
            {
                return Err((
                    "recovery_rekey_invalid".into(),
                    "the derived bootstrap key is not the active recovered device".into(),
                ));
            }
            let operational_seed = if let Some(seed) = ks.pending_device_seed {
                seed
            } else {
                let mut seed = [0u8; 32];
                getrandom::getrandom(&mut seed)
                    .map_err(|error| ("entropy_failed".into(), error.to_string()))?;
                kf.prepare_device_rekey(ks.device_seed, seed)
                    .map_err(crate::keystore::ceremony_failure)?;
                seed
            };
            let operational_key = ed25519_dalek::SigningKey::from_bytes(&operational_seed);
            let record = engram_core::control::sign_record(
                roster.head,
                roster.head_seq + 1,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                engram_core::control::RecordBody::RosterRekey {
                    old_pubkey: bootstrap_pubkey,
                    new_pubkey: operational_key.verifying_key().to_bytes(),
                    device_pseudonym: pseudonym,
                    ts: now_micros(),
                },
            );
            admit_control_record(
                &chain,
                &record,
                "recovery_rekey_key_refused",
                "the ROSTER_REKEY operational key",
            )?;
            let wire = engram_core::control::record_to_bytes(&record);
            // The exact public record is stored in the recovery-specific witness
            // after the fresh private seed is durable and before the server mutation.
            if let Some(old_wire) = superseded {
                store.replace_pending_recovery_rekey_record(&reset_wire, &old_wire, &wire)
            } else {
                store.put_pending_recovery_rekey_record(&wire)
            }
            .map_err(store_error)?;
            (record, wire, operational_seed)
        };

        if !wires.contains(&rekey_wire) {
            if roster.head != rekey.parent || roster.head_seq + 1 != rekey.seq {
                return Err((
                    "recovery_rekey_conflict".into(),
                    "the witnessed ROSTER_REKEY does not extend the verified chain head".into(),
                ));
            }
            admit_control_record(
                &chain,
                &rekey,
                "recovery_rekey_key_refused",
                "the witnessed ROSTER_REKEY operational key",
            )?;
            let append_error = target
                .control_append(
                    ks.account_id,
                    &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                    rekey.parent,
                    rekey_wire.clone(),
                )
                .err()
                .map(|error| format!("{error:?}"));
            let readback = target.get_chain(&ks.account_id, 0).map_err(|error| {
                (
                    "recovery_rekey_reconcile_failed".into(),
                    match append_error.as_deref() {
                        Some(append) => format!(
                            "ROSTER_REKEY send was uncertain ({append}) and chain readback failed: {error:?}"
                        ),
                        None => format!(
                            "ROSTER_REKEY send succeeded but chain readback failed: {error:?}"
                        ),
                    },
                )
            })?;
            chain = decode_verified_chain(&readback)?;
            roster = engram_core::control::verify_chain(&chain)
                .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
            if !readback.contains(&rekey_wire) {
                let foreign_at_position = chain.iter().any(|record| record.seq == rekey.seq);
                return Err((
                    if foreign_at_position {
                        "recovery_rekey_conflict"
                    } else {
                        "recovery_rekey_not_committed"
                    }
                    .into(),
                    if foreign_at_position {
                        "a different control record occupies the witnessed ROSTER_REKEY sequence"
                            .into()
                    } else {
                        append_error.unwrap_or_else(|| {
                            "the server acknowledged ROSTER_REKEY but exact readback did not contain it"
                                .into()
                        })
                    },
                ));
            }
        }

        let operational_pubkey = ed25519_dalek::SigningKey::from_bytes(&operational_seed)
            .verifying_key()
            .to_bytes();
        if roster.devices.get(&operational_pubkey) != Some(&pseudonym)
            || roster.devices.contains_key(&bootstrap_pubkey)
        {
            return Err((
                "recovery_rekey_invalid".into(),
                "exact ROSTER_REKEY readback did not replace the bootstrap roster key".into(),
            ));
        }
        // If interruption happens before this promotion, the keystore still
        // holds both the enrolled bootstrap key and the prepared random key, and
        // the operator still holds the code. A retry reconciles the exact record;
        // it never costs account access or creates another roster identity.
        kf.complete_device_rekey(
            bootstrap_pubkey,
            operational_seed,
            roster.head,
            roster.head_seq,
            roster
                .devices
                .iter()
                .map(|(pubkey, device_pseudonym)| (*pubkey, *device_pseudonym))
                .collect(),
        )
        .map_err(crate::keystore::ceremony_failure)?;
        store
            .complete_recovery_confirmation()
            .map_err(store_error)?;

        Ok(json!({
            "complete": true,
            "keyEpoch": key_epoch,
            "controlSeq": roster.head_seq,
            "detail": "recovery confirmed; the derived bootstrap key was replaced by a fresh operational key",
            "otherDevices": other_enrolled_devices(&chain, &roster, &pseudonym),
            "otherDevicesNotice": OTHER_DEVICES_NOTICE,
        }))
    }
}
