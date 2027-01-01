pub(crate) mod account_admission;
pub(crate) mod account_change;
pub(crate) mod account_gone;
pub(crate) mod account_removal;
mod approval;
mod ceremony;
pub(crate) mod chain;
pub(crate) mod cloud_target;
pub(crate) mod device_name;
pub(crate) mod key_change;
pub(crate) mod key_refresh;
pub(crate) mod lifecycle;
pub(crate) mod membership;
mod old_entry;
pub(crate) mod recovery_lock;
pub(crate) mod recovery_move;
pub(crate) mod recovery_renewal;
pub(crate) mod recovery_seal;
pub(crate) mod replace;

pub(crate) const CALLER_ENROLLMENT_ALLOWED: bool = cfg!(any(test, debug_assertions));
pub(crate) mod rotation;
pub(crate) mod unenroll;

pub(crate) use chain::*;
pub(crate) use cloud_target::*;
pub(crate) use lifecycle::*;
pub(crate) use rotation::*;
pub(crate) mod revoke;

use crate::keystore::ceremony::{lock as ceremony_lock, RequesterSecrets};
use crate::keystore::ceremony_failure;
use crate::*;

/// What a person reads with `not_enrolled`, where nothing translates the code.
pub(crate) const NOT_ENROLLED_SENTENCE: &str = "This computer isn't in a cloud backup.";

pub(crate) const GENESIS_DERIVATION_CONTEXT: &str = "engram/v1/device-keyed-genesis-resume";

pub(crate) const ROTATION_DERIVATION_CONTEXT: &str = "engram/v1/device-keyed-rotation-resume";

pub(crate) struct RotationMaterial {
    pub(crate) bmk: [u8; 32],
    pub(crate) code: Option<zeroize::Zeroizing<String>>,
    pub(crate) wrapper_locator: [u8; 32],
    pub(crate) wrapper_wire: Vec<u8>,
    pub(crate) control_record: Vec<u8>,
}

impl zeroize::ZeroizeOnDrop for RotationMaterial {}

impl Drop for RotationMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bmk.zeroize();
    }
}

pub(crate) fn derive_device_keyed_bytes<const N: usize>(
    context: &str,
    device_seed: &[u8; 32],
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    derivation_seed: &[u8; 32],
    key_epoch: u32,
    label: &[u8],
) -> [u8; N] {
    let mut key = blake3::derive_key(context, device_seed);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    use zeroize::Zeroize;
    key.zeroize();
    hasher.update(account_id);
    hasher.update(keyset_id);
    hasher.update(&key_epoch.to_le_bytes());
    hasher.update(derivation_seed);
    hasher.update(label);
    let mut output = [0u8; N];
    hasher.finalize_xof().fill(&mut output);
    output
}

pub(crate) fn derived_genesis_code(
    device_seed: &[u8; 32],
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    derivation_seed: &[u8; 32],
) -> zeroize::Zeroizing<String> {
    engram_core::wrapper::generate_code(&derive_device_keyed_bytes(
        GENESIS_DERIVATION_CONTEXT,
        device_seed,
        account_id,
        keyset_id,
        derivation_seed,
        0,
        b"recovery-code",
    ))
}

fn has_recovery_witness(pending: &engram_store::PendingRecoveryConfirm) -> bool {
    pending.reset_record.is_some() || pending.rekey_record.is_some()
}

enum GenesisConfirmation {
    Legacy,
    Reproducible(zeroize::Zeroizing<String>),
}

fn genesis_confirmation(
    ks: &keystore::Keystore,
    pending: &engram_store::PendingRecoveryConfirm,
) -> Option<GenesisConfirmation> {
    use engram_core::control::{record_from_bytes, ControlRecord, RecordBody};

    if pending.account_id != ks.account_id || has_recovery_witness(pending) {
        return None;
    }
    // Genesis and rotation share the confirmation row shape. The genesis
    // record identifies the original wrapper; the code hash binds this row
    // to the genesis ceremony's separate derivation domain.
    let ControlRecord {
        body:
            RecordBody::Genesis {
                account_id,
                keyset_id,
                wrapper_locator,
                ..
            },
        ..
    } = record_from_bytes(&ks.genesis_wire)?
    else {
        return None;
    };
    if (account_id, keyset_id, wrapper_locator) != (ks.account_id, ks.keyset_id, ks.wrapper_locator)
    {
        return None;
    }
    let Some(seed) = pending.derivation_seed else {
        return Some(GenesisConfirmation::Legacy);
    };
    let code = derived_genesis_code(&ks.device_seed, &ks.account_id, &ks.keyset_id, &seed);
    let normalized = engram_core::wrapper::normalize_code(&code).ok()?;
    (*blake3::hash(normalized.as_bytes()).as_bytes() == pending.code_hash)
        .then_some(GenesisConfirmation::Reproducible(code))
}

fn genesis_response(ks: &keystore::Keystore, code: Option<&str>) -> serde_json::Value {
    let wrapper_ct_hash = blake3::hash(&ks.wrapper_wire);
    let mut reply = json!({
        "account": hex16(&ks.account_id),
        "accountUlid": engram_core::ulid::encode(ks.account_id),
        "engramBinding": {
            "wrapper_locator": engram_core::jwt::b64url_encode(&ks.wrapper_locator),
            "wrapper_ct_hash": engram_core::jwt::b64url_encode(wrapper_ct_hash.as_bytes()),
            "genesis_hash": engram_core::jwt::b64url_encode(&ks.control_head),
        },
        "devicePseudonym": hex16(&ks.device_pseudonym),
        "wrapperLocator": hex32(&ks.wrapper_locator),
        // The wrapper and genesis record land with this device's first
        // publish (the bootstrap branch of `publish_generation`).
        "cloud": if ks.cloud_quota_bytes.is_some() {
            "pending: the wrapper and genesis record upload with the first backup.publish"
        } else {
            "local_only"
        },
        "complete": ks.genesis_recovery_confirmed,
    });
    if let Some(code) = code {
        reply["recoveryCode"] = json!(code);
    }
    if !ks.genesis_recovery_confirmed {
        reply["recoveryConfirmationRequired"] = json!(true);
        reply["detail"] = json!("type the recovery code again with engram.recovery_confirm before treating enrollment as complete");
    }
    reply
}

pub(crate) fn keystore_genesis_wire(out: &engram_core::account::GenesisOutput) -> Vec<u8> {
    engram_core::control::record_to_bytes(&out.genesis)
}

/// Extract the account identity from an account JWT's `sub` claim —
/// The CortexKit account ULID (26-char Crockford) or the dev fixture's 32-char
/// hex. No signature verification here: the module cannot and need not
/// judge the token (the Worker edge does); this only READS the identity
/// the enrollment must adopt so that edge binding can ever pass.
pub(crate) fn account_id_from_jwt_sub(jwt: &str) -> Result<[u8; 16], (String, String)> {
    let payload = jwt.split('.').nth(1).ok_or((
        "account_jwt_invalid".to_string(),
        "the account JWT is not a JWS (expected three dot-separated parts)".to_string(),
    ))?;
    let bytes = engram_core::jwt::b64url_decode(payload).ok_or((
        "account_jwt_invalid".to_string(),
        "the account JWT payload is not valid base64url".to_string(),
    ))?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        (
            "account_jwt_invalid".to_string(),
            format!("the account JWT payload is not JSON: {error}"),
        )
    })?;
    let sub = claims["sub"].as_str().ok_or((
        "account_jwt_invalid".to_string(),
        "the account JWT carries no sub claim".to_string(),
    ))?;
    if sub.len() == 32 && sub.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return hex_to_16(sub).ok_or((
            "account_jwt_invalid".to_string(),
            "the account JWT sub is not a valid hex account id".to_string(),
        ));
    }
    engram_core::ulid::decode(sub).ok_or((
        "account_jwt_invalid".to_string(),
        format!("the account JWT sub is neither an account ULID nor 32-char hex: {sub:?}"),
    ))
}

/// Who takes part in adding a computer to the account.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Joining {
    /// Operators carry the messages between two computers.
    Operator,
    /// An app on the new computer asked another one.
    App,
    /// A computer that shares its entry adds itself.
    Own,
}

impl Joining {
    fn open<'a>(
        self,
        state: &EngramState,
        guard: &'a keystore::ceremony::CeremonyGuard,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        params: &serde_json::Value,
    ) -> Result<keystore::ceremony::Ceremonies<'a>, (String, String)> {
        match self {
            Self::Operator => ceremony::open(state, guard, store, kf, params),
            // These run as part of the backup setup that keeps operators out.
            Self::App | Self::Own => ceremony::open_shared(state, guard, store, kf, params),
        }
    }
}

impl EngramState {
    /// `engram.enroll` — the genesis ceremony, local half (see
    /// `ARCHITECTURE.md` "Lifecycle, enrollment, recovery"): mint the
    /// device and backup keys, then return the new account's recovery
    /// copy locator and the hash of its first control record.
    /// The account identity is adopted from the account service JWT's
    /// `sub` (the account ULID): the Worker edge binds every operation
    /// to `sub == account`, so a self-minted id could never write.
    /// `localOnly: true` (tests/dev, no cloud) self-mints explicitly instead.
    pub(crate) fn enroll(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if !CALLER_ENROLLMENT_ALLOWED {
            return Err((
                "backup_enable_required".into(),
                "Use engram.backup_enable to enroll this computer.".into(),
            ));
        }
        self.enroll_inner(params, false)
    }

    #[cfg(test)]
    pub(crate) fn enroll_legacy(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.enroll_inner(params, true)
    }

    fn enroll_inner(
        &self,
        params: &serde_json::Value,
        legacy_fixture: bool,
    ) -> Result<serde_json::Value, (String, String)> {
        let Some(kf) = self.keystore.as_ref() else {
            return Err((
                "no_storage".into(),
                "no managed storage: keystore has no home".into(),
            ));
        };
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let ceremony_guard = ceremony_lock();
        ceremony::open(self, &ceremony_guard, store, kf, params)?;
        let pending = store.pending_recovery_confirm().map_err(store_error)?;
        if let Some(ks) = kf.load().map_err(crate::keystore::ceremony_failure)? {
            if ks.genesis_recovery_confirmed || recovery_seal::uses_vault_key(&ks.wrapper_wire) {
                return Err(("already_enrolled".into(), "this device already holds a confirmed enrollment; unenroll is an explicit destructive operation".into()));
            }
            return match pending.as_ref().and_then(|row| genesis_confirmation(&ks, row)) {
                Some(GenesisConfirmation::Reproducible(code)) => {
                    store.prune_backup_app_accounts(ks.account_id).map_err(store_error)?;
                    Ok(genesis_response(&ks, Some(&code)))
                }
                None if pending.is_some() => Err((
                        "already_enrolled".into(),
                        "this device already holds an enrollment with a different recovery confirmation pending".into(),
                    )),
                None | Some(GenesisConfirmation::Legacy) => Err((
                    "recovery_confirmation_pending".into(),
                    "this legacy enrollment has no journalled derivation seed, so its recovery code cannot be displayed again; confirm only from the originally recorded code"
                        .into(),
                )),
            };
        }

        if pending.as_ref().is_some_and(has_recovery_witness) {
            return Err((
                "recovery_confirmation_pending".into(),
                "resume the pending recovery before starting an enrollment".into(),
            ));
        }
        // Without a keystore or recovery witness, a pending row can only be
        // from an interrupted genesis: rotation needs an enrolled keystore.
        // The new genesis row may replace it once enrollment is ready to write.
        let local_only = params["localOnly"].as_bool() == Some(true);
        let cloud_quota_bytes = if local_only {
            None
        } else {
            Some(
                params
                    .get("quotaBytes")
                    .and_then(serde_json::Value::as_u64)
                    .filter(|quota| *quota > 0)
                    .ok_or((
                        "quota_bytes_required".into(),
                        "cloud enrollment requires an explicit positive quotaBytes value".into(),
                    ))?,
            )
        };
        let adopted_account = if local_only {
            None
        } else {
            let jwt = params["accountJwt"].as_str().ok_or((
                "account_jwt_required".into(),
                "enrollment adopts the CortexKit account identity from the account JWT; \
                     pass accountJwt, or set localOnly:true for a \
                     cloud-less enrollment"
                    .into(),
            ))?;
            Some(account_id_from_jwt_sub(jwt)?)
        };
        let rand = |n: usize| -> Result<Vec<u8>, (String, String)> {
            let mut value = vec![0u8; n];
            fill_random(&mut value)?;
            Ok(value)
        };
        let to16 = |value: Vec<u8>| -> [u8; 16] { value.try_into().unwrap() };
        let to32 = |value: Vec<u8>| -> [u8; 32] { value.try_into().unwrap() };
        let account_id = match adopted_account {
            Some(account_id) => account_id,
            None => to16(rand(16)?),
        };
        if !legacy_fixture {
            let key = if local_only {
                self.choose_recovery_seal(false)?.1
            } else {
                Some(self.recovery_seal_key()?)
            };
            if let Some(key) = key {
                let ks = recovery_seal::vault_genesis(account_id, cloud_quota_bytes, key)?;
                kf.install(&ks).map_err(crate::keystore::ceremony_failure)?;
                store
                    .prune_backup_app_accounts(account_id)
                    .map_err(store_error)?;
                recovery_seal::clear_moved_recovery_state(store, kf, account_id)?;
                store
                    .clear_pending_recovery_confirm()
                    .map_err(store_error)?;
                return Ok(genesis_response(&ks, None));
            }
        }
        let keyset_id = to16(rand(16)?);
        let device_seed = to32(rand(32)?);
        let derivation_seed = to32(rand(32)?);
        let code = derive_device_keyed_bytes(
            GENESIS_DERIVATION_CONTEXT,
            &device_seed,
            &account_id,
            &keyset_id,
            &derivation_seed,
            0,
            b"recovery-code",
        );
        let device_pseudonym = engram_core::cloud::sync::device_pseudonym(
            &ed25519_dalek::SigningKey::from_bytes(&device_seed)
                .verifying_key()
                .to_bytes(),
        );
        let entropy = engram_core::account::GenesisEntropy {
            bmk: to32(rand(32)?),
            device_seed,
            recovery_seed: to32(rand(32)?),
            code,
            device_pseudonym,
            keyset_id,
            wrapper_salt: to16(rand(16)?),
            wrapper_nonce: rand(24)?.try_into().unwrap(),
            locator_salt: to32(rand(32)?),
        };
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_micros() as u64)
            .unwrap_or(0);
        let out = engram_core::account::create_account(
            account_id,
            entropy,
            engram_core::wrapper::ArgonParams::default(),
            ts,
        )
        .map_err(|error| {
            (
                "ceremony_failed".into(),
                format!("genesis ceremony: {error:?}"),
            )
        })?;
        if legacy_fixture {
            let normalized =
                engram_core::wrapper::normalize_code(&out.recovery_code).map_err(|error| {
                    (
                        "ceremony_failed".into(),
                        format!("recovery code: {error:?}"),
                    )
                })?;
            store
                .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
                    account_id,
                    code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
                    key_epoch: 0,
                    derivation_seed: Some(derivation_seed),
                    reset_record: None,
                    rekey_record: None,
                })
                .map_err(store_error)?;
        }
        let control_head = engram_core::control::record_hash(&out.genesis);
        kf.install_code_genesis(
            &out,
            account_id,
            keyset_id,
            device_pseudonym,
            control_head,
            (cloud_quota_bytes, !legacy_fixture),
        )
        .map_err(|error| {
            crate::keystore::vault_failure(&error).unwrap_or_else(|| {
                (
                    "keystore_failed".into(),
                    format!("persisting keystore: {error:?}"),
                )
            })
        })?;
        store
            .prune_backup_app_accounts(account_id)
            .map_err(store_error)?;
        if !legacy_fixture {
            store
                .clear_pending_recovery_confirm()
                .map_err(store_error)?;
        }
        let ks = kf
            .load()
            .map_err(crate::keystore::ceremony_failure)?
            .ok_or((
                "keystore_failed".into(),
                "persisted enrollment disappeared".into(),
            ))?;
        Ok(genesis_response(&ks, Some(&out.recovery_code)))
    }

    pub(crate) fn enroll_request(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.enroll_request_for(params, Joining::Operator)
    }

    pub(crate) fn enroll_join_request(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.enroll_request_for(params, Joining::App)
    }

    fn enroll_request_for(
        &self,
        params: &serde_json::Value,
        joining: Joining,
    ) -> Result<serde_json::Value, (String, String)> {
        let guard = ceremony_lock();
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let mut ceremonies = joining.open(self, &guard, store, kf, params)?;
        // A computer that fell out asks like a new one. Nothing here changes
        // until the answer proves that its place is gone.
        let asked_before = store
            .pending_enrollment()
            .map_err(store_error)?
            .is_some_and(|row| {
                Some(row.account_id) == params["accountId"].as_str().and_then(hex_to_16)
            });
        let may_ask = match joining {
            Joining::Operator => false,
            Joining::App => asked_before || self.fell_out().is_some(),
            Joining::Own => true,
        };
        if !may_ask && self.enrollment_checked()?.is_some() {
            return Err((
                "already_enrolled".into(),
                "this device already holds an enrollment".into(),
            ));
        }
        let account_id = params["accountId"].as_str().and_then(hex_to_16).ok_or((
            "invalid_request".into(),
            "accountId must be 32 hex chars".into(),
        ))?;
        if let Some(pending) = store.pending_enrollment().map_err(store_error)? {
            if pending.account_id == account_id {
                ceremonies
                    .requester(pending.request_digest)
                    .map_err(ceremony_failure)?;
                return Ok(json!({
                    "account": hex16(&account_id),
                    "requestBlob": engram_core::jwt::b64url_encode(&pending.request_blob),
                    "requestDigest": engram_core::jwt::b64url_encode(&pending.request_digest),
                    "detail": "an enrollment request is already active; resume with this request blob",
                }));
            }
            return Err((
                "enrollment_pending".into(),
                "an enrollment request is already active for another account".into(),
            ));
        }
        if joining != Joining::Own {
            // Before anybody is asked to let this computer in: at the end its new
            // keys need the place of those that the vault still holds. An entry
            // beside a shared one has the same backup keys. For a computer that
            // fell out, only the answer says whether they are the same.
            let fell_out = kf.reporting_enrollment(false).map_err(ceremony_failure)?;
            let checked = if fell_out.is_some() {
                kf.check_keys_are_readable()
            } else {
                kf.check_can_keep_keys()
            };
            checked.map_err(ceremony_failure)?;
        }
        let mut device_seed = zeroize::Zeroizing::new([0u8; 32]);
        let mut ephemeral_secret = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *device_seed)
            .map_err(|e| ("entropy_failed".into(), e.to_string()))?;
        getrandom::getrandom(&mut *ephemeral_secret)
            .map_err(|e| ("entropy_failed".into(), e.to_string()))?;
        let device_key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let ephemeral = x25519_dalek::StaticSecret::from(*ephemeral_secret);
        let request = engram_core::enrollment::EnrollmentRequest::new(
            account_id,
            device_key.verifying_key().to_bytes(),
            x25519_dalek::PublicKey::from(&ephemeral).to_bytes(),
        );
        let request_blob = request.encode();
        let digest = engram_core::enrollment::EnrollmentRequest::digest(&request_blob);
        ceremonies
            .insert_requester(
                digest,
                RequesterSecrets {
                    device_seed,
                    ephemeral_secret,
                },
            )
            .map_err(ceremony_failure)?;
        store
            .put_pending_enrollment(&engram_store::PendingEnrollmentRow {
                account_id,
                request_digest: digest,
                request_blob: request_blob.clone(),
            })
            .map_err(store_error)?;
        Ok(json!({
            "account": hex16(&account_id),
            "requestBlob": engram_core::jwt::b64url_encode(&request_blob),
            "requestDigest": engram_core::jwt::b64url_encode(&digest),
            "detail": "copy this request blob to an enrolled device; it will return a challenge SAS",
        }))
    }

    pub(crate) fn enroll_challenge(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.enroll_challenge_for(params, Joining::Operator)
    }

    fn enroll_challenge_for(
        &self,
        params: &serde_json::Value,
        joining: Joining,
    ) -> Result<serde_json::Value, (String, String)> {
        let guard = ceremony_lock();
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let mut ceremonies = joining.open(self, &guard, store, kf, params)?;
        let ks = self.enrollment_checked()?.ok_or((
            "not_enrolled".into(),
            "an enrolled device must issue the enrollment challenge".into(),
        ))?;
        let request_blob = decode_blob(params, "requestBlob")?;
        let request = engram_core::enrollment::EnrollmentRequest::decode(&request_blob)
            .map_err(|e| ("invalid_request".into(), format!("request blob: {e}")))?;
        if request.account_id != ks.account_id {
            return Err((
                "account_mismatch".into(),
                "request belongs to another account".into(),
            ));
        }
        let request_digest = engram_core::enrollment::EnrollmentRequest::digest(&request_blob);
        if let Some(existing) = store
            .enrollment_challenge_for_request(request_digest)
            .map_err(store_error)?
        {
            let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            let material = engram_core::enrollment::build_challenge(
                &existing.request_blob,
                device_key.verifying_key().to_bytes(),
                *ceremonies
                    .responder(existing.challenge_id)
                    .map_err(ceremony_failure)?,
            )
            .map_err(|e| {
                (
                    "challenge_invalid".into(),
                    format!("persisted challenge: {e}"),
                )
            })?;
            if material.challenge_wire != existing.challenge_blob
                || material.transcript_hash != existing.transcript_hash
            {
                return Err((
                    "challenge_invalid".into(),
                    "persisted challenge cannot be re-derived".into(),
                ));
            }
            return Ok(json!({
                "account": hex16(&request.account_id),
                "challengeId": engram_core::jwt::b64url_encode(&existing.challenge_id),
                "challengeBlob": engram_core::jwt::b64url_encode(&existing.challenge_blob),
                "sas": material.sas,
                "sasDisplay": material.sas_display(),
                "detail": "resume by comparing this persisted SAS with the new device",
            }));
        }
        let mut responder_ephemeral_secret = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *responder_ephemeral_secret)
            .map_err(|e| ("entropy_failed".into(), e.to_string()))?;
        let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let material = engram_core::enrollment::build_challenge(
            &request_blob,
            device_key.verifying_key().to_bytes(),
            *responder_ephemeral_secret,
        )
        .map_err(|e| ("challenge_rejected".into(), format!("{e}")))?;
        ceremonies
            .insert_responder(material.challenge_digest, responder_ephemeral_secret)
            .map_err(ceremony_failure)?;
        let now = ceremony::approval_now_ms() / 1_000;
        store
            .put_enrollment_challenge(&engram_store::EnrollmentChallengeRow {
                challenge_id: material.challenge_digest,
                account_id: request.account_id,
                request_digest: engram_core::enrollment::EnrollmentRequest::digest(&request_blob),
                request_blob: request_blob.clone(),
                challenge_blob: material.challenge_wire.clone(),
                transcript_hash: material.transcript_hash,
                responder_signing_public: device_key.verifying_key().to_bytes(),
                created_at: now,
                expires_at: now + 15 * 60,
            })
            .map_err(store_error)?;
        Ok(json!({
            "account": hex16(&request.account_id),
            "challengeId": engram_core::jwt::b64url_encode(&material.challenge_digest),
            "challengeBlob": engram_core::jwt::b64url_encode(&material.challenge_wire),
            "sas": material.sas,
            "sasDisplay": material.sas_display(),
            "detail": "compare this SAS with the new device before confirming enrollment",
        }))
    }

    pub(crate) fn enroll_approve(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.enroll_approve_for(params, Joining::Operator)
    }

    fn enroll_approve_for(
        &self,
        params: &serde_json::Value,
        joining: Joining,
    ) -> Result<serde_json::Value, (String, String)> {
        let guard = ceremony_lock();
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let mut ceremonies = joining.open(self, &guard, store, kf, params)?;
        if params["confirm"].as_bool() != Some(true) {
            return Err((
                "confirmation_required".into(),
                "confirm:true is required only after both devices display the same SAS".into(),
            ));
        }
        let ks = self.enrollment_checked()?.ok_or((
            "not_enrolled".into(),
            "an enrolled device must approve this enrollment".into(),
        ))?;
        let challenge_id = decode_fixed_blob(params, "challengeId")?;

        // A confirmed intent is the only resumability proof.  Do not infer
        // intent from roster membership: a crash can leave a roster record
        // committed before the approval blob reaches the new device.
        let existing_intent = store.enrollment_intent(challenge_id).map_err(store_error)?;
        // A fresh approval reads the target and chain once and hands both to
        // the submit step below, rather than minting and downloading again.
        let mut fresh_read: Option<(
            cloud::CloudTarget,
            Vec<engram_core::control::ControlRecord>,
            engram_core::control::RosterState,
        )> = None;
        let intent = if let Some(intent) = existing_intent {
            if intent.account_id != ks.account_id {
                return Err((
                    "account_mismatch".into(),
                    "persisted enrollment intent belongs to another account".into(),
                ));
            }
            let request_digest =
                engram_core::enrollment::EnrollmentRequest::digest(&intent.request_blob);
            let challenge_digest =
                engram_core::enrollment::EnrollmentChallenge::digest(&intent.challenge_blob);
            let transcript_hash = engram_core::enrollment::transcript_hash(
                &intent.request_blob,
                &intent.challenge_blob,
            )
            .map_err(|e| {
                (
                    "intent_invalid".into(),
                    format!("persisted transcript: {e}"),
                )
            })?;
            if intent.challenge_id != challenge_digest
                || intent.request_digest != request_digest
                || intent.transcript_hash != transcript_hash
            {
                return Err((
                    "intent_invalid".into(),
                    "persisted enrollment intent does not match its immutable blobs".into(),
                ));
            }
            intent
        } else {
            let challenge = store
                .enrollment_challenge(challenge_id)
                .map_err(store_error)?
                .ok_or_else(approval::expired)?;
            ceremonies
                .responder(challenge_id)
                .map_err(ceremony_failure)?;
            let request =
                engram_core::enrollment::EnrollmentRequest::decode(&challenge.request_blob)
                    .map_err(|e| ("invalid_request".into(), format!("persisted request: {e}")))?;
            let parsed_challenge =
                engram_core::enrollment::EnrollmentChallenge::decode(&challenge.challenge_blob)
                    .map_err(|e| {
                        (
                            "challenge_invalid".into(),
                            format!("persisted challenge: {e}"),
                        )
                    })?;
            if engram_core::enrollment::EnrollmentChallenge::digest(&challenge.challenge_blob)
                != challenge.challenge_id
                || parsed_challenge.request_digest
                    != engram_core::enrollment::EnrollmentRequest::digest(&challenge.request_blob)
                || challenge.transcript_hash
                    != engram_core::enrollment::transcript_hash(
                        &challenge.request_blob,
                        &challenge.challenge_blob,
                    )
                    .map_err(|e| ("challenge_invalid".into(), format!("transcript: {e}")))?
            {
                return Err((
                    "challenge_invalid".into(),
                    "persisted challenge transcript does not match its request".into(),
                ));
            }
            if parsed_challenge.responder_signing_public
                != ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
                    .verifying_key()
                    .to_bytes()
            {
                return Err((
                    "challenge_invalid".into(),
                    "challenge was not issued by this device".into(),
                ));
            }
            let Some(target) = self
                .cloud_worker_target(params, &ks, Some(kf))
                .or_else(|| self.cloud_target(params))
            else {
                return Err((
                    "cloud_required".into(),
                    "enrollment approval requires the cloud control plane".into(),
                ));
            };
            let (chain, roster) = approval::read_chain(&target, &ks)?;
            // A key already in the roster with NO persisted intent is not a
            // resumable ceremony (amendment E: never infer intent from roster
            // membership). Refuse before any append — re-appending would be a
            // duplicate ROSTER_ADD, and without the persisted intent this
            // ceremony cannot prove it authored the existing record, so it
            // must not re-deliver a transfer either.
            if roster
                .devices
                .contains_key(&request.initiator_signing_public)
            {
                return Err((
                    "already_enrolled".into(),
                    "this device key is already on the roster and no matching enrollment intent \
                     exists to resume; start a fresh enrollment"
                        .into(),
                ));
            }
            require_verified_roster_bmks(&ks, kf, &roster)?;
            let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            let pseudonym = fresh_pseudonym(&roster.devices);
            let add = engram_core::control::sign_record(
                roster.head,
                roster.head_seq + 1,
                &device_key,
                engram_core::control::RecordBody::RosterAdd {
                    new_pubkey: request.initiator_signing_public,
                    device_pseudonym: pseudonym,
                    ts: now_micros(),
                },
            );
            admit_control_record(
                &chain,
                &add,
                "new_key_refused",
                "the enrolling device's key",
            )?;
            let now = ceremony::approval_now_ms() / 1_000;
            let intent = engram_store::EnrollmentIntentRow {
                challenge_id,
                account_id: ks.account_id,
                request_digest: engram_core::enrollment::EnrollmentRequest::digest(
                    &challenge.request_blob,
                ),
                request_blob: challenge.request_blob.clone(),
                challenge_blob: challenge.challenge_blob.clone(),
                transcript_hash: challenge.transcript_hash,
                responder_signing_public: parsed_challenge.responder_signing_public,
                initiator_signing_public: request.initiator_signing_public,
                initiator_ephemeral_public: request.initiator_ephemeral_public,
                expected_head: roster.head,
                expected_seq: roster.head_seq,
                new_pseudonym: pseudonym,
                record_wire: engram_core::control::record_to_bytes(&add),
                created_at: now,
                expires_at: now + 15 * 60,
            };
            store.put_enrollment_intent(&intent).map_err(store_error)?;
            fresh_read = Some((target, chain, roster));
            intent
        };

        let (target, mut chain, mut roster) = match fresh_read {
            Some(read) => read,
            None => {
                let Some(target) = self
                    .cloud_worker_target(params, &ks, Some(kf))
                    .or_else(|| self.cloud_target(params))
                else {
                    return Err((
                        "cloud_required".into(),
                        "enrollment approval requires the cloud control plane".into(),
                    ));
                };
                let (chain, roster) = approval::read_chain(&target, &ks)?;
                (target, chain, roster)
            }
        };
        let intended = engram_core::control::record_from_bytes(&intent.record_wire).ok_or((
            "intent_invalid".into(),
            "persisted ROSTER_ADD is undecodable".into(),
        ))?;
        let intended_new_key = match &intended.body {
            engram_core::control::RecordBody::RosterAdd { new_pubkey, .. } => *new_pubkey,
            _ => {
                return Err((
                    "intent_invalid".into(),
                    "enrollment intent is not a ROSTER_ADD".into(),
                ))
            }
        };
        use ceremony::IntentPlacement;
        let place = |chain: &[engram_core::control::ControlRecord]| {
            ceremony::intent_placement(chain, intended.seq, &intent.record_wire)
        };
        let placement = place(&chain);
        if placement != IntentPlacement::Landed {
            if store
                .enrollment_add_observed(challenge_id)
                .map_err(store_error)?
            {
                return Err((
                    "enrollment_conflict".into(),
                    "the verified chain does not contain the previously observed ROSTER_ADD".into(),
                ));
            }
            // A yes to another computer holds for a short time. A computer that
            // adds itself only repeats what its own person agreed to, and has
            // nobody else to ask for a new approval.
            let expired =
                joining != Joining::Own && ceremony::approval_now_ms() / 1_000 >= intent.expires_at;
            if placement == IntentPlacement::Displaced {
                ceremony::retire_approval(store, &mut ceremonies, challenge_id)?;
                if !expired {
                    return Err(approval::displaced());
                }
            }
            // An empty slot does not rule out a late commit, even after expiry.
            if expired {
                return Err(approval::expired());
            }
            ceremonies
                .responder(challenge_id)
                .map_err(ceremony_failure)?;
            require_verified_roster_bmks(&ks, kf, &roster)?;
            if roster.head != intent.expected_head || roster.head_seq != intent.expected_seq {
                return Err((
                    "enrollment_conflict".into(),
                    "the confirmed enrollment intent no longer names the cloud head".into(),
                ));
            }
            // An intent persisted before admission existed is checked again
            // here, before it is sent, rather than only at the readback.
            admit_control_record(
                &chain,
                &intended,
                "new_key_refused",
                "the persisted enrollment's key",
            )?;
            let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            let append = target.control_append(
                ks.account_id,
                &device_key,
                intent.expected_head,
                intent.record_wire.clone(),
            );
            (chain, roster) = match approval::read_chain(&target, &ks) {
                Ok(read) => read,
                Err(failure) => return Err(append.err().map(cloud_route_error).unwrap_or(failure)),
            };
            match place(&chain) {
                IntentPlacement::Landed => {
                    append.map_err(cloud_route_error)?;
                }
                IntentPlacement::Displaced => {
                    ceremony::retire_approval(store, &mut ceremonies, challenge_id)?;
                    return Err(approval::displaced());
                }
                IntentPlacement::Ambiguous => {
                    return Err(append.err().map(cloud_route_error).unwrap_or_else(|| {
                        (
                            "enrollment_conflict".into(),
                            "the intended ROSTER_ADD is not present in the cloud chain".into(),
                        )
                    }))
                }
            }
        }

        store
            .observe_enrollment_add(challenge_id, ceremony::approval_now_ms())
            .map_err(store_error)?;
        if roster.devices.get(&intended_new_key) != Some(&intent.new_pseudonym) {
            ceremony::retire_approval(store, &mut ceremonies, challenge_id)?;
            return Err((
                "enrollment_recipient_revoked".into(),
                "the recipient is no longer active under the committed ROSTER_ADD".into(),
            ));
        }
        require_verified_roster_bmks(&ks, kf, &roster)?;
        persist_verified_roster(kf, &roster)?;
        approval::retained_reply(store, &mut ceremonies, &ks, &chain, &roster, challenge_id)
    }

    pub(crate) fn enroll_complete(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.enroll_complete_for(params, Joining::Operator, None)
    }

    pub(crate) fn enroll_join_complete(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.enroll_complete_for(params, Joining::App, None)
    }

    /// `run` is the guard that keeps other runs out, if the caller holds it.
    fn enroll_complete_for(
        &self,
        params: &serde_json::Value,
        joining: Joining,
        run: Option<RunGuard>,
    ) -> Result<serde_json::Value, (String, String)> {
        let guard = ceremony_lock();
        let already_enrolled = || {
            (
                "already_enrolled".into(),
                "this device already holds an enrollment".into(),
            )
        };
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        // Opening the map sweeps a requester left behind after its row was
        // deleted, before returning already_enrolled for a finished promotion.
        let mut ceremonies = joining.open(self, &guard, store, kf, params)?;
        let (installed, lost) = self.installed_or_lost(joining == Joining::App)?;
        let Some(pending) = store.pending_enrollment().map_err(store_error)? else {
            return Err(if installed.is_some() || lost.is_some() {
                already_enrolled()
            } else {
                (
                    "enrollment_missing".into(),
                    "no pending enrollment request".into(),
                )
            });
        };
        if installed
            .as_ref()
            .is_some_and(|ks| ks.account_id != pending.account_id)
            || lost
                .as_ref()
                .is_some_and(|old| old.account_id() != pending.account_id)
        {
            return Err(already_enrolled());
        }
        let secrets = ceremonies
            .requester(pending.request_digest)
            .map_err(ceremony_failure)?;
        let (installed, replaced) = match installed {
            Some(ks) if ks.device_seed != *secrets.device_seed => {
                let replaced = match joining {
                    Joining::Operator => return Err(already_enrolled()),
                    Joining::App => replace::Replaced::if_removed(&ks),
                    Joining::Own => replace::Replaced::shared(&ks),
                };
                (None, Some(replaced))
            }
            installed => (installed, lost),
        };
        let request = engram_core::enrollment::EnrollmentRequest::decode(&pending.request_blob)
            .map_err(|e| ("enrollment_invalid".into(), format!("pending request: {e}")))?;
        if engram_core::enrollment::EnrollmentRequest::digest(&pending.request_blob)
            != pending.request_digest
        {
            return Err((
                "enrollment_invalid".into(),
                "pending request digest changed".into(),
            ));
        }
        let challenge_blob = decode_blob(params, "challengeBlob")?;
        let challenge = engram_core::enrollment::open_challenge(
            &pending.request_blob,
            *secrets.ephemeral_secret,
            &challenge_blob,
        )
        .map_err(|e| ("challenge_rejected".into(), format!("challenge: {e}")))?;
        let Some(approve_blob_value) = params["approveBlob"].as_str() else {
            return Ok(json!({
                "challengeId": engram_core::jwt::b64url_encode(&challenge.challenge_digest),
                "sas": challenge.sas,
                "sasDisplay": challenge.sas_display(),
                "detail": "compare this SAS with the approver before submitting the approval blob",
            }));
        };
        let approve_blob = engram_core::jwt::b64url_decode(approve_blob_value).ok_or((
            "invalid_request".into(),
            "approveBlob is not valid base64url".into(),
        ))?;
        let transfer = engram_core::enrollment::open_approve_blob(
            &pending.request_blob,
            *secrets.ephemeral_secret,
            &challenge_blob,
            &approve_blob,
        )
        .map_err(|e| {
            (
                "transfer_rejected".into(),
                format!("approval authentication: {e}"),
            )
        })?;
        if challenge.transcript_hash
            != engram_core::enrollment::transcript_hash(&pending.request_blob, &challenge_blob)
                .map_err(|e| ("challenge_invalid".into(), format!("transcript: {e}")))?
        {
            return Err((
                "challenge_invalid".into(),
                "challenge transcript changed during approval".into(),
            ));
        }
        if transfer.account_id != pending.account_id || transfer.keyset_id == [0u8; 16] {
            return Err((
                "transfer_invalid".into(),
                "approval account or keyset binding failed".into(),
            ));
        }
        let device_key = ed25519_dalek::SigningKey::from_bytes(&secrets.device_seed);
        if request.initiator_signing_public != device_key.verifying_key().to_bytes() {
            return Err((
                "enrollment_invalid".into(),
                "pending signing key does not match request".into(),
            ));
        }
        let transferred_chain = decode_verified_chain(&transfer.control_records)?;
        let transferred_roster = engram_core::control::verify_chain(&transferred_chain)
            .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
        let genesis_wire = transferred_chain
            .first()
            .map(engram_core::control::record_to_bytes)
            .ok_or(("chain_invalid".into(), "empty control chain".into()))?;
        if transfer.genesis_wire != genesis_wire
            || transfer.last_control_root != transferred_roster.head
        {
            return Err((
                "chain_invalid".into(),
                "transfer genesis or control root does not match the verified chain".into(),
            ));
        }
        if transferred_roster.account_id != transfer.account_id
            || transferred_roster.keyset_id != transfer.keyset_id
        {
            return Err((
                "account_mismatch".into(),
                "transferred chain identity does not match the transfer".into(),
            ));
        }
        let transferred_pseudonym = transferred_roster
            .devices
            .get(&device_key.verifying_key().to_bytes())
            .copied()
            .ok_or((
                "enrollment_rejected".into(),
                "the transferred control chain does not contain this device".into(),
            ))?;
        if let Some(old) = &replaced {
            old.check_answer(kf, &transferred_chain, &transferred_roster)?;
        }
        engram_core::roots::RootSet::decode(&transfer.last_data_root).map_err(|e| {
            (
                "roots_invalid".into(),
                format!("transferred data roots: {e:?}"),
            )
        })?;
        let completed = |device_pseudonym: [u8; 16]| {
            json!({
                "account": hex16(&transfer.account_id),
                "devicePseudonym": hex16(&device_pseudonym),
                "enrolled": true,
                "epochs": transfer.bmks.iter().map(|(epoch, _)| *epoch).collect::<Vec<_>>(),
                "sas": challenge.sas,
            })
        };

        if let Some(ks) = installed {
            if ks.keyset_id != transfer.keyset_id
                || ks.device_pseudonym != transferred_pseudonym
                || ks.genesis_wire != genesis_wire
            {
                return Err(already_enrolled());
            }
            engram_core::account::verify_transferred_bmks(&transferred_roster, &transfer.bmks)
                .map_err(|e| ("bmk_mismatch".into(), format!("{e:?}")))?;
            // The matching installed key proves that cloud validation already
            // passed. Finish the remaining writes offline without reinstalling
            // keys that the device may have updated since then.
            ceremony::resume_promoted_request(
                kf,
                store,
                &mut ceremonies,
                &transfer.last_data_root,
                pending.request_digest,
                ks.account_id,
            )?;
            return Ok(completed(ks.device_pseudonym));
        }

        // Approval already enrolled this key in the cloud. Use its possession
        // proof, not an account JWT, to learn the live head and mint a read token.
        // This candidate stays in memory until every cloud/transfer check passes;
        // a failed read must leave the pending request usable with the same blobs.
        let mut ks = keystore::Keystore {
            unknown: Default::default(),
            account_id: transfer.account_id,
            keyset_id: transfer.keyset_id,
            device_pseudonym: transferred_pseudonym,
            device_seed: *secrets.device_seed,
            pending_device_seed: None,
            bmks: transfer.bmks.clone(),
            wrapper_locator: transferred_roster.wrapper_locator,
            control_head: transferred_roster.head,
            control_seq: transferred_roster.head_seq,
            verified_key_epoch: Some(transferred_roster.key_epoch),
            genesis_wire,
            wrapper_wire: Vec::new(),
            roster_devices: Vec::new(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            account_generation: 0,
            cloud_quota_bytes: None,
            // Joining through the cloud's roster is proof the account is a
            // cloud account; only the creating device records a quota.
            cloud_account: true,
        };

        // The approver is not a trust anchor for the control chain.  Fetch the
        // account chain from the cloud and require the transferred chain to be
        // its exact prefix; a valid-looking shadow/forked chain is rejected.
        let target = self.cloud_target(params).ok_or((
            "cloud_required".into(),
            "enrollment completion requires the cloud control plane".into(),
        ))?;
        let mut seen: Option<[u8; 32]> = None;
        let (synced_generation, cloud_chain, cloud_roster) = loop {
            let synced = target.sync_state(&ks).map_err(cloud_route_error)?;
            if synced.chain_tail.last().map(Vec::as_slice) != Some(synced.current_head.as_slice()) {
                return Err((
                    "chain_invalid".into(),
                    "sealed sync reply did not end at its declared control head".into(),
                ));
            }
            let synced_generation = u32::try_from(synced.account_generation).map_err(|_| {
                (
                    "cloud_sync_failed".into(),
                    "sealed sync account generation exceeds the client range".into(),
                )
            })?;
            if let Err(error) =
                target.mint_with_synced_head(&ks, synced.current_head, synced_generation)
            {
                // The cloud accepts a sign-in only at its newest record, so
                // another computer may have added one since the reading above.
                if seen.is_none() && error.is_stale_head_mint_refusal() {
                    seen = Some(synced.current_head);
                    continue;
                }
                return Err(cloud_route_error(error));
            }
            let cloud_wires = target
                .get_chain(&pending.account_id, 0)
                .map_err(cloud_route_error)?;
            let cloud_chain = decode_verified_chain(&cloud_wires)?;
            if cloud_chain.len() < transferred_chain.len()
                || transferred_chain
                    .iter()
                    .zip(cloud_chain.iter())
                    .any(|(left, right)| {
                        engram_core::control::record_to_bytes(left)
                            != engram_core::control::record_to_bytes(right)
                    })
            {
                return Err((
                    "chain_fork".into(),
                    "approval chain is not a prefix of the cloud-served control chain".into(),
                ));
            }
            let cloud_roster = engram_core::control::verify_chain(&cloud_chain)
                .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
            if seen.is_some_and(|head| !names_head(&cloud_chain, &head)) {
                return Err((
                    "chain_equivocation_detected".into(),
                    "the control chain lost a head that the cloud named shortly before".into(),
                ));
            }
            if cloud_roster.head != synced.current_head {
                // Another computer can change the account between the two reads.
                // Its history then only grew, and a second reading agrees.
                if seen.is_none() && names_head(&cloud_chain, &synced.current_head) {
                    seen = Some(cloud_roster.head);
                    continue;
                }
                return Err((
                    "chain_equivocation_detected".into(),
                    "paged chain head disagrees with the sealed sync response".into(),
                ));
            }
            break (synced_generation, cloud_chain, cloud_roster);
        };
        if cloud_roster.account_id != pending.account_id
            || cloud_roster.keyset_id != transfer.keyset_id
        {
            return Err((
                "account_mismatch".into(),
                "cloud chain identity does not match the enrollment".into(),
            ));
        }
        engram_core::account::verify_transferred_bmks(&cloud_roster, &transfer.bmks)
            .map_err(|e| ("bmk_mismatch".into(), format!("{e:?}")))?;
        let device_pseudonym = cloud_roster
            .devices
            .get(&device_key.verifying_key().to_bytes())
            .copied()
            .ok_or((
                "enrollment_rejected".into(),
                "the cloud control chain does not contain this device at its head".into(),
            ))?;
        if !engram_core::account::bmks_cover_epochs(&transfer.bmks, cloud_roster.key_epoch) {
            return Err((
                "approval_out_of_date".into(),
                "the approval is missing committed keys; have the approver re-seal it".into(),
            ));
        }
        ks.device_pseudonym = device_pseudonym;
        ks.wrapper_locator = cloud_roster.wrapper_locator;
        ks.control_head = cloud_roster.head;
        ks.control_seq = cloud_roster.head_seq;
        ks.verified_key_epoch = Some(cloud_roster.key_epoch);
        ks.roster_devices = cloud_roster
            .devices
            .iter()
            .map(|(pk, ps)| (*pk, *ps))
            .collect();
        ks.account_generation = synced_generation;
        // A superseded reset cannot finish even if key installation is
        // interrupted. Clear it before the new device can become operational.
        lifecycle::retire_superseded_recovery_for_join(store, &cloud_chain, &cloud_roster)?;
        if let Some(old) = &replaced {
            // The cloud's history may have grown since the answer was sealed.
            old.check_answer(kf, &cloud_chain, &cloud_roster)?;
            if let Some(key) = old.leftover(&cloud_roster) {
                ks.note_old_entry(key);
            }
            if old.is_shared() {
                ks.note_shared_identity();
            }
            self.replace_enrollment(&guard, &mut ceremonies, &ks, run)?;
            // Not among the steps that survive a crash: like after a recovery,
            // the set fills again by itself.
            store
                .resume_enrollment_roots(&transfer.last_data_root)
                .map_err(store_error)?;
        } else {
            ceremony::promote_request(
                kf,
                store,
                &mut ceremonies,
                &ks,
                &transfer.last_data_root,
                pending.request_digest,
            )?;
        }
        kf.remember_roster_additions(&cloud_chain, &cloud_roster);
        // The promoted enrollment no longer needs the ceremony lock. A name
        // upload is optional and must not hold up another ceremony.
        drop(ceremonies);
        drop(guard);
        device_name::publish(&target, kf, &ks);
        if replaced.is_some() {
            self.after_replacement();
        }
        Ok(completed(device_pseudonym))
    }
}

#[cfg(test)]
pub(crate) mod tests;
