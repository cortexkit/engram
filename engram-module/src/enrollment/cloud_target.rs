use crate::*;

/// Settings stay unusable until somebody changes them, and session uploads ask
/// for the cloud every few seconds.
static CLOUD_SETTINGS_LIMIT: LogLimit = LogLimit::new();

impl EngramState {
    pub(crate) fn cloud_target(&self, params: &serde_json::Value) -> Option<cloud::CloudTarget> {
        match self.cloud_target_for_publish(params) {
            Ok(target) => target,
            Err((code, detail)) => {
                if CLOUD_SETTINGS_LIMIT.allow() {
                    tracing::warn!(
                        code = %code,
                        detail = %detail,
                        "the cloud cannot be used with the current settings"
                    );
                }
                None
            }
        }
    }

    pub(crate) fn cloud_worker_target(
        &self,
        params: &serde_json::Value,
        keystore: &keystore::Keystore,
        kf: Option<&keystore::KeystoreFile>,
    ) -> Option<cloud::CloudTarget> {
        match self.cloud_worker_target_or_reason(params, keystore, kf) {
            Ok(target) => Some(target),
            Err(WorkerTargetUnavailable::ConfigInvalid(reason)) => {
                if CLOUD_SETTINGS_LIMIT.allow() {
                    tracing::warn!(
                        code = "config_invalid",
                        detail = %reason,
                        "the cloud cannot be used with the current settings"
                    );
                }
                None
            }
            Err(_) => None,
        }
    }

    pub(crate) fn session_door_cloud_target(
        &self,
        keystore: &keystore::Keystore,
    ) -> Result<cloud::CloudTarget, WorkerTargetUnavailable> {
        let target = self
            .cloud_target_for_publish(&serde_json::Value::Null)
            .map_err(|(_, reason)| {
                if CLOUD_SETTINGS_LIMIT.allow() {
                    tracing::warn!(
                        code = "config_invalid",
                        detail = %reason,
                        "the cloud cannot be used with the current settings"
                    );
                }
                WorkerTargetUnavailable::ConfigInvalid(reason)
            })?
            .ok_or(WorkerTargetUnavailable::NotConfigured)?;
        let worker_tokens = self.session_background.worker_tokens(&target.base_url);
        let target = target.with_worker_tokens(worker_tokens);
        ensure_worker_token_resyncing(&target, keystore, self.keystore.as_ref())
            .map_err(WorkerTargetUnavailable::MintFailed)?;
        Ok(target)
    }
}

/// Mint (or reuse) the worker token for `keystore`, recovering once when the
/// persisted control head has fallen behind the cloud's.
///
/// The Worker mints only for a request signed at its current control head and
/// refuses any other as `device_auth_account_mismatch`. The persisted head
/// falls behind whenever a record lands without this device syncing after it:
/// another enrolled device appended one, or a mutation's follow-up sync
/// failed. On that refusal this runs the bearer-less sealed sync once
/// (`sync_chain_settling`): it mints with the cloud's head and generation, and
/// only after the chain and roster verify does it persist head, sequence,
/// generation and roster in one keystore write, so the head and its sequence
/// never disagree on disk. The token is then taken again from the synced
/// keystore. Any other failure, or a refusal with no keystore file to persist
/// into, is returned as is, and a refusal of the post-sync mint is not retried
/// again.
///
/// With a keystore file, the same one-shot recovery is also installed on the
/// target for `bearer()`: a publish or sweep can outlive its token, and the
/// mid-run re-mint signs with the head captured here, which falls behind if
/// another device appends meanwhile.
pub(crate) fn ensure_worker_token_resyncing(
    target: &cloud::CloudTarget,
    keystore: &keystore::Keystore,
    kf: Option<&keystore::KeystoreFile>,
) -> Result<String, cloud::CloudError> {
    ensure_worker_token_resyncing_with_fault(target, keystore, kf).map_err(|failure| failure.error)
}

pub(crate) fn ensure_worker_token_resyncing_with_fault(
    target: &cloud::CloudTarget,
    keystore: &keystore::Keystore,
    kf: Option<&keystore::KeystoreFile>,
) -> Result<String, cloud::MintFailure> {
    let token = mint_worker_token_resyncing_with_fault(target, keystore, kf)?;
    // A minted token is the cloud vouching that it holds this account and
    // that this device is on its roster. Keystores written before
    // `cloud_account` existed learn it here, so a device that joined an
    // existing account stops planning reuse as if it were local-only.
    if let Some(kf) = kf.filter(|_| !keystore.cloud_account) {
        match kf.mark_cloud_account(keystore.account_id) {
            // A ceremony checks its candidate keystore before writing it;
            // the written keystore already carries the field.
            Ok(()) | Err(keystore::KeystoreError::NotEnrolled) => {}
            Err(error) => {
                // Tried again whenever something asks for the cloud.
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        error = ?error,
                        "could not save that this computer uses a cloud account"
                    );
                }
            }
        }
    }
    Ok(token)
}

fn mint_worker_token_resyncing_with_fault(
    target: &cloud::CloudTarget,
    keystore: &keystore::Keystore,
    kf: Option<&keystore::KeystoreFile>,
) -> Result<String, cloud::MintFailure> {
    if let Some(kf) = kf {
        install_stale_head_resync(target, kf);
    }
    let refusal = match target.ensure_worker_token_with_fault(keystore) {
        Err(failure) if failure.error.is_stale_head_mint_refusal() => failure,
        other => return other,
    };
    let Some(kf) = kf else {
        return Err(refusal);
    };
    // The keystore on disk, not the caller's copy: another thread may have
    // synced since the caller loaded it.
    let Ok(Some(current)) = kf.load() else {
        return Err(refusal);
    };
    if let Err(failure) = sync_chain_settling_with_cause(target, &current, kf) {
        let outage = failure.is_outage();
        if let Some(error) = failure.cloud {
            if matches!(*error, cloud::CloudError::SteppedAside)
                || error.is_device_not_enrolled_refusal()
                || error.is_account_gone_refusal()
            {
                return Err((*error).into());
            }
        }
        let (code, detail) = failure.reason;
        let refusal = refusal.error;
        return Err(cloud::CloudError::lost_if(
            outage,
            format!(
                "worker token mint was refused at a stale control head ({refusal:?}), \
                 and the sync that recovers from it failed [{code}]: {detail}"
            ),
        )
        .into());
    }
    let synced = kf
        .load()
        .ok()
        .flatten()
        .ok_or_else(|| cloud::CloudError::Http("keystore unreadable after sync".into()))?;
    target.ensure_worker_token_with_fault(&synced)
}

/// Let `bearer()` recover when its mid-run token re-mint is refused because the
/// control head it signs with is no longer the cloud's (another device appended
/// a record during the run). The recovery runs `sync_chain_settling` against
/// the keystore on disk; that sync mints a token at the cloud's current head
/// and caches it on `target`, which is the token `bearer()` then presents.
pub(crate) fn install_stale_head_resync(target: &cloud::CloudTarget, kf: &keystore::KeystoreFile) {
    let kf = kf.clone();
    target.set_stale_head_resync(std::sync::Arc::new(move |target: &cloud::CloudTarget| {
        let current = kf
            .load()
            .map_err(|error| format!("keystore unreadable: {error:?}"))?
            .ok_or_else(|| "keystore missing".to_string())?;
        sync_chain_settling(target, &current, &kf)
            .map(|_| ())
            .map_err(|(code, detail)| format!("[{code}] {detail}"))
    }));
}

pub(crate) enum WorkerTargetUnavailable {
    NotConfigured,
    ConfigInvalid(String),
    MintFailed(cloud::CloudError),
}

impl EngramState {
    /// Build the worker-token cloud target, or say why it could not be built,
    /// for surfaces that must distinguish "no cloud configured" from "cloud
    /// configured, credential mint failed" -- two states that read as one
    /// `None` to a caller who only needs a target.
    pub(crate) fn cloud_worker_target_or_reason(
        &self,
        params: &serde_json::Value,
        keystore: &keystore::Keystore,
        kf: Option<&keystore::KeystoreFile>,
    ) -> Result<cloud::CloudTarget, WorkerTargetUnavailable> {
        let target = self
            .cloud_target_for_publish(params)
            .map_err(|(_, reason)| WorkerTargetUnavailable::ConfigInvalid(reason))?
            .ok_or(WorkerTargetUnavailable::NotConfigured)?;
        ensure_worker_token_resyncing(&target, keystore, kf)
            .map_err(WorkerTargetUnavailable::MintFailed)?;
        Ok(target)
    }

    pub(crate) fn cloud_target_for_publish(
        &self,
        params: &serde_json::Value,
    ) -> Result<Option<cloud::CloudTarget>, (String, String)> {
        // Stage-only mode and the explicit offline capture gate suppress cloud
        // construction entirely. The staged generation remains publishable later.
        if params["stageOnly"].as_bool() == Some(true)
            || params["captureOnly"].as_bool() == Some(true)
        {
            return Ok(None);
        }
        self.cloud_target_for_read(params)
    }

    /// Resolve a request's own Worker first (development builds only; release
    /// builds refuse such a request before it gets here), then the built-in
    /// cloud address when this computer's enrollment uses the cloud.
    /// Capture-only flags cannot suppress a read's deletion check.
    pub(crate) fn cloud_target_for_read(
        &self,
        params: &serde_json::Value,
    ) -> Result<Option<cloud::CloudTarget>, (String, String)> {
        // Even a sign-in that has not expired cannot make this computer a
        // member of the backup account again. Fresh setup uses its own target.
        if self.backup_account_problem().is_some() {
            return Ok(None);
        }
        Ok(self.backup_worker(params))
    }

    pub(super) fn backup_worker(&self, params: &serde_json::Value) -> Option<cloud::CloudTarget> {
        let requested = params["workerUrl"]
            .as_str()
            .filter(|_| cloud_address::REQUEST_OVERRIDE_ALLOWED);
        // Not enrolled yet still reaches the cloud: joining an account and
        // recovering one are ceremonies run before this computer has an
        // enrollment, and nothing runs in the background until it has one.
        let base_url = match requested {
            Some(url) => Some(url.trim_end_matches('/').to_owned()),
            None if self.enrollment_uses_cloud(true) => self.cloud_address(),
            None => None,
        };
        let base_url = base_url?;
        let configured_worker =
            requested.is_none() || self.cloud_address().as_ref() == Some(&base_url);
        let mut target = cloud::CloudTarget::new(
            base_url,
            params["accountJwt"].as_str().unwrap_or_default().to_owned(),
            params["enableAttestation"].as_str().map(str::to_string),
        )
        .with_usage_observer(self.usage_observer())
        .with_sync_cleanup(self.sync_cleanup())
        .with_membership(self.membership.clone())
        .with_account_gone(self.setup_of_a_gone_account().is_some());
        if let Some(identity) = configured_worker.then(|| self.account_to_check()).flatten() {
            target = target.with_account_admission(identity, self.connection_file_path.clone());
        }
        Some(target)
    }

    pub(crate) fn cloud_worker_target_for_read(
        &self,
        params: &serde_json::Value,
        ks: &keystore::Keystore,
    ) -> Result<Option<cloud::CloudTarget>, (String, String)> {
        let Some(target) = self.cloud_target_for_read(params)? else {
            return Ok(None);
        };
        match ensure_worker_token_resyncing(&target, ks, self.keystore.as_ref()) {
            Ok(_) => Ok(Some(target)),
            Err(error) if error.is_device_not_enrolled_refusal() && target.jwt.is_empty() => {
                Err(backup_app::not_in_backup())
            }
            // Keep the unminted fallback for reads using an account JWT.
            Err(_) => self.cloud_target_for_read(params),
        }
    }
}

/// How many times the version preflight may re-ask when it gets no answer.
///
/// Not a general retry budget: it applies only to outcomes that are not an
/// answer about the worker's version. Small on purpose, because the publish
/// behind it is what we actually want to spend time on.
pub(crate) const CLOUD_PLANE_VERSION_ATTEMPTS: u32 = 3;

pub(crate) fn ensure_cloud_plane_version(target: &cloud::CloudTarget) -> Result<(), CloudFailure> {
    // The preflight has THREE outcomes, not two: the worker answered and its
    // version is acceptable, the worker answered and it is too old, or the
    // check never ran. A transport drop and a 5xx are the third case -- they
    // say nothing whatsoever about the worker's version -- and collapsing them
    // into the refusal arm means one blip costs a whole publish cycle, which on
    // a daily cadence with multi-hour uploads is expensive. Re-asking an
    // UNANSWERED question is not softening the gate: the gate still fails
    // closed once the question has actually been answered, and a version
    // mismatch is never retried because that IS an answer.
    let mut last: Option<cloud::CloudError> = None;
    for attempt in 0..CLOUD_PLANE_VERSION_ATTEMPTS {
        match target.ensure_cloud_plane_version() {
            Ok(_) => return Ok(()),
            Err(cloud::CloudError::CloudPlaneVersionMismatch { found }) => {
                return Err((
                    cloud::cloud_plane_version_mismatch_code(),
                    cloud::cloud_plane_version_mismatch_message(found),
                )
                    .into());
            }
            Err(cloud::CloudError::CertificateUnverified) => {
                return Err(crate::https::certificate_refusal().into());
            }
            Err(error) => {
                let unanswered = matches!(
                    error,
                    cloud::CloudError::Unanswered(_)
                        | cloud::CloudError::Http(_)
                        | cloud::CloudError::Rejected(500..=599, _)
                );
                last = Some(error);
                if !unanswered {
                    break;
                }
                if attempt + 1 < CLOUD_PLANE_VERSION_ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(
                        250 * (attempt as u64 + 1),
                    ));
                }
            }
        }
    }
    // Report the attempt count with the failure. Without it, a reader cannot
    // tell a worker that is down from one that answered wrongly once, and that
    // is the distinction this loop exists to make.
    let error = last.expect("a loop that did not return has recorded an error");
    Err(CloudFailure {
        reason: (
            "cloud_health_failed".into(),
            format!(
                "reading worker cloud-plane version after {CLOUD_PLANE_VERSION_ATTEMPTS} attempt(s): {error:?}"
            ),
        ),
        cloud: Some(Box::new(error)),
    })
}

impl EngramState {
    /// Whether this computer backs up to the cloud: its enrollment is a cloud
    /// enrollment (a local-only one never is) and there is a cloud address.
    /// A computer that is not enrolled is not configured for cloud backup.
    pub(crate) fn cloud_configured(&self, params: &serde_json::Value) -> bool {
        if params["stageOnly"].as_bool() == Some(true)
            || params["captureOnly"].as_bool() == Some(true)
        {
            return false;
        }
        let requested = params["workerUrl"]
            .as_str()
            .filter(|_| cloud_address::REQUEST_OVERRIDE_ALLOWED);
        requested.is_some() || (self.enrollment_uses_cloud(false) && self.cloud_address().is_some())
    }

    /// Whether this computer's enrollment uses the cloud, read from the
    /// keystore's non-secret state without touching the vault. A cloud
    /// enrollment (created with a cloud quota, or joined to an account the
    /// cloud holds) does, including one whose cloud backups were purged, so
    /// the purge's own refusals and follow-ups still see a target. A
    /// local-only enrollment does not. `not_enrolled` answers for a computer
    /// with no enrollment. An unreadable keystore must not read as local-only
    /// mode: callers then fail on their own enrollment read and report it.
    pub(crate) fn enrollment_uses_cloud(&self, not_enrolled: bool) -> bool {
        match self.reporting_enrollment(false) {
            Ok(None) => not_enrolled,
            Ok(Some(enrollment)) => {
                enrollment.state.cloud_quota_bytes.is_some() || enrollment.state.cloud_account
            }
            Err(_) => true,
        }
    }

    /// The cloud address this computer's cloud requests go to: the built-in
    /// production address, a development build's override, or, in unit
    /// tests, the test Worker this state was given.
    pub(crate) fn cloud_address(&self) -> Option<String> {
        #[cfg(test)]
        return self.settings.test_cloud_address();
        #[cfg(not(test))]
        cloud_address::process_address()
    }
}
