use crate::*;

pub(crate) fn cloud_target(params: &serde_json::Value) -> Option<cloud::CloudTarget> {
    match cloud_target_for_publish(params) {
        Ok(target) => target,
        Err((code, detail)) => {
            eprintln!("engram cloud config unavailable [{code}]: {detail}");
            None
        }
    }
}

pub(crate) fn cloud_worker_target(
    params: &serde_json::Value,
    keystore: &keystore::Keystore,
    kf: Option<&keystore::KeystoreFile>,
) -> Option<cloud::CloudTarget> {
    cloud_worker_target_or_reason(params, keystore, kf).ok()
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
    let token = mint_worker_token_resyncing(target, keystore, kf)?;
    // A minted token is the cloud vouching that it holds this account and
    // that this device is on its roster. Keystores written before
    // `cloud_account` existed learn it here, so a device that joined an
    // existing account stops planning reuse as if it were local-only.
    if let Some(kf) = kf.filter(|_| !keystore.cloud_account) {
        match kf.mark_cloud_account(keystore.account_id) {
            // A ceremony checks its candidate keystore before writing it;
            // the written keystore already carries the field.
            Ok(()) | Err(keystore::KeystoreError::NotEnrolled) => {}
            Err(error) => eprintln!(
                "engram: recording that this enrollment is on a cloud account failed: {error:?}"
            ),
        }
    }
    Ok(token)
}

pub(crate) fn mint_worker_token_resyncing(
    target: &cloud::CloudTarget,
    keystore: &keystore::Keystore,
    kf: Option<&keystore::KeystoreFile>,
) -> Result<String, cloud::CloudError> {
    if let Some(kf) = kf {
        install_stale_head_resync(target, kf);
    }
    let refusal = match target.ensure_worker_token(keystore) {
        Err(error) if error.is_stale_head_mint_refusal() => error,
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
        if let Some(error) = failure.cloud {
            if error.is_device_not_enrolled_refusal() {
                return Err(*error);
            }
        }
        let (code, detail) = failure.reason;
        return Err(cloud::CloudError::Http(format!(
            "worker token mint was refused at a stale control head ({refusal:?}), \
             and the sync that recovers from it failed [{code}]: {detail}"
        )));
    }
    let synced = kf
        .load()
        .ok()
        .flatten()
        .ok_or_else(|| cloud::CloudError::Http("keystore unreadable after sync".into()))?;
    target.ensure_worker_token(&synced)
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

/// `cloud_worker_target` keeping the reason a target could not be built,
/// for surfaces that must distinguish "no cloud configured" from "cloud
/// configured, credential mint failed" -- two states that read as one
/// `None` to a caller who only needs a target.
pub(crate) fn cloud_worker_target_or_reason(
    params: &serde_json::Value,
    keystore: &keystore::Keystore,
    kf: Option<&keystore::KeystoreFile>,
) -> Result<cloud::CloudTarget, WorkerTargetUnavailable> {
    let target = cloud_target(params).ok_or(WorkerTargetUnavailable::NotConfigured)?;
    ensure_worker_token_resyncing(&target, keystore, kf)
        .map_err(WorkerTargetUnavailable::MintFailed)?;
    Ok(target)
}

pub(crate) enum WorkerTargetUnavailable {
    NotConfigured,
    MintFailed(cloud::CloudError),
}

/// Read a configured account JWT file. `Ok(None)` when the file does not
/// exist (a worker-token deployment need not have one); an existing file that
/// cannot be read is an error naming the path, not an empty token.
pub(crate) fn read_configured_jwt(
    path: &std::path::Path,
) -> Result<Option<String>, (String, String)> {
    match config::read_jwt(path) {
        Ok(jwt) => Ok(Some(jwt)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err((
            "cloud_config_invalid".into(),
            format!("jwtPath {} cannot be read: {error}", path.display()),
        )),
    }
}

/// Cloud target resolution: explicit params first (tests, targeted
/// runs), else ~/.config/cortexkit/engram.jsonc {workerUrl, jwtPath}.
/// Config errors are LOUD (an error here fails the cloud half, never
/// silently degrades to local-only); a genuinely absent config is
/// honest local-only mode.
///
/// Construct a cloud target at the point a cloud operation starts. In
/// particular, this is the only backup-publication path that reads jwtPath;
/// capture never mints or caches a credential that can expire while staging.
pub(crate) fn cloud_target_for_publish(
    params: &serde_json::Value,
) -> Result<Option<cloud::CloudTarget>, (String, String)> {
    // §14 stage-only and the explicit offline capture gate suppress cloud
    // construction entirely. The staged generation remains publishable later.
    if params["stageOnly"].as_bool() == Some(true) || params["captureOnly"].as_bool() == Some(true)
    {
        return Ok(None);
    }
    match (
        params["workerUrl"].as_str(),
        params["accountJwt"].as_str(),
        params["jwtPath"].as_str(),
    ) {
        (Some(base_url), Some(jwt), None) => {
            return Ok(Some(cloud::CloudTarget::new(
                base_url.trim_end_matches('/').to_string(),
                jwt.to_string(),
                params["enableAttestation"].as_str().map(str::to_string),
            )));
        }
        (Some(base_url), None, Some(jwt_path)) => {
            // A missing JWT file is NOT fatal: the device-auth mint covers
            // every non-bootstrap op, so the target starts with an empty
            // bearer and only bootstrap-class calls (which read the jwt
            // field directly) fail — typed, at their call site. One that
            // exists and cannot be read is a misconfiguration and is refused
            // by name, rather than becoming an empty bearer and an opaque 401.
            let jwt = read_configured_jwt(std::path::Path::new(jwt_path))?.unwrap_or_default();
            return Ok(Some(cloud::CloudTarget::new(
                base_url.trim_end_matches('/').to_string(),
                jwt,
                params["enableAttestation"].as_str().map(str::to_string),
            )));
        }
        // Worker-token-only deployments have no account JWT path at all.
        // The caller must mint before its first bearer-authenticated read.
        (Some(base_url), None, None) => {
            return Ok(Some(cloud::CloudTarget::new(
                base_url.trim_end_matches('/').to_string(),
                String::new(),
                params["enableAttestation"].as_str().map(str::to_string),
            )));
        }
        (None, None, None) => {}
        _ => {
            return Err((
                "cloud_config_invalid".into(),
                "workerUrl accepts at most one of accountJwt or jwtPath".into(),
            ));
        }
    }
    let Some(path) = config::default_path() else {
        return Ok(None);
    };
    let Some(cfg) = config::load(&path)
        .map_err(|error| ("cloud_config_invalid".into(), format!("{error:?}")))?
    else {
        return Ok(None);
    };
    let Some(base_url) = cfg.worker_url else {
        return Ok(None);
    };
    // A configured worker URL is sufficient for standing worker-token auth.
    // If a JWT path is present, use it only for the bootstrap paths that need
    // an account JWT.
    let jwt = match cfg.jwt_path.as_deref() {
        Some(jwt_path) => read_configured_jwt(jwt_path)?.unwrap_or_default(),
        None => String::new(),
    };
    Ok(Some(cloud::CloudTarget::new(
        base_url.trim_end_matches('/').to_string(),
        jwt,
        params["enableAttestation"].as_str().map(str::to_string),
    )))
}

/// How many times the version preflight may re-ask when it gets no answer.
///
/// Not a general retry budget: it applies only to outcomes that are not an
/// answer about the worker's version. Small on purpose, because the publish
/// behind it is what we actually want to spend time on.
pub(crate) const CLOUD_PLANE_VERSION_ATTEMPTS: u32 = 3;

pub(crate) fn ensure_cloud_plane_version(
    target: &cloud::CloudTarget,
) -> Result<(), (String, String)> {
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
                ));
            }
            Err(error) => {
                let unanswered = matches!(
                    error,
                    cloud::CloudError::Http(_) | cloud::CloudError::Rejected(500..=599, _)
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
    Err((
        "cloud_health_failed".into(),
        format!(
            "reading worker cloud-plane version after {CLOUD_PLANE_VERSION_ATTEMPTS} attempt(s): {:?}",
            last.expect("a loop that did not return has recorded an error")
        ),
    ))
}

pub(crate) fn cloud_configured(params: &serde_json::Value) -> bool {
    if params["stageOnly"].as_bool() == Some(true) || params["captureOnly"].as_bool() == Some(true)
    {
        return false;
    }
    if params["workerUrl"].as_str().is_some()
        || params["accountJwt"].as_str().is_some()
        || params["jwtPath"].as_str().is_some()
    {
        return params["workerUrl"].as_str().is_some()
            && !(params["accountJwt"].as_str().is_some() && params["jwtPath"].as_str().is_some());
    }
    // A config file that exists but does not parse counts as configured: the
    // operator asked for a cloud, and every cloud operation then fails with
    // the parse error by name instead of the module reading as local-only.
    match config::default_path().map(|path| config::load(&path)) {
        Some(Ok(Some(cfg))) => cfg.worker_url.is_some(),
        Some(Err(error)) => {
            eprintln!("engram: cloud config unreadable, treated as configured: {error:?}");
            true
        }
        Some(Ok(None)) | None => false,
    }
}
