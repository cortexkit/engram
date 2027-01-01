use crate::*;

pub(crate) fn decode_blob(
    params: &serde_json::Value,
    field: &str,
) -> Result<Vec<u8>, (String, String)> {
    let value = params[field].as_str().ok_or((
        "invalid_request".into(),
        format!("{field} must be base64url"),
    ))?;
    engram_core::jwt::b64url_decode(value).ok_or((
        "invalid_request".into(),
        format!("{field} is not valid base64url"),
    ))
}

pub(crate) fn decode_fixed_blob(
    params: &serde_json::Value,
    field: &str,
) -> Result<[u8; 32], (String, String)> {
    let value = decode_blob(params, field)?;
    value.try_into().map_err(|_| {
        (
            "invalid_request".into(),
            format!("{field} must decode to 32 bytes"),
        )
    })
}

pub(crate) fn decode_verified_chain(
    wires: &[Vec<u8>],
) -> Result<Vec<engram_core::control::ControlRecord>, (String, String)> {
    let chain = wires
        .iter()
        .map(|wire| engram_core::control::record_from_bytes(wire))
        .collect::<Option<Vec<_>>>()
        .ok_or(("chain_invalid".into(), "undecodable control record".into()))?;
    engram_core::control::verify_chain(&chain)
        .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
    Ok(chain)
}

/// New-key admission for a control record this device is about to persist or
/// send. Replaying accepted history is deliberately lenient about key
/// strength so old records stay readable; a NEW record must name only
/// non-weak, valid Ed25519 keys and extend `chain` exactly. Refusing here,
/// before the record is written to a durable intent or sent, means a weak key
/// never reaches the cloud chain where history replay would have to accept it.
pub(crate) fn admit_control_record(
    chain: &[engram_core::control::ControlRecord],
    candidate: &engram_core::control::ControlRecord,
    refused_code: &str,
    what: &str,
) -> Result<(), (String, String)> {
    engram_core::control::verify_append(chain, candidate)
        .map(|_| ())
        .map_err(|error| {
            (
                refused_code.to_string(),
                format!("{what} was refused before it was persisted or sent: {error:?}"),
            )
        })
}

pub(crate) fn is_control_chain_full(error: &cloud::CloudError) -> bool {
    is_append_refusal(error, "control_chain_full")
}

/// The cloud has no stored copy at the locator that the record names.
pub(crate) fn is_recovery_copy_missing(error: &cloud::CloudError) -> bool {
    is_append_refusal(error, "wrapper_missing")
}

fn is_append_refusal(error: &cloud::CloudError, code: &str) -> bool {
    matches!(error, cloud::CloudError::Rejected(409, body)
        if cloud::typed_refusal_code(body).as_deref() == Some(code))
}

pub(crate) fn cloud_route_error(error: cloud::CloudError) -> (String, String) {
    route_reason(&error)
}

fn route_reason(error: &cloud::CloudError) -> (String, String) {
    if is_control_chain_full(error) {
        return (
            "control_chain_full".into(),
            "the control chain has no ordinary append slots left".into(),
        );
    }
    if error.is_purge_followup_pending() {
        return (
            "purge_followup_pending".into(),
            cloud::purge_cleanup_message(error.purge_cleanup_until_ms()),
        );
    }
    if error.is_wipe_in_progress() {
        return (
            crate::backup_wipe::DELETING_CODE.into(),
            crate::backup_wipe::DELETING_SENTENCE.into(),
        );
    }
    if error.is_storage_ceiling_refusal() {
        return (
            engram_core::cloud::rows::STORAGE_CEILING_EXCEEDED.into(),
            format!(
                "{}: {error:?}",
                engram_core::cloud::rows::STORAGE_CEILING_MESSAGE
            ),
        );
    }
    match error {
        cloud::CloudError::WrapperRefusal {
            status,
            code,
            detail,
        } => (
            (*code).into(),
            format!("gateway rejected rotation wrapper ({status}): {detail}"),
        ),
        cloud::CloudError::Rejected(status, detail) => (
            "gateway_refused".into(),
            format!("gateway rejected operation ({status}): {detail}"),
        ),
        other => ("cloud_unreachable".into(), format!("{other:?}")),
    }
}

/// Save a verified roster as the keystore's control root: head, sequence and
/// devices in one keystore write, so they never disagree on disk.
pub(crate) fn persist_verified_roster(
    kf: &keystore::KeystoreFile,
    roster: &engram_core::control::RosterState,
) -> Result<(), (String, String)> {
    kf.advance_verified_roster(roster, None)
        .map_err(crate::keystore::ceremony_failure)
}

pub(crate) fn require_verified_roster_bmks(
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
    roster: &engram_core::control::RosterState,
) -> Result<(), (String, String)> {
    if let Err(refusal) = ks.require_bmks_through(roster.key_epoch) {
        // A later offline capture must see the epoch that made this operation
        // refuse, even when the operation itself did not change the roster.
        persist_verified_roster(kf, roster)?;
        return Err(refusal);
    }
    ks.require_current_bmks()
}

/// Fill `bytes` from the OS CSPRNG, or refuse with `entropy_failed`. An op
/// that cannot get randomness stops with that reason instead of panicking.
pub(crate) fn fill_random(bytes: &mut [u8]) -> Result<(), (String, String)> {
    getrandom::getrandom(bytes).map_err(|error| ("entropy_failed".into(), error.to_string()))
}

pub(crate) fn hex16(b: &[u8; 16]) -> String {
    hex_bytes(b)
}

pub(crate) fn hex32(b: &[u8; 32]) -> String {
    hex_bytes(b)
}

pub(crate) fn hex_bytes(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(b.len() * 2);
    for &byte in b {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode(value: &str) -> Option<Vec<u8>> {
    cloud::hex_decode_public(value)
}

/// Sync the control chain from the cloud before any signed operation:
/// fetch, re-verify from genesis, prove our persisted root appears at
/// its seq (a served chain that does not descend from what this device
/// once verified is rollback evidence — hard stop, never adoption),
/// then advance the persisted root and roster snapshot. Returns the
/// verified current head for the ops.
pub(crate) fn sync_chain(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
) -> Result<[u8; 32], (String, String)> {
    sync_chain_settling(target, ks, kf)
}

pub(crate) fn sync_chain_settling(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
) -> Result<[u8; 32], (String, String)> {
    sync_chain_settling_with_cause(target, ks, kf).map_err(|failure| failure.reason)
}

/// Why something that needed the cloud failed, with the cloud's own error if that
/// was why.
#[derive(Debug)]
pub(crate) struct CloudFailure {
    pub(crate) reason: (String, String),
    pub(crate) cloud: Option<Box<cloud::CloudError>>,
}

impl From<(String, String)> for CloudFailure {
    fn from(reason: (String, String)) -> Self {
        Self {
            reason,
            cloud: None,
        }
    }
}

impl CloudFailure {
    pub(crate) fn request(code: &str, error: cloud::CloudError) -> Self {
        Self {
            reason: (code.into(), format!("{error:?}")),
            cloud: Some(Box::new(error)),
        }
    }

    /// The same with the code and text of `cloud_route_error`.
    pub(crate) fn route(error: cloud::CloudError) -> Self {
        Self {
            reason: route_reason(&error),
            cloud: Some(Box::new(error)),
        }
    }

    pub(crate) fn is_outage(&self) -> bool {
        self.cloud.as_ref().is_some_and(|error| error.is_outage())
    }

    fn sync(code: &str, error: cloud::CloudError) -> Self {
        // No retry helps a computer that is no longer in the signed list, so
        // this refusal keeps its own code, and health can say what happened.
        let code = if error.is_device_not_enrolled_refusal() {
            "device_not_enrolled"
        } else {
            code
        };
        Self::request(code, error)
    }
}

// Token recovery must retain the HTTP refusal: a removed device cannot sync
// its stale control head, and treating that refusal as a network error retries forever.
pub(crate) fn sync_chain_settling_with_cause(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
) -> Result<[u8; 32], CloudFailure> {
    sync_chain_from(target, ks, kf, &[])
}

/// Whether `head` is the hash of a record in `chain`.
pub(crate) fn names_head(chain: &[engram_core::control::ControlRecord], head: &[u8; 32]) -> bool {
    chain
        .iter()
        .any(|record| engram_core::control::record_hash(record) == *head)
}

/// The head, the history and the list of computers come from separate requests,
/// and another computer can change the account between them. The answers then
/// disagree although the cloud told the truth, so the first disagreement starts
/// the reading again. So does the refusal of a sign-in, which the cloud accepts
/// only at its newest record. `seen` holds the heads that the first reading
/// named, and is empty during that reading. The history that is read then has to
/// contain them: one that only grew does, and a different one doesn't.
fn sync_chain_from(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
    seen: &[[u8; 32]],
) -> Result<[u8; 32], CloudFailure> {
    let synced = target
        .sync_state(ks)
        .map_err(|error| CloudFailure::sync("cloud_sync_failed", error))?;
    if synced.chain_tail.last().map(Vec::as_slice) != Some(synced.current_head.as_slice()) {
        return Err((
            "chain_invalid".into(),
            "sealed sync reply did not end at its declared control head".into(),
        )
            .into());
    }
    let synced_generation = u32::try_from(synced.account_generation).map_err(|_| {
        (
            "cloud_sync_failed".into(),
            "sealed sync account generation exceeds the client range".into(),
        )
    })?;
    // Nothing is persisted until the chain and roster below verify. The mint
    // uses the synced head and generation in memory only: writing the head
    // here, before the chain read that also yields its sequence number, would
    // leave a keystore whose head and sequence disagree whenever a later step
    // fails, and that is what the rollback check below reads as a rollback.
    if let Err(error) = target.mint_with_synced_head(ks, synced.current_head, synced_generation) {
        if seen.is_empty() && error.is_stale_head_mint_refusal() {
            return sync_chain_from(target, ks, kf, &[synced.current_head]);
        }
        return Err(CloudFailure::sync("cloud_credential_failed", error));
    }

    let wires = target
        .get_chain(&ks.account_id, 0)
        .map_err(|error| CloudFailure {
            reason: (
                "cloud_unreachable".into(),
                format!("GET /chain failed: {error:?}"),
            ),
            cloud: Some(Box::new(error)),
        })?;
    let chain: Vec<engram_core::control::ControlRecord> = wires
        .iter()
        .map(|wire| engram_core::control::record_from_bytes(wire))
        .collect::<Option<_>>()
        .ok_or((
            "chain_invalid".to_string(),
            "undecodable control record".to_string(),
        ))?;
    let roster = engram_core::control::verify_chain(&chain)
        .map_err(|error| ("chain_invalid".to_string(), format!("{error:?}")))?;
    if !seen.iter().all(|head| names_head(&chain, head)) {
        return Err((
            "chain_equivocation_detected".into(),
            "the control chain lost a head that the cloud named shortly before".into(),
        )
            .into());
    }
    if roster.head != synced.current_head {
        if seen.is_empty() && names_head(&chain, &synced.current_head) {
            return sync_chain_from(target, ks, kf, &[synced.current_head, roster.head]);
        }
        return Err((
            "chain_equivocation_detected".into(),
            "paged chain head disagrees with the sealed sync response".into(),
        )
            .into());
    }
    let roster_read = target
        .get_roster(&ks.account_id)
        .map_err(|error| CloudFailure {
            reason: (
                "cloud_unreachable".into(),
                format!("GET /roster failed: {error:?}"),
            ),
            cloud: Some(Box::new(error)),
        })?;
    let roster_head = roster_read
        .get("head")
        .and_then(serde_json::Value::as_str)
        .and_then(hex_to_32)
        .ok_or((
            "roster_invalid".into(),
            "v2 /roster omitted or malformed its head".into(),
        ))?;
    let roster_generation = roster_read
        .get("generation")
        .and_then(serde_json::Value::as_u64)
        .ok_or((
            "roster_invalid".into(),
            "v2 /roster omitted or malformed its generation".into(),
        ))?;
    if roster_head != synced.current_head && seen.is_empty() {
        return sync_chain_from(target, ks, kf, &[synced.current_head, roster_head]);
    }
    if roster_head != synced.current_head || roster_generation != synced.account_generation {
        return Err((
            "roster_equivocation_detected".into(),
            "sealed sync and /roster authority fences disagree".into(),
        )
            .into());
    }
    let mut observed_devices = roster_read
        .get("devices")
        .and_then(serde_json::Value::as_array)
        .ok_or((
            "roster_invalid".into(),
            "v2 /roster omitted the devices array".into(),
        ))?
        .iter()
        .map(|value| {
            value.as_str().and_then(hex_to_16).ok_or((
                "roster_invalid".into(),
                "v2 /roster device is malformed".into(),
            ))
        })
        .collect::<Result<Vec<_>, (String, String)>>()?;
    observed_devices.sort_unstable();
    let mut projected_devices: Vec<[u8; 16]> = roster.devices.values().copied().collect();
    projected_devices.sort_unstable();
    if observed_devices != projected_devices {
        return Err((
            "roster_equivocation_detected".into(),
            "paged control chain and /roster disagree".into(),
        )
            .into());
    }
    let hashes: Vec<[u8; 32]> = chain
        .iter()
        .map(engram_core::control::record_hash)
        .collect();
    check_persisted_root(&hashes, ks.control_seq, ks.control_head)?;
    // Before the head advances below: nothing may be uploaded at the new head
    // while the records of what a wipe removed still look current.
    if kf
        .observe_cloud_wipe(ks.account_id, ks.device_pseudonym, &chain)
        .map_err(crate::keystore::ceremony_failure)?
    {
        SESSION_WRITER_WAKE.notify_one();
    }
    super::key_change::observe(kf, ks.account_id, &chain);
    let wrapper_ct_hash = super::recovery_seal::named_copy_hash(&chain, &roster);
    let wrapper_changed = ks.wrapper_locator != roster.wrapper_locator
        || wrapper_ct_hash.is_some_and(|hash| *blake3::hash(&ks.wrapper_wire).as_bytes() != hash);
    let wrapper = if wrapper_changed {
        match super::recovery_seal::current_copy(target, &chain, &roster) {
            Ok(copy) => Some(copy),
            Err((code, detail)) => {
                // A failed copy download must not hide a verified key epoch
                // from offline capture. Leave the cache for the next sync to retry.
                tracing::warn!(
                    code = %code,
                    detail = %detail,
                    "could not refresh the recovery copy kept on this computer"
                );
                None
            }
        }
    } else {
        None
    };
    let moved = wrapper
        .as_ref()
        .is_some_and(|(_, frame)| frame.recovery_key_id.is_some());
    let copy_refreshed = wrapper.is_some();
    if roster.head_seq > ks.control_seq
        || synced_generation != ks.account_generation
        || ks.verified_key_epoch != Some(roster.key_epoch)
        || !ks.cloud_account
        || wrapper.is_some()
        || ks.verified_recovery_copy().is_none_or(|copy| {
            copy.locator != roster.wrapper_locator
                || wrapper_ct_hash.is_some_and(|hash| copy.ct_hash != Some(hash))
        })
    {
        // Record a verified cloud enrollment even when the cloud head is
        // still the locally created genesis and the roster has not changed.
        kf.advance_verified_roster_with_copy(
            &roster,
            Some(synced_generation),
            wrapper.map(|(wire, _)| wire),
            wrapper_ct_hash,
        )
        .map_err(crate::keystore::ceremony_failure)?;
    }
    kf.recovery_lock.remember(&chain, &roster, copy_refreshed);
    if moved {
        target.cleanup_synced_recovery_copy(ks.account_id)?;
    }
    kf.remember_roster_additions(&chain, &roster);
    let metadata = super::device_name::decode_roster_metadata(ks, &roster_read);
    if super::account_removal::remember_registrations(kf, ks, &metadata).is_err() {
        tracing::warn!("could not keep the account registrations of other backup computers");
    }
    target.cleanup_synced_deletions(ks, &chain);
    Ok(roster.head)
}

/// Check that a served chain, already verified from genesis, still holds the
/// control root this device persisted (`persisted_head` at `persisted_seq`).
/// `chain_hashes[i]` is the record hash at sequence number `i`.
///
/// The rule, exactly (the check passes in the first two cases):
/// - Accepted: the hash at `persisted_seq` is `persisted_head`. This is the
///   ordinary case.
/// - Accepted: `persisted_head` is the hash at some sequence number GREATER
///   than `persisted_seq`. Older builds wrote a synced head to the keystore
///   before reading the chain, and a failure after that write left the new
///   head next to the old sequence number. The head is genuine (it is on this
///   verified chain, whose every record commits to all the records before it)
///   and only its sequence number lags, so this is a half-finished forward
///   sync. The caller's normal advance writes the served head and sequence
///   number and so repairs it. Refusing it instead would fail every later
///   sync, with nothing able to clear it.
/// - Refused as `chain_rollback_detected`, anything else: the served chain
///   does not contain `persisted_head` at all (it is shorter than what this
///   device verified, or it forked), or contains `persisted_head` only at a
///   sequence number BELOW `persisted_seq` (this device recorded that head
///   further along than the served chain has it).
pub(crate) fn check_persisted_root(
    chain_hashes: &[[u8; 32]],
    persisted_seq: u64,
    persisted_head: [u8; 32],
) -> Result<(), (String, String)> {
    let held_at_or_after = usize::try_from(persisted_seq)
        .ok()
        .and_then(|seq| chain_hashes.get(seq..))
        .is_some_and(|tail| tail.contains(&persisted_head));
    if held_at_or_after {
        return Ok(());
    }
    Err((
        "chain_rollback_detected".to_string(),
        format!(
            "the served chain does not contain this device's verified root at or after seq {persisted_seq}"
        ),
    ))
}

pub(crate) fn hex_to_16(s: &str) -> Option<[u8; 16]> {
    cloud::hex_array(s)
}

pub(crate) fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    cloud::hex_array(s)
}

pub(crate) fn sync_cloud(
    state: &EngramState,
    target: &cloud::CloudTarget,
    kf: &keystore::KeystoreFile,
) -> Result<keystore::Keystore, (String, String)> {
    let ks = state.enrollment_checked()?.ok_or((
        "not_enrolled".into(),
        crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
    ))?;
    sync_chain_settling(target, &ks, kf)?;
    state.enrollment_checked()?.ok_or((
        "keystore_failed".into(),
        "keystore disappeared during v3 cloud sync".into(),
    ))
}

#[derive(Debug)]
pub(crate) enum SignedOperationError {
    Preparation {
        code: String,
        message: String,
    },
    Cloud(cloud::CloudError),
    Stale,
    /// The operation landed in the cloud, but the sync that follows it failed,
    /// so this device's persisted control head may still be behind the cloud's.
    LandedUnreconciled {
        code: String,
        message: String,
    },
}

impl SignedOperationError {
    pub(crate) fn into_route_error(self) -> (String, String) {
        match self {
            Self::Preparation { code, message } => (code, message),
            Self::Cloud(error) => ("signed_operation_failed".into(), format!("{error:?}")),
            Self::Stale => (
                "signed_operation_stale".into(),
                "operation remained stale after one fresh-head retry".into(),
            ),
            Self::LandedUnreconciled { code, message } => {
                landed_but_unreconciled("the signed operation", (code, message))
            }
        }
    }
}

/// The route error for a cloud mutation that landed when the sync after it
/// failed. It names both outcomes, so a caller neither repeats a mutation that
/// already applied nor trusts a local control head that is still behind the
/// cloud's. The next signed operation syncs before it acts, and a worker-token
/// mint refused for a stale head re-syncs once
/// (`ensure_worker_token_resyncing`), so the gap closes on the next cloud call
/// that reaches the Worker.
pub(crate) fn landed_but_unreconciled(
    operation: &str,
    (code, message): (String, String),
) -> (String, String) {
    (
        "landed_unreconciled".into(),
        format!(
            "{operation} landed in the cloud, but syncing this device's control head \
             afterwards failed [{code}]: {message}"
        ),
    )
}

/// The worker's typed refusal codes for an operation signed at a control head
/// that is no longer the account's: the only refusals one fresh sync and one
/// retry can fix.
pub(crate) const STALE_CONTROL_HEAD_CODES: &[&str] =
    &["control_head_mismatch", "control_head_stale"];

/// Whether a 409 body carries a stale-control-head code. Bodies are either a
/// typed JSON refusal (`{"code": ...}` or `{"error": ...}`) or the bare code;
/// the decision reads the code itself, never a substring of free text, so a
/// refusal that merely mentions a head is not retried.
pub(crate) fn is_stale_control_head_refusal(detail: &str) -> bool {
    let code = serde_json::from_str::<serde_json::Value>(detail)
        .ok()
        .and_then(|body| {
            body.get("code")
                .or_else(|| body.get("error"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| detail.trim().to_owned());
    STALE_CONTROL_HEAD_CODES.contains(&code.as_str())
}

/// Build and submit a normal signed operation from a verified current chain
/// and generation while retaining the concrete cloud refusal for callers that
/// must distinguish policy failures from state-integrity failures.
///
/// Signed operations here append a control record, which moves the cloud's
/// control head. The Worker mints a worker token only for a request signed at
/// its current head, so after a success this syncs again: without it the
/// persisted head stays one record behind and every worker-token read that
/// follows (status, verify, restore, sessions) is refused
/// `device_auth_account_mismatch` until something else syncs.
pub(crate) fn signed_op_fresh_detailed<T, F>(
    state: &EngramState,
    target: &cloud::CloudTarget,
    kf: &keystore::KeystoreFile,
    mut build: F,
) -> Result<T, SignedOperationError>
where
    F: FnMut(&cloud::CloudTarget, &keystore::Keystore) -> Result<T, cloud::CloudError>,
{
    for attempt in 0..=1 {
        let current = sync_cloud(state, target, kf)
            .map_err(|(code, message)| SignedOperationError::Preparation { code, message })?;
        match build(target, &current) {
            Ok(value) => {
                return match sync_cloud(state, target, kf) {
                    Ok(_) => Ok(value),
                    Err((code, message)) => {
                        Err(SignedOperationError::LandedUnreconciled { code, message })
                    }
                };
            }
            Err(cloud::CloudError::Rejected(409, detail))
                if attempt == 0 && is_stale_control_head_refusal(&detail) => {}
            Err(error) => return Err(SignedOperationError::Cloud(error)),
        }
    }
    Err(SignedOperationError::Stale)
}

/// Build and submit a normal signed operation from a verified current chain
/// and generation. Only a HeadStale response is retried, and only once;
/// chain-position-bound GC-plan records intentionally do not use this helper.
pub(crate) fn signed_op_fresh<T, F>(
    state: &EngramState,
    target: &cloud::CloudTarget,
    kf: &keystore::KeystoreFile,
    build: F,
) -> Result<T, (String, String)>
where
    F: FnMut(&cloud::CloudTarget, &keystore::Keystore) -> Result<T, cloud::CloudError>,
{
    signed_op_fresh_detailed(state, target, kf, build)
        .map_err(SignedOperationError::into_route_error)
}
