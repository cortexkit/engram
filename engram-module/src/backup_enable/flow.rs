//! Settle first-computer enrollment without a caller-controlled credential.

use std::{num::NonZeroU64, sync::Arc, time::Duration};

use engram_core::jwt::b64url_encode;
use engram_store::LogLimit;
use tokio_util::sync::CancellationToken;

use crate::{
    backup_app::now_ms,
    cloud::{CloudTarget, SetupLanding, WriteVerdict},
    enrollment::{
        account_gone::{
            ceremony_pending, ACCOUNT_EXISTS, ACCOUNT_MEMBERSHIP_UNAVAILABLE, SETUP_ACCOUNT_CHANGED,
        },
        recovery_seal::{vault_genesis, RecoverySealKey},
    },
    https::{local_fault_behind, LocalFault},
    keystore::{backup_setup::PendingSetup, KeystoreError, KeystoreFile, OLD_KEYS_UNREADABLE},
    EngramState,
};

use super::{
    account,
    coordinator::{Invitation, Setup, State},
    vault,
};

const SHORT_RETRY: Duration = Duration::from_secs(2);
const SHORT_WAIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_secs(20);
const EXPIRY_MARGIN_MS: u64 = 120_000;
const TOKEN_LIFETIME: Duration = Duration::from_secs(300);

pub(super) struct Outcome {
    pub(super) setup: Setup,
    pub(super) pending: Option<PendingSetup>,
}

struct Preflight {
    setup: Setup,
    account: Option<[u8; 16]>,
    key: Option<RecoverySealKey>,
    registering: bool,
    invitation: Option<([u8; 16], Invitation)>,
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("backup setup I/O task panicked")
}

async fn recovery_key(state: &Arc<EngramState>) -> Result<RecoverySealKey, Setup> {
    let state = Arc::clone(state);
    blocking(move || state.recovery_seal_key())
        .await
        .map_err(|(code, _)| {
            if code == "recovery_key_missing" {
                Setup::new(State::NeedsRecoveryKey)
            } else {
                Setup::failure("vault_unavailable")
            }
        })
}

async fn first_computer(
    client: &account::Client,
    state: &EngramState,
    account_id: [u8; 16],
) -> Setup {
    let mut setup = Setup::new(State::NeedsApproval);
    let cancel = CancellationToken::new();
    if let Ok(token) = vault::account_token(
        &state.connection_file_path,
        vault::Audience::Read,
        state.process_started_at,
        &cancel,
    )
    .await
    {
        if token.account_id == account_id {
            if let Ok(eligibility) = client.eligibility(&token).await {
                setup.first_computer = eligibility.first_computer.map(Box::new);
            }
        }
    }
    setup
}

async fn preflight(
    state: &Arc<EngramState>,
    client: &account::Client,
    cancel: &CancellationToken,
    read_id: Option<u64>,
) -> Preflight {
    if state.backup_account_changed() == Some(crate::enrollment::account_change::MovedTo::NoAccount)
    {
        return needs_setup_account();
    }
    let key = recovery_key(state).await;
    let read = vault::account_token(
        &state.connection_file_path,
        vault::Audience::Read,
        state.process_started_at,
        cancel,
    )
    .await;
    let token = match read {
        Ok(token) => token,
        Err(error) => {
            return Preflight {
                registering: error == vault::Error::Registering,
                setup: vault_failure(error),
                account: None,
                key: None,
                invitation: None,
            };
        }
    };
    if !state.accepts_setup_account(token.account_id) {
        return needs_setup_account();
    }
    if let Some(read_id) = read_id {
        state.backup_setup.scope_read(read_id, token.account_id);
    }
    let (eligibility, credit) = tokio::join!(client.eligibility(&token), client.credit(&token));
    let mut check = preflight_answer(state, token.account_id, key, eligibility);
    check.setup.offer = credit
        .ok()
        .and_then(|credit| credit.offer(now_ms()))
        .map(Box::new);
    check
}

fn needs_setup_account() -> Preflight {
    Preflight {
        setup: Setup::new(State::NeedsAccount),
        account: None,
        key: None,
        registering: false,
        invitation: None,
    }
}

fn preflight_answer(
    state: &EngramState,
    account: [u8; 16],
    key: Result<RecoverySealKey, Setup>,
    eligibility: Result<account::Eligibility, account::Error>,
) -> Preflight {
    let invitation = eligibility.as_ref().ok().map(|eligibility| {
        let invitation = match eligibility.refusal {
            None | Some(account::EarlyRefusal::OutOfCredit) => Invitation::Invited,
            Some(account::EarlyRefusal::NotInvited) => Invitation::NotInvited,
            Some(account::EarlyRefusal::BackupExists) => Invitation::Inapplicable,
        };
        (account, invitation)
    });
    let mut key_for_attempt = None;
    let setup = match eligibility {
        Ok(eligibility) => match eligibility.refusal {
            Some(account::EarlyRefusal::OutOfCredit) => Setup::new(State::NeedsCredit),
            Some(account::EarlyRefusal::NotInvited) => Setup::failure("not_invited"),
            Some(account::EarlyRefusal::BackupExists) => state
                .backup_setup
                .purged_backup(account)
                .unwrap_or_else(|| Setup {
                    first_computer: eligibility.first_computer.map(Box::new),
                    ..Setup::new(State::NeedsApproval)
                }),
            None => match key {
                Ok(key) => {
                    key_for_attempt = Some(key);
                    Setup::new(State::Off)
                }
                Err(setup) => setup,
            },
        },
        Err(error) => account_failure(error),
    };
    Preflight {
        setup,
        account: key_for_attempt.as_ref().map(|_| account),
        key: key_for_attempt,
        registering: false,
        invitation,
    }
}

pub(super) async fn early_read(state: Arc<EngramState>, read_id: u64) {
    let answer = match account::Client::new(account::process_address()) {
        Ok(client) => {
            let cancel = CancellationToken::new();
            loop {
                let check = preflight(&state, &client, &cancel, Some(read_id)).await;
                if check.registering {
                    tokio::time::sleep(SHORT_RETRY).await;
                } else {
                    break Some(check);
                }
            }
        }
        Err(_) => None,
    };
    finish_early_read(&state, read_id, answer);
}

fn finish_early_read(state: &EngramState, read_id: u64, answer: Option<Preflight>) {
    let (setup, invitation) = answer.map_or_else(
        || (Setup::new(State::Off), None),
        |check| {
            let setup = if retryable(&check.setup) || check.setup.reason == Some("not_invited") {
                Setup {
                    offer: check.setup.offer,
                    ..Setup::new(State::Off)
                }
            } else {
                check.setup
            };
            (setup, check.invitation)
        },
    );
    state.backup_setup.finish_read(read_id, setup, invitation);
    state.backup_activity.notify();
}

pub(super) async fn attempt(
    state: Arc<EngramState>,
    key: String,
    quota: u64,
    asked_over: Option<vault::AskedOver>,
    cancel: CancellationToken,
) -> Outcome {
    match run_attempt(&state, &key, quota, asked_over, &cancel).await {
        Ok((setup, pending)) => Outcome {
            setup: setup.request(&key, quota),
            pending,
        },
        Err(setup) => Outcome {
            setup: setup.request(&key, quota),
            pending: None,
        },
    }
}

async fn run_attempt(
    state: &Arc<EngramState>,
    request_key: &str,
    quota: u64,
    asked_over: Option<vault::AskedOver>,
    cancel: &CancellationToken,
) -> Result<(Setup, Option<PendingSetup>), Setup> {
    let file = state
        .keystore
        .clone()
        .ok_or_else(|| Setup::failure("internal"))?;
    let machine = file
        .machine
        .clone()
        .ok_or_else(|| Setup::failure("internal"))?;
    if !folder_takes_keys(&file).await {
        return Err(Setup::failure("internal"));
    }
    // A vault that doesn't answer yet is waited for below.
    if let Err(KeystoreError::KeysUnreadable(_)) = can_keep_keys(&file).await {
        return Err(Setup::failure(OLD_KEYS_UNREADABLE));
    }
    let unfinished = Arc::clone(state);
    if blocking(move || unfinished.finish_setting_aside())
        .await
        .is_err()
    {
        return Err(Setup::failure("vault_unavailable"));
    }
    let client = account::Client::new(account::process_address()).map_err(account_failure)?;
    let base = state
        .cloud_address()
        .ok_or_else(|| Setup::failure("cloud_unavailable"))?;
    let target = blocking(move || CloudTarget::for_backup_setup(base))
        .await
        .map_err(|_| Setup::failure("cloud_unavailable"))?;
    loop {
        let mut retries = 0;
        let check = loop {
            if cancel.is_cancelled() {
                return Err(Setup::stopped("cancelled"));
            }
            let check = preflight(state, &client, cancel, None).await;
            if check.registering || (retryable(&check.setup) && retries < 3) {
                if !check.registering {
                    retries += 1;
                }
                pause(cancel, SHORT_RETRY).await?;
            } else {
                break check;
            }
        };
        let (Some(account), Some(seal)) = (check.account, check.key) else {
            return Err(check.setup);
        };
        // Now the vault has answered, and nobody has confirmed anything yet.
        match can_keep_keys(&file).await {
            Ok(()) => {}
            Err(KeystoreError::KeysUnreadable(_)) => {
                return Err(Setup::failure(OLD_KEYS_UNREADABLE));
            }
            Err(_) => return Err(Setup::failure("vault_unavailable")),
        }
        let recovery_key_id = seal.id;
        let keys =
            vault_genesis(account, Some(quota), seal).map_err(|_| Setup::failure("internal"))?;
        let mut pending = PendingSetup::new(
            machine.clone(),
            request_key.into(),
            quota,
            recovery_key_id,
            keys,
        );
        let mut active = Setup::new(State::SettingUp);
        active.offer = check.setup.offer;
        state.backup_setup.transition(active);

        let saved = save(&file, pending, Some(Beside::now(state))).await;
        pending = saved.0;
        if let Err(error) = saved.1 {
            if matches!(error, KeystoreError::AlreadyEnrolled) {
                return Err(super::calls::overview_setup(state)
                    .unwrap_or_else(|| Setup::failure("internal")));
            }
            if matches!(
                error,
                KeystoreError::Conflict("another enrollment ceremony is pending")
            ) {
                return Err(Setup::new(State::NeedsApproval));
            }
            if matches!(error, KeystoreError::KeysUnavailable(_)) {
                return Ok((Setup::failure("vault_unavailable"), Some(pending)));
            }
            return Err(block(state));
        }
        match confirmed_write(state, &file, &client, &target, pending, asked_over, cancel).await {
            Confirmation::Finished(setup, pending) => return Ok((setup, Some(*pending))),
            Confirmation::Blocked => return Err(block(state)),
            Confirmation::KeyChanged(pending) => {
                // Only an unsent record may be replaced. The old token is gone,
                // and the new record requires its own confirmation.
                if erase(&file, *pending).await.is_err() {
                    return Err(block(state));
                }
                state.backup_setup.transition(Setup::new(State::SettingUp));
            }
        }
    }
}

/// Whether the data folder can ever hold the backup keys. Any other problem
/// with it can pass, and installing the keys waits for that.
pub(super) async fn folder_takes_keys(file: &KeystoreFile) -> bool {
    let file = file.clone();
    let checked = blocking(move || file.check_can_install()).await;
    let unsupported = matches!(checked, Err(KeystoreError::HardLinkUnsupported(_)));
    if unsupported {
        tracing::error!(
            "backup can't be set up on this computer, because the disk that holds its data \
            folder doesn't support hard links"
        );
    }
    !unsupported
}

/// Whether the new keys could be installed beside what the vault holds (see
/// `check_can_keep_keys`).
pub(super) async fn can_keep_keys(file: &KeystoreFile) -> Result<(), KeystoreError> {
    let file = file.clone();
    blocking(move || file.check_can_keep_keys()).await
}

enum Confirmation {
    Finished(Setup, Box<PendingSetup>),
    KeyChanged(Box<PendingSetup>),
    Blocked,
}

async fn confirmed_write(
    state: &Arc<EngramState>,
    file: &KeystoreFile,
    client: &account::Client,
    target: &CloudTarget,
    pending: PendingSetup,
    asked_over: Option<vault::AskedOver>,
    cancel: &CancellationToken,
) -> Confirmation {
    // Keep ownership of the pending item even when a refusal arrives before upload.
    let mut pending = Box::new(pending);
    let verdict = async {
        let token = confirm_token(
            cancel,
            || {
                vault::account_token_with_open(
                    &state.connection_file_path,
                    vault::Audience::Enable,
                    asked_over,
                    state.process_started_at,
                    cancel,
                    || {
                        state.backup_setup.transition(Setup {
                            confirm_by_ms: NonZeroU64::new(
                                now_ms().saturating_add(vault::QUESTION_OPEN_FOR.as_secs() * 1000),
                            ),
                            ..Setup::new(State::WaitingForPerson)
                        })
                    },
                )
            },
            || state.backup_setup.transition(Setup::new(State::SettingUp)),
        )
        .await?;
        state.backup_setup.transition(Setup::new(State::SettingUp));
        if cancel.is_cancelled() {
            return Err(Setup::stopped("cancelled"));
        }
        if token.account_id != pending.keys.account_id
            || !state.accepts_setup_account(token.account_id)
        {
            return Err(Setup::new(State::NeedsAccount));
        }
        let binding = account::FirstWrite {
            wrapper_locator: b64url_encode(&pending.keys.wrapper_locator),
            wrapper_ct_hash: b64url_encode(blake3::hash(&pending.keys.wrapper_wire).as_bytes()),
            genesis_hash: b64url_encode(&pending.keys.control_head),
        };
        let attestation = request_enable(state, client, &token, &binding, cancel).await?;
        drop(token);
        make_room(state, cancel, Some(pending.keys.account_id)).await?;
        Ok(attestation)
    }
    .await;

    let attestation = match verdict {
        Ok(attestation) => attestation,
        Err(setup) => return Confirmation::Finished(setup, pending),
    };
    if cancel.is_cancelled() {
        return Confirmation::Finished(Setup::stopped("cancelled"), pending);
    }
    pending.attestation_expires_at_ms = Some(attestation.expires_at_ms);
    let (pending, saved) = save(file, *pending, None).await;
    let pending = Arc::new(pending);
    if let Err(error) = saved {
        return if matches!(error, KeystoreError::KeysUnavailable(_)) {
            Confirmation::Finished(
                Setup::failure("vault_unavailable"),
                Box::new(Arc::into_inner(pending).unwrap()),
            )
        } else {
            Confirmation::Blocked
        };
    }
    // Reread immediately before closing cancellation and sending the PUT.
    // If the vault now has a different key, the old copy must never be sent.
    match recovery_key(state).await {
        Ok(seal) if seal.id != pending.recovery_key_id => {
            return Confirmation::KeyChanged(Box::new(Arc::into_inner(pending).unwrap()));
        }
        Ok(_) => {}
        Err(setup) => {
            return Confirmation::Finished(setup, Box::new(Arc::into_inner(pending).unwrap()))
        }
    }
    if !state.backup_setup.mark_uploading() {
        return Confirmation::Finished(
            Setup::stopped("cancelled"),
            Box::new(Arc::into_inner(pending).unwrap()),
        );
    }
    let result = upload(target, &pending, attestation).await;
    let setup = match result {
        Upload::Applied => install(file, &pending).await,
        Upload::Competing => Ok(first_computer(client, state, pending.keys.account_id).await),
        Upload::Unknown => settle(file, &pending, Some(target.clone())).await,
        Upload::NeedsCredit => Ok(Setup::new(State::NeedsCredit)),
        Upload::AccountInactive => Ok(Setup::failure("account_not_active")),
        Upload::OldBackupCleanup { until_ms } => Ok(Setup::old_backup_cleanup(until_ms)),
        Upload::Refused => Ok(Setup::failure("cloud_unavailable")),
        Upload::NotPastProxy(fault) => Ok(Setup::failure(fault.code())),
        Upload::Internal => Ok(Setup::failure("internal")),
    };
    match setup {
        Ok(setup) => Confirmation::Finished(setup, Box::new(Arc::into_inner(pending).unwrap())),
        Err(()) => Confirmation::Blocked,
    }
}

async fn request_enable(
    state: &Arc<EngramState>,
    client: &account::Client,
    token: &vault::AccountToken,
    binding: &account::FirstWrite,
    cancel: &CancellationToken,
) -> Result<account::Attestation, Setup> {
    let mut retries = 0;
    loop {
        let answer = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(Setup::stopped("cancelled")),
            answer = client.enable(token, binding) => answer,
        };
        match answer {
            Ok(attestation) => return Ok(attestation),
            Err(account::Error::Refused { ref code, .. }) if code == "backup_exists" => {
                let account = token.account_id;
                return Err(match state.backup_setup.purged_backup(account) {
                    Some(setup) => setup,
                    None => first_computer(client, state, account).await,
                });
            }
            Err(error) => {
                let setup = account_failure(error);
                if !retryable(&setup)
                    || retries >= 3
                    || token.received_at.elapsed() >= TOKEN_LIFETIME
                {
                    return Err(setup);
                }
                retries += 1;
                pause(cancel, SHORT_RETRY).await?;
            }
        }
    }
}

/// The person agreed, and the cloud has nothing of the new setup yet. If the
/// computer still has the setup of an account that is gone, this is the moment
/// to put that aside.
///
/// What the cloud needs to accept the new setup, a permit, is added to the draft
/// after this. So a draft with a permit never lies beside an older setup, and one
/// without a permit was never sent.
async fn make_room(
    state: &Arc<EngramState>,
    cancel: &CancellationToken,
    account: Option<[u8; 16]>,
) -> Result<(), Setup> {
    let started = tokio::time::Instant::now();
    loop {
        if cancel.is_cancelled() {
            return Err(Setup::stopped("cancelled"));
        }
        let old = Arc::clone(state);
        let Err((code, detail)) = blocking(move || old.set_old_setup_aside_for(account)).await
        else {
            return Ok(());
        };
        match code.as_str() {
            // The cloud took its word back while the question was open. So this
            // computer is in a backup, or was removed from it.
            ACCOUNT_EXISTS => {
                return Err(super::calls::way_back(state).unwrap_or_else(|| Setup::new(State::On)))
            }
            SETUP_ACCOUNT_CHANGED => return Err(Setup::new(State::NeedsAccount)),
            ACCOUNT_MEMBERSHIP_UNAVAILABLE => return Err(Setup::failure("cloud_unavailable")),
            // A backup that began earlier is just ending.
            "busy" if started.elapsed() < SHORT_WAIT => pause(cancel, SHORT_RETRY).await?,
            "keys_unavailable" | "keys_missing" => return Err(Setup::failure("vault_unavailable")),
            "cloud_unreachable" | "gateway_refused" => {
                let fault = local_fault_behind(&code, &detail);
                return Err(Setup::failure(
                    fault.map_or("cloud_unavailable", LocalFault::code),
                ));
            }
            _ => return Err(Setup::failure("internal")),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Upload {
    Applied,
    Competing,
    Unknown,
    NeedsCredit,
    AccountInactive,
    OldBackupCleanup { until_ms: Option<u64> },
    Refused,
    NotPastProxy(LocalFault),
    Internal,
}

impl Upload {
    /// The end of an upload whose last request got no answer, and that can't be in
    /// the cloud.
    fn unanswered(fault: Option<LocalFault>) -> Self {
        fault.map_or(Self::Refused, Self::NotPastProxy)
    }
}

async fn upload(
    target: &CloudTarget,
    pending: &Arc<PendingSetup>,
    attestation: account::Attestation,
) -> Upload {
    let attestation = Arc::new(attestation);
    drive_upload(
        attestation.received_at,
        |wrapper| {
            let target = target.clone();
            let pending = Arc::clone(pending);
            let attestation = Arc::clone(&attestation);
            async move {
                blocking(move || {
                    if wrapper {
                        target.put_setup_wrapper(&pending.keys, &attestation.jwt)
                    } else {
                        target.post_setup_genesis(
                            &pending.keys,
                            pending.quota_bytes,
                            &attestation.jwt,
                        )
                    }
                })
                .await
            }
        },
        || landing(target.clone(), pending),
    )
    .await
}

async fn drive_upload<
    W: std::future::Future<Output = WriteVerdict>,
    L: std::future::Future<Output = SetupLanding>,
>(
    received_at: tokio::time::Instant,
    mut send: impl FnMut(bool) -> W,
    mut readback: impl FnMut() -> L,
) -> Upload {
    let mut wrapper = true;
    let mut copy_attempts = 0;
    let mut ambiguous_genesis = false;
    let mut missing_copy = 0;
    let mut fault;
    // The local wall clock may be minutes ahead. Try the upload and let
    // the server enforce expiry; only use elapsed time to bound retransmits.
    loop {
        if wrapper {
            copy_attempts += 1;
        }
        let verdict = match send(wrapper).await {
            WriteVerdict::NotPastProxy(at) => {
                fault = Some(at);
                WriteVerdict::Unanswered
            }
            verdict => {
                fault = None;
                verdict
            }
        };
        match verdict {
            WriteVerdict::Written if wrapper => wrapper = false,
            WriteVerdict::Written => return Upload::Applied,
            WriteVerdict::AlreadyExists if !wrapper => return Upload::Competing,
            WriteVerdict::AlreadyExists => {
                return match readback().await {
                    SetupLanding::Enrolled => Upload::Applied,
                    SetupLanding::NotEnrolled { .. } => Upload::Competing,
                    SetupLanding::Unknown if ambiguous_genesis => Upload::Unknown,
                    SetupLanding::Unknown => Upload::Refused,
                }
            }
            WriteVerdict::RecoveryCopyMissing if !wrapper => {
                missing_copy += 1;
                if missing_copy > 3 {
                    return Upload::Refused;
                }
                ambiguous_genesis = false;
                wrapper = true;
                copy_attempts = 0;
            }
            WriteVerdict::Unanswered if wrapper && copy_attempts == 4 => {
                return Upload::unanswered(fault)
            }
            WriteVerdict::Unanswered => {
                ambiguous_genesis |= !wrapper;
                if received_at.elapsed() >= TOKEN_LIFETIME {
                    break;
                }
                tokio::time::sleep(SHORT_RETRY).await;
            }
            WriteVerdict::TryAgain => {
                if received_at.elapsed() >= TOKEN_LIFETIME {
                    break;
                }
                tokio::time::sleep(SHORT_RETRY).await;
            }
            WriteVerdict::ExpiredOrInvalid if ambiguous_genesis => return Upload::Unknown,
            WriteVerdict::NeedsCredit if !ambiguous_genesis => return Upload::NeedsCredit,
            WriteVerdict::AccountInactive if !ambiguous_genesis => return Upload::AccountInactive,
            WriteVerdict::OldBackupCleanup { until_ms } if !ambiguous_genesis => {
                return Upload::OldBackupCleanup { until_ms }
            }
            WriteVerdict::Internal if !ambiguous_genesis => return Upload::Internal,
            _ if !ambiguous_genesis => return Upload::Refused,
            _ => return Upload::Unknown,
        }
        if received_at.elapsed() >= TOKEN_LIFETIME {
            break;
        }
    }
    if ambiguous_genesis {
        Upload::Unknown
    } else {
        Upload::unanswered(fault)
    }
}

async fn landing(target: CloudTarget, pending: &PendingSetup) -> SetupLanding {
    let account = pending.keys.account_id;
    let seed = zeroize::Zeroizing::new(pending.keys.device_seed);
    blocking(move || target.backup_setup_landing(account, *seed)).await
}

async fn target_for(state: &EngramState) -> Option<CloudTarget> {
    let base = state.cloud_address()?;
    blocking(move || CloudTarget::for_backup_setup(base))
        .await
        .ok()
}

async fn settle(
    file: &KeystoreFile,
    pending: &PendingSetup,
    target: Option<CloudTarget>,
) -> Result<Setup, ()> {
    let expiry = pending
        .attestation_expires_at_ms
        .expect("only uploads need a cloud verdict");
    loop {
        if let Some(target) = target.clone() {
            match landing(target, pending).await {
                SetupLanding::Enrolled => return install(file, pending).await,
                SetupLanding::NotEnrolled {
                    server_ms: Some(now),
                } if now >= expiry.saturating_add(EXPIRY_MARGIN_MS) => {
                    return Ok(Setup::stopped("interrupted"))
                }
                _ => {}
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn install(file: &KeystoreFile, pending: &PendingSetup) -> Result<Setup, ()> {
    let mut backoff = SHORT_RETRY;
    let mut logged = false;
    loop {
        let file = file.clone();
        let mut keys = pending.keys.duplicate_for_setup();
        // The Worker already has our first record: ordinary publishing must
        // mint an enrolled-device token, never take its bootstrap path.
        keys.cloud_account = true;
        let installed = blocking(move || {
            if let Some(existing) = file.load()? {
                return Ok(
                    (existing.account_id, existing.keyset_id) == (keys.account_id, keys.keyset_id)
                );
            }
            file.install(&keys).map(|()| true)
        })
        .await;
        match installed {
            Ok(true) => return Ok(Setup::new(State::On)),
            Ok(false) => return Err(()),
            // The cloud holds the account by now, so the setup has to end with
            // the keys installed. A full disk can be cleared while it waits;
            // only a real conflict needs a person.
            Err(KeystoreError::Io(error)) => {
                if !std::mem::replace(&mut logged, true) {
                    tracing::warn!(
                        error = %error,
                        "could not save the new backup keys on this computer; trying again"
                    );
                }
                wait_longer(&mut backoff).await;
            }
            Err(error) => retry_vault(error, &mut backoff).await?,
        }
    }
}

/// What a new draft can find on this computer.
struct Beside {
    store: Option<engram_store::EngramStore>,
    /// The account of an old setup that counts no longer.
    gone: Option<[u8; 16]>,
}

impl Beside {
    fn now(state: &EngramState) -> Self {
        Self {
            store: state.store.clone(),
            gone: state.setup_of_a_gone_account().map(|old| old.account_id),
        }
    }
}

/// Save the draft in the vault. A new one comes with what is beside it, and
/// gives way to a setup that counts and to other ceremonies.
async fn save(
    file: &KeystoreFile,
    mut pending: PendingSetup,
    new: Option<Beside>,
) -> (PendingSetup, Result<(), KeystoreError>) {
    let file = file.clone();
    blocking(move || {
        let written = (|| {
            let _guard = crate::keystore::ceremony::lock();
            let (store, gone) = new.map_or((None, None), |beside| (beside.store, beside.gone));
            if file.exists() && gone.is_none() {
                return Err(KeystoreError::AlreadyEnrolled);
            }
            if let Some(store) = store {
                if ceremony_pending(&store, gone, None)
                    .map_err(|_| KeystoreError::Conflict("pending ceremonies could not be read"))?
                {
                    return Err(KeystoreError::Conflict(
                        "another enrollment ceremony is pending",
                    ));
                }
            }
            file.save_backup_setup(&mut pending)
        })();
        (pending, written)
    })
    .await
}

pub(super) async fn erase(file: &KeystoreFile, mut pending: PendingSetup) -> Result<(), ()> {
    let mut backoff = SHORT_RETRY;
    loop {
        let file = file.clone();
        let (retained, result) = blocking(move || {
            let result = file.erase_backup_setup(&pending);
            (pending, result)
        })
        .await;
        pending = retained;
        match result {
            Ok(()) => return Ok(()),
            Err(error) => retry_vault(error, &mut backoff).await?,
        }
    }
}

pub(super) async fn reconcile(state: &EngramState) -> Option<Outcome> {
    let file = state.keystore.as_ref()?;
    let machine = file.machine.as_ref()?;
    let mut backoff = SHORT_RETRY;
    let pending = loop {
        let file = file.clone();
        match blocking(move || file.pending_backup_setup()).await {
            Ok(pending) => break pending?,
            Err(error) => {
                if retry_vault(error, &mut backoff).await.is_err() {
                    block(state);
                    return None;
                }
            }
        }
    };
    if machine != &pending.machine {
        if erase(file, pending).await.is_err() {
            block(state);
        }
        return None;
    }
    let final_already = loop {
        let file = file.clone();
        let account_keyset = (pending.keys.account_id, pending.keys.keyset_id);
        match blocking(move || {
            file.reporting_enrollment(false)
                .map(|found| found.map(|found| (found.state.account_id, found.state.keyset_id)))
        })
        .await
        {
            Ok(Some(ids)) => break Some(ids == account_keyset),
            Ok(None) => break None,
            Err(error) => {
                if retry_vault(error, &mut backoff).await.is_err() {
                    block(state);
                    return None;
                }
            }
        }
    };
    let setup = match final_already {
        Some(true) => Ok(Setup::new(State::On)),
        // It was never sent. An old setup whose account is gone may still be here.
        _ if pending.attestation_expires_at_ms.is_none() => Ok(Setup::stopped("interrupted")),
        Some(false) => Err(()),
        None => {
            state
                .backup_setup
                .recover(Some((&pending.request_key, pending.quota_bytes)));
            settle(file, &pending, target_for(state).await).await
        }
    };
    let setup = match setup {
        Ok(setup) => setup.request(&pending.request_key, pending.quota_bytes),
        Err(()) => {
            block(state);
            return None;
        }
    };
    Some(Outcome {
        setup,
        pending: Some(pending),
    })
}

async fn retry_vault(error: KeystoreError, backoff: &mut Duration) -> Result<(), ()> {
    if !matches!(error, KeystoreError::KeysUnavailable(_)) {
        return Err(());
    }
    wait_longer(backoff).await;
    Ok(())
}

async fn wait_longer(backoff: &mut Duration) {
    tokio::time::sleep(*backoff).await;
    *backoff = (*backoff * 2).min(Duration::from_secs(60));
}

pub(super) fn block(state: &EngramState) -> Setup {
    tracing::error!(
        "an unfinished backup setup could not be completed safely; its keys in the vault are left \
        untouched"
    );
    state.backup_setup.block();
    Setup::failure("internal")
}

pub(super) fn retry_confirmation(error: &vault::Error) -> bool {
    matches!(
        error,
        vault::Error::Registering | vault::Error::ConnectUnavailable
    ) || matches!(error, vault::Error::Refused { code, .. } if code == "confirmation_in_progress")
}

async fn confirm_token<
    F: std::future::Future<Output = Result<vault::AccountToken, vault::Error>>,
>(
    cancel: &CancellationToken,
    mut ask: impl FnMut() -> F,
    mut retrying: impl FnMut(),
) -> Result<vault::AccountToken, Setup> {
    let mut retries = 0;
    loop {
        if cancel.is_cancelled() {
            return Err(Setup::stopped("cancelled"));
        }
        match ask().await {
            Ok(token) => return Ok(token),
            Err(vault::Error::Registering) => {}
            Err(ref error) if retry_confirmation(error) && retries < 3 => retries += 1,
            Err(error) => return Err(vault_failure(error)),
        }
        retrying();
        pause(cancel, SHORT_RETRY).await?;
    }
}

async fn pause(cancel: &CancellationToken, duration: Duration) -> Result<(), Setup> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(Setup::stopped("cancelled")),
        () = tokio::time::sleep(duration) => Ok(()),
    }
}

fn retryable(setup: &Setup) -> bool {
    matches!(
        setup.reason,
        Some("vault_unavailable" | "cloud_unavailable")
    ) || setup.reason.and_then(LocalFault::from_code).is_some()
}

pub(super) fn account_failure(error: account::Error) -> Setup {
    match error {
        account::Error::Refused { code, .. } => match code.as_str() {
            "out_of_credit" => Setup::new(State::NeedsCredit),
            "backup_exists" => Setup::new(State::NeedsApproval),
            "not_invited" => Setup::failure("not_invited"),
            // A deleted account never comes back. Only another sign-in helps.
            "machine_revoked" | "account_deleted" => Setup::new(State::NeedsAccount),
            "account_not_active" => Setup::failure("account_not_active"),
            "auth_failed" => Setup::failure("update_required"),
            "invalid_request" | "token_bound" => Setup::failure("internal"),
            _ => Setup::failure("cloud_unavailable"),
        },
        account::Error::Proxy(fault) => Setup::failure(fault.code()),
        _ => Setup::failure("cloud_unavailable"),
    }
}

pub(super) fn vault_failure(error: vault::Error) -> Setup {
    use vault::Error;
    match error {
        Error::Cancelled => Setup::stopped("cancelled"),
        Error::TimedOut => Setup::stopped("timed_out"),
        Error::Registering | Error::Unavailable | Error::ConnectUnavailable => {
            Setup::failure("vault_unavailable")
        }
        Error::UpdateRequired => {
            // The setup page asks again every 15 seconds.
            static LIMIT: LogLimit = LogLimit::new();
            if LIMIT.allow() {
                tracing::warn!(
                    "the Credential Vault gives this program no sign-in for the backup; CortexKit \
                    needs an update, or this program isn't the installed release"
                );
            }
            Setup::failure("update_required")
        }
        Error::Refused { code, reason, .. } => match (code.as_str(), reason.as_deref()) {
            ("approval_declined", Some("person" | "backoff") | None) => Setup::stopped("declined"),
            ("approval_declined", _) => Setup::stopped("cancelled"),
            ("approval_unavailable", Some("timeout")) => Setup::stopped("timed_out"),
            ("approval_unavailable", Some("no_presence" | "unsupported_platform")) => {
                Setup::stopped("nobody_can_confirm")
            }
            ("account_login_required" | "machine_revoked" | "account_deleted", _) => {
                Setup::new(State::NeedsAccount)
            }
            ("out_of_credit", _) => Setup::new(State::NeedsCredit),
            ("backup_exists", _) => Setup::new(State::NeedsApproval),
            ("account_not_active", _) => Setup::failure("account_not_active"),
            ("exchange_disabled" | "rate_limited", _) => Setup::failure("cloud_unavailable"),
            _ => Setup::failure("vault_unavailable"),
        },
    }
}

#[cfg(test)]
pub(super) mod invitation_tests;
#[cfg(test)]
mod tests;
