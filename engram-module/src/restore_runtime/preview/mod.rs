//! Read-only restore operations for a computer that may not be enrolled.

mod cloud;
mod history;
mod inventory;
mod join;
mod missing_key;
mod plan_facts;
mod sources;
#[cfg(test)]
pub(in crate::restore_runtime) mod tests;
mod vault;

use super::confirmed::Refusal;
use crate::{session_offsets_watch::Binding, EngramState};
use ed25519_dalek::{Signer, SigningKey};
use engram_core::{account::WrapperPayload, commit::ManifestVerifier, control::RosterState};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use subc_protocol::Principal;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub(super) use join::prove_join;

pub(crate) const TRY: &str = "engram.restore_key_try";
pub(crate) const SOURCES: &str = "engram.restore_sources";
pub(crate) const INVENTORY: &str = "engram.restore_inventory";
pub(crate) const OPS: [&str; 3] = [TRY, SOURCES, INVENTORY];
const TRY_DEADLINE: Duration = Duration::from_secs(45);
const READ_DEADLINE: Duration = Duration::from_secs(60);
const IDLE: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Failure {
    Invalid,
    NeedsKey(Option<[u8; 16]>),
    PlanChanged,
    OtherBackup,
    RunNotActive,
    SignIn,
    Waiting,
    Removed,
    Deleted,
    DeletionPending,
    NoBackup,
    OtherKey([u8; 16]),
    OldForm,
    Incomplete,
    Unreachable,
    OldVault,
    OldCloud,
    BackupUnavailable,
    Corrupt,
    Head,
    Token,
    RateLimited(Option<u64>),
}

type Result<T> = std::result::Result<T, Failure>;

impl Failure {
    fn refusal(self) -> Refusal {
        let (code, message) = self.answer();
        Refusal {
            code,
            message,
            detail: None,
        }
    }

    fn answer(self) -> (String, String) {
        let (code, message) = match self {
            Self::Invalid => (
                "invalid_request",
                "Choose a valid backup or start the list again.",
            ),
            Self::NeedsKey(_) => (
                "needs_recovery_key",
                "Enter your recovery words to see your backups.",
            ),
            Self::PlanChanged => (
                "restore_plan_changed",
                "Choose the backup again to continue.",
            ),
            Self::OtherBackup => return crate::enrollment::lifecycle::restore_other_backup(),
            Self::RunNotActive => ("run_unknown", "The requested restore run is not confirmed and running."),
            Self::SignIn => ("account_login_required", "Sign in to see your backups."),
            Self::Waiting => (
                "computer_waiting",
                "This computer is still waiting to be let into your account.",
            ),
            Self::Removed => (
                "machine_revoked",
                "This computer was removed from your account.",
            ),
            Self::Deleted => ("account_gone", "This account was deleted."),
            Self::DeletionPending => (
                "account_deletion_pending",
                "Someone asked to delete this account.",
            ),
            Self::NoBackup => ("no_backup", "There is no backup set up for this account."),
            Self::OtherKey(_) => (
                "recovery_other_key",
                "These backups open with a different recovery key.",
            ),
            Self::OldForm => (
                "recovery_uses_old_code",
                "These backups open with your old recovery code, not with recovery words.",
            ),
            Self::Incomplete => (
                "recovery_incomplete",
                "The saved recovery copy is missing information needed to open your backups.",
            ),
            Self::OldVault => (
                "vault_update_required",
                "Update Credential Vault to see your backups.",
            ),
            Self::OldCloud => (
                "cloud_update_required",
                "The backup service can't show your backups on a new computer yet. Try again later.",
            ),
            Self::BackupUnavailable => {
                ("backup_unavailable", "That backup is no longer available.")
            }
            Self::Corrupt => ("object_corrupt", "This backup is damaged. Choose another one."),
            Self::RateLimited(_) => (
                "restore_rate_limited",
                "Too many requests were made; try again in a moment.",
            ),
            Self::Head | Self::Token | Self::Unreachable => (
                "cloud_unreachable",
                "Your backups could not be reached right now.",
            ),
        };
        (code.into(), message.into())
    }

    fn try_reply(self) -> Value {
        match self {
            Self::NoBackup => json!({"state": "not_set_up"}),
            Self::OtherKey(id) => json!({"state": "other_key", "needs_key_id": crate::hex16(&id)}),
            Self::OldForm => json!({"state": "old_form"}),
            Self::Incomplete => json!({"state": "incomplete"}),
            _ => json!({"state": "unreachable"}),
        }
    }

    fn for_account(self, account: [u8; 16]) -> Self {
        match self {
            Self::NeedsKey(_) => Self::NeedsKey(Some(account)),
            _ => self,
        }
    }
}

pub(crate) fn allowed(method: &str, binding: &Binding, epoch: u32) -> bool {
    if binding.epoch != epoch
        || binding.scoped
        || binding.paired_desktop
        || binding.join_computer.is_some()
    {
        return false;
    }
    if method == TRY {
        return matches!(&binding.principal, Some(Principal::Reserved { module_id, .. }) if module_id == "claustrum");
    }
    if binding.local_module || !matches!(method, SOURCES | INVENTORY) {
        return false;
    }
    matches!(binding.principal, Some(Principal::Direct))
        || (!matches!(binding.principal, Some(Principal::Reserved { .. }))
            && binding
                .operator_app
                .as_ref()
                .is_some_and(|app| app.app == "alfonso-desktop"))
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Backup {
    device: String,
    manifest_id: String,
    commit_hash: String,
}

impl Backup {
    fn validate(&self) -> Result<()> {
        hex_id::<16>(&self.device).ok_or(Failure::Invalid)?;
        hex_id::<16>(&self.manifest_id).ok_or(Failure::Invalid)?;
        hex_id::<32>(&self.commit_hash).ok_or(Failure::Invalid)?;
        Ok(())
    }
}

fn hex_id<const N: usize>(text: &str) -> Option<[u8; N]> {
    (!text.bytes().any(|b| b.is_ascii_uppercase()))
        .then(|| engram_core::wire_hex::decode(text))
        .flatten()
}

struct Opened {
    roster: RosterState,
    payload: WrapperPayload,
    verifier: ManifestVerifier,
    chain: crate::generation_deletions::ReadChain,
    key_id: [u8; 16],
    wire: Vec<u8>,
    proof: Mutex<Option<([u8; 16], cloud::Proof)>>,
}

impl Opened {
    fn proof(&self, token: &vault::Token) -> cloud::Proof {
        let mut cached = self.proof.lock().unwrap();
        if let Some((jti, proof)) = cached.as_ref() {
            if jti == &token.jti {
                return proof.clone();
            }
        }
        let key = SigningKey::from_bytes(&self.payload.recovery_seed);
        let message = engram_core::restore_preview::signing_message(
            token.account,
            self.roster.head,
            token.jti,
        );
        let proof = cloud::Proof {
            head: crate::hex32(&self.roster.head),
            signature: crate::hex_bytes(&key.sign(&message).to_bytes()),
        };
        *cached = Some((token.jti, proof.clone()));
        proof
    }

    fn bmk(&self, epoch: u32) -> Option<&[u8; 32]> {
        self.payload
            .bmks
            .iter()
            .find(|(e, _)| *e == epoch)
            .map(|(_, key)| key)
    }
}

#[derive(Default)]
struct Slot {
    opened: Option<Arc<Opened>>,
    expiry: Option<tokio::task::AbortHandle>,
    generation: u64,
}

impl Slot {
    fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.opened = None;
        if let Some(task) = self.expiry.take() {
            task.abort();
        }
    }
}

#[derive(Default)]
pub(crate) struct Runtime {
    pub(crate) enabled: bool,
    lane: tokio::sync::Mutex<()>,
    stopped: CancellationToken,
    slot: Arc<Mutex<Slot>>,
    retry: Mutex<Option<([u8; 16], Instant)>>,
    #[cfg(test)]
    recorded_vault: Option<Arc<tests::RecordedVault>>,
    #[cfg(test)]
    account_url: Option<String>,
    #[cfg(test)]
    read_deadline: Option<Duration>,
    history: history::History,
}

impl Runtime {
    pub(crate) fn registered() -> Self {
        Self {
            enabled: super::confirmed::ENABLED,
            ..Self::default()
        }
    }

    pub(crate) fn handles(&self, method: &str) -> bool {
        self.enabled && OPS.contains(&method)
    }

    pub(crate) fn stop(&self) {
        self.stopped.cancel();
        self.slot.lock().unwrap().clear();
    }

    fn cache(&self, opened: Arc<Opened>) {
        let mut slot = self.slot.lock().unwrap();
        if self.stopped.is_cancelled() {
            return;
        }
        slot.clear();
        slot.opened = Some(opened);
        let generation = slot.generation;
        let weak = Arc::downgrade(&self.slot);
        let deadline = Instant::now() + IDLE;
        slot.expiry = Some(
            tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                if let Some(slot) = weak.upgrade() {
                    let mut slot = slot.lock().unwrap();
                    if slot.generation == generation {
                        slot.opened = None;
                        slot.expiry = None;
                    }
                }
            })
            .abort_handle(),
        );
    }

    fn retry_after(&self, account: [u8; 16]) -> Result<()> {
        let retry = self.retry.lock().unwrap();
        if let Some((id, until)) = *retry {
            let now = Instant::now();
            if id == account && until > now {
                return Err(Failure::RateLimited(Some((until - now).as_millis() as u64)));
            }
        }
        Ok(())
    }

    fn remember_rate<T>(&self, account: [u8; 16], answer: Result<T>) -> Result<T> {
        if let Err(Failure::RateLimited(ms)) = &answer {
            if let Some(until) =
                Instant::now().checked_add(Duration::from_millis(ms.unwrap_or(60_000)))
            {
                *self.retry.lock().unwrap() = Some((account, until));
            }
        }
        answer
    }
}

enum Request {
    Try(String),
    Sources(sources::Params),
    Inventory(inventory::Params),
}

enum Read {
    Preview(Value),
    Inventory(inventory::Page),
}

impl Request {
    fn parse(method: &str, params: Value) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Candidate {
            r#try: String,
        }
        match method {
            TRY => {
                let candidate: Candidate =
                    serde_json::from_value(params).map_err(|_| Failure::Invalid)?;
                hex_id::<16>(&candidate.r#try).ok_or(Failure::Invalid)?;
                Ok(Self::Try(candidate.r#try))
            }
            SOURCES => sources::Params::parse(params).map(Self::Sources),
            INVENTORY => inventory::Params::parse(params).map(Self::Inventory),
            _ => Err(Failure::Invalid),
        }
    }

    fn key_request(&self) -> vault::For<'_> {
        match self {
            Self::Try(candidate) => vault::For::Try(candidate),
            Self::Sources(_) => vault::For::List,
            Self::Inventory(request) => vault::For::Backup(&request.backup),
        }
    }
}

pub(crate) async fn handle(
    state: &EngramState,
    method: &str,
    params: Value,
) -> std::result::Result<Value, Refusal> {
    let request = Request::parse(method, params).map_err(Failure::refusal)?;
    let runtime = &state.restore_preview;
    let read_deadline = READ_DEADLINE;
    #[cfg(test)]
    let read_deadline = runtime.read_deadline.unwrap_or(read_deadline);
    let deadline = Instant::now()
        + if method == TRY {
            TRY_DEADLINE
        } else {
            read_deadline
        };
    let answer = tokio::select! {
        biased;
        () = runtime.stopped.cancelled() => Err(Failure::Unreachable),
        answer = tokio::time::timeout_at(deadline, read(state, &request, deadline)) => answer.unwrap_or(Err(Failure::Unreachable)),
    };
    match answer {
        Ok(Read::Preview(value)) => Ok(value),
        // Release the preview lane before waiting on a reply from CortexKit.
        Ok(Read::Inventory(page)) => tokio::select! {
            biased;
            () = runtime.stopped.cancelled() => Err(Failure::Unreachable.refusal()),
            answer = page.answer(state, deadline) => answer.map_err(|error| Refusal { detail: None, ..error }),
        },
        Err(error) if method == TRY => Ok(error.try_reply()),
        Err(Failure::NeedsKey(account)) => Err(missing_key::answer(state, account, deadline).await),
        Err(error) => Err(error.refusal()),
    }
}

async fn read(state: &EngramState, request: &Request, deadline: Instant) -> Result<Read> {
    let runtime = &state.restore_preview;
    let _lane = runtime.lane.lock().await;
    let vault = connect_vault(state).await?;
    let result = read_with_vault(state, request, &vault, deadline).await;
    if matches!(
        result,
        Err(Failure::NeedsKey(_)
            | Failure::PlanChanged
            | Failure::OtherBackup
            | Failure::Removed
            | Failure::Deleted
            | Failure::DeletionPending)
    ) {
        runtime.slot.lock().unwrap().clear();
    }
    vault.close().await;
    result
}

async fn connect_vault(state: &EngramState) -> Result<vault::Vault> {
    #[cfg(test)]
    let fixture = state
        .restore_preview
        .recorded_vault
        .as_ref()
        .map(|recorded| vault::Vault::Recorded(Arc::clone(recorded)));
    #[cfg(not(test))]
    let fixture: Option<vault::Vault> = None;
    match fixture {
        Some(vault) => Ok(vault),
        None => vault::connect(&state.connection_file_path)
            .await
            .inspect_err(|_| state.restore_preview.history.clear()),
    }
}

async fn read_with_vault(
    state: &EngramState,
    request: &Request,
    vault: &vault::Vault,
    deadline: Instant,
) -> Result<Read> {
    let runtime = &state.restore_preview;
    let key = vault::key(vault, request.key_request()).await?;
    runtime.history.retain_account(key.account);
    if matches!(request, Request::Sources(_))
        && state
            .reporting_enrollment(false)
            .map_err(|_| Failure::Unreachable)?
            .is_some_and(|enrollment| {
                enrollment.state.cloud_account && enrollment.state.account_id != key.account
            })
    {
        runtime.history.clear();
        return Err(Failure::OtherBackup);
    }
    runtime.retry_after(key.account)?;
    let base = state.cloud_address().ok_or(Failure::Unreachable)?;
    let mut token = Arc::new(
        runtime
            .remember_rate(key.account, vault::token(vault).await)
            .inspect_err(|_| runtime.history.clear())
            .map_err(|error| error.for_account(key.account))?,
    );
    let mut retried_token = false;
    let mut retried_head = false;
    loop {
        if token.account != key.account {
            runtime.history.clear();
            return Err(Failure::PlanChanged);
        }
        let gateway = cloud::Gateway::new(
            base.clone(),
            Arc::clone(&token),
            deadline,
            runtime.stopped.clone(),
        )?;
        let result = read_cloud(state, request, &gateway, &key, &token).await;
        match result {
            Err(Failure::Token) if !retried_token => {
                token = Arc::new(
                    runtime
                        .remember_rate(key.account, vault::token(vault).await)
                        .inspect_err(|_| runtime.history.clear())
                        .map_err(|error| error.for_account(key.account))?,
                );
                retried_token = true;
            }
            Err(Failure::Head) if !retried_head => {
                runtime.slot.lock().unwrap().clear();
                retried_head = true;
            }
            Err(Failure::RateLimited(_)) => return runtime.remember_rate(key.account, result),
            Err(Failure::Head | Failure::Deleted | Failure::DeletionPending | Failure::Removed) => {
                runtime.slot.lock().unwrap().clear();
                return result;
            }
            _ => return result,
        }
    }
}

async fn read_cloud(
    state: &EngramState,
    request: &Request,
    gateway: &cloud::Gateway,
    key: &vault::Key,
    token: &vault::Token,
) -> Result<Read> {
    let runtime = &state.restore_preview;
    if matches!(request, Request::Try(_)) {
        // A candidate never borrows the session or the local enrollment.
        // The chain is checked again after the copy download so a concurrent
        // rotation can't turn an answer about yesterday's copy into a verdict.
        open_current(runtime, gateway, key).await?;
        return Ok(Read::Preview(json!({"state": "opens"})));
    }
    let cached = {
        let mut slot = runtime.slot.lock().unwrap();
        match slot.opened.as_ref() {
            Some(opened) if opened.roster.account_id == key.account && opened.key_id == key.id => {
                Some(Arc::clone(opened))
            }
            _ => {
                slot.clear();
                None
            }
        }
    };
    let opened = if let Some(opened) = cached {
        engram_core::wrapper::open_wrapper_v2(
            &key.bytes,
            &key.account,
            &opened.roster.keyset_id,
            &opened.wire,
        )
        .map_err(|_| Failure::Incomplete)?;
        opened
    } else {
        gateway.probe().await?;
        Arc::new(open_current(runtime, gateway, key).await?.0)
    };
    let proof = opened.proof(token);
    let result = match request {
        Request::Sources(params) => sources::read(state, gateway, &opened, &proof, params)
            .await
            .map(Read::Preview),
        Request::Inventory(params) => inventory::read(gateway, Arc::clone(&opened), &proof, params)
            .await
            .map(Read::Inventory),
        Request::Try(_) => unreachable!("candidate handled without a preview session"),
    };
    if !matches!(
        result,
        Err(Failure::Head | Failure::Deleted | Failure::DeletionPending | Failure::Removed)
    ) {
        runtime.cache(opened);
    }
    result
}

async fn open_current(
    runtime: &Runtime,
    gateway: &cloud::Gateway,
    key: &vault::Key,
) -> Result<(Opened, Arc<Vec<engram_core::control::ControlRecord>>)> {
    use engram_core::{account, control, wrapper};
    let (chain, roster) = runtime.history.latest(gateway, key.account).await?;
    // Both positive and negative verdicts require the current head. Check it
    // even if the copy read failed, because the old locator can be deleted.
    let wire = if roster.wrapper_locator == [0; 32] {
        Err(Failure::NoBackup)
    } else {
        gateway.wrapper(roster.wrapper_locator).await
    };
    if let Err(error @ (Failure::RateLimited(_) | Failure::Token)) = &wire {
        return Err(*error);
    }
    runtime.history.verify_tip(gateway, &roster).await?;
    let wire = wire?;
    let frame = wrapper::parse_wrapper_frame(&wire).map_err(|_| Failure::Unreachable)?;
    let Some(id) = frame.recovery_key_id else {
        return Err(Failure::OldForm);
    };
    if id != key.id {
        return Err(Failure::OtherKey(id));
    }
    let (_, bytes) = wrapper::open_wrapper_v2(&key.bytes, &key.account, &roster.keyset_id, &wire)
        .map_err(|_| Failure::Incomplete)?;
    let payload = account::parse_wrapper_payload(&bytes).ok_or(Failure::Incomplete)?;
    if payload.genesis_hash != control::record_hash(&chain[0])
        || SigningKey::from_bytes(&payload.recovery_seed)
            .verifying_key()
            .to_bytes()
            != roster.recovery_authority
        || account::verify_transferred_bmks(&roster, &payload.bmks).is_err()
        || !account::bmks_cover_epochs(&payload.bmks, roster.key_epoch)
    {
        return Err(Failure::Incomplete);
    }
    let verifier = ManifestVerifier::new(&chain).map_err(|_| Failure::Unreachable)?;
    let read_chain = crate::generation_deletions::ReadChain::from_verified(chain.as_ref().clone());
    Ok((
        Opened {
            roster,
            payload,
            verifier,
            chain: read_chain,
            key_id: id,
            wire,
            proof: Mutex::new(None),
        },
        chain,
    ))
}
