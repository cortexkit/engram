use super::{
    calls,
    coordinator::{Setup, State},
    flow, vault,
};
use crate::{
    backup_app::{
        jobs, now_ms,
        request_keys::{Answer, Refusal, RequestKey, Scope},
    },
    backup_join::{
        ports::{ListedComputer, LiveModules, Modules},
        REQUEST, STATUS,
    },
    EngramState,
};
use engram_store::{BackupRequestPending, BackupRequestUpdate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

pub(crate) const JOIN: &str = "engram.backup_join";
const DAY_MS: u64 = 86_400_000;
const FAST_MS: u64 = 120_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Computer {
    id: String,
    name: String,
    state: ComputerState,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ComputerState {
    Ready,
    Away,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct WaitingFor {
    name: String,
}

#[derive(Serialize, Deserialize)]
struct Attempt {
    key: String,
    named: Option<String>,
    computer: String,
    name: Option<String>,
    started_ms: u64,
    account: Option<[u8; 16]>,
    request: Option<String>,
    confirm_by_ms: Option<u64>,
    authorized: bool,
    cancel_requested: bool,
}

impl Attempt {
    fn binding(&self) -> Result<RequestKey, Refusal> {
        RequestKey::parse(JOIN, &mut call_params(&self.key, self.named.as_deref()))
    }

    fn setup(&self, mut setup: Setup) -> Setup {
        if setup.state != State::On {
            setup.request_key = Some(self.key.clone());
        }
        setup
    }

    fn progress(&self, away: bool) -> Setup {
        let mut setup = Setup::new(State::SettingUp);
        if !self.authorized {
            if let Some(deadline) = self.confirm_by_ms {
                setup.state = State::WaitingForPerson;
                setup.confirm_by_ms = Some(deadline);
                setup.waiting_for = Some(WaitingFor {
                    name: self.name.clone().unwrap_or_else(|| "Computer".into()),
                });
            } else if away {
                setup.reason = Some("computer_away");
            }
        }
        self.setup(setup)
    }

    fn expired(&self) -> bool {
        now_ms()
            >= self
                .confirm_by_ms
                .unwrap_or(self.started_ms)
                .saturating_add(DAY_MS)
    }

    fn poll(&self) -> Duration {
        if now_ms().saturating_sub(self.started_ms) < FAST_MS {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(30)
        }
    }
}

fn call_params(key: &str, computer: Option<&str>) -> Value {
    let mut params = json!({"requestKey":key});
    if let Some(computer) = computer {
        params["computer"] = json!(computer);
    }
    params
}

fn journal(state: &EngramState) -> Result<Option<(Scope, BackupRequestPending, Attempt)>, Refusal> {
    let scope = calls::ledger(state)?;
    let pending = scope
        .store
        .pending_backup_join_request(scope.account)
        .map_err(crate::store_error)?;
    pending
        .map(|pending| {
            let attempt = serde_json::from_slice(&pending.journal)
                .map_err(crate::backup_app::request_keys::storage)?;
            Ok((scope, pending, attempt))
        })
        .transpose()
}

fn advance(
    scope: &Scope,
    pending: &mut BackupRequestPending,
    attempt: &Attempt,
) -> Result<(), Refusal> {
    let wire = serde_json::to_vec(attempt).map_err(crate::backup_app::request_keys::storage)?;
    attempt
        .binding()?
        .advance_pending(scope, pending, BackupRequestUpdate::Pending(&wire))?;
    pending.journal = wire;
    Ok(())
}

pub(super) async fn start(state: &Arc<EngramState>, mut params: Value) -> Answer {
    let invalid = || {
        Refusal::new(
            "invalid_request",
            "Backup join takes a requestKey and an optional computer id.",
        )
    };
    let object = params.as_object().ok_or_else(invalid)?;
    if object
        .keys()
        .any(|key| key != "requestKey" && key != "computer")
    {
        return Err(invalid());
    }
    let named = object
        .get("computer")
        .map(|value| {
            value
                .as_str()
                .filter(|id| engram_core::wire_hex::decode::<16>(id).is_some())
                .map(str::to_owned)
                .ok_or_else(invalid)
        })
        .transpose()?;
    let key = params["requestKey"]
        .as_str()
        .ok_or_else(invalid)?
        .to_owned();
    let binding = RequestKey::parse(JOIN, &mut params)?;
    let _admission = state.backup_setup.admission.lock().await;
    jobs::blocking(state, move |state| start_locked(state, binding, key, named)).await?
}

fn start_locked(
    state: &Arc<EngramState>,
    binding: RequestKey,
    key: String,
    named: Option<String>,
) -> Answer {
    let scope = calls::ledger(state)?;
    if let Some(answer) = binding.replay(&scope)? {
        return answer;
    }
    let current = state.backup_setup.snapshot();
    if binding.pending(&scope)?.is_some()
        && state.backup_setup.joining()
        && current.request_key.as_deref() == Some(&key)
    {
        return Ok(calls::reply(current));
    }
    if state.backup_setup.busy() {
        return Err(calls::with_setup(
            "already_running",
            "Backup setup is already running",
            current,
        ));
    }
    match calls::enrollment(state)? {
        calls::Mode::Cloud => return Ok(calls::reply(Setup::new(State::On))),
        calls::Mode::Local => {
            return Err(Refusal::new(
                "local_only_enrollment",
                "This computer already holds backup keys",
            ))
        }
        calls::Mode::Off => (),
    }
    if !(current.state == State::NeedsApproval || current.state == State::Off && named.is_some()) {
        let code = if named.is_none() && current.state == State::Off {
            "computer_away"
        } else {
            "not_ready"
        };
        return Err(calls::with_setup(
            code,
            "Backup join is not available from this setup state",
            current,
        ));
    }
    let listed = current.computers.as_deref().unwrap_or(&[]);
    let pick = match &named {
        Some(id) => listed.iter().find(|row| row.id == *id),
        None => listed.iter().find(|row| row.state == ComputerState::Ready),
    };
    let computer = named
        .clone()
        .or_else(|| pick.map(|row| row.id.clone()))
        .ok_or_else(|| {
            calls::with_setup(
                "computer_away",
                "None of your paired computers is ready to share its backup",
                current.clone(),
            )
        })?;
    let _guard = crate::keystore::ceremony::try_lock().ok_or_else(|| {
        Refusal::new("busy", "Recovery or enrollment is running on this computer")
    })?;
    if calls::enrollment(state)? != calls::Mode::Off {
        return Err(Refusal::new(
            "busy",
            "Enrollment changed while backup join was starting",
        ));
    }
    if scope
        .store
        .pending_enrollment()
        .map_err(crate::store_error)?
        .is_some()
        || scope
            .store
            .pending_recovery_confirm()
            .map_err(crate::store_error)?
            .is_some()
        || scope
            .store
            .pending_backup_join_request(scope.account)
            .map_err(crate::store_error)?
            .is_some()
    {
        return Err(Refusal::new(
            "busy",
            "Recovery or enrollment is pending on this computer",
        ));
    }
    let attempt = Attempt {
        key,
        named,
        computer,
        name: pick.map(|row| row.name.clone()),
        started_ms: now_ms(),
        account: None,
        request: None,
        confirm_by_ms: None,
        authorized: false,
        cancel_requested: false,
    };
    binding.record_pending(
        &scope,
        serde_json::to_vec(&attempt).map_err(crate::backup_app::request_keys::storage)?,
    )?;
    begin(state, &attempt, false)?;
    Ok(calls::reply(state.backup_setup.snapshot()))
}

fn begin(state: &Arc<EngramState>, attempt: &Attempt, recovering: bool) -> Result<(), Refusal> {
    state
        .backup_setup
        .begin_join(&attempt.key, recovering)
        .map_err(|setup| {
            calls::with_setup("already_running", "Backup setup is already running", setup)
        })?;
    state.backup_setup.transition(attempt.progress(false));
    let task = tokio::spawn(run(Arc::clone(state)));
    state.backup_setup.track(task.abort_handle());
    Ok(())
}

pub(super) fn resume(state: &Arc<EngramState>) -> bool {
    if state
        .keystore
        .as_ref()
        .and_then(calls::setup_scope)
        .is_none()
    {
        return false;
    }
    match journal(state) {
        Ok(Some((_, _, attempt))) if begin(state, &attempt, true).is_ok() => true,
        Ok(None) => false,
        _ => {
            state.backup_setup.block();
            true
        }
    }
}

pub(super) fn observe_computers(state: &Arc<EngramState>) {
    if state.recovery_request_refusal().is_none() && state.backup_setup.start_computers_read() {
        let cloned = Arc::clone(state);
        let task = tokio::spawn(async move {
            let modules = LiveModules::new(&cloned);
            let computers = discover(&modules).await;
            cloned.backup_setup.finish_computers_read(computers);
        });
        state.backup_setup.track(task.abort_handle());
    }
}

async fn remote(
    modules: &LiveModules<'_>,
    computer: &str,
    method: &str,
    params: Value,
) -> Result<Value, Refusal> {
    let mut wire = modules
        .call(&format!("fed:{computer}:engram"), method, params)
        .await
        .map_err(Refusal::from)?;
    wire.get_mut("result").map(Value::take).ok_or_else(|| {
        Refusal::new(
            "unavailable",
            "A computer returned an invalid backup join reply",
        )
    })
}

async fn discover(modules: &LiveModules<'_>) -> Option<Vec<Computer>> {
    use futures_util::{stream, StreamExt};
    let list = modules.computers().await.ok()?;
    let eligible = list.computers.into_iter().filter(|row| {
        row.eligible() && engram_core::wire_hex::decode::<16>(&row.machine_id).is_some()
    });
    Some(
        stream::iter(eligible.map(|row| {
            classify_computer(row, |id| async move {
                remote(modules, &id, STATUS, json!({})).await
            })
        }))
        .buffered(8)
        .filter_map(std::future::ready)
        .collect()
        .await,
    )
}

async fn classify_computer<F: std::future::Future<Output = Answer>>(
    row: ListedComputer,
    probe: impl FnOnce(String) -> F,
) -> Option<Computer> {
    let state = if row.connected == Some(false) {
        ComputerState::Away
    } else {
        match probe(row.machine_id.clone()).await {
            Ok(reply) if reply["inBackup"] == true => ComputerState::Ready,
            Err(error) if error.code == "fed_peer_away" => ComputerState::Away,
            _ => return None,
        }
    };
    Some(Computer {
        name: row.display_name(),
        id: row.machine_id,
        state,
        last_seen_ms: if state == ComputerState::Away {
            row.last_seen_ms
        } else {
            None
        },
    })
}

fn needs_approval(reason: &'static str) -> Setup {
    Setup {
        reason: Some(reason),
        ..Setup::new(State::NeedsApproval)
    }
}

fn terminal(reply: &Value) -> Option<Setup> {
    match reply["state"].as_str()? {
        "not_found" => Some(needs_approval("interrupted")),
        "withdrawn" => Some(needs_approval("cancelled")),
        "declined" => Some(needs_approval("declined")),
        "timed_out" => Some(needs_approval("timed_out")),
        "failed" => Some(Setup::failure(match reply["code"].as_str() {
            Some("not_paired") => return Some(needs_approval("not_paired")),
            Some("update_required") => "update_required",
            Some("unavailable" | "cloud_unreachable") => "cloud_unavailable",
            _ => "internal",
        })),
        _ => None,
    }
}

async fn run(state: Arc<EngramState>) {
    let modules = LiveModules::new(&state);
    loop {
        let admission = state.backup_setup.admission.lock().await;
        if !state.backup_setup.joining() {
            return;
        }
        let (scope, mut pending, mut attempt) = match journal(&state) {
            Ok(Some(value)) => value,
            Ok(None) => {
                state.backup_setup.block();
                return;
            }
            Err(_) => {
                drop(admission);
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let delay = attempt.poll();
        if let Ok(Some(setup)) = step(&state, &modules, &scope, &mut pending, &mut attempt).await {
            if finish(&state, &scope, &pending, &attempt, setup.clone())
                .await
                .is_ok()
            {
                drop(admission);
                if setup.state == State::On {
                    calls::first_backup(&state).await;
                }
                return;
            }
        }
        drop(admission);
        tokio::select! {
            () = tokio::time::sleep(delay) => (),
            () = state.backup_setup.join_wake.notified() => (),
        }
    }
}

async fn step(
    state: &Arc<EngramState>,
    modules: &LiveModules<'_>,
    scope: &Scope,
    pending: &mut BackupRequestPending,
    attempt: &mut Attempt,
) -> Result<Option<Setup>, Refusal> {
    if attempt.cancel_requested && !attempt.authorized {
        return withdraw(state, modules, scope, pending, attempt).await;
    }

    if attempt.authorized
        && scope
            .store
            .pending_enrollment()
            .map_err(crate::store_error)?
            .is_none()
    {
        let account = jobs::blocking(state, |state| {
            state
                .enrollment_checked()
                .map(|keys| keys.map(|keys| keys.account_id))
        })
        .await??;
        return Ok(Some(if account.is_some() && account == attempt.account {
            Setup::new(State::On)
        } else {
            Setup::failure("internal")
        }));
    }

    let first_call = attempt.confirm_by_ms.is_none() && !attempt.authorized;
    let result = if first_call && attempt.expired() {
        let Some(request) = &attempt.request else {
            return Ok(Some(needs_approval("timed_out")));
        };
        // A request sent before the outage may already have an answer. Do not
        // create a fresh approval card now just because its filing reply was lost.
        remote(
            modules,
            &attempt.computer,
            STATUS,
            json!({"request":request}),
        )
        .await
    } else if first_call {
        let computer = match modules.computers().await {
            Ok(list) => list
                .computers
                .into_iter()
                .find(|row| row.machine_id == attempt.computer),
            Err(_) => return Ok(away(state, attempt)),
        };
        let Some(computer) = computer else {
            return Ok(Some(needs_approval("not_paired")));
        };
        if let Err((code, _)) = computer.require_pairing() {
            return Ok(if code == "not_paired" {
                Some(needs_approval("not_paired"))
            } else {
                away(state, attempt)
            });
        }
        if attempt.name.is_none() {
            attempt.name = Some(computer.display_name());
            advance(scope, pending, attempt)?;
        }
        if attempt.account.is_none() {
            let token = vault::account_token(
                &state.connection_file_path,
                vault::Audience::Read,
                state.process_started_at,
                &CancellationToken::new(),
            )
            .await;
            match token {
                Ok(token) => {
                    attempt.account = Some(token.account_id);
                    advance(scope, pending, attempt)?;
                }
                Err(
                    vault::Error::Registering
                    | vault::Error::ConnectUnavailable
                    | vault::Error::Unavailable,
                ) if !attempt.expired() => return Ok(None),
                Err(error) => {
                    let setup = flow::vault_failure(error);
                    return Ok(Some(if setup.state == State::Failed {
                        setup
                    } else {
                        Setup::failure(setup.reason.unwrap_or("vault_unavailable"))
                    }));
                }
            }
        }
        let account = attempt
            .account
            .expect("account was obtained before making the request");
        let request = jobs::blocking(state, move |state| {
            state.enroll_join_request(&json!({"accountId": crate::hex16(&account)}))
        })
        .await?;
        let wire = match request {
            Ok(wire) => wire,
            Err((code, _))
                if matches!(
                    code.as_str(),
                    "already_enrolled" | "invalid_request" | "enrollment_pending"
                ) =>
            {
                return Ok(Some(Setup::failure("internal")));
            }
            Err(_) if !attempt.expired() => return Ok(None),
            Err(_) => return Ok(Some(needs_approval("timed_out"))),
        };
        let request = wire["requestDigest"].as_str().ok_or_else(internal)?;
        if attempt.request.as_deref() != Some(request) {
            if attempt.request.is_some() {
                return Ok(Some(Setup::failure("internal")));
            }
            attempt.request = Some(request.into());
            // Save the request id before the first call can reach the other computer.
            advance(scope, pending, attempt)?;
        }
        remote(
            modules,
            &attempt.computer,
            REQUEST,
            json!({"request":request, "requestBlob":wire["requestBlob"]}),
        )
        .await
    } else {
        remote(
            modules,
            &attempt.computer,
            STATUS,
            json!({"request":attempt.request}),
        )
        .await
    };

    let mut reply = match result {
        Ok(reply) => reply,
        Err(error) => {
            return Ok(match error.code.as_str() {
                "not_paired" | "caller_forbidden" => Some(needs_approval("not_paired")),
                "not_enrolled" => Some(needs_approval("interrupted")),
                "update_required" => Some(Setup::failure("update_required")),
                "account_mismatch" | "invalid_request" => Some(Setup::failure("internal")),
                _ => away(state, attempt),
            })
        }
    };
    if let Some(setup) = terminal(&reply) {
        crate::backup_join::scrub_reply(&mut reply);
        return Ok(Some(setup));
    }
    match reply["state"].as_str() {
        Some("waiting_for_person") if !attempt.authorized => {
            attempt.confirm_by_ms = Some(reply["expiresAtMs"].as_u64().ok_or_else(internal)?);
            crate::backup_join::scrub_reply(&mut reply);
            advance(scope, pending, attempt)?;
            state.backup_setup.transition(attempt.progress(false));
            Ok(None)
        }
        Some("approved") => {
            if !attempt.authorized {
                attempt.authorized = true;
                advance(scope, pending, attempt)?;
                state.backup_setup.transition(attempt.progress(false));
            }
            let (challenge, approve) = (reply["challengeBlob"].take(), reply["approveBlob"].take());
            let mut blobs = Value::Object(serde_json::Map::from_iter([
                ("challengeBlob".into(), challenge),
                ("approveBlob".into(), approve),
            ]));
            if !blobs["challengeBlob"].is_string() || !blobs["approveBlob"].is_string() {
                crate::backup_join::scrub_reply(&mut blobs);
                return Ok(None);
            }
            let result = jobs::blocking(state, move |state| {
                let result = state.enroll_join_complete(&blobs);
                crate::backup_join::scrub_reply(&mut blobs);
                result
            })
            .await?;
            match result {
                Ok(mut answer) => {
                    if let Some(Value::String(mut sas)) = answer.get_mut("sas").map(Value::take) {
                        zeroize::Zeroize::zeroize(&mut sas);
                    }
                    Ok(Some(Setup::new(State::On)))
                }
                Err((code, _))
                    if matches!(
                        code.as_str(),
                        "account_mismatch"
                            | "challenge_rejected"
                            | "transfer_rejected"
                            | "transfer_invalid"
                            | "already_enrolled"
                    ) =>
                {
                    Ok(Some(Setup::failure("internal")))
                }
                Err(_) => Ok(None),
            }
        }
        _ => {
            crate::backup_join::scrub_reply(&mut reply);
            Ok(away(state, attempt))
        }
    }
}

fn internal() -> Refusal {
    Refusal::new("internal", "Backup join could not read its saved request")
}

fn away(state: &EngramState, attempt: &Attempt) -> Option<Setup> {
    if attempt.expired() {
        return Some(needs_approval("timed_out"));
    }
    state.backup_setup.transition(attempt.progress(true));
    None
}

async fn withdraw(
    state: &EngramState,
    modules: &LiveModules<'_>,
    scope: &Scope,
    pending: &mut BackupRequestPending,
    attempt: &mut Attempt,
) -> Result<Option<Setup>, Refusal> {
    let Some(request) = &attempt.request else {
        return Ok(Some(needs_approval("cancelled")));
    };
    let reply = match remote(
        modules,
        &attempt.computer,
        REQUEST,
        json!({"request":request, "withdraw":true}),
    )
    .await
    {
        Ok(reply) => reply,
        Err(_) => return Ok(away(state, attempt)),
    };
    if reply["state"] == "approved" {
        attempt.authorized = true;
        advance(scope, pending, attempt)?;
        state.backup_setup.transition(attempt.progress(false));
        return Ok(None);
    }
    Ok(terminal(&reply))
}

async fn finish(
    state: &Arc<EngramState>,
    scope: &Scope,
    pending: &BackupRequestPending,
    attempt: &Attempt,
    mut setup: Setup,
) -> Result<Setup, Refusal> {
    if setup.state != State::On {
        if let Some(account) = attempt.account {
            jobs::blocking(state, move |state| state.cancel_join_ceremony(account)).await??;
        }
        setup.first_computer = state.backup_setup.snapshot().first_computer;
    }
    let setup = attempt.setup(setup);
    let answer: Answer = Ok(calls::reply(setup.clone()));
    let wire = serde_json::to_vec(&answer).map_err(crate::backup_app::request_keys::storage)?;
    attempt
        .binding()?
        .advance_pending(scope, pending, BackupRequestUpdate::Answer(&wire))?;
    state.backup_setup.finished(setup.clone());
    Ok(setup)
}

pub(super) async fn cancel(state: &Arc<EngramState>, key: Option<&str>) -> Answer {
    let (scope, mut pending, mut attempt) = journal(state)?.ok_or_else(internal)?;
    if key.is_some_and(|key| key != attempt.key) {
        return Ok(calls::reply(state.backup_setup.snapshot()));
    }
    let too_late = || {
        calls::with_setup(
            "too_late",
            "This computer has already been approved for backup",
            state.backup_setup.snapshot(),
        )
    };
    if attempt.authorized {
        return Err(too_late());
    }
    if !attempt.cancel_requested {
        attempt.cancel_requested = true;
        advance(&scope, &mut pending, &attempt)?;
    }
    // Keep retrying after a transport loss, including across restart. A local
    // cancel reply must not race a yes that Approvals has already committed.
    state.backup_setup.join_wake.notify_one();
    let modules = LiveModules::new(state);
    if let Some(setup) = withdraw(state, &modules, &scope, &mut pending, &mut attempt).await? {
        return finish(state, &scope, &pending, &attempt, setup)
            .await
            .map(calls::reply);
    }
    if attempt.authorized {
        return Err(too_late());
    }
    Err(calls::with_setup(
        "unavailable",
        "The other computer has not confirmed cancellation yet",
        state.backup_setup.snapshot(),
    ))
}

#[cfg(test)]
mod tests;
