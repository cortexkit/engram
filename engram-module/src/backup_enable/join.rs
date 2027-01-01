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
        ports::{valid_fingerprint, ListedComputer, LiveModules, Modules, RETRY_AFTER_MS},
        REQUEST, STATUS,
    },
    enrollment::{
        account_gone::{ceremony_pending, ACCOUNT_EXISTS, SETUP_ACCOUNT_CHANGED},
        key_refresh::HISTORY_MISMATCH,
        replace::BACKUP_ADDED,
    },
    https::{local_fault_behind, LocalFault},
    keystore::{KeystoreError, OLD_KEYS_UNREADABLE},
    EngramState,
};
use engram_store::{BackupRequestPending, BackupRequestUpdate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{num::NonZeroU64, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

pub(crate) const JOIN: &str = "engram.backup_join";
const DAY_MS: u64 = 86_400_000;
const HOUR_MS: u64 = 3_600_000;
const MINUTE_MS: u64 = 60_000;
const FAST_MS: u64 = 120_000;

/// The longest that the call which starts a join looks for a computer itself.
const LOOK_LIMIT: Duration = Duration::from_secs(12);

// What a join that is setting up can wait for.
const COMPUTER_AWAY: &str = "computer_away";
/// The other computer takes only a few requests per hour that nobody allows.
const ASKED_TOO_OFTEN: &str = "asked_too_often";
pub(super) const VAULT_UNAVAILABLE: &str = "vault_unavailable";

/// The signed history that came with the new keys contradicts this computer's.
pub(super) const COMPUTERS_DISAGREE: &str = "computers_disagree";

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
    Unavailable,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct WaitingFor {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
}

// Saved in the request-key ledger, so an update can meet one written by an older
// version. A new field needs a default, or that attempt could neither go on nor
// make room for another one.
#[derive(Serialize, Deserialize)]
pub(super) struct Attempt {
    key: String,
    named: Option<String>,
    computer: String,
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    started_ms: u64,
    account: Option<[u8; 16]>,
    request: Option<String>,
    confirm_by_ms: Option<u64>,
    authorized: bool,
    #[serde(default)]
    collecting_keys: bool,
    /// Set if this computer was in the backup before: how it got out, and the
    /// ID it had. If the attempt fails, the page goes back to that.
    #[serde(default)]
    fell_out: Option<State>,
    #[serde(default)]
    pub(super) old_id: Option<String>,
    /// This computer gives itself an entry beside the one it shares. The person
    /// has confirmed that here, and no other computer takes part.
    #[serde(default)]
    own_entry: bool,
    /// The backups that waited here for their upload when the person agreed to
    /// lose them for an entry of its own.
    #[serde(default)]
    pub(super) agreed_to_lose: Option<Vec<[u8; 16]>>,
    /// The other computer refused the request because of too many before it, and
    /// takes the next one at this time.
    #[serde(default)]
    retry_at_ms: Option<u64>,
}

impl Attempt {
    pub(super) fn own_entry(state: &EngramState, key: String, waiting: Vec<[u8; 16]>) -> Self {
        Self {
            key,
            named: None,
            computer: String::new(),
            name: None,
            fingerprint: None,
            started_ms: now_ms(),
            account: calls::enrolled_account(state),
            request: None,
            confirm_by_ms: None,
            authorized: true,
            collecting_keys: true,
            fell_out: Some(State::Copied),
            old_id: calls::enrolled_id(state),
            own_entry: true,
            agreed_to_lose: Some(waiting),
            retry_at_ms: None,
        }
    }

    fn binding(&self) -> Result<RequestKey, Refusal> {
        RequestKey::parse(JOIN, &mut call_params(&self.key, self.named.as_deref()))
    }

    fn setup(&self, mut setup: Setup) -> Setup {
        if setup.state != State::On {
            setup.request_key = Some(self.key.as_str().into());
        }
        setup
    }

    /// How far the join has come. `waiting_on` says what it is waiting for
    /// while it is setting up, if that is something a person can help with.
    pub(super) fn progress(&self, waiting_on: Option<&'static str>) -> Setup {
        let mut setup = Setup::new(State::SettingUp);
        if !self.authorized {
            if let Some(deadline) = self.confirm_by_ms {
                setup.state = State::WaitingForPerson;
                setup.confirm_by_ms = NonZeroU64::new(deadline);
                setup.waiting_for = Some(Box::new(WaitingFor {
                    name: self.name.clone().unwrap_or_else(|| "Computer".into()),
                    fingerprint: self.fingerprint.clone(),
                }));
            }
        }
        if setup.state == State::SettingUp {
            setup.reason = waiting_on;
            if waiting_on == Some(ASKED_TOO_OFTEN) {
                setup.retry_at_ms = self.retry_at_ms.and_then(NonZeroU64::new);
            }
        }
        self.setup(setup)
    }

    /// Where the page goes back to if the attempt ends for `reason`.
    fn ended(&self, mut setup: Setup, state: &EngramState) -> Setup {
        // It has no setup any more if the account turned out to be gone.
        let has_setup = !matches!(calls::enrollment(state), Ok(calls::Mode::Off));
        if let Some(home) = self
            .fell_out
            .filter(|_| has_setup && setup.state != State::On)
        {
            // That can have changed meanwhile, for example because another
            // computer removed this one.
            let now = calls::way_back(state);
            setup.state = now.as_ref().map_or(home, |now| now.state);
            setup.alone = now.as_ref().is_some_and(|now| now.alone);
            setup.waiting_backups = now.and_then(|now| now.waiting_backups);
        }
        setup
    }

    fn ends_at_ms(&self) -> u64 {
        self.confirm_by_ms
            .unwrap_or(self.started_ms)
            .saturating_add(DAY_MS)
    }

    fn expired(&self) -> bool {
        now_ms() >= self.ends_at_ms()
    }

    fn reply_wait_expired(&self) -> bool {
        let retention = match (self.request.is_some(), self.confirm_by_ms) {
            (false, _) => 0,
            (true, Some(_)) => crate::backup_join::RETENTION_MS,
            // We might have sent the request at the end of our first day.
            // Allow time for its card and for the other computer to collect
            // the approval before counting its week of keeping the answer.
            (true, None) => 2 * DAY_MS + crate::backup_join::RETENTION_MS,
        };
        now_ms() >= self.ends_at_ms().saturating_add(retention)
    }

    /// How long the other computer still takes no request. That is an hour at
    /// most, so after a clock that was put back it counts as over.
    fn pause(&self) -> Option<Duration> {
        let left = self.retry_at_ms?.checked_sub(now_ms())?;
        (1..=HOUR_MS)
            .contains(&left)
            .then(|| Duration::from_millis(left))
    }

    /// The other computer takes the next request in `wait_ms`. `false` if this
    /// attempt ends before that.
    fn put_off(&mut self, wait_ms: Option<u64>) -> bool {
        let wait = wait_ms.unwrap_or(MINUTE_MS).clamp(1_000, HOUR_MS);
        let retry_at = now_ms().saturating_add(wait);
        self.retry_at_ms = Some(retry_at);
        retry_at < self.ends_at_ms()
    }

    fn poll(&self) -> Duration {
        if let Some(pause) = self.pause() {
            // Nobody is asked before that. But a timer stands still while the
            // computer sleeps, so look at the clock in between.
            return pause.min(Duration::from_secs(30));
        }
        // A person who has just answered the card on the other computer looks
        // here for what happens next.
        let card_is_open = self.confirm_by_ms.is_some() && !self.authorized;
        if card_is_open || now_ms().saturating_sub(self.started_ms) < FAST_MS {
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

pub(super) async fn start(state: &Arc<EngramState>, params: Value) -> Answer {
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
    let key = params["requestKey"].as_str().ok_or_else(invalid)?;
    let admit = || async {
        let binding = RequestKey::parse(JOIN, &mut params.clone())?;
        let (key, named) = (key.to_owned(), named.clone());
        let _admission = state.backup_setup.admission.lock().await;
        jobs::blocking(state, move |state| start_locked(state, binding, key, named)).await?
    };
    let refusal = match admit().await {
        Err(refusal) if refusal.code == COMPUTER_AWAY => refusal,
        answer => return answer,
    };
    if !state.backup_setup.snapshot().state.needs_other_computer() {
        return Err(refusal);
    }
    // The page's list can be missing or old, for example right after another
    // attempt ended. Look before saying that no computer is ready.
    let modules = LiveModules::new(state);
    let Ok(Some(computers)) = tokio::time::timeout(LOOK_LIMIT, discover(&modules)).await else {
        return Err(refusal);
    };
    state.backup_setup.finish_computers_read(Some(computers));
    admit().await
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
    if !state.backup_setup.joining() {
        // Learn here, too, how this computer got out of the backup.
        let _ = calls::overview_setup(state);
    }
    let current = state.backup_setup.snapshot();
    let pending = binding.pending(&scope)?.is_some();
    if pending && state.backup_setup.joining() && current.request_key.as_deref() == Some(&key) {
        return Ok(calls::reply(current));
    }
    let stage = if pending {
        crate::management::started::Stage::Uncertain
    } else {
        crate::management::started::Stage::Before
    };
    if state.backup_setup.busy() {
        return Err(calls::with_setup(
            "already_running",
            "Backup setup is already running",
            current,
        )
        .at(stage));
    }
    let mode = calls::enrollment(state).map_err(|refusal| refusal.at(stage))?;
    let way_back = calls::way_back(state);
    match mode {
        calls::Mode::Cloud if way_back.is_none() => return Ok(calls::reply(Setup::new(State::On))),
        calls::Mode::Cloud => (),
        calls::Mode::Local => {
            return Err(Refusal::new(
                "local_only_enrollment",
                "This computer already holds backup keys",
            )
            .at(stage))
        }
        calls::Mode::Off => (),
    }
    if !(current.state.needs_other_computer() || current.state == State::Off && named.is_some()) {
        let code = if named.is_none() && current.state == State::Off && !current.checking {
            COMPUTER_AWAY
        } else {
            "not_ready"
        };
        return Err(calls::with_setup(
            code,
            "Backup join is not available from this setup state",
            current,
        )
        .at(stage));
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
                COMPUTER_AWAY,
                "None of your paired computers is ready to share its backup",
                current.clone(),
            )
            .at(stage)
        })?;
    if way_back.is_some() {
        forget_unused_entry(state, &scope).map_err(Refusal::uncertain)?;
    }
    // Returning this computer to its backup account can discard a pending
    // enrollment before the join starts.
    let stage = if way_back.is_some() {
        crate::management::started::Stage::Uncertain
    } else {
        stage
    };
    let _guard = crate::keystore::ceremony::try_lock().ok_or_else(|| {
        Refusal::new("busy", "Recovery or enrollment is running on this computer").at(stage)
    })?;
    if calls::enrollment(state).map_err(|refusal| refusal.at(stage))? != mode {
        return Err(
            Refusal::new("busy", "Enrollment changed while backup join was starting").at(stage),
        );
    }
    require_nothing_pending(state, &scope, None).map_err(|refusal| refusal.at(stage))?;
    let attempt = Attempt {
        key,
        named,
        computer,
        name: pick.map(|row| row.name.clone()),
        fingerprint: None,
        started_ms: now_ms(),
        account: None,
        request: None,
        confirm_by_ms: None,
        authorized: false,
        collecting_keys: false,
        fell_out: way_back.map(|setup| setup.state),
        old_id: calls::enrolled_id(state),
        own_entry: false,
        agreed_to_lose: None,
        retry_at_ms: None,
    };
    binding.record_pending(
        &scope,
        serde_json::to_vec(&attempt)
            .map_err(|error| crate::backup_app::request_keys::storage(error).at(stage))?,
    )?;
    begin(state, &attempt, false).map_err(Refusal::uncertain)?;
    Ok(calls::reply(state.backup_setup.snapshot()))
}

/// An attempt to get an entry beside the shared one can end for a backup that was
/// made meanwhile, and leaves its request for the next yes. If this computer then
/// falls out of the backup, the shared key can't finish that request any more.
fn forget_unused_entry(state: &EngramState, scope: &Scope) -> Result<(), Refusal> {
    let store = &scope.store;
    let request = store.pending_enrollment().map_err(crate::store_error)?;
    let Some(account) = request
        .map(|request| request.account_id)
        .filter(|account| Some(*account) == calls::enrolled_account(state))
    else {
        return Ok(());
    };
    let joining = store
        .pending_backup_join_request(scope.account)
        .map_err(crate::store_error)?;
    if joining.is_none() {
        state.cancel_join_ceremony(account)?;
    }
    Ok(())
}

/// `going_on` is the account in which this computer may already have begun a new
/// entry that the caller goes on with.
pub(super) fn require_nothing_pending(
    state: &EngramState,
    scope: &Scope,
    going_on: Option<[u8; 16]>,
) -> Result<(), Refusal> {
    let gone = state.setup_of_a_gone_account().map(|old| old.account_id);
    if ceremony_pending(&scope.store, gone, going_on).map_err(crate::store_error)?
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
    Ok(())
}

fn begin(state: &Arc<EngramState>, attempt: &Attempt, recovering: bool) -> Result<(), Refusal> {
    let token = state
        .backup_setup
        .begin_join(&attempt.key, recovering)
        .map_err(|setup| {
            calls::with_setup("already_running", "Backup setup is already running", setup)
        })?;
    go_on(state, attempt, token);
    Ok(())
}

/// Carry on with a recorded attempt in the background.
pub(super) fn go_on(state: &Arc<EngramState>, attempt: &Attempt, token: CancellationToken) {
    let waiting_on = attempt.pause().map(|_| ASKED_TOO_OFTEN);
    state.backup_setup.transition(attempt.progress(waiting_on));
    if attempt.collecting_keys {
        state.backup_setup.mark_uploading();
    }
    let task = tokio::spawn(run(Arc::clone(state), token));
    state.backup_setup.track(task.abort_handle());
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
            state.backup_setup.finished(stopped(state, "internal"));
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

/// Call Backup and Restore on the computer with this machine id. The pairing
/// is looked up each time, because pairing the computer again changes its
/// address and not its id.
async fn remote(
    modules: &LiveModules<'_>,
    computer: &str,
    method: &str,
    params: Value,
) -> Result<Value, Refusal> {
    let list = modules.computers().await.map_err(Refusal::from)?;
    let row = list
        .computers
        .iter()
        .find(|row| row.machine_id == computer)
        .ok_or_else(|| Refusal::new("not_paired", "This computer is no longer paired"))?;
    call_peer(modules, &row.fingerprint, method, params).await
}

/// Connected Devices names a module of another computer by the fingerprint of
/// that computer's pairing key.
pub(super) async fn call_peer(
    modules: &LiveModules<'_>,
    fingerprint: &str,
    method: &str,
    params: Value,
) -> Result<Value, Refusal> {
    let mut wire = modules
        .call_with_detail(&format!("fed:{fingerprint}:engram"), method, params)
        .await?;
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
    let eligible = discovery_candidates(list.computers)?;
    Some(
        stream::iter(eligible.map(|row| {
            classify_computer(row, |fingerprint| async move {
                call_peer(modules, &fingerprint, STATUS, json!({})).await
            })
        }))
        .buffered(8)
        .filter_map(std::future::ready)
        .collect()
        .await,
    )
}

pub(super) fn discovery_candidates(
    computers: Vec<ListedComputer>,
) -> Option<impl Iterator<Item = ListedComputer>> {
    if computers.iter().any(ListedComputer::pairing_unknown) {
        return None;
    }
    Some(computers.into_iter().filter(|row| {
        row.eligible() && engram_core::wire_hex::decode::<16>(&row.machine_id).is_some()
    }))
}

async fn classify_computer<F: std::future::Future<Output = Answer>>(
    row: ListedComputer,
    probe: impl FnOnce(String) -> F,
) -> Option<Computer> {
    let state = if row.connected == Some(false) {
        ComputerState::Away
    } else {
        match probe(row.fingerprint.clone()).await {
            Ok(reply) if reply["inBackup"] == true => ComputerState::Ready,
            Ok(reply) if reply["inBackup"] == false => return None,
            Err(error) if error.code == "fed_peer_away" => ComputerState::Away,
            _ => ComputerState::Unavailable,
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

pub(super) fn needs_approval(reason: &'static str) -> Setup {
    Setup {
        reason: Some(reason),
        ..Setup::new(State::NeedsApproval)
    }
}

/// The end of an attempt whose own record can't be read.
fn stopped(state: &EngramState, reason: &'static str) -> Setup {
    calls::way_back(state).map_or_else(
        || needs_approval(reason),
        |setup| Setup {
            reason: Some(reason),
            ..setup
        },
    )
}

fn terminal(reply: &Value) -> Option<Setup> {
    match reply["state"].as_str()? {
        "not_found" => Some(needs_approval("interrupted")),
        "withdrawn" => Some(needs_approval("cancelled")),
        "declined" => Some(needs_approval("declined")),
        "timed_out" => Some(needs_approval("timed_out")),
        "failed" => Some(needs_approval(match reply["code"].as_str() {
            Some("not_paired") => "not_paired",
            Some("update_required") => "update_required",
            Some("unavailable" | "cloud_unreachable") => "cloud_unavailable",
            _ => "internal",
        })),
        _ => None,
    }
}

struct Poll<'a> {
    state: &'a Arc<EngramState>,
    token: &'a CancellationToken,
    admission: Option<tokio::sync::MutexGuard<'a, ()>>,
}

// A reply dropped while cancellation holds admission may already carry the
// sealed transfer. Scrub it even though no caller can collect it.
pub(super) struct PeerReply(pub(super) Value);

impl Drop for PeerReply {
    fn drop(&mut self) {
        crate::backup_join::scrub_reply(&mut self.0);
    }
}

impl Poll<'_> {
    async fn call<T>(
        &mut self,
        future: impl std::future::Future<Output = T>,
    ) -> Result<T, Refusal> {
        // Wait for other providers without holding up cancellation. Reclaim
        // admission before touching the keys, journal or setup for this attempt.
        drop(self.admission.take());
        let value = tokio::select! {
            value = future => value,
            () = self.token.cancelled() => return Err(internal()),
        };
        self.admission = Some(self.state.backup_setup.admission.lock().await);
        if self.token.is_cancelled() {
            return Err(internal());
        }
        Ok(value)
    }

    async fn request(
        &mut self,
        modules: &LiveModules<'_>,
        computer: &str,
        method: &str,
        params: Value,
    ) -> Result<Result<PeerReply, Refusal>, Refusal> {
        self.call(async {
            remote(modules, computer, method, params)
                .await
                .map(PeerReply)
        })
        .await
    }
}

async fn run(state: Arc<EngramState>, token: CancellationToken) {
    let modules = LiveModules::new(&state);
    loop {
        let admission = state.backup_setup.admission.lock().await;
        if token.is_cancelled() {
            return;
        }
        let (scope, mut pending, mut attempt) = match journal(&state) {
            Ok(Some(value)) => value,
            Ok(None) => {
                state.backup_setup.finished(stopped(&state, "internal"));
                return;
            }
            Err(_) => {
                drop(admission);
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let mut poll = Poll {
            state: &state,
            token: &token,
            admission: Some(admission),
        };
        if let Ok(Some(setup)) = step(&mut poll, &modules, &scope, &mut pending, &mut attempt).await
        {
            if finish(&state, &scope, &pending, &attempt, setup.clone())
                .await
                .is_ok()
            {
                drop(poll);
                if setup.state == State::On {
                    calls::first_backup(&state).await;
                }
                return;
            }
        }
        drop(poll);
        tokio::select! {
            () = tokio::time::sleep(attempt.poll()) => (),
            () = state.backup_setup.join_wake.notified() => (),
            () = token.cancelled() => return,
        }
    }
}

async fn step(
    poll: &mut Poll<'_>,
    modules: &LiveModules<'_>,
    scope: &Scope,
    pending: &mut BackupRequestPending,
    attempt: &mut Attempt,
) -> Result<Option<Setup>, Refusal> {
    let state = poll.state;
    if attempt.authorized {
        // The new keys may still have to replace the old ones.
        let resumed = jobs::blocking(state, |state| state.resume_replacement()).await?;
        if let Err(failure) = resumed {
            state
                .backup_setup
                .transition(attempt.progress(waiting_on(&failure)));
            return Ok(None);
        }
    }
    if attempt.own_entry {
        return super::own_entry::step(state, attempt).await;
    }
    if attempt.authorized
        && scope
            .store
            .pending_enrollment()
            .map_err(crate::store_error)?
            .is_none()
    {
        let read = jobs::blocking(state, |state| {
            state.enrollment_checked().map(|keys| {
                keys.map(|keys| (keys.account_id, crate::hex16(&keys.device_pseudonym)))
            })
        })
        .await?;
        let installed = match read {
            Ok(installed) => installed,
            // The vault was emptied again before it had the new keys.
            Err((code, _)) if code == "keys_missing" && calls::way_back(state).is_some() => {
                return Ok(Some(needs_approval("interrupted")))
            }
            Err(failure) => {
                state
                    .backup_setup
                    .transition(attempt.progress(waiting_on(&failure)));
                return Ok(None);
            }
        };
        let joined = installed.is_some_and(|(account, id)| {
            Some(account) == attempt.account && Some(id) != attempt.old_id
        });
        return Ok(Some(if joined {
            Setup::new(State::On)
        } else {
            needs_approval("internal")
        }));
    }

    let first_call = attempt.confirm_by_ms.is_none() && !attempt.authorized;
    let result = if first_call && attempt.expired() {
        let Some(request) = &attempt.request else {
            return Ok(Some(needs_approval("timed_out")));
        };
        // A request sent before the outage may already have an answer. Do not
        // create a fresh approval card now just because its filing reply was lost.
        poll.request(
            modules,
            &attempt.computer,
            STATUS,
            json!({"request":request}),
        )
        .await?
    } else if first_call {
        if attempt.pause().is_some() {
            return Ok(keep_waiting(state, attempt, Some(ASKED_TOO_OFTEN)));
        }
        if let Some(file) = state
            .keystore
            .as_ref()
            .filter(|_| attempt.account.is_none())
        {
            if !flow::folder_takes_keys(file).await {
                return Ok(Some(needs_approval("internal")));
            }
            // A vault that doesn't answer is waited for when the request is made.
            // That also checks what a computer that fell out has to keep.
            if attempt.fell_out.is_none() {
                if let Err(KeystoreError::KeysUnreadable(_)) = flow::can_keep_keys(file).await {
                    return Ok(Some(needs_approval(OLD_KEYS_UNREADABLE)));
                }
            }
        }
        let computer = match poll.call(modules.computers()).await? {
            Ok(list) => list
                .computers
                .into_iter()
                .find(|row| row.machine_id == attempt.computer),
            Err(_) => return Ok(keep_waiting(state, attempt, None)),
        };
        let Some(computer) = computer else {
            return Ok(Some(needs_approval("not_paired")));
        };
        if computer.pairing_unknown() {
            return Ok(keep_waiting(state, attempt, None));
        }
        if let Err((code, _)) = computer.require_pairing() {
            return Ok(if code == "not_paired" {
                Some(needs_approval("not_paired"))
            } else {
                keep_waiting(state, attempt, None)
            });
        }
        let fingerprint =
            valid_fingerprint(&computer.fingerprint).then(|| computer.fingerprint.clone());
        if attempt.name.is_none() || attempt.fingerprint != fingerprint {
            attempt.name.get_or_insert_with(|| computer.display_name());
            attempt.fingerprint = fingerprint;
            advance(scope, pending, attempt)?;
        }
        if attempt.account.is_none() {
            let token = poll
                .call(vault::account_token(
                    &state.connection_file_path,
                    vault::Audience::Read,
                    state.process_started_at,
                    poll.token,
                ))
                .await?;
            match token {
                Ok(token) => {
                    if !state.accepts_setup_account(token.account_id) {
                        return Ok(Some(Setup::new(State::NeedsAccount)));
                    }
                    if attempt.fell_out.is_some()
                        && calls::enrolled_account(state) != Some(token.account_id)
                    {
                        // Signed in to another account than the one whose
                        // backups this computer had.
                        return Ok(Some(needs_approval("internal")));
                    }
                    attempt.account = Some(token.account_id);
                    advance(scope, pending, attempt)?;
                }
                Err(vault::Error::Registering) if !attempt.expired() => return Ok(None),
                Err(vault::Error::ConnectUnavailable | vault::Error::Unavailable)
                    if !attempt.expired() =>
                {
                    return Ok(keep_waiting(state, attempt, Some(VAULT_UNAVAILABLE)))
                }
                Err(error) => {
                    let setup = flow::vault_failure(error);
                    return Ok(Some(needs_approval(match setup.reason {
                        Some("update_required") => "update_required",
                        Some("internal") => "internal",
                        _ => "vault_unavailable",
                    })));
                }
            }
        }
        let account = attempt.account;
        if let Err(failure) =
            jobs::blocking(state, move |state| state.make_room_for_a_join(account)).await?
        {
            return Ok(match failure.0.as_str() {
                ACCOUNT_EXISTS => Some(needs_approval("interrupted")),
                SETUP_ACCOUNT_CHANGED => Some(Setup::new(State::NeedsAccount)),
                OLD_KEYS_UNREADABLE => Some(needs_approval(OLD_KEYS_UNREADABLE)),
                _ => keep_waiting(state, attempt, waiting_on(&failure)),
            });
        }
        let account = attempt
            .account
            .expect("account was obtained before making the request");
        let request = jobs::blocking(state, move |state| {
            if calls::enrollment(state).ok() == Some(calls::Mode::Cloud)
                && state.fell_out().is_none()
            {
                // After a restart, only the cloud knows about the removal.
                state.check_membership();
            }
            state.enroll_join_request(&json!({"accountId": crate::hex16(&account)}))
        })
        .await?;
        let wire = match request {
            Ok(wire) => wire,
            Err((code, _))
                if matches!(code.as_str(), "invalid_request" | "enrollment_pending")
                    || code == "already_enrolled" && attempt.fell_out.is_none() =>
            {
                return Ok(Some(needs_approval("internal")));
            }
            Err((code, _)) if code == OLD_KEYS_UNREADABLE => {
                return Ok(Some(needs_approval(OLD_KEYS_UNREADABLE)));
            }
            Err(failure) => return Ok(keep_waiting(state, attempt, waiting_on(&failure))),
        };
        let request = wire["requestDigest"].as_str().ok_or_else(internal)?;
        if attempt.request.as_deref() != Some(request) {
            if attempt.request.is_some() {
                return Ok(Some(needs_approval("internal")));
            }
            attempt.request = Some(request.into());
            // Save the request id before the first call can reach the other computer.
            advance(scope, pending, attempt)?;
        }
        poll.request(
            modules,
            &attempt.computer,
            REQUEST,
            json!({"request":request, "requestBlob":wire["requestBlob"]}),
        )
        .await?
    } else {
        poll.request(
            modules,
            &attempt.computer,
            STATUS,
            json!({"request":attempt.request}),
        )
        .await?
    };

    let mut received = match result {
        Ok(reply) => reply,
        Err(error) if first_call && error.code == "too_many_requests" => {
            if !attempt.put_off(error.detail[RETRY_AFTER_MS].as_u64()) {
                return Ok(Some(needs_approval("timed_out")));
            }
            advance(scope, pending, attempt)?;
            return Ok(keep_waiting(state, attempt, Some(ASKED_TOO_OFTEN)));
        }
        Err(error) if attempt.request.is_some() => {
            // A transport or routing refusal doesn't tell us what happened to
            // the request. The answer may already be waiting on the computer.
            return Ok(keep_waiting(
                state,
                attempt,
                (error.code == "fed_peer_away").then_some(COMPUTER_AWAY),
            ));
        }
        Err(error) => {
            return Ok(match error.code.as_str() {
                "not_paired" | "caller_forbidden" => Some(needs_approval("not_paired")),
                "not_enrolled" => Some(needs_approval("interrupted")),
                "update_required" => Some(needs_approval("update_required")),
                "account_mismatch" | "invalid_request" => Some(needs_approval("internal")),
                code => keep_waiting(
                    state,
                    attempt,
                    (code == "fed_peer_away").then_some(COMPUTER_AWAY),
                ),
            })
        }
    };
    let reply = &mut received.0;
    if let Some(setup) = terminal(reply) {
        return Ok(Some(setup));
    }
    match reply["state"].as_str() {
        Some("waiting_for_person") if !attempt.authorized => {
            attempt.confirm_by_ms = Some(reply["expiresAtMs"].as_u64().ok_or_else(internal)?);
            attempt.retry_at_ms = None;
            advance(scope, pending, attempt)?;
            state.backup_setup.transition(attempt.progress(None));
            Ok(None)
        }
        Some("approved") => {
            if !attempt.authorized {
                attempt.authorized = true;
                advance(scope, pending, attempt)?;
                state.backup_setup.transition(attempt.progress(None));
            }
            if !reply["challengeBlob"].is_string() || !reply["approveBlob"].is_string() {
                return Ok(None);
            }
            if !attempt.collecting_keys {
                // After a restart, the install may still need the one-time
                // keys. Record that cancellation can no longer erase them.
                attempt.collecting_keys = true;
                advance(scope, pending, attempt)?;
            }
            let (challenge, approve) = (reply["challengeBlob"].take(), reply["approveBlob"].take());
            let blobs = Value::Object(serde_json::Map::from_iter([
                ("challengeBlob".into(), challenge),
                ("approveBlob".into(), approve),
            ]));
            state.backup_setup.mark_uploading();
            install_keys(state, attempt, blobs).await
        }
        _ => Ok(keep_waiting(state, attempt, None)),
    }
}

fn internal() -> Refusal {
    Refusal::new("internal", "Backup join could not read its saved request")
}

/// Try again later, until the attempt's time is up. `COMPUTER_AWAY` only when
/// Connected Devices says that the other computer isn't there: a slow or
/// unclear answer must not send the person to a computer that is on.
fn keep_waiting(
    state: &EngramState,
    attempt: &Attempt,
    waiting_on: Option<&'static str>,
) -> Option<Setup> {
    if attempt.reply_wait_expired() {
        return Some(needs_approval("timed_out"));
    }
    state.backup_setup.transition(attempt.progress(waiting_on));
    None
}

/// What a failed step of this computer waits for, if a person can help with it:
/// its vault, for example because it is locked, or its proxy or
/// clock.
pub(super) fn waiting_on((code, detail): &(String, String)) -> Option<&'static str> {
    if code == "keys_unavailable" {
        return Some(VAULT_UNAVAILABLE);
    }
    local_fault_behind(code, detail).map(LocalFault::code)
}

/// Install the keys from the other computer's answer. `None` means to try
/// again: the other computer keeps the answer for a week.
async fn install_keys(
    state: &Arc<EngramState>,
    attempt: &Attempt,
    mut blobs: Value,
) -> Result<Option<Setup>, Refusal> {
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
        // The history in the answer doesn't continue the one that this computer
        // knows, or still has it on the list. Nothing here has changed.
        Err((code, _)) if code == HISTORY_MISMATCH => Ok(Some(needs_approval(COMPUTERS_DISAGREE))),
        // The answer has other backup keys, and the vault can't keep the old ones.
        Err((code, _)) if code == OLD_KEYS_UNREADABLE => {
            Ok(Some(needs_approval(OLD_KEYS_UNREADABLE)))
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
            Ok(Some(needs_approval("internal")))
        }
        Err(failure) => {
            state
                .backup_setup
                .transition(attempt.progress(waiting_on(&failure)));
            Ok(None)
        }
    }
}

async fn withdrawal_started(
    modules: &LiveModules<'_>,
    computer: &str,
    request: &str,
) -> Result<bool, Refusal> {
    let mut reply = tokio::time::timeout(
        Duration::from_secs(10),
        remote(
            modules,
            computer,
            REQUEST,
            json!({"request":request, "withdraw":true}),
        ),
    )
    .await
    .map_err(|_| Refusal::new("unavailable", "The other computer did not answer"))??;
    crate::backup_join::scrub_reply(&mut reply);
    Ok(reply["state"] == "approved")
}

fn retry_withdrawal(state: &Arc<EngramState>, computer: String, request: String, end: u64) {
    let cloned = Arc::clone(state);
    let task = tokio::spawn(async move {
        // The local keys are already erased. This retry only takes the card
        // off the other computer; it never keeps a new attempt from starting.
        let modules = LiveModules::new(&cloned);
        while now_ms() < end {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if withdrawal_started(&modules, &computer, &request)
                .await
                .is_ok()
            {
                break;
            }
        }
    });
    state.backup_setup.track(task.abort_handle());
}

async fn finish(
    state: &Arc<EngramState>,
    scope: &Scope,
    pending: &BackupRequestPending,
    attempt: &Attempt,
    mut setup: Setup,
) -> Result<Setup, Refusal> {
    if setup.state != State::On {
        // The new entry may be in the account's history by now, and only this
        // request has its key. The person's next yes goes on with it.
        let goes_on = setup.reason == Some(BACKUP_ADDED);
        if let Some(account) = attempt.account.filter(|_| !goes_on) {
            jobs::blocking(state, move |state| state.cancel_join_ceremony(account)).await??;
        }
        setup.first_computer = state.backup_setup.snapshot().first_computer;
        setup = attempt.ended(setup, state);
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

pub(super) fn cancel_installing(state: &EngramState, key: Option<&str>) -> Answer {
    let setup = state.backup_setup.snapshot();
    if key.is_some() && key != setup.request_key.as_deref() {
        return Ok(calls::reply(setup));
    }
    Err(calls::with_setup(
        "too_late",
        "This computer has already started joining the backup",
        setup,
    ))
}

pub(super) async fn cancel(state: &Arc<EngramState>, key: Option<&str>) -> Answer {
    if state.backup_setup.join_installing() {
        return cancel_installing(state, key);
    }
    let (scope, mut pending, mut attempt) = journal(state)?.ok_or_else(internal)?;
    if key.is_some_and(|key| key != attempt.key) {
        return Ok(calls::reply(state.backup_setup.snapshot()));
    }
    let mut retry = false;
    if let Some(request) = &attempt.request {
        match withdrawal_started(&LiveModules::new(state), &attempt.computer, request).await {
            Ok(true) => {
                attempt.authorized = true;
                advance(&scope, &mut pending, &attempt)?;
                state.backup_setup.transition(attempt.progress(None));
                state.backup_setup.join_wake.notify_one();
                return cancel_installing(state, key);
            }
            Ok(false) => (),
            Err(_) => retry = true,
        }
    }
    let setup = finish(
        state,
        &scope,
        &pending,
        &attempt,
        needs_approval("cancelled"),
    )
    .await?;
    if retry {
        let end = attempt
            .confirm_by_ms
            .unwrap_or_else(now_ms)
            .saturating_add(DAY_MS);
        if let Some(request) = attempt.request {
            retry_withdrawal(state, attempt.computer, request, end);
        }
    }
    Ok(calls::reply(setup))
}

#[cfg(test)]
mod account_changed_tests;
#[cfg(test)]
mod account_gone_tests;
#[cfg(test)]
mod samples;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod way_back_tests;
