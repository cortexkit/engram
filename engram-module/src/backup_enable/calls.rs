use std::{num::NonZeroU64, sync::Arc, time::Duration};

use engram_store::BackupRequestUpdate;
use serde_json::{json, Value};

use crate::{
    backup_app::{
        jobs, now_ms,
        request_keys::{Answer, Refusal, RequestKey, Scope},
    },
    enrollment::account_gone::ceremony_pending,
    EngramState,
};

use super::{
    coordinator::{Setup, State, WaitingBackups},
    flow,
    vault::AskedOver,
    SetupCoordinator,
};

pub(crate) const ENABLE: &str = "engram.backup_enable";
pub(crate) const CANCEL: &str = "engram.backup_enable_cancel";
const MIN_QUOTA: u64 = 1_000_000_000;
const MAX_QUOTA: u64 = 50_000_000_000;

fn key(value: &Value) -> Result<&str, Refusal> {
    value
        .as_str()
        .filter(|key| (1..=128).contains(&key.chars().count()))
        .ok_or_else(|| Refusal::new("invalid_request", "requestKey must be 1–128 characters"))
}

fn enable_params(params: &Value) -> Result<(&str, u64), Refusal> {
    let quota = params["quotaBytes"]
        .as_u64()
        .filter(|quota| (MIN_QUOTA..=MAX_QUOTA).contains(quota))
        .ok_or_else(|| {
            Refusal::new(
                "invalid_request",
                "quotaBytes must be from 1000000000 to 50000000000",
            )
        })?;
    if params.as_object().is_none_or(|obj| obj.len() != 2) {
        return Err(Refusal::new(
            "invalid_request",
            "backup enable needs requestKey and quotaBytes",
        ));
    }
    Ok((key(&params["requestKey"])?, quota))
}

fn cancel_params(params: &Value) -> Result<Option<&str>, Refusal> {
    let obj = params
        .as_object()
        .filter(|obj| obj.keys().all(|key| key == "requestKey"))
        .ok_or_else(|| {
            Refusal::new(
                "invalid_request",
                "backup enable cancel takes only an optional requestKey",
            )
        })?;
    obj.get("requestKey").map(key).transpose()
}

pub(super) fn reply(setup: Setup) -> Value {
    json!({"setup": setup})
}

pub(super) fn with_setup(code: &str, message: &str, setup: Setup) -> Refusal {
    Refusal::with_detail(code, json!({"message": message, "setup": setup}))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Off,
    Local,
    Cloud,
}

pub(super) fn enrollment(state: &EngramState) -> Result<Mode, Refusal> {
    if let Some(kf) = &state.keystore {
        // Without its old enrollment and not yet with the new one, the computer
        // looks like one that never had backup. Nothing may set it up anew.
        kf.require_no_replacement()
            .map_err(crate::keystore::ceremony_failure)?;
    }
    Ok(
        match state
            .reporting_enrollment(false)
            .map_err(|detail| Refusal::new("internal", detail))?
        {
            // What is left of a setup whose account is gone makes room for the
            // next one.
            Some(ks) if state.account_is_gone(&ks.state) => Mode::Off,
            Some(ks) if ks.state.cloud_account || ks.state.cloud_quota_bytes.is_some() => {
                Mode::Cloud
            }
            Some(_) => Mode::Local,
            None => Mode::Off,
        },
    )
}

pub(crate) fn setup_scope(file: &crate::keystore::KeystoreFile) -> Option<[u8; 16]> {
    let machine = file.machine.as_ref()?;
    // Setup replay belongs to the computer, including before sign-in.
    let scope = blake3::derive_key(
        "engram/backup-enable/request-keys/v1",
        machine.as_str().as_bytes(),
    );
    Some(scope[..16].try_into().unwrap())
}

pub(super) fn ledger(state: &EngramState) -> Result<Scope, Refusal> {
    let account = state
        .keystore
        .as_ref()
        .and_then(setup_scope)
        .ok_or_else(|| Refusal::new("internal", "This computer's identity is not available"))?;
    let store = state
        .store
        .clone()
        .ok_or_else(|| Refusal::new("no_storage", "No managed storage"))?;
    Ok(Scope { store, account })
}

fn enrolled_state(state: &EngramState) -> Option<crate::keystore::ReportedEnrollment> {
    state.reporting_enrollment(false).ok().flatten()
}

pub(super) fn enrolled_account(state: &EngramState) -> Option<[u8; 16]> {
    enrolled_state(state).map(|enrolled| enrolled.state.account_id)
}

pub(super) fn enrolled_id(state: &EngramState) -> Option<String> {
    enrolled_state(state).map(|enrolled| crate::hex16(&enrolled.state.device_pseudonym))
}

/// How this computer got out of the backup, as the setup page shows it.
pub(super) fn way_back(state: &EngramState) -> Option<Setup> {
    let enrolled = enrolled_state(state)?;
    way_back_from(state, &enrolled.state)
}

fn way_back_from(state: &EngramState, enrolled: &crate::keystore::PersistedState) -> Option<Setup> {
    use crate::enrollment::replace::FellOut;
    let setup = match state.fell_out_of(enrolled)? {
        FellOut::Removed => Setup::new(State::Removed),
        FellOut::KeysLost { alone } => Setup {
            alone,
            ..Setup::new(State::KeysLost)
        },
        FellOut::Copied => Setup::new(State::Copied),
    };
    Some(Setup {
        waiting_backups: waiting_backups(state),
        ..setup
    })
}

/// The backups that getting back in deletes. The page only gives a hint, so a
/// store that can't be read counts as one without any.
pub(super) fn waiting_backups(state: &EngramState) -> Option<Box<WaitingBackups>> {
    let waiting = state.store.as_ref()?.list_unpublished_generations().ok()?;
    let newest = waiting.iter().map(|backup| backup.created_at).max()?;
    Some(Box::new(WaitingBackups {
        count: waiting.len(),
        newest_at_ms: newest.saturating_mul(1_000),
    }))
}

/// The setup of a computer that is enrolled for cloud backup.
pub(super) fn enrolled_setup(state: &EngramState) -> Setup {
    if state.backup_account_problem()
        == Some(crate::enrollment::account_change::Problem::NotConfirmed)
    {
        return Setup::new(State::On);
    }
    let enrolled = enrolled_state(state);
    let way_back = enrolled
        .as_ref()
        .and_then(|enrolled| way_back_from(state, &enrolled.state));
    let confirmed_active = enrolled
        .is_some_and(|enrolled| state.membership.is_active(enrolled.state.device_pseudonym));
    state.backup_setup.show_way_back(way_back, confirmed_active);
    let setup = state.backup_setup.snapshot();
    if setup.state.is_way_back() {
        setup
    } else {
        Setup::new(State::On)
    }
}

fn binding(request_key: &str, quota: u64) -> Result<RequestKey, Refusal> {
    RequestKey::parse(
        ENABLE,
        &mut json!({"requestKey":request_key,"quotaBytes":quota}),
    )
}

fn binding_error(error: Refusal) -> Refusal {
    if error.code == "request_key_reused" {
        Refusal::new(
            "invalid_request",
            "requestKey was already used with a different quotaBytes",
        )
    } else {
        error
    }
}

pub(crate) async fn handle(
    state: &Arc<EngramState>,
    method: &str,
    params: Value,
    asked_over: Option<AskedOver>,
) -> Answer {
    if method == super::join::JOIN {
        return super::join::start(state, params).await;
    }
    if method == CANCEL {
        let key = cancel_params(&params)?.map(str::to_owned);
        if state.backup_setup.join_installing() {
            return super::join::cancel_installing(state, key.as_deref());
        }
        let _admission = state.backup_setup.admission.lock().await;
        if let Some(mut setup) = state.backup_setup.cancel_question(key.as_deref()) {
            if setup.state.is_way_back() {
                setup.waiting_backups = waiting_backups(state);
            }
            return Ok(reply(setup));
        }
        if state.backup_setup.joining() {
            return super::join::cancel(state, key.as_deref()).await;
        }
        return jobs::blocking(state, move |state| {
            if enrollment(state)? == Mode::Cloud {
                return Ok(reply(enrolled_setup(state)));
            }
            state
                .backup_setup
                .cancel(key.as_deref())
                .map(|setup| {
                    reply(if setup.state == State::On {
                        Setup::new(State::Off)
                    } else {
                        setup
                    })
                })
                .map_err(|setup| {
                    with_setup("too_late", "The first upload has already started", setup)
                })
        })
        .await?;
    }
    let (key, quota) = enable_params(&params)?;
    let key = key.to_owned();
    // Admission and binding are serialized separately from the overview, so
    // persisting a replay record never holds the lock used by a read or watch.
    let _admission = state.backup_setup.admission.lock().await;
    jobs::blocking(state, move |state| start(state, key, quota, asked_over)).await?
}

fn start(
    state: &Arc<EngramState>,
    key: String,
    quota: u64,
    asked_over: Option<AskedOver>,
) -> Answer {
    match enrollment(state)? {
        Mode::Cloud => return Ok(reply(enrolled_setup(state))),
        Mode::Local => {
            return Err(Refusal::new(
                "local_only_enrollment",
                "This computer has a local-only enrollment",
            ))
        }
        Mode::Off => {}
    }
    let scope = ledger(state)?;
    let binding = binding(&key, quota)?;
    if state.backup_setup.blocked() {
        return Ok(reply(state.backup_setup.snapshot()));
    }
    if let Some(answer) = binding.replay(&scope).map_err(binding_error)? {
        return answer;
    }
    let recorded = binding.pending(&scope).map_err(binding_error)?;
    if state.backup_setup.busy() {
        let current = state.backup_setup.snapshot();
        if current.request_key.as_deref() == Some(&key) {
            if current.quota_bytes.map(NonZeroU64::get) != Some(quota) {
                return Err(Refusal::new(
                    "invalid_request",
                    "requestKey was already used with a different quotaBytes",
                ));
            }
            return Ok(reply(current));
        }
        let refusal = with_setup(
            "already_running",
            "Backup setup is already running",
            current,
        );
        return Err(if recorded.is_some() {
            refusal.uncertain()
        } else {
            refusal.before()
        });
    }
    if let Some(recorded) = recorded {
        let setup = Setup::stopped("interrupted").request(&key, quota);
        let answer: Answer = Ok(reply(setup.clone()));
        let wire = serde_json::to_vec(&answer).expect("setup reply serializes");
        binding.advance_pending(&scope, &recorded, BackupRequestUpdate::Answer(&wire))?;
        state.backup_setup.finished(setup);
        return answer;
    }
    let _guard = crate::keystore::ceremony::try_lock().ok_or_else(|| {
        Refusal::new("busy", "Recovery or enrollment is running on this computer").before()
    })?;
    let gone = state.setup_of_a_gone_account().map(|old| old.account_id);
    if ceremony_pending(&scope.store, gone, None)
        .map_err(|error| Refusal::from(crate::store_error(error)).before())?
    {
        return Err(
            Refusal::new("busy", "Recovery or enrollment is pending on this computer").before(),
        );
    }
    binding.record_pending(&scope, Vec::new())?;
    let cancel = state.backup_setup.begin(&key, quota).map_err(|setup| {
        with_setup("already_running", "Backup setup is already running", setup).uncertain()
    })?;
    let initial = state.backup_setup.snapshot();
    let task_state = Arc::clone(state);
    let task = tokio::spawn(async move {
        let outcome = flow::attempt(Arc::clone(&task_state), key, quota, asked_over, cancel).await;
        finish(&task_state, outcome).await;
    });
    state.backup_setup.track(task.abort_handle());
    Ok(reply(initial))
}

/// The setup of a computer without an enrollment. One that is just getting back
/// in has none, either, until its new keys are in the vault.
pub(crate) fn off_setup(state: &EngramState) -> Setup {
    if !state.backup_setup.busy()
        && state.backup_account_changed()
            == Some(crate::enrollment::account_change::MovedTo::NoAccount)
    {
        return Setup::new(State::NeedsAccount);
    }
    let getting_back = !state.backup_setup.joining()
        && state
            .keystore
            .as_ref()
            .is_some_and(|kf| kf.replacement_pending().unwrap_or(false));
    if getting_back {
        Setup {
            reason: Some(super::join::VAULT_UNAVAILABLE),
            ..Setup::new(State::SettingUp)
        }
    } else {
        state.backup_setup.off_snapshot()
    }
}

pub(crate) fn overview_setup(state: &EngramState) -> Option<Setup> {
    if state.backup_setup.joining() {
        return Some(state.backup_setup.snapshot());
    }
    match enrollment(state) {
        Ok(Mode::Cloud) => Some(enrolled_setup(state)),
        Ok(Mode::Local) => None,
        _ => {
            if state.setup_of_a_gone_account().is_some() {
                state.backup_setup.leave_enrollment();
            }
            Some(off_setup(state))
        }
    }
}

pub(crate) fn show_invitation(state: &EngramState, overview: &mut Value) {
    if !matches!(enrollment(state), Ok(Mode::Off)) {
        state.backup_setup.forget_invitation();
        return;
    }
    if state.backup_setup.joining() {
        return;
    }
    let Some(setup) = overview.get_mut("setup").and_then(Value::as_object_mut) else {
        return;
    };
    if matches!(
        setup.get("state").and_then(Value::as_str),
        Some("on" | "removed" | "keys_lost" | "copied" | "needs_approval")
    ) || setup.get("reason").and_then(Value::as_str) == Some("old_backup_cleanup")
    {
        return;
    }
    if state.recovery_request_refusal().is_some() {
        state.backup_setup.forget_invitation();
    }
    if let Some(invitation) = state.backup_setup.invitation() {
        if setup.get("state").and_then(Value::as_str) == Some("needs_credit")
            && invitation != "invited"
        {
            return;
        }
        setup.insert("invitation".into(), json!(invitation));
    }
}

pub(crate) fn observe(state: &Arc<EngramState>) {
    // This also finds out whether the computer needs a way back.
    let _ = overview_setup(state);
    if state.recovery_request_refusal().is_none() && matches!(enrollment(state), Ok(Mode::Off)) {
        if let Some(read_id) = state.backup_setup.start_read() {
            state.backup_activity.notify();
            let task = tokio::spawn(flow::early_read(Arc::clone(state), read_id));
            state.backup_setup.track(task.abort_handle());
        }
    } else {
        state.backup_setup.forget_invitation();
    }
    super::join::observe_computers(state);
}

pub(crate) fn start_recovery(state: &Arc<EngramState>) -> tokio::task::JoinHandle<()> {
    state.backup_setup.recover(None);
    let state = Arc::clone(state);
    tokio::spawn(async move {
        if let Some(outcome) = flow::reconcile(&state).await {
            finish(&state, outcome).await;
        } else if !state.backup_setup.blocked() && !super::join::resume(&state) {
            state
                .backup_setup
                .finished(overview_setup(&state).unwrap_or_else(|| Setup::new(State::Off)));
        }
    })
}

async fn finish(state: &Arc<EngramState>, mut outcome: flow::Outcome) {
    if outcome.setup.state != State::On && outcome.setup.offer.is_none() {
        outcome.setup.offer = state.backup_setup.snapshot().offer;
    }
    let key_quota = outcome
        .setup
        .request_key
        .clone()
        .zip(outcome.setup.quota_bytes.map(NonZeroU64::get))
        .or_else(|| {
            outcome
                .pending
                .as_ref()
                .map(|pending| (pending.request_key.as_str().into(), pending.quota_bytes))
        });
    if let Some((key, quota)) = key_quota {
        loop {
            let key = key.clone();
            let setup = outcome.setup.clone();
            let recorded =
                jobs::blocking(state, move |state| persist(state, &key, quota, setup)).await;
            if matches!(recorded, Ok(Ok(()))) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    if let Some(pending) = outcome.pending.take() {
        if let Some(file) = &state.keystore {
            if flow::erase(file, pending).await.is_err() {
                flow::block(state);
                return;
            }
        }
    }
    if state.backup_setup.blocked() {
        return;
    }
    let on = outcome.setup.state == State::On;
    state.backup_setup.finished(outcome.setup);
    if on {
        // The person's other computers list this one by its name.
        crate::enrollment::device_name::publish_in_background(state);
        first_backup(state).await;
    }
}

/// Back up at once, now that this computer can. A computer that got back in keeps
/// its pause, and then the schedule makes that backup when the pause ends.
pub(super) async fn first_backup(state: &Arc<EngramState>) {
    loop {
        let run = jobs::backup(state, |state| {
            if let Some((store, account)) = state.store.as_ref().zip(enrolled_account(state)) {
                crate::backup_app::pause::admit_scheduled(store, account, now_ms())?;
            }
            state.backup_run_management(&json!({}))
        })
        .await;
        if !matches!(run, Ok(Err((code, _))) if code == "busy") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn persist(state: &EngramState, key: &str, quota: u64, setup: Setup) -> Result<(), Refusal> {
    let scope = ledger(state)?;
    let binding = binding(key, quota)?;
    if binding.replay(&scope)?.is_some() {
        return Ok(());
    }
    let recorded = match binding.pending(&scope)? {
        Some(recorded) => recorded,
        None => binding.record_pending(&scope, Vec::new())?,
    };
    let answer: Answer = Ok(reply(setup));
    let wire = serde_json::to_vec(&answer).expect("setup reply serializes");
    binding.advance_pending(&scope, &recorded, BackupRequestUpdate::Answer(&wire))
}

impl SetupCoordinator {
    pub(crate) fn stop(&self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_restart_between_acceptance_and_journaling_replays_interrupted() {
        let (path, mut state) = crate::test_support::ceremony_test_state();
        state.keystore.as_mut().unwrap().machine =
            Some("0123456789abcdef0123456789abcdef".parse().unwrap());
        let scope = ledger(&state).unwrap();
        let key = "lost-reply";
        binding(key, MIN_QUOTA)
            .unwrap()
            .record_pending(&scope, Vec::new())
            .unwrap();
        // Startup found no draft in the vault. Stored admission still prevents
        // a second confirmation when the app repeats its first call.
        let state = Arc::new(state);
        for _ in 0..2 {
            assert_eq!(
                start(&state, key.into(), MIN_QUOTA, None).unwrap(),
                json!({
                    "setup":{"state":"off","reason":"interrupted","requestKey":key,"quotaBytes":MIN_QUOTA},
                })
            );
            assert!(!state.backup_setup.busy());
        }
        assert_eq!(
            start(&state, key.into(), MAX_QUOTA, None).unwrap_err().code,
            "invalid_request"
        );
        drop(scope);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }
}
