//! Backup and Restore's side of a restore that the service already confirmed.

mod join;
mod ledger;
mod pin;
mod preparation;
pub(crate) mod reuse;
#[cfg(test)]
pub(super) mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use cortexkit_restore::run::{
    RestoreActiveReply, RestoreActiveRequest, RestoreRunReply, RestoreRunRequest, RunState,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tracing::instrument::WithSubscriber;

use crate::{EngramState, Frame, FrameType};
use ledger::{Ledger, RunRecord};

pub(crate) const ENABLED: bool = false;
const READY: &str = "engram.restore_ready";
const PREPARE: &str = "engram.restore_prepare";
const FINISH: &str = "engram.restore_finish";
pub(crate) const OPS: [&str; 3] = [READY, PREPARE, FINISH];
const POLL: Duration = Duration::from_secs(30);
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const UNKNOWN_GRACE_MS: u64 = 8 * 24 * 60 * 60 * 1_000;
pub(crate) const BACKUP_PAUSED: &str = "Backups are paused while a restore is in progress.";
pub(crate) const RESTORE_UNAVAILABLE: &str =
    "Backups wait because this computer can't tell whether a restore is finished.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub code: String,
    pub message: String,
    pub detail: Option<Value>,
}

impl Refusal {
    fn with_detail(mut self, detail: Value) -> Self {
        self.detail = Some(detail);
        self
    }

    pub(super) fn legacy(self) -> (String, String) {
        (self.code, self.message)
    }
}

type Answer<T> = Result<T, Refusal>;

#[derive(Default)]
pub(crate) struct Runtime {
    enabled: bool,
    connection: Option<Registered>,
    active: AtomicBool,
    operations: tokio::sync::Mutex<()>,
    ledger: Mutex<()>,
    opening_pin: Mutex<()>,
    pins: Mutex<BTreeMap<String, pin::OpenPin>>,
    jobs: Mutex<BTreeMap<(String, String), Arc<preparation::Job>>>,
    activity_outage_log: Mutex<Option<std::time::Instant>>,
    restore_unavailable_since: Mutex<Option<std::time::Instant>>,
    half_placed: Mutex<BTreeSet<String>>,
}

struct Registered {
    writer: mpsc::Sender<Frame>,
    version: u8,
    executor: tokio::runtime::Handle,
    activity_supported: bool,
}

impl Runtime {
    pub(crate) fn registered(
        writer: mpsc::Sender<Frame>,
        version: u8,
        subc_ops: &[String],
    ) -> Self {
        Self {
            enabled: ENABLED,
            connection: Some(Registered {
                writer,
                version,
                executor: tokio::runtime::Handle::current(),
                activity_supported: subc_ops.iter().any(|op| op == RestoreActiveRequest::OP),
            }),
            ..Self::default()
        }
    }

    pub(crate) fn handles(&self, method: &str) -> bool {
        self.enabled && OPS.contains(&method)
    }

    pub(crate) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) fn restore_unavailable_for_an_hour(&self) -> bool {
        self.restore_unavailable_since
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some_and(|since| since.elapsed() >= Duration::from_secs(60 * 60))
    }

    /// The modules named by the service's last answer.
    pub(crate) fn half_placed(&self) -> BTreeSet<String> {
        self.half_placed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ServiceError {
    Older,
    UnknownRun,
    Unavailable,
    RestoreUnavailable { blocks_update: bool },
}

async fn service<T: serde::Serialize>(
    state: &EngramState,
    request: T,
) -> Result<Value, ServiceError> {
    let registered = state
        .confirmed_restore
        .connection
        .as_ref()
        .ok_or(ServiceError::Unavailable)?;
    let body = serde_json::to_vec(&request).map_err(|_| ServiceError::Unavailable)?;
    let reply = state
        .operator
        .request(&registered.writer, registered.version, body, CALL_TIMEOUT)
        .await
        .map_err(|_| ServiceError::Unavailable)?;
    let value: Value =
        serde_json::from_slice(&reply.body).map_err(|_| ServiceError::Unavailable)?;
    if reply.header.ty == FrameType::Response {
        return Ok(value);
    }
    match value["code"].as_str() {
        Some("unknown_control_op" | "unsupported_control_frame" | "unknown_op") => {
            Err(ServiceError::Older)
        }
        Some("run_unknown") => Err(ServiceError::UnknownRun),
        Some("restore_unavailable") => Err(ServiceError::RestoreUnavailable {
            blocks_update: value["detail"]["blocks_update"].as_bool() != Some(false),
        }),
        _ => Err(ServiceError::Unavailable),
    }
}

async fn query_run(state: &EngramState, run: &str) -> Result<RestoreRunReply, ServiceError> {
    let reply = RestoreRunReply::from_value(service(state, RestoreRunRequest::new(run)).await?)
        .map_err(|_| ServiceError::Unavailable)?;
    if reply.run != run {
        return Err(ServiceError::Unavailable);
    }
    Ok(reply)
}

async fn ack(state: &EngramState, op: &str, body: Value) -> Answer<()> {
    acknowledge(state, op, body).await.map_err(service_refusal)
}

async fn acknowledge(state: &EngramState, op: &str, body: Value) -> Result<(), ServiceError> {
    let reply = service(state, body).await?;
    if reply["op"] != op {
        return Err(ServiceError::Unavailable);
    }
    Ok(())
}

pub(super) async fn backup_seen(state: &EngramState, mut report: Value) -> Answer<()> {
    const OP: &str = "restore.backup_seen";
    report["op"] = json!(OP);
    match acknowledge(state, OP, report).await {
        // An older service does not need the report to answer a preview.
        Ok(()) | Err(ServiceError::Older) => Ok(()),
        Err(error @ ServiceError::RestoreUnavailable { .. }) => Err(service_refusal(error)),
        Err(ServiceError::Unavailable | ServiceError::UnknownRun) => Err(refusal(
            "restore_service_unavailable",
            "CortexKit didn't answer. Try again.",
        )),
    }
}

fn service_refusal(error: ServiceError) -> Refusal {
    match error {
        ServiceError::Older => refusal(
            "run_unknown",
            "The service does not support confirmed restore runs.",
        ),
        ServiceError::UnknownRun => no_such_run(),
        ServiceError::Unavailable => refusal(
            "restore_service_unavailable",
            "The service could not verify the restore request.",
        ),
        ServiceError::RestoreUnavailable { .. } => {
            refusal("restore_unavailable", RESTORE_UNAVAILABLE)
        }
    }
}

fn refusal(code: &str, text: &str) -> Refusal {
    Refusal {
        code: code.into(),
        message: text.into(),
        detail: None,
    }
}

fn run_unknown() -> Refusal {
    refusal(
        "run_unknown",
        "The requested restore run is not confirmed and running.",
    )
}

fn no_such_run() -> Refusal {
    run_unknown().with_detail(json!({"reason":"no_such_run"}))
}

fn run_verification_failed(state: RunState) -> Refusal {
    if state == RunState::Running {
        run_unknown()
    } else {
        run_unknown().with_detail(json!({"reason":"not_running", "state":state}))
    }
}

fn plan_changed() -> Refusal {
    refusal(
        "plan_changed",
        "The service's restore selection or step changed.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunParams {
    restore_run: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrepareParams {
    restore_run: String,
    module: String,
    #[serde(default)]
    check_only: bool,
}

fn parse<T: serde::de::DeserializeOwned>(params: Value) -> Answer<T> {
    serde_json::from_value(params).map_err(|_| {
        refusal(
            "invalid_request",
            "The restore request has invalid parameters.",
        )
    })
}

fn valid_run(run: &str) -> bool {
    !run.is_empty()
        && run.len() <= 128
        && run
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) async fn handle(state: &Arc<EngramState>, method: &str, params: Value) -> Answer<Value> {
    if method == READY {
        // The reply's caller can go away while readiness is in flight. The
        // task owns the operation lock through enrollment, pin and the ack.
        let state = Arc::clone(state);
        return tokio::spawn(
            async move { handle_operation(&state, READY, params).await }.with_current_subscriber(),
        )
        .await
        .map_err(|_| pin::cloud_unavailable())?;
    }
    handle_operation(state, method, params).await
}

async fn handle_operation(state: &Arc<EngramState>, method: &str, params: Value) -> Answer<Value> {
    use cortexkit_restore::run::Phase;

    let (run, prepare) = if method == PREPARE {
        let p: PrepareParams = parse(params)?;
        (p.restore_run, Some((p.module, p.check_only)))
    } else {
        (parse::<RunParams>(params)?.restore_run, None)
    };
    if !valid_run(&run) {
        return Err(no_such_run());
    }
    let _operation = if prepare.as_ref().is_some_and(|(_, check_only)| *check_only) {
        None
    } else {
        Some(state.confirmed_restore.operations.lock().await)
    };
    let reply = query_run(state, &run).await.map_err(service_refusal)?;
    if method == FINISH {
        if ledger::lookup(state, &run)?.is_some_and(|record| {
            reply
                .plan_sha256
                .as_ref()
                .is_some_and(|digest| *digest != record.plan_sha256)
        }) {
            return Err(plan_changed());
        }
        if !releases_pin(reply.state) {
            remember_known(state, &run)?;
            return Err(refusal(
                "restore_not_terminal",
                "The restore can still continue.",
            ));
        }
        pin::release_existing(state, run).await?;
        return Ok(json!({"released": true}));
    }
    let (plan, step) = reply
        .verify_running(&run)
        .map_err(|_| run_verification_failed(reply.state))?;
    let digest = reply.plan_sha256.as_deref().ok_or_else(run_unknown)?;
    let selected = &plan.backup;
    let record = ledger::lookup(state, &run)?;
    if record
        .as_ref()
        .is_some_and(|record| !record.matches(digest, selected))
    {
        return Err(plan_changed());
    }
    if let Some((module, check_only)) = prepare {
        let plan_module = plan
            .modules
            .iter()
            .find(|row| row.module == module)
            .ok_or_else(|| {
                refusal(
                    "restore_wrong_step",
                    "The module is not in this restore plan.",
                )
            })?;
        let visible_module = super::restore_entries(plan_module);
        let open = step.filter(|step| step.phase == Phase::Prepare && step.module == module);
        return preparation::prepare(
            state,
            preparation::Call {
                run: &run,
                plan,
                module: &visible_module,
                digest,
                open,
                record,
                check_only,
            },
        )
        .await;
    }
    if join::ensure_enrollment(state, &run, digest, plan).await? {
        join::verify_same_plan(state, &run, digest, plan).await?;
    }
    pin::ready(state, run, digest, plan, record).await
}

fn releases_pin(state: RunState) -> bool {
    matches!(state, RunState::Finished | RunState::Expired)
}

fn may_forget_unknown(last_seen: u64, now: u64) -> bool {
    now.checked_sub(last_seen)
        .is_some_and(|elapsed| elapsed > UNKNOWN_GRACE_MS)
}

fn release_for_observation(
    observed: Result<RunState, ServiceError>,
    last_seen: u64,
    now: u64,
) -> bool {
    match observed {
        Ok(state) => releases_pin(state),
        Err(ServiceError::UnknownRun) => may_forget_unknown(last_seen, now),
        Err(_) => false,
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_millis() as u64)
}

fn remember_known(state: &EngramState, run: &str) -> Answer<()> {
    Ledger::edit(state, |ledger| {
        let Some(record) = ledger.runs.get_mut(run) else {
            return Ok(false);
        };
        record.last_seen_ms = record.last_seen_ms.max(now_ms());
        Ok(true)
    })
}

/// The service's answer at admission, kept for all capture passes in one backup.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct BackupAdmission {
    /// The modules that an unfinished restore hasn't brought back: those whose data
    /// it has begun to replace, and those that still wait with their data from
    /// before. Together with restored modules, the latter would make a backup that
    /// mixes two computers.
    pub(crate) half_placed: BTreeSet<String>,
}

impl BackupAdmission {
    pub(crate) fn check_explicit(&self, params: &Value) -> Result<(), (String, String)> {
        if !self.half_placed.is_empty()
            && (!params["descriptorPath"].is_null() || !params["sourceRoot"].is_null())
        {
            return Err(refusal(
                "restore_unfinished",
                "A restore isn't finished. Back up all modules to keep their last good copies.",
            )
            .legacy());
        }
        Ok(())
    }
}

fn read_half_placed(
    reply: &RestoreActiveReply,
    waiting: Option<Value>,
) -> Result<BTreeSet<String>, ServiceError> {
    const MAX_MODULES: usize = 1024;
    // The names become parts of paths that a backup leaves out.
    let is_module_id = |id: &String| {
        (1..=cortexkit_causes::MAX_MODULE_CHARS).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let waiting = waiting.map(serde_json::from_value::<BTreeSet<String>>);
    reply
        .half_placed()
        .ok()
        .zip(waiting.transpose().ok())
        .map(|(begun, waiting)| {
            let mut modules = begun.unwrap_or_default();
            modules.extend(waiting.unwrap_or_default());
            modules
        })
        .filter(|modules| modules.len() <= MAX_MODULES && modules.iter().all(is_module_id))
        .ok_or(ServiceError::RestoreUnavailable {
            blocks_update: true,
        })
}

async fn query_activity(state: &EngramState) -> Result<(bool, BackupAdmission), ServiceError> {
    let result = read_activity(state).await;
    let runtime = &state.confirmed_restore;
    if let Ok((active, admission)) = &result {
        runtime.active.store(*active, Ordering::Release);
        // Every answer counts, not only the one before a backup, or health would
        // call a restore unfinished until the next day's backup.
        *runtime
            .half_placed
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = admission.half_placed.clone();
    }
    let mut since = runtime
        .restore_unavailable_since
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if matches!(result, Err(ServiceError::RestoreUnavailable { .. })) {
        since.get_or_insert_with(std::time::Instant::now);
    } else {
        *since = None;
    }
    result
}

async fn read_activity(state: &EngramState) -> Result<(bool, BackupAdmission), ServiceError> {
    let runtime = &state.confirmed_restore;
    let supported = runtime
        .connection
        .as_ref()
        .is_some_and(|registered| registered.activity_supported);
    if supported || runtime.enabled {
        match service(state, RestoreActiveRequest::new()).await {
            Ok(value) => {
                // A service before 0.25.83 doesn't name them.
                let waiting = value.get("waiting").cloned();
                let reply: RestoreActiveReply =
                    serde_json::from_value(value).map_err(|_| ServiceError::Unavailable)?;
                if reply.op != RestoreActiveReply::OP
                    || reply.active_run().is_some_and(|run| !valid_run(run))
                {
                    return Err(ServiceError::Unavailable);
                }
                return Ok((
                    reply.active_run().is_some(),
                    BackupAdmission {
                        half_placed: read_half_placed(&reply, waiting)?,
                    },
                ));
            }
            Err(
                ServiceError::Older
                | ServiceError::RestoreUnavailable {
                    blocks_update: false,
                },
            ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok((false, BackupAdmission::default()))
}

pub(crate) fn admit_backup(state: &EngramState) -> Result<BackupAdmission, (String, String)> {
    let Some(registered) = &state.confirmed_restore.connection else {
        return Ok(BackupAdmission::default());
    };
    if !registered.activity_supported && !state.confirmed_restore.enabled {
        return Ok(BackupAdmission::default());
    }
    let was_active = state.confirmed_restore.active();
    let answer = registered.executor.block_on(query_activity(state));
    if was_active != state.confirmed_restore.active() {
        state.refresh_health_cache();
    }
    match answer {
        Ok((false, admission)) => Ok(admission),
        Ok((true, _)) => Err(refusal("restore_in_progress", BACKUP_PAUSED).legacy()),
        Err(error) => Err(service_refusal(error).legacy()),
    }
}

pub(crate) fn log_activity_outage(state: &EngramState) {
    const INTERVAL: Duration = Duration::from_secs(30 * 60);
    let mut last = state
        .confirmed_restore
        .activity_outage_log
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let now = std::time::Instant::now();
    if last.is_none_or(|last| now.duration_since(last) >= INTERVAL) {
        *last = Some(now);
        tracing::warn!(
            "The backup schedule will retry when it can check whether a restore is in progress."
        );
    }
}

pub(crate) async fn maintain(state: Arc<EngramState>) {
    loop {
        let changed = state.confirmed_restore.active();
        let _ = query_activity(&state).await;
        if changed != state.confirmed_restore.active() {
            let refresh = Arc::clone(&state);
            let _ = tokio::task::spawn_blocking(move || refresh.refresh_health_cache()).await;
        }
        if state.confirmed_restore.enabled {
            pin::maintain(&state).await;
        }
        tokio::time::sleep(POLL).await;
    }
}
