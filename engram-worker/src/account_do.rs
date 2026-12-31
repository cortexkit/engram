//! Account Durable Object for cloud publication, sessions and preserved account services.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use worker::*;

#[path = "account_erase.rs"]
mod account_erase;
#[path = "cleanup_control.rs"]
mod cleanup_control;

#[path = "purge_lifecycle.rs"]
mod purge_lifecycle;
#[path = "routes_v2.rs"]
pub(crate) mod routes_v2;
#[path = "rows_sql.rs"]
pub mod rows_sql;
#[path = "start_over.rs"]
mod start_over;

use rows_sql::AccountRows;

fn request_is_current<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    admitted: [u8; 16],
) -> rows_sql::R<bool> {
    if !rows.account_exists()? {
        return Ok(false);
    }
    let registers = rows.registers()?;
    Ok(!registers.purging && admitted != [0; 16] && registers.account_incarnation == admitted)
}

const PURGE_DELETE_BATCH_SIZE: u32 = 1_000;
/// Service binding to the account service's `EngramUsageIngest` entrypoint.
const USAGE_INGEST_BINDING: &str = "USAGE_INGEST";
/// Operator var: the exact `metered_since` (`YYYY-MM-DDTHH:MM:SSZ`) for an
/// account metered before the value existed. Read only when the account's
/// `metered_since` is first recorded; inert afterwards. Unset in wrangler.toml.
const METERED_SINCE_OVERRIDE_VAR: &str = "USAGE_METERED_SINCE_OVERRIDE";
/// Operator var, a separate opt-in read only together with
/// `USAGE_METERED_SINCE_OVERRIDE`:
/// `"<fold start hour>,<gauge bytes>"` re-seats a storage fold that started
/// after `metered_since` (`usage_rows::reseat_fold`). Unset in wrangler.toml.
const RESEAT_FOLD_VAR: &str = "USAGE_RESEAT_FOLD";
const PURGE_COMPLETION_PROBE_LIMIT: u32 = 1;
const QUICK_ALARM_RETRIES_MS: [u64; 6] = [2_000, 4_000, 8_000, 16_000, 32_000, 64_000];

#[derive(Debug, PartialEq, Eq)]
struct PurgePage {
    keys: Vec<String>,
    truncated: bool,
    cursor: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct PurgeProgress {
    objects_deleted: u64,
    complete: bool,
    cursor: Option<String>,
    /// R2 list calls this slice made (class A operations). Its deletes are
    /// free R2 operations and are not counted.
    r2_lists: u64,
}

trait PurgeBackend {
    async fn list_purge_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<PurgePage>;
    async fn delete_purge_keys(&self, keys: Vec<String>) -> Result<()>;
}

async fn execute_purge_slice<B: PurgeBackend>(
    backend: &B,
    prefix: &str,
    cursor: Option<&str>,
) -> Result<PurgeProgress> {
    let normalized_cursor = cursor.filter(|value| !value.is_empty());
    let mut r2_lists = 1;
    let mut page = backend
        .list_purge_page(prefix, normalized_cursor, PURGE_DELETE_BATCH_SIZE)
        .await?;
    if page.keys.is_empty() && normalized_cursor.is_some() {
        r2_lists += 1;
        page = backend
            .list_purge_page(prefix, None, PURGE_DELETE_BATCH_SIZE)
            .await?;
    }
    if page.keys.is_empty() {
        return Ok(PurgeProgress {
            objects_deleted: 0,
            complete: true,
            cursor: None,
            r2_lists,
        });
    }
    if page.keys.len() > PURGE_DELETE_BATCH_SIZE as usize {
        return Err(Error::RustError(
            "R2 purge listing exceeded the requested page limit".into(),
        ));
    }
    let objects_deleted = page.keys.len() as u64;
    let truncated = page.truncated;
    let resume_cursor = page.cursor;
    backend.delete_purge_keys(page.keys).await?;
    if truncated {
        return Ok(PurgeProgress {
            objects_deleted,
            complete: false,
            cursor: Some(resume_cursor.ok_or_else(|| {
                Error::RustError("truncated R2 purge listing did not return a cursor".into())
            })?),
            r2_lists,
        });
    }
    r2_lists += 1;
    let completion = backend
        .list_purge_page(prefix, None, PURGE_COMPLETION_PROBE_LIMIT)
        .await?;
    if completion.keys.is_empty() {
        Ok(PurgeProgress {
            objects_deleted,
            complete: true,
            cursor: None,
            r2_lists,
        })
    } else {
        Ok(PurgeProgress {
            objects_deleted,
            complete: false,
            cursor: Some(String::new()),
            r2_lists,
        })
    }
}

enum UsageBatchReply {
    Accepted(std::result::Result<rows_sql::metering::IngestResponse, String>),
    AccountNotActive,
    Rejected { status: u16, body: String },
}

#[durable_object]
pub struct EngramAccountDo {
    product_meters: bool,
    #[cfg(target_arch = "wasm32")]
    worker_sql: rows_sql::WorkerSqlBackend,
    pub(super) state: State,
    pub(super) env: Env,
    instance_gauge: Arc<rows_sql::InstanceGauge>,
    schema_ready: Arc<rows_sql::SchemaReady>,
    claim_schema_ready: Cell<bool>,
    test_retained_rows: RefCell<Vec<rows_sql::Tracked<Vec<u8>>>>,
    /// Set only through the test route: the edge meter post is refused, so
    /// the real-Worker suite can show a GET survives a failed meter post.
    test_refuse_meter: Cell<bool>,
    test_meter_refusals: Cell<u64>,
    test_meter_delay_ms: Cell<u64>,
    test_wrapper_commit_pause: TestPause,
    test_genesis_commit_pause: TestPause,
    test_wrapper_put_pause: TestPause,
    test_wrapper_retirement_pause: TestPause,
    test_legacy_genesis_commit_pause: TestPause,
    test_quota_commit_pause: TestPause,
    test_followup_delete_pause: TestPause,
    test_followup_capture_pause: TestPause,
    test_followup_drain_pause: TestPause,
    test_request_dispatch_pause: TestPause,
    test_v3_body_pause: TestPause,
    #[cfg(feature = "test-hooks")]
    pub(crate) test_resolution_pause: TestPause,
    #[cfg(feature = "test-hooks")]
    pub(crate) test_verification_head_pause: TestPause,
    test_wrapper_rollback_failure: Cell<bool>,
    test_wrapper_rollback_failures: Cell<u64>,
    test_wrapper_delete_failure: Cell<bool>,
    test_purge_list_failure: Cell<bool>,
    alarm_tasks_ready: Cell<bool>,
    failed_alarm_passes: Cell<usize>,
    retired_stream_cleanup_armed: Cell<bool>,
    retired_stream_cleanup_complete: Cell<bool>,
    retired_agent_sync_cleanup_armed: Cell<bool>,
    retired_agent_sync_cleanup_complete: Cell<bool>,
    purge_cache_epoch: Cell<u64>,
    purge_state_cache: RefCell<Option<(Option<purge_lifecycle::Followup>, bool)>>,
    pub(super) wrapper_writer: futures_util::lock::Mutex<()>,
    wrapper_wake: Cell<Option<bool>>,
    /// The key epoch in the header of stored recovery copies that a full
    /// account's uploads have read, `None` if the header has none. A copy
    /// never changes, so none is read twice while this instance lives.
    pub(super) wrapper_epochs: RefCell<std::collections::BTreeMap<[u8; 32], Option<u32>>>,
    pub(super) purge_finish_writer: futures_util::lock::Mutex<()>,
    /// Set from just before a signed purge commits. A maintenance page that was
    /// already running then ends by scheduling the next maintenance, which must
    /// not replace the purge's alarm. No page outlives this object in memory,
    /// so the flag doesn't have to either.
    pub(super) purge_signed: Cell<bool>,
    usage_writer: futures_util::lock::Mutex<()>,
    // Serialize buffer snapshots through storage commit, not just the SQL callback.
    deferred_reads: futures_util::lock::Mutex<([u8; 16], rows_sql::usage_rows::DeferredReads)>,
    /// Window start and count of verified `POST /sync` requests this minute
    /// (`sync_routes::take_budget`).
    pub(super) sync_window: Cell<(u64, u32)>,
    verified_fold: std::rc::Rc<routes_v2::VerifiedFoldCache>,
    restore_preview_limits: RefCell<routes_v2::restore_preview_reads::Limits>,
    #[cfg(feature = "test-hooks")]
    pub(super) v3_hooks: RefCell<crate::v3::hooks::Controls>,
}

#[derive(Default)]
pub(crate) struct TestPause {
    armed: Cell<bool>,
    entered: Cell<bool>,
}

impl TestPause {
    pub(crate) async fn wait(&self) -> Result<()> {
        if !self.armed.get() {
            return Ok(());
        }
        self.entered.set(true);
        let deadline = Date::now().as_millis() + 30_000;
        while self.armed.get() {
            if Date::now().as_millis() >= deadline {
                self.armed.set(false);
                return Err(Error::RustError("test pause was not released".into()));
            }
            worker::Delay::from(std::time::Duration::from_millis(5)).await;
        }
        Ok(())
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn control(&self, armed: Option<bool>) -> bool {
        if let Some(armed) = armed {
            self.armed.set(armed);
            if armed {
                self.entered.set(false);
            }
        }
        self.entered.get()
    }
}

impl EngramAccountDo {
    /// Test-only: hold a v3 session or lease request just after its body
    /// await, so a test can commit a lifecycle act while the request is
    /// suspended there, as a slow body upload can in production.
    pub(crate) async fn test_v3_body_pause(&self) -> Result<()> {
        if crate::test_hooks_enabled(&self.env) {
            self.test_v3_body_pause.wait().await?;
        }
        Ok(())
    }

    /// Test-only control for `test_v3_body_pause`; returns whether a request
    /// has entered the pause since it was last armed.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn test_v3_body_pause_control(&self, armed: Option<bool>) -> bool {
        self.test_v3_body_pause.control(armed)
    }

    /// Stage the operator's `metered_since` override (and fold re-seat, if
    /// opted into) for this account. Does nothing when the vars are unset.
    /// A malformed value is logged and not staged, never guessed at.
    fn stage_metering_override<B: rows_sql::SqlBackend>(&self, rows: &rows_sql::SqlRows<B>) {
        let Ok(value) = self.env.var(METERED_SINCE_OVERRIDE_VAR) else {
            return;
        };
        let value = value.to_string();
        let Some(since) = rows_sql::metering::parse_iso_instant(value.trim()) else {
            console_error!(
                "{METERED_SINCE_OVERRIDE_VAR}={value:?} is not YYYY-MM-DDTHH:MM:SSZ; ignored"
            );
            return;
        };
        let reseat = match self.env.var(RESEAT_FOLD_VAR) {
            Ok(reseat) => {
                let reseat = reseat.to_string();
                match rows_sql::metering::parse_reseat(&reseat) {
                    Some(parsed) => Some(parsed),
                    None => {
                        console_error!(
                            "{RESEAT_FOLD_VAR}={reseat:?} is not \"<start hour>,<gauge bytes>\"; ignored"
                        );
                        None
                    }
                }
            }
            Err(_) => None,
        };
        if let Err(error) = rows_sql::usage_rows::stage_operator_input(rows, since, reseat) {
            console_error!("metered_since override not staged: {error}");
        }
    }

    pub(crate) async fn rearm_publish_alarm<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<()> {
        self.rearm_alarm(rows, None).await
    }

    async fn rearm_request_alarm<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        incarnation: [u8; 16],
    ) -> Result<()> {
        self.rearm_alarm(rows, Some(incarnation)).await
    }

    async fn rearm_alarm<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        admitted: Option<[u8; 16]>,
    ) -> Result<()> {
        // Read the runtime alarm before checking the durable obligations and
        // whether this request still belongs to the current account. Awaiting
        // after those checks could overwrite an earlier wake set by another
        // request or schedule work for a purged account.
        let storage = crate::do_rows::storage(&self.state);
        let scheduled = storage.get_alarm().await?;
        let (followup, frozen) = self.purge_runtime_state().await?;
        // The purge-state read can suspend even after request bookkeeping committed.
        // Recheck before any schedule backfill or alarm write, with no intervening await.
        if let Some(incarnation) = admitted {
            if followup.is_some()
                || frozen
                || !request_is_current(rows, incarnation)
                    .map_err(|error| Error::RustError(error.to_string()))?
            {
                return Ok(());
            }
        }
        // A purge that waits for the ledger wakes for the ledger's next try. Every
        // other unfinished step continues at once.
        let awaits_ledger = frozen
            && followup
                .as_ref()
                .is_some_and(|f| f.wipe.is_none() && !f.erase_objects);
        if followup.as_ref().is_some_and(|f| !f.ready) && !awaits_ledger {
            crate::do_rows::storage(&self.state).set_alarm(1i64).await?;
            return Ok(());
        }
        if frozen {
            let deadline = rows_sql::usage_rows::ledger_alarm_deadline(rows)
                .map_err(|error| Error::RustError(error.to_string()))?
                .unwrap_or_else(|| Date::now().as_millis() + rows_sql::usage_rows::DRAIN_RETRY_MS);
            crate::do_rows::storage(&self.state)
                .set_alarm(deadline.saturating_sub(Date::now().as_millis()).max(1) as i64)
                .await?;
            return Ok(());
        }
        if self.purge_signed.get() {
            return self.arm_purge_retry().await;
        }
        let followup_deadline = followup.map(|f| f.deadline);
        if !self.alarm_tasks_ready.get() {
            // An admitted request already verified enrollment above, with no
            // intervening await. Repeating that read only on a cold instance
            // would make request cost depend on whether the object was evicted.
            if admitted.is_none()
                && !rows
                    .account_exists()
                    .map_err(|e| Error::RustError(e.to_string()))?
            {
                if let Some(deadline) = followup_deadline {
                    crate::do_rows::storage(&self.state)
                        .set_alarm(deadline.saturating_sub(Date::now().as_millis()).max(1) as i64)
                        .await?;
                } else {
                    crate::do_rows::storage(&self.state).delete_alarm().await?;
                }
                return Ok(());
            }
            self.prepare_alarm_tasks(rows, Date::now().as_millis(), admitted.is_some())
                .map_err(|e| Error::RustError(e.to_string()))?;
        }
        let now = Date::now().as_millis();
        self.prepare_retired_agent_sync_cleanup(rows, now);
        // Recover interrupted wrapper work once after eviction. Rotation and
        // alarm pages update this flag; unrelated requests keep the existing
        // deadline-index path without adding a SQL probe per rearm.
        let wrapper_wake = match self.wrapper_wake.get() {
            Some(pending) => pending,
            None => self.refresh_wrapper_wake(rows)?,
        };
        // Effects arm new obligations; compatibility backfills run once per object instance.
        let deadline = rows
            .earliest_alarm_deadline()
            .map_err(|e| Error::RustError(e.to_string()))?
            .into_iter()
            .chain(followup_deadline)
            .chain(wrapper_wake.then_some(now))
            .chain(
                (!self.retired_agent_sync_cleanup_armed.get())
                    .then(|| crate::v3::retired_agent_sync::retry_at(now)),
            )
            .chain(self.account_state_enabled().then(|| {
                let hour = crate::account_state::HOUR_MS;
                (Date::now().as_millis() / hour + 1) * hour + rows_sql::usage_rows::DRAIN_SLACK_MS
            }))
            .min();
        // Keep the scheduler's SQL work in cost measurements; only its runtime
        // wake is suppressed so a test can fire the same task explicitly.
        #[cfg(feature = "test-hooks")]
        if self.test_alarms_paused().await? {
            crate::do_rows::storage(&self.state).delete_alarm().await?;
            return Ok(());
        }
        if let Some(deadline) = deadline {
            let target = deadline.max(Date::now().as_millis().saturating_add(1)) as i64;
            if scheduled != Some(target) {
                storage
                    .set_alarm(ScheduledTime::new(js_sys::Date::new(
                        &worker::wasm_bindgen::JsValue::from_f64(target as f64),
                    )))
                    .await?;
            }
        } else {
            crate::do_rows::storage(&self.state).delete_alarm().await?;
        }
        Ok(())
    }

    fn prepare_retired_agent_sync_cleanup<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        now: u64,
    ) {
        if self.retired_agent_sync_cleanup_armed.get() {
            return;
        }
        match crate::v3::retired_agent_sync::arm(rows, now) {
            Ok(pending) => {
                self.retired_agent_sync_cleanup_armed.set(true);
                self.retired_agent_sync_cleanup_complete.set(!pending);
            }
            Err(error) => console_error!("arm retired agent-sync cleanup: {error}"),
        }
    }

    fn run_retired_agent_sync_cleanup<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        now: u64,
    ) {
        use crate::v3::retired_agent_sync;
        self.prepare_retired_agent_sync_cleanup(rows, now);
        if !self.retired_agent_sync_cleanup_armed.get()
            || self.retired_agent_sync_cleanup_complete.get()
        {
            return;
        }
        match retired_agent_sync::run_due(rows, now) {
            Ok(complete) => self.retired_agent_sync_cleanup_complete.set(complete),
            Err(error) => {
                console_error!("retired agent-sync cleanup: {error}");
                if let Err(error) = retired_agent_sync::defer(rows, now) {
                    console_error!("reschedule retired agent-sync cleanup: {error}");
                }
            }
        }
    }

    fn prepare_retired_stream_cleanup<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        now: u64,
    ) -> rows_sql::R<()> {
        if !self.retired_stream_cleanup_armed.get() {
            crate::v3::retired_streams::arm(rows, now)?;
            self.retired_stream_cleanup_armed.set(true);
        }
        Ok(())
    }

    fn prepare_alarm_tasks<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        _now: u64,
        after_request_flush: bool,
    ) -> rows_sql::R<()> {
        if self.alarm_tasks_ready.get() {
            return Ok(());
        }
        rows.prepare_publish_schema()?;
        self.prepare_retired_stream_cleanup(rows, _now)?;
        // Request usage has already been flushed. The pin-alarm backfill runs
        // once per instance, not once per request. The DO invocation still
        // logs its SQL, and an alarm doing the backfill meters it as before.
        if after_request_flush {
            crate::v3::retention::seed_pin_alarm(&rows.with_separate_counters())?;
        } else {
            crate::v3::retention::seed_pin_alarm(rows)?;
        }
        self.alarm_tasks_ready.set(true);
        Ok(())
    }
}

impl DurableObject for EngramAccountDo {
    fn new(state: State, env: Env) -> Self {
        // ENGRAM_PRODUCT_METERS=1 turns on the four product meters
        // (stored_live_byte_hours, uploaded_bytes, restore_ops, restored_bytes).
        // It is a deploy-ordering switch, not a tuning knob: the account
        // service's usage ledger refuses a whole batch that names a resource
        // it has not registered, so turning this on before the ledger
        // registers all four would block every usage batch, cost facts
        // included.
        let product_meters = env
            .var("ENGRAM_PRODUCT_METERS")
            .is_ok_and(|value| value.to_string() == "1");
        #[cfg(target_arch = "wasm32")]
        let (state, worker_sql) = rows_sql::WorkerSqlBackend::split_state(state);
        static INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = format!("{:016x}{:08x}", Date::now().as_millis(), seq);
        Self {
            product_meters,
            #[cfg(target_arch = "wasm32")]
            worker_sql,
            state,
            env,
            instance_gauge: Arc::new(rows_sql::InstanceGauge::new(nonce)),
            schema_ready: Arc::default(),
            claim_schema_ready: Cell::new(false),
            test_retained_rows: RefCell::new(Vec::new()),
            test_refuse_meter: Cell::new(false),
            test_meter_refusals: Cell::new(0),
            test_meter_delay_ms: Cell::new(0),
            test_wrapper_commit_pause: TestPause::default(),
            test_genesis_commit_pause: TestPause::default(),
            test_wrapper_put_pause: TestPause::default(),
            test_wrapper_retirement_pause: TestPause::default(),
            test_legacy_genesis_commit_pause: TestPause::default(),
            test_quota_commit_pause: TestPause::default(),
            test_followup_delete_pause: TestPause::default(),
            test_followup_capture_pause: TestPause::default(),
            test_followup_drain_pause: TestPause::default(),
            test_request_dispatch_pause: TestPause::default(),
            test_v3_body_pause: TestPause::default(),
            #[cfg(feature = "test-hooks")]
            test_resolution_pause: TestPause::default(),
            #[cfg(feature = "test-hooks")]
            test_verification_head_pause: TestPause::default(),
            test_wrapper_rollback_failure: Cell::new(false),
            test_wrapper_rollback_failures: Cell::new(0),
            test_wrapper_delete_failure: Cell::new(false),
            test_purge_list_failure: Cell::new(false),
            alarm_tasks_ready: Cell::new(false),
            failed_alarm_passes: Cell::new(0),
            retired_stream_cleanup_armed: Cell::new(false),
            retired_stream_cleanup_complete: Cell::new(false),
            retired_agent_sync_cleanup_armed: Cell::new(false),
            retired_agent_sync_cleanup_complete: Cell::new(false),
            purge_cache_epoch: Cell::new(0),
            purge_state_cache: RefCell::new(None),
            wrapper_writer: futures_util::lock::Mutex::new(()),
            wrapper_wake: Cell::new(None),
            wrapper_epochs: RefCell::default(),
            purge_finish_writer: futures_util::lock::Mutex::new(()),
            purge_signed: Cell::new(false),
            usage_writer: futures_util::lock::Mutex::new(()),
            deferred_reads: futures_util::lock::Mutex::new(Default::default()),
            sync_window: Cell::new((0, 0)),
            verified_fold: std::rc::Rc::new(routes_v2::VerifiedFoldCache::default()),
            restore_preview_limits: RefCell::default(),
            #[cfg(feature = "test-hooks")]
            v3_hooks: RefCell::new(crate::v3::hooks::Controls::default()),
        }
    }

    /// Never let an `Err` escape this object.
    ///
    /// The runtime renders an escaped error as the three-word body "INTERNAL
    /// SERVER ERROR" with no route and no reason, and the analytics plane counts
    /// the invocation as a SUCCESS because the script itself did not throw -- so
    /// the failure is invisible from both the client side and the dashboard, and
    /// the only tool that would show it is `wrangler tail`, whose endpoint is not
    /// always reachable.
    ///
    /// Failures return the route and an opaque correlation id; the matching
    /// log line retains the internal detail without exposing it to clients.
    async fn fetch(&self, req: Request) -> Result<Response> {
        let route = req.path();
        #[cfg(feature = "test-hooks")]
        let erase_alarm_test = self.is_erase_alarm_test(&req)?;
        #[cfg(not(feature = "test-hooks"))]
        let erase_alarm_test = false;
        let result = crate::do_rows::invocation(
            "account",
            "fetch",
            crate::do_rows::fetch_route(&route),
            self.fetch_inner(req),
        )
        .await;
        // A request suspended in a route may have been refused by its write
        // transaction after the order arrived. Return the same permanent code.
        // The two internal services have their own answers for such an account.
        if route != crate::account_erase_rpc::PATH
            && route != crate::cleanup_control_rpc::PATH
            && !erase_alarm_test
            && self.is_account_deleted()?
        {
            return crate::typed_error(403, "account_deleted");
        }
        match result {
            Ok(response) => Ok(response),
            Err(error) => crate::internal_error(&format!("account {route}"), &error),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        #[cfg(feature = "test-hooks")]
        if self.test_alarms_paused().await? {
            return Response::ok("alarm paused by test control");
        }
        match crate::do_rows::invocation("account", "alarm", "idle", self.alarm_inner()).await {
            Ok(response) => Ok(response),
            Err(error) => {
                console_error!("account /alarm failed: {error}");
                // Still let the runtime retry if we couldn't save a wake.
                Err(error)
            }
        }
    }
}

impl EngramAccountDo {
    fn ensure_claim_schema(&self) -> Result<()> {
        if self.claim_schema_ready.get() {
            return Ok(());
        }
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.worker_sql.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        // The synchronous SQL transaction completes before the invocation's
        // first await. Count migration SQL separately from request metering.
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        let rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
            .with_schema_state(Arc::clone(&self.schema_ready));
        let ready = crate::v3::store::activate_claim_schema(&rows, Date::now().as_millis())
            .map_err(|error| Error::RustError(error.to_string()))?;
        self.claim_schema_ready.set(ready);
        Ok(())
    }

    fn capture_request_incarnation<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<[u8; 16]> {
        rows.atomic(|| {
            rows.prepare_publish_schema()?;
            let mut registers = rows.registers()?;
            // Legacy enrollments acquire the same durable identity that session
            // admission uses, before this request can suspend in a route.
            if registers.account_incarnation == [0; 16] {
                getrandom::getrandom(&mut registers.account_incarnation)
                    .map_err(|error| rows_sql::RowsError::Storage(error.to_string()))?;
                rows.fork()
                    .apply(&[rows_sql::Effect::UpdateRegisters(registers.clone())])?;
            }
            Ok(registers.account_incarnation)
        })
        .map_err(|error| Error::RustError(error.to_string()))
    }

    async fn finish_request<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        admitted: Option<[u8; 16]>,
        genesis: bool,
        identity: Option<String>,
        meter: Option<rows_sql::metering::MeterDelta>,
    ) -> Result<Option<([u8; 16], Option<rows_sql::RowsError>)>> {
        let page = rows.fork();
        let mut deferred = self.deferred_reads.lock().await;
        let buffered = *deferred;
        // The first request on an instance can update saved schema or seed
        // overdue tasks outside its route counters.
        let warm = self.alarm_tasks_ready.get() && self.retired_agent_sync_cleanup_armed.get();
        let virtual_clock = self.deferred_clock_is_virtual();
        let work = move || -> rows_sql::R<_> {
            if account_erase::record(&page)?.is_some() {
                return Ok(None);
            }
            // A request's admission is not authorization to write after an await:
            // purge can erase the account, or replace it with a new enrollment.
            let Some(incarnation) = page.active_request_incarnation()? else {
                return Ok(None);
            };
            if admitted.is_some_and(|admitted| admitted != incarnation) {
                return Ok(None);
            }
            if genesis {
                page.finish_genesis_schema()?;
            }
            if let Some(identity) = identity {
                page.record_account_identity(&identity)?;
            }
            let metered = meter.map(|extra| {
                rows_sql::usage_rows::flush_request(
                    &page,
                    extra,
                    page.request_time(),
                    Self::deferred_flush_time(&page, virtual_clock),
                    if buffered.0 == incarnation {
                        buffered.1
                    } else {
                        Default::default()
                    },
                    extra.worker_requests != 0 && warm && crate::do_rows::sql_writes() == 0,
                )
            });
            Ok(Some((incarnation, metered)))
        };
        #[cfg(target_arch = "wasm32")]
        let result = {
            let outcome = std::rc::Rc::new(RefCell::new(None));
            let captured = std::rc::Rc::clone(&outcome);
            let transaction = crate::do_rows::storage(&self.state)
                .transaction(move |txn| async move {
                    let fences = txn
                        .get_multiple(vec!["purge_followup", "purge_usage_frozen"])
                        .await?;
                    if fences.has(&"purge_followup".into())
                        || fences.has(&"purge_usage_frozen".into())
                    {
                        *captured.borrow_mut() = Some(Ok(None));
                        return Ok(());
                    }
                    let result = work();
                    let refused = result.is_err();
                    *captured.borrow_mut() = Some(result);
                    if refused {
                        Err(Error::RustError("request bookkeeping failed".into()))
                    } else {
                        Ok(())
                    }
                })
                .await;
            let result = outcome.borrow_mut().take();
            rows_sql::transaction_outcome(transaction.map_err(|error| error.to_string()), result)
        };
        #[cfg(not(target_arch = "wasm32"))]
        let result = rows.atomic(work);
        Ok(result
            .map_err(|error| Error::RustError(error.to_string()))?
            .map(|(incarnation, metered)| {
                let error = match metered {
                    Some(Ok(next)) => {
                        *deferred = (incarnation, next);
                        None
                    }
                    Some(Err(error)) => Some(error),
                    None => None,
                };
                (incarnation, error)
            }))
    }

    async fn persist_request_usage<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        extra: rows_sql::metering::MeterDelta,
        now: u64,
    ) -> rows_sql::R<()> {
        let mut deferred = self.deferred_reads.lock().await;
        let pending = Self::deferred_for_rows(rows, *deferred)?;
        rows_sql::usage_rows::flush_request(rows, extra, now, now, pending, false)?;
        *deferred = Default::default();
        Ok(())
    }

    fn deferred_for_rows<B: rows_sql::SqlBackend>(
        rows: &rows_sql::SqlRows<B>,
        buffered: ([u8; 16], rows_sql::usage_rows::DeferredReads),
    ) -> rows_sql::R<rows_sql::usage_rows::DeferredReads> {
        if buffered.1.is_empty() || rows.registers()?.account_incarnation != buffered.0 {
            Ok(Default::default())
        } else {
            Ok(buffered.1)
        }
    }

    fn deferred_clock_is_virtual(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        return crate::test_hooks_enabled(&self.env) && self.v3_hooks.borrow().has_clock_override();
        #[cfg(not(feature = "test-hooks"))]
        false
    }

    fn deferred_flush_time<B: rows_sql::SqlBackend>(
        rows: &rows_sql::SqlRows<B>,
        virtual_clock: bool,
    ) -> u64 {
        if virtual_clock {
            rows.request_time()
        } else {
            rows.product_now()
        }
    }

    fn persist_alarm_reads<B: rows_sql::SqlBackend>(
        rows: &rows_sql::SqlRows<B>,
        buffered: ([u8; 16], rows_sql::usage_rows::DeferredReads),
        now: u64,
    ) -> rows_sql::R<bool> {
        let mut pending = buffered.1;
        if pending.is_empty() {
            return Ok(false);
        }
        let before = rows.counting().counters().metered_usage().do_sql_rows_read;
        if rows.active_request_incarnation()? != Some(buffered.0) {
            return Ok(false);
        }
        let after = rows.counting().counters().metered_usage().do_sql_rows_read;
        pending.add_sql_reads(after - before);
        rows_sql::usage_rows::flush_deferred_reads(rows, pending, now)?;
        Ok(true)
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn fixture_deferred_usage(&self) -> rows_sql::metering::MeterDelta {
        self.deferred_reads.lock().await.1.fixture_delta()
    }

    async fn fetch_inner(&self, mut req: Request) -> Result<Response> {
        let preview = routes_v2::restore_preview_reads::is_preview(&req);
        let restore_recovery = req.method() == Method::Post
            && req.path().ends_with("/recovery")
            && req.headers().has(crate::restore_preview::INTERNAL_TOKEN)?;
        if req.method() == Method::Post && req.path() == crate::account_erase_rpc::PATH {
            return self.accept_account_erase(&mut req).await;
        }
        if req.method() == Method::Post && req.path() == crate::cleanup_control_rpc::PATH {
            return self.accept_cleanup_control(&mut req).await;
        }
        #[cfg(feature = "test-hooks")]
        if self.is_erase_alarm_test(&req)? {
            return self
                .alarm_inner_at(crate::request_now(&req, &self.env)?)
                .await;
        }
        if self.is_account_deleted()? {
            return crate::typed_error(403, "account_deleted");
        }
        if req.method() == Method::Post && req.path() == crate::read_analytics::PATH {
            return self.receive_object_count(&mut req).await;
        }
        self.ensure_claim_schema()?;
        let request_now = crate::request_now(&req, &self.env)?;
        #[cfg(feature = "test-hooks")]
        let request_now = self.v3_hooks.borrow().clock(&self.env, request_now);
        let sync_request = req.path().ends_with("/sync-challenge") || req.path().ends_with("/sync");
        if sync_request {
            // Public challenges and rejected signatures are server overhead,
            // not billable account activity and must not create SQL work.
            let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
            #[cfg(feature = "test-hooks")]
            let _trace = crate::test_hooks_enabled(&self.env)
                .then(|| crate::v3::store::trace_scope(&counters));
            #[cfg(target_arch = "wasm32")]
            let backend = Arc::new(self.worker_sql.clone());
            #[cfg(not(target_arch = "wasm32"))]
            let backend = Arc::new(rows_sql::MockSqlBackend::new());
            let rows =
                rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters.clone()))
                    .with_request_time(request_now)
                    .with_schema_state(Arc::clone(&self.schema_ready));
            let account_state = rows
                .account_wipe_state()
                .map_err(|e| Error::RustError(e.to_string()))?;
            if account_state.is_none() {
                return self
                    .attach_test_counters(Response::error("account not found", 404)?, &counters);
            }
            let post = req.method() == Method::Post;
            // Sync stays open during a backup wipe: it reads the roster binding,
            // registers and control head and records one nonce, all rows the
            // wipe keeps. A device whose token expires mid-wipe needs it to
            // learn the head its own wipe act moved and mint again. The
            // incarnation capture is skipped because it prepares schema, which
            // the wipe fence keeps closed; the request bookkeeping that uses it
            // records nothing while the wipe runs.
            let wiping = account_state == Some(true);
            let incarnation = (post && !wiping)
                .then(|| self.capture_request_incarnation(&rows))
                .transpose()?;
            let response = routes_v2::dispatch_sync(&mut req, &rows, self).await?;
            if post && response.status_code() == 200 {
                let recorded = self
                    .finish_request(
                        &rows,
                        incarnation,
                        false,
                        None,
                        Some(rows_sql::metering::MeterDelta {
                            do_requests: 1,
                            worker_requests: 1,
                            ..Default::default()
                        }),
                    )
                    .await?;
                if let Some((incarnation, error)) = recorded {
                    if let Some(error) = error {
                        console_error!("verified sync usage not recorded: {error}");
                    }
                    self.rearm_request_alarm(&rows, incarnation).await?;
                }
            }
            return self.attach_test_counters(response, &counters);
        }
        if refuses_test_route(&req.path(), crate::test_hooks_enabled(&self.env)) {
            return Response::error("not found", 404);
        }
        // The checkpoint survives restarts and the row wipe. Admission must
        // stay closed until the final R2 page has finished, not just while an
        // alarm is running on this instance.
        let ownership_request = req.method() == Method::Post
            && (req.path().ends_with("/wrapper-bind")
                || req.path().ends_with("/lifecycle")
                || req.path().ends_with("/publish")
                || req.path().ends_with("/session")
                || req.path().ends_with("/restore")
                || req.path().contains("/session-index/"));
        if ownership_request {
            let pending = crate::do_rows::storage(&self.state)
                .get::<purge_lifecycle::Followup>("purge_followup")
                .await?
                .is_some();
            if let Err(rows_sql::RowsError::Conflict(code)) =
                purge_lifecycle::refuse_ownership(pending)
            {
                self.wake_purge_followup().await?;
                return self
                    .attach_purge_cleanup_deadline(crate::typed_error(409, &code)?)
                    .await;
            }
        }
        let purge_request = req.method() == Method::Delete && req.path().ends_with("/purge");
        // A KV wipe page can erase the ordinary freeze key. The surviving
        // checkpoint fences enrollment until the whole wipe is marked ready.
        let (followup, usage_frozen) = self.purge_runtime_state().await?;
        let wiping = followup
            .as_ref()
            .is_some_and(|f| !f.ready && f.wipe.is_some());
        let frozen = usage_frozen || wiping;
        // The usage inspection hook is a runtime-test control, never a production freeze bypass.
        let test_usage =
            req.path().ends_with("/test-usage") && crate::test_hooks_enabled(&self.env);
        if frozen && !purge_request && !test_usage {
            return if preview || restore_recovery {
                crate::typed_error(403, crate::restore_preview::UNAVAILABLE)
            } else if req.path().ends_with("/meter") {
                Response::ok("purging")
            } else {
                Response::error("account purge awaits usage acknowledgement", 409)
            };
        }
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        #[cfg(feature = "test-hooks")]
        let _trace =
            crate::test_hooks_enabled(&self.env).then(|| crate::v3::store::trace_scope(&counters));
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.worker_sql.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters.clone()))
            .with_product_meters(
                self.product_meters,
                crate::test_hooks_enabled(&self.env)
                    && req.headers().get(crate::TEST_CLOCK_HEADER)?.is_some(),
            )
            .with_request_time(request_now)
            .with_schema_state(Arc::clone(&self.schema_ready));
        let account_state = rows
            .account_wipe_state()
            .map_err(|e| Error::RustError(e.to_string()))?;
        if purge_request
            && (wiping
                || (account_state.is_none() && followup.as_ref().is_some_and(|f| f.wipe.is_some())))
        {
            // Registers may already be erased. Resume the live checkpoint
            // without bootstrapping schema, and acknowledge a terminal-ready
            // retry even after the account rows are gone.
            let response = self.resume_purge_wipe(&rows).await?;
            return self.attach_test_counters(response, &counters);
        }
        // The backup checkpoint is independent of purge and survives every
        // SQL/R2 page. Fence requests before schema preparation or dispatch:
        // even reads can initialize migration rows in a partially emptied table.
        // The few routes `admitted_during_backup_wipe` names touch only rows
        // the wipe keeps, and a device needs them to outlast a long wipe.
        let backup_wiping = account_state == Some(true);
        if account_state.is_none() && routes_v2::restore_preview_reads::is_chain(&req) {
            return crate::typed_error(404, "no_backup");
        }
        if (preview || restore_recovery) && account_state != Some(false) {
            return crate::typed_error(403, crate::restore_preview::UNAVAILABLE);
        }
        if backup_wiping
            && !(crate::test_hooks_enabled(&self.env) && req.path().ends_with("/test-v3"))
            && !admitted_during_backup_wipe(&req.method(), &req.path())
        {
            match crate::v3::wipe::refuse_write(&rows) {
                Err(rows_sql::RowsError::Conflict(code)) => return crate::typed_error(409, &code),
                Err(error) => return crate::internal_error("backup wipe fence", &error),
                Ok(()) => {}
            }
        }
        #[cfg(feature = "test-hooks")]
        if crate::test_hooks_enabled(&self.env)
            && req.path().ends_with("/test-v3")
            && (backup_wiping || req.url()?.query() == Some("quiet_wipe=1"))
        {
            return crate::v3::hooks::dispatch(&mut req, &rows, self)
                .await
                .unwrap_or_else(|| Response::error("not found", 404));
        }
        if (req.path().ends_with("/meter"))
            && followup.is_some()
            && rows
                .registers()
                .map_err(|e| Error::RustError(e.to_string()))?
                .quota_bytes
                == 0
        {
            return Response::ok("purged");
        }

        let enrolled = account_state.is_some();
        if !enrolled {
            if crate::test_hooks_enabled(&self.env) && req.path().ends_with("/test-usage") {
                let response = self.test_usage_route(&mut req, &rows).await?;
                return self.attach_test_counters(response, &counters);
            }
            // Enrollment uploads the wrapper before genesis. Only the edge's
            // authorized wrapper handler can call the internal wrapper bind;
            // it may persist ownership metadata, but does not meter until
            // genesis. Only a queued recovery-copy delete needs an alarm.
            let bootstrap_request = req.method() == Method::Post
                && (req.path().ends_with("/lifecycle") || req.path().ends_with("/wrapper-bind"));
            if !bootstrap_request {
                let mut response = Response::error("account not found", 404)?;
                if crate::test_hooks_enabled(&self.env) {
                    response.headers_mut().set(
                        "x-engram-test-alarm",
                        if crate::do_rows::storage(&self.state)
                            .get_alarm()
                            .await?
                            .is_some()
                        {
                            "armed"
                        } else {
                            "none"
                        },
                    )?;
                }
                return self.attach_test_counters(response, &counters);
            }
            rows.prepare_unenrolled_schema()
                .map_err(|e| Error::RustError(e.to_string()))?;
        }
        // During a backup wipe only `admitted_during_backup_wipe` routes get
        // here; the capture may write the register row, and the bookkeeping
        // that uses it records nothing while the wipe runs.
        let incarnation = if enrolled && !purge_request && !backup_wiping {
            Some(self.capture_request_incarnation(&rows)?)
        } else {
            None
        };

        // A client request the edge forwarded (it marks them), or the first of
        // the two hops an unauthenticated sync request makes. Internal hops
        // (the edge's meter post, wrapper-bind) carry their own accounting.
        let edge_request = req
            .headers()
            .get("x-engram-edge-request")
            .ok()
            .flatten()
            .is_some_and(|value| value == "1");
        let meter_post = req.method() == Method::Post && req.path().ends_with("/meter");
        let mut test_response = None;
        self.stage_metering_override(&rows);

        if crate::test_hooks_enabled(&self.env) {
            let path = req.path();
            let query = req
                .url()
                .ok()
                .and_then(|url| url.query().map(str::to_string))
                .unwrap_or_default();
            if path.ends_with("/test-usage") {
                let result = self.test_usage_route(&mut req, &rows).await;
                // The alarm test must be able to observe the object without
                // letting normal request bookkeeping supply the next alarm.
                if query == "alarm-probe-only=1" {
                    return self.attach_test_counters(result?, &counters);
                }
                test_response = Some(result);
            }
            // Lets the real-Worker suite prove that a panic inside this object
            // reaches the log with its message. Only the test binding enables it.
            if query.contains("test_panic=1") {
                panic!("deliberate test panic inside the account object");
            }
            let retain = query.contains("test_retain=1");
            if path.ends_with("/test-retain-row") || retain {
                let token = counters.create_token();
                self.test_retained_rows
                    .borrow_mut()
                    .push(rows_sql::Tracked::new(vec![0xaa], token));
                let response = Response::from_json(&serde_json::json!({
                    "status": "row_retained",
                    "retained_count": self.test_retained_rows.borrow().len(),
                }))?;
                return self.attach_test_counters(response, &counters);
            }
        }

        // The route delta includes its own alarm arming, but not schema
        // activation or the DO's request bookkeeping on either side.
        #[cfg(feature = "test-hooks")]
        let route_reads_before = _trace.as_ref().map(|_| crate::v3::store::read_count(&rows));
        // A rotation can name a locator again. Serialize its commit and
        // immediate delete with wrapper uploads and the background executor.
        let wrapper_writer = if req.method() == Method::Post && req.path().ends_with("/roster") {
            Some(self.wrapper_writer.lock().await)
        } else {
            None
        };
        let mut response = match test_response {
            Some(response) => response,
            None => match routes_v2::dispatch(&mut req, &rows, self).await {
                Some(response) => response,
                None => Response::error("not found", 404),
            },
        };
        if wrapper_writer.is_some() && response.as_ref().is_ok_and(|r| r.status_code() == 200) {
            if let Err(error) = self.delete_rotated_wrappers(&rows, &req).await {
                // The control head and refund are already committed. Leave
                // the durable batch for the alarm rather than reporting a
                // refused append the client cannot retry.
                console_error!("wrapper retirement after rotation: {error}");
            }
        }
        drop(wrapper_writer);
        #[cfg(feature = "test-hooks")]
        if let (Some(before), Ok(response)) = (route_reads_before, &mut response) {
            let delta = crate::v3::store::read_count(&rows) - before;
            response
                .headers_mut()
                .set("x-engram-test-route-sql-rows-read", &delta.to_string())?;
        }
        // The alarm has no request path, yet the delete executor needs the
        // account's R2 prefix; keep the id the first request names.
        let identity = req
            .path()
            .split('/')
            .nth(2)
            .and_then(hex_to_array::<16>)
            .map(|account| hex(&account));
        // Metering never fails the user's request: an unrecorded request is
        // logged and served. Only the edge's meter post, whose whole purpose
        // is the record, reports the failure (and the edge ignores it).
        let extra = rows_sql::metering::MeterDelta {
            do_requests: 1,
            worker_requests: u64::from(edge_request),
            ..Default::default()
        };
        // The quiet-drain test route invokes the alarm without manufacturing
        // a metered request in the account hour under test.
        let meter = if !frozen
            && (!req.path().ends_with("/test-usage")
                || !req.url()?.query().unwrap_or_default().contains("quiet=1"))
        {
            Some(extra)
        } else {
            None
        };
        if !purge_request
            && !counters
                .usage
                .lease_renewal_only
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            if let Some((incarnation, error)) = self
                .finish_request(&rows, incarnation, !enrolled, identity, meter)
                .await?
            {
                if let Some(error) = error {
                    console_error!("usage not recorded: {error}");
                    if meter_post {
                        response = crate::internal_error("meter", &error);
                    }
                }
                self.rearm_request_alarm(&rows, incarnation).await?;
            }
        }
        let response = self.attach_purge_cleanup_deadline(response?).await?;
        self.attach_test_counters(response, &counters)
    }

    async fn receive_object_count(&self, req: &mut Request) -> Result<Response> {
        let Ok(count) = req.json::<crate::read_analytics::ObjectCount>().await else {
            return Response::error("malformed object request count", 400);
        };
        let now = crate::request_now(req, &self.env)?;
        let (followup, frozen) = self.purge_runtime_state().await?;
        if followup.is_some() || frozen {
            return Response::ok("ignored");
        }
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.worker_sql.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        let rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters));
        // Check for erasure and active enrollment and record the count without
        // yielding after the purge-state read. An absent account needs no schema.
        let admitted = rows
            .atomic(|| {
                if account_erase::record(&rows)?.is_some() {
                    return Ok(None);
                }
                let Some(incarnation) = rows.active_request_incarnation()? else {
                    return Ok(None);
                };
                rows_sql::usage_rows::record_analytics_counts(
                    &rows,
                    count.source_hour,
                    rows_sql::metering::MeterDelta {
                        worker_requests: count.worker_requests,
                        r2_class_a_ops: count.r2_class_a_ops,
                        // Older cron invocations report one Class B GET per request.
                        r2_class_b_ops: count.r2_class_b_ops.unwrap_or(count.worker_requests),
                        ..Default::default()
                    },
                    now,
                )?;
                Ok(Some(incarnation))
            })
            .map_err(|error| Error::RustError(error.to_string()))?;
        if let Some(incarnation) = admitted {
            // Retry alarm arming even if the count committed on a prior attempt.
            self.rearm_request_alarm(&rows, incarnation).await?;
        }
        Response::ok("ok")
    }

    /// Test-only controls for the usage drain, reachable only when the
    /// Worker runs with the test binding. Body `{"op": ...}`:
    /// - `drain` with `now`: run the drain exactly as the alarm does, at a
    ///   supplied clock, so a trial can close hours without waiting for them;
    /// - `refuse_meter` with `on`: refuse the edge's meter posts;
    /// - `stub` with `path` and `body`: forward to the stand-in ingest
    ///   service bound as `USAGE_INGEST`, to script it and read what it got.
    async fn test_usage_route<B: rows_sql::SqlBackend + 'static>(
        &self,
        req: &mut Request,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<Response> {
        if rows
            .account_exists()
            .map_err(|e| Error::RustError(e.to_string()))?
        {
            rows.prepare_publish_schema()
                .map_err(|error| Error::RustError(error.to_string()))?;
        }
        let body = req.json::<serde_json::Value>().await?;
        match body["op"].as_str() {
            Some("purge_pause") => {
                let pause = match body["stage"].as_str() {
                    Some("wrapper_commit") => &self.test_wrapper_commit_pause,
                    Some("genesis_commit") => &self.test_genesis_commit_pause,
                    Some("wrapper_put") => &self.test_wrapper_put_pause,
                    Some("wrapper_retirement") => &self.test_wrapper_retirement_pause,
                    Some("legacy_genesis_commit") => &self.test_legacy_genesis_commit_pause,
                    Some("quota_commit") => &self.test_quota_commit_pause,
                    Some("followup_delete") => &self.test_followup_delete_pause,
                    Some("followup_capture") => &self.test_followup_capture_pause,
                    Some("followup_drain") => &self.test_followup_drain_pause,
                    Some("request_dispatch") => &self.test_request_dispatch_pause,
                    _ => return Response::error("unknown purge pause", 400),
                };
                if let Some(armed) = body["armed"].as_bool() {
                    pause.armed.set(armed);
                    if armed {
                        pause.entered.set(false);
                    }
                }
                Response::from_json(
                    &serde_json::json!({"entered":pause.entered.get(),"armed":pause.armed.get()}),
                )
            }
            Some("paused_request") => {
                self.test_request_dispatch_pause.wait().await?;
                Response::from_json(&serde_json::json!({"dispatched":true}))
            }
            Some("wrapper_rollback_failure") => {
                if let Some(on) = body["on"].as_bool() {
                    self.test_wrapper_rollback_failure.set(on);
                }
                Response::from_json(
                    &serde_json::json!({"failures":self.test_wrapper_rollback_failures.get()}),
                )
            }
            Some("wrapper_delete_fail_once") => {
                self.test_wrapper_delete_failure.set(true);
                Response::ok("armed")
            }
            Some("purge_list_failure") => {
                self.test_purge_list_failure
                    .set(body["on"].as_bool() == Some(true));
                Response::from_json(&serde_json::json!({"status":"set"}))
            }
            Some("scheduled_alarm") => {
                let storage = crate::do_rows::storage(&self.state);
                if body["drop"].as_bool() == Some(true) {
                    storage.delete_alarm().await?;
                }
                Response::from_json(&serde_json::json!({"scheduled":storage.get_alarm().await?}))
            }
            Some("wrapper_retirement_alarm") => self.alarm_inner().await,
            Some("maintenance_alarm") => self.alarm_inner_at(rows.request_time()).await,
            Some("seed_followup_wrapper") => {
                rows.prepare_unenrolled_schema()
                    .map_err(|e| Error::RustError(e.to_string()))?;
                let row = rows_sql::WrapperRow {
                    locator: serde_json::from_value(body["row"]["locator"].clone())?,
                    wire_b3: serde_json::from_value(body["row"]["wire_b3"].clone())?,
                    wire_len: body["row"]["wire_len"]
                        .as_u64()
                        .ok_or_else(|| Error::RustError("missing wrapper length".into()))?,
                };
                self.in_row_transaction(rows, move |page| {
                    page.apply(&[rows_sql::Effect::UpsertWrapper(row)])
                })
                .await
                .map_err(|e| Error::RustError(e.to_string()))?;
                Response::from_json(&serde_json::json!({"seeded":true}))
            }
            Some("counts") => {
                // Runtime tests wait for asynchronous edge meters before
                // advancing the drain clock, rather than guessing a delay.
                let counts = rows.counting().query_typed::<serde_json::Value>(
                    "SELECT COALESCE(SUM(r2_class_a_ops),0) AS r2_class_a_ops,COALESCE(SUM(r2_class_b_ops),0) AS r2_class_b_ops,COALESCE(SUM(egress_bytes),0) AS egress_bytes,COALESCE(SUM(do_requests),0) AS do_requests,COALESCE(SUM(do_sql_rows_read),0) AS do_sql_rows_read,COALESCE(SUM(do_sql_rows_written),0) AS do_sql_rows_written FROM v2_usage_open",
                    &[],
                ).map_err(Error::RustError)?;
                let mut counts = (*counts[0]).clone();
                counts["meter_refusals"] = self.test_meter_refusals.get().into();
                Response::from_json(&counts)
            }
            Some("account_alarm") => {
                self.alarm().await?;
                let deadline = crate::do_rows::storage(&self.state).get_alarm().await?;
                Response::from_json(
                    &serde_json::json!({"armed":deadline.is_some(),"deadline":deadline}),
                )
            }
            Some("seed_purge_kv") => {
                for index in 0..150 {
                    crate::do_rows::storage(&self.state)
                        .put(&format!("zz_purge_fixture_{index:03}"), true)
                        .await?;
                }
                Response::from_json(&serde_json::json!({"seeded":150}))
            }
            Some("followup") => {
                let Some(followup) = crate::do_rows::storage(&self.state)
                    .get::<purge_lifecycle::Followup>("purge_followup")
                    .await?
                else {
                    return Response::from_json(&serde_json::json!({"ran":false,"pending":false}));
                };
                let ran = rows.request_time() >= followup.deadline;
                let cleanup_until_ms = followup.deadline;
                if ran {
                    if body["capture"].as_bool() == Some(true) {
                        self.test_followup_capture_pause.wait().await?;
                    }
                    self.purge_followup(followup, rows.request_time()).await?;
                }
                let pending = crate::do_rows::storage(&self.state)
                    .get::<purge_lifecycle::Followup>("purge_followup")
                    .await?
                    .is_some();
                Response::from_json(
                    &serde_json::json!({"ran":ran,"pending":pending,"cleanupUntilMs":cleanup_until_ms}),
                )
            }
            Some("atomicity_probe") => {
                // This branch is reached only after the test-binding gate in fetch_inner.
                self.atomicity_probe(rows, body["mode"].as_str().unwrap_or("errors"))
                    .await
            }
            Some("alarm_fail_once") => {
                crate::do_rows::storage(&self.state)
                    .put("test_alarm_attempts", 0u64)
                    .await?;
                crate::do_rows::storage(&self.state)
                    .put(
                        "test_alarm_failures",
                        body["failures"].as_u64().unwrap_or(1),
                    )
                    .await?;
                crate::do_rows::storage(&self.state)
                    .put("test_alarm_probe", true)
                    .await?;
                if let Some(at) = body["runAt"].as_u64() {
                    let storage = crate::do_rows::storage(&self.state);
                    storage.delete_alarm().await?;
                    self.failed_alarm_passes.set(QUICK_ALARM_RETRIES_MS.len());
                    let failed = self.alarm_inner_at(at).await.is_err();
                    return Response::from_json(
                        &serde_json::json!({"failed":failed,"scheduled":storage.get_alarm().await?}),
                    );
                }
                rows_sql::usage_rows::set_drain_deadline(rows, Some(Date::now().as_millis() + 100))
                    .map_err(|e| Error::RustError(e.to_string()))?;
                Response::from_json(&serde_json::json!({"status":"armed"}))
            }
            Some("alarm_attempts") => Response::from_json(
                &serde_json::json!({"attempts": crate::do_rows::storage(&self.state).get::<u64>("test_alarm_attempts").await?.unwrap_or(0),"retry_delay_ms":crate::do_rows::storage(&self.state).get::<u64>("test_alarm_retry_delay").await?}),
            ),
            Some("drain") => {
                let now = body["now"]
                    .as_u64()
                    .ok_or_else(|| Error::RustError("drain needs now".into()))?;
                let mut drain_rows = rows.fork().with_request_time(now);
                let report = self.usage_drain(&mut drain_rows, now).await?;
                Response::from_json(&serde_json::json!({ "report": report }))
            }
            Some("refuse_meter") => {
                self.test_meter_delay_ms
                    .set(body["delay_ms"].as_u64().unwrap_or(0));
                self.test_refuse_meter
                    .set(body["on"].as_bool().unwrap_or(false));
                Response::from_json(&serde_json::json!({ "status": "set" }))
            }
            Some("stub") => {
                let path = body["path"].as_str().unwrap_or("/__stub/received");
                let mut init = RequestInit::new();
                init.with_method(Method::Post);
                init.with_body(Some(body["body"].to_string().into()));
                let mut stub = self
                    .env
                    .service(USAGE_INGEST_BINDING)?
                    .fetch(format!("https://usage-ingest{path}"), Some(init))
                    .await?;
                let status = stub.status_code();
                Ok(Response::from_bytes(stub.bytes().await?)?.with_status(status))
            }
            _ => Response::error("unknown test usage op", 400),
        }
    }

    async fn atomicity_probe<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        mode: &str,
    ) -> Result<Response> {
        #[cfg(feature = "test-hooks")]
        if mode == "alarm_repeat" && crate::test_hooks_enabled(&self.env) {
            let target = Date::now().as_millis() + 900_000;
            rows.counting()
                .exec_direct(
                    "UPDATE v2_tasks SET deadline=? WHERE deadline<?",
                    &[
                        rows_sql::SqlParam::try_from(target)
                            .map_err(|e| Error::RustError(e.to_string()))?,
                        rows_sql::SqlParam::Integer(rows_sql::MAX_SQL_INTEGER),
                    ],
                )
                .map_err(Error::RustError)?;
            self.rearm_publish_alarm(rows).await?;
            let scheduled = crate::do_rows::storage(&self.state).get_alarm().await?;
            let before = crate::do_rows::alarm_sets();
            self.rearm_publish_alarm(rows).await?;
            let second_sets = crate::do_rows::alarm_sets() - before;
            let after = crate::do_rows::storage(&self.state).get_alarm().await?;
            return Response::from_json(
                &serde_json::json!({"scheduled":scheduled,"after":after,"second_sets":second_sets}),
            );
        }
        if mode == "alarm_cost" {
            let statements = rows
                .counting()
                .counters()
                .phases
                .sql_statements
                .load(Ordering::SeqCst);
            let writes = rows
                .counting()
                .counters()
                .rows_written
                .load(Ordering::SeqCst);
            self.rearm_publish_alarm(rows).await?;
            return Response::from_json(
                &serde_json::json!({"statements":rows.counting().counters().phases.sql_statements.load(Ordering::SeqCst)-statements,"writes":rows.counting().counters().rows_written.load(Ordering::SeqCst)-writes}),
            );
        }
        let exec = |sql| {
            rows.counting()
                .exec_direct(sql, &[])
                .map_err(Error::RustError)
        };
        exec("CREATE TABLE IF NOT EXISTS v2_atomicity_probe(id INTEGER NOT NULL)")?;
        if mode == "errors" {
            exec("DELETE FROM v2_atomicity_probe")?;
            let failed: rows_sql::R<()> = rows.atomic(|| {
                rows.counting()
                    .exec_direct("INSERT INTO v2_atomicity_probe VALUES(1)", &[])
                    .map_err(rows_sql::RowsError::Storage)?;
                Err(rows_sql::RowsError::Storage("inner failure".into()))
            });
            if failed.is_ok() {
                return Err(Error::RustError("inner failure was swallowed".into()));
            }
            let page = rows.fork();
            crate::do_rows::storage(&self.state)
                .transaction(move |_| async move {
                    let failed: rows_sql::R<()> = page.atomic(|| {
                        page.counting()
                            .exec_direct("INSERT INTO v2_atomicity_probe VALUES(2)", &[])
                            .map_err(rows_sql::RowsError::Storage)?;
                        Err(rows_sql::RowsError::Storage("inner failure".into()))
                    });
                    if failed.is_ok() {
                        return Err(Error::RustError("inner failure was swallowed".into()));
                    }
                    page.counting()
                        .exec_direct("INSERT INTO v2_atomicity_probe VALUES(3)", &[])
                        .map_err(Error::RustError)?;
                    Ok(())
                })
                .await?;
            let page = rows.fork();
            let failed = crate::do_rows::storage(&self.state)
                .transaction(move |_| async move {
                    page.atomic(|| {
                        page.counting()
                            .exec_direct("INSERT INTO v2_atomicity_probe VALUES(4)", &[])
                            .map_err(rows_sql::RowsError::Storage)
                    })
                    .map_err(|e| Error::RustError(e.to_string()))?;
                    Err(Error::RustError("outer failure".into()))
                })
                .await;
            if failed.is_ok() {
                return Err(Error::RustError("outer failure was swallowed".into()));
            }
            let page = rows.fork();
            crate::do_rows::storage(&self.state)
                .transaction(move |_| async move {
                    page.atomic(|| {
                        page.atomic(|| {
                            page.counting()
                                .exec_direct("INSERT INTO v2_atomicity_probe VALUES(5)", &[])
                                .map_err(rows_sql::RowsError::Storage)
                        })
                    })
                    .map_err(|e| Error::RustError(e.to_string()))?;
                    Ok(())
                })
                .await?;
        }
        #[cfg(target_arch = "wasm32")]
        if mode == "panic" {
            let failed: rows_sql::R<()> = rows.atomic(|| {
                rows.counting()
                    .exec_direct("INSERT INTO v2_atomicity_probe VALUES(6)", &[])
                    .map_err(rows_sql::RowsError::Storage)?;
                panic!("injected synchronous transaction panic");
            });
            if failed.is_ok() {
                return Err(Error::RustError("panic was swallowed".into()));
            }
        }
        if mode == "resume" {
            exec("INSERT INTO v2_atomicity_probe VALUES(7)")?;
        }
        let values = rows
            .counting()
            .query_typed::<serde_json::Value>("SELECT id FROM v2_atomicity_probe ORDER BY id", &[])
            .map_err(Error::RustError)?;
        let values: Vec<_> = values.iter().map(|row| row["id"].clone()).collect();
        Response::from_json(&serde_json::json!({"ids":values}))
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn test_backup_wipe_alarm(&self) -> Result<Response> {
        self.alarm_inner().await
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn test_backup_wipe_alarm_status(&self) -> Result<Response> {
        let passes = self.v3_hooks.borrow().alarm_passes;
        let scheduled = crate::do_rows::storage(&self.state).get_alarm().await?;
        Response::from_json(&serde_json::json!({
            "passes": passes,
            "scheduled": scheduled,
        }))
    }

    pub(crate) fn maintenance_now(&self) -> u64 {
        let now = Date::now().as_millis();
        #[cfg(feature = "test-hooks")]
        let now = self.v3_hooks.borrow().clock(&self.env, now);
        now
    }

    /// Caller holds the wrapper writer lock from selection through acknowledgement.
    pub(super) async fn delete_wrapper_page<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        account: &str,
        locators: Vec<[u8; 32]>,
    ) -> Result<()> {
        if locators.is_empty() {
            return Ok(());
        }
        if crate::test_hooks_enabled(&self.env) && self.test_wrapper_delete_failure.replace(false) {
            return Err(Error::RustError(
                "injected wrapper R2 delete failure".into(),
            ));
        }
        let keys = locators
            .iter()
            .map(|locator| crate::wrapper_routes::key(account, &crate::hex(locator)))
            .collect();
        self.env
            .bucket("ENGRAM_OBJECTS")?
            .delete_multiple(keys)
            .await?;
        // A failed delete or an interrupted acknowledgement leaves the exact
        // same keys for retry. No quota change is made by this executor.
        self.in_ownership_transaction(rows, move |page| page.ack_wrapper_deletes(&locators))
            .await
            .map_err(|error| Error::RustError(error.to_string()))
    }

    async fn delete_rotated_wrappers<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        req: &Request,
    ) -> Result<()> {
        let path = req.path();
        let Some(account) = path.split('/').nth(2).and_then(hex_to_array::<16>) else {
            return Ok(());
        };
        let locators = rows
            .wrapper_delete_page(true)
            .map_err(|error| Error::RustError(error.to_string()))?;
        self.delete_retired_wrappers(rows, &hex(&account), locators)
            .await
    }

    /// Delete the bytes of copies whose ownership a committed transaction
    /// ended. The caller holds the wrapper writer lock since before then.
    pub(super) async fn delete_retired_wrappers<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        account: &str,
        locators: Vec<[u8; 32]>,
    ) -> Result<()> {
        if locators.is_empty() {
            return Ok(());
        }
        self.wrapper_wake.set(Some(true));
        // Arrange a retry before awaiting R2. An existing account alarm also
        // discovers pending deletes if this request stops here.
        if let Err(error) = self.rearm_publish_alarm(rows).await {
            console_error!("arming wrapper delete retry: {error}");
        }
        self.delete_wrapper_page(rows, account, locators).await?;
        self.refresh_wrapper_wake(rows)?;
        Ok(())
    }

    fn refresh_wrapper_wake<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<bool> {
        let pending = rows
            .wrapper_work_pending()
            .map_err(|error| Error::RustError(error.to_string()))?;
        self.wrapper_wake.set(Some(pending));
        Ok(pending)
    }

    async fn run_wrapper_retirement<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<bool> {
        let _writer = self.wrapper_writer.lock().await;
        let planned = self
            .in_ownership_transaction(rows, |page| {
                let registers = page.registers()?;
                if registers.purging
                    || (registers.account_incarnation == [0; 16] && !page.account_exists()?)
                {
                    return Ok(None);
                }
                page.prepare_publish_schema()?;
                let more_history = page.backfill_wrappers()?;
                let locators = page.wrapper_delete_page(false)?;
                if !more_history && locators.is_empty() {
                    return Ok(None);
                }
                let account = if locators.is_empty() {
                    None
                } else {
                    // Older enrollments may not have stored the R2 prefix separately.
                    Some(match page.account_identity()? {
                        Some(account) => account,
                        None => hex(&page.wrapper_genesis_account()?),
                    })
                };
                Ok(Some((registers.account_incarnation, account, locators)))
            })
            .await;
        let (incarnation, account, locators) = match planned {
            Ok(Some(page)) => page,
            Ok(None) => {
                self.wrapper_wake.set(Some(false));
                return Ok(false);
            }
            Err(rows_sql::RowsError::Conflict(_)) => return Ok(false),
            Err(error) => return Err(Error::RustError(error.to_string())),
        };
        self.wrapper_wake.set(Some(true));
        if let Some(account) = account {
            self.delete_wrapper_page(rows, &account, locators).await?;
        }
        self.refresh_wrapper_wake(rows)?;
        if let Some((_, Some(error))) = self
            .finish_request(
                rows,
                Some(incarnation),
                false,
                None,
                Some(rows_sql::metering::MeterDelta {
                    do_requests: 1,
                    ..Default::default()
                }),
            )
            .await?
        {
            console_error!("wrapper retirement usage not recorded: {error}");
        }
        Ok(true)
    }

    async fn run_unenrolled_wrapper_retirement<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<Response> {
        let _writer = self.wrapper_writer.lock().await;
        // The account may have finished enrollment while this alarm waited for
        // the upload or genesis that queued the delete. Keep its normal alarm.
        let storage_error = |error: rows_sql::RowsError| Error::RustError(error.to_string());
        if self.purge_runtime_state().await?.0.is_some() || self.is_account_deleted()? {
            return Response::ok("account purging");
        }
        if rows.account_exists().map_err(storage_error)? {
            self.rearm_publish_alarm(rows).await?;
            return Response::ok("account enrolled");
        }
        let locators = match rows.wrapper_delete_page(false) {
            Ok(locators) => locators,
            Err(rows_sql::RowsError::Storage(error))
                if error.contains("no such table: v2_wrapper_deletes") =>
            {
                Vec::new()
            }
            Err(error) => return Err(storage_error(error)),
        };
        if locators.is_empty() {
            crate::do_rows::storage(&self.state).delete_alarm().await?;
            return Response::ok("account not found");
        }
        let account = rows
            .account_identity()
            .map_err(storage_error)?
            .ok_or_else(|| Error::RustError("missing bootstrap wrapper account identity".into()))?;
        crate::do_rows::route("bootstrap-wrapper-retirement");
        if let Err(error) = self.delete_wrapper_page(rows, &account, locators).await {
            console_error!("retrying bootstrap wrapper retirement: {error}");
            crate::bootstrap_wrappers::arm_retry(self).await?;
            return Response::ok("bootstrap wrapper retirement retry");
        }
        if !rows
            .wrapper_delete_page(false)
            .map_err(storage_error)?
            .is_empty()
        {
            crate::bootstrap_wrappers::arm(self).await?;
        }
        Response::ok("bootstrap wrapper retirement page")
    }

    async fn alarm_inner(&self) -> Result<Response> {
        self.alarm_inner_at(self.maintenance_now()).await
    }

    #[cfg(feature = "test-hooks")]
    fn is_erase_alarm_test(&self, req: &Request) -> Result<bool> {
        Ok(crate::test_hooks_enabled(&self.env)
            && req.method() == Method::Post
            && req.path().ends_with("/test-usage")
            && req.url()?.query() == Some("erase-alarm=1"))
    }

    async fn alarm_inner_at(&self, now: u64) -> Result<Response> {
        let result = self.alarm_work_at(now).await;
        if result.is_err() {
            if let Err(error) = self.rearm_failed_alarm(now).await {
                console_error!("account alarm retry could not be scheduled: {error}");
            }
        } else {
            self.failed_alarm_passes.set(0);
        }
        // The hourly report is an alarm's last work. Registers that can't be
        // read fail every alarm long before that, and this is just the account
        // that has something to report. However often the alarm is retried, at
        // most one report an hour is sent.
        if result.is_err() && self.cleanup_halt_reported() && !self.is_account_deleted()? {
            #[cfg(target_arch = "wasm32")]
            let backend = Arc::new(self.worker_sql.clone());
            #[cfg(not(target_arch = "wasm32"))]
            let backend = Arc::new(rows_sql::MockSqlBackend::new());
            let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
            let mut rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
                .with_request_time(now);
            self.maybe_send_account_state(&mut rows, now).await;
        }
        result
    }

    async fn rearm_failed_alarm(&self, now: u64) -> Result<()> {
        let storage = crate::do_rows::storage(&self.state);
        // Setting the next alarm can suppress the runtime's short retries.
        // Store each of those wakes ourselves, then keep looking every fifteen
        // minutes. Eviction can restart the short pauses but cannot lose a wake.
        let failures = self.failed_alarm_passes.get();
        let delay = QUICK_ALARM_RETRIES_MS
            .get(failures)
            .copied()
            .unwrap_or(15 * 60 * 1000);
        self.failed_alarm_passes
            .set((failures + 1).min(QUICK_ALARM_RETRIES_MS.len()));
        let target = now
            .saturating_add(delay)
            .max(Date::now().as_millis().saturating_add(1)) as i64;
        if storage.get_alarm().await?.is_none_or(|at| at > target) {
            storage
                .set_alarm(ScheduledTime::new(js_sys::Date::new(
                    &worker::wasm_bindgen::JsValue::from_f64(target as f64),
                )))
                .await?;
        }
        Ok(())
    }

    async fn alarm_work_at(&self, now: u64) -> Result<Response> {
        if !self.is_account_deleted()? {
            self.ensure_claim_schema()?;
        }
        #[cfg(feature = "test-hooks")]
        if crate::test_hooks_enabled(&self.env) {
            self.v3_hooks.borrow_mut().alarm_passes += 1;
        }
        if crate::test_hooks_enabled(&self.env)
            && crate::do_rows::storage(&self.state)
                .get::<bool>("test_alarm_probe")
                .await?
                == Some(true)
        {
            crate::do_rows::route("test-alarm-probe");
            let attempts = crate::do_rows::storage(&self.state)
                .get::<u64>("test_alarm_attempts")
                .await?
                .unwrap_or(0)
                + 1;
            let at = Date::now().as_millis();
            if let Some(previous) = crate::do_rows::storage(&self.state)
                .get::<u64>("test_alarm_attempt_at")
                .await?
                .filter(|_| attempts > 1)
            {
                crate::do_rows::storage(&self.state)
                    .put("test_alarm_retry_delay", at.saturating_sub(previous))
                    .await?;
            }
            crate::do_rows::storage(&self.state)
                .put("test_alarm_attempt_at", at)
                .await?;
            crate::do_rows::storage(&self.state)
                .put("test_alarm_attempts", attempts)
                .await?;
            let failures = crate::do_rows::storage(&self.state)
                .get::<u64>("test_alarm_failures")
                .await?
                .unwrap_or(0);
            if failures > 0 {
                crate::do_rows::storage(&self.state)
                    .put("test_alarm_failures", failures - 1)
                    .await?;
                return Err(Error::RustError("injected early alarm failure".into()));
            }
            crate::do_rows::storage(&self.state)
                .delete("test_alarm_probe")
                .await?;
            return Response::ok("alarm retry completed");
        }
        if let (Some(followup), _) = self.purge_runtime_state().await? {
            if !followup.ready || followup.deadline <= now {
                crate::do_rows::route("purge-followup");
                crate::do_rows::page(false);
                return self.purge_followup(followup, now).await;
            }
            // A wiped account still owns its delayed late-upload sweep.
            crate::do_rows::storage(&self.state)
                .set_alarm(followup.deadline.saturating_sub(now).max(1) as i64)
                .await?;
        }
        if self.is_account_deleted()? {
            return Response::ok("account deleted");
        }
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.worker_sql.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        #[cfg(feature = "test-hooks")]
        let _trace =
            crate::test_hooks_enabled(&self.env).then(|| crate::v3::store::trace_scope(&counters));
        let mut rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
            .with_product_meters(self.product_meters, false)
            .with_request_time(now)
            .with_schema_state(Arc::clone(&self.schema_ready));
        let removal = rows
            .account_removal()
            .map_err(|e| Error::RustError(e.to_string()))?;
        if removal.is_some_and(|removal| removal.purging)
            && matches!(self.purge_runtime_state().await?, (None, false))
        {
            crate::do_rows::route("purge-objects");
            crate::do_rows::page(false);
            return self.continue_signed_purge(&rows).await;
        }
        let account_state = removal.map(|removal| removal.backup_wiping);
        if account_state.is_none()
            && crate::do_rows::storage(&self.state)
                .get::<u64>("purge_usage_frozen_at")
                .await?
                .is_none()
        {
            return self.run_unenrolled_wrapper_retirement(&rows).await;
        }
        if account_state == Some(false) && self.run_wrapper_retirement(&rows).await? {
            crate::do_rows::route("wrapper-retirement");
            crate::do_rows::page(false);
            self.rearm_publish_alarm(&rows).await?;
            return Response::ok("wrapper retirement page");
        }
        if account_state.is_some() {
            // Retired agent data is independent of live account work. Even a
            // failed page must leave this invocation free to run other tasks.
            self.run_retired_agent_sync_cleanup(&rows, now);
            self.prepare_retired_stream_cleanup(&rows, now)
                .map_err(|error| Error::RustError(error.to_string()))?;
            if !self.retired_stream_cleanup_complete.get() {
                match crate::v3::retired_streams::run_due(&rows, now)
                    .map_err(|error| Error::RustError(error.to_string()))?
                {
                    crate::v3::retired_streams::Run::Idle => {}
                    crate::v3::retired_streams::Run::Complete => {
                        self.retired_stream_cleanup_complete.set(true);
                    }
                    crate::v3::retired_streams::Run::Page => {
                        crate::do_rows::route("retired-stream-cleanup");
                        crate::do_rows::page(false);
                        // Arm directly instead of running schema backfills: a backup
                        // wipe may be waiting for this cleanup before its first page.
                        crate::v3::wipe::arm(self).await?;
                        return Response::ok("retired stream cleanup page");
                    }
                }
            }
        }
        if account_state == Some(true) {
            self.maybe_send_account_state(&mut rows, now).await;
            return crate::v3::wipe::alarm(
                crate::v3::routes::AlarmTask::BackupWipe,
                &rows,
                self,
                now,
            )
            .await;
        }
        self.prepare_alarm_tasks(&rows, now, false)
            .map_err(|error| Error::RustError(error.to_string()))?;
        self.stage_metering_override(&rows);
        if let Some(response) = crate::v3::wipe::drain(&rows, self, now).await? {
            self.rearm_publish_alarm(&rows).await?;
            return Ok(response);
        }
        if let Some(crate::v3::alarms::Completion {
            response,
            incarnation,
            started_wipe,
        }) = crate::v3::alarms::run_due(&rows, self, now).await?
        {
            if started_wipe {
                crate::v3::wipe::arm(self).await?;
                return Ok(response);
            }
            if let Some(incarnation) =
                incarnation.filter(|_| (200..300).contains(&response.status_code()))
            {
                let extra = rows_sql::metering::MeterDelta {
                    do_requests: 1,
                    ..Default::default()
                };
                match self
                    .finish_request(&rows, Some(incarnation), false, None, Some(extra))
                    .await
                {
                    Ok(Some((_, Some(error)))) => {
                        console_error!("maintenance usage not recorded: {error}");
                    }
                    Err(error) => console_error!("maintenance usage not recorded: {error}"),
                    _ => {}
                }
            }
            // A maintenance page can open a usage hour and arm its drain.
            self.rearm_publish_alarm(&rows).await?;
            #[cfg(feature = "test-hooks")]
            let response = if crate::test_hooks_enabled(&self.env) {
                let mut response = response;
                response.headers_mut().set(
                    "x-engram-test-maintenance-reads",
                    &rows.counting().counters().snapshot().rows_read.to_string(),
                )?;
                response
            } else {
                response
            };
            return Ok(response);
        }
        if crate::do_rows::storage(&self.state)
            .get::<u64>("purge_usage_frozen_at")
            .await?
            .is_some()
        {
            crate::do_rows::route("purge-usage");
            self.usage_drain(&mut rows, now).await?;
            self.rearm_publish_alarm(&rows).await?;
            return Response::ok("terminal purge usage retry");
        }

        let drain_due = rows_sql::usage_rows::drain_due(&rows, now)
            .map_err(|error| Error::RustError(error.to_string()))?;
        let drained;
        let message = if drain_due {
            // Lowest priority: late facts are legal, so the drain yields to
            // every storage obligation.
            drained = true;
            crate::do_rows::route("usage-drain");
            let report = self.usage_drain(&mut rows, now).await?;
            format!("usage drain: {report}")
        } else {
            // A state-only wake is reporting overhead, not billable account work.
            let tried_backup_started =
                crate::backup_started::retry_due(&self.env, &rows, now).await;
            drained = self.account_state_enabled() || tried_backup_started;
            crate::do_rows::route(if tried_backup_started {
                "backup-started"
            } else if drained {
                "account-state"
            } else {
                "idle"
            });
            "no row task due".to_owned()
        };
        // Reporting-only wakes are not billed. Metering the drain would open
        // a new usage hour and keep an idle account waking hourly forever.
        if !drained {
            let extra = rows_sql::metering::MeterDelta {
                do_requests: 1,
                ..Default::default()
            };
            if let Err(error) = self.persist_request_usage(&rows, extra, now).await {
                console_error!("alarm usage not recorded: {error}");
            }
        } else if !drain_due {
            let mut deferred = self.deferred_reads.lock().await;
            let buffered = *deferred;
            if !buffered.1.is_empty()
                && self
                    .in_row_transaction(&rows, move |page| {
                        Self::persist_alarm_reads(page, buffered, now)
                    })
                    .await
                    .map_err(|error| Error::RustError(error.to_string()))?
            {
                *deferred = Default::default();
            }
        }
        self.maybe_send_account_state(&mut rows, now).await;
        self.rearm_publish_alarm(&rows).await?;
        Response::ok(message)
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn run_v3_alarm<B: rows_sql::SqlBackend + 'static>(
        &self,
        task: crate::v3::routes::AlarmTask,
        rows: &rows_sql::SqlRows<B>,
        now: u64,
    ) -> Result<Response> {
        use crate::v3::{self, routes::AlarmTask};
        if task != AlarmTask::BackupWipe
            && v3::wipe::active(rows).map_err(|e| Error::RustError(e.to_string()))?
        {
            return Response::ok("backup wipe in progress");
        }
        match task {
            AlarmTask::PublishExpiry | AlarmTask::ResolveAbandoned => {
                v3::settlement::alarm(task, rows, self, now).await
            }
            AlarmTask::Retention | AlarmTask::PinSweep | AlarmTask::GenerationRemoval => {
                let response = v3::retention::alarm(task, rows, self, now).await;
                self.rearm_publish_alarm(rows).await?;
                response
            }
            AlarmTask::Sweep => {
                let response = v3::sweep::alarm(task, rows, self, now).await?;
                self.rearm_publish_alarm(rows).await?;
                Ok(response)
            }
            AlarmTask::IndexExpiry => v3::sessions::alarm(rows, self, now).await,
            AlarmTask::BackupWipe | AlarmTask::Purge => {
                v3::wipe::alarm(task, rows, self, now).await
            }
        }
    }

    pub(crate) async fn sweep_frozen(&self) -> Result<bool> {
        #[cfg(target_arch = "wasm32")]
        {
            let rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(
                Arc::new(self.worker_sql.clone()),
                rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge)),
            ));
            if crate::v3::wipe::active(&rows).map_err(|e| Error::RustError(e.to_string()))? {
                return Ok(true);
            }
        }
        let (followup, frozen) = self.purge_runtime_state().await?;
        Ok(frozen || followup.is_some_and(|f| !f.ready))
    }

    /// One run of the usage drain: seal completed hours into pending facts,
    /// send at most `MAX_INGEST_BATCH` of them to the ledger's ingest, apply
    /// the per-fact outcome vector, and set the next deadline. Returns a
    /// one-line report.
    async fn usage_drain<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &mut rows_sql::SqlRows<B>,
        now: u64,
    ) -> Result<serde_json::Value> {
        let _writer = self.usage_writer.lock().await;
        if self.is_account_deleted()? {
            return Ok(serde_json::json!({"sent": 0}));
        }
        let result = self.usage_facts_drain(rows, now).await;
        crate::backup_started::retry_due(&self.env, rows, now).await;
        self.maybe_send_account_state(rows, now).await;
        result
    }

    fn account_state_enabled(&self) -> bool {
        self.env
            .var("ENGRAM_ACCOUNT_STATE")
            .is_ok_and(|value| value.to_string() == "1")
    }

    /// The receiver refuses a whole record that has a member it doesn't know,
    /// so a halted or stuck cleanup is reported only once the receiver knows it.
    fn cleanup_halt_reported(&self) -> bool {
        self.env
            .var("ENGRAM_REPORT_CLEANUP_HALT")
            .is_ok_and(|value| value.to_string() == "1")
    }

    async fn maybe_send_account_state<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &mut rows_sql::SqlRows<B>,
        now: u64,
    ) {
        if !self.account_state_enabled() {
            return;
        }
        let mut account = "unknown".to_owned();
        let prepared = (|| -> rows_sql::R<Option<String>> {
            if !rows.account_exists()? {
                return Ok(None);
            }
            if rows.account_removal()?.is_some_and(|r| r.purging) {
                return Ok(None);
            }
            let Some(identity) = rows.account_identity()? else {
                return Ok(None);
            };
            account = rows_sql::metering::account_ulid(crate::decode_hex(&identity).ok_or_else(
                || rows_sql::RowsError::InvalidInput("invalid account identity".into()),
            )?);
            let hour = now / crate::account_state::HOUR_MS;
            if rows
                .account_state_attempt_hour()?
                .is_some_and(|last| last >= hour)
            {
                return Ok(None);
            }
            // Persist before the call: refusals, timeouts and restarts must not
            // retry inside an hour. Missed hours are never backfilled.
            rows.apply(&[rows_sql::Effect::AccountStateAttempt(hour)])?;
            let started = rows_sql::wall_clock_ms();
            use crate::v3::sweep;
            let reports_problems = self.cleanup_halt_reported();
            let mut record = if reports_problems && sweep::figures_mismatch(rows)? {
                let figures = sweep::clamped_figures(rows)?;
                crate::account_state::from_figures(rows, figures, account.clone(), now)?
            } else {
                let registers = rows.registers()?;
                if !registers.v3_ready && crate::v3::wipe::unfinished(rows)? {
                    crate::account_state::wiping(&registers, account.clone(), now)
                } else {
                    use engram_core::cloud::v3::store::Store;
                    let counters = crate::v3::store::SqlStore::existing(rows)
                        .registers()
                        .map_err(|e| rows_sql::RowsError::Storage(e.code().into()))?;
                    crate::account_state::build(rows, &counters, account.clone(), now)?
                }
            };
            if reports_problems {
                record.cleanup_halted =
                    sweep::dated_problem(rows, now)?.map(|(reason, since_ms)| {
                        crate::account_state::CleanupHalted { reason, since_ms }
                    });
            }
            if rows_sql::wall_clock_ms().saturating_sub(started)
                > crate::account_state::READ_BUDGET_MS
            {
                return Err(rows_sql::RowsError::Storage(
                    "account_state_read_budget_exceeded".into(),
                ));
            }
            serde_json::to_string(&record)
                .map(Some)
                .map_err(|error| rows_sql::RowsError::Storage(error.to_string()))
        })();
        match prepared {
            Ok(Some(body)) => match crate::account_state::send(&self.env, &body).await {
                Ok(None) => {}
                Ok(Some(refusal)) => console_error!(
                    "account_state_refused account={} status={} code={}",
                    account,
                    refusal.status,
                    refusal.code
                ),
                Err(error) => console_error!(
                    "account_state_rpc_error account={} status=0 code=rpc_error error={}",
                    account,
                    error
                ),
            },
            Ok(None) => {}
            Err(error) => console_error!(
                "account_state_snapshot_error account={} status=0 code=snapshot_error error={}",
                account,
                error
            ),
        }
    }

    async fn usage_facts_drain<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &mut rows_sql::SqlRows<B>,
        now: u64,
    ) -> Result<serde_json::Value> {
        use rows_sql::metering::MAX_INGEST_BATCH;
        use rows_sql::usage_rows as usage;
        let failed = |error: rows_sql::RowsError| Error::RustError(error.to_string());
        let watermark_before_seal = rows.usage_meta().map_err(failed)?.watermark;
        let seal_at = crate::do_rows::storage(&self.state)
            .get::<u64>("purge_usage_frozen_at")
            .await?
            .unwrap_or(now);
        let sealed = {
            let mut deferred = self.deferred_reads.lock().await;
            let buffered = *deferred;
            let (persisted, report) = self
                .in_row_transaction(rows, move |page| {
                    let persisted = Self::persist_alarm_reads(page, buffered, now)?;
                    Ok((persisted, usage::seal_and_fold(page, seal_at)?))
                })
                .await
                .map_err(failed)?;
            if persisted {
                *deferred = Default::default();
            }
            report
        };
        let account = rows.account_identity().map_err(failed)?;
        let facts = usage::pending_batch(rows, MAX_INGEST_BATCH).map_err(failed)?;
        let meta = rows.usage_meta().map_err(failed)?;
        if let Some(deadline) = usage::held_recheck_deadline(&meta) {
            usage::schedule_held_seal(rows, now).map_err(failed)?;
            crate::do_rows::outcome("retry");
            if deadline > now {
                usage::set_drain_deadline(rows, Some(deadline)).map_err(failed)?;
                return Ok(
                    serde_json::json!({"sealed":sealed.facts_added,"sent":0,"next":deadline,"held":meta.refused}),
                );
            }
        }
        let (batch, sent) = match usage::prepare_drain_batch(
            rows,
            &meta,
            account.as_deref(),
            &facts,
            now,
        )
        .map_err(failed)?
        {
            usage::DrainBatch::Idle => {
                let deadline = usage::next_drain_deadline(rows, now, true).map_err(failed)?;
                usage::set_drain_deadline(rows, deadline).map_err(failed)?;
                return Ok(
                    serde_json::json!({"sealed": sealed.facts_added, "sent": 0, "next": deadline}),
                );
            }
            usage::DrainBatch::NeedsIdentity => {
                usage::set_drain_deadline(rows, Some(now + usage::DRAIN_RETRY_MS))
                    .map_err(failed)?;
                crate::do_rows::outcome("retry");
                return Ok(
                    serde_json::json!({"sealed": sealed.facts_added, "sent": 0, "waiting": "account identity"}),
                );
            }
            usage::DrainBatch::Ready(prepared) => prepared,
        };
        if meta.refused.is_some() {
            // Commit the check time before the network await so another drain cannot duplicate it.
            usage::record_held_recheck(rows, now).map_err(failed)?;
        }
        let fields = usage::BatchFields::of(&batch);
        let result = match self.send_usage_batch(&batch).await {
            Ok(UsageBatchReply::Accepted(response)) => {
                // HTTP 200 ends the batch-level hold even if its outcome vector is malformed.
                usage::clear_ledger_hold(rows).map_err(failed)?;
                response.map_err(Error::RustError)
            }
            Ok(UsageBatchReply::AccountNotActive) => {
                usage::hold_inactive_ledger(rows, now, watermark_before_seal).map_err(failed)?;
                crate::do_rows::outcome("retry");
                return Ok(
                    serde_json::json!({"sealed":sealed.facts_added,"sent":batch.events.len(),"held":rows.usage_meta().map_err(failed)?.refused,"next":now.saturating_add(usage::LEDGER_RECHECK_MS)}),
                );
            }
            Ok(UsageBatchReply::Rejected { status, body }) => Err(Error::RustError(format!(
                "ingest answered {status}: {body}"
            ))),
            Err(error) => Err(error),
        };
        match result {
            Ok(response) => {
                let credit = if crate::credit::enabled(&self.env) {
                    response
                        .credit
                        .clone()
                        .and_then(crate::credit::Credit::decode)
                } else {
                    None
                };
                let report = self
                    .in_row_transaction(rows, move |page| {
                        let report = usage::apply_outcomes(page, &sent, &response, fields, now)?;
                        if let Some(credit) = &credit {
                            crate::credit::observe(page, credit, 0)?;
                        }
                        let progressed = report.settled + report.flagged > 0;
                        let start_retry = report
                            .retry_starts
                            .then(|| now.saturating_add(usage::DRAIN_RETRY_MS));
                        let next = usage::next_drain_deadline(page, now, progressed)?
                            .into_iter()
                            .chain(start_retry)
                            .min();
                        usage::set_drain_deadline(page, next)?;
                        crate::do_rows::page(
                            next.is_none_or(|deadline| deadline > now.saturating_add(1)),
                        );
                        Ok(report)
                    })
                    .await
                    .map_err(failed)?;
                if report.flagged > 0 {
                    console_error!(
                        "usage ingest refused {} facts; they are flagged in the buffer",
                        report.flagged
                    );
                }
                // Incidents, not failures: the facts above were applied.
                // engram never changes its metered_since to match the ledger.
                if report.new_service_start_incident {
                    console_error!(
                        "USAGE INCIDENT: the ledger answered {} for meteredSince {}; it reports {}. engram keeps its value and keeps sending facts",
                        report.metered_since_outcome.as_deref().unwrap_or("?"),
                        batch.metered_since.as_deref().unwrap_or("?"),
                        report.metered_since_stored.as_deref().unwrap_or("no stored instant")
                    );
                }
                for incident in &report.new_resource_start_incidents {
                    let sent = &batch.metered_since_by_resource[&incident.resource];
                    if incident.no_origin {
                        console_error!(
                            "USAGE INCIDENT: the ledger refused meteredSinceByResource {} {}; no resource origin was recorded. engram keeps its value",
                            incident.resource, sent
                        );
                    } else {
                        console_error!(
                            "USAGE INCIDENT: the ledger answered {} for meteredSinceByResource {} {}; it reports {}. engram keeps its value",
                            incident.outcome, incident.resource, sent, incident.stored.as_deref().unwrap_or("no stored instant")
                        );
                    }
                }
                if report.watermark_outcome.as_deref() == Some("not_applied") {
                    console_error!(
                        "USAGE INCIDENT: the ledger did not apply watermark {}; all facts in the batch were rejected",
                        batch.watermark_through_hour.as_deref().unwrap_or("?")
                    );
                }
                if report.watermark_incident
                    && report.watermark_outcome.as_deref() != Some("not_applied")
                {
                    console_error!(
                        "USAGE INCIDENT: the ledger's watermark {} is ahead of engram's emitted watermark {}",
                        report.watermark_stored.as_deref().unwrap_or("?"),
                        rows_sql::metering::iso_hour(report.watermark)
                    );
                }
                Ok(serde_json::json!({
                    "sealed": sealed.facts_added,
                    "sent": batch.events.len(),
                    "settled": report.settled,
                    "flagged": report.flagged,
                    "retry": report.retry,
                    "watermark": report.watermark,
                    "metered_since": report.metered_since_outcome,
                    "ledger_watermark": report.watermark_outcome,
                    "ledger_watermark_incident": report.watermark_incident,
                }))
            }
            Err(error)
                if batch.events.is_empty()
                    && error.to_string().contains("ingest answered 400:")
                    && error.to_string().contains("empty batch") =>
            {
                console_error!("USAGE INCIDENT: ledger does not accept zero-fact batches yet");
                usage::record_empty_batch_unsupported(rows, now).map_err(failed)?;
                let deadline = usage::next_drain_deadline(rows, now, true).map_err(failed)?;
                usage::set_drain_deadline(rows, deadline).map_err(failed)?;
                Ok(serde_json::json!({
                    "sealed": sealed.facts_added,
                    "sent": 0,
                    "next": deadline,
                    "error": "ledger does not accept zero-fact batches yet",
                }))
            }
            Err(error) => {
                // Nothing was settled: every fact stays pending for the retry.
                crate::do_rows::outcome("retry");
                console_error!("usage ingest unavailable: {error}");
                usage::set_drain_deadline(rows, Some(now + usage::DRAIN_RETRY_MS))
                    .map_err(failed)?;
                Ok(serde_json::json!({
                    "sealed": sealed.facts_added,
                    "sent": batch.events.len(),
                    "error": crate::internal_error_details("usage ingest", &error)?,
                }))
            }
        }
    }

    /// POST one batch to the ledger's ingest entrypoint. Any status but 200
    /// is a batch-level failure (malformed batch, inactive account, ledger
    /// contention): no fact is settled by it.
    async fn send_usage_batch(
        &self,
        batch: &rows_sql::metering::IngestBatch,
    ) -> Result<UsageBatchReply> {
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        let headers = Headers::new();
        headers.set("content-type", "application/json")?;
        init.with_headers(headers);
        init.with_body(Some(serde_json::to_string(batch)?.into()));
        let mut response = self
            .env
            .service(USAGE_INGEST_BINDING)?
            .fetch("https://usage-ingest/v1/usage/ingest", Some(init))
            .await?;
        let status = response.status_code();
        let text = response.text().await?;
        if status == 200 {
            return Ok(UsageBatchReply::Accepted(
                serde_json::from_str(&text).map_err(|error| error.to_string()),
            ));
        }
        if rows_sql::usage_rows::inactive_account_reply(status, &text) {
            return Ok(UsageBatchReply::AccountNotActive);
        }
        Ok(UsageBatchReply::Rejected { status, body: text })
    }

    /// Run synchronous row work inside one storage transaction, so a page
    /// that applies several effect batches commits all of them or none.
    async fn in_row_transaction<B, T, F>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        work: F,
    ) -> rows_sql::R<T>
    where
        B: rows_sql::SqlBackend + 'static,
        T: 'static,
        F: FnOnce(&mut rows_sql::SqlRows<B>) -> rows_sql::R<T> + 'static,
    {
        self.in_transaction(rows, false, true, work).await
    }

    /// Re-read the durable purge fence in the same transaction as ownership.
    /// A request admitted before purge may resume from R2 after the wipe.
    pub(crate) async fn in_ownership_transaction<B, T, F>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        work: F,
    ) -> rows_sql::R<T>
    where
        B: rows_sql::SqlBackend + 'static,
        T: 'static,
        F: FnOnce(&mut rows_sql::SqlRows<B>) -> rows_sql::R<T> + 'static,
    {
        self.in_transaction(rows, true, true, work).await
    }

    /// `in_ownership_transaction` without the backup-wipe fence, for the
    /// writes a device's token mint and sealed sync make while a wipe runs.
    /// The wipe keeps the consumed nonces and reader reports. Every other
    /// writer keeps the fence.
    pub(crate) async fn in_wipe_admitted_transaction<B, T, F>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        work: F,
    ) -> rows_sql::R<T>
    where
        B: rows_sql::SqlBackend + 'static,
        T: 'static,
        F: FnOnce(&mut rows_sql::SqlRows<B>) -> rows_sql::R<T> + 'static,
    {
        self.in_transaction(rows, true, false, work).await
    }

    async fn in_transaction<B, T, F>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        ownership: bool,
        wipe_fence: bool,
        work: F,
    ) -> rows_sql::R<T>
    where
        B: rows_sql::SqlBackend + 'static,
        T: 'static,
        F: FnOnce(&mut rows_sql::SqlRows<B>) -> rows_sql::R<T> + 'static,
    {
        let work = move |page: &mut rows_sql::SqlRows<B>| -> rows_sql::R<_> {
            Ok((work(page)?, page.take_wrapper_refund_mismatch()))
        };
        #[cfg(target_arch = "wasm32")]
        let (value, mismatch) = {
            let outcome = std::rc::Rc::new(RefCell::new(None));
            let captured = std::rc::Rc::clone(&outcome);
            let mut write_rows = rows.fork();
            let transaction = crate::do_rows::storage(&self.state)
                .transaction(move |txn| async move {
                    match account_erase::record(&write_rows) {
                        Ok(Some(_)) => {
                            *captured.borrow_mut() =
                                Some(Err(rows_sql::RowsError::Conflict("account_deleted".into())));
                            return Err(Error::RustError("account deleted".into()));
                        }
                        Err(error) => return Err(Error::RustError(error.to_string())),
                        Ok(None) => {}
                    }
                    if ownership {
                        let entries = txn
                            .list_with_options(ListOptions::new().prefix("purge_followup").limit(1))
                            .await?;
                        if let Err(error) =
                            purge_lifecycle::refuse_ownership(entries.has(&"purge_followup".into()))
                        {
                            *captured.borrow_mut() = Some(Err(error));
                            return Err(Error::RustError(
                                "ownership refused during purge follow-up".into(),
                            ));
                        }
                    }
                    let result = if wipe_fence {
                        write_rows.with_backup_wipe_fence(work)
                    } else {
                        work(&mut write_rows)
                    };
                    let refused = result.is_err();
                    *captured.borrow_mut() = Some(result);
                    if refused {
                        Err(Error::RustError("row transaction refused".into()))
                    } else {
                        Ok(())
                    }
                })
                .await;
            let result = outcome.borrow_mut().take();
            rows_sql::transaction_outcome(transaction.map_err(|error| error.to_string()), result)?
        };
        #[cfg(not(target_arch = "wasm32"))]
        let (value, mismatch) = {
            let _ = ownership;
            let mut write_rows = rows.fork();
            if wipe_fence {
                write_rows.with_backup_wipe_fence(work)
            } else {
                work(&mut write_rows)
            }?
        };
        if let Some(mismatch) = mismatch {
            crate::do_rows::log_line(&format!(
                "{{\"engram_wrapper_refund_mismatch\":1,\"retired_bytes\":{},\"used_bytes\":{},\"wrapper_bytes\":{}}}",
                mismatch.retired_bytes, mismatch.used_bytes, mismatch.wrapper_bytes
            ));
        }
        Ok(value)
    }
}

impl EngramAccountDo {
    #[cfg(feature = "test-hooks")]
    async fn test_alarms_paused(&self) -> Result<bool> {
        if !crate::test_hooks_enabled(&self.env) {
            return Ok(false);
        }
        Ok(crate::do_rows::storage(&self.state)
            .get::<bool>("test_v3_manual_alarms")
            .await?
            .unwrap_or(false))
    }

    /// Persist only the test control so an eviction during a large fixture
    /// cannot silently resume alarms and consume the work being measured.
    #[cfg(feature = "test-hooks")]
    pub(crate) async fn pause_test_alarms(&self, paused: bool) -> Result<()> {
        if crate::test_hooks_enabled(&self.env) {
            crate::do_rows::storage(&self.state)
                .put("test_v3_manual_alarms", paused)
                .await?;
            if paused {
                crate::do_rows::storage(&self.state).delete_alarm().await?;
            }
        }
        Ok(())
    }

    fn attach_test_counters(
        &self,
        mut response: Response,
        counters: &rows_sql::RequestCounters,
    ) -> Result<Response> {
        if crate::test_hooks_enabled(&self.env) {
            let snapshot = counters.snapshot();
            let headers = response.headers_mut();
            headers.set(rows_sql::HEADER_ROWS_READ, &snapshot.rows_read.to_string())?;
            headers.set(
                rows_sql::HEADER_ROWS_WRITTEN,
                &snapshot.rows_written.to_string(),
            )?;
            headers.set(
                rows_sql::HEADER_PEAK_ROWS,
                &snapshot.peak_rows_materialised.to_string(),
            )?;
            headers.set(
                rows_sql::HEADER_RESIDUAL_ROWS,
                &snapshot.residual_live_rows.to_string(),
            )?;
            headers.set(rows_sql::HEADER_INSTANCE_NONCE, &snapshot.instance_nonce)?;
            #[cfg(feature = "test-hooks")]
            if let Some(id) = crate::v3::store::trace_id(counters) {
                headers.set("x-engram-v3-trace-id", &id.to_string())?;
            }
            #[cfg(all(feature = "test-hooks", target_arch = "wasm32"))]
            {
                let memory = worker::wasm_bindgen::memory();
                let buffer = worker::js_sys::Reflect::get(&memory, &"buffer".into())?;
                let bytes = worker::js_sys::Reflect::get(&buffer, &"byteLength".into())?
                    .as_f64()
                    .ok_or_else(|| Error::RustError("WASM memory size unavailable".into()))?;
                headers.set("x-engram-wasm-memory-bytes", &format!("{bytes:.0}"))?;
            }
        }
        Ok(response)
    }
}

impl PurgeBackend for EngramAccountDo {
    async fn list_purge_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<PurgePage> {
        if crate::test_hooks_enabled(&self.env) && self.test_purge_list_failure.get() {
            return Err(Error::RustError("injected R2 list failure".into()));
        }
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let mut listing = bucket.list().prefix(prefix.to_owned()).limit(limit);
        if let Some(cursor) = cursor {
            listing = listing.cursor(cursor.to_owned());
        }
        let listed = listing.execute().await?;
        Ok(PurgePage {
            keys: listed
                .objects()
                .into_iter()
                .map(|object| object.key().to_owned())
                .collect(),
            truncated: listed.truncated(),
            cursor: listed.cursor(),
        })
    }

    async fn delete_purge_keys(&self, keys: Vec<String>) -> Result<()> {
        self.env
            .bucket("ENGRAM_OBJECTS")?
            .delete_multiple(keys)
            .await
    }
}

use crate::{decode_hex as hex_to_array, hex};

/// Whether a runtime-test control must be refused. Each control answers 404,
/// as an unknown route would, unless `crate::test_hooks_enabled` holds: a
/// build with the `test-hooks` feature running with the `TEST_ROW_COUNTERS`
/// binding. A deploy build has neither.
fn refuses_test_route(path: &str, test_binding: bool) -> bool {
    !test_binding
        && (path.ends_with("/test-usage")
            || path.ends_with("/test-retain-row")
            || path.ends_with("/test-session-state"))
}

/// The routes a running backup wipe still serves, besides `/sync` and
/// `/sync-challenge` (served on their own path above). Each touches only rows
/// the wipe keeps:
/// - `POST /auth` (worker-token mint) reads the control head, registers,
///   reseed state and roster key bindings, and records its nonce and control
///   reader report;
/// - `GET /chain` reads `v2_control_chain`;
/// - `GET /roster` reads `v2_roster`, the control head and registers.
///
/// A device needs all three to recover a token that expires mid-wipe: the
/// mint is refused at the head its own wipe act moved, so it syncs, verifies
/// the chain and roster, and mints again. `POST /roster` (a control append)
/// and every other route stay fenced.
fn admitted_during_backup_wipe(method: &Method, path: &str) -> bool {
    match method {
        Method::Post => path.ends_with("/auth"),
        Method::Get => path.ends_with("/chain") || path.ends_with("/roster"),
        _ => false,
    }
}

#[cfg(test)]
#[test]
fn backup_wipe_admits_only_mint_and_chain_reads() {
    let account = "https://do/account/0123456789abcdef0123456789abcdef";
    for (method, route) in [
        (Method::Post, "auth"),
        (Method::Get, "chain"),
        (Method::Get, "roster"),
    ] {
        assert!(
            admitted_during_backup_wipe(&method, &format!("{account}/{route}")),
            "{method:?} {route}"
        );
    }
    for (method, route) in [
        (Method::Get, "state"),
        (Method::Get, "generations"),
        (Method::Post, "roster"),
        (Method::Post, "publish"),
        (Method::Post, "lifecycle"),
        (Method::Post, "session"),
        (Method::Delete, "purge"),
    ] {
        assert!(
            !admitted_during_backup_wipe(&method, &format!("{account}/{route}")),
            "{method:?} {route}"
        );
    }
}

#[cfg(test)]
mod test_route_guard_tests {
    #[test]
    fn test_controls_are_refused_without_the_test_binding() {
        for route in ["test-usage", "test-retain-row", "test-session-state"] {
            let path = format!("/a/id/{route}");
            assert!(super::refuses_test_route(&path, false));
            assert!(!super::refuses_test_route(&path, true));
        }
        assert!(!super::refuses_test_route("/a/id/record/cas", false));
    }
}
