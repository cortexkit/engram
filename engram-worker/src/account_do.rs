//! Account Durable Object for cloud publication, sessions and preserved account services.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use worker::*;

#[path = "purge_lifecycle.rs"]
mod purge_lifecycle;
#[path = "routes_v2.rs"]
pub(crate) mod routes_v2;
#[path = "rows_sql.rs"]
pub mod rows_sql;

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
    publish_schema_ready: Arc<std::sync::atomic::AtomicBool>,
    test_retained_rows: RefCell<Vec<rows_sql::Tracked<Vec<u8>>>>,
    /// Set only through the test route: the edge meter post is refused, so
    /// the real-Worker suite can show a GET survives a failed meter post.
    test_refuse_meter: Cell<bool>,
    test_meter_refusals: Cell<u64>,
    test_meter_delay_ms: Cell<u64>,
    test_wrapper_commit_pause: TestPause,
    test_wrapper_put_pause: TestPause,
    test_followup_delete_pause: TestPause,
    test_followup_capture_pause: TestPause,
    test_followup_drain_pause: TestPause,
    test_request_dispatch_pause: TestPause,
    test_v3_body_pause: TestPause,
    test_wrapper_rollback_failure: Cell<bool>,
    test_wrapper_rollback_failures: Cell<u64>,
    alarm_tasks_ready: Cell<bool>,
    purge_cache_epoch: Cell<u64>,
    purge_state_cache: RefCell<Option<(Option<purge_lifecycle::Followup>, bool)>>,
    pub(super) wrapper_writer: futures_util::lock::Mutex<()>,
    pub(super) purge_finish_writer: futures_util::lock::Mutex<()>,
    pub(super) sync_window: Cell<(u64, u32, u32)>,
    verified_fold: std::rc::Rc<routes_v2::VerifiedFoldCache>,
    #[cfg(feature = "test-hooks")]
    pub(super) v3_hooks: RefCell<crate::v3::hooks::Controls>,
}

#[derive(Default)]
struct TestPause {
    armed: Cell<bool>,
    entered: Cell<bool>,
}

impl TestPause {
    async fn wait(&self) -> Result<()> {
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
        if let Some(armed) = armed {
            self.test_v3_body_pause.armed.set(armed);
            if armed {
                self.test_v3_body_pause.entered.set(false);
            }
        }
        self.test_v3_body_pause.entered.get()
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

    async fn rearm_publish_alarm<B: rows_sql::SqlBackend>(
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
        if followup.as_ref().is_some_and(|f| !f.ready) {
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
            self.prepare_alarm_tasks(rows, Date::now().as_millis())
                .map_err(|e| Error::RustError(e.to_string()))?;
        }
        // Effects arm new obligations; compatibility backfills run once per object instance.
        let deadline = rows
            .earliest_alarm_deadline()
            .map_err(|e| Error::RustError(e.to_string()))?
            .into_iter()
            .chain(followup_deadline)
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
            crate::do_rows::storage(&self.state)
                .set_alarm(deadline.saturating_sub(Date::now().as_millis()).max(1) as i64)
                .await?;
        } else {
            crate::do_rows::storage(&self.state).delete_alarm().await?;
        }
        Ok(())
    }

    fn prepare_alarm_tasks<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        _now: u64,
    ) -> rows_sql::R<()> {
        if self.alarm_tasks_ready.get() {
            return Ok(());
        }
        rows.prepare_publish_schema()?;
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
            publish_schema_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            test_retained_rows: RefCell::new(Vec::new()),
            test_refuse_meter: Cell::new(false),
            test_meter_refusals: Cell::new(0),
            test_meter_delay_ms: Cell::new(0),
            test_wrapper_commit_pause: TestPause::default(),
            test_wrapper_put_pause: TestPause::default(),
            test_followup_delete_pause: TestPause::default(),
            test_followup_capture_pause: TestPause::default(),
            test_followup_drain_pause: TestPause::default(),
            test_request_dispatch_pause: TestPause::default(),
            test_v3_body_pause: TestPause::default(),
            test_wrapper_rollback_failure: Cell::new(false),
            test_wrapper_rollback_failures: Cell::new(0),
            alarm_tasks_ready: Cell::new(false),
            purge_cache_epoch: Cell::new(0),
            purge_state_cache: RefCell::new(None),
            wrapper_writer: futures_util::lock::Mutex::new(()),
            purge_finish_writer: futures_util::lock::Mutex::new(()),
            sync_window: Cell::new((0, 0, 0)),
            verified_fold: std::rc::Rc::new(routes_v2::VerifiedFoldCache::default()),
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
        let result = crate::do_rows::invocation(
            "account",
            "fetch",
            crate::do_rows::fetch_route(&route),
            self.fetch_inner(req),
        )
        .await;
        match result {
            Ok(response) => Ok(response),
            Err(error) if crate::is_agent_sync_path(&route) => {
                console_error!("agent sync account request unavailable: {error}");
                crate::agent_sync_unavailable()
            }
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
                // The runtime owns exception retry and exponential backoff; a
                // second fixed-delay alarm would override that retry policy.
                // Cloudflare retries uncaught alarm exceptions with backoff
                // (starting at two seconds, up to six retries).
                Err(error)
            }
        }
    }
}

impl EngramAccountDo {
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
        let work = move || -> rows_sql::R<_> {
            // A request's admission is not authorization to write after an await:
            // purge can erase the account, or replace it with a new enrollment.
            if page.account_wipe_state()? != Some(false) {
                return Ok(None);
            }
            let incarnation = page.registers()?.account_incarnation;
            if !request_is_current(&page, admitted.unwrap_or(incarnation))? {
                return Ok(None);
            }
            if genesis {
                page.finish_genesis_schema()?;
            }
            if let Some(identity) = identity {
                page.record_account_identity(&identity)?;
            }
            let error = meter.and_then(|extra| {
                rows_sql::usage_rows::flush_request(&page, extra, page.request_time()).err()
            });
            Ok(Some((incarnation, error)))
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
        result.map_err(|error| Error::RustError(error.to_string()))
    }

    async fn fetch_inner(&self, mut req: Request) -> Result<Response> {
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
                    .with_schema_state(Arc::clone(&self.publish_schema_ready));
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
            if crate::is_agent_sync_path(&req.path()) {
                return crate::agent_sync_unavailable();
            }
            return if req.path().ends_with("/meter") {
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
            .with_schema_state(Arc::clone(&self.publish_schema_ready));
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
            // verified account-JWT handler can call the internal wrapper bind;
            // it may persist ownership metadata, but must not meter or arm an
            // alarm until genesis establishes the account below.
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
            if path.ends_with("/test-usage") {
                test_response = Some(self.test_usage_route(&mut req, &rows).await);
            }
            if path.ends_with("/test-stream-row") {
                test_response = Some(test_stream_row_route(&mut req, &rows).await);
            }
            let query = req
                .url()
                .ok()
                .and_then(|url| url.query().map(str::to_string))
                .unwrap_or_default();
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

        let mut response = match test_response {
            Some(response) => response,
            None => match routes_v2::dispatch(&mut req, &rows, self).await {
                Some(response) => response,
                None => Response::error("not found", 404),
            },
        };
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
        if !purge_request {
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
                    Some("wrapper_put") => &self.test_wrapper_put_pause,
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
                    .put("test_alarm_fail_once", true)
                    .await?;
                crate::do_rows::storage(&self.state)
                    .put("test_alarm_probe", true)
                    .await?;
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

    async fn alarm_inner(&self) -> Result<Response> {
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
            if attempts == 1 {
                crate::do_rows::storage(&self.state)
                    .put("test_alarm_first_at", Date::now().as_millis())
                    .await?;
            } else if let Some(first) = crate::do_rows::storage(&self.state)
                .get::<u64>("test_alarm_first_at")
                .await?
            {
                crate::do_rows::storage(&self.state)
                    .put(
                        "test_alarm_retry_delay",
                        Date::now().as_millis().saturating_sub(first),
                    )
                    .await?;
            }
            crate::do_rows::storage(&self.state)
                .put("test_alarm_attempts", attempts)
                .await?;
            if crate::do_rows::storage(&self.state)
                .get::<bool>("test_alarm_fail_once")
                .await?
                == Some(true)
            {
                crate::do_rows::storage(&self.state)
                    .delete("test_alarm_fail_once")
                    .await?;
                return Err(Error::RustError("injected early alarm failure".into()));
            }
            crate::do_rows::storage(&self.state)
                .delete("test_alarm_probe")
                .await?;
            return Response::ok("alarm retry completed");
        }
        let now = Date::now().as_millis();
        #[cfg(feature = "test-hooks")]
        let now = self.v3_hooks.borrow().clock(&self.env, now);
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
            .with_schema_state(Arc::clone(&self.publish_schema_ready));
        let account_state = rows
            .account_wipe_state()
            .map_err(|e| Error::RustError(e.to_string()))?;
        if account_state.is_none()
            && crate::do_rows::storage(&self.state)
                .get::<u64>("purge_usage_frozen_at")
                .await?
                .is_none()
        {
            if self.purge_runtime_state().await?.0.is_none() {
                crate::do_rows::storage(&self.state).delete_alarm().await?;
            }
            return Response::ok("account not found");
        }
        if account_state == Some(true) {
            return self
                .run_v3_alarm(crate::v3::routes::AlarmTask::BackupWipe, &rows, now)
                .await;
        }
        rows.prepare_publish_schema()
            .map_err(|error| Error::RustError(error.to_string()))?;
        self.stage_metering_override(&rows);
        if let Some(response) = crate::v3::wipe::drain(&rows, self, now).await? {
            self.rearm_publish_alarm(&rows).await?;
            return Ok(response);
        }
        if let Some(response) = crate::v3::settlement::run_due(&rows, self, now).await? {
            self.rearm_publish_alarm(&rows).await?;
            return Ok(response);
        }
        if let Some(response) = crate::v3::sessions::run_due(&rows, self, now).await {
            return response;
        }
        if let Some(task) =
            crate::v3::sweep::due_task(&rows, now).map_err(|e| Error::RustError(e.to_string()))?
        {
            return self.run_v3_alarm(task, &rows, now).await;
        }
        if let Some(task) = crate::v3::retention::due_task(&rows, now)
            .map_err(|e| Error::RustError(e.to_string()))?
        {
            return self.run_v3_alarm(task, &rows, now).await;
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
            drained = self.account_state_enabled();
            crate::do_rows::route(if drained { "account-state" } else { "idle" });
            "no row task due".to_owned()
        };
        // An alarm invocation is a billed Durable Object request, so every
        // page records its usage like a request does. The drain's own wake
        // does not: recording it would open a counter row for the new hour,
        // arm the next drain an hour later, and keep an idle account waking
        // hourly forever. That wake (about one per active hour) and the
        // drain's own rows are the metering overhead left unmetered.
        if !drained {
            let extra = rows_sql::metering::MeterDelta {
                do_requests: 1,
                ..Default::default()
            };
            if let Err(error) = rows_sql::usage_rows::flush_request(&rows, extra, now) {
                console_error!("alarm usage not recorded: {error}");
            }
        }
        self.maybe_send_account_state(&mut rows, now).await;
        self.rearm_publish_alarm(&rows).await?;
        Response::ok(message)
    }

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
            AlarmTask::PublishExpiry => v3::publish::alarm(task, rows, self, now).await,
            AlarmTask::ResolveAbandoned => v3::settlement::alarm(task, rows, self, now).await,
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
            AlarmTask::IndexExpiry => v3::sessions::alarm(task, rows, self, now).await,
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
        let result = self.usage_facts_drain(rows, now).await;
        self.maybe_send_account_state(rows, now).await;
        result
    }

    fn account_state_enabled(&self) -> bool {
        self.env
            .var("ENGRAM_ACCOUNT_STATE")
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
            if !rows.account_exists()? || rows.registers()?.purging {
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
            use engram_core::cloud::v3::store::Store;
            let counters = crate::v3::store::SqlStore::existing(rows)
                .registers()
                .map_err(|e| rows_sql::RowsError::Storage(e.code().into()))?;
            let record = crate::account_state::build(rows, &counters, account.clone(), now)?;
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
        let sealed = self
            .in_row_transaction(rows, move |page| usage::seal_and_fold(page, seal_at))
            .await
            .map_err(failed)?;
        let Some(account) = rows.account_identity().map_err(failed)? else {
            // The factId embeds the account id, which no request has named
            // yet. Wait for one rather than guess.
            usage::set_drain_deadline(rows, Some(now + usage::DRAIN_RETRY_MS)).map_err(failed)?;
            crate::do_rows::outcome("retry");
            return Ok(
                serde_json::json!({"sealed": sealed.facts_added, "sent": 0, "waiting": "account identity"}),
            );
        };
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
            // Commit the check time before the network await so another drain cannot duplicate it.
            usage::record_held_recheck(rows, now).map_err(failed)?;
        }
        let product_starts = usage::product::starts_to_send(rows).map_err(failed)?;
        if facts.is_empty()
            && product_starts.is_empty()
            && !usage::watermark_needs_ack(&meta)
            && meta.refused.is_none()
        {
            let deadline = usage::next_drain_deadline(rows, now, true).map_err(failed)?;
            usage::set_drain_deadline(rows, deadline).map_err(failed)?;
            return Ok(
                serde_json::json!({"sealed": sealed.facts_added, "sent": 0, "next": deadline}),
            );
        }
        let metered_since = meta.origin.as_ref().map(|origin| origin.metered_since);
        let (mut batch, sent) =
            usage::build_batch(&account, &facts, meta.watermark, metered_since, now)
                .map_err(failed)?;
        batch.metered_since_by_resource = product_starts;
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
                let report = self
                    .in_row_transaction(rows, move |page| {
                        let report = usage::apply_outcomes(page, &sent, &response, fields, now)?;
                        let progressed = report.settled + report.flagged > 0;
                        let next = usage::next_drain_deadline(page, now, progressed)?;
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
                if report.metered_since_outcome.as_deref() == Some("refused") {
                    console_error!(
                        "USAGE INCIDENT: the ledger refused meteredSince {}; it holds {}. engram keeps its value and keeps sending facts",
                        batch.metered_since.as_deref().unwrap_or("?"),
                        report.metered_since_stored.as_deref().unwrap_or("?")
                    );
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
    /// writes a device's token mint and sealed sync make while a wipe runs:
    /// only the consumed nonce, in `v2_nonces`, which the wipe keeps. Every
    /// other writer keeps the fence.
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
        #[cfg(target_arch = "wasm32")]
        {
            let outcome = std::rc::Rc::new(RefCell::new(None));
            let captured = std::rc::Rc::clone(&outcome);
            let mut write_rows = rows.fork();
            let transaction = crate::do_rows::storage(&self.state)
                .transaction(move |txn| async move {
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
            rows_sql::transaction_outcome(transaction.map_err(|error| error.to_string()), result)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = ownership;
            let mut write_rows = rows.fork();
            if wipe_fence {
                write_rows.with_backup_wipe_fence(work)
            } else {
                work(&mut write_rows)
            }
        }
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
            #[cfg(feature = "test-hooks")]
            {
                let prepaid = *counters
                    .usage
                    .prepaid_uploads
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                headers.set(
                    "x-engram-test-prepaid-worker-requests",
                    &prepaid.worker_requests.to_string(),
                )?;
                headers.set(
                    "x-engram-test-prepaid-r2-class-a",
                    &prepaid.r2_class_a_ops.to_string(),
                )?;
                headers.set(
                    "x-engram-test-prepaid-r2-class-b",
                    &prepaid.r2_class_b_ops.to_string(),
                )?;
            }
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
            || path.ends_with("/test-session-state")
            || path.ends_with("/test-stream-row"))
}

/// The routes a running backup wipe still serves, besides `/sync` and
/// `/sync-challenge` (served on their own path above). Each touches only rows
/// the wipe keeps:
/// - `POST /auth` (worker-token mint) reads the control head, registers,
///   reseed state and roster key bindings, and records its nonce in
///   `v2_nonces`;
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

/// Test-only access to stored device-stream rows, so runtime tests can store
/// entries a real device would never send and prove how reads report them.
/// Served only with the `TEST_ROW_COUNTERS` binding (see `refuses_test_route`).
async fn test_stream_row_route<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
) -> Result<Response> {
    let body = req.json::<serde_json::Value>().await?;
    let (status, reply) =
        stream_row_seam(rows, &body).map_err(|error| Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&reply)?.with_status(status))
}

/// One `/test-stream-row` operation. Body `{"op": ...}`:
/// - `tables`: report whether `v2_stream_entries` and `v2_stream_heads` exist.
///   This never creates either table.
/// - `overwrite` with `writer`, `module_tag`, `seq` and `wire` (hex): replace
///   the stored wire of one row. Its stored digest stays unchanged.
/// - `delete` with `writer`, `module_tag` and `seq`: delete one row.
/// - `move` with `writer`, `module_tag`, `from` and `to`: store the row at
///   `from` (its wire and digest) at `to`, replacing any row there, and delete
///   the row at `from` unless `keep_source` is true.
///
/// `writer` is 32 hex digits and `module_tag` 64. None of these operations
/// changes the stream head or `used_bytes`, so a test can leave a stored row
/// that disagrees with the head or the quota accounting on purpose.
/// Bad input is 400 `invalid_request` naming the field, a missing source row
/// is 404 `row_not_found`, and a row operation while `v2_stream_entries` does
/// not exist is 409 `stream_tables_absent`.
fn stream_row_seam<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    body: &serde_json::Value,
) -> rows_sql::R<(u16, serde_json::Value)> {
    use rows_sql::SqlParam;
    use serde_json::json;
    let invalid = |field: &str| -> rows_sql::R<(u16, serde_json::Value)> {
        Ok((400, json!({"error":"invalid_request","field":field})))
    };
    let entries = stream_table_exists(rows, "v2_stream_entries")?;
    let op = body["op"].as_str();
    if op == Some("tables") {
        return Ok((
            200,
            json!({
                "v2_stream_entries": entries,
                "v2_stream_heads": stream_table_exists(rows, "v2_stream_heads")?,
            }),
        ));
    }
    if !matches!(op, Some("overwrite" | "delete" | "move")) {
        return invalid("op");
    }
    let Some(writer) = body["writer"].as_str().and_then(hex_to_array::<16>) else {
        return invalid("writer");
    };
    let Some(tag) = body["module_tag"].as_str().and_then(hex_to_array::<32>) else {
        return invalid("module_tag");
    };
    let seq_field = |name: &str| {
        body[name]
            .as_u64()
            .filter(|seq| *seq >= 1 && crate::bounded_sql_integer(*seq).is_ok())
            .map(|seq| seq as i64)
    };
    let source = if op == Some("move") { "from" } else { "seq" };
    let Some(seq) = seq_field(source) else {
        return invalid(source);
    };
    let target = match op {
        Some("move") => match seq_field("to") {
            Some(to) if to != seq => Some(to),
            _ => return invalid("to"),
        },
        _ => None,
    };
    let wire = match op {
        Some("overwrite") => match body["wire"].as_str().and_then(decode_hex_bytes) {
            Some(wire) => Some(wire),
            None => return invalid("wire"),
        },
        _ => None,
    };
    if !entries {
        return Ok((409, json!({"error":"stream_tables_absent"})));
    }
    let key = |seq: i64| {
        vec![
            SqlParam::Blob(writer.to_vec()),
            SqlParam::Blob(tag.to_vec()),
            SqlParam::Integer(seq),
        ]
    };
    let storage = rows_sql::RowsError::Storage;
    rows.atomic(|| {
        // Look the row up first: a statement's write count is not a reliable
        // row count on the runtime backend, which also counts index writes.
        let present = !rows
            .counting()
            .query_typed::<serde_json::Value>(
                "SELECT seq FROM v2_stream_entries WHERE writer=? AND module_tag=? AND seq=?",
                &key(seq),
            )
            .map_err(storage)?
            .is_empty();
        if !present {
            return Ok((404, json!({"error":"row_not_found"})));
        }
        let status = if let Some(wire) = wire {
            let mut params = vec![SqlParam::Blob(wire)];
            params.extend(key(seq));
            rows.counting()
                .exec_direct(
                    "UPDATE v2_stream_entries SET wire=? WHERE writer=? AND module_tag=? AND seq=?",
                    &params,
                )
                .map_err(storage)?;
            "overwritten"
        } else if let Some(to) = target {
            let mut params = vec![SqlParam::Integer(to)];
            params.extend(key(seq));
            rows.counting()
                .exec_direct(
                    "INSERT INTO v2_stream_entries(writer,module_tag,seq,digest,wire) SELECT writer,module_tag,?,digest,wire FROM v2_stream_entries WHERE writer=? AND module_tag=? AND seq=? ON CONFLICT(writer,module_tag,seq) DO UPDATE SET digest=excluded.digest,wire=excluded.wire",
                    &params,
                )
                .map_err(storage)?;
            if body["keep_source"].as_bool() != Some(true) {
                rows.counting()
                    .exec_direct(
                        "DELETE FROM v2_stream_entries WHERE writer=? AND module_tag=? AND seq=?",
                        &key(seq),
                    )
                    .map_err(storage)?;
            }
            "moved"
        } else {
            rows.counting()
                .exec_direct(
                    "DELETE FROM v2_stream_entries WHERE writer=? AND module_tag=? AND seq=?",
                    &key(seq),
                )
                .map_err(storage)?;
            "deleted"
        };
        Ok((200, json!({"status": status})))
    })
}

/// Probe one stream table without creating it. The probe reads no rows; an
/// absent table is the "no such table" error rather than an empty result.
fn stream_table_exists<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    table: &str,
) -> rows_sql::R<bool> {
    match rows
        .counting()
        .query_typed::<serde_json::Value>(&format!("SELECT writer FROM {table} LIMIT 0"), &[])
    {
        Ok(_) => Ok(true),
        Err(error) if error.contains("no such table") => Ok(false),
        Err(error) => Err(rows_sql::RowsError::Storage(error)),
    }
}

/// Lowercase hex of any even length, including empty.
fn decode_hex_bytes(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            Some(((high << 4) | low) as u8)
        })
        .collect()
}

#[cfg(test)]
mod stream_row_seam_tests {
    use super::{refuses_test_route, rows_sql, stream_row_seam};
    use rows_sql::{AccountRows, Effect, Registers, SqlRows, StreamEntryRow};
    use serde_json::{json, Value};

    type Sqlite = crate::test_sqlite::Sqlite;

    const WRITER: [u8; 16] = [2; 16];
    const TAG: [u8; 32] = [4; 32];

    fn rows() -> SqlRows<Sqlite> {
        let backend = std::sync::Arc::new(crate::test_sqlite::Sqlite::new());
        let counters = rows_sql::RequestCounters::new(std::sync::Arc::new(
            rows_sql::InstanceGauge::new("stream-row-seam".into()),
        ));
        let rows = SqlRows::new(rows_sql::CountingSql::new(backend, counters)).with_request_time(1);
        rows.prepare_publish_schema().unwrap();
        rows
    }

    /// Rows 1..=4 of one stream, head 4, each wire three bytes of its seq.
    fn seeded() -> SqlRows<Sqlite> {
        let mut rows = rows();
        rows.prepare_stream_schema().unwrap();
        let mut effects: Vec<_> = (1..=4u8)
            .map(|seq| {
                Effect::InsertStreamEntry(StreamEntryRow {
                    writer: WRITER,
                    module_tag: TAG,
                    seq: seq.into(),
                    digest: [seq; 32],
                    wire: vec![seq; 3],
                })
            })
            .collect();
        effects.push(Effect::SetStreamHead {
            writer: WRITER,
            module_tag: TAG,
            head: 4,
        });
        effects.push(Effect::UpdateRegisters(Registers {
            used_bytes: 12,
            ..Default::default()
        }));
        rows.apply(&effects).unwrap();
        rows
    }

    fn call(rows: &SqlRows<Sqlite>, body: Value) -> (u16, Value) {
        stream_row_seam(rows, &body).unwrap()
    }

    fn row_body(op: &str) -> Value {
        json!({"op": op, "writer": "02".repeat(16), "module_tag": "04".repeat(32)})
    }

    fn with(mut body: Value, field: &str, value: Value) -> Value {
        body[field] = value;
        body
    }

    /// Every stored (seq, digest, wire), read through the production row API.
    fn stored(rows: &SqlRows<Sqlite>) -> Vec<(u64, [u8; 32], Vec<u8>)> {
        let digests = rows.stream_digests(&WRITER, &TAG, 1, 8).unwrap();
        let entries = rows.stream_entries(&WRITER, &TAG, 1, 8, 8).unwrap();
        assert_eq!(digests.len(), entries.len());
        digests
            .into_iter()
            .zip(entries)
            .map(|((seq, digest), entry)| {
                assert_eq!(seq, entry.seq);
                (seq, digest, entry.wire)
            })
            .collect()
    }

    #[test]
    fn test_controls_are_refused_without_the_test_binding() {
        for route in ["test-stream-row", "test-usage", "test-retain-row"] {
            let path = format!("/a/id/{route}");
            assert!(refuses_test_route(&path, false), "{route} must be refused");
            assert!(!refuses_test_route(&path, true), "{route} must be served");
        }
        for path in [
            "/a/id/stream/append",
            "/a/id/stream-heads",
            "/a/id/record/cas",
        ] {
            assert!(!refuses_test_route(path, false));
        }
    }

    #[test]
    fn tables_reports_each_stream_table_without_creating_it() {
        let rows = rows();
        let absent = json!({"v2_stream_entries": false, "v2_stream_heads": false});
        assert_eq!(call(&rows, json!({"op": "tables"})), (200, absent.clone()));
        assert_eq!(call(&rows, json!({"op": "tables"})), (200, absent));
        assert_eq!(
            call(&rows, with(row_body("delete"), "seq", json!(1))),
            (409, json!({"error": "stream_tables_absent"}))
        );
        rows.prepare_stream_schema().unwrap();
        assert_eq!(
            call(&rows, json!({"op": "tables"})),
            (
                200,
                json!({"v2_stream_entries": true, "v2_stream_heads": true})
            )
        );
    }

    #[test]
    fn overwrite_delete_and_move_change_only_the_named_rows() {
        let rows = seeded();
        assert_eq!(
            call(
                &rows,
                with(
                    with(row_body("overwrite"), "seq", json!(2)),
                    "wire",
                    json!("ff00")
                )
            ),
            (200, json!({"status": "overwritten"}))
        );
        assert_eq!(
            stored(&rows),
            vec![
                (1, [1; 32], vec![1; 3]),
                (2, [2; 32], vec![0xff, 0]),
                (3, [3; 32], vec![3; 3]),
                (4, [4; 32], vec![4; 3]),
            ]
        );
        assert_eq!(
            call(&rows, with(row_body("delete"), "seq", json!(3))),
            (200, json!({"status": "deleted"}))
        );
        assert_eq!(
            call(
                &rows,
                with(with(row_body("move"), "from", json!(4)), "to", json!(3))
            ),
            (200, json!({"status": "moved"}))
        );
        assert_eq!(
            stored(&rows),
            vec![
                (1, [1; 32], vec![1; 3]),
                (2, [2; 32], vec![0xff, 0]),
                (3, [4; 32], vec![4; 3]),
            ]
        );
        let copy = with(with(row_body("move"), "from", json!(1)), "to", json!(2));
        assert_eq!(
            call(&rows, with(copy, "keep_source", json!(true))),
            (200, json!({"status": "moved"}))
        );
        assert_eq!(
            stored(&rows),
            vec![
                (1, [1; 32], vec![1; 3]),
                (2, [1; 32], vec![1; 3]),
                (3, [4; 32], vec![4; 3]),
            ]
        );
        assert_eq!(rows.stream_head(&WRITER, &TAG).unwrap(), 4);
        assert_eq!(rows.registers().unwrap().used_bytes, 12);
    }

    #[test]
    fn bad_input_and_missing_rows_change_nothing() {
        let rows = seeded();
        let before = stored(&rows);
        let invalid = |field: &str| (400, json!({"error": "invalid_request", "field": field}));
        for (body, expected) in [
            (json!({"op": "rewrite"}), invalid("op")),
            (
                with(row_body("delete"), "writer", json!("02")),
                invalid("writer"),
            ),
            (
                with(row_body("delete"), "module_tag", json!("zz".repeat(32))),
                invalid("module_tag"),
            ),
            (with(row_body("delete"), "seq", json!(0)), invalid("seq")),
            (with(row_body("delete"), "seq", json!(1.5)), invalid("seq")),
            (
                with(
                    with(row_body("overwrite"), "seq", json!(1)),
                    "wire",
                    json!("f"),
                ),
                invalid("wire"),
            ),
            (
                with(
                    with(row_body("overwrite"), "seq", json!(1)),
                    "wire",
                    json!("FF"),
                ),
                invalid("wire"),
            ),
            (
                with(with(row_body("move"), "from", json!(1)), "to", json!(1)),
                invalid("to"),
            ),
            (
                with(row_body("delete"), "seq", json!(5)),
                (404, json!({"error": "row_not_found"})),
            ),
            (
                with(with(row_body("move"), "from", json!(5)), "to", json!(1)),
                (404, json!({"error": "row_not_found"})),
            ),
        ] {
            assert_eq!(call(&rows, body.clone()), expected, "{body}");
        }
        assert_eq!(stored(&rows), before);
    }
}
