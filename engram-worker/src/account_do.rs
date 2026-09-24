//! Row-backed ACCOUNT Durable Object for the Cloud Plane v2 route surface.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use worker::*;

#[path = "routes_v2.rs"]
mod routes_v2;
#[path = "rows_sql.rs"]
pub mod rows_sql;

use rows_sql::AccountRows;

const PURGE_DELETE_BATCH_SIZE: u32 = 1_000;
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
}

trait PurgeBackend {
    async fn list_purge_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<PurgePage>;
    async fn delete_purge_keys(&self, keys: Vec<String>) -> Result<()>;
    async fn delete_all_state(&self) -> Result<()>;
}

async fn execute_purge_slice<B: PurgeBackend>(
    backend: &B,
    prefix: &str,
    cursor: Option<&str>,
) -> Result<PurgeProgress> {
    let normalized_cursor = cursor.filter(|value| !value.is_empty());
    let mut page = backend
        .list_purge_page(prefix, normalized_cursor, PURGE_DELETE_BATCH_SIZE)
        .await?;
    if page.keys.is_empty() && normalized_cursor.is_some() {
        page = backend
            .list_purge_page(prefix, None, PURGE_DELETE_BATCH_SIZE)
            .await?;
    }
    if page.keys.is_empty() {
        backend.delete_all_state().await?;
        return Ok(PurgeProgress {
            objects_deleted: 0,
            complete: true,
            cursor: None,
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
        });
    }
    let completion = backend
        .list_purge_page(prefix, None, PURGE_COMPLETION_PROBE_LIMIT)
        .await?;
    if completion.keys.is_empty() {
        backend.delete_all_state().await?;
        Ok(PurgeProgress {
            objects_deleted,
            complete: true,
            cursor: None,
        })
    } else {
        Ok(PurgeProgress {
            objects_deleted,
            complete: false,
            cursor: Some(String::new()),
        })
    }
}

#[durable_object]
pub struct EngramAccountDo {
    pub(super) state: State,
    pub(super) env: Env,
    instance_gauge: Arc<rows_sql::InstanceGauge>,
    test_retained_rows: RefCell<Vec<rows_sql::Tracked<Vec<u8>>>>,
}

impl EngramAccountDo {
    async fn rearm_publish_alarm<B: rows_sql::SqlBackend>(
        &self,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<()> {
        let expiry = match rows.task(rows_sql::TaskKind::ExpirySweep) {
            Ok(task) => task,
            Err(_) => {
                rows.prepare_publish_schema()
                    .map_err(|error| Error::RustError(error.to_string()))?;
                rows.task(rows_sql::TaskKind::ExpirySweep)
                    .map_err(|error| Error::RustError(error.to_string()))?
            }
        };
        rows.backfill_reservation_alarm()
            .map_err(|error| Error::RustError(error.to_string()))?;
        // Arm every reclamation task whose work exists, so an account that has
        // never had one (every account before the scheduler shipped) starts
        // draining on its next request without any client action.
        rows_sql::reclamation_tasks::ensure_reclamation_tasks(rows, Date::now().as_millis())
            .map_err(|error| Error::RustError(error.to_string()))?;
        // Say out loud whether an obligation now exists. Without this line the
        // only observable is used_bytes, and a FLAT used_bytes cannot separate
        // "this object never woke, so nothing ran" from "the sweep ran and found
        // nothing to refund" -- the absent-versus-cannot-look split, on the one
        // number an operator watches after deploying this. Both readings are
        // reachable here: the live account was stranded precisely because no
        // request had woken the object.
        match rows.task(rows_sql::TaskKind::ReservationSweep) {
            Ok(Some(task)) => console_log!(
                "reservation sweep armed, deadline {} (now {})",
                task.deadline,
                Date::now().as_millis()
            ),
            Ok(None) => console_log!("reservation sweep not armed: no open reservation"),
            Err(error) => console_error!("reservation sweep arming unreadable: {error}"),
        }
        let immediate = expiry.is_some()
            || rows
                .task(rows_sql::TaskKind::PublicationMaterialize)
                .map_err(|error| Error::RustError(error.to_string()))?
                .is_some();
        if immediate {
            self.state.storage().set_alarm(1i64).await?;
        } else if let Some(deadline) = [
            rows_sql::TaskKind::HeadCas,
            rows_sql::TaskKind::ReservationSweep,
        ]
        .into_iter()
        .map(|kind| rows.task(kind))
        .collect::<rows_sql::R<Vec<_>>>()
        .map_err(|error| Error::RustError(error.to_string()))?
        .into_iter()
        .flatten()
        .map(|task| task.deadline)
        .chain(
            rows_sql::reclamation_tasks::earliest_reclamation_deadline(rows)
                .map_err(|error| Error::RustError(error.to_string()))?,
        )
        .min()
        {
            // workers-rs interprets integer alarm times as delays, not Unix timestamps.
            let delay = deadline.saturating_sub(Date::now().as_millis()).max(1);
            self.state.storage().set_alarm(delay as i64).await?;
        } else {
            self.state.storage().delete_alarm().await?;
        }
        Ok(())
    }
}

impl DurableObject for EngramAccountDo {
    fn new(state: State, env: Env) -> Self {
        static INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = format!("{:016x}{:08x}", Date::now().as_millis(), seq);
        Self {
            state,
            env,
            instance_gauge: Arc::new(rows_sql::InstanceGauge::new(nonce)),
            test_retained_rows: RefCell::new(Vec::new()),
        }
    }

    /// Never let an `Err` escape this object.
    ///
    /// The runtime renders an escaped error as the three-word body "INTERNAL
    /// SERVER ERROR" with no route and no reason, and the analytics plane counts
    /// the invocation as a SUCCESS because the script itself did not throw -- so
    /// the failure is invisible from both the client side and the dashboard, and
    /// the only tool that would show it is `wrangler tail`, whose endpoint is not
    /// always reachable. That combination cost an afternoon on a stalled publish.
    ///
    /// Every failure now leaves here as a 500 carrying its own message. The text
    /// is ours, never caller data.
    async fn fetch(&self, req: Request) -> Result<Response> {
        match self.fetch_inner(req).await {
            Ok(response) => Ok(response),
            Err(error) => Response::error(format!("account object failed: {error}"), 500),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        match self.alarm_inner().await {
            Ok(response) => Ok(response),
            Err(error) => Response::error(format!("account alarm failed: {error}"), 500),
        }
    }
}

impl EngramAccountDo {
    async fn fetch_inner(&self, mut req: Request) -> Result<Response> {
        let request_now = Date::now().as_millis();
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.state.storage().sql());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters.clone()))
            .with_request_time(request_now);

        if self.env.var(rows_sql::TEST_ROW_COUNTERS_BINDING).is_ok() {
            let path = req.path();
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

        let response = match routes_v2::dispatch(&mut req, &rows, self).await {
            Some(response) => response,
            None => Response::error("not found", 404),
        };
        // The alarm has no request path, yet the delete executor needs the
        // account's R2 prefix; keep the id the first request names.
        if let Some(account) = req.path().split('/').nth(2).and_then(hex_to_array::<16>) {
            rows.record_account_identity(&hex(&account))
                .map_err(|error| Error::RustError(error.to_string()))?;
        }
        self.rearm_publish_alarm(&rows).await?;
        self.attach_test_counters(response?, &counters)
    }

    async fn alarm_inner(&self) -> Result<Response> {
        let now = Date::now().as_millis();
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.state.storage().sql());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        let mut rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
            .with_request_time(now);
        rows.prepare_publish_schema()
            .map_err(|error| Error::RustError(error.to_string()))?;

        let due = rows_sql::reclamation_tasks::due_reclamation_task(&rows, now)
            .map_err(|error| Error::RustError(error.to_string()))?;
        // §7.4 priority: `retire` runs before the `expiry_sweep` slot (the
        // publish machinery below), which runs before every other reclamation
        // kind. One page per alarm; the re-arm sets the next wake.
        let message = if due == Some(rows_sql::TaskKind::Retirement) {
            self.run_reclamation_page(&mut rows, rows_sql::TaskKind::Retirement, now)
                .await?
        } else if let Some(message) = self.publish_page(&mut rows, now)? {
            message.to_owned()
        } else if let Some(kind) = due {
            self.run_reclamation_page(&mut rows, kind, now).await?
        } else {
            "no row task due".to_owned()
        };
        self.rearm_publish_alarm(&rows).await?;
        Response::ok(message)
    }

    /// One page of the publish machinery, which owns the `expiry_sweep` slot
    /// of the §7.4 order: staged-publication rollback, HeadCas expiry,
    /// publication materialization, then the reservation sweep.
    fn publish_page<B: rows_sql::SqlBackend>(
        &self,
        rows: &mut rows_sql::SqlRows<B>,
        now: u64,
    ) -> Result<Option<&'static str>> {
        if let Some(task) = rows
            .task(rows_sql::TaskKind::ExpirySweep)
            .map_err(|error| Error::RustError(error.to_string()))?
        {
            if let Some(cursor) = task.cursor {
                let (publication, phase) = cursor
                    .split_once('|')
                    .ok_or_else(|| Error::RustError("invalid expiry task".into()))?;
                let pub_id = hex_to_array::<16>(publication)
                    .ok_or_else(|| Error::RustError("invalid expiry publication".into()))?;
                rows_sql::expire_staged_publication_page(rows, pub_id, Some(phase.to_owned()), now)
                    .map_err(|error| Error::RustError(error.to_string()))?;
                return Ok(Some("publication expiry advanced"));
            }
        }
        if let Some(task) = rows
            .task(rows_sql::TaskKind::HeadCas)
            .map_err(|error| Error::RustError(error.to_string()))?
        {
            if task.deadline <= now {
                let cursor = task
                    .cursor
                    .ok_or_else(|| Error::RustError("head CAS task has no publication".into()))?;
                let (publication, _) = cursor
                    .split_once('|')
                    .ok_or_else(|| Error::RustError("invalid head CAS task".into()))?;
                let pub_id = hex_to_array::<16>(publication)
                    .ok_or_else(|| Error::RustError("invalid head CAS publication".into()))?;
                rows_sql::expire_staged_publication_page(rows, pub_id, None, now)
                    .map_err(|error| Error::RustError(error.to_string()))?;
                return Ok(Some("publication expiry started"));
            }
        }
        if let Some(task) = rows
            .task(rows_sql::TaskKind::PublicationMaterialize)
            .map_err(|error| Error::RustError(error.to_string()))?
        {
            if let Some(cursor) = task.cursor {
                let (publication, after) = cursor.split_once(':').unwrap_or((&cursor, ""));
                let pub_id = hex_to_array::<16>(publication)
                    .ok_or_else(|| Error::RustError("invalid materialization task".into()))?;
                rows_sql::materialize_publication_page(
                    rows,
                    pub_id,
                    (!after.is_empty()).then(|| after.to_owned()),
                    now,
                )
                .map_err(|error| Error::RustError(error.to_string()))?;
                return Ok(Some("publication materialization advanced"));
            }
        }
        let advanced = rows_sql::sweep_reservations_page(rows, now)
            .map_err(|error| Error::RustError(error.to_string()))?;
        Ok(advanced.then_some("reservation expiry advanced"))
    }

    /// Run one page of a reclamation task. A failing page is logged and its
    /// task pushed out by one period, so one poisoned task cannot starve the
    /// tasks below it; its rows were rolled back with the page transaction.
    async fn run_reclamation_page<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &mut rows_sql::SqlRows<B>,
        kind: rows_sql::TaskKind,
        now: u64,
    ) -> Result<String> {
        use rows_sql::reclamation_tasks as tasks;
        let outcome = match kind {
            rows_sql::TaskKind::Retirement => {
                self.in_row_transaction(rows, move |page| tasks::retirement_page(page, now))
                    .await
            }
            rows_sql::TaskKind::Demotion => {
                self.in_row_transaction(rows, move |page| tasks::demotion_page(page, now))
                    .await
            }
            rows_sql::TaskKind::DeleteClaim => {
                self.in_row_transaction(rows, move |page| tasks::delete_claim_page(page, now))
                    .await
            }
            rows_sql::TaskKind::GenerationGc => {
                self.in_row_transaction(rows, move |page| tasks::generation_gc_page(page, now))
                    .await
            }
            rows_sql::TaskKind::DeleteExecute => self.delete_execute_page(rows, now).await,
            rows_sql::TaskKind::IntentRevoke => self.intent_revoke_page(rows, now).await,
            _ => {
                return Ok(format!(
                    "{kind:?} is not driven by the reclamation scheduler"
                ))
            }
        };
        match outcome {
            Ok(report) => {
                console_log!(
                    "reclamation {kind:?}: examined {} changed {} complete {}",
                    report.examined,
                    report.changed,
                    report.complete
                );
                Ok(format!(
                    "{kind:?} page: examined {} changed {}",
                    report.examined, report.changed
                ))
            }
            Err(error) => {
                console_error!("reclamation {kind:?} page failed: {error}");
                tasks::defer_failed_task(rows, kind, now)
                    .map_err(|error| Error::RustError(error.to_string()))?;
                Ok(format!("{kind:?} page deferred: {error}"))
            }
        }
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
        #[cfg(target_arch = "wasm32")]
        {
            let outcome = std::rc::Rc::new(RefCell::new(None));
            let captured = std::rc::Rc::clone(&outcome);
            let mut write_rows = rows.fork();
            let transaction = self
                .state
                .storage()
                .transaction(move |_txn| async move {
                    let result = work(&mut write_rows);
                    let refused = result.is_err();
                    *captured.borrow_mut() = Some(result);
                    if refused {
                        Err(Error::RustError("reclamation page refused".into()))
                    } else {
                        Ok(())
                    }
                })
                .await;
            let result = outcome.borrow_mut().take();
            result.unwrap_or_else(|| {
                Err(rows_sql::RowsError::Storage(
                    transaction
                        .err()
                        .map(|error| error.to_string())
                        .unwrap_or_else(|| "reclamation transaction produced no outcome".into()),
                ))
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut write_rows = rows.fork();
            work(&mut write_rows)
        }
    }

    /// One `delete_execute` page (§7.3, §7.5): for each token, write the
    /// delete intent, re-validate the token against the rows immediately
    /// before the R2 delete, delete, head (deleting again if a late write
    /// landed), and only then confirm `Deleted` with the `used_bytes`
    /// decrement.
    async fn delete_execute_page<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &mut rows_sql::SqlRows<B>,
        now: u64,
    ) -> rows_sql::R<rows_sql::reclamation_tasks::PageReport> {
        use rows_sql::reclamation_tasks::{self as tasks, ExecuteDecision};
        let r2 = |error: Error| rows_sql::RowsError::Storage(format!("R2: {error}"));
        let mut report = tasks::PageReport::default();
        let Some(account) = rows.account_identity()? else {
            // No request has named this account yet, so its R2 prefix is
            // unknown; wait for one rather than guess.
            tasks::defer_failed_task(rows, rows_sql::TaskKind::DeleteExecute, now)?;
            return Ok(report);
        };
        let after = rows
            .task(rows_sql::TaskKind::DeleteExecute)?
            .and_then(|task| task.cursor);
        let page = tasks::delete_execute_candidates(rows, after)?;
        let full = page.len() == tasks::EXECUTE_PAGE_ROWS;
        let bucket = self.env.bucket("ENGRAM_OBJECTS").map_err(r2)?;
        let mut last = None;
        for row in page {
            report.examined += 1;
            last = Some(row.object_id);
            let token = row.token;
            let intent = engram_core::cloud::reconstruction::DeleteIntent {
                object_id: token.object_id,
                wire_b3: token.wire_b3,
                episode_seq: token.episode_seq,
            };
            let intent_body = serde_json::to_vec(&intent)
                .map_err(|error| rows_sql::RowsError::InvalidInput(error.to_string()))?;
            bucket
                .put(tasks::intent_key(&account, &token), intent_body)
                .execute()
                .await
                .map_err(r2)?;
            match tasks::delete_execute_decision(&*rows, &token, now) {
                ExecuteDecision::Delete => {}
                ExecuteDecision::Wait => continue,
                ExecuteDecision::Frozen => break,
                ExecuteDecision::Void(reason) => {
                    console_log!("delete token voided: {reason}");
                    let account = account.clone();
                    self.in_row_transaction(rows, move |page| {
                        tasks::delete_execute_void(page, &account, &token, now)
                    })
                    .await?;
                    continue;
                }
            }
            let key = crate::objects::object_key(&account, &token.object_id);
            bucket.delete(&key).await.map_err(r2)?;
            if bucket.head(&key).await.map_err(r2)?.is_some() {
                // A payload that landed after the first delete (§7.3): delete
                // it again, and confirm only once R2 no longer has it.
                bucket.delete(&key).await.map_err(r2)?;
                if bucket.head(&key).await.map_err(r2)?.is_some() {
                    continue;
                }
            }
            // One object whose confirm is refused (for example a used_bytes
            // ledger that would underflow) must not stall every token after
            // it: log it, leave its row DeletePending for an operator to see
            // in /state, and carry on with the page.
            match self
                .in_row_transaction(rows, move |page| {
                    tasks::delete_execute_confirm(page, &token, now)
                })
                .await
            {
                Ok(true) => report.changed += 1,
                Ok(false) => {}
                Err(error @ rows_sql::RowsError::Conflict(_)) => {
                    console_error!("delete confirm refused after the R2 delete: {error}");
                }
                Err(error) => return Err(error),
            }
        }
        report.complete = !full;
        self.in_row_transaction(rows, move |page| {
            tasks::delete_execute_finish(page, last, full, now)
        })
        .await?;
        Ok(report)
    }

    /// One `intent_revoke` page (§7.3): R2-delete queued intent keys, each
    /// idempotent by key, then drop them from `pending_revokes`.
    async fn intent_revoke_page<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &mut rows_sql::SqlRows<B>,
        now: u64,
    ) -> rows_sql::R<rows_sql::reclamation_tasks::PageReport> {
        use rows_sql::reclamation_tasks as tasks;
        let keys = tasks::intent_revoke_candidates(rows)?;
        let bucket = self
            .env
            .bucket("ENGRAM_OBJECTS")
            .map_err(|error| rows_sql::RowsError::Storage(format!("R2: {error}")))?;
        for key in &keys {
            bucket
                .delete(key)
                .await
                .map_err(|error| rows_sql::RowsError::Storage(format!("R2: {error}")))?;
        }
        let report = tasks::PageReport {
            examined: keys.len(),
            changed: keys.len(),
            complete: keys.len() < tasks::REVOKE_PAGE_ROWS,
        };
        self.in_row_transaction(rows, move |page| {
            tasks::intent_revoke_done(page, &keys, now)
        })
        .await?;
        Ok(report)
    }
}

impl EngramAccountDo {
    fn attach_test_counters(
        &self,
        mut response: Response,
        counters: &rows_sql::RequestCounters,
    ) -> Result<Response> {
        if self.env.var(rows_sql::TEST_ROW_COUNTERS_BINDING).is_ok() {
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

    async fn delete_all_state(&self) -> Result<()> {
        self.state.storage().delete_all().await
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_to_array<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut output = [0; N];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(output)
}
