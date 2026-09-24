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
                let next = rows_sql::expire_staged_publication_page(
                    &mut rows,
                    pub_id,
                    Some(phase.to_owned()),
                    now,
                )
                .map_err(|error| Error::RustError(error.to_string()))?;
                let _ = next;
                self.rearm_publish_alarm(&rows).await?;
                return Response::ok("publication expiry advanced");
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
                rows_sql::expire_staged_publication_page(&mut rows, pub_id, None, now)
                    .map_err(|error| Error::RustError(error.to_string()))?;
                self.rearm_publish_alarm(&rows).await?;
                return Response::ok("publication expiry started");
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
                let next = rows_sql::materialize_publication_page(
                    &mut rows,
                    pub_id,
                    (!after.is_empty()).then(|| after.to_owned()),
                    now,
                )
                .map_err(|error| Error::RustError(error.to_string()))?;
                let _ = next;
                self.rearm_publish_alarm(&rows).await?;
                return Response::ok("publication materialization advanced");
            }
        }
        let advanced = rows_sql::sweep_reservations_page(&mut rows, now)
            .map_err(|error| Error::RustError(error.to_string()))?;
        self.rearm_publish_alarm(&rows).await?;
        Response::ok(if advanced {
            "reservation expiry advanced"
        } else {
            "no row task due"
        })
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
