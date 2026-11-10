//! Terminal purge billing and the delayed sweep for receipted uploads.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Followup {
    pub account: String,
    pub deadline: u64,
    pub cursor: Option<String>,
    pub ready: bool,
    #[serde(default)]
    pub wipe: Option<rows_sql::purge_rows::WipeProgress>,
    #[serde(default)]
    pub candidates: Vec<String>,
    #[serde(default)]
    pub wrappers_only: bool,
}

#[derive(Deserialize)]
struct Deadline {
    expires_at: u64,
}
#[derive(Deserialize)]
struct Session {
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
}
#[derive(Deserialize)]
struct OwnedObject {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
}
#[derive(Deserialize)]
struct OwnedWrapper {
    #[serde(with = "serde_bytes")]
    locator: Vec<u8>,
}

pub(super) fn refuse_ownership(pending: bool) -> rows_sql::R<()> {
    if pending {
        Err(rows_sql::RowsError::Conflict(
            "purge_followup_pending".into(),
        ))
    } else {
        Ok(())
    }
}

impl EngramAccountDo {
    async fn arm_session_purge_fence(&self, account: &str) -> Result<()> {
        let account = account.to_owned();
        crate::do_rows::storage(&self.state)
            .transaction(move |txn| async move {
                if !txn
                    .list_with_options(ListOptions::new().prefix("purge_followup").limit(1))
                    .await?
                    .has(&"purge_followup".into())
                {
                    txn.put(
                        "purge_followup",
                        Followup {
                            account,
                            deadline: Date::now().as_millis() + 1,
                            cursor: None,
                            ready: false,
                            wipe: None,
                            candidates: Vec::new(),
                            wrappers_only: false,
                        },
                    )
                    .await?;
                }
                Ok(())
            })
            .await?;
        self.invalidate_purge_runtime_state();
        crate::do_rows::storage(&self.state).set_alarm(1i64).await
    }
    pub(super) async fn purge_runtime_state(&self) -> Result<(Option<Followup>, bool)> {
        loop {
            if let Some(state) = self.purge_state_cache.borrow().clone() {
                return Ok(state);
            }
            let epoch = self.purge_cache_epoch.get();
            let state = (
                crate::do_rows::storage(&self.state)
                    .get::<Followup>("purge_followup")
                    .await?,
                crate::do_rows::storage(&self.state)
                    .get::<bool>("purge_usage_frozen")
                    .await?
                    == Some(true),
            );
            // A purge mutation during an await must not repopulate the cache with its older snapshot.
            if epoch != self.purge_cache_epoch.get() {
                continue;
            }
            *self.purge_state_cache.borrow_mut() = Some(state.clone());
            return Ok(state);
        }
    }

    fn invalidate_purge_runtime_state(&self) {
        self.purge_cache_epoch
            .set(self.purge_cache_epoch.get().wrapping_add(1));
        *self.purge_state_cache.borrow_mut() = None;
    }

    pub(super) async fn finish_purge_locked<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
        account: &str,
        r2_lists: u64,
    ) -> Result<bool> {
        use rows_sql::usage_rows as usage;
        // The caller holds purge_finish_writer through all page awaits. A
        // missing checkpoint authorizes initial finish only while the current
        // account rows still request purge; it cannot fence a re-enrolled account.
        if let Some(followup) = crate::do_rows::storage(&self.state)
            .get::<Followup>("purge_followup")
            .await?
        {
            if followup.ready {
                return Ok(true);
            }
            if followup.wipe.is_some() {
                return self.delete_all_state(rows).await;
            }
        } else if !rows
            .registers()
            .map_err(|e| Error::RustError(e.to_string()))?
            .purging
        {
            return Ok(true);
        }
        let failed = |error: rows_sql::RowsError| Error::RustError(error.to_string());
        rows.prepare_purge_schema().map_err(failed)?;
        // Fence account ownership before awaiting independent session stores.
        // An alarm resumes this pre-wipe phase after a disconnect or reset.
        self.arm_session_purge_fence(account).await?;
        let session_writer = self.session_purge_gate.purge().await;
        // Each session name is recorded before its first forwarded request.
        // Clear these independent stores before sealing usage, so their final
        // invocations and earlier meter reports belong to the terminal snapshot.
        let mut remaining = 90;
        loop {
            let sessions = rows
                .counting()
                .query_typed::<Session>(
                    "SELECT session_ref FROM v2_session_objects ORDER BY session_ref LIMIT ?",
                    &[rows_sql::SqlParam::Integer(remaining as i64)],
                )
                .map_err(Error::RustError)?;
            if sessions.is_empty() {
                break;
            }
            if crate::test_hooks_enabled(&self.env) {
                self.test_purge_sessions_pause.wait().await?;
            }
            for batch in sessions.chunks(8) {
                // Independent session stores can acknowledge concurrently without
                // allowing an unbounded number of in-flight purges.
                let completed = futures_util::future::join_all(batch.iter().map(|session| async {
                    let name = format!("{account}:{}", hex(&session.session_ref));
                    let stub = self
                        .env
                        .durable_object("ENGRAM_SESSION")?
                        .id_from_name(&name)?
                        .get_stub()?;
                    let request = Request::new(
                        &format!(
                            "https://do/session/{account}/{}/purge",
                            hex(&session.session_ref)
                        ),
                        Method::Delete,
                    )?;
                    let mut response = stub.fetch_with_request(request).await?;
                    if response.status_code() != 200 {
                        return Err(Error::RustError(format!(
                            "session purge was not acknowledged: {} {}",
                            response.status_code(),
                            response.text().await?
                        )));
                    }
                    Ok::<(), Error>(())
                }))
                .await;
                for result in completed {
                    result?;
                }
                let params = batch
                    .iter()
                    .map(|session| rows_sql::SqlParam::Blob(session.session_ref.clone()))
                    .collect::<Vec<_>>();
                let sql = format!(
                    "DELETE FROM v2_session_objects WHERE session_ref IN ({})",
                    vec!["?"; params.len()].join(",")
                );
                rows.counting()
                    .exec_direct(&sql, &params)
                    .map_err(Error::RustError)?;
            }
            remaining -= sessions.len();
            if remaining == 0 {
                rows.counting()
                    .counters()
                    .add_usage(rows_sql::metering::MeterDelta {
                        r2_class_a_ops: r2_lists,
                        ..Default::default()
                    });
                usage::flush_request(
                    rows,
                    rows_sql::metering::MeterDelta {
                        do_requests: 1,
                        worker_requests: 1,
                        ..Default::default()
                    },
                    rows.request_time(),
                )
                .map_err(failed)?;
                return Ok(false);
            }
            // A fresh query also catches references recorded by requests admitted
            // before the fence. A short snapshot is not evidence of an empty set.
        }
        drop(session_writer);
        let frozen_at = match crate::do_rows::storage(&self.state)
            .get::<u64>("purge_usage_frozen_at")
            .await?
        {
            Some(now) => now,
            None => {
                let now = rows.request_time();
                // Retries awaiting ledger acknowledgement are metering
                // overhead, like hourly drains, and must not perpetually
                // create new hourly usage periods after user work is fenced.
                rows.record_account_identity(account).map_err(failed)?;
                rows.counting()
                    .counters()
                    .add_usage(rows_sql::metering::MeterDelta {
                        r2_class_a_ops: r2_lists,
                        ..Default::default()
                    });
                let snapshot = rows.fork();
                crate::do_rows::storage(&self.state)
                    .transaction(move |txn| async move {
                        txn.put("purge_usage_frozen", true).await?;
                        txn.put("purge_usage_frozen_at", now).await?;
                        usage::flush_request(
                            &snapshot,
                            rows_sql::metering::MeterDelta {
                                do_requests: 1,
                                worker_requests: 1,
                                ..Default::default()
                            },
                            now,
                        )
                        .map_err(|e| Error::RustError(e.to_string()))?;
                        Ok(())
                    })
                    .await?;
                self.invalidate_purge_runtime_state();
                now
            }
        };
        self.in_row_transaction(rows, move |page| usage::seal_for_purge(page, frozen_at))
            .await
            .map_err(failed)?;
        let mut drain_rows = rows.fork();
        self.usage_drain(&mut drain_rows, rows.request_time())
            .await?;
        let meta = rows.usage_meta().map_err(failed)?;
        let open = rows
            .counting()
            .query_typed::<serde_json::Value>("SELECT hour FROM v2_usage_open LIMIT 1", &[])
            .map_err(Error::RustError)?;
        if meta.pending_facts != 0 || meta.flagged_facts != 0 || !open.is_empty() {
            self.rearm_publish_alarm(rows).await?;
            return Ok(false);
        }
        let deadline = rows
            .counting()
            .query_typed::<Deadline>("SELECT expires_at FROM v2_receipt_deadline WHERE id=1", &[])
            .map_err(Error::RustError)?;
        let prior = crate::do_rows::storage(&self.state)
            .get::<Followup>("purge_followup")
            .await?;
        let expiry = deadline.first().map_or(0, |row| {
            row.expires_at.saturating_add(crate::MAX_EDGE_UPLOAD_MS)
        });
        let deadline = expiry
            .max(prior.as_ref().map_or(0, |f| f.deadline))
            .max(Date::now().as_millis() + 1);
        crate::do_rows::storage(&self.state)
            .put(
                "purge_followup",
                Followup {
                    account: account.to_owned(),
                    deadline,
                    cursor: None,
                    ready: false,
                    wipe: Some(rows_sql::purge_rows::WipeProgress::default()),
                    candidates: Vec::new(),
                    wrappers_only: false,
                },
            )
            .await?;
        self.invalidate_purge_runtime_state();
        crate::do_rows::storage(&self.state)
            .set_alarm(deadline.saturating_sub(Date::now().as_millis()).max(1) as i64)
            .await?;
        self.delete_all_state(rows).await
    }

    /// Wipe one bounded SQL/KV page while retaining the armed final-sweep
    /// obligation. Deletes and progress commit together, so a restart resumes
    /// the wipe rather than treating partially erased account state as absent.
    async fn delete_all_state<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<bool> {
        #[cfg(target_arch = "wasm32")]
        let complete = {
            let counting = rows.fork();
            let completed = std::rc::Rc::new(RefCell::new(false));
            let captured = std::rc::Rc::clone(&completed);
            crate::do_rows::storage(&self.state)
                .transaction(move |txn| async move {
                    let mut followup: Followup = txn.get("purge_followup").await?;
                    let progress = followup
                        .wipe
                        .as_mut()
                        .ok_or_else(|| Error::RustError("purge wipe progress missing".into()))?;
                    progress.v3_tables = crate::v3::wipe::v3_tables()
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                    rows_sql::purge_rows::wipe_sql_page(&counting, progress)
                        .map_err(|e| Error::RustError(e.to_string()))?;
                    if progress.sql_done {
                        let entries = txn.list_with_options(ListOptions::new().limit(91)).await?;
                        let iterator =
                            worker::js_sys::try_iter(&entries.keys())?.ok_or_else(|| {
                                Error::RustError("storage keys are not iterable".into())
                            })?;
                        let mut keys = Vec::new();
                        for key in iterator {
                            let key = key?
                                .as_string()
                                .ok_or_else(|| Error::RustError("non-string storage key".into()))?;
                            if key != "purge_followup" {
                                keys.push(key);
                            }
                        }
                        keys.truncate(90);
                        if !keys.is_empty() {
                            txn.delete_multiple(keys).await?;
                        }
                        let residue = txn.list_with_options(ListOptions::new().limit(2)).await?;
                        followup.ready =
                            residue.size() == 1 && residue.has(&"purge_followup".into());
                    }
                    *captured.borrow_mut() = followup.ready;
                    txn.put("purge_followup", followup).await?;
                    Ok(())
                })
                .await?;
            let done = *completed.borrow();
            done
        };
        #[cfg(not(target_arch = "wasm32"))]
        let complete = {
            let _ = rows;
            true
        };
        self.invalidate_purge_runtime_state();
        if complete {
            rows.invalidate_schema_state();
            self.alarm_tasks_ready.set(false);
            self.reclamation_deadlines_ready.set(false);
            // Cleanup dropped a schema trigger. Prepare again on this instance
            // only after the wipe has finished, never between deletion pages.
            self.publish_schema_ready
                .store(false, std::sync::atomic::Ordering::Release);
            let followup = crate::do_rows::storage(&self.state)
                .get::<Followup>("purge_followup")
                .await?
                .ok_or_else(|| Error::RustError("purge follow-up missing after wipe".into()))?;
            crate::do_rows::storage(&self.state)
                .set_alarm(
                    followup
                        .deadline
                        .saturating_sub(Date::now().as_millis())
                        .max(1) as i64,
                )
                .await?;
        } else {
            // The checkpoint owns progress even after the initiating client disconnects.
            crate::do_rows::storage(&self.state).set_alarm(1i64).await?;
        }
        Ok(complete)
    }

    pub(super) async fn resume_purge_wipe<B: rows_sql::SqlBackend + 'static>(
        &self,
        rows: &rows_sql::SqlRows<B>,
    ) -> Result<Response> {
        let _finish = self.purge_finish_writer.lock().await;
        let followup = crate::do_rows::storage(&self.state)
            .get::<Followup>("purge_followup")
            .await?;
        let complete = if followup.is_none_or(|followup| followup.ready) {
            true
        } else {
            self.delete_all_state(rows).await?
        };
        Response::from_json(
            &serde_json::json!({"objects_deleted":0,"complete":complete,"cursor":null}),
        )
    }

    pub(super) async fn purge_followup(&self, _observed: Followup, now: u64) -> Result<Response> {
        // A queued alarm or request can carry a snapshot from before the final
        // checkpoint was removed. Serialize every phase and use only the live
        // checkpoint so that snapshot cannot resurrect purge after enrollment.
        let _continuation = self.purge_finish_writer.lock().await;
        let current = crate::do_rows::storage(&self.state)
            .get::<Followup>("purge_followup")
            .await?;
        let Some(mut followup) = current else {
            crate::do_rows::page(true);
            return Response::ok("purge follow-up already complete");
        };
        if !followup.ready {
            #[cfg(target_arch = "wasm32")]
            let backend = Arc::new(self.worker_sql.clone());
            #[cfg(not(target_arch = "wasm32"))]
            let backend = Arc::new(rows_sql::MockSqlBackend::new());
            let rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(
                backend,
                rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge)),
            ));
            if followup.wipe.is_none() {
                let rows = rows
                    .with_request_time(now)
                    .with_product_meters(self.product_meters, false)
                    .with_schema_state(Arc::clone(&self.publish_schema_ready));
                self.finish_purge_locked(&rows, &followup.account, 0)
                    .await?;
                return Response::ok("purge session and usage phase complete");
            }
            self.delete_all_state(&rows).await?;
            return Response::ok("purge wipe page complete");
        }
        self.purge_followup_page(&mut followup, now).await
    }

    async fn purge_followup_page(&self, followup: &mut Followup, now: u64) -> Result<Response> {
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.worker_sql.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(
            backend,
            rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge)),
        ))
        .with_request_time(now);
        rows.prepare_unenrolled_schema()
            .map_err(|e| Error::RustError(e.to_string()))?;
        // The wrapper verification pass starts only after admitted writers
        // have drained. Keep them excluded while listing and deleting so a
        // failed rollback cannot leave bytes behind after the checkpoint clears.
        let _writers = if followup.wrappers_only {
            Some(self.wrapper_writer.lock().await)
        } else {
            None
        };
        let listing_prefix = if followup.wrappers_only {
            format!("{}/wrapper/", followup.account)
        } else {
            format!("{}/", followup.account)
        };
        let page = self
            .list_purge_page(
                &listing_prefix,
                followup.cursor.as_deref(),
                PURGE_DELETE_BATCH_SIZE,
            )
            .await?;
        // Record the page before reading ownership. Ownership transactions
        // refuse while this checkpoint exists, including requests that passed
        // entry before purge. Re-read owners after the durable write so no
        // intervening commit can turn a selected orphan into an owned key.
        followup.candidates = page.keys.clone();
        crate::do_rows::storage(&self.state)
            .put("purge_followup", &*followup)
            .await?;
        self.invalidate_purge_runtime_state();
        let prefix = format!("{}/", followup.account);
        let mut object_ids = Vec::new();
        let mut wrapper_ids = Vec::new();
        for key in &page.keys {
            let suffix = key
                .strip_prefix(&prefix)
                .ok_or_else(|| Error::RustError("foreign key in purge listing".into()))?;
            if let Some(id) = hex_to_array::<16>(suffix) {
                object_ids.push(id);
            }
            if let Some(id) = suffix.strip_prefix("wrapper/").and_then(hex_to_array::<32>) {
                wrapper_ids.push(id);
            }
        }
        let mut owned = BTreeSet::new();
        // Check ownership even when the account doesn't exist yet: a same-id
        // re-enrollment records its recovery wrapper's ownership row before
        // genesis creates the account. The wipe deleted rows, not tables, so
        // these queries still work after a purge.
        for ids in object_ids.chunks(90) {
            let marks = vec!["?"; ids.len()].join(",");
            let params = ids
                .iter()
                .map(|id| rows_sql::SqlParam::Blob(id.to_vec()))
                .collect::<Vec<_>>();
            for row in rows
                .counting()
                .query_typed::<OwnedObject>(
                    &format!("SELECT object_id FROM v2_objects WHERE object_id IN ({marks})"),
                    &params,
                )
                .map_err(Error::RustError)?
            {
                owned.insert(format!("{prefix}{}", hex(&row.object_id)));
            }
        }
        for ids in wrapper_ids.chunks(90) {
            let marks = vec!["?"; ids.len()].join(",");
            let params = ids
                .iter()
                .map(|id| rows_sql::SqlParam::Blob(id.to_vec()))
                .collect::<Vec<_>>();
            for row in rows
                .counting()
                .query_typed::<OwnedWrapper>(
                    &format!("SELECT locator FROM v2_wrappers WHERE locator IN ({marks})"),
                    &params,
                )
                .map_err(Error::RustError)?
            {
                owned.insert(format!("{prefix}wrapper/{}", hex(&row.locator)));
            }
        }
        let deletes = page
            .keys
            .into_iter()
            .filter(|key| !owned.contains(key))
            .collect::<Vec<_>>();
        if !deletes.is_empty() {
            if crate::test_hooks_enabled(&self.env) {
                self.test_followup_delete_pause.wait().await?;
            }
            self.delete_purge_keys(deletes).await?;
        }
        if page.truncated {
            followup.candidates.clear();
            followup.cursor =
                Some(page.cursor.ok_or_else(|| {
                    Error::RustError("truncated follow-up without cursor".into())
                })?);
            crate::do_rows::storage(&self.state)
                .put("purge_followup", &*followup)
                .await?;
            self.invalidate_purge_runtime_state();
            crate::do_rows::storage(&self.state).set_alarm(1i64).await?;
        } else if !followup.wrappers_only {
            if crate::test_hooks_enabled(&self.env) {
                self.test_followup_drain_pause.wait().await?;
            }
            // A PUT may land after the account-prefix listing, and its refused
            // writer's rollback DELETE may fail. Drain those writers before
            // starting a fresh, paged wrapper listing; retain the checkpoint
            // and cursor across retries until every unowned wrapper is removed.
            let _writers = self.wrapper_writer.lock().await;
            followup.wrappers_only = true;
            followup.cursor = None;
            followup.candidates.clear();
            crate::do_rows::storage(&self.state)
                .put("purge_followup", &*followup)
                .await?;
            self.invalidate_purge_runtime_state();
            crate::do_rows::storage(&self.state).set_alarm(1i64).await?;
        } else {
            crate::do_rows::storage(&self.state)
                .delete("purge_followup")
                .await?;
            crate::do_rows::page(true);
            self.invalidate_purge_runtime_state();
            self.rearm_publish_alarm(&rows).await?;
        }
        Response::ok("purge follow-up page complete")
    }
}
