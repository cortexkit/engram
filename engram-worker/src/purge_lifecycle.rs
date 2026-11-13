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

/// Runs in the signed PurgeRequest's chain-append transaction, before any
/// purge page can list or delete an object. From that commit on, every v3
/// admission refuses with `account_purging` (`v3::routes::admission_fence`),
/// so no receipt is issued after it and the latest v3 receipt deadline is
/// final here. Edge PUTs never consult the account, so a receipt issued before
/// the request can still land bytes until that deadline plus the upload
/// window. Record the deadline in the row `finish_purge_locked` reads for the
/// late-upload follow-up, so the follow-up waits for those uploads even if
/// claim batches are settled or pruned before the purge pages finish.
pub(crate) fn preserve_receipt_deadline<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
) -> rows_sql::R<()> {
    #[derive(Deserialize)]
    struct Expiry {
        expires_at: Option<u64>,
    }
    let storage = rows_sql::RowsError::Storage;
    let has_batches = rows
        .counting()
        .query_typed::<serde_json::Value>(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='v3_claim_batches'",
            &[],
        )
        .map_err(storage)?;
    if has_batches.is_empty() {
        return Ok(());
    }
    let latest = rows
        .counting()
        .query_typed::<Expiry>(
            "SELECT MAX(expires_at) AS expires_at FROM v3_claim_batches",
            &[],
        )
        .map_err(storage)?
        .first()
        .and_then(|row| row.expires_at);
    let Some(latest) = latest else {
        return Ok(());
    };
    let latest = i64::try_from(latest)
        .map_err(|_| rows_sql::RowsError::Storage("receipt deadline out of range".into()))?;
    for sql in [
        "CREATE TABLE IF NOT EXISTS v2_receipt_deadline (id INTEGER PRIMARY KEY CHECK(id=1), expires_at INTEGER NOT NULL)",
        "INSERT INTO v2_receipt_deadline(id,expires_at) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET expires_at=MAX(expires_at,excluded.expires_at)",
    ] {
        let params = if sql.starts_with("INSERT") {
            vec![rows_sql::SqlParam::Integer(latest)]
        } else {
            vec![]
        };
        rows.counting().exec_direct(sql, &params).map_err(storage)?;
    }
    Ok(())
}

fn v3_owned_objects<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    ids: &[[u8; 16]],
) -> Result<BTreeSet<[u8; 16]>> {
    if ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    // Old accounts may never have created v3 tables. Read only existing rows:
    // schema preparation here could recreate account state after its wipe.
    #[derive(Deserialize)]
    struct Table {
        name: String,
    }
    let tables = rows.counting().query_typed::<Table>(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('v3_claim_batches','v3_generations')",
        &[],
    ).map_err(Error::RustError)?;
    let store = crate::v3::store::SqlStore::existing(rows);
    let failed = |error: engram_core::cloud::v3::refusal::Refusal| {
        Error::RustError(format!("purge v3 ownership: {error:?}"))
    };
    // Claims protect unpublished uploads and generations retain ownership after
    // claim pruning, in every state. Retain only this R2 page's intersections,
    // but finish validating every record before allowing any deletion.
    store
        .owned_objects(
            ids,
            tables.iter().any(|t| t.name == "v3_claim_batches"),
            tables.iter().any(|t| t.name == "v3_generations"),
        )
        .map_err(failed)
}

impl EngramAccountDo {
    // Ownership can also be refused by a transaction after request admission.
    // Include the purge follow-up deadline in the response to those late refusals.
    pub(super) async fn attach_purge_cleanup_deadline(
        &self,
        mut response: Response,
    ) -> Result<Response> {
        if response.status_code() != 409 {
            return Ok(response);
        }
        let Ok(mut body) = response.cloned()?.json::<serde_json::Value>().await else {
            return Ok(response);
        };
        if body["code"].as_str() != Some("purge_followup_pending") {
            return Ok(response);
        }
        let (followup, _) = self.purge_runtime_state().await?;
        if let Some(followup) = followup {
            body["cleanupUntilMs"] = followup.deadline.into();
            return Ok(Response::from_json(&body)?
                .with_status(409)
                .with_headers(response.headers().clone()));
        }
        Ok(response)
    }

    async fn arm_purge_fence(&self, account: &str) -> Result<()> {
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
        // Session data now lives in the account's v3 tables. The deployment
        // migration deletes the old session stores; purge never contacts them.
        // Keep the durable ownership fence through usage sealing and every page.
        self.arm_purge_fence(account).await?;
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
        let mut expiry = deadline.first().map_or(0, |row| {
            row.expires_at.saturating_add(crate::MAX_EDGE_UPLOAD_MS)
        });
        // V3 receipts are stateless at the edge too. Preserve their latest
        // upload deadline before erasing the batches that authorized them.
        #[derive(Deserialize)]
        struct Expiry {
            expires_at: Option<u64>,
        }
        let has_batches = rows
            .counting()
            .query_typed::<serde_json::Value>(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='v3_claim_batches'",
                &[],
            )
            .map_err(Error::RustError)?;
        if !has_batches.is_empty() {
            let batches = rows
                .counting()
                .query_typed::<Expiry>(
                    "SELECT MAX(expires_at) AS expires_at FROM v3_claim_batches",
                    &[],
                )
                .map_err(Error::RustError)?;
            if let Some(deadline) = batches.first().and_then(|row| row.expires_at) {
                expiry = expiry.max(deadline.saturating_add(crate::MAX_EDGE_UPLOAD_MS));
            }
        }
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
                    // Derive table names from the production SQL schema so new
                    // v3 families cannot silently survive a full-account purge.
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
        #[cfg(feature = "test-hooks")]
        crate::v3::hooks::after_await(self, crate::v3::hooks::CrashPoint::WipePage)?;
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
        let cleanup_until_ms = followup.as_ref().map(|followup| followup.deadline);
        let complete = if followup.is_none_or(|followup| followup.ready) {
            true
        } else {
            self.delete_all_state(rows).await?
        };
        let mut reply = serde_json::json!({"objects_deleted":0,"complete":complete,"cursor":null});
        if complete {
            if let Some(deadline) = cleanup_until_ms {
                reply["cleanupUntilMs"] = deadline.into();
            }
        }
        Response::from_json(&reply)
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
                return Response::ok("purge usage phase complete");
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
        for id in v3_owned_objects(&rows, &object_ids)? {
            owned.insert(format!("{prefix}{}", hex(&id)));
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
