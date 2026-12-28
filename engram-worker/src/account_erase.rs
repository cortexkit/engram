use super::{purge_lifecycle::Followup, rows_sql, EngramAccountDo, PurgeBackend};
use crate::account_erase_rpc::{self, Order, Reply};
use serde::Deserialize;
use std::sync::Arc;
use worker::{Date, Error, Request, Response, Result};

#[derive(Deserialize)]
pub(super) struct EraseRecord {
    finished: u8,
}

impl EraseRecord {
    fn reply(self) -> Reply {
        if self.finished == 0 {
            Reply::Erasing
        } else {
            Reply::Erased {
                erased_at_ms: Date::now().as_millis(),
            }
        }
    }
}

// Purge wipes v2 and v3 account tables, but not the permanent refusal record.
pub(super) fn record<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
) -> rows_sql::R<Option<EraseRecord>> {
    match rows
        .counting()
        .query_typed::<EraseRecord>("SELECT finished FROM account_erase WHERE id=1", &[])
    {
        Ok(mut found) => Ok(found.pop().map(|row| row.into_inner())),
        Err(error) if error.contains("no such table: account_erase") => Ok(None),
        Err(error) => Err(rows_sql::RowsError::Storage(error)),
    }
}

fn failed(error: rows_sql::RowsError) -> Error {
    Error::RustError(error.to_string())
}

pub(super) fn complete<B: rows_sql::SqlBackend>(rows: &rows_sql::SqlRows<B>) -> Result<()> {
    rows.counting()
        .exec_direct(
            "UPDATE account_erase SET finished=1 WHERE id=1 AND finished=0",
            &[],
        )
        .map_err(Error::RustError)?;
    Ok(())
}

impl EngramAccountDo {
    fn erase_rows(&self) -> rows_sql::SqlRows<impl rows_sql::SqlBackend + 'static> {
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.worker_sql.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
    }

    pub(super) fn is_account_deleted(&self) -> Result<bool> {
        Ok(record(&self.erase_rows()).map_err(failed)?.is_some())
    }

    pub(super) async fn accept_account_erase(&self, req: &mut Request) -> Result<Response> {
        let order: Order = req.json().await?;
        if !account_erase_rpc::permitted(&self.env, &order.account_id) {
            return crate::typed_error(403, "account_erase_not_enabled");
        }
        let Some(account) = order.account_hex() else {
            return crate::typed_error(400, "invalid_account_erase_order");
        };
        let _purge = self.purge_finish_writer.lock().await;
        let rows = self.erase_rows();
        let storage = crate::do_rows::storage(&self.state);
        if let Some(record) = record(&rows).map_err(failed)? {
            if record.finished == 0 {
                // Observe the saved checkpoint before the retry replaces its alarm.
                // Never log the account, object names or listing cursor.
                let checkpoint = storage.get::<Followup>("purge_followup").await;
                let (phase, deadline) = match checkpoint {
                    Ok(Some(step)) => {
                        let phase = if step.ready {
                            if step.wrappers_only {
                                "wrappers"
                            } else {
                                "late_uploads"
                            }
                        } else if step.erase_objects {
                            "objects"
                        } else if step.wipe.is_some() {
                            "rows"
                        } else {
                            "usage"
                        };
                        (phase, Some(step.deadline))
                    }
                    Ok(None) => ("missing", None),
                    Err(_) => ("unreadable", None),
                };
                crate::do_rows::log_line(
                    &serde_json::json!({
                        "engram_erase_wait": 1,
                        "phase": phase,
                        "deadline_ms": deadline,
                        "alarm_ms": storage.get_alarm().await.ok().flatten(),
                    })
                    .to_string(),
                );
                // Retry a failed or lost alarm without resetting purge progress.
                storage.set_alarm(1i64).await?;
            }
            return Response::from_json(&record.reply());
        }

        // A wrapper may be stored even before genesis. Drain wrapper writers
        // before checking R2 so an unfinished enrollment is not mistaken for an
        // account that never held any backup bytes.
        let _wrappers = self.wrapper_writer.lock().await;
        let prefix = format!("{account}/");
        let objects = self.list_purge_page(&prefix, None, 1).await?;
        // A drain that started before the order must finish before the erase
        // commits. Later drains recheck the record under the same lock.
        let _usage = self.usage_writer.lock().await;
        storage.transaction(move |txn| async move {
            let prior = if txn.get_multiple(vec!["purge_followup"]).await?
                .has(&"purge_followup".into())
            {
                Some(txn.get::<Followup>("purge_followup").await?)
            } else {
                None
            };
            let now = Date::now().as_millis();
            let enrolled = rows.account_exists().map_err(failed)?;
            let wrappers = match rows.counting().query_typed::<serde_json::Value>(
                "SELECT 1 AS present FROM v2_wrappers LIMIT 1", &[],
            ) {
                Ok(found) => !found.is_empty(),
                Err(error) if error.contains("no such table: v2_wrappers") => false,
                Err(error) => return Err(Error::RustError(error)),
            };
            let has_backup = !objects.keys.is_empty() || objects.truncated || enrolled || wrappers || prior.is_some();
            rows.counting().exec_direct(
                "CREATE TABLE IF NOT EXISTS account_erase (id INTEGER PRIMARY KEY CHECK(id=1), finished INTEGER NOT NULL CHECK(finished IN (0,1)))",
                &[],
            ).map_err(Error::RustError)?;
            rows.counting().exec_direct(
                "INSERT INTO account_erase (id,finished) VALUES (1,?)",
                &[rows_sql::SqlParam::Integer(i64::from(!has_backup))],
            ).map_err(Error::RustError)?;
            if has_backup {
                if enrolled {
                    // Set the purging flag so device requests already in flight
                    // cannot commit more rows after the erase order.
                    rows.counting().exec_direct(
                        "UPDATE v2_registers SET purging=1 WHERE id=1", &[],
                    ).map_err(Error::RustError)?;
                }
                // Old tokens work at the edge until expiry. The shared wipe
                // also keeps the deadline past the last receipt's upload window.
                let deadline = now.saturating_add(engram_core::worker_token::MAX_TTL_S * 1_000);
                let mut followup = prior.unwrap_or_else(|| Followup::new(account, deadline));
                followup.deadline = followup.deadline.max(deadline);
                followup.cursor = None;
                followup.wrappers_only = false;
                followup.candidates.clear();
                followup.erase_objects = followup.wipe.is_none();
                txn.put("purge_followup", followup).await?;
            }
            Ok(())
        }).await?;
        self.invalidate_purge_runtime_state();
        let record = record(&self.erase_rows())
            .map_err(failed)?
            .ok_or_else(|| Error::RustError("account erase record missing".into()))?;
        if record.finished == 0 {
            storage.set_alarm(1i64).await?;
        }
        Response::from_json(&record.reply())
    }
}
