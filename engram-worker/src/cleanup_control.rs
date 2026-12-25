//! The account object's side of the `CleanupControl` service.
use super::{account_erase, rows_sql, EngramAccountDo};
use crate::{
    cleanup_control_rpc::Call,
    v3::sweep::{self, Halt},
};
use serde_json::{json, Value};
use std::sync::Arc;
use worker::{Error, Request, Response, Result};

fn failed(error: rows_sql::RowsError) -> Error {
    Error::RustError(error.to_string())
}

/// Whether the account is gone or on its way out.
pub(super) fn removal<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    purging: bool,
) -> rows_sql::R<Option<&'static str>> {
    if account_erase::record(rows)?.is_some() {
        return Ok(Some("account_deleted"));
    }
    if purging {
        return Ok(Some("account_purging"));
    }
    Ok(match rows.account_removal()? {
        None => Some("unknown_account"),
        Some(removal) if removal.purging => Some("account_purging"),
        Some(removal) if removal.backup_wiping => Some("backup_wipe_running"),
        Some(_) => None,
    })
}

/// Why this account has no daily cleanup to look at or resume, if so.
fn refusal<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    purging: bool,
) -> rows_sql::R<Option<&'static str>> {
    if let Some(code) = removal(rows, purging)? {
        return Ok(Some(code));
    }
    // The registers of an account whose figures don't add up can be
    // unreadable as a whole. It must be shown all the same.
    Ok((!rows.read_account_state()?.v3_ready).then_some("backup_wipe_required"))
}

impl EngramAccountDo {
    pub(super) async fn accept_cleanup_control(&self, req: &mut Request) -> Result<Response> {
        let resume = match req.json::<Call>().await? {
            Call::Show => None,
            Call::Resume {
                expected_reason,
                expected_since_ms,
            } => Some(Halt {
                reason: expected_reason,
                since_ms: expected_since_ms,
            }),
            Call::Backup => return Response::from_json(&self.show_backup().await?),
            Call::StartOver {
                account,
                expected_genesis,
            } => {
                return Response::from_json(&self.start_over(account, expected_genesis).await?);
            }
        };
        let (followup, frozen) = self.purge_runtime_state().await?;
        let purging = followup.is_some() || frozen;
        let now = self.maintenance_now();
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.worker_sql.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        let rows = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
            .with_request_time(now);
        // Check the account and answer without an await in between, so an
        // erase or purge that arrives meanwhile can't be overtaken.
        let mut resumed = None;
        let reply = rows
            .atomic(|| {
                if let Some(code) = refusal(&rows, purging)? {
                    return Ok(json!({"ok": false, "code": code}));
                }
                if let Some(expected) = resume {
                    if !sweep::resume(&rows, &expected, now)? {
                        return Ok(json!({
                            "ok": false,
                            "code": "halt_mismatch",
                            "cleanup_halted": sweep::problem(&rows, now)?,
                        }));
                    }
                    resumed = Some(expected);
                }
                let mut reply = sweep::control_figures(&rows, now)?;
                reply["ok"] = Value::Bool(true);
                Ok(reply)
            })
            .map_err(failed)?;
        if let Some(halt) = resumed {
            worker::console_log!("sweep_resumed {} {:?}", halt.reason, halt.since_ms);
            if let Some(incarnation) = rows.active_request_incarnation().map_err(failed)? {
                self.rearm_request_alarm(&rows, incarnation).await?;
            }
        }
        Response::from_json(&reply)
    }
}
