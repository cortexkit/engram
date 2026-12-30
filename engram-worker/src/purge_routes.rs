use super::*;
use crate::typed_error;
use rows_sql::AccountRows;
use worker::{Method, Request, Response, Result};

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Delete || !req.path().ends_with("/purge") {
        return None;
    }
    // A late page must re-read purge authority before listing or deleting the
    // account prefix, not only after its R2 awaits have already removed bytes.
    let _continuation = account_do.purge_finish_writer.lock().await;
    match account_do.is_account_deleted() {
        Ok(true) => return Some(typed_error(403, "account_deleted")),
        Err(error) => return Some(Err(error)),
        Ok(false) => {}
    }
    let registers = match rows.registers() {
        Ok(registers) => registers,
        Err(error) => return Some(crate::internal_error("purge", &error)),
    };
    if !registers.purging {
        return Some(typed_error(409, "purge_not_requested"));
    }
    let path = req.path();
    let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
    let prefix = format!("{account}/");
    let cursor = req.url().ok().and_then(|url| {
        url.query_pairs()
            .find(|(name, _)| name == "cursor")
            .map(|(_, value)| value.into_owned())
    });
    Some(
        match execute_purge_slice(account_do, &prefix, cursor.as_deref()).await {
            Ok(mut progress) => {
                if progress.complete {
                    match account_do
                        .finish_purge_locked(rows, account, progress.r2_lists)
                        .await
                    {
                        Ok(acknowledged) => progress.complete = acknowledged,
                        Err(error) => return Some(Err(error)),
                    }
                } else {
                    rows.counting()
                        .counters()
                        .add_usage(rows_sql::metering::MeterDelta {
                            r2_class_a_ops: progress.r2_lists,
                            ..Default::default()
                        });
                    if let Err(error) = account_do
                        .persist_request_usage(
                            rows,
                            rows_sql::metering::MeterDelta {
                                do_requests: 1,
                                worker_requests: 1,
                                ..Default::default()
                            },
                            rows.request_time(),
                        )
                        .await
                    {
                        return Some(Err(worker::Error::RustError(error.to_string())));
                    }
                    if let Err(error) = account_do.arm_purge_retry().await {
                        return Some(Err(error));
                    }
                }
                let mut reply = serde_json::json!({
                    "objects_deleted": progress.objects_deleted,
                    "complete": progress.complete,
                    "cursor": progress.cursor,
                });
                if progress.complete {
                    match account_do.purge_runtime_state().await {
                        Ok((Some(followup), _)) => {
                            reply["cleanupUntilMs"] = followup.deadline.into()
                        }
                        Ok((None, _)) => {}
                        Err(error) => return Some(Err(error)),
                    }
                }
                Response::from_json(&reply)
            }
            Err(error) => Err(error),
        },
    )
}
