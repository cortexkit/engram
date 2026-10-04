use super::*;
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
    let registers = match rows.registers() {
        Ok(registers) => registers,
        Err(error) => return Some(Response::error(error.to_string(), 500)),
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
                        .finish_purge(rows, account, progress.r2_lists)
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
                    if let Err(error) = rows_sql::usage_rows::flush_request(
                        rows,
                        rows_sql::metering::MeterDelta {
                            do_requests: 1,
                            worker_requests: 1,
                            ..Default::default()
                        },
                        rows.request_time(),
                    ) {
                        return Some(Err(worker::Error::RustError(error.to_string())));
                    }
                    if let Err(error) = account_do.rearm_publish_alarm(rows).await {
                        return Some(Err(error));
                    }
                }
                Response::from_json(&serde_json::json!({
                    "objects_deleted": progress.objects_deleted,
                    "complete": progress.complete,
                    "cursor": progress.cursor,
                }))
            }
            Err(error) => Err(error),
        },
    )
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code": code}))?.with_status(status))
}
