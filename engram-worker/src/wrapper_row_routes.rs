use super::*;
use crate::typed_error;
use rows_sql::{AccountRows, Effect, RowsError, WrapperRow};
use worker::{Method, Request, Response, Result};

// Two bootstrap slots bound accounts that never complete enrollment; enrolled
// accounts retain a bounded rotation history, charged against their quota.
const BOOTSTRAP_WRAPPERS: u64 = 2;
const ENROLLED_WRAPPERS: u64 = 64;

fn wrapper_effects(
    rows: &impl AccountRows,
    account: &str,
    row: &WrapperRow,
) -> rows_sql::R<Vec<Effect>> {
    let mut registers = rows.registers()?;
    if registers.purging {
        return Err(RowsError::Conflict("purge_in_progress".into()));
    }
    if let Some(existing) = rows.wrapper(&row.locator)? {
        // Older rows were never charged; the caps bound that legacy storage.
        // Returning no effects also keeps charged rows' retries from paying twice.
        return if existing == *row {
            Ok(Vec::new())
        } else {
            Err(RowsError::Conflict(
                "wrapper_locator_bound_differently".into(),
            ))
        };
    }
    let enrolled = rows.control_head()? != [0; 32];
    let (count, _) = rows.wrapper_totals()?;
    if count
        >= if enrolled {
            ENROLLED_WRAPPERS
        } else {
            BOOTSTRAP_WRAPPERS
        }
    {
        return Err(RowsError::Conflict("wrapper_count_limit".into()));
    }
    let mut effects = vec![Effect::UpsertWrapper(row.clone())];
    if enrolled {
        // `quota_bytes` is the account's fixed storage safety ceiling, not a
        // plan allowance; see `rows_sql::STORAGE_CEILING_EXCEEDED`.
        let used_bytes = registers.used_bytes;
        let projected = used_bytes
            .checked_add(row.wire_len)
            .filter(|projected| *projected <= registers.quota_bytes);
        let Some(projected) = projected else {
            rows_sql::log_storage_ceiling(account, registers.quota_bytes, used_bytes, row.wire_len);
            return Err(RowsError::Conflict(
                rows_sql::STORAGE_CEILING_EXCEEDED.into(),
            ));
        };
        registers.used_bytes = projected;
        effects.push(Effect::UpdateRegisters(registers));
    }
    Ok(effects)
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/wrapper-bind") {
        return None;
    }
    Some(store(req, rows, account_do).await)
}

async fn store<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    let Some(locator) = req
        .headers()
        .get("x-engram-wrapper-locator")?
        .and_then(|value| crate::decode_hex::<32>(&value))
    else {
        return typed_error(400, "malformed_wrapper_binding");
    };
    let Some(body) =
        crate::read_limited_body(req, crate::wrapper_routes::MAX_WRAPPER_BYTES).await?
    else {
        return typed_error(413, "wrapper_body_too_large");
    };
    if body.len() < 78 || body[..4] != *b"ENGW" {
        return typed_error(400, "malformed_wrapper_binding");
    }
    let row = WrapperRow {
        locator,
        wire_b3: *blake3::hash(&body).as_bytes(),
        wire_len: body.len() as u64,
    };
    // Hold only wrapper writers across the R2 await. Different locators share
    // an account cap; identical locators must never race different ciphertext.
    let _writer = account_do.wrapper_writer.lock().await;
    let pending = account_do
        .state
        .storage()
        .get::<super::super::purge_lifecycle::Followup>("purge_followup")
        .await?
        .is_some();
    if let Err(error) = super::super::purge_lifecycle::refuse_ownership(pending) {
        return wrapper_error(error);
    }
    let path = req.path();
    let account = path
        .trim_matches('/')
        .split('/')
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    if let Err(error) = wrapper_effects(rows, &account, &row) {
        return wrapper_error(error);
    }
    let key = format!("{account}/wrapper/{}", hex(&locator));
    let bucket = account_do.env.bucket("ENGRAM_OBJECTS")?;
    rows.counting()
        .counters()
        .add_usage(crate::metering::MeterDelta {
            r2_class_b_ops: 1,
            ..Default::default()
        });
    let existing = bucket.head(&key).await?;
    if existing.as_ref().is_some_and(|object| {
        object.size() != row.wire_len
            || object
                .custom_metadata()
                .ok()
                .and_then(|m| m.get("ct_b3").cloned())
                .as_deref()
                != Some(hex(&row.wire_b3).as_str())
    }) {
        return typed_error(409, "wrapper_locator_bound_differently");
    }
    let stored = existing.is_none();
    if stored {
        // The runtime suite exercises an interrupted R2 write without creating
        // persistent ownership for bytes the object store never accepted.
        if account_do
            .env
            .var(rows_sql::TEST_ROW_COUNTERS_BINDING)
            .is_ok()
            && req
                .headers()
                .get("x-engram-test-wrapper-write-failure")?
                .is_some()
        {
            return crate::internal_error("wrapper R2 write", &"injected wrapper R2 write failure");
        }
        rows.counting()
            .counters()
            .add_usage(crate::metering::MeterDelta {
                r2_class_a_ops: 1,
                ..Default::default()
            });
        if account_do
            .env
            .var(rows_sql::TEST_ROW_COUNTERS_BINDING)
            .is_ok()
        {
            account_do.test_wrapper_put_pause.wait().await?;
        }
        bucket
            .put(&key, body)
            .custom_metadata([("ct_b3".into(), hex(&row.wire_b3))])
            .execute()
            .await?;
    }
    // No ownership row or quota debit exists until R2 accepts the bytes.
    // Recheck after the await: purge or genesis may have changed admission.
    if account_do
        .env
        .var(rows_sql::TEST_ROW_COUNTERS_BINDING)
        .is_ok()
    {
        account_do.test_wrapper_commit_pause.wait().await?;
    }
    let committed = account_do
        .in_ownership_transaction(rows, move |page| {
            let effects = wrapper_effects(&*page, &account, &row)?;
            page.apply(&effects)
        })
        .await;
    if let Err(error) = committed {
        if stored {
            let cleanup = if account_do
                .env
                .var(rows_sql::TEST_ROW_COUNTERS_BINDING)
                .is_ok()
                && account_do.test_wrapper_rollback_failure.get()
            {
                account_do
                    .test_wrapper_rollback_failures
                    .set(account_do.test_wrapper_rollback_failures.get() + 1);
                Err(worker::Error::RustError(
                    "injected wrapper rollback DELETE failure".into(),
                ))
            } else {
                bucket.delete(&key).await
            };
            if let Err(cleanup) = cleanup {
                worker::console_error!("wrapper rollback cleanup failed: {cleanup}");
            }
        }
        return wrapper_error(error);
    }
    Response::ok(if stored { "stored" } else { "exists" })
}

fn wrapper_error(error: RowsError) -> Result<Response> {
    match error {
        RowsError::Conflict(code) => typed_error(409, &code),
        RowsError::InvalidInput(code) => typed_error(400, &code),
        error => crate::internal_error("wrapper", &error),
    }
}
