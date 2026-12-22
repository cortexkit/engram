//! Durable delivery of a new first record's account-service notification.

use crate::account_do::rows_sql::{self, AccountRows, RowsError, SqlBackend, SqlRows};
use crate::account_do::EngramAccountDo;
use rows_sql::task_kinds::BACKUP_STARTED;
use serde::{Deserialize, Serialize};
use worker::{console_error, Env};

#[derive(Deserialize, Serialize)]
pub(crate) struct Pending {
    account: String,
    genesis_hash: String,
    // A reply in flight for a purged backup cannot acknowledge a new one.
    incarnation: [u8; 16],
}

fn next_hour(now: u64) -> u64 {
    let hour = crate::account_state::HOUR_MS;
    (now / hour + 1) * hour + rows_sql::usage_rows::DRAIN_SLACK_MS
}

impl Pending {
    fn encoded(&self) -> rows_sql::R<String> {
        serde_json::to_string(self).map_err(|error| RowsError::Storage(error.to_string()))
    }

    /// Store the obligation in the same transaction that stores genesis, so a
    /// restart after committing the record can't lose the notification.
    pub(crate) fn enqueue<B: SqlBackend>(
        rows: &SqlRows<B>,
        account_id: [u8; 16],
        genesis_hash: [u8; 32],
    ) -> rows_sql::R<Self> {
        let pending = Self {
            account: crate::metering::account_ulid(account_id),
            genesis_hash: engram_core::jwt::b64url_encode(&genesis_hash),
            incarnation: rows.registers()?.account_incarnation,
        };
        rows.counting()
            .exec_direct(
                "INSERT INTO v2_tasks (kind,task_key,cursor,deadline) VALUES (?,'',?,?)",
                &[
                    BACKUP_STARTED.into(),
                    pending.encoded()?.into(),
                    next_hour(rows_sql::wall_clock_ms()).try_into()?,
                ],
            )
            .map_err(RowsError::Storage)?;
        Ok(pending)
    }

    pub(crate) fn send_in_background<B: SqlBackend + 'static>(
        self,
        account_do: &EngramAccountDo,
        rows: &SqlRows<B>,
    ) {
        let env = account_do.env.clone();
        let rows = rows.with_separate_counters();
        account_do.state.wait_until(async move {
            self.deliver(&env, &rows).await;
        });
    }

    async fn deliver<B: SqlBackend>(&self, env: &Env, rows: &SqlRows<B>) {
        match send(env, &self.account, &self.genesis_hash).await {
            Ok(None) => {
                let cleared = self.encoded().and_then(|notice| {
                    rows.counting()
                        .exec_direct(
                            "DELETE FROM v2_tasks WHERE kind=? AND task_key='' AND cursor=?",
                            &[BACKUP_STARTED.into(), notice.into()],
                        )
                        .map_err(RowsError::Storage)
                });
                if let Err(error) = cleared {
                    console_error!("backupStarted ack could not be stored: {error}");
                }
            }
            Ok(Some((status, code))) => {
                console_error!(
                    "backupStarted refused account={} status={status} code={code}",
                    self.account
                );
            }
            Err(error) => console_error!(
                "backupStarted RPC failed account={} error={error}",
                self.account
            ),
        }
    }
}

pub(crate) async fn retry_due<B: SqlBackend>(env: &Env, rows: &SqlRows<B>, now: u64) -> bool {
    #[derive(Deserialize)]
    struct Task {
        cursor: String,
    }

    let prepared = rows.atomic(|| {
        let task = rows
            .counting()
            .query_typed::<Task>(
                "SELECT cursor FROM v2_tasks WHERE kind=? AND task_key='' AND deadline<=?",
                &[BACKUP_STARTED.into(), now.try_into()?],
            )
            .map_err(RowsError::Storage)?;
        let Some(task) = task.first() else {
            return Ok(None);
        };
        // A refusal, timeout or restart must not turn a due retry into a tight
        // loop. No row is written at all if there is no pending notification.
        rows.counting()
            .exec_direct(
                "UPDATE v2_tasks SET deadline=? WHERE kind=? AND task_key=''",
                &[next_hour(now).try_into()?, BACKUP_STARTED.into()],
            )
            .map_err(RowsError::Storage)?;
        if rows.registers()?.purging {
            return Ok(None);
        }
        serde_json::from_str::<Pending>(&task.cursor)
            .map(Some)
            .map_err(|error| RowsError::Storage(error.to_string()))
    });
    match prepared {
        Ok(Some(pending)) => {
            pending.deliver(env, rows).await;
            true
        }
        Ok(None) => false,
        Err(error) => {
            console_error!("backupStarted retry could not be loaded: {error}");
            false
        }
    }
}

#[cfg(target_arch = "wasm32")]
async fn send(env: &Env, account: &str, hash: &str) -> worker::Result<Option<(u16, String)>> {
    use worker::{
        js_sys::{Array, Function, Promise, Reflect},
        wasm_bindgen::{JsCast, JsValue},
        wasm_bindgen_futures::JsFuture,
    };

    let binding = Reflect::get(env, &JsValue::from_str("USAGE_INGEST"))?;
    let method = Reflect::get(&binding, &JsValue::from_str("backupStarted"))?
        .dyn_into::<Function>()
        .map_err(|_| worker::Error::RustError("backupStarted RPC is unavailable".into()))?;
    // Calling method.call would invoke a remote method named `call` on the
    // service binding's proxy. Use Reflect to pass both positional strings.
    let pending = Reflect::apply(
        &method,
        &binding,
        &Array::of2(&JsValue::from_str(account), &JsValue::from_str(hash)),
    )?;
    let reply = match futures_util::future::select(
        Box::pin(JsFuture::from(Promise::resolve(&pending))),
        Box::pin(worker::Delay::from(std::time::Duration::from_secs(5))),
    )
    .await
    {
        futures_util::future::Either::Left((reply, _)) => reply?,
        futures_util::future::Either::Right(_) => {
            return Err(worker::Error::RustError(
                "backupStarted RPC timed out".into(),
            ));
        }
    };
    // An unknown permission is an acknowledgement, too. There is nothing
    // more for Engram to deliver once the account service answers ok: true.
    if Reflect::get(&reply, &JsValue::from_str("ok"))?.as_bool() == Some(true) {
        return Ok(None);
    }
    let status = Reflect::get(&reply, &JsValue::from_str("status"))?
        .as_f64()
        .unwrap_or(0.0) as u16;
    let code = Reflect::get(&reply, &JsValue::from_str("code"))?
        .as_string()
        .unwrap_or_else(|| "invalid_reply".into());
    Ok(Some((status, code)))
}

#[cfg(not(target_arch = "wasm32"))]
async fn send(_: &Env, _: &str, _: &str) -> worker::Result<Option<(u16, String)>> {
    Err(worker::Error::RustError(
        "backupStarted requires the Worker runtime".into(),
    ))
}
