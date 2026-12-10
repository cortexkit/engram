use crate::rows_sql::{
    task_kinds::CREDIT_EXPIRY, AccountRows, RowsError, SqlBackend, SqlParam, SqlRows, R,
};
use serde::{Deserialize, Serialize};
use worker::{Env, Response, Result};

const REFRESH_MS: u64 = 60_000;
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v3_credit (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, last_read_ms INTEGER, deleted_since_ms INTEGER, deleted_at_ms INTEGER)";
const TASK_KEY: &str = "";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    NotBilled,
    Prepaid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Ok,
    OutOfCredit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Credit {
    pub mode: Mode,
    pub state: State,
    pub since_ms: Option<u64>,
    pub delete_after_ms: Option<u64>,
    pub version: u64,
}

impl Credit {
    pub(crate) fn decode(value: serde_json::Value) -> Option<Self> {
        // The ledger sends explicit nulls in the OK state, not missing keys.
        value.get("since_ms")?;
        value.get("delete_after_ms")?;
        let credit: Self = serde_json::from_value(value).ok()?;
        let dates = (credit.since_ms, credit.delete_after_ms);
        match (credit.state, dates) {
            (State::Ok, (None, None)) => {}
            (State::OutOfCredit, (since, after)) if since.is_some() || after.is_some() => {
                for at in since.into_iter().chain(after) {
                    crate::bounded_sql_integer(at).ok()?;
                }
            }
            _ => return None,
        }
        crate::bounded_sql_integer(credit.version).ok()?;
        Some(credit)
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.mode == Mode::Prepaid && self.state == State::OutOfCredit
    }

    fn never_funded(&self) -> bool {
        // The account service uses zero for an exhausted prepaid account
        // that has no balance row, before any grant or spend is recorded.
        self.exhausted() && self.version == 0
    }

    pub(crate) fn refusal(&self) -> Result<Response> {
        let mut body = serde_json::json!({
            "code": "credit_exhausted",
            "detail": {"sinceMs": self.since_ms, "deleteAfterMs": self.delete_after_ms},
        });
        if self.never_funded() {
            body["detail"]["neverFunded"] = true.into();
        }
        Ok(Response::from_json(&body)?.with_status(402))
    }
}

pub(crate) fn enabled(env: &Env) -> bool {
    env.var("ENGRAM_CREDIT")
        .is_ok_and(|value| value.to_string() == "1")
}

#[derive(Deserialize)]
struct Stored {
    body: String,
    last_read_ms: Option<u64>,
    deleted_since_ms: Option<u64>,
    deleted_at_ms: Option<u64>,
}

impl Stored {
    fn credit(&self) -> R<Credit> {
        serde_json::from_str(&self.body).map_err(|error| RowsError::Storage(error.to_string()))
    }

    fn deleted_in(&self, credit: &Credit) -> bool {
        self.deleted_since_ms.is_some() && self.deleted_since_ms == credit.since_ms
    }
}

fn load<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<Stored>> {
    match rows.counting().query_typed::<Stored>(
        "SELECT body,last_read_ms,deleted_since_ms,deleted_at_ms FROM v3_credit WHERE id=1",
        &[],
    ) {
        Ok(mut found) => Ok(found.pop().map(|row| row.into_inner())),
        // The table is first created when the ledger returns credit for this account.
        Err(error) if error.contains("no such table: v3_credit") => Ok(None),
        Err(error) => Err(RowsError::Storage(error)),
    }
}

fn write<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<()> {
    let written = rows
        .counting()
        .exec_direct(sql, args)
        .map_err(RowsError::Storage)?;
    crate::v3::store::note_write(rows, sql, written);
    Ok(())
}

fn deadline<B: SqlBackend>(rows: &SqlRows<B>, at: Option<u64>) -> R<()> {
    if let Some(at) = at {
        write(rows, "INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(?,?,?) ON CONFLICT(kind,task_key) DO UPDATE SET deadline=excluded.deadline",
            &[CREDIT_EXPIRY.into(), TASK_KEY.into(), (at as i64).into()])
    } else {
        write(
            rows,
            "DELETE FROM v2_tasks WHERE kind=? AND task_key=?",
            &[CREDIT_EXPIRY.into(), TASK_KEY.into()],
        )
    }
}

/// Apply a ledger observation and its alarm together. Equal versions do not
/// reset the retry deadline of an already scheduled confirmation.
pub(crate) fn observe<B: SqlBackend>(rows: &SqlRows<B>, credit: &Credit, earliest: u64) -> R<()> {
    if !rows.account_exists()? || rows.registers()?.purging {
        return Ok(());
    }
    let prior = load(rows)?;
    if let Some(stored) = &prior {
        let current = stored.credit()?;
        if current.version > credit.version {
            return Ok(());
        }
        if current.version == credit.version {
            if current.exhausted() && !stored.deleted_in(&current) {
                if let Some(at) = current.delete_after_ms {
                    // A due task is removed while credit enforcement is off.
                    // The same version can re-arm it when enforcement resumes.
                    write(
                        rows,
                        "INSERT OR IGNORE INTO v2_tasks(kind,task_key,deadline) VALUES(?,?,?)",
                        &[
                            CREDIT_EXPIRY.into(),
                            TASK_KEY.into(),
                            (at.max(earliest) as i64).into(),
                        ],
                    )?;
                }
            }
            return Ok(());
        }
    } else {
        write(rows, SCHEMA, &[])?;
    }
    let body =
        serde_json::to_string(credit).map_err(|error| RowsError::Storage(error.to_string()))?;
    write(rows, "INSERT INTO v3_credit(id,body) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", &[body.into()])?;
    let already_deleted = prior.is_some_and(|stored| stored.deleted_in(credit));
    let at = (credit.exhausted() && !already_deleted)
        .then_some(credit.delete_after_ms)
        .flatten()
        .map(|at| at.max(earliest));
    deadline(rows, at)
}

pub(crate) fn status<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<serde_json::Value>> {
    let Some(stored) = load(rows)? else {
        return Ok(None);
    };
    let credit = stored.credit()?;
    let mut value = serde_json::json!({
        "mode": credit.mode,
        "state": credit.state,
        "sinceMs": credit.since_ms,
        "deleteAfterMs": credit.delete_after_ms,
    });
    if let Some(at) = stored.deleted_at_ms {
        value["deletedForCreditAtMs"] = at.into();
    }
    if credit.never_funded() {
        value["neverFunded"] = true.into();
    }
    Ok(Some(value))
}

fn failed(error: RowsError) -> worker::Error {
    worker::Error::RustError(error.to_string())
}

pub(crate) async fn upload_refusal<B: SqlBackend>(
    rows: &SqlRows<B>,
    env: &Env,
    account_id: [u8; 16],
    now: u64,
    is_replay: impl Fn() -> std::result::Result<bool, engram_core::cloud::v3::refusal::Refusal>,
) -> Result<Option<Response>> {
    if !enabled(env) {
        return Ok(None);
    }
    let Some(stored) = load(rows).map_err(failed)? else {
        return Ok(None);
    };
    let credit = stored.credit().map_err(failed)?;
    let replay = || is_replay().map_err(|error| worker::Error::RustError(error.code().into()));
    if !credit.exhausted() || replay()? {
        return Ok(None);
    }
    if stored
        .last_read_ms
        .is_none_or(|last| now >= last.saturating_add(REFRESH_MS))
    {
        let incarnation = rows.registers().map_err(failed)?.account_incarnation;
        // Persist before the RPC so overlapping requests share the same minute.
        write(
            rows,
            "UPDATE v3_credit SET last_read_ms=? WHERE id=1",
            &[(now as i64).into()],
        )
        .map_err(failed)?;
        match read(env, &crate::metering::account_ulid(account_id)).await {
            Ok(fresh) => rows
                .atomic(|| {
                    if rows.account_exists()?
                        && rows.registers()?.account_incarnation == incarnation
                    {
                        observe(rows, &fresh, 0)?;
                    }
                    Ok(())
                })
                .map_err(failed)?,
            Err(ReadError::AccountDeleted) => {
                return crate::typed_error(403, "account_deleted").map(Some)
            }
            Err(ReadError::Unavailable) => {}
        }
        // Other requests and the metering alarm can update credit during the RPC.
        let Some(stored) = load(rows).map_err(failed)? else {
            return Ok(None);
        };
        let credit = stored.credit().map_err(failed)?;
        return if credit.exhausted() && !replay()? {
            credit.refusal().map(Some)
        } else {
            Ok(None)
        };
    }
    credit.refusal().map(Some)
}

/// A durable maintenance task has already reserved a retry before this I/O.
/// Only a fresh confirmation of the episode that scheduled it can start a wipe.
pub(crate) async fn confirm_expiry<B: SqlBackend>(
    rows: &SqlRows<B>,
    env: &Env,
    now: u64,
    retry: u64,
    incarnation: [u8; 16],
) -> Result<bool> {
    if !enabled(env) {
        deadline(rows, None).map_err(failed)?;
        return Ok(false);
    }
    let Some(prior) = load(rows).map_err(failed)? else {
        deadline(rows, None).map_err(failed)?;
        return Ok(false);
    };
    let prior_credit = prior.credit().map_err(failed)?;
    if !prior_credit.exhausted() || prior.deleted_in(&prior_credit) {
        deadline(rows, None).map_err(failed)?;
        return Ok(false);
    }
    if prior_credit.delete_after_ms.is_some_and(|at| at > now) {
        deadline(rows, prior_credit.delete_after_ms).map_err(failed)?;
        return Ok(false);
    }
    let identity = rows
        .account_identity()
        .map_err(failed)?
        .and_then(|hex| crate::decode_hex(&hex))
        .ok_or_else(|| worker::Error::RustError("credit expiry account identity missing".into()))?;
    let fresh = match read(env, &crate::metering::account_ulid(identity)).await {
        Ok(fresh) => fresh,
        Err(ReadError::Unavailable) => return Ok(false),
        Err(ReadError::AccountDeleted) => {
            // A deleted account is erased only by the account service's own
            // erase order. This read may retire the credit task, but must not
            // start a backup wipe or an erase.
            rows.atomic(|| {
                if rows.account_wipe_state()? == Some(false)
                    && rows.registers()?.account_incarnation == incarnation
                {
                    deadline(rows, None)?;
                }
                Ok(())
            })
            .map_err(failed)?;
            return Ok(false);
        }
    };
    rows.atomic(|| {
        if rows.account_wipe_state()? != Some(false) {
            return Ok(false);
        }
        let registers = rows.registers()?;
        if registers.purging || registers.account_incarnation != incarnation {
            return Ok(false);
        }
        let Some(current) = load(rows)? else {
            return Ok(false);
        };
        let current_credit = current.credit()?;
        // A usage reply or upload refresh can land while the read is in flight.
        // A stale or inconsistent response cannot undo that newer observation.
        let confirmed = fresh.exhausted()
            && fresh.since_ms.is_some()
            && fresh.since_ms == prior_credit.since_ms
            && fresh.since_ms == current_credit.since_ms
            && current_credit.exhausted()
            && !current.deleted_in(&fresh)
            && (fresh.version > current_credit.version || fresh == current_credit)
            && fresh.delete_after_ms.is_some_and(|at| at <= now);
        observe(rows, &fresh, retry)?;
        if !confirmed {
            return Ok(false);
        }
        crate::v3::wipe::begin_backup_wipe(rows)?;
        write(
            rows,
            "UPDATE v3_credit SET deleted_since_ms=?,deleted_at_ms=? WHERE id=1",
            &[
                (fresh.since_ms.unwrap_or_default() as i64).into(),
                (now as i64).into(),
            ],
        )?;
        deadline(rows, None)?;
        Ok(true)
    })
    .map_err(failed)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    AccountDeleted,
    Unavailable,
}

fn decode_read(mut reply: serde_json::Value) -> std::result::Result<Credit, ReadError> {
    match (
        reply["ok"].as_bool(),
        reply["status"].as_u64(),
        reply["code"].as_str(),
    ) {
        (Some(true), _, _) => Credit::decode(reply["credit"].take()).ok_or(ReadError::Unavailable),
        (Some(false), Some(403), Some("account_deleted")) => Err(ReadError::AccountDeleted),
        _ => Err(ReadError::Unavailable),
    }
}

pub(crate) async fn read(env: &Env, account_id: &str) -> std::result::Result<Credit, ReadError> {
    decode_read(
        read_rpc(env, account_id)
            .await
            .map_err(|_| ReadError::Unavailable)?,
    )
}

#[cfg(target_arch = "wasm32")]
async fn read_rpc(env: &Env, account_id: &str) -> Result<serde_json::Value> {
    use worker::{
        js_sys::{Array, Function, Promise, Reflect, JSON},
        wasm_bindgen::{JsCast, JsValue},
        wasm_bindgen_futures::JsFuture,
    };

    let binding = Reflect::get(env, &JsValue::from_str("USAGE_INGEST"))?;
    let method = Reflect::get(&binding, &JsValue::from_str("creditState"))?
        .dyn_into::<Function>()
        .map_err(|_| worker::Error::RustError("creditState RPC is unavailable".into()))?;
    // Apply the callable with the binding as receiver. Looking up .call on an
    // RPC callable would itself try to access a remote method named `call`.
    let pending = Reflect::apply(
        &method,
        &binding,
        &Array::of1(&JsValue::from_str(account_id)),
    )?;
    let reply = match futures_util::future::select(
        Box::pin(JsFuture::from(Promise::resolve(&pending))),
        Box::pin(worker::Delay::from(std::time::Duration::from_secs(5))),
    )
    .await
    {
        futures_util::future::Either::Left((reply, _)) => reply?,
        futures_util::future::Either::Right(_) => {
            return Err(worker::Error::RustError("creditState RPC timed out".into()));
        }
    };
    let value = JSON::stringify(&reply)?.as_string().unwrap_or_default();
    serde_json::from_str(&value).map_err(|error| worker::Error::RustError(error.to_string()))
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_rpc(_: &Env, _: &str) -> Result<serde_json::Value> {
    Err(worker::Error::RustError(
        "creditState requires the Worker runtime".into(),
    ))
}
