//! Hourly storage snapshots, sent independently of the billable usage ledger.

use engram_core::cloud::rows::{effective_quota, AccountRows, Registers, RowsError, R};
use serde::{Deserialize, Serialize};

const SCHEMA: &str = "engram-account-state/v1";

#[derive(Debug, Serialize)]
pub(crate) struct AccountState {
    schema: &'static str,
    account: String,
    at_ms: u64,
    used_bytes: u64,
    quota_bytes: u64,
    objects: ObjectCounts,
    newest_generation: Option<Generation>,
    devices: Vec<Device>,
    /// Absent, not null, unless the daily cleanup is halted or stuck: the
    /// receiver refuses a record with a member it doesn't know.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleanup_halted: Option<CleanupHalted>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CleanupHalted {
    /// One of a fixed set of words, never free text or an id.
    pub reason: String,
    pub since_ms: u64,
}

/// The register figures a record is made of.
#[derive(Debug, Deserialize)]
pub(crate) struct Figures {
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub live: u64,
    pub delete_pending: u64,
    pub claimed: u64,
}

#[derive(Debug, Default, Serialize)]
struct ObjectCounts {
    live: u64,
    delete_pending: u64,
    claimed: u64,
}

#[derive(Debug, Serialize)]
struct Generation {
    number: u64,
    at_ms: u64,
}

#[derive(Debug, Serialize)]
struct Device {
    device_ref: String,
    head_generation: u64,
    last_publish_ms: u64,
}

pub(crate) const HOUR_MS: u64 = 3_600_000;
/// Includes a possible first-use index build. Late snapshots are dropped, not cached.
pub(crate) const READ_BUDGET_MS: u64 = 1_000;

pub(crate) fn build<S: AccountRows>(
    rows: &S,
    live: &engram_core::cloud::v3::store::Registers,
    account: String,
    at_ms: u64,
) -> R<AccountState> {
    let registers = rows.registers()?;
    if !registers.v3_ready {
        return Err(RowsError::Conflict("backup_wipe_required".into()));
    }
    // Use the same checked derivations as /state and live-storage metering;
    // corrupt registers must not look like an empty account to the dashboard.
    live.live_bytes()
        .map_err(|e| RowsError::Storage(e.code().into()))?;
    let figures = Figures {
        used_bytes: registers.used_bytes,
        quota_bytes: registers.quota_bytes,
        live: live
            .live_objects()
            .map_err(|e| RowsError::Storage(e.code().into()))?,
        delete_pending: registers.deleting_objects,
        claimed: registers.pending_claim_objects,
    };
    from_figures(rows, figures, account, at_ms)
}

/// A record with these figures as they are. If they don't add up, the caller
/// must say so in `cleanup_halted`.
pub(crate) fn from_figures<S: AccountRows>(
    rows: &S,
    figures: Figures,
    account: String,
    at_ms: u64,
) -> R<AccountState> {
    let newest_generation = rows.newest_published_generation()?.map(|head| Generation {
        number: head.number,
        at_ms: head.at_ms,
    });
    let devices = rows
        .published_device_heads()?
        .into_iter()
        .map(|head| Device {
            device_ref: head
                .device
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            head_generation: head.number,
            last_publish_ms: head.at_ms,
        })
        .collect();
    Ok(AccountState {
        schema: SCHEMA,
        account,
        at_ms,
        used_bytes: figures.used_bytes,
        quota_bytes: effective_quota(figures.quota_bytes),
        objects: ObjectCounts {
            live: figures.live,
            delete_pending: figures.delete_pending,
            claimed: figures.claimed,
        },
        newest_generation,
        devices,
        cleanup_halted: None,
    })
}

/// The report of an account whose backups are being wiped, or that still waits
/// for older upload receipts to end after a wipe. Its object counts are being
/// rebuilt, but the account keeps its computers and keys. Without a report the
/// account service takes it for an account that has no backup, and offers its
/// other computers to turn backup on.
pub(crate) fn wiping(registers: &Registers, account: String, at_ms: u64) -> AccountState {
    AccountState {
        schema: SCHEMA,
        account,
        at_ms,
        used_bytes: registers.used_bytes,
        quota_bytes: effective_quota(registers.quota_bytes),
        objects: ObjectCounts::default(),
        newest_generation: None,
        devices: Vec::new(),
        // The wipe ends with the halt cleared, so there is nothing to act on.
        cleanup_halted: None,
    }
}

#[derive(Debug)]
pub(crate) struct Refusal {
    pub status: u16,
    pub code: String,
}

/// workers-rs exposes fetch on service bindings, but not named JS RPC methods.
/// Keep the raw bridge here: preserve the binding as `this`, pass JSON *text*,
/// and await the RPC promise without ever adding state to a usage-facts batch.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn send(env: &worker::Env, body: &str) -> worker::Result<Option<Refusal>> {
    use worker::{
        js_sys::{Array, Function, Promise, Reflect},
        wasm_bindgen::{JsCast, JsValue},
        wasm_bindgen_futures::JsFuture,
    };
    let binding = Reflect::get(env, &JsValue::from_str("USAGE_INGEST"))?;
    let method = Reflect::get(&binding, &JsValue::from_str("accountState"))?
        .dyn_into::<Function>()
        .map_err(|_| worker::Error::RustError("accountState RPC is unavailable".into()))?;
    // RPC callables proxy property access: `method.call(...)` would invoke a
    // remote method named `call`, not Function.prototype.call.
    let pending = Reflect::apply(&method, &binding, &Array::of1(&JsValue::from_str(body)))?;
    // A receiver that never resolves must not keep the account alarm alive.
    let reply = match futures_util::future::select(
        Box::pin(JsFuture::from(Promise::resolve(&pending))),
        Box::pin(worker::Delay::from(std::time::Duration::from_secs(5))),
    )
    .await
    {
        futures_util::future::Either::Left((reply, _)) => reply?,
        futures_util::future::Either::Right(_) => {
            return Err(worker::Error::RustError(
                "accountState RPC timed out".into(),
            ))
        }
    };
    if Reflect::get(&reply, &JsValue::from_str("ok"))?.as_bool() == Some(true) {
        return Ok(None);
    }
    Ok(Some(Refusal {
        status: Reflect::get(&reply, &JsValue::from_str("status"))?
            .as_f64()
            .unwrap_or(0.0) as u16,
        code: Reflect::get(&reply, &JsValue::from_str("code"))?
            .as_string()
            .unwrap_or_else(|| "invalid_reply".into()),
    }))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn send(_: &worker::Env, _: &str) -> worker::Result<Option<Refusal>> {
    Err(worker::Error::RustError(
        "accountState requires the Worker runtime".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_snapshot_counts_objects_from_registers_without_object_rows() {
        use crate::rows_sql::{Effect, MemRows, Registers};
        let mut rows = MemRows::new();
        rows.apply(&[Effect::UpdateRegisters(Registers {
            v3_ready: true,
            used_bytes: 900,
            claimed_objects: 12,
            pending_claim_objects: 3,
            abandoned_kept_objects: 2,
            deleting_objects: 1,
            ..Default::default()
        })])
        .unwrap();
        let counters = engram_core::cloud::v3::store::Registers {
            used_bytes: 900,
            claimed_objects: 12,
            pending_claim_objects: 3,
            abandoned_kept_objects: 2,
            deleting_objects: 1,
            ..Default::default()
        };
        let record =
            serde_json::to_value(build(&rows, &counters, "account".into(), 1).unwrap()).unwrap();
        assert_eq!(record["used_bytes"], 900);
        assert_eq!(
            record["objects"],
            serde_json::json!({"live":6,"delete_pending":1,"claimed":3})
        );
    }

    /// The expected text is the `accepted` body from the account service's
    /// receiver vectors (cortexkit-cloud
    /// `test-vectors/engram-account-state/vectors.json`, sha256 ff4693e3…),
    /// produced by its real strict parser. The receiver refuses unknown
    /// members, so any drift in names or nesting here breaks ingestion.
    #[test]
    fn account_state_exact_json_text() {
        let mut record = AccountState {
            schema: SCHEMA,
            account: "01JTESTACCT00000000000000N".into(),
            at_ms: 1793280000000,
            used_bytes: 72800000000,
            quota_bytes: 128849018880,
            objects: ObjectCounts {
                live: 1234,
                delete_pending: 5,
                claimed: 0,
            },
            newest_generation: Some(Generation {
                number: 58,
                at_ms: 1793272860000,
            }),
            devices: vec![Device {
                device_ref: "0123456789abcdef0123456789abcdef".into(),
                head_generation: 58,
                last_publish_ms: 1793272860000,
            }],
            cleanup_halted: None,
        };
        assert_eq!(
            serde_json::to_string(&record).unwrap(),
            r#"{"schema":"engram-account-state/v1","account":"01JTESTACCT00000000000000N","at_ms":1793280000000,"used_bytes":72800000000,"quota_bytes":128849018880,"objects":{"live":1234,"delete_pending":5,"claimed":0},"newest_generation":{"number":58,"at_ms":1793272860000},"devices":[{"device_ref":"0123456789abcdef0123456789abcdef","head_generation":58,"last_publish_ms":1793272860000}]}"#
        );
        record.cleanup_halted = Some(CleanupHalted {
            reason: "set_corrupt".into(),
            since_ms: 1793272860000,
        });
        let halted = serde_json::to_string(&record).unwrap();
        assert!(
            halted.ends_with(
                r#"}],"cleanup_halted":{"reason":"set_corrupt","since_ms":1793272860000}}"#
            ),
            "{halted}"
        );
    }
}
