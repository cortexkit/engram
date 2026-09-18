//! Durable Object shell for one opaque session gateway.
//!
//! The gateway is the authority for lease, token-CAS, and outbox semantics;
//! this type only owns Worker request routing, SQLite hydration/drain, and the
//! alarm that delivers committed settlements to the account DO.

use crate::session_sql_state;
use engram_core::cloud::session_gateway::{
    SessionError, SessionGateway, SessionRegisters, SessionRetiredOutboxEntry,
    SettlementOutboxEntry,
};
use serde::Deserialize;
use std::cell::RefCell;
use worker::*;

enum SessionCacheState {
    Cold,
    Hydrating,
    Ready(Box<SessionGateway>),
    CheckedOut,
}

fn checkout_cached_gateway(cache: &RefCell<SessionCacheState>) -> Result<Option<SessionGateway>> {
    let previous = std::mem::replace(&mut *cache.borrow_mut(), SessionCacheState::CheckedOut);
    match previous {
        SessionCacheState::Ready(gateway) => Ok(Some(*gateway)),
        SessionCacheState::Cold => {
            *cache.borrow_mut() = SessionCacheState::Hydrating;
            Ok(None)
        }
        SessionCacheState::Hydrating | SessionCacheState::CheckedOut => {
            // There is no checkout epoch in the session DO. A stranded
            // CheckedOut is still recoverable: re-entry refuses this request
            // and resets to Cold, so the following request hydrates afresh.
            *cache.borrow_mut() = SessionCacheState::Cold;
            Err(Error::RustError(
                "session cache re-entry during checkout".into(),
            ))
        }
    }
}

trait ReadStatusGateway {
    async fn checkout_status_gateway(&self) -> Result<SessionGateway>;
    fn ready_status_gateway(&self, gateway: SessionGateway);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryAlarmOutcome {
    Empty,
    Delivered,
}

trait DeliveryAlarmBackend {
    async fn read_delivery_batch(&self) -> Result<session_sql_state::DeliveryBatch>;
    async fn deliver_settlement_entry(
        &self,
        account_id: [u8; 16],
        entry: &SettlementOutboxEntry,
    ) -> Result<()>;
    async fn deliver_retirement_entry(
        &self,
        account_id: [u8; 16],
        entry: &SessionRetiredOutboxEntry,
    ) -> Result<()>;
    async fn checkout_delivery_gateway(&self) -> Result<SessionGateway>;
    async fn persist_delivery_gateway(&self, gateway: &mut SessionGateway) -> Result<()>;
    async fn delete_delivery_alarm(&self) -> Result<()>;
    async fn schedule_delivery_alarm(&self) -> Result<()>;
    fn ready_delivery_gateway(&self, gateway: SessionGateway);
}

async fn execute_delivery_alarm<B: DeliveryAlarmBackend>(
    backend: &B,
) -> Result<DeliveryAlarmOutcome> {
    let batch = backend.read_delivery_batch().await?;
    if batch.settlements.is_empty() && batch.retirements.is_empty() {
        backend.delete_delivery_alarm().await?;
        return Ok(DeliveryAlarmOutcome::Empty);
    }
    for entry in &batch.settlements {
        if let Err(error) = backend
            .deliver_settlement_entry(batch.account_id, entry)
            .await
        {
            backend.schedule_delivery_alarm().await?;
            return Err(error);
        }
    }
    for entry in &batch.retirements {
        if let Err(error) = backend
            .deliver_retirement_entry(batch.account_id, entry)
            .await
        {
            backend.schedule_delivery_alarm().await?;
            return Err(error);
        }
    }

    // Delivery opens the DO input gate, so this must remain a fresh checkout
    // after every network await; a pre-delivery gateway can miss queued entries.
    let mut gateway = backend.checkout_delivery_gateway().await?;
    for entry in &batch.settlements {
        gateway
            .ack_settlement(entry.token_seq)
            .map_err(|e| Error::RustError(format!("settlement ack failed: {e:?}")))?;
    }
    for entry in &batch.retirements {
        gateway
            .ack_retirement(entry.token_seq)
            .map_err(|e| Error::RustError(format!("retirement ack failed: {e:?}")))?;
    }
    backend.persist_delivery_gateway(&mut gateway).await?;
    if gateway.outbox().is_empty() && gateway.retirement_outbox().is_empty() {
        backend.delete_delivery_alarm().await?;
    } else {
        backend.schedule_delivery_alarm().await?;
    }
    backend.ready_delivery_gateway(gateway);
    Ok(DeliveryAlarmOutcome::Delivered)
}

async fn execute_read_status<B: ReadStatusGateway>(backend: &B) -> Result<serde_json::Value> {
    let gateway = backend.checkout_status_gateway().await?;
    let state = gateway.state();
    let registers = &state.registers;
    let current_acquire_id = state
        .acquire_ledger
        .values()
        .filter(|row| row.granted_term == Some(registers.term))
        .max_by_key(|row| row.created_at_do_ms)
        .map(|row| hex(&row.acquire_id));
    let payload = serde_json::json!({
        "accountId": hex(&registers.account_id),
        "sessionRef": hex(&registers.session_ref),
        "term": registers.term,
        "holder": hex(&registers.holder),
        "expiryDoMs": registers.expiry_do_ms,
        "accountGeneration": registers.account_generation,
        "handleKeyGeneration": registers.handle_key_generation,
        "tokenSeq": registers.token_seq,
        "currentBlobB3": hex(&registers.current_blob_b3),
        "currentHeaderHash": hex(&registers.current_header_hash),
        "cumulativeArchiveIndex": registers
            .cumulative_archive_index
            .iter()
            .map(|archive| hex(archive))
            .collect::<Vec<_>>(),
        "lastCasWasFold": registers.last_cas_was_fold,
        "currentAcquireId": current_acquire_id,
        "retired": registers.retired,
    });

    // Unlike the account DO, this cache has no checkout epoch. Keep the region
    // after checkout infallible and always return ownership before responding.
    backend.ready_status_gateway(gateway);
    Ok(payload)
}

async fn execute_read_token<B: ReadStatusGateway>(backend: &B) -> Result<serde_json::Value> {
    let gateway = backend.checkout_status_gateway().await?;
    let state = gateway.state();
    let payload = serde_json::json!({
        "current": state.current_blob.as_deref().map(hex),
        "predecessor": state.predecessor_blob.as_deref().map(hex),
        "currentHeader": state.current_header.as_deref().map(hex),
        "predecessorHeader": state.predecessor_header.as_deref().map(hex),
        "headerInterval": state.header_interval.iter().map(|row| hex(row)).collect::<Vec<_>>(),
    });

    // Response construction may fail, so return cache ownership before it runs.
    backend.ready_status_gateway(gateway);
    Ok(payload)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyPush {
    generation: u32,
    key_generation: u32,
    verifying_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DevicePush {
    pseudonym: String,
    verifying_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaimPush {
    claim_seq: u64,
}

#[durable_object]
pub struct EngramSessionDo {
    state: State,
    env: Env,
    cache: RefCell<SessionCacheState>,
}

impl DurableObject for EngramSessionDo {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            cache: RefCell::new(SessionCacheState::Cold),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        match (req.method(), path.as_str()) {
            (Method::Post, p) if p.ends_with("/rows-op") => self.handle_rows_op(&mut req).await,
            (Method::Post, p) if p.ends_with("/op") => {
                let body = req.bytes().await?;
                self.handle_op(&body).await
            }
            (Method::Post, p) if p.ends_with("/install-key") => {
                let push: KeyPush = req.json().await?;
                self.install_key(&push).await
            }
            (Method::Post, p) if p.ends_with("/register-device") => {
                let push: DevicePush = req.json().await?;
                self.register_device(&push).await
            }
            (Method::Post, p) if p.ends_with("/claim-seq") => {
                let push: ClaimPush = req.json().await?;
                self.note_claim_seq(push.claim_seq).await
            }
            (Method::Post, p) if p.ends_with("/register") => {
                let body = req.bytes().await?;
                self.register_session(&body).await
            }
            (Method::Get, p) if p.ends_with("/status") => self.read_status().await,
            (Method::Get, p) if p.ends_with("/token") => self.read_token().await,
            _ => Response::error("not found", 404),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        // Read the pending queue before checkout.  Delivery is a network
        // await, so it must not occur between checkout and the SQL drain.
        self.drop_cache();
        match execute_delivery_alarm(self).await? {
            DeliveryAlarmOutcome::Empty => Response::ok("no settlements pending"),
            DeliveryAlarmOutcome::Delivered => Response::ok("settlements delivered"),
        }
    }
}

impl EngramSessionDo {
    fn drop_cache(&self) {
        *self.cache.borrow_mut() = SessionCacheState::Cold;
    }

    fn ready_gateway(&self, gateway: SessionGateway) {
        *self.cache.borrow_mut() = SessionCacheState::Ready(Box::new(gateway));
    }

    async fn checkout_gateway(&self) -> Result<SessionGateway> {
        if let Some(gateway) = checkout_cached_gateway(&self.cache)? {
            return Ok(gateway);
        }
        let state = match session_sql_state::load(&self.state).await {
            Ok(state) => state,
            Err(error) => {
                self.drop_cache();
                return Err(error);
            }
        };
        match SessionGateway::load(state) {
            Ok(gateway) => Ok(gateway),
            Err(error) => {
                self.drop_cache();
                Err(Error::RustError(format!(
                    "session hydrate failed: {error:?}"
                )))
            }
        }
    }

    async fn handle_rows_op(&self, req: &mut Request) -> Result<Response> {
        use crate::session_sql_state::{
            process_session_request, SessionRequest, SessionRows, SessionRowsError, SqlSessionRows,
        };

        let request = match req.json::<SessionRequest>().await {
            Ok(request) => request,
            Err(_) => return Response::error("malformed_session_request", 400),
        };
        let now = Date::now().as_millis();
        let sql = self.state.storage().sql();
        let outcome = std::rc::Rc::new(std::cell::RefCell::new(None));
        let transaction_outcome = std::rc::Rc::clone(&outcome);
        let transaction = self
            .state
            .storage()
            .transaction(move |_txn| async move {
                let result = (|| {
                    let mut rows = SqlSessionRows::new(&sql)?;
                    let effects = process_session_request(&rows, request, now)?;
                    rows.apply(&effects)
                })();
                let refused = result.is_err();
                *transaction_outcome.borrow_mut() = Some(result);
                if refused {
                    Err(Error::RustError("session row transaction refused".into()))
                } else {
                    Ok(())
                }
            })
            .await;
        let result = outcome.borrow_mut().take().unwrap_or_else(|| {
            Err(SessionRowsError::Storage(
                transaction
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "session row transaction produced no outcome".into()),
            ))
        });
        match result {
            Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
            Err(SessionRowsError::NotFound(code)) => Response::error(code, 404),
            Err(SessionRowsError::Conflict(code)) => Response::error(code, 409),
            Err(SessionRowsError::Storage(message)) => Response::error(message, 500),
        }
    }

    async fn handle_op(&self, body: &[u8]) -> Result<Response> {
        let mut gateway = self.checkout_gateway().await?;
        // `process` applies the monotonic clock floor before parsing the request,
        // so pass the raw platform time instead of repeating that floor here.
        let result = match gateway.process(body, Date::now().as_millis()) {
            Ok(result) => result,
            Err(error) => {
                self.drop_cache();
                if let SessionError::BatchFloor { retry_after_do_ms } = error {
                    let mut response = Response::from_json(&serde_json::json!({
                        "error": "batch_floor",
                        "retryAfterDoMs": retry_after_do_ms,
                    }))?;
                    response = response.with_status(429);
                    return Ok(response);
                }
                return Response::error(
                    session_error_message(&error),
                    session_error_status(&error),
                );
            }
        };
        // workers-rs does not expose set_alarm from inside a storage
        // transaction. Arm before the commit, then re-check after it: a
        // failed transaction leaves a harmless early alarm, while a crash
        // cannot strand a newly appended settlement or retirement entry.
        if !gateway.outbox().is_empty() || !gateway.retirement_outbox().is_empty() {
            self.state.storage().set_alarm(1000i64).await?;
        }
        if let Err(error) = session_sql_state::persist(&self.state, &mut gateway).await {
            self.drop_cache();
            return Err(error);
        }
        if !gateway.outbox().is_empty() || !gateway.retirement_outbox().is_empty() {
            self.state.storage().set_alarm(1000i64).await?;
        } else {
            self.state.storage().delete_alarm().await?;
        }
        let payload = serde_json::json!({"ok": format!("{result:?}")});
        self.ready_gateway(gateway);
        Response::from_json(&payload)
    }

    async fn install_key(&self, push: &KeyPush) -> Result<Response> {
        let key = required_hex::<32>(&push.verifying_key, "handle verifying key")?;
        let mut gateway = self.checkout_gateway().await?;
        gateway
            .install_handle_key(push.generation, push.key_generation, key)
            .map_err(|e| Error::RustError(format!("handle key push rejected: {e:?}")))?;
        session_sql_state::persist(&self.state, &mut gateway).await?;
        let registers = gateway.snapshot().registers;
        self.ready_gateway(gateway);
        self.ack_reseed(&registers).await?;
        Response::from_json(&serde_json::json!({"ok":"installed"}))
    }

    async fn register_device(&self, push: &DevicePush) -> Result<Response> {
        let pseudonym = required_hex::<16>(&push.pseudonym, "device pseudonym")?;
        let key = required_hex::<32>(&push.verifying_key, "device verifying key")?;
        let mut gateway = self.checkout_gateway().await?;
        gateway
            .register_device(pseudonym, key)
            .map_err(|e| Error::RustError(format!("device push rejected: {e:?}")))?;
        session_sql_state::persist(&self.state, &mut gateway).await?;
        self.ready_gateway(gateway);
        Response::from_json(&serde_json::json!({"ok":"registered"}))
    }

    async fn note_claim_seq(&self, claim_seq: u64) -> Result<Response> {
        let mut gateway = self.checkout_gateway().await?;
        gateway
            .note_claim_seq(claim_seq)
            .map_err(|e| Error::RustError(format!("claim watermark rejected: {e:?}")))?;
        session_sql_state::persist(&self.state, &mut gateway).await?;
        self.ready_gateway(gateway);
        Response::from_json(&serde_json::json!({"ok":"claim_watermark_installed"}))
    }

    async fn register_session(&self, body: &[u8]) -> Result<Response> {
        if body.len() != 16 + 16 + 4 + 4 + 32 {
            return Response::error("malformed session registration", 400);
        }
        let account_id = required_bytes::<16>(&body[..16], "account id")?;
        let session_ref = required_bytes::<16>(&body[16..32], "session reference")?;
        let generation = u32::from_le_bytes(body[32..36].try_into().unwrap());
        let key_generation = u32::from_le_bytes(body[36..40].try_into().unwrap());
        let key: [u8; 32] = body[40..72].try_into().unwrap();
        let mut gateway = self.checkout_gateway().await?;
        gateway
            .register_session(account_id, session_ref, generation, key_generation, key)
            .map_err(|e| Error::RustError(format!("session registration rejected: {e:?}")))?;
        session_sql_state::persist(&self.state, &mut gateway).await?;
        self.ready_gateway(gateway);
        Response::from_json(&serde_json::json!({"ok":"registered"}))
    }

    async fn read_status(&self) -> Result<Response> {
        let payload = execute_read_status(self).await?;
        Response::from_json(&payload)
    }

    async fn read_token(&self) -> Result<Response> {
        let payload = execute_read_token(self).await?;
        Response::from_json(&payload)
    }

    async fn deliver_settlement(
        &self,
        account_id: [u8; 16],
        entry: &SettlementOutboxEntry,
    ) -> Result<()> {
        let namespace = self.env.durable_object("ENGRAM_ACCOUNT")?;
        let stub = namespace.id_from_name(&hex(&account_id))?.get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(serde_json::to_string(entry)?.into()));
        let request = Request::new_with_init(
            &format!("https://do/account/{}/session-settlement", hex(&account_id)),
            &init,
        )?;
        let response = stub.fetch_with_request(request).await?;
        if response.status_code() != 200 {
            return Err(Error::RustError(format!(
                "account settlement returned {}",
                response.status_code()
            )));
        }
        Ok(())
    }

    async fn deliver_retirement(
        &self,
        account_id: [u8; 16],
        entry: &SessionRetiredOutboxEntry,
    ) -> Result<()> {
        let namespace = self.env.durable_object("ENGRAM_ACCOUNT")?;
        let stub = namespace.id_from_name(&hex(&account_id))?.get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(serde_json::to_string(entry)?.into()));
        let request = Request::new_with_init(
            &format!("https://do/account/{}/session-retirement", hex(&account_id)),
            &init,
        )?;
        let response = stub.fetch_with_request(request).await?;
        if response.status_code() != 200 {
            return Err(Error::RustError(format!(
                "account retirement returned {}",
                response.status_code()
            )));
        }
        Ok(())
    }

    async fn ack_reseed(&self, registers: &SessionRegisters) -> Result<()> {
        let ns = self.env.durable_object("ENGRAM_ACCOUNT")?;
        let stub = ns.id_from_name(&hex(&registers.account_id))?.get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(
            serde_json::to_string(&serde_json::json!({
                "sessionRef": hex(&registers.session_ref),
                "generation": registers.account_generation,
                "keyGeneration": registers.handle_key_generation,
            }))?
            .into(),
        ));
        let request = Request::new_with_init("https://do/account/session-reseed-ack", &init)?;
        let response = stub.fetch_with_request(request).await?;
        if response.status_code() != 200 {
            return Err(Error::RustError(format!(
                "reseed acknowledgement returned {}",
                response.status_code()
            )));
        }
        Ok(())
    }
}

impl DeliveryAlarmBackend for EngramSessionDo {
    async fn read_delivery_batch(&self) -> Result<session_sql_state::DeliveryBatch> {
        session_sql_state::load_delivery_batch(&self.state)
    }

    async fn deliver_settlement_entry(
        &self,
        account_id: [u8; 16],
        entry: &SettlementOutboxEntry,
    ) -> Result<()> {
        self.deliver_settlement(account_id, entry).await
    }

    async fn deliver_retirement_entry(
        &self,
        account_id: [u8; 16],
        entry: &SessionRetiredOutboxEntry,
    ) -> Result<()> {
        self.deliver_retirement(account_id, entry).await
    }

    async fn checkout_delivery_gateway(&self) -> Result<SessionGateway> {
        self.checkout_gateway().await
    }

    async fn persist_delivery_gateway(&self, gateway: &mut SessionGateway) -> Result<()> {
        session_sql_state::persist(&self.state, gateway).await
    }

    async fn delete_delivery_alarm(&self) -> Result<()> {
        self.state.storage().delete_alarm().await
    }

    async fn schedule_delivery_alarm(&self) -> Result<()> {
        self.state.storage().set_alarm(1000i64).await
    }

    fn ready_delivery_gateway(&self, gateway: SessionGateway) {
        self.ready_gateway(gateway);
    }
}

impl ReadStatusGateway for EngramSessionDo {
    async fn checkout_status_gateway(&self) -> Result<SessionGateway> {
        self.checkout_gateway().await
    }

    fn ready_status_gateway(&self, gateway: SessionGateway) {
        self.ready_gateway(gateway);
    }
}

fn session_error_message(error: &engram_core::cloud::session_gateway::SessionError) -> String {
    format!("session request rejected: {error:?}")
}

fn session_error_status(error: &engram_core::cloud::session_gateway::SessionError) -> u16 {
    use engram_core::cloud::session_gateway::SessionError;
    match error {
        SessionError::Malformed | SessionError::InvalidDeviceSignature => 400,
        SessionError::HandleExpired => 401,
        SessionError::NotRegistered => 409,
        SessionError::BatchFloor { .. } => 429,
        SessionError::Conflict | SessionError::Precondition(_) => 409,
        _ => 403,
    }
}

fn required_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        return Err(Error::RustError(format!("bad {label}")));
    }
    required_bytes::<N>(
        &(0..N)
            .map(|i| u8::from_str_radix(&value[i * 2..i * 2 + 2], 16))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| Error::RustError(format!("bad {label}")))?,
        label,
    )
}

fn required_bytes<const N: usize>(value: &[u8], label: &str) -> Result<[u8; N]> {
    value
        .try_into()
        .map_err(|_| Error::RustError(format!("bad {label}")))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::{
        checkout_cached_gateway, execute_delivery_alarm, execute_read_status, execute_read_token,
        DeliveryAlarmBackend, DeliveryAlarmOutcome, ReadStatusGateway, SessionCacheState,
    };
    use crate::session_sql_state::DeliveryBatch;
    use engram_core::cloud::session_gateway::{
        Hydration, SessionGateway, SessionRetiredOutboxEntry, SessionState, SettlementOutboxEntry,
    };
    use std::cell::{Cell, RefCell};
    use worker::{Error, Result};

    fn settlement(token_seq: u64) -> SettlementOutboxEntry {
        SettlementOutboxEntry {
            session_ref: [7; 16],
            token_seq,
            covered_claim_seq: token_seq,
            protected_union: Vec::new(),
            term: 1,
        }
    }

    fn handle_op_source() -> &'static str {
        include_str!("session_do.rs")
            .split_once("    async fn handle_op(")
            .unwrap()
            .1
            .split_once("\n    async fn install_key(")
            .unwrap()
            .0
    }

    #[test]
    fn handle_op_source_mentions_no_snapshot_call() {
        // A SOURCE-TEXT CHECK, NOT A BEHAVIOURAL ONE, and the name says so.
        // It greps this file for the literal `gateway.snapshot()` inside
        // handle_op; it cannot observe a clone at runtime, and it would miss
        // one reached through a helper or spelled differently. It exists only
        // to make reintroducing the obvious form loud.
        //
        // The property that actually matters -- that the monotonic clock floor
        // survives the removal of the caller-side max -- is proved at runtime
        // by process_does_not_move_clock_backward_when_platform_time_is_behind
        // in engram-core, which fails if advance_clock stops applying max.
        let source = handle_op_source();
        let process_calls = source.matches("gateway.process(").count();
        let snapshot_clones = source.matches("gateway.snapshot()").count();

        assert!(
            process_calls >= 1,
            "the scanned region must be handle_op: no process call found"
        );
        assert_eq!(
            snapshot_clones, 0,
            "handle_op must not spell gateway.snapshot()"
        );
    }

    struct TestDeliveryBackend {
        cache: RefCell<SessionCacheState>,
        durable: RefCell<SessionState>,
        hydrations: Cell<u64>,
        projection_reads: Cell<u64>,
        alarm_deletes: Cell<u64>,
        alarm_schedules: Cell<u64>,
        queue_during_delivery: Cell<bool>,
    }

    impl TestDeliveryBackend {
        fn new(with_pending: bool) -> Self {
            let mut hydration = Hydration::default();
            hydration.registers.account_id = [9; 16];
            hydration.registers.session_ref = [7; 16];
            if with_pending {
                hydration.settlement_outbox.insert(1, settlement(1));
            }
            Self {
                cache: RefCell::new(SessionCacheState::Cold),
                durable: RefCell::new(SessionState::from_hydration(hydration)),
                hydrations: Cell::new(0),
                projection_reads: Cell::new(0),
                alarm_deletes: Cell::new(0),
                alarm_schedules: Cell::new(0),
                queue_during_delivery: Cell::new(false),
            }
        }
    }

    impl DeliveryAlarmBackend for TestDeliveryBackend {
        async fn read_delivery_batch(&self) -> Result<DeliveryBatch> {
            self.projection_reads
                .set(self.projection_reads.get().saturating_add(1));
            let durable = self.durable.borrow();
            Ok(DeliveryBatch {
                account_id: durable.registers.account_id,
                settlements: durable.settlement_outbox.values().cloned().collect(),
                retirements: durable.retirement_outbox.values().cloned().collect(),
            })
        }

        async fn deliver_settlement_entry(
            &self,
            account_id: [u8; 16],
            _entry: &SettlementOutboxEntry,
        ) -> Result<()> {
            assert_eq!(account_id, [9; 16]);
            if self.queue_during_delivery.replace(false) {
                self.durable
                    .borrow_mut()
                    .settlement_outbox
                    .insert(2, settlement(2));
            }
            Ok(())
        }

        async fn deliver_retirement_entry(
            &self,
            account_id: [u8; 16],
            _entry: &SessionRetiredOutboxEntry,
        ) -> Result<()> {
            assert_eq!(account_id, [9; 16]);
            Ok(())
        }

        async fn checkout_delivery_gateway(&self) -> Result<SessionGateway> {
            if let Some(gateway) = checkout_cached_gateway(&self.cache)? {
                return Ok(gateway);
            }
            self.hydrations.set(self.hydrations.get().saturating_add(1));
            SessionGateway::load(self.durable.borrow().clone())
                .map_err(|error| Error::RustError(format!("session hydrate failed: {error:?}")))
        }

        async fn persist_delivery_gateway(&self, gateway: &mut SessionGateway) -> Result<()> {
            self.durable
                .replace(SessionState::from_hydration(gateway.snapshot()));
            gateway.drain_committed();
            Ok(())
        }

        async fn delete_delivery_alarm(&self) -> Result<()> {
            self.alarm_deletes
                .set(self.alarm_deletes.get().saturating_add(1));
            Ok(())
        }

        async fn schedule_delivery_alarm(&self) -> Result<()> {
            self.alarm_schedules
                .set(self.alarm_schedules.get().saturating_add(1));
            Ok(())
        }

        fn ready_delivery_gateway(&self, gateway: SessionGateway) {
            *self.cache.borrow_mut() = SessionCacheState::Ready(Box::new(gateway));
        }
    }

    #[test]
    fn delivery_alarm_with_pending_entries_performs_exactly_one_full_hydration() {
        let backend = TestDeliveryBackend::new(true);

        let outcome = futures_executor::block_on(execute_delivery_alarm(&backend)).unwrap();

        assert_eq!(outcome, DeliveryAlarmOutcome::Delivered);
        assert_eq!(backend.projection_reads.get(), 1);
        let hydrations = backend.hydrations.get();
        assert!(
            hydrations >= 1,
            "the post-delivery checkout must perform a full hydration"
        );
        assert_eq!(
            hydrations, 1,
            "the pre-delivery projection must not perform a full hydration"
        );
        assert!(backend.durable.borrow().settlement_outbox.is_empty());
        assert_eq!(backend.alarm_deletes.get(), 1);
        assert_eq!(backend.alarm_schedules.get(), 0);
    }

    #[test]
    fn delivery_alarm_post_await_hydration_preserves_entries_queued_during_delivery() {
        let backend = TestDeliveryBackend::new(true);
        backend.queue_during_delivery.set(true);

        let outcome = futures_executor::block_on(execute_delivery_alarm(&backend)).unwrap();

        assert_eq!(outcome, DeliveryAlarmOutcome::Delivered);
        let durable = backend.durable.borrow();
        assert!(!durable.settlement_outbox.contains_key(&1));
        assert_eq!(durable.settlement_outbox.get(&2), Some(&settlement(2)));
        assert_eq!(backend.hydrations.get(), 1);
        assert_eq!(backend.alarm_deletes.get(), 0);
        assert_eq!(backend.alarm_schedules.get(), 1);
    }

    #[test]
    fn empty_delivery_alarm_deletes_alarm_without_checkout() {
        let backend = TestDeliveryBackend::new(false);

        let outcome = futures_executor::block_on(execute_delivery_alarm(&backend)).unwrap();

        assert_eq!(outcome, DeliveryAlarmOutcome::Empty);
        assert_eq!(backend.projection_reads.get(), 1);
        assert_eq!(backend.hydrations.get(), 0);
        assert_eq!(backend.alarm_deletes.get(), 1);
        assert_eq!(backend.alarm_schedules.get(), 0);
        assert!(matches!(*backend.cache.borrow(), SessionCacheState::Cold));
    }

    struct TestSessionGateway {
        cache: RefCell<SessionCacheState>,
        durable: RefCell<SessionState>,
        hydrations: Cell<u64>,
    }

    impl TestSessionGateway {
        fn new() -> Self {
            Self {
                cache: RefCell::new(SessionCacheState::Cold),
                durable: RefCell::new(SessionState::default()),
                hydrations: Cell::new(0),
            }
        }

        fn is_cold(&self) -> bool {
            matches!(*self.cache.borrow(), SessionCacheState::Cold)
        }

        fn is_ready(&self) -> bool {
            matches!(*self.cache.borrow(), SessionCacheState::Ready(_))
        }

        async fn mutate_claim_seq(&self, claim_seq: u64) -> Result<()> {
            let mut gateway = self.checkout_status_gateway().await?;
            gateway
                .note_claim_seq(claim_seq)
                .map_err(|error| Error::RustError(format!("claim mutation failed: {error:?}")))?;
            self.durable
                .replace(SessionState::from_hydration(gateway.snapshot()));
            gateway.drain_committed();
            self.ready_status_gateway(gateway);
            Ok(())
        }
    }

    impl ReadStatusGateway for TestSessionGateway {
        async fn checkout_status_gateway(&self) -> Result<SessionGateway> {
            if let Some(gateway) = checkout_cached_gateway(&self.cache)? {
                return Ok(gateway);
            }
            self.hydrations.set(self.hydrations.get().saturating_add(1));
            match SessionGateway::load(self.durable.borrow().clone()) {
                Ok(gateway) => Ok(gateway),
                Err(error) => {
                    *self.cache.borrow_mut() = SessionCacheState::Cold;
                    Err(Error::RustError(format!(
                        "session hydrate failed: {error:?}"
                    )))
                }
            }
        }

        fn ready_status_gateway(&self, gateway: SessionGateway) {
            *self.cache.borrow_mut() = SessionCacheState::Ready(Box::new(gateway));
        }
    }

    #[test]
    fn status_handler_reuses_one_hydration_across_consecutive_reads() {
        let backend = TestSessionGateway::new();

        let (first, second) = futures_executor::block_on(async {
            let first = execute_read_status(&backend).await.unwrap();
            let second = execute_read_status(&backend).await.unwrap();
            (first, second)
        });

        assert_eq!(second, first);
        let hydrations = backend.hydrations.get();
        assert!(
            hydrations >= 1,
            "the status handler must execute the cold hydration path"
        );
        assert_eq!(
            hydrations, 1,
            "the second status read must reuse the ready gateway"
        );
        assert!(backend.is_ready());
    }

    #[test]
    fn status_handler_reuses_the_gateway_left_by_a_mutation() {
        let backend = TestSessionGateway::new();

        futures_executor::block_on(async {
            backend.mutate_claim_seq(7).await.unwrap();
            execute_read_status(&backend).await.unwrap();
        });

        assert_eq!(
            backend.hydrations.get(),
            1,
            "a status read after a mutation must not rehydrate durable state"
        );
        assert!(backend.is_ready());
    }

    #[test]
    fn mutation_reuses_the_gateway_left_by_a_status_read() {
        let backend = TestSessionGateway::new();

        futures_executor::block_on(async {
            execute_read_status(&backend).await.unwrap();
            backend.mutate_claim_seq(7).await.unwrap();
        });

        assert_eq!(
            backend.hydrations.get(),
            1,
            "a mutation after a status read must not rehydrate durable state"
        );
        assert!(backend.is_ready());
    }

    #[test]
    fn status_handler_reentry_refuses_then_self_heals_from_cold() {
        let backend = TestSessionGateway::new();
        *backend.cache.borrow_mut() = SessionCacheState::CheckedOut;

        let error = futures_executor::block_on(execute_read_status(&backend)).unwrap_err();
        assert!(format!("{error:?}").contains("session cache re-entry during checkout"));
        assert!(backend.is_cold());

        let payload = futures_executor::block_on(execute_read_status(&backend)).unwrap();
        assert_eq!(payload["term"], 0);
        assert_eq!(backend.hydrations.get(), 1);
        assert!(backend.is_ready());
    }

    #[test]
    fn token_handler_reuses_one_hydration_across_consecutive_reads() {
        let backend = TestSessionGateway::new();

        let (first, second) = futures_executor::block_on(async {
            let first = execute_read_token(&backend).await.unwrap();
            let second = execute_read_token(&backend).await.unwrap();
            (first, second)
        });

        assert_eq!(second, first);
        let hydrations = backend.hydrations.get();
        assert!(
            hydrations >= 1,
            "the token handler must execute the cold hydration path"
        );
        assert_eq!(
            hydrations, 1,
            "the second token read must reuse the ready gateway"
        );
        assert!(backend.is_ready());
    }

    #[test]
    fn mutation_reuses_the_gateway_left_by_a_token_read() {
        let backend = TestSessionGateway::new();

        futures_executor::block_on(async {
            execute_read_token(&backend).await.unwrap();
            backend.mutate_claim_seq(7).await.unwrap();
        });

        assert_eq!(
            backend.hydrations.get(),
            1,
            "a mutation after a token read must not rehydrate durable state"
        );
        assert!(backend.is_ready());
    }

    #[test]
    fn token_handler_reentry_refuses_then_self_heals_from_cold() {
        let backend = TestSessionGateway::new();
        *backend.cache.borrow_mut() = SessionCacheState::CheckedOut;

        let error = futures_executor::block_on(execute_read_token(&backend)).unwrap_err();
        assert!(format!("{error:?}").contains("session cache re-entry during checkout"));
        assert!(backend.is_cold());

        let payload = futures_executor::block_on(execute_read_token(&backend)).unwrap();
        assert!(payload["current"].is_null());
        assert_eq!(backend.hydrations.get(), 1);
        assert!(backend.is_ready());
    }
}
