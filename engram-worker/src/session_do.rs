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

enum CacheState {
    Cold,
    Hydrating,
    Ready(Box<SessionGateway>),
    CheckedOut,
}

fn checkout_cached_gateway(cache: &RefCell<CacheState>) -> Result<Option<SessionGateway>> {
    let previous = std::mem::replace(&mut *cache.borrow_mut(), CacheState::CheckedOut);
    match previous {
        CacheState::Ready(gateway) => Ok(Some(*gateway)),
        CacheState::Cold => {
            *cache.borrow_mut() = CacheState::Hydrating;
            Ok(None)
        }
        CacheState::Hydrating | CacheState::CheckedOut => {
            // There is no checkout epoch in the session DO. A stranded
            // CheckedOut is still recoverable: re-entry refuses this request
            // and resets to Cold, so the following request hydrates afresh.
            *cache.borrow_mut() = CacheState::Cold;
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
    cache: RefCell<CacheState>,
}

impl DurableObject for EngramSessionDo {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            cache: RefCell::new(CacheState::Cold),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        match (req.method(), path.as_str()) {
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
        let state = session_sql_state::load(&self.state).await?;
        let gateway = SessionGateway::load(state)
            .map_err(|e| Error::RustError(format!("session hydrate failed: {e:?}")))?;
        let pending: Vec<SettlementOutboxEntry> = gateway.outbox().values().cloned().collect();
        let retired: Vec<SessionRetiredOutboxEntry> =
            gateway.retirement_outbox().values().cloned().collect();
        if pending.is_empty() && retired.is_empty() {
            self.state.storage().delete_alarm().await?;
            return Response::ok("no settlements pending");
        }
        let account_id = gateway.snapshot().registers.account_id;
        for entry in &pending {
            if let Err(error) = self.deliver_settlement(account_id, entry).await {
                self.state.storage().set_alarm(1000i64).await?;
                return Err(error);
            }
        }
        for entry in &retired {
            if let Err(error) = self.deliver_retirement(account_id, entry).await {
                self.state.storage().set_alarm(1000i64).await?;
                return Err(error);
            }
        }

        // The DO is single-threaded, and the cache was dropped above.  Ack
        // every entry in memory, then perform one storage-only commit.
        let mut gateway = self.checkout_gateway().await?;
        for entry in &pending {
            gateway
                .ack_settlement(entry.token_seq)
                .map_err(|e| Error::RustError(format!("settlement ack failed: {e:?}")))?;
        }
        for entry in &retired {
            gateway
                .ack_retirement(entry.token_seq)
                .map_err(|e| Error::RustError(format!("retirement ack failed: {e:?}")))?;
        }
        session_sql_state::persist(&self.state, &mut gateway).await?;
        if gateway.outbox().is_empty() && gateway.retirement_outbox().is_empty() {
            self.state.storage().delete_alarm().await?;
        } else {
            self.state.storage().set_alarm(1000i64).await?;
        }
        self.ready_gateway(gateway);
        Response::ok("settlements delivered")
    }
}

impl EngramSessionDo {
    fn drop_cache(&self) {
        *self.cache.borrow_mut() = CacheState::Cold;
    }

    fn ready_gateway(&self, gateway: SessionGateway) {
        *self.cache.borrow_mut() = CacheState::Ready(Box::new(gateway));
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

    async fn handle_op(&self, body: &[u8]) -> Result<Response> {
        let mut gateway = self.checkout_gateway().await?;
        let now = Date::now().as_millis().max(gateway.snapshot().last_do_ms);
        let result = match gateway.process(body, now) {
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
        checkout_cached_gateway, execute_read_status, execute_read_token, CacheState,
        ReadStatusGateway,
    };
    use engram_core::cloud::session_gateway::{GatewayState, SessionGateway};
    use std::cell::{Cell, RefCell};
    use worker::{Error, Result};

    struct TestSessionGateway {
        cache: RefCell<CacheState>,
        durable: RefCell<GatewayState>,
        hydrations: Cell<u64>,
    }

    impl TestSessionGateway {
        fn new() -> Self {
            Self {
                cache: RefCell::new(CacheState::Cold),
                durable: RefCell::new(GatewayState::default()),
                hydrations: Cell::new(0),
            }
        }

        fn is_cold(&self) -> bool {
            matches!(*self.cache.borrow(), CacheState::Cold)
        }

        fn is_ready(&self) -> bool {
            matches!(*self.cache.borrow(), CacheState::Ready(_))
        }

        async fn mutate_claim_seq(&self, claim_seq: u64) -> Result<()> {
            let mut gateway = self.checkout_status_gateway().await?;
            gateway
                .note_claim_seq(claim_seq)
                .map_err(|error| Error::RustError(format!("claim mutation failed: {error:?}")))?;
            self.durable
                .replace(GatewayState::from_hydration(gateway.snapshot()));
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
                    *self.cache.borrow_mut() = CacheState::Cold;
                    Err(Error::RustError(format!(
                        "session hydrate failed: {error:?}"
                    )))
                }
            }
        }

        fn ready_status_gateway(&self, gateway: SessionGateway) {
            *self.cache.borrow_mut() = CacheState::Ready(Box::new(gateway));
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
        *backend.cache.borrow_mut() = CacheState::CheckedOut;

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
        *backend.cache.borrow_mut() = CacheState::CheckedOut;

        let error = futures_executor::block_on(execute_read_token(&backend)).unwrap_err();
        assert!(format!("{error:?}").contains("session cache re-entry during checkout"));
        assert!(backend.is_cold());

        let payload = futures_executor::block_on(execute_read_token(&backend)).unwrap();
        assert!(payload["current"].is_null());
        assert_eq!(backend.hydrations.get(), 1);
        assert!(backend.is_ready());
    }
}
