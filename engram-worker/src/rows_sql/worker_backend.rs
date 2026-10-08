//! Synchronous rollback boundary for Durable Object SQL.
use worker::{
    js_sys,
    wasm_bindgen::{closure::ScopedClosure, JsCast, JsValue},
    SqlStorage, State,
};

#[derive(Clone)]
pub struct WorkerSqlBackend {
    pub(super) sql: SqlStorage,
    pub(super) agent_schema_ready: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(super) index_schema_ready: std::sync::Arc<std::sync::atomic::AtomicBool>,
    storage: worker::send::SendWrapper<JsValue>,
}

impl WorkerSqlBackend {
    pub fn split_state(state: State) -> (State, Self) {
        let raw = state._inner();
        let storage = raw.storage().expect("Durable Object storage");
        let state = State::from(raw);
        let backend = Self {
            sql: state.storage().sql(),
            storage: worker::send::SendWrapper::new(storage.into()),
            agent_schema_ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            index_schema_ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        (state, backend)
    }

    pub(super) fn transaction_sync<T, E>(
        &self,
        work: impl FnOnce() -> Result<T, E>,
    ) -> Result<Result<T, E>, String> {
        // workers-rs 0.8 exposes only async transactions. A borrowed callback
        // lets transactionSync bracket synchronous row work without extending
        // the lifetime of a Rust reference into JavaScript.
        // Runtime savepoints compose with async storage transactions: caught inner
        // errors leave the outer scope usable; an outer error includes inner writes.
        // Aborting Rust panics terminate the request, but the runtime rolls back
        // its open scope (verified from SQLite residue after restart); subsequent
        // transactions remain usable. This bridge does not recover panics in-request.
        let method = js_sys::Reflect::get(&self.storage, &JsValue::from_str("transactionSync"))
            .map_err(|e| format!("transactionSync lookup: {e:?}"))?
            .dyn_into::<js_sys::Function>()
            .map_err(|_| "transactionSync is not a function".to_string())?;
        let mut work = Some(work);
        let mut result = None;
        let mut callback = || -> Result<(), JsValue> {
            let Some(work) = work.take() else {
                return Err(JsValue::from_str("transactionSync invoked twice"));
            };
            let value = work();
            let failed = value.is_err();
            result = Some(value);
            if failed {
                Err(JsValue::from_str("SQL operation failed"))
            } else {
                Ok(())
            }
        };
        let callback = ScopedClosure::borrow_mut_assert_unwind_safe(&mut callback);
        let called = method.call1(&self.storage, callback.as_ref());
        drop(callback);
        match result {
            Some(Err(error)) => Ok(Err(error)),
            Some(Ok(value)) => {
                called.map_err(|e| format!("transactionSync: {e:?}"))?;
                Ok(Ok(value))
            }
            None => Err(format!(
                "transactionSync callback did not finish: {called:?}"
            )),
        }
    }
}
