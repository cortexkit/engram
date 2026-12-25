//! The `CleanupControl` service: look at an account's daily cleanup and lift a
//! halt, look at its backup and delete one that nobody can open any more. It has
//! no public route; the JavaScript entrypoint hands calls to the bridge below,
//! which asks the account object.
use serde::{Deserialize, Serialize};

pub(crate) const PATH: &str = "/internal/cleanup-control";

#[derive(Deserialize, Serialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub(crate) enum Call {
    Show,
    Resume {
        expected_reason: String,
        expected_since_ms: Option<u64>,
    },
    Backup,
    StartOver {
        /// The account object can't derive its account from its own name.
        account: String,
        expected_genesis: String,
    },
}

#[cfg(target_arch = "wasm32")]
mod bridge {
    use super::*;
    use wasm_bindgen::{prelude::wasm_bindgen, JsValue};
    use worker::js_sys::{Error as JsError, Promise, JSON};
    use worker::wasm_bindgen_futures::future_to_promise;
    use worker::{Env, Method, Request, RequestInit, Result};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AccountRequest {
        account_id: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ResumeRequest {
        account_id: String,
        expected_reason: String,
        // Null is a real expectation (a halt stored without a time), so
        // leaving the member out must be an error and not mean the same.
        #[serde(deserialize_with = "Option::deserialize")]
        expected_since_ms: Option<u64>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StartOverRequest {
        account_id: String,
        expected_genesis: String,
    }

    // worker-build attaches free functions to the default entrypoint. A static
    // method on an unexported bridge class is reachable only from our JS shim.
    #[wasm_bindgen]
    pub struct CleanupControlRpc {}

    #[wasm_bindgen]
    impl CleanupControlRpc {
        pub fn show(request: JsValue, env: Env) -> Promise {
            future_to_promise(async move {
                let request: AccountRequest = parse(&request)?;
                answer(&request.account_id, |_| Call::Show, &env).await
            })
        }

        pub fn resume(request: JsValue, env: Env) -> Promise {
            future_to_promise(async move {
                let request: ResumeRequest = parse(&request)?;
                let call = |_| Call::Resume {
                    expected_reason: request.expected_reason,
                    expected_since_ms: request.expected_since_ms,
                };
                answer(&request.account_id, call, &env).await
            })
        }

        pub fn backup(request: JsValue, env: Env) -> Promise {
            future_to_promise(async move {
                let request: AccountRequest = parse(&request)?;
                answer(&request.account_id, |_| Call::Backup, &env).await
            })
        }

        pub fn start_over(request: JsValue, env: Env) -> Promise {
            future_to_promise(async move {
                let request: StartOverRequest = parse(&request)?;
                let expected_genesis = request.expected_genesis;
                // Only the spelling that `backup` answers with can match.
                if crate::decode_hex::<32>(&expected_genesis)
                    .is_none_or(|hash| crate::hex(&hash) != expected_genesis)
                {
                    return Err(invalid());
                }
                let call = |account| Call::StartOver {
                    account,
                    expected_genesis,
                };
                answer(&request.account_id, call, &env).await
            })
        }
    }

    fn invalid() -> JsValue {
        JsError::new("invalid_cleanup_control_request").into()
    }

    fn parse<T: for<'de> Deserialize<'de>>(request: &JsValue) -> std::result::Result<T, JsValue> {
        let text = JSON::stringify(request)?.as_string().ok_or_else(invalid)?;
        serde_json::from_str(&text).map_err(|_| invalid())
    }

    async fn answer(
        account_id: &str,
        call: impl FnOnce(String) -> Call,
        env: &Env,
    ) -> std::result::Result<JsValue, JsValue> {
        let account = Some(account_id)
            .filter(|id| id.len() == 26)
            .and_then(crate::auth::account_hex_from_sub)
            .ok_or_else(invalid)?;
        let call = call(account.clone());
        let reply = dispatch(&account, &call, env)
            .await
            .map_err(|error| JsError::new(&error.to_string()))?;
        JSON::parse(&reply)
    }

    async fn dispatch(account: &str, call: &Call, env: &Env) -> Result<String> {
        let stub = env
            .durable_object("ENGRAM_ACCOUNT")?
            .id_from_name(account)?
            .get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_body(Some(serde_json::to_string(call)?.into()));
        let request = Request::new_with_init(&format!("https://do{PATH}"), &init)?;
        let mut response = stub.fetch_with_request(request).await?;
        if response.status_code() != 200 {
            return Err(worker::Error::RustError(format!(
                "cleanup control DO answered {}",
                response.status_code()
            )));
        }
        response.text().await
    }
}
