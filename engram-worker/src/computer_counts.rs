//! Live, fail-closed account-service admission for a restore-token reset.

use engram_core::restore_preview::RestoreToken;
use worker::Env;

pub(crate) trait ComputerCounts {
    async fn computer_counts(&self, token: &RestoreToken) -> bool;
}

pub(crate) struct AccountService<'a>(pub &'a Env);

impl ComputerCounts for AccountService<'_> {
    async fn computer_counts(&self, token: &RestoreToken) -> bool {
        match call(self.0, token).await {
            Ok(counts) => counts,
            Err(error) => {
                worker::console_error!("computerCounts RPC unavailable: {error}");
                false
            }
        }
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
fn allows(reply: &str) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reply {
        ok: bool,
        counts: bool,
        deletion_asked: bool,
    }
    serde_json::from_str::<Reply>(reply)
        .is_ok_and(|reply| reply.ok && reply.counts && !reply.deletion_asked)
}

#[cfg(target_arch = "wasm32")]
async fn call(env: &Env, token: &RestoreToken) -> worker::Result<bool> {
    use worker::{
        js_sys::{Array, Function, Promise, Reflect, JSON},
        wasm_bindgen::{JsCast, JsValue},
        wasm_bindgen_futures::JsFuture,
    };

    let binding = Reflect::get(env, &JsValue::from_str("USAGE_INGEST"))?;
    let method = Reflect::get(&binding, &JsValue::from_str("computerCounts"))?
        .dyn_into::<Function>()
        .map_err(|_| worker::Error::RustError("computerCounts method is missing".into()))?;
    let account = JsValue::from_str(&engram_core::ulid::encode(token.account));
    let device = JsValue::from_str(&engram_core::ulid::encode(token.device));
    let pending = Reflect::apply(&method, &binding, &Array::of2(&account, &device))?;
    let reply = match futures_util::future::select(
        Box::pin(JsFuture::from(Promise::resolve(&pending))),
        Box::pin(worker::Delay::from(std::time::Duration::from_secs(5))),
    )
    .await
    {
        futures_util::future::Either::Left((reply, _)) => reply?,
        futures_util::future::Either::Right(_) => {
            return Err(worker::Error::RustError(
                "computerCounts RPC timed out".into(),
            ));
        }
    };
    Ok(JSON::stringify(&reply)?
        .as_string()
        .is_some_and(|text| allows(&text)))
}

#[cfg(not(target_arch = "wasm32"))]
async fn call(_: &Env, _: &RestoreToken) -> worker::Result<bool> {
    Err(worker::Error::RustError(
        "computerCounts requires the Worker runtime".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::allows;

    #[test]
    fn computer_counts_requires_all_three_boolean_members_and_no_unknown_members() {
        assert!(allows(
            r#"{"ok":true,"counts":true,"deletion_asked":false}"#
        ));
        for reply in [
            r#"{"ok":false,"counts":true,"deletion_asked":false}"#,
            r#"{"ok":true,"counts":false,"deletion_asked":false}"#,
            r#"{"ok":true,"counts":true,"deletion_asked":true}"#,
            r#"{"ok":true,"counts":true,"deletion_asked":false,"other":0}"#,
            r#"{"ok":true,"counts":true}"#,
            r#"{"ok":true,"counts":"true","deletion_asked":false}"#,
            r#"{"ok":false,"status":400,"code":"bad_request"}"#,
            "null",
        ] {
            assert!(!allows(reply), "must not admit {reply}");
        }
    }
}
