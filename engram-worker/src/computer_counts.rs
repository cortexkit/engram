//! Live, fail-closed account-service admission for a restore-token reset.

use engram_core::restore_preview::RestoreToken;
use worker::Env;

/// Only `Counts` admits a reset. The others differ in what a person can do:
/// after `Unknown` the same request can succeed later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    Counts,
    Removed,
    DeletionAsked,
    Unknown,
}

pub(crate) trait ComputerCounts {
    async fn computer_counts(&self, token: &RestoreToken) -> Standing;
}

pub(crate) struct AccountService<'a>(pub &'a Env);

impl ComputerCounts for AccountService<'_> {
    async fn computer_counts(&self, token: &RestoreToken) -> Standing {
        match call(self.0, token).await {
            Ok(reply) => standing(&reply),
            Err(error) => {
                worker::console_error!("computerCounts RPC unavailable: {error}");
                Standing::Unknown
            }
        }
    }
}

fn standing(reply: &str) -> Standing {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reply {
        ok: bool,
        counts: bool,
        deletion_asked: bool,
    }
    match serde_json::from_str::<Reply>(reply) {
        Ok(Reply { ok: false, .. }) | Err(_) => Standing::Unknown,
        Ok(reply) if reply.deletion_asked => Standing::DeletionAsked,
        Ok(reply) if reply.counts => Standing::Counts,
        Ok(_) => Standing::Removed,
    }
}

/// The account service's answer as JSON text.
#[cfg(target_arch = "wasm32")]
async fn call(env: &Env, token: &RestoreToken) -> worker::Result<String> {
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
    // Without text there's nothing to read, which `standing` answers as unknown.
    Ok(JSON::stringify(&reply)?.as_string().unwrap_or_default())
}

#[cfg(not(target_arch = "wasm32"))]
async fn call(_: &Env, _: &RestoreToken) -> worker::Result<String> {
    Err(worker::Error::RustError(
        "computerCounts requires the Worker runtime".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{standing, Standing};

    #[test]
    fn computer_counts_requires_all_three_boolean_members_and_no_unknown_members() {
        for (reply, expected) in [
            (
                r#"{"ok":true,"counts":true,"deletion_asked":false}"#,
                Standing::Counts,
            ),
            (
                r#"{"ok":true,"counts":false,"deletion_asked":false}"#,
                Standing::Removed,
            ),
            (
                r#"{"ok":true,"counts":true,"deletion_asked":true}"#,
                Standing::DeletionAsked,
            ),
            (
                r#"{"ok":false,"counts":true,"deletion_asked":false}"#,
                Standing::Unknown,
            ),
            (
                r#"{"ok":true,"counts":true,"deletion_asked":false,"other":0}"#,
                Standing::Unknown,
            ),
            (r#"{"ok":true,"counts":true}"#, Standing::Unknown),
            (
                r#"{"ok":true,"counts":"true","deletion_asked":false}"#,
                Standing::Unknown,
            ),
            (
                r#"{"ok":false,"status":400,"code":"bad_request"}"#,
                Standing::Unknown,
            ),
            ("null", Standing::Unknown),
        ] {
            assert_eq!(standing(reply), expected, "{reply}");
        }
    }
}
