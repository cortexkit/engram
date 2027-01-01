//! Live computer standing from the account service.

use engram_core::restore_preview::RestoreToken;
use std::time::Duration;
use worker::Env;

/// Only `Counts` admits a reset. The others differ in what a person can do:
/// after `Unknown` the same request can succeed later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    Counts,
    Removed,
    DeletionAsked { counts: bool },
    Unknown,
}

pub(crate) trait ComputerCounts {
    async fn computer_counts(&self, token: &RestoreToken) -> Standing;
}

pub(crate) struct AccountService<'a>(pub &'a Env);

impl ComputerCounts for AccountService<'_> {
    async fn computer_counts(&self, token: &RestoreToken) -> Standing {
        match call(self.0, token.account, token.device, Duration::from_secs(5)).await {
            Ok(reply) => standing(&reply),
            Err(error) => {
                worker::console_error!("computerCounts RPC unavailable: {error}");
                Standing::Unknown
            }
        }
    }
}

impl AccountService<'_> {
    pub(crate) async fn backup_standing(&self, account: [u8; 16], device: [u8; 16]) -> Standing {
        // The RPC can include details about the computer in its errors. Backup
        // deliberately treats every such error as no answer without logging it.
        call(self.0, account, device, Duration::from_secs(2))
            .await
            .map_or(Standing::Unknown, |reply| standing(&reply))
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
        Ok(reply) if reply.deletion_asked => Standing::DeletionAsked {
            counts: reply.counts,
        },
        Ok(reply) if reply.counts => Standing::Counts,
        Ok(_) => Standing::Removed,
    }
}

/// The account service's answer as JSON text.
#[cfg(target_arch = "wasm32")]
async fn call(
    env: &Env,
    account: [u8; 16],
    device: [u8; 16],
    timeout: Duration,
) -> worker::Result<String> {
    use worker::{
        js_sys::{Array, Function, Promise, Reflect, JSON},
        wasm_bindgen::{JsCast, JsValue},
        wasm_bindgen_futures::JsFuture,
    };

    let binding = Reflect::get(env, &JsValue::from_str("USAGE_INGEST"))?;
    let method = Reflect::get(&binding, &JsValue::from_str("computerCounts"))?
        .dyn_into::<Function>()
        .map_err(|_| worker::Error::RustError("computerCounts method is missing".into()))?;
    let account = JsValue::from_str(&engram_core::ulid::encode(account));
    let device = JsValue::from_str(&engram_core::ulid::encode(device));
    let pending = Reflect::apply(&method, &binding, &Array::of2(&account, &device))?;
    let reply = match futures_util::future::select(
        Box::pin(JsFuture::from(Promise::resolve(&pending))),
        Box::pin(worker::Delay::from(timeout)),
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
async fn call(_: &Env, _: [u8; 16], _: [u8; 16], _: Duration) -> worker::Result<String> {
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
                Standing::DeletionAsked { counts: true },
            ),
            (
                r#"{"ok":true,"counts":false,"deletion_asked":true}"#,
                Standing::DeletionAsked { counts: false },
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
