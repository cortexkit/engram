use serde::{Deserialize, Serialize};
use worker::Env;

pub(crate) const PATH: &str = "/internal/account-erase";

/// Whether the account service may order this account erased. An erase can't be
/// undone, so while the deletion flow is being tested the switch says `listed`:
/// then only the accounts in `ENGRAM_ACCOUNT_ERASE_LIST` can be erased, and none
/// if that list isn't set.
pub(crate) fn permitted(env: &Env, account_id: &str) -> bool {
    let read = |name| {
        env.var(name)
            .map(|value| value.to_string())
            .unwrap_or_default()
    };
    permits(
        &read("ENGRAM_ACCOUNT_ERASE"),
        &read("ENGRAM_ACCOUNT_ERASE_LIST"),
        account_id,
    )
}

fn permits(switch: &str, list: &str, account_id: &str) -> bool {
    match switch {
        "1" => true,
        "listed" => list.split_whitespace().any(|id| id == account_id),
        _ => false,
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Order {
    pub account_id: String,
    pub deletion_id: String,
    #[serde(default)]
    orgs: Vec<String>,
    started_at_ms: u64,
}

impl Order {
    pub fn account_hex(&self) -> Option<String> {
        if self.account_id.len() != 26
            || engram_core::ulid::decode(&self.deletion_id).is_none()
            || self
                .orgs
                .iter()
                .any(|id| engram_core::ulid::decode(id).is_none())
        {
            return None;
        }
        crate::auth::account_hex_from_sub(&self.account_id)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum Reply {
    Erasing,
    Erased { erased_at_ms: u64 },
}

#[cfg(target_arch = "wasm32")]
mod bridge {
    use super::*;
    use wasm_bindgen::{prelude::wasm_bindgen, JsValue};
    use worker::js_sys::{Error as JsError, Promise, JSON};
    use worker::wasm_bindgen_futures::future_to_promise;
    use worker::{Method, Request, RequestInit, Result};

    // worker-build attaches free functions to the default entrypoint. A static
    // method on an unexported bridge class is reachable only from our JS shim.
    #[wasm_bindgen]
    pub struct AccountEraseRpc {}

    #[wasm_bindgen]
    impl AccountEraseRpc {
        pub fn erase(order: JsValue, env: Env) -> Promise {
            future_to_promise(async move {
                let invalid = || JsError::new("invalid_account_erase_order");
                let order: Order = serde_json::from_str(
                    &JSON::stringify(&order)?.as_string().ok_or_else(invalid)?,
                )
                .map_err(|_| invalid())?;
                if !permitted(&env, &order.account_id) {
                    let error = JsError::new("account_erase_not_enabled");
                    error.set_name("AccountEraseNotEnabled");
                    return Err(error.into());
                }
                let account = order.account_hex().ok_or_else(invalid)?;
                let response = dispatch(&order, &account, &env)
                    .await
                    .map_err(|error| JsError::new(&error.to_string()))?;
                JSON::parse(&response)
            })
        }
    }

    async fn dispatch(order: &Order, account: &str, env: &Env) -> Result<String> {
        let stub = env
            .durable_object("ENGRAM_ACCOUNT")?
            .id_from_name(account)?
            .get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_body(Some(serde_json::to_string(order)?.into()));
        let request = Request::new_with_init(&format!("https://do{PATH}"), &init)?;
        let mut response = stub.fetch_with_request(request).await?;
        if response.status_code() != 200 {
            return Err(worker::Error::RustError(format!(
                "account erase DO answered {}",
                response.status_code()
            )));
        }
        response.text().await
    }
}

#[cfg(test)]
mod tests {
    use super::permits;

    #[test]
    fn a_listed_switch_erases_only_the_listed_accounts() {
        let (one, two, other) = (
            "01JTESTACCT000000000000001",
            "01JTESTACCT000000000000002",
            "01JTESTACCT000000000000003",
        );
        let list = format!("{one} {two}\n");
        assert!(permits("listed", &list, one) && permits("listed", &list, two));
        assert!(!permits("listed", &list, other));
        for (list, account) in [("", one), ("", ""), (&list, ""), (&list, &one[..25])] {
            assert!(!permits("listed", list, account), "{list:?} {account:?}");
        }
        assert!(permits("1", "", other));
        for switch in ["0", "", "true"] {
            assert!(!permits(switch, &list, one), "{switch:?}");
        }
    }
}
