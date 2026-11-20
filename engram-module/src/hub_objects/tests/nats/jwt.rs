use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use nkeys::KeyPair;
use serde_json::{json, Value};

fn claim(issuer: &KeyPair, subject: &KeyPair, nats: Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": issuer.public_key(),
            "sub": subject.public_key(),
            "iat": SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            "nats": nats,
        }))
        .unwrap(),
    );
    let token = format!("{header}.{payload}");
    let signature = URL_SAFE_NO_PAD.encode(issuer.sign(token.as_bytes()).unwrap());
    format!("{token}.{signature}")
}

pub(super) struct Operator {
    pub(super) config: String,
    account: KeyPair,
}

impl Operator {
    pub(super) fn account_id(&self) -> String {
        self.account.public_key()
    }

    pub(super) fn new() -> Self {
        let operator = KeyPair::new_operator();
        let system = KeyPair::new_account();
        let account = KeyPair::new_account();
        let operator_jwt = claim(
            &operator,
            &operator,
            json!({"type": "operator", "version": 2, "system_account": system.public_key()}),
        );
        let system_jwt = claim(&operator, &system, json!({"type": "account", "version": 2}));
        let account_jwt = claim(
            &operator,
            &account,
            json!({"type": "account", "version": 2, "limits": {
                "subs": -1, "data": -1, "payload": -1, "imports": -1, "exports": -1,
                "wildcards": true, "conn": -1, "leaf": -1, "mem_storage": -1,
                "disk_storage": -1, "streams": -1, "consumer": -1
            }}),
        );
        let config = format!(
            r#"
            operator: "{operator_jwt}"
            system_account: "{}"
            resolver: MEMORY
            resolver_preload: {{ "{}": "{system_jwt}", "{}": "{account_jwt}" }}
            "#,
            system.public_key(),
            system.public_key(),
            account.public_key(),
        );
        Self { config, account }
    }

    pub(super) fn user(&self, permissions: Value) -> String {
        let key = KeyPair::new_user();
        let mut nats = json!({"type": "user", "version": 2, "subs": -1, "data": -1, "payload": -1});
        nats.as_object_mut()
            .unwrap()
            .extend(permissions.as_object().unwrap().clone());
        let token = claim(&self.account, &key, nats);
        format!(
            "-----BEGIN NATS USER JWT-----\n{token}\n------END NATS USER JWT------\n\n\
             -----BEGIN USER NKEY SEED-----\n{}\n------END USER NKEY SEED------\n",
            key.seed().unwrap(),
        )
    }
}
