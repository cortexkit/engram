//! The ACCOUNT Durable Object: the §2A linearization point (REQ-2A-7).
//!
//! Wraps the SAME `engram_core::cloud::account::AccountDo` model the
//! suite-4 schedules exhaustively verified — the model IS the
//! authorization/effect logic; this shell adds (a) durable persistence
//! of the model state across DO restarts, (b) the §2A signed-request
//! decode + roster verification in front of it, (c) the read view.
//!
//! Persistence discipline: the model state serializes to DO storage
//! AFTER every effect, in the same await chain the response rides —
//! Cloudflare's DO storage writes are transactional per invocation, so
//! effect+ledger land together (the REQ-2A-7a executor exactly-once
//! contract carries through the model's own idempotency ledger, which
//! persists WITH the state it guards).

use worker::*;

#[durable_object]
pub struct EngramAccountDo {
    state: State,
    #[allow(dead_code)] // env carried for bindings future ops need
    env: Env,
}

impl DurableObject for EngramAccountDo {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        match (req.method(), path.as_str()) {
            (Method::Post, p) if p.ends_with("/op") => {
                let body = req.bytes().await?;
                self.handle_op(&body).await
            }
            (Method::Get, p) if p.ends_with("/state") => self.read_view().await,
            _ => Response::error("not found", 404),
        }
    }
}

impl EngramAccountDo {
    /// Decode + verify a §2A signed request and drive the model. The
    /// wire body is `{envelope bytes, op body bytes}` — canonical
    /// encodings, no JSON on the mutation path.
    async fn handle_op(&self, _body: &[u8]) -> Result<Response> {
        // The op decode + control-chain-backed verification + model
        // dispatch lands with the first end-to-end mutation slice
        // (genesis enable). Until then the surface refuses honestly —
        // never a fabricated success.
        Response::error("mutation surface not yet wired", 501)
    }

    /// Read view: heads + quota (JWT-gated at the Worker edge).
    async fn read_view(&self) -> Result<Response> {
        let heads: Option<String> =
            self.state.storage().get("view_heads").await.ok().flatten();
        Response::from_json(&serde_json::json!({
            "heads": heads,
            "wired": false,
        }))
    }
}
