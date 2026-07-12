//! In-memory models of the cloud plane (design §7, §12, §16).
//!
//! These are the spike's closure evidence (§18 suite 4): the account DO
//! and session DO as deterministic state machines, driven by client
//! protocol logic under an exhaustive schedule explorer that branches on
//! every response-loss point. The real Cloudflare DOs must be line-for-
//! line ports of the transition logic here; the explorer proves the
//! protocol, the port inherits it.
//!
//! Modeling rules:
//! - Every mutating call carries the §2A envelope fields that matter to
//!   the protocol (device, generation, authorization_seq, idempotency).
//!   Signature verification is modeled as roster membership — the
//!   crypto itself is proven separately by the envelope vectors.
//! - The explorer may deliver a call and lose the response (executor
//!   effect applied, caller sees timeout) or drop it entirely (no
//!   effect, caller sees timeout). Clients must reconcile both to the
//!   same terminal truth — that is exactly REQ-2A-27 / REQ-12-10 /
//!   the ACQUIRE_AMBIGUOUS rules.

pub mod account;
pub mod explore;
pub mod gateway;
pub mod session;
pub mod types;
