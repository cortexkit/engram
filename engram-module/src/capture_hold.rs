//! The owner side of `writer_interaction: quiesce-required`, spoken over the
//! fleet control plane.
//!
//! Core defines the contract (`engram_core::staging::CaptureHold`) and brackets
//! each quiesce-required entry's walk with `hold` and `release`; this module is
//! the implementation that reaches the entry's owner. The wire is the same
//! per-call management route the restore-unit import uses, so nothing new is
//! trusted: an owner that has not registered the ops answers with a method
//! error, which reads as a refusal with that error's text as the reason.

use std::{
    collections::BTreeMap,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    time::Duration,
};

use engram_core::staging::{CaptureHold, HoldOutcome};
use serde_json::{json, Value};
use subc_protocol::{BindIdentity, ErrorBody};

use crate::owner_call::{block_on_bounded, call_owner_method, OwnerWireError};

/// Management-op suffixes an owner registers to participate. The prefix is the
/// descriptor's `module_id`, so `cerebellum` exposes `cerebellum.capture_hold`.
pub const HOLD_OP: &str = "capture_hold";
pub const RELEASE_OP: &str = "capture_release";

/// How long one release may take, connect to reply.
const RELEASE_DEADLINE: Duration = Duration::from_secs(10);

/// The most of a hold's deadline kept back from the owner. See `owner_deadline`.
const OWNER_DEADLINE_MARGIN_CAP: Duration = Duration::from_secs(5);

/// The deadline the owner is told to answer within, shorter than the one this
/// side waits.
///
/// The owner may block up to the deadline it is given waiting for a quiet
/// point, and its reply still has to travel back. Telling it the same deadline
/// this side waits made the two expire together: an owner that granted at its
/// deadline did so just after this side gave up, so the hold id was never
/// learned and the owner stayed quiesced until its own expiry. The margin is an
/// eighth of the deadline, at most five seconds (55 s of the 60 s capture
/// deadline).
fn owner_deadline(deadline: Duration) -> Duration {
    deadline.saturating_sub((deadline / 8).min(OWNER_DEADLINE_MARGIN_CAP))
}

type OwnerReplyFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Result<Value, ErrorBody>, OwnerWireError>> + 'a>>;

/// One management call to an owner. Production dials the daemon; tests
/// substitute an owner whose timing they control.
pub(crate) trait OwnerWire {
    fn call<'a>(
        &'a self,
        module_id: &'a str,
        identity: BindIdentity,
        method: String,
        params: Value,
    ) -> OwnerReplyFuture<'a>;
}

struct DaemonWire {
    connection_file_path: PathBuf,
}

impl OwnerWire for DaemonWire {
    fn call<'a>(
        &'a self,
        module_id: &'a str,
        identity: BindIdentity,
        method: String,
        params: Value,
    ) -> OwnerReplyFuture<'a> {
        Box::pin(async move {
            call_owner_method(
                &self.connection_file_path,
                module_id,
                identity,
                &method,
                params,
            )
            .await
        })
    }
}

pub struct WireCaptureHold {
    wire: Box<dyn OwnerWire>,
    /// The capture each granted hold belongs to, so its release is sent on the
    /// same bind identity and names the capture as well as the hold.
    held: BTreeMap<String, String>,
}

/// What one release attempt came to.
#[derive(Debug, PartialEq, Eq)]
enum ReleaseOutcome {
    Released,
    /// The owner answered with its own error: it saw the release and refused
    /// it, so resending the same request cannot change the answer.
    OwnerRefused(String),
    /// No answer arrived; a resend may reach it.
    Transport(String),
}

impl WireCaptureHold {
    fn identity(&self, capture_id: &str) -> BindIdentity {
        BindIdentity::new("engram-capture-hold", format!("capture-{capture_id}"))
    }

    fn call(
        &self,
        module_id: &str,
        method: &str,
        params: Value,
        capture_id: &str,
        deadline: Duration,
    ) -> Result<Result<Value, String>, String> {
        let method = format!("{module_id}.{method}");
        let fut = self
            .wire
            .call(module_id, self.identity(capture_id), method.clone(), params);
        match block_on_bounded(deadline, fut) {
            Err(_) => Err(format!("owner did not answer {method} within {deadline:?}")),
            Ok(Err(OwnerWireError::Transport(text))) => Err(text),
            Ok(Ok(Err(error))) => Ok(Err(format!("{}: {}", error.code, error.message))),
            Ok(Ok(Ok(body))) => Ok(Ok(body)),
        }
    }

    fn release_once(&self, module_id: &str, params: &Value, capture_id: &str) -> ReleaseOutcome {
        match self.call(
            module_id,
            RELEASE_OP,
            params.clone(),
            capture_id,
            RELEASE_DEADLINE,
        ) {
            Ok(Ok(_)) => ReleaseOutcome::Released,
            Ok(Err(owner_error)) => ReleaseOutcome::OwnerRefused(owner_error),
            Err(transport) => ReleaseOutcome::Transport(transport),
        }
    }

    /// Release best-effort: retry a transport failure once, then log. A leaked
    /// hold expires on the owner's own timer.
    fn release_with_retry(&self, module_id: &str, params: Value, capture_id: &str, what: &str) {
        for attempt in 1..=2u8 {
            match self.release_once(module_id, &params, capture_id) {
                ReleaseOutcome::Released => return,
                ReleaseOutcome::OwnerRefused(error) => {
                    tracing::warn!(
                        module_id,
                        error = %error,
                        detail = %what,
                        "a module refused to end the hold on its data; the hold ends by itself"
                    );
                    return;
                }
                ReleaseOutcome::Transport(transport) if attempt == 1 => {
                    tracing::warn!(
                        module_id,
                        error = %transport,
                        detail = %what,
                        "could not end the hold on a module's data; trying once more"
                    );
                }
                ReleaseOutcome::Transport(transport) => {
                    tracing::warn!(
                        module_id,
                        error = %transport,
                        detail = %what,
                        "could not end the hold on a module's data; the hold ends by itself"
                    );
                }
            }
        }
    }

    fn release_by_capture(&self, module_id: &str, capture_id: &str) {
        self.release_with_retry(
            module_id,
            json!({ "captureId": capture_id }),
            capture_id,
            &format!("any hold for capture {capture_id}"),
        );
    }
}

impl CaptureHold for WireCaptureHold {
    fn hold(
        &mut self,
        module_id: &str,
        entry_id: &str,
        capture_id: &str,
        deadline: Duration,
    ) -> HoldOutcome {
        let params = json!({
            "entryId": entry_id,
            "captureId": capture_id,
            "deadlineMs": u64::try_from(owner_deadline(deadline).as_millis()).unwrap_or(u64::MAX),
        });
        match self.call(module_id, HOLD_OP, params, capture_id, deadline) {
            Ok(Ok(body)) => {
                let outcome = parse_hold_reply(&body, capture_id);
                if let HoldOutcome::Held { hold_id } = &outcome {
                    self.held.insert(hold_id.clone(), capture_id.to_string());
                } else {
                    // The owner could already be paused even though the
                    // reply doesn't give us a valid grant to release by ID.
                    self.release_by_capture(module_id, capture_id);
                }
                outcome
            }
            Ok(Err(owner_error)) => HoldOutcome::Refused {
                reason: format!("owner error: {owner_error}"),
            },
            Err(transport) => {
                // The owner may still grant after this side stopped waiting,
                // and its hold id would then never be learned. A release
                // naming the capture lets the owner drop any hold it granted
                // for it, so a late grant cannot leave its writer paused until
                // the owner's own expiry.
                self.release_by_capture(module_id, capture_id);
                HoldOutcome::Refused {
                    reason: format!("transport: {transport}"),
                }
            }
        }
    }

    fn release(&mut self, module_id: &str, hold_id: &str) {
        let Some(capture_id) = self.held.remove(hold_id) else {
            tracing::warn!(
                module_id,
                hold_id,
                "the hold on a module's data does not belong to this backup; it is not ended"
            );
            return;
        };
        self.release_with_retry(
            module_id,
            json!({ "holdId": hold_id, "captureId": capture_id }),
            &capture_id,
            hold_id,
        );
    }
}

/// A grant requires `held: true` and a hold ID. If the owner echoes the
/// capture ID, it must match the request.
pub(crate) fn parse_hold_reply(body: &Value, capture_id: &str) -> HoldOutcome {
    let refused = |reason: String| HoldOutcome::Refused { reason };
    match body.get("held").and_then(Value::as_bool) {
        Some(true) => {}
        Some(false) => {
            let reason = body
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("owner refused without a reason")
                .to_string();
            return refused(reason);
        }
        None => return refused("owner reply carries no boolean `held`".into()),
    }
    let Some(hold_id) = body.get("holdId").and_then(Value::as_str) else {
        return refused("owner replied held without a holdId".into());
    };
    if let Some(echo) = body.get("captureId").and_then(Value::as_str) {
        if echo != capture_id {
            return refused(format!(
                "owner echoed capture {echo} for a hold requested for {capture_id}"
            ));
        }
    }
    HoldOutcome::Held {
        hold_id: hold_id.to_string(),
    }
}

pub fn wire_capture_hold(connection_file_path: &Path) -> WireCaptureHold {
    WireCaptureHold {
        wire: Box::new(DaemonWire {
            connection_file_path: connection_file_path.to_path_buf(),
        }),
        held: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn a_grant_needs_held_true_and_a_hold_id() {
        assert_eq!(
            parse_hold_reply(
                &json!({"held": true, "holdId": "h1", "captureId": "c7"}),
                "c7"
            ),
            HoldOutcome::Held {
                hold_id: "h1".into()
            }
        );
        assert!(matches!(
            parse_hold_reply(&json!({"held": true}), "c7"),
            HoldOutcome::Refused { .. }
        ));
        assert!(matches!(
            parse_hold_reply(&json!({"ok": true, "holdId": "h1"}), "c7"),
            HoldOutcome::Refused { .. }
        ));
    }

    #[test]
    fn a_refusal_carries_the_owners_reason_verbatim() {
        let out = parse_hold_reply(
            &json!({"held": false, "reason": "session_active, live_sessions: 2"}),
            "c7",
        );
        assert_eq!(
            out,
            HoldOutcome::Refused {
                reason: "session_active, live_sessions: 2".into()
            }
        );
    }

    #[test]
    fn a_grant_for_another_capture_is_a_refusal() {
        let out = parse_hold_reply(
            &json!({"held": true, "holdId": "h1", "captureId": "c6"}),
            "c7",
        );
        assert!(
            matches!(out, HoldOutcome::Refused { ref reason } if reason.contains("capture c6"))
        );
    }

    #[test]
    fn a_malformed_successful_grant_releases_its_capture_before_refusing() {
        #[derive(Default)]
        struct State {
            paused_for: Option<Value>,
            released: Vec<Value>,
        }

        struct Owner(Arc<Mutex<State>>);

        impl OwnerWire for Owner {
            fn call<'a>(
                &'a self,
                module_id: &'a str,
                identity: BindIdentity,
                method: String,
                params: Value,
            ) -> OwnerReplyFuture<'a> {
                Box::pin(async move {
                    assert_eq!(module_id, "owner");
                    assert_eq!(identity.session, "capture-c7");
                    let mut state = self.0.lock().unwrap();
                    if method == "owner.capture_hold" {
                        state.paused_for = Some(params["captureId"].clone());
                        // Writes have already paused, but Engram cannot obtain
                        // the hold ID from this reply.
                        return Ok(Ok(json!({"held": true})));
                    }
                    assert_eq!(method, "owner.capture_release");
                    assert_eq!(state.paused_for.as_ref(), params.get("captureId"));
                    state.paused_for = None;
                    state.released.push(params);
                    Ok(Ok(json!({"released": true})))
                })
            }
        }

        let state = Arc::new(Mutex::new(State::default()));
        let mut hold = WireCaptureHold {
            wire: Box::new(Owner(Arc::clone(&state))),
            held: BTreeMap::new(),
        };
        let outcome = hold.hold("owner", "owner/db", "c7", Duration::from_secs(1));
        assert!(matches!(outcome, HoldOutcome::Refused { .. }));
        let state = state.lock().unwrap();
        assert!(
            state.paused_for.is_none(),
            "the surviving owner was left paused"
        );
        assert_eq!(state.released, [json!({"captureId": "c7"})]);
        assert!(hold.held.is_empty());
    }

    /// One call the scripted owner received: method, bind session, params.
    type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

    /// An owner that answers holds the way `hold` says and releases at once,
    /// recording every call.
    struct ScriptedOwner {
        seen: Seen,
        hold: HoldScript,
    }

    #[derive(Clone, Copy)]
    enum HoldScript {
        /// Grant once the deadline the owner was given has passed, plus the
        /// time a reply takes to travel back.
        GrantAtOwnerDeadline,
        /// Never answer.
        Silent,
        /// Grant immediately.
        Grant,
    }

    /// The reply's travel time after the owner decides.
    const REPLY_LATENCY: Duration = Duration::from_millis(40);

    impl OwnerWire for ScriptedOwner {
        fn call<'a>(
            &'a self,
            _module_id: &'a str,
            identity: BindIdentity,
            method: String,
            params: Value,
        ) -> OwnerReplyFuture<'a> {
            self.seen.lock().unwrap().push((
                method.clone(),
                identity.session.clone(),
                params.clone(),
            ));
            let script = self.hold;
            Box::pin(async move {
                if method.ends_with(RELEASE_OP) {
                    return Ok(Ok(json!({"released": true})));
                }
                match script {
                    HoldScript::GrantAtOwnerDeadline => {
                        let owner_ms = params["deadlineMs"].as_u64().unwrap();
                        tokio::time::sleep(Duration::from_millis(owner_ms) + REPLY_LATENCY).await;
                    }
                    HoldScript::Silent => std::future::pending::<()>().await,
                    HoldScript::Grant => {}
                }
                Ok(Ok(json!({
                    "held": true,
                    "holdId": "h1",
                    "captureId": params["captureId"],
                })))
            })
        }
    }

    fn scripted(script: HoldScript) -> (WireCaptureHold, Seen) {
        let seen = Seen::default();
        let hold = WireCaptureHold {
            wire: Box::new(ScriptedOwner {
                seen: Arc::clone(&seen),
                hold: script,
            }),
            held: BTreeMap::new(),
        };
        (hold, seen)
    }

    /// An owner that waits out the deadline it was given and then grants must
    /// still be heard: the deadline it is told is shorter than the one this
    /// side waits, by more than the reply's travel time.
    #[test]
    fn a_grant_at_the_owners_own_deadline_is_still_received() {
        let (mut hold, seen) = scripted(HoldScript::GrantAtOwnerDeadline);
        let deadline = Duration::from_secs(2);
        let outcome = hold.hold("owner", "owner/db", "c7", deadline);
        assert_eq!(
            outcome,
            HoldOutcome::Held {
                hold_id: "h1".into()
            }
        );
        let told = seen.lock().unwrap()[0].2["deadlineMs"].as_u64().unwrap();
        assert!(
            Duration::from_millis(told) + REPLY_LATENCY < deadline,
            "owner told {told} ms of a {deadline:?} wait"
        );
        assert_eq!(
            owner_deadline(Duration::from_secs(60)),
            Duration::from_secs(55)
        );
    }

    /// When this side gives up on a hold, it releases by capture id, so a
    /// grant that lands afterwards cannot leave the owner paused.
    #[test]
    fn a_hold_this_side_gave_up_on_is_released_by_capture_id() {
        let (mut hold, seen) = scripted(HoldScript::Silent);
        let outcome = hold.hold("owner", "owner/db", "c7", Duration::from_millis(200));
        assert!(
            matches!(outcome, HoldOutcome::Refused { ref reason } if reason.contains("did not answer")),
            "{outcome:?}"
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[1].0, format!("owner.{RELEASE_OP}"));
        assert_eq!(seen[1].1, "capture-c7");
        assert_eq!(seen[1].2, json!({ "captureId": "c7" }));
    }

    /// A release goes out on the hold's own bind identity and names both the
    /// hold and its capture.
    #[test]
    fn a_release_names_its_capture_and_uses_the_holds_bind_identity() {
        let (mut hold, seen) = scripted(HoldScript::Grant);
        assert_eq!(
            hold.hold("owner", "owner/db", "c7", Duration::from_secs(1)),
            HoldOutcome::Held {
                hold_id: "h1".into()
            }
        );
        hold.release("owner", "h1");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0].1, seen[1].1, "hold and release share one bind");
        assert_eq!(seen[1].1, "capture-c7");
        assert_eq!(seen[1].2, json!({ "holdId": "h1", "captureId": "c7" }));
    }

    /// An owner's own error answer to a release is a failed release, not a
    /// success.
    #[test]
    fn an_owner_error_on_release_is_not_a_success() {
        struct RefusingOwner;
        impl OwnerWire for RefusingOwner {
            fn call<'a>(
                &'a self,
                _: &'a str,
                _: BindIdentity,
                _: String,
                _: Value,
            ) -> OwnerReplyFuture<'a> {
                Box::pin(async {
                    Ok(Err(ErrorBody {
                        code: "unknown_hold".into(),
                        message: "no such hold".into(),
                        detail: None,
                    }))
                })
            }
        }
        let hold = WireCaptureHold {
            wire: Box::new(RefusingOwner),
            held: BTreeMap::new(),
        };
        assert_eq!(
            hold.release_once("owner", &json!({"holdId": "h1"}), "c7"),
            ReleaseOutcome::OwnerRefused("unknown_hold: no such hold".into())
        );
    }
}
