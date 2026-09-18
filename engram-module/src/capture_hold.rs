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
    path::{Path, PathBuf},
    time::Duration,
};

use engram_core::staging::{CaptureHold, HoldOutcome};
use serde_json::{json, Value};
use subc_protocol::BindIdentity;

use crate::restore_unit::{call_owner_method, OwnerWireError};

/// Management-op suffixes an owner registers to participate. The prefix is the
/// descriptor's `module_id`, so `cerebellum` exposes `cerebellum.capture_hold`.
pub const HOLD_OP: &str = "capture_hold";
pub const RELEASE_OP: &str = "capture_release";

pub struct WireCaptureHold {
    pub connection_file_path: PathBuf,
    pub project_root: PathBuf,
}

impl WireCaptureHold {
    fn identity(&self, capture_id: &str) -> BindIdentity {
        // No registered project id on capture-hold binds, for the same reason as
        // restore_unit: engram cannot resolve one consistently, so it sends none.
        BindIdentity::new(
            self.project_root.clone(),
            "engram-capture-hold",
            format!("capture-{capture_id}"),
        )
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
        let fut = call_owner_method(
            &self.connection_file_path,
            module_id,
            self.identity(capture_id),
            &method,
            params,
        );
        // The owner may legitimately block up to `deadline` waiting for a quiet
        // point; the bound here is what makes a silent owner a refusal rather
        // than a stalled generation.
        let outcome = tokio::runtime::Handle::current()
            .block_on(async { tokio::time::timeout(deadline, fut).await });
        match outcome {
            Err(_) => Err(format!("owner did not answer {method} within {deadline:?}")),
            Ok(Err(OwnerWireError::Transport(text))) => Err(text),
            Ok(Ok(Err(error))) => Ok(Err(format!("{}: {}", error.code, error.message))),
            Ok(Ok(Ok(body))) => Ok(Ok(body)),
        }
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
            "deadlineMs": deadline.as_millis() as u64,
        });
        match self.call(module_id, HOLD_OP, params, capture_id, deadline) {
            Ok(Ok(body)) => parse_hold_reply(&body, capture_id),
            Ok(Err(owner_error)) => HoldOutcome::Refused {
                reason: format!("owner error: {owner_error}"),
            },
            Err(transport) => HoldOutcome::Refused {
                reason: format!("transport: {transport}"),
            },
        }
    }

    fn release(&mut self, module_id: &str, hold_id: &str) {
        let params = json!({ "holdId": hold_id });
        // Release is best-effort by contract: retry a transport failure once,
        // then log. A leaked hold expires on the owner's own timer.
        for attempt in 1..=2u8 {
            match self.call(
                module_id,
                RELEASE_OP,
                params.clone(),
                hold_id,
                Duration::from_secs(10),
            ) {
                Ok(_) => return,
                Err(transport) if attempt == 1 => {
                    eprintln!(
                        "capture hold: release {hold_id} to {module_id} failed once ({transport}); retrying"
                    );
                }
                Err(transport) => {
                    eprintln!(
                        "capture hold: release {hold_id} to {module_id} failed twice ({transport}); \
                         leaving it to the owner's expiry"
                    );
                }
            }
        }
    }
}

/// Read the owner's hold reply. Anything short of `held: true` with a hold id
/// and a matching capture-id echo is a refusal — an unexpected shape must not
/// be read as a grant.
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

pub fn wire_capture_hold(connection_file_path: &Path, project_root: &Path) -> WireCaptureHold {
    WireCaptureHold {
        connection_file_path: connection_file_path.to_path_buf(),
        project_root: project_root.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
