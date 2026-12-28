use crate::{backup_join, session_door, session_offsets_watch::Binding, EngramState, ModuleError};
use engram_module::causes::{self, Observations, OuterCode};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, Principal};
use tokio::sync::mpsc;

/// Proof that the management route and method may send app-facing causes.
/// A subscription retains the proof from its opening request.
#[derive(Clone, Copy)]
pub(crate) struct AppContext(());

impl AppContext {
    pub(crate) fn for_request(
        header: &EnvelopeHeader,
        method: Option<&str>,
        binding: Option<&Binding>,
    ) -> Option<Self> {
        let binding = binding?;
        if header.channel == 0
            || binding.epoch != header.epoch
            || matches!(
                method,
                Some(session_door::OFFSETS_WATCH | backup_join::REQUEST | backup_join::STATUS)
            )
        {
            return None;
        }
        let operator = !binding.scoped
            && !binding.local_module
            && !matches!(binding.principal, Some(Principal::Reserved { .. }));
        (operator || binding.paired_desktop).then_some(Self(()))
    }

    pub(super) fn before_caller_check(
        header: &EnvelopeHeader,
        method: Option<&str>,
        admitted: Option<&Binding>,
        state: &EngramState,
    ) -> Option<Self> {
        if let Some(binding) = admitted {
            // A replacement may belong to a different caller. Even a negative
            // eligibility decision must be based on the captured binding.
            return Self::for_request(header, method, Some(binding));
        }
        let routes = state.management_routes.lock().ok()?;
        Self::for_request(header, method, routes.get(&header.channel))
    }

    pub(crate) fn classify(self, code: &str) -> RefusalContext<'_> {
        RefusalContext {
            _app: self,
            code: OuterCode::Classified(code),
        }
    }
}

/// The caller's eligibility and the provenance of the code are separate facts.
pub(crate) struct RefusalContext<'a> {
    _app: AppContext,
    code: OuterCode<'a>,
}

impl RefusalContext<'_> {
    pub(crate) fn enrich(
        self,
        error: &Value,
        legacy_fault: Option<crate::https::LocalFault>,
    ) -> Option<Value> {
        // Legacy fault naming searches diagnostic text. The storage ceiling
        // classifier also accepts a token anywhere in a legacy Worker reply.
        // Keep the old replies, but neither a surfaced code nor a replay can
        // prove which evidence established the condition.
        if legacy_fault.is_some()
            || matches!(
                self.code,
                OuterCode::Classified("clock_wrong" | "publish_storage_ceiling_exceeded")
            )
        {
            return None;
        }
        let cause = causes::entry(None, Some(self.code), Observations::default(), None)?;
        match error.get("detail") {
            // Leave an existing list (including an invalid one) untouched.
            Some(Value::Object(detail)) if !detail.contains_key("causes") => (),
            None | Some(Value::Null) => (),
            _ => return None,
        }
        let mut enriched = error.clone();
        enriched["detail"]["causes"] = json!([cause]);
        Some(enriched)
    }
}

pub(super) async fn refuse(
    writer: &mpsc::Sender<Frame>,
    header: &EnvelopeHeader,
    app: Option<AppContext>,
    code: &str,
    message: &str,
) -> Result<(), ModuleError> {
    crate::send_route_error_body(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        crate::route_error_body(code, message)?,
        app.map(|app| app.classify(code)),
    )
    .await
}

/// Verify `detail.causes` before comparing the remaining fields to the checked-in reply.
#[cfg(test)]
pub(crate) fn undo_refusal_cause(actual: &mut Value, legacy: &Value, code: &str) {
    let expected = causes::entry(
        None,
        Some(OuterCode::Classified(code)),
        Observations::default(),
        None,
    )
    .expect("a recorded refusal cause is active");
    assert_eq!(actual["detail"]["causes"], json!([expected]), "{code}");
    let detail = actual["detail"].as_object_mut().unwrap();
    detail.remove("causes");
    if detail.is_empty() {
        match legacy.get("detail") {
            None => {
                actual.as_object_mut().unwrap().remove("detail");
            }
            Some(Value::Null) => actual["detail"] = Value::Null,
            _ => (),
        }
    }
}
