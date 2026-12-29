use crate::management::started::Stage;
use crate::restore_runtime::{damaged, with_restore_result_causes};
use cortexkit_causes::Cause;
use engram_module::causes::{entry, Observations, OuterCode};
use serde_json::{json, Value};

/// Enrich only the status sent to the app. A stored refusal shows that the
/// job started, but carries no proof of a transport, clock or quota fault.
pub(crate) fn with_status_causes(status: &Value) -> Option<Value> {
    let mut enriched = failed_cause(status).map(|cause| {
        let mut reply = status.clone();
        reply["causes"] = json!([cause]);
        reply
    });
    damaged::add_restored_causes(status, &mut enriched);
    if let Some(result) = status.get("result").and_then(with_restore_result_causes) {
        enriched.get_or_insert_with(|| status.clone())["result"] = result;
    }
    enriched
}

fn failed_cause(status: &Value) -> Option<Cause> {
    if status["phase"] != "failed" {
        return None;
    }
    let code = status["refusal"]["code"].as_str()?;
    if matches!(
        code,
        "clock_wrong" | "publish_storage_ceiling_exceeded" | "quota_below_used"
    ) {
        return None;
    }
    entry(
        None,
        Some(OuterCode::Classified(code)),
        Observations::default(),
        Some(Stage::Begun.wire()),
    )
}
