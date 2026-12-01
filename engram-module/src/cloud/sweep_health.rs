use super::CloudError;
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) struct SweepHalted {
    pub reason: String,
    pub at_ms: String,
}

#[derive(Clone, Default)]
pub(crate) struct SweepHealth {
    pub halted: Option<SweepHalted>,
    pub orphan_set_warning: bool,
}

static SWEEP_HEALTH: OnceLock<Mutex<HashMap<[u8; 16], SweepHealth>>> = OnceLock::new();

pub(crate) fn cached_sweep_health(account: Option<[u8; 16]>) -> SweepHealth {
    account
        .and_then(|a| {
            SWEEP_HEALTH
                .get_or_init(Default::default)
                .lock()
                .ok()?
                .get(&a)
                .cloned()
        })
        .unwrap_or_default()
}

pub(crate) fn observe_sweep_health(
    account: [u8; 16],
    state: &serde_json::Value,
) -> Result<(), CloudError> {
    let halted: Option<SweepHalted> = serde_json::from_value(
        state
            .get("sweep_halted")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .map_err(|e| CloudError::InvalidStateReply(format!("invalid sweep halt: {e}")))?;
    if halted.as_ref().is_some_and(|h| {
        h.at_ms
            .parse::<u64>()
            .ok()
            .is_none_or(|n| n.to_string() != h.at_ms)
    }) {
        return Err(CloudError::InvalidStateReply(
            "invalid sweep halt time".into(),
        ));
    }
    let orphan_set_warning = state
        .pointer("/v3/sweep/orphan_set_warning")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or_default();
    SWEEP_HEALTH
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| CloudError::Http("sweep health cache poisoned".into()))?
        .insert(
            account,
            SweepHealth {
                halted,
                orphan_set_warning,
            },
        );
    Ok(())
}
