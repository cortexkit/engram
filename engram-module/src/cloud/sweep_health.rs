use super::CloudError;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) struct SweepHalted {
    pub reason: String,
    pub at_ms: String,
}

static SWEEP_HEALTH: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<[u8; 16], Option<SweepHalted>>>,
> = std::sync::OnceLock::new();

pub(crate) fn sweep_halted(account: Option<[u8; 16]>) -> Option<SweepHalted> {
    account.and_then(|a| {
        SWEEP_HEALTH
            .get_or_init(Default::default)
            .lock()
            .ok()?
            .get(&a)
            .cloned()
            .flatten()
    })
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
    SWEEP_HEALTH
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| CloudError::Http("sweep health cache poisoned".into()))?
        .insert(account, halted);
    Ok(())
}
