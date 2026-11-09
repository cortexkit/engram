use crate::EngramState;

pub(crate) fn handle(
    _state: &EngramState,
    _params: &serde_json::Value,
) -> Result<serde_json::Value, (String, String)> {
    Err((
        "backup_wipe_not_implemented".into(),
        "Backup wipe is not available in this build; no local or cloud data was changed.".into(),
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn backup_wipe_is_registered_and_fails_closed() {
        let state = crate::EngramState::default();
        assert!(crate::MANAGEMENT_OPS.contains(&crate::BACKUP_WIPE_OP));
        let error =
            crate::dispatch_management_op(&state, crate::BACKUP_WIPE_OP, &serde_json::json!({}))
                .unwrap_err();
        assert_eq!(error.0, "backup_wipe_not_implemented");
    }
}
