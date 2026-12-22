use super::*;

const MACHINE: &str = "0123456789abcdef0123456789abcdef";
const OTHER_MACHINE: &str = "abcdef0123456789abcdef0123456789";

fn journal(state: &EngramState, expiry: Option<u64>) -> PendingSetup {
    let file = state.keystore.as_ref().unwrap();
    let keys = vault_genesis(
        [2; 16],
        Some(1_000_000_000),
        RecoverySealKey {
            id: [4; 16],
            key: zeroize::Zeroizing::new([5; 32]),
        },
    )
    .unwrap();
    let mut pending = PendingSetup::new(
        MACHINE.parse().unwrap(),
        "lost-app-reply".into(),
        1_000_000_000,
        [4; 16],
        keys,
    );
    pending.attestation_expires_at_ms = expiry;
    file.save_backup_setup(&mut pending).unwrap();
    assert!(file.load().unwrap().is_none());
    pending
}

#[tokio::test]
async fn restart_before_the_upload_interrupts_without_installing() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let original = journal(&state, None);
    let reply = reconcile(&state).await.unwrap();
    assert_eq!(
        serde_json::to_value(reply.setup).unwrap(),
        serde_json::json!({
            "state":"off", "reason":"interrupted", "requestKey":"lost-app-reply", "quotaBytes":1_000_000_000_u64,
        })
    );
    let pending = reply.pending.unwrap();
    assert_eq!(pending.keys.control_head, original.keys.control_head);
    let file = state.keystore.as_ref().unwrap();
    erase(file, pending).await;
    assert!(file.pending_backup_setup().unwrap().is_none());
    assert!(file.load().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn restored_vault_setup_on_a_different_computer_is_erased() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(OTHER_MACHINE.parse().unwrap());
    journal(&state, Some(u64::MAX));
    assert!(reconcile(&state).await.is_none());
    let file = state.keystore.as_ref().unwrap();
    assert!(file.pending_backup_setup().unwrap().is_none());
    assert!(file.load().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn restart_after_install_removes_only_the_leftover_setup() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let original = journal(&state, Some(1));
    let file = state.keystore.as_ref().unwrap();
    assert!(install(file, &original).await.state == State::On);
    let reply = reconcile(&state).await.unwrap();
    assert_eq!(
        serde_json::to_value(reply.setup).unwrap(),
        serde_json::json!({"state":"on"})
    );
    erase(file, reply.pending.unwrap()).await;
    assert!(file.pending_backup_setup().unwrap().is_none());
    let installed = file.load().unwrap().unwrap();
    assert!(installed.cloud_account);
    assert_eq!(installed.device_seed, original.keys.device_seed);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
