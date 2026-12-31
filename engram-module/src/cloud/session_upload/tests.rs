use super::*;

fn batch(wire_lengths: [u64; 2]) -> SessionUploadBatch {
    SessionUploadBatch {
        batch_id: Hex([1; 16]),
        expires_at: 1,
        claims: wire_lengths
            .into_iter()
            .zip([[2; 16], [3; 16]])
            .map(|(wire_len, object_id)| PublishClaim {
                object_id,
                object_type: 1,
                wire_len,
                wire_b3: [0; 32],
            })
            .collect(),
        macs: vec![Hex([4; 16]), Hex([5; 16])],
        wire: Default::default(),
    }
}

#[test]
fn chat_batches_under_one_mib_use_the_ordinary_client_even_when_stoppable() {
    let half_mib = 512 * 1024;
    let batch = batch([half_mib, half_mib - 1]);
    assert!(batch.wire(false).unwrap().is_none());
    let stoppable = batch.wire(true).unwrap().unwrap();
    assert!(!stoppable.uses_background_transport());
}

#[test]
fn chat_batches_at_one_mib_keep_one_background_pool_until_the_batch_ends() {
    let half_mib = 512 * 1024;
    let batch = batch([half_mib, half_mib]);
    let wire = batch.wire(false).unwrap().unwrap();
    assert!(wire.uses_background_transport());
    let same_batch = batch.clone();
    assert!(std::ptr::eq(wire, same_batch.wire(true).unwrap().unwrap()));

    let persisted = serde_json::to_value(&batch).unwrap();
    assert!(persisted.get("wire").is_none());
    let resumed: SessionUploadBatch = serde_json::from_value(persisted).unwrap();
    let resumed_wire = resumed.wire(true).unwrap().unwrap();
    assert!(resumed_wire.uses_background_transport());
    assert!(!std::ptr::eq(wire, resumed_wire));
}
