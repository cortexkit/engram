mod large_backup;
mod manifest_integrity;
mod newest_backup;
mod progress;
mod recovery;
mod step_aside;
mod uploaded_staging;
mod waiting;

fn unconfirmed_piece(
    store: &engram_store::EngramStore,
    manifest: [u8; 16],
    attempt: [u8; 16],
) -> [u8; 16] {
    let receipts = store.publication_upload_receipts(attempt).unwrap();
    assert!(!receipts.is_empty());
    store
        .publication_claim_batches(attempt)
        .unwrap()
        .into_iter()
        .flat_map(|batch| {
            serde_json::from_slice::<Vec<engram_core::client_ops::PublishClaim>>(&batch.claims_json)
                .unwrap()
        })
        .map(|claim| claim.object_id)
        .find(|id| *id != manifest && !receipts.contains_key(id))
        .expect("the interrupted attempt has an unconfirmed non-root piece")
}

#[test]
fn a_storage_ceiling_cause_requires_the_structured_worker_refusal() {
    use super::{has_structured_storage_ceiling, PublishRecoveryAction};
    use crate::cloud::{classify_publish_refusal, CloudError};

    for (body, proven) in [
        (r#"{"code":"publish_storage_ceiling_exceeded"}"#, true),
        (r#"{"code":"storage_ceiling_exceeded"}"#, false),
        (
            r#"{"code":"other","detail":"storage_ceiling_exceeded"}"#,
            false,
        ),
        ("a legacy refusal mentioning quota_exceeded", false),
    ] {
        let error = CloudError::PublishRefusal(classify_publish_refusal(409, body.into()));
        let PublishRecoveryAction::Terminal { code, detail } =
            super::classify_publish_recovery(&error, 0)
        else {
            panic!("expected a terminal publication refusal: {body}");
        };
        assert_eq!(
            super::publish_phase_error((code, detail)).0,
            "publish_storage_ceiling_exceeded",
            "{body}"
        );
        assert_eq!(has_structured_storage_ceiling(&error), proven, "{body}");
    }
}
