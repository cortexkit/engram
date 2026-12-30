mod large_backup;
mod manifest_integrity;
mod newest_backup;
mod progress;
mod recovery;
mod step_aside;
mod uploaded_staging;
mod waiting;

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
