use super::*;

#[test]
fn publish_route_refusals_are_typed_and_never_fall_through_to_retry() {
    for (detail, expected) in [
        (
            "conflict: reservation_expired",
            PublishRefusalKind::ReservationExpired,
        ),
        (
            "conflict: object_being_deleted",
            PublishRefusalKind::StaleObjectId,
        ),
        ("conflict: object_exists", PublishRefusalKind::StaleObjectId),
        (
            "conflict: reuse_not_in_source",
            PublishRefusalKind::StaleObjectId,
        ),
        ("conflict: something_new", PublishRefusalKind::Terminal),
    ] {
        let refusal = classify_publish_refusal(409, detail.to_string());
        assert_eq!(refusal.kind, expected, "{detail}");
    }
    assert_eq!(
        classify_publish_refusal(403, "claim_expired".into()).kind,
        PublishRefusalKind::ReservationExpired
    );
    assert_eq!(
        classify_publish_refusal(400, "invalid input: reservation_expired".into()).kind,
        PublishRefusalKind::ReservationExpired
    );
    assert_eq!(
        classify_publish_refusal(
            409,
            "conflict: object_exists:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".into(),
        )
        .candidate_object_ids,
        vec![[0xA1; 16]]
    );
}

#[test]
fn storage_ceiling_refusal_is_typed_under_its_current_and_legacy_codes() {
    // A Worker deployed before the code was renamed still answers
    // `quota_exceeded`; the daemon must read both spellings as the same
    // ceiling refusal.
    for body in [
        r#"{"code":"storage_ceiling_exceeded"}"#,
        r#"{"code":"quota_exceeded"}"#,
    ] {
        let refusal = classify_publish_refusal(409, body.to_string());
        assert_eq!(refusal.kind, PublishRefusalKind::StorageCeiling, "{body}");
        assert_eq!(refusal.code, "storage_ceiling_exceeded", "{body}");
        assert!(
            CloudError::Rejected(409, body.to_string()).is_storage_ceiling_refusal(),
            "{body}"
        );
        assert!(CloudError::PublishRefusal(refusal).is_storage_ceiling_refusal());
    }
    // Only the exact code counts, and only on a conflict answer.
    for (status, body) in [
        (409, r#"{"code":"quota_exceeded_soon"}"#),
        (409, r#"{"code":"quota_below_used_bytes"}"#),
        (503, r#"{"code":"storage_ceiling_exceeded"}"#),
    ] {
        assert!(
            !CloudError::Rejected(status, body.to_string()).is_storage_ceiling_refusal(),
            "{status} {body}"
        );
    }
    assert_eq!(
        classify_publish_refusal(409, r#"{"code":"quota_below_used_bytes"}"#.into()).kind,
        PublishRefusalKind::Terminal
    );
}

#[test]
fn publish_storage_ceiling_refusal_is_classified_and_terminal() {
    use crate::publication::recovery::{classify_publish_recovery, PublishRecoveryAction};

    let body = r#"{"code":"publish_storage_ceiling_exceeded"}"#;
    let refusal = classify_publish_refusal(409, body.into());
    assert_eq!(refusal.kind, PublishRefusalKind::StorageCeiling);
    assert_eq!(refusal.code, "publish_storage_ceiling_exceeded");
    assert!(matches!(
        classify_publish_recovery(&CloudError::PublishRefusal(refusal), 0),
        PublishRecoveryAction::Terminal { code, .. } if code == "publish_storage_ceiling_exceeded"
    ));
    assert_eq!(
        classify_publish_refusal(503, body.into()).kind,
        PublishRefusalKind::Terminal
    );
}
