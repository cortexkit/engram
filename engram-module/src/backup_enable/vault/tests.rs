use super::*;

#[test]
fn cancellation_from_the_vault_route_is_not_retried() {
    let error = refusal("cancelled", None, Duration::ZERO);
    assert_eq!(error, Error::Cancelled);
    assert!(!crate::backup_enable::flow::retry_confirmation(&error));
}

#[test]
fn vault_token_uses_exact_audience_and_reads_account_from_the_reply() {
    assert_eq!(
        serde_json::from_slice::<Value>(&request_body(Audience::Enable, None)).unwrap(),
        json!({
            "method":"credential.account_token", "params":{"audience":"cortexkit-account:backup-enable"}
        })
    );
    let terminal = AskedOver {
        route_channel: 9,
        route_epoch: 4,
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&request_body(Audience::Enable, Some(terminal))).unwrap()
            ["params"],
        json!({
            "audience":"cortexkit-account:backup-enable",
            "asked_over":{"route_channel":9,"route_epoch":4},
        })
    );
    let body = br#"{"result":{"jwt":"fixture.read.jwt","expires_at_ms":420,"audience":"cortexkit-account:backup-read","account":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}}"#;
    let token = decode(body, Audience::Read, Duration::ZERO).unwrap();
    assert_eq!(token.jwt.as_str(), "fixture.read.jwt");
    assert_eq!(
        engram_core::ulid::encode(token.account_id),
        "01ARZ3NDEKTSV4RRFFQ69G5FAV"
    );
    assert!(matches!(
        decode(body, Audience::Enable, Duration::ZERO),
        Err(Error::Unavailable)
    ));
}

#[test]
fn vault_not_found_retries_until_the_registration_grace_ends() {
    let body = br#"{"result":{"error":{"code":"not_found","class":"permanent"}}}"#;
    assert!(matches!(
        decode(body, Audience::Read, Duration::from_secs(59)),
        Err(Error::Registering)
    ));
    assert!(matches!(
        decode(body, Audience::Read, Duration::from_secs(60)),
        Err(Error::UpdateRequired)
    ));
}

#[test]
fn vault_confirmation_refusal_preserves_reason_and_backoff() {
    let body = br#"{"result":{"error":{"code":"approval_declined","reason":"backoff","retry_after_ms":4000,"class":"permanent"}}}"#;
    assert!(
        matches!(decode(body, Audience::Enable, Duration::ZERO), Err(Error::Refused {code, reason: Some(reason), retry_after_ms: Some(4000)}) if code == "approval_declined" && reason == "backoff")
    );
}
