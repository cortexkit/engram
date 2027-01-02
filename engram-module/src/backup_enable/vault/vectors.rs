use super::*;
use crate::backup_enable::{coordinator::State, flow};
use sha2::{Digest, Sha256};

const CASES: &[u8] =
    include_bytes!("../../../tests/fixtures/backup-enable-token-v1-pretag/cases.json");

#[test]
fn recorded_vault_replies_match_the_daemons_token_and_setup_mapping() {
    assert_eq!(
        format!("{:x}", Sha256::digest(CASES)),
        "f1a9312e9f41a214cab60fd6d8dc93e9666e6dfcea768d53f4f4db8b7e900ee2"
    );
    let vectors: Value = serde_json::from_slice(CASES).unwrap();
    let entries = vectors["cases"].as_array().unwrap();
    assert_eq!(entries.len(), 16);
    for case in entries {
        let name = case["name"].as_str().unwrap();
        let request = case["request_utf8"].as_str().unwrap();
        let audience = if name.starts_with("backup_read_") {
            Audience::Read
        } else {
            Audience::Enable
        };
        assert_eq!(request_body(audience, None), request.as_bytes(), "{name}");
        let reply = case["reply_utf8"].as_str().unwrap().as_bytes();
        let parsed = decode(reply, audience, Duration::from_secs(61));
        let (expected, reason, prompts) = match name {
            "success_with_name" | "success_without_name" | "expired_then_success" => {
                (None, None, 1)
            }
            "backup_read_success" | "backup_read_cache_hit" => (None, None, 0),
            "declined" | "backoff" => (Some(State::Off), Some("declined"), 1),
            "timeout" => (Some(State::Off), Some("timed_out"), 1),
            "no_presence" => (Some(State::Off), Some("nobody_can_confirm"), 1),
            "unsupported_platform" => (Some(State::Off), Some("nobody_can_confirm"), 0),
            "permission_missing"
            | "other_module_with_grant"
            | "backup_read_other_module_with_grant" => {
                (Some(State::Failed), Some("update_required"), 0)
            }
            "not_signed_in" | "machine_revoked_at_challenge" => {
                (Some(State::NeedsAccount), None, 0)
            }
            "confirmation_in_progress" => (Some(State::Failed), Some("vault_unavailable"), 0),
            _ => panic!("unrecognized vault sample: {name}"),
        };
        assert_eq!(case["prompt_count"], prompts, "{name}");
        assert_eq!(case["prompts"].as_array().unwrap().len(), prompts);
        if let Some(expected) = expected {
            let Err(error) = parsed else {
                panic!("expected a refusal for {name}")
            };
            assert_eq!(
                flow::retry_confirmation(&error),
                name == "confirmation_in_progress",
                "{name}"
            );
            let setup = flow::vault_failure(error);
            assert!(
                setup.state == expected,
                "{name}: {}",
                serde_json::to_string(&setup).unwrap()
            );
            assert_eq!(setup.reason, reason, "{name}");
        } else {
            let token = parsed.unwrap();
            let wire: Value = serde_json::from_slice(reply).unwrap();
            assert_eq!(token.jwt.as_str(), wire["result"]["jwt"]);
            assert_eq!(
                engram_core::ulid::encode(token.account_id),
                wire["result"]["account"]
            );
        }
    }
}
