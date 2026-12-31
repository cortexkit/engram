use super::*;
use serde_json::{json, Value};

/// The error frame that a caller gets for a refusal.
fn error_frame(code: &str, message: &str) -> Value {
    let (writer, mut sent) = tokio::sync::mpsc::channel(1);
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(crate::send_route_error(
            &writer, 1, 7, 19, 24, code, message,
        ))
        .unwrap();
    serde_json::from_slice(&sent.try_recv().unwrap().body).unwrap()
}

#[test]
fn a_reply_names_the_proxys_fault_in_place_of_an_unreachable_cloud() {
    for fault in LocalFault::ALL {
        let detail = format!("GET /chain failed: Http({:?})", fault.mark("no tunnel"));
        for code in ["cloud_unreachable", "publish_cloud_health_failed"] {
            let error = error_frame(code, &detail);
            assert_eq!(error["code"], fault.code());
            assert_eq!(error["message"], fault.message());
        }
        // A restore says which object it was, and that the call can be repeated.
        let message = json!({"message": detail, "object": "ab", "retryable": true});
        let error = error_frame("cloud_read_error", &message.to_string());
        assert_eq!(error["code"], fault.code());
        assert_eq!(error["message"], fault.message());
        assert_eq!(error["detail"], json!({"object": "ab", "retryable": true}));
    }
}

/// The refusals of `backup_app` say their message in the detail as well.
#[test]
fn a_proxys_fault_is_named_wherever_a_refusal_says_its_message() {
    use crate::backup_app::request_keys::Refusal;
    for fault in LocalFault::ALL {
        let refusal = Refusal::from(("cloud_read_error".into(), fault.mark("no tunnel")));
        assert_eq!(refusal.code, fault.code());
        assert_eq!(refusal.detail, json!({"message": fault.message()}));
        let logged = logged_code("cloud_read_error", &fault.mark("no tunnel"));
        assert_eq!(logged, fault.code());

        let text = fault.mark("no tunnel");
        let mut error = json!({
            "code": "cloud_read_error", "message": text, "detail": {"message": text, "size": 3},
        });
        assert_eq!(crate::name_local_fault_in(&mut error), Some(fault));
        let expected = json!({"message": fault.message(), "size": 3});
        assert_eq!(error["detail"], expected);
    }
}

#[test]
fn a_refusal_that_says_what_to_do_next_keeps_its_code() {
    let detail = LocalFault::Refused.mark("no tunnel");
    let error = error_frame("landed_unreconciled", &detail);
    assert_eq!(error["code"], "landed_unreconciled");
    // And without a proxy an unreachable cloud stays one.
    let error = error_frame("cloud_unreachable", "connection refused");
    assert_eq!(error["code"], "cloud_unreachable");
    assert_eq!(error["message"], "connection refused");
    assert_eq!(error.get("detail"), None);
}

#[test]
fn our_own_sentence_for_a_failed_read_keeps_the_proxys_fault() {
    let sentence = "Cloud restore points could not be read.";
    let lost = |text: String| crate::cloud::CloudError::Http(text);
    let error = lost(LocalFault::SignIn.mark("no tunnel"));
    let refusal = ("cloud_read_error".into(), read_failure(&error, sentence));
    assert_eq!(name_local_fault(refusal).0, "cloud_proxy_sign_in");
    assert_eq!(read_failure(&lost("reset".into()), sentence), sentence);
}

#[test]
fn an_upload_that_gives_up_on_the_proxy_names_the_proxy() {
    let waited_too_long = ProxyUnavailable(std::io::ErrorKind::TimedOut.into());
    assert_eq!(
        LocalFault::of(&waited_too_long),
        Some(LocalFault::Unreachable)
    );
    let from_the_server: std::io::Error = std::io::ErrorKind::TimedOut.into();
    assert_eq!(LocalFault::of(&from_the_server), None);
}
