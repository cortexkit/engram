use super::*;
use crate::enrollment::device_name;
use crate::management::{dispatch_management_op, BACKUP_COMPUTERS_OP, BACKUP_LIST_OP};

fn named<T>(name: &'static str, run: impl FnOnce() -> T) -> T {
    struct Reset(Option<&'static str>);
    impl Drop for Reset {
        fn drop(&mut self) {
            device_name::TEST_NAME.set(self.0);
        }
    }
    let _reset = Reset(device_name::TEST_NAME.replace(Some(name)));
    run()
}

/// Joins a second computer to the account of `first` and backs it up once.
fn second_computer_with_a_backup(
    first: &EngramState,
    worker: &WorkerHarness,
    source: &Value,
) -> (std::path::PathBuf, String) {
    let (path, second) = test_support::ceremony_test_state();
    let account = first.enrollment().unwrap().account_id;
    let url = worker.base_url();
    let request = second
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let challenge = first
        .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
        .unwrap();
    let approval = first
        .enroll_approve(&json!({
            "confirm": true, "challengeId": challenge["challengeId"], "workerUrl": url,
        }))
        .unwrap();
    // The names that were read are kept for the whole process, so this one must
    // not appear in any other test.
    let complete = named("Attic laptop", || {
        second.enroll_complete(&json!({
            "challengeBlob": challenge["challengeBlob"],
            "approveBlob": approval["approveBlob"], "workerUrl": url,
        }))
    })
    .unwrap();
    let mut capture = source.clone();
    capture.as_object_mut().unwrap().remove("accountJwt");
    assert_eq!(
        second.backup_run_management(&capture).unwrap()["published"],
        true
    );
    (
        path,
        complete["devicePseudonym"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn the_last_restore_point_of_a_removed_computer_goes_and_the_question_says_so() {
    let _kdf = test_support::kdf();
    let (worker, path, state, source) =
        test_support::upload_retry_fixture([0xD7; 16]).expect("a real Worker is required");
    let _home = crate::session::TestDirectory(path.clone());
    let (other_path, laptop) = second_computer_with_a_backup(&state, &worker, &source);
    let _other_home = crate::session::TestDirectory(other_path);
    let url = json!(worker.base_url());
    let listed = |state: &EngramState| {
        let list = dispatch_management_op(
            state,
            BACKUP_LIST_OP,
            &json!({"computer": laptop, "workerUrl": url}),
        );
        list.unwrap()["items"].clone()
    };
    let shows_laptop = |state: &EngramState| {
        dispatch_management_op(state, BACKUP_COMPUTERS_OP, &json!({"workerUrl": url})).unwrap()
            ["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["computer"] == laptop.as_str())
    };
    assert!(shows_laptop(&state), "this read also learns the name");
    assert_eq!(listed(&state)[0]["deletableReason"], "newest");

    let removed = state
        .revoke(&json!({"confirm": true, "devicePseudonym": laptop, "workerUrl": url}))
        .unwrap();
    assert_eq!(removed["complete"], true);
    assert!(!shows_laptop(&state));
    let rows = listed(&state);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["deletable"], true, "the Worker allows it: {rows}");

    let account = state.enrollment().unwrap().account_id;
    let state = with_operator(state);
    runtime().block_on(async {
        let mut act = json!({
            "requestKey": "preview", "computer": laptop, "workerUrl": url, "dryRun": true,
            "generations": [rows[0]["generation"]],
        });
        let plan = Call::route(&state, act.clone(), true)
            .await
            .reply(FrameType::Response)
            .await;
        assert_eq!(plan["keep"], json!([]));
        assert_eq!(plan["removesLast"], true, "{plan}");
        act["dryRun"] = json!(false);
        act["requestKey"] = json!("delete");
        act["viewDigest"] = plan["viewDigest"].clone();
        let mut call = Call::route(&state, act, true).await;
        let (corr, prompt) = call.next(FrameType::Request).await;
        assert_eq!(
            prompt["summary"],
            "Delete the last restore point of \"Attic laptop\"? \
             Nothing of that computer stays in the cloud."
        );
        approve(&state, corr);
        let done = call.reply(FrameType::Response).await;
        assert_eq!(done["deleted"], true, "{done}");
    });

    assert_eq!(listed(&state)[0]["deletableReason"], "removing");
    let hook = |request: Value| {
        let reply = worker
            .client_for_account(account)
            .unwrap()
            .post_v2(account, "test-v3", &request, V2Credential::AccountJwt)
            .unwrap();
        assert_eq!(reply.status, 200, "{request}: {}", reply.text());
    };
    hook(json!({"operation":"retention_fixture","data":{"action":"scan","watermark":1000}}));
    hook(json!({"operation":"run_alarm","task":"GenerationRemoval"}));
    assert_eq!(listed(&state), json!([]));
    assert!(!shows_laptop(&state));
}
