use super::*;
use crate::management::{dispatch_management_op, BACKUP_COMPUTERS_OP, BACKUP_LIST_OP};

#[test]
fn the_last_restore_point_of_a_removed_computer_goes_and_the_question_says_so() {
    let _kdf = test_support::kdf();
    let (worker, path, state, source) =
        test_support::upload_retry_fixture([0xD7; 16]).expect("a real Worker is required");
    let _home = crate::session::TestDirectory(path.clone());
    // The names that were read are kept for the whole process, so this one must
    // not appear in any other test.
    let (other_path, laptop) =
        test_support::join_with_a_backup(&state, &worker, &source, "Attic laptop");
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
    let row_for = |state: &EngramState, request: Value| {
        let computers = dispatch_management_op(state, BACKUP_COMPUTERS_OP, &request).unwrap();
        let rows = computers["items"].as_array().unwrap();
        rows.iter()
            .find(|item| item["computer"] == laptop.as_str())
            .cloned()
    };
    let laptop_row =
        |state: &EngramState| row_for(state, json!({"workerUrl": url, "includeRemoved": true}));
    let member = laptop_row(&state).expect("a computer in the backup is listed");
    assert_eq!(member["name"], "Attic laptop");
    assert!(member.get("removed").is_none(), "{member}");
    assert_eq!(listed(&state)[0]["deletableReason"], "newest");

    let removed = state
        .revoke(&json!({"confirm": true, "devicePseudonym": laptop, "workerUrl": url}))
        .unwrap();
    assert_eq!(removed["complete"], true);
    // The removal changed the keys, and the name is still sealed with the old one.
    assert_eq!(removed["rotation"], "landed");
    assert_eq!(
        laptop_row(&state).expect("its backup is still here"),
        json!({
            "computer": laptop, "thisComputer": false, "machine": null, "removed": true,
            "name": "Attic laptop", "restorePoints": 1, "lastGeneration": member["lastGeneration"],
            "lastBackupAt": member["lastBackupAt"],
        })
    );
    assert_eq!(
        row_for(&state, json!({"workerUrl": url})),
        None,
        "an app that doesn't ask for it would take it for an ordinary computer"
    );
    let rows = listed(&state);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["deletable"], true, "the Worker allows it: {rows}");

    let account = state.enrollment().unwrap().account_id;
    let state = with_operator(state);
    // As after a restart: nothing has read the names yet.
    crate::enrollment::device_name::forget(&crate::hex_to_16(&laptop).unwrap());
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
    assert_eq!(
        laptop_row(&state),
        None,
        "the name went with the last backup"
    );
}

/// A computer that joins later never saw the removed one, and gets the old keys
/// with the new ones.
#[test]
fn a_computer_that_joins_later_reads_the_name_of_a_removed_one() {
    let _kdf = test_support::kdf();
    let (worker, path, state, source) =
        test_support::upload_retry_fixture([0xD8; 16]).expect("a real Worker is required");
    let _home = crate::session::TestDirectory(path);
    let (cellar_path, cellar) =
        test_support::join_with_a_backup(&state, &worker, &source, "Cellar laptop");
    let _cellar_home = crate::session::TestDirectory(cellar_path);
    let url = json!(worker.base_url());
    let removed = state
        .revoke(&json!({"devicePseudonym": cellar, "workerUrl": url}))
        .unwrap();
    assert_eq!(removed["rotation"], "landed");
    let later = test_support::join_with_a_backup(&state, &worker, &source, "Porch desktop");
    let later_home = crate::session::TestDirectory(later.0);
    let (_, later) = test_support::ceremony_test_state_at(later_home.0.clone());
    crate::enrollment::device_name::forget(&crate::hex_to_16(&cellar).unwrap());
    let request = json!({"workerUrl": url, "includeRemoved": true});
    let computers = dispatch_management_op(&later, BACKUP_COMPUTERS_OP, &request).unwrap();
    let rows = computers["items"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{computers}");
    let row = rows.iter().find(|row| row["computer"] == cellar.as_str());
    assert_eq!(row.unwrap()["name"], "Cellar laptop");
    assert_eq!(row.unwrap()["removed"], true);
}
