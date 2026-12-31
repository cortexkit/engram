use super::*;
use crate::enrollment::{self, account_removal, device_name, recovery_seal::with_test_reply};
use engram_core::device_name::Registration;

pub(super) fn replies(
    worker: &WorkerHarness,
    runtime: &tokio::runtime::Runtime,
    samples: &mut Samples<'_>,
    source: &Value,
) {
    const ACCOUNT: [u8; 16] = [0x68; 16];
    const OWN_NAME: &str = "Kitchen table";
    const NAME: &str = "Travel laptop";
    const MACHINE: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const FINGERPRINT: &str = "123456789012345678901234567890ab";
    const ENROLLMENT: &str = "01KPN6DWE00000000000000001";
    let client = worker.client_for_account(ACCOUNT).unwrap();
    let (path, state) = test_support::ceremony_test_state();
    let _home = crate::session::TestDirectory(path);
    state.settings.test_cloud_url(&worker.base_url());
    enrollment::recovery_seal::set_test_vault(&state, VAULT_RECOVERY_KEY);
    state
        .enroll(&json!({"accountJwt":client.account_jwt(),"quotaBytes":1_000_000_000}))
        .unwrap();
    test_support::publish_test_genesis(&state, worker, client.account_jwt(), 1_000_000_000);
    let own = state.enrollment().unwrap().device_pseudonym;
    let (other_path, other) = with_test_reply(VAULT_RECOVERY_KEY, || {
        test_support::join_with_a_backup(&state, worker, source, NAME)
    });
    let _other = crate::session::TestDirectory(other_path.clone());
    test_support::wait_for_store_closed(&other_path);
    let (_, joining) = test_support::ceremony_test_state_at(other_path);
    let joining_ks = joining.enrollment().unwrap();
    let kf = joining.keystore.as_ref().unwrap();
    let target = crate::cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    enrollment::ensure_worker_token_resyncing(&target, &joining_ks, Some(kf)).unwrap();
    device_name::publish_name(
        &target,
        kf,
        &joining_ks,
        NAME,
        Registration::from_parts(FINGERPRINT, ENROLLMENT),
    );
    let identity = account_removal::identity(&state.enrollment().unwrap());
    let account_list = |removed: bool| {
        serde_json::from_value(json!({
            "self":{"machine_id":"11111111111111111111111111111111","fingerprint":"local-fingerprint","name":OWN_NAME},
            "computers":if removed { json!([]) } else { json!([{"machine_id":MACHINE,"fingerprint":FINGERPRINT,"same_account":true,"verified_by_person":true}]) },
            "removed":if removed { json!([{"machine_id":MACHINE,"fingerprint":FINGERPRINT,"enrollment_id":ENROLLMENT}]) } else { json!([]) },
        })).unwrap()
    };
    samples
        .ids
        .insert(crate::hex16(&own), format!("{:032x}", 1));
    samples.ids.insert(other.clone(), "ee".repeat(16));
    account_removal::check(&state, identity, Some(account_list(false))).unwrap();
    let mut route = Route::new(state);
    let lookup = runtime.block_on(route.call(
        samples,
        "computers-paired-with-account",
        "backup.computers",
        json!({}),
        None,
    ));
    let row = lookup["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["computer"] == other)
        .unwrap();
    assert_eq!(row["leavesWithAccount"], true);
    assert_eq!(row["fingerprint"], FINGERPRINT);

    account_removal::check(&route.state, identity, Some(account_list(true))).unwrap();
    let lookup = runtime.block_on(route.call(
        samples,
        "computers-removed-from-account",
        "backup.computers",
        json!({"includeRemoved":true}),
        None,
    ));
    let row = lookup["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["computer"] == other)
        .unwrap();
    assert_eq!(row["removedBecause"], "account");
    assert_eq!(row["restorePoints"], 1);
    assert!(route.approvals.is_empty());
}
