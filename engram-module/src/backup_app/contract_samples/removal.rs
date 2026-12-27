//! Removing a computer from the backup, as the app asks for it, and how the
//! computer and its backups are listed afterwards.

use super::*;
use crate::enrollment::recovery_seal::{set_test_vault, with_test_reply};

/// This has an account of its own, so that the other samples keep their rows.
pub(super) fn replies(
    worker: &WorkerHarness,
    runtime: &tokio::runtime::Runtime,
    samples: &mut Samples<'_>,
    source: &Value,
) {
    let account = [0x1d; 16];
    let client = worker.client_for_account(account).unwrap();
    let mut params = source.clone();
    params["accountJwt"] = client.account_jwt().into();
    let (path, state) = test_support::ceremony_test_state();
    state.settings.test_cloud_url(&worker.base_url());
    set_test_vault(&state, VAULT_RECOVERY_KEY);
    state
        .enroll(&json!({"accountJwt":client.account_jwt(),"quotaBytes":1_000_000_000}))
        .unwrap();
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    test_support::count_generations_as_full(&state);
    let own = state.enrollment().unwrap().device_pseudonym;
    let (other_path, laptop) = with_test_reply(VAULT_RECOVERY_KEY, || {
        test_support::join_with_a_backup(&state, worker, &params, "Attic desktop")
    });
    samples
        .ids
        .insert(crate::hex16(&own), format!("{:032x}", 1));
    samples.ids.insert(laptop.clone(), "33".repeat(16));

    let mut route = Route::new(state);
    let request = json!({"devicePseudonym": laptop});
    let name = "computer-removal";
    let removed =
        runtime.block_on(route.call(samples, name, "engram.revoke", request.clone(), None));
    assert_eq!(removed["result"]["revoked"], true);
    assert_eq!(removed["result"]["complete"], true);
    assert_eq!(route.approvals.len(), 1, "the person is asked once");
    let mut request = request;
    samples.normalize(&mut request, "");
    samples.replies.get_mut(name).unwrap()["request"] = request;

    let name = "computers-removed-computer";
    let request = json!({"includeRemoved": true});
    let computers =
        runtime.block_on(route.call(samples, name, "backup.computers", request.clone(), None));
    samples.replies.get_mut(name).unwrap()["request"] = request;
    let rows = computers["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let row = rows.iter().find(|row| row["computer"] == laptop.as_str());
    let row = row.expect("the account still holds its backup");
    assert_eq!(row["name"], "Attic desktop");
    assert_eq!(row["removed"], true);
    assert_eq!(row["restorePoints"], 1);
    assert!(row.get("keyChangeOwed").is_none(), "{row}");
    drop(route);
    fs::remove_dir_all(path).unwrap();
    fs::remove_dir_all(other_path).unwrap();
}
