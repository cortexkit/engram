//! The rows a device's account read pays for its roster membership check.
use super::*;

fn chain_rows_read(acct: &Acct, credential: V2Credential) -> u64 {
    let reply = acct
        .client
        .get_v2(acct.id, "chain?from=0", credential)
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    reply.row_counters().expect("row counters").rows_read
}

/// The account sign-in carries no device, so the same chain read under it and
/// under a worker token differs only by the membership check. That check
/// looks up the calling device, so it costs one row however many computers
/// the account has.
#[test]
fn v3_cost_device_reads_pay_one_row_for_membership_at_any_roster_size() {
    let harness =
        WorkerHarness::start(runtime_or_skip().expect("roster SQL requires workerd"), &[]).unwrap();
    let acct = open(&harness, [0x7c; 16], [0x7d; 32]);
    for devices in [1u64, 2] {
        if devices == 2 {
            let second = SigningKey::from_bytes(&[0x7e; 32]);
            let pseudonym =
                engram_core::cloud::sync::device_pseudonym(&second.verifying_key().to_bytes());
            let record = control::sign_record(
                acct.head,
                1,
                &acct.key,
                RecordBody::RosterAdd {
                    new_pubkey: second.verifying_key().to_bytes(),
                    device_pseudonym: pseudonym,
                    ts: 2,
                },
            );
            let reply = acct
                .client
                .post_v2(
                    acct.id,
                    "roster",
                    &json!({
                        "operation": "control_head_cas", "expected_head": acct.head,
                        "new_head": control::record_hash(&record), "seq": 1,
                        "record": control::record_to_bytes(&record),
                        "devices": [acct.device, pseudonym],
                    }),
                    V2Credential::WorkerToken,
                )
                .unwrap();
            assert_eq!(reply.status, 200, "{}", reply.text());
        }
        // Warm both paths so neither pays one-time schema or cache reads.
        chain_rows_read(&acct, V2Credential::AccountJwt);
        chain_rows_read(&acct, V2Credential::WorkerToken);
        let account = chain_rows_read(&acct, V2Credential::AccountJwt);
        let device = chain_rows_read(&acct, V2Credential::WorkerToken);
        println!(
            "chain read rows: {devices} roster device(s), account sign-in={account}, worker token={device}"
        );
        assert_eq!(
            device - account,
            1,
            "the membership check reads only the calling device's roster row"
        );
    }
}

/// Every start and every page about the computers reads the list. Only a read
/// that asks for a computer's last contact pays for it, and with one row.
#[test]
fn v3_cost_the_last_contact_costs_one_row_and_only_when_asked() {
    let harness =
        WorkerHarness::start(runtime_or_skip().expect("roster SQL requires workerd"), &[]).unwrap();
    let acct = open(&harness, [0x7b; 16], [0x7a; 32]);
    let read = |query: &str| {
        let route = format!("roster{query}");
        let reply = acct
            .client
            .get_v2(acct.id, &route, V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.row_counters().expect("row counters").rows_read
    };
    let asked = format!("?contact={}", engram_worker_harness::hex(&acct.device));
    read("");
    let before = read("");
    let lease = json!({"operation":"v3.device_lease","instance_id":"11".repeat(16)});
    let acquired = acct
        .client
        .post_v2(acct.id, "session", &lease, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(acquired.status, 200, "{}", acquired.text());
    read("");
    let plain = read("");
    assert_eq!(plain, before, "a plain read doesn't look at the leases");
    assert_eq!(read(&asked) - plain, 1);
}
