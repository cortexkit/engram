use super::*;

#[test]
fn pin_renewal_reads_only_the_target_and_keeps_scope_bytes() {
    let harness =
        WorkerHarness::start(runtime_or_skip().expect("pin costs require workerd"), &[]).unwrap();
    let sample = |marker, pin_count: u8| {
        let acct = open(&harness, [marker; 16], [marker; 32]);
        seed_floor_head(&acct, &[]);
        let first = now_ms() + 120_000;
        let target = [1u8; 16];
        for id in 1..=pin_count {
            let pin_id = [id; 16];
            let reply = acct.post_json(
                "restore",
                &json!({
                    "operation":"pin_set", "pin_id":pin_id, "device":acct.device,
                    "rank":1, "expires_at":first,
                }),
            );
            assert_eq!(reply.status(), 200, "{}", reply.text().unwrap());
        }
        let row = || {
            acct.fixture(json!({"action":"query", "sql":format!(
            "SELECT expires_at,hex(scope) AS scope FROM v2_pins WHERE pin_id=x'{}'", hex_of(&target)
        )}))[0].clone()
        };
        let before = row();
        assert_eq!(before["expires_at"], first);
        let renewed_until = first + 60_000;
        let cell = measure(&acct, "pin renew", || {
            acct.post_json(
                "restore",
                &json!({
                    "operation":"pin_renew", "pin_id":target, "expires_at":renewed_until,
                }),
            )
        });
        let after = row();
        assert_eq!(after["expires_at"], renewed_until);
        (cell, before["scope"].clone(), after["scope"].clone())
    };

    let single = sample(0x7c, 1);
    let many = sample(0x7d, 24);
    assert_eq!(
        many.0.rows_read, single.0.rows_read,
        "unrelated pins must not increase renewal reads"
    );
    for (cell, before, after) in [single, many] {
        assert_eq!(
            before, after,
            "the immutable scope descriptor stays byte-for-byte identical"
        );
        assert!(
            cell.trace["writes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|hit| hit["table"] != "v3_set_chunks"),
            "renewal must not rewrite scope chunks"
        );
    }
}
