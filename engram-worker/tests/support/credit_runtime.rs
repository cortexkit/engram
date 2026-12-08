use super::*;
use engram_core::cloud::v3::{publish_wire, session::Hex};
use serde_json::{json, Value};
use std::sync::OnceLock;

const QUOTA: u64 = 1_000_000;
const CLOCK: &str = "x-engram-test-now-ms";

pub(super) fn trials() -> Vec<Trial> {
    [
        (
            "credit_switch_off_leaves_genesis_uploads_and_state_unchanged",
            switch_off as fn(&WorkerHarness) -> Result<(), String>,
            false,
        ),
        (
            "credit_genesis_and_hourly_ingest_match_recorded_ledger_replies",
            genesis,
            true,
        ),
        (
            "credit_blocks_new_permissions_but_topup_and_restore_work",
            pause,
            true,
        ),
        (
            "credit_alarm_reconfirms_before_starting_a_backup_wipe",
            deletion,
            true,
        ),
    ]
    .into_iter()
    .map(|(name, test, enabled)| {
        Trial::test(name, move || {
            in_scenario(name, || {
                let RuntimeAvailability::Available(wrangler) = runtime_availability() else {
                    return Err("real Worker runtime unavailable".into());
                };
                let mut harness = if enabled {
                    WorkerHarness::start_with_credit(wrangler, &[])?
                } else {
                    WorkerHarness::start(wrangler, &[])?
                };
                test(&harness).map_err(|error| {
                    format!("{error}\n{}", harness.preserve_scenario_failure(&error))
                })
            })
            .map_err(Failed::from)
        })
    })
    .collect()
}

fn vectors() -> &'static Value {
    static VECTORS: OnceLock<Value> = OnceLock::new();
    VECTORS.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../fixtures/usage-credit-vectors-v1/samples.json"
        ))
        .expect("parse the recorded credit replies")
    })
}

fn good(version: u64) -> Value {
    let mut credit = vectors()["prepaid_ok"]["creditState"]["credit"].clone();
    credit["version"] = version.into();
    credit
}

fn exhausted(since: u64, expiry: u64, version: u64) -> Value {
    let mut credit = vectors()["prepaid_out_of_credit"]["creditState"]["credit"].clone();
    credit["since_ms"] = since.into();
    credit["delete_after_ms"] = expiry.into();
    credit["version"] = version.into();
    credit
}

fn rules(h: &WorkerHarness, marker: u8, body: Value) -> Result<(), String> {
    let id = [marker; 16];
    let client = h.client_for_account(id)?;
    let mut body = body;
    body["account"] = engram_core::ulid::encode(id).into();
    assert_response(
        &client.post_v2(
            id,
            "test-usage",
            &json!({"op":"stub","path":"/__stub/rules","body":body}),
            V2Credential::AccountJwt,
        )?,
        200,
        "set scripted ledger credit",
    )
}

fn reads(a: &Account) -> Result<u64, String> {
    stub(a, "received", json!({}))?["creditReads"]
        .as_u64()
        .ok_or("credit read count missing".into())
}

fn setup(h: &WorkerHarness, marker: u8) -> Result<Account, String> {
    rules(h, marker, json!({"credit":good(1)}))?;
    Account::create(h, marker, QUOTA)
}

fn reserve(a: &Account, tag: u8, now: u64) -> Result<real_worker::HttpResponse, String> {
    publish(
        a,
        publish_wire::Request::Reserve {
            pub_id: Hex([tag; 16]),
            bytes: 100,
            expires_at: now + 60_000,
            sources: vec![],
        },
        now,
    )
}

fn publish(
    a: &Account,
    request: publish_wire::Request,
    now: u64,
) -> Result<real_worker::HttpResponse, String> {
    a.client.post_v2_with_header(
        a.id,
        "publish",
        &json!(publish_wire::Envelope {
            control_head: Hex(a.control_head),
            request,
        }),
        V2Credential::WorkerToken,
        CLOCK,
        &now.to_string(),
    )
}

fn switch_off(h: &WorkerHarness) -> Result<(), String> {
    let now = now_ms();
    rules(h, 0x64, json!({"creditSample":vectors()["prepaid_no_row"]}))?;
    let a = Account::create(h, 0x64, QUOTA)?;
    drain_usage(&a, hour_of(now) + 2 * HOUR_MS + 60_000)?;
    assert_response(&reserve(&a, 1, now)?, 200, "ship with credit switched off")?;
    assert_equal(
        a.client.state(a.id)?.json()?.get("credit"),
        None,
        "no credit status",
    )?;
    assert_equal(reads(&a)?, 0, "no read with the switch off")
}

fn genesis(h: &WorkerHarness) -> Result<(), String> {
    for (marker, name, can_enable) in [
        (0x65, "billing_off_no_row", true),
        (0x66, "prepaid_no_row", false),
        (0x67, "prepaid_ok", true),
        (0x68, "prepaid_out_of_credit", false),
        (0x69, "not_billed_with_spending", true),
    ] {
        let sample = &vectors()[name];
        let never_funded = name == "prepaid_no_row";
        rules(h, marker, json!({"creditSample":sample}))?;
        let creation = Account::create(h, marker, QUOTA);
        let a = if can_enable {
            creation?
        } else {
            let Err(error) = creation else {
                return Err(format!("{name} incorrectly enabled backups"));
            };
            let refusal = &sample["creditState"]["credit"];
            if !error.contains("got 402")
                || !error.contains("credit_exhausted")
                || !error.contains(&format!("\"sinceMs\":{}", refusal["since_ms"]))
                || !error.contains(&format!("\"deleteAfterMs\":{}", refusal["delete_after_ms"]))
                || error.contains("\"neverFunded\":true") != never_funded
            {
                return Err(format!(
                    "{name} did not return the recorded grace dates: {error}"
                ));
            }
            // An enrolled account can run out of credit later. Feed that case
            // through the hourly ingest independently of the genesis refusal.
            rules(h, marker, json!({"creditSample":vectors()["prepaid_ok"]}))?;
            let a = Account::create(h, marker, QUOTA)?;
            rules(h, marker, json!({"creditSample":sample}))?;
            a
        };
        assert_equal(
            reads(&a)?,
            if can_enable { 1 } else { 2 },
            "direct reads at genesis",
        )?;
        assert_equal(
            a.client.state(a.id)?.json()?.get("credit"),
            None,
            "no stored state at genesis",
        )?;
        let now = now_ms();
        drain_usage(&a, hour_of(now) + 2 * HOUR_MS + 60_000)?;
        let recorded = &sample["ingest"]["credit"];
        let mut expected = json!({
            "mode":recorded["mode"], "state":recorded["state"],
            "sinceMs":recorded["since_ms"], "deleteAfterMs":recorded["delete_after_ms"],
        });
        if never_funded {
            expected["neverFunded"] = true.into();
        }
        assert_equal(credit_status(&a)?, expected, name)?;
        let reservation = reserve(&a, 1, now)?;
        assert_response(&reservation, if can_enable { 200 } else { 402 }, name)?;
        assert_equal(
            reservation.json()?["detail"].get("neverFunded").cloned(),
            never_funded.then_some(json!(true)),
            name,
        )?;
    }
    for (marker, body, expected) in [
        (
            0x70,
            json!({"creditReadError":{"status":409,"code":"account_not_active"}}),
            "unavailable",
        ),
        (
            0x71,
            json!({"creditReadError":{"status":403,"code":"account_deleted"}}),
            "account_deleted",
        ),
    ] {
        rules(h, marker, body)?;
        let Err(error) = Account::create(h, marker, QUOTA) else {
            return Err(format!("genesis succeeded instead of {expected}"));
        };
        if !error.contains(expected) {
            return Err(error);
        }
    }
    Ok(())
}

fn credit_status(a: &Account) -> Result<Value, String> {
    Ok(a.client.state(a.id)?.json()?["credit"].clone())
}

fn pause(h: &WorkerHarness) -> Result<(), String> {
    let mut a = setup(h, 0x69)?;
    let (_, object) = a.publish_captured_generation(1, None, 0x99)?;
    let since = now_ms();
    let expiry = since + 8 * HOUR_MS;
    let first_drain = hour_of(since) + 2 * HOUR_MS + 60_000;
    rules(h, 0x69, json!({"credit":exhausted(since, expiry, 5)}))?;
    drain_usage(&a, first_drain)?;
    let expected =
        json!({"mode":"prepaid","state":"out_of_credit","sinceMs":since,"deleteAfterMs":expiry});
    assert_equal(credit_status(&a)?, expected.clone(), "stored credit status")?;

    // Both an older hourly observation and an older read must leave version 5 in place.
    rules(h, 0x69, json!({"credit":good(4)}))?;
    drain_usage(&a, first_drain + HOUR_MS)?;
    assert_equal(credit_status(&a)?, expected, "ignore stale ingest credit")?;
    let now = since + 1_000;
    let blocked = reserve(&a, 1, now)?;
    assert_response(&blocked, 402, "new reservation paused")?;
    assert_equal(
        blocked.json()?,
        json!({"code":"credit_exhausted","detail":{"sinceMs":since,"deleteAfterMs":expiry}}),
        "credit refusal detail",
    )?;
    let claim = publish(
        &a,
        publish_wire::Request::ClaimBatch {
            pub_id: Hex([1; 16]),
            batch_seq: 0,
            claims: vec![],
        },
        now,
    )?;
    assert_response(&claim, 402, "new backup claim paused")?;
    use engram_core::cloud::v3::session_wire;
    let session = a.client.post_v2_with_header(
        a.id,
        "session",
        &json!(session_wire::Envelope {
            session_ref: Hex([2; 16]),
            term: 1,
            instance_id: Hex([3; 16]),
            request: session_wire::Request::ClaimBatch {
                client_key: Hex([4; 16]),
                claims: vec![]
            },
        }),
        V2Credential::WorkerToken,
        CLOCK,
        &now.to_string(),
    )?;
    assert_response(&session, 402, "new session claim paused")?;
    assert_equal(
        reads(&a)?,
        2,
        "one shared upload refresh across all permissions",
    )?;

    let pin = [0x69; 16];
    let pinned = a.client.post_v2(a.id, "restore", &json!({
        "operation":"pin_set","pin_id":pin,"device":a.pseudonym,"rank":1,"expires_at":since+600_000,
    }), V2Credential::WorkerToken)?;
    assert_response(&pinned, 200, "can pin while out of credit")?;
    assert_response(
        &pinned_object_get(h, &a, &object, &pin)?,
        200,
        "can restore while out of credit",
    )?;

    rules(h, 0x69, json!({"credit":good(6)}))?;
    assert_response(
        &reserve(&a, 1, now + 59_999)?,
        402,
        "refresh is rate limited",
    )?;
    assert_response(
        &reserve(&a, 1, now + 60_000)?,
        200,
        "one refresh admits after top-up",
    )?;
    assert_equal(reads(&a)?, 3, "direct read sees top-up")?;
    assert_equal(
        credit_status(&a)?["state"].as_str(),
        Some("ok"),
        "stored top-up",
    )
}

fn fire(a: &Account, now: u64) -> Result<Value, String> {
    let response = a.client.post_v2_with_header(
        a.id,
        "test-usage",
        &json!({"op":"maintenance_alarm"}),
        V2Credential::AccountJwt,
        CLOCK,
        &now.to_string(),
    )?;
    assert_response(&response, 200, "deliver scheduler alarm on test clock")?;
    Ok(response.json().unwrap_or(Value::Null))
}

fn confirm(a: &Account, now: u64) -> Result<bool, String> {
    for _ in 0..20 {
        let response = fire(a, now)?;
        if let Some(started) = response["creditWipeStarted"].as_bool() {
            return Ok(started);
        }
    }
    Err("no credit task selected".into())
}

fn deletion(h: &WorkerHarness) -> Result<(), String> {
    let mut a = setup(h, 0x70)?;
    let (_, object) = a.publish_captured_generation(1, None, 0x98)?;
    let since = now_ms();
    let expiry = hour_of(since) + 3 * HOUR_MS;
    let ingest = hour_of(since) + 2 * HOUR_MS + 60_000;
    rules(
        h,
        0x70,
        json!({"credit":exhausted(since, expiry, 2),"creditReadError":{"status":409,"code":"account_not_active"}}),
    )?;
    drain_usage(&a, ingest)?;
    for _ in 0..4 {
        assert_equal(
            fire(&a, expiry - 1)?["creditWipeStarted"].as_bool(),
            None,
            "no confirmation before grace ends",
        )?;
    }
    assert_equal(confirm(&a, expiry)?, false, "failed read cannot delete")?;
    assert!(a.used_bytes()? > 0);

    let other_expiry = expiry + 60_000;
    rules(
        h,
        0x70,
        json!({"credit":exhausted(since+1, other_expiry, 3)}),
    )?;
    assert_equal(
        confirm(&a, expiry + 60_000)?,
        false,
        "new grace episode cannot delete",
    )?;
    assert_equal(
        credit_status(&a)?["sinceMs"].as_u64(),
        Some(since + 1),
        "new grace period stored",
    )?;

    rules(
        h,
        0x70,
        json!({"credit":exhausted(since+1, other_expiry, 3),"creditReadDelayMs":1500}),
    )?;
    let before = reads(&a)?;
    std::thread::scope(|scope| {
        let alarm = scope.spawn(|| confirm(&a, other_expiry + 60_000));
        wait_for(&a, "credit read waiting on the ledger", |a| {
            Ok(reads(a)? > before)
        })?;
        rules(h, 0x70, json!({"credit":good(4)}))?;
        assert_equal(
            alarm.join().map_err(|_| "alarm test thread panicked")??,
            false,
            "top-up while confirmation is outstanding wins",
        )
    })?;
    assert!(a.used_bytes()? > 0);

    let final_expiry = other_expiry + HOUR_MS;
    rules(
        h,
        0x70,
        json!({"credit":exhausted(since+2, final_expiry, 5)}),
    )?;
    drain_usage(&a, final_expiry - 1)?;
    assert_equal(
        confirm(&a, final_expiry)?,
        true,
        "matching fresh grace episode starts wipe",
    )?;
    wait_for(&a, "completed credit wipe", |a| {
        let state = a.client.state(a.id)?.json()?;
        if state["backup_wipe_draining"]["ready_at_ms"].is_u64() {
            // The wipe pages run on runtime alarms. Advance the test clock
            // beyond the upload drain too, without waiting for real receipts.
            fire(a, final_expiry)?;
        }
        Ok(
            state["credit"]["deletedForCreditAtMs"].as_u64() == Some(final_expiry)
                && state["v3"].is_object()
                && state["calling_device_head"].is_null()
                && state["used_bytes"].as_u64() == Some(0),
        )
    })?;
    let state = a.client.state(a.id)?.json()?;
    assert_equal(
        state["control_head"].as_str(),
        Some(hex(&a.control_head).as_str()),
        "control history remains unchanged",
    )?;
    assert_equal(
        state["roster"].clone(),
        json!([hex(&a.pseudonym)]),
        "device remains enrolled",
    )?;
    let response = a.client.get_object(&hex(&object))?;
    assert_response(&response, 404, "backup object gone")
}
