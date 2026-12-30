use super::*;

pub(super) fn purge_drains_partial_hour_and_keeps_refused_facts(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    for refused in [false, true] {
        let mut account = Account::create(&harness, if refused { 0xc4 } else { 0xc3 }, 1_000_000)?;
        let paused = account.client.post_v2(
            account.id,
            "test-v3?quiet_wipe=1",
            &serde_json::json!({"operation":"manual_alarms","paused":true}),
            V2Credential::WorkerToken,
        )?;
        assert_response(&paused, 200, "pause automatic alarms")?;
        stub(&account, "reset", serde_json::json!({}))?;
        if refused {
            stub(
                &account,
                "rules",
                serde_json::json!({"worker_requests":"rejected"}),
            )?;
        }
        let signed = signed_lifecycle(
            &account.client,
            account.id,
            &account.device,
            engram_core::control::LifecycleAct::PurgeRequest,
        )?;
        account
            .client
            .mint_worker_token(account.id, &account.device, account.control_head, 1)?;
        let durable = || -> Result<u64, String> {
            let reply = account.client.post_v2(
                account.id,
                "test-usage?quiet=1",
                &serde_json::json!({"op":"counts"}),
                V2Credential::AccountJwt,
            )?;
            assert_response(&reply, 200, "inspect durable counts")?;
            reply.json()?["do_requests"]
                .as_u64()
                .ok_or_else(|| "missing DO request count".to_string())
        };
        let before = durable()?;
        let current_hour = hour_of(now_ms());
        assert_response(
            &account.client.state(account.id)?,
            200,
            "request just before purge",
        )?;
        assert_equal(durable()?, before, "read must wait in memory before purge")?;
        assert_response(
            &send_signed_act(&account.client, account.id, &signed, None)?,
            200,
            "purge request",
        )?;
        let response = account
            .client
            .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
        assert_response(&response, 200, "purge final slice")?;
        assert_equal(
            response.json()?["complete"].as_bool(),
            Some(!refused),
            "purge completion requires every fact's acknowledgement",
        )?;
        let events = received_events(&account)?;
        assert_equal(
            total(&events, "do_requests")?,
            before + 2,
            "one deferred read and one terminal purge request",
        )?;
        let state = harness.account_rows(account.id, "SELECT COUNT(*) FROM v2_control_chain")?;
        let count = state[0][0]
            .as_deref()
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|e| e.to_string())?;
        assert_equal(count > 0, refused, "account state survives refused ingest")?;
        let partial = events_for(&events, "worker_requests")
            .filter(|event| event["periodStart"].as_str() == Some(iso_hour(current_hour).as_str()))
            .collect::<Vec<_>>();
        if partial.is_empty() || total(&events, "worker_requests")? == 0 {
            return Err(format!(
                "purge did not deliver its partial-hour usage: {events:?}"
            ));
        }
        if refused {
            let retry = account
                .client
                .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
            assert_response(&retry, 200, "refused purge retry")?;
            assert_equal(
                retry.json()?["complete"].as_bool(),
                Some(false),
                "flagged facts are never deleted by a retry",
            )?;
        }
    }
    Ok(())
}
