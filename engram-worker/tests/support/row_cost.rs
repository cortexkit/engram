//! Opt-in row-cost experiment, sharing the signed session fixture helpers.
//!
//! Run only `do_row_cost_measurement` with `ENGRAM_ROW_COST_MEASURE=1` and
//! `--nocapture`. Synthetic background rows have no R2 payloads; only the
//! explicitly published objects below are used by correctness checks.
use super::*;

fn record(label: &str, response: &real_worker::HttpResponse) -> Result<(), String> {
    assert_response(response, 200, label)?;
    let counters = require_counters(response, label)?;
    println!(
        "ROW_COST {label} read={} written={} peak={}",
        counters.rows_read, counters.rows_written, counters.peak_rows_materialised
    );
    Ok(())
}

fn usage_request(account: &V2Account, label: &str, body: serde_json::Value) -> Result<(), String> {
    let response = account.client.post_v2(
        account.id,
        "test-usage?quiet=1",
        &body,
        V2Credential::AccountJwt,
    )?;
    record(label, &response)?;
    println!("ROW_COST_BODY {label} {}", response.text());
    Ok(())
}

fn totals(account: &V2Account) -> Result<(u64, u64), String> {
    let response = account.client.post_v2(
        account.id,
        "test-usage?quiet=1",
        &serde_json::json!({"op":"counts"}),
        V2Credential::AccountJwt,
    )?;
    assert_response(&response, 200, "metered SQL totals")?;
    let value = response.json()?;
    Ok((
        value["do_sql_rows_read"]
            .as_u64()
            .ok_or("missing read total")?,
        value["do_sql_rows_written"]
            .as_u64()
            .ok_or("missing write total")?,
    ))
}

fn total_delta(account: &V2Account, label: &str, before: (u64, u64)) -> Result<(), String> {
    let after = totals(account)?;
    println!(
        "ROW_COST_METERED {label} read={} written={}",
        after.0 - before.0,
        after.1 - before.1
    );
    Ok(())
}

fn seed(
    harness: &mut WorkerHarness,
    account: &V2Account,
    live: u64,
    deleted: u64,
) -> Result<(), String> {
    harness.with_worker_stopped(|persist| {
        let (mut db, _) = real_worker::open_account_do(persist, account.id)?;
        let tx = db.transaction().map_err(|e| e.to_string())?;
        // Reserve a disjoint ID prefix so measured uploads cannot collide.
        tx.execute(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<?1) INSERT INTO v2_objects(object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since,session_provenance,claim_expiry) SELECT CAST(printf('z%015d',x) AS BLOB),0,CASE WHEN x<=?2 THEN 1 ELSE 4 END,100,zeroblob(32),0,CASE WHEN x<=?2 THEN 7 ELSE 0 END,NULL,NULL,NULL FROM n",
            rusqlite::params![live + deleted, live],
        ).map_err(|e| e.to_string())?;
        tx.execute("WITH RECURSIVE ranks(r) AS (VALUES(1) UNION ALL SELECT r+1 FROM ranks WHERE r<7) INSERT INTO v2_support(device,rank,object_id,active_entries) SELECT zeroblob(16),r,object_id,1 FROM ranks CROSS JOIN v2_objects WHERE state=1", []).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO v2_object_totals(state,objects,bytes) VALUES(1,?1,?1*100),(4,?2,?2*100) ON CONFLICT(state) DO UPDATE SET objects=objects+excluded.objects,bytes=bytes+excluded.bytes", rusqlite::params![live, deleted]).map_err(|e| e.to_string())?;
        tx.execute("UPDATE v2_registers SET used_bytes=used_bytes+?1*100", [live]).map_err(|e| e.to_string())?;
        // Delivered facts are normally removed. Flagged facts are retained;
        // model a month of hourly diagnostic history without a pending backlog.
        tx.execute("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<7200) INSERT INTO v2_usage_facts(fact_key,resource,period_start,quantity,kind,state,created_at) SELECT printf('history-%d',x),'do_requests',?1-((x+9)/10)*3600000,'1','original',1,?1 FROM n", [now_ms()]).map_err(|e| e.to_string())?;
        tx.execute("UPDATE v2_usage_meta SET flagged_facts=flagged_facts+7200", []).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO v2_objects(object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since) VALUES(?1,?2,1,100,zeroblob(32),0,0,?3)", rusqlite::params![[0x31u8;16].to_vec(), ObjectType::Chunk as u8, now_ms()]).map_err(|e|e.to_string())?;
        tx.execute("UPDATE v2_object_totals SET objects=objects+1,bytes=bytes+100 WHERE state=1", []).map_err(|e|e.to_string())?;
        tx.execute("UPDATE v2_registers SET used_bytes=used_bytes+100", []).map_err(|e|e.to_string())?;
        tx.execute("UPDATE v2_usage_live SET level=?1", [live*100+100]).map_err(|e|e.to_string())?;
        tx.execute("UPDATE v2_usage_meta SET gauge_at_fold=?1", [live*100+100]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        println!("ROW_COST_FIXTURE live={live} deleted={deleted} support={} flagged_facts=7200", 7 * live);
        for sql in [
            "SELECT MIN(unreferenced_since) FROM v2_objects INDEXED BY v2_objects_reclamation_due WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3) AND refcount=0",
            "SELECT COALESCE(SUM(unspent_allotment),0) FROM v2_reservations WHERE state=0",
        ] {
            let mut statement = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).map_err(|e| e.to_string())?;
            let plan = statement.query_map([], |row| row.get::<_, String>(3)).map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
            println!("ROW_COST_PLAN {sql}: {plan:?}");
        }
        Ok(())
    })
}

fn publish_closure(account: &mut V2Account, rank: u64, count: usize) -> Result<(), String> {
    let mut objects = Vec::new();
    for i in 0..=count {
        let mut id = [0x60; 16];
        id[..8].copy_from_slice(&(if i == count { rank } else { 1u64 }).to_le_bytes());
        id[8..].copy_from_slice(&(i as u64).to_le_bytes());
        let kind = if i == count {
            ObjectType::Manifest
        } else {
            ObjectType::Chunk
        };
        objects.push((id, kind, object_wire(account.id, id, 0x51, kind)));
    }
    let claims: Vec<_> = objects
        .iter()
        .map(|(id, kind, wire)| claim_for(*id, *kind, wire))
        .collect();
    let pub_id = [rank as u8; 16];
    record(
        &format!("publish/{count}/{rank}/reserve"),
        &account.publish(&PublishRequest::Reserve {
            pub_id,
            bytes: claims.iter().map(|c| c.wire_len).sum(),
            expires_at: now_ms() + 600_000,
        })?,
    )?;
    for (batch, claims) in claims.chunks(256).enumerate() {
        let response = account.publish(&PublishRequest::ClaimBatch {
            batch_seq: batch as u64,
            pub_id,
            claims: claims.to_vec(),
        })?;
        record(&format!("publish/{count}/{rank}/claim/{batch}"), &response)?;
        let receipt: ClaimReceipt =
            serde_json::from_value(response.json()?["claim_receipt"].clone())
                .map_err(|e| e.to_string())?;
        for claim in claims {
            if rank > 1 && claim.object_id != objects[count].0 {
                continue;
            }
            let (_, _, wire) = objects
                .iter()
                .find(|(id, _, _)| id == &claim.object_id)
                .ok_or("missing fixture object")?;
            assert_response(
                &account.client.put_object(
                    &hex(&claim.object_id),
                    wire,
                    Some((&receipt, claims)),
                )?,
                200,
                "measured publication PUT",
            )?;
        }
    }
    let manifest_id = objects[count].0;
    let entry = [0x52; 16];
    let mut declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: entry,
            disposition: PublicationDisposition::Captured,
            object_count: count as u64,
        }],
        closure: claims[..count].to_vec(),
        support: objects[..count]
            .iter()
            .map(|(id, _, _)| PublicationSupport {
                entry_pseudonym: entry,
                object_id: *id,
            })
            .collect(),
    };
    declaration.normalize();
    record(
        &format!("publish/{count}/{rank}/begin"),
        &account.publish(
            &PublishRequest::head_cas_begin(
                &declaration,
                pub_id,
                account.pseudonym,
                rank,
                manifest_id,
                if rank == 1 {
                    None
                } else {
                    let mut parent = manifest_id;
                    parent[..8].copy_from_slice(&(rank - 1).to_le_bytes());
                    Some(parent)
                },
                [0x53; 32],
            )
            .map_err(str::to_owned)?,
        )?,
    )?;
    let mut cursor = 0;
    while cursor < declaration.len() as u64 {
        let records = declaration.page(cursor).map_err(str::to_owned)?;
        let len = records.len() as u64;
        record(
            &format!("publish/{count}/{rank}/page/{cursor}"),
            &account.publish(&PublishRequest::HeadCasPage {
                pub_id,
                cursor,
                records,
            })?,
        )?;
        cursor += len;
    }
    record(
        &format!("publish/{count}/{rank}/commit"),
        &account.publish(&PublishRequest::HeadCasCommit {
            pub_id,
            device: account.pseudonym,
            rank,
            manifest_id,
            head_hash: [0x53; 32],
        })?,
    )?;
    Ok(())
}

pub(crate) fn measure(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let flags = [
        harness.persist_dir().join("product-meters-enabled"),
        harness.persist_dir().join("account-state-enabled"),
    ];
    harness.with_worker_stopped(|_| {
        for flag in &flags {
            std::fs::write(flag, b"1").map_err(|e| e.to_string())?;
        }
        Ok(())
    })?;
    let result = (|| {
        for (marker, live, deleted) in [
            (0x41, 10_000, 20_000),
            (0x42, 30_000, 60_000),
            (0x43, 171_000, 396_000),
        ] {
            let account = V2Account::create(&harness, marker, 1_000_000_000)?;
            seed(&mut harness, &account, live, deleted)?;
            record(
                &format!("{live}/state/cold"),
                &account.client.state(account.id)?,
            )?;
            record(
                &format!("{live}/state/warm"),
                &account.client.state(account.id)?,
            )?;
            usage_request(
                &account,
                &format!("{live}/rearm"),
                serde_json::json!({"op":"atomicity_probe","mode":"alarm_cost"}),
            )?;
            let session = [marker; 16];
            let term = acquire(&account, session)?;
            let before = totals(&account)?;
            record(
                &format!("{live}/lease_renew"),
                &session_post(
                    &account,
                    serde_json::json!({"operation":"lease_renew","session_ref":session,"holder":account.pseudonym,"term":term,"expires_at":now_ms()+60_000}),
                )?,
            )?;
            total_delta(&account, &format!("{live}/lease_renew_roundtrip"), before)?;
            alarm(&account, session, true, false)?;
            let body = cas(&account, session, term, 1, vec![]);
            let before = totals(&account)?;
            record(
                &format!("{live}/token_cas"),
                &send_cas(&account, &body, false)?,
            )?;
            total_delta(&account, &format!("{live}/token_cas_roundtrip"), before)?;
            let before = totals(&account)?;
            alarm(&account, session, false, true)?;
            wait_settled(&account, session, 1)?;
            total_delta(
                &account,
                &format!("{live}/settle_and_readback_poll"),
                before,
            )?;
            usage_request(
                &account,
                &format!("{live}/hourly_usage"),
                serde_json::json!({"op":"drain","now":hour_of(now_ms())+HOUR_MS+1}),
            )?;
            let clock = (now_ms() + 8 * 86_400_000).to_string();
            let claim = account.client.post_v2_with_header(
                account.id,
                "reclamation",
                &serde_json::json!({"operation":"delete_claim","object_id":([0x31u8;16])}),
                V2Credential::WorkerToken,
                "x-engram-test-now-ms",
                &clock,
            )?;
            record(&format!("{live}/delete_claim"), &claim)?;
            let token = claim.json()?["delete_token"].clone();
            let executed = account.client.post_v2_with_header(
                account.id,
                "reclamation",
                &serde_json::json!({"operation":"delete_execute","token":token}),
                V2Credential::WorkerToken,
                "x-engram-test-now-ms",
                &clock,
            )?;
            record(&format!("{live}/delete_execute"), &executed)?;
        }
        for (marker, count) in [(0x44, 1), (0x45, 32), (0x46, 256)] {
            let mut account = V2Account::create(&harness, marker, 1_000_000_000)?;
            let before = totals(&account)?;
            publish_closure(&mut account, 1, count)?;
            wait_for(&account, "measured materialization", |account| {
                Ok(
                    account.client.state(account.id)?.json()?["object_states"]["Claimed"]
                        ["objects"]
                        .as_u64()
                        == Some(0),
                )
            })?;
            total_delta(
                &account,
                &format!("publish/{count}/fresh_including_materialize_and_poll"),
                before,
            )?;
            let before = totals(&account)?;
            publish_closure(&mut account, 2, count)?;
            wait_for(&account, "measured reuse materialization", |account| {
                Ok(
                    account.client.state(account.id)?.json()?["object_states"]["Claimed"]
                        ["objects"]
                        .as_u64()
                        == Some(0),
                )
            })?;
            total_delta(
                &account,
                &format!("publish/{count}/reuse_including_materialize_and_poll"),
                before,
            )?;
        }
        Ok(())
    })();
    let cleanup = harness.with_worker_stopped(|_| {
        for flag in &flags {
            std::fs::remove_file(flag).map_err(|e| e.to_string())?;
        }
        Ok(())
    });
    result.and(cleanup)
}
