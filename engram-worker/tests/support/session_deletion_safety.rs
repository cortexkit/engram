//! Real Durable Object regressions for protection of committed session heads.
use super::*;

#[path = "row_cost.rs"]
pub(super) mod row_cost;
use ed25519_dalek::Signer;
use engram_core::cloud::rows::{
    encode_index_chunk, encode_index_finalize, IndexChild, IndexChildKind, IndexLevel,
    IndexRegistration, SignedIndexDeclaration,
};
use engram_core::cloud::session_gateway::TokenCasRequest;
use engram_core::cloud::token::{AncestryHeader, TokenBlob, TokenBody, TokenHints, TOKEN_FMT};

fn session_post(
    account: &V2Account,
    body: serde_json::Value,
) -> Result<real_worker::HttpResponse, String> {
    account
        .client
        .post_v2(account.id, "session", &body, V2Credential::WorkerToken)
}

fn claim_upload(
    account: &V2Account,
    session: [u8; 16],
    id: [u8; 16],
    seq: u64,
) -> Result<(), String> {
    let wire = object_wire(account.id, id, id[0], ObjectType::Slab);
    let claim = claim_for(id, ObjectType::Slab, &wire);
    let response = session_post(
        account,
        session_claim_request(
            serde_json::json!({"operation":"session_claim_batch", "claim": {
                "object_id":id, "object_type":claim.object_type, "state":"Claimed", "wire_len":claim.wire_len, "wire_b3":claim.wire_b3,
                "upload_seq":0, "refcount":0, "unreferenced_since":null, "claim_expiry":now_ms()+600_000,
                "session_provenance":{"session_ref":session,"claim_seq":seq,"first_seq":seq,"last_seq":seq,"account_generation":1,"key_epoch":0}
            }}),
        ),
    )?;
    assert_response(&response, 200, "claim session object")?;
    let receipt: ClaimReceipt = serde_json::from_value(response.json()?["claim_receipt"].clone())
        .map_err(|e| e.to_string())?;
    assert_response(
        &account.client.put_object_with_domain(
            &hex(&id),
            &wire,
            Some((&receipt, &[claim])),
            Some("session"),
        )?,
        200,
        "upload session object",
    )
}

fn register(
    account: &V2Account,
    session: [u8; 16],
    index: [u8; 16],
    child: [u8; 16],
) -> Result<(), String> {
    let mut declaration = SignedIndexDeclaration {
        registration: IndexRegistration {
            index_id: index,
            declared_by: [0; 16],
            declared_at: 0,
            level: IndexLevel::Leaf,
            child_count: 1,
            set_digest: *blake3::hash(&child).as_bytes(),
            finalized: false,
        },
        signer_pubkey: account.device.verifying_key().to_bytes(),
        signature: [0; 64],
    };
    declaration.signature = account
        .device
        .sign(&declaration.signing_bytes(&account.id, &session))
        .to_bytes();
    let route = format!("session-index/{}/{}", hex(&session), hex(&index));
    for (op, bytes) in [
        ("declare", declaration.encode()),
        (
            "chunk",
            encode_index_chunk(&[IndexChild {
                child_id: child,
                kind: IndexChildKind::Slab,
            }])
            .map_err(|e| e.to_string())?,
        ),
        ("finalize", encode_index_finalize()),
    ] {
        assert_response(
            &account.client.post_v2_bytes(
                account.id,
                &format!("{route}/{op}"),
                bytes,
                V2Credential::WorkerToken,
            )?,
            200,
            "register session index",
        )?;
    }
    Ok(())
}

fn acquire(account: &V2Account, session: [u8; 16]) -> Result<u64, String> {
    let response = session_post(
        account,
        serde_json::json!({"operation":"lease_acquire","session_ref":session,"acquire_id":session,"holder":account.pseudonym,"expires_at":now_ms()+60_000,"force":false}),
    )?;
    assert_response(&response, 200, "acquire session lease")?;
    response.json()?["term"]
        .as_u64()
        .ok_or("lease term missing".into())
}

fn cas(
    account: &V2Account,
    session: [u8; 16],
    term: u64,
    seq: u64,
    union: Vec<[u8; 16]>,
) -> serde_json::Value {
    cas_marker(account, session, term, seq, union, session[0])
}

fn cas_marker(
    account: &V2Account,
    session: [u8; 16],
    term: u64,
    seq: u64,
    union: Vec<[u8; 16]>,
    marker: u8,
) -> serde_json::Value {
    let body = TokenBody {
        fmt: TOKEN_FMT,
        account_id: account.id,
        session_ref: session,
        term,
        account_generation: 1,
        holder: account.pseudonym,
        token_seq: seq,
        predecessor_token_hash: [0; 32],
        control_head: account.control_head,
        lineage_id: session,
        last_seq: 0,
        fence_epoch: term,
        folded_commit: None,
        tails: vec![],
        hints: TokenHints {
            segment_id: [0; 16],
            end_offset: 0,
            end_hash: [0; 32],
        },
    };
    let mut id = session;
    id[0] = marker;
    id[8..].copy_from_slice(&seq.to_le_bytes());
    let blob = TokenBlob::seal(
        id,
        &[8; 32],
        &ObjectContext {
            account_id: account.id,
            keyset_id: [3; 16],
            object_id: id,
            object_type: ObjectType::Token,
            key_epoch: 0,
            encoding: Encoding::Raw,
        },
        &[9; 24],
        &body.sign(&account.device).unwrap(),
    )
    .unwrap();
    let header = AncestryHeader::sign(
        body.header_body_with_predecessor_hash([0; 32]).unwrap(),
        blob.wire_b3(),
        None,
        &account.device,
    )
    .unwrap();
    let hash = blob.wire_b3();
    let header_hash = header.hash().unwrap();
    let payload = TokenCasRequest {
        expected_term: term,
        expected_blob_b3: [0; 32],
        new_blob: blob,
        ancestry_header: header,
        fold_marker: None,
        protected_union: union,
    }
    .encode()
    .unwrap();
    serde_json::json!({"operation":"token_head_cas","session_ref":session,"object_id":id,"holder":account.pseudonym,"term":term,
        "expected_seq":if seq == 1 {None} else {Some(seq-1)},"seq":seq,"blob_b3":hash,"header_hash":header_hash,"outbox_payload":payload})
}

fn send_cas(
    account: &V2Account,
    body: &serde_json::Value,
    crash: bool,
) -> Result<real_worker::HttpResponse, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let response = if crash {
            account.client.post_v2_with_header(
                account.id,
                "session",
                body,
                V2Credential::WorkerToken,
                "x-engram-test-session-crash-before-arm",
                "yes",
            )?
        } else {
            account
                .client
                .post_v2(account.id, "session", body, V2Credential::WorkerToken)?
        };
        if response.status != 429 || std::time::Instant::now() >= deadline {
            return Ok(response);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn alarm(
    account: &V2Account,
    session: [u8; 16],
    arm: bool,
    run: bool,
) -> Result<serde_json::Value, String> {
    test_usage(
        account,
        serde_json::json!({"op":"session_alarm","session":hex(&session),"arm":arm,"run":run}),
    )
}

fn wait_settled(account: &V2Account, session: [u8; 16], seq: u64) -> Result<(), String> {
    wait_for(account, "session outbox settlement", |account| {
        let response = session_post(
            account,
            serde_json::json!({"operation":"lease_read","session_ref":session}),
        )?;
        assert_response(&response, 200, "read session settlement")?;
        Ok(response.json()?["lastSettledTokenSeq"]
            .as_u64()
            .is_some_and(|n| n >= seq))
    })
}

pub(super) fn cancel_unforwarded(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x3b, 1_000_000)?;
    let session = [0x3b; 16];
    let x = [0x68; 16];
    let y = [0x69; 16];
    claim_upload(&account, session, x, 1)?;
    claim_upload(&account, session, y, 2)?;
    alarm(&account, session, true, false)?;
    let term = acquire(&account, session)?;
    let lost = cas_marker(&account, session, term, 1, vec![x], 1);
    let response = account.client.post_v2_with_header(
        account.id,
        "session",
        &lost,
        V2Credential::WorkerToken,
        "x-engram-test-session-crash-before-forward",
        "yes",
    )?;
    assert_refusal(
        &response,
        503,
        "session_crash_before_forward",
        "crash after provisional before forward",
    )?;
    harness.restart()?;
    assert_equal(
        harness.account_rows(account.id, "SELECT count(*) FROM v2_session_hold_roots")?[0][0]
            .as_deref(),
        Some("1"),
        "unforwarded candidate stays protected across restart",
    )?;
    let fresh = cas_marker(&account, session, term, 1, vec![x, y], 2);
    let response = account.client.post_v2_with_header(
        account.id,
        "session",
        &fresh,
        V2Credential::WorkerToken,
        "x-engram-test-session-head-unavailable",
        "yes",
    )?;
    assert_refusal(
        &response,
        503,
        "session_hold_head_unresolved",
        "failed cancellation retains provisional",
    )?;
    assert_response(
        &send_cas(&account, &fresh, false)?,
        200,
        "different candidate must cancel the unforwarded provisional and converge",
    )?;
    assert_refusal(
        &send_cas(&account, &lost, false)?,
        409,
        "token_head_mismatch",
        "client resubmission cannot replace an occupied head",
    )?;
    harness.age_account_clock(account.id, 24 * 60 * 60 * 1000)?;
    test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    for id in [x, y] {
        assert!(account.r2_object(&id)?.is_some());
    }
    alarm(&account, session, false, true)?;
    wait_settled(&account, session, 1)
}

pub(super) fn crash_replay(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xe5, 1_000_000)?;
    let session = [0xe5; 16];
    let tail = [0x11; 16];
    claim_upload(&account, session, tail, 1)?;
    let term = acquire(&account, session)?;
    let request = cas(&account, session, term, 1, vec![tail]);
    assert_refusal(
        &send_cas(&account, &request, true)?,
        503,
        "session_crash_before_arm",
        "simulate commit before alarm crash",
    )?;
    assert_equal(
        alarm(&account, session, false, false)?["alarm"].clone(),
        serde_json::Value::Null,
        "committed outbox has no wake after crash",
    )?;
    harness.restart()?;
    assert_response(
        &send_cas(&account, &request, false)?,
        200,
        "identical CAS replay",
    )?;
    wait_settled(&account, session, 1)
        .map_err(|e| format!("identical replay must repair the missing delivery wake: {e}"))?;
    assert!(account.r2_object(&tail)?.is_some());
    Ok(())
}

fn attest(account: &V2Account, session: [u8; 16], roots: Vec<[u8; 16]>) -> Result<(), String> {
    assert_response(
        &session_post(
            account,
            serde_json::json!({"operation":"session_roots_attest", "token_seq":0,"session_ref":session,"device":account.pseudonym,"roots":roots}),
        )?,
        200,
        "replace session roots",
    )
}

pub(super) fn reused_live_index(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xe9, 1_000_000)?;
    let session = [0xe9; 16];
    let index = [0x21; 16];
    let child = [0x22; 16];
    let other = [0x23; 16];
    for (n, id) in [index, child, other].into_iter().enumerate() {
        claim_upload(&account, session, id, n as u64 + 1)?;
    }
    register(&account, session, index, child)?;
    attest(&account, session, vec![index])?;
    attest(&account, session, vec![other])?;
    let term = acquire(&account, session)?;
    assert_response(
        &send_cas(
            &account,
            &cas(&account, session, term, 1, vec![index]),
            false,
        )?,
        200,
        "CAS reusing released Live index",
    )?;
    wait_settled(&account, session, 1)?;
    let roots = harness.account_rows(
        account.id,
        &format!(
            "SELECT count(*) FROM v2_session_roots WHERE object_id=x'{}'",
            hex(&index)
        ),
    )?;
    assert_equal(
        roots[0][0].as_deref(),
        Some("1"),
        "already Live union index must be rooted after outbox acknowledgement",
    )?;
    assert!(account.r2_object(&child)?.is_some());
    Ok(())
}

pub(super) fn delayed_settlement(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xea, 1_000_000)?;
    let session = [0xea; 16];
    let index = [0x31; 16];
    let child = [0x32; 16];
    claim_upload(&account, session, index, 1)?;
    claim_upload(&account, session, child, 2)?;
    register(&account, session, index, child)?;
    alarm(&account, session, true, false)?;
    let term = acquire(&account, session)?;
    assert_response(
        &send_cas(
            &account,
            &cas(&account, session, term, 1, vec![index]),
            false,
        )?,
        200,
        "head accepted before settlement",
    )?;
    // Move every account-side time beyond both claim expiry and the upload
    // edge window while leaving the session's delivery alarm parked.
    harness.age_account_clock(account.id, 24 * 60 * 60 * 1000)?;
    test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    let states = harness.account_rows(
        account.id,
        &format!(
            "SELECT state FROM v2_objects WHERE object_id IN (x'{}',x'{}') ORDER BY object_id",
            hex(&index),
            hex(&child)
        ),
    )?;
    assert_equal(
        states,
        vec![vec![Some("0".into())], vec![Some("0".into())]],
        "head hold must preserve expired union claims and index children",
    )?;
    assert!(account.r2_object(&index)?.is_some());
    assert!(account.r2_object(&child)?.is_some());
    alarm(&account, session, false, true)?;
    wait_settled(&account, session, 1)?;
    let roots = harness.account_rows(account.id, "SELECT count(*) FROM v2_session_roots")?;
    assert_equal(
        roots[0][0].as_deref(),
        Some("1"),
        "late settlement establishes roots",
    )?;
    assert!(account.r2_object(&child)?.is_some());
    Ok(())
}

pub(super) fn lost_forward(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xeb, 1_000_000)?;
    let session = [0xeb; 16];
    let old = [0x41; 16];
    let new = [0x42; 16];
    let next = [0x43; 16];
    for (n, id) in [old, new, next].into_iter().enumerate() {
        claim_upload(&account, session, id, n as u64 + 1)?;
    }
    alarm(&account, session, true, false)?;
    let term = acquire(&account, session)?;
    assert_response(
        &send_cas(&account, &cas(&account, session, term, 1, vec![old]), false)?,
        200,
        "first head",
    )?;
    assert_refusal(
        &send_cas(&account, &cas(&account, session, term, 2, vec![new]), true)?,
        503,
        "session_crash_before_arm",
        "lost reply after session commits second head",
    )?;
    let rows = harness.account_rows(account.id, "SELECT count(*) FROM v2_session_hold_roots")?;
    assert_equal(
        rows[0][0].as_deref(),
        Some("2"),
        "uncertain forward must keep both committed and provisional heads",
    )?;
    let third = cas(&account, session, term, 3, vec![next]);
    let response = account.client.post_v2_with_header(
        account.id,
        "session",
        &third,
        V2Credential::WorkerToken,
        "x-engram-test-session-head-unavailable",
        "yes",
    )?;
    assert_refusal(
        &response,
        503,
        "session_hold_head_unresolved",
        "unavailable head read keeps both sets",
    )?;
    let rows = harness.account_rows(account.id, "SELECT count(*) FROM v2_session_hold_roots")?;
    assert_equal(
        rows[0][0].as_deref(),
        Some("2"),
        "failed head read must keep both hold sets",
    )?;
    for id in [old, new] {
        assert!(account.r2_object(&id)?.is_some());
    }
    assert_response(
        &send_cas(&account, &third, false)?,
        200,
        "different candidate resolves lost forward by reading committed head",
    )?;
    let rows = harness.account_rows(
        account.id,
        &format!(
            "SELECT count(*) FROM v2_session_hold_roots WHERE object_id=x'{}'",
            hex(&next)
        ),
    )?;
    assert_equal(
        rows[0][0].as_deref(),
        Some("1"),
        "successful supersession replaces the pending holds",
    )?;
    alarm(&account, session, false, true)?;
    wait_settled(&account, session, 3)?;
    Ok(())
}

/// One object's `(state, session_claim_fate, delete rows)` as stored.
fn reclamation_row(
    harness: &mut WorkerHarness,
    account: &V2Account,
    id: [u8; 16],
) -> Result<Vec<Option<String>>, String> {
    let rows = harness.account_rows(
        account.id,
        &format!(
            "SELECT o.state,o.session_claim_fate,(SELECT COUNT(*) FROM v2_deletes d WHERE d.object_id=o.object_id) FROM v2_objects o WHERE o.object_id=x'{}'",
            hex(&id)
        ),
    )?;
    rows.into_iter()
        .next()
        .ok_or_else(|| format!("object {} has no row", hex(&id)))
}

/// A holder commits head 1 naming an uploaded, still claimed tail, then head
/// 2 that drops it, while head 1's settlement is still queued in the session
/// object's outbox. Head 2's promotion replaces
/// head 1's settlement hold, so nothing holds the tail any more, and once its
/// claim expires the account alarm's sweep makes it `DeletePending`. A reader
/// that fetched head 1 just before head 2 committed may still fetch the tail,
/// so it waits out the full grace like settled data, while a claim no head
/// ever named lapses beside it and is deleted at once. Head 1's late delivery
/// is refused as superseded and settles nothing; head 2's settles its own
/// tail. A full grace later the dropped tail is deleted too.
pub(super) fn superseded_head_claim(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x3f, 1_000_000)?;
    let session = [0x3f; 16];
    let dropped = [0x6a; 16];
    let current = [0x6b; 16];
    let unnamed = [0x6c; 16];
    for (n, id) in [dropped, current, unnamed].into_iter().enumerate() {
        claim_upload(&account, session, id, n as u64 + 1)?;
    }
    let charged = account.used_bytes()?;
    // Park the session object's delivery alarm so head 1's settlement stays
    // queued until head 2 has replaced its hold.
    alarm(&account, session, true, false)?;
    let term = acquire(&account, session)?;
    assert_response(
        &send_cas(
            &account,
            &cas(&account, session, term, 1, vec![dropped]),
            false,
        )?,
        200,
        "head 1 names the tail",
    )?;
    assert_response(
        &send_cas(
            &account,
            &cas(&account, session, term, 2, vec![current]),
            false,
        )?,
        200,
        "head 2 drops the tail",
    )?;
    let row = |cells: [&str; 3]| cells.map(|cell| Some(cell.to_owned())).to_vec();
    assert_equal(
        reclamation_row(&mut harness, &account, dropped)?,
        row(["0", "1", "0"]),
        "the tail only the superseded head named is Claimed with a head-named record",
    )?;

    // Past the ten-minute claims and the edge upload window behind them, but
    // nowhere near the seven-day grace.
    harness.age_account_clock(account.id, 20 * 60 * 1000)?;
    test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    wait_for(&account, "the never-named claim to leave R2", |account| {
        Ok(account.r2_object(&unnamed)?.is_none())
    })?;
    wait_for(
        &account,
        "the never-named claim's delete to be confirmed",
        |account| Ok(account.used_bytes()? < charged),
    )?;
    let after_unnamed = account.used_bytes()?;
    assert_equal(
        reclamation_row(&mut harness, &account, unnamed)?,
        row(["4", "2", "0"]),
        "the claim no head named was abandoned and deleted without grace",
    )?;
    assert_equal(
        reclamation_row(&mut harness, &account, dropped)?,
        row(["2", "1", "0"]),
        "the superseded head's tail is DeletePending, unclaimed, inside its grace",
    )?;
    assert!(
        account.r2_object(&dropped)?.is_some(),
        "a reader of the superseded head can still fetch its tail"
    );
    assert_equal(
        reclamation_row(&mut harness, &account, current)?,
        row(["0", "0", "0"]),
        "the current head's tail stays held",
    )?;

    alarm(&account, session, false, true)?;
    wait_settled(&account, session, 2)?;
    assert_equal(
        reclamation_row(&mut harness, &account, current)?[0].clone(),
        Some("1".to_owned()),
        "head 2's delivery settles its tail",
    )?;
    assert_equal(
        reclamation_row(&mut harness, &account, dropped)?,
        row(["2", "1", "0"]),
        "head 1's superseded delivery settles nothing",
    )?;

    harness.age_account_clock(
        account.id,
        engram_core::cloud::reclamation::RECLAMATION_GRACE_MS,
    )?;
    test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    wait_for(
        &account,
        "the dropped tail to leave R2 after its grace",
        |account| Ok(account.r2_object(&dropped)?.is_none()),
    )?;
    wait_for(
        &account,
        "the dropped tail's delete to be confirmed",
        |account| Ok(account.used_bytes()? < after_unnamed),
    )?;
    assert_equal(
        reclamation_row(&mut harness, &account, dropped)?[0].clone(),
        Some("4".to_owned()),
        "after a full grace the dropped tail is deleted",
    )
}

pub(super) fn batch_floor_fresh(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x3a, 1_000_000)?;
    let session = [0x3a; 16];
    let root = [0x66; 16];
    claim_upload(&account, session, root, 1)?;
    alarm(&account, session, true, false)?;
    let term = acquire(&account, session)?;
    assert_response(
        &send_cas(
            &account,
            &cas(&account, session, term, 1, vec![root]),
            false,
        )?,
        200,
        "first head",
    )?;
    let rejected = cas_marker(&account, session, term, 2, vec![root], 1);
    let response =
        account
            .client
            .post_v2(account.id, "session", &rejected, V2Credential::WorkerToken)?;
    assert_refusal(
        &response,
        429,
        "batch_floor",
        "second checkpoint inside spacing floor",
    )?;
    let fresh = cas_marker(&account, session, term, 2, vec![root], 2);
    assert_response(
        &send_cas(&account, &fresh, false)?,
        200,
        "fresh same-sequence token must converge after definite refusal",
    )?;
    let holds = harness.account_rows(account.id, "SELECT count(*) FROM v2_session_hold_roots")?;
    assert_equal(
        holds[0][0].as_deref(),
        Some("1"),
        "current head remains protected",
    )?;
    assert!(account.r2_object(&root)?.is_some());
    alarm(&account, session, false, true)?;
    wait_settled(&account, session, 2)
}

pub(super) fn returning_holder(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let (mut account, other_id) = two_device_account(harness, 0x37)?;
    let mut harness = harness.lock()?;
    let session = [0x37; 16];
    let root = [0x67; 16];
    claim_upload(&account, session, root, 1)?;
    alarm(&account, session, true, false)?;
    let first_device = account.device.clone();
    let first_holder = account.pseudonym;
    let term = acquire(&account, session)?;
    assert_response(
        &send_cas(
            &account,
            &cas(&account, session, term, 1, vec![root]),
            false,
        )?,
        200,
        "holder A first head",
    )?;
    assert_refusal(
        &send_cas(&account, &cas(&account, session, term, 2, vec![root]), true)?,
        503,
        "session_crash_before_arm",
        "holder A committed uncertain second head",
    )?;
    assert_response(
        &session_post(
            &account,
            serde_json::json!({"operation":"lease_release","session_ref":session,"holder":first_holder,"term":term}),
        )?,
        200,
        "release A lease only",
    )?;
    account.device = SigningKey::from_bytes(&[0xC1; 32]);
    account.pseudonym = other_id;
    account
        .client
        .mint_worker_token(account.id, &account.device, account.control_head, 1)?;
    let response = session_post(
        &account,
        serde_json::json!({"operation":"lease_acquire","session_ref":session,"acquire_id":([11;16]),"holder":other_id,"expires_at":now_ms()+60_000,"force":false}),
    )?;
    assert_response(&response, 200, "holder B takeover")?;
    let term = response.json()?["term"].as_u64().ok_or("B term missing")?;
    assert_response(
        &send_cas(
            &account,
            &cas(&account, session, term, 3, vec![root]),
            false,
        )?,
        200,
        "holder B superseding head",
    )?;
    assert!(account.r2_object(&root)?.is_some());
    assert_response(
        &session_post(
            &account,
            serde_json::json!({"operation":"lease_release","session_ref":session,"holder":other_id,"term":term}),
        )?,
        200,
        "release B lease",
    )?;
    account.device = first_device;
    account.pseudonym = first_holder;
    account
        .client
        .mint_worker_token(account.id, &account.device, account.control_head, 1)?;
    let response = session_post(
        &account,
        serde_json::json!({"operation":"lease_acquire","session_ref":session,"acquire_id":([12;16]),"holder":first_holder,"expires_at":now_ms()+60_000,"force":false}),
    )?;
    assert_response(&response, 200, "returning holder A")?;
    let term = response.json()?["term"].as_u64().ok_or("A term missing")?;
    assert_response(
        &send_cas(
            &account,
            &cas(&account, session, term, 4, vec![root]),
            false,
        )?,
        200,
        "returning holder must resolve another holder's later sequence",
    )?;
    let rows = harness.account_rows(
        account.id,
        &format!(
            "SELECT count(*) FROM v2_session_hold_roots WHERE holder=x'{}'",
            hex(&first_holder)
        ),
    )?;
    assert_equal(
        rows[0][0].as_deref(),
        Some("1"),
        "returning holder protects the current head",
    )?;
    assert!(account.r2_object(&root)?.is_some());
    alarm(&account, session, false, true)?;
    wait_settled(&account, session, 4)
}

pub(super) fn purge_session_cohort(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x3c, 1_000_000)?;
    let session = [0x3c; 16];
    let late = [0x3d; 16];
    let root = [0x6a; 16];
    claim_upload(&account, session, root, 1)?;
    alarm(&account, session, true, false)?;
    let term = acquire(&account, session)?;
    assert_refusal(
        &send_cas(&account, &cas(&account, session, term, 1, vec![root]), true)?,
        503,
        "session_crash_before_arm",
        "leave an abandoned provisional hold",
    )?;
    assert_equal(
        harness.account_rows(account.id, "SELECT count(*) FROM v2_session_hold_roots")?[0][0]
            .as_deref(),
        Some("1"),
        "purge fixture must contain a hold",
    )?;
    let empty = test_usage(
        &account,
        serde_json::json!({"op":"seed_purge_session","session":late,"read":true}),
    )?;
    assert_equal(
        empty["term"].clone(),
        serde_json::Value::Null,
        "late session starts without a lease",
    )?;
    let before = harness.session_row_residue(account.id, late)?;
    assert!(
        before.iter().any(|(name, _)| name == "v2_session_facts"),
        "late session facts table must be remembered before purge"
    );
    assert_response(
        &account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?,
        200,
        "request session purge",
    )?;
    test_usage(
        &account,
        serde_json::json!({"op":"purge_pause","stage":"purge_sessions","armed":true}),
    )?;
    let mut client = harness.client_for_account(account.id)?;
    client.mint_worker_token(account.id, &account.device, account.control_head, 1)?;
    let id = account.id;
    let request =
        std::thread::spawn(move || client.delete_v2(id, "purge", V2Credential::WorkerToken));
    wait_for(&account, "session purge snapshot", |account| {
        Ok(test_usage(
            account,
            serde_json::json!({"op":"purge_pause","stage":"purge_sessions"}),
        )?["entered"]
            == true)
    })?;
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &account.device,
        engram_core::control::RecordBody::Genesis {
            account_id: account.id,
            keyset_id: [1; 16],
            device_pseudonym: account.pseudonym,
            recovery_authority_pubkey: account.device.verifying_key().to_bytes(),
            bmk_commitment: [2; 32],
            wrapper_locator: [3; 32],
            ts: 1,
        },
    );
    let response = account.client.post_v2(account.id,"lifecycle",&serde_json::json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1_000_000,"control_head":engram_core::control::record_hash(&record),"control_record":engram_core::control::record_to_bytes(&record),"device":account.pseudonym}),V2Credential::AccountJwt)?;
    assert_refusal(
        &response,
        409,
        "purge_followup_pending",
        "genesis during session purge must see the followup fence",
    )?;
    let seeded = test_usage(
        &account,
        serde_json::json!({"op":"seed_purge_session","session":late}),
    )?;
    assert_equal(
        seeded["term"].as_u64(),
        Some(1),
        "late admitted session must exist",
    )?;
    test_usage(
        &account,
        serde_json::json!({"op":"purge_pause","stage":"purge_sessions","armed":false}),
    )?;
    let response = request.join().map_err(|_| "purge thread panicked")??;
    assert_response(&response, 200, "purge session cohorts")?;
    let mut complete = response.json()?["complete"] == true;
    for _ in 0..64 {
        if complete {
            break;
        }
        let response = account
            .client
            .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
        assert_response(&response, 200, "finish bounded wipe")?;
        complete = response.json()?["complete"] == true;
    }
    assert!(complete, "purge must finish its bounded wipe");
    let session_residue = harness.session_row_residue(account.id, late)?;
    assert!(
        session_residue.iter().all(|(_, count)| *count == 0),
        "purge must requery and erase the late session cohort: {session_residue:?}"
    );
    let residue = harness
        .v2_row_residue(account.id)?
        .ok_or("purge residue reader must retain the account database")?;
    assert!(
        residue.iter().all(|(_, count)| *count == 0),
        "purge must wipe holds and every account row family: {residue:?}"
    );
    Ok(())
}

pub(super) fn hold_purge_fence(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    for (marker, stage) in [
        (0x38, "session_hold_prepare"),
        (0x39, "session_hold_promote"),
    ] {
        let account = V2Account::create(&harness, marker, 1_000_000)?;
        let session = [marker; 16];
        let root = [marker + 1; 16];
        claim_upload(&account, session, root, 1)?;
        alarm(&account, session, true, false)?;
        let term = acquire(&account, session)?;
        test_usage(
            &account,
            serde_json::json!({"op":"purge_pause","stage":stage,"armed":true}),
        )?;
        let mut client = harness.client_for_account(account.id)?;
        client.mint_worker_token(account.id, &account.device, account.control_head, 1)?;
        let id = account.id;
        let body = cas(&account, session, term, 1, vec![root]);
        let request = std::thread::spawn(move || {
            client.post_v2(id, "session", &body, V2Credential::WorkerToken)
        });
        wait_for(&account, "session ownership pause", |account| {
            Ok(test_usage(
                account,
                serde_json::json!({"op":"purge_pause","stage":stage}),
            )?["entered"]
                == true)
        })?;
        test_usage(
            &account,
            serde_json::json!({"op":"session_hold_fence","enabled":true}),
        )?;
        test_usage(
            &account,
            serde_json::json!({"op":"purge_pause","stage":stage,"armed":false}),
        )?;
        let response = request
            .join()
            .map_err(|_| "session CAS thread panicked")??;
        assert_refusal(
            &response,
            409,
            "purge_followup_pending",
            "hold ownership commit must recheck persisted purge fence",
        )?;
        test_usage(
            &account,
            serde_json::json!({"op":"session_hold_fence","enabled":false}),
        )?;
        if stage == "session_hold_prepare" {
            let tables = harness.account_rows(account.id,"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='v2_session_hold_sets'")?;
            assert_equal(
                tables[0][0].as_deref(),
                Some("0"),
                "purge fence must prevent hold preparation, not merely reject promotion",
            )?;
            let status = session_post(
                &account,
                serde_json::json!({"operation":"lease_read","session_ref":session}),
            )?
            .json()?;
            assert!(
                status["currentObjectId"].is_null(),
                "a fenced prepare must not forward CAS"
            );
        }
        if stage == "session_hold_promote" {
            let rows =
                harness.account_rows(account.id, "SELECT value FROM v2_session_hold_sets")?;
            let value: serde_json::Value =
                serde_json::from_str(rows[0][0].as_deref().ok_or("hold missing")?)
                    .map_err(|e| e.to_string())?;
            assert!(
                value["committed"].is_null(),
                "purge fence must prevent promotion"
            );
            assert!(
                !value["provisional"].is_null(),
                "accepted head retains provisional protection"
            );
            alarm(&account, session, false, true)?;
            wait_settled(&account, session, 1)?;
        }
    }
    Ok(())
}

/// The account object holds a forward to a session store until the store
/// replies. Forwards to different sessions may be in flight together, but a
/// second token CAS for one session waits for the first one's reply.
pub(super) fn forward_locks(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x46, 1_000_000)?;
    let paused = [0x46; 16];
    let other = [0x47; 16];
    let serial = [0x49; 16];
    let mut setup = BTreeMap::new();
    for session in [paused, other, serial] {
        let mut root = session;
        root[15] = 0xA0;
        claim_upload(&account, session, root, 1)?;
        alarm(&account, session, true, false)?;
        setup.insert(
            session,
            cas(
                &account,
                session,
                acquire(&account, session)?,
                1,
                vec![root],
            ),
        );
    }
    let spawn = |body: serde_json::Value| {
        let mut client = harness.client_for_account(account.id)?;
        client.mint_worker_token(account.id, &account.device, account.control_head, 1)?;
        let id = account.id;
        Ok::<_, String>(std::thread::spawn(move || {
            client.post_v2(id, "session", &body, V2Credential::WorkerToken)
        }))
    };
    let pause = |session: [u8; 16], armed: bool| {
        test_usage(
            &account,
            serde_json::json!({"op":"session_forward_pause","session":session,"armed":armed}),
        )
    };
    let entrants = || {
        Ok::<_, String>(
            test_usage(&account, serde_json::json!({"op":"session_forward_pause"}))?["entrants"]
                .as_u64(),
        )
    };
    let finish = |thread: std::thread::JoinHandle<Result<real_worker::HttpResponse, String>>| {
        thread
            .join()
            .map_err(|_| "session CAS thread panicked".to_string())?
    };

    // One session's forward is held before it reaches its store. Another
    // session's CAS still completes meanwhile.
    pause(paused, true)?;
    let held = spawn(setup[&paused].clone())?;
    wait_for(&account, "paused session forward", |_| {
        Ok(entrants()? == Some(1))
    })?;
    let concurrent = spawn(setup[&other].clone())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !concurrent.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let overlapped = concurrent.is_finished();
    pause(paused, false)?;
    let held = finish(held)?;
    let concurrent = finish(concurrent)?;
    assert!(
        overlapped,
        "another session's token CAS waited for a paused forward"
    );
    assert_response(&concurrent, 200, "CAS for another session")?;
    assert_response(&held, 200, "released CAS")?;

    // Two identical CAS requests for one session: while the first is held
    // inside its session's lock, the second must not reach the forward. The
    // window is an observation bound only; without the lock the second
    // request reaches the pause within milliseconds.
    pause(serial, true)?;
    let first = spawn(setup[&serial].clone())?;
    wait_for(&account, "paused session forward", |_| {
        Ok(entrants()? == Some(1))
    })?;
    let second = spawn(setup[&serial].clone())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let mut observed = Some(1);
    while observed == Some(1) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
        observed = entrants()?;
    }
    let second_finished_early = second.is_finished();
    pause(serial, false)?;
    let first = finish(first)?;
    let second = finish(second)?;
    assert_eq!(
        observed,
        Some(1),
        "a second forward for the same session overlapped the first"
    );
    assert!(
        !second_finished_early,
        "a second CAS for the same session finished while the first was held"
    );
    assert_response(&first, 200, "first CAS for one session")?;
    assert_response(&second, 200, "identical replay after the first CAS")
}

/// Purge waits for every forward already past the purge gate. Two sessions'
/// token CAS forwards are held after passing the gate, a replay of one waits
/// for that session's lock, and purge then waits at the gate. Once the held
/// forwards are released, every request and the purge must finish: purge
/// never waits for a session lock, and a forward holding the gate never waits
/// for purge.
pub(super) fn purge_with_forwards_in_flight(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x9a, 1_000_000)?;
    let sessions = [[0x9a; 16], [0x9b; 16]];
    let mut bodies = Vec::new();
    for session in sessions {
        let mut root = session;
        root[15] = 0xA0;
        claim_upload(&account, session, root, 1)?;
        alarm(&account, session, true, false)?;
        bodies.push(cas(
            &account,
            session,
            acquire(&account, session)?,
            1,
            vec![root],
        ));
    }
    type Request = std::thread::JoinHandle<Result<real_worker::HttpResponse, String>>;
    // Runs `run` on its own thread with its own client, so it can wait inside
    // the Worker while this thread goes on.
    fn spawn(
        harness: &WorkerHarness,
        account: &V2Account,
        run: impl FnOnce(real_worker::WorkerClient) -> Result<real_worker::HttpResponse, String>
            + Send
            + 'static,
    ) -> Result<Request, String> {
        let mut client = harness.client_for_account(account.id)?;
        client.mint_worker_token(account.id, &account.device, account.control_head, 1)?;
        Ok(std::thread::spawn(move || run(client)))
    }
    fn post(
        harness: &WorkerHarness,
        account: &V2Account,
        body: serde_json::Value,
    ) -> Result<Request, String> {
        let id = account.id;
        spawn(harness, account, move |client| {
            client.post_v2(id, "session", &body, V2Credential::WorkerToken)
        })
    }
    fn state(account: &V2Account) -> Result<serde_json::Value, String> {
        test_usage(account, serde_json::json!({"op":"session_forward_state"}))
    }

    test_usage(
        &account,
        serde_json::json!({"op":"session_forward_pause","sessions":sessions,"armed":true}),
    )?;
    let held = [
        post(&harness, &account, bodies[0].clone())?,
        post(&harness, &account, bodies[1].clone())?,
    ];
    wait_for(
        &account,
        "both forwards held past the purge gate",
        |account| {
            Ok(
                test_usage(account, serde_json::json!({"op":"session_forward_pause"}))?["entrants"]
                    == 2,
            )
        },
    )?;
    // Waits for the first session's lock, which a held forward owns.
    let replay = post(&harness, &account, bodies[0].clone())?;
    assert_response(
        &account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?,
        200,
        "request purge with forwards in flight",
    )?;
    let id = account.id;
    let purge = spawn(&harness, &account, move |client| {
        client.delete_v2(id, "purge", V2Credential::WorkerToken)
    })?;
    wait_for(&account, "purge waiting at the gate", |account| {
        let state = state(account)?;
        Ok(state["purge_holds_gate"] == true && state["in_flight"] == 2)
    })?;
    test_usage(
        &account,
        serde_json::json!({"op":"session_forward_pause","armed":false}),
    )?;
    // Every request either answers or fails at the client's own timeout, so
    // these joins return. A request that could not finish shows up as a
    // transport error, which is reported as the deadlock it would be.
    let join = |name: &str, thread: Request| {
        thread
            .join()
            .map_err(|_| format!("{name} thread panicked"))?
            .map_err(|error| {
                format!("purge and the forwards it waits for did not all finish: {name}: {error}")
            })
    };
    let held = held.map(|thread| join("held forward", thread));
    let replay = join("replay waiting for its session lock", replay);
    let purged = join("purge", purge)?;
    for response in held {
        // The session object accepted the forward, which was admitted before
        // the purge; recording the reply is refused by the purge fence.
        assert_refusal(
            &response?,
            409,
            "purge_followup_pending",
            "a forward released during purge finishes against the fence",
        )?;
    }
    // The replay takes its session's lock only after a held forward lets go,
    // and nothing orders that against the purge: if the purge is still
    // wiping rows the replay meets the purging register (`purge_in_progress`);
    // if the wipe already finished it meets the follow-up fence
    // (`purge_followup_pending`). Both refuse the update without writing
    // anything, which is the property under test.
    let replay = replay?;
    if assert_refusal(
        &replay,
        409,
        "purge_followup_pending",
        "a CAS that waited for its session's lock finishes against the fence",
    )
    .is_err()
    {
        assert_refusal(
            &replay,
            409,
            "purge_in_progress",
            "a CAS that waited for its session's lock is refused by the purge",
        )?;
    }
    assert_response(&purged, 200, "purge after the forwards it waited for")?;
    let mut complete = purged.json()?["complete"] == true;
    for _ in 0..64 {
        if complete {
            break;
        }
        let response = account
            .client
            .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
        assert_response(&response, 200, "finish bounded wipe")?;
        complete = response.json()?["complete"] == true;
    }
    assert!(complete, "purge must finish its bounded wipe");
    let state = state(&account)?;
    assert_equal(
        state["in_flight"].as_u64(),
        Some(0),
        "no forward left running",
    )?;
    assert_equal(
        state["purge_holds_gate"].as_bool(),
        Some(false),
        "purge released the gate",
    )?;
    assert_equal(
        state["locked_sessions"].as_u64(),
        Some(0),
        "no session lock left behind",
    )
}

/// A lease request and an index registration admitted before a purge, still
/// waiting at the purge gate while the account is purged and created again
/// under the same id, must not reach the new account's session store.
pub(super) fn admitted_forwards_across_purge(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x9c, 1_000_000)?;
    let leased = [0x9c; 16];
    let indexed = [0x9d; 16];
    let index = [0x9e; 16];
    let mut declaration = SignedIndexDeclaration {
        registration: IndexRegistration {
            index_id: index,
            declared_by: [0; 16],
            declared_at: 0,
            level: IndexLevel::Leaf,
            child_count: 1,
            set_digest: *blake3::hash(&[0x9f; 16]).as_bytes(),
            finalized: false,
        },
        signer_pubkey: account.device.verifying_key().to_bytes(),
        signature: [0; 64],
    };
    declaration.signature = account
        .device
        .sign(&declaration.signing_bytes(&account.id, &indexed))
        .to_bytes();
    test_usage(
        &account,
        serde_json::json!({"op":"session_forward_pause","stage":"admitted","sessions":[leased, indexed],"armed":true}),
    )?;
    let id = account.id;
    let mut client = harness.client_for_account(id)?;
    client.mint_worker_token(id, &account.device, account.control_head, 1)?;
    let lease = serde_json::json!({"operation":"lease_acquire","session_ref":leased,"acquire_id":leased,"holder":account.pseudonym,"expires_at":now_ms()+60_000,"force":false});
    let lease = std::thread::spawn(move || {
        client.post_v2(id, "session", &lease, V2Credential::WorkerToken)
    });
    let mut client = harness.client_for_account(id)?;
    client.mint_worker_token(id, &account.device, account.control_head, 1)?;
    let route = format!("session-index/{}/{}/declare", hex(&indexed), hex(&index));
    let bytes = declaration.encode();
    let declare = std::thread::spawn(move || {
        client.post_v2_bytes(id, &route, bytes, V2Credential::WorkerToken)
    });
    wait_for(&account, "both requests admitted and held", |account| {
        Ok(test_usage(
            account,
            serde_json::json!({"op":"session_forward_pause","stage":"admitted"}),
        )?["entrants"]
            == 2)
    })?;
    // The held requests have not reached the gate, so purge runs to the end,
    // and the same id is enrolled again with the same device.
    let expiry = purge_with_followup(&mut account)?;
    finish_followup(&account, expiry)?;
    let account = V2Account::create(&harness, 0x9c, 1_000_000)?;
    test_usage(
        &account,
        serde_json::json!({"op":"session_forward_pause","stage":"admitted","armed":false}),
    )?;
    let join = |thread: std::thread::JoinHandle<Result<real_worker::HttpResponse, String>>| {
        thread
            .join()
            .map_err(|_| "request thread panicked".to_string())?
    };
    assert_refusal(
        &join(lease)?,
        409,
        "session_forward_incarnation_mismatch",
        "a lease request admitted before purge must not reach the new account's session",
    )?;
    assert_refusal(
        &join(declare)?,
        409,
        "session_index_incarnation_mismatch",
        "an index registered before purge must not reach the new account's session",
    )?;
    let status = session_post(
        &account,
        serde_json::json!({"operation":"lease_read","session_ref":leased}),
    )?;
    assert_response(&status, 200, "read the new account's lease")?;
    assert!(
        status.json()?["holder"].is_null(),
        "the new account's session must not hold the earlier request's lease"
    );
    Ok(())
}

pub(super) fn attest_deleted_root(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x40, 1_000_000)?;
    let session = [0x40; 16];
    let root = [0x41; 16];
    claim_upload(&account, session, root, 1)?;
    test_usage(
        &account,
        serde_json::json!({"op":"session_expire_and_delete"}),
    )?;
    assert!(
        account.r2_object(&root)?.is_none(),
        "deleted fixture must have absent bytes"
    );
    let response = session_post(
        &account,
        serde_json::json!({"operation":"session_roots_attest", "token_seq":0,"session_ref":session,"device":account.pseudonym,"roots":[root]}),
    )?;
    assert_refusal(
        &response,
        409,
        "session_root_delete_pending",
        "deleted root must trigger rebuild rather than byte retry",
    )
}

pub(super) fn attest_head_delete_race(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x42, 1_000_000)?;
    let session = [0x42; 16];
    let root = [0x43; 16];
    claim_upload(&account, session, root, 1)?;
    test_usage(
        &account,
        serde_json::json!({"op":"purge_pause","stage":"session_attest_head","armed":true}),
    )?;
    let mut client = harness.client_for_account(account.id)?;
    client.mint_worker_token(account.id, &account.device, account.control_head, 1)?;
    let id = account.id;
    let device = account.pseudonym;
    let request = std::thread::spawn(move || {
        client.post_v2(id, "session", &serde_json::json!({"operation":"session_roots_attest", "token_seq":0,"session_ref":session,"device":device,"roots":[root]}), V2Credential::WorkerToken)
    });
    let race = (|| {
        wait_for(&account, "attestation HEAD pause", |account| {
            Ok(test_usage(
                account,
                serde_json::json!({"op":"purge_pause","stage":"session_attest_head"}),
            )?["entered"]
                == true)
        })?;
        test_usage(
            &account,
            serde_json::json!({"op":"session_expire_and_delete"}),
        )?;
        assert!(
            account.r2_object(&root)?.is_none(),
            "delete must finish during HEAD await"
        );
        Ok::<_, String>(())
    })();
    test_usage(
        &account,
        serde_json::json!({"op":"purge_pause","stage":"session_attest_head","armed":false}),
    )?;
    let response = request
        .join()
        .map_err(|_| "attestation thread panicked")??;
    race?;
    assert_refusal(
        &response,
        409,
        "session_root_delete_pending",
        "HEAD deletion race must trigger rebuild rather than byte retry",
    )
}

pub(super) fn foreign_union_refused(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x44, 1_000_000)?;
    let session = [0x44; 16];
    let previous = [0x45; 16];
    let foreign = [0x46; 16];
    let index = [0x47; 16];
    claim_upload(&account, session, previous, 1)?;
    claim_upload(&account, session, index, 2)?;
    attest(&account, session, vec![previous])?;
    let wire = object_wire(account.id, foreign, foreign[0], ObjectType::Slab);
    let claim = claim_for(foreign, ObjectType::Slab, &wire);
    account.reserve_and_claim([0x48; 16], now_ms() + 600_000, vec![claim])?;
    register(&account, session, index, foreign)?;
    let term = acquire(&account, session)?;
    for root in [foreign, index] {
        let before = test_usage(&account, serde_json::json!({"op":"counts"}))?
            ["session_do_requests"]
            .clone();
        let response = send_cas(
            &account,
            &cas(&account, session, term, 1, vec![root]),
            false,
        )?;
        assert_refusal(
            &response,
            409,
            "session_union_foreign_object",
            "CAS must refuse foreign roots and finalized descendants before forward",
        )?;
        assert_eq!(response.json()?["object_id"], hex(&foreign));
        let after = test_usage(&account, serde_json::json!({"op":"counts"}))?
            ["session_do_requests"]
            .clone();
        assert_eq!(
            before, after,
            "foreign union must not forward to session store"
        );
    }
    let response = session_post(
        &account,
        serde_json::json!({"operation":"session_roots_attest", "token_seq":0,"session_ref":session,"device":account.pseudonym,"roots":[foreign]}),
    )?;
    assert_refusal(
        &response,
        409,
        "session_union_foreign_object",
        "attestation must refuse foreign ownership",
    )?;
    assert_eq!(response.json()?["object_id"], hex(&foreign));
    let roots = harness.account_rows(
        account.id,
        "SELECT lower(hex(object_id)) FROM v2_session_roots ORDER BY object_id",
    )?;
    assert_eq!(
        roots,
        vec![vec![Some(hex(&previous))]],
        "foreign attestation must preserve exact previous roots"
    );
    let tables = harness.account_rows(
        account.id,
        "SELECT count(*) FROM sqlite_master WHERE name='v2_session_hold_sets'",
    )?;
    assert_eq!(
        tables[0][0].as_deref(),
        Some("0"),
        "foreign CAS must create no hold"
    );
    Ok(())
}
