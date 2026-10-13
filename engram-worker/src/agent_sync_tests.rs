use super::agent_sync_routes::mutate;
use super::rows_sql::*;
use engram_core::agent_sync::{ClaimKind, CommonHeader, Envelope, Header, KeyId, MutationRequest};
use std::sync::{Arc, Mutex};

pub(super) struct Sqlite {
    db: Mutex<rusqlite::Connection>,
    fail: Mutex<bool>,
    identity_reads: Mutex<usize>,
    record_reads: Mutex<usize>,
}
impl Sqlite {
    fn new() -> Self {
        Self {
            db: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
            fail: Mutex::new(false),
            identity_reads: Mutex::new(0),
            record_reads: Mutex::new(0),
        }
    }
}
fn param(p: &SqlParam) -> rusqlite::types::Value {
    match p {
        SqlParam::Integer(v) => (*v).into(),
        SqlParam::Text(v) => v.clone().into(),
        SqlParam::Blob(v) => v.clone().into(),
        SqlParam::Boolean(v) => i64::from(*v).into(),
        SqlParam::Null => rusqlite::types::Value::Null,
    }
}
impl SqlBackend for Sqlite {
    fn execute(&self, sql: &str, ps: &[SqlParam]) -> Result<u64, String> {
        if *self.fail.lock().unwrap()
            && (sql.starts_with("INSERT INTO v2_agent_receipts")
                || sql.starts_with("DELETE FROM v2_agent_record_receipts"))
        {
            return Err("effect-batch fault".into());
        }
        self.db
            .lock()
            .unwrap()
            .execute(sql, rusqlite::params_from_iter(ps.iter().map(param)))
            .map(|n| n as u64)
            .map_err(|e| e.to_string())
    }
    fn query_rows(&self, sql: &str, ps: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
        if sql.contains("FROM v2_identity_entries") {
            *self.identity_reads.lock().unwrap() += 1;
        }
        if sql.contains("FROM v2_agent_records") {
            assert!(
                sql.contains("WHERE row_key=?"),
                "record reads must be keyed"
            );
            assert_eq!(ps.len(), 1);
            *self.record_reads.lock().unwrap() += 1;
        }
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(sql).map_err(|e| e.to_string())?;
        let names = stmt
            .column_names()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        let rows = stmt
            .query_map(rusqlite::params_from_iter(ps.iter().map(param)), |r| {
                let mut value = serde_json::Map::new();
                for (i, name) in names.iter().enumerate() {
                    use rusqlite::types::ValueRef::*;
                    let v = match r.get_ref(i)? {
                        Null => serde_json::Value::Null,
                        Integer(n) => n.into(),
                        Real(n) => serde_json::json!(n),
                        Text(s) => String::from_utf8_lossy(s).into_owned().into(),
                        Blob(b) => serde_json::json!(b),
                    };
                    value.insert(name.clone(), v);
                }
                Ok(serde_json::to_vec(&value).unwrap())
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }
    fn query_typed<T: for<'de> serde::Deserialize<'de>>(
        &self,
        sql: &str,
        ps: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String> {
        let raw = self.query_rows(sql, ps)?;
        let n = raw.len();
        Ok((
            raw.iter()
                .map(|r| serde_json::from_slice(r).map_err(|e| e.to_string()))
                .collect::<Result<_, _>>()?,
            n,
        ))
    }
}
pub(super) fn sql() -> (Arc<Sqlite>, SqlRows<Sqlite>) {
    let b = Arc::new(Sqlite::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("agent-sync".into())));
    let rows = SqlRows::new(CountingSql::new(b.clone(), counters));
    rows.prepare_publish_schema().unwrap();
    (b, rows)
}
fn request(id: u8, epoch: u64, claim: bool, kind: ClaimKind, holder: u8) -> MutationRequest {
    let common = CommonHeader {
        envelope_version: 1,
        account_id: [1; 16],
        signer: [2; 32],
        control_head: [3; 32],
        control_seq: 0,
        key_id: KeyId { epoch: 0 },
        nonce: [4; 24],
    };
    let header = if claim {
        Header::Claim {
            common,
            row_key: [8; 32],
            kind,
            epoch,
            holder: [holder; 16],
        }
    } else {
        Header::Log {
            common,
            entry_id: [id; 16],
            position: epoch,
        }
    };
    MutationRequest {
        request_id: [id; 16],
        digest: [id; 32],
        envelope: Envelope {
            header,
            ciphertext: vec![9; 32],
            signature: [0; 64],
        },
    }
}
fn run(
    rows: &mut impl AccountRows,
    r: &MutationRequest,
    signer: Option<[u8; 16]>,
) -> serde_json::Value {
    mutate(rows, r, signer).unwrap().1
}
fn seed(rows: &mut impl AccountRows) {
    rows.apply(&[Effect::UpdateRoster(RosterState {
        devices: vec![[1; 16], [2; 16]].into_iter().collect(),
    })])
    .unwrap();
}
fn oracle(rows: &mut impl AccountRows) {
    seed(rows);
    let a = request(1, 1, false, ClaimKind::Force, 1);
    assert_eq!(run(rows, &a, Some([1; 16]))["position"], 1);
    let b = request(2, 2, false, ClaimKind::Force, 2);
    run(rows, &b, Some([2; 16]));
    assert_eq!(run(rows, &a, Some([1; 16]))["replayed"], true);
    let mut reused = a.clone();
    reused.digest = [7; 32];
    assert_eq!(run(rows, &reused, Some([1; 16]))["error"], "id_reused");
    assert_eq!(run(rows, &a, None)["error"], "not_member");
    let stale = request(3, 1, false, ClaimKind::Force, 1);
    assert_eq!(run(rows, &stale, Some([1; 16]))["error"], "head_moved");
    assert!(rows
        .agent_receipt(false, &stale.request_id)
        .unwrap()
        .is_none());
    assert_eq!(rows.identity_head().unwrap(), 2);
    assert_eq!(rows.identity_entries(0, 128).unwrap().len(), 2);
    let absent_move = request(1, 1, true, ClaimKind::Move, 1);
    assert_eq!(
        run(rows, &absent_move, Some([1; 16]))["error"],
        "not_holder"
    );
    let take = request(1, 1, true, ClaimKind::Force, 1);
    assert_eq!(run(rows, &take, Some([1; 16]))["epoch"], 1);
    let denied = request(2, 2, true, ClaimKind::Move, 2);
    assert_eq!(run(rows, &denied, Some([2; 16]))["error"], "not_holder");
    let invalid = request(2, 2, true, ClaimKind::Move, 7);
    assert_eq!(
        run(rows, &invalid, Some([1; 16]))["error"],
        "invalid_target"
    );
    let movement = request(2, 2, true, ClaimKind::Move, 2);
    assert_eq!(run(rows, &movement, Some([1; 16]))["epoch"], 2);
    assert_eq!(run(rows, &take, Some([1; 16]))["replayed"], true);
    rows.apply(&[Effect::UpdateRoster(RosterState {
        devices: vec![[1; 16]].into_iter().collect(),
    })])
    .unwrap();
    assert_eq!(run(rows, &denied, Some([1; 16]))["replayed"], true);
    let old = request(3, 2, true, ClaimKind::Move, 1);
    assert_eq!(run(rows, &old, Some([1; 16]))["error"], "epoch_moved");
}
#[test]
fn mem_sql_agent_sync_equivalence() {
    oracle(&mut MemRows::new());
    let (_, mut rows) = sql();
    oracle(&mut rows);
}
#[test]
fn mem_effect_batch_fault_is_atomic() {
    let mut rows = MemRows::new();
    seed(&mut rows);
    rows.fail_next_batch = true;
    assert_eq!(
        super::agent_sync_routes::transaction_reply(mutate(
            &mut rows,
            &request(1, 1, false, ClaimKind::Force, 1),
            Some([1; 16])
        )),
        (503, serde_json::json!({"error":"unavailable"}))
    );
    assert_eq!(rows.identity_head().unwrap(), 0);
    assert!(rows.identity_entries(0, 128).unwrap().is_empty());
    assert!(rows.agent_receipt(false, &[1; 16]).unwrap().is_none());
    rows.fail_next_batch = true;
    assert_eq!(
        super::agent_sync_routes::transaction_reply(mutate(
            &mut rows,
            &request(1, 1, true, ClaimKind::Force, 1),
            Some([1; 16])
        )),
        (503, serde_json::json!({"error":"unavailable"}))
    );
    assert!(rows.agent_claim(&[8; 32]).unwrap().is_none());
    assert!(rows.agent_receipt(true, &[1; 16]).unwrap().is_none());
}
#[test]
fn sql_effect_batch_fault_is_atomic() {
    let (backend, mut rows) = sql();
    seed(&mut rows);
    *backend.fail.lock().unwrap() = true;
    assert_eq!(
        super::agent_sync_routes::transaction_reply(mutate(
            &mut rows,
            &request(1, 1, false, ClaimKind::Force, 1),
            Some([1; 16])
        )),
        (503, serde_json::json!({"error":"unavailable"}))
    );
    assert_eq!(rows.identity_head().unwrap(), 0);
    assert!(rows.identity_entries(0, 128).unwrap().is_empty());
    assert!(rows.agent_receipt(false, &[1; 16]).unwrap().is_none());
    assert_eq!(
        super::agent_sync_routes::transaction_reply(mutate(
            &mut rows,
            &request(1, 1, true, ClaimKind::Force, 1),
            Some([1; 16])
        )),
        (503, serde_json::json!({"error":"unavailable"}))
    );
    assert!(rows.agent_claim(&[8; 32]).unwrap().is_none());
    assert!(rows.agent_receipt(true, &[1; 16]).unwrap().is_none());
}

#[test]
fn roster_authorization_rejects_revoked_and_mismatched_tokens() {
    let (_, mut rows) = sql();
    seed(&mut rows);
    rows.replace_roster_bindings(&[RosterKeyBinding {
        pubkey: [2; 32],
        device: [1; 16],
    }])
    .unwrap();
    use super::agent_sync_routes::authorized_signer;
    assert_eq!(
        authorized_signer(&rows, &[2; 32], Some([1; 16])).unwrap(),
        Some([1; 16])
    );
    assert_eq!(
        authorized_signer(&rows, &[2; 32], Some([2; 16])).unwrap(),
        None
    );
    rows.apply(&[Effect::UpdateRoster(RosterState {
        devices: vec![[2; 16]].into_iter().collect(),
    })])
    .unwrap();
    assert_eq!(
        authorized_signer(&rows, &[2; 32], Some([1; 16])).unwrap(),
        None
    );
}

#[test]
fn account_purge_removes_identity_claims_and_receipts() {
    let (_, mut rows) = sql();
    oracle(&mut rows);
    let mut progress = purge_rows::WipeProgress::default();
    while !progress.sql_done {
        purge_rows::wipe_sql_page(&rows, &mut progress).unwrap();
    }
    assert_eq!(rows.identity_head().unwrap(), 0);
    assert!(rows.identity_entries(0, 128).unwrap().is_empty());
    assert!(rows.agent_claim(&[8; 32]).unwrap().is_none());
    assert!(rows.agent_receipt(false, &[1; 16]).unwrap().is_none());
    assert!(rows.agent_receipt(true, &[1; 16]).unwrap().is_none());
}

#[test]
#[ignore = "starts the real Worker runtime; run explicitly after npm ci"]
fn real_worker_agent_sync_routes_and_caps() {
    use ed25519_dalek::{Signer, SigningKey};
    use engram_worker_harness::{V2Credential, WorkerHarness};
    let wrangler =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("node_modules/.bin/wrangler");
    let harness = WorkerHarness::start(wrangler, &[]).unwrap();
    let id = [0x93; 16];
    let device = SigningKey::from_bytes(&[0x94; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let genesis = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: id,
            keyset_id: [0x95; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: [0x96; 32],
            bmk_commitment: [0x97; 32],
            wrapper_locator: [0x98; 32],
            ts: 1,
        },
    );
    let head = engram_core::control::record_hash(&genesis);
    let mut client = harness.client_for_account(id).unwrap();
    let created=client.post_v2(id,"lifecycle",&serde_json::json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1000000,"control_head":head,"control_record":engram_core::control::record_to_bytes(&genesis),"device":pseudonym}),V2Credential::AccountJwt).unwrap();
    assert_eq!(created.status, 200);
    client.mint_worker_token(id, &device, head, 1).unwrap();
    let mut r = request(1, 1, false, ClaimKind::Force, 1);
    if let Header::Log { common, .. } = &mut r.envelope.header {
        common.account_id = id;
        common.signer = device.verifying_key().to_bytes();
        common.control_head = head;
    }
    r.envelope.ciphertext = vec![0; engram_core::agent_sync::limits::LOG_CIPHERTEXT_CAP];
    r.envelope.signature = device.sign(&r.envelope.signing_bytes()).to_bytes();
    let wire = r.encode();
    assert_eq!(wire.len(), engram_core::agent_sync::limits::WORKER_BODY_CAP);
    let http = reqwest::blocking::Client::builder()
        .no_proxy()
        .build()
        .unwrap();
    let hex_id = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let url = format!("{}/a/{hex_id}/identity-log/append", harness.base_url());
    let token = client.worker_token().unwrap();
    let accepted = http
        .post(&url)
        .bearer_auth(token)
        .body(wire.clone())
        .send()
        .unwrap();
    assert_eq!(accepted.status().as_u16(), 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&accepted.text().unwrap()).unwrap()["position"],
        1
    );
    let mut padded = wire.clone();
    padded.push(0);
    for streamed in [false, true] {
        let body = if streamed {
            reqwest::blocking::Body::new(std::io::Cursor::new(padded.clone()))
        } else {
            reqwest::blocking::Body::from(padded.clone())
        };
        let refused = http
            .post(&url)
            .bearer_auth(token)
            .body(body)
            .send()
            .unwrap();
        assert_eq!(refused.status().as_u16(), 413);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&refused.text().unwrap()).unwrap(),
            serde_json::json!({"error":"too_large","field":"body"})
        );
    }
    let read = http
        .get(format!(
            "{}/a/{hex_id}/identity-log?after=0&limit=1",
            harness.base_url()
        ))
        .bearer_auth(token)
        .send()
        .unwrap();
    assert_eq!(read.status().as_u16(), 200);
    let read = serde_json::from_str::<serde_json::Value>(&read.text().unwrap()).unwrap();
    assert_eq!(read["head"], 1);
    assert_eq!(read["entries"].as_array().unwrap().len(), 1);
    let replay = http
        .post(&url)
        .bearer_auth(token)
        .body(wire)
        .send()
        .unwrap();
    assert_eq!(replay.status().as_u16(), 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&replay.text().unwrap()).unwrap()["replayed"],
        true
    );
    let mut claim = request(1, 1, true, ClaimKind::Force, 1);
    if let Header::Claim { common, holder, .. } = &mut claim.envelope.header {
        common.account_id = id;
        common.signer = device.verifying_key().to_bytes();
        common.control_head = head;
        *holder = pseudonym;
    }
    claim.envelope.signature = device.sign(&claim.envelope.signing_bytes()).to_bytes();
    let claim_url = format!("{}/a/{hex_id}/claim/change", harness.base_url());
    let claim_wire = claim.encode();
    for replayed in [false, true] {
        let reply = http
            .post(&claim_url)
            .bearer_auth(token)
            .body(claim_wire.clone())
            .send()
            .unwrap();
        assert_eq!(reply.status().as_u16(), 200);
        let reply = serde_json::from_str::<serde_json::Value>(&reply.text().unwrap()).unwrap();
        assert_eq!(reply["epoch"], 1);
        assert_eq!(reply["replayed"], replayed);
    }
    let read = http
        .get(format!(
            "{}/a/{hex_id}/claim/{}",
            harness.base_url(),
            "08".repeat(32)
        ))
        .bearer_auth(token)
        .send()
        .unwrap();
    assert_eq!(read.status().as_u16(), 200);
    let value = serde_json::from_str::<serde_json::Value>(&read.text().unwrap()).unwrap();
    assert_eq!(value["epoch"], 1);
    assert_eq!(
        value["envelope"],
        claim
            .envelope
            .encode()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
}

fn verified_oracle(rows: &mut impl AccountRows) {
    use ed25519_dalek::{Signer, SigningKey};
    use engram_core::agent_sync::{DigestRequest, Entry, EntryKind, StableKeys};
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
    seed(rows);
    let key = SigningKey::from_bytes(&[4; 32]);
    let genesis = sign_record(
        [0; 32],
        0,
        &key,
        RecordBody::Genesis {
            account_id: [1; 16],
            keyset_id: [2; 16],
            device_pseudonym: [1; 16],
            recovery_authority_pubkey: [9; 32],
            bmk_commitment: [5; 32],
            wrapper_locator: [6; 32],
            ts: 1,
        },
    );
    let head = record_hash(&genesis);
    rows.apply(&[
        Effect::InsertChain(ChainRow {
            seq: 0,
            wire: record_to_bytes(&genesis),
        }),
        Effect::SetControlHead(head),
    ])
    .unwrap();
    let mut r = request(9, 1, false, ClaimKind::Force, 1);
    let Header::Log { common, .. } = &mut r.envelope.header else {
        unreachable!()
    };
    common.signer = key.verifying_key().to_bytes();
    r.envelope.signature = key.sign(&r.envelope.signing_bytes()).to_bytes();
    use super::agent_sync_routes::verified_mutate;
    assert_eq!(
        verified_mutate(rows, &r, Some([1; 16]), Some([1; 16])).unwrap(),
        (409, serde_json::json!({"error":"control_head_stale"}))
    );
    assert_eq!(
        verified_mutate(rows, &r, None, Some([1; 16])).unwrap().1["error"],
        "not_member"
    );
    let Header::Log { common, .. } = &mut r.envelope.header else {
        unreachable!()
    };
    common.control_head = head;
    assert_eq!(
        verified_mutate(rows, &r, Some([1; 16]), Some([1; 16]))
            .unwrap()
            .1["error"],
        "verify_failed"
    );
    let Header::Log { common, .. } = &mut r.envelope.header else {
        unreachable!()
    };
    common.control_seq = 1;
    r.envelope.signature = key.sign(&r.envelope.signing_bytes()).to_bytes();
    assert_eq!(
        verified_mutate(rows, &r, Some([1; 16]), Some([1; 16]))
            .unwrap()
            .1["error"],
        "control_head_stale"
    );
    let Header::Log { common, .. } = &mut r.envelope.header else {
        unreachable!()
    };
    common.control_seq = 0;
    let stable = StableKeys::from_epoch_zero(Some(&[5; 32])).unwrap();
    let entry = Entry {
        kind: EntryKind::Change,
        data: vec![7],
    };
    let digest_request = DigestRequest::Append {
        id: &r.request_id,
        signer: &[1; 16],
        expected_head: 0,
        entry: &entry,
    };
    r.digest = stable.request_digest(&digest_request).unwrap();
    r.envelope.signature = key.sign(&r.envelope.signing_bytes()).to_bytes();
    // The first append landed, but its reply was lost. Preserve the request ID and
    // digest across control-head changes so the receipt returns the recorded position.
    assert_eq!(
        verified_mutate(rows, &r, Some([1; 16]), Some([1; 16]))
            .unwrap()
            .1["position"],
        1
    );
    let new_head = [8; 32];
    rows.apply(&[Effect::SetControlHead(new_head)]).unwrap();
    let Header::Log { common, .. } = &mut r.envelope.header else {
        unreachable!()
    };
    common.control_head = new_head;
    common.nonce = [7; 24];
    r.digest = stable.request_digest(&digest_request).unwrap();
    r.envelope.signature = key.sign(&r.envelope.signing_bytes()).to_bytes();
    let replay = verified_mutate(rows, &r, Some([1; 16]), Some([1; 16])).unwrap();
    assert_eq!(
        replay,
        (200, serde_json::json!({"position":1,"replayed":true}))
    );
    let mut claim = request(10, 1, true, ClaimKind::Force, 1);
    let Header::Claim { common, .. } = &mut claim.envelope.header else {
        unreachable!()
    };
    common.signer = key.verifying_key().to_bytes();
    common.control_head = new_head;
    let payload = engram_core::agent_sync::ClaimPayload {
        cut: vec![7],
        reason: Some("take".into()),
    };
    let claim_digest = engram_core::agent_sync::DigestRequest::Claim {
        id: &claim.request_id,
        signer: &[1; 16],
        expected_epoch: 0,
        row_key: &[8; 32],
        holder: &[1; 16],
        kind: ClaimKind::Force,
        payload: &payload,
    };
    claim.digest = stable.request_digest(&claim_digest).unwrap();
    claim.envelope.signature = key.sign(&claim.envelope.signing_bytes()).to_bytes();
    assert_eq!(
        verified_mutate(rows, &claim, Some([1; 16]), Some([1; 16]))
            .unwrap()
            .1["epoch"],
        1
    );
    rows.apply(&[Effect::SetControlHead([6; 32])]).unwrap();
    let Header::Claim { common, .. } = &mut claim.envelope.header else {
        unreachable!()
    };
    common.control_head = [6; 32];
    common.nonce = [7; 24];
    claim.digest = stable.request_digest(&claim_digest).unwrap();
    claim.envelope.signature = key.sign(&claim.envelope.signing_bytes()).to_bytes();
    assert_eq!(
        verified_mutate(rows, &claim, Some([1; 16]), Some([1; 16])).unwrap(),
        (200, serde_json::json!({"epoch":1,"replayed":true}))
    );
}

#[test]
fn mem_sql_stale_control_head_and_lost_reply_replay() {
    verified_oracle(&mut MemRows::new());
    let (_, mut rows) = sql();
    verified_oracle(&mut rows);
}

#[test]
fn log_read_uses_one_page_query_and_byte_budget() {
    let (backend, mut rows) = sql();
    rows.apply(
        &(1..=4)
            .map(|position| {
                Effect::InsertIdentityEntry(IdentityEntryRow {
                    position,
                    wire: vec![0; 400_000],
                })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let page = super::agent_sync_routes::log_page(&rows, 0, 128).unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(*backend.identity_reads.lock().unwrap(), 1);
    assert_eq!(
        super::agent_sync_routes::log_page(&rows, 2, 1).unwrap()[0]["position"],
        3
    );
    rows.apply(&[Effect::InsertIdentityEntry(IdentityEntryRow {
        position: 5,
        wire: vec![0; 1024 * 1024 + 1],
    })])
    .unwrap();
    assert_eq!(
        super::agent_sync_routes::log_page(&rows, 4, 128)
            .unwrap()
            .len(),
        1
    );
}

fn record_request(id: u8, version: u64, key: u8) -> engram_core::agent_sync::RecordMutationRequest {
    use engram_core::agent_sync::{RecordEnvelope, RecordHeader, RecordMutationRequest};
    let r = request(id, version, false, ClaimKind::Force, 1);
    RecordMutationRequest {
        request_id: r.request_id,
        digest: r.digest,
        envelope: RecordEnvelope {
            header: RecordHeader {
                common: r.envelope.header.common().clone(),
                row_key: [key; 32],
                version,
            },
            ciphertext: vec![9; 32],
            signature: [0; 64],
        },
    }
}
fn record_run(
    rows: &mut impl AccountRows,
    r: &engram_core::agent_sync::RecordMutationRequest,
) -> serde_json::Value {
    super::agent_sync_routes::mutate_record(rows, r, Some([1; 16]))
        .unwrap()
        .1
}
fn record_replay_oracle(rows: &mut impl AccountRows) {
    let a = record_request(1, 1, 8);
    assert_eq!(
        record_run(rows, &a),
        serde_json::json!({"version":1,"replayed":false})
    );
    assert_eq!(record_run(rows, &record_request(2, 2, 8))["version"], 2);
    assert_eq!(
        record_run(rows, &a),
        serde_json::json!({"version":1,"replayed":true})
    );
    let mut reused = a.clone();
    reused.envelope.header.row_key = [7; 32];
    reused.digest = [7; 32];
    assert_eq!(record_run(rows, &reused)["error"], "id_reused");
    assert_eq!(
        super::agent_sync_routes::mutate_record(rows, &a, None)
            .unwrap()
            .0,
        403
    );
}
#[test]
fn mem_sql_record_receipts_precede_version_and_reuse() {
    record_replay_oracle(&mut MemRows::new());
    record_replay_oracle(&mut sql().1);
}
fn record_version_oracle(rows: &mut impl AccountRows) {
    let a = record_request(1, 1, 8);
    record_run(rows, &a);
    let stale = record_request(2, 1, 8);
    assert_eq!(
        super::agent_sync_routes::mutate_record(rows, &stale, Some([2; 16])).unwrap(),
        (
            409,
            serde_json::json!({"error":"version_moved","current_version":1,"author":crate::hex(&[1;16])})
        )
    );
    assert!(rows
        .agent_record_receipt(&stale.request_id)
        .unwrap()
        .is_none());
    assert_eq!(rows.agent_record(&[8; 32]).unwrap().unwrap().version, 1);
}
#[test]
fn mem_sql_record_version_moved_has_current_author() {
    record_version_oracle(&mut MemRows::new());
    record_version_oracle(&mut sql().1);
}
fn record_bound_oracle(rows: &mut impl AccountRows) {
    record_run(rows, &record_request(200, 1, 7));
    for version in 1..=65 {
        assert_eq!(
            record_run(rows, &record_request(version as u8, version, 8))["version"],
            version
        );
    }
    assert_eq!(
        record_run(rows, &record_request(1, 1, 8))["error"],
        "version_moved"
    );
    assert_eq!(
        record_run(rows, &record_request(2, 2, 8)),
        serde_json::json!({"version":2,"replayed":true})
    );
    assert_eq!(
        record_run(rows, &record_request(200, 1, 7))["replayed"],
        true
    );
    assert!(rows.agent_record_receipt(&[1; 16]).unwrap().is_none());
    // Forgotten IDs can be used as a fresh CAS; tombstones still advance versions.
    assert_eq!(record_run(rows, &record_request(1, 66, 8))["version"], 66);
}
#[test]
fn mem_sql_record_receipts_keep_latest_64_per_subject() {
    record_bound_oracle(&mut MemRows::new());
    record_bound_oracle(&mut sql().1);
}
#[test]
fn record_read_many_validates_keys_and_count() {
    use super::agent_sync_routes::record_keys;
    for count in [0, 65] {
        assert!(record_keys(
            &serde_json::to_vec(&serde_json::json!({"row_keys":vec![crate::hex(&[8;32]); count]}))
                .unwrap()
        )
        .is_none());
    }
    for count in [1, 64] {
        assert_eq!(
            record_keys(
                &serde_json::to_vec(
                    &serde_json::json!({"row_keys":vec![crate::hex(&[8;32]); count]})
                )
                .unwrap()
            )
            .unwrap(),
            vec![[8; 32]; count]
        );
    }
    for body in [
        b"{}".as_slice(),
        b"not-json",
        b"{\"row_keys\":[\"abcd\"]}",
        b"{\"row_keys\":[4]}",
    ] {
        assert!(record_keys(body).is_none());
    }
}
#[test]
fn record_read_many_is_keyed_ordered_and_byte_bounded() {
    use super::agent_sync_routes::{record_page, record_read};
    let (backend, mut rows) = sql();
    rows.apply(
        &(1..=3)
            .map(|n| {
                Effect::UpsertAgentRecord(AgentRecordRow {
                    row_key: [n; 32],
                    version: n as u64,
                    author: [1; 16],
                    wire: vec![n; 400_000],
                })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let keys = [[9; 32], [3; 32], [1; 32], [2; 32]];
    let page = record_page(&rows, &keys).unwrap();
    assert_eq!(page["next"], 3);
    assert_eq!(page["rows"][0], serde_json::json!({"version":0}));
    assert_eq!(page["rows"][1]["version"], 3);
    assert_eq!(page["rows"][2]["version"], 1);
    assert_eq!(*backend.record_reads.lock().unwrap(), 4);
    assert_eq!(
        record_page(&rows, &keys[3..]).unwrap()["next"],
        serde_json::Value::Null
    );
    assert_eq!(
        record_page(&rows, &[[1; 32], [1; 32]]).unwrap()["rows"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    rows.apply(&[Effect::UpsertAgentRecord(AgentRecordRow {
        row_key: [4; 32],
        version: 4,
        author: [1; 16],
        wire: vec![0; 1024 * 1024 + 1],
    })])
    .unwrap();
    let first = record_page(&rows, &[[4; 32], [9; 32]]).unwrap();
    assert_eq!(first["rows"].as_array().unwrap().len(), 1);
    assert_eq!(first["next"], 1);
    assert_eq!(
        record_read(&rows, &[9; 32]).unwrap(),
        serde_json::json!({"version":0})
    );
}

fn record_verified_oracle(rows: &mut impl AccountRows) {
    use super::agent_sync_routes::verified_mutate_record;
    use ed25519_dalek::{Signer, SigningKey};
    rows.apply(&[
        Effect::InsertChain(ChainRow {
            seq: 0,
            wire: vec![1],
        }),
        Effect::SetControlHead([3; 32]),
    ])
    .unwrap();
    let key = SigningKey::from_bytes(&[4; 32]);
    let mut r = record_request(1, 1, 8);
    r.envelope.header.common.signer = key.verifying_key().to_bytes();
    r.envelope.signature = key.sign(&r.envelope.signing_bytes()).to_bytes();
    let call = |rows: &mut _, r: &_| {
        verified_mutate_record(rows, r, Some([1; 16]), Some([1; 16])).unwrap()
    };
    assert_eq!(call(rows, &r).1["version"], 1);
    assert_eq!(
        verified_mutate_record(rows, &r, None, Some([1; 16]))
            .unwrap()
            .1["error"],
        "not_member"
    );
    assert_eq!(
        verified_mutate_record(rows, &r, Some([1; 16]), Some([2; 16]))
            .unwrap()
            .1["error"],
        "verify_failed"
    );
    let mut bad = r.clone();
    bad.envelope.ciphertext[0] ^= 1;
    assert_eq!(call(rows, &bad).1["error"], "verify_failed");
    let mut stale = r.clone();
    stale.envelope.header.common.control_head = [5; 32];
    stale.envelope.signature = key.sign(&stale.envelope.signing_bytes()).to_bytes();
    assert_eq!(call(rows, &stale).1["error"], "control_head_stale");
    stale.envelope.header.common.control_head = [3; 32];
    stale.envelope.header.common.control_seq = 1;
    stale.envelope.signature = key.sign(&stale.envelope.signing_bytes()).to_bytes();
    assert_eq!(call(rows, &stale).1["error"], "control_head_stale");
    rows.apply(&[Effect::SetControlHead([6; 32])]).unwrap();
    r.envelope.header.common.control_head = [6; 32];
    r.envelope.header.common.nonce = [7; 24];
    r.envelope.signature = key.sign(&r.envelope.signing_bytes()).to_bytes();
    assert_eq!(
        call(rows, &r).1,
        serde_json::json!({"version":1,"replayed":true})
    );
    r.envelope.header.version = 1 << 53;
    r.envelope.signature = key.sign(&r.envelope.signing_bytes()).to_bytes();
    assert_eq!(call(rows, &r).1["error"], "verify_failed");
}
#[test]
fn mem_sql_record_verifies_member_signature_account_and_control_before_replay() {
    record_verified_oracle(&mut MemRows::new());
    record_verified_oracle(&mut sql().1);
}
#[test]
fn mem_sql_record_claim_and_log_rows_are_independent() {
    fn check(rows: &mut impl AccountRows) {
        oracle(rows);
        let claim = rows.agent_claim(&[8; 32]).unwrap();
        let log = rows.identity_entries(0, 128).unwrap();
        record_replay_oracle(rows);
        assert_eq!(rows.agent_claim(&[8; 32]).unwrap(), claim);
        assert_eq!(rows.identity_entries(0, 128).unwrap(), log);
        let record = rows.agent_record(&[8; 32]).unwrap();
        run(
            rows,
            &request(4, 3, true, ClaimKind::Force, 1),
            Some([1; 16]),
        );
        assert_eq!(rows.agent_record(&[8; 32]).unwrap(), record);
    }
    check(&mut MemRows::new());
    check(&mut sql().1);
}
#[test]
fn record_write_receipt_and_prune_fault_roll_back_together() {
    use super::agent_sync_routes::{mutate_record, transaction_reply};
    let mut mem = MemRows::new();
    for v in 1..=64 {
        record_run(&mut mem, &record_request(v as u8, v, 8));
    }
    mem.fail_next_batch = true;
    assert_eq!(
        transaction_reply(mutate_record(
            &mut mem,
            &record_request(65, 65, 8),
            Some([1; 16])
        ))
        .0,
        503
    );
    assert_eq!(mem.agent_record(&[8; 32]).unwrap().unwrap().version, 64);
    assert!(mem.agent_record_receipt(&[65; 16]).unwrap().is_none());
    assert!(mem.agent_record_receipt(&[1; 16]).unwrap().is_some());
    let (backend, mut rows) = sql();
    for v in 1..=64 {
        record_run(&mut rows, &record_request(v as u8, v, 8));
    }
    *backend.fail.lock().unwrap() = true;
    assert_eq!(
        transaction_reply(mutate_record(
            &mut rows,
            &record_request(65, 65, 8),
            Some([1; 16])
        ))
        .0,
        503
    );
    assert_eq!(rows.agent_record(&[8; 32]).unwrap().unwrap().version, 64);
    assert!(rows.agent_record_receipt(&[65; 16]).unwrap().is_none());
    assert!(rows.agent_record_receipt(&[1; 16]).unwrap().is_some());
}
