fn sql() -> (
    std::sync::Arc<crate::test_sqlite::Sqlite>,
    SqlRows<crate::test_sqlite::Sqlite>,
) {
    let backend = std::sync::Arc::new(crate::test_sqlite::Sqlite::new());
    let counters = RequestCounters::new(std::sync::Arc::new(InstanceGauge::new("cut".into())));
    let rows = SqlRows::new(CountingSql::new(backend.clone(), counters));
    rows.prepare_publish_schema().unwrap();
    (backend, rows)
}
use super::cut_routes::{mutate, read};
use super::rows_sql::*;
use ed25519_dalek::{Signer, SigningKey};
use engram_core::agent_sync::{self, CommonHeader, CutBody, CutKind, CutRequest, Header, KeyId};
use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
use engram_core::cut::{items_digest, CutItem};
use serde_json::json;

fn seed(rows: &mut (impl AccountRows + ?Sized)) -> (SigningKey, [u8; 32]) {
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
        Effect::UpdateRoster(RosterState {
            devices: [[1; 16], [2; 16]].into_iter().collect(),
        }),
        Effect::InsertChain(ChainRow {
            seq: 0,
            wire: record_to_bytes(&genesis),
        }),
        Effect::SetControlHead(head),
    ])
    .unwrap();
    (key, head)
}
fn request(key: &SigningKey, head: [u8; 32], cut_id: u8, kind: CutKind) -> CutRequest {
    let items = if kind == CutKind::Manifest {
        vec![CutItem {
            session_ref: [8; 16],
            stream: "reserved:broca".into(),
            end_offset: 20,
            digest: [9; 32],
        }]
    } else {
        vec![]
    };
    let digest = if kind == CutKind::Manifest {
        items_digest(&items).unwrap()
    } else {
        [0; 32]
    };
    CutRequest {
        digest,
        envelope: agent_sync::seal_cut(
            Header::Cut {
                common: CommonHeader {
                    envelope_version: 1,
                    account_id: [1; 16],
                    signer: key.verifying_key().to_bytes(),
                    control_head: head,
                    control_seq: 0,
                    key_id: KeyId { epoch: 0 },
                    nonce: [cut_id; 24],
                },
                cut_id: [cut_id; 16],
                kind,
            },
            &CutBody {
                author: [1; 16],
                items,
            },
            &[5; 32],
            key,
        )
        .unwrap(),
    }
}
fn write(
    rows: &mut (impl AccountRows + ?Sized),
    cut_id: u8,
    r: &CutRequest,
) -> (u16, serde_json::Value) {
    mutate(rows, [cut_id; 16], r, Some([1; 16]), Some([1; 16])).unwrap()
}
fn both(mut oracle: impl FnMut(&mut dyn AccountRows)) {
    oracle(&mut MemRows::new());
    let (_, mut rows) = sql();
    oracle(&mut rows);
}

#[test]
fn manifest_first_write_and_matching_reseal_mem_sql() {
    both(|rows| {
        let (key, head) = seed(rows);
        let a = request(&key, head, 7, CutKind::Manifest);
        assert_eq!(
            write(rows, 7, &a),
            (
                200,
                json!({"kind":"manifest", "digest":super::hex(&a.digest), "replayed":false})
            )
        );
        let stored = rows.cut_receipt(&[7; 16]).unwrap().unwrap();
        let mut reseal = a.clone();
        let Header::Cut { common, .. } = &mut reseal.envelope.header;
        common.nonce = [42; 24];
        reseal.envelope.signature = key.sign(&reseal.envelope.signing_bytes()).to_bytes();
        assert_eq!(
            write(rows, 7, &reseal).1["replayed"],
            true,
            "matching canonical digest must replay despite a fresh envelope"
        );
        assert_eq!(rows.cut_receipt(&[7; 16]).unwrap(), Some(stored.clone()));
        let mut reused = a.clone();
        reused.digest = [77; 32];
        let refusal = (
            409,
            json!({"error":"id_reused", "kind":"manifest", "digest":super::hex(&a.digest)}),
        );
        assert_eq!(
            write(rows, 7, &reused),
            refusal,
            "digest reuse must name the stored manifest digest"
        );
        assert_eq!(
            write(rows, 7, &request(&key, head, 7, CutKind::Abort)),
            refusal,
            "abort cannot overwrite a manifest"
        );
        assert_eq!(
            read(rows, &[7; 16], Some([2; 16])).unwrap(),
            (
                200,
                json!({"envelope":super::hex(&stored.wire), "digest":super::hex(&a.digest)})
            )
        );
        assert_eq!(
            write(rows, 8, &request(&key, head, 8, CutKind::Manifest)).0,
            200
        );
        assert_eq!(rows.cut_receipt(&[7; 16]).unwrap(), Some(stored));
    });
}

#[test]
fn abort_fences_delayed_manifest_mem_sql() {
    both(|rows| {
        let (key, head) = seed(rows);
        let delayed = request(&key, head, 7, CutKind::Manifest);
        let abort = request(&key, head, 7, CutKind::Abort);
        assert_eq!(
            write(rows, 7, &abort),
            (200, json!({"kind":"abort", "replayed":false}))
        );
        assert_eq!(
            write(rows, 7, &abort),
            (200, json!({"kind":"abort", "replayed":true}))
        );
        assert_eq!(
            write(rows, 7, &delayed),
            (409, json!({"error":"id_reused", "kind":"abort"})),
            "delayed manifest must lose to the abort receipt"
        );
        assert_eq!(
            rows.cut_receipt(&[7; 16]).unwrap().unwrap().wire,
            abort.envelope.encode()
        );
        let mut same_digest_wrong_kind = delayed.clone();
        same_digest_wrong_kind.digest = [0; 32];
        assert_eq!(
            write(rows, 7, &same_digest_wrong_kind).0,
            409,
            "receipt matching must compare kind even if digests match"
        );
        assert_eq!(
            read(rows, &[7; 16], Some([2; 16])).unwrap(),
            (404, json!({"error":"not_found"})),
            "abort must never be readable as a manifest"
        );
    });
}

#[test]
fn empty_manifest_is_a_receipt_like_any_other_mem_sql() {
    // A cut naming no items (an agent with no sessions) stores, replays and
    // reads back like a non-empty one; its digest is SHA-256 of the empty
    // encoding, so it never collides with an abort's all-zero digest.
    both(|rows| {
        let (key, head) = seed(rows);
        let mut empty = request(&key, head, 9, CutKind::Manifest);
        empty.digest = items_digest(&[]).unwrap();
        empty.envelope = agent_sync::seal_cut(
            empty.envelope.header.clone(),
            &CutBody {
                author: [1; 16],
                items: vec![],
            },
            &[5; 32],
            &key,
        )
        .unwrap();
        assert_ne!(empty.digest, [0; 32]);
        for replayed in [false, true] {
            assert_eq!(
                write(rows, 9, &empty),
                (
                    200,
                    json!({"kind":"manifest", "digest":super::hex(&empty.digest), "replayed":replayed})
                )
            );
        }
        let nonempty = request(&key, head, 9, CutKind::Manifest);
        assert_eq!(
            write(rows, 9, &nonempty),
            (
                409,
                json!({"error":"id_reused", "kind":"manifest", "digest":super::hex(&empty.digest)})
            ),
            "different items for an empty cut's id must be id_reused"
        );
        assert_eq!(
            write(rows, 9, &request(&key, head, 9, CutKind::Abort)).0,
            409,
            "an abort cannot overwrite an empty manifest"
        );
        let (status, value) = read(rows, &[9; 16], Some([2; 16])).unwrap();
        assert_eq!(status, 200);
        assert_eq!(value["digest"], super::hex(&empty.digest));
        assert_eq!(value["envelope"], super::hex(&empty.envelope.encode()));
    });
}

#[test]
fn cut_header_route_binding_mem_sql() {
    both(|rows| {
        let (key, head) = seed(rows);
        let a = request(&key, head, 7, CutKind::Manifest);
        for kind in [CutKind::Manifest, CutKind::Abort] {
            let wrong = request(&key, head, 8, kind);
            assert_eq!(
                write(rows, 7, &wrong),
                (422, json!({"error":"verify_failed"})),
                "header cut id must match route before receipt lookup"
            );
        }
        assert!(rows.cut_receipt(&[7; 16]).unwrap().is_none());
        assert!(rows.cut_receipt(&[8; 16]).unwrap().is_none());
        write(rows, 7, &a);
        let same_digest_other_id = request(&key, head, 8, CutKind::Manifest);
        assert_eq!(
            write(rows, 7, &same_digest_other_id).0,
            422,
            "route binding must also precede matching receipt replay"
        );
    });
}

#[test]
fn cut_verification_precedes_receipt_replay_mem_sql() {
    both(|rows| {
        let (key, head) = seed(rows);
        let a = request(&key, head, 7, CutKind::Manifest);
        write(rows, 7, &a);
        assert_eq!(
            mutate(rows, [7; 16], &a, None, Some([1; 16])).unwrap(),
            (403, json!({"error":"not_member"})),
            "unauthorized signers cannot replay"
        );
        assert_eq!(
            mutate(rows, [7; 16], &a, Some([1; 16]), Some([2; 16]))
                .unwrap()
                .1["error"],
            "verify_failed",
            "account binding precedes replay"
        );
        let mut forged = a.clone();
        forged.envelope.signature[0] ^= 1;
        assert_eq!(
            write(rows, 7, &forged).1["error"],
            "verify_failed",
            "signature verification precedes replay"
        );
        let mut stale = a.clone();
        let Header::Cut { common, .. } = &mut stale.envelope.header;
        common.control_head = [0; 32];
        stale.envelope.signature = key.sign(&stale.envelope.signing_bytes()).to_bytes();
        assert_eq!(
            write(rows, 7, &stale).1["error"],
            "control_head_stale",
            "control head must be current"
        );
        let mut bad_abort = request(&key, head, 8, CutKind::Abort);
        bad_abort.digest = [1; 32];
        assert_eq!(
            write(rows, 8, &bad_abort).1["error"],
            "verify_failed",
            "abort digest must be zero"
        );
        let Header::Cut { common, .. } = &mut bad_abort.envelope.header;
        common.control_seq = u64::MAX;
        assert_eq!(
            write(rows, 8, &bad_abort).1["error"],
            "sql_integer_precision_overflow"
        );
        assert!(rows.cut_receipt(&[8; 16]).unwrap().is_none());
    });
}

#[test]
fn cut_reads_require_current_member_mem_sql() {
    both(|rows| {
        let (key, head) = seed(rows);
        assert_eq!(read(rows, &[7; 16], Some([2; 16])).unwrap().0, 404);
        write(rows, 7, &request(&key, head, 7, CutKind::Manifest));
        for device in [None, Some([99; 16])] {
            assert_eq!(
                read(rows, &[7; 16], device).unwrap().0,
                403,
                "cut reads require an enrolled device"
            );
        }
        rows.apply(&[Effect::UpdateRoster(RosterState {
            devices: [[2; 16]].into_iter().collect(),
        })])
        .unwrap();
        assert_eq!(read(rows, &[7; 16], Some([1; 16])).unwrap().0, 403);
        assert_eq!(
            read(rows, &[7; 16], Some([2; 16])).unwrap().0,
            200,
            "revoking the sealer does not erase its manifest"
        );
    });
}

#[test]
fn cut_receipt_effect_is_first_write_wins_mem_sql() {
    both(|rows| {
        let first = CutReceiptRow {
            cut_id: [7; 16],
            kind: CutKind::Abort,
            digest: [0; 32],
            wire: vec![1],
        };
        let second = CutReceiptRow {
            cut_id: [7; 16],
            kind: CutKind::Manifest,
            digest: [9; 32],
            wire: vec![2],
        };
        rows.apply(&[Effect::InsertCutReceipt(first.clone())])
            .unwrap();
        rows.apply(&[Effect::InsertCutReceipt(second)]).unwrap();
        assert_eq!(
            rows.cut_receipt(&[7; 16]).unwrap(),
            Some(first),
            "receipt storage must preserve its first write"
        );
    });
}

#[test]
fn cut_effect_failure_is_atomic_mem_sql() {
    let mut mem = MemRows::new();
    let (key, head) = seed(&mut mem);
    let a = request(&key, head, 7, CutKind::Manifest);
    mem.fail_next_batch = true;
    assert_eq!(
        super::cut_routes::transaction_reply(mutate(
            &mut mem,
            [7; 16],
            &a,
            Some([1; 16]),
            Some([1; 16])
        )),
        (503, json!({"error":"unavailable"}))
    );
    assert!(mem.cut_receipt(&[7; 16]).unwrap().is_none());
    assert_eq!(write(&mut mem, 7, &a).1["replayed"], false);
    let (_, mut rows) = sql();
    let (key, head) = seed(&mut rows);
    let a = request(&key, head, 7, CutKind::Manifest);
    rows.prepare_cut_schema().unwrap();
    rows.counting().exec_direct("CREATE TRIGGER fail_cut BEFORE INSERT ON v2_cut_receipts BEGIN SELECT RAISE(ABORT, 'cut fault'); END", &[]).unwrap();
    assert_eq!(
        super::cut_routes::transaction_reply(mutate(
            &mut rows,
            [7; 16],
            &a,
            Some([1; 16]),
            Some([1; 16])
        )),
        (503, json!({"error":"unavailable"}))
    );
    assert!(rows.cut_receipt(&[7; 16]).unwrap().is_none());
    rows.counting()
        .exec_direct("DROP TRIGGER fail_cut", &[])
        .unwrap();
    assert_eq!(write(&mut rows, 7, &a).1["replayed"], false);
}

#[test]
fn sql_cut_receipt_survives_new_handle_and_is_purged() {
    let (backend, mut rows) = sql();
    let (key, head) = seed(&mut rows);
    let tables = rows
        .counting()
        .query_typed::<serde_json::Value>(
            "SELECT name FROM sqlite_master WHERE name='v2_cut_receipts'",
            &[],
        )
        .unwrap();
    assert!(
        tables.is_empty(),
        "account initialization must not create the cut schema"
    );
    let manifest = request(&key, head, 7, CutKind::Manifest);
    let abort = request(&key, head, 8, CutKind::Abort);
    write(&mut rows, 7, &manifest);
    write(&mut rows, 8, &abort);
    let counters = RequestCounters::new(std::sync::Arc::new(InstanceGauge::new(
        "cut-restart".into(),
    )));
    let mut restarted = SqlRows::new(CountingSql::new(backend, counters));
    assert_eq!(
        write(&mut restarted, 7, &request(&key, head, 7, CutKind::Abort)),
        (
            409,
            json!({"error":"id_reused", "kind":"manifest", "digest":super::hex(&manifest.digest)})
        )
    );
    assert_eq!(write(&mut restarted, 8, &abort).1["replayed"], true);
    assert_eq!(
        write(
            &mut restarted,
            8,
            &request(&key, head, 8, CutKind::Manifest)
        )
        .1["kind"],
        "abort"
    );
    let mut progress = purge_rows::WipeProgress::default();
    while !progress.sql_done {
        purge_rows::wipe_sql_page(&restarted, &mut progress).unwrap();
    }
    assert!(restarted.cut_receipt(&[7; 16]).unwrap().is_none());
    assert!(restarted.cut_receipt(&[8; 16]).unwrap().is_none());
}

#[test]
#[ignore = "starts the real Worker runtime; run explicitly after npm ci"]
fn real_worker_cut_route_receipts_and_caps() {
    use engram_worker_harness::{V2Credential, WorkerHarness};
    let wrangler =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("node_modules/.bin/wrangler");
    let harness = WorkerHarness::start(wrangler, &[]).unwrap();
    let key = SigningKey::from_bytes(&[4; 32]);
    let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
    let genesis = sign_record(
        [0; 32],
        0,
        &key,
        RecordBody::Genesis {
            account_id: [1; 16],
            keyset_id: [2; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: [9; 32],
            bmk_commitment: [5; 32],
            wrapper_locator: [6; 32],
            ts: 1,
        },
    );
    let head = record_hash(&genesis);
    let mut client = harness.client_for_account([1; 16]).unwrap();
    let created = client
        .post_v2(
            [1; 16],
            "lifecycle",
            &json!({
                "operation":"genesis_create", "account_generation":1, "quota_bytes":1000000,
                "control_head":head, "control_record":record_to_bytes(&genesis), "device":device,
            }),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(created.status, 200);
    client.mint_worker_token([1; 16], &key, head, 1).unwrap();
    let token = client.worker_token().unwrap();
    let http = reqwest::blocking::Client::builder()
        .no_proxy()
        // The local runtime cannot reuse a connection after an early body refusal.
        // Separate connections keep the size-limit check independent of that bug.
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let base = format!("{}/a/{}/cut", harness.base_url(), "01".repeat(16));
    let items: Vec<_> = (0u128..1024)
        .map(|n| CutItem {
            session_ref: n.to_be_bytes(),
            stream: format!("reserved:{}", "a".repeat(55)),
            end_offset: 1,
            digest: [9; 32],
        })
        .collect();
    let mut manifest = request(&key, head, 7, CutKind::Manifest);
    manifest.digest = items_digest(&items).unwrap();
    manifest.envelope = agent_sync::seal_cut(
        manifest.envelope.header.clone(),
        &CutBody {
            author: [1; 16],
            items,
        },
        &[5; 32],
        &key,
    )
    .unwrap();
    let wire = manifest.encode();
    assert_eq!(wire.len(), agent_sync::limits::CUT_MANIFEST_BODY_CAP);
    let manifest_url = format!("{base}/{}", "07".repeat(16));
    for replayed in [false, true] {
        let reply = http
            .put(&manifest_url)
            .bearer_auth(token)
            .body(wire.clone())
            .send()
            .unwrap();
        assert_eq!(reply.status().as_u16(), 200);
        let value: serde_json::Value = serde_json::from_str(&reply.text().unwrap()).unwrap();
        assert_eq!(
            value,
            json!({"kind":"manifest", "digest":super::hex(&manifest.digest), "replayed":replayed})
        );
    }
    let value: serde_json::Value = serde_json::from_str(
        &http
            .get(&manifest_url)
            .bearer_auth(token)
            .send()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(value["envelope"], super::hex(&manifest.envelope.encode()));
    let encoded = value["envelope"].as_str().unwrap();
    let bytes: Vec<u8> = (0..encoded.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).unwrap())
        .collect();
    let decoded = agent_sync::Envelope::decode_cut(&bytes).unwrap();
    assert_eq!(
        agent_sync::open_cut(&decoded, &[7; 16], |_| Some([5; 32]))
            .unwrap()
            .items
            .len(),
        1024
    );
    for streamed in [false, true] {
        let oversized = vec![0; wire.len() + engram_core::cut::ITEM_LEN];
        let body = if streamed {
            reqwest::blocking::Body::new(std::io::Cursor::new(oversized))
        } else {
            reqwest::blocking::Body::from(oversized)
        };
        let reply = http
            .put(&manifest_url)
            .bearer_auth(token)
            .body(body)
            .send()
            .unwrap();
        assert_eq!(reply.status().as_u16(), 413);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&reply.text().unwrap()).unwrap(),
            json!({"error":"too_large", "field":"body"})
        );
    }
    let abort_url = format!("{base}/{}", "08".repeat(16));
    let abort = request(&key, head, 8, CutKind::Abort);
    for replayed in [false, true] {
        let reply = http
            .put(&abort_url)
            .bearer_auth(token)
            .body(abort.encode())
            .send()
            .unwrap();
        assert_eq!(reply.status().as_u16(), 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&reply.text().unwrap()).unwrap(),
            json!({"kind":"abort", "replayed":replayed})
        );
    }
    let delayed = request(&key, head, 8, CutKind::Manifest);
    let reply = http
        .put(&abort_url)
        .bearer_auth(token)
        .body(delayed.encode())
        .send()
        .unwrap();
    assert_eq!(reply.status().as_u16(), 409);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply.text().unwrap()).unwrap(),
        json!({"error":"id_reused", "kind":"abort"})
    );
    let reply = http.get(&abort_url).bearer_auth(token).send().unwrap();
    assert_eq!(reply.status().as_u16(), 404);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply.text().unwrap()).unwrap(),
        json!({"error":"not_found"})
    );
    let wrong_id = http
        .put(format!("{base}/{}", "09".repeat(16)))
        .bearer_auth(token)
        .body(manifest.encode())
        .send()
        .unwrap();
    assert_eq!(wrong_id.status().as_u16(), 422);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&wrong_id.text().unwrap()).unwrap()["error"],
        "verify_failed"
    );
}
