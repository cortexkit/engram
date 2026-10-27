//! Admission of `IndexPiece` objects on the publish path.
//!
//! A generation's index is a small signed root manifest plus index pieces.
//! The Worker never opens either: it admits a piece's claim and its closure
//! membership only through the shared object-type predicates in
//! `engram_core::cloud::gateway`, and binds each piece by type, length and
//! wire BLAKE3 like any other closure member. A piece unchanged since the
//! previous generation is claimed again under its original id and binding and
//! must classify as a reuse, with nothing to upload.

use super::publish_v2::{post_publish, seed_registers};
use super::rows_sql::*;
use super::sqlite::process_publish;
use super::sqlite::Sqlite as TestSqlBackend;
use engram_worker_harness as real_worker;

use ed25519_dalek::SigningKey;
use engram_core::client_ops::ClaimClassification as RouteClassification;
use engram_core::client_ops::{
    PublicationDeclaration, PublicationEntry, PublicationSupport, PublishClaim, PublishRouteReply,
};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use real_worker::{hex, WorkerHarness};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn claim(object_id: ObjectId, object_type: ObjectType, wire_b3: [u8; 32]) -> PublishClaim {
    PublishClaim {
        object_id,
        object_type: object_type as u8,
        wire_len: 100,
        wire_b3,
    }
}

/// One declaration whose entries each support the listed objects.
fn declaration(
    closure: Vec<PublishClaim>,
    support: &[([u8; 16], ObjectId)],
) -> PublicationDeclaration {
    let mut entries = Vec::<PublicationEntry>::new();
    for (entry, _) in support {
        match entries.iter_mut().find(|row| row.entry_pseudonym == *entry) {
            Some(row) => row.object_count += 1,
            None => entries.push(PublicationEntry {
                entry_pseudonym: *entry,
                disposition: PublicationDisposition::Captured,
                object_count: 1,
            }),
        }
    }
    let mut declaration = PublicationDeclaration {
        entries,
        closure,
        support: support
            .iter()
            .map(|(entry, object)| PublicationSupport {
                entry_pseudonym: *entry,
                object_id: *object,
            })
            .collect(),
    };
    declaration.normalize();
    declaration
}

#[allow(clippy::too_many_arguments)]
fn settle<S: AccountRows>(
    rows: &mut S,
    declaration: &PublicationDeclaration,
    pub_id: PubId,
    device: [u8; 16],
    rank: u64,
    manifest_id: ObjectId,
    previous: Option<ObjectId>,
    now: u64,
) -> Vec<PublishReply> {
    let head_hash = [rank as u8; 32];
    let mut replies = vec![process_publish(
        rows,
        PublishRequest::head_cas_begin(
            declaration,
            pub_id,
            device,
            rank,
            manifest_id,
            previous,
            head_hash,
        )
        .unwrap(),
        now,
    )
    .unwrap()];
    replies.push(
        process_publish(
            rows,
            PublishRequest::HeadCasPage {
                pub_id,
                cursor: 0,
                records: declaration.page(0).unwrap(),
            },
            now + 1,
        )
        .unwrap(),
    );
    replies.push(
        process_publish(
            rows,
            PublishRequest::HeadCasCommit {
                pub_id,
                device,
                rank,
                manifest_id,
                head_hash,
            },
            now + 2,
        )
        .unwrap(),
    );
    replies
}

fn closure<S: AccountRows>(rows: &S, device: &[u8; 16], rank: u64) -> BTreeSet<ObjectId> {
    rows.closure_page(device, rank, None)
        .unwrap()
        .rows
        .into_iter()
        .collect()
}

/// Two generations on one device. The first uploads two pieces and a chunk;
/// the second reuses one piece unchanged, uploads a replacement for the other,
/// and is refused when it claims the reused piece under any other binding.
fn exercise_index_piece_publications<S: AccountRows>(rows: &mut S) -> Vec<PublishReply> {
    seed_registers(rows);
    let device = [0xa1; 16];
    let (module_entry, repo_entry) = ([0xb1; 16], [0xb2; 16]);
    let (first_pub, first_manifest) = ([0xa0; 16], [0xa2; 16]);
    let (kept_piece, replaced_piece, chunk) = ([0xa3; 16], [0xa4; 16], [0xa5; 16]);
    let kept_b3 = [0x33; 32];
    let mut replies = Vec::new();

    replies.push(
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id: first_pub,
                bytes: 400,
                expires_at: 1_000,
            },
            100,
        )
        .unwrap(),
    );
    let claimed = process_publish(
        rows,
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id: first_pub,
            claims: vec![
                claim(first_manifest, ObjectType::Manifest, [0x32; 32]),
                claim(kept_piece, ObjectType::IndexPiece, kept_b3),
                claim(replaced_piece, ObjectType::IndexPiece, [0x34; 32]),
                claim(chunk, ObjectType::Chunk, [0x35; 32]),
            ],
        },
        101,
    )
    .unwrap();
    let PublishReply::Claimed {
        classifications, ..
    } = &claimed
    else {
        panic!("unexpected claim reply: {claimed:?}");
    };
    assert!(
        classifications.iter().all(|row| row.upload),
        "a first claim of every object is an upload: {classifications:?}"
    );
    replies.push(claimed);
    let first = declaration(
        vec![
            claim(kept_piece, ObjectType::IndexPiece, kept_b3),
            claim(replaced_piece, ObjectType::IndexPiece, [0x34; 32]),
            claim(chunk, ObjectType::Chunk, [0x35; 32]),
        ],
        &[
            (module_entry, kept_piece),
            (repo_entry, replaced_piece),
            (repo_entry, chunk),
        ],
    );
    replies.extend(settle(
        rows,
        &first,
        first_pub,
        device,
        1,
        first_manifest,
        None,
        102,
    ));

    for piece in [kept_piece, replaced_piece] {
        let row = rows.object(&piece).unwrap().unwrap();
        assert_eq!(row.object_type, ObjectType::IndexPiece as u8);
        assert_eq!(row.state, ObjectState::Live);
        assert_eq!(row.refcount, 1);
    }
    assert_eq!(
        closure(rows, &device, 1),
        BTreeSet::from([kept_piece, replaced_piece, chunk])
    );
    assert_eq!(
        rows.support(&device, 1, &IdSet::new(vec![kept_piece]).unwrap())
            .unwrap()[0]
            .active_entries,
        1
    );

    let (second_pub, second_manifest, new_piece) = ([0xc0; 16], [0xc2; 16], [0xc3; 16]);
    replies.push(
        process_publish(
            rows,
            PublishRequest::Reserve {
                pub_id: second_pub,
                bytes: 200,
                expires_at: 2_000,
            },
            200,
        )
        .unwrap(),
    );
    // A live piece claimed under the same id with a different binding, or
    // typed as a chunk, is a different object and is refused with an
    // `object_id_bound_differently` conflict. A piece must never be admitted
    // as a chunk or the reverse.
    for wrong in [
        claim(kept_piece, ObjectType::IndexPiece, [0x36; 32]),
        claim(kept_piece, ObjectType::Chunk, kept_b3),
    ] {
        assert_eq!(
            process_publish(
                rows,
                PublishRequest::ClaimBatch {
                    batch_seq: 0,
                    pub_id: second_pub,
                    claims: vec![wrong],
                },
                201,
            ),
            Err(RowsError::Conflict("object_id_bound_differently".into()))
        );
    }
    let claimed = process_publish(
        rows,
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id: second_pub,
            claims: vec![
                claim(second_manifest, ObjectType::Manifest, [0x42; 32]),
                claim(kept_piece, ObjectType::IndexPiece, kept_b3),
                claim(new_piece, ObjectType::IndexPiece, [0x43; 32]),
            ],
        },
        202,
    )
    .unwrap();
    assert_eq!(
        claimed,
        PublishReply::Claimed {
            classifications: vec![
                ClaimClassification {
                    object_id: second_manifest,
                    upload: true,
                },
                ClaimClassification {
                    object_id: kept_piece,
                    upload: false,
                },
                ClaimClassification {
                    object_id: new_piece,
                    upload: true,
                },
            ],
            uploads: 2,
        }
    );
    replies.push(claimed);
    let second = declaration(
        vec![
            claim(kept_piece, ObjectType::IndexPiece, kept_b3),
            claim(new_piece, ObjectType::IndexPiece, [0x43; 32]),
        ],
        &[(module_entry, kept_piece), (repo_entry, new_piece)],
    );
    replies.extend(settle(
        rows,
        &second,
        second_pub,
        device,
        2,
        second_manifest,
        Some(first_manifest),
        203,
    ));

    assert_eq!(
        closure(rows, &device, 2),
        BTreeSet::from([kept_piece, new_piece])
    );
    // The reused piece is now a member of both retained generations.
    assert_eq!(rows.object(&kept_piece).unwrap().unwrap().refcount, 2);
    assert_eq!(
        rows.object(&new_piece).unwrap().unwrap().state,
        ObjectState::Live
    );
    assert_eq!(
        rows.head(&device).unwrap().unwrap().manifest_id,
        second_manifest
    );
    replies
}

#[test]
fn index_piece_claims_reuse_and_closure_admission_match_in_memrows_and_sqlrows() {
    assert!(engram_core::cloud::gateway::is_publication_object_type(
        ObjectType::IndexPiece as u8
    ));
    assert!(engram_core::cloud::gateway::is_closure_member_type(
        ObjectType::IndexPiece as u8
    ));

    let mut memory = MemRows::new();
    let expected = exercise_index_piece_publications(&mut memory);

    let gauge = Arc::new(InstanceGauge::new("index-piece-parity".into()));
    let counters = RequestCounters::new(gauge);
    let backend = Arc::new(TestSqlBackend::new());
    let mut sql = SqlRows::new(CountingSql::new(backend, counters));
    let actual = exercise_index_piece_publications(&mut sql);

    assert_eq!(actual, expected);
}

fn wire_claim(object_id: ObjectId, object_type: ObjectType, wire: &[u8]) -> PublishClaim {
    PublishClaim {
        object_id,
        object_type: object_type as u8,
        wire_len: wire.len() as u64,
        wire_b3: *blake3::hash(wire).as_bytes(),
    }
}

fn route_ok(
    base_url: &str,
    account_id: [u8; 16],
    token: &str,
    control_head: [u8; 32],
    label: &str,
    request: &PublishRequest,
) -> PublishRouteReply {
    let (status, body) = post_publish(base_url, account_id, token, control_head, request);
    assert_eq!(status, 200, "{label} failed: {body}");
    serde_json::from_str(&body).unwrap_or_else(|error| panic!("{label} reply {body}: {error}"))
}

/// The same flow against the deployed Worker code: piece uploads under a
/// publish claim receipt, a second generation that reuses one piece without
/// uploading it, and settlement of both closures. The root manifests are
/// sealed over arbitrary bytes, which the Worker accepts because it binds a
/// manifest by type, length and hash and never decodes it.
#[test]
fn index_piece_upload_reuse_and_closure_admission_against_real_worker() {
    let Some(wrangler) = real_worker::runtime_or_skip() else {
        return;
    };
    let harness = WorkerHarness::start(wrangler, &[]).unwrap();
    let account_id = [0x81; 16];
    let device = SigningKey::from_bytes(&[0x82; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let control_record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id,
            keyset_id: [0x83; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x84; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x85; 32],
            wrapper_locator: [0x86; 32],
            ts: 1,
        },
    );
    let control_head = engram_core::control::record_hash(&control_record);
    let control_record = engram_core::control::record_to_bytes(&control_record);
    let mut client = harness.client_for_account(account_id).unwrap();
    let created = client
        .post_v2(
            account_id,
            "lifecycle",
            &serde_json::json!({
                "operation": "genesis_create",
                "account_generation": 0,
                "quota_bytes": 1_000_000,
                "control_head": control_head,
                "control_record": control_record,
                "device": pseudonym,
            }),
            real_worker::V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(created.status, 200, "genesis failed: {}", created.text());
    client
        .mint_worker_token(account_id, &device, control_head, 0)
        .unwrap();
    let token = client.worker_token().expect("worker token").to_string();
    let base_url = harness.base_url();

    let seal = |object_type: ObjectType, object_id: ObjectId, fill: u8| {
        let context = ObjectContext {
            account_id,
            keyset_id: [0x83; 16],
            key_epoch: 0,
            object_type,
            object_id,
            encoding: Encoding::Raw,
        };
        envelope::seal(&[0x87; 32], &context, &[fill; 24], &[fill; 96]).unwrap()
    };
    let (module_entry, repo_entry) = ([0x91; 16], [0x92; 16]);
    let (kept_id, replaced_id, new_id) = ([0x93; 16], [0x94; 16], [0x95; 16]);
    let kept = seal(ObjectType::IndexPiece, kept_id, 0x01);
    let replaced = seal(ObjectType::IndexPiece, replaced_id, 0x02);
    let new = seal(ObjectType::IndexPiece, new_id, 0x03);
    // Sealed as a chunk but claimed as a piece: the upload must refuse it,
    // because the header type is part of the binding.
    let mistyped_id = [0x96; 16];
    let mistyped = seal(ObjectType::Chunk, mistyped_id, 0x04);
    let (first_manifest_id, second_manifest_id) = ([0x97; 16], [0x98; 16]);
    let first_manifest = seal(ObjectType::Manifest, first_manifest_id, 0x05);
    let second_manifest = seal(ObjectType::Manifest, second_manifest_id, 0x06);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    // First generation: every object is new.
    let first_pub = [0x99; 16];
    let first_claims = vec![
        wire_claim(first_manifest_id, ObjectType::Manifest, &first_manifest),
        wire_claim(kept_id, ObjectType::IndexPiece, &kept),
        wire_claim(replaced_id, ObjectType::IndexPiece, &replaced),
        wire_claim(mistyped_id, ObjectType::IndexPiece, &mistyped),
    ];
    route_ok(
        &base_url,
        account_id,
        &token,
        control_head,
        "first reserve",
        &PublishRequest::Reserve {
            pub_id: first_pub,
            bytes: first_claims.iter().map(|claim| claim.wire_len).sum(),
            expires_at: now + 600_000,
        },
    );
    let PublishRouteReply::Claimed {
        classifications,
        claim_receipt,
    } = route_ok(
        &base_url,
        account_id,
        &token,
        control_head,
        "first claim",
        &PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id: first_pub,
            claims: first_claims.clone(),
        },
    )
    else {
        panic!("first claim was not answered with a receipt");
    };
    assert!(classifications.iter().all(|row| row.upload));
    for (id, wire) in [
        (first_manifest_id, &first_manifest),
        (kept_id, &kept),
        (replaced_id, &replaced),
    ] {
        let stored = client
            .put_object(&hex(&id), wire, Some((&claim_receipt, &first_claims)))
            .unwrap();
        assert_eq!(
            stored.status,
            200,
            "PUT {} failed: {}",
            hex(&id),
            stored.text()
        );
    }
    let refused = client
        .put_object(
            &hex(&mistyped_id),
            &mistyped,
            Some((&claim_receipt, &first_claims)),
        )
        .unwrap();
    assert_eq!(refused.status, 409, "{}", refused.text());
    assert_eq!(
        refused.json().unwrap()["code"].as_str(),
        Some("object_binding_mismatch")
    );
    let first = declaration(
        vec![
            wire_claim(kept_id, ObjectType::IndexPiece, &kept),
            wire_claim(replaced_id, ObjectType::IndexPiece, &replaced),
        ],
        &[(module_entry, kept_id), (repo_entry, replaced_id)],
    );
    let first_head = [0x9a; 32];
    for (label, request) in [
        (
            "first begin",
            PublishRequest::head_cas_begin(
                &first,
                first_pub,
                pseudonym,
                1,
                first_manifest_id,
                None,
                first_head,
            )
            .unwrap(),
        ),
        (
            "first page",
            PublishRequest::HeadCasPage {
                pub_id: first_pub,
                cursor: 0,
                records: first.page(0).unwrap(),
            },
        ),
        (
            "first commit",
            PublishRequest::HeadCasCommit {
                pub_id: first_pub,
                device: pseudonym,
                rank: 1,
                manifest_id: first_manifest_id,
                head_hash: first_head,
            },
        ),
    ] {
        route_ok(&base_url, account_id, &token, control_head, label, &request);
    }

    // Second generation: the unchanged piece is claimed again under its
    // original id and binding and classifies as a reuse, so nothing is
    // uploaded for it; only the new piece and the new root are uploaded.
    let second_pub = [0x9b; 16];
    let second_claims = vec![
        wire_claim(second_manifest_id, ObjectType::Manifest, &second_manifest),
        wire_claim(kept_id, ObjectType::IndexPiece, &kept),
        wire_claim(new_id, ObjectType::IndexPiece, &new),
    ];
    route_ok(
        &base_url,
        account_id,
        &token,
        control_head,
        "second reserve",
        &PublishRequest::Reserve {
            pub_id: second_pub,
            bytes: (second_manifest.len() + new.len()) as u64,
            expires_at: now + 600_000,
        },
    );
    let PublishRouteReply::Claimed {
        classifications,
        claim_receipt,
    } = route_ok(
        &base_url,
        account_id,
        &token,
        control_head,
        "second claim",
        &PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id: second_pub,
            claims: second_claims.clone(),
        },
    )
    else {
        panic!("second claim was not answered with a receipt");
    };
    assert_eq!(
        classifications,
        vec![
            RouteClassification {
                object_id: second_manifest_id,
                upload: true,
            },
            RouteClassification {
                object_id: kept_id,
                upload: false,
            },
            RouteClassification {
                object_id: new_id,
                upload: true,
            },
        ]
    );
    for (id, wire) in [(second_manifest_id, &second_manifest), (new_id, &new)] {
        let stored = client
            .put_object(&hex(&id), wire, Some((&claim_receipt, &second_claims)))
            .unwrap();
        assert_eq!(
            stored.status,
            200,
            "PUT {} failed: {}",
            hex(&id),
            stored.text()
        );
    }
    let second = declaration(
        vec![
            wire_claim(kept_id, ObjectType::IndexPiece, &kept),
            wire_claim(new_id, ObjectType::IndexPiece, &new),
        ],
        &[(module_entry, kept_id), (repo_entry, new_id)],
    );
    let second_head = [0x9c; 32];
    for (label, request) in [
        (
            "second begin",
            PublishRequest::head_cas_begin(
                &second,
                second_pub,
                pseudonym,
                2,
                second_manifest_id,
                Some(first_manifest_id),
                second_head,
            )
            .unwrap(),
        ),
        (
            "second page",
            PublishRequest::HeadCasPage {
                pub_id: second_pub,
                cursor: 0,
                records: second.page(0).unwrap(),
            },
        ),
        (
            "second commit",
            PublishRequest::HeadCasCommit {
                pub_id: second_pub,
                device: pseudonym,
                rank: 2,
                manifest_id: second_manifest_id,
                head_hash: second_head,
            },
        ),
    ] {
        route_ok(&base_url, account_id, &token, control_head, label, &request);
    }

    // Both generations' pieces are readable from the cloud as uploaded.
    for (id, wire) in [(kept_id, &kept), (replaced_id, &replaced), (new_id, &new)] {
        let fetched = client.get_object(&hex(&id)).unwrap();
        assert_eq!(fetched.status, 200, "GET {} failed", hex(&id));
        assert_eq!(&fetched.body, wire);
    }
}
