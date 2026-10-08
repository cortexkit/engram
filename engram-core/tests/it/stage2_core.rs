//! Core protocol obligations: deterministic token vectors and the durable
//! client lease transition/admission functions.

use ed25519_dalek::SigningKey;
use engram_core::cloud::session_gateway::{SessionError, TokenCasRequest};
use engram_core::cloud::session_lease::{
    classify_turn, transition, CasOutcome, ClientState, LeaseEvent, LeaseState, TurnAdmission,
    TurnClassification,
};
use engram_core::cloud::token::{
    AncestryHeader, FoldMarker, ObjRef, TokenBlob, TokenBody, TokenError, TokenHints,
    MAX_CUMULATIVE_ARCHIVES, MAX_HEADER_BYTES, MAX_PROTECTED_UNION, MAX_TOKEN_BLOB_BYTES,
    MAX_TOKEN_TAILS, TOKEN_FMT,
};
use engram_core::envelope::{Encoding, ObjectContext, ObjectType};

const ACCOUNT: [u8; 16] = [0x11; 16];
const SESSION: [u8; 16] = [0x22; 16];
const HOLDER: [u8; 16] = [0x33; 16];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn obj(id: u8) -> ObjRef {
    ObjRef {
        object_id: [id; 16],
        digest: [id.wrapping_add(1); 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 4096,
        wire_len: 4096,
        wire_b3: [0; 32],
    }
}

fn body(seq: u64, generation: u32, holder: [u8; 16]) -> TokenBody {
    TokenBody {
        fmt: TOKEN_FMT,
        account_id: ACCOUNT,
        session_ref: SESSION,
        term: 1,
        account_generation: generation,
        holder,
        token_seq: seq,
        predecessor_token_hash: [0; 32],
        control_head: [0x55; 32],
        lineage_id: [0x66; 16],
        last_seq: seq * 10,
        fence_epoch: seq,
        folded_commit: None,
        tails: Vec::new(),
        hints: TokenHints {
            segment_id: [0x77; 16],
            end_offset: seq * 4096,
            end_hash: [0x88; 32],
        },
    }
}

fn token_fixture(
    body: &TokenBody,
    object_id: [u8; 16],
    signer: &SigningKey,
    fold: Option<&FoldMarker>,
) -> (TokenBlob, AncestryHeader) {
    token_fixture_with_predecessor(body, object_id, signer, fold, [0; 32])
}

fn token_fixture_with_predecessor(
    body: &TokenBody,
    object_id: [u8; 16],
    signer: &SigningKey,
    fold: Option<&FoldMarker>,
    predecessor_header_hash: [u8; 32],
) -> (TokenBlob, AncestryHeader) {
    let signed = body.sign(signer).unwrap();
    let context = ObjectContext {
        account_id: ACCOUNT,
        keyset_id: [0x99; 16],
        key_epoch: 1,
        object_type: ObjectType::Token,
        object_id,
        encoding: Encoding::Raw,
    };
    let blob = TokenBlob::seal(object_id, &[0xAA; 32], &context, &[0xBB; 24], &signed).unwrap();
    let header = AncestryHeader::sign(
        body.header_body_with_predecessor_hash(predecessor_header_hash)
            .unwrap(),
        blob.wire_b3(),
        fold,
        signer,
    )
    .unwrap();
    (blob, header)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn token_golden_vectors_are_byte_exact() {
    let signer = key(0x42);
    let token_body = body(7, 3, HOLDER);
    let (blob, header) = token_fixture(&token_body, [0xC3; 16], &signer, None);
    let body_bytes = token_body.canonical_bytes().unwrap();

    // These values are generated from fixed inputs and intentionally do not
    // get rewritten by the test suite.
    assert_eq!(hex(&body_bytes), "01111111111111111111111111111111112222222222222222222222222222222201000000000000000300000033333333333333333333333333333333070000000000000000000000000000000000000000000000000000000000000000000000000000005555555555555555555555555555555555555555555555555555555555555555666666666666666666666666666666664600000000000000070000000000000000000000007777777777777777777777777777777700700000000000008888888888888888888888888888888888888888888888888888888888888888");
    assert_eq!(header.body.predecessor_header_hash, [0; 32]);
    assert_eq!(
        hex(&blob.encoded()[..43]),
        "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3454e475201040100000000bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert_eq!(
        hex(&blob.wire_b3()),
        "cbea622b81273cc50b35e21d662bb360d843db3e192b0a93094a0862f0f545c2"
    );
    assert_eq!(blob.encoded().len(), 4155);
}

#[test]
fn token_header_tamper_sweep_checks_each_field() {
    let signer = key(0x42);
    let token_body = body(7, 3, HOLDER);
    let (blob, original) = token_fixture(&token_body, [0xC3; 16], &signer, None);
    assert!(original.verify(&signer.verifying_key()));

    macro_rules! tampered {
        ($name:literal, $change:expr) => {{
            let mut candidate = original.clone();
            $change(&mut candidate);
            assert!(
                !candidate.verify(&signer.verifying_key()),
                "{name}",
                name = $name
            );
        }};
    }
    tampered!("fmt", |header: &mut AncestryHeader| header.body.fmt ^= 1);
    tampered!("account_id", |header: &mut AncestryHeader| header
        .body
        .account_id[0] ^=
        1);
    tampered!("session_ref", |header: &mut AncestryHeader| header
        .body
        .session_ref[0] ^=
        1);
    tampered!("term", |header: &mut AncestryHeader| header.body.term ^= 1);
    tampered!("account_generation", |header: &mut AncestryHeader| {
        header.body.account_generation ^= 1
    });
    tampered!("holder", |header: &mut AncestryHeader| header
        .body
        .holder[0] ^= 1);
    tampered!("token_seq", |header: &mut AncestryHeader| header
        .body
        .token_seq ^=
        1);
    tampered!("predecessor_token_hash", |header: &mut AncestryHeader| {
        header.body.predecessor_token_hash[0] ^= 1
    });
    tampered!("predecessor_header_hash", |header: &mut AncestryHeader| {
        header.body.predecessor_header_hash[0] ^= 1
    });
    tampered!("control_head", |header: &mut AncestryHeader| header
        .body
        .control_head[0] ^=
        1);
    tampered!("lineage_id", |header: &mut AncestryHeader| header
        .body
        .lineage_id[0] ^=
        1);
    tampered!("last_seq", |header: &mut AncestryHeader| header
        .body
        .last_seq ^= 1);
    tampered!("fence_epoch", |header: &mut AncestryHeader| header
        .body
        .fence_epoch ^=
        1);
    tampered!("token_blob_b3", |header: &mut AncestryHeader| header
        .token_blob_b3[0] ^=
        1);
    tampered!("fold_b3", |header: &mut AncestryHeader| header.fold_b3
        [0] ^= 1);
    tampered!("signature", |header: &mut AncestryHeader| header.sig[0] ^=
        1);

    let mut changed_blob = blob.encoded();
    changed_blob[16] ^= 1;
    assert_ne!(blob.wire_b3(), *blake3::hash(&changed_blob).as_bytes());
}

#[test]
fn token_e1_bindings_are_distinct() {
    let signer = key(0x42);
    let newer = body(2, 4, HOLDER);
    let older = body(3, 3, HOLDER);

    let (blob_n, header_n) = token_fixture(&newer, [0xC3; 16], &signer, None);
    let (blob_n1, _) = token_fixture(&older, [0xD4; 16], &signer, None);
    assert_ne!(blob_n.encoded(), blob_n1.encoded());
    let mut mismatched = header_n.clone();
    mismatched.token_blob_b3 = blob_n1.wire_b3();
    assert!(!mismatched.verify(&signer.verifying_key()));
    assert_ne!(header_n.token_blob_b3, blob_n1.wire_b3());

    let archive = obj(0xE1);
    let marker = FoldMarker::new(archive.clone(), vec![archive.clone()]).unwrap();
    let (_, folded_header) = token_fixture(&newer, [0xE2; 16], &signer, Some(&marker));
    let mut bad_fold = folded_header.clone();
    bad_fold.fold_b3[0] ^= 1;
    assert!(!bad_fold.verify(&signer.verifying_key()));
    assert_ne!(folded_header.fold_b3, [0; 32]);
}

#[test]
fn token_bound_caps_cover_tails_archives_union_blob_and_header() {
    let mut token = body(1, 1, HOLDER);
    token.tails = (0..=MAX_TOKEN_TAILS as u16)
        .map(|id| obj((id % 250) as u8))
        .collect();
    assert_eq!(token.canonical_bytes(), Err(TokenError::OverCap));
    token.tails.truncate(MAX_TOKEN_TAILS);
    assert!(token.canonical_bytes().is_ok());

    let archive = obj(0xF0);
    let indexes: Vec<ObjRef> = (0..MAX_CUMULATIVE_ARCHIVES)
        .map(|id| obj((id % 240) as u8))
        .collect();
    assert!(FoldMarker::new(archive.clone(), indexes.clone()).is_ok());
    let mut too_many = indexes;
    too_many.push(obj(0xEF));
    assert_eq!(FoldMarker::new(archive, too_many), Err(TokenError::OverCap));

    let index_refs: Vec<ObjRef> = (0..MAX_PROTECTED_UNION)
        .map(|index| ObjRef {
            object_id: (index as u128).to_le_bytes(),
            digest: [index as u8; 32],
            encoding_id: 1,
            key_epoch: 1,
            raw_len: 1,
            wire_len: 1,
            wire_b3: [0; 32],
        })
        .collect();
    let archive = index_refs[0].clone();
    let marker = FoldMarker::new(archive, index_refs[..MAX_CUMULATIVE_ARCHIVES].to_vec()).unwrap();
    assert_eq!(
        FoldMarker::new(index_refs[0].clone(), index_refs[..63].to_vec()),
        Err(TokenError::OverCap)
    );
    let mut union_body = body(1, 1, HOLDER);
    let tail_end = MAX_CUMULATIVE_ARCHIVES + MAX_TOKEN_TAILS;
    union_body.tails = index_refs[MAX_CUMULATIVE_ARCHIVES..tail_end].to_vec();
    let index_ids: Vec<_> = index_refs[tail_end..]
        .iter()
        .map(|reference| reference.object_id)
        .collect();
    let union =
        TokenCasRequest::protected_union_with_index_ids(&union_body, Some(&marker), &index_ids)
            .unwrap();
    assert_eq!(union.len(), MAX_PROTECTED_UNION);
    let small_marker = FoldMarker::new(obj(0xFD), vec![obj(0xFD)]).unwrap();
    let mut tail_body = union_body.clone();
    tail_body.tails.push(ObjRef {
        object_id: [0xFE; 16],
        digest: [0xFE; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 1,
        wire_len: 1,
        wire_b3: [0; 32],
    });
    let tail_union = TokenCasRequest::protected_union_for(&tail_body, Some(&small_marker)).unwrap();
    assert!(tail_union.contains(&[0xFE; 16]));
    let mut over_body = tail_body;
    over_body.tails.push(ObjRef {
        object_id: [0xFE; 16],
        digest: [0xFE; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 1,
        wire_len: 1,
        wire_b3: [0; 32],
    });
    assert_eq!(
        TokenCasRequest::protected_union_with_index_ids(&over_body, Some(&marker), &index_ids),
        Err(SessionError::Token(TokenError::OverCap))
    );
    let signer = key(0x42);
    let (over_blob, over_header) = token_fixture(&body(1, 1, HOLDER), [0xFA; 16], &signer, None);
    let over_ids: Vec<[u8; 16]> = (0..=MAX_PROTECTED_UNION as u128)
        .map(|id| id.to_le_bytes())
        .collect();
    let over_request = TokenCasRequest {
        expected_term: 1,
        expected_blob_b3: [0; 32],
        new_blob: over_blob,
        ancestry_header: over_header,
        fold_marker: None,
        protected_union: over_ids,
    };
    assert_eq!(
        over_request.encode(),
        Err(SessionError::Token(TokenError::OverCap))
    );

    let (blob, header) = token_fixture(&body(1, 1, HOLDER), [0xC3; 16], &signer, None);
    assert!(blob.encoded().len() <= MAX_TOKEN_BLOB_BYTES);
    assert!(header.canonical_bytes().unwrap().len() <= MAX_HEADER_BYTES);
    assert_eq!(
        TokenBlob::from_wire([1; 16], vec![0; MAX_TOKEN_BLOB_BYTES]),
        Err(TokenError::OverCap)
    );
    assert_eq!(
        AncestryHeader::decode(&vec![0; MAX_HEADER_BYTES + 1]),
        Err(TokenError::OverCap)
    );
}

#[test]
fn lease_machine_property_and_admission_table() {
    let states = [
        LeaseState::Inactive,
        LeaseState::Active,
        LeaseState::Uncertain,
        LeaseState::LocalOnly,
        LeaseState::Handoff,
        LeaseState::TakeoverVerify,
        LeaseState::Ambiguous,
        LeaseState::AcquireAmbiguous,
        LeaseState::Parked,
        LeaseState::Forked,
    ];
    for state in states {
        let client = ClientState {
            lease: state,
            term: 9,
            base_token_hash: [1; 32],
            ..ClientState::default()
        };
        match state {
            LeaseState::Active => assert!(matches!(classify_turn(client), TurnAdmission::Admit(_))),
            LeaseState::Uncertain
            | LeaseState::LocalOnly
            | LeaseState::Ambiguous
            | LeaseState::AcquireAmbiguous
            | LeaseState::Forked => assert!(matches!(
                classify_turn(client),
                TurnAdmission::Admit(TurnClassification {
                    cloud_durable: false,
                    ..
                })
            )),
            LeaseState::Inactive
            | LeaseState::Handoff
            | LeaseState::TakeoverVerify
            | LeaseState::Parked => assert_eq!(classify_turn(client), TurnAdmission::Refuse),
        }
        let captured = classify_turn(client);
        let after = transition(client, LeaseEvent::PublicationQuotaBlocked).state;
        assert_eq!(captured, classify_turn(client));
        assert_eq!(after.lease, state);
    }

    let mut state = ClientState::default();
    for byte in 0u16..1024 {
        let event = match byte % 12 {
            0 => LeaseEvent::AcquireRequested,
            1 => LeaseEvent::AcquireTimedOut,
            2 => LeaseEvent::AcquireLanded { term: byte as u64 },
            3 => LeaseEvent::TakeoverVerified,
            4 => LeaseEvent::RenewalHalfTtl,
            5 => LeaseEvent::RenewalTtlElapsed,
            6 => LeaseEvent::ReleaseRequested,
            7 => LeaseEvent::FinalCasTimedOut,
            8 => LeaseEvent::CasReconciled {
                outcome: CasOutcome::NotCommitted,
            },
            9 => LeaseEvent::TakeoverVerificationFailed,
            10 => LeaseEvent::ForkMaterialized,
            _ => LeaseEvent::PublicationCleared,
        };
        state = transition(state, event).state;
        assert!(states.contains(&state.lease));
        if state.lease == LeaseState::LocalOnly {
            assert_ne!(
                transition(
                    state,
                    LeaseEvent::RenewalAcknowledged {
                        term: state.term,
                        same_holder: true,
                        unexpired: true
                    }
                )
                .state
                .lease,
                LeaseState::Active
            );
        }
    }
}
