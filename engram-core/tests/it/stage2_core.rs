//! Stage-2 core protocol obligations: deterministic token vectors, session
//! exactly-once schedules, and the durable client lease machine.

use ed25519_dalek::SigningKey;
use engram_core::cloud::explore::{explore, Delivery, Schedule};
use engram_core::cloud::session_gateway::{
    SessionError, SessionGateway, SessionHandle, SessionResult, SessionState, TokenCasRequest,
    OP_CLASS_LEASE_RENEW, OP_CLASS_TOKEN_CAS,
};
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
use engram_core::signed_req::{sign_req, Operation, TokenHeadCasSubtype};

const ACCOUNT: [u8; 16] = [0x11; 16];
const SESSION: [u8; 16] = [0x22; 16];
const HOLDER: [u8; 16] = [0x33; 16];
const OTHER: [u8; 16] = [0x44; 16];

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
fn token_generation_regression_is_typed_and_e1_bindings_are_distinct() {
    let signer = key(0x42);
    let newer = body(2, 4, HOLDER);
    let older = body(3, 3, HOLDER);
    assert_eq!(
        TokenBody::reject_generation_regression(&newer, &older),
        Err(TokenError::GenerationRegression)
    );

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

// The remaining schedule tests use a small helper that creates real signed
// requests and account-issued handle signatures for SessionGateway.
fn scheduled_call<T>(schedule: &mut Schedule, call: impl FnOnce() -> T) -> Option<T> {
    match schedule.next() {
        Delivery::Ok => Some(call()),
        Delivery::ResponseLost => {
            let _ = call();
            None
        }
        Delivery::Dropped => None,
    }
}

struct Fixture {
    gateway: SessionGateway,
    device: SigningKey,
    other_device: SigningKey,
    handle_key: SigningKey,
    next_auth: u64,
}

impl Fixture {
    fn new() -> Self {
        let device = key(1);
        let other_device = key(2);
        let handle_key = key(9);
        let mut gateway = SessionGateway::fresh();
        gateway
            .register_session(
                ACCOUNT,
                SESSION,
                1,
                1,
                handle_key.verifying_key().to_bytes(),
            )
            .unwrap();
        gateway
            .register_device(HOLDER, device.verifying_key().to_bytes())
            .unwrap();
        gateway
            .register_device(OTHER, other_device.verifying_key().to_bytes())
            .unwrap();
        gateway.acquire([0xA0; 16], HOLDER, false, 0).unwrap();
        Self {
            gateway,
            device,
            other_device,
            handle_key,
            next_auth: 1,
        }
    }

    fn handle_for(
        &self,
        req: &engram_core::signed_req::SignedReq,
        body: &[u8],
        signer: [u8; 16],
        op_class: u8,
        auth: u64,
        handle_id: [u8; 16],
    ) -> SessionHandle {
        SessionHandle::sign(
            SessionHandle {
                handle_id,
                authorization_seq: auth,
                signer_pseudonym: signer,
                account_generation: 1,
                op_class,
                session_ref: SESSION,
                request_digest: SessionHandle::digest_for(req, body),
                expiry_do_ms: u64::MAX,
                handle_key_generation: 1,
                sig: [0; 64],
            },
            &self.handle_key,
        )
    }

    fn signed_token(
        &self,
        seq: u64,
        object_id: [u8; 16],
        expected_blob: [u8; 32],
    ) -> (Vec<u8>, TokenBlob) {
        let b = body(seq, 1, HOLDER);
        let predecessor_header_hash = self.gateway.snapshot().registers.current_header_hash;
        let (blob, header) = token_fixture_with_predecessor(
            &b,
            object_id,
            &self.device,
            None,
            predecessor_header_hash,
        );
        let request = TokenCasRequest {
            expected_term: 1,
            expected_blob_b3: expected_blob,
            new_blob: blob.clone(),
            ancestry_header: header,
            fold_marker: None,
            protected_union: Vec::new(),
        };
        (request.encode().unwrap(), blob)
    }

    fn execute_with_class(
        &mut self,
        body: Vec<u8>,
        signer: [u8; 16],
        auth: u64,
        ack: u64,
        op_class: u8,
    ) -> Result<SessionResult, SessionError> {
        let device = if signer == HOLDER {
            &self.device
        } else {
            &self.other_device
        };
        let req = sign_req(
            device,
            ACCOUNT,
            Operation::TokenHeadCas,
            [0; 32],
            &body,
            [auth as u8; 16],
            [auth as u8; 24],
            1_000_000_000,
            [0; 32],
            1,
        );
        let handle = self.handle_for(&req, &body, signer, op_class, auth, [auth as u8; 16]);
        self.gateway
            .execute(&req, &body, &handle, &device.verifying_key(), ack)
    }

    fn execute_token(
        &mut self,
        body: Vec<u8>,
        signer: [u8; 16],
        auth: u64,
        ack: u64,
    ) -> Result<SessionResult, SessionError> {
        self.execute_with_class(body, signer, auth, ack, OP_CLASS_TOKEN_CAS)
    }

    fn execute_body(
        &mut self,
        body: Vec<u8>,
        signer: [u8; 16],
        auth: u64,
        ack: u64,
    ) -> Result<SessionResult, SessionError> {
        let class = match body.first() {
            Some(value) if *value == TokenHeadCasSubtype::VoluntaryRetire as u8 => 3,
            Some(value) if *value == TokenHeadCasSubtype::ForcedRetire as u8 => 4,
            _ => OP_CLASS_TOKEN_CAS,
        };
        self.execute_with_class(body, signer, auth, ack, class)
    }

    fn fold_first_token(&mut self) -> [u8; 16] {
        let archive = [0xE1; 16];
        let marker = FoldMarker::new(obj(0xE1), vec![obj(0xE1)]).unwrap();
        let b = body(1, 1, HOLDER);
        let (blob, header) = token_fixture(&b, [0xE2; 16], &self.device, Some(&marker));
        let op = TokenCasRequest {
            expected_term: 1,
            expected_blob_b3: [0; 32],
            new_blob: blob,
            ancestry_header: header,
            fold_marker: Some(marker),
            protected_union: vec![archive],
        }
        .encode()
        .unwrap();
        let auth = self.next_auth;
        self.next_auth += 1;
        assert_eq!(
            self.execute_body(op, HOLDER, auth, auth - 1),
            Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
        );
        archive
    }

    fn next_token(&mut self) -> Result<SessionResult, SessionError> {
        let snapshot = self.gateway.snapshot();
        let seq = snapshot.registers.token_seq + 1;
        let expected = snapshot.registers.current_blob_b3;
        let (body, _) = self.signed_token(seq, [seq as u8; 16], expected);
        let auth = self.next_auth;
        self.next_auth += 1;
        self.execute_token(body, HOLDER, auth, auth - 1)
    }
}

#[test]
fn gateway_acquire_id_is_idempotent_under_response_loss_schedules() {
    explore(2, |schedule| {
        let mut fx = Fixture::new();
        fx.gateway.advance_do_clock(100_000);
        let first = scheduled_call(schedule, || {
            fx.gateway.acquire([0xA1; 16], HOLDER, false, 100_000)
        });
        let second = scheduled_call(schedule, || {
            fx.gateway.acquire([0xA1; 16], HOLDER, false, 100_000)
        });
        assert!(
            fx.gateway.snapshot().registers.term == 1 || fx.gateway.snapshot().registers.term == 2
        );
        assert!(fx.gateway.snapshot().registers.term <= 2);
        if first.is_some() || fx.gateway.snapshot().registers.term == 2 {
            assert_eq!(fx.gateway.snapshot().registers.term, 2);
            assert!(matches!(
                second,
                Some(Ok(SessionResult::LeaseAcquired { term: 2 })) | None
            ));
        }
    });
}

#[test]
fn gateway_token_cas_is_exactly_once_under_response_loss_schedules() {
    explore(2, |schedule| {
        let mut fx = Fixture::new();
        let (body, _) = fx.signed_token(1, [1; 16], [0; 32]);
        let req = sign_req(
            &fx.device,
            ACCOUNT,
            Operation::TokenHeadCas,
            [0; 32],
            &body,
            [1; 16],
            [1; 24],
            1_000_000_000,
            [0; 32],
            1,
        );
        let handle = fx.handle_for(&req, &body, HOLDER, OP_CLASS_TOKEN_CAS, 1, [1; 16]);
        let first = scheduled_call(schedule, || {
            fx.gateway
                .execute(&req, &body, &handle, &fx.device.verifying_key(), 0)
        });
        let second = scheduled_call(schedule, || {
            fx.gateway
                .execute(&req, &body, &handle, &fx.device.verifying_key(), 0)
        });
        let snapshot = fx.gateway.snapshot();
        assert!(snapshot.registers.token_seq <= 1);
        assert!(snapshot.settlement_outbox.len() <= 1);
        if first.is_some() || snapshot.registers.token_seq == 1 {
            assert_eq!(snapshot.registers.token_seq, 1);
            assert_eq!(snapshot.settlement_outbox.len(), 1);
            assert!(matches!(
                second,
                Some(Ok(SessionResult::TokenCasAccepted { token_seq: 1 })) | None
            ));
        }
    });
}

#[test]
fn gateway_token_cas_duplicate_is_exactly_once() {
    let mut fx = Fixture::new();
    let (body, _) = fx.signed_token(1, [1; 16], [0; 32]);
    let req = sign_req(
        &fx.device,
        ACCOUNT,
        Operation::TokenHeadCas,
        [0; 32],
        &body,
        [1; 16],
        [1; 24],
        1_000_000_000,
        [0; 32],
        1,
    );
    let handle = fx.handle_for(&req, &body, HOLDER, OP_CLASS_TOKEN_CAS, 1, [1; 16]);
    assert_eq!(
        fx.gateway
            .execute(&req, &body, &handle, &fx.device.verifying_key(), 0),
        Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
    );
    assert_eq!(
        fx.gateway
            .execute(&req, &body, &handle, &fx.device.verifying_key(), 0),
        Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
    );
    assert_eq!(fx.gateway.snapshot().registers.token_seq, 1);
    assert_eq!(fx.gateway.outbox().len(), 1);
}

#[test]
fn gateway_header_hash_chain_accepts_three_tokens_and_rejects_bad_links() {
    let mut fx = Fixture::new();
    for _ in 0..3 {
        assert!(matches!(
            fx.next_token(),
            Ok(SessionResult::TokenCasAccepted { .. })
        ));
    }
    assert_eq!(fx.gateway.snapshot().registers.token_seq, 3);

    let mut genesis = Fixture::new();
    let first = body(1, 1, HOLDER);
    let (blob, header) =
        token_fixture_with_predecessor(&first, [0xA1; 16], &genesis.device, None, [1; 32]);
    let op = TokenCasRequest {
        expected_term: 1,
        expected_blob_b3: [0; 32],
        new_blob: blob,
        ancestry_header: header,
        fold_marker: None,
        protected_union: Vec::new(),
    }
    .encode()
    .unwrap();
    assert_eq!(
        genesis.execute_token(op, HOLDER, 1, 0),
        Err(SessionError::Conflict)
    );

    let snapshot = fx.gateway.snapshot();
    let fourth = body(4, 1, HOLDER);
    let (blob, header) =
        token_fixture_with_predecessor(&fourth, [0xA4; 16], &fx.device, None, [0xFE; 32]);
    let op = TokenCasRequest {
        expected_term: 1,
        expected_blob_b3: snapshot.registers.current_blob_b3,
        new_blob: blob,
        ancestry_header: header,
        fold_marker: None,
        protected_union: Vec::new(),
    }
    .encode()
    .unwrap();
    assert_eq!(
        fx.execute_token(op, HOLDER, 4, 3),
        Err(SessionError::Conflict)
    );
}

#[test]
fn gateway_duplicate_result_binding_never_discloses_result() {
    let mut fx = Fixture::new();
    let (body, _) = fx.signed_token(1, [1; 16], [0; 32]);
    let req = sign_req(
        &fx.device,
        ACCOUNT,
        Operation::TokenHeadCas,
        [0; 32],
        &body,
        [1; 16],
        [1; 24],
        1_000_000_000,
        [0; 32],
        1,
    );
    let handle = fx.handle_for(&req, &body, HOLDER, OP_CLASS_TOKEN_CAS, 1, [1; 16]);
    fx.gateway
        .execute(&req, &body, &handle, &fx.device.verifying_key(), 0)
        .unwrap();

    let foreign_req = sign_req(
        &fx.other_device,
        ACCOUNT,
        Operation::TokenHeadCas,
        [0; 32],
        &body,
        [2; 16],
        [2; 24],
        1_000_000_000,
        [0; 32],
        1,
    );
    let foreign_handle = fx.handle_for(&foreign_req, &body, OTHER, OP_CLASS_TOKEN_CAS, 1, [2; 16]);
    assert_eq!(
        fx.gateway.execute(
            &foreign_req,
            &body,
            &foreign_handle,
            &fx.other_device.verifying_key(),
            0
        ),
        Err(SessionError::LedgerBindingMismatch)
    );

    let renew_body = vec![0; 9];
    let renew_req = sign_req(
        &fx.device,
        ACCOUNT,
        Operation::LeaseRenew,
        [0; 32],
        &renew_body,
        [3; 16],
        [3; 24],
        1_000_000_000,
        [0; 32],
        1,
    );
    let renew_handle = fx.handle_for(
        &renew_req,
        &renew_body,
        HOLDER,
        OP_CLASS_LEASE_RENEW,
        1,
        [3; 16],
    );
    assert_eq!(
        fx.gateway.execute(
            &renew_req,
            &renew_body,
            &renew_handle,
            &fx.device.verifying_key(),
            0
        ),
        Err(SessionError::LedgerBindingMismatch)
    );
}

#[test]
fn gateway_acquire_is_idempotent_under_response_loss_and_term_conflicts() {
    let mut fx = Fixture::new();
    fx.gateway.advance_do_clock(100_000);
    assert_eq!(
        fx.gateway.acquire([7; 16], HOLDER, false, 100_000),
        Ok(SessionResult::LeaseAcquired { term: 2 })
    );
    assert_eq!(
        fx.gateway.acquire([7; 16], HOLDER, false, 100_000),
        Ok(SessionResult::LeaseAcquired { term: 2 })
    );
    assert_eq!(fx.gateway.snapshot().registers.term, 2);
    assert_eq!(
        fx.gateway.acquire([8; 16], OTHER, false, 100_000),
        Ok(SessionResult::LeaseHeld)
    );
    fx.gateway.acquire([9; 16], OTHER, true, 100_000).unwrap();

    /// A first token for the CURRENT term, naming `holder` and signed by
    /// `signer`. Everything but the holder matches the registers, so the
    /// only way it can conflict is on who holds the lease. A token built for
    /// term 1 would conflict on the term first and never reach that check.
    fn current_term_token(fx: &Fixture, holder: [u8; 16], signer: &SigningKey) -> Vec<u8> {
        let registers = fx.gateway.snapshot().registers;
        let mut token = body(1, 1, holder);
        token.term = registers.term;
        let (blob, header) = token_fixture_with_predecessor(
            &token,
            [9; 16],
            signer,
            None,
            registers.current_header_hash,
        );
        TokenCasRequest {
            expected_term: registers.term,
            expected_blob_b3: registers.current_blob_b3,
            new_blob: blob,
            ancestry_header: header,
            fold_marker: None,
            protected_union: Vec::new(),
        }
        .encode()
        .unwrap()
    }
    let submit_as_b = |fx: &mut Fixture, body: Vec<u8>, auth: u8| {
        let req = sign_req(
            &fx.other_device,
            ACCOUNT,
            Operation::TokenHeadCas,
            [0; 32],
            &body,
            [auth; 16],
            [auth; 24],
            1_000_000_000,
            [0; 32],
            1,
        );
        let handle = fx.handle_for(
            &req,
            &body,
            OTHER,
            OP_CLASS_TOKEN_CAS,
            auth.into(),
            [auth; 16],
        );
        let key = fx.other_device.verifying_key();
        fx.gateway.execute(&req, &body, &handle, &key, 0)
    };

    // The header is signed by A but B owns the current term: the DO returns
    // conflict, which the client maps to fork evidence.
    let forked = current_term_token(&fx, HOLDER, &fx.device);
    assert_eq!(
        submit_as_b(&mut fx, forked, 10),
        Err(SessionError::Conflict)
    );
    // Control: the same submission with B named as the header's holder (and
    // so signed by B's key) is accepted. Without it, the refusal above could
    // come from any other field of the token.
    let owned = current_term_token(&fx, OTHER, &fx.other_device);
    assert_eq!(
        submit_as_b(&mut fx, owned, 11),
        Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
    );
    assert_eq!(
        transition(
            ClientState {
                lease: LeaseState::Active,
                ..ClientState::default()
            },
            LeaseEvent::CasConflict
        )
        .state
        .lease,
        LeaseState::Forked
    );
}

#[test]
fn gateway_interval_overflow_requires_fold_and_binds_archive_union() {
    let mut fx = Fixture::new();
    for _ in 0..64 {
        fx.gateway
            .advance_do_clock(fx.gateway.snapshot().registers.token_seq * 20_000 + 20_000);
        assert!(matches!(
            fx.next_token(),
            Ok(SessionResult::TokenCasAccepted { .. })
        ));
    }
    assert_eq!(fx.gateway.snapshot().header_interval.len(), 64);
    let snapshot = fx.gateway.snapshot();
    let (op, _) = fx.signed_token(65, [0x65; 16], snapshot.registers.current_blob_b3);
    let auth = fx.next_auth;
    let req = sign_req(
        &fx.device,
        ACCOUNT,
        Operation::TokenHeadCas,
        [0; 32],
        &op,
        [auth as u8; 16],
        [auth as u8; 24],
        1_000_000_000,
        [0; 32],
        1,
    );
    let handle = fx.handle_for(
        &req,
        &op,
        HOLDER,
        OP_CLASS_TOKEN_CAS,
        auth,
        [auth as u8; 16],
    );
    assert_eq!(
        fx.gateway
            .execute(&req, &op, &handle, &fx.device.verifying_key(), auth - 1),
        Err(SessionError::Precondition(
            "header interval requires a fold before the next token"
        ))
    );
    assert!(!fx
        .gateway
        .snapshot()
        .burned_handles
        .contains_key(&[auth as u8; 16]));

    let archive = obj(0xF1);
    let marker = FoldMarker::new(archive.clone(), vec![archive.clone()]).unwrap();
    let b = body(65, 1, HOLDER);
    let (blob, header) = token_fixture_with_predecessor(
        &b,
        [0x65; 16],
        &fx.device,
        Some(&marker),
        snapshot.registers.current_header_hash,
    );
    let bad = TokenCasRequest {
        expected_term: 1,
        expected_blob_b3: snapshot.registers.current_blob_b3,
        new_blob: blob.clone(),
        ancestry_header: header.clone(),
        fold_marker: Some(marker.clone()),
        protected_union: Vec::new(),
    }
    .encode()
    .unwrap();
    let bad_auth = auth + 1;
    assert!(matches!(
        fx.execute_body(bad, HOLDER, bad_auth, auth - 1),
        Err(SessionError::Precondition(
            "fold archive is absent from the protected union"
        ))
    ));

    let valid = TokenCasRequest {
        expected_term: 1,
        expected_blob_b3: snapshot.registers.current_blob_b3,
        new_blob: blob,
        ancestry_header: header,
        fold_marker: Some(marker),
        protected_union: vec![[0xF1; 16]],
    }
    .encode()
    .unwrap();
    assert_eq!(
        fx.execute_body(valid, HOLDER, bad_auth + 1, auth - 1),
        Ok(SessionResult::TokenCasAccepted { token_seq: 65 })
    );
    // The fold header begins the next interval. Putting it in the archive it
    // authenticates would make the sealed archive self-referential.
    assert_eq!(fx.gateway.snapshot().header_interval.len(), 1);
    assert_eq!(
        fx.gateway.snapshot().registers.cumulative_archive_index,
        vec![[0xF1; 16]]
    );
    let reloaded = SessionGateway::load(SessionState::from_hydration(fx.gateway.snapshot()))
        .expect("archive of prior headers and live fold header reload");
    assert_eq!(reloaded.snapshot().header_archives[&[0xF1; 16]].len(), 64);
    assert_eq!(reloaded.snapshot().header_interval.len(), 1);
}

#[test]
fn gateway_retirement_matrix_and_handle_checks_are_fail_closed() {
    let mut burned = Fixture::new();
    let (burn_body, _) = burned.signed_token(1, [0x90; 16], [0; 32]);
    let burn_req = sign_req(
        &burned.device,
        ACCOUNT,
        Operation::TokenHeadCas,
        [0; 32],
        &burn_body,
        [0x90; 16],
        [0x90; 24],
        1_000_000_000,
        [0; 32],
        1,
    );
    let burn_handle = burned.handle_for(
        &burn_req,
        &burn_body,
        HOLDER,
        OP_CLASS_TOKEN_CAS,
        0x90,
        [0x90; 16],
    );
    burned
        .gateway
        .execute(
            &burn_req,
            &burn_body,
            &burn_handle,
            &burned.device.verifying_key(),
            0,
        )
        .unwrap();
    let burned_replay = SessionHandle::sign(
        SessionHandle {
            authorization_seq: 0x91,
            ..burn_handle.clone()
        },
        &burned.handle_key,
    );
    assert_eq!(
        burned.gateway.execute(
            &burn_req,
            &burn_body,
            &burned_replay,
            &burned.device.verifying_key(),
            0x90
        ),
        Err(SessionError::HandleBurned)
    );

    // Voluntary retirement refuses every defect with the same `Conflict`, so
    // each refused arm below differs from an accepted request in exactly one
    // field. A body carrying a wrong root as well would be refused for the
    // root, and the signer and term checks would never be reached.
    let voluntary_body = |term: u64, root: [u8; 32], archive: [u8; 16]| {
        let mut value = vec![TokenHeadCasSubtype::VoluntaryRetire as u8];
        value.extend_from_slice(&term.to_le_bytes());
        value.extend_from_slice(&root);
        value.extend_from_slice(&1u32.to_le_bytes());
        value.extend_from_slice(&archive);
        value
    };
    let mut fx = Fixture::new();
    let archive = fx.fold_first_token();
    let root = fx.gateway.snapshot().registers.current_header_hash;
    let voluntary = voluntary_body(1, root, archive);

    // Control, on a second fixture brought to the same state: the holder's
    // identical request is accepted.
    let mut control = Fixture::new();
    let control_archive = control.fold_first_token();
    let control_root = control.gateway.snapshot().registers.current_header_hash;
    assert_eq!(
        voluntary_body(1, control_root, control_archive),
        voluntary,
        "the control must send byte-identical retirement bodies"
    );
    let control_auth = control.next_auth;
    assert_eq!(
        control.execute_body(voluntary.clone(), HOLDER, control_auth, control_auth - 1),
        Ok(SessionResult::VoluntaryRetired)
    );

    let other_auth = fx.next_auth;
    fx.next_auth += 1;
    assert_eq!(
        fx.execute_body(voluntary.clone(), OTHER, other_auth, 1),
        Err(SessionError::Conflict),
        "a device that does not hold the lease cannot retire the session"
    );
    let holder_auth = fx.next_auth;
    fx.next_auth += 1;
    assert_eq!(
        fx.execute_body(
            voluntary_body(2, root, archive),
            HOLDER,
            holder_auth,
            other_auth
        ),
        Err(SessionError::Conflict),
        "the holder cannot retire under a term it does not hold"
    );
    let root_auth = fx.next_auth;
    fx.next_auth += 1;
    assert_eq!(
        fx.execute_body(
            voluntary_body(1, [0; 32], archive),
            HOLDER,
            root_auth,
            holder_auth
        ),
        Err(SessionError::Conflict),
        "the holder cannot retire naming a root other than the current header"
    );
    let holder_auth = root_auth;

    let forced = vec![TokenHeadCasSubtype::ForcedRetire as u8];
    let forced_auth = fx.next_auth;
    fx.next_auth += 1;
    assert_eq!(
        fx.execute_body(forced.clone(), OTHER, forced_auth, holder_auth),
        Err(SessionError::Conflict)
    );
    let expiry = fx.gateway.snapshot().registers.expiry_do_ms;
    fx.gateway
        .advance_do_clock(expiry + engram_core::cloud::session_gateway::FORCE_RETIRE_DELAY_MS);
    let forced_after = fx.next_auth;
    fx.next_auth += 1;
    assert_eq!(
        fx.execute_body(forced, OTHER, forced_after, forced_auth),
        Ok(SessionResult::ForcedRetired)
    );
    assert!(fx.gateway.snapshot().registers.retired);
    assert_eq!(
        fx.gateway.register_session(
            ACCOUNT,
            SESSION,
            1,
            1,
            fx.handle_key.verifying_key().to_bytes()
        ),
        Err(SessionError::Precondition("session is already registered"))
    );

    let mut expired = fx.gateway.snapshot();
    expired.registers.retired = false;
    expired.registers.holder = HOLDER;
    expired.registers.expiry_do_ms = 1_000;
    let mut gateway = SessionGateway::load(SessionState::from_hydration(expired)).unwrap();
    let (op, _) = fx.signed_token(1, [0x91; 16], [0; 32]);
    let req = sign_req(
        &fx.device,
        ACCOUNT,
        Operation::TokenHeadCas,
        [0; 32],
        &op,
        [0x91; 16],
        [0x91; 24],
        1_000_000_000,
        [0; 32],
        1,
    );
    let mut expired_handle = fx.handle_for(&req, &op, HOLDER, OP_CLASS_TOKEN_CAS, 0x91, [0x91; 16]);
    expired_handle.expiry_do_ms = 0;
    assert_eq!(
        gateway.execute(&req, &op, &expired_handle, &fx.device.verifying_key(), 0),
        Err(SessionError::HandleExpired)
    );
    let mut wrong_generation =
        fx.handle_for(&req, &op, HOLDER, OP_CLASS_TOKEN_CAS, 0x92, [0x92; 16]);
    wrong_generation.handle_key_generation = 2;
    assert_eq!(
        gateway.execute(&req, &op, &wrong_generation, &fx.device.verifying_key(), 0),
        Err(SessionError::HandleKeyGenerationMismatch)
    );
}

#[test]
fn session_retirement_emits_a_do_derived_header_root() {
    let mut fx = Fixture::new();
    let archive = fx.fold_first_token();
    let header_hash = fx.gateway.snapshot().registers.current_header_hash;
    let mut voluntary = vec![TokenHeadCasSubtype::VoluntaryRetire as u8];
    voluntary.extend_from_slice(&1u64.to_le_bytes());
    voluntary.extend_from_slice(&header_hash);
    voluntary.extend_from_slice(&1u32.to_le_bytes());
    voluntary.extend_from_slice(&archive);

    let auth = fx.next_auth;
    assert_eq!(
        fx.execute_body(voluntary, HOLDER, auth, auth - 1),
        Ok(SessionResult::VoluntaryRetired)
    );
    let snapshot = fx.gateway.snapshot();
    let entry = &snapshot.retirement_outbox[&1];
    assert_eq!(entry.session_ref, SESSION);
    assert_eq!(entry.do_derived_terminal_root.len(), 48);
    assert_eq!(&entry.do_derived_terminal_root[..32], &header_hash);
    assert_eq!(&entry.do_derived_terminal_root[32..40], &[0; 8]);
    assert_eq!(&entry.do_derived_terminal_root[40..], &1u64.to_be_bytes());
}

#[test]
fn gateway_batch_floor_counts_only_novel_successes_and_burns_nothing_on_429() {
    let mut fx = Fixture::new();
    let epoch_ms = 1_700_000_000_000;
    for offset in 0..8 {
        fx.gateway.advance_do_clock(epoch_ms + offset);
        assert!(matches!(
            fx.next_token(),
            Ok(SessionResult::TokenCasAccepted { .. })
        ));
    }
    let before = fx.gateway.snapshot();
    fx.gateway.advance_do_clock(epoch_ms + 8);
    let ninth_body = fx
        .signed_token(9, [9; 16], before.registers.current_blob_b3)
        .0;
    let auth = fx.next_auth;
    let req = sign_req(
        &fx.device,
        ACCOUNT,
        Operation::TokenHeadCas,
        [0; 32],
        &ninth_body,
        [auth as u8; 16],
        [auth as u8; 24],
        1_000_000_000,
        [0; 32],
        1,
    );
    let handle = fx.handle_for(
        &req,
        &ninth_body,
        HOLDER,
        OP_CLASS_TOKEN_CAS,
        auth,
        [auth as u8; 16],
    );
    let retry_after_do_ms =
        match fx
            .gateway
            .execute(&req, &ninth_body, &handle, &fx.device.verifying_key(), 8)
        {
            Err(SessionError::BatchFloor { retry_after_do_ms }) => retry_after_do_ms,
            other => panic!("expected relative batch-floor retry, got {other:?}"),
        };
    assert!(retry_after_do_ms < engram_core::cloud::session_gateway::BATCH_WINDOW_MS);
    assert!(!fx
        .gateway
        .snapshot()
        .burned_handles
        .contains_key(&[auth as u8; 16]));
    fx.gateway.advance_do_clock(epoch_ms + 20_000);
    assert_eq!(
        fx.gateway
            .execute(&req, &ninth_body, &handle, &fx.device.verifying_key(), 8),
        Ok(SessionResult::TokenCasAccepted { token_seq: 9 })
    );
}

proptest::proptest! {
    #[test]
    fn token_ack_probe_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
        let mut body = vec![TokenHeadCasSubtype::TokenCas as u8];
        body.extend(bytes);
        let _ = TokenCasRequest::ack_through_seq(&body);
    }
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
