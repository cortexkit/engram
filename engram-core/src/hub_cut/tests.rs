use super::*;

#[test]
fn incremental_sealer_matches_object_reader_and_refuses_misuse() {
    let index = ObjectIndex::Stream(3);
    let mut sealer = FrameSealer::new(&KEY, &IDENTITY.cut_id, index);
    let first = vec![3; FRAME_PLAIN_LEN];
    let mut wire = sealer.seal_frame(&first, false).unwrap();
    wire.extend(sealer.seal_frame(b"last", true).unwrap());
    let mut expected = first;
    expected.extend(b"last");
    assert_eq!(
        open_frames(&KEY, &IDENTITY.cut_id, index, &wire).unwrap(),
        expected
    );
    assert_eq!(sealer.seal_frame(b"late", true), Err(Error::SealFailed));
    let mut sealer = FrameSealer::new(&KEY, &IDENTITY.cut_id, index);
    assert_eq!(sealer.seal_frame(b"short", false), Err(Error::SealFailed));
    assert_eq!(sealer.seal_frame(b"late", true), Err(Error::SealFailed));
}

const KEY: [u8; 32] = [0x42; 32];
const IDENTITY: CutIdentity = CutIdentity {
    author_box: [0xab; 16],
    cut_id: [0xcd; 16],
    receiver_box: [0xef; 16],
};

fn seal(index: ObjectIndex, plaintext: &[u8]) -> Vec<Vec<u8>> {
    seal_frames(&KEY, &IDENTITY.cut_id, index, plaintext)
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn frame_aad_pins_domain_and_position() {
    assert_eq!(
        frame_aad(&IDENTITY.cut_id, ObjectIndex::Stream(12), 34, false),
        "engram-cut-frame/v1|cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd|12|34|0"
    );
    assert_eq!(
        frame_aad(&IDENTITY.cut_id, ObjectIndex::Manifest, 0, true),
        "engram-cut-frame/v1|cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd|manifest|0|1"
    );
}

#[test]
fn object_id_pins_its_input_and_encoding() {
    let mut key = vec![0x01];
    key.extend(0x40..0x90);
    let key = SealedKey::from_bytes(&key).unwrap();
    let cut_id = std::array::from_fn(|i| i as u8);
    for (index, id) in [
        (ObjectIndex::Manifest, "Mi0SysIU8XvFzGKcNtOwrQ"),
        (ObjectIndex::Stream(0), "JtQXJH04hT1fyyrTWDizjw"),
        (ObjectIndex::Stream(1), "nM7RdGFy8KoSmdruRGoqnQ"),
        (ObjectIndex::Stream(12), "YeBonfbFvjD87HOlWhQ-0A"),
    ] {
        assert_eq!(object_id(&cut_id, &key, index), id);
    }
}

#[test]
fn object_ids_differ_between_attempts_with_the_same_content_key() {
    let recipient = x25519_dalek::x25519([8; 32], x25519_dalek::X25519_BASEPOINT_BYTES);
    let [first, second] = [(); 2].map(|()| {
        let key = seal_key(&KEY, &IDENTITY, &recipient).unwrap();
        object_id(&IDENTITY.cut_id, &key, ObjectIndex::Manifest)
    });
    assert_ne!(first, second);
}

#[test]
fn frame_boundaries_round_trip() {
    let index = ObjectIndex::Stream(2);
    for (len, sizes) in [
        (0, vec![40]),
        (1, vec![41]),
        (524_248, vec![524_288]),
        (524_249, vec![524_288, 41]),
        (3 * 524_248 + 7, vec![524_288, 524_288, 524_288, 47]),
    ] {
        let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let frames = seal(index, &bytes);
        assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), sizes);
        let all = open_frames(&KEY, &IDENTITY.cut_id, index, &frames.concat()).unwrap();
        assert_eq!(all, bytes);

        let mut opener = FrameOpener::new(&KEY, &IDENTITY.cut_id, index);
        let mut streaming = Vec::new();
        for (n, frame) in frames.iter().enumerate() {
            let part = opener.open_frame(frame, n + 1 == frames.len()).unwrap();
            let offset = n * FRAME_PLAIN_LEN;
            assert_eq!(part, bytes[offset..(offset + FRAME_PLAIN_LEN).min(len)]);
            streaming.extend(part);
        }
        assert_eq!(opener.finish(), Ok(()));
        assert_eq!(streaming, all);
    }
}

#[test]
fn frame_opener_refuses_eof_without_a_final_frame() {
    let index = ObjectIndex::Stream(2);
    let frames = seal(index, &vec![7; FRAME_PLAIN_LEN + 1]);
    let mut opener = FrameOpener::new(&KEY, &IDENTITY.cut_id, index);
    assert_eq!(
        opener.open_frame(&frames[0], false).unwrap().len(),
        FRAME_PLAIN_LEN
    );
    // The reported length included the missing last frame, so the prefix
    // opens but is not a complete object at EOF.
    assert_eq!(opener.finish(), Err(Error::VerifyFailed));
}

#[test]
fn frame_opener_authenticates_both_values_of_the_last_flag() {
    let index = ObjectIndex::Stream(2);
    // Both frames are full-size, so a mislabeled frame passes the length
    // check and must fail authentication.
    let frames = seal(index, &vec![7; 2 * FRAME_PLAIN_LEN]);
    let mut short = FrameOpener::new(&KEY, &IDENTITY.cut_id, index);
    assert_eq!(short.open_frame(&frames[0], true), Err(Error::VerifyFailed));
    assert_eq!(short.finish(), Err(Error::VerifyFailed));

    let mut long = FrameOpener::new(&KEY, &IDENTITY.cut_id, index);
    long.open_frame(&frames[0], false).unwrap();
    assert_eq!(long.open_frame(&frames[1], false), Err(Error::VerifyFailed));
    assert_eq!(long.finish(), Err(Error::VerifyFailed));
}

#[test]
fn frame_opener_refuses_reordered_frames_and_cannot_resume_after_failure() {
    let index = ObjectIndex::Stream(2);
    let frames = seal(index, &vec![7; 2 * FRAME_PLAIN_LEN + 1]);
    let mut opener = FrameOpener::new(&KEY, &IDENTITY.cut_id, index);
    assert_eq!(
        opener.open_frame(&frames[1], false),
        Err(Error::VerifyFailed)
    );
    assert_eq!(
        opener.open_frame(&frames[0], false),
        Err(Error::VerifyFailed)
    );
    assert_eq!(opener.finish(), Err(Error::VerifyFailed));
}

#[test]
fn frame_opener_refuses_any_input_after_the_final_frame() {
    let index = ObjectIndex::Stream(2);
    let frame = seal(index, b"finished").pop().unwrap();
    let mut opener = FrameOpener::new(&KEY, &IDENTITY.cut_id, index);
    assert_eq!(opener.open_frame(&frame, true).unwrap(), b"finished");
    assert_eq!(opener.open_frame(&frame, true), Err(Error::VerifyFailed));
    assert_eq!(opener.finish(), Err(Error::VerifyFailed));
}

#[test]
fn open_rejects_tampering_truncation_reordering_and_wrong_object() {
    let index = ObjectIndex::Stream(2);
    let frames = seal(index, &vec![7; 2 * FRAME_PLAIN_LEN + 1]);
    let wire = frames.concat();
    let mut flipped = wire.clone();
    flipped[NONCE_LEN] ^= 1;
    let dropped_last = frames[..2].concat();
    let swapped = [&frames[1][..], &frames[0], &frames[2]].concat();
    // Test both kinds of trailing data: after a partial frame the tag is no
    // longer at the end, and a full final frame no longer authenticates as last.
    let trailing_partial = [wire.as_slice(), b"extra"].concat();
    let full = seal(index, &vec![7; FRAME_PLAIN_LEN]).concat();
    let trailing_full = [full.as_slice(), b"extra"].concat();
    for bad in [
        flipped,
        dropped_last,
        swapped,
        trailing_partial,
        trailing_full,
        vec![],
    ] {
        assert_eq!(
            open_frames(&KEY, &IDENTITY.cut_id, index, &bad),
            Err(Error::VerifyFailed)
        );
    }
    assert_eq!(
        open_frames(&KEY, &IDENTITY.cut_id, ObjectIndex::Stream(3), &wire),
        Err(Error::VerifyFailed)
    );
    assert_eq!(
        open_frames(&KEY, &[0x11; 16], index, &wire),
        Err(Error::VerifyFailed)
    );
}

#[test]
fn nonces_are_distinct_across_streams_and_manifest_of_one_cut() {
    let key = generate_content_key().unwrap();
    let mut seen = HashSet::new();
    for (index, len) in [
        (ObjectIndex::Stream(0), 3 * FRAME_PLAIN_LEN + 1),
        (ObjectIndex::Stream(1), FRAME_PLAIN_LEN + 1),
        (ObjectIndex::Stream(2), 0),
        (ObjectIndex::Manifest, 19),
    ] {
        for frame in seal_frames(&key, &IDENTITY.cut_id, index, &vec![0; len]) {
            let frame = frame.unwrap();
            assert!(seen.insert(<[u8; NONCE_LEN]>::try_from(&frame[..NONCE_LEN]).unwrap()));
        }
    }
    assert_eq!(seen.len(), 8);
}

fn manifest() -> Manifest {
    let mut at_floor = RunningSha256::new();
    at_floor.update(b"a");
    Manifest::new(
        IDENTITY,
        vec![
            ManifestItem {
                digest: Sha256::digest(b"abcde").into(),
                end_offset: 5,
                floor: 1,
                index: 0,
                midstate: Midstate {
                    chaining: at_floor.chaining_value(),
                    tail: at_floor.tail().to_vec(),
                },
                plain_length: 4,
                records: vec![(1, 3), (3, 5)],
                seq_head: 3,
                session_ref: [0x12; 16],
                stream: "reserved:alpha".into(),
            },
            ManifestItem {
                digest: Sha256::digest(b"fg").into(),
                end_offset: 2,
                floor: 0,
                index: 1,
                midstate: Midstate {
                    chaining: RunningSha256::new().chaining_value(),
                    tail: vec![],
                },
                plain_length: 2,
                records: vec![(2, 2)],
                seq_head: 3,
                session_ref: [0x12; 16],
                stream: "reserved:beta".into(),
            },
        ],
    )
}

fn open_manifest(plaintext: &[u8]) -> Result<Manifest, Error> {
    let wire = seal(ObjectIndex::Manifest, plaintext).concat();
    let digest: [u8; 32] = Sha256::digest(plaintext).into();
    Manifest::open(&wire, &KEY, &IDENTITY, &digest)
}

#[test]
fn manifest_pins_compact_json_and_round_trips() {
    let mut manifest = manifest();
    manifest.items.truncate(1);
    let pinned = concat!(
        r#"{"author_box":"abababababababababababababababab","cut_id":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","items":[{"#,
        r#""digest":"36bbe50ed96841d10443bcb670d6554f0a34b761be67ec9c4a8ad2c0c44ca42c","endOffset":5,"floor":1,"index":0,"#,
        r#""midstate":{"chaining":"6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19","tail":"61"},"#,
        r#""plainLength":4,"records":[[1,3],[3,5]],"seqHead":3,"sessionRef":"12121212121212121212121212121212","stream":"reserved:alpha"}],"#,
        r#""receiver_box":"efefefefefefefefefefefefefefefef","v":1}"#,
    );
    let bytes = manifest.encode().unwrap();
    assert_eq!(bytes, pinned.as_bytes());
    assert_eq!(open_manifest(&bytes), Ok(manifest));
}

#[test]
fn manifest_accepts_zero_items_and_preserves_a_floor_only_sequence_head() {
    let empty = Manifest::new(IDENTITY, vec![]);
    assert_eq!(open_manifest(&empty.encode().unwrap()), Ok(empty));

    let mut floor_only = manifest();
    floor_only.items.truncate(1);
    let item = &mut floor_only.items[0];
    item.end_offset = item.floor;
    item.plain_length = 0;
    item.records.clear();
    item.digest = item.running_at_floor().unwrap().finish();
    item.seq_head = 70;
    assert_eq!(open_manifest(&floor_only.encode().unwrap()), Ok(floor_only));
}

#[test]
fn manifest_refuses_a_wrong_plaintext_hash() {
    let plaintext = manifest().encode().unwrap();
    let wire = seal(ObjectIndex::Manifest, &plaintext).concat();
    assert_eq!(
        Manifest::open(&wire, &KEY, &IDENTITY, &[0x00; 32]),
        Err(Error::VerifyFailed)
    );
}

fn refuse(why: &str, change: impl FnOnce(&mut Manifest)) {
    let mut invalid = manifest();
    change(&mut invalid);
    // Authenticate the invalid bytes and supply their correct hash, so only
    // the manifest rule can reject them.
    let plaintext = serde_json::to_vec(&invalid).unwrap();
    assert_eq!(open_manifest(&plaintext), Err(Error::VerifyFailed), "{why}");
}

#[test]
fn authenticated_manifest_checks_version_identity_and_shape() {
    refuse("wrong version", |m| m.v = 2);
    refuse("wrong author", |m| m.author_box[0] ^= 1);
    refuse("wrong cut id", |m| m.cut_id[0] ^= 1);
    refuse("wrong receiver", |m| m.receiver_box[0] ^= 1);
    refuse("too many items", |m| {
        m.items = (0..=cut::MAX_ITEMS)
            .map(|index| ManifestItem {
                index,
                stream: format!("reserved:module.{index}"),
                session_ref: (index as u128).to_be_bytes(),
                ..m.items[0].clone()
            })
            .collect();
    });
    refuse("out-of-position index", |m| m.items[0].index = 1);
    refuse("duplicate stream in one session", |m| {
        m.items[1].stream = m.items[0].stream.clone();
    });
    for invalid in [
        "freeform",
        "reserved:",
        "reserved:two/parts",
        &format!("reserved:{}", "a".repeat(56)),
    ] {
        refuse("outside the cut.seal stream domain", |m| {
            m.items[0].stream = invalid.into();
        });
    }

    let canonical = String::from_utf8(manifest().encode().unwrap()).unwrap();
    for malformed_session in [
        "1212",
        "AB121212121212121212121212121212",
        "g2121212121212121212121212121212",
    ] {
        let invalid = canonical.replacen("12121212121212121212121212121212", malformed_session, 1);
        assert_eq!(
            open_manifest(invalid.as_bytes()),
            Err(Error::VerifyFailed),
            "malformed sessionRef {malformed_session}"
        );
    }
    assert_eq!(
        open_manifest(format!("{canonical}\n").as_bytes()),
        Err(Error::VerifyFailed),
        "noncanonical compact encoding"
    );
}

#[test]
fn authenticated_manifest_checks_offsets_and_midstate() {
    refuse("inverted range", |m| m.items[0].floor = 6);
    refuse("plainLength disagrees with range", |m| {
        m.items[0].plain_length = 5
    });
    refuse("endOffset exceeds signed store range", |m| {
        let item = &mut m.items[0];
        item.end_offset = i64::MAX as u64 + 1;
        item.plain_length = item.end_offset - item.floor;
        item.records[1].1 = item.end_offset;
    });
    refuse("floor exceeds signed store range", |m| {
        let item = &mut m.items[0];
        item.floor = i64::MAX as u64 + 1;
        item.end_offset = item.floor;
        item.plain_length = 0;
        item.records.clear();
        item.midstate.tail.clear();
    });
    refuse("tail length disagrees with floor", |m| {
        m.items[0].midstate.tail.clear();
    });
    refuse(
        "consistent digest from a noninitial floor-0 chaining value",
        |m| {
            let item = &mut m.items[1];
            item.midstate.chaining = [0x77; 32];
            let mut wrong = RunningSha256::from_parts(item.midstate.chaining, &[], 0).unwrap();
            wrong.update(b"fg");
            item.digest = wrong.finish();
        },
    );
}

#[test]
fn authenticated_manifest_checks_record_order_ranges_and_coverage() {
    for (why, records) in [
        ("empty with a nonempty range", vec![]),
        ("zero seq", vec![(0, 3), (3, 5)]),
        ("descending seq", vec![(3, 3), (1, 5)]),
        ("repeated seq", vec![(1, 3), (1, 5)]),
        ("end at the floor", vec![(1, 1), (3, 5)]),
        ("descending end", vec![(1, 5), (3, 3)]),
        ("repeated end", vec![(1, 5), (3, 5)]),
        ("last end below endOffset", vec![(1, 3), (3, 4)]),
        ("last end above endOffset", vec![(1, 3), (3, 6)]),
        (
            "record end past signed store range",
            vec![(1, 3), (3, i64::MAX as u64 + 1)],
        ),
        (
            "record seq past signed store range",
            vec![(1, 3), (i64::MAX as u64 + 1, 5)],
        ),
    ] {
        refuse(why, |m| m.items[0].records = records);
    }
    refuse("record in an empty range", |m| {
        let item = &mut m.items[0];
        item.end_offset = item.floor;
        item.plain_length = 0;
    });
    refuse("same session seq in two streams", |m| {
        m.items[1].records[0].0 = 3
    });
}

#[test]
fn authenticated_manifest_checks_sequence_head_agreement_and_next_seq_range() {
    refuse("seqHead disagrees within the same session", |m| {
        m.items[1].seq_head = 4
    });
    for (why, head) in [
        ("record seq above seqHead", 2),
        ("seqHead + 1 exceeds signed store range", i64::MAX as u64),
        ("seqHead exceeds signed store range", i64::MAX as u64 + 1),
    ] {
        refuse(why, |m| {
            for item in &mut m.items {
                item.seq_head = head;
            }
        });
    }
}

// RFC 9180 A.2.1 supplies the sender IKM and recipient public key for the
// X25519/HKDF-SHA256/ChaCha20Poly1305 base-mode vector.
const RFC_IKM_E: &str = "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b";
const RFC_PK_R: &str = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
const RFC_ENC: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";

struct FixedIkm(Option<[u8; 32]>);

impl RngCore for FixedIkm {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(&self.0.take().expect("one ephemeral key per seal"));
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedIkm {}

#[test]
fn hpke_base_seal_matches_rfc_9180_a_2_1_at_sequence_zero() {
    let (enc, ciphertext) = base_seal(
        &wire_hex::decode(RFC_PK_R).unwrap(),
        b"Ode on a Grecian Urn",
        b"Count-0",
        b"Beauty is truth, truth beauty",
        &mut FixedIkm(wire_hex::decode(RFC_IKM_E)),
    )
    .unwrap();
    assert_eq!(hex(&enc), RFC_ENC);
    assert_eq!(
        hex(&ciphertext),
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"
    );
}

#[test]
fn scheme_one_sealed_key_round_trips() {
    let (secret, public) = X25519HkdfSha256::derive_keypair(&[0x91; 32]);
    let sealed = seal_key(&KEY, &IDENTITY, &public.to_bytes().into()).unwrap();
    let encoded = sealed.to_hex();
    assert_eq!(encoded.len(), 162);
    assert!(encoded.starts_with("01"));
    let decoded = SealedKey::from_hex(&encoded).unwrap();
    assert_eq!(decoded, sealed);
    let request = decoded.credential_open_request(&IDENTITY);
    let info = STANDARD.decode(request.info_b64).unwrap();
    assert!(info.starts_with(b"ck-bus-seal/v1/engram/"));
    let aad = STANDARD.decode(request.aad_b64).unwrap();
    assert_eq!(aad, b"engram-cut-key/v1\x01");
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(
        &STANDARD.decode(request.enc_b64).unwrap(),
    )
    .unwrap();
    let ciphertext = STANDARD.decode(request.ciphertext_b64).unwrap();
    let open = |aad: &[u8]| {
        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &hpke::OpModeR::Base,
            &secret,
            &enc,
            &info,
        )
        .unwrap()
        .open(&ciphertext, aad)
    };
    assert_eq!(open(&aad).unwrap(), KEY);

    let mut flipped = decoded.to_bytes();
    flipped[0] ^= 0x03;
    assert_eq!(
        SealedKey::from_bytes(&flipped),
        Err(SealedKeyError::UnsupportedScheme)
    );
    // Try the same HPKE open with the changed scheme to test authentication, not just dispatch.
    let mut flipped_aad = aad;
    *flipped_aad.last_mut().unwrap() = flipped[0];
    assert!(open(&flipped_aad).is_err());
}

fn deterministic_sealed_key() -> SealedKey {
    seal_key_with_rng(
        &KEY,
        &IDENTITY,
        &wire_hex::decode(RFC_PK_R).unwrap(),
        &mut FixedIkm(wire_hex::decode(RFC_IKM_E)),
    )
    .unwrap()
}

#[test]
fn sealed_key_refuses_unknown_scheme() {
    let mut encoded = deterministic_sealed_key().to_hex();
    encoded.replace_range(..2, "02");
    assert_eq!(
        SealedKey::from_hex(&encoded),
        Err(SealedKeyError::UnsupportedScheme)
    );
}

#[test]
fn sealed_key_refuses_legacy_unprefixed_payload() {
    let (enc, ciphertext) = base_seal(
        &wire_hex::decode(RFC_PK_R).unwrap(),
        key_info(&IDENTITY).as_bytes(),
        b"engram-cut-key/v1",
        &KEY,
        &mut FixedIkm(wire_hex::decode(RFC_IKM_E)),
    )
    .unwrap();
    let legacy = hex(&[&enc[..], &ciphertext].concat());
    assert_eq!(legacy.len(), 160);
    assert_eq!(
        SealedKey::from_hex(&legacy),
        Err(SealedKeyError::UnsupportedScheme)
    );
}

#[test]
fn sealed_key_refuses_malformed_or_oversized_hex() {
    let encoded = deterministic_sealed_key().to_hex();
    for bad in [
        "",
        &encoded.to_uppercase(),
        &encoded[..encoded.len() - 1],
        &encoded[..encoded.len() - 4],
    ] {
        assert_eq!(SealedKey::from_hex(bad), Err(SealedKeyError::Malformed));
    }
    assert_eq!(
        SealedKey::from_hex(&"02".repeat(4096)),
        Err(SealedKeyError::UnsupportedScheme)
    );
    assert_eq!(
        SealedKey::from_hex(&"02".repeat(4097)),
        Err(SealedKeyError::Malformed)
    );
}

#[test]
fn hpke_credential_open_request_matches_golden_bytes() {
    let sealed = deterministic_sealed_key();
    let request = sealed.credential_open_request(&IDENTITY);
    let mut bytes = serde_json::to_vec(&request).unwrap();
    bytes.push(b'\n');
    assert_eq!(
        bytes,
        include_bytes!("../../tests/vectors/hub_cut_credential_open.json")
    );
}
