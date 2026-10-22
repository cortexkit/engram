use super::*;

fn history() -> SessionCommit {
    SessionCommit {
        closed_super_indexes: vec![],
        open_super_index: None,
        open_leaf: None,
        open_slab: None,
        folded_seq: 17,
        retention_floor: 12,
    }
}

fn obj() -> ObjRef {
    ObjRef {
        object_id: [1; 16],
        digest: [2; 32],
        encoding_id: 3,
        key_epoch: 4,
        raw_len: 5,
        wire_len: 6,
        wire_b3: [7; 32],
    }
}

fn stream(label: &str) -> SessionStream {
    let mut hash = RunningSha256::new();
    hash.update(&[42; 70]);
    SessionStream {
        label: label.to_owned(),
        floor: 70,
        sha_chaining: hash.chaining_value(),
        sha_tail: hash.tail().to_vec(),
        end: 100,
    }
}

fn body() -> SessionCommitV2 {
    SessionCommitV2 {
        history: history(),
        streams: vec![stream("z"), stream("a")],
        reservations: vec![SessionCutReservation { cut_id: [9; 16] }],
    }
}

fn summary() -> SessionSlabSummary {
    SessionSlabSummary {
        first_seq: 4,
        last_seq: 7,
        ranges: vec![
            SessionStreamRange {
                stream_slot: 1,
                start: 40,
                end: 90,
            },
            SessionStreamRange {
                stream_slot: 0,
                start: 20,
                end: 60,
            },
        ],
    }
}

fn index() -> SessionIndexV2 {
    SessionIndexV2 {
        level: SessionIndexLevel::Leaf,
        entries: vec![
            SessionIndexEntryV2 {
                kind: SessionIndexChildKind::Slab,
                obj: obj(),
                summary: Some(summary()),
            },
            SessionIndexEntryV2 {
                kind: SessionIndexChildKind::HeaderArchive,
                obj: obj(),
                summary: None,
            },
            SessionIndexEntryV2 {
                kind: SessionIndexChildKind::Slab,
                obj: obj(),
                summary: None,
            },
        ],
    }
}

#[test]
fn legacy_session_formats_keep_exact_bytes_and_reject_stream_extensions() {
    let expected = [
        69, 83, 67, 49, 17, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(history().encode().unwrap(), expected);
    assert_eq!(SessionCommit::decode(&expected), Ok(history()));
    let mut extension = expected.to_vec();
    extension.extend_from_slice(&[0; 8]);
    assert!(SessionCommit::decode(&extension).is_err());
    assert!(SessionCommit::decode(&body().encode(3).unwrap()).is_err());

    // This independent fixture pins the legacy object-reference field order.
    let mut entry = vec![b'E', b'S', b'I', b'1', 0, 2, 0, 0, 0];
    for kind in [0, 1] {
        entry.push(kind);
        entry.extend_from_slice(&[1; 16]);
        entry.extend_from_slice(&[2; 32]);
        entry.extend_from_slice(&[3, 4, 0, 0, 0]);
        entry.extend_from_slice(&[5, 0, 0, 0, 0, 0, 0, 0]);
        entry.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
        entry.extend_from_slice(&[7; 32]);
    }
    let legacy = SessionIndex {
        level: SessionIndexLevel::Leaf,
        entries: vec![
            SessionIndexEntry {
                kind: SessionIndexChildKind::Slab,
                obj: obj(),
            },
            SessionIndexEntry {
                kind: SessionIndexChildKind::HeaderArchive,
                obj: obj(),
            },
        ],
    };
    assert_eq!(legacy.encode().unwrap(), entry);
    assert_eq!(SessionIndex::decode(&entry), Ok(legacy.clone()));
    let upgraded = SessionIndexV2::decode(&entry).unwrap();
    assert_eq!(upgraded, SessionIndexV2::from(legacy));
    assert!(upgraded.entries.iter().all(|entry| entry.summary.is_none()));
    assert_eq!(
        upgraded.entries[1].kind,
        SessionIndexChildKind::HeaderArchive
    );
    assert!(SessionIndex::decode(&index().encode(3).unwrap()).is_err());
}

#[test]
fn retention_formats_refuse_writing_before_plane_three() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let signed = SignedSessionCommitV2::build(body(), &key, 3).unwrap();
    for version in [0, 1, 2] {
        assert_eq!(body().encode(version), Err("plane_version_unsupported"));
        assert_eq!(index().encode(version), Err("plane_version_unsupported"));
        assert_eq!(
            SignedSessionCommitV2::build(body(), &key, version),
            Err("plane_version_unsupported")
        );
        assert_eq!(
            signed.to_plaintext(version),
            Err("plane_version_unsupported")
        );
    }
    assert!(history().encode().unwrap().starts_with(b"ESC1"));
    assert!(SessionIndex {
        level: SessionIndexLevel::Leaf,
        entries: vec![]
    }
    .encode()
    .unwrap()
    .starts_with(b"ESI1"));
}

#[test]
fn signed_stream_tables_and_reservations_roundtrip_and_detect_tampering() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let signed = SignedSessionCommitV2::build(body(), &key, 3).unwrap();
    let wire = signed.to_plaintext(3).unwrap();
    assert!(wire.starts_with(b"ESC2"));
    let decoded = SignedSessionCommitV2::decode_plaintext(&wire).unwrap();
    assert_eq!(decoded, signed);
    assert!(decoded.verify(&key.verifying_key()));
    assert_eq!(decoded.to_plaintext(3).unwrap(), wire);
    assert!(DecodedSessionCommit::decode_plaintext(&wire)
        .unwrap()
        .verify(&key.verifying_key()));
    let old = SignedSessionCommit::build(history(), &key)
        .unwrap()
        .to_plaintext()
        .unwrap();
    let old_decoded = DecodedSessionCommit::decode_plaintext(&old).unwrap();
    assert!(matches!(old_decoded, DecodedSessionCommit::V1(_)));
    assert!(old_decoded.verify(&key.verifying_key()));
    assert_eq!(old_decoded.history(), &history());
    assert!(SignedSessionCommit::decode_plaintext(&wire).is_err());
    for change in 0..10 {
        let mut bad = signed.clone();
        match change {
            0 => bad.body.streams[0].label.push('x'),
            1 => {
                bad.body.streams[0].floor += 64;
                bad.body.streams[0].end += 64;
            }
            2 => bad.body.streams[0].sha_chaining[0] ^= 1,
            3 => bad.body.streams[0].sha_tail[0] ^= 1,
            4 => bad.body.streams[0].end += 1,
            5 => bad.body.reservations[0].cut_id[0] ^= 1,
            6 => bad.body.streams.swap(0, 1),
            7 => {
                bad.body.streams.pop();
            }
            8 => bad.body.reservations.clear(),
            _ => bad.body.history.folded_seq += 1,
        }
        assert!(
            !bad.verify(&key.verifying_key()),
            "tamper {change} authenticated"
        );
    }
    let mut bad = signed.clone();
    bad.sig[0] ^= 1;
    assert!(!bad.verify(&key.verifying_key()));
    assert!(!signed.verify(&SigningKey::from_bytes(&[2; 32]).verifying_key()));
}

#[test]
fn stream_slots_only_append_and_offsets_never_retreat() {
    let old = body();
    let mut next = old.clone();
    next.streams.push(stream("0"));
    next.streams[0].end += 1;
    assert_eq!(next.validate_successor(&old), Ok(()));
    assert_eq!(
        next.streams
            .iter()
            .map(|s| s.label.as_str())
            .collect::<Vec<_>>(),
        ["z", "a", "0"]
    );
    let decoded = SessionCommitV2::decode(&next.encode(3).unwrap()).unwrap();
    assert_eq!(decoded.streams, next.streams);
    for change in 0..6 {
        let mut bad = old.clone();
        match change {
            0 => bad.streams.swap(0, 1),
            1 => {
                bad.streams.pop();
            }
            2 => bad.streams[0].end -= 1,
            3 => bad.streams[0].floor -= 64,
            4 => bad.streams[0].sha_tail[0] ^= 1,
            _ => bad.streams[0].sha_chaining[0] ^= 1,
        }
        assert!(bad.validate_successor(&old).is_err());
    }
}

#[test]
fn commit_decoders_reject_overfull_tables() {
    let mut full = body();
    full.streams = (0..32).map(|n| stream(&format!("s{n:02}"))).collect();
    full.reservations = (0..16)
        .map(|n| SessionCutReservation { cut_id: [n; 16] })
        .collect();
    let bytes = full.encode(3).unwrap();
    assert_eq!(SessionCommitV2::decode(&bytes), Ok(full.clone()));
    let streams_count_offset = 27;
    let stream_len = 4 + 3 + 8 + 32 + 4 + 6 + 8;
    let reservations_count_offset = streams_count_offset + 4 + 32 * stream_len;
    let mut over_streams = bytes.clone();
    over_streams[streams_count_offset..streams_count_offset + 4]
        .copy_from_slice(&33u32.to_le_bytes());
    let mut extra = bytes[streams_count_offset + 4..streams_count_offset + 4 + stream_len].to_vec();
    extra[4..7].copy_from_slice(b"s32");
    over_streams.splice(reservations_count_offset..reservations_count_offset, extra);
    assert_eq!(
        SessionCommitV2::decode(&over_streams),
        Err("stream_table_full")
    );
    let mut over_cuts = bytes;
    over_cuts[reservations_count_offset..reservations_count_offset + 4]
        .copy_from_slice(&17u32.to_le_bytes());
    over_cuts.extend_from_slice(&[16; 16]);
    assert_eq!(
        SessionCommitV2::decode(&over_cuts),
        Err("cut_reservations_full")
    );
    full.streams.push(stream("s32"));
    assert_eq!(full.encode(3), Err("stream_table_full"));
    full.streams.pop();
    full.reservations
        .push(SessionCutReservation { cut_id: [16; 16] });
    assert_eq!(full.encode(3), Err("cut_reservations_full"));
}

#[test]
fn index_summaries_preserve_sequence_ranges_and_archive_positions() {
    let index = index();
    let bytes = index.encode(3).unwrap();
    assert!(bytes.starts_with(b"ESI2"));
    assert_eq!(SessionIndexV2::decode(&bytes), Ok(index.clone()));
    assert_eq!(
        SessionIndexV2::decode(&bytes).unwrap().encode(3).unwrap(),
        bytes
    );
    assert_eq!(index.entries[0].summary.as_ref().unwrap().first_seq, 4);
    assert_eq!(index.entries[1].kind, SessionIndexChildKind::HeaderArchive);
    assert_eq!(index.entries[2].summary, None);
    for level in [SessionIndexLevel::Leaf, SessionIndexLevel::Super] {
        let kind = if level == SessionIndexLevel::Leaf {
            SessionIndexChildKind::Slab
        } else {
            SessionIndexChildKind::LeafIndex
        };
        let mut full = SessionIndexV2 {
            level,
            entries: vec![
                SessionIndexEntryV2 {
                    kind,
                    obj: obj(),
                    summary: None
                };
                448
            ],
        };
        assert_eq!(
            SessionIndexV2::decode(&full.encode(3).unwrap()),
            Ok(full.clone())
        );
        full.entries.push(full.entries[0].clone());
        assert_eq!(full.encode(3), Err("session_index_fanout_exceeded"));
    }
}

#[test]
fn index_decoder_rejects_duplicate_stream_ranges() {
    let mut index = index();
    let mut bytes = index.encode(3).unwrap();
    let first_slot = 9 + 102 + 1 + 8 + 8 + 4;
    bytes[first_slot + 17] = bytes[first_slot];
    assert_eq!(
        SessionIndexV2::decode(&bytes),
        Err("session_index_stream_duplicate")
    );
    index.entries[0].summary.as_mut().unwrap().ranges[1].stream_slot = 1;
    assert_eq!(index.encode(3), Err("session_index_stream_duplicate"));
}

#[test]
fn retention_decoders_are_strict_about_truncation_trailing_bytes_and_invalid_fields() {
    let commit_bytes = body().encode(3).unwrap();
    let index_bytes = index().encode(3).unwrap();
    for len in 0..commit_bytes.len() {
        assert!(
            SessionCommitV2::decode(&commit_bytes[..len]).is_err(),
            "commit prefix {len}"
        );
    }
    for len in 0..index_bytes.len() {
        assert!(
            SessionIndexV2::decode(&index_bytes[..len]).is_err(),
            "index prefix {len}"
        );
    }
    let mut bytes = commit_bytes;
    bytes.push(0);
    assert!(SessionCommitV2::decode(&bytes).is_err());
    let mut bytes = index_bytes.clone();
    bytes.push(0);
    assert!(SessionIndexV2::decode(&bytes).is_err());
    for change in 0..8 {
        let mut bad = index_bytes.clone();
        match change {
            0 => bad[4] = 2,
            1 => bad[9] = 2,
            2 => bad[9] = 1,
            3 => bad[111] = 2,
            4 => bad[112..120].copy_from_slice(&0u64.to_le_bytes()),
            5 => bad[120..128].copy_from_slice(&3u64.to_le_bytes()),
            6 => bad[132] = 32,
            _ => bad[128..132].copy_from_slice(&33u32.to_le_bytes()),
        }
        assert!(
            SessionIndexV2::decode(&bad).is_err(),
            "invalid index {change}"
        );
    }
    for change in 0..5 {
        let mut bad = body();
        match change {
            0 => bad.streams[0].floor = 101,
            1 => bad.streams[0].sha_tail.pop().map(|_| ()).unwrap(),
            2 => bad.streams[0].label.clear(),
            3 => bad.streams[1].label = bad.streams[0].label.clone(),
            _ => bad.reservations.push(bad.reservations[0].clone()),
        }
        assert!(bad.encode(3).is_err(), "invalid commit {change}");
    }
}
