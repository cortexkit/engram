use super::*;
use crate::session_index::encode_record_frame;

const GOLDEN: &str = concat!(
    "45534a3101010101010101010101010101010101020202020202020202020202020202020300000000000000",
    "040404040404040404040404040404040500000006060606060606060606060606060606060606060606060606060606060606060700000000000000",
    "01a30000000808080808080808080808080808080801090909090909090909090909090909090000000000000000000100000000000000010000000000000001000178",
    "0000000000000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550300000000000000ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "455352310178000000000000000003000000616263a8c607cf50d54f508115de728f5009dafdc3c2591c7969ab8b64e1d582162b95b595a9ca214af931afc5b39a91492844ee2cbdc9f6961c8309dfc7550f718b02",
);

fn golden() -> Vec<u8> {
    GOLDEN
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn header() -> JournalHeader {
    JournalHeader {
        account: [1; 16],
        device: [2; 16],
        term: 3,
        instance: [4; 16],
        account_generation: 5,
        control_head: [6; 32],
        time_ms: 7,
    }
}

fn endpoint(prefix: &[u8]) -> Endpoint {
    let mut state = RunningSha256::new();
    state.update(prefix);
    Endpoint {
        offset: state.len(),
        digest: state.finish(),
    }
}

#[test]
fn journal_golden_round_trip_and_selected_entry() {
    let records = encode_record_frame("x", 0, b"abc").unwrap();
    let base = EntryBase {
        session_ref: [8; 16],
        copy_id: Some([9; 16]),
        head: BaseHead::Empty,
        last_seq: 0,
    };
    let entry = EntryDraft {
        base,
        first_seq: 1,
        last_seq: 1,
        streams: [(
            "x".into(),
            StreamSpan {
                before: endpoint(b""),
                after: endpoint(b"abc"),
            },
        )]
        .into(),
        records: &records,
    };
    let trusted = TrustedBase {
        base,
        streams: &BTreeMap::new(),
    };
    let bytes = encode_signed(header(), &[(&entry, &trusted)], &key()).unwrap();
    assert_eq!(bytes, golden());
    let signed = SignedJournal::decode(&bytes, &key().verifying_key()).unwrap();
    assert_eq!(signed.header(), &header());
    assert!(signed.entry([19; 16]).unwrap().is_none());
    let selected = signed
        .entry(base.session_ref)
        .unwrap()
        .unwrap()
        .verify(&trusted)
        .unwrap();
    assert_eq!(
        (
            selected.first_seq(),
            selected.last_seq(),
            selected.records()
        ),
        (1, 1, records.as_slice())
    );
}

#[test]
fn journal_golden_rejects_truncation_bit_flips_wrong_key_and_trailing_bytes() {
    let bytes = golden();
    let key = key().verifying_key();
    for len in 0..bytes.len() {
        assert!(
            SignedJournal::decode(&bytes[..len], &key).is_err(),
            "prefix {len}"
        );
    }
    for index in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[index] ^= 1 << (index % 8);
        assert!(
            SignedJournal::decode(&damaged, &key).is_err(),
            "bit flip at {index}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(SignedJournal::decode(&trailing, &key).is_err());
    assert!(
        SignedJournal::decode(&bytes, &SigningKey::from_bytes(&[8; 32]).verifying_key()).is_err()
    );
}

#[test]
fn journal_verified_entry_requires_the_exact_base_and_stream_prefix() {
    let records = [
        encode_record_frame("a", 3, b"c").unwrap(),
        encode_record_frame("x", 0, b"abc").unwrap(),
    ]
    .concat();
    let base = EntryBase {
        session_ref: [8; 16],
        copy_id: None,
        last_seq: 101,
        head: BaseHead::Saved {
            seq: 2,
            token_object_id: [19; 16],
            header_hash: [20; 32],
        },
    };
    let mut entry = EntryDraft {
        base,
        first_seq: 102,
        last_seq: 103,
        streams: [
            (
                "a".into(),
                StreamSpan {
                    before: endpoint(b"pre"),
                    after: endpoint(b"prec"),
                },
            ),
            (
                "x".into(),
                StreamSpan {
                    before: endpoint(b""),
                    after: endpoint(b"abc"),
                },
            ),
        ]
        .into(),
        records: &records,
    };
    let mut prefix = RunningSha256::new();
    prefix.update(b"pre");
    let trusted = TrustedBase {
        base,
        streams: &[("a".into(), prefix)].into(),
    };
    let bytes = encode_signed(header(), &[(&entry, &trusted)], &key()).unwrap();
    let signed = SignedJournal::decode(&bytes, &key().verifying_key()).unwrap();
    let parse = || signed.entry(base.session_ref).unwrap().unwrap();
    assert!(parse()
        .verify(&TrustedBase {
            base,
            streams: &BTreeMap::new()
        })
        .is_err());
    assert!(parse()
        .verify(&TrustedBase {
            base: EntryBase {
                copy_id: Some([9; 16]),
                ..base
            },
            ..trusted
        })
        .is_err());
    assert_eq!(parse().verify(&trusted).unwrap().records(), records);
    assert!(encode_signed(header(), &[(&entry, &trusted), (&entry, &trusted)], &key()).is_err());
    entry.streams.get_mut("a").unwrap().after.digest[0] ^= 1;
    assert!(encode_signed(header(), &[(&entry, &trusted)], &key()).is_err());
    entry.streams.get_mut("a").unwrap().after = endpoint(b"prec");
    entry.first_seq = 101;
    assert!(encode_signed(header(), &[(&entry, &trusted)], &key()).is_err());
    entry.first_seq = 102;
    entry.last_seq = 104;
    assert!(encode_signed(header(), &[(&entry, &trusted)], &key()).is_err());
}

#[test]
fn journal_remaining_tail_uses_checked_stream_ends_after_a_bounded_save() {
    let records = [
        encode_record_frame("x", 0, b"already saved").unwrap(),
        encode_record_frame("y", 0, b"second stream").unwrap(),
        encode_record_frame("x", 13, b"missing").unwrap(),
    ]
    .concat();
    let base = EntryBase {
        session_ref: [1; 16],
        copy_id: Some([2; 16]),
        head: BaseHead::Empty,
        last_seq: 0,
    };
    let draft = EntryDraft {
        base,
        first_seq: 1,
        last_seq: 3,
        streams: [
            (
                "x".into(),
                StreamSpan {
                    before: endpoint(b""),
                    after: endpoint(b"already savedmissing"),
                },
            ),
            (
                "y".into(),
                StreamSpan {
                    before: endpoint(b""),
                    after: endpoint(b"second stream"),
                },
            ),
        ]
        .into(),
        records: &records,
    };
    let bytes = encode_signed(
        header(),
        &[(
            &draft,
            &TrustedBase {
                base,
                streams: &BTreeMap::new(),
            },
        )],
        &key(),
    )
    .unwrap();
    let journal = SignedJournal::decode(&bytes, &key().verifying_key()).unwrap();
    let selected = || journal.entry(base.session_ref).unwrap().unwrap();
    let head = EntryBase {
        head: BaseHead::Saved {
            seq: 1,
            token_object_id: [3; 16],
            header_hash: [4; 32],
        },
        last_seq: 2,
        ..base
    };
    let running = |prefix: &[u8]| {
        let mut state = RunningSha256::new();
        state.update(prefix);
        state
    };
    let mut streams = [
        ("x".into(), running(b"already saved")),
        ("y".into(), running(b"second stream")),
        ("head only".into(), running(b"a different stream")),
    ]
    .into();
    assert_eq!(
        selected()
            .verify_from_boundary(&TrustedBase {
                base: head,
                streams: &streams
            })
            .unwrap()
            .last_seq(),
        3
    );
    for wrong_head in [
        EntryBase {
            copy_id: None,
            ..head
        },
        EntryBase {
            last_seq: 1,
            ..head
        },
        EntryBase {
            last_seq: 3,
            ..head
        },
    ] {
        assert!(selected()
            .verify_from_boundary(&TrustedBase {
                base: wrong_head,
                streams: &streams
            })
            .is_err());
    }
    for wrong_prefix in [b"another bytes".as_slice(), b"already savedmissing plus"] {
        streams.insert("x".into(), running(wrong_prefix));
        assert!(selected()
            .verify_from_boundary(&TrustedBase {
                base: head,
                streams: &streams
            })
            .is_err());
    }
}

#[test]
fn journal_bounds_both_each_entry_and_the_whole_object() {
    let oversized = vec![6; MAX_ENTRY_BYTES];
    let packed = encode_record_frame("x", 0, &oversized).unwrap();
    let base = EntryBase {
        session_ref: [1; 16],
        copy_id: None,
        head: BaseHead::Empty,
        last_seq: 0,
    };
    let mut entry = EntryDraft {
        base,
        first_seq: 1,
        last_seq: 1,
        streams: [(
            "x".into(),
            StreamSpan {
                before: endpoint(b""),
                after: endpoint(&oversized),
            },
        )]
        .into(),
        records: &packed,
    };
    let states = BTreeMap::new();
    let trust = TrustedBase {
        base,
        streams: &states,
    };
    assert!(encode_signed(header(), &[(&entry, &trust)], &key()).is_err());
    let packed = encode_record_frame("x", 0, &oversized[..250 * 1024]).unwrap();
    entry.records = &packed;
    entry.streams.get_mut("x").unwrap().after = endpoint(&oversized[..250 * 1024]);
    let entries: Vec<_> = (1..=17)
        .map(|id| {
            let base = EntryBase {
                session_ref: [id; 16],
                ..base
            };
            (
                EntryDraft {
                    base,
                    streams: entry.streams.clone(),
                    ..entry
                },
                TrustedBase {
                    base,
                    streams: &states,
                },
            )
        })
        .collect();
    let args: Vec<_> = entries.iter().map(|(entry, base)| (entry, base)).collect();
    assert!(encode_signed(header(), &args[..16], &key()).unwrap().len() < MAX_PLAINTEXT_BYTES);
    assert!(encode_signed(header(), &args, &key()).is_err());
}
