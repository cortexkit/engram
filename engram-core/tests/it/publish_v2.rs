//! Publication encoding, membership and object-type policy tests against
//! the client declaration builder and shared production predicates.
use engram_core::cloud::gateway::{is_closure_member_type, is_publication_object_type};
use engram_core::envelope::ObjectType;

#[test]
fn closure_member_allowlist_admits_page_map_but_refuses_local_only_types() {
    assert!(is_closure_member_type(ObjectType::Chunk as u8));
    assert!(is_closure_member_type(ObjectType::Slab as u8));
    assert!(is_closure_member_type(ObjectType::PageMap as u8));
    assert!(!is_closure_member_type(ObjectType::DedupMap as u8));

    // Collectibility is a separate envelope policy, not the closure predicate.
    assert!(ObjectType::PageMap.is_gc_collectible());
    assert!(!ObjectType::DedupMap.is_gc_collectible());
}

#[test]
fn publish_client_builder_uses_the_closed_named_operation_set() {
    let request = engram_core::client_ops::PublishRequest::ClaimBatch {
        pub_id: [0x91; 16],
        batch_seq: 0,
        claims: vec![engram_core::client_ops::PublishClaim {
            object_id: [0x92; 16],
            object_type: ObjectType::PageMap as u8,
            wire_len: 4096,
            wire_b3: [0x93; 32],
        }],
    };
    let envelope = engram_core::client_ops::PublishEnvelope {
        control_head: [0x94; 32],
        request: request.clone(),
    };
    let body = engram_core::client_ops::publish_request(&envelope).unwrap();
    assert_eq!(
        serde_json::from_slice::<engram_core::client_ops::PublishEnvelope>(&body).unwrap(),
        envelope
    );
    assert_eq!(
        request.signed_operation(),
        engram_core::signed_req::Operation::ObjectReserve
    );
}

#[test]
fn publication_declaration_validates_exact_membership_and_multiplicity() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
        PublishClaim,
    };
    let entry = PublicationEntry {
        entry_pseudonym: [1; 16],
        disposition: PublicationDisposition::Captured,
        object_count: 1,
    };
    let object = PublishClaim {
        object_id: [2; 16],
        object_type: 0,
        wire_len: 100,
        wire_b3: [3; 32],
    };
    let edge = PublicationSupport {
        entry_pseudonym: entry.entry_pseudonym,
        object_id: object.object_id,
    };
    let declaration = PublicationDeclaration {
        entries: vec![entry.clone()],
        closure: vec![object.clone()],
        support: vec![edge.clone()],
    };
    assert_eq!(declaration.validate(), Ok(()));
    let wire = serde_json::to_vec(&declaration).unwrap();
    assert_eq!(
        serde_json::from_slice::<PublicationDeclaration>(&wire).unwrap(),
        declaration
    );
    let mut shared = declaration.clone();
    shared.entries.push(PublicationEntry {
        entry_pseudonym: [4; 16],
        ..entry.clone()
    });
    shared.support.push(PublicationSupport {
        entry_pseudonym: [4; 16],
        ..edge.clone()
    });
    assert_eq!(shared.validate(), Ok(()));

    let mut bad = declaration.clone();
    bad.entries.push(entry.clone());
    assert_eq!(bad.validate(), Err("duplicate_publication_entry"));
    let mut bad = declaration.clone();
    bad.closure.push(object);
    assert_eq!(bad.validate(), Err("duplicate_publication_object"));
    let mut bad = declaration.clone();
    bad.support.push(edge);
    assert_eq!(bad.validate(), Err("duplicate_publication_support"));
    let mut bad = declaration.clone();
    bad.support[0].entry_pseudonym = [9; 16];
    assert_eq!(bad.validate(), Err("publication_support_entry_missing"));
    let mut bad = declaration.clone();
    bad.support[0].object_id = [9; 16];
    assert_eq!(bad.validate(), Err("publication_support_object_missing"));
    let mut bad = declaration.clone();
    bad.entries[0].disposition = PublicationDisposition::Skipped("capture_failed".into());
    assert_eq!(bad.validate(), Err("publication_support_not_captured"));
    let mut bad = declaration.clone();
    bad.entries[0].disposition = PublicationDisposition::Excluded("device_local".into());
    assert_eq!(bad.validate(), Err("publication_support_not_captured"));
    let mut bad = declaration.clone();
    bad.entries[0].object_count = 2;
    assert_eq!(bad.validate(), Err("publication_entry_count_mismatch"));
    let mut bad = declaration.clone();
    bad.support.clear();
    bad.entries[0].object_count = 0;
    assert_eq!(bad.validate(), Err("publication_object_without_support"));
}

#[test]
fn publication_declaration_caps_reject_before_graph_validation() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
        PublishClaim, PUBLICATION_ENTRY_CAP, PUBLICATION_OBJECT_CAP, PUBLICATION_SUPPORT_CAP,
    };
    let mut declaration = PublicationDeclaration {
        entries: vec![],
        closure: vec![],
        support: vec![],
    };
    declaration.entries = vec![
        PublicationEntry {
            entry_pseudonym: [0; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 0
        };
        PUBLICATION_ENTRY_CAP + 1
    ];
    assert_eq!(declaration.validate(), Err("publication_entry_cap"));
    declaration.entries.clear();
    declaration.closure = vec![
        PublishClaim {
            object_id: [0; 16],
            object_type: 0,
            wire_len: 0,
            wire_b3: [0; 32]
        };
        PUBLICATION_OBJECT_CAP + 1
    ];
    assert_eq!(declaration.validate(), Err("publication_object_cap"));
    declaration.closure.clear();
    declaration.support = vec![
        PublicationSupport {
            entry_pseudonym: [0; 16],
            object_id: [0; 16]
        };
        PUBLICATION_SUPPORT_CAP + 1
    ];
    assert_eq!(declaration.validate(), Err("publication_support_cap"));
}

#[test]
fn publication_declaration_accepts_each_admission_boundary() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
        PublishClaim, PUBLICATION_ENTRY_CAP, PUBLICATION_OBJECT_CAP, PUBLICATION_SUPPORT_CAP,
    };
    assert_eq!(PUBLICATION_ENTRY_CAP, 4_096);
    assert_eq!(PUBLICATION_OBJECT_CAP, 65_536);
    assert_eq!(PUBLICATION_SUPPORT_CAP, 1_048_576);
    let mut declaration = PublicationDeclaration {
        entries: (0..4_096u128)
            .map(|id| PublicationEntry {
                entry_pseudonym: id.to_le_bytes(),
                disposition: PublicationDisposition::Excluded("device_local".into()),
                object_count: 0,
            })
            .collect(),
        closure: vec![],
        support: vec![],
    };
    assert_eq!(declaration.validate(), Ok(()));
    declaration.entries = vec![PublicationEntry {
        entry_pseudonym: [1; 16],
        disposition: PublicationDisposition::Captured,
        object_count: 65_536,
    }];
    declaration.closure = (0..65_536u128)
        .map(|id| PublishClaim {
            object_id: id.to_le_bytes(),
            object_type: 0,
            wire_len: 0,
            wire_b3: [0; 32],
        })
        .collect();
    declaration.support = declaration
        .closure
        .iter()
        .map(|member| PublicationSupport {
            entry_pseudonym: [1; 16],
            object_id: member.object_id,
        })
        .collect();
    assert_eq!(declaration.validate(), Ok(()));
    for id in 2..=16u8 {
        declaration.entries.push(PublicationEntry {
            entry_pseudonym: [id; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 65_536,
        });
        declaration
            .support
            .extend(declaration.closure.iter().map(|member| PublicationSupport {
                entry_pseudonym: [id; 16],
                object_id: member.object_id,
            }));
    }
    assert_eq!(declaration.support.len(), 1_048_576);
    assert_eq!(declaration.validate(), Ok(()));
}

/// A small declaration spanning more than one page: two entries (one
/// skipped with a reason), 300 objects, and one edge per object.
fn chained_fixture() -> engram_core::client_ops::PublicationDeclaration {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
        PublishClaim,
    };
    let closure = (0..300u16)
        .map(|index| {
            let mut object_id = [0x30; 16];
            object_id[14..].copy_from_slice(&index.to_be_bytes());
            PublishClaim {
                object_id,
                object_type: engram_core::envelope::ObjectType::Slab as u8,
                wire_len: 1_000 + u64::from(index),
                wire_b3: [index as u8; 32],
            }
        })
        .collect::<Vec<_>>();
    PublicationDeclaration {
        entries: vec![
            PublicationEntry {
                entry_pseudonym: [0x01; 16],
                disposition: PublicationDisposition::Captured,
                object_count: 300,
            },
            PublicationEntry {
                entry_pseudonym: [0x02; 16],
                disposition: PublicationDisposition::Skipped("too big".into()),
                object_count: 0,
            },
        ],
        support: closure
            .iter()
            .map(|claim| PublicationSupport {
                entry_pseudonym: [0x01; 16],
                object_id: claim.object_id,
            })
            .collect(),
        closure,
    }
}

/// The canonical encoding, written out byte by byte from its specification
/// rather than through the function under test, so a change to either side
/// of the wire format fails here.
#[test]
fn canonical_record_encoding_is_fixed_width_binary() {
    use engram_core::client_ops::{
        encode_publication_record, PublicationDisposition, PublicationEntry, PublicationRecord,
        PublicationSupport, PublishClaim,
    };
    let encode = |record: PublicationRecord| {
        let mut out = Vec::new();
        encode_publication_record(&record, &mut out).unwrap();
        out
    };
    let mut entry = vec![1u8];
    entry.extend_from_slice(&[0xE1; 16]);
    entry.extend_from_slice(&7u64.to_be_bytes());
    entry.push(0);
    assert_eq!(
        encode(PublicationRecord::Entry(PublicationEntry {
            entry_pseudonym: [0xE1; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 7,
        })),
        entry
    );
    for (tag, disposition) in [
        (1u8, PublicationDisposition::Skipped("why".into())),
        (2u8, PublicationDisposition::Excluded("why".into())),
    ] {
        let mut expected = vec![1u8];
        expected.extend_from_slice(&[0xE2; 16]);
        expected.extend_from_slice(&0u64.to_be_bytes());
        expected.push(tag);
        expected.extend_from_slice(&3u32.to_be_bytes());
        expected.extend_from_slice(b"why");
        assert_eq!(
            encode(PublicationRecord::Entry(PublicationEntry {
                entry_pseudonym: [0xE2; 16],
                disposition,
                object_count: 0,
            })),
            expected
        );
    }
    let mut object = vec![2u8];
    object.extend_from_slice(&[0x0B; 16]);
    object.push(3);
    object.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    object.extend_from_slice(&[0xB3; 32]);
    assert_eq!(
        encode(PublicationRecord::Object(PublishClaim {
            object_id: [0x0B; 16],
            object_type: 3,
            wire_len: 0x0102_0304_0506_0708,
            wire_b3: [0xB3; 32],
        })),
        object
    );
    let mut support = vec![3u8];
    support.extend_from_slice(&[0xE1; 16]);
    support.extend_from_slice(&[0x0B; 16]);
    assert_eq!(
        encode(PublicationRecord::Support(PublicationSupport {
            entry_pseudonym: [0xE1; 16],
            object_id: [0x0B; 16],
        })),
        support
    );
}

/// The commitment is the chain over fixed 256-record pages defined in
/// DECLARATION_PAGING.md, recomputed here with BLAKE3 directly: `running_0`
/// derived from the identity and counts, then one keyed hash per page over
/// the page index and the page's canonical records.
#[test]
fn the_commitment_is_a_chain_over_fixed_pages() {
    use engram_core::client_ops::{encode_publication_record, publication_chain_start};
    let declaration = chained_fixture();
    let (pub_id, device, rank) = ([0xA1; 16], [0xD1; 16], 42u64);
    let mut material = Vec::new();
    material.extend_from_slice(&pub_id);
    material.extend_from_slice(&device);
    material.extend_from_slice(&rank.to_be_bytes());
    for count in [2u64, 300, 300] {
        material.extend_from_slice(&count.to_be_bytes());
    }
    let running_0 = blake3::derive_key("engram publication declaration v1", &material);
    assert_eq!(
        publication_chain_start(&pub_id, &device, rank, declaration.counts()),
        running_0
    );
    let mut running = running_0;
    let records = (0..declaration.len() as u64)
        .flat_map(|cursor| declaration.page(cursor).unwrap().into_iter().take(1))
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 602);
    for (page_index, page) in records.chunks(256).enumerate() {
        let mut bytes = (page_index as u64).to_be_bytes().to_vec();
        for record in page {
            encode_publication_record(record, &mut bytes).unwrap();
        }
        running = *blake3::keyed_hash(&running, &bytes).as_bytes();
    }
    assert_eq!(
        declaration.commitment(&pub_id, &device, rank).unwrap(),
        running
    );

    // Every input moves it: one altered record, the identity, the counts.
    let mut altered = declaration.clone();
    altered.closure[299].wire_len += 1;
    assert_ne!(altered.commitment(&pub_id, &device, rank).unwrap(), running);
    assert_ne!(
        declaration.commitment(&[0xA2; 16], &device, rank).unwrap(),
        running
    );
    assert_ne!(
        declaration.commitment(&pub_id, &device, rank + 1).unwrap(),
        running
    );

    // An empty declaration has no pages: it commits to `running_0`.
    let empty = engram_core::client_ops::PublicationDeclaration {
        entries: vec![],
        closure: vec![],
        support: vec![],
    };
    assert_eq!(
        empty.commitment(&pub_id, &device, rank).unwrap(),
        publication_chain_start(&pub_id, &device, rank, empty.counts())
    );
}

#[test]
fn normalise_puts_every_section_in_canonical_order() {
    let canonical = chained_fixture();
    assert_eq!(canonical.check_canonical_order(), Ok(()));
    let mut split = canonical.clone();
    split.entries.reverse();
    split.closure.reverse();
    split.support.reverse();
    assert_eq!(
        split.check_canonical_order(),
        Err("publication_order_not_canonical")
    );
    split.normalize();
    assert_eq!(split, canonical);
    let mut duplicate = canonical.clone();
    duplicate.closure[1] = duplicate.closure[0].clone();
    assert_eq!(
        duplicate.check_canonical_order(),
        Err("publication_order_not_canonical")
    );
}

#[test]
fn counts_frame_fixed_pages_and_refuse_impossible_shapes() {
    use engram_core::client_ops::{PublicationCounts, PublicationSection};
    let counts = PublicationCounts {
        entries: 2,
        objects: 300,
        support: 300,
    };
    assert_eq!(counts.total(), Some(602));
    assert_eq!(counts.page_len(0), Some(256));
    assert_eq!(counts.page_len(256), Some(256));
    assert_eq!(counts.page_len(512), Some(90));
    assert_eq!(counts.page_len(1), None);
    assert_eq!(counts.page_len(602), None);
    assert_eq!(counts.page_len(768), None);
    assert_eq!(counts.section_at(1), Some(PublicationSection::Entry));
    assert_eq!(counts.section_at(2), Some(PublicationSection::Object));
    assert_eq!(counts.section_at(302), Some(PublicationSection::Support));
    assert_eq!(counts.section_at(602), None);
    assert!(counts.starts_section(0) && counts.starts_section(2) && counts.starts_section(302));
    assert!(!counts.starts_section(3));
    assert_eq!(counts.validate(), Ok(()));
    for impossible in [
        PublicationCounts {
            entries: 0,
            objects: 1,
            support: 1,
        },
        PublicationCounts {
            entries: 1,
            objects: 2,
            support: 1,
        },
        PublicationCounts {
            entries: 1,
            objects: 0,
            support: 1,
        },
    ] {
        assert_eq!(
            impossible.validate(),
            Err("publication_counts_inconsistent"),
            "{impossible:?}"
        );
    }
    assert_eq!(
        PublicationCounts {
            entries: 4_097,
            ..PublicationCounts::default()
        }
        .validate(),
        Err("publication_entry_cap")
    );
    assert_eq!(PublicationCounts::default().validate(), Ok(()));
}

#[test]
fn publication_pages_are_fixed_slices_of_the_record_stream() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationRecord,
        PublicationSupport, PublishClaim,
    };
    let mut declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: [1; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 256,
        }],
        closure: vec![],
        support: vec![],
    };
    for id in 0..256u128 {
        declaration.closure.push(PublishClaim {
            object_id: id.to_le_bytes(),
            object_type: 0,
            wire_len: 12,
            wire_b3: [2; 32],
        });
        declaration.support.push(PublicationSupport {
            entry_pseudonym: [1; 16],
            object_id: id.to_le_bytes(),
        });
    }
    assert_eq!(declaration.validate(), Ok(()));
    assert_eq!(declaration.len(), 513);
    assert!(!declaration.is_empty());
    let first = declaration.page(0).unwrap();
    assert_eq!(first.len(), 256);
    assert!(matches!(first[0], PublicationRecord::Entry(_)));
    assert!(matches!(first[255], PublicationRecord::Object(_)));
    let second = declaration.page(256).unwrap();
    assert_eq!(second.len(), 256);
    assert!(matches!(second[0], PublicationRecord::Object(_)));
    assert!(matches!(second[1], PublicationRecord::Support(_)));
    let last = declaration.page(512).unwrap();
    assert_eq!(
        last,
        vec![PublicationRecord::Support(PublicationSupport {
            entry_pseudonym: [1; 16],
            object_id: 255u128.to_le_bytes()
        })]
    );
    assert!(declaration.page(513).unwrap().is_empty());
    assert_eq!(declaration.page(514), Err("invalid_publication_cursor"));
    assert_eq!(
        declaration.page(u64::MAX),
        Err("invalid_publication_cursor")
    );
    for sparse in [
        PublicationDeclaration {
            entries: declaration.entries.clone(),
            closure: vec![],
            support: vec![],
        },
        PublicationDeclaration {
            entries: vec![],
            closure: declaration.closure.clone(),
            support: vec![],
        },
        PublicationDeclaration {
            entries: vec![],
            closure: vec![],
            support: declaration.support.clone(),
        },
    ] {
        assert!(!sparse.is_empty());
    }
    let empty = PublicationDeclaration {
        entries: vec![],
        closure: vec![],
        support: vec![],
    };
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
}

#[test]
fn production_publication_class_refuses_unknown_and_local_only_types() {
    assert!(is_publication_object_type(ObjectType::PageMap as u8));
    assert!(!is_publication_object_type(0xff));
    assert!(!is_publication_object_type(ObjectType::DedupMap as u8));
}
