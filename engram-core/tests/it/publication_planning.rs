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
    assert_eq!(PUBLICATION_OBJECT_CAP, 131_072);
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
    // The former object cap, then the current one: both reach the support cap
    // when enough entries share every object.
    for (objects, entries) in [(65_536u64, 16u8), (131_072, 8)] {
        declaration.entries.clear();
        declaration.support.clear();
        declaration.closure = (0..u128::from(objects))
            .map(|id| PublishClaim {
                object_id: id.to_le_bytes(),
                object_type: 0,
                wire_len: 0,
                wire_b3: [0; 32],
            })
            .collect();
        for id in 1..=entries {
            declaration.entries.push(PublicationEntry {
                entry_pseudonym: [id; 16],
                disposition: PublicationDisposition::Captured,
                object_count: objects,
            });
            declaration
                .support
                .extend(declaration.closure.iter().map(|member| PublicationSupport {
                    entry_pseudonym: [id; 16],
                    object_id: member.object_id,
                }));
            if id == 1 {
                assert_eq!(declaration.validate(), Ok(()));
            }
        }
        assert_eq!(declaration.support.len(), 1_048_576);
        assert_eq!(declaration.validate(), Ok(()));
    }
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
fn production_publication_class_refuses_unknown_and_local_only_types() {
    assert!(is_publication_object_type(ObjectType::PageMap as u8));
    assert!(!is_publication_object_type(0xff));
    assert!(!is_publication_object_type(ObjectType::DedupMap as u8));
}
