use engram_core::cloud::rows::*;

#[test]
fn declaration_metadata_comes_from_verified_signer_and_server_clock() {
    let mut rows = MemRows::new();
    rows.set_request_time(42);
    let mut declaration = IndexRegistration {
        index_id: [8; 16],
        level: IndexLevel::Leaf,
        child_count: 0,
        set_digest: *blake3::hash(&[]).as_bytes(),
        finalized: false,
        declared_at: u64::MAX,
        declared_by: [99; 16],
    };
    rows.apply(&declare_index(&rows, declaration.clone(), [1; 16]).unwrap())
        .unwrap();
    let stored = rows.index_registration(&[8; 16]).unwrap().unwrap();
    assert_eq!(stored.declared_at, 42);
    assert_eq!(stored.declared_by, [1; 16]);
    rows.set_request_time(100);
    assert!(declare_index(&rows, declaration.clone(), [1; 16])
        .unwrap()
        .is_empty());
    assert!(declare_index(&rows, declaration.clone(), [2; 16]).is_err());
    declaration.declared_at = 0;
    declaration.declared_by = [0; 16];
    let signed = SignedIndexDeclaration {
        registration: declaration,
        signer_pubkey: [1; 32],
        signature: [2; 64],
    };
    let decoded = SignedIndexDeclaration::decode([8; 16], &signed.encode()).unwrap();
    assert_eq!(decoded.registration.declared_at, 0);
    assert_eq!(decoded.registration.declared_by, [0; 16]);
}
