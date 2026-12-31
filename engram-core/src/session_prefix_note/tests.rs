use super::*;

const BMK: [u8; 32] = [6; 32];
const NONCE: [u8; 24] = [3; 24];
const BINDING: NoteBinding = NoteBinding {
    account: [7; 16],
    keyset: [8; 16],
    epoch: 9,
    session: [4; 16],
    token: [5; 16],
};

fn proofs(prefix: &[u8]) -> PrefixProofs {
    let mut deliberate = RunningSha256::new();
    deliberate.update(prefix);
    [(
        "chat".into(),
        PrefixProof {
            deliberate,
            readable_from: 120,
        },
    )]
    .into()
}

#[test]
fn sealed_prefix_note_vectors_pin_zero_and_nonzero_deliberate_floors() {
    for (prefix, expected) in [(b"".as_slice(), concat!(
        "00000009030303030303030303030303030303030303030303030303",
        "aea856af334d54e0a02ce4b814c2220f8157ea75c639390c933578aa7eadb926",
        "3dd3e059aa5819f7b75a54f3668033083a581748b23fa73fb6a547246e2aa1f1f0cdd1776cc13e55ab",
    )), (b"hello".as_slice(), concat!(
        "00000009030303030303030303030303030303030303030303030303",
        "aea856af334d54e0a02ce4b814c2220f8157ea75c639390c933578aa7eadb926",
        "3dd3e059aa5819f7b75a54f3668033083f581748b23fa73fb636208f0a5ae8c56a8eb9906788a91b0438aee7732b7ea1553a2edea16ddf172ef4413da76500f5da548dc9528ac8f88f610376cf46",
    ))] {
        let proofs = proofs(prefix);
        let sealed = BINDING.seal(&BMK, NONCE, &proofs).unwrap();
        use std::fmt::Write as _;
        let mut wire = String::new();
        for byte in &sealed { write!(&mut wire, "{byte:02x}").unwrap(); }
        assert_eq!(wire, expected);
        assert!(BINDING.open(&BMK, &sealed) == Some(proofs));
    }
}

#[test]
fn damaged_swapped_obsolete_or_newer_notes_supply_no_proof() {
    let mut sealed = BINDING.seal(&BMK, NONCE, &proofs(b"hello")).unwrap();
    for binding in [
        NoteBinding {
            account: [1; 16],
            ..BINDING
        },
        NoteBinding {
            keyset: [1; 16],
            ..BINDING
        },
        NoteBinding {
            epoch: 8,
            ..BINDING
        },
        NoteBinding {
            session: [1; 16],
            ..BINDING
        },
        NoteBinding {
            token: [1; 16],
            ..BINDING
        },
    ] {
        assert!(binding.open(&BMK, &sealed).is_none());
    }
    assert!(BINDING.open(&[1; 32], &sealed).is_none());
    let tag_at = sealed.len() - crate::fmt::TAG_LEN;
    let cipher_at = EPOCH_LEN + NONCE_LEN;
    let tag = *Tag::from_slice(&sealed[tag_at..]);
    let mut plaintext = sealed[cipher_at..tag_at].to_vec();
    BINDING
        .cipher(&BMK)
        .decrypt_in_place_detached(XNonce::from_slice(&NONCE), PURPOSE, &mut plaintext, &tag)
        .unwrap();
    plaintext[3] = b'2';
    let new_tag = BINDING
        .cipher(&BMK)
        .encrypt_in_place_detached(XNonce::from_slice(&NONCE), PURPOSE, &mut plaintext)
        .unwrap();
    let mut newer = sealed[..cipher_at].to_vec();
    newer.extend_from_slice(&plaintext);
    newer.extend_from_slice(&new_tag);
    assert!(BINDING.open(&BMK, &newer).is_none());
    sealed[cipher_at] ^= 1;
    assert!(BINDING.open(&BMK, &sealed).is_none());
    assert!(BINDING.open(&BMK, &[0; MAX_NOTE_BYTES + 1]).is_none());
}

#[test]
fn capped_note_omits_whole_streams() {
    let proof = proofs(&[1; 63]).remove("chat").unwrap();
    let all: PrefixProofs = (0..32)
        .map(|i| (format!("{i:064}"), proof.clone()))
        .collect();
    let sealed = BINDING.seal(&BMK, NONCE, &all).unwrap();
    assert!(sealed.len() <= MAX_NOTE_BYTES);
    let opened = BINDING.open(&BMK, &sealed).unwrap();
    assert_eq!(
        opened.len(),
        (MAX_NOTE_BYTES - OVERHEAD - 36) / (1 + 64 + 16 + 32 + 63)
    );
    assert!(opened.iter().eq(all.iter().take(opened.len())));
}
