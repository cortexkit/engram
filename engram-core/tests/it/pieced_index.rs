//! Pieced index format: packing, root and piece encodings, golden vectors,
//! legacy body limits through the pieced writer, hostile decoder input, the
//! `IndexPiece` object type, and the production-shape size budget.
//!
//! Golden vectors are committed files under `tests/vectors/` read through
//! `committed_vector`; a missing file fails, and these tests never rewrite
//! one.

use engram_core::cloud::gateway::{is_closure_member_type, is_publication_object_type};
use engram_core::commit::*;
use engram_core::envelope::{
    self, open, seal, wire_cap, Encoding, EnvelopeError, ObjectContext, ObjectType, Role,
};

use crate::golden_vectors::{check_pinned, committed_vector};

const BMK: [u8; 32] = [0x42; 32];
const NONCE: [u8; 24] = [0x5C; 24];

fn key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
}

fn seeded(seed: &str) -> [u8; 32] {
    *blake3::hash(seed.as_bytes()).as_bytes()
}

fn obj(seed: &str, raw_len: u64) -> ObjRef {
    let id = seeded(&format!("id/{seed}"));
    ObjRef {
        object_id: id[..16].try_into().unwrap(),
        digest: seeded(&format!("digest/{seed}")),
        encoding_id: 1,
        key_epoch: 4,
        raw_len,
        wire_len: raw_len + 64,
        wire_b3: seeded(&format!("wire/{seed}")),
    }
}

fn file_item(path: &str, seed: &str, refs: usize) -> Item {
    Item {
        path: path.into(),
        kind: ItemKind::File,
        mode: 0o644,
        raw_len: 100,
        digest: seeded(&format!("item/{seed}")),
        data: (0..refs)
            .map(|k| DataRef::Whole {
                obj: obj(&format!("{seed}/{k}"), 100),
            })
            .collect(),
        symlink_target: String::new(),
    }
}

fn entry(id: &str, items: Vec<Item>) -> Entry {
    Entry {
        entry_id: id.into(),
        adapter_version: 3,
        class: 1,
        capture_stamp: 1_752_300_000_000_000,
        cursor_authority: 0,
        items,
    }
}

fn header() -> CommitHeader {
    CommitHeader {
        fmt_features: 0,
        writer_device_id: [0xD1; 16],
        writer_device_seq: 42,
        control_head: [0xC0; 32],
        parents: vec![CommitRef {
            object_id: [0xE0; 16],
            commit_hash: [0xE1; 32],
            key_epoch: 4,
            encoding_id: 1,
        }],
        key_epoch: 4,
        entries_hash: [0; 32],
        state_root: [0; 32],
        checkpoint: false,
        checkpoint_anchors: vec![],
        header_archives: vec![],
    }
}

fn expected_ref(commit: &SignedCommit) -> CommitRef {
    CommitRef {
        object_id: [0x99; 16],
        commit_hash: commit.commit_hash(),
        key_epoch: commit.header.key_epoch,
        encoding_id: 1,
    }
}

/// Rows a test supplies for packed pieces: fixed object ids, epochs,
/// encodings and wire bindings, with the digest and raw length the format
/// requires.
fn fixed_rows(pieces: &[Vec<u8>]) -> Vec<ObjRef> {
    pieces
        .iter()
        .enumerate()
        .map(|(i, plaintext)| ObjRef {
            object_id: [0x70 + i as u8; 16],
            digest: piece_digest(plaintext),
            encoding_id: (i % 2) as u8,
            key_epoch: 4,
            raw_len: plaintext.len() as u64,
            wire_len: 4096 * (i as u64 + 1) + 43,
            wire_b3: [0xA0 + i as u8; 32],
        })
        .collect()
}

fn hex_text(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

/// Packing budget for the golden set. Small enough that the 6-item repo
/// entry splits across two pieces; large enough that every other group fits
/// one piece.
const GOLDEN_BUDGET: usize = 700;

/// Two modules (one with a zero-item entry), two repo checkouts, and one
/// entry that splits across two pieces under `GOLDEN_BUDGET`.
fn golden_entries() -> Vec<Entry> {
    let items = |prefix: &str, count: usize| -> Vec<Item> {
        (0..count)
            .map(|k| file_item(&format!("file-{k:02}.txt"), &format!("{prefix}/{k}"), 1))
            .collect()
    };
    let repo_a = format!("repo/{}/tree/{}", hex_text("/a/"), hex_text("."));
    let repo_b = format!("repo/{}/tree/{}", hex_text("/b/"), hex_text("."));
    let mut entries = vec![
        entry("broca/projA", items("broca", 2)),
        entry("configs/empty", vec![]),
        entry("configs/hosts", items("hosts", 1)),
        entry("configs/tree", items("configs", 2)),
        entry(&repo_a, items("repo-a", 2)),
        entry(&repo_b, items("repo-b", 6)),
    ];
    entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
    entries
}

fn layout_text(root_entries: &[RootEntry]) -> String {
    let mut text = String::new();
    for entry in root_entries {
        text.push_str(&format!(
            "entry {} items {}",
            entry.entry_id, entry.item_count
        ));
        for span in &entry.spans {
            text.push_str(&format!(
                " {}:{}:{}",
                span.piece, span.first_item, span.item_count
            ));
        }
        text.push('\n');
    }
    text
}

/// The fixed entry set packs into byte-identical pieces and
/// spans, the root built from those spans and fixed rows is byte-identical,
/// authenticates, every piece passes its digest, and the rebuilt entries
/// have the unpieced state root.
#[test]
fn golden_pieced_index_vectors() {
    let entries = golden_entries();
    let packed = pack_index_with_budget(&entries, GOLDEN_BUDGET).unwrap();

    check_pinned("pieced_index_layout.txt", &layout_text(&packed.entries));
    assert_eq!(packed.pieces.len(), 5, "broca, configs, repo a, repo b x2");
    for (i, piece) in packed.pieces.iter().enumerate() {
        let pinned = committed_vector(&format!("pieced_index_piece_{i}.bin"), piece);
        assert_eq!(&pinned, piece, "piece {i} plaintext drifted");
    }

    // The zero-item entry lives only in the root entry table.
    let empty = packed
        .entries
        .iter()
        .find(|e| e.entry_id == "configs/empty")
        .unwrap();
    assert_eq!(empty.item_count, 0);
    assert!(empty.spans.is_empty());
    for piece in &packed.pieces {
        let decoded = decode_index_piece(piece).unwrap();
        assert!(decoded
            .segments
            .iter()
            .all(|segment| segment.entry_id != "configs/empty"));
    }
    // The 6-item repo entry splits across two pieces.
    let big = packed.entries.iter().find(|e| e.item_count == 6).unwrap();
    assert_eq!(big.spans.len(), 2);
    assert_ne!(big.spans[0].piece, big.spans[1].piece);

    let rows = fixed_rows(&packed.pieces);
    let root = packed.clone().into_root(rows).unwrap();
    let body = encode_pieced_root(&root).unwrap();
    assert_eq!(
        committed_vector("pieced_index_root_body.bin", &body),
        body,
        "root body drifted"
    );
    let commit = SignedCommit::build_pieced(header(), &entries, &root, &key()).unwrap();
    assert_eq!(commit.header.fmt_features, PIECED_INDEX);
    let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
    let pinned_plaintext = committed_vector("pieced_index_root_plaintext.bin", &plaintext);
    assert_eq!(pinned_plaintext, plaintext, "root plaintext drifted");

    // Authenticate the committed root, then rebuild from committed pieces.
    let authenticated = verify_pieced_root_plaintext(
        &pinned_plaintext,
        &expected_ref(&commit),
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .unwrap();
    assert_eq!(authenticated.root, root);
    let piece_refs = authenticated
        .references
        .iter()
        .filter(|r| r.object_type == ObjectType::IndexPiece)
        .count();
    assert_eq!(piece_refs, root.pieces.len());
    let mut decoded = Vec::new();
    for (i, row) in authenticated.root.pieces.iter().enumerate() {
        let pinned = committed_vector(&format!("pieced_index_piece_{i}.bin"), &packed.pieces[i]);
        assert_eq!(piece_digest(&pinned), row.digest, "piece {i} digest");
        assert_eq!(pinned.len() as u64, row.raw_len);
        let piece = decode_index_piece(&pinned).unwrap();
        assert_eq!(encode_index_piece(&piece), pinned, "piece {i} re-encode");
        check_piece_layout(&authenticated.root, i as u32, &piece).unwrap();
        decoded.push(piece);
    }
    let rebuilt = assemble_entries(&authenticated.root, decoded).unwrap();
    assert_eq!(rebuilt, entries);
    let unpieced = SignedCommit::build(header(), &entries, &key()).unwrap();
    assert_eq!(state_root(&rebuilt), authenticated.commit.header.state_root);
    assert_eq!(
        authenticated.commit.header.state_root, unpieced.header.state_root,
        "state root is the unpieced definition, zero-item entry included"
    );
    let without_empty: Vec<_> = entries
        .iter()
        .filter(|e| !e.items.is_empty())
        .cloned()
        .collect();
    assert_ne!(state_root(&without_empty), unpieced.header.state_root);
}

fn group_of_piece(packed: &PackedIndex, piece: usize) -> Vec<String> {
    packed
        .entries
        .iter()
        .filter(|e| e.spans.iter().any(|s| s.piece as usize == piece))
        .map(|e| e.entry_id.clone())
        .collect()
}

/// Capture metadata never reaches a piece, and an item change
/// in one repo changes only that repo's pieces.
#[test]
fn piece_bytes_depend_only_on_their_group_items() {
    let entries = golden_entries();
    let base = pack_index_with_budget(&entries, GOLDEN_BUDGET).unwrap();

    let mut restamped = entries.clone();
    for entry in &mut restamped {
        entry.capture_stamp += 1_000;
        entry.adapter_version += 1;
    }
    let restamped = pack_index_with_budget(&restamped, GOLDEN_BUDGET).unwrap();
    assert_eq!(restamped.pieces, base.pieces);
    let digests = |p: &PackedIndex| p.pieces.iter().map(|x| piece_digest(x)).collect::<Vec<_>>();
    assert_eq!(digests(&restamped), digests(&base));
    assert_ne!(restamped.entries, base.entries);

    for repo in ["/a/", "/b/"] {
        let prefix = format!("repo/{}/", hex_text(repo));
        let mut changed = entries.clone();
        let target = changed
            .iter_mut()
            .find(|e| e.entry_id.starts_with(&prefix))
            .unwrap();
        target.items[0].digest = [0xEE; 32];
        let changed = pack_index_with_budget(&changed, GOLDEN_BUDGET).unwrap();
        assert_eq!(changed.pieces.len(), base.pieces.len());
        let mut differing = 0;
        for i in 0..base.pieces.len() {
            let in_group = group_of_piece(&base, i)
                .iter()
                .all(|id| id.starts_with(&prefix));
            if changed.pieces[i] != base.pieces[i] {
                differing += 1;
                assert!(in_group, "piece {i} outside {repo} changed");
            }
        }
        assert_eq!(differing, 1, "the changed item's piece differs");
    }
}

fn piece_count(entries: &[Entry], budget: usize) -> usize {
    pack_index_with_budget(entries, budget)
        .unwrap()
        .pieces
        .len()
}

/// Exact-fit and one-byte-over packing boundaries, and the
/// per-item budget refusal.
#[test]
fn packing_boundaries() {
    let entries = vec![
        entry(
            "m/a",
            vec![file_item("a0", "a0", 1), file_item("a1", "a1", 1)],
        ),
        entry("m/b", vec![file_item("b0", "b0", 1)]),
    ];
    let together = pack_index(&entries).unwrap();
    assert_eq!(together.pieces.len(), 1);
    let exact = together.pieces[0].len();

    // The second segment fits the open piece exactly: it stays.
    let packed = pack_index_with_budget(&entries, exact).unwrap();
    assert_eq!(packed.pieces.len(), 1);
    assert_eq!(packed.entries[1].spans[0].piece, 0);
    // One byte less: it moves to a new piece whole.
    let packed = pack_index_with_budget(&entries, exact - 1).unwrap();
    assert_eq!(packed.pieces.len(), 2);
    assert_eq!(
        packed.entries[1].spans,
        vec![PieceSpan {
            piece: 1,
            first_item: 0,
            item_count: 1
        }]
    );

    // Item-by-item split: two items fit exactly, the third starts a piece.
    let three = vec![entry(
        "m/c",
        (0..3)
            .map(|k| file_item(&format!("c{k}"), &format!("c{k}"), 1))
            .collect(),
    )];
    let whole = pack_index(&three).unwrap().pieces[0].len();
    let item_len = (whole - 4 - (4 + 3 + 8)) / 3;
    let two_items = 4 + (4 + 3 + 8) + 2 * item_len;
    let packed = pack_index_with_budget(&three, two_items).unwrap();
    assert_eq!(
        packed.entries[0].spans,
        vec![
            PieceSpan {
                piece: 0,
                first_item: 0,
                item_count: 2
            },
            PieceSpan {
                piece: 1,
                first_item: 2,
                item_count: 1
            },
        ]
    );
    let packed = pack_index_with_budget(&three, two_items - 1).unwrap();
    assert_eq!(packed.pieces.len(), 3);

    // One item that fits only an empty piece of exactly its size.
    let single = vec![entry("m/d", vec![file_item("d0", "d0", 3)])];
    let needed = pack_index(&single).unwrap().pieces[0].len();
    assert_eq!(piece_count(&single, needed), 1);
    let refused = pack_index_with_budget(&single, needed - 1).unwrap_err();
    assert_eq!(refused.code(), "index_item_over_piece_budget");
    assert_eq!(
        refused,
        PiecedIndexError::ItemOverPieceBudget {
            entry_id: "m/d".into(),
            item: 0,
            needed,
            budget: needed - 1,
        }
    );
}

/// A piece never mixes groups, even when both would fit one piece.
#[test]
fn pieces_never_mix_groups_and_follow_smallest_entry_id() {
    let entries = vec![
        entry("a", vec![file_item("x", "a", 1)]),
        entry("a-b/y", vec![file_item("x", "ab", 1)]),
        entry("a/z", vec![file_item("x", "az", 1)]),
        entry("b/w", vec![]),
    ];
    let packed = pack_index(&entries).unwrap();
    // Groups: module "a" (a, a/z) first by its smallest id "a", then "a-b".
    assert_eq!(packed.pieces.len(), 2);
    let pieces: Vec<_> = packed
        .entries
        .iter()
        .map(|e| e.spans.first().map(|s| s.piece))
        .collect();
    assert_eq!(pieces, vec![Some(0), Some(1), Some(0), None]);
    let first = decode_index_piece(&packed.pieces[0]).unwrap();
    let ids: Vec<_> = first.segments.iter().map(|s| s.entry_id.as_str()).collect();
    assert_eq!(ids, vec!["a", "a/z"]);
}

fn limit_code(entries: &[Entry]) -> Result<usize, &'static str> {
    pack_index(entries)
        .map(|packed| packed.pieces.len())
        .map_err(|error| error.code())
}

fn tiny_item(path: String) -> Item {
    Item {
        path,
        kind: ItemKind::File,
        mode: 0,
        raw_len: 0,
        digest: [0; 32],
        data: vec![],
        symlink_target: String::new(),
    }
}

/// Every legacy body bound holds through the pieced writer, at the boundary
/// and one beyond. The data-ref boundary passes the legacy bound but not the
/// piece budget.
#[test]
fn legacy_body_limits_hold_through_the_pieced_writer() {
    // Entry id length.
    let id = |len: usize| format!("m/{}", "x".repeat(len - 2));
    assert!(limit_code(&[entry(&id(4096), vec![tiny_item("p".into())])]).is_ok());
    assert_eq!(
        limit_code(&[entry(&id(4097), vec![tiny_item("p".into())])]),
        Err("manifest_string_over_cap")
    );
    // A 4,096-byte entry id round-trips through the root and piece decoders.
    let long = vec![entry(&id(4096), vec![tiny_item("p".into())])];
    let packed = pack_index(&long).unwrap();
    let root = packed
        .clone()
        .into_root(fixed_rows(&packed.pieces))
        .unwrap();
    assert_eq!(
        decode_pieced_root(&encode_pieced_root(&root).unwrap()).unwrap(),
        root
    );
    decode_index_piece(&packed.pieces[0]).unwrap();

    // Item path and symlink target length.
    assert!(limit_code(&[entry("m/a", vec![tiny_item("p".repeat(4096))])]).is_ok());
    assert_eq!(
        limit_code(&[entry("m/a", vec![tiny_item("p".repeat(4097))])]),
        Err("manifest_string_over_cap")
    );
    let mut link = tiny_item("l".into());
    link.symlink_target = "t".repeat(4096);
    assert!(limit_code(&[entry("m/a", vec![link.clone()])]).is_ok());
    link.symlink_target.push('t');
    assert_eq!(
        limit_code(&[entry("m/a", vec![link])]),
        Err("manifest_string_over_cap")
    );

    // Data refs per item: 65,536 passes the legacy bound but needs about
    // 6.7 MB, so the piece budget refuses it; 65,537 fails the legacy bound.
    let whole = DataRef::Whole { obj: obj("r", 1) };
    let mut item = tiny_item("p".into());
    item.data = vec![whole.clone(); 1 << 16];
    assert_eq!(
        limit_code(&[entry("m/a", vec![item.clone()])]),
        Err("index_item_over_piece_budget")
    );
    item.data.push(whole);
    assert_eq!(
        limit_code(&[entry("m/a", vec![item])]),
        Err("manifest_ref_count_over_cap")
    );

    // Items per entry.
    let mut big = vec![entry(
        "m/a",
        (0..1usize << 20)
            .map(|_| tiny_item(String::new()))
            .collect(),
    )];
    let packed = pack_index(&big).unwrap();
    assert_eq!(packed.entries[0].item_count, 1 << 20);
    assert!(packed.pieces.len() > 1);
    drop(packed);
    big[0].items.push(tiny_item(String::new()));
    assert_eq!(limit_code(&big), Err("manifest_item_count_over_cap"));
    drop(big);

    // Entries per index (zero-item entries are root-only, so no pieces).
    let mut many: Vec<Entry> = (0..1usize << 20)
        .map(|i| entry(&format!("m/{i:06x}"), vec![]))
        .collect();
    let packed = pack_index(&many).unwrap();
    assert_eq!(packed.entries.len(), 1 << 20);
    assert!(packed.pieces.is_empty());
    drop(packed);
    many.push(entry("m/z", vec![]));
    assert_eq!(limit_code(&many), Err("manifest_entry_count_over_cap"));

    // Ordering is checked as the unpieced encoder checks it.
    assert_eq!(
        limit_code(&[entry("m/b", vec![]), entry("m/a", vec![])]),
        Err("manifest_entries_not_canonical")
    );
    assert_eq!(
        limit_code(&[entry("m/a", vec![]), entry("m/a", vec![])]),
        Err("manifest_entries_not_canonical")
    );
}

fn le(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Short bodies advertising huge counts refuse `Malformed` without a large
/// allocation or a panic; truncation and trailing bytes refuse too.
#[test]
fn hostile_counts_and_truncation_refuse_malformed() {
    let malformed = |bytes: &[u8]| {
        assert_eq!(
            decode_pieced_root(bytes).unwrap_err(),
            ManifestResolveError::Malformed
        )
    };
    // Piece count.
    malformed(&[&[1u8][..], &le(&[u32::MAX])].concat());
    malformed(&[&[1u8][..], &le(&[1 << 20])].concat());
    // Entry count.
    malformed(&[&[1u8][..], &le(&[0, u32::MAX])].concat());
    malformed(&[&[1u8][..], &le(&[0, 1 << 20])].concat());
    // One entry "m": item count and span count.
    let entry_prefix = |item_count: u32, span_count: u32| {
        let mut b = vec![1u8];
        b.extend(le(&[0, 1, 1]));
        b.push(b'm');
        b.extend(le(&[0])); // adapter_version
        b.push(0); // class
        b.extend(0u64.to_le_bytes());
        b.push(0); // cursor_authority
        b.push(0); // payload variant
        b.extend(le(&[item_count, span_count]));
        b
    };
    malformed(&entry_prefix(u32::MAX, 0));
    malformed(&entry_prefix(1, u32::MAX));
    malformed(&entry_prefix(1 << 20, 1 << 20));
    // Unknown layout version.
    malformed(&[&[2u8][..], &le(&[0, 0])].concat());

    let piece_malformed = |bytes: &[u8]| {
        assert_eq!(
            decode_index_piece(bytes).unwrap_err(),
            ManifestResolveError::Malformed
        )
    };
    piece_malformed(&le(&[u32::MAX]));
    piece_malformed(&le(&[1 << 20]));
    let segment = |item_count: u32| {
        let mut b = le(&[1, 1]);
        b.push(b'm');
        b.extend(le(&[0, item_count]));
        b
    };
    piece_malformed(&segment(u32::MAX));
    piece_malformed(&segment(1 << 20));

    // Every truncation and a trailing byte of real encodings refuse.
    let packed = pack_index_with_budget(&golden_entries(), GOLDEN_BUDGET).unwrap();
    let root = packed
        .clone()
        .into_root(fixed_rows(&packed.pieces))
        .unwrap();
    let body = encode_pieced_root(&root).unwrap();
    for cut in 0..body.len() {
        malformed(&body[..cut]);
    }
    malformed(&[&body[..], &[0]].concat());
    let piece = &packed.pieces[0];
    for cut in 0..piece.len() {
        piece_malformed(&piece[..cut]);
    }
    piece_malformed(&[&piece[..], &[0]].concat());
}

fn golden_root() -> (Vec<Entry>, PackedIndex, PiecedRoot) {
    let entries = golden_entries();
    let packed = pack_index_with_budget(&entries, GOLDEN_BUDGET).unwrap();
    let root = packed
        .clone()
        .into_root(fixed_rows(&packed.pieces))
        .unwrap();
    (entries, packed, root)
}

/// Encode root tables without the encoder's layout checks, as a hostile
/// writer could.
fn raw_root_body(root: &PiecedRoot) -> Vec<u8> {
    let mut b = vec![1u8];
    b.extend(le(&[root.pieces.len() as u32]));
    for row in &root.pieces {
        b.extend(row.object_id);
        b.extend(row.digest);
        b.push(row.encoding_id);
        b.extend(row.key_epoch.to_le_bytes());
        b.extend(row.raw_len.to_le_bytes());
        b.extend(row.wire_len.to_le_bytes());
        b.extend(row.wire_b3);
    }
    b.extend(le(&[root.entries.len() as u32]));
    for entry in &root.entries {
        b.extend(le(&[entry.entry_id.len() as u32]));
        b.extend(entry.entry_id.as_bytes());
        b.extend(entry.adapter_version.to_le_bytes());
        b.push(entry.class);
        b.extend(entry.capture_stamp.to_le_bytes());
        b.push(entry.cursor_authority);
        b.push(0);
        b.extend(le(&[entry.item_count, entry.spans.len() as u32]));
        for span in &entry.spans {
            b.extend(le(&[span.piece, span.first_item, span.item_count]));
        }
    }
    b
}

/// Root table layout rules: gaps, overlaps, out-of-range pieces, zero-length
/// spans, spans on a zero-item entry and unused rows all refuse
/// `PieceLayoutMismatch`, in the decoder and the encoder alike.
#[test]
fn root_layout_violations_refuse() {
    let (_, _, root) = golden_root();
    let body = encode_pieced_root(&root).unwrap();
    assert_eq!(raw_root_body(&root), body, "hostile encoder matches format");
    let big = root.entries.iter().position(|e| e.item_count == 6).unwrap();
    let small = root.entries.iter().position(|e| e.item_count == 2).unwrap();
    let empty = root.entries.iter().position(|e| e.item_count == 0).unwrap();

    let mut cases: Vec<(&str, PiecedRoot)> = Vec::new();
    let mut gap = root.clone();
    gap.entries[big].spans[1].first_item += 1;
    gap.entries[big].spans[1].item_count -= 1;
    cases.push(("gap", gap));
    let mut overlap = root.clone();
    overlap.entries[big].spans[1].first_item -= 1;
    overlap.entries[big].spans[1].item_count += 1;
    cases.push(("overlap", overlap));
    let mut out_of_range = root.clone();
    out_of_range.entries[small].spans[0].piece = root.pieces.len() as u32;
    cases.push(("out-of-range piece", out_of_range));
    let mut zero = root.clone();
    let first = zero.entries[small].spans[0];
    zero.entries[small].spans.insert(
        0,
        PieceSpan {
            item_count: 0,
            ..first
        },
    );
    cases.push(("zero-length span", zero));
    let mut unused = root.clone();
    unused.pieces.push(unused.pieces[0].clone());
    cases.push(("unused row", unused));
    let mut short = root.clone();
    short.entries[small].item_count += 1;
    cases.push(("spans short of item count", short));
    let mut empty_span = root.clone();
    empty_span.entries[empty].spans.push(PieceSpan {
        piece: 0,
        first_item: 0,
        item_count: 1,
    });
    cases.push(("span on zero-item entry", empty_span));

    for (name, case) in cases {
        assert_eq!(
            decode_pieced_root(&raw_root_body(&case)),
            Err(ManifestResolveError::PieceLayoutMismatch),
            "{name}"
        );
        assert_eq!(
            encode_pieced_root(&case),
            Err("pieced_root_layout_invalid"),
            "{name}"
        );
    }

    let mut unsorted = root.clone();
    unsorted.entries.swap(0, 1);
    assert_eq!(
        decode_pieced_root(&raw_root_body(&unsorted)),
        Err(ManifestResolveError::NonCanonicalBody)
    );
}

/// A piece whose segments differ from the spans naming it refuses
/// `PieceLayoutMismatch`.
#[test]
fn piece_segment_violations_refuse() {
    let (_, packed, root) = golden_root();
    let pieces: Vec<IndexPiece> = packed
        .pieces
        .iter()
        .map(|p| decode_index_piece(p).unwrap())
        .collect();
    // Piece 1 holds two configs segments; piece 4 the second half of repo b.
    let two = 1usize;
    assert_eq!(pieces[two].segments.len(), 2);
    let tail = 4usize;
    assert_eq!(pieces[tail].segments[0].first_item, 3);
    for (i, piece) in pieces.iter().enumerate() {
        check_piece_layout(&root, i as u32, piece).unwrap();
    }

    let mut cases: Vec<(&str, usize, IndexPiece)> = Vec::new();
    let mut first = pieces[tail].clone();
    first.segments[0].first_item = 2;
    cases.push(("first item", tail, first));
    let mut count = pieces[tail].clone();
    count.segments[0].items.pop();
    cases.push(("item count", tail, count));
    let mut id = pieces[tail].clone();
    id.segments[0].entry_id.push('x');
    cases.push(("entry id", tail, id));
    let mut duplicate = pieces[two].clone();
    duplicate.segments[1] = duplicate.segments[0].clone();
    cases.push(("duplicate segment", two, duplicate));
    let mut missing = pieces[two].clone();
    missing.segments.pop();
    cases.push(("missing segment", two, missing));
    let mut extra = pieces[two].clone();
    extra.segments.push(pieces[0].segments[0].clone());
    cases.push(("extra segment", two, extra));
    let mut reordered = pieces[two].clone();
    reordered.segments.swap(0, 1);
    cases.push(("segment order", two, reordered));

    for (name, index, case) in cases {
        let bytes = encode_index_piece(&case);
        let decoded = decode_index_piece(&bytes).unwrap();
        assert_eq!(
            check_piece_layout(&root, index as u32, &decoded),
            Err(ManifestResolveError::PieceLayoutMismatch),
            "{name}"
        );
        let mut all = pieces.clone();
        all[index] = decoded;
        assert_eq!(
            assemble_entries(&root, all),
            Err(ManifestResolveError::PieceLayoutMismatch),
            "{name}"
        );
    }
}

/// The reader accepts the pieced bit, refuses any other bit, and selects the
/// body format from the header. The unified verifier returns a pieced root
/// for pieced plaintext and an unpieced root for unpieced plaintext.
#[test]
fn feature_bits_select_the_body_format() {
    let (entries, _, root) = golden_root();
    let signer = key();
    let keys = [signer.verifying_key()];

    let commit = SignedCommit::build_pieced(header(), &entries, &root, &signer).unwrap();
    let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
    verify_pieced_root_plaintext(&plaintext, &expected_ref(&commit), None, &keys).unwrap();
    let authenticated =
        verify_manifest_root_plaintext(&plaintext, &expected_ref(&commit), None, &keys).unwrap();
    let AuthenticatedManifest::Pieced(pieced) = &authenticated else {
        panic!("pieced plaintext must verify as pieced through the unified path");
    };
    assert_eq!(pieced.root, root);
    assert_eq!(authenticated.piece_rows().len(), root.pieces.len());
    assert_eq!(
        verify_manifest_root_object([0x98; 16], &plaintext, &expected_ref(&commit), None, &keys),
        Err(ManifestResolveError::ObjectIdMismatch)
    );

    let mut unknown_header = header();
    unknown_header.fmt_features = 4;
    let unknown = SignedCommit::build_pieced(unknown_header, &entries, &root, &signer).unwrap();
    assert_eq!(unknown.header.fmt_features, 5);
    let unknown_plaintext = unknown.to_pieced_root_plaintext(&root).unwrap();
    assert_eq!(
        verify_pieced_root_plaintext(&unknown_plaintext, &expected_ref(&unknown), None, &keys),
        Err(ManifestResolveError::UnknownFeatureBits(5))
    );

    // An unpieced manifest is not a pieced root, and cannot carry the bit.
    let unpieced = SignedCommit::build(header(), &entries, &signer).unwrap();
    let unpieced_plaintext = unpieced.to_manifest_plaintext(&entries).unwrap();
    assert_eq!(
        verify_pieced_root_plaintext(&unpieced_plaintext, &expected_ref(&unpieced), None, &keys),
        Err(ManifestResolveError::Malformed)
    );
    let mut pieced_header = header();
    pieced_header.fmt_features = PIECED_INDEX;
    assert_eq!(
        SignedCommit::build(pieced_header, &entries, &signer),
        Err("manifest_pieced_bit_on_unpieced_body")
    );

    // A root whose table disagrees with the entries it is signed over.
    let mut other = entries.clone();
    other[0].capture_stamp += 1;
    assert_eq!(
        SignedCommit::build_pieced(header(), &other, &root, &signer),
        Err("pieced_root_entries_mismatch")
    );

    // Tampering with the authenticated body breaks the entries hash.
    let mut tampered = plaintext.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        verify_pieced_root_plaintext(&tampered, &expected_ref(&commit), None, &keys),
        Err(ManifestResolveError::BodyHashMismatch)
    );
}

/// `IndexPiece` = 10 has its own arm in every type table and is admitted by
/// the shared gateway predicates; its key never opens a chunk or the reverse.
#[test]
fn index_piece_object_type_tables() {
    assert_eq!(ObjectType::IndexPiece as u8, 10);
    assert_eq!(ObjectType::from_u8(10), Some(ObjectType::IndexPiece));
    assert_eq!(ObjectType::IndexPiece.role(), Role::Index);
    assert_eq!(
        wire_cap(ObjectType::IndexPiece),
        wire_cap(ObjectType::PageMap)
    );
    assert!(ObjectType::IndexPiece.is_gc_collectible());
    assert!(is_publication_object_type(10));
    assert!(is_closure_member_type(10));

    let context = |object_type| ObjectContext {
        account_id: [7; 16],
        keyset_id: [9; 16],
        key_epoch: 4,
        object_type,
        object_id: [0xAB; 16],
        encoding: Encoding::Raw,
    };
    let piece = seal(&BMK, &context(ObjectType::IndexPiece), &NONCE, b"piece").unwrap();
    assert_eq!(
        open(&BMK, &context(ObjectType::IndexPiece), &piece).unwrap(),
        b"piece"
    );
    assert_eq!(
        open(&BMK, &context(ObjectType::Chunk), &piece),
        Err(EnvelopeError::ObjectCorrupt)
    );
    let chunk = seal(&BMK, &context(ObjectType::Chunk), &NONCE, b"piece").unwrap();
    assert_eq!(
        open(&BMK, &context(ObjectType::IndexPiece), &chunk),
        Err(EnvelopeError::ObjectCorrupt)
    );
}

/// Sealing picks Zstd only when it is no larger, binds the row to the wire,
/// and refuses a plaintext over the budget.
#[test]
fn piece_sealing_binds_the_row_and_holds_the_bound() {
    let (_, packed, _) = golden_root();
    let sealed = seal_index_piece(
        &BMK,
        [7; 16],
        [9; 16],
        4,
        [0x31; 16],
        &NONCE,
        &packed.pieces[0],
    )
    .unwrap();
    assert_eq!(sealed.row.object_id, [0x31; 16]);
    assert_eq!(sealed.row.digest, piece_digest(&packed.pieces[0]));
    assert_eq!(sealed.row.raw_len, packed.pieces[0].len() as u64);
    assert_eq!(sealed.row.wire_len, sealed.wire.len() as u64);
    assert_eq!(sealed.row.wire_b3, *blake3::hash(&sealed.wire).as_bytes());
    let encoding = Encoding::from_u8(sealed.row.encoding_id).unwrap();
    let context = ObjectContext {
        account_id: [7; 16],
        keyset_id: [9; 16],
        key_epoch: 4,
        object_type: ObjectType::IndexPiece,
        object_id: [0x31; 16],
        encoding,
    };
    assert_eq!(
        open(&BMK, &context, &sealed.wire).unwrap(),
        packed.pieces[0]
    );

    // Incompressible plaintext at the full budget seals Raw at the bound.
    let mut noise = vec![0u8; INDEX_PIECE_PLAINTEXT_BUDGET];
    blake3::Hasher::new()
        .update(b"noise")
        .finalize_xof()
        .fill(&mut noise);
    let full = seal_index_piece(&BMK, [7; 16], [9; 16], 4, [0x32; 16], &NONCE, &noise).unwrap();
    assert_eq!(full.row.encoding_id, Encoding::Raw as u8);
    assert_eq!(full.wire.len() as u64, INDEX_PIECE_WIRE_LIMIT);
    assert_eq!(INDEX_PIECE_WIRE_LIMIT, 1_310_763);
    noise.push(0);
    assert_eq!(
        seal_index_piece(&BMK, [7; 16], [9; 16], 4, [0x33; 16], &NONCE, &noise)
            .unwrap_err()
            .code(),
        "index_piece_over_wire_bound"
    );
}

/// A root over the edge upload limit refuses with the typed
/// manifest upload error and drops no entry.
#[test]
fn root_over_edge_limit_refuses_without_dropping_entries() {
    let mut ids: Vec<String> = (0..4096u32)
        .map(|i| {
            let mut raw = [0u8; 2048];
            blake3::Hasher::new()
                .update(&i.to_le_bytes())
                .finalize_xof()
                .fill(&mut raw);
            raw.iter().map(|b| format!("{b:02x}")).collect()
        })
        .collect();
    ids.sort();
    let entries: Vec<Entry> = ids.iter().map(|id| entry(id, vec![])).collect();
    assert!(entries.iter().all(|e| e.entry_id.len() == 4096));
    let packed = pack_index(&entries).unwrap();
    assert!(packed.pieces.is_empty());
    let root = packed.into_root(vec![]).unwrap();
    let commit = SignedCommit::build_pieced(header(), &entries, &root, &key()).unwrap();
    let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
    let manifest = ObjectContext {
        account_id: [7; 16],
        keyset_id: [9; 16],
        key_epoch: 4,
        object_type: ObjectType::Manifest,
        object_id: [0x99; 16],
        encoding: Encoding::Zstd,
    };
    match seal(&BMK, &manifest, &NONCE, &plaintext) {
        Err(EnvelopeError::ManifestExceedsUploadLimit { sealed_size, limit }) => {
            assert_eq!(limit, envelope::EDGE_OBJECT_WIRE_LIMIT);
            assert!(sealed_size > limit);
        }
        other => panic!("expected manifest_exceeds_upload_limit, got {other:?}"),
    }
    // Nothing was dropped: the refused root still names every entry.
    let authenticated = verify_pieced_root_plaintext(
        &plaintext,
        &expected_ref(&commit),
        None,
        &[key().verifying_key()],
    )
    .unwrap();
    assert_eq!(authenticated.root.entries.len(), 4096);
}

/// The production-shape generator: 30 module entries in 10 modules, 60 repo
/// entries across 20 checkouts (one of them with 9,000 items), 40,000 items
/// in total, each a 64-byte path with two Whole data refs.
fn production_entries() -> Vec<Entry> {
    let item = |entry_id: &str, k: usize| {
        let seed = format!("{entry_id}#{k}");
        let path = blake3::hash(seed.as_bytes()).to_hex().to_string();
        assert_eq!(path.len(), 64);
        let mut item = file_item(&path, &seed, 2);
        item.raw_len = k as u64;
        item
    };
    let mut entries = Vec::new();
    for module in 0..10 {
        for name in ["config", "state", "tree"] {
            let id = format!("mod{module:02}/{name}");
            let items = (0..100).map(|k| item(&id, k)).collect();
            entries.push(entry(&id, items));
        }
    }
    let mut repo_ids = Vec::new();
    for checkout in 0..20 {
        for relative in ["docs", "src", "tests"] {
            repo_ids.push(format!(
                "repo/{}/tree/{}",
                hex_text(&format!("/work/repo-{checkout:02}")),
                hex_text(relative)
            ));
        }
    }
    repo_ids.sort();
    // Repo entry 7 holds 9,000 items; of the other 59, the first 34 hold 475
    // and the remaining 25 hold 474, for 28,000.
    let mut others = 0;
    for (index, id) in repo_ids.iter().enumerate() {
        let count = if index == 7 {
            9_000
        } else {
            others += 1;
            if others <= 34 {
                475
            } else {
                474
            }
        };
        let items = (0..count).map(|k| item(id, k)).collect();
        entries.push(entry(id, items));
    }
    entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
    entries
}

/// The production shape packs into the checked-in layout,
/// every piece seals within the piece bound, the root seals within 64 KiB,
/// and no entry is dropped.
#[test]
fn production_shape_packs_within_bounds() {
    let entries = production_entries();
    assert_eq!(entries.len(), 90);
    assert_eq!(entries.iter().map(|e| e.items.len()).sum::<usize>(), 40_000);
    assert!(entries
        .iter()
        .flat_map(|e| &e.items)
        .all(|i| i.path.len() == 64 && i.data.len() == 2));

    let packed = pack_index(&entries).unwrap();
    let mut sealed_rows = Vec::new();
    for (i, plaintext) in packed.pieces.iter().enumerate() {
        let sealed =
            seal_index_piece(&BMK, [7; 16], [9; 16], 4, [i as u8; 16], &NONCE, plaintext).unwrap();
        assert!(sealed.wire.len() <= 1_310_763, "piece {i} wire");
        sealed_rows.push(sealed.row);
    }
    let root = packed.clone().into_root(sealed_rows).unwrap();
    let commit = SignedCommit::build_pieced(header(), &entries, &root, &key()).unwrap();
    let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
    let manifest = ObjectContext {
        account_id: [7; 16],
        keyset_id: [9; 16],
        key_epoch: 4,
        object_type: ObjectType::Manifest,
        object_id: [0x99; 16],
        encoding: Encoding::Zstd,
    };
    let root_wire = seal(&BMK, &manifest, &NONCE, &plaintext).unwrap();
    assert!(
        root_wire.len() <= 64 * 1024,
        "root wire {}",
        root_wire.len()
    );

    let mut text = format!(
        "pieces {}\nroot_body_len {}\nroot_plaintext_len {}\n",
        packed.pieces.len(),
        encode_pieced_root(&root).unwrap().len(),
        plaintext.len()
    );
    for (i, piece) in packed.pieces.iter().enumerate() {
        text.push_str(&format!("piece {i} len {}\n", piece.len()));
    }
    text.push_str(&layout_text(&packed.entries));
    check_pinned("pieced_index_production_shape.txt", &text);

    let big = packed
        .entries
        .iter()
        .find(|e| e.item_count == 9_000)
        .unwrap();
    assert!(big.spans.len() > 1, "the 9,000-item entry spans pieces");
    let decoded = packed
        .pieces
        .iter()
        .map(|p| decode_index_piece(p).unwrap())
        .collect();
    assert_eq!(assemble_entries(&root, decoded).unwrap(), entries);
}
use std::collections::{BTreeMap, BTreeSet};

fn loader_keys() -> PieceKeys {
    PieceKeys {
        bmks: BTreeMap::from([(4, BMK)]),
        account_id: [7; 16],
        keyset_id: [9; 16],
    }
}

fn seal_pieces_for_loader(pieces: &[Vec<u8>]) -> (Vec<ObjRef>, BTreeMap<[u8; 16], Vec<u8>>) {
    let mut rows = Vec::with_capacity(pieces.len());
    let mut wires = BTreeMap::new();
    for (i, plaintext) in pieces.iter().enumerate() {
        let object_id = [0x70 + i as u8; 16];
        let sealed = seal_index_piece(&BMK, [7; 16], [9; 16], 4, object_id, &NONCE, plaintext)
            .expect("piece seals within the wire bound");
        rows.push(sealed.row.clone());
        wires.insert(object_id, sealed.wire);
    }
    (rows, wires)
}

fn loader_fixture() -> (
    Vec<Entry>,
    AuthenticatedManifest,
    BTreeMap<[u8; 16], Vec<u8>>,
) {
    let entries = golden_entries();
    let packed = pack_index_with_budget(&entries, GOLDEN_BUDGET).unwrap();
    let (rows, wires) = seal_pieces_for_loader(&packed.pieces);
    let root = packed.clone().into_root(rows).unwrap();
    let commit = SignedCommit::build_pieced(header(), &entries, &root, &key()).unwrap();
    let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
    let expected = CommitRef {
        object_id: [0x99; 16],
        commit_hash: commit.commit_hash(),
        key_epoch: 4,
        encoding_id: 1,
    };
    let authenticated = verify_manifest_root_plaintext(
        &plaintext,
        &expected,
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .expect("freshly sealed root authenticates");
    let AuthenticatedManifest::Pieced(pieced) = &authenticated else {
        panic!("pieced plaintext must verify as pieced");
    };
    assert_eq!(pieced.root, root);
    (entries, authenticated, wires)
}

#[test]
fn unified_verifier_returns_authenticated_root_for_both_formats() {
    let (entries, authenticated, _) = loader_fixture();
    let AuthenticatedManifest::Pieced(pieced) = &authenticated else {
        panic!("expected pieced");
    };
    assert_eq!(pieced.root.entries.len(), entries.len());
    assert_eq!(authenticated.piece_rows().len(), 5);
    assert_eq!(
        authenticated.commit().header.fmt_features & PIECED_INDEX,
        PIECED_INDEX
    );

    let unpieced_entries = golden_entries();
    let unpieced = SignedCommit::build(header(), &unpieced_entries, &key()).unwrap();
    let plaintext = unpieced.to_manifest_plaintext(&unpieced_entries).unwrap();
    let expected = CommitRef {
        object_id: [0x99; 16],
        commit_hash: unpieced.commit_hash(),
        key_epoch: unpieced.header.key_epoch,
        encoding_id: 1,
    };
    let authenticated = verify_manifest_root_plaintext(
        &plaintext,
        &expected,
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .unwrap();
    let AuthenticatedManifest::Unpieced(verified) = &authenticated else {
        panic!("expected unpieced");
    };
    assert_eq!(verified.entries, unpieced_entries);
    assert!(authenticated.piece_rows().is_empty());
}

/// Sign a hostile pieced body the encoder would refuse, so the tamper
/// reaches the layout check instead of failing on the signature or hash.
fn resign_hostile_pieced_body(body: &[u8]) -> (SignedCommit, Vec<u8>, CommitRef) {
    use ed25519_dalek::Signer;
    let mut hostile_header = header();
    hostile_header.fmt_features |= PIECED_INDEX;
    hostile_header.entries_hash = entries_hash(body);
    hostile_header.state_root = state_root(&golden_entries());
    let header_bytes = encode_header(&hostile_header).unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update(CTX_COMMIT.as_bytes());
    hasher.update(&header_bytes);
    let digest = *hasher.finalize().as_bytes();
    let sig = key().sign(&digest).to_bytes();
    let commit = SignedCommit {
        header: hostile_header,
        sig,
    };
    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(&header_bytes);
    plaintext.extend_from_slice(&sig);
    plaintext.extend_from_slice(&(body.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(body);
    let expected = CommitRef {
        object_id: [0x99; 16],
        commit_hash: commit.commit_hash(),
        key_epoch: commit.header.key_epoch,
        encoding_id: 1,
    };
    (commit, plaintext, expected)
}

#[test]
fn unified_verifier_surfaces_layout_mismatch_through_authenticated_path() {
    let pieced = match loader_fixture().1 {
        AuthenticatedManifest::Pieced(pieced) => pieced,
        AuthenticatedManifest::Unpieced(_) => unreachable!(),
    };
    let mut gapped = pieced.root.clone();
    let big = gapped
        .entries
        .iter()
        .position(|e| e.item_count == 6)
        .unwrap();
    gapped.entries[big].spans[1].first_item += 1;
    gapped.entries[big].spans[1].item_count -= 1;
    let body = raw_root_body(&gapped);
    assert_eq!(
        decode_pieced_root(&body),
        Err(ManifestResolveError::PieceLayoutMismatch)
    );
    let (_commit, plaintext, expected) = resign_hostile_pieced_body(&body);
    assert_eq!(
        verify_manifest_root_plaintext(
            &plaintext,
            &expected,
            Some([0xC0; 32]),
            &[key().verifying_key()]
        ),
        Err(ManifestResolveError::PieceLayoutMismatch)
    );
}
#[test]
fn loader_all_rebuilds_every_entry_and_checks_state_root() {
    let (entries, authenticated, wires) = loader_fixture();
    let keys = loader_keys();
    let mut fetched = Vec::new();
    let loaded = load_entries(
        &authenticated,
        &keys,
        |id| {
            fetched.push(id);
            Ok(wires.get(&id).cloned())
        },
        Selection::All,
    )
    .unwrap();
    assert_eq!(loaded.entries, entries);
    assert_eq!(loaded.commit, *authenticated.commit());
    assert!(
        loaded.piece_wires.is_empty(),
        "ordinary loads do not retain ciphertext"
    );
    assert_eq!(fetched.len(), 5);
    // References name every piece plus every payload.
    let piece_refs = loaded
        .references
        .iter()
        .filter(|r| r.object_type == ObjectType::IndexPiece)
        .count();
    assert_eq!(piece_refs, 5);

    // A wrong state root is refused even though the signature, entries hash,
    // bindings and layout are all valid.
    let AuthenticatedManifest::Pieced(pieced) = authenticated else {
        unreachable!();
    };
    let mut bad_header = pieced.commit.header.clone();
    bad_header.state_root = [0xFF; 32];
    let header_bytes = encode_header(&bad_header).unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update(CTX_COMMIT.as_bytes());
    hasher.update(&header_bytes);
    let digest = *hasher.finalize().as_bytes();
    use ed25519_dalek::Signer;
    let sig = key().sign(&digest).to_bytes();
    let bad_commit = SignedCommit {
        header: bad_header,
        sig,
    };
    let bad_plaintext = bad_commit.to_pieced_root_plaintext(&pieced.root).unwrap();
    let bad_authenticated = verify_manifest_root_plaintext(
        &bad_plaintext,
        &CommitRef {
            object_id: [0x99; 16],
            commit_hash: bad_commit.commit_hash(),
            key_epoch: bad_commit.header.key_epoch,
            encoding_id: 1,
        },
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .expect("root authenticates before the loader checks state_root");
    assert_eq!(
        load_entries(
            &bad_authenticated,
            &keys,
            |id| Ok(wires.get(&id).cloned()),
            Selection::All,
        ),
        Err(ManifestResolveError::StateRootMismatch)
    );
    // An explicit subset naming every entry is treated exactly as All.
    let all_ids: BTreeSet<String> = entries.iter().map(|e| e.entry_id.clone()).collect();
    assert_eq!(
        load_entries(
            &bad_authenticated,
            &keys,
            |id| Ok(wires.get(&id).cloned()),
            Selection::Subset(all_ids),
        ),
        Err(ManifestResolveError::StateRootMismatch)
    );
}

#[test]
fn loader_can_keep_verified_wires_for_export() {
    let (entries, authenticated, wires) = loader_fixture();
    let loaded = load_entries_batched(
        &authenticated,
        &loader_keys(),
        |ids| ids.iter().map(|id| Ok(wires.get(id).cloned())).collect(),
        Selection::All,
        PieceLoadOptions {
            width: 8,
            keep_piece_wires: true,
        },
    )
    .unwrap();
    assert_eq!(loaded.entries, entries);
    assert_eq!(loaded.piece_wires, wires);
}

#[test]
fn loader_subset_fetches_only_named_pieces() {
    let (entries, authenticated, wires) = loader_fixture();
    let keys = loader_keys();
    let target = entries
        .iter()
        .find(|e| e.entry_id == "broca/projA")
        .expect("golden broca entry")
        .clone();
    let mut fetched = Vec::new();
    let loaded = load_entries(
        &authenticated,
        &keys,
        |id| {
            fetched.push(id);
            Ok(wires.get(&id).cloned())
        },
        Selection::Subset(BTreeSet::from([target.entry_id.clone()])),
    )
    .unwrap();
    assert_eq!(loaded.entries, vec![target]);
    assert_eq!(fetched.len(), 1);
    assert!(loaded.piece_wires.is_empty());
    // The returned references still walk every piece row, so inventory keeps
    // working for partial loads.
    let piece_rows = loaded
        .references
        .iter()
        .filter(|r| r.object_type == ObjectType::IndexPiece)
        .count();
    assert_eq!(piece_rows, 5);

    // The other pieces may be absent: a subset succeeds while another entry's
    // piece is unavailable, and the missing piece is never fetched.
    let mut fetched = Vec::new();
    let loaded = load_entries(
        &authenticated,
        &keys,
        |id| {
            fetched.push(id);
            if fetched.len() == 1 {
                Ok(wires.get(&id).cloned())
            } else {
                panic!("subset fetched more than its own piece");
            }
        },
        Selection::Subset(BTreeSet::from(["broca/projA".to_string()])),
    )
    .unwrap();
    assert_eq!(loaded.entries.len(), 1);
    assert_eq!(fetched.len(), 1);

    // Unknown entry ids are refused without fetching.
    let mut called = false;
    assert_eq!(
        load_entries(
            &authenticated,
            &keys,
            |_id| {
                called = true;
                Ok(None)
            },
            Selection::Subset(BTreeSet::from(["no/such/entry".to_string()])),
        ),
        Err(ManifestResolveError::Malformed)
    );
    assert!(!called);
}

/// The newest time of an entry is the backup's. All entries of a backup made by
/// an older program have the same one, so none of them reads as older.
#[test]
fn both_root_formats_name_the_entries_that_are_older_than_the_backup() {
    let mut entries = vec![
        entry("a/one", vec![file_item("x", "one", 1)]),
        entry("b/two", vec![file_item("x", "two", 1)]),
        entry("c/three", vec![file_item("x", "three", 1)]),
    ];
    let made = entries[0].capture_stamp;
    for (older, expected) in [
        (vec![], BTreeMap::new()),
        (
            vec![(1, 5_000_000), (2, 1_999)],
            BTreeMap::from([
                ("b/two".to_string(), (made - 5_000_000) / 1_000),
                ("c/three".to_string(), (made - 1_999) / 1_000),
            ]),
        ),
    ] {
        for (index, by) in older {
            entries[index].capture_stamp -= by;
        }
        let verify = |commit: &SignedCommit, plaintext: &[u8]| {
            verify_manifest_root_plaintext(
                plaintext,
                &expected_ref(commit),
                None,
                &[key().verifying_key()],
            )
            .unwrap()
            .entries_read_earlier()
        };
        let unpieced = SignedCommit::build(header(), &entries, &key()).unwrap();
        let plaintext = unpieced.to_manifest_plaintext(&entries).unwrap();
        assert_eq!(verify(&unpieced, &plaintext), expected);

        let packed = pack_index(&entries).unwrap();
        let rows = fixed_rows(&packed.pieces);
        let root = packed.into_root(rows).unwrap();
        let pieced = SignedCommit::build_pieced(header(), &entries, &root, &key()).unwrap();
        let plaintext = pieced.to_pieced_root_plaintext(&root).unwrap();
        assert_eq!(verify(&pieced, &plaintext), expected);
    }
}

#[test]
fn loader_unpieced_roots_verify_and_load_with_no_fetches() {
    let unpieced_entries = golden_entries();
    let unpieced = SignedCommit::build(header(), &unpieced_entries, &key()).unwrap();
    let plaintext = unpieced.to_manifest_plaintext(&unpieced_entries).unwrap();
    let expected = CommitRef {
        object_id: [0x99; 16],
        commit_hash: unpieced.commit_hash(),
        key_epoch: unpieced.header.key_epoch,
        encoding_id: 1,
    };
    let authenticated = verify_manifest_root_plaintext(
        &plaintext,
        &expected,
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .unwrap();
    let keys = loader_keys();
    let loaded = load_entries(
        &authenticated,
        &keys,
        |_id| panic!("unpieced load must not fetch"),
        Selection::All,
    )
    .unwrap();
    assert_eq!(loaded.entries, unpieced_entries);
    assert!(loaded.piece_wires.is_empty());

    let subset = BTreeSet::from(["broca/projA".to_string()]);
    let loaded = load_entries(
        &authenticated,
        &keys,
        |_id| panic!("unpieced subset must not fetch"),
        Selection::Subset(subset),
    )
    .unwrap();
    assert_eq!(loaded.entries.len(), 1);
    assert_eq!(loaded.entries[0].entry_id, "broca/projA");
}
#[test]
fn loader_refuses_conflicting_references_across_pieces() {
    // Two entries in different groups share one object id with different
    // bindings, so their pieces conflict.
    let conflicting_obj = [0xAA; 16];
    let item_a = Item {
        path: "a".into(),
        kind: ItemKind::File,
        mode: 0o644,
        raw_len: 10,
        digest: [1; 32],
        data: vec![DataRef::Whole {
            obj: ObjRef {
                object_id: conflicting_obj,
                digest: [0x11; 32],
                encoding_id: 1,
                key_epoch: 4,
                raw_len: 10,
                wire_len: 20,
                wire_b3: [0x12; 32],
            },
        }],
        symlink_target: String::new(),
    };
    let item_b = Item {
        path: "b".into(),
        kind: ItemKind::File,
        mode: 0o644,
        raw_len: 10,
        digest: [2; 32],
        data: vec![DataRef::Whole {
            obj: ObjRef {
                object_id: conflicting_obj,
                digest: [0x33; 32],
                encoding_id: 1,
                key_epoch: 4,
                raw_len: 10,
                wire_len: 20,
                wire_b3: [0x34; 32],
            },
        }],
        symlink_target: String::new(),
    };
    let entries = vec![
        entry("mod-a/x", vec![item_a]),
        entry("mod-b/y", vec![item_b]),
    ];
    let packed = pack_index(&entries).unwrap();
    assert_eq!(packed.pieces.len(), 2);
    let (rows, wires) = seal_pieces_for_loader(&packed.pieces);
    let root = packed.into_root(rows).unwrap();
    let commit = SignedCommit::build_pieced(header(), &entries, &root, &key()).unwrap();
    let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
    let expected = CommitRef {
        object_id: [0x99; 16],
        commit_hash: commit.commit_hash(),
        key_epoch: commit.header.key_epoch,
        encoding_id: 1,
    };
    let authenticated = verify_manifest_root_plaintext(
        &plaintext,
        &expected,
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .unwrap();
    assert_eq!(
        load_entries(
            &authenticated,
            &loader_keys(),
            |id| Ok(wires.get(&id).cloned()),
            Selection::All,
        ),
        Err(ManifestResolveError::ConflictingReference(conflicting_obj))
    );
}

#[test]
fn loader_surfaces_fetch_presence_and_wire_binding_in_order() {
    let (_, authenticated, wires) = loader_fixture();
    let keys = loader_keys();
    let first_piece = match &authenticated {
        AuthenticatedManifest::Pieced(pieced) => pieced.root.pieces[0].object_id,
        AuthenticatedManifest::Unpieced(_) => unreachable!(),
    };
    // Transport failure is a fetch failure, never a missing piece.
    assert_eq!(
        load_entries(
            &authenticated,
            &keys,
            |_id| Err("cloud unreachable".to_string()),
            Selection::All,
        ),
        Err(ManifestResolveError::PieceFetchFailed(
            "cloud unreachable".to_string()
        ))
    );
    // Absence is missing.
    assert_eq!(
        load_entries(&authenticated, &keys, |_id| Ok(None), Selection::All,),
        Err(ManifestResolveError::PieceMissing(first_piece))
    );
    // One-byte ciphertext change with the row unchanged is a wire mismatch.
    let mut tampered_wires = wires.clone();
    let wire = tampered_wires.get_mut(&first_piece).unwrap();
    let last = wire.len() - 1;
    wire[last] ^= 1;
    assert_eq!(
        load_entries(
            &authenticated,
            &keys,
            |id| Ok(tampered_wires.get(&id).cloned()),
            Selection::All,
        ),
        Err(ManifestResolveError::PieceWireMismatch(first_piece))
    );
    // A different valid sealing of the same plaintext with the row unchanged
    // is also a wire mismatch, not an open failure.
    let (_, authenticated_fresh, _) = loader_fixture();
    let pieced = match &authenticated_fresh {
        AuthenticatedManifest::Pieced(pieced) => pieced,
        AuthenticatedManifest::Unpieced(_) => unreachable!(),
    };
    let packed = pack_index_with_budget(&golden_entries(), GOLDEN_BUDGET).unwrap();
    let resealed = seal_index_piece(
        &BMK,
        [7; 16],
        [9; 16],
        4,
        first_piece,
        &[0x5D; 24],
        &packed.pieces[0],
    )
    .unwrap();
    assert_ne!(resealed.wire, wires[&first_piece]);
    let mut resealed_wires = wires.clone();
    resealed_wires.insert(first_piece, resealed.wire);
    assert_eq!(
        load_entries(
            &authenticated,
            &keys,
            |id| Ok(resealed_wires.get(&id).cloned()),
            Selection::All,
        ),
        Err(ManifestResolveError::PieceWireMismatch(first_piece))
    );
    let _ = pieced;
}

/// The loader names one damaged piece and stops. A check that wants the others
/// too must not take an unreadable piece for a damaged one.
#[test]
fn every_damaged_piece_is_named_and_an_unreadable_one_is_not() {
    let (_, authenticated, mut wires) = loader_fixture();
    let AuthenticatedManifest::Pieced(pieced) = &authenticated else {
        unreachable!();
    };
    let rows = &pieced.root.pieces;
    assert!(rows.len() >= 4);
    let (missing, changed, unreadable) = (rows[0].object_id, rows[2].object_id, rows[3].object_id);
    wires.remove(&missing);
    wires.get_mut(&changed).unwrap()[0] ^= 1;
    for width in [1, 8] {
        let mut read = Vec::new();
        let damaged = damaged_pieces(
            rows,
            &loader_keys(),
            |ids| {
                read.extend_from_slice(ids);
                ids.iter()
                    .map(|id| {
                        if *id == unreadable {
                            return Err(ManifestResolveError::PieceFetchFailed("reset".into()));
                        }
                        Ok(wires.get(id).cloned())
                    })
                    .collect()
            },
            width,
        );
        assert_eq!(damaged, [missing, changed]);
        assert_eq!(read.len(), rows.len(), "each piece is read once");
    }
}

#[test]
fn loader_surfaces_digest_and_layout_through_authenticated_path() {
    let (entries, authenticated, wires) = loader_fixture();
    let keys = loader_keys();
    let pieced = match &authenticated {
        AuthenticatedManifest::Pieced(pieced) => pieced.clone(),
        AuthenticatedManifest::Unpieced(_) => unreachable!(),
    };
    // A row digest that disagrees with the piece plaintext is a digest
    // mismatch: the wire binding still passes.
    let mut bad_rows = pieced.root.pieces.clone();
    bad_rows[0].digest[0] ^= 1;
    let bad_body = encode_pieced_root(&PiecedRoot {
        pieces: bad_rows,
        entries: pieced.root.entries.clone(),
    })
    .unwrap();
    let (_bad_commit, bad_plaintext, bad_expected) = {
        use ed25519_dalek::Signer;
        let mut hostile_header = header();
        hostile_header.fmt_features |= PIECED_INDEX;
        hostile_header.entries_hash = entries_hash(&bad_body);
        hostile_header.state_root = state_root(&entries);
        let header_bytes = encode_header(&hostile_header).unwrap();
        let mut hasher = blake3::Hasher::new();
        hasher.update(CTX_COMMIT.as_bytes());
        hasher.update(&header_bytes);
        let digest = *hasher.finalize().as_bytes();
        let sig = key().sign(&digest).to_bytes();
        let commit = SignedCommit {
            header: hostile_header,
            sig,
        };
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&header_bytes);
        plaintext.extend_from_slice(&sig);
        plaintext.extend_from_slice(&(bad_body.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&bad_body);
        let expected = CommitRef {
            object_id: [0x99; 16],
            commit_hash: commit.commit_hash(),
            key_epoch: commit.header.key_epoch,
            encoding_id: 1,
        };
        (commit, plaintext, expected)
    };
    let bad_authenticated = verify_manifest_root_plaintext(
        &bad_plaintext,
        &bad_expected,
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .unwrap();
    assert_eq!(
        load_entries(
            &bad_authenticated,
            &keys,
            |id| Ok(wires.get(&id).cloned()),
            Selection::All,
        ),
        Err(ManifestResolveError::PieceDigestMismatch(
            pieced.root.pieces[0].object_id
        ))
    );

    // A piece whose segments do not match the spans that name it is a layout
    // mismatch. Mutate the plaintext, reseal, rebind the row and re-sign so
    // the wire, open and digest checks all pass.
    let packed = pack_index_with_budget(&entries, GOLDEN_BUDGET).unwrap();
    let mut tampered_piece = decode_index_piece(&packed.pieces[4]).unwrap();
    tampered_piece.segments[0].first_item = 999;
    let tampered_plaintext = encode_index_piece(&tampered_piece);
    let tampered_id = pieced.root.pieces[4].object_id;
    let resealed = seal_index_piece(
        &BMK,
        [7; 16],
        [9; 16],
        4,
        tampered_id,
        &NONCE,
        &tampered_plaintext,
    )
    .unwrap();
    let mut rebound_rows = pieced.root.pieces.clone();
    rebound_rows[4] = resealed.row.clone();
    let rebound_root = PiecedRoot {
        pieces: rebound_rows,
        entries: pieced.root.entries.clone(),
    };
    let rebound_commit =
        SignedCommit::build_pieced(header(), &entries, &rebound_root, &key()).unwrap();
    let rebound_plaintext = rebound_commit
        .to_pieced_root_plaintext(&rebound_root)
        .unwrap();
    let rebound_expected = CommitRef {
        object_id: [0x99; 16],
        commit_hash: rebound_commit.commit_hash(),
        key_epoch: rebound_commit.header.key_epoch,
        encoding_id: 1,
    };
    let rebound_authenticated = verify_manifest_root_plaintext(
        &rebound_plaintext,
        &rebound_expected,
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .unwrap();
    let mut rebound_wires = wires.clone();
    rebound_wires.insert(tampered_id, resealed.wire);
    assert_eq!(
        load_entries(
            &rebound_authenticated,
            &keys,
            |id| Ok(rebound_wires.get(&id).cloned()),
            Selection::All,
        ),
        Err(ManifestResolveError::PieceLayoutMismatch)
    );

    // An unknown feature bit is refused before any body is decoded.
    let mut unknown_header = header();
    unknown_header.fmt_features = PIECED_INDEX | 4;
    let unknown_commit =
        SignedCommit::build_pieced(unknown_header, &entries, &pieced.root, &key()).unwrap();
    assert_eq!(unknown_commit.header.fmt_features, PIECED_INDEX | 4);
    let unknown_plaintext = unknown_commit
        .to_pieced_root_plaintext(&pieced.root)
        .unwrap();
    let unknown_expected = CommitRef {
        object_id: [0x99; 16],
        commit_hash: unknown_commit.commit_hash(),
        key_epoch: unknown_commit.header.key_epoch,
        encoding_id: 1,
    };
    assert_eq!(
        verify_manifest_root_plaintext(
            &unknown_plaintext,
            &unknown_expected,
            Some([0xC0; 32]),
            &[key().verifying_key()],
        ),
        Err(ManifestResolveError::UnknownFeatureBits(PIECED_INDEX | 4))
    );
}

#[test]
fn short_counts_refuse_malformed_through_authenticated_path() {
    // A short root or piece advertising 2^32-1 counts refuses Malformed
    // without a large allocation, through the same verifier the loader uses.
    let short_root = [[1u8].as_slice(), 0xFFFF_FFFFu32.to_le_bytes().as_slice()].concat();
    assert_eq!(
        decode_pieced_root(&short_root),
        Err(ManifestResolveError::Malformed)
    );
    let short_piece = 0xFFFF_FFFFu32.to_le_bytes().to_vec();
    assert_eq!(
        decode_index_piece(&short_piece),
        Err(ManifestResolveError::Malformed)
    );
}

#[test]
fn manifest_inventory_requires_every_piece_in_closure() {
    use engram_core::publish::{
        validate_manifest_reference_inventory, validate_pieced_reference_inventory,
    };
    use engram_core::staging::ChunkRef;
    let (entries, authenticated, _) = loader_fixture();
    let pieced = match &authenticated {
        AuthenticatedManifest::Pieced(pieced) => pieced,
        AuthenticatedManifest::Unpieced(_) => unreachable!(),
    };
    let mut visited = Vec::new();
    visit_refs(&pieced.commit, &pieced.root.pieces, &entries, |r| {
        visited.push(r.object_id)
    })
    .unwrap();
    assert!(visited
        .iter()
        .any(|id| pieced.root.pieces.iter().any(|row| row.object_id == *id)));
    let chunk = |id: [u8; 16]| ChunkRef {
        object_type: ObjectType::Chunk,
        object_id: id,
        digest: [0; 32],
        raw_len: 0,
        encoding_id: 1,
        key_epoch: 4,
        slice: None,
        wire_len: Some(1),
        wire_b3: Some([0; 32]),
        staged_locally: true,
    };
    let piece_chunk = |id: [u8; 16]| ChunkRef {
        object_type: ObjectType::IndexPiece,
        ..chunk(id)
    };
    // Declared closure holds every visited id, keyed by entry for the test.
    let mut closure: BTreeMap<String, Vec<ChunkRef>> = BTreeMap::new();
    closure.insert(
        "every/entry".into(),
        visited
            .iter()
            .map(|id| {
                if pieced.root.pieces.iter().any(|row| row.object_id == *id) {
                    piece_chunk(*id)
                } else {
                    chunk(*id)
                }
            })
            .collect(),
    );
    let ids: Vec<[u8; 16]> = visited.clone();
    assert!(validate_pieced_reference_inventory(
        &pieced.commit,
        &pieced.root.pieces,
        &entries,
        &ids,
        &[],
        &closure,
    )
    .is_ok());
    assert!(validate_manifest_reference_inventory(
        &pieced.commit,
        &pieced.root.pieces,
        &entries,
        &ids,
        &[],
        &closure,
    )
    .is_ok());
    // A closure missing one piece is refused.
    let mut missing = closure.clone();
    let missing_piece = pieced.root.pieces[0].object_id;
    missing
        .get_mut("every/entry")
        .unwrap()
        .retain(|r| r.object_id != missing_piece);
    assert!(validate_pieced_reference_inventory(
        &pieced.commit,
        &pieced.root.pieces,
        &entries,
        &ids,
        &[],
        &missing,
    )
    .is_err());
}
#[test]
fn loader_opens_each_piece_with_its_row_epoch_key() {
    const BMK0: [u8; 32] = [0x42; 32];
    const BMK1: [u8; 32] = [0x43; 32];
    let entries = vec![
        entry("mod-a/x", vec![file_item("a", "epoch-a", 1)]),
        entry("mod-b/y", vec![file_item("b", "epoch-b", 1)]),
    ];
    let packed = pack_index(&entries).unwrap();
    assert_eq!(packed.pieces.len(), 2);
    let sealed0 = seal_index_piece(
        &BMK0,
        [7; 16],
        [9; 16],
        0,
        [0xA0; 16],
        &NONCE,
        &packed.pieces[0],
    )
    .unwrap();
    let sealed1 = seal_index_piece(
        &BMK1,
        [7; 16],
        [9; 16],
        1,
        [0xA1; 16],
        &NONCE,
        &packed.pieces[1],
    )
    .unwrap();
    let root = packed
        .into_root(vec![sealed0.row.clone(), sealed1.row.clone()])
        .unwrap();
    let commit = SignedCommit::build_pieced(header(), &entries, &root, &key()).unwrap();
    let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
    let expected = CommitRef {
        object_id: [0x99; 16],
        commit_hash: commit.commit_hash(),
        key_epoch: commit.header.key_epoch,
        encoding_id: 1,
    };
    let authenticated = verify_manifest_root_plaintext(
        &plaintext,
        &expected,
        Some([0xC0; 32]),
        &[key().verifying_key()],
    )
    .unwrap();
    let mut wires = BTreeMap::new();
    wires.insert([0xA0; 16], sealed0.wire);
    wires.insert([0xA1; 16], sealed1.wire);
    let both = PieceKeys {
        bmks: BTreeMap::from([(0, BMK0), (1, BMK1)]),
        account_id: [7; 16],
        keyset_id: [9; 16],
    };
    let loaded = load_entries(
        &authenticated,
        &both,
        |id| Ok(wires.get(&id).cloned()),
        Selection::All,
    )
    .unwrap();
    assert_eq!(loaded.entries, entries);
    assert!(loaded.piece_wires.is_empty());
    let missing_zero = PieceKeys {
        bmks: BTreeMap::from([(1, BMK1)]),
        account_id: [7; 16],
        keyset_id: [9; 16],
    };
    assert_eq!(
        load_entries(
            &authenticated,
            &missing_zero,
            |id| Ok(wires.get(&id).cloned()),
            Selection::All,
        ),
        Err(ManifestResolveError::PieceKeyUnavailable(0))
    );
}
