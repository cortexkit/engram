use crate::*;

#[cfg(test)]
mod manifest_upload_limit_tests {
    use super::manifest_seal_refusal;
    use engram_core::envelope::{
        seal, Encoding, EnvelopeError, ObjectContext, ObjectType, EDGE_OBJECT_WIRE_LIMIT,
    };

    #[test]
    fn oversized_manifest_seal_maps_to_typed_capture_refusal() {
        let _kdf_slot = crate::test_support::kdf();
        let ctx = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id: [3; 16],
            object_type: ObjectType::Manifest,
            key_epoch: 0,
            encoding: Encoding::Raw,
        };
        let error = seal(&[4; 32], &ctx, &[5; 24], &vec![0; 5 * 1024 * 1024])
            .expect_err("manifest larger than edge buffer");
        // The sealed size depends on the envelope's framing, so the test pins
        // the shape and the bound rather than one byte count.
        let (code, message) = manifest_seal_refusal(error);
        assert_eq!(code, "manifest_exceeds_upload_limit");
        let sealed_size: u64 = message
            .strip_prefix("sealing manifest: sealed_size=")
            .and_then(|rest| rest.split(' ').next())
            .and_then(|size| size.parse().ok())
            .unwrap_or_else(|| panic!("no sealed size in {message:?}"));
        assert!(sealed_size > EDGE_OBJECT_WIRE_LIMIT, "{message}");
        assert!(
            message.ends_with(&format!(" limit={EDGE_OBJECT_WIRE_LIMIT}")),
            "{message}"
        );
        assert_eq!(
            manifest_seal_refusal(EnvelopeError::OverCap).0,
            "capture_failed"
        );
    }
}

#[cfg(test)]
mod manifest_closure_limit_tests {
    use super::manifest_seal_refusal;
    use engram_core::commit::{CommitHeader, DataRef, Entry, Item, ItemKind, ObjRef, SignedCommit};
    use engram_core::envelope::{
        seal, Encoding, ObjectContext, ObjectType, EDGE_OBJECT_WIRE_LIMIT,
    };

    #[test]
    fn maximal_manifest_reports_typed_upload_limit_with_sealed_size() {
        let _kdf_slot = crate::test_support::kdf();
        let mut entries: Vec<Entry> = (0..19)
            .map(|n| Entry {
                entry_id: format!("fleet/entry-{n:02}"),
                adapter_version: 1,
                class: 2,
                capture_stamp: 0,
                cursor_authority: 0,
                items: Vec::new(),
            })
            .collect();
        for n in 0..65_536u64 {
            let digest = *blake3::hash(&n.to_le_bytes()).as_bytes();
            let object_id = *blake3::hash(&[&n.to_le_bytes()[..], b"id"].concat()).as_bytes();
            let wire_b3 = *blake3::hash(&[&n.to_le_bytes()[..], b"wire"].concat()).as_bytes();
            let entry = if n < 56_814 { 0 } else { 1 };
            entries[entry].items.push(Item {
                path: format!("path/{n:05}.json"),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len: 4096,
                digest,
                data: vec![DataRef::Whole {
                    obj: ObjRef {
                        object_id: object_id[..16].try_into().unwrap(),
                        digest,
                        encoding_id: 1,
                        key_epoch: 0,
                        raw_len: 4096,
                        wire_len: 4139,
                        wire_b3,
                    },
                }],
                symlink_target: String::new(),
            });
        }
        let header = CommitHeader {
            fmt_features: 0,
            writer_device_id: [0; 16],
            writer_device_seq: 0,
            control_head: [0; 32],
            parents: vec![],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        };
        let commit = SignedCommit::build(
            header,
            &entries,
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        )
        .unwrap();
        let body = commit.to_manifest_plaintext(&entries).unwrap();
        let ctx = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id: [3; 16],
            object_type: ObjectType::Manifest,
            key_epoch: 0,
            encoding: Encoding::Zstd,
        };
        let refusal = seal(&[4; 32], &ctx, &[5; 24], &body)
            .map_err(manifest_seal_refusal)
            .unwrap_err();
        let (code, message) = refusal;
        assert_eq!(code, "manifest_exceeds_upload_limit");
        let sealed_size: u64 = message
            .strip_prefix("sealing manifest: sealed_size=")
            .and_then(|rest| rest.split(' ').next())
            .and_then(|size| size.parse().ok())
            .unwrap_or_else(|| panic!("no sealed size in {message:?}"));
        assert!(sealed_size > EDGE_OBJECT_WIRE_LIMIT, "{message}");
        assert!(
            message.ends_with(&format!(" limit={EDGE_OBJECT_WIRE_LIMIT}")),
            "{message}"
        );
    }
}
