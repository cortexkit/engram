use crate::*;

#[cfg(test)]
mod restore_origin_tests {
    use super::*;

    #[test]
    fn unresolved_manifest_signer_has_unknown_origin_warning() {
        let claimed_author = [0xA5; 16];
        let commit = engram_core::commit::SignedCommit {
            header: engram_core::commit::CommitHeader {
                fmt_features: 0,
                writer_device_id: claimed_author,
                writer_device_seq: 1,
                control_head: [0; 32],
                parents: Vec::new(),
                key_epoch: 0,
                entries_hash: [0; 32],
                state_root: [0; 32],
                checkpoint: false,
                checkpoint_anchors: Vec::new(),
                header_archives: Vec::new(),
            },
            sig: [0; 64],
        };
        let keystore = keystore::Keystore {
            account_id: [0; 16],
            keyset_id: [0; 16],
            device_pseudonym: [0x11; 16],
            device_seed: [0x22; 32],
            pending_device_seed: None,
            bmks: Vec::new(),
            wrapper_locator: [0; 32],
            control_head: [0; 32],
            control_seq: 0,
            verified_key_epoch: None,
            account_generation: 0,
            cloud_quota_bytes: None,
            cloud_account: false,
            genesis_wire: Vec::new(),
            wrapper_wire: Vec::new(),
            roster_devices: Vec::new(),
            cloud_purged: false,
            genesis_recovery_confirmed: false,
            unknown: std::collections::BTreeMap::new(),
        };

        let origin = restore_origin(&commit, &[0; 32], None, &keystore);

        assert_eq!(origin.author, claimed_author);
        assert_eq!(origin.this_machine, None);
        let original = json!({"dryRun":true,"warnings":restore_origin_warnings(origin)});
        let mut enriched = with_restore_origin_causes(&original).unwrap();
        assert_eq!(
            enriched["warnings"][0]
                .as_object_mut()
                .unwrap()
                .remove("causes"),
            Some(json!([{"code":"restore_origin_unknown","group":"other"}]))
        );
        assert_eq!(enriched, original);
    }
}
