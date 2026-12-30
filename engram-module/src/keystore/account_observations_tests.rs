use super::*;

// PersistedState from 0.1.3. The known fields and flattened unknown map have
// the same layout in 0.1.1 and 0.1.2.
#[derive(Serialize, Deserialize)]
struct ReleasedState {
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    device_pseudonym: [u8; 16],
    wrapper_locator: [u8; 32],
    control_head: [u8; 32],
    control_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_key_epoch: Option<u32>,
    #[serde(default)]
    account_generation: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cloud_quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    cloud_account: bool,
    #[serde(default)]
    genesis_wire: Vec<u8>,
    #[serde(default)]
    wrapper_wire: Vec<u8>,
    #[serde(default)]
    roster_devices: Vec<([u8; 32], [u8; 16])>,
    #[serde(default)]
    cloud_purged: bool,
    #[serde(default)]
    genesis_recovery_confirmed: bool,
    #[serde(flatten)]
    unknown: UnknownFields,
}

#[test]
fn the_released_keystore_reader_preserves_the_kept_registration() {
    let owner = [0x33; 16];
    let peer = [0x55; 16];
    let first = [0x77; 32];
    let mut current = PersistedState {
        account_id: [0x11; 16],
        keyset_id: [0x22; 16],
        device_pseudonym: owner,
        wrapper_locator: [0x44; 32],
        control_head: [0x66; 32],
        control_seq: 42,
        verified_key_epoch: Some(1),
        account_generation: 1,
        cloud_quota_bytes: Some(100),
        cloud_account: true,
        genesis_wire: vec![],
        wrapper_wire: vec![],
        roster_devices: vec![([0x88; 32], peer)],
        cloud_purged: false,
        genesis_recovery_confirmed: true,
        unknown: UnknownFields::default(),
    };
    let old = serde_json::to_value(&current).unwrap();
    let read: PersistedState = serde_json::from_value(old).unwrap();
    assert!(read.first_account_registrations().is_empty());

    Observations {
        owner,
        devices: BTreeMap::from([(
            crate::hex16(&peer),
            Observation {
                first: Some(first),
                receipt: None,
            },
        )]),
    }
    .save(&mut current.unknown);
    let json = serde_json::to_value(&current).unwrap();
    let mut released: ReleasedState = serde_json::from_value(json).unwrap();
    assert_eq!(released.device_pseudonym, owner);
    assert_eq!(released.control_seq, 42);
    released.control_seq += 1;
    let current: PersistedState =
        serde_json::from_value(serde_json::to_value(released).unwrap()).unwrap();
    assert_eq!(current.control_seq, 43);
    assert_eq!(
        current.first_account_registrations(),
        BTreeMap::from([(peer, first)])
    );
}
