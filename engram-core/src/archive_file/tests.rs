use std::cell::Cell;
use std::io::Cursor;

use super::*;
use crate::hub_cut::Midstate;
use crate::session_index::RunningSha256;

const ID: [u8; 16] = [0x12; 16];
const ACCOUNT: [u8; 16] = [0x34; 16];
const EPOCH: u32 = 0x1234;
const MASTER: [u8; 32] = [0x56; 32];
const CREATED_AT: u64 = 1_796_000_123_456;

fn account() -> AccountKey<'static> {
    AccountKey {
        account_id: ACCOUNT,
        epoch: EPOCH,
        master_key: &MASTER,
    }
}

fn credentials() -> OpenKey<'static> {
    OpenKey::AccountKeys(Some(account()))
}

fn manifest(id: [u8; 16], streams: &[&[u8]]) -> ArchiveManifest {
    let items = streams
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            let len = bytes.len() as u64;
            ManifestItem {
                digest: Sha256::digest(bytes).into(),
                end_offset: len,
                floor: 0,
                index,
                midstate: Midstate {
                    chaining: RunningSha256::new().chaining_value(),
                    tail: vec![],
                },
                plain_length: len,
                records: if len == 0 { vec![] } else { vec![(1, len)] },
                seq_head: u64::from(len != 0),
                session_ref: [index as u8; 16],
                stream: "reserved:runner".into(),
            }
        })
        .collect();
    ArchiveManifest::new(
        id,
        items,
        ArchiveLabel {
            agent_id: "agent".into(),
            name: "Agent".into(),
            computer_name: "Computer".into(),
            avatar_fingerprint: Some("avatar".into()),
            participants: vec![ArchiveParticipant {
                module: "runner".into(),
                format: "runner/1".into(),
            }],
        },
    )
}

fn write(manifest: &ArchiveManifest, protection: SealProtection<'_>, streams: &[&[u8]]) -> Vec<u8> {
    let mut wire = Vec::new();
    write_archive(
        &mut wire,
        manifest,
        CREATED_AT,
        protection,
        |item, range| {
            let start = (range.start - item.floor) as usize;
            let end = (range.end - item.floor) as usize;
            Ok(streams[item.index][start..end].to_vec())
        },
    )
    .unwrap();
    wire
}

fn read_account(wire: &[u8]) -> Result<OpenedArchive<Cursor<&[u8]>>, OpenError> {
    ArchiveReader::read_header(Cursor::new(wire), Some(ID))?.open(credentials())
}

fn verify_account(wire: &[u8]) -> Result<(), OpenError> {
    read_account(wire)?.verify_all()
}

#[test]
fn archive_account_access_and_fresh_keys_on_rewrite() {
    let streams: &[&[u8]] = &[b"archive me", b""];
    let m = manifest(ID, streams);
    let wire = write(&m, SealProtection::AccountKeys(account()), streams);
    let rewrite = write(&m, SealProtection::AccountKeys(account()), streams);
    let mut opened = read_account(&wire).unwrap();
    assert_eq!(
        opened.header(),
        &ArchiveHeader {
            archive_id: ID,
            created_at: CREATED_AT,
            protection: Protection::AccountKeys {
                account_id: ACCOUNT,
                epoch: EPOCH
            },
        }
    );
    assert_eq!(opened.manifest(), &m);
    opened.verify_all().unwrap();
    assert_ne!(
        opened.content_key(),
        read_account(&rewrite).unwrap().content_key()
    );
    assert_ne!(&wire[54..78], &rewrite[54..78], "wrap nonce must change");

    let refusal = |key| {
        ArchiveReader::read_header(Cursor::new(&wire), Some(ID))
            .and_then(|reader| reader.open(key))
            .err()
    };
    assert_eq!(
        refusal(OpenKey::NoBackup),
        Some(OpenError::ProtectionUnavailable)
    );
    assert_eq!(
        refusal(OpenKey::AccountKeys(None)),
        Some(OpenError::Account)
    );
    for wrong in [
        AccountKey {
            account_id: [1; 16],
            master_key: &[1; 32],
            ..account()
        },
        AccountKey {
            epoch: EPOCH - 1,
            master_key: &[2; 32],
            ..account()
        },
    ] {
        assert_eq!(
            refusal(OpenKey::AccountKeys(Some(wrong))),
            Some(OpenError::Account)
        );
    }
    let same_identity_wrong_key = AccountKey {
        master_key: &[3; 32],
        ..account()
    };
    assert_eq!(
        refusal(OpenKey::AccountKeys(Some(same_identity_wrong_key))),
        Some(OpenError::Damaged)
    );
}

#[test]
fn archive_manifest_pinned_json_and_strict_label() {
    let mut m = manifest(ID, &[]);
    let with_avatar = concat!(
        r#"{"archive_id":"12121212121212121212121212121212","items":[],"label":{"agentId":"agent","name":"Agent","computerName":"Computer","#,
        r#""avatarFingerprint":"avatar","participants":[{"module":"runner","format":"runner/1"}]},"v":1}"#,
    );
    assert_eq!(m.encode().unwrap(), with_avatar.as_bytes());
    assert_eq!(
        ArchiveManifest::decode(with_avatar.as_bytes(), &ID).unwrap(),
        m
    );
    m.label.avatar_fingerprint = None;
    assert_eq!(
        m.encode().unwrap(),
        with_avatar
            .replace(r#""avatarFingerprint":"avatar","#, "")
            .as_bytes()
    );

    for bad in [
        with_avatar.replace(r#""items":[]"#, r#""items":[],"unknown":true"#),
        with_avatar.replace(r#""name":"Agent"#, r#""extra":0,"name":"Agent"#),
        with_avatar.replace(r#""name":"Agent","#, ""),
        with_avatar.replace(
            r#""avatarFingerprint":"avatar""#,
            r#""avatarFingerprint":null"#,
        ),
        with_avatar.replace(r#""module":"runner"#, r#""extra":0,"module":"runner"#),
        with_avatar.replace(r#""format":"runner/1"#, r#""format":1"#),
        with_avatar.replace(
            r#"{"module":"runner","format":"runner/1"}"#,
            r#"["runner","runner/1"]"#,
        ),
        with_avatar.replace(r#""v":1"#, r#""v":2"#),
        format!(" {with_avatar}"),
    ] {
        assert_eq!(
            ArchiveManifest::decode(bad.as_bytes(), &ID),
            Err(OpenError::Damaged),
            "{bad}"
        );
    }
    assert_eq!(
        ArchiveManifest::decode(with_avatar.as_bytes(), &[0; 16]),
        Err(OpenError::Damaged)
    );
    assert!(
        serde_json::from_str::<ArchiveLabel>(r#"["agent","Agent","Computer","avatar",[]]"#)
            .is_err()
    );
    assert!(serde_json::from_str::<ArchiveParticipant>(r#"["runner","runner/1"]"#).is_err());
}

const ACCOUNT_WIRE: &[u8] = include_bytes!("../../tests/fixtures/archive-v1/account_keys.ckagent");
const PASSWORD_WIRE: &[u8] = include_bytes!("../../tests/fixtures/archive-v1/password.ckagent");

#[derive(Deserialize)]
struct Vector {
    file: String,
    created_at: u64,
    master_key: Option<String>,
    account_id: Option<String>,
    epoch: Option<u32>,
    password: Option<String>,
    salt: Option<String>,
    m_kib: Option<u32>,
    t: Option<u32>,
    p: Option<u32>,
    content_key: String,
    wrap_nonce: String,
    manifest: String,
    manifest_sha256: String,
    streams: Vec<String>,
}

fn vectors() -> Vec<Vector> {
    serde_json::from_str(include_str!("../../tests/fixtures/archive-v1/vectors.json")).unwrap()
}

#[test]
fn archive_v1_vectors_open_with_recorded_credentials() {
    for vector in vectors() {
        let (wire, expected_id, expected_protection, credentials, prefix_len);
        let master;
        match vector.file.as_str() {
            "account_keys.ckagent" => {
                master = wire_hex::decode(vector.master_key.as_ref().unwrap()).unwrap();
                let account_id = wire_hex::decode(vector.account_id.as_ref().unwrap()).unwrap();
                let epoch = vector.epoch.unwrap();
                expected_id = [0x41; 16];
                expected_protection = Protection::AccountKeys { account_id, epoch };
                credentials = OpenKey::AccountKeys(Some(AccountKey {
                    account_id,
                    epoch,
                    master_key: &master,
                }));
                wire = ACCOUNT_WIRE;
                prefix_len = 54;
            }
            "password.ckagent" => {
                let params = PasswordParams {
                    salt: wire_hex::decode(vector.salt.as_ref().unwrap()).unwrap(),
                    argon: ArgonParams {
                        m_kib: vector.m_kib.unwrap(),
                        t: vector.t.unwrap(),
                        p: vector.p.unwrap(),
                    },
                };
                expected_id = [0x42; 16];
                expected_protection = Protection::Password(params);
                credentials = OpenKey::Password(vector.password.as_ref().unwrap().as_bytes());
                wire = PASSWORD_WIRE;
                prefix_len = 63;
            }
            name => panic!("unknown fixture {name}"),
        }
        let reader = ArchiveReader::read_header(Cursor::new(wire), Some(expected_id)).unwrap();
        assert_eq!(
            reader.header(),
            &ArchiveHeader {
                archive_id: expected_id,
                created_at: vector.created_at,
                protection: expected_protection,
            }
        );
        assert_eq!(
            wire[prefix_len..prefix_len + 24],
            wire_hex::decode::<24>(&vector.wrap_nonce).unwrap()
        );
        let mut opened = reader.open(credentials).unwrap();
        assert_eq!(
            opened.content_key(),
            &wire_hex::decode::<32>(&vector.content_key).unwrap()
        );
        assert_eq!(
            opened.manifest().encode().unwrap(),
            vector.manifest.as_bytes()
        );
        assert_eq!(
            opened.manifest_sha256(),
            wire_hex::decode::<32>(&vector.manifest_sha256).unwrap()
        );
        assert_eq!(opened.length_walk().unwrap().len(), vector.streams.len());
        for (index, expected) in vector.streams.iter().enumerate() {
            let mut plain = Vec::new();
            opened
                .open_stream(index, |b| plain.extend_from_slice(b))
                .unwrap();
            assert_eq!(
                plain.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                *expected
            );
        }
    }
}

#[test]
fn archive_password_refuses_wrong_password() {
    let reader = ArchiveReader::read_header(Cursor::new(PASSWORD_WIRE), Some([0x42; 16])).unwrap();
    assert_eq!(
        reader.open(OpenKey::Password(b"the wrong password")).err(),
        Some(OpenError::Password)
    );
}

#[test]
fn archive_password_write_preserves_ticket_parameters() {
    let params = PasswordParams {
        salt: [0x80; 16],
        argon: ArgonParams {
            m_kib: 262_148,
            t: 4,
            p: 2,
        },
    };
    let wrap_key = [0x81; 32];
    let streams: &[&[u8]] = &[b"from a ticket"];
    let m = manifest(ID, streams);
    let wire = write(
        &m,
        SealProtection::Password {
            params,
            wrap_key: &wrap_key,
        },
        streams,
    );
    assert_eq!(
        &wire[34..63],
        &[
            0x13, 4, 0, 4, 0, 4, 0, 0, 0, 2, 0, 0, 0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
        ]
    );
    let reader = ArchiveReader::read_header(Cursor::new(wire), Some(ID)).unwrap();
    assert_eq!(reader.header().protection, Protection::Password(params));
    reader
        .open(OpenKey::PasswordKey(&wrap_key))
        .unwrap()
        .verify_all()
        .unwrap();
}

#[test]
fn archive_rejects_a_flip_at_each_header_field() {
    let account_fields = [0, 8, 9, 25, 33, 34, 50, 54, 78, 126];
    let password_fields = [0, 8, 9, 25, 33, 34, 35, 39, 43, 47, 63, 87, 135];
    for (wire, offsets) in [
        (ACCOUNT_WIRE, &account_fields[..]),
        (PASSWORD_WIRE, &password_fields[..]),
    ] {
        for &offset in offsets {
            let mut damaged = wire.to_vec();
            damaged[offset] ^= 0x80;
            assert_eq!(
                ArchiveReader::read_header(Cursor::new(damaged), None).err(),
                Some(OpenError::Damaged),
                "field at offset {offset}"
            );
        }
        assert_eq!(
            ArchiveReader::read_header(Cursor::new(&wire[..126]), None).err(),
            Some(OpenError::Damaged)
        );
    }
}

fn rehash(wire: &mut [u8], hash_offset: usize) {
    let hash: [u8; 32] = Sha256::digest(&wire[..hash_offset]).into();
    wire[hash_offset..hash_offset + 32].copy_from_slice(&hash);
}

#[test]
fn archive_checks_id_version_and_argon_bounds_before_credentials() {
    // Recompute the public checksum so the structural checks, not the hash,
    // are what reject these headers before a password can reach the KDF.
    let cases: &[(usize, &[u8])] = &[
        (0, b"12345678"),
        (8, &[2]),
        (33, &[3]),
        (34, &[0x10]),
        (35, &262_143u32.to_le_bytes()),
        (35, &1_048_577u32.to_le_bytes()),
        (39, &2u32.to_le_bytes()),
        (39, &11u32.to_le_bytes()),
        (43, &0u32.to_le_bytes()),
        (43, &9u32.to_le_bytes()),
    ];
    for &(offset, value) in cases {
        let mut wire = PASSWORD_WIRE.to_vec();
        wire[offset..offset + value.len()].copy_from_slice(value);
        rehash(&mut wire, 135);
        assert_eq!(
            ArchiveReader::read_header(Cursor::new(wire), None).err(),
            Some(OpenError::Damaged),
            "invalid data at offset {offset}: {value:?}"
        );
    }
    assert_eq!(
        ArchiveReader::read_header(Cursor::new(PASSWORD_WIRE), Some([1; 16])).err(),
        Some(OpenError::Damaged)
    );
    assert_eq!(
        ArchiveReader::read_header(Cursor::new(PASSWORD_WIRE), None)
            .unwrap()
            .header()
            .archive_id,
        [0x42; 16]
    );
}

#[test]
fn archive_checked_header_still_authenticates_its_wrap_aad() {
    let stream: &[&[u8]] = &[b"archive me"];
    let mut wire = write(
        &manifest(ID, stream),
        SealProtection::AccountKeys(account()),
        stream,
    );
    wire[25] ^= 1;
    rehash(&mut wire, 126);
    let reader = ArchiveReader::read_header(Cursor::new(&wire), Some(ID)).unwrap();
    assert_eq!(
        reader.open(OpenKey::NoBackup).err(),
        Some(OpenError::ProtectionUnavailable)
    );
    assert_eq!(read_account(&wire).err(), Some(OpenError::Damaged));
}

#[test]
fn archive_rejects_bad_object_bounds_before_stream_frames() {
    let streams: &[&[u8]] = &[b"abc", b"123"];
    let wire = write(
        &manifest(ID, streams),
        SealProtection::AccountKeys(account()),
        streams,
    );
    let layout = read_account(&wire).unwrap().length_walk().unwrap().to_vec();
    let mut trailing = wire.clone();
    trailing.push(0);
    let mut short_final = wire.clone();
    let offset = layout[0].offset as usize;
    short_final[offset - 8..offset].copy_from_slice(&39u64.to_le_bytes());
    let mut overflow = wire.clone();
    overflow[offset - 8..offset].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut wrong_plain = wire.clone();
    wrong_plain[offset - 8..offset].copy_from_slice(&42u64.to_le_bytes());
    for damaged in [
        &wire[..wire.len() - 1],
        &trailing,
        &short_final,
        &overflow,
        &wrong_plain,
    ] {
        let mut opened =
            read_account(damaged).expect("header open must not inspect stream lengths");
        assert_eq!(opened.length_walk().err(), Some(OpenError::Damaged));
    }
    let mut short_manifest = wire.clone();
    short_manifest.truncate(168);
    assert_eq!(
        read_account(&short_manifest).err(),
        Some(OpenError::Damaged)
    );
}

#[test]
fn archive_lengths_show_an_incomplete_copy_without_a_key() {
    let streams: &[&[u8]] = &[b"abc", b""];
    let wire = write(
        &manifest(ID, streams),
        SealProtection::AccountKeys(account()),
        streams,
    );
    let check = |wire: &[u8]| {
        ArchiveReader::read_header(Cursor::new(wire), Some(ID))
            .unwrap()
            .check_lengths()
    };
    assert_eq!(check(&wire), Ok(()));
    let mut header = Cursor::new(&wire);
    ArchiveReader::read_header(&mut header, Some(ID)).unwrap();
    let first = header.position() as usize;
    let mut too_long = wire.clone();
    too_long[first..first + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    for damaged in [
        &wire[..first],
        &wire[..first + 4],
        &wire[..wire.len() - 1],
        &[&wire[..], &[0]].concat(),
        &too_long,
    ] {
        assert_eq!(check(damaged), Err(OpenError::Damaged));
    }
}

struct AuditReader<'a> {
    wire: Cursor<&'a [u8]>,
    length_offsets: &'a [StreamObject],
    only_lengths: &'a Cell<bool>,
}

impl Read for AuditReader<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if self.only_lengths.get() {
            assert!(
                self.length_offsets.iter().any(|object| {
                    self.wire.position() >= object.offset - 8
                        && self.wire.position() + data.len() as u64 <= object.offset
                }),
                "length walk read bytes at offset {}",
                self.wire.position()
            );
        }
        self.wire.read(data)
    }
}

impl Seek for AuditReader<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.wire.seek(to)
    }
}

#[test]
fn archive_length_walk_never_reads_stream_frames() {
    let streams: &[&[u8]] = &[b"first stream", b"second stream"];
    let mut wire = write(
        &manifest(ID, streams),
        SealProtection::AccountKeys(account()),
        streams,
    );
    let layout = read_account(&wire).unwrap().length_walk().unwrap().to_vec();
    wire[layout[0].offset as usize + 3] ^= 1;
    let only_lengths = Cell::new(false);
    let reader = AuditReader {
        wire: Cursor::new(&wire),
        length_offsets: &layout,
        only_lengths: &only_lengths,
    };
    let mut opened = ArchiveReader::read_header(reader, Some(ID))
        .unwrap()
        .open(credentials())
        .unwrap();
    only_lengths.set(true);
    assert_eq!(opened.length_walk().unwrap(), layout);
    only_lengths.set(false);
    let mut stream = opened.stream_wire(1).unwrap();
    let mut bytes = vec![];
    stream.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, &wire[layout[1].offset as usize..]);
    assert_eq!(opened.verify_all(), Err(OpenError::Damaged));
}

#[test]
fn archive_frames_refuse_reorder_and_cross_archive_splice() {
    let plain = vec![0x77; 2 * FRAME_PLAIN_LEN + 1];
    let streams: &[&[u8]] = &[&plain];
    let wire = write(
        &manifest(ID, streams),
        SealProtection::AccountKeys(account()),
        streams,
    );
    let mut opened = read_account(&wire).unwrap();
    let pos = opened.length_walk().unwrap()[0].offset as usize;
    let mut reordered = wire.clone();
    let (a, b) = reordered[pos..].split_at_mut(FRAME_WIRE_LEN);
    a.swap_with_slice(&mut b[..FRAME_WIRE_LEN]);
    assert_eq!(verify_account(&reordered), Err(OpenError::Damaged));

    // Keep the content key and frame position the same so the foreign
    // archive id is the only associated-data field that prevents the splice.
    let foreign = FrameSealer::new(opened.content_key(), &[0x76; 16], ObjectIndex::Stream(0))
        .seal_frame(&plain[..FRAME_PLAIN_LEN], false)
        .unwrap();
    let mut spliced = wire.clone();
    spliced[pos..pos + FRAME_WIRE_LEN].copy_from_slice(&foreign);
    assert_eq!(verify_account(&spliced), Err(OpenError::Damaged));
    verify_account(&wire).unwrap();
}

#[test]
fn archive_opens_full_final_or_empty_final_after_full_frame() {
    let plain = vec![0x9a; FRAME_PLAIN_LEN];
    let streams: &[&[u8]] = &[&plain];
    let mut wire = write(
        &manifest(ID, streams),
        SealProtection::AccountKeys(account()),
        streams,
    );
    let mut opened = read_account(&wire).unwrap();
    let object = opened.length_walk().unwrap()[0];
    assert_eq!(object.wire_length, FRAME_WIRE_LEN as u64);
    opened.verify_all().unwrap();

    let key = opened.content_key();
    let index = ObjectIndex::Stream(0);
    let full = FrameSealer::new(key, &ID, index)
        .seal_frame(&plain, false)
        .unwrap();
    let aad = hub_cut::frame_aad(&ID, index, 1, true);
    let nonce = [0xad; 24];
    let tag = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &[],
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    let offset = object.offset as usize;
    wire.truncate(offset - 8);
    wire.extend_from_slice(&(FRAME_WIRE_LEN as u64 + 40).to_le_bytes());
    wire.extend_from_slice(&full);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&tag);
    verify_account(&wire).unwrap();
}

#[test]
fn archive_rejects_authenticated_manifest_id_and_stream_digest_mismatches() {
    let plain: &[&[u8]] = &[b"unmodified"];
    let mut wrong_digest = manifest(ID, plain);
    wrong_digest.items[0].digest[0] ^= 1;
    let wire = write(&wrong_digest, SealProtection::AccountKeys(account()), plain);
    let mut opened = read_account(&wire).unwrap();
    opened.length_walk().unwrap();
    assert_eq!(opened.verify_all(), Err(OpenError::Damaged));

    let header = ArchiveHeader {
        archive_id: ID,
        created_at: CREATED_AT,
        protection: Protection::AccountKeys {
            account_id: ACCOUNT,
            epoch: EPOCH,
        },
    };
    let key = [0xab; 32];
    let mut wire = header
        .seal(&account_wrap_key(&account(), &ID), &[0xfe; 24], &key)
        .unwrap();
    let wrong_id = manifest([0x45; 16], &[]).encode().unwrap();
    let frame = FrameSealer::new(&key, &ID, ObjectIndex::Manifest)
        .seal_frame(&wrong_id, true)
        .unwrap();
    wire.extend_from_slice(&(frame.len() as u64).to_le_bytes());
    wire.extend_from_slice(&frame);
    assert_eq!(read_account(&wire).err(), Some(OpenError::Damaged));
}
