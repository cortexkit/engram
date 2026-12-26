//! The v1 `.ckagent` container. Header inspection does not use a key; an
//! authenticated manifest is required before locating any stream objects.

use std::fmt;
use std::io::{self, Read, Seek, SeekFrom, Take, Write};
use std::ops::Range;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{de, Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::hub_cut::{
    self, FrameOpener, FrameSealer, ManifestItem, ObjectIndex, FRAME_PLAIN_LEN, FRAME_WIRE_LEN,
};
use crate::wire_hex;
use crate::wrapper::{
    ArgonParams, ARGON_M_CEIL_KIB, ARGON_M_FLOOR_KIB, ARGON_P_CEIL, ARGON_P_FLOOR, ARGON_T_CEIL,
    ARGON_T_FLOOR,
};

const MAGIC: &[u8; 8] = b"CKAGENT1";
const V1: u8 = 1;
const ARGON_VERSION: u8 = Version::V0x13 as u8;
const COMMON_LEN: usize = 8 + 1 + 16 + 8 + 1;
const ACCOUNT_LEN: usize = 16 + 4;
const PASSWORD_LEN: usize = 1 + 4 + 4 + 4 + 16;
const WRAP_NONCE_LEN: usize = 24;
const WRAPPED_LEN: usize = 32 + 16;
const SHA_LEN: usize = 32;
const HEADER_MAX: usize = COMMON_LEN + PASSWORD_LEN + WRAP_NONCE_LEN + WRAPPED_LEN + SHA_LEN;
const LENGTH_LEN: u64 = size_of::<u64>() as u64;
const FRAME_WIRE: u64 = FRAME_WIRE_LEN as u64;
const FRAME_PLAIN: u64 = FRAME_PLAIN_LEN as u64;
const FRAME_OVERHEAD: u64 = FRAME_WIRE - FRAME_PLAIN;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenError {
    #[error("damaged archive")]
    Damaged,
    #[error("archive protection unavailable")]
    ProtectionUnavailable,
    #[error("archive account or key epoch unavailable")]
    Account,
    #[error("archive password required or incorrect")]
    Password,
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("archive I/O failed")]
    Io(#[from] io::Error),
    #[error("invalid archive manifest")]
    InvalidManifest,
    #[error("archive source did not return the requested stream range")]
    InvalidStream,
    #[error("archive encryption failed")]
    Seal,
    #[error("invalid archive password parameters")]
    PasswordParams,
}

#[derive(Debug, thiserror::Error)]
pub enum PasswordKeyError {
    #[error("invalid archive password parameters")]
    Params,
    #[error("archive password derivation failed")]
    Derive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    pub salt: [u8; 16],
    pub argon: ArgonParams,
}

impl PasswordParams {
    fn allowed(self) -> bool {
        (ARGON_M_FLOOR_KIB..=ARGON_M_CEIL_KIB).contains(&self.argon.m_kib)
            && (ARGON_T_FLOOR..=ARGON_T_CEIL).contains(&self.argon.t)
            && (ARGON_P_FLOOR..=ARGON_P_CEIL).contains(&self.argon.p)
    }

    /// Derive a wrapping key the caller can retain without keeping the password.
    pub fn derive_key(self, password: &[u8]) -> Result<Zeroizing<[u8; 32]>, PasswordKeyError> {
        if !self.allowed() {
            return Err(PasswordKeyError::Params);
        }
        let p = self.argon;
        let params =
            Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| PasswordKeyError::Params)?;
        let mut key = Zeroizing::new([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password, &self.salt, key.as_mut())
            .map_err(|_| PasswordKeyError::Derive)?;
        Ok(key)
    }
}

pub struct AccountKey<'a> {
    pub account_id: [u8; 16],
    pub epoch: u32,
    pub master_key: &'a [u8; 32],
}

pub enum SealProtection<'a> {
    AccountKeys(AccountKey<'a>),
    /// The caller derived this wrapping key with the ticket's exact parameters.
    Password {
        params: PasswordParams,
        wrap_key: &'a [u8; 32],
    },
}

pub enum OpenKey<'a> {
    NoBackup,
    /// `None` means backup is enabled, but the account or epoch key is missing.
    AccountKeys(Option<AccountKey<'a>>),
    Password(&'a [u8]),
    /// The caller derived this key with the checked header's parameters.
    PasswordKey(&'a [u8; 32]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    AccountKeys { account_id: [u8; 16], epoch: u32 },
    Password(PasswordParams),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveHeader {
    pub archive_id: [u8; 16],
    pub created_at: u64,
    pub protection: Protection,
}

fn hex_id(id: &[u8; 16]) -> impl fmt::Display + '_ {
    struct Hex<'a>(&'a [u8; 16]);
    impl fmt::Display for Hex<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for byte in self.0 {
                write!(f, "{byte:02x}")?;
            }
            Ok(())
        }
    }
    Hex(id)
}

fn account_wrap_key(account: &AccountKey<'_>, archive_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let info = format!(
        "engram/v1/archive-key|{}|{}",
        hex_id(&account.account_id),
        hex_id(archive_id)
    );
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(&[]), account.master_key)
        .expand(info.as_bytes(), key.as_mut())
        .expect("32-byte HKDF output is valid");
    key
}

impl ArchiveHeader {
    fn prefix(self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(MAGIC);
        bytes.push(V1);
        bytes.extend_from_slice(&self.archive_id);
        bytes.extend_from_slice(&self.created_at.to_le_bytes());
        match self.protection {
            Protection::AccountKeys { account_id, epoch } => {
                bytes.push(1);
                bytes.extend_from_slice(&account_id);
                bytes.extend_from_slice(&epoch.to_le_bytes());
            }
            Protection::Password(params) => {
                bytes.push(2);
                bytes.push(ARGON_VERSION);
                bytes.extend_from_slice(&params.argon.m_kib.to_le_bytes());
                bytes.extend_from_slice(&params.argon.t.to_le_bytes());
                bytes.extend_from_slice(&params.argon.p.to_le_bytes());
                bytes.extend_from_slice(&params.salt);
            }
        }
    }

    fn seal(
        self,
        wrap_key: &[u8; 32],
        nonce: &[u8; WRAP_NONCE_LEN],
        content_key: &[u8; 32],
    ) -> Result<Vec<u8>, WriteError> {
        let mut bytes = Vec::with_capacity(HEADER_MAX);
        self.prefix(&mut bytes);
        let ciphertext = XChaCha20Poly1305::new(wrap_key.into())
            .encrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: content_key,
                    aad: &bytes,
                },
            )
            .map_err(|_| WriteError::Seal)?;
        bytes.extend_from_slice(nonce);
        bytes.extend_from_slice(&ciphertext);
        let hash = Sha256::digest(&bytes);
        bytes.extend_from_slice(&hash);
        Ok(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveLabel {
    pub agent_id: String,
    pub name: String,
    pub computer_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_fingerprint: Option<String>,
    pub participants: Vec<ArchiveParticipant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveParticipant {
    pub module: String,
    pub format: String,
}

// Derived struct deserialization can accept positional arrays as well as
// objects. Drive it through a map to require named fields.
fn deserialize_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object with named fields")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(std::marker::PhantomData))
}

impl<'de> Deserialize<'de> for ArchiveLabel {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Fields {
            agent_id: String,
            name: String,
            computer_name: String,
            #[serde(default, deserialize_with = "present_string")]
            avatar_fingerprint: Option<String>,
            participants: Vec<ArchiveParticipant>,
        }
        fn present_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
            String::deserialize(d).map(Some)
        }
        let fields: Fields = deserialize_object(d)?;
        Ok(Self {
            agent_id: fields.agent_id,
            name: fields.name,
            computer_name: fields.computer_name,
            avatar_fingerprint: fields.avatar_fingerprint,
            participants: fields.participants,
        })
    }
}

impl<'de> Deserialize<'de> for ArchiveParticipant {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            module: String,
            format: String,
        }
        let Fields { module, format } = deserialize_object(d)?;
        Ok(Self { module, format })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveManifest {
    #[serde(with = "wire_hex")]
    pub archive_id: [u8; 16],
    pub items: Vec<ManifestItem>,
    pub label: ArchiveLabel,
    #[serde(deserialize_with = "manifest_version")]
    v: u8,
}

fn manifest_version<'de, D: Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
    match u8::deserialize(d)? {
        V1 => Ok(V1),
        _ => Err(de::Error::custom("unsupported archive manifest version")),
    }
}

impl ArchiveManifest {
    pub fn new(archive_id: [u8; 16], items: Vec<ManifestItem>, label: ArchiveLabel) -> Self {
        Self {
            archive_id,
            items,
            label,
            v: V1,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, OpenError> {
        hub_cut::validate_manifest_items(&self.items).map_err(|_| OpenError::Damaged)?;
        serde_json::to_vec(self).map_err(|_| OpenError::Damaged)
    }

    pub fn decode(plaintext: &[u8], archive_id: &[u8; 16]) -> Result<Self, OpenError> {
        let manifest: Self = serde_json::from_slice(plaintext).map_err(|_| OpenError::Damaged)?;
        if &manifest.archive_id != archive_id || manifest.encode()? != plaintext {
            return Err(OpenError::Damaged);
        }
        Ok(manifest)
    }
}

/// A checked plaintext header and a reader positioned at the first object.
/// No credential is used until [`Self::open`].
pub struct ArchiveReader<R> {
    reader: R,
    header: ArchiveHeader,
    bytes: [u8; HEADER_MAX],
    prefix_len: usize,
}

fn read_exact(reader: &mut impl Read, out: &mut [u8]) -> Result<(), OpenError> {
    reader.read_exact(out).map_err(|_| OpenError::Damaged)
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    bytes[offset..offset + N].try_into().unwrap()
}

impl<R: Read> ArchiveReader<R> {
    /// Validate the header before making protection decisions or deriving a key.
    /// Pass the id from the filename or request; uploads with neither pass `None`.
    pub fn read_header(mut reader: R, expected_id: Option<[u8; 16]>) -> Result<Self, OpenError> {
        let mut bytes = [0; HEADER_MAX];
        read_exact(&mut reader, &mut bytes[..COMMON_LEN])?;
        if &bytes[..MAGIC.len()] != MAGIC || bytes[8] != V1 {
            return Err(OpenError::Damaged);
        }
        let archive_id = field(&bytes, 9);
        let created_at = u64::from_le_bytes(field(&bytes, 25));
        let extra = match bytes[33] {
            1 => ACCOUNT_LEN,
            2 => PASSWORD_LEN,
            _ => return Err(OpenError::Damaged),
        };
        let prefix_len = COMMON_LEN + extra;
        let hash_offset = prefix_len + WRAP_NONCE_LEN + WRAPPED_LEN;
        let header_len = hash_offset + SHA_LEN;
        read_exact(&mut reader, &mut bytes[COMMON_LEN..header_len])?;
        let protection = if extra == ACCOUNT_LEN {
            Protection::AccountKeys {
                account_id: field(&bytes, COMMON_LEN),
                epoch: u32::from_le_bytes(field(&bytes, COMMON_LEN + 16)),
            }
        } else {
            let params = PasswordParams {
                argon: ArgonParams {
                    m_kib: u32::from_le_bytes(field(&bytes, COMMON_LEN + 1)),
                    t: u32::from_le_bytes(field(&bytes, COMMON_LEN + 5)),
                    p: u32::from_le_bytes(field(&bytes, COMMON_LEN + 9)),
                },
                salt: field(&bytes, COMMON_LEN + 13),
            };
            if bytes[COMMON_LEN] != ARGON_VERSION || !params.allowed() {
                return Err(OpenError::Damaged);
            }
            Protection::Password(params)
        };
        let sha256: [u8; SHA_LEN] = Sha256::digest(&bytes[..hash_offset]).into();
        if sha256 != bytes[hash_offset..header_len]
            || expected_id.is_some_and(|id| id != archive_id)
        {
            return Err(OpenError::Damaged);
        }
        Ok(Self {
            reader,
            header: ArchiveHeader {
                archive_id,
                created_at,
                protection,
            },
            bytes,
            prefix_len,
        })
    }

    pub fn header(&self) -> &ArchiveHeader {
        &self.header
    }

    fn unwrap_key(&self, wrap_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ()> {
        let wrapped = self.prefix_len + WRAP_NONCE_LEN;
        let tag = wrapped + 32;
        let mut key = Zeroizing::new(field(&self.bytes, wrapped));
        XChaCha20Poly1305::new(wrap_key.into())
            .decrypt_in_place_detached(
                XNonce::from_slice(&self.bytes[self.prefix_len..wrapped]),
                &self.bytes[..self.prefix_len],
                key.as_mut(),
                Tag::from_slice(&self.bytes[tag..tag + 16]),
            )
            .map_err(|_| ())?;
        Ok(key)
    }

    fn content_key(&self, credentials: OpenKey<'_>) -> Result<Zeroizing<[u8; 32]>, OpenError> {
        match (self.header.protection, credentials) {
            (Protection::AccountKeys { account_id, epoch }, OpenKey::AccountKeys(key)) => {
                let key = key
                    .filter(|key| key.account_id == account_id && key.epoch == epoch)
                    .ok_or(OpenError::Account)?;
                self.unwrap_key(&account_wrap_key(&key, &self.header.archive_id))
                    .map_err(|_| OpenError::Damaged)
            }
            (Protection::AccountKeys { .. }, _) => Err(OpenError::ProtectionUnavailable),
            (Protection::Password(params), OpenKey::Password(password)) => {
                let key = params
                    .derive_key(password)
                    .map_err(|_| OpenError::Password)?;
                self.unwrap_key(&key).map_err(|_| OpenError::Password)
            }
            (Protection::Password(_), OpenKey::PasswordKey(key)) => {
                self.unwrap_key(key).map_err(|_| OpenError::Password)
            }
            (Protection::Password(_), _) => Err(OpenError::Password),
        }
    }
}

impl<R: Read + Seek> ArchiveReader<R> {
    /// Check without a key that whole objects follow the header up to the end
    /// of the file. A copy that was cut off or is still being written fails.
    /// What the objects hold is authenticated only by [`Self::open`].
    pub fn check_lengths(mut self) -> Result<(), OpenError> {
        let damaged = |_: io::Error| OpenError::Damaged;
        let mut next = self.reader.stream_position().map_err(damaged)?;
        let eof = self.reader.seek(SeekFrom::End(0)).map_err(damaged)?;
        loop {
            self.reader.seek(SeekFrom::Start(next)).map_err(damaged)?;
            let wire_length = read_length(&mut self.reader)?;
            plain_length(wire_length)?;
            next = next
                .checked_add(LENGTH_LEN)
                .and_then(|offset| offset.checked_add(wire_length))
                .filter(|&next| next <= eof)
                .ok_or(OpenError::Damaged)?;
            if next == eof {
                return Ok(());
            }
        }
    }

    /// Check credential availability, account and epoch, then authenticate the
    /// wrapped key and manifest. This reads no stream lengths or frames.
    pub fn open(mut self, credentials: OpenKey<'_>) -> Result<OpenedArchive<R>, OpenError> {
        let content_key = self.content_key(credentials)?;
        let archive_id = &self.header.archive_id;
        let manifest_wire_len = read_length(&mut self.reader)?;
        let mut plaintext = Vec::new();
        open_object(
            &mut self.reader,
            manifest_wire_len,
            FrameOpener::new(&content_key, archive_id, ObjectIndex::Manifest),
            |bytes| plaintext.extend_from_slice(bytes),
        )?;
        let manifest = ArchiveManifest::decode(&plaintext, archive_id)?;
        let manifest_sha256 = Sha256::digest(&plaintext).into();
        let streams_start = self
            .reader
            .stream_position()
            .map_err(|_| OpenError::Damaged)?;
        Ok(OpenedArchive {
            reader: self.reader,
            header: self.header,
            content_key,
            manifest,
            manifest_sha256,
            streams_start,
            layout: None,
        })
    }
}

fn read_length(reader: &mut impl Read) -> Result<u64, OpenError> {
    let mut length = [0; LENGTH_LEN as usize];
    read_exact(reader, &mut length)?;
    Ok(u64::from_le_bytes(length))
}

fn wire_length(plain_length: u64) -> Option<u64> {
    let frames = plain_length.div_ceil(FRAME_PLAIN).max(1);
    plain_length.checked_add(frames * FRAME_OVERHEAD)
}

fn plain_length(wire_length: u64) -> Result<u64, OpenError> {
    if wire_length == 0 || (wire_length - 1) % FRAME_WIRE + 1 < FRAME_OVERHEAD {
        return Err(OpenError::Damaged);
    }
    Ok(wire_length - wire_length.div_ceil(FRAME_WIRE) * FRAME_OVERHEAD)
}

fn open_object(
    reader: &mut impl Read,
    mut remaining: u64,
    mut opener: FrameOpener,
    mut consume: impl FnMut(&[u8]),
) -> Result<(), OpenError> {
    plain_length(remaining)?;
    let mut wire = vec![0; remaining.min(FRAME_WIRE) as usize];
    while remaining != 0 {
        let take = remaining.min(FRAME_WIRE);
        let frame = &mut wire[..take as usize];
        read_exact(reader, frame)?;
        remaining -= take;
        let plaintext = opener
            .open_frame(frame, remaining == 0)
            .map_err(|_| OpenError::Damaged)?;
        consume(&plaintext);
    }
    opener.finish().map_err(|_| OpenError::Damaged)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamObject {
    /// Absolute file offset of the first frame, excluding the length prefix.
    pub offset: u64,
    pub wire_length: u64,
}

pub struct OpenedArchive<R> {
    reader: R,
    header: ArchiveHeader,
    content_key: Zeroizing<[u8; 32]>,
    manifest: ArchiveManifest,
    manifest_sha256: [u8; 32],
    streams_start: u64,
    layout: Option<Vec<StreamObject>>,
}

impl<R: Read + Seek> OpenedArchive<R> {
    pub fn header(&self) -> &ArchiveHeader {
        &self.header
    }

    pub fn manifest(&self) -> &ArchiveManifest {
        &self.manifest
    }

    pub fn manifest_sha256(&self) -> [u8; 32] {
        self.manifest_sha256
    }

    /// The authenticated content key, for callers opening frames in the hub importer.
    pub fn content_key(&self) -> &[u8; 32] {
        &self.content_key
    }

    /// Check that all stream lengths are plausible and end exactly at EOF.
    /// Reads only the eight-byte length fields and seeks past the frames.
    pub fn length_walk(&mut self) -> Result<&[StreamObject], OpenError> {
        if self.layout.is_none() {
            let mut next = self.streams_start;
            let eof = self
                .reader
                .seek(SeekFrom::End(0))
                .map_err(|_| OpenError::Damaged)?;
            let mut layout = Vec::with_capacity(self.manifest.items.len());
            for item in &self.manifest.items {
                let offset = next
                    .checked_add(LENGTH_LEN)
                    .filter(|&n| n <= eof)
                    .ok_or(OpenError::Damaged)?;
                self.reader
                    .seek(SeekFrom::Start(next))
                    .map_err(|_| OpenError::Damaged)?;
                let wire_length = read_length(&mut self.reader)?;
                if plain_length(wire_length)? != item.plain_length {
                    return Err(OpenError::Damaged);
                }
                next = offset
                    .checked_add(wire_length)
                    .filter(|&n| n <= eof)
                    .ok_or(OpenError::Damaged)?;
                layout.push(StreamObject {
                    offset,
                    wire_length,
                });
            }
            if next != eof {
                return Err(OpenError::Damaged);
            }
            self.layout = Some(layout);
        }
        Ok(self.layout.as_deref().unwrap())
    }

    /// Expose a bounded object to the hub importer. Frames aren't yet verified.
    pub fn stream_wire(&mut self, index: usize) -> Result<Take<&mut R>, OpenError> {
        let object = *self.length_walk()?.get(index).ok_or(OpenError::Damaged)?;
        self.reader
            .seek(SeekFrom::Start(object.offset))
            .map_err(|_| OpenError::Damaged)?;
        Ok((&mut self.reader).take(object.wire_length))
    }

    /// Open one stream and check its digest, resuming SHA-256 at the manifest's
    /// floor. Bytes delivered to `consume` are provisional until this succeeds.
    pub fn open_stream(
        &mut self,
        index: usize,
        consume: impl FnMut(&[u8]),
    ) -> Result<(), OpenError> {
        let item = self.manifest.items.get(index).ok_or(OpenError::Damaged)?;
        let mut running = item.running_at_floor().map_err(|_| OpenError::Damaged)?;
        let digest = item.digest;
        let opener = FrameOpener::new(
            &self.content_key,
            &self.header.archive_id,
            ObjectIndex::Stream(index),
        );
        let mut stream = self.stream_wire(index)?;
        let wire_length = stream.limit();
        let mut consume = consume;
        open_object(&mut stream, wire_length, opener, |bytes| {
            running.update(bytes);
            consume(bytes);
        })?;
        if running.finish() != digest {
            return Err(OpenError::Damaged);
        }
        Ok(())
    }

    /// Check the full layout first, then authenticate all stream frames and digests.
    pub fn verify_all(&mut self) -> Result<(), OpenError> {
        self.length_walk()?;
        for index in 0..self.manifest.items.len() {
            self.open_stream(index, |_| {})?;
        }
        Ok(())
    }
}

/// Write an archive sequentially without buffering a stream. The source
/// supplies one frame's worth of bytes at a time, at absolute stream offsets
/// starting at each item's floor. The caller owns publication and durability.
pub fn write_archive(
    writer: &mut impl Write,
    manifest: &ArchiveManifest,
    created_at: u64,
    protection: SealProtection<'_>,
    mut read_range: impl FnMut(&ManifestItem, Range<u64>) -> io::Result<Vec<u8>>,
) -> Result<(), WriteError> {
    let plaintext = manifest.encode().map_err(|_| WriteError::InvalidManifest)?;
    let account_wrap;
    let (protection, wrap_key) = match protection {
        SealProtection::AccountKeys(account) => {
            account_wrap = account_wrap_key(&account, &manifest.archive_id);
            (
                Protection::AccountKeys {
                    account_id: account.account_id,
                    epoch: account.epoch,
                },
                &*account_wrap,
            )
        }
        SealProtection::Password { params, wrap_key } => {
            if !params.allowed() {
                return Err(WriteError::PasswordParams);
            }
            (Protection::Password(params), wrap_key)
        }
    };
    let header = ArchiveHeader {
        archive_id: manifest.archive_id,
        created_at,
        protection,
    };
    let content_key = hub_cut::generate_content_key().map_err(|_| WriteError::Seal)?;
    let mut nonce = [0; WRAP_NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| WriteError::Seal)?;
    writer.write_all(&header.seal(wrap_key, &nonce, &content_key)?)?;

    let sealer = |index| FrameSealer::new(&content_key, &manifest.archive_id, index);
    seal_object(
        writer,
        plaintext.len() as u64,
        sealer(ObjectIndex::Manifest),
        |range| Ok(&plaintext[range.start as usize..range.end as usize]),
    )?;
    drop(plaintext);
    for item in &manifest.items {
        seal_object(
            writer,
            item.plain_length,
            sealer(ObjectIndex::Stream(item.index)),
            |range| read_range(item, item.floor + range.start..item.floor + range.end),
        )?;
    }
    Ok(())
}

fn seal_object<B: AsRef<[u8]>>(
    writer: &mut impl Write,
    plain_len: u64,
    mut sealer: FrameSealer,
    mut load: impl FnMut(Range<u64>) -> io::Result<B>,
) -> Result<(), WriteError> {
    let wire_len = wire_length(plain_len).ok_or(WriteError::InvalidStream)?;
    writer.write_all(&wire_len.to_le_bytes())?;
    let mut start = 0;
    loop {
        let take = (plain_len - start).min(FRAME_PLAIN);
        let end = start + take;
        let last = end == plain_len;
        let plaintext = load(start..end)?;
        if plaintext.as_ref().len() as u64 != take {
            return Err(WriteError::InvalidStream);
        }
        let wire = sealer
            .seal_frame(plaintext.as_ref(), last)
            .map_err(|_| WriteError::Seal)?;
        writer.write_all(&wire)?;
        if last {
            return Ok(());
        }
        start = end;
    }
}

#[cfg(test)]
mod tests;
