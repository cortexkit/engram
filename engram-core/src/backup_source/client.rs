use super::{NONCE_LEN, SEALED_LEN, SIGNATURE_LEN, SOURCE_LEN};
use crate::commit::{AuthenticatedManifest, SignedCommit};
use crate::envelope::{role_key, Role};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

const CONTEXT: &[u8] = b"engram/backup-source/v1";
const BINDING_LEN: usize = CONTEXT.len() + 16 * 4 + 32 + 4;
const PLAINTEXT_LEN: usize = SOURCE_LEN + SIGNATURE_LEN;
const MACHINE_ONLY: u8 = 1;
const WITH_FINGERPRINT: u8 = 3;

/// The backup's source machine and, when confirmed for that machine, its
/// account device fingerprint. The two values are independent identities.
#[derive(Clone, PartialEq, Eq)]
pub struct BackupSource {
    pub machine_id: [u8; 16],
    pub account_fingerprint: Option<[u8; 16]>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("backup source signing key does not match the manifest")]
    SignerMismatch,
    #[error("could not seal backup source")]
    SealFailed,
}

/// Encode sealed bytes for the manifest PUT header. This does not open or
/// authenticate the staged bytes.
pub fn encode_transport(sealed: &[u8; SEALED_LEN]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(SEALED_LEN * 2);
    for byte in sealed {
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

struct Binding {
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    writer_device_id: [u8; 16],
    object_id: [u8; 16],
    commit_hash: [u8; 32],
    key_epoch: u32,
}

impl Binding {
    fn new(
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        object_id: [u8; 16],
        commit: &SignedCommit,
    ) -> Self {
        Self {
            account_id,
            keyset_id,
            writer_device_id: commit.header.writer_device_id,
            object_id,
            commit_hash: commit.commit_hash(),
            key_epoch: commit.header.key_epoch,
        }
    }

    fn bytes(&self) -> [u8; BINDING_LEN] {
        let mut bytes = [0; BINDING_LEN];
        let mut rest = bytes.as_mut_slice();
        for field in [
            CONTEXT,
            &self.account_id,
            &self.keyset_id,
            &self.writer_device_id,
            &self.object_id,
            &self.commit_hash,
            &self.key_epoch.to_be_bytes(),
        ] {
            let (dst, next) = rest.split_at_mut(field.len());
            dst.copy_from_slice(field);
            rest = next;
        }
        bytes
    }

    fn cipher(&self, bmk: &[u8; 32]) -> XChaCha20Poly1305 {
        let key = role_key(
            bmk,
            &self.keyset_id,
            Role::BackupSource,
            &self.account_id,
            self.key_epoch,
            &[&self.object_id],
        );
        XChaCha20Poly1305::new((&*key).into())
    }
}

impl BackupSource {
    fn field(&self) -> Zeroizing<[u8; SOURCE_LEN]> {
        let mut field = Zeroizing::new([0; SOURCE_LEN]);
        field[0] = MACHINE_ONLY;
        field[1..17].copy_from_slice(&self.machine_id);
        if let Some(fingerprint) = self.account_fingerprint.as_ref() {
            field[0] = WITH_FINGERPRINT;
            field[17..].copy_from_slice(fingerprint);
        }
        field
    }

    fn from_field(field: &[u8; SOURCE_LEN]) -> Option<Self> {
        let machine_id = field[1..17].try_into().ok()?;
        let fingerprint = field[17..].try_into().ok()?;
        let account_fingerprint = match field[0] {
            MACHINE_ONLY if fingerprint == [0; 16] => None,
            WITH_FINGERPRINT => Some(fingerprint),
            _ => return None,
        };
        Some(Self {
            machine_id,
            account_fingerprint,
        })
    }
}

/// Seal a known source at capture time. `bmk` is the backup master key for the
/// epoch named by the manifest; `object_id` names that exact manifest object.
pub fn seal(
    bmk: &[u8; 32],
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    object_id: [u8; 16],
    commit: &SignedCommit,
    signer: &SigningKey,
    source: &BackupSource,
) -> Result<[u8; SEALED_LEN], SealError> {
    if !commit.verify(&signer.verifying_key()) {
        return Err(SealError::SignerMismatch);
    }
    let mut nonce = [0; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| SealError::SealFailed)?;
    let binding = Binding::new(account_id, keyset_id, object_id, commit);
    seal_field(bmk, &binding, signer, &source.field(), &nonce)
}

/// Read optional metadata after [`crate::commit::ManifestVerifier`] has
/// authenticated the manifest against the roster at its signed control head.
/// `bmk` is the backup master key for that manifest's epoch. A missing or
/// invalid record never affects the result of reading the manifest itself.
pub fn open(
    bmk: &[u8; 32],
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    root: &AuthenticatedManifest,
    transport: Option<&str>,
) -> Option<BackupSource> {
    let sealed = crate::wire_hex::decode(transport?)?;
    let object_id = root.source_binding_object_id()?;
    let binding = Binding::new(account_id, keyset_id, object_id, root.commit());
    open_sealed(bmk, &binding, root.signer_key(), &sealed)
}

fn signed_message(
    binding: &[u8; BINDING_LEN],
    field: &[u8; SOURCE_LEN],
) -> Zeroizing<[u8; BINDING_LEN + SOURCE_LEN]> {
    let mut message = Zeroizing::new([0; BINDING_LEN + SOURCE_LEN]);
    message[..BINDING_LEN].copy_from_slice(binding);
    message[BINDING_LEN..].copy_from_slice(field);
    message
}

fn seal_field(
    bmk: &[u8; 32],
    binding: &Binding,
    signer: &SigningKey,
    field: &[u8; SOURCE_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], SealError> {
    let aad = binding.bytes();
    let signature = signer.sign(signed_message(&aad, field).as_slice());
    let mut plaintext = Zeroizing::new([0; PLAINTEXT_LEN]);
    plaintext[..SOURCE_LEN].copy_from_slice(field);
    plaintext[SOURCE_LEN..].copy_from_slice(&signature.to_bytes());
    let tag = binding
        .cipher(bmk)
        .encrypt_in_place_detached(XNonce::from_slice(nonce), &aad, plaintext.as_mut())
        .map_err(|_| SealError::SealFailed)?;

    let mut sealed = [0; SEALED_LEN];
    sealed[..NONCE_LEN].copy_from_slice(nonce);
    sealed[NONCE_LEN..NONCE_LEN + PLAINTEXT_LEN].copy_from_slice(plaintext.as_ref());
    sealed[NONCE_LEN + PLAINTEXT_LEN..].copy_from_slice(&tag);
    Ok(sealed)
}

fn open_sealed(
    bmk: &[u8; 32],
    binding: &Binding,
    signer: &VerifyingKey,
    sealed: &[u8; SEALED_LEN],
) -> Option<BackupSource> {
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let (encrypted, tag) = ciphertext.split_at(PLAINTEXT_LEN);
    let mut plaintext = Zeroizing::new([0; PLAINTEXT_LEN]);
    plaintext.copy_from_slice(encrypted);
    let aad = binding.bytes();
    binding
        .cipher(bmk)
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce),
            &aad,
            plaintext.as_mut(),
            Tag::from_slice(tag),
        )
        .ok()?;
    let (field, signature) = plaintext.split_at(SOURCE_LEN);
    let field = field.try_into().ok()?;
    let signature = Signature::from_slice(signature).ok()?;
    signer
        .verify_strict(signed_message(&aad, field).as_slice(), &signature)
        .ok()?;
    BackupSource::from_field(field)
}

#[cfg(test)]
mod tests;
