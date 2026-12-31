//! Account-authenticated provenance for the unreadable prefix of a session head.

use crate::cloud::v3::session_wire::MAX_NOTE_BYTES;
use crate::envelope::{role_key, Role};
use crate::session_index::{RunningSha256, STREAM_LABEL_MAX};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const VERSION: [u8; 4] = *b"ESP1";
const PURPOSE: &[u8] = b"engram/session-prefix-note";
const NONCE_LEN: usize = 24;
const EPOCH_LEN: usize = size_of::<u32>();
const OVERHEAD: usize = EPOCH_LEN + NONCE_LEN + crate::fmt::TAG_LEN;

/// A clear key selector, authenticated by the key derivation when opened.
pub fn note_epoch(sealed: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(*sealed.first_chunk()?))
}

/// Bytes between this hash state's length and `readable_from` were lost,
/// not deliberately removed. A zero-length state is implicit on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct PrefixProof {
    pub deliberate: RunningSha256,
    pub readable_from: u64,
}

pub type PrefixProofs = BTreeMap<String, PrefixProof>;

pub struct NoteBinding {
    pub account: [u8; 16],
    pub keyset: [u8; 16],
    pub epoch: u32,
    pub session: [u8; 16],
    pub token: [u8; 16],
}

impl NoteBinding {
    fn cipher(&self, bmk: &[u8; 32]) -> XChaCha20Poly1305 {
        let key = role_key(
            bmk,
            &self.keyset,
            Role::SessionPrefixNote,
            &self.account,
            self.epoch,
            &[&self.session],
        );
        XChaCha20Poly1305::new((&*key).into())
    }

    /// Omit entire streams in lexical order when the sealed note would not fit.
    /// The caller must supply a fresh nonce and persist the result for replay.
    pub fn seal(
        &self,
        bmk: &[u8; 32],
        nonce: [u8; NONCE_LEN],
        proofs: &PrefixProofs,
    ) -> Option<Vec<u8>> {
        let mut plain = Zeroizing::new(Vec::new());
        plain.extend_from_slice(&VERSION);
        plain.extend_from_slice(&self.session);
        plain.extend_from_slice(&self.token);
        let header_len = plain.len();
        for (label, proof) in proofs {
            let floor = proof.deliberate.len();
            if label.is_empty()
                || label.len() > STREAM_LABEL_MAX
                || floor >= proof.readable_from
                || (floor == 0 && proof.deliberate != RunningSha256::new())
            {
                continue;
            }
            let hash_len = if floor == 0 {
                0
            } else {
                32 + proof.deliberate.tail().len()
            };
            if plain.len() + 1 + label.len() + 16 + hash_len + OVERHEAD > MAX_NOTE_BYTES {
                continue;
            }
            plain.push(label.len() as u8);
            plain.extend_from_slice(label.as_bytes());
            plain.extend_from_slice(&floor.to_be_bytes());
            plain.extend_from_slice(&proof.readable_from.to_be_bytes());
            if floor != 0 {
                plain.extend_from_slice(&proof.deliberate.chaining_value());
                plain.extend_from_slice(proof.deliberate.tail());
            }
        }
        if plain.len() == header_len {
            return None;
        }
        let tag = self
            .cipher(bmk)
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), PURPOSE, &mut plain)
            .ok()?;
        let mut sealed = Vec::with_capacity(OVERHEAD + plain.len());
        sealed.extend_from_slice(&self.epoch.to_be_bytes());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&plain);
        sealed.extend_from_slice(&tag);
        Some(sealed)
    }

    pub fn open(&self, bmk: &[u8; 32], sealed: &[u8]) -> Option<PrefixProofs> {
        if !(OVERHEAD..=MAX_NOTE_BYTES).contains(&sealed.len()) || note_epoch(sealed)? != self.epoch
        {
            return None;
        }
        let (nonce, rest) = sealed[EPOCH_LEN..].split_at(NONCE_LEN);
        let (ciphertext, tag) = rest.split_at(rest.len() - crate::fmt::TAG_LEN);
        let mut plain = Zeroizing::new(ciphertext.to_vec());
        self.cipher(bmk)
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                PURPOSE,
                &mut plain,
                Tag::from_slice(tag),
            )
            .ok()?;
        self.decode(&plain)
    }

    fn decode(&self, mut plain: &[u8]) -> Option<PrefixProofs> {
        if take(&mut plain, VERSION.len())? != VERSION
            || take(&mut plain, self.session.len())? != self.session
            || take(&mut plain, self.token.len())? != self.token
        {
            return None;
        }
        let mut proofs = PrefixProofs::new();
        while !plain.is_empty() {
            let label_len = usize::from(take(&mut plain, 1)?[0]);
            if !(1..=STREAM_LABEL_MAX).contains(&label_len) {
                return None;
            }
            let label = std::str::from_utf8(take(&mut plain, label_len)?).ok()?;
            let floor = u64::from_be_bytes(take(&mut plain, 8)?.try_into().ok()?);
            let readable_from = u64::from_be_bytes(take(&mut plain, 8)?.try_into().ok()?);
            if floor >= readable_from
                || proofs
                    .last_key_value()
                    .is_some_and(|(k, _)| k.as_str() >= label)
            {
                return None;
            }
            let deliberate = if floor == 0 {
                RunningSha256::new()
            } else {
                RunningSha256::from_parts(
                    take(&mut plain, 32)?.try_into().ok()?,
                    take(&mut plain, (floor % 64) as usize)?,
                    floor,
                )?
            };
            proofs.insert(
                label.to_owned(),
                PrefixProof {
                    deliberate,
                    readable_from,
                },
            );
        }
        (!proofs.is_empty()).then_some(proofs)
    }
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (field, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(field)
}

#[cfg(test)]
mod tests;
