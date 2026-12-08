//! Sealed roster metadata; device names are not backup objects.

use serde::{Deserialize, Serialize};

pub const MAX_NAME_SCALARS: usize = 64;
pub const MAX_SEALED_LEN: usize = 512;
const NONCE_LEN: usize = 24;
pub const MIN_SEALED_LEN: usize = NONCE_LEN + crate::fmt::TAG_LEN;

#[derive(Deserialize, Serialize)]
pub struct DeviceNameRecord {
    #[serde(with = "crate::wire_hex")]
    pub device: [u8; 16],
    pub epoch: u32,
    pub sealed: Vec<u8>,
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;

    #[test]
    fn device_name_max_unicode_round_trips_and_ciphertext_is_context_bound() {
        let bmk = [1; 32];
        let keyset = [2; 16];
        let account = [3; 16];
        let device = [4; 16];
        let name = "🌳".repeat(MAX_NAME_SCALARS);
        let mut record = seal(&bmk, &keyset, &account, device, 0, &name).unwrap();
        assert!(record.sealed.len() <= MAX_SEALED_LEN);
        assert_eq!(
            open(&bmk, &keyset, &account, &record).as_deref(),
            Some(name.as_str())
        );
        assert!(open(&[0; 32], &keyset, &account, &record).is_none());
        assert!(open(&bmk, &[0; 16], &account, &record).is_none());
        assert!(open(&bmk, &keyset, &[0; 16], &record).is_none());
        record.device[0] ^= 1;
        assert!(open(&bmk, &keyset, &account, &record).is_none());
        record.device = device;
        record.epoch = 1;
        assert!(open(&bmk, &keyset, &account, &record).is_none());
        record.epoch = 0;
        *record.sealed.last_mut().unwrap() ^= 1;
        assert!(open(&bmk, &keyset, &account, &record).is_none());
    }
}

#[cfg(feature = "client")]
pub use client::{open, seal};

#[cfg(feature = "client")]
mod client {
    use super::*;
    use crate::envelope::{role_key, Role};
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use zeroize::Zeroizing;

    #[derive(Serialize, Deserialize)]
    struct Plaintext<'a> {
        v: u8,
        name: &'a str,
    }

    fn cipher(
        bmk: &[u8; 32],
        keyset_id: &[u8; 16],
        account: &[u8; 16],
        record: &DeviceNameRecord,
    ) -> XChaCha20Poly1305 {
        let key = role_key(
            bmk,
            keyset_id,
            Role::DeviceName,
            account,
            record.epoch,
            &[&record.device],
        );
        XChaCha20Poly1305::new((&*key).into())
    }

    pub fn seal(
        bmk: &[u8; 32],
        keyset_id: &[u8; 16],
        account: &[u8; 16],
        device: [u8; 16],
        epoch: u32,
        name: &str,
    ) -> Option<DeviceNameRecord> {
        if name.is_empty() || name.chars().count() > MAX_NAME_SCALARS {
            return None;
        }
        let mut record = DeviceNameRecord {
            device,
            epoch,
            sealed: Vec::new(),
        };
        let bytes = Zeroizing::new(rmp_serde::to_vec_named(&Plaintext { v: 1, name }).ok()?);
        let mut nonce = [0; NONCE_LEN];
        getrandom::getrandom(&mut nonce).ok()?;
        let ciphertext = cipher(bmk, keyset_id, account, &record)
            .encrypt(XNonce::from_slice(&nonce), bytes.as_slice())
            .ok()?;
        record.sealed.extend_from_slice(&nonce);
        record.sealed.extend_from_slice(&ciphertext);
        (record.sealed.len() <= MAX_SEALED_LEN).then_some(record)
    }

    pub fn open(
        bmk: &[u8; 32],
        keyset_id: &[u8; 16],
        account: &[u8; 16],
        record: &DeviceNameRecord,
    ) -> Option<String> {
        if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&record.sealed.len()) {
            return None;
        }
        let (nonce, ciphertext) = record.sealed.split_at(NONCE_LEN);
        let bytes = Zeroizing::new(
            cipher(bmk, keyset_id, account, record)
                .decrypt(XNonce::from_slice(nonce), ciphertext)
                .ok()?,
        );
        let Plaintext { v, name } = rmp_serde::from_slice(bytes.as_slice()).ok()?;
        (v == 1 && !name.is_empty() && name.chars().count() <= MAX_NAME_SCALARS)
            .then(|| name.to_owned())
    }
}
