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
pub use client::{
    open, open_metadata, seal, seal_metadata, seal_with_machine, ComputerMetadata, Registration,
};

#[cfg(feature = "client")]
mod client {
    use super::*;
    use crate::envelope::{role_key, Role};
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use zeroize::Zeroizing;

    #[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
    pub struct Registration {
        pub fingerprint: String,
        pub enrollment_id: String,
    }

    impl Registration {
        pub fn from_parts(fingerprint: &str, enrollment_id: &str) -> Option<Self> {
            (!fingerprint.is_empty() && !enrollment_id.is_empty()).then(|| Self {
                fingerprint: fingerprint.to_owned(),
                enrollment_id: enrollment_id.to_owned(),
            })
        }
    }

    #[derive(Serialize, Deserialize)]
    struct Plaintext<'a, R> {
        v: u8,
        name: &'a str,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        machine: Option<&'a str>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registration: Option<R>,
    }

    pub struct ComputerMetadata {
        pub name: String,
        pub machine: Option<String>,
        pub registration: Option<Registration>,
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
        seal_with_machine(bmk, keyset_id, account, device, epoch, name, None)
    }

    pub fn seal_with_machine(
        bmk: &[u8; 32],
        keyset_id: &[u8; 16],
        account: &[u8; 16],
        device: [u8; 16],
        epoch: u32,
        name: &str,
        machine: Option<&str>,
    ) -> Option<DeviceNameRecord> {
        seal_plaintext(
            bmk,
            keyset_id,
            account,
            device,
            epoch,
            Plaintext {
                v: 1,
                name,
                machine,
                registration: None,
            },
        )
    }

    pub fn seal_metadata(
        bmk: &[u8; 32],
        keyset_id: &[u8; 16],
        account: &[u8; 16],
        device: [u8; 16],
        epoch: u32,
        metadata: &ComputerMetadata,
    ) -> Option<DeviceNameRecord> {
        seal_plaintext(
            bmk,
            keyset_id,
            account,
            device,
            epoch,
            Plaintext {
                v: 1,
                name: &metadata.name,
                machine: metadata.machine.as_deref(),
                registration: metadata.registration.as_ref(),
            },
        )
    }

    fn seal_plaintext(
        bmk: &[u8; 32],
        keyset_id: &[u8; 16],
        account: &[u8; 16],
        device: [u8; 16],
        epoch: u32,
        plaintext: Plaintext<'_, &Registration>,
    ) -> Option<DeviceNameRecord> {
        if plaintext.name.is_empty() || plaintext.name.chars().count() > MAX_NAME_SCALARS {
            return None;
        }
        let mut record = DeviceNameRecord {
            device,
            epoch,
            sealed: Vec::new(),
        };
        let bytes = Zeroizing::new(rmp_serde::to_vec_named(&plaintext).ok()?);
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
        open_metadata(bmk, keyset_id, account, record).map(|metadata| metadata.name)
    }

    pub fn open_metadata(
        bmk: &[u8; 32],
        keyset_id: &[u8; 16],
        account: &[u8; 16],
        record: &DeviceNameRecord,
    ) -> Option<ComputerMetadata> {
        #[derive(Default, Deserialize)]
        struct OptionalRegistration<'a> {
            fingerprint: Option<&'a str>,
            enrollment_id: Option<&'a str>,
        }

        let bytes = decrypt(bmk, keyset_id, account, record)?;
        let Plaintext {
            v,
            name,
            machine,
            registration,
        } = rmp_serde::from_slice::<Plaintext<'_, OptionalRegistration<'_>>>(&bytes).ok()?;
        (v == 1 && !name.is_empty() && name.chars().count() <= MAX_NAME_SCALARS).then(|| {
            ComputerMetadata {
                name: name.to_owned(),
                machine: machine.map(str::to_owned),
                registration: registration
                    .and_then(|row| Registration::from_parts(row.fingerprint?, row.enrollment_id?)),
            }
        })
    }

    fn decrypt(
        bmk: &[u8; 32],
        keyset_id: &[u8; 16],
        account: &[u8; 16],
        record: &DeviceNameRecord,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&record.sealed.len()) {
            return None;
        }
        let (nonce, ciphertext) = record.sealed.split_at(NONCE_LEN);
        Some(Zeroizing::new(
            cipher(bmk, keyset_id, account, record)
                .decrypt(XNonce::from_slice(nonce), ciphertext)
                .ok()?,
        ))
    }

    #[cfg(test)]
    #[test]
    fn device_name_optional_machine_is_compatible_in_both_directions() {
        #[derive(Deserialize)]
        struct LegacyPlaintext<'a> {
            v: u8,
            name: &'a str,
        }

        let (bmk, keyset, account, device) = ([1; 32], [2; 16], [3; 16], [4; 16]);
        let machine = "0123456789abcdef0123456789abcdef";
        let name = "🌳".repeat(MAX_NAME_SCALARS);
        let record =
            seal_with_machine(&bmk, &keyset, &account, device, 0, &name, Some(machine)).unwrap();
        let bytes = decrypt(&bmk, &keyset, &account, &record).unwrap();
        let legacy: LegacyPlaintext<'_> = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!((legacy.v, legacy.name), (1, name.as_str()));
        let current = open_metadata(&bmk, &keyset, &account, &record).unwrap();
        assert_eq!(current.machine.as_deref(), Some(machine));

        let record = seal(&bmk, &keyset, &account, device, 0, &name).unwrap();
        let current = open_metadata(&bmk, &keyset, &account, &record).unwrap();
        assert_eq!(current.name, name);
        assert_eq!(current.machine, None);
    }

    #[cfg(test)]
    #[test]
    fn device_name_with_registration_fits_and_released_reader_reads_name_and_machine() {
        // The plaintext layout shipped in 0.1.3.
        #[derive(Serialize, Deserialize)]
        struct Plaintext<'a> {
            v: u8,
            name: &'a str,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            machine: Option<&'a str>,
        }

        let (bmk, keyset, account, device) = ([1; 32], [2; 16], [3; 16], [4; 16]);
        let machine = "0123456789abcdef0123456789abcdef";
        let metadata = ComputerMetadata {
            name: "🌳".repeat(MAX_NAME_SCALARS),
            machine: Some(machine.to_owned()),
            registration: Registration::from_parts(machine, "01KPN6DWE00000000000000001"),
        };
        let record = seal_metadata(&bmk, &keyset, &account, device, 0, &metadata).unwrap();
        assert!(record.sealed.len() < MAX_SEALED_LEN);
        let bytes = decrypt(&bmk, &keyset, &account, &record).unwrap();
        let legacy: Plaintext<'_> = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(
            (legacy.v, legacy.name, legacy.machine),
            (1, metadata.name.as_str(), Some(machine))
        );
        let current = open_metadata(&bmk, &keyset, &account, &record).unwrap();
        assert!(current.registration.is_some() && current.registration == metadata.registration);
    }
}
