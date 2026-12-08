//! Deterministic derivation for operations resumed from a journalled seed.

use zeroize::{Zeroize, Zeroizing};

const ROTATION_DERIVATION_CONTEXT: &str = "engram/v1/device-keyed-rotation-resume";

/// Derive rotation bytes from the device secret and public journal inputs.
/// Keep the context and byte order stable so existing journals can resume.
pub fn derive_rotation_bytes<const N: usize>(
    device_seed: &[u8; 32],
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    derivation_seed: &[u8; 32],
    key_epoch: u32,
    label: &[u8],
) -> [u8; N] {
    let mut key = blake3::derive_key(ROTATION_DERIVATION_CONTEXT, device_seed);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    key.zeroize();
    hasher.update(account_id);
    hasher.update(keyset_id);
    hasher.update(&key_epoch.to_le_bytes());
    hasher.update(derivation_seed);
    hasher.update(label);
    let mut output = [0; N];
    hasher.finalize_xof().fill(&mut output);
    output
}

pub struct RecoveryRenewalMaterial {
    pub recovery_signing_seed: Zeroizing<[u8; 32]>,
    pub wrapper_locator: [u8; 32],
    pub wrapper_nonce: [u8; 24],
}

/// Use the current epoch and the same journalled seed on every retry so the
/// caller can reproduce the copy at a locator that may already be bound.
pub fn derive_recovery_renewal(
    device_seed: &[u8; 32],
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    derivation_seed: &[u8; 32],
    key_epoch: u32,
) -> RecoveryRenewalMaterial {
    let derive32 = |label: &[u8]| {
        derive_rotation_bytes(
            device_seed,
            account_id,
            keyset_id,
            derivation_seed,
            key_epoch,
            label,
        )
    };
    RecoveryRenewalMaterial {
        recovery_signing_seed: Zeroizing::new(derive32(b"recovery-renew-signing-seed")),
        wrapper_locator: derive32(b"recovery-renew-wrapper-locator"),
        wrapper_nonce: derive_rotation_bytes(
            device_seed,
            account_id,
            keyset_id,
            derivation_seed,
            key_epoch,
            b"recovery-renew-wrapper-nonce",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_hex::decode;

    const DEVICE: [u8; 32] = [0x21; 32];
    const ACCOUNT: [u8; 16] = [0x32; 16];
    const KEYSET: [u8; 16] = [0x43; 16];
    const JOURNAL: [u8; 32] = [0x54; 32];
    const EPOCH: u32 = 0x1234_5678;

    #[test]
    fn rotation_bytes_match_existing_daemon_journal_derivation() {
        // Fixed output from the daemon's device-keyed rotation recipe, so a
        // pending journal still derives the same material after an upgrade.
        assert_eq!(
            derive_rotation_bytes::<32>(
                &DEVICE,
                &ACCOUNT,
                &KEYSET,
                &JOURNAL,
                EPOCH,
                b"backup-master-key"
            ),
            decode("4d0a0c85c289ab41298794a9feb8a0b5a609b08b5201849b760bcecf3ed9c819").unwrap(),
        );
    }

    #[test]
    fn recovery_renewal_reproduces_its_domain_separated_material() {
        let derive = || derive_recovery_renewal(&DEVICE, &ACCOUNT, &KEYSET, &JOURNAL, EPOCH);
        let first = derive();
        let retry = derive();
        assert_eq!(*first.recovery_signing_seed, *retry.recovery_signing_seed);
        assert_eq!(first.wrapper_locator, retry.wrapper_locator);
        assert_eq!(first.wrapper_nonce, retry.wrapper_nonce);
        assert_eq!(
            *first.recovery_signing_seed,
            decode("b270e3abe49e629ae24224498e8eaf7744a499c4b1ef78593a683a2ac2b687c8").unwrap(),
        );
        assert_eq!(
            first.wrapper_locator,
            decode("695c44b6f445674594e8deea6252e17c3b39278657f6cc82ec06f82985f12eed").unwrap(),
        );
        assert_eq!(
            first.wrapper_nonce,
            decode("65409429f74aeb4fde60ca05924f7faa305c7111635508bd").unwrap(),
        );

        let next_epoch = derive_recovery_renewal(&DEVICE, &ACCOUNT, &KEYSET, &JOURNAL, EPOCH + 1);
        let new_journal = derive_recovery_renewal(&DEVICE, &ACCOUNT, &KEYSET, &[0x55; 32], EPOCH);
        for different in [next_epoch, new_journal] {
            assert_ne!(
                *first.recovery_signing_seed,
                *different.recovery_signing_seed
            );
            assert_ne!(first.wrapper_locator, different.wrapper_locator);
            assert_ne!(first.wrapper_nonce, different.wrapper_nonce);
        }
    }
}
