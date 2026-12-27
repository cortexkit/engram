use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use engram_core::control::{ControlRecord, RecordBody, RosterState};
use engram_core::wrapper::{parse_wrapper_frame, WrapperFrame};
use serde::Deserialize;
use subc_client_rs::{CallError, CallOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use zeroize::Zeroizing;

use crate::{cloud, cloud_route_error, keystore, EngramState};

type Refusal = (String, String);
const METHOD: &str = "recovery.derived_key";
const PURPOSE: &str = "engram/recovery-copy/v1";

pub(crate) struct RecoverySealKey {
    pub(crate) id: [u8; 16],
    pub(crate) key: Zeroizing<[u8; 32]>,
}

pub(crate) fn uses_vault_key(wire: &[u8]) -> bool {
    parse_wrapper_frame(wire).is_ok_and(|frame| frame.recovery_key_id.is_some())
}

/// What locks the account's current recovery copy, as far as this computer
/// knows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CopySeal {
    /// This computer has not read the current copy yet. A computer that just
    /// joined reads it at its next start or daily check.
    Unread,
    Code,
    Vault([u8; 16]),
}

impl CopySeal {
    /// From this computer's own state, without asking the cloud.
    pub(crate) fn cached(state: &keystore::PersistedState) -> Self {
        state
            .cached_recovery_frame()
            .map_or(Self::Unread, |frame| Self::from(&frame))
    }
}

impl From<&WrapperFrame> for CopySeal {
    fn from(frame: &WrapperFrame) -> Self {
        frame.recovery_key_id.map_or(Self::Code, Self::Vault)
    }
}

/// Whether the account has moved on from `vault`, this computer's recovery key.
/// A key that differs from the copy's is the newer one only on a computer
/// whose key matched that copy before (`last_matched`). Anywhere else, sealing
/// a copy with it would lock the account to a key the person has replaced.
pub(super) fn vault_key_is_outdated(
    vault: [u8; 16],
    copy: CopySeal,
    last_matched: Option<[u8; 16]>,
) -> bool {
    matches!(copy, CopySeal::Vault(copy) if copy != vault && last_matched != Some(copy))
}

pub(super) fn outdated_key_refusal() -> Refusal {
    (
        "recovery_key_outdated".into(),
        "This computer's vault does not have the recovery key that protects your backups now. Import the current recovery key on this computer, then try again.".into(),
    )
}

/// Retire the old code's metadata after caching the current recovery copy
/// sealed with the vault's recovery key.
/// Safe to retry if the daemon stops between the file write and SQLite cleanup.
pub(crate) fn clear_moved_recovery_state(
    store: &engram_store::EngramStore,
    kf: &keystore::KeystoreFile,
    account_id: [u8; 16],
) -> Result<(), Refusal> {
    kf.confirm_genesis_recovery(account_id)
        .map_err(keystore::ceremony_failure)?;
    store
        .clear_superseded_recovery_code(account_id)
        .map_err(crate::store_error)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SealPlan {
    Code,
    Vault([u8; 16]),
}

impl SealPlan {
    pub(crate) fn from_journal(format: Option<u8>, id: Option<[u8; 16]>) -> Result<Self, Refusal> {
        match (format, id) {
            (None | Some(1), None) => Ok(Self::Code),
            (Some(2), Some(id)) => Ok(Self::Vault(id)),
            _ => Err((
                "rotation_wal_invalid".into(),
                "invalid recovery copy seal plan".into(),
            )),
        }
    }

    pub(crate) fn journal_fields(self) -> (Option<u8>, Option<[u8; 16]>) {
        match self {
            Self::Code => (Some(1), None),
            Self::Vault(id) => (Some(2), Some(id)),
        }
    }
}

pub(super) fn key_changed_refusal() -> Refusal {
    (
        "recovery_key_changed".into(),
        "The vault's recovery key changed; review the key change before trying again".into(),
    )
}

pub(crate) fn current_frame(
    target: &cloud::CloudTarget,
    chain: &[ControlRecord],
    roster: &RosterState,
) -> Result<WrapperFrame, Refusal> {
    current_copy(target, chain, roster).map(|(_, frame)| frame)
}

pub(crate) fn named_copy_hash(chain: &[ControlRecord], roster: &RosterState) -> Option<[u8; 32]> {
    chain.iter().rev().find_map(|record| match record.body {
        RecordBody::KeyRotate {
            new_wrapper_locator,
            new_wrapper_ct_hash,
            ..
        }
        | RecordBody::RecoveryRenew {
            new_wrapper_locator,
            new_wrapper_ct_hash,
            ..
        } if new_wrapper_locator == roster.wrapper_locator => Some(new_wrapper_ct_hash),
        _ => None,
    })
}

pub(super) fn current_copy(
    target: &cloud::CloudTarget,
    chain: &[ControlRecord],
    roster: &RosterState,
) -> Result<(Vec<u8>, WrapperFrame), Refusal> {
    let wire = target
        .get_wrapper_as_device(&roster.wrapper_locator)
        .map_err(cloud_route_error)?;
    let expected_hash = named_copy_hash(chain, roster);
    wire.filter(|wire| expected_hash.is_none_or(|hash| blake3::hash(wire).as_bytes() == &hash))
        .and_then(|wire| {
            let frame = parse_wrapper_frame(&wire).ok()?;
            (frame.wrapper_epoch == roster.key_epoch).then_some((wire, frame))
        })
        .ok_or((
            "recovery_key_unavailable".into(),
            "The current recovery copy could not be read".into(),
        ))
}

pub(super) fn prevent_legacy_downgrade(
    target: &cloud::CloudTarget,
    chain: &[ControlRecord],
    roster: &RosterState,
) -> Result<(), Refusal> {
    if current_frame(target, chain, roster)?
        .recovery_key_id
        .is_some()
    {
        return Err(("revoke_changed".into(), "Backup recovery moved to the vault while this key change was pending; the old recovery code cannot be restored".into()));
    }
    Ok(())
}

impl EngramState {
    pub(crate) fn choose_recovery_seal(
        &self,
        moved: bool,
    ) -> Result<(SealPlan, Option<RecoverySealKey>), Refusal> {
        match self.recovery_seal_key() {
            Ok(key) => Ok((SealPlan::Vault(key.id), Some(key))),
            Err((code, _)) if code == "recovery_key_missing" && !moved => {
                Ok((SealPlan::Code, None))
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn recovery_seal_key(&self) -> Result<RecoverySealKey, Refusal> {
        #[cfg(test)]
        if !self.connection_file_path.exists() {
            let vaults = TEST_VAULTS.lock().unwrap();
            let own = vaults.get(&self.connection_file_path).copied();
            return decode_reply(own.unwrap_or_else(|| TEST_REPLY.get()));
        }
        if !crate::outgoing::serving() {
            return Err(refusal("unavailable"));
        }
        let path = self.connection_file_path.clone();
        keystore::vault::run(async move {
            // The default consumer obtains engram's own claim from its local
            // registration; the caller's claim must never be forwarded.
            let consumer = SubcConsumer::connect(&path, Default::default())
                .await
                .map_err(|_| refusal("unavailable"))?;
            let reply = consumer
                .call(
                    RouteTarget::ManagementSurface {
                        module_id: "claustrum".into(),
                    },
                    BindIdentity::new("engram-recovery-copy", "claustrum"),
                    request_body(),
                    CallOptions {
                        timeout: Duration::from_secs(10),
                        ..Default::default()
                    },
                )
                .await;
            let result = match reply {
                Ok(body) => decode_reply(&Zeroizing::new(body)),
                Err(CallError::Module(error)) => Err(refusal(&error.code)),
                Err(_) => Err(refusal("unavailable")),
            };
            consumer.close().await;
            result
        })
        .map_err(|_| refusal("unavailable"))?
    }
}

fn request_body() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"method": METHOD, "params": {"purpose": PURPOSE}}))
        .expect("fixed recovery key request")
}

fn refusal(code: &str) -> Refusal {
    match code {
        "no_recovery_key" => (
            "recovery_key_missing".into(),
            "Create your recovery key first".into(),
        ),
        "recovery_key_unreadable" | "not_found" => (
            "recovery_key_unavailable".into(),
            "The vault's recovery key is unavailable".into(),
        ),
        other => {
            if other == "invalid_params" {
                tracing::warn!(
                    code = "invalid_params",
                    "the vault did not accept the request for the recovery key"
                );
            }
            (
                "unavailable".into(),
                "The vault could not derive the recovery key; try again".into(),
            )
        }
    }
}

#[derive(Deserialize)]
struct Reply<'a> {
    #[serde(borrow)]
    result: ReplyResult<'a>,
}

#[derive(Deserialize)]
struct ReplyResult<'a> {
    key_b64url: Option<&'a str>,
    recovery_key_id: Option<&'a str>,
    #[serde(borrow)]
    error: Option<ReplyError<'a>>,
}

#[derive(Deserialize)]
struct ReplyError<'a> {
    code: &'a str,
}

fn decode_reply(body: &[u8]) -> Result<RecoverySealKey, Refusal> {
    let reply: Reply<'_> = serde_json::from_slice(body).map_err(|_| refusal("unavailable"))?;
    if let Some(error) = reply.result.error {
        return Err(refusal(error.code));
    }
    let id = reply
        .result
        .recovery_key_id
        .and_then(engram_core::wire_hex::decode)
        .ok_or_else(|| refusal("unavailable"))?;
    let encoded = reply
        .result
        .key_b64url
        .filter(|text| text.len() == 43)
        .ok_or_else(|| refusal("unavailable"))?;
    let mut decoded = Zeroizing::new([0; 33]);
    let length = URL_SAFE_NO_PAD
        .decode_slice(encoded, decoded.as_mut())
        .map_err(|_| refusal("unavailable"))?;
    if length != 32 {
        return Err(refusal("unavailable"));
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&decoded[..32]);
    Ok(RecoverySealKey { id, key })
}

pub(crate) fn vault_genesis(
    account_id: [u8; 16],
    quota: Option<u64>,
    seal_key: RecoverySealKey,
) -> Result<keystore::Keystore, Refusal> {
    use ed25519_dalek::SigningKey;
    use engram_core::control::{self, RecordBody};

    fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Refusal> {
        let mut bytes = Zeroizing::new([0; N]);
        crate::fill_random(bytes.as_mut())?;
        Ok(bytes)
    }

    let keyset_id = *random::<16>()?;
    let device_key = SigningKey::from_bytes(&*random::<32>()?);
    let recovery_key = SigningKey::from_bytes(&*random::<32>()?);
    let public = device_key.verifying_key().to_bytes();
    let device_pseudonym = engram_core::cloud::sync::device_pseudonym(&public);
    let wrapper_locator = *random::<32>()?;
    let bmks = Zeroizing::new([(0, *random::<32>()?)]);
    let genesis = control::sign_record(
        [0; 32],
        0,
        &device_key,
        RecordBody::Genesis {
            account_id,
            keyset_id,
            device_pseudonym,
            recovery_authority_pubkey: recovery_key.verifying_key().to_bytes(),
            bmk_commitment: control::bmk_commitment(&keyset_id, 0, &bmks[0].1),
            wrapper_locator,
            ts: crate::now_micros(),
        },
    );
    let control_head = control::record_hash(&genesis);
    let payload = engram_core::account::build_wrapper_payload(
        &keyset_id,
        &bmks[..],
        &recovery_key,
        &control_head,
    );
    let wrapper_wire = engram_core::wrapper::seal_wrapper_v2(
        &seal_key.key,
        &account_id,
        &keyset_id,
        0,
        seal_key.id,
        *random::<24>()?,
        &payload,
    )
    .map_err(|_| {
        (
            "ceremony_failed".into(),
            "could not seal the recovery copy".into(),
        )
    })?;
    let mut unknown = Default::default();
    keystore::RecoveryRenewalState::matched(seal_key.id).record(&mut unknown);
    drop(seal_key);
    Ok(keystore::Keystore {
        unknown,
        account_id,
        keyset_id,
        device_pseudonym,
        device_seed: device_key.to_bytes(),
        pending_device_seed: None,
        bmks: bmks.to_vec(),
        wrapper_locator,
        control_head,
        control_seq: 0,
        verified_key_epoch: Some(0),
        genesis_wire: control::record_to_bytes(&genesis),
        wrapper_wire,
        roster_devices: vec![(public, device_pseudonym)],
        cloud_purged: false,
        genesis_recovery_confirmed: true,
        account_generation: 0,
        cloud_quota_bytes: quota,
        cloud_account: false,
    })
}

#[cfg(test)]
thread_local! {
    static TEST_REPLY: std::cell::Cell<&'static [u8]> = const {
        std::cell::Cell::new(include_bytes!("tests/recovery-derived-key-v1/no_recovery_key.json"))
    };
}

/// What a computer's vault answers on every thread, by its connection file.
#[cfg(test)]
static TEST_VAULTS: std::sync::Mutex<
    std::collections::BTreeMap<std::path::PathBuf, &'static [u8]>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Like `with_test_reply`, for a call that goes through the management route
/// and so reads the vault on another thread. It holds as long as the process.
#[cfg(test)]
pub(crate) fn set_test_vault(state: &EngramState, body: &'static [u8]) {
    let mut vaults = TEST_VAULTS.lock().unwrap();
    vaults.insert(state.connection_file_path.clone(), body);
}

#[cfg(test)]
pub(crate) fn with_test_reply<T>(body: &'static [u8], run: impl FnOnce() -> T) -> T {
    struct Reset(&'static [u8]);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_REPLY.set(self.0);
        }
    }
    let _reset = Reset(TEST_REPLY.replace(body));
    run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_recovery_seal_wire_matches_frozen_contract() {
        macro_rules! sample {
            ($name:literal) => {
                include_bytes!(concat!("tests/recovery-derived-key-v1/", $name, ".json"))
            };
        }
        assert_eq!(request_body(), sample!("request").trim_ascii_end());
        let success = decode_reply(sample!("success")).unwrap();
        assert_eq!(
            crate::hex16(&success.id),
            "98eb754175c8f03265af4994858466a0"
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(success.key.as_ref()),
            "lu2Ps5UzJvPPp2UoAKu7dtzxdzSeG49qDcFr4DkIt7Y"
        );
        for (wire, code) in [
            (
                sample!("no_recovery_key").as_slice(),
                "recovery_key_missing",
            ),
            (
                sample!("recovery_change_unfinished").as_slice(),
                "unavailable",
            ),
            (sample!("store_error").as_slice(), "unavailable"),
            (
                sample!("recovery_key_unreadable").as_slice(),
                "recovery_key_unavailable",
            ),
            (sample!("not_found").as_slice(), "recovery_key_unavailable"),
            (sample!("invalid_params").as_slice(), "unavailable"),
        ] {
            assert_eq!(decode_reply(wire).err().unwrap().0, code);
        }
    }
}
