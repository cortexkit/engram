//! When a computer is removed from the account, the backup keys change, and
//! every other computer lacks the new ones. A computer that has them hands them
//! to one that is still on the account's list, without asking anybody: a person
//! let that computer in once, and nobody has taken that back.
//!
//! Nothing about such a request is stored on either side. The one-time key that
//! opens the answer lives in memory only, so a crash just means asking again.

use super::approval::read_chain;
use super::*;
use engram_core::control::{bmk_commitment, record_hash, record_to_bytes};
use engram_core::enrollment::{refresh, EnrollmentCodecError, EnrollmentTransfer};
use engram_core::jwt::{b64url_decode, b64url_encode};
use zeroize::Zeroizing;

type Refusal = (String, String);

/// The other computer isn't on the account's list.
pub(crate) const NOT_LISTED: &str = "not_in_backup";
/// The two computers know histories of the account that exclude each other.
pub(crate) const HISTORY_MISMATCH: &str = "history_mismatch";
/// The answer comes from a newer version than this one.
pub(crate) const UPDATE_HERE: &str = "update_here";

fn refusal(code: &str, message: &str) -> Refusal {
    (code.into(), message.into())
}

fn unavailable() -> Refusal {
    refusal("unavailable", "The backup keys can't be handed over now.")
}

fn not_in_backup_here() -> Refusal {
    refusal("not_enrolled", "This computer is not in the backup.")
}

fn mismatch() -> Refusal {
    refusal(
        HISTORY_MISMATCH,
        "The two computers know different histories of this backup account.",
    )
}

/// A request that waits for its answer, with the only key that can open it.
pub(crate) struct KeyRequest {
    pub(super) wire: Vec<u8>,
    pub(super) one_time: Zeroizing<[u8; 32]>,
}

impl KeyRequest {
    /// The arguments of `engram.join_request`.
    pub(crate) fn params(&self) -> serde_json::Value {
        json!({
            "request": b64url_encode(blake3::hash(&self.wire).as_bytes()),
            "refreshBlob": b64url_encode(&self.wire),
        })
    }
}

/// The account that a request names and the key of the computer that signed it.
pub(crate) fn requested_account(blob: &str) -> Result<([u8; 16], [u8; 32]), Refusal> {
    open_request(blob).map(|(_, request)| (request.account_id, request.device_key))
}

fn open_request(blob: &str) -> Result<(Vec<u8>, refresh::RefreshRequest), Refusal> {
    b64url_decode(blob)
        .and_then(|wire| {
            let request = refresh::open_request(&wire).ok()?;
            Some((wire, request))
        })
        .ok_or_else(|| refusal("invalid_request", "Invalid request for backup keys."))
}

impl EngramState {
    /// Whether the account's signed history names a key that this computer
    /// lacks. It then can't make a backup that its other computers can read.
    pub(crate) fn lacks_backup_keys(&self) -> bool {
        self.enrollment().is_some_and(|ks| {
            ks.is_cloud_enrollment()
                && !ks.cloud_purged
                && !self.membership.is_removed(ks.device_pseudonym)
                && ks.require_current_bmks().is_err()
        })
    }

    pub(crate) fn request_backup_keys(&self) -> Result<KeyRequest, Refusal> {
        let ks = self.enrollment_checked()?.ok_or_else(unavailable)?;
        let mut one_time = Zeroizing::new([0; 32]);
        fill_random(&mut *one_time)?;
        let public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*one_time)).to_bytes();
        let wire = refresh::sign_request(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            public,
        );
        Ok(KeyRequest { wire, one_time })
    }

    /// Hand every backup key to the computer that made this request, if it is
    /// on the account's list now. The list is read from the cloud first: a
    /// third computer may have taken it off a minute ago.
    pub(crate) fn answer_key_request(&self, blob: &str) -> Result<Zeroizing<String>, Refusal> {
        let (wire, request) = open_request(blob)?;
        // No removal can start or finish here while the answer is made.
        let _guard = ceremony_lock();
        let kf = self.keystore.as_ref().ok_or_else(unavailable)?;
        let store = self.store.as_ref().ok_or_else(unavailable)?;
        let known = self.enrollment_checked().map_err(|_| unavailable())?;
        let ks = known
            .filter(|ks| ks.is_cloud_enrollment() && !ks.cloud_purged)
            .ok_or_else(not_in_backup_here)?;
        if request.account_id != ks.account_id {
            return Err(refusal(
                "account_mismatch",
                "The request belongs to another backup account.",
            ));
        }
        let target = self
            .cloud_target(&serde_json::Value::Null)
            .ok_or_else(unavailable)?;
        sync_chain_settling(&target, &ks, kf).map_err(|_| {
            if self.membership.is_removed(ks.device_pseudonym) {
                not_in_backup_here()
            } else {
                unavailable()
            }
        })?;
        let ks = self
            .enrollment_checked()
            .ok()
            .flatten()
            .filter(|now| now.account_id == ks.account_id)
            .ok_or_else(unavailable)?;
        let (chain, roster) = read_chain(&target, &ks).map_err(|_| unavailable())?;
        let Some(device) = roster.devices.get(&request.device_key) else {
            return Err(refusal(
                NOT_LISTED,
                "The asking computer is not in this backup.",
            ));
        };
        // Its removal is confirmed here and only hasn't reached the cloud yet.
        let being_removed = store
            .revoke_journal()
            .map_err(|_| unavailable())?
            .is_some_and(|journal| journal.target == *device);
        if being_removed {
            return Err(refusal(
                NOT_LISTED,
                "The asking computer is being removed from this backup.",
            ));
        }
        if !chain
            .iter()
            .any(|record| record_hash(record) == request.known_head)
        {
            return Err(mismatch());
        }
        // Only keys that the history names: one made for a change that hasn't
        // reached the cloud yet is nobody's business.
        let mut bmks = Zeroizing::new(Vec::with_capacity(roster.bmk_commitments.len()));
        for (epoch, commitment) in &roster.bmk_commitments {
            let bmk = ks
                .bmk_ref_for_epoch(*epoch)
                .filter(|bmk| bmk_commitment(&ks.keyset_id, *epoch, bmk) == *commitment)
                .ok_or_else(|| {
                    refusal("not_enrolled", "This computer lacks backup keys itself.")
                })?;
            bmks.push((*epoch, *bmk));
        }
        let transfer = EnrollmentTransfer {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            bmks: std::mem::take(&mut *bmks),
            genesis_wire: chain.first().map(record_to_bytes).unwrap_or_default(),
            control_records: chain.iter().map(record_to_bytes).collect(),
            last_data_root: Vec::new(),
            last_control_root: roster.head,
            token_roots: Vec::new(),
            retired_terminal_roots: Vec::new(),
        };
        let mut one_time = Zeroizing::new([0; 32]);
        fill_random(&mut *one_time)?;
        let answer = refresh::seal_answer(
            &wire,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            *one_time,
            &transfer,
        )
        .map_err(|_| unavailable())?;
        tracing::info!(
            n_keys = transfer.bmks.len(),
            "gave the changed backup keys to another computer of the account"
        );
        Ok(Zeroizing::new(b64url_encode(&answer)))
    }

    /// Add the keys from an answer to this computer's own, or change nothing.
    ///
    /// The answer counts only if a computer signed it that the account lists,
    /// if the history in it continues the one this computer knows and still
    /// lists this computer, and if every key is the one that history names.
    pub(crate) fn add_answered_keys(
        &self,
        request: &KeyRequest,
        answer: &str,
    ) -> Result<(), Refusal> {
        let answer = b64url_decode(answer)
            .ok_or(EnrollmentCodecError::Malformed)
            .and_then(|wire| refresh::open_answer(&request.wire, *request.one_time, &wire))
            .map_err(|error| match error {
                EnrollmentCodecError::UnsupportedVersion
                | EnrollmentCodecError::UnsupportedRecordPagesVersion => refusal(
                    UPDATE_HERE,
                    "The other computer answered in a newer version's words.",
                ),
                _ => mismatch(),
            })?;
        let _guard = ceremony_lock();
        let kf = self.keystore.as_ref().ok_or_else(unavailable)?;
        let ks = self.enrollment_checked()?.ok_or_else(unavailable)?;
        let transfer = &answer.transfer;
        let chain = decode_verified_chain(&transfer.control_records).map_err(|_| mismatch())?;
        let roster = engram_core::control::verify_chain(&chain).map_err(|_| mismatch())?;
        let hashes: Vec<_> = chain.iter().map(record_hash).collect();
        check_persisted_root(&hashes, ks.control_seq, ks.control_head).map_err(|_| mismatch())?;
        let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes();
        let agrees = roster.account_id == ks.account_id
            && roster.keyset_id == ks.keyset_id
            && transfer.keyset_id == ks.keyset_id
            && roster.head == transfer.last_control_root
            && roster.devices.get(&own_key) == Some(&ks.device_pseudonym)
            && roster.devices.contains_key(&answer.responder)
            && engram_core::account::verify_transferred_bmks(&roster, &transfer.bmks).is_ok()
            && engram_core::account::bmks_cover_epochs(&transfer.bmks, roster.key_epoch);
        if !agrees {
            return Err(mismatch());
        }
        kf.add_received_keys(ks.account_id, ks.keyset_id, &transfer.bmks)
            .map_err(|error| match error {
                keystore::KeystoreError::Conflict(_) => mismatch(),
                error => crate::keystore::ceremony_failure(error),
            })?;
        tracing::info!("got the changed backup keys from another computer of the account");
        Ok(())
    }
}
