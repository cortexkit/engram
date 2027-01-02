//! Who may have signed a session record in the cloud.
//!
//! Tokens and ancestry headers name the state of the account they were
//! committed under: `control_head`, a record of the account's signed history.
//! The Worker commits one only if that state is the account's current one and
//! a computer on its list signed the header. So a record stays good after its
//! computer was removed from the account, and it is checked against the list at
//! the state it names, not against today's list.
//!
//! A computer that was removed can't get past this with a new record:
//! - if the record names the removal or anything later, its signer isn't on
//!   that list;
//! - if it names an earlier state than the record before it in the same
//!   conversation does, `require_order` refuses it, because the Worker never
//!   accepted a state other than the current one.
//!
//! One case is left that the record itself can't show: it names a state from
//! before the removal and continues a conversation that nobody has written
//! since then. Only the Worker stops that, because it refuses the key and the
//! outdated state. Somebody would need the removed computer's key and a cloud
//! that helps. Backup manifests have the same limit (see
//! `engram_core::control`).

use crate::{cloud::CloudTarget, keystore::Keystore, TokenReadError};
use ed25519_dalek::VerifyingKey;
use engram_core::control::{ControlRecord, RosterFold};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// A history this fresh says for certain that a key was never on the list.
/// It also keeps a record that names an unknown state from causing a read of
/// the whole history on every attempt.
const FRESH: Duration = Duration::from_secs(30);

type Computers = BTreeMap<[u8; 32], [u8; 16]>;

/// The computers on the account's list at every state of its signed history.
struct SignerHistory {
    states: HashMap<[u8; 32], (u64, Arc<Computers>)>,
    /// Every key that was ever on the list.
    keys: BTreeSet<[u8; 32]>,
    read_at: Instant,
}

impl SignerHistory {
    fn new(chain: &[ControlRecord]) -> Result<Self, engram_core::control::ChainError> {
        let mut fold = RosterFold::default();
        let mut computers = Arc::new(Computers::new());
        let mut states = HashMap::with_capacity(chain.len());
        let mut keys = BTreeSet::new();
        for record in chain {
            fold.push(record)?;
            let state = fold.state();
            if state.devices != *computers {
                computers = Arc::new(state.devices.clone());
                keys.extend(computers.keys().copied());
            }
            states.insert(state.head, (state.head_seq, Arc::clone(&computers)));
        }
        fold.finish()?;
        Ok(Self {
            states,
            keys,
            read_at: Instant::now(),
        })
    }

    fn is_fresh(&self) -> bool {
        self.read_at.elapsed() < FRESH
    }
}

/// The account's history, read once per process and account and shared by every
/// `CloudTarget` of it. Kept with the account's device lease.
#[derive(Default)]
pub(crate) struct SignerCache(Mutex<Option<Arc<SignerHistory>>>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignerError {
    /// The account's history couldn't be read, or doesn't reach the state that
    /// the record names. Says nothing about the record; try again later.
    Unread(String),
    /// No computer that was in the account at that point signed the record.
    Refused(&'static str),
}

impl From<SignerError> for TokenReadError {
    fn from(error: SignerError) -> Self {
        match error {
            SignerError::Unread(message) => Self::Unavailable(message),
            SignerError::Refused(message) => Self::Untrusted(message.into()),
        }
    }
}

impl SignerError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::Unread(message) => message,
            Self::Refused(message) => message.into(),
        }
    }
}

/// How a record's signature was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signer {
    /// By a key on today's list.
    Listed,
    /// By a key that was on the list at this position of the account's history.
    At(u64),
}

/// Checks the signatures of one account's session records.
#[derive(Clone, Copy)]
pub(crate) struct Signers<'a> {
    target: &'a CloudTarget,
    ks: &'a Keystore,
}

impl<'a> Signers<'a> {
    pub(crate) fn new(target: &'a CloudTarget, ks: &'a Keystore) -> Self {
        Self { target, ks }
    }

    /// Check a record that `computer` signed under the account state
    /// `control_head`. `verifies` tells whether a key made the signature, and
    /// `refusal` says what is wrong if none of that computer's did.
    pub(crate) fn check(
        &self,
        computer: [u8; 16],
        control_head: [u8; 32],
        verifies: impl Fn(&VerifyingKey) -> bool,
        refusal: &'static str,
    ) -> Result<Signer, SignerError> {
        let signed = |(key, holder): (&[u8; 32], &[u8; 16])| {
            *holder == computer && VerifyingKey::from_bytes(key).is_ok_and(|key| verifies(&key))
        };
        let listed = &self.ks.roster_devices;
        if listed.iter().any(|(key, holder)| signed((key, holder))) {
            return Ok(Signer::Listed);
        }
        // Today's list is the list at the state this computer has saved.
        if control_head == self.ks.control_head {
            return Err(SignerError::Refused(refusal));
        }
        let history = self.history(|history| history.states.contains_key(&control_head))?;
        let Some((position, computers)) = history.states.get(&control_head) else {
            return Err(SignerError::Unread(
                "a session record names a state of the account that this computer hasn't read yet"
                    .into(),
            ));
        };
        if computers.iter().any(signed) {
            Ok(Signer::At(*position))
        } else {
            Err(SignerError::Refused(refusal))
        }
    }

    /// Unlike `check`, require the key to be on the roster at the named
    /// state even if the signer is listed today. A journal can be checked
    /// without any later session header to supply an ordering check.
    pub(crate) fn check_continuation(
        &self,
        computer: [u8; 16],
        control_head: [u8; 32],
        base_control_head: Option<[u8; 32]>,
        verifies: impl Fn(&VerifyingKey) -> bool,
    ) -> Result<(), SignerError> {
        let current = self.ks.control_head;
        let historical = |head| head != current;
        let history = if historical(control_head) || base_control_head.is_some_and(historical) {
            Some(self.history(|history| {
                (!historical(control_head) || history.states.contains_key(&control_head))
                    && base_control_head
                        .is_none_or(|head| !historical(head) || history.states.contains_key(&head))
            })?)
        } else {
            None
        };
        let unread = || SignerError::Unread("journal control history is unavailable".into());
        let state = |head| {
            history
                .as_ref()
                .and_then(|history| history.states.get(&head))
        };
        let (position, signed) = if control_head == current {
            (
                self.ks.control_seq,
                self.ks.roster_devices.iter().any(|(key, device)| {
                    *device == computer
                        && VerifyingKey::from_bytes(key).is_ok_and(|key| verifies(&key))
                }),
            )
        } else {
            let (position, roster) = state(control_head).ok_or_else(unread)?;
            (
                *position,
                roster.iter().any(|(key, device)| {
                    *device == computer
                        && VerifyingKey::from_bytes(key).is_ok_and(|key| verifies(&key))
                }),
            )
        };
        if !signed {
            return Err(SignerError::Refused(
                "journal signer was not active at its control head",
            ));
        }
        if let Some(base) = base_control_head {
            let base_position = if base == current {
                self.ks.control_seq
            } else {
                state(base).ok_or_else(unread)?.0
            };
            if position < base_position {
                return Err(SignerError::Refused(
                    "journal control head precedes its base token",
                ));
            }
        }
        Ok(())
    }

    /// Check a signature on an object that names no account state itself. Its
    /// exact hash must come from a record that `check` accepted, so any
    /// computer that was ever in the account may have signed it.
    pub(crate) fn check_named(
        &self,
        verifies: impl Fn(&VerifyingKey) -> bool,
        refusal: &'static str,
    ) -> Result<(), SignerError> {
        let signed = |key: &[u8; 32]| VerifyingKey::from_bytes(key).is_ok_and(|key| verifies(&key));
        if self.ks.roster_devices.iter().any(|(key, _)| signed(key)) {
            return Ok(());
        }
        let by_any = |history: &SignerHistory| history.keys.iter().any(signed);
        if by_any(&*self.history(by_any)?) {
            Ok(())
        } else {
            Err(SignerError::Refused(refusal))
        }
    }

    /// Check that a record doesn't name a later account state than the record
    /// that follows it in the same conversation. `next` is the position of that
    /// one, whose signer isn't on today's list. The history then reaches at
    /// least up to `next`, so a state it doesn't have can't be an earlier one.
    pub(crate) fn require_order(
        &self,
        control_head: [u8; 32],
        next: u64,
    ) -> Result<(), SignerError> {
        let history = self.history(|_| true)?;
        if history
            .states
            .get(&control_head)
            .is_some_and(|(position, _)| *position <= next)
        {
            Ok(())
        } else {
            Err(SignerError::Refused(
                "a computer that isn't in the account any more signed this session record under \
                 an outdated account state",
            ))
        }
    }

    /// The history held in memory if it is `enough` or fresh, else a new one.
    fn history(
        &self,
        enough: impl Fn(&SignerHistory) -> bool,
    ) -> Result<Arc<SignerHistory>, SignerError> {
        let unread = |reason: String| {
            SignerError::Unread(format!("the account's history is unread: {reason}"))
        };
        let cache = self
            .target
            .session_runtime(self.ks.account_id)
            .map_err(|error| unread(format!("{error:?}")))?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .signers
            .clone();
        // Held during the read, so sessions that need the history at the same
        // time share one.
        let mut held = cache
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(history) = held
            .as_ref()
            .filter(|history| enough(history) || history.is_fresh())
        {
            return Ok(Arc::clone(history));
        }
        let wires = self
            .target
            .get_chain(&self.ks.account_id, 0)
            .map_err(|error| unread(format!("{error:?}")))?;
        let history = Arc::new(self.verify(&wires).map_err(unread)?);
        *held = Some(Arc::clone(&history));
        Ok(history)
    }

    /// Verify a history from its first record on, and that it continues the one
    /// this computer has saved.
    fn verify(&self, wires: &[Vec<u8>]) -> Result<SignerHistory, String> {
        let chain = wires
            .iter()
            .map(|wire| engram_core::control::record_from_bytes(wire))
            .collect::<Option<Vec<_>>>()
            .ok_or("undecodable account record")?;
        let hashes: Vec<_> = chain
            .iter()
            .map(engram_core::control::record_hash)
            .collect();
        crate::check_persisted_root(&hashes, self.ks.control_seq, self.ks.control_head)
            .map_err(|(_, message)| message)?;
        SignerHistory::new(&chain).map_err(|error| format!("{error:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::object_test_server::Server;
    use ed25519_dalek::{Signer as _, SigningKey};
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};

    const OLD: [u8; 16] = [1; 16];
    const NEW: [u8; 16] = [2; 16];

    /// An account whose first computer added a second one, which then removed
    /// the first. Returns the three states and a keystore of the second one.
    fn account() -> (Vec<ControlRecord>, Keystore, SigningKey) {
        let old = SigningKey::from_bytes(&[11; 32]);
        let new = SigningKey::from_bytes(&[12; 32]);
        let mut ks = crate::session::state::tests::keystore();
        let genesis = sign_record(
            [0; 32],
            0,
            &old,
            RecordBody::Genesis {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                device_pseudonym: OLD,
                recovery_authority_pubkey: SigningKey::from_bytes(&[13; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0; 32],
                ts: 0,
            },
        );
        let add = sign_record(
            record_hash(&genesis),
            1,
            &old,
            RecordBody::RosterAdd {
                new_pubkey: new.verifying_key().to_bytes(),
                device_pseudonym: NEW,
                ts: 0,
            },
        );
        let revoke = sign_record(
            record_hash(&add),
            2,
            &new,
            RecordBody::RosterRevoke {
                revoked_pubkey: old.verifying_key().to_bytes(),
                reason_class: 0,
                ts: 0,
            },
        );
        ks.device_pseudonym = NEW;
        ks.device_seed = new.to_bytes();
        ks.roster_devices = vec![(new.verifying_key().to_bytes(), NEW)];
        ks.control_head = record_hash(&revoke);
        ks.control_seq = 2;
        (vec![genesis, add, revoke], ks, old)
    }

    struct Fixture {
        server: Server,
        ks: Keystore,
        states: Vec<[u8; 32]>,
        old: SigningKey,
        cache: Arc<SignerCache>,
    }

    /// `known` is how many records of the account's history are in memory. The
    /// server answers no request for the rest.
    fn fixture(known: usize) -> Fixture {
        let (chain, ks, old) = account();
        let server = Server::new();
        let cache = server
            .target
            .session_runtime(ks.account_id)
            .unwrap()
            .lock()
            .unwrap()
            .signers
            .clone();
        if known > 0 {
            let history = SignerHistory::new(&chain[..known]).unwrap();
            *cache.0.lock().unwrap() = Some(Arc::new(history));
        }
        Fixture {
            server,
            ks,
            states: chain.iter().map(record_hash).collect(),
            old,
            cache,
        }
    }

    impl Fixture {
        fn signers(&self) -> Signers<'_> {
            Signers::new(&self.server.target, &self.ks)
        }

        /// A record that the removed computer signs under the given state.
        fn check(&self, state: [u8; 32]) -> Result<Signer, SignerError> {
            let signature = self.old.sign(b"record");
            self.signers().check(
                OLD,
                state,
                |key| key.verify_strict(b"record", &signature).is_ok(),
                "bad signature",
            )
        }
    }

    #[test]
    fn a_removed_computers_record_counts_only_under_a_state_that_lists_it() {
        let fixture = fixture(3);
        assert_eq!(fixture.check(fixture.states[0]), Ok(Signer::At(0)));
        assert_eq!(fixture.check(fixture.states[1]), Ok(Signer::At(1)));
        // Signed after the removal, which the record names.
        assert_eq!(
            fixture.check(fixture.states[2]),
            Err(SignerError::Refused("bad signature"))
        );
        // Somebody else's key under a state that lists the computer.
        let forged = SigningKey::from_bytes(&[66; 32]).sign(b"record");
        assert_eq!(
            fixture.signers().check(
                OLD,
                fixture.states[0],
                |key| key.verify_strict(b"record", &forged).is_ok(),
                "bad signature",
            ),
            Err(SignerError::Refused("bad signature"))
        );
    }

    #[test]
    fn an_unread_state_is_no_evidence_against_a_record() {
        // Nothing read yet, and no network.
        assert!(matches!(
            fixture(0).check([9; 32]),
            Err(SignerError::Unread(_))
        ));
        // Read, but the record names a state that isn't in it.
        assert!(matches!(
            fixture(3).check([9; 32]),
            Err(SignerError::Unread(_))
        ));
    }

    /// A shortened history could hide that a computer was removed.
    #[test]
    fn a_history_that_does_not_reach_the_saved_state_is_refused() {
        let (chain, ks, _) = account();
        let wires: Vec<_> = chain.iter().map(record_to_bytes).collect();
        let server = Server::new();
        let signers = Signers::new(&server.target, &ks);
        assert!(signers.verify(&wires).is_ok());
        assert!(signers.verify(&wires[..2]).is_err());
    }

    #[test]
    fn an_older_state_after_a_newer_one_is_refused() {
        let fixture = fixture(3);
        let signers = fixture.signers();
        signers.require_order(fixture.states[0], 1).unwrap();
        signers.require_order(fixture.states[1], 1).unwrap();
        for earlier in [fixture.states[2], [9; 32]] {
            assert!(matches!(
                signers.require_order(earlier, 1),
                Err(SignerError::Refused(_))
            ));
        }
    }

    /// A session whose headers were signed by the given computers under the
    /// given states, oldest first. `anchor` is the sequence of a header that
    /// was checked earlier, where the walk may stop.
    fn walk(
        fixture: &Fixture,
        signed: &[([u8; 16], usize)],
        anchor: Option<usize>,
    ) -> Result<usize, crate::TokenReadError> {
        use engram_core::cloud::token::{AncestryHeader, TokenBody, TokenHints, TOKEN_FMT};
        let ks = &fixture.ks;
        let session_ref = [7; 16];
        let mut hashes = vec![[0; 32]];
        let mut interval = Vec::new();
        for (index, &(holder, state)) in signed.iter().enumerate() {
            let key = if holder == OLD {
                fixture.old.clone()
            } else {
                SigningKey::from_bytes(&ks.device_seed)
            };
            let body = TokenBody {
                fmt: TOKEN_FMT,
                account_id: ks.account_id,
                session_ref,
                term: 1,
                account_generation: 1,
                holder,
                token_seq: index as u64 + 1,
                predecessor_token_hash: [0; 32],
                control_head: fixture.states[state],
                lineage_id: session_ref,
                last_seq: 0,
                fence_epoch: 1,
                folded_commit: None,
                tails: Vec::new(),
                hints: TokenHints {
                    segment_id: session_ref,
                    end_offset: 0,
                    end_hash: [0; 32],
                },
            }
            .header_body_with_predecessor_hash(hashes[index])
            .unwrap();
            let header = AncestryHeader::sign(body, [8; 32], None, &key).unwrap();
            hashes.push(header.hash().unwrap());
            interval.push(crate::hex_bytes(&header.canonical_bytes().unwrap()));
        }
        crate::verified_session_head_header(
            &fixture.server.target,
            ks,
            session_ref,
            &serde_json::json!({
                "tokenSeq": signed.len(),
                "currentHeaderHash": crate::hex32(hashes.last().unwrap()),
                "currentBlobB3": crate::hex32(&[8; 32]),
                "headerInterval": interval,
            }),
            anchor.map(|seq| (seq as u64, hashes[seq])),
            None,
            crate::ObjectReadCaller::Other,
        )
        .map(|_| signed.len())
    }

    #[test]
    fn a_session_accepts_a_removed_computer_only_in_the_order_of_the_accounts_history() {
        let fixture = fixture(3);
        let genuine = [(OLD, 0), (OLD, 1), (NEW, 1), (OLD, 1), (NEW, 2)];
        for anchor in [None, Some(1), Some(2), Some(3), Some(4)] {
            assert_eq!(walk(&fixture, &genuine, anchor).unwrap(), 5, "{anchor:?}");
        }
        // Signed after the removal and backdated, on top of a record that was
        // written after the removal: an anchor there doesn't hide it.
        let backdated = [(OLD, 1), (NEW, 2), (OLD, 1)];
        for anchor in [None, Some(1), Some(2)] {
            assert!(
                matches!(
                    walk(&fixture, &backdated, anchor),
                    Err(crate::TokenReadError::Untrusted(_))
                ),
                "{anchor:?}"
            );
        }
        // Signed after the removal, naming it.
        assert!(matches!(
            walk(&fixture, &[(OLD, 1), (OLD, 2)], None),
            Err(crate::TokenReadError::Untrusted(_))
        ));
        // Without the account's history nothing is known against it.
        let unread = self::fixture(0);
        assert!(matches!(
            walk(&unread, &genuine, None),
            Err(crate::TokenReadError::Unavailable(_))
        ));
    }

    #[test]
    fn a_named_object_may_be_signed_by_any_computer_the_account_had() {
        let signature = SigningKey::from_bytes(&[11; 32]).sign(b"fold");
        let by_old = |key: &VerifyingKey| key.verify_strict(b"fold", &signature).is_ok();
        let known = fixture(3);
        known.signers().check_named(by_old, "bad fold").unwrap();
        assert_eq!(
            known.signers().check_named(|_| false, "bad fold"),
            Err(SignerError::Refused("bad fold"))
        );
        let unread = fixture(0);
        assert!(matches!(
            unread.signers().check_named(by_old, "bad fold"),
            Err(SignerError::Unread(_))
        ));
        assert!(unread.cache.0.lock().unwrap().is_none());
    }
}
