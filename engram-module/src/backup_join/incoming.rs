use super::{
    ceremony::{check_request, is_permanent, requesting_key, ApprovalError, Ceremony},
    consent,
    ports::{refusal, unavailable, LiveModules, Modules, Refusal, RETRY_AFTER_MS},
    Computer, DAY_MS, REQUEST, RETENTION_MS, STATUS,
};
use crate::{
    backup_app::{
        now_ms,
        request_keys::{Answer, Refusal as CallRefusal},
    },
    enrollment::key_refresh::{requested_account, NOT_LISTED},
    operator_confirm::{quoted_to_fit, width},
    store_error, EngramState,
};
use engram_store::{BackupJoinOffer as Offer, BackupJoinPhase as Phase, EngramStore};
use serde_json::{json, Map, Value};
use std::{sync::Arc, time::Duration};

const HOUR_MS: u64 = 60 * 60 * 1_000;
const POLL: Duration = Duration::from_secs(5);
const MAX_CHALLENGES: u64 = 6;
const MINUTE_MS: u64 = 60 * 1_000;

// While an offer is `Approving`, its code says how far it has come:
// - none: this computer still has to add the other one to the account's list
//   and to seal the answer with the keys;
// - `SEALED`: the answer is ready, and the other computer hasn't read it yet;
// - anything else: the join ended for this reason, and the other computer may
//   still have to come off the list.
// It becomes `Approved` when the answer is handed out. From then on the other
// computer may hold the keys, so only a person may remove it.
//
// An ended one becomes `Failed` and loses its challenge once the other computer is off
// the list. If this computer gave up on that, it keeps the challenge until somebody
// has removed the other one.
const SEALED: &str = "sealed";

/// Whether the join ended here without the answer, and the other computer may still be on
/// the account's list because of it.
fn called_off(offer: &Offer) -> bool {
    offer.challenge_id.is_some() && (ended(offer) || offer.phase == Phase::Failed)
}

/// What a person has to do about computers that a join left on the account's list,
/// after this computer tried in vain for a week to take them off.
pub(crate) fn left_on_list(store: &EngramStore, listed: &[([u8; 32], [u8; 16])]) -> Option<String> {
    let offers = store.unanswered_backup_join_offers().ok()?;
    let mut left = offers
        .iter()
        .filter(|offer| offer.phase == Phase::Failed)
        .filter_map(|offer| {
            let key = requesting_key(&offer.request_blob).ok()?;
            let (_, device) = listed.iter().find(|(listed, _)| *listed == key)?;
            Some((offer, crate::hex16(device)[..8].to_owned()))
        });
    let (offer, id) = left.next()?;
    let sentence = |name: &str| {
        format!(
            "Computer {name} ({id}) never finished joining your backup but is still on its list, \
             so remove it there"
        )
    };
    let [name] = quoted_to_fit(width(&sentence("")), [offer.requester_name.as_str()]);
    Some(sentence(&name))
}

fn ended(offer: &Offer) -> bool {
    offer.phase == Phase::Approving && offer.code.as_deref().is_some_and(|code| code != SEALED)
}

fn sealed(offer: &Offer) -> bool {
    offer.phase == Phase::Approving && offer.code.as_deref() == Some(SEALED)
}

#[derive(Default)]
pub(crate) struct IncomingCoordinator {
    lock: tokio::sync::Mutex<()>,
    wake: tokio::sync::Notify,
    undo_pause: std::sync::Mutex<Pause>,
    key_requests: KeyRequests,
}

/// When each computer last asked for changed keys. Such a request is stored
/// nowhere else, so a restart forgets it.
type KeyRequests = std::sync::Mutex<std::collections::HashMap<String, u64>>;

/// When to try again to take computers off the list. It starts over with the
/// process: a restart is a good moment to try.
#[derive(Default)]
struct Pause {
    until_ms: u64,
    delay_ms: u64,
}

impl Pause {
    fn over(&self, now: u64) -> bool {
        // A clock that was set back must not stretch the pause.
        now >= self.until_ms || self.until_ms - now > self.delay_ms
    }

    fn extend(&mut self, now: u64) {
        self.delay_ms = (self.delay_ms * 2).clamp(MINUTE_MS, 6 * HOUR_MS);
        self.until_ms = now.saturating_add(self.delay_ms);
    }
}

pub(super) fn save(store: &EngramStore, offer: &Offer) -> Result<(), Refusal> {
    store.update_backup_join_offer(offer).map_err(store_error)
}

pub(super) fn finished(offer: &mut Offer, phase: Phase, now: u64) {
    offer.phase = phase;
    offer.finished_at_ms = Some(now);
}

fn waiting(offer: &Offer) -> Value {
    json!({"state": "waiting_for_person", "expiresAtMs": offer.expires_at_ms})
}

fn state_reply(offer: &Offer) -> Value {
    match offer.phase {
        Phase::Pending => waiting(offer),
        Phase::Approving if ended(offer) => {
            json!({"state": "failed", "code": offer.code})
        }
        Phase::Authorized | Phase::Approving | Phase::Approved => json!({"state": "approved"}),
        Phase::Declined => json!({"state": "declined"}),
        Phase::TimedOut => json!({"state": "timed_out"}),
        Phase::Withdrawn => json!({"state": "withdrawn"}),
        Phase::Failed => {
            json!({"state": "failed", "code": offer.code.as_deref().unwrap_or("unavailable")})
        }
    }
}

fn invalid_params() -> Refusal {
    refusal("invalid_request", "Invalid backup join parameters.")
}

fn request_id(params: &Map<String, Value>) -> Result<&str, Refusal> {
    params
        .get("request")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|byte| matches!(byte, b' '..=b'~'))
        })
        .ok_or_else(invalid_params)
}

struct Incoming<'a> {
    store: &'a EngramStore,
    modules: &'a dyn Modules,
    ceremony: &'a dyn Ceremony,
    now: fn() -> u64,
    undo_pause: &'a std::sync::Mutex<Pause>,
    key_requests: &'a KeyRequests,
}

impl Incoming<'_> {
    async fn ready_account(&self) -> Result<Option<[u8; 16]>, Refusal> {
        match self.ceremony.account().await {
            Err((code, _)) if code == "keys_out_of_date" => Ok(None),
            result => result,
        }
    }

    fn offer(&self, id: &str) -> Result<Option<Offer>, Refusal> {
        self.store.backup_join_offer(id).map_err(store_error)
    }

    fn prune(&self) -> Result<(), Refusal> {
        self.store
            .prune_backup_join_offers((self.now)().saturating_sub(RETENTION_MS))
            .map_err(store_error)
    }

    async fn dispatch(&self, computer: Computer, method: &str, params: Value) -> Answer {
        let computers = self.modules.computers().await?;
        let peer = computers.require(&computer)?;
        let params = params.as_object().ok_or_else(invalid_params)?;
        if method == STATUS && params.is_empty() {
            return Ok(json!({"inBackup": self.ready_account().await?.is_some()}));
        }
        if method == REQUEST && params.contains_key("refreshBlob") {
            return self.hand_over_keys(&computer, params).await;
        }
        self.prune()?;
        let id = request_id(params)?;
        let here = computers.here.display_name();
        let paired_through = peer.paired_through();
        let peer = peer.display_name();
        let offer = self.offer(id)?;
        let owns_offer = |offer: &Offer| {
            offer.computer == computer.id && offer.fingerprint == computer.fingerprint
        };
        if method == STATUS && params.len() == 1 {
            return self
                .status(offer.filter(owns_offer))
                .await
                .map_err(Into::into);
        }
        if method != REQUEST || params.len() != 2 {
            return Err(invalid_params().into());
        }
        if params.get("withdraw") == Some(&Value::Bool(true)) {
            let Some(mut offer) = offer.filter(owns_offer) else {
                return Ok(json!({"state": "not_found"}));
            };
            self.withdraw(&mut offer).await?;
            return Ok(state_reply(&offer));
        }
        let blob = params
            .get("requestBlob")
            .and_then(Value::as_str)
            .filter(|blob| blob.len() <= 256)
            .ok_or_else(invalid_params)?;
        let account = self
            .ready_account()
            .await?
            .ok_or_else(|| refusal("not_enrolled", "This computer is not in the backup."))?;
        check_request(blob, account)?;
        if let Some(mut offer) = offer {
            if !owns_offer(&offer) || offer.request_blob != blob {
                return Err(invalid_params().into());
            }
            if offer.phase == Phase::Pending && offer.card_id.is_none() {
                consent::recover_filing(self.modules, self.store, &mut offer, self.now).await?;
            }
            return Ok(state_reply(&offer));
        }

        consent::require_capability(self.modules).await?;
        let now = (self.now)();
        if let Some(first) = self
            .store
            .backup_join_rate_start(&computer.id, now.saturating_sub(HOUR_MS), now)
            .map_err(store_error)?
        {
            let mut error = CallRefusal::new(
                "too_many_requests",
                "This computer has asked to join too often.",
            );
            error.detail[RETRY_AFTER_MS] = json!(first.saturating_add(HOUR_MS).saturating_sub(now));
            return Err(error);
        }
        if let Some(mut older) = self
            .store
            .pending_backup_join_offer(&computer.id)
            .map_err(store_error)?
        {
            self.withdraw(&mut older).await?;
        }
        // A computer works on one join at a time, and it erases the keys of
        // the last one before it starts another. So nobody can read an answer
        // that is still waiting for it.
        for mut older in self
            .store
            .unsettled_backup_join_offers()
            .map_err(store_error)?
        {
            if older.computer == computer.id && older.phase == Phase::Approving && !ended(&older) {
                self.fail(&mut older, "unavailable".into())?;
            }
        }
        let mut offer = Offer {
            request: id.into(),
            computer: computer.id,
            fingerprint: computer.fingerprint,
            request_blob: blob.into(),
            approver_name: here,
            requester_name: peer,
            paired_through,
            created_at_ms: now,
            expires_at_ms: now.saturating_add(DAY_MS),
            card_id: None,
            answer_id: None,
            challenge_id: None,
            phase: Phase::Pending,
            attempts: 0,
            code: None,
            finished_at_ms: None,
        };
        if !self
            .store
            .insert_backup_join_offer(&offer)
            .map_err(store_error)?
        {
            return Err(unavailable().into());
        }
        consent::recover_filing(self.modules, self.store, &mut offer, self.now).await?;
        Ok(state_reply(&offer))
    }

    /// A computer that is in the backup already asks for keys that were made
    /// without it. It gets no card: a person let it in, and the account's list
    /// says whether that still holds. The list isn't enough if a join ended here before
    /// the other computer got its answer, because that one stays on the list
    /// until this computer has taken it off again.
    async fn hand_over_keys(&self, computer: &Computer, params: &Map<String, Value>) -> Answer {
        request_id(params)?;
        let blob = params
            .get("refreshBlob")
            .and_then(Value::as_str)
            .filter(|blob| params.len() == 2 && blob.len() <= 512)
            .ok_or_else(invalid_params)?;
        let (requested, key) = requested_account(blob)?;
        let account = self
            .ready_account()
            .await?
            .ok_or_else(|| refusal("not_enrolled", "This computer is not in the backup."))?;
        if requested != account {
            return Err(refusal(
                "account_mismatch",
                "The request belongs to another backup account.",
            )
            .into());
        }
        let offers = self
            .store
            .unanswered_backup_join_offers()
            .map_err(store_error)?;
        if offers.iter().any(|offer| {
            called_off(offer) && requesting_key(&offer.request_blob).is_ok_and(|asked| asked == key)
        }) {
            return Err(refusal(
                NOT_LISTED,
                "The asking computer never finished joining this backup.",
            )
            .into());
        }
        let now = (self.now)();
        {
            let mut asked = self.key_requests.lock().unwrap();
            // A clock that was set back must not stretch the pause.
            let wait = asked
                .get(&computer.id)
                .and_then(|last| now.checked_sub(*last))
                .and_then(|age| MINUTE_MS.checked_sub(age))
                .filter(|wait| *wait > 0);
            if let Some(wait) = wait {
                let mut error = CallRefusal::new(
                    "too_many_requests",
                    "This computer has asked for the backup keys too often.",
                );
                error.detail[RETRY_AFTER_MS] = json!(wait);
                return Err(error);
            }
            asked.insert(computer.id.clone(), now);
        }
        let answer = self.ceremony.hand_over_keys(blob).await?;
        Ok(json!({"state": "keys", "refreshBlob": &*answer}))
    }

    async fn withdraw(&self, offer: &mut Offer) -> Result<(), Refusal> {
        if offer.phase == Phase::Pending && offer.card_id.is_none() {
            consent::recover_filing(self.modules, self.store, offer, self.now)
                .await
                .map_err(|_| unavailable())?;
            if offer.phase == Phase::Pending && offer.card_id.is_none() {
                return Err(unavailable());
            }
        }
        if offer.phase == Phase::Pending {
            consent::withdraw(self.modules, self.store, offer, (self.now)()).await?;
        }
        if offer.phase == Phase::Authorized {
            // A yes permits the join; only a subsequent read commits the
            // computer to collecting the keys. Until then withdrawal wins.
            let phase = if self.yes_expired(offer) {
                Phase::TimedOut
            } else {
                Phase::Withdrawn
            };
            finished(offer, phase, (self.now)());
            save(self.store, offer)?;
        }
        Ok(())
    }

    async fn status(&self, offer: Option<Offer>) -> Result<Value, Refusal> {
        let Some(mut offer) = offer else {
            return Ok(json!({"state": "not_found"}));
        };
        // The other computer asks while its person waits for the answer. Look
        // now rather than let it wait for this computer's own next look too.
        if offer.phase == Phase::Pending
            && consent::answers(self.modules, self.store, (self.now)())
                .await
                .is_ok()
        {
            offer = self.offer(&offer.request)?.ok_or_else(unavailable)?;
        }
        if offer.phase == Phase::Authorized {
            if self.yes_expired(&offer) {
                finished(&mut offer, Phase::TimedOut, (self.now)());
            } else {
                offer.phase = Phase::Approving;
            }
            save(self.store, &offer)?;
        }
        if offer.phase != Phase::Approved && !sealed(&offer) {
            return Ok(state_reply(&offer));
        }
        let id = offer.challenge_id.as_deref().ok_or_else(unavailable)?;
        match self.ceremony.approve(id).await {
            Ok(answer) => {
                if sealed(&offer) {
                    // Saved before the reply leaves: if the reply gets lost,
                    // the other computer may still have received it.
                    offer.code = None;
                    finished(&mut offer, Phase::Approved, (self.now)());
                    save(self.store, &offer)?;
                }
                Ok(
                    json!({"state": "approved", "challengeBlob": &*answer.challenge, "approveBlob": &*answer.approval}),
                )
            }
            Err(error) if sealed(&offer) => {
                match error {
                    ApprovalError::Retry => return Err(unavailable()),
                    // Go on adding the computer from the start.
                    ApprovalError::FreshChallenge => {
                        offer.challenge_id = None;
                        offer.code = None;
                        save(self.store, &offer)?;
                    }
                    ApprovalError::Failed(code) => self.fail(&mut offer, code)?,
                }
                Ok(state_reply(&offer))
            }
            Err(ApprovalError::FreshChallenge) => Ok(json!({"state": "not_found"})),
            Err(ApprovalError::Failed(code)) => Ok(json!({"state": "failed", "code": code})),
            Err(ApprovalError::Retry) => Err(unavailable()),
        }
    }

    /// Forget the joins that left a computer on the list once it is off.
    async fn forget_removed(&self) -> Result<(), Refusal> {
        let offers = self
            .store
            .unanswered_backup_join_offers()
            .map_err(store_error)?;
        for mut offer in offers {
            if offer.phase == Phase::Failed
                && self.ceremony.listed(&offer.request_blob).await == Ok(false)
            {
                offer.challenge_id = None;
                save(self.store, &offer)?;
            }
        }
        Ok(())
    }

    async fn tick(&self) -> Result<(), Refusal> {
        self.forget_removed().await?;
        self.prune()?;
        let offers = self
            .store
            .unsettled_backup_join_offers()
            .map_err(store_error)?;
        if offers.is_empty() {
            return Ok(());
        }
        let read_at = (self.now)();
        let (read_answers, offers) = if offers.iter().any(|offer| offer.phase == Phase::Pending) {
            let read = consent::answers(self.modules, self.store, read_at)
                .await
                .is_ok();
            (
                read,
                self.store
                    .unsettled_backup_join_offers()
                    .map_err(store_error)?,
            )
        } else {
            (false, offers)
        };
        let undo = self.undo_pause.lock().unwrap().over((self.now)());
        for mut offer in offers {
            let _ = consent::withdraw_duplicate(self.modules, self.store, &mut offer).await;
            match offer.phase {
                Phase::Pending
                    if (read_answers && read_at >= offer.expires_at_ms)
                        || read_at >= offer.expires_at_ms.saturating_add(DAY_MS) =>
                {
                    // This includes unknown ids whose answers have aged out.
                    // No binding survives long enough to authorize such a row.
                    finished(&mut offer, Phase::TimedOut, (self.now)());
                    save(self.store, &offer)?;
                }
                Phase::Pending if read_answers => {
                    if let Ok(computers) = self.modules.computers().await {
                        if computers.require(&owner(&offer)).is_ok() {
                            let (modules, store) = (self.modules, self.store);
                            let _ = if offer.card_id.is_none() {
                                consent::recover_filing(modules, store, &mut offer, self.now).await
                            } else {
                                consent::replace_unknown_card(modules, store, &mut offer, self.now)
                                    .await
                            };
                        }
                    }
                }
                Phase::Authorized if self.yes_expired(&offer) => {
                    finished(&mut offer, Phase::TimedOut, (self.now)());
                    save(self.store, &offer)?;
                }
                Phase::Approving if ended(&offer) => {
                    if undo {
                        self.undo(&mut offer).await?;
                    }
                }
                Phase::Approving if sealed(&offer) => {
                    if self.finished_for(&offer, RETENTION_MS) {
                        self.fail(&mut offer, "unavailable".into())?;
                    }
                }
                Phase::Approving => self.authorize(&mut offer).await?,
                _ => {}
            }
        }
        Ok(())
    }

    fn yes_expired(&self, offer: &Offer) -> bool {
        self.finished_for(offer, DAY_MS)
    }

    fn finished_for(&self, offer: &Offer, age_ms: u64) -> bool {
        offer
            .finished_at_ms
            .is_some_and(|at| (self.now)() >= at.saturating_add(age_ms))
    }

    /// Take the other computer of an ended join off the account's list. If
    /// that isn't possible now, a later tick tries again, for a week.
    async fn undo(&self, offer: &mut Offer) -> Result<(), Refusal> {
        if let Some(id) = offer.challenge_id.as_deref() {
            let undone = self.ceremony.undo(&offer.request_blob, id).await;
            let mut pause = self.undo_pause.lock().unwrap();
            if undone.is_ok() {
                *pause = Pause::default();
                offer.challenge_id = None;
            } else {
                pause.extend((self.now)());
                if !self.finished_for(offer, RETENTION_MS) {
                    return Ok(());
                }
                tracing::warn!(
                    "a computer that never finished joining the backup is still on the account's \
                    list; it can be removed there by hand"
                );
            }
        }
        finished(offer, Phase::Failed, (self.now)());
        save(self.store, offer)
    }

    async fn authorize(&self, offer: &mut Offer) -> Result<(), Refusal> {
        if self.yes_expired(offer) {
            return self.fail(offer, "unavailable".into());
        }
        let err = match self.modules.computers().await {
            Ok(computers) => computers.require(&owner(offer)).err(),
            Err(_) => return Ok(()),
        };
        if let Some((code, _)) = err {
            return if code == "not_paired" {
                self.fail(offer, code)
            } else {
                Ok(())
            };
        }
        let account = match self.ceremony.account().await {
            Ok(Some(account)) => account,
            Ok(None) => return self.fail(offer, "not_enrolled".into()),
            Err((code, _)) if is_permanent(&code) => return self.fail(offer, code),
            Err(_) => return Ok(()),
        };
        if let Err((code, _)) = check_request(&offer.request_blob, account) {
            return self.fail(offer, code);
        }
        if offer.challenge_id.is_none() {
            if offer.attempts >= MAX_CHALLENGES {
                return self.fail(offer, "enrollment_conflict".into());
            }
            let id = match self.ceremony.challenge(&offer.request_blob).await {
                Ok(id) => id,
                Err((code, _)) if is_permanent(&code) => return self.fail(offer, code),
                Err(_) => return Ok(()),
            };
            offer.challenge_id = Some(id);
            offer.attempts += 1;
            save(self.store, offer)?;
        }
        if self.yes_expired(offer) {
            return self.fail(offer, "unavailable".into());
        }
        match self
            .ceremony
            .approve(offer.challenge_id.as_deref().ok_or_else(unavailable)?)
            .await
        {
            Ok(_) => offer.code = Some(SEALED.into()),
            Err(ApprovalError::FreshChallenge) => offer.challenge_id = None,
            Err(ApprovalError::Failed(code)) => return self.fail(offer, code),
            Err(ApprovalError::Retry) => return Ok(()),
        }
        save(self.store, offer)
    }

    fn fail(&self, offer: &mut Offer, code: String) -> Result<(), Refusal> {
        // Without a challenge nothing was signed, so nothing has to be undone.
        let phase = if offer.challenge_id.is_some() {
            Phase::Approving
        } else {
            Phase::Failed
        };
        finished(offer, phase, (self.now)());
        offer.code = Some(code);
        save(self.store, offer)
    }
}

fn owner(offer: &Offer) -> Computer {
    Computer {
        id: offer.computer.clone(),
        fingerprint: offer.fingerprint.clone(),
    }
}

pub(crate) async fn handle(
    state: &Arc<EngramState>,
    computer: Computer,
    method: &str,
    params: Value,
) -> Answer {
    if let Some(refusal) = state.recovery_request_refusal() {
        return Err(refusal.into());
    }
    let store = state.store.as_ref().ok_or_else(unavailable)?;
    let _guard = state.backup_join_incoming.lock.lock().await;
    let reply = Incoming {
        store,
        modules: &LiveModules::new(state),
        ceremony: state,
        now: now_ms,
        undo_pause: &state.backup_join_incoming.undo_pause,
        key_requests: &state.backup_join_incoming.key_requests,
    }
    .dispatch(computer, method, params)
    .await;
    if method == STATUS
        && reply
            .as_ref()
            .is_ok_and(|value| value["state"] == "approved")
    {
        state.backup_join_incoming.wake.notify_one();
    }
    reply
}

pub(crate) async fn run(state: Arc<EngramState>) {
    let Some(store) = state.store.as_ref() else {
        return;
    };
    let modules = LiveModules::new(&state);
    let incoming = Incoming {
        store,
        modules: &modules,
        ceremony: &state,
        now: now_ms,
        undo_pause: &state.backup_join_incoming.undo_pause,
        key_requests: &state.backup_join_incoming.key_requests,
    };
    let mut timer = tokio::time::interval(POLL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = timer.tick() => (),
            () = state.backup_join_incoming.wake.notified() => (),
        }
        if state.recovery_request_refusal().is_none() {
            let _guard = state.backup_join_incoming.lock.lock().await;
            if let Err((code, detail)) = incoming.tick().await {
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(code = %code, detail = %detail, "could not check requests to join backups; trying again later");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
