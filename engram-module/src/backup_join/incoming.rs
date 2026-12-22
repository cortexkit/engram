use super::{
    ceremony::{check_request, is_permanent, ApprovalError, Ceremony},
    consent,
    ports::{refusal, unavailable, LiveModules, Modules, Refusal},
    Computer, DAY_MS, REQUEST, RETENTION_MS, STATUS,
};
use crate::{
    backup_app::{
        now_ms,
        request_keys::{Answer, Refusal as CallRefusal},
    },
    store_error, EngramState,
};
use engram_store::{BackupJoinOffer as Offer, BackupJoinPhase as Phase, EngramStore};
use serde_json::{json, Map, Value};
use std::{sync::Arc, time::Duration};

const HOUR_MS: u64 = 60 * 60 * 1_000;
const POLL: Duration = Duration::from_secs(5);
const MAX_CHALLENGES: u64 = 6;

#[derive(Default)]
pub(crate) struct IncomingCoordinator {
    lock: tokio::sync::Mutex<()>,
    wake: tokio::sync::Notify,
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
        self.prune()?;
        let id = request_id(params)?;
        let here = computers.here.display_name();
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
            .backup_join_rate_start(&computer.id, now.saturating_sub(HOUR_MS))
            .map_err(store_error)?
        {
            let mut error = CallRefusal::new(
                "too_many_requests",
                "This computer has asked to join too often.",
            );
            error.detail["retryAfterMs"] = json!(first.saturating_add(HOUR_MS).saturating_sub(now));
            return Err(error);
        }
        if let Some(mut older) = self
            .store
            .pending_backup_join_offer(&computer.id)
            .map_err(store_error)?
        {
            self.withdraw(&mut older).await?;
        }
        let mut offer = Offer {
            request: id.into(),
            computer: computer.id,
            fingerprint: computer.fingerprint,
            request_blob: blob.into(),
            approver_name: here,
            requester_name: peer,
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
        if offer.phase == Phase::Authorized {
            if self.yes_expired(&offer) {
                finished(&mut offer, Phase::TimedOut, (self.now)());
            } else {
                offer.phase = Phase::Approving;
            }
            save(self.store, &offer)?;
        }
        if offer.phase != Phase::Approved {
            return Ok(state_reply(&offer));
        }
        let id = offer.challenge_id.as_deref().ok_or_else(unavailable)?;
        match self.ceremony.approve(id).await {
            Ok(answer) => Ok(
                json!({"state": "approved", "challengeBlob": &*answer.challenge, "approveBlob": &*answer.approval}),
            ),
            Err(ApprovalError::FreshChallenge) => Ok(json!({"state": "not_found"})),
            Err(ApprovalError::Failed(code)) => Ok(json!({"state": "failed", "code": code})),
            Err(ApprovalError::Retry) => Err(unavailable()),
        }
    }

    async fn tick(&self) -> Result<(), Refusal> {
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
                Phase::Pending if read_answers && offer.card_id.is_none() => {
                    if let Ok(computers) = self.modules.computers().await {
                        if computers.require(&owner(&offer)).is_ok() {
                            let _ = consent::recover_filing(
                                self.modules,
                                self.store,
                                &mut offer,
                                self.now,
                            )
                            .await;
                        }
                    }
                }
                Phase::Authorized if self.yes_expired(&offer) => {
                    finished(&mut offer, Phase::TimedOut, (self.now)());
                    save(self.store, &offer)?;
                }
                Phase::Approving => self.authorize(&mut offer).await?,
                _ => {}
            }
        }
        Ok(())
    }

    fn yes_expired(&self, offer: &Offer) -> bool {
        offer
            .finished_at_ms
            .is_some_and(|yes_at| (self.now)() >= yes_at.saturating_add(DAY_MS))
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
            Ok(_) => finished(offer, Phase::Approved, (self.now)()),
            Err(ApprovalError::FreshChallenge) => offer.challenge_id = None,
            Err(ApprovalError::Failed(code)) => return self.fail(offer, code),
            Err(ApprovalError::Retry) => return Ok(()),
        }
        save(self.store, offer)
    }

    fn fail(&self, offer: &mut Offer, code: String) -> Result<(), Refusal> {
        finished(offer, Phase::Failed, (self.now)());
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
            let _ = incoming.tick().await;
        }
    }
}

#[cfg(test)]
mod tests;
