//! Two computers use one entry in the account's backups, after a disk was
//! copied or a copy was restored. The one that stopped gets an entry of its own.
//!
//! No other computer can approve that: the shared entry looks the same from
//! there. So the person confirms it on this computer, while the app that asked
//! is still there. Only then is anything recorded, and from then on the new
//! entry is made in the background like a join, whatever happens to the app.

use super::{
    calls,
    coordinator::{Setup, State},
    join::{self, Attempt},
};
use crate::{
    backup_app::{
        jobs,
        request_keys::{Answer, Refusal, RequestKey},
    },
    enrollment::{
        replace::{FellOut, BACKUP_ADDED},
        unenroll::count,
    },
    operator_confirm, EngramState,
};
use engram_store::EngramStore;
use serde_json::Value;
use std::{future::Future, sync::Arc};
use tokio_util::sync::CancellationToken;

/// The new entry can't upload what was made under the old one, so a backup that
/// still waits here is deleted, and only the uploaded ones stay. The person has
/// to know that before they agree.
fn question(waiting: usize) -> String {
    let backups = match waiting {
        0 => "A new series starts; the backups made so far stay.".to_owned(),
        1 => "Uploaded backups stay; 1 backup not yet uploaded is deleted.".to_owned(),
        waiting => format!(
            "Uploaded backups stay; {} backups not yet uploaded are deleted.",
            count(waiting as u64)
        ),
    };
    format!("Give this computer an entry of its own in your backups? Another computer uses the same one, after a copied disk or a restored copy. {backups}")
}

/// The backups that wait on this computer for their upload.
fn waiting(store: &EngramStore) -> Result<Vec<[u8; 16]>, Refusal> {
    let waiting = store
        .list_unpublished_generations()
        .map_err(crate::store_error)?;
    Ok(waiting.into_iter().map(|backup| backup.pub_id).collect())
}

pub(crate) fn shares_its_entry(state: &EngramState) -> bool {
    state.fell_out() == Some(FellOut::Copied)
}

enum Admitted {
    Known(Answer),
    Ask {
        token: CancellationToken,
        /// The backups that the question says will be deleted.
        waiting: Vec<[u8; 16]>,
        /// The account that the question is about.
        account: Option<[u8; 16]>,
    },
}

/// While this lives, setup says that the question is open. However that ends,
/// for example because the app closed, the page goes back to where it was.
struct Question<'a> {
    state: &'a EngramState,
    key: &'a str,
    /// Why it ended without a yes.
    ended: Option<&'static str>,
}

impl Drop for Question<'_> {
    fn drop(&mut self) {
        if let Some(reason) = self.ended {
            self.state.backup_setup.finished(Setup {
                reason: Some(reason),
                request_key: Some(self.key.into()),
                waiting_backups: calls::waiting_backups(self.state),
                ..Setup::new(State::Copied)
            });
        }
    }
}

/// Ask the person at this computer, and start if they agree.
pub(crate) async fn start<F>(
    state: &Arc<EngramState>,
    mut params: Value,
    confirm: impl FnOnce(String) -> F,
) -> Answer
where
    F: Future<Output = Result<(), operator_confirm::Refusal>>,
{
    let invalid = || Refusal::new("invalid_request", "This takes only a requestKey.");
    let key = params["requestKey"]
        .as_str()
        .ok_or_else(invalid)?
        .to_owned();
    if params.as_object().is_none_or(|object| object.len() != 1) {
        return Err(invalid());
    }
    let binding = Arc::new(RequestKey::parse(join::JOIN, &mut params)?);
    let admitted = {
        let _admission = state.backup_setup.admission.lock().await;
        let (binding, key) = (Arc::clone(&binding), key.clone());
        jobs::blocking(state, move |state| admit(state, &binding, &key)).await??
    };
    let (token, waiting, account) = match admitted {
        Admitted::Known(answer) => return answer,
        Admitted::Ask {
            token,
            waiting,
            account,
        } => (token, waiting, account),
    };
    let text = question(waiting.len());
    let mut question = Question {
        state,
        key: &key,
        ended: Some("interrupted"),
    };
    let answer = tokio::select! {
        biased;
        () = token.cancelled() => None,
        answer = confirm(text) => Some(answer),
    };
    question.ended = Some(match answer {
        None => "cancelled",
        Some(Err(refusal)) => why_not(&refusal),
        Some(Ok(())) => {
            // From here on the app isn't needed any more: this task ends the
            // question, also if the call is dropped now.
            question.ended = None;
            return tokio::spawn(agreed(
                Arc::clone(state),
                binding,
                key.clone(),
                token,
                waiting,
                account,
            ))
            .await
            .unwrap_or_else(|_| {
                Err(Refusal::new(
                    "internal",
                    "The new entry could not be started",
                ))
            });
        }
    });
    drop(question);
    Ok(calls::reply(state.backup_setup.snapshot()))
}

async fn agreed(
    state: Arc<EngramState>,
    binding: Arc<RequestKey>,
    key: String,
    token: CancellationToken,
    asked_about: Vec<[u8; 16]>,
    account: Option<[u8; 16]>,
) -> Answer {
    let mut question = Question {
        state: &state,
        key: &key,
        ended: Some("internal"),
    };
    let _admission = state.backup_setup.admission.lock().await;
    if token.is_cancelled() {
        question.ended = Some("cancelled");
    } else {
        let key = key.clone();
        let recorded = jobs::blocking(&state, move |state| {
            if calls::enrolled_account(state) != account {
                return Err(crate::approval::account_changed().into());
            }
            record(state, &binding, key, token, asked_about)
        });
        question.ended = (!recorded.await??).then_some(BACKUP_ADDED);
    }
    drop(question);
    Ok(calls::reply(state.backup_setup.snapshot()))
}

fn why_not(refusal: &operator_confirm::Refusal) -> &'static str {
    match (refusal.code, refusal.reason()) {
        // The daemon calls it a decline, too, if the app that asked is gone. It
        // also declines by itself for half a minute after a person said no.
        (_, Some("route_closed" | "module_closed")) => "interrupted",
        (_, Some("timeout")) => "timed_out",
        ("operator_declined", _) => "declined",
        _ if refusal.daemon_code == operator_confirm::TIMED_OUT => "timed_out",
        _ => "nobody_can_confirm",
    }
}

/// Nothing is recorded before the person agrees, so a question that got no yes
/// can be asked again, also with the same request key.
fn admit(state: &Arc<EngramState>, binding: &RequestKey, key: &str) -> Result<Admitted, Refusal> {
    let scope = calls::ledger(state)?;
    if let Some(answer) = binding.replay(&scope)? {
        return Ok(Admitted::Known(answer));
    }
    let current = state.backup_setup.snapshot();
    if state.backup_setup.busy() {
        return Ok(Admitted::Known(
            if current.request_key.as_deref() == Some(key) {
                Ok(calls::reply(current))
            } else {
                Err(calls::with_setup(
                    "already_running",
                    "Backup setup is already running",
                    current,
                ))
            },
        ));
    }
    calls::enrollment(state)?;
    if !shares_its_entry(state) {
        return Err(calls::with_setup(
            "not_ready",
            "This computer has an entry of its own",
            current,
        ));
    }
    let account = calls::enrolled_account(state);
    join::require_nothing_pending(state, &scope, account)?;
    let waiting = waiting(&scope.store)?;
    state
        .backup_setup
        .begin_question(key)
        .map(|token| Admitted::Ask {
            token,
            waiting,
            account,
        })
        .map_err(|setup| {
            calls::with_setup("already_running", "Backup setup is already running", setup)
        })
}

/// Start, unless a backup was made while the question was open. The person
/// didn't agree to delete that one, so nothing is recorded, and they are asked
/// again when they press the button again. One can still be made before the entry
/// is, so the attempt keeps what they agreed to.
fn record(
    state: &Arc<EngramState>,
    binding: &RequestKey,
    key: String,
    token: CancellationToken,
    asked_about: Vec<[u8; 16]>,
) -> Result<bool, Refusal> {
    let scope = calls::ledger(state)?;
    if waiting(&scope.store)?
        .iter()
        .any(|backup| !asked_about.contains(backup))
    {
        return Ok(false);
    }
    let attempt = Attempt::own_entry(state, key, asked_about);
    binding.record_pending(
        &scope,
        serde_json::to_vec(&attempt).map_err(crate::backup_app::request_keys::storage)?,
    )?;
    join::go_on(state, &attempt, token);
    Ok(true)
}

/// Make the entry, or go on where a crash interrupted it. `None` means to try
/// again: the person has agreed, and nothing they could do is missing. Without
/// internet that can go on for days, and the nightly backup is made meanwhile.
pub(super) async fn step(
    state: &Arc<EngramState>,
    attempt: &Attempt,
) -> Result<Option<Setup>, Refusal> {
    let shared = attempt.old_id.clone();
    let agreed = attempt.agreed_to_lose.clone();
    let made = jobs::blocking(state, move |state| {
        let id = calls::enrolled_id(state);
        if id.is_some() && id != shared {
            return Ok(());
        }
        state.make_own_entry(agreed.as_deref())
    })
    .await?;
    Ok(match made {
        Ok(()) => Some(Setup::new(State::On)),
        // The shared entry was taken off the list, so its key can't add
        // anything any more. Another computer has to let this one in.
        Err(_) if state.fell_out() == Some(FellOut::Removed) => {
            Some(join::needs_approval("interrupted"))
        }
        // The person has to agree to lose that one, too.
        Err((code, _)) if code == BACKUP_ADDED => Some(join::needs_approval(BACKUP_ADDED)),
        // Missing keys come from another computer by themselves.
        Err((code, _)) if crate::backup_join::is_permanent(&code) && code != "keys_out_of_date" => {
            Some(join::needs_approval("internal"))
        }
        Err((code, _)) if code == crate::enrollment::key_refresh::HISTORY_MISMATCH => {
            Some(join::needs_approval(join::COMPUTERS_DISAGREE))
        }
        Err(failure) => {
            state
                .backup_setup
                .transition(attempt.progress(join::waiting_on(&failure)));
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_question_names_the_backups_it_deletes_and_fits() {
        for (waiting, says) in [
            (0, "the backups made so far stay."),
            (
                1,
                "Uploaded backups stay; 1 backup not yet uploaded is deleted.",
            ),
            (
                2,
                "Uploaded backups stay; 2 backups not yet uploaded are deleted.",
            ),
            (
                usize::MAX,
                "Uploaded backups stay; 999+ backups not yet uploaded are deleted.",
            ),
        ] {
            let question = question(waiting);
            assert!(question.ends_with(says), "{question}");
            assert_eq!(
                operator_confirm::summary(question.clone()).unwrap(),
                question
            );
        }
    }
}
