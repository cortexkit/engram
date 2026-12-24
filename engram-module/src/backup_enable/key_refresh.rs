//! Ask the other computers of the account for backup keys that this one lacks.

use super::join::{call_peer, discovery_candidates, PeerReply};
use crate::{
    backup_app::{jobs, request_keys::Refusal},
    backup_join::{
        ports::{LiveModules, Modules},
        REQUEST, STATUS,
    },
    enrollment::key_refresh::{HISTORY_MISMATCH, UPDATE_HERE},
    keystore::KEYS_OUT_OF_DATE_MESSAGE,
    EngramState,
};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

/// How often to see whether keys are missing, and which computers are on.
/// Both are local questions.
const LOOK: Duration = Duration::from_secs(30);
/// How long to leave a computer alone that has answered without keys.
const ASK_AGAIN: Duration = Duration::from_secs(300);
/// The other computer reads the account's history from the cloud first.
const ANSWER_LIMIT: Duration = Duration::from_secs(60);

/// What this computer waits for while it lacks backup keys. It is known again
/// one round after a restart.
#[derive(Default)]
pub(crate) struct KeyRefresh {
    waits_for: Mutex<Wait>,
    wake: tokio::sync::Notify,
}

impl KeyRefresh {
    /// Keys are missing: ask now rather than at the next look.
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    pub(crate) fn sentence(&self) -> String {
        self.waits_for.lock().unwrap().sentence()
    }

    /// Whether the sentence changed.
    fn set(&self, wait: Wait) -> bool {
        let mut current = self.waits_for.lock().unwrap();
        let changed = *current != wait;
        *current = wait;
        changed
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
enum Wait {
    /// Nothing that a person could do something about.
    #[default]
    Answer,
    /// These computers aren't connected. One of them may have the keys.
    TurnOn(Vec<String>),
    /// This computer has backups, but its version can't hand over keys.
    UpdateThere(String),
    UpdateHere,
    /// This computer knows another history of the account.
    Disagree(String),
    /// No paired computer can have the keys.
    Pair,
}

impl Wait {
    fn sentence(&self) -> String {
        const NEEDS: &str = "This computer needs the new backup keys.";
        match self {
            Self::Answer => KEYS_OUT_OF_DATE_MESSAGE.into(),
            Self::TurnOn(names) => {
                let which = match names.as_slice() {
                    [one] => one.clone(),
                    [one, two] => format!("{one} or {two}"),
                    _ => "one of your other computers".into(),
                };
                format!("{NEEDS} It goes on by itself when {which} is on.")
            }
            Self::UpdateThere(name) => format!("{NEEDS} Update CortexKit on {name}."),
            Self::UpdateHere => format!("{NEEDS} Update CortexKit on this computer."),
            Self::Disagree(name) => format!(
                "{NEEDS} This computer and {name} disagree about your backups, so it didn't take them."
            ),
            Self::Pair => format!(
                "{NEEDS} In Connected Devices, pair it with a computer that already backs up."
            ),
        }
    }

    /// What to say if several computers gave different answers: first what
    /// needs nobody, then what surely helps, then what may help.
    fn rank(&self) -> u8 {
        match self {
            Self::Answer => 0,
            Self::UpdateHere => 1,
            Self::UpdateThere(_) => 2,
            Self::TurnOn(_) => 3,
            Self::Disagree(_) => 4,
            Self::Pair => 5,
        }
    }

    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::TurnOn(mut names), Self::TurnOn(more)) => {
                names.extend(more);
                Self::TurnOn(names)
            }
            (one, other) if other.rank() < one.rank() => other,
            (one, _) => one,
        }
    }
}

/// How one computer answered, and when it was asked.
type Asked = HashMap<String, (Instant, Wait)>;

pub(crate) async fn run(state: Arc<EngramState>) {
    let mut asked = Asked::new();
    loop {
        let lacks = state.recovery_request_refusal().is_none()
            && jobs::blocking(&state, |state| state.lacks_backup_keys())
                .await
                .unwrap_or(false);
        let wait = if lacks {
            ask_everybody(&state, &mut asked).await
        } else {
            asked.clear();
            Some(Wait::default())
        };
        if wait.is_some_and(|wait| state.key_refresh.set(wait)) && lacks {
            state.backup_activity.notify();
        }
        tokio::select! {
            () = tokio::time::sleep(LOOK) => (),
            () = state.key_refresh.wake.notified() => (),
        }
    }
}

/// Ask the computers that are on, one after the other, until one has given the
/// keys. `None` if it isn't known now which computers there are.
async fn ask_everybody(state: &Arc<EngramState>, asked: &mut Asked) -> Option<Wait> {
    let modules = LiveModules::new(state);
    let computers = modules.computers().await.ok()?.computers;
    let mut wait = Wait::Pair;
    let mut paired = Vec::new();
    for computer in discovery_candidates(computers)? {
        let name = computer.display_name();
        paired.push(computer.fingerprint.clone());
        let recent = asked
            .get(&computer.fingerprint)
            .filter(|(at, _)| at.elapsed() < ASK_AGAIN);
        let answer = if computer.connected == Some(false) {
            Wait::TurnOn(vec![name])
        } else if let Some((_, answer)) = recent {
            answer.clone()
        } else {
            let at = Instant::now();
            match ask(state, &modules, &computer.fingerprint, name).await {
                Answer::Keys => {
                    asked.clear();
                    let _ = jobs::blocking(state, |state| state.refresh_health_cache()).await;
                    state.backup_activity.notify();
                    crate::SESSION_WRITER_WAKE.notify_one();
                    return Some(Wait::default());
                }
                // It was never asked, so it is asked as soon as it is back.
                Answer::Away(wait) => wait,
                Answer::Without(wait) => {
                    asked.insert(computer.fingerprint.clone(), (at, wait.clone()));
                    wait
                }
            }
        };
        wait = wait.join(answer);
    }
    asked.retain(|fingerprint, _| paired.contains(fingerprint));
    Some(wait)
}

enum Answer {
    Keys,
    Away(Wait),
    Without(Wait),
}

async fn ask(
    state: &Arc<EngramState>,
    modules: &LiveModules<'_>,
    fingerprint: &str,
    name: String,
) -> Answer {
    let request = match jobs::blocking(state, |state| state.request_backup_keys()).await {
        Ok(Ok(request)) => request,
        // For example, the vault is locked.
        _ => return Answer::Without(Wait::Answer),
    };
    let reply = tokio::time::timeout(
        ANSWER_LIMIT,
        call_peer(modules, fingerprint, REQUEST, request.params()),
    )
    .await
    .unwrap_or_else(|_| {
        Err(Refusal::new(
            "unavailable",
            "The other computer did not answer",
        ))
    });
    let reply = match reply {
        Ok(reply) => PeerReply(reply),
        Err(error) => {
            return match error.code.as_str() {
                "fed_peer_away" => Answer::Away(Wait::TurnOn(vec![name])),
                // An older version knows only the request for a join. It says
                // so before it looks whether it is in the backup itself.
                "invalid_request" => {
                    let status = call_peer(modules, fingerprint, STATUS, json!({})).await;
                    Answer::Without(match status {
                        Ok(status) if status["inBackup"] == true => Wait::UpdateThere(name),
                        _ => Wait::Pair,
                    })
                }
                HISTORY_MISMATCH => Answer::Without(Wait::Disagree(name)),
                "unavailable" | "too_many_requests" | "store_error" => {
                    Answer::Without(Wait::Answer)
                }
                // It isn't in the backup, or lacks keys itself.
                _ => Answer::Without(Wait::Pair),
            };
        }
    };
    let added = jobs::blocking(state, move |state| {
        let answer = reply.0["refreshBlob"].as_str().unwrap_or_default();
        state.add_answered_keys(&request, answer)
    })
    .await;
    match added {
        Ok(Ok(())) => Answer::Keys,
        Ok(Err((code, _))) if code == HISTORY_MISMATCH => Answer::Without(Wait::Disagree(name)),
        Ok(Err((code, _))) if code == UPDATE_HERE => Answer::Without(Wait::UpdateHere),
        _ => Answer::Without(Wait::Answer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sentence_names_the_computer_that_helps() {
        let on = |names: &[&str]| Wait::TurnOn(names.iter().map(|name| (*name).into()).collect());
        for (answers, sentence) in [
            (
                vec![],
                "In Connected Devices, pair it with a computer that already backs up.",
            ),
            (
                vec![on(&["Studio"])],
                "It goes on by itself when Studio is on.",
            ),
            (
                vec![on(&["Studio"]), Wait::Pair, on(&["Laptop"])],
                "It goes on by itself when Studio or Laptop is on.",
            ),
            (
                vec![on(&["Studio"]), on(&["Laptop"]), on(&["Mini"])],
                "It goes on by itself when one of your other computers is on.",
            ),
            (
                vec![on(&["Studio"]), Wait::UpdateThere("Laptop".into())],
                "Update CortexKit on Laptop.",
            ),
            (vec![Wait::UpdateHere], "Update CortexKit on this computer."),
            (
                vec![Wait::Disagree("Studio".into())],
                "This computer and Studio disagree about your backups, so it didn't take them.",
            ),
            (
                vec![on(&["Studio"]), Wait::Answer],
                "It gets them from one of your other computers by itself.",
            ),
        ] {
            let wait = answers.into_iter().fold(Wait::Pair, Wait::join);
            assert_eq!(
                wait.sentence(),
                format!("This computer needs the new backup keys. {sentence}")
            );
        }
    }
}
