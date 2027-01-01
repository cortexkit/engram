use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use engram_store::{hub_cuts::owner::CutOwner, EngramStore};
use serde_json::{json, Value};

use super::{invalid_field, refusal, Result};
use crate::{owner_call, session_runtime::lane, EngramState};

type Id = [u8; 16];
const ASK_TIMEOUT: Duration = Duration::from_secs(5);
const REFUSAL_PAUSE: Duration = Duration::from_secs(600);
const UNREACHABLE_PAUSE: Duration = Duration::from_secs(60);

pub(crate) fn parse(params: &Value) -> Result<Option<CutOwner>> {
    let (agent_id, claim_epoch) = match (params.get("agentId"), params.get("claimEpoch")) {
        (None, None) => return Ok(None),
        (agent_id, claim_epoch) => (agent_id, claim_epoch),
    };
    let agent_id = agent_id
        .and_then(Value::as_str)
        .filter(|id| (1..=128).contains(&id.len()))
        .ok_or_else(|| invalid_field("agentId"))?;
    let claim_epoch = claim_epoch
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid_field("claimEpoch"))?;
    Ok(Some(CutOwner {
        agent_id: agent_id.into(),
        claim_epoch,
    }))
}

#[derive(Clone, Copy)]
enum Job {
    Asking,
    Wait { until: Instant, retryable: bool },
}

#[derive(Clone, Default)]
pub(crate) struct Checks(Arc<Mutex<HashMap<Id, Job>>>);

impl Checks {
    #[cfg(test)]
    pub(crate) fn backoff(&self, cut: Id) -> Option<(Instant, bool)> {
        match self.0.lock().unwrap().get(&cut) {
            Some(Job::Wait { until, retryable }) => Some((*until, *retryable)),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_asking(&self, cut: Id) -> bool {
        matches!(self.0.lock().unwrap().get(&cut), Some(Job::Asking))
    }

    fn finish(&self, cut: Id, retryable: Option<bool>) {
        let mut jobs = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(retryable) = retryable {
            let pause = if retryable {
                UNREACHABLE_PAUSE
            } else {
                REFUSAL_PAUSE
            };
            jobs.insert(
                cut,
                Job::Wait {
                    until: Instant::now() + pause,
                    retryable,
                },
            );
        } else {
            jobs.remove(&cut);
        }
    }
}

enum Answer {
    Returned,
    NotReturned,
    Unreachable,
}

fn confirms_return(result: &Value, claim_epoch: u64) -> bool {
    result["status"] == "held_here"
        && result
            .get("stale")
            .is_none_or(|stale| stale.as_bool() == Some(false))
        && result["moving"].is_null()
        && result["epoch"]
            .as_u64()
            .is_some_and(|epoch| epoch > claim_epoch)
}

fn ask(connection: &Path, owner: &CutOwner) -> Answer {
    match owner_call::block_on_bounded(
        ASK_TIMEOUT,
        owner_call::call_owner_method(
            connection,
            "entorhinal",
            subc_protocol::BindIdentity::new("engram-cut-owner", "where"),
            "agent.where",
            json!({"agent_id":owner.agent_id}),
        ),
    ) {
        Ok(Ok(Ok(result))) if confirms_return(&result, owner.claim_epoch) => Answer::Returned,
        Ok(Ok(Ok(_))) => Answer::NotReturned,
        Ok(Ok(Err(refusal))) if refusal.code == "unknown_agent" => Answer::NotReturned,
        // Any other refusal says nothing about the owner, for example while
        // Agents and Projects is still starting.
        _ => Answer::Unreachable,
    }
}

fn lift(
    store: &EngramStore,
    registry: &lane::SessionLanes,
    session: Id,
    cut: Id,
    owner: &CutOwner,
) -> std::result::Result<usize, ()> {
    // The old handoff job holds the lane through its lease release. Clear
    // its work before a new writer can bind.
    let sessions = store.sessions_marked_by_cut(cut).map_err(|_| ())?;
    let lanes: Vec<_> = sessions
        .iter()
        .map(|&id| lane::for_session(registry, id))
        .collect();
    let _guards = lanes
        .iter()
        .map(|lane| lane.try_lock())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| ())?;
    store
        .lift_returned_cut(session, cut, owner, &sessions)
        .map_err(|_| ())
}

/// Turn a local handoff refusal into a retry while the cut's owner is checked.
/// The door never waits for the question, a writer lane, or the answer.
pub(super) fn on_refusal(state: &EngramState, session: Id, error: Value) -> Value {
    let Some(store) = state.store.as_ref() else {
        return error;
    };
    let retry = || refusal("lease_acquiring");
    let checks = &state.session_background.cut_owners;
    let mut jobs = checks.0.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    jobs.retain(|_, job| !matches!(job, Job::Wait { until, .. } if now >= *until));
    let cut = match store.session_cut_fence(session) {
        Ok(Some((cut, true))) => cut,
        // The local mark reported by the append may have been lifted while
        // this request was still deciding what to return.
        Ok(_) if error.get("cutId").is_some() => return retry(),
        _ => return error,
    };
    match jobs.get(&cut) {
        Some(
            Job::Asking
            | Job::Wait {
                retryable: true, ..
            },
        ) => return retry(),
        Some(Job::Wait {
            retryable: false, ..
        }) => return error,
        None => {}
    }
    let Ok(Some(owner)) = store.session_cut_owner(cut) else {
        return error;
    };
    jobs.insert(cut, Job::Asking);
    drop(jobs);

    let store = store.clone();
    let connection = state.connection_file_path.clone();
    let running = checks.clone();
    let registry = state.session_lane.clone();
    let job = move || {
        crate::thread_protection::protect_current_thread("cut owner check");
        let next = match ask(&connection, &owner) {
            Answer::NotReturned => Some(false),
            Answer::Unreachable => Some(true),
            Answer::Returned => match lift(&store, &registry, session, cut, &owner) {
                Ok(chats) => {
                    if chats != 0 {
                        tracing::info!(
                            chats,
                            "lifted the handoff marks for chats whose owner came back"
                        );
                        crate::SESSION_WRITER_WAKE.notify_one();
                    }
                    None
                }
                Err(()) => Some(true),
            },
        };
        running.finish(cut, next);
    };
    if std::thread::Builder::new()
        .name("engram-cut-owner".into())
        .spawn(job)
        .is_err()
    {
        checks.finish(cut, Some(true));
    }
    retry()
}
