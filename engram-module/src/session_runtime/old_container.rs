use super::background::{self, RecoveryAttempt};
use super::token::read_verified_session_head;
use crate::*;
use engram_core::cloud::v3::session::Container;
use engram_core::session_index::RunningSha256;
use engram_store::hub_cuts::old_container::{ComparedContainerBinding, ContainerComparison};
use engram_store::{EngramStore, LeasePubOk, LeaseRow, LeaseState, SessionConfirmedState};

const CHECK_ASIDE_MS: u64 = 6 * 60 * 60 * 1_000;
const RETRY_MS: u64 = 30_000;

struct Agrees {
    binding: ComparedContainerBinding,
    state: Option<SessionConfirmedState>,
}

enum Verdict {
    Agrees(Agrees),
    Differs(u64),
    Unavailable,
}

fn compare_head(
    store: &EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    attempt: &ContainerComparison,
    observed: &Container,
) -> Verdict {
    let caller = ObjectReadCaller::LeaseVerify;
    let res = (|| -> Result<Verdict, String> {
        let head = read_verified_session_head(target, ks, session_ref, None, None, caller)
            .map_err(super::token::TokenReadError::into_message)?;
        let Some((blob, token)) = head.token else {
            return Ok(Verdict::Unavailable);
        };
        if observed.head.token_object_id.map(|id| id.0) != Some(blob.object_id)
            || observed.head.token_digest.map(|digest| digest.0) != Some(blob.object_b3())
            || observed.head.seq != token.body.token_seq
            || observed.head.header_hash.map(|hash| hash.0)
                != head.status["currentHeaderHash"]
                    .as_str()
                    .and_then(hex_to_32)
        {
            return Ok(Verdict::Unavailable);
        }
        let last = token.body.last_seq;
        let mut running = std::collections::BTreeMap::new();
        let floors: std::collections::BTreeMap<_, _> = attempt
            .floors()
            .map(|(label, at, state)| (label, (at, state)))
            .collect();
        let mut matched = std::collections::BTreeSet::new();
        let commit = token
            .body
            .folded_commit
            .as_ref()
            .map(|reference| {
                session::state::read_authenticated_commit(target, ks, reference, None, caller)
            })
            .transpose()?;
        let retention = match &commit {
            Some(engram_core::commit::DecodedSessionCommit::V2(commit)) => Some(&commit.body),
            _ => None,
        };
        for signed in retention.iter().flat_map(|state| &state.streams) {
            let (floor, local) = floors
                .get(signed.label.as_str())
                .copied()
                .unwrap_or_default();
            let sha =
                RunningSha256::from_parts(signed.sha_chaining, &signed.sha_tail, signed.floor)
                    .ok_or("invalid signed stream floor")?;
            if signed.floor > floor {
                return Ok(Verdict::Differs(last));
            }
            if signed.floor == floor {
                if local.is_some_and(|local| {
                    local.sha_chaining != sha.chaining_value() || local.sha_tail != sha.tail()
                }) {
                    return Ok(Verdict::Differs(last));
                }
                matched.insert(signed.label.clone());
            }
            running.insert(signed.label.clone(), sha);
        }
        let mut local = store
            .next_container_comparison_record(attempt, 0, last)
            .map_err(|e| e.to_string())?;
        let mut differs = false;
        let walked =
            session::state::visit_records(target, ks, &token.body, None, caller, |seq, record| {
                if background::verification_stopping() {
                    return Err("comparison stopped".into());
                }
                let sha = running.entry(record.stream.clone()).or_default();
                sha.update(&record.bytes);
                let end = sha.len();
                let (floor, midstate) = floors
                    .get(record.stream.as_str())
                    .copied()
                    .unwrap_or_default();
                let floor_agrees = if end == floor {
                    matched.insert(record.stream.clone());
                    midstate.is_none_or(|local| {
                        local.sha_chaining == sha.chaining_value() && local.sha_tail == sha.tail()
                    })
                } else {
                    record.offset >= floor || end < floor
                };
                let records_agree = match local.as_ref() {
                    Some(row) if row.seq < seq => false,
                    Some(row) if row.seq == seq => {
                        let index_agrees =
                            row.index
                                .as_ref()
                                .is_none_or(|(label, start, stop, state)| {
                                    *label == record.stream
                                        && *start == record.offset
                                        && *stop == end
                                        && state.sha_chaining == sha.chaining_value()
                                        && state.sha_tail == sha.tail()
                                });
                        let bytes_agree = match &row.bytes {
                            Some(bytes) => *bytes == session::records::encode(&record)?,
                            None => row.index.is_some(),
                        };
                        local = store
                            .next_container_comparison_record(attempt, seq, last)
                            .map_err(|e| e.to_string())?;
                        index_agrees && bytes_agree
                    }
                    _ => end <= floor,
                };
                if floor_agrees && records_agree {
                    Ok(())
                } else {
                    differs = true;
                    Err("authenticated record differs from local history".into())
                }
            });
        if differs {
            return Ok(Verdict::Differs(last));
        }
        walked?;
        if local.is_some()
            || floors
                .iter()
                .any(|(label, (floor, _))| *floor > 0 && !matched.contains(*label))
        {
            return Ok(Verdict::Differs(last));
        }
        let mut roots = engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
            &token.body,
            None,
        )
        .map_err(|error| format!("invalid protected roots: {error:?}"))?;
        roots.push(blob.object_id);
        roots.extend(super::takeover::session_archive_ids(&head.status)?);
        if let Some(reference) = &token.body.folded_commit {
            roots.extend(
                session::state::fold_refs(target, ks, reference, caller)?
                    .into_iter()
                    .map(|reference| reference.object_id),
            );
        }
        Ok(Verdict::Agrees(Agrees {
            binding: ComparedContainerBinding {
                token_id: blob.object_id,
                token_seq: token.body.token_seq,
                last_seq: last,
                roots,
            },
            state: retention.map(|state| super::fold::confirmed_session_state(state, last)),
        }))
    })();
    res.unwrap_or(Verdict::Unavailable)
}

type Session = [u8; 16];
type RetryKey = (Session, [u8; 16], [u8; 16]);

#[derive(Clone, Copy)]
enum Retry {
    Soon,
    SetAside,
    Empty,
}

impl Retry {
    fn delay(self) -> u64 {
        match self {
            Self::Soon => RETRY_MS,
            Self::SetAside | Self::Empty => CHECK_ASIDE_MS,
        }
    }
}

#[derive(Default)]
pub(super) struct Comparisons {
    due: Arc<std::sync::Mutex<std::collections::HashMap<RetryKey, (u64, Retry)>>>,
}

impl Comparisons {
    pub(super) fn next_due(&self, now: u64) -> Option<u64> {
        self.due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(|&(at, _)| (at > now).then_some(at))
            .min()
    }

    pub(super) fn ready(
        &self,
        store: &EngramStore,
        ks: &keystore::Keystore,
    ) -> Vec<(RetryKey, ContainerComparison)> {
        let now = super::scheduler::session_wait_now_ms();
        let Ok(status) = store.session_old_container_statuses() else {
            return Vec::new();
        };
        let mut due = self
            .due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        due.retain(|(session, _, device), (deadline, _)| {
            *deadline > now && *device == ks.device_pseudonym && status.contains_key(session)
        });
        status
            .into_keys()
            .filter_map(|session| {
                let attempt = store.container_comparison(session, ks.account_id).ok()??;
                let key = (session, attempt.cut(), ks.device_pseudonym);
                let ready = due.get(&key).is_none_or(|(_, reason)| match reason {
                    Retry::Empty => matches!(
                        store.isolated_container_has_live_records(&attempt),
                        Ok(true)
                    ),
                    Retry::SetAside => !attempt.set_aside(),
                    Retry::Soon => false,
                });
                ready.then_some((key, attempt))
            })
            .collect()
    }

    pub(super) fn schedule(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        ready: Vec<(RetryKey, ContainerComparison)>,
        spawner: &dyn background::JobSpawner,
    ) {
        for (key, attempt) in ready {
            let (session, _, device) = key;
            if attempt.account() != ks.account_id || device != ks.device_pseudonym {
                continue;
            }
            let (target, due) = (target.clone(), Arc::clone(&self.due));
            let identity = (ks.account_id, ks.device_pseudonym, ks.control_head);
            spawner.schedule(
                session,
                Box::new(move |state| {
                    let retry = state.compare_old_container(&target, identity, session, attempt);
                    let mut due = due
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(reason) = retry {
                        due.insert(
                            key,
                            (
                                super::scheduler::session_wait_now_ms()
                                    .saturating_add(reason.delay()),
                                reason,
                            ),
                        );
                    } else {
                        due.remove(&key);
                    }
                    RecoveryAttempt::Ready
                }),
            );
        }
    }
}

impl EngramState {
    fn compare_old_container(
        &self,
        target: &cloud::CloudTarget,
        identity: ([u8; 16], [u8; 16], [u8; 32]),
        session: Session,
        attempt: ContainerComparison,
    ) -> Option<Retry> {
        let retry = Some(Retry::Soon);
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return retry;
        };
        let Ok(store) = store.enrollment_scope() else {
            return retry;
        };
        let epoch = kf.subscribe_enrollment_changes();
        let Some(ks) = self.enrollment().filter(|current| {
            !current.cloud_purged
                && (
                    current.account_id,
                    current.device_pseudonym,
                    current.control_head,
                ) == identity
        }) else {
            return retry;
        };
        let proof = Arc::new(std::sync::Mutex::new((attempt.clone(), None)));
        let still_current = {
            let (proof, store, epoch) = (Arc::clone(&proof), store.clone(), epoch.clone());
            move || {
                !epoch.has_changed().unwrap_or(true)
                    && !background::verification_stopping()
                    && proof.lock().is_ok_and(|current| {
                        matches!(
                            store.container_comparison_current(&current.0, current.1),
                            Ok(true)
                        )
                    })
            }
        };
        let target = target
            .clone()
            .for_container_comparison(still_current.clone());
        let res = (|| -> Result<Option<Retry>, ()> {
            use session::device_lease;
            let (_, container) =
                device_lease::read(&target, ks.account_id, session).map_err(|_| ())?;
            let gone = container.as_ref().is_none_or(|container| {
                container.head.seq == 0
                    && container.head.token_object_id.is_none()
                    && container.head.token_digest.is_none()
                    && container.head.header_hash.is_none()
            });
            if attempt.set_aside() && !gone {
                return Ok(Some(Retry::SetAside));
            }
            let (attempt, agreed) = if gone {
                let _enrollment = kf.hold_enrollment();
                if !still_current() {
                    return Err(());
                }
                let after = store
                    .forget_gone_old_container(&attempt)
                    .map_err(|_| ())?
                    .ok_or(())?;
                if !store
                    .isolated_container_has_live_records(&after)
                    .map_err(|_| ())?
                {
                    return Ok(Some(Retry::Empty));
                }
                (after, None)
            } else {
                let Some(container) = &container else {
                    return Err(());
                };
                match compare_head(&store, &target, &ks, session, &attempt, container) {
                    Verdict::Unavailable => return Err(()),
                    Verdict::Differs(through) => {
                        let _enrollment = kf.hold_enrollment();
                        if !still_current() {
                            return Err(());
                        }
                        return Ok(
                            if store
                                .set_old_container_aside(&attempt, through)
                                .map_err(|_| ())?
                            {
                                Some(Retry::SetAside)
                            } else {
                                retry
                            },
                        );
                    }
                    Verdict::Agrees(agreed) => (attempt, Some(agreed)),
                }
            };
            let through = agreed.as_ref().map_or(0, |agreed| agreed.binding.last_seq);
            *proof.lock().map_err(|_| ())? = (attempt.clone(), Some(through));
            let quota = target.get_state(&ks.account_id).map_err(|_| ())?;
            let (used, limit) = (
                quota["used_bytes"].as_u64().ok_or(())?,
                quota["quota_bytes"].as_u64().ok_or(())?,
            );
            let lane = self.session_lane_for(session);
            let _lane = lane.lock().map_err(|_| ())?;
            let runtime = target.session_runtime(ks.account_id).map_err(|_| ())?;
            let bind = (|| -> Result<(), ()> {
                if !still_current() {
                    return Err(());
                }
                if !store
                    .prepare_compared_container_bind(&attempt, through)
                    .map_err(|_| ())?
                {
                    return Err(());
                }
                let term = runtime
                    .lock()
                    .map_err(|_| ())?
                    .bind_compared(&target, ks.account_id, session, container.as_ref())
                    .map_err(|_| ())?;
                #[cfg(test)]
                AFTER_COMPARED_CONTAINER_GRANT
                    .with(|hook| hook.borrow_mut().take().map(|hook| hook()));
                let fence = self.session_handoff_fence_for(session);
                let _fence = fence.lock().map_err(|_| ())?;
                let _enrollment = kf.hold_enrollment();
                let lease = runtime.lock().map_err(|_| ())?;
                if !still_current() || !lease.has_live_binding(session, term) {
                    return Err(());
                }
                let row = LeaseRow {
                    session_ref: session,
                    state: LeaseState::Active,
                    classification_term: Some(term),
                    classification_token_hash: container
                        .as_ref()
                        .and_then(|c| c.head.token_digest.map(|d| d.0)),
                    classification_cloud_durable: Some(agreed.is_some()),
                    pub_ok: if used < limit {
                        LeasePubOk::Ok
                    } else {
                        LeasePubOk::QuotaBlocked
                    },
                    last_token_hash: None,
                    acquire_id: None,
                    ack_through_seq: through,
                    renewal_deadline_unix_ms: lease.renewal_deadline_unix_ms(),
                };
                let binding = agreed.as_ref().map(|a| &a.binding);
                let retention = agreed.as_ref().and_then(|a| a.state.as_ref());
                if !store
                    .activate_compared_container(&attempt, &row, binding, retention)
                    .map_err(|_| ())?
                {
                    return Err(());
                }
                Ok(())
            })();
            if bind.is_err() {
                if let Ok(mut runtime) = runtime.lock() {
                    runtime.invalidate(session);
                }
                let _ = store.drop_old_container_comparison_lease(&attempt);
                return Err(());
            }
            Ok(None)
        })();
        res.unwrap_or(retry)
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static AFTER_COMPARED_CONTAINER_GRANT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}
