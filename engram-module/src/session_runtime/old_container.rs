use super::background::{self, RecoveryAttempt};
use super::token::read_verified_session_head;
use crate::*;
use engram_core::cloud::v3::session::Container;
use engram_core::session_index::RunningSha256;
use engram_store::hub_cuts::old_container::{
    ComparedContainerBinding, ContainerComparison, ContainerComparisonRecord,
};
use engram_store::{EngramStore, LeasePubOk, LeaseRow, LeaseState, SessionConfirmedState};

mod deletion;
pub(super) use deletion::DeletionPasses;

const CHECK_ASIDE_MS: u64 = 6 * 60 * 60 * 1_000;
const RETRY_MS: u64 = 30_000;
const MAX_RETRY_MS: u64 = 60 * 60 * 1_000;
const LEASE_EXPIRY_MARGIN_MS: u64 = 3_000;

struct Agrees {
    binding: Option<ComparedContainerBinding>,
    state: Option<SessionConfirmedState>,
    ends: std::collections::BTreeMap<String, u64>,
    proofs: engram_core::session_prefix_note::PrefixProofs,
    note: Option<Vec<u8>>,
    tail_records: Vec<(u64, Vec<u8>)>,
}

enum Verdict {
    Agrees(Agrees),
    Differs(u64),
    Unavailable,
}

fn next_live_record(
    store: &EngramStore,
    attempt: &ContainerComparison,
    mut after: u64,
    through: u64,
    floor: impl Fn(&str) -> u64,
) -> Result<Option<ContainerComparisonRecord>, String> {
    while let Some(row) = store
        .next_container_comparison_record(attempt, after, through)
        .map_err(|e| e.to_string())?
    {
        if background::verification_stopping() {
            return Err("comparison stopped".into());
        }
        // A staged copy can still contain records from before a local trim
        // finished cleaning up. They are no longer part of the readable range.
        let hidden = if let Some((stream, _, end, _)) = &row.index {
            *end <= floor(stream)
        } else {
            row.bytes.as_deref().is_some_and(|bytes| {
                engram_core::session_index::parse_record_frame(bytes).is_ok_and(|record| {
                    record
                        .offset
                        .checked_add(record.payload.len() as u64)
                        .is_some_and(|end| end <= floor(record.stream))
                })
            })
        };
        if !hidden {
            return Ok(Some(row));
        }
        after = row.seq;
    }
    Ok(None)
}

fn compare_head(
    store: &EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    attempt: &ContainerComparison,
    observed: &session::device_lease::tails::ObservedContainer,
) -> Verdict {
    let caller = ObjectReadCaller::LeaseVerify;
    let res = (|| -> Result<Verdict, String> {
        let head = read_verified_session_head(target, ks, session_ref, None, None, caller)
            .map_err(super::token::TokenReadError::into_message)?;
        let cloud_tail: Option<engram_core::cloud::v3::journal_wire::TailView> =
            serde_json::from_value(head.status["tail"].clone())
                .map_err(|error| error.to_string())?;
        if cloud_tail.and_then(|tail| tail.object_id()) != observed.tail_id().map(|object| object.0)
        {
            return Ok(Verdict::Unavailable);
        }
        let observed = &observed.container;
        let Some((blob, token)) = head.token.as_ref() else {
            let Some(row) = cloud_tail.filter(|row| row.object.is_some()) else {
                return Ok(Verdict::Unavailable);
            };
            if observed.head.seq != 0
                || super::container_replacement::head_in_status(&head.status).as_ref()
                    != Some(&observed.head)
            {
                return Ok(Verdict::Unavailable);
            }
            return Ok(
                match super::session_tail::read(
                    target,
                    ks,
                    Some(store),
                    session_ref,
                    row,
                    &head,
                    None,
                    caller,
                ) {
                    Ok(Some(tail)) => Verdict::Agrees(Agrees {
                        binding: None,
                        state: None,
                        ends: tail.stream_ends,
                        proofs: Default::default(),
                        note: None,
                        tail_records: tail
                            .records
                            .into_iter()
                            .map(|(seq, record)| {
                                session::records::encode(&record).map(|frame| (seq, frame))
                            })
                            .collect::<Result<_, _>>()?,
                    }),
                    Err(super::session_tail::TailReadError::Fork(_)) => {
                        Verdict::Differs(row.last_seq)
                    }
                    _ => Verdict::Unavailable,
                },
            );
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
        let mut signed_floors = std::collections::BTreeMap::new();
        for signed in retention.iter().flat_map(|state| &state.streams) {
            let (floor, local) = floors
                .get(signed.label.as_str())
                .copied()
                .unwrap_or_default();
            let sha =
                RunningSha256::from_parts(signed.sha_chaining, &signed.sha_tail, signed.floor)
                    .ok_or("invalid signed stream floor")?;
            if signed.floor >= floor {
                // The signed boundary anchors the common suffix. Earlier
                // local records are not evidence of a conflicting cloud copy.
                let local = if signed.floor > floor {
                    let Some(state) = store
                        .session_stream_midstate(session_ref, &signed.label, signed.floor)
                        .map_err(|error| error.to_string())?
                    else {
                        return Ok(Verdict::Differs(last));
                    };
                    Some(state)
                } else {
                    local.cloned()
                };
                if local.as_ref().is_some_and(|local| {
                    local.sha_chaining != sha.chaining_value() || local.sha_tail != sha.tail()
                }) {
                    return Ok(Verdict::Differs(last));
                }
                matched.insert(signed.label.clone());
            }
            signed_floors.insert(signed.label.as_str(), signed.floor);
            running.insert(signed.label.clone(), sha);
        }
        let floor_for = |stream: &str| {
            floors
                .get(stream)
                .map_or(0, |(floor, _)| *floor)
                .max(signed_floors.get(stream).copied().unwrap_or(0))
        };
        let mut local = next_live_record(store, attempt, 0, last, floor_for)?;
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
                        local = next_live_record(store, attempt, seq, last, floor_for)?;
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
        let mut ends = walked?;
        if local.is_some()
            || floors
                .iter()
                .any(|(label, (floor, _))| *floor > 0 && !matched.contains(*label))
        {
            return Ok(Verdict::Differs(last));
        }
        let mut tail_records = Vec::new();
        if let Some(row) = cloud_tail.filter(|row| row.object.is_some()) {
            match super::session_tail::read(target, ks, None, session_ref, row, &head, None, caller)
            {
                Ok(Some(tail)) => {
                    ends = tail.stream_ends;
                    let mut local =
                        next_live_record(store, attempt, last, row.last_seq, floor_for)?;
                    for (seq, record) in tail.records {
                        let running = running.entry(record.stream.clone()).or_default();
                        running.update(&record.bytes);
                        if record.offset < floor_for(&record.stream) {
                            continue;
                        }
                        let frame = session::records::encode(&record)?;
                        match &local {
                            Some(existing) if existing.seq == seq => {
                                let agrees = existing.bytes.as_ref().map_or_else(
                                    || {
                                        existing.index.as_ref().is_some_and(
                                            |(stream, start, end, state)| {
                                                *stream == record.stream
                                                    && *start == record.offset
                                                    && *end == running.len()
                                                    && state.sha_chaining
                                                        == running.chaining_value()
                                                    && state.sha_tail == running.tail()
                                            },
                                        )
                                    },
                                    |bytes| *bytes == frame,
                                );
                                if !agrees {
                                    return Ok(Verdict::Differs(row.last_seq));
                                }
                                local =
                                    next_live_record(store, attempt, seq, row.last_seq, floor_for)?;
                            }
                            Some(_) => return Ok(Verdict::Differs(row.last_seq)),
                            None => tail_records.push((seq, frame)),
                        }
                    }
                    if local.is_some() {
                        return Ok(Verdict::Differs(row.last_seq));
                    }
                }
                Err(super::session_tail::TailReadError::Fork(_)) => {
                    return Ok(Verdict::Differs(row.last_seq))
                }
                _ => return Ok(Verdict::Unavailable),
            }
        }
        for (&label, &(floor, _)) in &floors {
            if floor > 0 && !ends.contains_key(label) {
                return Ok(Verdict::Differs(last));
            }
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
        let Ok((proofs, note)) = session::lease_driver::prefix::verified_note(
            target,
            ks,
            session_ref,
            blob,
            &observed.head,
        ) else {
            return Ok(Verdict::Unavailable);
        };
        Ok(Verdict::Agrees(Agrees {
            binding: Some(ComparedContainerBinding {
                token_id: blob.object_id,
                token_seq: token.body.token_seq,
                last_seq: last,
                roots,
            }),
            state: retention.map(|state| super::fold::confirmed_session_state(state, last)),
            ends,
            proofs,
            note,
            tail_records,
        }))
    })();
    res.unwrap_or(Verdict::Unavailable)
}

type Session = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq)]
struct EnrollmentIdentity {
    account: [u8; 16],
    device: [u8; 16],
    control_head: [u8; 32],
    account_generation: u32,
}

impl From<&keystore::Keystore> for EnrollmentIdentity {
    fn from(ks: &keystore::Keystore) -> Self {
        Self {
            account: ks.account_id,
            device: ks.device_pseudonym,
            control_head: ks.control_head,
            account_generation: ks.account_generation,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RetryKey {
    cut: [u8; 16],
    enrollment_generation: i64,
    enrollment: EnrollmentIdentity,
}

pub(super) struct ReadyComparison {
    session: Session,
    key: RetryKey,
    attempt: ContainerComparison,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retry {
    Unavailable,
    BindFailed,
    Holder(Option<u64>),
    Handoff,
    SetAside,
    Empty,
}

struct RetryState {
    key: RetryKey,
    reason: Retry,
    at: u64,
    delay: u64,
}

impl RetryState {
    fn after(previous: Option<&Self>, key: RetryKey, reason: Retry, now: u64) -> Self {
        let delay = match reason {
            Retry::SetAside | Retry::Empty => CHECK_ASIDE_MS,
            Retry::Holder(Some(wait)) => wait,
            _ => previous
                .filter(|last| last.key == key && last.reason == reason)
                .map_or(RETRY_MS, |last| (last.delay * 2).min(MAX_RETRY_MS)),
        };
        Self {
            key,
            reason,
            at: now.saturating_add(delay),
            delay,
        }
    }

    fn is_due(
        &self,
        key: RetryKey,
        now: u64,
        was_set_aside: bool,
        has_records: impl FnOnce() -> bool,
    ) -> bool {
        if self.key != key || now >= self.at {
            return true;
        }
        match self.reason {
            Retry::Empty => has_records(),
            Retry::SetAside => !was_set_aside,
            _ => false,
        }
    }
}

fn holder_wait(
    container: &Container,
    device: [u8; 16],
    instance: [u8; 16],
    now_do_ms: u64,
) -> Option<Retry> {
    // Mirror Worker `v3::leases::take_binding` and core `v3::decide::container_bind`:
    // a live foreign holder blocks an unreleased take unless it named us;
    // an own bind rejects any open handoff. The Worker also refuses a device
    // grant while another instance of this device holds it. Neither bind rule
    // tests the compatibility fields `parked` and `forked`.
    let owns = container.holder_device.0 == device;
    if owns && container.handoff_to.is_some() {
        return Some(Retry::Handoff);
    }
    let blocks = if owns {
        container.holder_instance_id.0 != instance
    } else {
        !container.released && container.handoff_to.is_none_or(|to| to.0 != device)
    };
    if !blocks || !container.holder_lease_unexpired {
        return None;
    }
    let until = (container.holder_lease_expires_at > now_do_ms).then(|| {
        container
            .holder_lease_expires_at
            .saturating_sub(now_do_ms)
            .saturating_add(LEASE_EXPIRY_MARGIN_MS)
            .max(RETRY_MS)
    });
    Some(Retry::Holder(until))
}

#[derive(Default)]
pub(super) struct Comparisons {
    due: Arc<std::sync::Mutex<std::collections::HashMap<Session, RetryState>>>,
}

impl Comparisons {
    pub(super) fn next_due(&self, now: u64) -> Option<u64> {
        self.due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(|retry| (retry.at > now).then_some(retry.at))
            .min()
    }

    pub(super) fn ready(
        &self,
        store: &EngramStore,
        ks: &keystore::Keystore,
    ) -> Vec<ReadyComparison> {
        let now = super::scheduler::session_wait_now_ms();
        let Ok(status) = store.session_old_container_statuses() else {
            return Vec::new();
        };
        let mut due = self
            .due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let enrollment = EnrollmentIdentity::from(ks);
        due.retain(|session, retry| {
            retry.key.enrollment == enrollment && status.contains_key(session)
        });
        status
            .into_keys()
            .filter_map(|session| {
                let attempt = store.container_comparison(session, ks.account_id).ok()??;
                let key = RetryKey {
                    cut: attempt.cut(),
                    enrollment_generation: attempt.enrollment_generation(),
                    enrollment,
                };
                let ready = due.get(&session).is_none_or(|retry| {
                    retry.is_due(key, now, attempt.set_aside(), || {
                        matches!(
                            store.isolated_container_has_live_records(&attempt),
                            Ok(true)
                        )
                    })
                });
                ready.then_some(ReadyComparison {
                    session,
                    key,
                    attempt,
                })
            })
            .collect()
    }

    pub(super) fn schedule(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        ready: Vec<ReadyComparison>,
        spawner: &dyn background::JobSpawner,
    ) {
        for ReadyComparison {
            session,
            key,
            attempt,
        } in ready
        {
            if key.enrollment != EnrollmentIdentity::from(ks) {
                continue;
            }
            let (target, due) = (target.clone(), Arc::clone(&self.due));
            spawner.schedule(
                session,
                Box::new(move |state| {
                    let retry =
                        state.compare_old_container(&target, key.enrollment, session, attempt);
                    let mut due = due
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(reason) = retry {
                        let next = RetryState::after(
                            due.get(&session),
                            key,
                            reason,
                            super::scheduler::session_wait_now_ms(),
                        );
                        due.insert(session, next);
                    } else {
                        due.remove(&session);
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
        identity: EnrollmentIdentity,
        session: Session,
        attempt: ContainerComparison,
    ) -> Option<Retry> {
        let mut retry = Some(Retry::Unavailable);
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return retry;
        };
        let Ok(store) = store.enrollment_scope() else {
            return retry;
        };
        let epoch = kf.subscribe_enrollment_changes();
        let Some(ks) = self.enrollment().filter(|current| {
            !current.cloud_purged && EnrollmentIdentity::from(current) == identity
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
        let target = target.clone().for_container_work(still_current.clone());
        let res = (|| -> Result<Option<Retry>, ()> {
            use session::device_lease;
            let (now_do_ms, observed) =
                device_lease::tails::read_container(&target, ks.account_id, session)
                    .map_err(|_| ())?;
            let container = observed.as_ref().map(|view| view.container.clone());
            let gone = observed.as_ref().is_none_or(|view| !view.has_history());
            if attempt.set_aside() && !gone {
                return Ok(Some(Retry::SetAside));
            }
            let holder = container.as_ref().and_then(|container| {
                holder_wait(
                    container,
                    ks.device_pseudonym,
                    device_lease::instance_id(),
                    now_do_ms,
                )
            });
            if holder.is_some() && !gone {
                return Ok(holder);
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
                let Some(container) = &observed else {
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
            if holder.is_some() {
                return Ok(holder);
            }
            #[cfg(test)]
            AFTER_COMPARED_CONTAINER_WALK.with(|hook| hook.borrow_mut().take().map(|hook| hook()));
            retry = Some(Retry::BindFailed);
            let binding = agreed.as_ref().and_then(|agreed| agreed.binding.as_ref());
            let through = binding.map_or(0, |binding| binding.last_seq);
            *proof.lock().map_err(|_| ())? = (attempt.clone(), Some(through));
            let quota = target.get_state(&ks.account_id).map_err(|_| ())?;
            let (used, limit) = (
                quota["used_bytes"].as_u64().ok_or(())?,
                quota["quota_bytes"].as_u64().ok_or(())?,
            );
            let restored = store.has_archive_restore_proof(session).map_err(|_| ())?;
            let compared = agreed
                .as_ref()
                .and_then(|a| {
                    Some(engram_store::ComparedCloudCopy {
                        token_object_id: binding?.token_id,
                        last_seq: binding?.last_seq,
                        state: a.state.as_ref()?,
                        ends: &a.ends,
                        proofs: &a.proofs,
                    })
                })
                .filter(|copy| restored || !copy.proofs.is_empty());
            let replacement = if let Some(copy) = compared.as_ref() {
                let bytes = store.first_copy_bytes(session, copy).map_err(|_| ())?;
                if self.upload_gate().hold(ks.account_id).is_none()
                    && self
                        .first_copy_fits(&target, &ks, &store, session, bytes)
                        .map_err(|_| ())?
                {
                    let mut id = [0; 16];
                    crate::enrollment::fill_random(&mut id).map_err(|_| ())?;
                    Some(id)
                } else {
                    None
                }
            } else {
                None
            };
            let lane = self.session_lane_for(session);
            let _lane = lane.lock().map_err(|_| ())?;
            let runtime = target.session_runtime(ks.account_id).map_err(|_| ())?;
            let bind =
                (|| -> Result<(), ()> {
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
                        .bind_compared(&target, ks.account_id, session, observed.as_ref())
                        .map_err(|_| ())?;
                    #[cfg(test)]
                    AFTER_COMPARED_CONTAINER_GRANT
                        .with(|hook| hook.borrow_mut().take().map(|hook| hook()));
                    let fence = self.session_handoff_fence_for(session);
                    let _fence = fence.lock().map_err(|_| ())?;
                    let _enrollment = kf.hold_enrollment();
                    let mut lease = runtime.lock().map_err(|_| ())?;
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
                    let retention = agreed.as_ref().and_then(|a| a.state.as_ref());
                    let fence = container.as_ref().zip(lease.bind_generation(session)).map(
                        |(c, bind_gen)| engram_store::ReplacementFence {
                            journal_tail: observed
                                .as_ref()
                                .and_then(device_lease::tails::ObservedContainer::tail_id)
                                .map(|object| object.0),
                            head: c.head.clone(),
                            bind_gen,
                        },
                    );
                    let note = agreed.as_ref().and_then(|a| a.note.as_deref());
                    // The gate can change while the compared cloud head is
                    // being bound. Do not leave an unsent intent blocking admits.
                    let start_now =
                        replacement.filter(|_| self.upload_gate().hold(ks.account_id).is_none());
                    if !store
                        .activate_compared_container_with_tail(
                            &attempt,
                            &row,
                            binding,
                            retention,
                            note,
                            agreed
                                .as_ref()
                                .map_or(&[], |agreed| agreed.tail_records.as_slice()),
                            compared
                                .as_ref()
                                .zip(fence.as_ref())
                                .map(|(copy, fence)| (copy, fence, start_now)),
                        )
                        .map_err(|_| ())?
                    {
                        return Err(());
                    }
                    if let Some(fence) = fence {
                        lease.set_verified_tail(
                            session,
                            term,
                            fence.bind_gen,
                            fence.journal_tail.map(engram_core::cloud::v3::session::Hex),
                        );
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
    pub(super) static AFTER_COMPARED_CONTAINER_WALK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_container_retry_grows_to_an_hour_and_resets_on_verdict_or_enrollment() {
        let key = RetryKey {
            cut: [1; 16],
            enrollment_generation: 1,
            enrollment: EnrollmentIdentity {
                account: [2; 16],
                device: [3; 16],
                control_head: [4; 32],
                account_generation: 1,
            },
        };
        let mut now = 12_345;
        let mut previous = None;
        for seconds in [30, 60, 120, 240, 480, 960, 1920, 3600, 3600] {
            let retry = RetryState::after(previous.as_ref(), key, Retry::Unavailable, now);
            assert_eq!(retry.at, now + seconds * 1_000);
            assert!(!retry.is_due(key, retry.at - 1, false, || true));
            assert!(retry.is_due(key, retry.at, false, || false));
            now = retry.at;
            previous = Some(retry);
        }
        let changed = RetryState::after(previous.as_ref(), key, Retry::BindFailed, now);
        assert_eq!(changed.at, now + 30_000);
        let reenrolled = RetryKey {
            enrollment_generation: 2,
            ..key
        };
        assert!(changed.is_due(reenrolled, now, false, || false));
        let reset = RetryState::after(previous.as_ref(), reenrolled, Retry::Unavailable, now);
        assert_eq!(reset.at, now + 30_000);
    }
}
