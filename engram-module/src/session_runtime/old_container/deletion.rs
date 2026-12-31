use super::*;
use engram_store::hub_cuts::old_container::OldContainerDeletion;
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub(in crate::session_runtime) struct DeletionPasses {
    due: Arc<Mutex<HashMap<Session, RetryDeletion>>>,
}

struct RetryDeletion {
    note: OldContainerDeletion,
    enrollment: EnrollmentIdentity,
    at: u64,
}

pub(in crate::session_runtime) struct ReadyDeletion {
    note: OldContainerDeletion,
    enrollment: EnrollmentIdentity,
}

impl DeletionPasses {
    pub(in crate::session_runtime) fn next_due(&self, now: u64) -> Option<u64> {
        self.due
            .lock()
            .ok()?
            .values()
            .filter_map(|retry| (retry.at > now).then_some(retry.at))
            .min()
    }

    pub(in crate::session_runtime) fn ready(
        &self,
        store: &EngramStore,
        ks: &keystore::Keystore,
    ) -> Vec<ReadyDeletion> {
        let now = super::super::scheduler::session_wait_now_ms();
        let enrollment = EnrollmentIdentity::from(ks);
        let Ok(notes) = store.pending_old_container_deletions(ks.account_id) else {
            return Vec::new();
        };
        let Ok(mut due) = self.due.lock() else {
            return Vec::new();
        };
        let mut ready = Vec::new();
        let mut keep = HashMap::new();
        for note in notes {
            if let Some(retry) = due
                .remove(&note.session)
                .filter(|last| last.note == note && last.enrollment == enrollment && now < last.at)
            {
                keep.insert(note.session, retry);
            } else if matches!(store.old_container_deletion_current(&note), Ok(true)) {
                ready.push(ReadyDeletion { note, enrollment });
            }
        }
        *due = keep;
        ready
    }

    pub(in crate::session_runtime) fn schedule(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        ready: Vec<ReadyDeletion>,
        spawner: &dyn background::JobSpawner,
    ) {
        for ReadyDeletion { note, enrollment } in ready {
            if enrollment != EnrollmentIdentity::from(ks) {
                continue;
            }
            let (target, due) = (target.clone(), Arc::clone(&self.due));
            spawner.schedule(
                note.session,
                Box::new(move |state| {
                    state.try_old_container_deletion(&target, enrollment, &note);
                    if let Ok(mut due) = due.lock() {
                        due.insert(
                            note.session,
                            RetryDeletion {
                                note,
                                enrollment,
                                at: super::super::scheduler::session_wait_now_ms()
                                    .saturating_add(CHECK_ASIDE_MS),
                            },
                        );
                    }
                    RecoveryAttempt::Ready
                }),
            );
        }
    }
}

impl EngramState {
    fn try_old_container_deletion(
        &self,
        target: &cloud::CloudTarget,
        identity: EnrollmentIdentity,
        note: &OldContainerDeletion,
    ) -> Option<()> {
        use session::device_lease::removal::Removal;

        let (store, kf) = (self.store.as_ref()?, self.keystore.as_ref()?);
        let lane = self.session_lane_for(note.session);
        let _lane = lane.lock().ok()?;
        let store = store.enrollment_scope().ok()?;
        if !store.session_has_finished_cloud_copy(note.session).ok()? {
            return None;
        }
        let epoch = kf.subscribe_enrollment_changes();
        let ks = self.enrollment().filter(|current| {
            !current.cloud_purged && EnrollmentIdentity::from(current) == identity
        })?;
        let still_current = {
            let (store, note) = (store.clone(), note.clone());
            move || {
                !epoch.has_changed().unwrap_or(true)
                    && !background::verification_stopping()
                    && matches!(store.old_container_deletion_current(&note), Ok(true))
            }
        };
        let target = target.clone().for_container_work(still_current.clone());
        let runtime = target.session_runtime(ks.account_id).ok()?;
        let outcome = runtime
            .lock()
            .ok()?
            .remove_noted_container(&target, ks.account_id, note.session, note.saved_head)
            .ok()?;
        if outcome != Removal::Gone {
            return None;
        }
        let fence = self.session_handoff_fence_for(note.session);
        let _fence = fence.lock().ok()?;
        let _enrollment = kf.hold_enrollment();
        if still_current() && store.finish_old_container_deletion(note).ok()? {
            SESSION_WRITER_WAKE.notify_one();
        }
        Some(())
    }
}
