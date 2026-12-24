//! Asking the cloud to delete a container that holds nothing any more.

use super::*;

/// How long an answer that the Worker doesn't know the operation stays valid.
/// Workers are updated while daemons keep running.
pub(crate) const UNSUPPORTED_RECHECK: Duration = Duration::from_secs(6 * 60 * 60);

/// Workers by address, with when they last said that they don't know the
/// operation (`None` once one has answered it).
static WORKERS: OnceLock<Mutex<HashMap<String, Option<Instant>>>> = OnceLock::new();

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Removal {
    /// The account has no such container any more.
    Gone,
    /// The container isn't the one that this computer found empty: another
    /// computer holds it, or it has another head.
    NotOurs,
    /// The Worker doesn't know the operation. The container was released.
    Unsupported,
}

/// A Worker answers an unknown session operation like an unknown path. Every
/// refusal of a known one, a lost lease or a running wipe for example, names
/// its reason as a JSON code instead.
fn unknown_operation(error: &CloudError) -> bool {
    matches!(error, CloudError::Rejected(404, body) if body.trim() == "not found")
}

fn note(target: &CloudTarget, unsupported: bool) {
    WORKERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            target.base_url.clone(),
            unsupported.then(GrantTime::now).map(|at| at.instant),
        );
}

/// What this process knows about the Worker, without asking it.
fn known(target: &CloudTarget) -> Option<bool> {
    let workers = WORKERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match workers.get(&target.base_url)? {
        None => Some(true),
        Some(at) => (at.elapsed() < UNSUPPORTED_RECHECK).then_some(false),
    }
}

/// As if the last answers had become too old, or the process had started again.
#[cfg(test)]
pub(crate) fn forget_answers() {
    WORKERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

pub(crate) fn known_unsupported(target: &CloudTarget) -> bool {
    known(target) == Some(false)
}

/// Whether the Worker can delete containers. Asks it once, by removing a
/// container that doesn't exist, so that the caller knows before it gives up
/// anything. Any other failure than an unknown operation says nothing about
/// the Worker and is returned as it is.
pub(crate) fn supported(target: &CloudTarget, account: [u8; 16]) -> Result<bool, CloudError> {
    if let Some(known) = known(target) {
        return Ok(known);
    }
    let runtime = target.session_runtime(account)?;
    let mut lease = runtime
        .lock()
        .map_err(|_| invalid("device lease state unavailable"))?;
    lease.acquire(target, account)?;
    let (term, instance) = lease.writer()?;
    let mut nobody = [0; 16];
    getrandom::getrandom(&mut nobody).map_err(|_| invalid("no random numbers"))?;
    let reply = remove(target, account, nobody, term, instance, empty_head(), 0);
    let supported = match reply {
        Ok(()) => true,
        Err(error) if unknown_operation(&error) => false,
        Err(error) => return Err(error),
    };
    note(target, !supported);
    Ok(supported)
}

fn remove(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
    term: u64,
    instance: [u8; 16],
    expected_head: Head,
    expected_bind_gen: u64,
) -> Result<(), CloudError> {
    match send(
        target,
        account,
        SessionRequest::ContainerRemove {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance),
            expected_head,
            expected_bind_gen,
        },
    )? {
        SessionReply::ContainerRemoved {} => Ok(()),
        _ => Err(invalid("unexpected container removal reply")),
    }
}

impl DeviceLease {
    /// Delete the container whose head is the token `emptied`. The caller has
    /// recorded that intent, holds the session's upload lane and no longer has
    /// a lease for it, so nothing is written there meanwhile.
    ///
    /// Reads the container first: a request whose reply was lost, or one from
    /// before a restart, may have removed it already, and after a restart it is
    /// still bound at the term of the previous process.
    pub(crate) fn remove_container(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        emptied: [u8; 16],
    ) -> Result<Removal, CloudError> {
        self.acquire(target, account)?;
        self.renew(target, account)?;
        let (term, instance) = self.writer()?;
        self.receipts.clear_session(session);
        self.clear_upload_metadata(session);
        self.invalidate(session);
        let Some(container) = read(target, account, session)?.1 else {
            return Ok(Removal::Gone);
        };
        if self.device() != Some(container.holder_device.0)
            || container.handoff_to.is_some()
            || container.head.token_object_id != Some(Hex(emptied))
        {
            return Ok(Removal::NotOurs);
        }
        let bind_gen = if self.holds_unreleased(&container) {
            container.bind_gen
        } else {
            match send(
                target,
                account,
                SessionRequest::ContainerBind {
                    session_ref: Hex(session),
                    term,
                    instance_id: Hex(instance),
                    expected_head: container.head.clone(),
                    expected_bind_gen: container.bind_gen,
                },
            )? {
                SessionReply::ContainerBound { bind_gen, .. } => bind_gen,
                _ => return Err(invalid("unexpected bind reply")),
            }
        };
        // Name the head that was found empty, not the one that was just read, so
        // that the Worker refuses the removal of any other.
        let expected = Head {
            token_object_id: Some(Hex(emptied)),
            ..container.head
        };
        let seq = expected.seq;
        match remove(target, account, session, term, instance, expected, bind_gen) {
            Ok(()) => Ok(Removal::Gone),
            Err(error) if unknown_operation(&error) => {
                note(target, true);
                // Give the hold back as every idle session does. If this fails,
                // the hold ends with the device lease.
                let _ = send(
                    target,
                    account,
                    SessionRequest::ContainerRelease {
                        session_ref: Hex(session),
                        term,
                        instance_id: Hex(instance),
                        expected_seq: seq,
                        expected_bind_gen: bind_gen,
                        moved: false,
                    },
                );
                Ok(Removal::Unsupported)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_unknown_operation_marks_an_older_worker() {
        let rejected = |status, body: &str| CloudError::Rejected(status, body.into());
        assert!(unknown_operation(&rejected(404, "not found")));
        for other in [
            rejected(404, "account not found"),
            rejected(404, "{\"error\":\"not_found\"}"),
            rejected(409, "{\"code\":\"device_lease_not_active\"}"),
            rejected(409, "{\"code\":\"backup_wipe_in_progress\"}"),
            rejected(403, "{\"code\":\"device_not_enrolled\"}"),
            rejected(500, "not found"),
            CloudError::Http("connection closed".into()),
        ] {
            assert!(!unknown_operation(&other), "{other:?}");
        }
    }
}
