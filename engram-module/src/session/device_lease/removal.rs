//! Asking the cloud to discard a container whose chat was intentionally emptied.

use super::tails::{changed, read_with_options, send_naming_tail, ObservedContainer};
use super::worker_features::{known, note, unknown_member, Feature};
use super::*;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Removal {
    /// The account has no such container any more.
    Gone,
    /// The container isn't the one that this computer gave up: another computer
    /// holds it, or it has another head.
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

pub(crate) fn known_unsupported(target: &CloudTarget) -> bool {
    known(target, Feature::ContainerDiscard) == Some(false)
}

/// Whether the Worker can delete containers. Asks it once, by removing a
/// container that doesn't exist, so that the caller knows before it gives up
/// anything. Any other failure than an unknown operation says nothing about
/// the Worker and is returned as it is.
pub(crate) fn supported(target: &CloudTarget, account: [u8; 16]) -> Result<bool, CloudError> {
    match known(target, Feature::ContainerDiscard) {
        Some(known) => Ok(known),
        None => ask(target, account),
    }
}

fn ask(target: &CloudTarget, account: [u8; 16]) -> Result<bool, CloudError> {
    let runtime = target.session_runtime(account)?;
    let mut lease = runtime
        .lock()
        .map_err(|_| invalid("device lease state unavailable"))?;
    lease.acquire(target, account)?;
    let (term, instance) = lease.writer()?;
    let mut nobody = [0; 16];
    getrandom::getrandom(&mut nobody).map_err(|_| invalid("no random numbers"))?;
    let reply = remove(
        target,
        account,
        nobody,
        (term, instance),
        (empty_head(), 0),
        (None, None),
    );
    let supported = match reply {
        Ok(()) => true,
        Err(error) if unknown_operation(&error) => false,
        Err(error) => return Err(error),
    };
    note(target, Feature::ContainerDiscard, supported);
    Ok(supported)
}

fn remove(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
    (term, instance): (u64, [u8; 16]),
    (expected_head, expected_bind_gen): (Head, u64),
    (tail, attempt): (Option<Hex<16>>, Option<Hex<16>>),
) -> Result<(), CloudError> {
    let attempt_id = if let Some(attempt) = attempt {
        attempt
    } else {
        let mut attempt = [0; 16];
        getrandom::getrandom(&mut attempt).map_err(|_| invalid("no random numbers"))?;
        Hex(attempt)
    };
    match send_naming_tail(
        target,
        account,
        SessionRequest::ContainerDiscard {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance),
            expected_head,
            expected_bind_gen,
            attempt_id,
        },
        tail,
    )? {
        SessionReply::ContainerDiscarded {} => Ok(()),
        _ => Err(invalid("unexpected container removal reply")),
    }
}

impl DeviceLease {
    /// Delete only the last copy this device confirmed. The target checks
    /// that the deletion note still authorizes each request and its retries.
    pub(crate) fn remove_noted_container(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        saved_head: Option<[u8; 16]>,
    ) -> Result<Removal, CloudError> {
        let Some(observed) = read_for_discard(target, account, session)? else {
            return Ok(Removal::Gone);
        };
        let container = &observed.container;
        if self.device() != Some(container.holder_device.0)
            || container.handoff_to.is_some()
            || saved_head
                .map(Hex)
                .is_none_or(|head| container.head.token_object_id != Some(head))
        {
            return Ok(Removal::NotOurs);
        }

        self.acquire(target, account)?;
        self.renew(target, account)?;
        let (term, instance_id) = self.writer()?;
        let bind_gen = if self.holds_unreleased(container) {
            container.bind_gen
        } else {
            match send(
                target,
                account,
                SessionRequest::ContainerBind {
                    session_ref: Hex(session),
                    term,
                    instance_id: Hex(instance_id),
                    expected_head: container.head.clone(),
                    expected_bind_gen: container.bind_gen,
                },
            )? {
                SessionReply::ContainerBound { head, bind_gen }
                    if head == container.head
                        && container.bind_gen.checked_add(1) == Some(bind_gen) =>
                {
                    bind_gen
                }
                _ => return Err(invalid("unexpected deletion bind reply")),
            }
        };
        // The Worker checks both the exact head and the binding generation,
        // including when another device took and released it without a write.
        self.discard_observed(
            target,
            account,
            session,
            (term, instance_id),
            observed,
            bind_gen,
        )
    }

    /// Delete the container whose head is the token `given_up`. The caller has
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
        given_up: [u8; 16],
    ) -> Result<Removal, CloudError> {
        self.acquire(target, account)?;
        self.renew(target, account)?;
        let (term, instance) = self.writer()?;
        self.receipts.clear_session(session);
        self.clear_upload_metadata(session);
        self.invalidate(session);
        let Some(observed) = read_for_discard(target, account, session)? else {
            return Ok(Removal::Gone);
        };
        let container = &observed.container;
        if self.device() != Some(container.holder_device.0)
            || container.handoff_to.is_some()
            || container.head.token_object_id != Some(Hex(given_up))
        {
            return Ok(Removal::NotOurs);
        }
        let bind_gen = if self.holds_unreleased(container) {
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
        let seq = container.head.seq;
        match self.discard_observed(
            target,
            account,
            session,
            (term, instance),
            observed,
            bind_gen,
        ) {
            Err(error) if unknown_operation(&error) => {
                note(target, Feature::ContainerDiscard, false);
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
            outcome => outcome,
        }
    }

    fn discard_observed(
        &self,
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        writer: (u64, [u8; 16]),
        observed: ObservedContainer,
        bind_gen: u64,
    ) -> Result<Removal, CloudError> {
        let head = &observed.container.head;
        let attempt = observed.replacement_attempt;
        let copy = observed.tail.and_then(|tail| tail.copy_id);
        let mut tail = observed.discard_tail();
        for round in 0..3 {
            let error = match remove(
                target,
                account,
                session,
                writer,
                (head.clone(), bind_gen),
                (tail, attempt),
            ) {
                Ok(()) => return Ok(Removal::Gone),
                Err(error) if unknown_operation(&error) => return Err(error),
                Err(error) => error,
            };
            let Some(current) = read_for_discard(target, account, session)? else {
                return Ok(Removal::Gone);
            };
            let container = &current.container;
            if &container.head != head
                || container.handoff_to.is_some()
                || self.device() != Some(container.holder_device.0)
                || current.replacement_attempt != attempt
                || current.tail.and_then(|tail| tail.copy_id) != copy
            {
                return Ok(Removal::NotOurs);
            }
            if round == 2 || container.bind_gen != bind_gen || !changed(&error) {
                return Err(error);
            }
            tail = current.discard_tail();
        }
        unreachable!("bounded discard loop returns on the last round")
    }
}

fn read_for_discard(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<Option<ObservedContainer>, CloudError> {
    let mut body = request_body(SessionRequest::ContainerRead {
        session_ref: Hex(session),
        with_moved: false,
    })?;
    body["with_replacement"] = true.into();
    match read_with_options(target, account, body.clone()) {
        Ok((_, view)) => Ok(view),
        Err(error) if unknown_member(&error) => {
            body.as_object_mut().unwrap().remove("with_replacement");
            read_with_options(target, account, body).map(|(_, view)| view)
        }
        Err(error) => Err(error),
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
