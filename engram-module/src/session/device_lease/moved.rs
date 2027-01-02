//! Telling the cloud that a conversation moved to another computer, and
//! reading whether it did.

use super::tails::{read_with_options, ObservedContainer};
use super::worker_features::{known, note, unknown_member, Feature};
use super::*;

pub(crate) fn read_with_moved_and_tail(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<Option<ObservedContainer>, CloudError> {
    if known(target, Feature::Moved) != Some(false) {
        let body = request_body(SessionRequest::ContainerRead {
            session_ref: Hex(session),
            with_moved: true,
        })?;
        match read_with_options(target, account, body) {
            Ok((_, observed)) => {
                note(target, Feature::Moved, true);
                return Ok(observed);
            }
            Err(error) if unknown_member(&error) => note(target, Feature::Moved, false),
            Err(error) => return Err(error),
        }
    }
    tails::read_container(target, account, session).map(|(_, view)| view)
}

/// The container with `Container::moved`, which stays `None` if the Worker
/// doesn't know it.
pub(crate) fn read_with_moved(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<Option<Container>, CloudError> {
    if known(target, Feature::Moved) != Some(false) {
        match read_as(target, account, session, true) {
            Ok((_, container)) => {
                note(target, Feature::Moved, true);
                return Ok(container);
            }
            Err(error) if unknown_member(&error) => note(target, Feature::Moved, false),
            Err(error) => return Err(error),
        }
    }
    Ok(read(target, account, session)?.1)
}

/// Whether the cloud still has to be told that this computer gave `container`
/// away: it holds the container, or it was the last one that did and the
/// Worker can remember the move.
pub(crate) fn owes_release(container: &Container, device: [u8; 16]) -> bool {
    container.holder_device.0 == device
        && match container.moved {
            Some(moved) => !moved,
            None => !container.released && container.holder_lease_unexpired,
        }
}

pub(crate) enum ObservedRelease {
    CurrentTermOnly,
    RebindOlderTerm,
}

/// Release an observed own binding for good, because the conversation moved to
/// another computer. The caller has fenced local writes.
///
/// A Worker that remembers moves takes this from the last holder at any time.
/// An older one needs a live binding at the current term. A repair may bind
/// again for that, but must use the observed head and generation, and must not
/// grant local write admission to the handed-off session.
pub(crate) fn give_away(
    target: &CloudTarget,
    account: [u8; 16],
    device: [u8; 16],
    session: [u8; 16],
    binding: &Container,
    reason: &str,
    mode: ObservedRelease,
) -> Result<(), CloudError> {
    if !owes_release(binding, device) {
        return Err(invalid("release requires an own container binding"));
    }
    if binding.handoff_to.is_some() {
        return Err(invalid("container already has a cloud handoff recipient"));
    }
    let runtime = runtime(target, account, device);
    let lock = || {
        runtime
            .lock()
            .map_err(|_| invalid("device lease state unavailable"))
    };
    let mut lease = lock()?;
    lease.acquire(target, account)?;
    lease.renew(target, account)?;
    let (term, instance) = lease.writer()?;
    let release = |expected_bind_gen, moved| match send(
        target,
        account,
        SessionRequest::ContainerRelease {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance),
            expected_seq: binding.head.seq,
            expected_bind_gen,
            moved,
        },
    )? {
        SessionReply::ContainerReleased { bind_gen, .. } => {
            tracing::debug!(
                session = %crate::hex16(&session),
                detail = reason,
                term,
                bind_gen,
                "gave up this computer's hold on a session in the cloud"
            );
            Ok(())
        }
        _ => Err(invalid("unexpected container release reply")),
    };
    if binding.moved.is_some() {
        lease.evict(session, binding.bind_gen);
        drop(lease);
        match release(binding.bind_gen, true) {
            Err(error) if unknown_member(&error) => note(target, Feature::Moved, false),
            released => return released,
        }
        if binding.released || !binding.holder_lease_unexpired {
            // Nothing is held that an older Worker could take back.
            return Ok(());
        }
        lease = lock()?;
    }
    let bind_gen = if binding.holder_term == term {
        binding.bind_gen
    } else if binding.holder_term < term && matches!(mode, ObservedRelease::RebindOlderTerm) {
        // The transport retries a lost reply with the same term, instance,
        // expected head and generation. Do not refresh those values mid-attempt
        // or fall back to ContainerTake, which can transfer another device's bind.
        match send(
            target,
            account,
            SessionRequest::ContainerBind {
                session_ref: Hex(session),
                term,
                instance_id: Hex(instance),
                expected_head: binding.head.clone(),
                expected_bind_gen: binding.bind_gen,
            },
        )? {
            SessionReply::ContainerBound { bind_gen, .. } => bind_gen,
            _ => return Err(invalid("unexpected rebind reply")),
        }
    } else {
        return Err(invalid(
            "release requires a binding at the current device term",
        ));
    };
    lease.evict(session, bind_gen);
    drop(lease);
    release(bind_gen, false)
}

impl DeviceLease {
    /// A lost success reply must not leave a cached admission grant open.
    fn evict(&mut self, session: [u8; 16], bind_gen: u64) {
        if self.bind_generation(session) == Some(bind_gen) {
            self.invalidate(session);
            self.receipts.clear_session(session);
            self.clear_upload_metadata(session);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_refused_member_marks_a_worker_that_does_not_know_moves() {
        let rejected = |status, body: &str| CloudError::Rejected(status, body.into());
        assert!(unknown_member(&rejected(
            400,
            r#"{"code":"invalid_input"}"#
        )));
        for other in [
            rejected(400, "bad request"),
            rejected(400, r#"{"code":"too_many_sources"}"#),
            rejected(409, r#"{"code":"taken_over"}"#),
            rejected(409, r#"{"code":"backup_wipe_in_progress"}"#),
            rejected(500, r#"{"code":"invalid_input"}"#),
            CloudError::Http("connection closed".into()),
        ] {
            assert!(!unknown_member(&other), "{other:?}");
        }
    }
}
