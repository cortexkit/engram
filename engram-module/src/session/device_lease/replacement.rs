use super::worker_features::{known_within, note, Feature};
use super::*;
use engram_core::cloud::v3::session_wire::{ContainerWithNote, SessionNoteReply};

const UNSUPPORTED_RECHECK: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) fn known_unsupported(target: &CloudTarget) -> bool {
    known_within(target, Feature::ContainerReplace, UNSUPPORTED_RECHECK) == Some(false)
}

pub(crate) fn note_unsupported(target: &CloudTarget) {
    note(target, Feature::ContainerReplace, false);
}

pub(crate) fn read_with_replacement(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<Option<ContainerWithNote>, CloudError> {
    let response = target.v3_session_request(
        account,
        &serde_json::json!({"operation":"v3.container_read", "session_ref":Hex(session), "with_replacement":true}),
    )?;
    let SessionNoteReply::ContainerRead { container, .. } =
        serde_json::from_value(response).map_err(|_| invalid("invalid replacement read reply"))?;
    Ok(container)
}

#[derive(Clone, Copy)]
pub(crate) enum Operation {
    Start { previous: Option<[u8; 16]> },
    Finish,
    Discard,
}

impl DeviceLease {
    /// Renew the device lease and rebind only the exact container read by
    /// reconciliation. The final mutation still has its own cloud fences.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_replacement(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        container: &Container,
        expected_head: &Head,
        attempt: [u8; 16],
        operation: Operation,
    ) -> Result<SessionReply, CloudError> {
        self.acquire(target, account)?;
        if self.device() != Some(container.holder_device.0) {
            return Err(invalid("replacement container is held by another device"));
        }
        self.renew(target, account)?;
        let (term, instance_id) = self.writer()?;
        let bind_gen = if self.holds_unreleased(container) || &container.head != expected_head {
            // A finish replay with another visible head can only return a saved
            // reply; its exact-head fence cannot apply a new mutation.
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
                SessionReply::ContainerBound { head, bind_gen } if &head == expected_head => {
                    bind_gen
                }
                _ => return Err(invalid("unexpected replacement bind reply")),
            }
        };
        let request = match operation {
            Operation::Start { previous } => SessionRequest::ContainerReplace {
                session_ref: Hex(session),
                term,
                instance_id: Hex(instance_id),
                expected_head: expected_head.clone(),
                expected_bind_gen: bind_gen,
                attempt_id: Hex(attempt),
                previous_attempt: previous.map(Hex),
            },
            Operation::Finish => SessionRequest::ContainerReplaced {
                session_ref: Hex(session),
                term,
                instance_id: Hex(instance_id),
                expected_head: expected_head.clone(),
                expected_bind_gen: bind_gen,
                attempt_id: Hex(attempt),
            },
            Operation::Discard => SessionRequest::ContainerDiscard {
                session_ref: Hex(session),
                term,
                instance_id: Hex(instance_id),
                expected_head: expected_head.clone(),
                expected_bind_gen: bind_gen,
                attempt_id: Hex(attempt),
            },
        };
        send(target, account, request)
    }

    pub(crate) fn forget_replacement_binding(&mut self, session: [u8; 16]) {
        self.receipts.clear_session(session);
        self.clear_upload_metadata(session);
        self.invalidate(session);
    }
}
