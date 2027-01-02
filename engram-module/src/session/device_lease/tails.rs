use super::worker_features::{known, note, unknown_member, Feature};
use super::*;
use engram_core::cloud::v3::{
    journal_wire::{ReadWithTail, TailView, WithTail},
    refusal::{Refusal, RefusalReply},
    session_wire::{ContainerWithNote, SessionNoteReply},
};

pub(super) fn changed(error: &CloudError) -> bool {
    matches!(error, CloudError::Rejected(status, body)
        if RefusalReply::decode(*status, body.as_bytes())
            .is_some_and(|reply| reply.code == Refusal::TailChanged))
}

pub(crate) fn read_container(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<(u64, Option<ObservedContainer>), CloudError> {
    read_with_options(
        target,
        account,
        request_body(SessionRequest::ContainerRead {
            session_ref: Hex(session),
            with_moved: false,
        })?,
    )
}

pub(super) fn acquire(
    target: &CloudTarget,
    account: [u8; 16],
    request: SessionRequest,
    expected: Option<Hex<16>>,
) -> Result<WithTail<SessionReply>, CloudError> {
    if known(target, Feature::ChatTail) != Some(true) {
        return send(target, account, request).map(|reply| WithTail { reply, tail: None });
    }
    let comparing = matches!(request, SessionRequest::ContainerTake { .. });
    let mut body = request_body(request)?;
    body["with_tail"] = true.into();
    if comparing {
        body["tail"] =
            serde_json::to_value(expected).map_err(|_| invalid("invalid expected tail"))?;
    }
    let response: WithTail<SessionReply> =
        serde_json::from_value(target.v3_session_request(account, &body)?)
            .map_err(|_| invalid("invalid binding reply with tail"))?;
    if response.tail.and_then(|tail| tail.object_id()).map(Hex) != expected {
        return Err(CloudError::Rejected(
            409,
            "{\"code\":\"tail_changed\"}".into(),
        ));
    }
    Ok(response)
}

/// Retry an exact own binding to give up only the object that the reader
/// established was lost. The local lease must keep its current acquisition ID
/// so the verification already in progress can finish under that lease.
pub(crate) fn give_up(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
    expected_head: Head,
    bind_gen: u64,
    object: [u8; 16],
) -> Result<Option<TailView>, CloudError> {
    let runtime = target.session_runtime(account)?;
    let runtime = runtime.lock().expect("device lease");
    let (term, instance) = runtime.writer()?;
    if runtime.bind_generation(session) != Some(bind_gen) {
        return Err(invalid("journal loss no longer names the local binding"));
    }
    let previous = bind_gen
        .checked_sub(1)
        .ok_or_else(|| invalid("invalid binding generation"))?;
    let mut body = request_body(SessionRequest::ContainerBind {
        session_ref: Hex(session),
        term,
        instance_id: Hex(instance),
        expected_head: expected_head.clone(),
        expected_bind_gen: previous,
    })?;
    body["with_tail"] = true.into();
    body["tail_given_up"] =
        serde_json::to_value(Hex(object)).map_err(|_| invalid("invalid tail name"))?;
    drop(runtime);
    let response: WithTail<SessionReply> =
        serde_json::from_value(target.v3_session_request(account, &body)?)
            .map_err(|_| invalid("invalid tail give-up reply"))?;
    if matches!(response.reply, SessionReply::ContainerBound { head, bind_gen: observed }
        if expected_head == head && observed == bind_gen)
        && response.tail.and_then(|tail| tail.object).is_none()
    {
        Ok(response.tail)
    } else {
        Err(invalid("tail give-up reply does not match the binding"))
    }
}

#[derive(Clone)]
pub(crate) struct ObservedContainer {
    view: ContainerWithNote,
    pub(super) tail: Option<TailView>,
    pub(super) set_aside_tail: Option<Option<Hex<16>>>,
}

impl std::ops::Deref for ObservedContainer {
    type Target = ContainerWithNote;

    fn deref(&self) -> &Self::Target {
        &self.view
    }
}

impl ObservedContainer {
    pub(crate) fn has_history(&self) -> bool {
        self.container.head.token_object_id.is_some() || self.tail_id().is_some()
    }

    pub(super) fn discard_tail(&self) -> Option<Hex<16>> {
        self.set_aside_tail.unwrap_or_else(|| self.tail_id())
    }

    pub(crate) fn tail_id(&self) -> Option<Hex<16>> {
        self.tail.and_then(|tail| tail.object_id()).map(Hex)
    }
}

pub(crate) fn read_with_options(
    target: &CloudTarget,
    account: [u8; 16],
    mut body: serde_json::Value,
) -> Result<(u64, Option<ObservedContainer>), CloudError> {
    if known(target, Feature::ChatTail) != Some(false) {
        body["with_tail"] = true.into();
        match target.v3_session_request(account, &body) {
            Ok(response) => {
                let ReadWithTail::ContainerRead {
                    now_do_ms,
                    container,
                } = serde_json::from_value(response)
                    .map_err(|_| invalid("invalid tail read reply"))?;
                note(target, Feature::ChatTail, true);
                return Ok((
                    now_do_ms,
                    container.map(|found| ObservedContainer {
                        view: found.container.reply,
                        tail: found.container.tail,
                        set_aside_tail: found.set_aside_tail,
                    }),
                ));
            }
            // Until this combination is known to work, a bundled opt-in may
            // be what the old Worker rejected. Retry the legacy combination
            // before deciding that it was specifically with_tail.
            Err(error) if unknown_member(&error) => {
                body.as_object_mut().unwrap().remove("with_tail");
                let reply = read_legacy(target, account, &body)?;
                note(target, Feature::ChatTail, false);
                return Ok(reply);
            }
            Err(error) => return Err(error),
        }
    }
    read_legacy(target, account, &body)
}

fn read_legacy(
    target: &CloudTarget,
    account: [u8; 16],
    body: &serde_json::Value,
) -> Result<(u64, Option<ObservedContainer>), CloudError> {
    let response = target.v3_session_request(account, body)?;
    let SessionNoteReply::ContainerRead {
        now_do_ms,
        container,
    } = serde_json::from_value(response).map_err(|_| invalid("invalid container read reply"))?;
    Ok((
        now_do_ms,
        container.map(|view| ObservedContainer {
            view,
            tail: None,
            set_aside_tail: None,
        }),
    ))
}

pub(super) fn send_naming_tail(
    target: &CloudTarget,
    account: [u8; 16],
    request: SessionRequest,
    tail: Option<Hex<16>>,
) -> Result<SessionReply, CloudError> {
    let mut body = request_body(request)?;
    if let Some(tail) = tail {
        body["tail"] = serde_json::to_value(tail).map_err(|_| invalid("invalid tail name"))?;
    }
    serde_json::from_value(target.v3_session_request(account, &body)?)
        .map_err(|_| invalid("invalid session reply"))
}
