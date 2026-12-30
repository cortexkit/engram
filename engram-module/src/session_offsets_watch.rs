//! Management-surface delivery of the participant door's local offsets.

use crate::{session_door, EngramState, ModuleError};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use subc_protocol::{EnvelopeHeader, Frame, FrameType, Principal};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(crate) struct Binding {
    pub epoch: u32,
    pub principal: Option<Principal>,
    pub scoped: bool,
    pub operator_app: Option<subc_protocol::peer::OperatorApp>,
    pub paired_desktop: bool,
    pub paired_peer_name: Option<String>,
    pub local_module: bool,
    pub join_computer: Option<crate::backup_join::Computer>,
}

type Key = (u16, u32, u64);

struct Watch {
    token: Arc<CancellationToken>,
    stream: Arc<str>,
}

#[derive(Default)]
pub(crate) struct Watches(Mutex<HashMap<Key, Watch>>);

impl Watches {
    pub(crate) fn register(
        &self,
        key: Key,
        token: Arc<CancellationToken>,
        stream: Arc<str>,
    ) -> bool {
        let mut watches = self.0.lock().unwrap();
        if let std::collections::hash_map::Entry::Vacant(entry) = watches.entry(key) {
            entry.insert(Watch { token, stream });
            true
        } else {
            false
        }
    }

    pub(crate) fn finish(&self, key: Key, token: &Arc<CancellationToken>) {
        let mut watches = self.0.lock().unwrap();
        if watches
            .get(&key)
            .is_some_and(|watch| Arc::ptr_eq(&watch.token, token))
        {
            watches.remove(&key);
        }
    }

    pub fn cancel(&self, frame: &Frame) {
        let key = (frame.header.channel, frame.header.epoch, frame.header.corr);
        if let Some(watch) = self.0.lock().unwrap().get(&key) {
            watch.token.cancel();
        }
    }

    pub fn close_route(&self, channel: u16, epoch: Option<u32>) {
        self.0.lock().unwrap().retain(|&(ch, ep, _), watch| {
            if ch == channel && epoch.is_none_or(|epoch| ep == epoch) {
                watch.token.cancel();
                false
            } else {
                true
            }
        });
    }

    pub(crate) fn open_by_caller(&self) -> BTreeMap<String, usize> {
        let labels: Vec<_> = self
            .0
            .lock()
            .unwrap()
            .values()
            // Cancellation ends delivery, but the task may still be unwinding.
            .filter(|watch| !watch.token.is_cancelled())
            .map(|watch| Arc::clone(&watch.stream))
            .collect();
        let mut counts = BTreeMap::new();
        for label in labels {
            *counts.entry(label).or_default() += 1;
        }
        counts
            .into_iter()
            .map(|(label, count)| (label.to_string(), count))
            .collect()
    }
}

pub(crate) fn is_request(frame: &Frame) -> bool {
    #[derive(serde::Deserialize)]
    struct MethodOnly<'a> {
        #[serde(borrow)]
        method: std::borrow::Cow<'a, str>,
        // The handler parses the parameters. This probe need not copy secrets
        // from unrelated requests, such as a password for archive.ticket.
        #[serde(rename = "params")]
        _params: Option<serde::de::IgnoredAny>,
    }

    serde_json::from_slice::<MethodOnly<'_>>(&frame.body).is_ok_and(|request| {
        matches!(
            request.method.as_ref(),
            session_door::OFFSETS_WATCH
                | crate::backup_app::jobs::WATCH
                | crate::backup_app::watch::WATCH
                | crate::project_files::WATCH
        )
    })
}

#[cfg(test)]
type AfterLeaseRead = Mutex<Option<([u8; 16], Box<dyn FnOnce() + Send>)>>;

#[cfg(test)]
pub(crate) static AFTER_LEASE_READ: AfterLeaseRead = Mutex::new(None);

#[cfg(test)]
fn after_lease_read(session: [u8; 16]) {
    let hook = {
        let mut slot = AFTER_LEASE_READ.lock().unwrap();
        if slot.as_ref().is_some_and(|(id, _)| *id == session) {
            slot.take()
        } else {
            None
        }
    };
    if let Some((_, hook)) = hook {
        hook();
    }
}

fn snapshot(state: &EngramState, session: [u8; 16], stream: &str) -> Result<Value, Value> {
    let store = state
        .store
        .as_ref()
        .ok_or_else(|| json!({"error":"unavailable"}))?;
    let cloud_backup = !store.session_has_old_container(session).map_err(storage)?
        && session_door::checked_enrollment(state)?.is_some();
    let fence = store
        .session_watch_fence(session, cloud_backup, || {
            #[cfg(test)]
            after_lease_read(session);
        })
        .map_err(storage)?;
    let released = if let Some((term, journal)) = fence.inactive_lease {
        crate::decode_fold_journal(&journal)
            .map_err(storage)?
            .idle_release_term
            != Some(term)
    } else {
        false
    };
    if fence.handed_off || released {
        return Err(json!({"error":"container_handed_off"}));
    }
    session_door::offset_reply(state, session, stream, cloud_backup)
}

fn storage(error: impl std::fmt::Display) -> Value {
    json!({"error":"unavailable","message":error.to_string()})
}

pub(crate) async fn emit(
    writer: &mpsc::Sender<Frame>,
    request: &EnvelopeHeader,
    ty: FrameType,
    value: Value,
) -> Result<(), ModuleError> {
    let (ty, body) = crate::reply::body(ty, &value)?;
    send_body(writer, request, ty, body).await
}

pub(crate) async fn emit_with_causes(
    writer: &mpsc::Sender<Frame>,
    request: &EnvelopeHeader,
    original: &Value,
    enriched: Option<&Value>,
) -> Result<(), ModuleError> {
    let (ty, body) = crate::reply::body_with_causes(FrameType::StreamData, original, enriched)?;
    send_body(writer, request, ty, body).await
}

async fn refuse(
    state: &EngramState,
    call: session_door::metrics::Call,
    writer: &mpsc::Sender<Frame>,
    request: &EnvelopeHeader,
    error: Value,
) -> Result<(), ModuleError> {
    let value = crate::session_door::error_body(error);
    let crate::reply::EncodedReply {
        ty,
        bytes,
        size_refusal,
    } = crate::reply::body_with_refusal(FrameType::Error, &value)?;
    if let Some(code) = size_refusal.or_else(|| value["code"].as_str()) {
        state.session_door_metrics.refused(call, code);
    }
    send_body(writer, request, ty, bytes).await
}

async fn send_body(
    writer: &mpsc::Sender<Frame>,
    request: &EnvelopeHeader,
    ty: FrameType,
    body: Vec<u8>,
) -> Result<(), ModuleError> {
    let frame = Frame::build_with_version(
        request.ver,
        ty,
        crate::control_flags(),
        request.channel,
        request.epoch,
        request.corr,
        body,
    )
    .map_err(|error| ModuleError::Message(error.to_string()))?;
    crate::send(writer, frame).await
}

/// Register synchronously before returning to the frame loop, so an immediately
/// following CANCEL or route close cannot race ahead of watch registration.
pub(crate) async fn start(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    params: Value,
) -> Result<(), ModuleError> {
    // Delivery only needs the routing header and the parsed watch state.
    let Frame { header, body } = frame;
    drop(body);
    let stream = state
        .management_routes
        .lock()
        .unwrap()
        .get(&header.channel)
        .cloned()
        .filter(|binding| binding.epoch == header.epoch)
        .ok_or_else(|| json!({"error":"caller_forbidden"}))
        .and_then(|binding| session_door::stream(binding.principal.as_ref(), binding.scoped));
    let call = state
        .session_door_metrics
        .begin_watch(stream.as_deref().ok());
    // Like the other door methods, the watch cannot open during restore recovery.
    if let Some((code, reason)) = state.recovery_request_refusal() {
        state.session_door_metrics.refused(call, &code);
        return crate::send_route_error(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            &code,
            &reason,
        )
        .await;
    }
    let admitted = stream.and_then(|stream| {
        if let Some(refusal) = state.absent_store_door_refusal() {
            return Err(refusal);
        }
        if !header.flags.is_subscription() {
            return Err(crate::session_door::invalid_field("subscription"));
        }
        let session = EngramState::session_ref(&params)
            .map_err(|_| crate::session_door::invalid_field("sessionRef"))?;
        Ok((session, stream))
    });
    let (session, stream) = match admitted {
        Ok(value) => value,
        Err(error) => return refuse(state, call, writer, &header, error).await,
    };
    let key = (header.channel, header.epoch, header.corr);
    let token = Arc::new(CancellationToken::new());
    let stream: Arc<str> = stream.into();
    if !state
        .offsets_watches
        .register(key, Arc::clone(&token), Arc::clone(&stream))
    {
        return refuse(
            state,
            call,
            writer,
            &header,
            crate::session_door::invalid_field("corr"),
        )
        .await;
    }
    let state = Arc::clone(state);
    let writer = writer.clone();
    tokio::spawn(async move {
        let result = run(&header, &writer, &state, session, stream, &token).await;
        // Stop counting the watch as soon as delivery ends, but keep the
        // correlation reserved until the terminal frame has been queued.
        token.cancel();
        let result = match result {
            Ok(End::Cancelled) => emit(&writer, &header, FrameType::StreamEnd, json!({})).await,
            Ok(End::Refused(error)) => refuse(&state, call, &writer, &header, error).await,
            Ok(End::Closed) => Ok(()),
            Err(error) => Err(error),
        };
        state.offsets_watches.finish(key, &token);
        if let Err(error) = result {
            tracing::warn!(error = %error, "could not send session progress to a module");
        }
    });
    Ok(())
}

enum End {
    Cancelled,
    Refused(Value),
    Closed,
}

async fn run(
    header: &EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    session: [u8; 16],
    stream: Arc<str>,
    cancel: &CancellationToken,
) -> Result<End, ModuleError> {
    let Some(store) = state.store.as_ref() else {
        return Ok(End::Refused(json!({"error":"unavailable"})));
    };
    let (signal, mut changes) = watch::channel(());
    let _subscription = store.subscribe_session_changes(
        session,
        Arc::new(move || {
            signal.send_modify(|_| {});
        }),
    );
    let mut enrollment_changes = state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::subscribe_enrollment_changes);
    // Whether the backup account still exists decides about `cloudBackup`, too.
    let mut membership = state.membership.subscribe();
    let mut previous = None;
    loop {
        // Mark before reading: a commit racing the read remains pending even
        // when several earlier commits were coalesced into this wakeup.
        changes.borrow_and_update();
        if let Some(enrollment) = &mut enrollment_changes {
            enrollment.borrow_and_update();
        }
        membership.borrow_and_update();
        let state = Arc::clone(state);
        let stream = Arc::clone(&stream);
        let current = tokio::task::spawn_blocking(move || snapshot(&state, session, &stream))
            .await
            .map_err(|error| ModuleError::Message(error.to_string()))?;
        match current {
            Err(error) => return Ok(End::Refused(error)),
            Ok(notice) if previous.as_ref() != Some(&notice) => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Ok(End::Cancelled),
                    result = emit(writer, header, FrameType::StreamData, notice.clone()) => result?,
                }
                previous = Some(notice);
            }
            Ok(_) => {}
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(End::Cancelled),
            _ = writer.closed() => return Ok(End::Closed),
            changed = changes.changed() => if changed.is_err() { return Ok(End::Closed); },
            _ = membership.changed() => {},
            () = async {
                if let Some(enrollment) = &mut enrollment_changes {
                    let _ = enrollment.changed().await;
                } else {
                    std::future::pending().await
                }
            } => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_watch_late_cleanup_cannot_remove_a_rebound_subscription() {
        let watches = Watches::default();
        let key = (1, 2, 3);
        let previous = Arc::new(CancellationToken::new());
        assert!(watches.register(key, Arc::clone(&previous), "reserved:old".into()));
        watches.close_route(1, Some(2));
        assert!(previous.is_cancelled());
        let current = Arc::new(CancellationToken::new());
        assert!(watches.register(key, Arc::clone(&current), "reserved:new".into()));
        watches.finish(key, &previous);
        assert!(watches.0.lock().unwrap().contains_key(&key));
        watches.finish(key, &current);
        assert!(watches.0.lock().unwrap().is_empty());
    }
}
