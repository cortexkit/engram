//! Management-surface delivery of the participant door's local offsets.

use crate::{session_door, EngramState, ManagementRequest, ModuleError};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use subc_protocol::{Frame, FrameType, Principal};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(crate) struct Binding {
    pub epoch: u32,
    pub principal: Option<Principal>,
    pub scoped: bool,
}

type Key = (u16, u32, u64);

#[derive(Default)]
pub(crate) struct Watches(Mutex<HashMap<Key, Arc<CancellationToken>>>);

impl Watches {
    fn finish(&self, key: Key, token: &Arc<CancellationToken>) {
        let mut watches = self.0.lock().unwrap();
        if watches
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, token))
        {
            watches.remove(&key);
        }
    }

    pub fn cancel(&self, frame: &Frame) {
        let key = (frame.header.channel, frame.header.epoch, frame.header.corr);
        if let Some(token) = self.0.lock().unwrap().get(&key) {
            token.cancel();
        }
    }

    pub fn close_route(&self, channel: u16, epoch: Option<u32>) {
        self.0.lock().unwrap().retain(|&(ch, ep, _), token| {
            if ch == channel && epoch.is_none_or(|epoch| ep == epoch) {
                token.cancel();
                false
            } else {
                true
            }
        });
    }
}

pub(crate) fn is_request(frame: &Frame) -> bool {
    serde_json::from_slice::<ManagementRequest>(&frame.body)
        .is_ok_and(|request| request.method == session_door::OFFSETS_WATCH)
}

fn snapshot(state: &EngramState, session: [u8; 16], stream: &str) -> Result<Value, Value> {
    let cloud_backup = session_door::checked_enrollment(state)?.is_some();
    let store = state
        .store
        .as_ref()
        .ok_or_else(|| json!({"error":"unavailable"}))?;
    let moved = store
        .session_cut_fence(session)
        .map_err(storage)?
        .is_some_and(|(_, handed_off)| handed_off);
    let released = if cloud_backup {
        store
            .get_lease_state(session)
            .map_err(storage)?
            .filter(|row| {
                row.state == engram_store::LeaseState::Inactive && row.classification_term.is_some()
            })
            .map(|row| crate::idle_released(store, &row).map(|idle| !idle))
            .transpose()
            .map_err(storage)?
            .unwrap_or(false)
    } else {
        false
    };
    if moved || released {
        return Err(json!({"error":"container_handed_off"}));
    }
    session_door::offset_reply(state, session, stream, cloud_backup)
}

fn storage(error: impl std::fmt::Display) -> Value {
    json!({"error":"unavailable","message":error.to_string()})
}

async fn emit(
    writer: &mpsc::Sender<Frame>,
    request: &Frame,
    ty: FrameType,
    value: Value,
) -> Result<(), ModuleError> {
    let (ty, body) = crate::reply::body(ty, &value)?;
    let frame = Frame::build_with_version(
        request.header.ver,
        ty,
        crate::control_flags(),
        request.header.channel,
        request.header.epoch,
        request.header.corr,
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
    let admitted = (|| {
        let binding = state
            .management_routes
            .lock()
            .unwrap()
            .get(&frame.header.channel)
            .cloned()
            .filter(|binding| binding.epoch == frame.header.epoch)
            .ok_or_else(|| json!({"error":"caller_forbidden"}))?;
        let stream = session_door::stream(binding.principal.as_ref(), binding.scoped)?;
        if !frame.header.flags.is_subscription() {
            return Err(crate::agent_sync::invalid_field("subscription"));
        }
        let session = EngramState::session_ref(&params)
            .map_err(|_| crate::agent_sync::invalid_field("sessionRef"))?;
        Ok((session, stream))
    })();
    let (session, stream) = match admitted {
        Ok(value) => value,
        Err(error) => {
            return emit(
                writer,
                &frame,
                FrameType::Error,
                crate::agent_sync::error_body(error),
            )
            .await
        }
    };
    let key = (frame.header.channel, frame.header.epoch, frame.header.corr);
    let token = Arc::new(CancellationToken::new());
    let duplicate = {
        let mut watches = state.offsets_watches.0.lock().unwrap();
        if let std::collections::hash_map::Entry::Vacant(entry) = watches.entry(key) {
            entry.insert(token.clone());
            false
        } else {
            true
        }
    };
    if duplicate {
        return emit(
            writer,
            &frame,
            FrameType::Error,
            crate::agent_sync::error_body(crate::agent_sync::invalid_field("corr")),
        )
        .await;
    }
    let state = Arc::clone(state);
    let writer = writer.clone();
    tokio::spawn(async move {
        let result = run(&frame, &writer, &state, session, stream, &token).await;
        state.offsets_watches.finish(key, &token);
        if let Err(error) = result {
            eprintln!("engram: offsets watch delivery failed: {error}");
        }
    });
    Ok(())
}

async fn run(
    frame: &Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    session: [u8; 16],
    stream: String,
    cancel: &CancellationToken,
) -> Result<(), ModuleError> {
    let Some(store) = state.store.as_ref() else {
        return emit(
            writer,
            frame,
            FrameType::Error,
            crate::agent_sync::error_body(json!({"error":"unavailable"})),
        )
        .await;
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
    let mut previous = None;
    loop {
        // Mark before reading: a commit racing the read remains pending even
        // when several earlier commits were coalesced into this wakeup.
        changes.borrow_and_update();
        if let Some(enrollment) = &mut enrollment_changes {
            enrollment.borrow_and_update();
        }
        let state = Arc::clone(state);
        let stream = stream.clone();
        let current = tokio::task::spawn_blocking(move || snapshot(&state, session, &stream))
            .await
            .map_err(|error| ModuleError::Message(error.to_string()))?;
        match current {
            Err(error) => {
                return emit(
                    writer,
                    frame,
                    FrameType::Error,
                    crate::agent_sync::error_body(error),
                )
                .await
            }
            Ok(notice) if previous.as_ref() != Some(&notice) => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return emit(writer, frame, FrameType::StreamEnd, json!({})).await,
                    result = emit(writer, frame, FrameType::StreamData, notice.clone()) => result?,
                }
                previous = Some(notice);
            }
            Ok(_) => {}
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return emit(writer, frame, FrameType::StreamEnd, json!({})).await,
            _ = writer.closed() => return Ok(()),
            changed = changes.changed() => if changed.is_err() { return Ok(()); },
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
        watches.0.lock().unwrap().insert(key, Arc::clone(&previous));
        watches.close_route(1, Some(2));
        assert!(previous.is_cancelled());
        let current = Arc::new(CancellationToken::new());
        watches.0.lock().unwrap().insert(key, Arc::clone(&current));
        watches.finish(key, &previous);
        assert!(watches.0.lock().unwrap().contains_key(&key));
        watches.finish(key, &current);
        assert!(watches.0.lock().unwrap().is_empty());
    }
}
