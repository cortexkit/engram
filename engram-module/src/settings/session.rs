//! Settings delivery on Engram's existing registration stream.

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::{de::DeserializeOwned, Serialize};
use subc_protocol::{
    config::{
        ConfigAppliedReply, ConfigAppliedRequest, ConfigApplyResult, ConfigChanged,
        ConfigDeclareReply, ConfigDeclareRequest, ConfigGetReply, ConfigGetRequest,
        ConfigReviewRequest, ConfigStatus, ConfigView, CONFIG_CHANGED_OP, CONFIG_GATE_CAPABILITY,
        CONFIG_REVIEW_OP,
    },
    ErrorBody, Frame, FrameType,
};
use tokio::{
    sync::{mpsc, oneshot, Notify},
    task::JoinHandle,
};

use super::{
    config_apply, config_declaration, config_files, config_review, conversion,
    managed_settings_path_error, ENABLE_MANAGED_SETTINGS,
};
use crate::{control_flags, EngramState};

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_GET_RETRY: Duration = Duration::from_secs(1);
const MAX_GET_RETRY: Duration = Duration::from_secs(60);

pub(crate) struct Session {
    module: String,
    version: u8,
    managed: bool,
    changed: Notify,
    calls: Mutex<Calls>,
}

struct Calls {
    next: u64,
    pending: Option<(u64, oneshot::Sender<Frame>)>,
}

impl Session {
    pub(crate) fn new(module: String, version: u8, capabilities: &[String]) -> Arc<Self> {
        Arc::new(Self {
            module,
            version,
            managed: ENABLE_MANAGED_SETTINGS
                && capabilities.iter().any(|cap| cap == CONFIG_GATE_CAPABILITY),
            changed: Notify::new(),
            // 1/2 are HELLO/readiness; operator confirmations use multiples of
            // three and claim mints use 4, 7, 10, ... . Settings use 5, 8, 11, ... .
            calls: Mutex::new(Calls {
                next: 5,
                pending: None,
            }),
        })
    }

    pub(crate) fn start(
        self: &Arc<Self>,
        state: Arc<EngramState>,
        writer: mpsc::Sender<Frame>,
    ) -> Option<JoinHandle<()>> {
        let data_dir =
            std::path::PathBuf::from(cortexkit_store_types::module_data_dir(&self.module));
        let canonical_path = crate::config::managed_settings_path();
        self.start_with_paths(state, writer, canonical_path.as_deref(), &data_dir)
    }

    #[cfg(test)]
    pub(super) fn start_in_data_dir(
        self: &Arc<Self>,
        state: Arc<EngramState>,
        writer: mpsc::Sender<Frame>,
        path: Option<&Path>,
        data_dir: &Path,
    ) -> Option<JoinHandle<()>> {
        self.start_with_paths(state, writer, path, data_dir)
    }

    fn start_with_paths(
        self: &Arc<Self>,
        state: Arc<EngramState>,
        writer: mpsc::Sender<Frame>,
        managed_path: Option<&Path>,
        data_dir: &Path,
    ) -> Option<JoinHandle<()>> {
        if !self.managed {
            if let Some(path) = managed_path {
                if conversion::convert_user_file(&state.settings, path, data_dir) {
                    config_files(&state.settings, path);
                }
            } else {
                state.settings.refuse(managed_settings_path_error());
            }
            return crate::enrollment::device_name::publish_in_background(&state);
        }
        match config_declaration(managed_path) {
            Ok(declaration) => {
                // Conversion finishes (or reports why it refused) before the
                // daemon reviews this file against the managed schema.
                if let Some(path) = managed_path {
                    conversion::convert_user_file(&state.settings, path, data_dir);
                }
                let session = Arc::clone(self);
                Some(tokio::spawn(async move {
                    session.run(&state, &writer, declaration).await
                }))
            }
            Err(reason) => {
                state.settings.refuse(reason);
                None
            }
        }
    }

    pub(crate) fn handle(&self, frame: &Frame, writer: &mpsc::Sender<Frame>) -> bool {
        if !self.managed || frame.header.channel != 0 || frame.header.epoch != 0 {
            return false;
        }
        match frame.header.ty {
            FrameType::Response | FrameType::Error => {
                let mut calls = self.calls.lock().unwrap();
                if calls
                    .pending
                    .as_ref()
                    .is_some_and(|(corr, _)| *corr == frame.header.corr)
                {
                    let (_, waiter) = calls.pending.take().unwrap();
                    let _ = waiter.send(frame.clone());
                    return true;
                }
            }
            FrameType::Push if is_op(frame, CONFIG_CHANGED_OP) => {
                match serde_json::from_slice::<ConfigChanged>(&frame.body) {
                    Ok(hint) if hint.project_id.is_none() => self.changed.notify_one(),
                    Ok(_) => {} // Engram has no project settings to refresh.
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "could not read a notice about changed settings"
                        )
                    }
                }
                return true;
            }
            FrameType::Request if is_op(frame, CONFIG_REVIEW_OP) => {
                let writer = writer.clone();
                let module = self.module.clone();
                let frame = frame.clone();
                // Reviewing immutable snapshots must not delay health probes or
                // replies to the module's own control calls on this stream.
                tokio::spawn(async move {
                    let reply =
                        tokio::task::spawn_blocking(move || review_reply(&module, &frame)).await;
                    if let Ok(Ok(reply)) = reply {
                        let _ = tokio::time::timeout(CALL_TIMEOUT, writer.send(reply)).await;
                    }
                });
                return true;
            }
            _ => {}
        }
        false
    }

    async fn run(
        &self,
        state: &EngramState,
        writer: &mpsc::Sender<Frame>,
        declaration: ConfigDeclareRequest,
    ) {
        let mut delivery = Delivery::default();
        match self.call::<ConfigDeclareReply>(writer, &declaration).await {
            Ok(_) => self.refresh_with_retry(&mut delivery, state, writer).await,
            Err(error) => state.settings.refuse(error.to_string()),
        }
        if let Some(refresh) = crate::enrollment::device_name::publish_in_background(state) {
            let _ = refresh.await;
        }
        // Even when declaration was refused, it was the one declaration for this
        // connection. A new hint triggers another settings refresh.
        loop {
            self.changed.notified().await;
            self.refresh_with_retry(&mut delivery, state, writer).await;
        }
    }

    async fn refresh_with_retry(
        &self,
        delivery: &mut Delivery,
        state: &EngramState,
        writer: &mpsc::Sender<Frame>,
    ) {
        let mut delay = FIRST_GET_RETRY;
        while delivery.refresh(self, state, writer).await {
            // The notification for this edit was already consumed. Retry a
            // lost GET reply even if no further edit arrives.
            tokio::select! {
                _ = tokio::time::sleep(delay) => delay = (delay * 2).min(MAX_GET_RETRY),
                _ = self.changed.notified() => delay = FIRST_GET_RETRY,
            }
        }
    }

    async fn call<T: DeserializeOwned>(
        &self,
        writer: &mpsc::Sender<Frame>,
        request: &impl Serialize,
    ) -> Result<T, CallError> {
        let body = serde_json::to_vec(request).map_err(CallError::json)?;
        let (sender, receiver) = oneshot::channel();
        let corr = {
            let mut calls = self.calls.lock().unwrap();
            let corr = calls.next;
            calls.next = corr
                .checked_add(3)
                .ok_or_else(|| CallError::local("settings correlation IDs exhausted"))?;
            calls.pending = Some((corr, sender));
            corr
        };
        let _waiter = Waiter(self);
        let request = control_frame(self.version, FrameType::Request, corr, body)?;
        let reply = tokio::time::timeout(CALL_TIMEOUT, async {
            writer
                .send(request)
                .await
                .map_err(|_| CallError::local("settings connection closed"))?;
            receiver
                .await
                .map_err(|_| CallError::local("settings connection closed"))
        })
        .await
        .map_err(|_| CallError::TimedOut)??;
        if reply.header.ty == FrameType::Error {
            return Err(CallError::Refused(
                serde_json::from_slice(&reply.body).map_err(CallError::json)?,
            ));
        }
        serde_json::from_slice(&reply.body).map_err(CallError::json)
    }
}

struct Waiter<'a>(&'a Session);

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.calls.lock().unwrap().pending = None;
    }
}

#[derive(Debug, thiserror::Error)]
enum CallError {
    #[error("{}: {}", .0.code, .0.message)]
    Refused(ErrorBody),
    #[error("settings control call timed out")]
    TimedOut,
    #[error("{0}")]
    Local(String),
}

impl CallError {
    fn local(message: impl Into<String>) -> Self {
        Self::Local(message.into())
    }

    fn json(error: serde_json::Error) -> Self {
        Self::local(format!("invalid settings control body: {error}"))
    }
}

#[derive(Default)]
struct Delivery {
    applied: bool,
    report: Option<ConfigAppliedRequest>,
}

impl Delivery {
    /// Returns true only for a GET timeout. Invalid snapshots and error
    /// replies from the daemon wait for another settings notification.
    async fn refresh(
        &mut self,
        session: &Session,
        state: &EngramState,
        writer: &mpsc::Sender<Frame>,
    ) -> bool {
        if !self.report(session, state, writer).await {
            return false;
        }
        let reply = match session
            .call::<ConfigGetReply>(writer, &ConfigGetRequest::new())
            .await
        {
            Ok(reply) => reply,
            Err(error) => {
                state.settings.refuse(error.to_string());
                return matches!(error, CallError::TimedOut);
            }
        };
        let Some(view) = reply.pending.as_ref().or(reply.active.as_ref()) else {
            state.settings.refuse("config.get returned no view".into());
            return false;
        };
        if !machine_view(view)
            || reply
                .active
                .as_ref()
                .is_some_and(|active| !machine_view(active))
        {
            state
                .settings
                .refuse("config.get returned an unknown status or a non-user settings view".into());
            return false;
        }
        let attempt = if reply.pending.is_some() || reply.declaration_pending.is_some() {
            view.attempt
        } else {
            None
        };
        if reply.pending.is_some() && attempt.is_none() {
            state
                .settings
                .refuse("pending settings have no delivery attempt".into());
            return false;
        }

        // On reconnect, restore the last approved view first. A refusal of
        // the pending view must not leave a fresh process with no settings.
        if !self.applied && reply.pending.is_some() {
            if let Some(active) = &reply.active {
                if !active.status.is_active() {
                    state
                        .settings
                        .refuse("config.get returned an inactive recovery view".into());
                    return false;
                }
                if config_apply(&state.settings, &session.module, active).is_err() {
                    return false;
                }
                self.applied = true;
            }
        }

        let (result, reasons) = match config_apply(&state.settings, &session.module, view) {
            Ok(()) => {
                self.applied = true;
                (ConfigApplyResult::Ack, vec![])
            }
            Err(reason) => (ConfigApplyResult::Nack, vec![reason]),
        };
        if let Some(attempt) = attempt {
            self.report = Some(ConfigAppliedRequest::new(
                view.generation,
                attempt,
                result,
                reasons,
            ));
            self.report(session, state, writer).await;
        }
        false
    }

    async fn report(
        &mut self,
        session: &Session,
        state: &EngramState,
        writer: &mpsc::Sender<Frame>,
    ) -> bool {
        let Some(report) = &self.report else {
            return true;
        };
        match session.call::<ConfigAppliedReply>(writer, report).await {
            Ok(_) => {
                self.report = None;
                true
            }
            Err(error) => {
                // Only anchor_pending permits replay. Other refusals require
                // fetching a fresh delivery attempt after the next hint.
                if !matches!(&error, CallError::Refused(body) if body.code == "anchor_pending") {
                    self.report = None;
                }
                state.settings.refuse(error.to_string());
                false
            }
        }
    }
}

fn machine_view(view: &ConfigView) -> bool {
    use subc_protocol::config::ConfigLayer;
    view.project_id.is_none()
        && matches!(
            view.status,
            ConfigStatus::Active | ConfigStatus::Pending | ConfigStatus::Unstamped
        )
        && view
            .layers
            .iter()
            .all(|layer| matches!(layer.layer, ConfigLayer::Default | ConfigLayer::User))
}

fn is_op(frame: &Frame, op: &str) -> bool {
    // Only inspect the tag here: snapshot decoding and validation run off the
    // frame reader. IgnoredAny skips all other members without allocating them.
    #[derive(serde::Deserialize)]
    struct Tag<'a> {
        op: &'a str,
    }
    serde_json::from_slice::<Tag<'_>>(&frame.body).is_ok_and(|tag| tag.op == op)
}

fn review_reply(module: &str, request: &Frame) -> Result<Frame, CallError> {
    let (ty, body) = match serde_json::from_slice::<ConfigReviewRequest>(&request.body) {
        Ok(review) => (
            FrameType::Response,
            serde_json::to_vec(&config_review(module, review)),
        ),
        Err(_) => (
            FrameType::Error,
            serde_json::to_vec(&ErrorBody::new(
                "invalid_request",
                "invalid config.review snapshots",
            )),
        ),
    };
    control_frame(
        request.header.ver,
        ty,
        request.header.corr,
        body.map_err(CallError::json)?,
    )
}

fn control_frame(version: u8, ty: FrameType, corr: u64, body: Vec<u8>) -> Result<Frame, CallError> {
    Frame::build_with_version(version, ty, control_flags(), 0, 0, corr, body)
        .map_err(|error| CallError::local(format!("building settings control frame: {error}")))
}
