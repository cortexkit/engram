pub(crate) mod app_causes;
pub(crate) mod started;

use crate::capture::project;
use crate::*;
use app_causes::AppContext;
use started::{OperationRefusal, OperationReply};
use subc_protocol::peer::RouteBindPeer;
use subc_protocol::scope::{FederatedPeerClass, ScopeKind, ScopeStamp};

pub(crate) const DEFAULT_MODULE_ID: &str = "engram";

pub(crate) const BACKUP_STATUS_OP: &str = "backup.status";
pub(crate) const BACKUP_USAGE_OP: &str = "backup.usage";
pub(crate) const BACKUP_OVERVIEW_OP: &str = "backup.overview";
pub(crate) const BACKUP_LIST_OP: &str = "backup.list";
pub(crate) const BACKUP_BROWSE_OP: &str = "backup.browse";
pub(crate) const BACKUP_COMPUTERS_OP: &str = "backup.computers";

pub(crate) const BACKUP_RUN_OP: &str = "backup.run";

pub(crate) const BACKUP_PUBLISH_OP: &str = "backup.publish";

pub(crate) const BACKUP_STATUS_REUSED_OBJECTS_PATH: [&str; 2] = ["lastGeneration", "reusedObjects"];

pub(crate) const EXPORT_GENERATION_OP: &str = "engram.export_generation";

pub(crate) const GENERATION_RETIREMENT_BACKFILL_OP: &str = "engram.generation_retirement_backfill";

pub(crate) const RESTORE_RUN_OP: &str = "restore.run";

pub(crate) const RETENTION_SET_OP: &str = "engram.retention_set";
pub(crate) const RETAINED_ENTRIES_OP: &str = "engram.retained_entries";
pub(crate) const RELEASE_ENTRY_FLOORS_OP: &str = "engram.release_entry_floors";

pub(crate) const ENROLL_OP: &str = "engram.enroll";

pub(crate) const VERIFY_OP: &str = "backup.verify";

pub(crate) const RECOVER_OP: &str = "engram.recover";

pub(crate) const ENROLL_REQUEST_OP: &str = "engram.enroll_request";

pub(crate) const ENROLL_CHALLENGE_OP: &str = "engram.enroll_challenge";

pub(crate) const ENROLL_APPROVE_OP: &str = "engram.enroll_approve";

pub(crate) const ENROLL_COMPLETE_OP: &str = "engram.enroll_complete";

pub(crate) const REVOKE_OP: &str = "engram.revoke";

pub(crate) const RECOVERY_CONFIRM_OP: &str = "engram.recovery_confirm";

pub(crate) const RECOVERY_MOVE_OP: &str = "engram.recovery_move";

pub(crate) const PURGE_OP: &str = "engram.purge";

pub(crate) const BACKUP_WIPE_OP: &str = "engram.backup_wipe";

pub(crate) const UNENROLL_OP: &str = "engram.unenroll";

pub(crate) const QUOTA_SET_OP: &str = "engram.quota_set";

pub(crate) const SESSION_ADMIT_OP: &str = "session.admit";

pub(crate) const SESSION_READ_OP: &str = "session.read";

pub(crate) const SESSION_STOP_EVAL_OP: &str = "session.stop_eval";

pub(crate) const SESSION_SEED_FENCE_OP: &str = "session.seed_fence";

pub(crate) const SESSION_STATUS_OP: &str = "session.status";

pub(crate) const SESSION_REGISTER_OP: &str = "session.register";

pub(crate) const SESSION_HANDOFF_OP: &str = "session.handoff";

pub(crate) const SESSION_FORCE_TAKE_OP: &str = "session.force_take";

pub(crate) const SESSION_PARK_REPAIR_OP: &str = "session.park_repair";

pub(crate) const SESSION_FORK_PUBLISH_OP: &str = "session.fork_publish";

pub(crate) const ROOTS_OP: &str = "engram.roots";

fn paired_desktop(
    principal: Option<&subc_protocol::Principal>,
    scope: Option<&ScopeStamp>,
) -> bool {
    matches!(principal, Some(subc_protocol::Principal::Reserved { module_id, .. }) if module_id == "callosum")
        && scope
            .and_then(|scope| scope.attributes.federated.as_ref())
            .is_some_and(|peer| {
                peer.peer_class == FederatedPeerClass::App && peer.remote_claim.is_none()
            })
}

pub(crate) fn desktop_project_route(binding: &session_offsets_watch::Binding, epoch: u32) -> bool {
    binding.epoch == epoch
        && (binding.paired_desktop
            || (!binding.scoped
                && !matches!(
                    binding.principal,
                    Some(subc_protocol::Principal::Reserved { .. })
                )
                && binding
                    .operator_app
                    .as_ref()
                    .is_some_and(|app| app.app == "alfonso-desktop")))
}

fn desktop_project_method(method: &str) -> bool {
    matches!(
        method,
        project::OPERATION | project_files::PREVIEW | project_files::BRING | project_files::SOURCES
    )
}

fn paired_desktop_method(method: &str) -> bool {
    matches!(
        method,
        BACKUP_COMPUTERS_OP
            | BACKUP_OVERVIEW_OP
            | backup_app::watch::WATCH
            | crate::backup_enable::ENABLE
            | crate::backup_enable::CANCEL
            | crate::backup_enable::JOIN
    ) || desktop_project_method(method)
}

/// Whether this build serves [`raw_session_op`] operations.
pub(crate) const RAW_SESSIONS_ALLOWED: bool = cfg!(any(test, debug_assertions));

/// Operations that read or write a conversation's records, or move its lease,
/// without asking anybody. Modules use the session door instead, which knows
/// which module calls and lets it at its own streams only. These know only that
/// the caller runs as the same user, so any program that a Fonso starts could
/// use them on another Fonso's conversation. They exist for tests and
/// diagnosis; a released program refuses them.
fn raw_session_op(method: &str) -> bool {
    matches!(
        method,
        SESSION_ADMIT_OP
            | SESSION_READ_OP
            | SESSION_STOP_EVAL_OP
            | SESSION_SEED_FENCE_OP
            | SESSION_REGISTER_OP
            | SESSION_HANDOFF_OP
            | SESSION_FORK_PUBLISH_OP
    )
}

fn local_project_method(method: &str) -> bool {
    matches!(method, project_files::SOURCES | project_files::WATCH)
}

fn request_method(frame: &Frame) -> Option<std::borrow::Cow<'_, str>> {
    #[derive(Deserialize)]
    struct MethodOnly<'a> {
        #[serde(borrow)]
        method: std::borrow::Cow<'a, str>,
    }
    serde_json::from_slice::<MethodOnly<'_>>(&frame.body)
        .ok()
        .map(|request| request.method)
}

fn request_matches(frame: &Frame, allowed: impl FnOnce(&str) -> bool) -> bool {
    request_method(frame).is_some_and(|method| allowed(&method))
}

pub(crate) async fn refuse_restricted_caller(
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    management_binding: Option<&session_offsets_watch::Binding>,
) -> Result<(), ModuleError> {
    // Paired apps can receive a cause explaining why the admission gate
    // refused a method, without letting that method run.
    let app = management_binding
        .filter(|binding| binding.paired_desktop && binding.epoch == frame.header.epoch)
        .and_then(|binding| {
            let method = request_method(frame);
            let app = AppContext::for_request(&frame.header, method.as_deref(), Some(binding))?;
            Some(match method {
                Some(method) => app.before_operation(&method, restricted_dry_run(frame, &method)),
                None => app,
            })
        });
    app_causes::refuse(
        writer,
        &frame.header,
        app,
        "caller_forbidden",
        "management operation requires an operator connection",
    )
    .await
}

fn restricted_dry_run(frame: &Frame, method: &str) -> bool {
    #[derive(Deserialize)]
    struct DryRun {
        #[serde(rename = "dryRun")]
        dry_run: Option<bool>,
    }

    #[derive(Deserialize)]
    struct ParamsOnly {
        params: Option<DryRun>,
    }

    // On refusal, inspect just the flag without materializing other parameters.
    started::Operation::accepts_dry_run(method)
        && serde_json::from_slice::<ParamsOnly>(&frame.body)
            .ok()
            .and_then(|request| request.params?.dry_run)
            == Some(true)
}

pub(crate) fn paired_project_request(
    binding: &session_offsets_watch::Binding,
    frame: &Frame,
) -> bool {
    binding.paired_desktop
        && desktop_project_route(binding, frame.header.epoch)
        && request_matches(frame, paired_desktop_method)
}

pub(crate) fn paired_computer_request(
    binding: &session_offsets_watch::Binding,
    frame: &Frame,
) -> bool {
    binding.epoch == frame.header.epoch
        && binding.join_computer.is_some()
        && request_matches(frame, |method| {
            matches!(method, backup_join::REQUEST | backup_join::STATUS)
        })
}

pub(crate) fn local_project_request(
    binding: &session_offsets_watch::Binding,
    frame: &Frame,
) -> bool {
    binding.local_module
        && binding.epoch == frame.header.epoch
        && request_matches(frame, local_project_method)
}

pub(crate) fn restore_key_try_request(
    state: &EngramState,
    binding: &session_offsets_watch::Binding,
    frame: &Frame,
) -> bool {
    use crate::restore_runtime::preview;
    state.restore_preview.handles(preview::TRY)
        && preview::allowed(preview::TRY, binding, frame.header.epoch)
        && request_matches(frame, |method| method == preview::TRY)
}

pub(crate) async fn handle_control_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
) -> Result<(), ModuleError> {
    // A control request this build cannot decode (an op or field from a newer
    // daemon) is refused on its own correlation id. Returning the decode error
    // instead would end the frame loop and stop the module, and the daemon's
    // retry after the restart would stop it again.
    let request = match serde_json::from_slice::<ModuleControlRequest>(&frame.body) {
        Ok(request) => request,
        Err(error) => {
            let body = serde_json::to_vec(&ErrorBody::new(
                subc_protocol::error_codes::INVALID_REQUEST,
                format!("control request could not be decoded by engram: {error}"),
            ))
            .map_err(ModuleError::Json)?;
            let refusal = Frame::build_with_version(
                frame.header.ver,
                FrameType::Error,
                control_flags(),
                0,
                0,
                frame.header.corr,
                body,
            )
            .map_err(|e| ModuleError::Message(e.to_string()))?;
            return send(writer, refusal).await;
        }
    };
    let body = match request {
        ModuleControlRequest::RouteBind {
            route_channel,
            epoch,
            target,
            scope,
            principal,
            ..
        } => {
            state.offsets_watches.close_route(route_channel, None);
            state.backup_jobs.watches.close_route(route_channel, None);
            state
                .management_routes
                .lock()
                .unwrap()
                .remove(&route_channel);
            if let Ok(mut routes) = state.session_routes.lock() {
                routes.remove(&route_channel);
            }
            if session_door::is_target(&target) {
                if let Some((code, reason)) = state.recovery_request_refusal() {
                    let refusal = Frame::build_with_version(
                        frame.header.ver,
                        FrameType::Error,
                        control_flags(),
                        0,
                        0,
                        frame.header.corr,
                        serde_json::to_vec(&ErrorBody::new(code, reason))
                            .map_err(ModuleError::Json)?,
                    )
                    .map_err(|error| ModuleError::Message(error.to_string()))?;
                    return send(writer, refusal).await;
                }
                state
                    .session_routes
                    .lock()
                    .map_err(|_| ModuleError::Message("session route lock poisoned".into()))?
                    .insert(
                        route_channel,
                        session_door::Binding {
                            epoch,
                            principal,
                            scoped: scope.is_some(),
                        },
                    );
                let body = serde_json::to_vec(&ModuleControlResponse::RouteBindAck {})
                    .map_err(ModuleError::Json)?;
                let reply = Frame::build_with_version(
                    frame.header.ver,
                    FrameType::Response,
                    control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    body,
                )
                .map_err(|e| ModuleError::Message(e.to_string()))?;
                return send(writer, reply).await;
            }
            let paired_desktop = paired_desktop(principal.as_ref(), scope.as_ref());
            let join_computer = backup_join::peer_computer(principal.as_ref(), scope.as_ref());
            let paired_peer_name = scope
                .as_ref()
                .filter(|_| paired_desktop)
                .and_then(|scope| scope.attributes.federated.as_ref())
                .map(|peer| peer.peer_name.clone());
            let local_module = matches!(principal, Some(subc_protocol::Principal::Reserved { .. }))
                && scope.as_ref().is_none_or(|scope| {
                    scope.kind != ScopeKind::Federated && scope.attributes.federated.is_none()
                });
            // Scoped module and paired app routes may bind, but only the
            // operations that explicitly admit those callers can run on them.
            let reason =
                if scope.is_some() && !paired_desktop && join_computer.is_none() && !local_module {
                    Some("engram management refuses scoped binds".to_string())
                } else {
                    None
                };
            if let Some(reason) = reason {
                // The caller decides how often it tries.
                static LIMIT: LogLimit = LogLimit::new();
                if LIMIT.allow() {
                    let peer = scope
                        .as_ref()
                        .and_then(|scope| scope.attributes.federated.as_ref());
                    let origin = peer.map(|peer| (peer.peer_class, peer.origin_principal.as_ref()));
                    let claimed = peer.is_some_and(|peer| peer.remote_claim.is_some());
                    tracing::warn!(
                        detail = %format!("{reason}; origin {origin:?}, with a claim: {claimed}"),
                        "refused a connection that may not manage backups"
                    );
                }
                let body = serde_json::to_vec(&ErrorBody::new("management_bind_forbidden", reason))
                    .map_err(ModuleError::Json)?;
                let refusal = Frame::build_with_version(
                    frame.header.ver,
                    FrameType::Error,
                    control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    body,
                )
                .map_err(|e| ModuleError::Message(e.to_string()))?;
                return send(writer, refusal).await;
            }
            let peer: RouteBindPeer = serde_json::from_slice(&frame.body).unwrap_or_default();
            state.management_routes.lock().unwrap().insert(
                route_channel,
                session_offsets_watch::Binding {
                    epoch,
                    principal,
                    scoped: scope.is_some(),
                    operator_app: peer.operator_app,
                    paired_desktop,
                    paired_peer_name,
                    local_module,
                    join_computer,
                },
            );
            serde_json::to_vec(&ModuleControlResponse::RouteBindAck {})
                .map_err(ModuleError::Json)?
        }
        ModuleControlRequest::HealthCheck {} => {
            use cortexkit_causes::Causes;
            use subc_protocol::session::HealthAnswer;

            let crate::health::HealthReport {
                status,
                detail,
                metrics,
                summary,
                causes,
                last_saved_at: _,
            } = state.current_health_report();
            let enrich = status != HealthStatus::Ok && !causes.is_empty();
            let original = ModuleControlResponse::HealthCheck {
                status,
                detail: Some(detail),
                metrics: Some(metrics),
                summary,
            };
            let enriched = enrich
                .then(|| {
                    let causes = Causes::new(causes).ok()?;
                    Some(HealthAnswer::new(original.health_report()?).with_causes(Some(causes)))
                })
                .flatten();
            crate::reply::body_bytes_with_causes(&original, enriched.as_ref())?
        }
    };
    let response = Frame::build_with_version(
        frame.header.ver,
        FrameType::Response,
        control_flags(),
        0,
        0,
        frame.header.corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, response).await
}

/// Request fields that hold a secret, by method: the archive ticket's
/// password and the credentials used for backup recovery.
fn secret_fields(method: &str) -> &'static [&'static str] {
    match method {
        archive::tickets::TICKET_OP => &["password"],
        RECOVER_OP => &["derivedKey", "recoveryCode", "accountJwt"],
        RECOVERY_CONFIRM_OP => &["code", "recoveryCode"],
        _ => &[],
    }
}

/// A request's secret fields, moved out of its params into zeroizing storage.
#[derive(Default)]
pub(crate) struct RequestSecrets(Vec<(&'static str, zeroize::Zeroizing<String>)>);

impl RequestSecrets {
    /// Move each secret field that holds a string out of `params`, leaving
    /// `null` there. The string's buffer moves; nothing is copied.
    fn take_from(method: &str, params: &mut serde_json::Value) -> Self {
        let mut secrets = Vec::new();
        for field in secret_fields(method) {
            if let Some(serde_json::Value::String(secret)) = params
                .get_mut(*field)
                .filter(|value| value.is_string())
                .map(serde_json::Value::take)
            {
                secrets.push((*field, zeroize::Zeroizing::new(secret)));
            }
        }
        Self(secrets)
    }

    /// Hand one secret to a caller that takes it directly.
    pub(crate) fn take(&mut self, field: &str) -> Option<zeroize::Zeroizing<String>> {
        let index = self.0.iter().position(|(name, _)| *name == field)?;
        Some(self.0.swap_remove(index).1)
    }

    /// Run `f` with each secret moved back into its field of `params`, then
    /// move them out again, so only `Zeroizing` ever frees a buffer that held
    /// one. The handlers read these fields from params like any other.
    pub(crate) fn lend<T>(
        &mut self,
        params: &mut serde_json::Value,
        f: impl FnOnce(&serde_json::Value) -> T,
    ) -> T {
        if let Some(object) = params.as_object_mut() {
            for (field, secret) in &mut self.0 {
                object.insert(
                    (*field).to_owned(),
                    serde_json::Value::String(std::mem::take(&mut **secret)),
                );
            }
        }
        let result = f(params);
        for (field, secret) in &mut self.0 {
            if let Some(serde_json::Value::String(lent)) =
                params.get_mut(*field).map(serde_json::Value::take)
            {
                **secret = lent;
            }
        }
        result
    }
}

/// Decode a management request body. For a method that carries a secret
/// (such as an archive password or recovery key), wipe the raw body and
/// move the secret out of `params` into zeroizing storage at once, so every
/// refusal before the handler drops only zeroized copies.
pub(crate) fn decode_request(
    body: &mut Vec<u8>,
) -> Result<(ManagementRequest, RequestSecrets), serde_json::Error> {
    let mut request: ManagementRequest = serde_json::from_slice(body)?;
    if !secret_fields(&request.method).is_empty() {
        zeroize::Zeroize::zeroize(body);
    }
    let secrets = RequestSecrets::take_from(&request.method, &mut request.params);
    Ok((request, secrets))
}

/// A management request body: `{ "method": "...", "params": {...} }`.
#[derive(Debug, Deserialize)]
pub(crate) struct ManagementRequest {
    pub(crate) method: String,
    #[serde(default)]
    pub(crate) params: serde_json::Value,
}

/// RAII registration of an in-flight management op in the health
/// metrics. Keyed by corr id (unique per outstanding request on the
/// wire); removal on drop covers every exit path.
pub(crate) struct InFlightOp<'a> {
    pub(crate) state: &'a EngramState,
    pub(crate) corr: u64,
}

impl<'a> InFlightOp<'a> {
    pub(crate) fn track(state: &'a Arc<EngramState>, corr: u64, method: &str) -> Self {
        if let Ok(mut ops) = state.in_flight_ops.lock() {
            ops.insert(corr, (method.to_string(), std::time::Instant::now()));
        }
        Self { state, corr }
    }
}

impl Drop for InFlightOp<'_> {
    fn drop(&mut self) {
        if let Ok(mut ops) = self.state.in_flight_ops.lock() {
            ops.remove(&self.corr);
        }
    }
}

/// Refuse a request because the table that says who sent it can't be read. A
/// panic while it was locked leaves it like that until the next start.
pub(crate) async fn refuse_unknown_caller(
    writer: &mpsc::Sender<Frame>,
    header: &subc_protocol::EnvelopeHeader,
) -> Result<(), ModuleError> {
    send_route_error(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        "internal_error",
        "Engram can't tell which program sent this, because of an earlier internal failure. \
         Nothing was done. Restart CortexKit and try again.",
    )
    .await
}

#[cfg(test)]
pub(crate) async fn handle_management_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
) -> Result<(), ModuleError> {
    handle_management_request_from(frame, writer, state, None).await
}

pub(crate) async fn handle_management_request_from(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    admitted_binding: Option<session_offsets_watch::Binding>,
) -> Result<(), ModuleError> {
    handle_management_request_with_policy(
        frame,
        writer,
        state,
        admitted_binding,
        cloud_address::REQUEST_OVERRIDE_ALLOWED,
    )
    .await
}

async fn handle_management_request_with_policy(
    mut frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    admitted_binding: Option<session_offsets_watch::Binding>,
    allow_development_members: bool,
) -> Result<(), ModuleError> {
    let channel = frame.header.channel;
    let corr = frame.header.corr;
    // The route's binding epoch must echo on every reply, or the daemon
    // drops the frame as belonging to a stale binding of the slot.
    let epoch = frame.header.epoch;
    let ver = frame.header.ver;

    let (mut request, mut secrets) = match decode_request(&mut frame.body) {
        Ok(decoded) => decoded,
        Err(e) => {
            let app = AppContext::before_caller_check(
                &frame.header,
                None,
                admitted_binding.as_ref(),
                state,
            );
            return app_causes::refuse(
                writer,
                &frame.header,
                app,
                "invalid_request",
                &format!("management request body not decodable: {e}"),
            )
            .await;
        }
    };

    if let Some(error) = development_member_refusal(&request.params, allow_development_members) {
        let app = AppContext::before_caller_check(
            &frame.header,
            Some(&request.method),
            admitted_binding.as_ref(),
            state,
        )
        .map(|app| app.before_operation(&request.method, request.params["dryRun"] == true));
        return send_route_error_body(
            writer,
            ver,
            channel,
            epoch,
            corr,
            error,
            app.map(|app| app.classify("invalid_request")),
        )
        .await;
    }

    // A request keeps the caller that it came from if a route close removes the
    // binding before the spawned handler starts.
    let binding = match admitted_binding {
        Some(binding) => Some(binding),
        None => {
            let routes = state.management_routes.lock();
            let found = routes.map(|routes| routes.get(&channel).cloned());
            let Ok(found) = found.map_err(drop) else {
                return refuse_unknown_caller(writer, &frame.header).await;
            };
            found
        }
    };
    let app = AppContext::for_request(&frame.header, Some(&request.method), binding.as_ref())
        .map(|app| app.before_operation(&request.method, request.params["dryRun"] == true));
    if state.restore_preview.handles(&request.method) {
        use crate::restore_runtime::preview;
        if !binding
            .as_ref()
            .is_some_and(|binding| preview::allowed(&request.method, binding, epoch))
        {
            return refuse_restricted_caller(writer, &frame, binding.as_ref()).await;
        }
        let answer = preview::handle(state, &request.method, request.params).await;
        return match answer {
            Ok(value) => send_route_result(writer, ver, channel, epoch, corr, Ok(value)).await,
            Err(error) => {
                let mut body = crate::route_error_body(&error.code, &error.message)?;
                if let Some(detail) = error.detail {
                    body["detail"] = detail;
                }
                let cause = app
                    .filter(|_| error.code == "no_backup")
                    .map(|app| app.classify(&error.code));
                crate::send_route_error_body(writer, ver, channel, epoch, corr, body, cause).await
            }
        };
    }
    if state.confirmed_restore.handles(&request.method) {
        let allowed = binding.as_ref().is_some_and(|binding| {
            binding.epoch == epoch
                && !binding.scoped
                && !binding.paired_desktop
                && (matches!(binding.principal, Some(subc_protocol::Principal::Direct))
                    || (binding
                        .operator_app
                        .as_ref()
                        .is_some_and(|app| app.app == "alfonso-desktop")
                        && !matches!(
                            binding.principal,
                            Some(subc_protocol::Principal::Reserved { .. })
                        )))
        });
        if !allowed {
            return app_causes::refuse(
                writer,
                &frame.header,
                app,
                "caller_forbidden",
                "Only a direct local program or the trusted desktop app may continue a restore.",
            )
            .await;
        }
        let answer =
            crate::restore_runtime::confirmed::handle(state, &request.method, request.params).await;
        return match answer {
            Ok(value) => send_route_result(writer, ver, channel, epoch, corr, Ok(value)).await,
            Err(error) => {
                let mut body = crate::route_error_body(&error.code, &error.message)?;
                if let Some(detail) = error.detail {
                    body["detail"] = detail;
                }
                crate::send_route_error_body(writer, ver, channel, epoch, corr, body, None).await
            }
        };
    }
    let archive_ticket = request.method == archive::tickets::TICKET_OP;
    if request.method == session_door::OFFSETS_WATCH {
        return session_offsets_watch::start(frame, writer, state, request.params).await;
    }
    let protected = desktop_project_method(&request.method);
    if matches!(
        request.method.as_str(),
        backup_join::REQUEST | backup_join::STATUS
    ) {
        let computer = binding
            .filter(|binding| binding.epoch == epoch)
            .and_then(|binding| binding.join_computer);
        let Some(computer) = computer else {
            return send_route_error(
                writer,
                ver,
                channel,
                epoch,
                corr,
                "caller_forbidden",
                "Only Engram on a verified paired computer may call this operation.",
            )
            .await;
        };
        if let Some(sentence) = state.absent_store_damage() {
            return app_causes::refuse(
                writer,
                &frame.header,
                None,
                crate::startup::storage::DAMAGED,
                sentence,
            )
            .await;
        }
        let operation = logged_operation(&request.method);
        let started = std::time::Instant::now();
        let answer = backup_join::handle(state, computer, &request.method, request.params).await;
        log_operation(operation, started, refusal_code(&answer));
        return match answer {
            Ok(reply) => send_route_result(writer, ver, channel, epoch, corr, Ok(reply)).await,
            Err(error) => crate::backup_app::jobs::refuse(writer, &frame.header, error, None).await,
        };
    }
    let (forbidden, trusted_desktop, project_desktop, paired, peer, local_module) = {
        let binding = binding.as_ref();
        // Without a binding nobody knows who calls, so it isn't the operator.
        let forbidden = binding.is_none_or(|binding| {
            binding.epoch != epoch
                || binding.scoped
                || matches!(
                    binding.principal,
                    Some(subc_protocol::Principal::Reserved { .. })
                )
        });
        let trusted_desktop = binding
            .and_then(|binding| binding.operator_app.as_ref())
            .is_some_and(|app| app.app == "alfonso-desktop");
        let project_desktop = binding.is_some_and(|binding| desktop_project_route(binding, epoch));
        let paired = project_desktop && binding.is_some_and(|binding| binding.paired_desktop);
        let peer = binding
            .filter(|_| paired)
            .and_then(|binding| binding.paired_peer_name.clone());
        let local_module = local_project_method(&request.method)
            && binding.is_some_and(|binding| binding.local_module && binding.epoch == epoch);
        (
            forbidden,
            trusted_desktop,
            project_desktop,
            paired,
            peer,
            local_module,
        )
    };
    let project_run = request.method == project::OPERATION;
    let project_watch = request.method == project_files::WATCH;
    let paired = paired && paired_desktop_method(&request.method);
    let setup_op = matches!(
        request.method.as_str(),
        crate::backup_enable::ENABLE | crate::backup_enable::CANCEL | crate::backup_enable::JOIN
    );
    let caller_forbidden = || {
        app_causes::refuse(
            writer,
            &frame.header,
            app,
            "caller_forbidden",
            "management operation requires an operator connection",
        )
    };
    // The project-files watch checks its local-module stamp after the
    // recovery gate, so an unrecovered restore takes precedence.
    if !project_watch && forbidden && !paired && !local_module {
        return caller_forbidden().await;
    }
    // Setting backup up is also open to a program that a person runs in a
    // terminal. Every such call ends in a question to the person.
    if protected && !project_desktop && !local_module {
        return app_causes::refuse(
            writer,
            &frame.header,
            app,
            "operator_carrier_required",
            "This operation requires a trusted local or paired desktop app.",
        )
        .await;
    }
    use crate::backup_app::delete_restore_points;
    use crate::backup_app::jobs;
    if !trusted_desktop
        && request.method.starts_with("archive.")
        && MANAGEMENT_OPS.contains(&request.method.as_str())
    {
        return app_causes::refuse(
            writer,
            &frame.header,
            app,
            "operator_carrier_required",
            "This app build is not trusted on this computer; trust it with `ck app trust`.",
        )
        .await;
    }
    if paired && !project_run && project_files::has_cloud_overrides(&request.params) {
        return app_causes::refuse(
            writer,
            &frame.header,
            app,
            "invalid_request",
            "a paired desktop must use this computer's backup settings",
        )
        .await;
    }

    let method = request.method.as_str();
    let operation = logged_operation(method);
    let started = std::time::Instant::now();
    if raw_session_op(method) && !RAW_SESSIONS_ALLOWED {
        return caller_forbidden().await;
    }
    if method == ENROLL_OP && !crate::enrollment::CALLER_ENROLLMENT_ALLOWED {
        return app_causes::refuse(
            writer,
            &frame.header,
            app,
            "backup_enable_required",
            "Use engram.backup_enable to enroll this computer.",
        )
        .await;
    }
    if let Some(sentence) = state.absent_store_damage() {
        match method {
            BACKUP_OVERVIEW_OP => (),
            backup_app::watch::WATCH => {
                return backup_app::watch::start(frame, writer, state, app, project_desktop).await;
            }
            _ if MANAGEMENT_OPS.contains(&method) => {
                // Refuse before any of the sensitive operation handlers can
                // ask the daemon to confirm work that cannot be recorded.
                return app_causes::refuse(
                    writer,
                    &frame.header,
                    app,
                    crate::startup::storage::DAMAGED,
                    sentence,
                )
                .await;
            }
            _ => (),
        }
    }
    let backup_app_read = matches!(
        method,
        BACKUP_USAGE_OP
            | BACKUP_OVERVIEW_OP
            | BACKUP_LIST_OP
            | BACKUP_BROWSE_OP
            | BACKUP_COMPUTERS_OP
            | backup_app::history::HISTORY
    );
    let job = jobs::handles(method);
    let pause = backup_app::pause::handles(method);
    // Refuse work before its handler can validate, record a request key, or
    // start a watch that refreshes cloud usage. Overview uses local data only
    // during recovery; job status and its watch only read existing jobs.
    if !matches!(
        method,
        BACKUP_STATUS_OP
            | BACKUP_OVERVIEW_OP
            | BACKUP_COMPUTERS_OP
            | backup_app::history::HISTORY
            | jobs::RESTORE_STATUS
            | jobs::EXPORT_STATUS
            | jobs::WATCH
    ) {
        if let Some((code, reason)) = state.recovery_request_refusal() {
            if project_run {
                let code = if code == "busy" {
                    "unavailable".into()
                } else {
                    code
                };
                return jobs::refuse(writer, &frame.header, (code, reason).into(), app).await;
            }
            if backup_app_read || job || pause || method == backup_app::watch::WATCH {
                return jobs::refuse(writer, &frame.header, (code, reason).into(), app).await;
            }
            return app_causes::refuse(writer, &frame.header, app, &code, &reason).await;
        }
    }

    if project_run {
        let _in_flight = InFlightOp::track(state, corr, &request.method);
        return match project::handle(state, request.params).await {
            Ok(reply) => send_route_result(writer, ver, channel, epoch, corr, Ok(reply)).await,
            Err(error) => jobs::refuse(writer, &frame.header, error, app).await,
        };
    }
    if setup_op {
        let asks_here = method == crate::backup_enable::JOIN
            && jobs::blocking(state, |state| crate::backup_enable::shares_its_entry(state))
                .await
                .unwrap_or(false);
        // Another computer uses the same entry, so nothing may be started from
        // another computer here.
        if asks_here && paired {
            return caller_forbidden().await;
        }
        let answer = if asks_here {
            let _in_flight = InFlightOp::track(state, corr, method);
            crate::backup_enable::ask_for_own_entry(state, request.params, |summary| {
                state.operator.confirm(writer, &frame, summary, None)
            })
            .await
        } else {
            let asked_over = (!project_desktop).then_some(crate::backup_enable::AskedOver {
                route_channel: channel,
                route_epoch: epoch,
            });
            crate::backup_enable::handle(state, method, request.params, asked_over).await
        };
        log_operation(operation, started, refusal_code(&answer));
        return match answer {
            Ok(reply) => send_route_result(writer, ver, channel, epoch, corr, Ok(reply)).await,
            Err(error) => jobs::refuse(writer, &frame.header, error, app).await,
        };
    }
    if method == BACKUP_OVERVIEW_OP && state.store_damage_sentence().is_none() {
        let _ = jobs::blocking(state, crate::backup_enable::observe).await;
        crate::enrollment::membership::look(state);
    }
    if request.method == backup_app::watch::WATCH {
        return backup_app::watch::start(frame, writer, state, app, project_desktop).await;
    }
    if project_watch {
        if !local_module {
            return caller_forbidden().await;
        }
        return project_files::start_watch(frame, writer, state, request.params).await;
    }
    if method == project_files::BRING {
        let _in_flight = InFlightOp::track(state, corr, method);
        let answer =
            project_files::bring(state, writer, &frame, request.params, peer.as_deref()).await;
        log_operation(operation, started, refusal_code(&answer));
        return match answer {
            Ok(reply) => send_route_result(writer, ver, channel, epoch, corr, Ok(reply)).await,
            Err(error) => jobs::refuse(writer, &frame.header, error, app).await,
        };
    }
    if request.method == delete_restore_points::OPERATION {
        let _in_flight = InFlightOp::track(state, corr, &request.method);
        let answer = delete_restore_points::handle(state, writer, &frame, request.params).await;
        log_operation(operation, started, refusal_code(&answer));
        return match answer {
            Ok(reply) => send_route_result(writer, ver, channel, epoch, corr, Ok(reply)).await,
            Err(error) => jobs::refuse(writer, &frame.header, error, app).await,
        };
    }
    if pause {
        let _in_flight = InFlightOp::track(state, corr, &request.method);
        let answer =
            backup_app::pause::handle(state, writer, &frame, &request.method, request.params).await;
        log_operation(operation, started, refusal_code(&answer));
        return match answer {
            Ok(reply) => send_route_result(writer, ver, channel, epoch, corr, Ok(reply)).await,
            Err(error) => jobs::refuse(writer, &frame.header, error, app).await,
        };
    }
    if request.method == jobs::WATCH {
        return jobs::watch(frame, writer, state, request.params, app).await;
    }
    if job {
        let _in_flight = InFlightOp::track(state, corr, &request.method);
        return match jobs::handle(state, writer, &frame, &request.method, request.params).await {
            Ok(reply) => {
                let enriched = app
                    .filter(|_| jobs::is_status(method))
                    .and_then(|_| jobs::with_status_causes(&reply));
                send_route_response(writer, ver, channel, epoch, corr, reply, enriched).await
            }
            Err(error) => jobs::refuse(writer, &frame.header, error, app).await,
        };
    }
    if request.method == RECOVERY_MOVE_OP {
        let _in_flight = InFlightOp::track(state, corr, &request.method);
        // The op asks the computer's check itself, after its gate check and
        // under its own lock, and records a decline.
        let result = crate::enrollment::recovery_move::handle(
            state,
            request.params,
            EngramState::recovery_seal_key,
            |summary| state.operator.confirm(writer, &frame, summary, None),
        )
        .await;
        log_operation(
            operation,
            started,
            match &result {
                Ok(_) => None,
                Err(crate::enrollment::recovery_move::MoveRefusal::Operation(refusal)) => {
                    Some(&refusal.legacy.0)
                }
                Err(crate::enrollment::recovery_move::MoveRefusal::Confirmation(refusal)) => {
                    Some(refusal.code)
                }
            },
        );
        return match result {
            Ok(reply) => send_route_result(writer, ver, channel, epoch, corr, Ok(reply)).await,
            Err(crate::enrollment::recovery_move::MoveRefusal::Operation(refusal)) => {
                let (code, message) = refusal.legacy;
                let app = app.map(|app| app.with_stage(Some(refusal.stage)));
                app_causes::refuse(writer, &frame.header, app, &code, &message).await
            }
            Err(crate::enrollment::recovery_move::MoveRefusal::Confirmation(refusal)) => {
                refusal.send(writer, &frame, app).await
            }
        };
    }
    // Track this op for the health lane's oldest-in-flight metric; the
    // guard drops on every return path (including early errors).
    let _in_flight = InFlightOp::track(state, corr, &request.method);

    let restore_run = method == RESTORE_RUN_OP;
    let result = if archive_ticket {
        archive::tickets::handle(Arc::clone(state), request.params, secrets.take("password"))
            .await
            .map(OperationReply::from)
    } else if MANAGEMENT_OPS.contains(&request.method.as_str()) {
        // Validation reads the keystore, SQLite and credential files. Keep it
        // off the async workers just like execution, so slow local I/O cannot
        // prevent the module connection from answering health probes.
        let validation_state = Arc::clone(state);
        let prepared = tokio::task::spawn_blocking(move || {
            let approval = secrets.lend(&mut request.params, |params| {
                approval::prepare_call(&validation_state, &request.method, params)
            });
            approval.map(|approval| (request, secrets, approval))
        })
        .await
        .unwrap_or_else(|error| {
            Err((
                "internal_error".into(),
                format!("management approval preparation failed: {error}"),
            ))
        });
        match prepared {
            Err(refusal) => Err(OperationRefusal::before(refusal)),
            Ok((request, secrets, mut approval)) => {
                let permission = match approval.summary.take() {
                    Some(summary) => {
                        let routine = approval::routine_confirmation_operation(
                            &request.method,
                            approval.quota_raise_only,
                        );
                        state
                            .operator
                            .confirm(writer, &frame, summary, routine)
                            .await
                    }
                    None => Ok(()),
                };
                match permission {
                    Err(refusal) => {
                        log_operation(operation, started, Some(refusal.code));
                        return refusal.send(writer, &frame, app).await;
                    }
                    Ok(()) => {
                        run_management_op(
                            Arc::clone(state),
                            request.method,
                            request.params,
                            approval,
                            secrets,
                            project_desktop,
                        )
                        .await
                    }
                }
            }
        }
    } else {
        Err(OperationRefusal::before((
            "unknown_method".to_string(),
            format!(
                "unknown method '{}', expected one of {}",
                request.method,
                MANAGEMENT_OPS
                    .iter()
                    .map(|op| format!("'{op}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )))
    };
    log_operation(
        operation,
        started,
        result
            .as_ref()
            .err()
            .map(|error| crate::https::logged_code(&error.legacy.0, &error.legacy.1)),
    );
    if let Err(refusal) = &result {
        let (code, message) = &refusal.legacy;
        let cause = app.map(|app| {
            app.with_stage(Some(refusal.stage))
                .classify(code)
                .with_local_fault(refusal.local_fault)
                .with_backup_observation(refusal.backup_observation)
                .with_restore_damage(&refusal.restore_damage)
        });
        let waiting_backup = code == crate::publication::waiting::WAITING_BACKUP_CODE;
        if code == backup_app::credit::REFUSAL || waiting_backup || backup_app_read {
            let mut error =
                serde_json::to_value(ErrorBody::new(code, message)).map_err(ModuleError::Json)?;
            error["detail"] = if code == backup_app::credit::REFUSAL {
                backup_app::credit::enable_refusal_detail(message)
            } else if waiting_backup {
                json!({"retryable": true})
            } else {
                json!({})
            };
            return send_route_error_body(writer, ver, channel, epoch, corr, error, cause).await;
        }
        return app_causes::send_shaped_refusal(writer, &frame.header, code, message, cause).await;
    }
    let reply = result.expect("the refusal has already been sent");
    let enriched = if restore_run && app.is_some() {
        crate::restore_runtime::with_restore_result_causes(&reply.value)
    } else if let Some((_, causes)) = app.zip(reply.overview_causes) {
        causes.enrich(&reply.value)
    } else {
        app.zip(reply.upload_stop)
            .and_then(|(app, reason)| app.stopped_upload(&reply.value, reason))
    };
    send_route_response(writer, ver, channel, epoch, corr, reply.value, enriched).await
}

/// Members of a request that only development builds take, with the reason a
/// released one refuses them. Ignoring them instead would act on another
/// server, or back up other folders, than the caller named.
const DEVELOPMENT_MEMBERS: [(&str, &str); 3] = [
    (
        "workerUrl",
        "this build uses only the built-in cloud address",
    ),
    // Any program of the same user could otherwise put its own files into the
    // backup under another module's name, and a later restore would trust them.
    (
        "descriptorPath",
        "this build backs up only what the installed modules declare",
    ),
    (
        "sourceRoot",
        "this build backs up only what the installed modules declare",
    ),
];

fn development_member_refusal(
    params: &serde_json::Value,
    allowed: bool,
) -> Option<serde_json::Value> {
    if allowed {
        return None;
    }
    let (field, reason) = DEVELOPMENT_MEMBERS
        .iter()
        .find(|(field, _)| params.get(field).is_some())?;
    let mut error = serde_json::to_value(ErrorBody::new(
        "invalid_request",
        format!("{field} is not accepted: {reason}"),
    ))
    .expect("an error body serializes");
    error["detail"] = json!({"field": field});
    Some(error)
}

/// Every method `handle_management_request` serves. The manifest declares
/// exactly these (a test holds the two together), and the unknown-method
/// refusal lists them.
pub(crate) const MANAGEMENT_OPS: &[&str] = &[
    crate::backup_enable::ENABLE,
    crate::backup_enable::CANCEL,
    crate::backup_enable::JOIN,
    backup_join::REQUEST,
    backup_join::STATUS,
    backup_app::delete_restore_points::OPERATION,
    crate::backup_app::jobs::RESTORE_START,
    crate::backup_app::jobs::RESTORE_STATUS,
    crate::backup_app::jobs::RESTORE_CANCEL,
    crate::backup_app::jobs::EXPORT_START,
    crate::backup_app::jobs::EXPORT_STATUS,
    crate::backup_app::jobs::EXPORT_CANCEL,
    crate::backup_app::jobs::WATCH,
    session_door::OFFSETS_WATCH,
    archive::tickets::TICKET_OP,
    archive::ops::LIST_OP,
    archive::ops::READ_OP,
    archive::ops::DELETE_OP,
    archive::import::BEGIN_OP,
    archive::import::APPEND_OP,
    archive::import::STATUS_OP,
    archive::import::COMMIT_OP,
    BACKUP_STATUS_OP,
    BACKUP_USAGE_OP,
    BACKUP_OVERVIEW_OP,
    backup_app::watch::WATCH,
    backup_app::history::HISTORY,
    backup_app::pause::PAUSE,
    backup_app::pause::RESUME,
    BACKUP_LIST_OP,
    BACKUP_BROWSE_OP,
    BACKUP_COMPUTERS_OP,
    project_files::PREVIEW,
    project_files::BRING,
    project_files::SOURCES,
    project_files::WATCH,
    BACKUP_RUN_OP,
    project::OPERATION,
    BACKUP_PUBLISH_OP,
    EXPORT_GENERATION_OP,
    GENERATION_RETIREMENT_BACKFILL_OP,
    RESTORE_RUN_OP,
    RETENTION_SET_OP,
    RETAINED_ENTRIES_OP,
    RELEASE_ENTRY_FLOORS_OP,
    ENROLL_OP,
    RECOVER_OP,
    ENROLL_REQUEST_OP,
    ENROLL_CHALLENGE_OP,
    ENROLL_APPROVE_OP,
    ENROLL_COMPLETE_OP,
    REVOKE_OP,
    RECOVERY_CONFIRM_OP,
    RECOVERY_MOVE_OP,
    PURGE_OP,
    BACKUP_WIPE_OP,
    UNENROLL_OP,
    QUOTA_SET_OP,
    VERIFY_OP,
    SESSION_ADMIT_OP,
    SESSION_READ_OP,
    SESSION_STOP_EVAL_OP,
    SESSION_SEED_FENCE_OP,
    SESSION_STATUS_OP,
    SESSION_REGISTER_OP,
    SESSION_HANDOFF_OP,
    SESSION_FORCE_TAKE_OP,
    SESSION_PARK_REPAIR_OP,
    SESSION_FORK_PUBLISH_OP,
    ROOTS_OP,
];

/// The operations that change something or read a whole backup, so a log shows
/// what was asked for on a given day. Status reads, session writes and watches
/// come too often, and `backup.run` logs its own start and result.
const LOGGED_OPS: &[&str] = &[
    crate::backup_enable::ENABLE,
    crate::backup_enable::CANCEL,
    crate::backup_enable::JOIN,
    backup_join::REQUEST,
    backup_app::delete_restore_points::OPERATION,
    archive::ops::DELETE_OP,
    archive::import::COMMIT_OP,
    backup_app::pause::PAUSE,
    backup_app::pause::RESUME,
    project_files::BRING,
    BACKUP_PUBLISH_OP,
    EXPORT_GENERATION_OP,
    GENERATION_RETIREMENT_BACKFILL_OP,
    RESTORE_RUN_OP,
    RETENTION_SET_OP,
    RELEASE_ENTRY_FLOORS_OP,
    ENROLL_OP,
    RECOVER_OP,
    ENROLL_REQUEST_OP,
    ENROLL_CHALLENGE_OP,
    ENROLL_APPROVE_OP,
    ENROLL_COMPLETE_OP,
    REVOKE_OP,
    RECOVERY_CONFIRM_OP,
    RECOVERY_MOVE_OP,
    PURGE_OP,
    BACKUP_WIPE_OP,
    UNENROLL_OP,
    QUOTA_SET_OP,
    VERIFY_OP,
    SESSION_HANDOFF_OP,
    SESSION_FORCE_TAKE_OP,
    SESSION_PARK_REPAIR_OP,
    SESSION_FORK_PUBLISH_OP,
];

/// The name to log for an operation, or `None` for one that logs nothing. It
/// comes from the list above, never from the caller.
fn logged_operation(method: &str) -> Option<&'static str> {
    LOGGED_OPS.iter().copied().find(|op| *op == method)
}

fn refusal_code(answer: &backup_app::request_keys::Answer) -> Option<&str> {
    answer.as_ref().err().map(|refusal| refusal.code.as_str())
}

/// `refusal` is the code an operation was refused with, if it was.
fn log_operation(
    operation: Option<&'static str>,
    started: std::time::Instant,
    refusal: Option<&str>,
) {
    let Some(kind) = operation else {
        return;
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match refusal {
        None => tracing::info!(kind, elapsed_ms, "a requested operation is done"),
        Some(code) => tracing::warn!(
            kind,
            code,
            elapsed_ms,
            "a requested operation was refused or failed"
        ),
    }
}

/// Run one management op on the blocking pool and turn every outcome into
/// a reply. Every op here does blocking file, SQLite or HTTP work, and the
/// long ones (capture, publish, restore, the Argon2id ceremonies) would park
/// the frame loop and its health probes if run on the async runtime.
///
/// A panic in the op (a deliberate `expect` on a broken invariant included)
/// becomes an `internal_error` reply naming the op and the panic message. The
/// task's panic used to surface as a join error that ended the request with
/// no frame at all, so the caller waited out its own timeout with no reason.
pub(crate) async fn run_management_op(
    state: Arc<EngramState>,
    method: String,
    params: serde_json::Value,
    approval: approval::PreparedApproval,
    mut secrets: RequestSecrets,
    desktop: bool,
) -> Result<OperationReply, OperationRefusal> {
    let op = method.clone();
    let mut params = params;
    match tokio::task::spawn_blocking(move || {
        approval
            .require_same_account(&state)
            .map_err(OperationRefusal::before)?;
        secrets.lend(&mut params, |params| {
            if let Some(effect) = approval.recovery {
                return state
                    .recover_prepared(params, Some(effect))
                    .map(OperationReply::from)
                    .map_err(OperationRefusal::uncertain);
            }
            match (approval.release, approval.revoke, approval.unenroll) {
                (Some(plan), _, _) => plan
                    .apply(&state)
                    .map(OperationReply::from)
                    .map_err(OperationRefusal::uncertain),
                (_, Some(plan), _) => state
                    .revoke_prepared(params, Some(&plan))
                    .map(OperationReply::from)
                    .map_err(OperationRefusal::uncertain),
                (_, _, Some(plan)) => state
                    .unenroll_prepared(params, Some(&plan))
                    .map(OperationReply::from)
                    .map_err(OperationRefusal::uncertain),
                _ if op == QUOTA_SET_OP && approval.quota_raise_only => state
                    .quota_set(params, true)
                    .map(OperationReply::from)
                    .map_err(OperationRefusal::uncertain),
                _ => dispatch_management_op_staged(&state, &op, params, desktop),
            }
        })
    })
    .await
    {
        Ok(result) => result,
        Err(join) => {
            let reason = if join.is_panic() {
                let payload = join.into_panic();
                payload
                    .downcast_ref::<&str>()
                    .map(|message| (*message).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "a panic with a non-text payload".to_string())
            } else {
                format!("the task was cancelled: {join}")
            };
            tracing::error!(
                kind = MANAGEMENT_OPS.iter().find(|op| **op == method),
                detail = %reason,
                "a request stopped on an internal failure"
            );
            Err(OperationRefusal::uncertain((
                "internal_error".to_string(),
                format!("{method} stopped on an internal failure: {reason}"),
            )))
        }
    }
}

/// The synchronous body of one management op, by method name.
#[cfg(test)]
pub(crate) fn dispatch_management_op(
    state: &EngramState,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (String, String)> {
    dispatch_management_op_staged(state, method, params, false)
        .map(|reply| reply.value)
        .map_err(|error| error.legacy)
}

fn dispatch_management_op_staged(
    state: &EngramState,
    method: &str,
    params: &serde_json::Value,
    desktop: bool,
) -> Result<OperationReply, OperationRefusal> {
    archive::require_cleanup(state, method).map_err(OperationRefusal::before)?;
    if method == BACKUP_RUN_OP {
        // A requested capture is not subject to the failure limit on scheduled captures.
        return backup_thread::run(|| state.backup_run_management_staged(params));
    }
    if method == BACKUP_PUBLISH_OP {
        return backup_thread::run(|| state.backup_publish_staged(params));
    }
    if method == VERIFY_OP {
        return state.backup_verify_staged(params).map(OperationReply::from);
    }
    if method == RESTORE_RUN_OP {
        return state.restore_run_staged(params).map(OperationReply::from);
    }
    if method == BACKUP_OVERVIEW_OP {
        return state
            .backup_overview_reply(params)
            .map(|mut reply| {
                if desktop && state.store_damage_sentence().is_none() {
                    crate::backup_enable::show_invitation(state, &mut reply.value);
                }
                reply
            })
            .map(OperationReply::from)
            .map_err(OperationRefusal::uncertain);
    }
    let result = match method {
        archive::ops::LIST_OP => archive::ops::list(state),
        archive::ops::READ_OP => archive::ops::read(state, params),
        archive::ops::DELETE_OP => archive::ops::delete(state, params),
        archive::import::BEGIN_OP => archive::import::begin(state, params),
        archive::import::APPEND_OP => archive::import::append(state, params),
        archive::import::STATUS_OP => archive::import::status(state, params),
        archive::import::COMMIT_OP => archive::import::commit(state, params),
        BACKUP_STATUS_OP => Ok(state.status(params)),
        BACKUP_USAGE_OP => state.backup_usage(params),
        backup_app::history::HISTORY => state.backup_history(params),
        BACKUP_LIST_OP => state.backup_list(params),
        BACKUP_BROWSE_OP => state.backup_browse(params),
        BACKUP_COMPUTERS_OP => state.backup_computers(params),
        project_files::PREVIEW => project_files::preview(state, params),
        project_files::SOURCES => project_files::sources(state, params),
        EXPORT_GENERATION_OP => state.export_generation(params),
        GENERATION_RETIREMENT_BACKFILL_OP => state.generation_retirement_backfill(params),
        RETENTION_SET_OP => state.retention_set(params),
        RETAINED_ENTRIES_OP => entry_floors::list(state, params),
        ENROLL_OP => state.enroll(params),
        RECOVER_OP => state.recover_prepared(params, None),
        ENROLL_REQUEST_OP => state.enroll_request(params),
        ENROLL_CHALLENGE_OP => state.enroll_challenge(params),
        ENROLL_APPROVE_OP => state.enroll_approve(params),
        ENROLL_COMPLETE_OP => state.enroll_complete(params),
        // A removal takes the person's answer with it, so it never comes this way.
        REVOKE_OP => state.revoke_prepared(params, None),
        RECOVERY_CONFIRM_OP => state.recovery_confirm(params),
        PURGE_OP => state.purge(params),
        BACKUP_WIPE_OP => backup_wipe::handle(state, params),
        UNENROLL_OP => state.unenroll(params),
        QUOTA_SET_OP => state.quota_set(params, false),
        SESSION_STATUS_OP => state.session_status(params),
        ROOTS_OP => state.roots(params),
        SESSION_ADMIT_OP
        | SESSION_READ_OP
        | SESSION_STOP_EVAL_OP
        | SESSION_SEED_FENCE_OP
        | SESSION_REGISTER_OP
        | SESSION_HANDOFF_OP
        | SESSION_FORCE_TAKE_OP
        | SESSION_PARK_REPAIR_OP
        | SESSION_FORK_PUBLISH_OP => session_mutation(state, method, params),
        other => Err((
            "unknown_method".to_string(),
            format!("no handler for '{other}'"),
        )),
    };
    result
        .map(OperationReply::from)
        .map_err(OperationRefusal::uncertain)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod project_desktop_tests {
    use super::*;
    use crate::test_support::{
        desktop_management_bind_frame, management_bind_frame, management_bind_refusal,
    };
    use serde_json::Value;
    use subc_protocol::scope::{FederatedAttributes, RemoteClaim, ScopeAttributes, ScopeKind};
    use subc_protocol::Principal;

    /// A release build refuses any request that names its own Worker or its
    /// own folders to back up, with the field named; a development build lets
    /// it through so tests can drive a local Worker and made-up modules.
    #[test]
    fn a_request_worker_address_is_refused_only_when_overrides_are_off() {
        let named = json!({"workerUrl": "https://elsewhere.example", "generation": 1});
        let refusal = development_member_refusal(&named, false).unwrap();
        assert_eq!(refusal["code"], "invalid_request");
        assert_eq!(refusal["detail"], json!({"field": "workerUrl"}));
        assert!(development_member_refusal(&named, true).is_none());
        for field in ["descriptorPath", "sourceRoot"] {
            let named = json!({field: "/tmp/not-a-module", "captureOnly": true});
            let refusal = development_member_refusal(&named, false).unwrap();
            assert_eq!(refusal["code"], "invalid_request");
            assert_eq!(refusal["detail"], json!({"field": field}));
            assert!(development_member_refusal(&named, true).is_none());
        }
        let recover = json!({"workerUrl": "https://elsewhere.example", "accountJwt": "token"});
        let refusal = development_member_refusal(&recover, false).unwrap();
        assert_eq!(refusal["detail"], json!({"field": "workerUrl"}));
        assert!(development_member_refusal(&json!({"accountJwt": "token"}), false).is_none());
        assert_eq!(
            development_member_refusal(&recover, cloud_address::REQUEST_OVERRIDE_ALLOWED),
            (!cfg!(debug_assertions)).then_some(refusal),
        );
        assert_eq!(
            cloud_address::REQUEST_OVERRIDE_ALLOWED,
            cfg!(debug_assertions),
            "only development builds accept a request's own Worker"
        );
    }

    /// A released program serves no operation that touches a conversation
    /// without a question; the ones that remain only read its state or ask.
    #[test]
    fn a_released_program_refuses_raw_session_operations() {
        assert_eq!(
            RAW_SESSIONS_ALLOWED,
            cfg!(any(test, debug_assertions)),
            "only development builds serve them"
        );
        let served = MANAGEMENT_OPS
            .iter()
            .copied()
            .filter(|method| method.starts_with("session.") && !raw_session_op(method))
            .collect::<Vec<_>>();
        assert_eq!(
            served,
            [
                session_door::OFFSETS_WATCH,
                SESSION_STATUS_OP,
                SESSION_FORCE_TAKE_OP,
                SESSION_PARK_REPAIR_OP,
            ]
        );
    }

    fn paired_bind(class: FederatedPeerClass, claim: Option<RemoteClaim>) -> Frame {
        let principal = Principal::Reserved {
            module_id: "callosum".into(),
        };
        let peer =
            FederatedAttributes::new(class, "fingerprint".into(), "pair".into(), "Desktop".into())
                .with_remote_claim(claim);
        let scope = ScopeStamp::new(principal.clone(), "peer-test", 1, ScopeKind::Federated)
            .with_attributes(ScopeAttributes::default().with_federated(Some(peer)));
        management_bind_frame(json!(principal), json!(scope))
    }

    async fn call(
        tx: &mpsc::Sender<Frame>,
        rx: &mut mpsc::Receiver<Frame>,
        state: &Arc<EngramState>,
        method: &str,
    ) -> Value {
        let request = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            9,
            3,
            43,
            serde_json::to_vec(
                &json!({"method": method, "params": {"projectId": "one", "requestKey": "key"}}),
            )
            .unwrap(),
        )
        .unwrap();
        handle_frame(request, tx, state).await.unwrap();
        let reply = rx.recv().await.unwrap();
        assert_eq!(reply.header.ty, FrameType::Error);
        serde_json::from_slice(&reply.body).unwrap()
    }

    #[tokio::test]
    async fn project_run_admits_only_attested_desktops() {
        for (binding, expected) in [
            (desktop_management_bind_frame(), "not_enrolled"),
            (paired_bind(FederatedPeerClass::App, None), "not_enrolled"),
            (
                management_bind_frame(json!({"kind":"direct"}), Value::Null),
                "operator_carrier_required",
            ),
            (
                management_bind_frame(
                    json!({"kind":"reserved", "module_id":"callosum"}),
                    Value::Null,
                ),
                "caller_forbidden",
            ),
        ] {
            let state = Arc::new(EngramState::default());
            let (tx, mut rx) = mpsc::channel(2);
            handle_frame(binding, &tx, &state).await.unwrap();
            assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
            let outcome = call(&tx, &mut rx, &state, project::OPERATION).await;
            assert_eq!(outcome["code"], expected, "{outcome}");
        }
    }

    #[tokio::test]
    async fn paired_desktop_does_not_open_other_management_ops() {
        let state = Arc::new(EngramState::default());
        let (tx, mut rx) = mpsc::channel(2);
        handle_frame(paired_bind(FederatedPeerClass::App, None), &tx, &state)
            .await
            .unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
        assert_eq!(
            call(&tx, &mut rx, &state, BACKUP_RUN_OP).await["code"],
            "caller_forbidden"
        );
    }

    #[tokio::test]
    async fn backup_setup_admits_apps_and_direct_programs_but_no_module() {
        for (binding, expected) in [
            (desktop_management_bind_frame(), "invalid_request"),
            (
                paired_bind(FederatedPeerClass::App, None),
                "invalid_request",
            ),
            (
                management_bind_frame(json!({"kind":"direct"}), Value::Null),
                "invalid_request",
            ),
            (
                management_bind_frame(
                    json!({"kind":"reserved", "module_id":"callosum"}),
                    Value::Null,
                ),
                "caller_forbidden",
            ),
        ] {
            let state = Arc::new(EngramState::default());
            let (tx, mut rx) = mpsc::channel(2);
            handle_frame(binding, &tx, &state).await.unwrap();
            assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
            for method in [
                crate::backup_enable::ENABLE,
                crate::backup_enable::CANCEL,
                crate::backup_enable::JOIN,
            ] {
                assert_eq!(call(&tx, &mut rx, &state, method).await["code"], expected);
            }
        }
    }

    /// The computer shares its entry with another one, so the person has to be
    /// at this computer. An app that is paired from elsewhere can't start it.
    #[tokio::test]
    async fn a_copied_computer_gets_an_entry_of_its_own_only_from_a_program_on_it() {
        for (binding, expected) in [
            // This daemon can't ask, which is the next step after admission.
            (desktop_management_bind_frame(), "invalid_request"),
            (
                management_bind_frame(json!({"kind":"direct"}), Value::Null),
                "invalid_request",
            ),
            (
                paired_bind(FederatedPeerClass::App, None),
                "caller_forbidden",
            ),
        ] {
            let (path, state) = crate::test_support::ceremony_test_state();
            crate::test_support::enroll_local_only(&state);
            crate::test_support::mark_cloud_enrollment(&state);
            crate::test_support::stop_as_a_copy(&state);
            let state = Arc::new(state);
            let (tx, mut rx) = mpsc::channel(2);
            handle_frame(binding, &tx, &state).await.unwrap();
            assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
            let refused = call(&tx, &mut rx, &state, crate::backup_enable::JOIN).await;
            assert_eq!(refused["code"], expected, "{refused}");
            assert!(!state.backup_setup.busy());
            drop(state);
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    #[tokio::test]
    async fn computer_peers_and_claimed_scopes_cannot_bind_project_management() {
        management_bind_refusal(paired_bind(FederatedPeerClass::Computer, None)).await;
        management_bind_refusal(paired_bind(
            FederatedPeerClass::App,
            Some(RemoteClaim::agent("remote-agent")),
        ))
        .await;
    }
}

#[cfg(test)]
mod operator_admit_tests {
    use super::*;
    use crate::test_support::{
        activate_session_lease, ceremony_test_state, cut_item, door_admit, enroll_local_only, kdf,
    };

    const SESSION: [u8; 16] = [0x9a; 16];

    fn assert_refuses_without_append(setup: impl FnOnce(&EngramState), code: &str) {
        let _kdf_slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        activate_session_lease(&state, SESSION);
        setup(&state);
        let store = state.store.as_ref().unwrap();
        let before_seq = store.session_wal_watermark(SESSION).unwrap();
        let before_offsets = store.session_stream_offsets(SESSION).unwrap();
        let reply = dispatch_management_op(
            &state,
            SESSION_ADMIT_OP,
            &json!({"sessionRef": hex16(&SESSION), "fromOffset": 0, "walBytes": "ff"}),
        );
        assert!(
            matches!(&reply, Err((actual, _)) if actual == code),
            "expected {code}, got {reply:?}"
        );
        assert_eq!(store.session_wal_watermark(SESSION).unwrap(), before_seq);
        assert_eq!(
            store.session_stream_offsets(SESSION).unwrap(),
            before_offsets
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn operator_admit_refuses_a_pending_cut() {
        assert_refuses_without_append(
            |state| {
                door_admit(state, SESSION, 0, b"sealed").unwrap();
                let sealed = state
                    .store
                    .as_ref()
                    .unwrap()
                    .seal_hub_session_cut(
                        [0xca; 16],
                        &[cut_item(SESSION, b"sealed")],
                        [1; 16],
                        [2; 16],
                    )
                    .unwrap();
                assert!(
                    matches!(sealed.outcome, engram_store::CutOutcome::Row(row) if row.state == engram_store::CutState::Pending)
                );
            },
            "cut_pending_handoff",
        );
    }

    #[test]
    fn operator_admit_refuses_a_lapsed_lease_deadline() {
        assert_refuses_without_append(
            |state| {
                let store = state.store.as_ref().unwrap();
                let mut row = store.get_lease_state(SESSION).unwrap().unwrap();
                row.renewal_deadline_unix_ms = Some(session_wall_now_ms() - 1);
                store.put_lease_state(&row).unwrap();
            },
            "lease_acquiring",
        );
    }

    #[test]
    fn operator_admit_refuses_takeover_verification() {
        assert_refuses_without_append(
            |state| {
                let store = state.store.as_ref().unwrap();
                let mut row = store.get_lease_state(SESSION).unwrap().unwrap();
                row.state = engram_store::LeaseState::TakeoverVerify;
                store.put_lease_state(&row).unwrap();
            },
            "lease_acquiring",
        );
    }

    #[test]
    fn operator_admit_without_from_offset_uses_the_transaction_end() {
        let _kdf_slot = kdf();
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        activate_session_lease(&state, SESSION);
        let store = state.store.as_ref().unwrap().clone();
        session_door::ADMIT_BEFORE_APPEND.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                store
                    .append_session_record(SESSION, "host", Some(0), 1, |offset| {
                        session::records::encode(&session::records::Record {
                            stream: "host".into(),
                            offset,
                            bytes: vec![0xaa],
                        })
                    })
                    .unwrap();
            }));
        });
        let reply = dispatch_management_op(
            &state,
            SESSION_ADMIT_OP,
            &json!({"sessionRef": hex16(&SESSION), "walBytes": "ff"}),
        );
        session_door::ADMIT_BEFORE_APPEND.with(|hook| hook.borrow_mut().take());
        let reply = reply.unwrap();
        assert_eq!(reply["admittedWalSeq"], 2);
        assert_eq!(reply["durableOffset"], 2);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}
