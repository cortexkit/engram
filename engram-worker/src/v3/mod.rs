//! Route lookup and per-operation handlers for account-local v3 backups.

pub(crate) mod alarms;
#[cfg(feature = "test-hooks")]
pub mod hooks;
pub(crate) mod journals;
pub(crate) mod leases;
pub(crate) mod publish;
pub(crate) mod retention;
pub(crate) mod retired_agent_sync;
pub(crate) mod retired_streams;
pub mod routes;
mod session_tails;
pub(crate) mod sessions;
pub mod set_store;
pub(crate) mod settlement;
pub mod store;
pub(crate) mod sweep;
pub(crate) mod wipe;
mod wipe_limits;

use worker::Result;

pub(crate) fn route_in_body(endpoint: &str, body: &serde_json::Value) -> Option<routes::Route> {
    if endpoint == "lifecycle" {
        if body.get("operation")?.as_str()? != "signed_act" {
            return None;
        }
        let wire: Vec<u8> = serde_json::from_value(body.get("record")?.clone()).ok()?;
        let record = engram_core::control::record_from_bytes(&wire)?;
        if let engram_core::control::RecordBody::Lifecycle(act) = record.body {
            return lifecycle_route(&act);
        }
        return None;
    }
    // Publish envelopes carry their operation in `request`; the session and
    // restore envelopes carry it at the top level.
    let request = body.get("request").unwrap_or(body);
    let tag = if endpoint == "publish" {
        "op"
    } else {
        "operation"
    };
    routes::Route::from_key(endpoint, request.get(tag)?.as_str()?)
}

pub(crate) fn lifecycle_route(act: &engram_core::control::LifecycleAct) -> Option<routes::Route> {
    use engram_core::control::LifecycleAct;
    match act {
        LifecycleAct::ReleaseEntryFloors { .. } => Some(routes::Route::ReleaseEntryFloors),
        LifecycleAct::RetentionPolicySet { .. } => Some(routes::Route::RetentionPolicySet),
        LifecycleAct::DeleteGenerations { .. } => Some(routes::Route::DeleteGenerations),
        LifecycleAct::BackupWipe => Some(routes::Route::BackupWipe),
        LifecycleAct::PurgeRequest
        | LifecycleAct::ReclaimUnknown { .. }
        | LifecycleAct::Reseed { .. }
        | LifecycleAct::ReseedConfirm { .. }
        | LifecycleAct::ReseedOverride { .. }
        | LifecycleAct::QuotaLower { .. }
        | LifecycleAct::QuotaRaise { .. } => None,
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum RouteProbe {
    Matched(routes::Route),
    NotV3,
    InvalidRequest,
}

pub(crate) fn json_route(endpoint: &str, body: &serde_json::Value) -> RouteProbe {
    match route_in_body(endpoint, body) {
        Some(routes::Route::CommitPage) => RouteProbe::InvalidRequest,
        Some(route) => RouteProbe::Matched(route),
        None => RouteProbe::NotV3,
    }
}

/// Find the route of a request. A session request names its operation only in
/// the body, so the decoded body comes back too and its handler doesn't decode
/// it a second time.
pub(crate) async fn request_route(
    req: &mut worker::Request,
) -> Result<(RouteProbe, Option<serde_json::Value>)> {
    let path = req.path();
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    let method = req.method().to_string();
    if let Some(route) = routes::served_route(&method, &path, "") {
        return Ok((RouteProbe::Matched(route), None));
    }
    let ["a", _, endpoint @ ("publish" | "session" | "restore")] = parts.as_slice() else {
        return Ok((RouteProbe::NotV3, None));
    };
    if req.method() != worker::Method::Post {
        return Ok((RouteProbe::NotV3, None));
    }
    match routes::header_route(
        endpoint,
        req.headers().get(routes::OPERATION_HEADER)?.as_deref(),
        req.headers().get("content-type")?.as_deref(),
    ) {
        Ok(Some(route)) => return Ok((RouteProbe::Matched(route), None)),
        Err(_) => return Ok((RouteProbe::InvalidRequest, None)),
        Ok(None) => {}
    }
    // Only the handlers behind this function read a session body, so it can be
    // consumed here. The others decode the original again, each in its own way.
    let session = *endpoint == "session";
    let body = if session {
        req.json::<serde_json::Value>().await
    } else {
        req.clone()?.json::<serde_json::Value>().await
    };
    let Ok(body) = body else {
        return Ok((RouteProbe::NotV3, None));
    };
    let route = json_route(endpoint, &body);
    Ok((route, session.then_some(body)))
}

/// The body of a session or lease request: the one its route was found in, or,
/// for the session-index URLs that name their operation themselves, the one
/// still unread. `None` if it isn't JSON.
pub(crate) async fn session_request_body(
    req: &mut worker::Request,
    decoded: Option<serde_json::Value>,
) -> Option<serde_json::Value> {
    match decoded {
        Some(body) => Some(body),
        None => req.json().await.ok(),
    }
}

/// Re-check, inside the SQL transaction that would commit it, every account
/// flag that closes v3 admission: claims, references, pins, leases and
/// container bindings. The entry checks ran before the handler awaited the
/// request body, and a signed purge or backup wipe may have committed during
/// that await. A purge request sets `purging` in its own transaction, so once
/// it commits nothing new can be uploaded under, or protected by, an account
/// that purge pages are deleting. A backup wipe clears `v3_ready` in its
/// transaction, so nothing lands in the tables or R2 prefix it is emptying.
/// A missing register row means a purge has already erased the account.
pub(crate) fn admission_fence<B: crate::rows_sql::SqlBackend>(
    rows: &crate::rows_sql::SqlRows<B>,
) -> Result<(), engram_core::cloud::v3::refusal::Refusal> {
    admission_generation(rows).map(|_| ())
}

/// Also return the current generation for operations that carry a generation
/// fence. A verified token can outlive an account generation change.
fn admission_generation<B: crate::rows_sql::SqlBackend>(
    rows: &crate::rows_sql::SqlRows<B>,
) -> Result<u32, engram_core::cloud::v3::refusal::Refusal> {
    use engram_core::cloud::v3::refusal::Refusal;
    #[derive(serde::Deserialize)]
    struct Flags {
        v3_ready: i64,
        backup_wiping: i64,
        purging: i64,
        account_generation: u32,
    }
    let flags = rows
        .counting()
        .query_typed::<Flags>(
            "SELECT v3_ready,backup_wiping,purging,account_generation FROM v2_registers WHERE id=1",
            &[],
        )
        .map_err(|_| Refusal::SetCorrupt)?;
    match flags.first() {
        None => Err(Refusal::AccountPurging),
        Some(f) if f.purging != 0 => Err(Refusal::AccountPurging),
        Some(f) if f.v3_ready == 0 || f.backup_wiping != 0 => Err(Refusal::BackupWipeRequired),
        Some(f) => Ok(f.account_generation),
    }
}

/// The refusal for a v3 request on an account that is not ready. After a
/// repeat backup wipe the account waits for pre-wipe upload receipts to
/// expire; the reply then says when, so the daemon can report it instead of
/// treating the refusal as a failure.
pub(crate) fn not_ready_reply<B: crate::rows_sql::SqlBackend>(
    rows: &crate::rows_sql::SqlRows<B>,
    code: &str,
) -> worker::Result<worker::Response> {
    match wipe::draining(rows) {
        Ok(Some(ready_at_ms)) => worker::Response::from_json(&serde_json::json!({
            "code": "backup_wipe_draining",
            "ready_at_ms": ready_at_ms,
        }))
        .map(|response| response.with_status(409)),
        Ok(None) => crate::typed_error(409, code),
        Err(error) => crate::internal_error("v3 readiness", &error),
    }
}

/// `admission_fence` for session and lease requests, which defer the entry
/// readiness check until after their body await. These handlers run no await
/// between this check and their commits, and a Durable Object runs one
/// request at a time between awaits, so nothing can commit in between: the
/// check is as current as one inside their transactions, and replaces the
/// entry read rather than adding a second register read per request.
pub(crate) fn admission_refusal<B: crate::rows_sql::SqlBackend>(
    rows: &crate::rows_sql::SqlRows<B>,
) -> worker::Result<Option<worker::Response>> {
    use engram_core::cloud::v3::refusal::Refusal;
    match admission_fence(rows) {
        Ok(()) => Ok(None),
        Err(Refusal::BackupWipeRequired) => not_ready_reply(rows, "backup_wipe_required").map(Some),
        Err(Refusal::SetCorrupt) => {
            crate::internal_error("v3 admission fence", &"account flags unreadable").map(Some)
        }
        Err(code) => crate::typed_error(code.http_status(), code.code()).map(Some),
    }
}

/// Session and lease routes check readiness after their body await. Deletion
/// checks it in the lifecycle transaction after recognizing an exact replay.
pub(crate) const fn readiness_deferred(route: routes::Route) -> bool {
    use routes::Route;
    matches!(
        route,
        Route::DeviceLease
            | Route::DeviceLeaseRenew
            | Route::DeviceLeaseRelease
            | Route::ContainerBind
            | Route::ContainerRelease
            | Route::ContainerRemove
            | Route::ContainerReplace
            | Route::ContainerReplaced
            | Route::ContainerDiscard
            | Route::ContainerTake
            | Route::ContainerRead
            | Route::SessionClaimBatch
            | Route::JournalClaim
            | Route::TailAppend
            | Route::SessionCas
            | Route::IndexDeclare
            | Route::IndexChunk
            | Route::IndexFinalize
            | Route::CutHandoff
            | Route::CutTakeover
            | Route::DeleteGenerations
    )
}
