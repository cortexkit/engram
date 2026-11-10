//! Route lookup and per-operation handlers for account-local v3 backups.

#[cfg(feature = "test-hooks")]
pub mod hooks;
pub(crate) mod leases;
pub(crate) mod publish;
pub(crate) mod retention;
pub mod routes;
pub(crate) mod sessions;
pub mod set_store;
pub(crate) mod settlement;
pub mod store;
pub(crate) mod sweep;
pub(crate) mod wipe;
mod wipe_limits;

use worker::{Response, Result};

fn unimplemented(operation: &str) -> Result<Response> {
    Response::from_json(&serde_json::json!({
        "code": "v3_not_implemented",
        "operation": operation,
    }))
    .map(|response| response.with_status(501))
}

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
        LifecycleAct::BackupWipe => Some(routes::Route::BackupWipe),
        LifecycleAct::PurgeRequest
        | LifecycleAct::ReclaimUnknown { .. }
        | LifecycleAct::Reseed { .. }
        | LifecycleAct::ReseedConfirm { .. }
        | LifecycleAct::ReseedOverride { .. }
        | LifecycleAct::QuotaLower { .. } => None,
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum RouteProbe {
    Matched(routes::Route),
    NotV3,
    InvalidRequest,
}

pub(crate) fn json_route(
    endpoint: &str,
    body: &serde_json::Value,
    protocol: Option<&str>,
) -> RouteProbe {
    match route_in_body(endpoint, body) {
        Some(routes::Route::CommitPage) => RouteProbe::InvalidRequest,
        Some(routes::Route::PinSet | routes::Route::PinRenew | routes::Route::PinRelease)
            if protocol != Some("3") =>
        {
            RouteProbe::NotV3
        }
        Some(route) => RouteProbe::Matched(route),
        None => RouteProbe::NotV3,
    }
}

pub(crate) async fn request_route(req: &worker::Request) -> Result<RouteProbe> {
    let path = req.path();
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    let method = req.method().to_string();
    let protocol = req.headers().get(routes::PROTOCOL_HEADER)?;
    if let Some(route) = routes::selected_route(&method, &path, "", protocol.as_deref()) {
        return Ok(RouteProbe::Matched(route));
    }
    let ["a", _, endpoint @ ("publish" | "session" | "restore")] = parts.as_slice() else {
        return Ok(RouteProbe::NotV3);
    };
    if req.method() != worker::Method::Post {
        return Ok(RouteProbe::NotV3);
    }
    match routes::header_route(
        endpoint,
        req.headers().get(routes::OPERATION_HEADER)?.as_deref(),
        req.headers().get("content-type")?.as_deref(),
    ) {
        Ok(Some(route)) => return Ok(RouteProbe::Matched(route)),
        Err(_) => return Ok(RouteProbe::InvalidRequest),
        Ok(None) => {}
    }
    let mut peek = req.clone()?;
    let body = match peek.json::<serde_json::Value>().await {
        Ok(body) => body,
        Err(_) => return Ok(RouteProbe::NotV3),
    };
    Ok(json_route(endpoint, &body, protocol.as_deref()))
}
