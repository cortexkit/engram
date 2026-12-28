//! Size the serialized JSON, not decoded payloads: hex, JSON escaping and result
//! wrappers all consume the daemon's frame budget. Refuse, never truncate, so a
//! caller cannot mistake a partial report or byte range for a complete result.

use crate::ModuleError;
use serde_json::{json, Value};
use subc_protocol::{ErrorBody, Frame, FrameType};

// The daemon's 4 MiB frame includes its 21-byte header.
pub(crate) const MAX_BODY_BYTES: usize = 4_194_304 - 21;
const RESPONSE_TOO_LARGE: &str = "response_too_large";

pub(crate) fn body(ty: FrameType, value: &Value) -> Result<(FrameType, Vec<u8>), ModuleError> {
    body_with_refusal(ty, value).map(|encoded| (encoded.ty, encoded.bytes))
}

/// Enrichment is optional; exceeding the budget must not change the original
/// frame or the existing oversize behavior.
pub(crate) fn body_with_causes(
    ty: FrameType,
    original: &Value,
    enriched: Option<&Value>,
) -> Result<(FrameType, Vec<u8>), ModuleError> {
    bound_body(ty, body_bytes_with_causes(original, enriched)?)
}

/// Keep the original bytes if the optional enrichment would not fit. The
/// frame path still handles an already-oversize original as it always did.
pub(crate) fn body_bytes_with_causes(
    original: &impl serde::Serialize,
    enriched: Option<&impl serde::Serialize>,
) -> Result<Vec<u8>, ModuleError> {
    let original = serde_json::to_vec(original).map_err(ModuleError::Json)?;
    if original.len() <= MAX_BODY_BYTES {
        if let Some(enriched) = enriched {
            let enriched = serde_json::to_vec(enriched).map_err(ModuleError::Json)?;
            if enriched.len() <= MAX_BODY_BYTES {
                return Ok(enriched);
            }
        }
    }
    Ok(original)
}

pub(crate) struct EncodedReply {
    pub ty: FrameType,
    pub bytes: Vec<u8>,
    /// The code substituted when the original reply exceeded the frame budget.
    pub size_refusal: Option<&'static str>,
}

pub(crate) fn body_with_refusal(ty: FrameType, value: &Value) -> Result<EncodedReply, ModuleError> {
    let bytes = serde_json::to_vec(value).map_err(ModuleError::Json)?;
    let size_refusal = (bytes.len() > MAX_BODY_BYTES).then_some(RESPONSE_TOO_LARGE);
    let (ty, bytes) = bound_body(ty, bytes)?;
    Ok(EncodedReply {
        ty,
        bytes,
        size_refusal,
    })
}

fn bound_body(ty: FrameType, body: Vec<u8>) -> Result<(FrameType, Vec<u8>), ModuleError> {
    if body.len() <= MAX_BODY_BYTES {
        return Ok((ty, body));
    }
    if !matches!(ty, FrameType::Response | FrameType::Error) {
        return Err(ModuleError::Message("outbound_frame_too_large".into()));
    }
    let error = ErrorBody {
        code: RESPONSE_TOO_LARGE.into(),
        message: "reply exceeds the daemon frame budget; the operation may already have completed; narrow the query before retrying".into(),
        detail: Some(json!({"cap":MAX_BODY_BYTES,"serializedBytes":body.len()})),
    };
    Ok((
        FrameType::Error,
        serde_json::to_vec(&error).map_err(ModuleError::Json)?,
    ))
}

// All egress also passes this check, including replies outside management and
// the internal services. Non-reply frames have no request to refuse, so an
// oversize one fails locally instead of risking a client disconnect.
pub(crate) fn bound_frame(frame: Frame) -> Result<Frame, ModuleError> {
    if frame.body.len() <= MAX_BODY_BYTES {
        return Ok(frame);
    }
    let (ty, body) = bound_body(frame.header.ty, frame.body)?;
    Frame::build_with_version(
        frame.header.ver,
        ty,
        frame.header.flags,
        frame.header.channel,
        frame.header.epoch,
        frame.header.corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use subc_protocol::{Flags, Priority};

    fn refusal(ty: FrameType, bytes: &[u8], expected_size: usize) {
        assert_eq!(ty, FrameType::Error);
        assert!(bytes.len() < 1024);
        let error: ErrorBody = serde_json::from_slice(bytes).unwrap();
        assert_eq!(error.code, "response_too_large");
        assert_eq!(
            error.detail,
            Some(json!({"cap":4_194_283,"serializedBytes":expected_size}))
        );
    }

    #[test]
    fn serialized_replies_obey_daemon_frame_budget() {
        assert_eq!(MAX_BODY_BYTES, 4_194_283);
        for ty in [FrameType::Response, FrameType::Error] {
            // A JSON string's two quote bytes fill the exact inclusive boundary.
            let value = json!("x".repeat(4_194_281));
            let (actual_ty, bytes) = body(ty, &value).unwrap();
            assert_eq!(actual_ty, ty);
            assert_eq!(bytes.len(), 4_194_283);
            assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), value);
            let (ty, bytes) = body(ty, &json!("x".repeat(4_194_282))).unwrap();
            refusal(ty, &bytes, 4_194_284);
        }
        // The unescaped input is small, but JSON expands each control byte to
        // six bytes. Include the same result wrapper used on client routes.
        let value = json!({"result":"\u{0001}".repeat(700_000)});
        let serialized_size = serde_json::to_vec(&value).unwrap().len();
        let (ty, bytes) = body(FrameType::Response, &value).unwrap();
        refusal(ty, &bytes, serialized_size);
    }

    #[test]
    fn optional_enrichment_preserves_the_original_at_the_boundary() {
        let value = json!({"detail":""});
        let enriched = json!({"detail":"", "causes":[{"code":"publish_stale", "group":"other"}]});
        let overhead = serde_json::to_vec(&enriched).unwrap().len();
        for extra in [0, 1, overhead] {
            let detail = "x".repeat(MAX_BODY_BYTES - overhead + extra);
            let mut original = value.clone();
            original["detail"] = json!(detail);
            let mut candidate = enriched.clone();
            candidate["detail"] = original["detail"].clone();
            let bytes = body_bytes_with_causes(&original, Some(&candidate)).unwrap();
            let expected = if extra == 0 { &candidate } else { &original };
            assert_eq!(bytes, serde_json::to_vec(expected).unwrap());
        }
    }

    #[tokio::test]
    async fn egress_refuses_large_replies_and_preserves_routing() {
        let flags = Flags::new(false, Priority::Interactive, false);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        for ty in [FrameType::Response, FrameType::Error] {
            let frame =
                Frame::build_with_version(1, ty, flags, 7, 19, 23, vec![b'x'; 4_194_284]).unwrap();
            crate::send(&tx, frame).await.unwrap();
            let reply = rx.recv().await.unwrap();
            assert_eq!(
                (
                    reply.header.ver,
                    reply.header.channel,
                    reply.header.epoch,
                    reply.header.corr
                ),
                (1, 7, 19, 23)
            );
            assert_eq!(reply.header.flags, flags);
            refusal(reply.header.ty, &reply.body, 4_194_284);
        }
        let frame = Frame::build_with_version(
            1,
            FrameType::Request,
            flags,
            7,
            19,
            23,
            vec![b'x'; 4_194_284],
        )
        .unwrap();
        let error = crate::send(&tx, frame).await.unwrap_err();
        assert!(error.to_string().contains("outbound_frame_too_large"));
        assert!(rx.try_recv().is_err());
        let frame =
            Frame::build_with_version(1, FrameType::Response, flags, 7, 19, 23, b"{}".to_vec())
                .unwrap();
        crate::send(&tx, frame).await.unwrap();
        let reply = rx.recv().await.unwrap();
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(reply.body, b"{}");
    }

    #[tokio::test]
    async fn management_large_reports_and_errors_are_named_refusals() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        // This also exceeds the protocol crate's own frame builder limit: the
        // refusal must happen before building a success frame, not just at send.
        crate::send_route_result(
            &tx,
            1,
            7,
            19,
            23,
            Ok(json!({"entries":"x".repeat(20 * 1024 * 1024)})),
        )
        .await
        .unwrap();
        let reply = rx.recv().await.unwrap();
        let error: ErrorBody = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(reply.header.ty, FrameType::Error);
        assert_eq!(error.code, "response_too_large");
        assert_eq!(reply.header.corr, 23);
        crate::send_route_error(&tx, 1, 7, 19, 24, "unavailable", &"x".repeat(4_194_284))
            .await
            .unwrap();
        let reply = rx.recv().await.unwrap();
        let error: ErrorBody = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(error.code, "response_too_large");
        assert_eq!(reply.header.corr, 24);
    }
}
