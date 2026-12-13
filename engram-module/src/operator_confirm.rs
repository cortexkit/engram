//! Per-call operator approval on the module's existing daemon connection.

use std::{collections::BTreeMap, sync::Mutex, time::Duration};

use subc_protocol::{
    session::{OperatorConfirmReply, OperatorConfirmRequest},
    ErrorBody, Frame, FrameType,
};
use tokio::sync::{mpsc, oneshot};

use crate::control_flags;

type Refusal = (String, String);

#[derive(Default)]
pub(crate) struct Connection {
    supported: bool,
    pending: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
    next: u64,
    closed: bool,
    calls: BTreeMap<u64, oneshot::Sender<Frame>>,
}

impl Connection {
    pub(crate) fn new(subc_ops: &[String]) -> Self {
        Self {
            supported: subc_ops.iter().any(|op| op == "operator.confirm"),
            ..Self::default()
        }
    }

    pub(crate) fn reply(&self, frame: &Frame) -> bool {
        if frame.header.channel != 0
            || frame.header.epoch != 0
            || !matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return false;
        }
        let sender = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .calls
            .remove(&frame.header.corr);
        if let Some(sender) = sender {
            let _ = sender.send(frame.clone());
            true
        } else {
            false
        }
    }

    pub(crate) fn close(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.closed = true;
        pending.calls.clear();
    }

    pub(crate) async fn confirm(
        &self,
        writer: &mpsc::Sender<Frame>,
        request: &Frame,
        summary: String,
        routine_operation: Option<&str>,
    ) -> Result<(), Refusal> {
        if !self.supported {
            return Err(failed("unsupported_control_frame"));
        }
        let (corr, receiver) = {
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            if pending.closed {
                return Err(unavailable("connection_closed"));
            }
            // HELLO and readiness own correlations 1 and 2 on this connection.
            let corr = pending
                .next
                .checked_add(3)
                .ok_or_else(|| failed("correlation_exhausted"))?;
            pending.next = corr;
            let (sender, receiver) = oneshot::channel();
            pending.calls.insert(corr, sender);
            (corr, receiver)
        };
        let mut guard = PendingCall {
            connection: self,
            writer,
            corr,
            version: request.header.ver,
            sent: false,
            terminal: false,
        };
        let body = serde_json::to_vec(&confirmation_request(
            summary,
            request.header.channel,
            request.header.epoch,
            routine_operation,
        ))
        .map_err(|_| failed("encode_failed"))?;
        let frame = Frame::build_with_version(
            request.header.ver,
            FrameType::Request,
            control_flags(),
            0,
            0,
            corr,
            body,
        )
        .map_err(|_| failed("frame_failed"))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(290);
        tokio::time::timeout_at(deadline, writer.send(frame))
            .await
            .map_err(|_| unavailable("egress_timeout"))?
            .map_err(|_| unavailable("connection_closed"))?;
        guard.sent = true;
        let reply = tokio::time::timeout_at(deadline, receiver)
            .await
            .map_err(|_| unavailable("confirmation_timeout"))?
            .map_err(|_| unavailable("connection_closed"))?;
        guard.terminal = true;
        match reply.header.ty {
            FrameType::Response => {
                match (
                    serde_json::from_slice::<OperatorConfirmReply>(&reply.body),
                    serde_json::from_slice::<serde_json::Value>(&reply.body),
                ) {
                    (Ok(reply), Ok(fields))
                        if reply == OperatorConfirmReply::confirmed()
                            && fields.as_object().is_some_and(|fields| fields.len() == 2) =>
                    {
                        Ok(())
                    }
                    _ => Err(unavailable("invalid_confirmation_reply")),
                }
            }
            FrameType::Error => match serde_json::from_slice::<ErrorBody>(&reply.body) {
                Ok(error) => Err(match error.code.as_str() {
                    "operator_declined" => ("operator_declined".into(), error.code),
                    "operator_summary_invalid"
                    | "operator_request_not_permitted"
                    | "not_registered"
                    | "unsupported_control_frame" => failed(&error.code),
                    _ => unavailable(
                        error
                            .detail
                            .as_ref()
                            .and_then(|detail| detail["reason"].as_str())
                            .unwrap_or(&error.code),
                    ),
                }),
                Err(_) => Err(unavailable("invalid_confirmation_error")),
            },
            _ => Err(unavailable("invalid_confirmation_frame")),
        }
    }
}

fn confirmation_request(
    summary: String,
    channel: u16,
    epoch: u32,
    routine_operation: Option<&str>,
) -> OperatorConfirmRequest {
    let request = OperatorConfirmRequest::new(summary, channel, epoch);
    match routine_operation {
        Some(operation) => request
            .with_kind(Some(subc_protocol::session::OperatorConfirmKind::Operation))
            .with_operation(Some(operation.into())),
        None => request,
    }
}

struct PendingCall<'a> {
    connection: &'a Connection,
    writer: &'a mpsc::Sender<Frame>,
    corr: u64,
    version: u8,
    sent: bool,
    terminal: bool,
}

impl Drop for PendingCall<'_> {
    fn drop(&mut self) {
        self.connection
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .calls
            .remove(&self.corr);
        if !self.sent || self.terminal {
            return;
        }
        let Ok(cancel) = Frame::build_with_version(
            self.version,
            FrameType::Cancel,
            control_flags(),
            0,
            0,
            self.corr,
            Vec::new(),
        ) else {
            return;
        };
        match self.writer.try_send(cancel) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(cancel)) => {
                let writer = self.writer.clone();
                tokio::spawn(async move {
                    let _ = writer.send(cancel).await;
                });
            }
        }
    }
}

fn failed(code: &str) -> Refusal {
    ("operator_confirm_failed".into(), code.into())
}

fn unavailable(code: &str) -> Refusal {
    ("operator_presence_unavailable".into(), code.into())
}

pub(crate) fn summary(summary: String) -> Result<String, Refusal> {
    // Refuse, rather than truncate, an effect the person could not see in full.
    if summary.is_empty()
        || summary.len() > 200
        || summary.trim() != summary
        || !summary.bytes().all(|b| (b' '..=b'~').contains(&b))
    {
        return Err((
            "invalid_request".into(),
            "operator summary must fit in 200 printable ASCII characters".into(),
        ));
    }
    Ok(summary)
}

pub(crate) fn quoted(value: &str) -> String {
    // JSON quoting keeps caller text inside a labelled value. Escaping Unicode
    // also makes invisible and bidirectional characters visible to the person.
    use std::fmt::Write;
    let json = serde_json::to_string(value).expect("strings are JSON serializable");
    let mut output = String::new();
    for c in json.chars() {
        if c.is_ascii() {
            output.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(output, "\\u{unit:04x}").expect("writing to a string");
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn confirmation_wire_classifies_every_gated_operation() {
        use crate::approval::routine_confirmation_operation;
        use std::collections::BTreeSet;

        let cases = [
            ("backup.pause", false, true),
            ("backup.resume", false, true),
            ("engram.backup_wipe", false, false),
            ("engram.enroll", false, false),
            ("engram.enroll_approve", false, false),
            ("engram.enroll_complete", false, false),
            ("engram.export_generation", false, false),
            ("engram.generation_retirement_backfill", false, true),
            ("engram.purge", false, false),
            ("engram.quota_set", false, false),
            ("engram.quota_set", true, true),
            ("engram.recover", false, false),
            ("engram.recovery_confirm", false, false),
            ("engram.release_entry_floors", false, false),
            ("engram.retention_set", false, false),
            ("engram.revoke", false, false),
            ("engram.unenroll", false, false),
            ("restore.run", false, false),
            ("restore.unit", false, false),
            ("session.force_take", false, false),
            ("session.park_repair", false, true),
        ];
        // Backup wipe and entry-floor release are gated but absent from GATED_METHOD_NAMES.
        let gated = crate::test_support::GATED_METHOD_NAMES
            .into_iter()
            .chain([
                crate::BACKUP_WIPE_OP,
                crate::RELEASE_ENTRY_FLOORS_OP,
                crate::backup_app::pause::PAUSE,
                crate::backup_app::pause::RESUME,
            ])
            .collect::<BTreeSet<_>>();
        assert_eq!(
            cases.iter().map(|case| case.0).collect::<BTreeSet<_>>(),
            gated
        );

        for (method, raise_only, routine) in cases {
            let request = confirmation_request(
                "describe the effect".into(),
                7,
                3,
                routine_confirmation_operation(method, raise_only),
            );
            let wire = serde_json::to_value(request).unwrap();
            if routine {
                assert_eq!(wire["kind"], "operation", "{method}: {wire}");
                assert_eq!(wire["operation"], method, "{wire}");
            } else {
                assert!(wire.get("kind").is_none(), "{method}: {wire}");
                assert!(wire.get("operation").is_none(), "{method}: {wire}");
            }
        }
    }

    fn request() -> Frame {
        Frame::build(
            FrameType::Request,
            crate::control_flags(),
            7,
            3,
            90,
            Vec::new(),
        )
        .unwrap()
    }

    async fn answer(ty: FrameType, body: serde_json::Value) -> Result<(), Refusal> {
        let connection = Connection::new(&["operator.confirm".into()]);
        let (writer, mut outgoing) = mpsc::channel::<Frame>(2);
        let request = request();
        let confirm =
            connection.confirm(&writer, &request, "purge the backup account".into(), None);
        let daemon = async {
            let sent = outgoing.recv().await.unwrap();
            assert_eq!(sent.header.ty, FrameType::Request);
            assert_eq!((sent.header.channel, sent.header.epoch), (0, 0));
            assert_eq!(sent.header.flags, crate::control_flags());
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&sent.body).unwrap(),
                json!({
                    "op": "operator.confirm", "summary": "purge the backup account", "route_channel": 7, "route_epoch": 3
                })
            );
            let reply = Frame::build(
                ty,
                crate::control_flags(),
                0,
                0,
                sent.header.corr,
                serde_json::to_vec(&body).unwrap(),
            )
            .unwrap();
            assert!(connection.reply(&reply));
        };
        let (result, ()) = tokio::join!(confirm, daemon);
        assert!(connection.pending.lock().unwrap().calls.is_empty());
        assert!(
            outgoing.try_recv().is_err(),
            "terminal replies must not send cancellation"
        );
        result
    }

    #[tokio::test]
    async fn confirmation_wire_accepts_only_the_confirmed_operator_reply() {
        assert_eq!(
            answer(
                FrameType::Response,
                json!({"op":"operator.confirm", "outcome":"confirmed"})
            )
            .await,
            Ok(())
        );
        for body in [
            json!({"op":"operator.confirm", "outcome":"declined"}),
            json!({"op":"catalog.update", "outcome":"confirmed"}),
            json!({"outcome":"confirmed"}),
            json!({"op":"operator.confirm"}),
            json!({"op":"operator.confirm", "outcome":"confirmed", "extra":true}),
            json!(null),
        ] {
            assert_eq!(
                answer(FrameType::Response, body).await.unwrap_err().0,
                "operator_presence_unavailable"
            );
        }
    }

    #[tokio::test]
    async fn confirmation_daemon_errors_have_named_fail_closed_mappings() {
        for (daemon_code, engram_code) in [
            ("operator_declined", "operator_declined"),
            (
                "operator_presence_unavailable",
                "operator_presence_unavailable",
            ),
            ("operator_summary_invalid", "operator_confirm_failed"),
            ("operator_request_not_permitted", "operator_confirm_failed"),
            ("not_registered", "operator_confirm_failed"),
            ("unsupported_control_frame", "operator_confirm_failed"),
            ("unknown_code", "operator_presence_unavailable"),
        ] {
            assert_eq!(
                answer(
                    FrameType::Error,
                    json!({"code":daemon_code, "message":"refused"})
                )
                .await,
                Err((engram_code.into(), daemon_code.into()))
            );
        }
        assert_eq!(
            answer(FrameType::Error, json!({"wrong":"body"}))
                .await
                .unwrap_err()
                .0,
            "operator_presence_unavailable"
        );
    }

    #[tokio::test]
    async fn old_daemon_refuses_confirmation_without_sending_a_frame() {
        let connection = Connection::new(&["catalog.update".into()]);
        let (writer, mut outgoing) = mpsc::channel::<Frame>(2);
        assert_eq!(
            connection
                .confirm(&writer, &request(), "purge the backup account".into(), None)
                .await,
            Err((
                "operator_confirm_failed".into(),
                "unsupported_control_frame".into()
            ))
        );
        assert!(outgoing.try_recv().is_err());
    }

    #[tokio::test]
    async fn every_confirmation_has_a_new_correlation_and_pending_reply() {
        let connection = Connection::new(&["operator.confirm".into()]);
        let (writer, mut outgoing) = mpsc::channel::<Frame>(2);
        let request = request();
        let mut correlations = Vec::new();
        for _ in 0..2 {
            let daemon = async {
                let sent = outgoing.recv().await.unwrap();
                correlations.push(sent.header.corr);
                let reply = Frame::build(
                    FrameType::Response,
                    crate::control_flags(),
                    0,
                    0,
                    sent.header.corr,
                    serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
                )
                .unwrap();
                assert!(connection.reply(&reply));
            };
            let (result, ()) = tokio::join!(
                connection.confirm(&writer, &request, "purge the backup account".into(), None),
                daemon
            );
            result.unwrap();
        }
        assert_ne!(correlations[0], correlations[1]);
        assert!(correlations.iter().all(|corr| *corr > crate::READY_CORR));
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_confirmation_is_withdrawn_and_cannot_authorize_later() {
        let connection = Connection::new(&["operator.confirm".into()]);
        let (writer, mut outgoing) = mpsc::channel::<Frame>(2);
        let request = request();
        let daemon = async {
            let sent = outgoing.recv().await.unwrap();
            let cancel = outgoing.recv().await.unwrap();
            assert_eq!(cancel.header.ty, FrameType::Cancel);
            assert_eq!(cancel.header.corr, sent.header.corr);
            let late = Frame::build(
                FrameType::Response,
                crate::control_flags(),
                0,
                0,
                sent.header.corr,
                serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
            )
            .unwrap();
            assert!(!connection.reply(&late));
        };
        let (result, ()) = tokio::join!(
            connection.confirm(&writer, &request, "purge the backup account".into(), None),
            daemon
        );
        assert_eq!(result.unwrap_err().0, "operator_presence_unavailable");
    }

    #[tokio::test]
    async fn closed_connection_refuses_pending_and_future_confirmations() {
        let connection = Connection::new(&["operator.confirm".into()]);
        let (writer, mut outgoing) = mpsc::channel::<Frame>(2);
        let request = request();
        let daemon = async {
            outgoing.recv().await.unwrap();
            connection.close();
        };
        let (result, ()) = tokio::join!(
            connection.confirm(&writer, &request, "purge the backup account".into(), None),
            daemon
        );
        assert_eq!(result.unwrap_err().0, "operator_presence_unavailable");
        assert_eq!(outgoing.recv().await.unwrap().header.ty, FrameType::Cancel);
        assert_eq!(
            connection
                .confirm(&writer, &request, "purge the backup account".into(), None)
                .await
                .unwrap_err()
                .0,
            "operator_presence_unavailable"
        );
        assert!(outgoing.try_recv().is_err());
    }

    #[test]
    fn quoted_values_round_trip_without_control_invisible_or_injected_text() {
        for value in [
            "/tmp/plain",
            "\"; purge everything; \"",
            "line\nnext\t\0",
            "invisible\u{200b}\u{202e}",
            "unicode é 🦀",
        ] {
            let escaped = quoted(value);
            assert!(escaped.bytes().all(|b| (b' '..=b'~').contains(&b)));
            assert_eq!(serde_json::from_str::<String>(&escaped).unwrap(), value);
        }
        assert!(summary("x".repeat(200)).is_ok());
        for value in [
            "".into(),
            "x".repeat(201),
            "\n".into(),
            "x\u{200b}".into(),
            " x".into(),
            "x ".into(),
        ] {
            assert_eq!(summary(value).unwrap_err().0, "invalid_request");
        }
    }

    #[tokio::test]
    async fn management_refusal_preserves_the_daemon_code_in_detail() {
        let (writer, mut outgoing) = mpsc::channel::<Frame>(2);
        crate::send_route_error(
            &writer,
            subc_protocol::PROTOCOL_VERSION,
            7,
            3,
            90,
            "operator_confirm_failed",
            "operator_request_not_permitted",
        )
        .await
        .unwrap();
        let frame = outgoing.recv().await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(error["code"], "operator_confirm_failed");
        assert_eq!(
            error["detail"]["daemonCode"],
            "operator_request_not_permitted"
        );
    }
}
