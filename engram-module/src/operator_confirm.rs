//! Per-call operator approval on the module's existing daemon connection.

use std::{collections::BTreeMap, sync::Mutex, time::Duration};

use serde_json::{json, Value};
use subc_protocol::{
    session::{OperatorConfirmReply, OperatorConfirmRequest},
    ErrorBody, Frame, FrameType,
};
use tokio::sync::{mpsc, oneshot};

use crate::{control_flags, management::app_causes::AppContext, ModuleError};

/// The daemon didn't answer at all.
pub(crate) const TIMED_OUT: &str = "confirmation_timeout";

pub(crate) const REFUSAL_MESSAGE: &str = "operator confirmation refused this operation";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) code: &'static str,
    pub(crate) daemon_code: String,
    reason: Option<String>,
}

impl Refusal {
    pub(crate) fn new(code: &'static str, daemon_code: impl Into<String>) -> Self {
        Self {
            code,
            daemon_code: daemon_code.into(),
            reason: None,
        }
    }

    /// Why the daemon refused, in its own words.
    pub(crate) fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub(crate) fn from_daemon(error: ErrorBody) -> Self {
        let code = match error.code.as_str() {
            "operator_declined" => "operator_declined",
            "operator_summary_invalid"
            | "operator_request_not_permitted"
            | "not_registered"
            | "unsupported_control_frame" => "operator_confirm_failed",
            _ => "operator_presence_unavailable",
        };
        let reason = error
            .detail
            .as_ref()
            .and_then(|detail| detail["reason"].as_str())
            .map(str::to_owned);
        Self {
            code,
            daemon_code: error.code,
            reason,
        }
    }

    pub(crate) fn add_reason(&self, detail: &mut Value) {
        if let Some(reason) = &self.reason {
            detail["reason"] = json!(reason);
        }
    }

    pub(crate) fn daemon_detail(&self) -> Value {
        let mut detail = json!({"daemonCode": self.daemon_code});
        self.add_reason(&mut detail);
        detail
    }

    pub(crate) async fn send(
        &self,
        writer: &mpsc::Sender<Frame>,
        request: &Frame,
        app: Option<AppContext>,
    ) -> Result<(), ModuleError> {
        let mut body = serde_json::to_value(ErrorBody::new(self.code, REFUSAL_MESSAGE))
            .map_err(ModuleError::Json)?;
        body["detail"] = self.daemon_detail();
        let header = &request.header;
        crate::send_route_error_body(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            body,
            app.map(|app| app.classify(self.code)),
        )
        .await
    }
}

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
        let body = serde_json::to_vec(&confirmation_request(
            summary,
            request.header.channel,
            request.header.epoch,
            routine_operation,
        ))
        .map_err(|_| failed("encode_failed"))?;
        let reply = self
            .request(writer, request.header.ver, body, Duration::from_secs(290))
            .await?;
        match reply.header.ty {
            FrameType::Response => match (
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
            },
            FrameType::Error => match serde_json::from_slice::<ErrorBody>(&reply.body) {
                Ok(error) => Err(Refusal::from_daemon(error)),
                Err(_) => Err(unavailable("invalid_confirmation_error")),
            },
            _ => Err(unavailable("invalid_confirmation_frame")),
        }
    }

    // Outgoing control calls on a registered connection share correlation ids
    // and the frame loop, even when they are not asking for operator presence.
    pub(crate) async fn request(
        &self,
        writer: &mpsc::Sender<Frame>,
        version: u8,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Frame, Refusal> {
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
            version,
            sent: false,
            terminal: false,
        };
        let frame = Frame::build_with_version(
            version,
            FrameType::Request,
            control_flags(),
            0,
            0,
            corr,
            body,
        )
        .map_err(|_| failed("frame_failed"))?;
        let deadline = tokio::time::Instant::now() + timeout;
        tokio::time::timeout_at(deadline, writer.send(frame))
            .await
            .map_err(|_| unavailable("egress_timeout"))?
            .map_err(|_| unavailable("connection_closed"))?;
        guard.sent = true;
        let reply = tokio::time::timeout_at(deadline, receiver)
            .await
            .map_err(|_| unavailable(TIMED_OUT))?
            .map_err(|_| unavailable("connection_closed"))?;
        guard.terminal = true;
        Ok(reply)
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
    Refusal::new("operator_confirm_failed", code)
}

fn unavailable(code: &str) -> Refusal {
    Refusal::new("operator_presence_unavailable", code)
}

/// The daemon refuses a longer prompt.
pub(crate) const SUMMARY_LIMIT: usize = 200;

pub(crate) fn summary(summary: String) -> Result<String, (String, String)> {
    // Refuse, rather than cut off, an effect the person could not see in full.
    // Only folder paths and names may be shortened before this, visibly and in
    // their middle: see `quoted_to_fit`.
    if summary.is_empty()
        || width(&summary) > SUMMARY_LIMIT
        || summary.trim() != summary
        || !summary.chars().all(is_display_safe)
    {
        return Err((
            "invalid_request".into(),
            "operator summary must fit in 200 visible characters".into(),
        ));
    }
    Ok(summary)
}

/// The daemon counts characters, not bytes.
pub(crate) fn width(text: &str) -> usize {
    text.chars().count()
}

/// The daemon's rule for a prompt, which `subc-protocol` publishes as
/// `is_display_safe_char` from 0.40.6 on: no control characters, line breaks,
/// or characters that are invisible or change the direction of the text.
fn is_display_safe(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        )
}

/// Quotes `values` for a prompt whose other words take `words` characters.
/// Short values stay whole and the long ones share the room that is left, so
/// that a deep folder cannot make the request impossible.
pub(crate) fn quoted_to_fit<const N: usize>(words: usize, values: [&str; N]) -> [String; N] {
    let mut fitted = values.map(quoted);
    let mut order: [usize; N] = std::array::from_fn(|index| index);
    order.sort_by_key(|&index| width(&fitted[index]));
    let mut left = SUMMARY_LIMIT.saturating_sub(words);
    for (done, index) in order.into_iter().enumerate() {
        let share = left / (N - done);
        if width(&fitted[index]) > share {
            fitted[index] = quoted_without_middle(values[index], share);
        }
        left = left.saturating_sub(width(&fitted[index]));
    }
    fitted
}

/// The start of a path names its disk or home folder and the end the folder
/// itself; the person needs both, and the end more.
fn quoted_without_middle(value: &str, limit: usize) -> String {
    let characters = value.chars().collect::<Vec<_>>();
    for kept in (1..characters.len().min(limit)).rev() {
        let (start, end) = (kept / 3, characters.len() - (kept - kept / 3));
        let shortened = characters[..start]
            .iter()
            .chain(&['.'; 3])
            .chain(&characters[end..])
            .collect::<String>();
        let shortened = quoted(&shortened);
        if width(&shortened) <= limit {
            return shortened;
        }
    }
    quoted("...")
}

/// Keeps caller text inside a labelled value. A quotation mark, which could
/// seem to end the value, and a character that the person could not see show
/// as their codes. A backslash stays single, so a Windows path reads as usual.
pub(crate) fn quoted(value: &str) -> String {
    let mut output = String::from('"');
    for c in value.chars() {
        if c != '"' && is_display_safe(c) {
            output.push(c);
        } else {
            output.extend(c.escape_unicode());
        }
    }
    output.push('"');
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn long_values_lose_their_middle_and_short_ones_stay_whole() {
        let deep = format!("/Users/ada/{}/Restore here", "a folder/".repeat(40));
        let [short, long] = quoted_to_fit(60, ["/tmp/x", &deep]);
        assert_eq!(short, "\"/tmp/x\"");
        assert!(long.starts_with("\"/Users/ada/"), "{long}");
        assert!(long.contains("..."), "{long}");
        assert!(long.ends_with("/Restore here\""), "{long}");
        assert_eq!(60 + width(&short) + width(&long), SUMMARY_LIMIT);

        // Neither of two long values may take the other's room.
        let [first, second] = quoted_to_fit(80, [&deep, &deep]);
        assert_eq!((width(&first), width(&second)), (60, 60));

        // Whatever fits stays exactly as it was asked for.
        assert_eq!(
            quoted_to_fit(60, ["/a/b", r"C:\Users\ada"]),
            ["\"/a/b\"", r#""C:\Users\ada""#]
        );
    }

    #[test]
    fn a_path_in_another_script_stays_readable_and_counts_as_the_daemon_counts() {
        let path = "/home/\u{438}\u{432}\u{430}\u{43d}/\u{4e2d}\u{6587}";
        assert_eq!(quoted(path), format!("\"{path}\""));
        let deep = format!("{path}{}", "/\u{6587}\u{4ef6}".repeat(100));
        let [fitted] = quoted_to_fit(100, [&deep]);
        assert_eq!(width(&fitted), 100, "{fitted}");
        assert!(
            fitted.starts_with(&format!("\"{}", &path[..14])),
            "{fitted}"
        );
        assert!(summary(format!("restore into {fitted}")).is_ok());
    }

    #[test]
    fn a_prompt_without_room_still_quotes_something() {
        assert_eq!(quoted_to_fit(200, ["/a/long/path"]), ["\"...\""]);
    }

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
                answer(FrameType::Response, body).await.unwrap_err().code,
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
                Err(Refusal::new(engram_code, daemon_code))
            );
        }
        assert_eq!(
            answer(FrameType::Error, json!({"wrong":"body"}))
                .await
                .unwrap_err()
                .code,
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
            Err(failed("unsupported_control_frame"))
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
        assert_eq!(result.unwrap_err().code, "operator_presence_unavailable");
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
        assert_eq!(result.unwrap_err().code, "operator_presence_unavailable");
        assert_eq!(outgoing.recv().await.unwrap().header.ty, FrameType::Cancel);
        assert_eq!(
            connection
                .confirm(&writer, &request, "purge the backup account".into(), None)
                .await
                .unwrap_err()
                .code,
            "operator_presence_unavailable"
        );
        assert!(outgoing.try_recv().is_err());
    }

    #[test]
    fn quoted_values_show_no_control_invisible_or_injected_text() {
        for (value, shown) in [
            ("/tmp/plain", r#""/tmp/plain""#),
            (r"C:\Users\ada\", r#""C:\Users\ada\""#),
            ("\"; purge; \"", r#""\u{22}; purge; \u{22}""#),
            ("line\nnext\t\0", r#""line\u{a}next\u{9}\u{0}""#),
            (
                "invisible\u{200b}\u{202e}",
                r#""invisible\u{200b}\u{202e}""#,
            ),
            ("unicode é 🦀", "\"unicode é 🦀\""),
        ] {
            assert_eq!(quoted(value), shown);
            assert!(summary(quoted(value)).is_ok(), "{shown}");
        }
        assert!(summary("é".repeat(200)).is_ok());
        assert!(summary("é".repeat(201)).is_err());
        assert!(summary("x".repeat(200)).is_ok());
        for value in [
            "".into(),
            "x".repeat(201),
            "\n".into(),
            "x\u{200b}".into(),
            "x\u{202e}y".into(),
            "x\u{2066}y".into(),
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

    #[tokio::test]
    async fn confirmation_wire_preserves_daemon_code_and_optional_reason_separately() {
        let (writer, mut outgoing) = mpsc::channel::<Frame>(2);
        for (detail, expected) in [
            (
                json!({"reason":"no_key"}),
                json!({"daemonCode":"operator_presence_unavailable","reason":"no_key"}),
            ),
            (
                json!({}),
                json!({"daemonCode":"operator_presence_unavailable"}),
            ),
        ] {
            let refusal = answer(
                FrameType::Error,
                json!({"code":"operator_presence_unavailable",
                "message":"operator refused", "detail": detail}),
            )
            .await
            .unwrap_err();
            refusal.send(&writer, &request(), None).await.unwrap();
            let frame = outgoing.recv().await.unwrap();
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(
                body,
                json!({"code":"operator_presence_unavailable", "message":REFUSAL_MESSAGE,
                "detail":expected})
            );
        }
    }
}
