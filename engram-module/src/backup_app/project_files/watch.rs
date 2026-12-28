use super::super::{
    jobs, now_ms,
    request_keys::{storage, Refusal},
};
use crate::{session_offsets_watch::emit, EngramState, ModuleError};
use serde_json::{json, Value};
use std::sync::Arc;
use subc_protocol::{EnvelopeHeader, Frame, FrameType};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub(crate) const WATCH: &str = "project_files.watch";

pub(crate) async fn start(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    params: Value,
) -> Result<(), ModuleError> {
    let Frame { header, body } = frame;
    drop(body);
    if !header.flags.is_subscription() {
        return jobs::refuse(
            writer,
            &header,
            Refusal::new(
                "invalid_request",
                "project_files.watch requires a subscription frame",
            ),
            None,
        )
        .await;
    }
    let after = match params.get("afterSeq") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_u64().filter(|&value| value <= i64::MAX as u64) {
            Some(seq) => Some(seq),
            None => {
                return jobs::refuse(
                    writer,
                    &header,
                    Refusal::new(
                        "invalid_request",
                        "afterSeq must be a nonnegative sequence number",
                    ),
                    None,
                )
                .await
            }
        },
    };
    let key = (header.channel, header.epoch, header.corr);
    let cancel = Arc::new(CancellationToken::new());
    if !state
        .offsets_watches
        .register(key, Arc::clone(&cancel), WATCH.into())
    {
        return jobs::refuse(
            writer,
            &header,
            Refusal::new("invalid_request", "correlation already has a watch"),
            None,
        )
        .await;
    }
    let state = Arc::clone(state);
    let writer = writer.clone();
    tokio::spawn(async move {
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Ok(()),
            _ = writer.closed() => { state.offsets_watches.finish(key, &cancel); return; },
            result = stream(&state, &writer, &header, after) => result,
        };
        let result = match result {
            Ok(()) => emit(&writer, &header, FrameType::StreamEnd, json!({})).await,
            Err(error) => jobs::refuse(&writer, &header, error, None).await,
        };
        state.offsets_watches.finish(key, &cancel);
        if let Err(error) = result {
            tracing::warn!(error = %error, "could not send project file updates to the app");
        }
    });
    Ok(())
}

async fn stream(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    header: &EnvelopeHeader,
    mut cursor: Option<u64>,
) -> Result<(), Refusal> {
    // Subscribe before reading the durable head, so a commit cannot fall
    // between the initial replay and the first notification.
    let mut changes = state.backup_activity.subscribe();
    let mut initial = true;
    loop {
        let events = jobs::blocking(state, move |state| {
            if let Some(error) = state.recovery_request_refusal() {
                return Err(error.into());
            }
            state
                .store
                .as_ref()
                .ok_or_else(|| Refusal::new("no_storage", "no managed storage"))?
                .project_file_events(cursor, now_ms())
                .map_err(storage)
        })
        .await??;
        if initial || events.gap {
            emit(
                writer,
                header,
                FrameType::StreamData,
                json!({"gap":events.gap}),
            )
            .await
            .map_err(|error| Refusal::new("internal_error", error.to_string()))?;
            initial = false;
        }
        for event in events.rows {
            emit(writer, header, FrameType::StreamData, event)
                .await
                .map_err(|error| Refusal::new("internal_error", error.to_string()))?;
        }
        cursor = Some(events.head);
        if changes.changed().await.is_err() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_store::project_files::ProjectFileSource;

    fn append(state: &EngramState, generation: u64) {
        let at = now_ms();
        let source = ProjectFileSource {
            target_root: "/project".into(),
            project_id: "p".into(),
            computer: [4; 16],
            machine: None,
            name: Some("Desktop".into()),
            path: "/source".into(),
            generation,
            brought_at_ms: at,
            outcome: json!({"at":at,"conflicts":{"count":1,"items":[{"path":"x","copy":"x.from-Desktop"}]},"newFiles":2,"updated":0}),
        };
        state
            .store
            .as_ref()
            .unwrap()
            .with_backup_app_write([5; 16], |write| write.record_project_file_source(&source))
            .unwrap();
        state.backup_activity.notify();
    }

    async fn next(rx: &mut mpsc::Receiver<Frame>, ty: FrameType) -> Value {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            frame.header.ty,
            ty,
            "{}",
            String::from_utf8_lossy(&frame.body)
        );
        serde_json::from_slice(&frame.body).unwrap()
    }

    #[tokio::test]
    async fn project_files_watch_replays_and_pushes_committed_rows_until_cancel() {
        let (home, state) = crate::test_support::ceremony_test_state();
        let state = Arc::new(state);
        append(&state, 8);
        let (tx, mut rx) = mpsc::channel(4);
        let bind = crate::test_support::management_bind_frame(
            json!({"kind":"reserved","module_id":"prefrontal"}),
            Value::Null,
        );
        crate::handle_frame(bind, &tx, &state).await.unwrap();
        next(&mut rx, FrameType::Response).await;
        let request = Frame::build(
            FrameType::Request,
            subc_protocol::Flags(crate::control_flags().0 | subc_protocol::FLAG_SUBSCRIPTION),
            9,
            3,
            70,
            serde_json::to_vec(&json!({"method":WATCH,"params":{"afterSeq":0}})).unwrap(),
        )
        .unwrap();
        crate::handle_frame(request, &tx, &state).await.unwrap();
        assert_eq!(
            next(&mut rx, FrameType::StreamData).await,
            json!({"gap":false})
        );
        let event = next(&mut rx, FrameType::StreamData).await;
        assert_eq!(event["seq"], 1);
        assert_eq!(event["generation"], 8);
        assert_eq!(event["conflicts"], 1);
        assert!(event["from"].get("path").is_none());
        append(&state, 11);
        let event = next(&mut rx, FrameType::StreamData).await;
        assert_eq!(event["seq"], 2);
        assert_eq!(event["generation"], 11);
        let cancel = Frame::build(
            FrameType::Cancel,
            crate::control_flags(),
            9,
            3,
            70,
            Vec::new(),
        )
        .unwrap();
        crate::handle_frame(cancel, &tx, &state).await.unwrap();
        next(&mut rx, FrameType::StreamEnd).await;
        drop(state);
        let _ = std::fs::remove_dir_all(home);
    }
}
