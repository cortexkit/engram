use super::{blocking, job_id, unknown_job, Refusal, Scope};
use crate::{send_route_error_body, session_offsets_watch::emit, EngramState, ModuleError};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use subc_protocol::{ErrorBody, Frame, FrameType};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub(crate) async fn refuse(
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    refusal: Refusal,
) -> Result<(), ModuleError> {
    let message = refusal.detail["message"].as_str().unwrap_or(&refusal.code);
    let mut error =
        serde_json::to_value(ErrorBody::new(&refusal.code, message)).map_err(ModuleError::Json)?;
    error["detail"] = refusal.detail;
    let header = &frame.header;
    send_route_error_body(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        error,
    )
    .await
}

pub(crate) async fn start(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    params: Value,
) -> Result<(), ModuleError> {
    if !frame.header.flags.is_subscription() {
        return refuse(
            writer,
            &frame,
            Refusal::new("invalid_request", "job.watch requires a subscription frame"),
        )
        .await;
    }
    let id = match job_id(&params) {
        Ok(id) => id,
        Err(error) => return refuse(writer, &frame, error).await,
    };
    let key = (frame.header.channel, frame.header.epoch, frame.header.corr);
    let cancel = Arc::new(CancellationToken::new());
    // Register before the frame loop can receive a Cancel or close the route.
    if !state
        .backup_jobs
        .watches
        .register(key, Arc::clone(&cancel), super::WATCH.into())
    {
        return refuse(
            writer,
            &frame,
            Refusal::new("invalid_request", "correlation already has a watch"),
        )
        .await;
    }
    let state = Arc::clone(state);
    let writer = writer.clone();
    tokio::spawn(async move {
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Ok(()),
            _ = writer.closed() => { state.backup_jobs.watches.finish(key, &cancel); return; },
            result = stream(&state, &writer, &frame, id) => result,
        };
        let result = match result {
            Ok(()) => emit(&writer, &frame, FrameType::StreamEnd, json!({})).await,
            Err(error) => refuse(&writer, &frame, error).await,
        };
        state.backup_jobs.watches.finish(key, &cancel);
        if let Err(error) = result {
            tracing::warn!(error = %error, "could not send restore or export updates to the app");
        }
    });
    Ok(())
}

async fn stream(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    id: [u8; 16],
) -> Result<(), Refusal> {
    let mut enrollment = state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::subscribe_enrollment_changes);
    let (account, mut terminal, mut status) = blocking(state, move |state| {
        let scope = Scope::read(state)?;
        let terminal = state
            .backup_jobs
            .active(&scope, id)
            .map(|job| job.terminal());
        Ok::<_, Refusal>((
            scope.account,
            terminal,
            state.backup_jobs.snapshot(&scope, id, None)?,
        ))
    })
    .await??;
    let mut previous = None;
    let mut next_progress = Instant::now();
    loop {
        let value = status.json();
        if (status.phase.terminal() || Instant::now() >= next_progress)
            && previous.as_ref() != Some(&value)
        {
            emit(writer, frame, FrameType::StreamData, value.clone())
                .await
                .map_err(|_| {
                    Refusal::new("internal_error", "The job status could not be delivered.")
                })?;
            previous = Some(value);
            next_progress = Instant::now() + Duration::from_secs(1);
        }
        if status.phase.terminal() {
            return Ok(());
        }
        // Enrollment changes recheck ownership immediately but cannot make
        // progress frames bypass the rate limit. Terminal frames can.
        let next_poll = if next_progress <= Instant::now() {
            Instant::now() + Duration::from_secs(1)
        } else {
            next_progress
        };
        tokio::select! {
            () = tokio::time::sleep_until(next_poll) => {},
            () = async {
                if let Some(terminal) = &mut terminal {
                    let _ = terminal.wait_for(|done| *done).await;
                } else {
                    std::future::pending().await
                }
            } => { terminal = None; },
            () = async {
                if let Some(enrollment) = &mut enrollment {
                    let _ = enrollment.changed().await;
                } else {
                    std::future::pending().await
                }
            } => {},
        }
        status = blocking(state, move |state| {
            let scope = Scope::read(state).map_err(|_| unknown_job())?;
            if scope.account != account {
                return Err(unknown_job());
            }
            state.backup_jobs.snapshot(&scope, id, None)
        })
        .await??;
    }
}
