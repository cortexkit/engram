use super::{blocking, job_id, unknown_job, with_status_causes, Refusal, Scope};
use crate::management::app_causes::{AppContext, BackupObservation};
use crate::session_offsets_watch::{emit, emit_with_causes};
use crate::{send_route_error_body, EngramState, ModuleError};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use subc_protocol::{EnvelopeHeader, ErrorBody, Frame, FrameType};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub(crate) async fn refuse(
    writer: &mpsc::Sender<Frame>,
    header: &EnvelopeHeader,
    refusal: Refusal,
    app: Option<AppContext>,
) -> Result<(), ModuleError> {
    let message = refusal.detail["message"].as_str().unwrap_or(&refusal.code);
    let mut error =
        serde_json::to_value(ErrorBody::new(&refusal.code, message)).map_err(ModuleError::Json)?;
    error["detail"] = refusal.detail;
    send_route_error_body(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        error,
        app.map(|app| {
            app.with_stage(refusal.stage)
                .classify(&refusal.code)
                .with_backup_observation(
                    refusal
                        .waiting_upload_stop
                        .map(BackupObservation::UploadStopped),
                )
        }),
    )
    .await
}

pub(crate) async fn start(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    params: Value,
    app: Option<AppContext>,
) -> Result<(), ModuleError> {
    let Frame { header, body } = frame;
    drop(body);
    if !header.flags.is_subscription() {
        return refuse(
            writer,
            &header,
            Refusal::new("invalid_request", "job.watch requires a subscription frame"),
            app,
        )
        .await;
    }
    let id = match job_id(&params) {
        Ok(id) => id,
        Err(error) => return refuse(writer, &header, error, app).await,
    };
    let key = (header.channel, header.epoch, header.corr);
    let cancel = Arc::new(CancellationToken::new());
    // Register before the frame loop can receive a Cancel or close the route.
    if !state
        .backup_jobs
        .watches
        .register(key, Arc::clone(&cancel), super::WATCH.into())
    {
        return refuse(
            writer,
            &header,
            Refusal::new("invalid_request", "correlation already has a watch"),
            app,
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
            result = stream(&state, &writer, &header, id, app) => result,
        };
        let result = match result {
            Ok(()) => emit(&writer, &header, FrameType::StreamEnd, json!({})).await,
            Err(error) => refuse(&writer, &header, error, app).await,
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
    header: &EnvelopeHeader,
    id: [u8; 16],
    app: Option<AppContext>,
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
            // Only a change in the legacy status should trigger an event.
            let enriched = app.and_then(|_| with_status_causes(&value));
            emit_with_causes(writer, header, &value, enriched.as_ref())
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
