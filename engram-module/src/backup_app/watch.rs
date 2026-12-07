use super::{jobs, progress::Transition, request_keys::Refusal, EngramState};
use crate::{session_offsets_watch::emit, ModuleError};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use subc_protocol::{Frame, FrameType};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

pub(crate) const WATCH: &str = "backup.overview_watch";

pub(crate) async fn start(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
) -> Result<(), ModuleError> {
    if !frame.header.flags.is_subscription() {
        return jobs::refuse(
            writer,
            &frame,
            Refusal::new(
                "invalid_request",
                "backup.overview_watch requires a subscription frame",
            ),
        )
        .await;
    }
    let key = (frame.header.channel, frame.header.epoch, frame.header.corr);
    let cancel = Arc::new(CancellationToken::new());
    if !state
        .backup_jobs
        .watches
        .register(key, Arc::clone(&cancel), WATCH.into())
    {
        return jobs::refuse(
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
            result = stream(&state, &writer, &frame) => result,
        };
        let result = match result {
            Ok(()) => emit(&writer, &frame, FrameType::StreamEnd, json!({})).await,
            Err(error) => jobs::refuse(&writer, &frame, error).await,
        };
        state.backup_jobs.watches.finish(key, &cancel);
        if let Err(error) = result {
            eprintln!("engram: backup overview watch delivery failed: {error}");
        }
    });
    Ok(())
}

async fn stream(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
) -> Result<(), Refusal> {
    let mut changes = state.backup_activity.subscribe();
    let mut transitions = state.backup_activity.transitions();
    let mut enrollment = state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::subscribe_enrollment_changes);
    // Time alone can change staleness and the scheduling projection. Usage has
    // its own cadence, and even a slow cloud refresh cannot delay local events.
    let mut clock = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(30),
        Duration::from_secs(30),
    );
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut usage = tokio::time::interval(Duration::from_millis(super::usage::STATE_FRESH_MS));
    usage.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let first = snapshot(state, None).await?;
    deliver(writer, frame, &first.1).await?;
    let mut previous = Some(first);
    let mut next_progress = Instant::now() + Duration::from_secs(1);
    loop {
        let event = tokio::select! {
            // A short capture may finish well before the next progress frame.
            // Keep its start and finish distinct rather than coalescing them.
            event = transitions.recv() => event.ok(),
            _ = async {
                tokio::time::sleep_until(next_progress).await;
                let _ = changes.changed().await;
            } => None,
            _ = clock.tick() => None,
            _ = usage.tick() => {
                refresh(state);
                continue;
            },
            _ = async {
                if let Some(enrollment) = &mut enrollment {
                    let _ = enrollment.changed().await;
                } else {
                    std::future::pending().await
                }
            } => {
                refresh(state);
                None
            },
        };
        let boundary = event.is_some();
        let value = match snapshot(state, event).await {
            Ok(value) => value,
            // An open watch can survive switching accounts. Never replay the
            // previous account's value while no enrollment is available.
            Err(error) if error.code == "not_enrolled" => {
                previous = None;
                continue;
            }
            Err(error) => return Err(error),
        };
        if previous.as_ref() != Some(&value) {
            if !boundary && value.1["state"] == "backing_up" && Instant::now() < next_progress {
                // A clock or enrollment tick can arrive before the progress
                // deadline. Leave a change pending for the rate-limited arm.
                state.backup_activity.notify();
                continue;
            }
            deliver(writer, frame, &value.1).await?;
            previous = Some(value);
            next_progress = Instant::now() + Duration::from_secs(1);
        }
    }
}

fn refresh(state: &Arc<EngramState>) {
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || state.refresh_overview_watch_usage());
}

async fn snapshot(
    state: &Arc<EngramState>,
    transition: Option<Transition>,
) -> Result<(Option<[u8; 16]>, Value), Refusal> {
    jobs::blocking(state, move |state| {
        state
            .overview(&json!({}), false, transition)
            .map_err(Refusal::from)
    })
    .await?
}

async fn deliver(
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    value: &Value,
) -> Result<(), Refusal> {
    emit(writer, frame, FrameType::StreamData, value.clone())
        .await
        .map_err(|_| {
            Refusal::new(
                "internal_error",
                "The backup overview could not be delivered.",
            )
        })
}
