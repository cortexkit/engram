use super::{jobs, progress::Transition, request_keys::Refusal, EngramState};
use crate::management::app_causes::AppContext;
use crate::{
    session_offsets_watch::{emit, emit_with_causes},
    ModuleError,
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use subc_protocol::{EnvelopeHeader, Frame, FrameType};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

pub(crate) const WATCH: &str = "backup.overview_watch";

pub(crate) async fn start(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
    app: Option<AppContext>,
    desktop: bool,
) -> Result<(), ModuleError> {
    let Frame { header, body } = frame;
    drop(body);
    if !header.flags.is_subscription() {
        return jobs::refuse(
            writer,
            &header,
            Refusal::new(
                "invalid_request",
                "backup.overview_watch requires a subscription frame",
            ),
            app,
        )
        .await;
    }
    let key = (header.channel, header.epoch, header.corr);
    let cancel = Arc::new(CancellationToken::new());
    if !state
        .backup_jobs
        .watches
        .register(key, Arc::clone(&cancel), WATCH.into())
    {
        return jobs::refuse(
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
            result = stream(&state, &writer, &header, app, desktop) => result,
        };
        let result = match result {
            Ok(()) => emit(&writer, &header, FrameType::StreamEnd, json!({})).await,
            Err(error) => jobs::refuse(&writer, &header, error, app).await,
        };
        state.backup_jobs.watches.finish(key, &cancel);
        if let Err(error) = result {
            tracing::warn!(error = %error, "could not send backup overview updates to the app");
        }
    });
    Ok(())
}

async fn stream(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    header: &EnvelopeHeader,
    app: Option<AppContext>,
    desktop: bool,
) -> Result<(), Refusal> {
    if state.absent_store_damage().is_some() {
        let (_, reply) = snapshot(state, None, None, false).await?;
        deliver(writer, header, &reply, app).await?;
        // A refused open is not retried until the module restarts. Keep the
        // subscription open for cancellation without polling setup or usage.
        return std::future::pending().await;
    }
    let mut changes = state.backup_activity.subscribe();
    let mut transitions = state.backup_activity.transitions();
    let mut setup = state.backup_setup.subscribe();
    let mut enrollment = state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::subscribe_enrollment_changes);
    let mut membership = state.membership.subscribe();
    crate::enrollment::membership::look(state);
    // Time alone can change staleness and the scheduling projection. Usage has
    // its own cadence, and even a slow cloud refresh cannot delay local events.
    let mut clock = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(30),
        Duration::from_secs(30),
    );
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut usage = tokio::time::interval(Duration::from_millis(super::usage::STATE_FRESH_MS));
    usage.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The setup coordinator enforces the read cadence. Check sooner than its
    // shortest interval so starting a read just after a tick does not cost
    // the whole next interval.
    let mut setup_reads = tokio::time::interval(Duration::from_secs(1));
    setup_reads.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let (account, first) = snapshot(state, None, None, desktop).await?;
    deliver(writer, header, &first, app).await?;
    let mut previous = Some((account, first.value));
    let mut next_progress = Instant::now() + Duration::from_secs(1);
    loop {
        let (event, setup_change) = tokio::select! {
            // A short capture may finish well before the next progress frame.
            // Keep its start and finish distinct rather than coalescing them.
            event = transitions.recv() => (event.ok(), None),
            changed = setup.recv() => (None, changed.ok()),
            _ = async {
                tokio::time::sleep_until(next_progress).await;
                let _ = changes.changed().await;
            } => (None, None),
            _ = membership.changed() => (None, None),
            _ = clock.tick() => {
                crate::enrollment::membership::look(state);
                (None, None)
            },
            _ = setup_reads.tick(), if previous.as_ref().is_some_and(|(account, _)| account.is_none())
                || state.backup_setup.offers_way_back() => {
                jobs::blocking(state, crate::backup_enable::observe).await?;
                continue;
            },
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
                (None, None)
            },
        };
        let boundary = event.is_some() || setup_change.is_some();
        let (account, reply) = match snapshot(state, event, setup_change, desktop).await {
            Ok(value) => value,
            // An open watch can survive switching accounts. Never replay the
            // previous account's value while no enrollment is available.
            Err(error) if error.code == "not_enrolled" => {
                previous = None;
                continue;
            }
            Err(error) => return Err(error),
        };
        if previous
            .as_ref()
            .is_none_or(|(old_account, old)| *old_account != account || *old != reply.value)
        {
            if !boundary && reply.value["progress"].is_object() && Instant::now() < next_progress {
                // A clock or enrollment tick can arrive before the progress
                // deadline. Leave a change pending for the rate-limited arm.
                state.backup_activity.notify();
                continue;
            }
            deliver(writer, header, &reply, app).await?;
            previous = Some((account, reply.value));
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
    setup: Option<crate::backup_enable::Setup>,
    desktop: bool,
) -> Result<(Option<[u8; 16]>, super::OverviewReply), Refusal> {
    jobs::blocking(state, move |state| {
        let (account, mut reply) = state
            .overview(&json!({}), None, transition)
            .map_err(Refusal::from)?;
        if let Some(setup) = setup {
            reply.set_setup(Some(setup));
        }
        if desktop {
            crate::backup_enable::show_invitation(state, &mut reply.value);
        }
        Ok((account, reply))
    })
    .await?
}

async fn deliver(
    writer: &mpsc::Sender<Frame>,
    header: &EnvelopeHeader,
    reply: &super::OverviewReply,
    app: Option<AppContext>,
) -> Result<(), Refusal> {
    let enriched = app.and_then(|_| reply.causes.enrich(&reply.value));
    emit_with_causes(writer, header, &reply.value, enriched.as_ref())
        .await
        .map_err(|_| {
            Refusal::new(
                "internal_error",
                "The backup overview could not be delivered.",
            )
        })
}
