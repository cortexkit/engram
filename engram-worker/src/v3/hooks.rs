//! Runtime controls require both the test-hooks build and TEST_ROW_COUNTERS binding.

use super::routes::{AlarmTask, SweepPhase};
use crate::account_do::{
    rows_sql::{AccountRows, SqlBackend, SqlRows},
    EngramAccountDo,
};
use serde::{Deserialize, Serialize};
use worker::{Env, Error, Method, Request, Response, Result};

/// Await boundaries used by publish, resolution, deletion and resumable wipes.
/// WipePage is hit after every page, not only after the last page.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CrashPoint {
    MirrorPut,
    ResolutionHead,
    ExpiryPage,
    VerificationHead,
    VerificationHeadFence,
    VerificationIntentFence,
    IntentPut,
    R2Delete,
    WipePage,
}

impl CrashPoint {
    pub const ALL: &'static [Self] = &[
        Self::MirrorPut,
        Self::ResolutionHead,
        Self::ExpiryPage,
        Self::VerificationHead,
        Self::VerificationHeadFence,
        Self::VerificationIntentFence,
        Self::IntentPut,
        Self::R2Delete,
        Self::WipePage,
    ];
}

/// Isolate-local test state belongs to one account Durable Object, never a shared global.
#[derive(Default)]
pub struct Controls {
    offset_ms: i64,
    frozen_clock: Option<u64>,
    crash: Option<CrashPoint>,
    pub(crate) sweep_c7: Vec<engram_core::cloud::v3::Id>,
    pub(crate) sweep_list_limit: Option<u32>,
    pub(crate) sweep_list_fixture: Option<(u32, u32)>,
    pub(crate) sweep_delete_advance: i64,
    pub(crate) sweep_steps: Option<usize>,
    /// Armed by the sweep fixture: `Some(claim)` races one missing-candidate
    /// HEAD with an upload, preceded by an open claim when `claim` is set.
    pub(crate) sweep_missing_race: Option<bool>,
    pub(crate) verification_heads_started: usize,
    pub(crate) verification_heads_received: usize,
    pub(crate) verification_head_pause_only: Option<engram_core::cloud::v3::Id>,
    pub(crate) verification_head_failure: Option<engram_core::cloud::v3::Id>,
    pub(crate) wipe_manual: bool,
    mirror_put_advance_ms: i64,
    pub(crate) alarm_passes: u64,
    /// Time that passes, once, between a request's start and its transaction.
    transaction_delay_ms: i64,
}

impl Controls {
    pub(crate) fn has_clock_override(&self) -> bool {
        self.frozen_clock.is_some() || self.offset_ms != 0
    }

    pub(crate) fn sweep_delete_ack(&mut self) {
        self.offset_ms = self
            .offset_ms
            .saturating_add(std::mem::take(&mut self.sweep_delete_advance));
    }
    /// The clock offset a request's transaction applies to the wall clock,
    /// including any armed one-off delay.
    pub(crate) fn transaction_offset(&mut self, env: &Env) -> i64 {
        let delay = std::mem::take(&mut self.transaction_delay_ms);
        if crate::test_hooks_enabled(env) {
            self.offset_ms.saturating_add(delay)
        } else {
            0
        }
    }
    pub fn clock(&self, env: &Env, now: u64) -> u64 {
        let enabled = crate::test_hooks_enabled(env);
        if let Some(frozen) = self.frozen_clock.filter(|_| enabled) {
            return frozen;
        }
        self.offset_clock(enabled, now)
    }

    fn offset_clock(&self, enabled: bool, now: u64) -> u64 {
        if enabled {
            now.saturating_add_signed(self.offset_ms)
        } else {
            now
        }
    }

    fn hit(&mut self, enabled: bool, point: CrashPoint) -> bool {
        if enabled && self.crash == Some(point) {
            self.crash = None;
            true
        } else {
            false
        }
    }
}

/// Call immediately after the named await succeeds, before recording its result.
pub fn after_await(account: &EngramAccountDo, point: CrashPoint) -> Result<()> {
    if point == CrashPoint::MirrorPut && crate::test_hooks_enabled(&account.env) {
        let mut controls = account.v3_hooks.borrow_mut();
        controls.offset_ms = controls
            .offset_ms
            .saturating_add(std::mem::take(&mut controls.mirror_put_advance_ms));
    }
    if account
        .v3_hooks
        .borrow_mut()
        .hit(crate::test_hooks_enabled(&account.env), point)
    {
        Err(Error::RustError(format!(
            "injected v3 crash after {point:?}"
        )))
    } else {
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum Command {
    ClockOffset {
        offset_ms: i64,
    },
    FreezeClock {
        now: u64,
    },
    ResolutionPause {
        armed: Option<bool>,
    },
    /// Pause after a HEAD of the deletion history, of every member or `only`
    /// one; a batch's id in `only` pauses after its intent is deleted instead.
    VerificationHeadPause {
        armed: Option<bool>,
        only: Option<engram_core::cloud::v3::Id>,
    },
    /// Arm or release the pause after a session or lease request's body
    /// await; `None` only reports whether a request has entered it.
    BodyPause {
        armed: Option<bool>,
    },
    MirrorPutAdvance {
        elapsed_ms: i64,
    },
    PublishBatch {
        data: super::publish::FixtureBatch,
    },
    /// Make the next restore request's transaction run `delay_ms` after the
    /// request started.
    TransactionDelay {
        delay_ms: i64,
    },
    CrashAfter {
        point: CrashPoint,
    },
    RunAlarm {
        task: AlarmTask,
    },
    RunSweepPhase {
        phase: SweepPhase,
    },
    ManualAlarms {
        paused: bool,
    },
    StoreConformance,
    CheckActiveBatchDirectory,
    SeedRequestCost {
        history: bool,
        device: engram_core::cloud::v3::Id,
        minimum: u64,
        successor: u64,
    },
    RequestCostFloorOwners {
        device: engram_core::cloud::v3::Id,
        entries: std::collections::BTreeSet<engram_core::cloud::v3::Id>,
    },
    RetentionFixture {
        data: serde_json::Value,
    },
    SweepFixture {
        data: serde_json::Value,
    },
    WipeFixture {
        data: serde_json::Value,
    },
    Reset,
}

pub(crate) async fn dispatch<B: SqlBackend + 'static>(
    req: &mut Request,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/test-v3") {
        return None;
    }
    if !crate::test_hooks_enabled(&account.env) {
        return Some(Response::error("not found", 404));
    }
    Some(
        async {
            let command = req.json::<Command>().await?;
            match command {
                Command::ClockOffset { offset_ms } => {
                    let mut controls = account.v3_hooks.borrow_mut();
                    controls.frozen_clock = None;
                    controls.offset_ms = offset_ms;
                }
                Command::FreezeClock { now } => {
                    account.v3_hooks.borrow_mut().frozen_clock = Some(now)
                }
                Command::ResolutionPause { armed } => {
                    return Response::from_json(&serde_json::json!({
                        "entered": account.test_resolution_pause.control(armed),
                    }));
                }
                Command::VerificationHeadPause { armed, only } => {
                    let mut controls = account.v3_hooks.borrow_mut();
                    if armed == Some(true) {
                        controls.verification_heads_started = 0;
                        controls.verification_heads_received = 0;
                        controls.verification_head_pause_only = only;
                    }
                    let entered = account.test_verification_head_pause.control(armed);
                    return Response::from_json(&serde_json::json!({
                        "entered": entered,
                        "started": controls.verification_heads_started,
                        "received": controls.verification_heads_received,
                    }));
                }
                Command::BodyPause { armed } => {
                    return Response::from_json(
                        &serde_json::json!({"entered":account.test_v3_body_pause_control(armed)}),
                    )
                }
                Command::MirrorPutAdvance { elapsed_ms } => {
                    account.v3_hooks.borrow_mut().mirror_put_advance_ms = elapsed_ms
                }
                Command::PublishBatch { data } => return super::publish::fixture_batch(rows, data),
                Command::TransactionDelay { delay_ms } => {
                    account.v3_hooks.borrow_mut().transaction_delay_ms = delay_ms
                }
                Command::CrashAfter { point } => account.v3_hooks.borrow_mut().crash = Some(point),
                Command::RunAlarm { task } => {
                    return account.run_v3_alarm(task, rows, rows.request_time()).await
                }
                Command::RunSweepPhase { phase } => {
                    return super::sweep::run_phase(phase, rows, account, rows.request_time()).await
                }
                Command::ManualAlarms { paused } => account.pause_test_alarms(paused).await?,
                Command::StoreConformance => return super::store::conformance_response(rows),
                Command::CheckActiveBatchDirectory => {
                    let active = super::store::SqlStore::existing(rows)
                        .check_active_directory()
                        .map_err(|e| worker::Error::RustError(e.code().into()))?;
                    return Response::from_json(&serde_json::json!({"active": active}));
                }
                Command::SeedRequestCost {
                    history,
                    device,
                    minimum,
                    successor,
                } => {
                    return super::store::cost_fixture::seed(
                        rows, history, device, minimum, successor,
                    );
                }
                Command::RequestCostFloorOwners { device, entries } => {
                    let owners = super::retention::generation_floor_owners(rows, device, &entries)
                        .map_err(|e| worker::Error::RustError(e.code().into()))?;
                    let floors: Vec<_> = owners
                        .into_iter()
                        .flat_map(|owner| {
                            let rank = owner.key.rank;
                            owner.floors.into_iter().map(move |entry| (entry, rank))
                        })
                        .collect();
                    return Response::from_json(&floors);
                }
                Command::RetentionFixture { data } => {
                    return super::retention::fixture(rows, account, &req.path(), data).await
                }
                Command::SweepFixture { data } => {
                    return super::sweep::fixture(rows, account, data).await
                }
                Command::WipeFixture { data } => {
                    return match super::wipe::fixture(rows, account, data).await {
                        Ok(response) => Ok(response),
                        Err(error) => Response::from_json(
                            &serde_json::json!({"fixture_error":error.to_string()}),
                        )
                        .map(|r| r.with_status(500)),
                    }
                }
                Command::Reset => *account.v3_hooks.borrow_mut() = Controls::default(),
            }
            Response::ok("configured")
        }
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_hooks_clock_offset_is_gated_and_saturating() {
        let mut controls = Controls {
            offset_ms: 250,
            crash: None,
            ..Default::default()
        };
        assert_eq!(controls.offset_clock(false, 1000), 1000);
        assert_eq!(controls.offset_clock(true, 1000), 1250);
        controls.offset_ms = -2000;
        assert_eq!(controls.offset_clock(true, 1000), 0);
        controls.offset_ms = 2000;
        assert_eq!(controls.offset_clock(true, u64::MAX - 1), u64::MAX);
    }

    #[test]
    fn v3_hooks_declare_every_trigger_and_gate_crashes() {
        for task in AlarmTask::ALL {
            let body = serde_json::json!({"operation":"run_alarm", "task":task});
            assert!(matches!(
                serde_json::from_value::<Command>(body).unwrap(),
                Command::RunAlarm { .. }
            ));
        }
        for phase in SweepPhase::ALL {
            let body = serde_json::json!({"operation":"run_sweep_phase", "phase":phase});
            assert!(matches!(
                serde_json::from_value::<Command>(body).unwrap(),
                Command::RunSweepPhase { .. }
            ));
        }
        for point in CrashPoint::ALL {
            let mut controls = Controls {
                offset_ms: 0,
                crash: Some(*point),
                ..Default::default()
            };
            assert!(!controls.hit(false, *point));
            assert!(controls.hit(true, *point));
            assert!(!controls.hit(true, *point));
        }
    }
}
