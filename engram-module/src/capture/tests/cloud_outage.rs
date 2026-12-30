//! Backups while the cloud gives no verdict. They aren't failures that somebody has
//! to deal with, so they may not stop the schedule.

use crate::https::test_proxy;
use crate::test_support::*;
use crate::*;
use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
use engram_worker_harness::WorkerHarness;

/// A computer with one module and one uploaded backup. Its requests to the cloud
/// go through a proxy that can fail them.
struct Fixture {
    _worker: WorkerHarness,
    proxy: RecordingProxy,
    home: PathBuf,
    state: Arc<EngramState>,
    params: serde_json::Value,
    runtime: tokio::runtime::Runtime,
    writes: std::cell::Cell<usize>,
}

impl Fixture {
    fn new(marker: u8) -> Option<Self> {
        let (worker, home, state, mut params) = fleet_worker_fixture([marker; 16])?;
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        params["workerUrl"] = json!(proxy.url());
        params.as_object_mut().unwrap().remove("accountJwt");
        write_fleet_module(&home, "mod-a", "mod-a/tree", 1);
        register_test_roots(&state, vec![]);
        let fixture = Self {
            _worker: worker,
            proxy,
            home,
            state: Arc::new(state),
            params,
            runtime: tokio::runtime::Runtime::new().unwrap(),
            writes: std::cell::Cell::new(0),
        };
        fixture.tick();
        assert_eq!(fixture.waiting(), 0, "{:?}", fixture.attempt());
        Some(fixture)
    }

    /// The module changes, so that each backup has something to upload.
    fn change(&self) {
        self.writes.set(self.writes.get() + 1);
        let data = vec![7; 10_000 + self.writes.get()];
        std::fs::write(self.home.join("mod-a/tree/data.bin"), data).unwrap();
    }

    /// A look of the scheduler at the usual time for the next backup.
    fn tick_with(&self, params: serde_json::Value) {
        self.change();
        self.runtime.block_on(capture_scheduler_tick(
            Arc::clone(&self.state),
            &due_capture_inputs(),
            |_| params,
        ));
    }

    fn tick(&self) {
        self.tick_with(self.params.clone());
    }

    /// Fail the requests with this method whose path has `part` in it.
    fn fail(&self, method: &'static str, part: &'static str, fault: ProxyFault) {
        self.proxy.set_fault(Some(Box::new(move |request| {
            (request.method == method && request.path.contains(part)).then_some(fault)
        })));
    }

    fn unplug(&self) {
        self.proxy
            .set_fault(Some(Box::new(|_| Some(ProxyFault::DropRequest))));
    }

    fn store(&self) -> &engram_store::EngramStore {
        self.state.store.as_ref().unwrap()
    }

    fn attempt(&self) -> engram_store::CaptureAttemptRow {
        self.store().capture_attempt().unwrap().unwrap()
    }

    fn streak(&self) -> u64 {
        self.attempt().consecutive_failures
    }

    fn waiting(&self) -> u64 {
        self.store().unpublished_count().unwrap()
    }

    /// What a look of the scheduler does before anything else.
    fn upload_waiting(&self) -> bool {
        self.runtime.block_on(drain_staged_backlog(
            Arc::clone(&self.state),
            self.params.clone(),
        ))
    }

    fn halted(&self) -> bool {
        capture_failure_gate_holds(&self.state, &capture_environment(&self.state, &self.params))
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn serial() -> (impl Drop, std::sync::MutexGuard<'static, ()>) {
    (
        kdf(),
        SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// The sign-in still works, but the check before the upload gets no answer.
#[test]
fn after_offline_runs_the_next_backup_comes_at_its_usual_time() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xb1) else { return };
    f.fail("GET", "/health", ProxyFault::DropRequest);
    let runs = CAPTURE_FAILURE_CEILING + 1;
    for run in 1..=runs {
        f.tick();
        let attempt = f.attempt();
        assert_eq!(f.waiting(), run, "each run gets its turn: {attempt:?}");
        assert_eq!(attempt.consecutive_failures, 0, "{attempt:?}");
        let code = attempt.outcome_code.as_deref().unwrap();
        assert_eq!(code, engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE);
        assert!(
            attempt
                .detail
                .unwrap()
                .contains("publish_cloud_health_failed"),
            "the step stays known"
        );
    }
    assert!(!f.halted());
    let (_, health, _) = f.state.health_report();
    assert!(!health.contains("capture failures"), "{health}");

    // The outage before it doesn't excuse a failure on this computer.
    let unreadable = json!({
        "descriptorPath": f.home.join("missing-catalog.json"),
        "sourceRoot": f.home,
        "captureOnly": true,
    });
    let environment = capture_environment_token(&f.state, &unreadable);
    let scheduler = engram_store::CaptureCaller::Scheduler;
    let failure = f
        .state
        .backup_run(&unreadable, scheduler, environment)
        .unwrap_err();
    assert_eq!(failure.0, "capture_failed");
    assert_eq!(f.streak(), 1);

    f.proxy.set_fault(None);
    f.tick();
    assert_eq!(f.waiting(), 0, "{:?}", f.attempt());
    assert_eq!(
        f.store().generation_stats().unwrap().last_published,
        Some(runs + 2)
    );
}

/// Only the scheduler knows that a sign-in got no answer. A request that says so
/// is a backup like any other, and its success clears the count of failures.
#[test]
fn a_request_cannot_pass_its_backup_off_as_one_that_waits_for_a_sign_in() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    write_fleet_module(&home, "mod-a", "mod-a/tree", 1);
    register_test_roots(&state, vec![]);
    let store = state.store.as_ref().unwrap();
    for _ in 0..2 {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                None,
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    state
        .backup_run_management(&json!({"captureOnly": true, "signInOutage": true}))
        .unwrap();
    let attempt = store.capture_attempt().unwrap().unwrap();
    assert_eq!(attempt.outcome_code, None);
    assert_eq!(attempt.consecutive_failures, 0);
    drop(state);
    let _ = std::fs::remove_dir_all(home);
}

/// What is staged counts as made, so later looks only upload it.
#[test]
fn a_backup_made_offline_is_uploaded_later_and_not_made_again() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xb2) else { return };
    f.unplug();
    f.tick();
    let made = f.store().generation(None).unwrap().unwrap();
    assert!(!made.published);
    let epoch = f
        .state
        .enrollment()
        .unwrap()
        .verified_key_epoch
        .unwrap_or(0);
    let last = f.store().latest_usable_full_capture_unix(epoch).unwrap() * 1000;
    let look = engram_core::scheduler::SchedulerInputs {
        now_ms: backup_app::now_ms(),
        last_full_capture_ms: last,
        last_any_capture_ms: last,
        ..due_capture_inputs()
    };
    let params = f.params.clone();
    assert!(prepare_scheduler_capture(&f.state, &look, |_| params).is_none());

    let runs = backup_acquisitions(&f.state);
    assert!(!f.upload_waiting());
    f.proxy.set_fault(None);
    assert!(f.upload_waiting());
    assert_eq!(backup_acquisitions(&f.state), runs);
    let newest = f.store().newest_published_generation().unwrap().unwrap();
    assert_eq!(newest.device_seq, made.device_seq);
}

/// The refusal comes from the backup itself or from its upload. Until the cloud
/// names a newest backup that this computer knows, another computer still uses its
/// entry, and the page has to offer an entry of its own.
#[test]
fn a_backup_that_did_not_see_the_newest_one_leaves_a_copied_computer_as_it_is() {
    use crate::enrollment::replace::FellOut;
    let _guards = serial();
    let Some(f) = Fixture::new(0xb8) else { return };
    let refused = || {
        f.store()
            .record_capture_attempt_with_cost(
                Some(engram_store::COPIED_COMPUTER_CODE),
                None,
                None,
                None,
                engram_store::CaptureCaller::Management,
            )
            .unwrap();
        f.state.refresh_health_cache();
    };
    for refuse in [&refused as &dyn Fn(), &|| stop_as_a_copy(&f.state)] {
        assert_eq!(f.state.fell_out(), None);
        refuse();
        assert_eq!(f.state.fell_out(), Some(FellOut::Copied));

        f.change();
        let mut kept_here = f.params.clone();
        kept_here["stageOnly"] = json!(true);
        let made = f.state.backup_run_management(&kept_here).unwrap();
        assert_eq!(made["published"], false, "{made}");
        assert_eq!(f.state.fell_out(), Some(FellOut::Copied), "asked nothing");

        f.unplug();
        f.tick();
        assert_eq!(f.state.fell_out(), Some(FellOut::Copied), "a backup");
        f.state.backup_publish(&f.params).unwrap_err();
        assert_eq!(f.state.fell_out(), Some(FellOut::Copied), "an upload");

        f.proxy.set_fault(None);
        f.tick();
        assert_eq!(f.waiting(), 0, "{:?}", f.attempt());
    }
    assert_eq!(f.state.fell_out(), None);
}

/// The requests of a backup, in their order.
const STEPS: [(&str, &str); 9] = [
    ("POST", "/auth"),
    ("GET", "/health"),
    ("GET", "/sync-challenge"),
    ("POST", "/sync"),
    ("GET", "/chain"),
    ("GET", "/roster"),
    ("GET", "/state"),
    ("POST", "/publish"),
    ("PUT", "/o/"),
];

#[test]
fn an_outage_at_any_step_leaves_the_count_as_it_was_and_a_refusal_adds_to_it() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xb3) else { return };
    // Each run takes seconds, so the steps take turns with the two kinds of outage.
    let outages = [ProxyFault::DropRequest, ProxyFault::Status(503)];
    for ((method, part), outage) in STEPS.into_iter().zip(outages.into_iter().cycle()) {
        for (fault, streak) in [(outage, 2), (ProxyFault::Status(400), 3)] {
            let refused_sign_in = part == "/auth" && fault == ProxyFault::Status(400);
            // Such a backup works and stays here, without an attempt to upload it.
            let streak = if refused_sign_in { 0 } else { streak };
            let environment = capture_environment_token(&f.state, &f.params);
            for _ in 0..2 {
                f.store()
                    .record_capture_attempt_with_cost(
                        Some("capture_failed"),
                        None,
                        None,
                        Some(environment),
                        engram_store::CaptureCaller::Scheduler,
                    )
                    .unwrap();
            }
            f.proxy.take_requests();
            f.fail(method, part, fault);
            f.tick();
            let step = format!("{method} {part} {fault:?}: {:?}", f.attempt());
            let requests = f.proxy.take_requests();
            assert!(
                requests.iter().any(|request| request.fault == Some(fault)),
                "{step}"
            );
            assert_eq!(f.streak(), streak, "{step}");
            assert_eq!(f.halted(), streak == 3, "{step}");

            f.proxy.set_fault(None);
            if f.waiting() > 0 {
                assert!(f.upload_waiting(), "{step}");
            } else {
                // The run ended before it made anything. A success clears the count.
                f.state.backup_run_management(&f.params).unwrap();
            }
            assert_eq!(f.streak(), 0, "{step}");
        }
    }
}

#[test]
fn refusals_halt_the_schedule_after_three_also_with_offline_runs_between_them() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xb4) else { return };
    for refusals in 1..=CAPTURE_FAILURE_CEILING {
        assert!(!f.halted());
        f.fail("POST", "/publish", ProxyFault::Status(400));
        f.tick();
        assert_eq!(f.streak(), refusals, "{:?}", f.attempt());
        if refusals == CAPTURE_FAILURE_CEILING {
            break;
        }
        // Without any network, so not even the sign-in works.
        f.unplug();
        f.tick();
        assert_eq!(f.streak(), refusals, "{:?}", f.attempt());
        // The sign-in works, and the upload doesn't.
        f.fail("GET", "/health", ProxyFault::DropRequest);
        f.tick();
        assert_eq!(f.streak(), refusals, "{:?}", f.attempt());
    }
    assert!(f.halted());
    f.proxy.set_fault(None);
    let waiting = f.waiting();
    f.tick();
    assert_eq!(f.waiting(), waiting, "a halted schedule makes no backup");
}

/// The real Worker judges the sign-in, so this also proves that its answer is still
/// understood.
#[test]
fn a_wrong_clock_is_named_and_the_waiting_backup_goes_on_once_it_is_right() {
    struct UsualClock;
    impl Drop for UsualClock {
        fn drop(&mut self) {
            cloud::TEST_CLOCK_OFFSET_MS.set(0);
        }
    }
    let _guards = serial();
    let Some(f) = Fixture::new(0xb7) else { return };
    let _usual_clock = UsualClock;
    f.unplug();
    f.tick();
    f.proxy.set_fault(None);
    assert_eq!(f.waiting(), 1);

    // Each upload signs in anew.
    const TEN_MINUTES: i64 = 10 * 60 * 1000;
    for offset in [-TEN_MINUTES, TEN_MINUTES] {
        cloud::TEST_CLOCK_OFFSET_MS.set(offset);
        let failure = f.state.backup_publish_inner(&f.params).unwrap_err();
        let (code, message) = https::name_local_fault(failure.clone());
        assert_eq!(code, "clock_wrong", "{failure:?}");
        assert_eq!(message, https::LocalFault::Clock.message());
        let (_, health, _) = f.state.health_report();
        let sentence = message.trim_end_matches('.');
        assert!(health.contains(sentence), "{health}");
        // It passes like an outage, so it may not stop the schedule.
        let run = capture::run::RunContext::new(engram_store::CaptureCaller::Scheduler);
        let counted = f.state.outcome_for_the_count(&run, &Err(failure));
        assert_eq!(
            counted.unwrap().0,
            engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE
        );
    }

    cloud::TEST_CLOCK_OFFSET_MS.set(0);
    assert!(f.upload_waiting());
    assert_eq!(f.waiting(), 0);
}

#[test]
fn after_a_proxy_refused_the_next_backup_comes_at_its_usual_time() {
    if engram_worker_harness::runtime_or_skip().is_some() {
        // The proxy would refuse what the child's own build still has to download.
        engram_worker_harness::prepare_worker_build().unwrap();
    }
    let server = test_proxy::server();
    let proxy = test_proxy::refusing_proxy("403 Forbidden");
    let url = proxy.proxy_url("http");
    // The child starts a local Worker, which needs the usual environment.
    let usual: Vec<_> = std::env::vars()
        .filter(|(name, _)| !name.to_ascii_lowercase().ends_with("_proxy"))
        .filter(|(name, _)| name != "SSL_CERT_FILE")
        .collect();
    let mut variables: Vec<_> = usual
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    variables.push(("HTTPS_PROXY", &url));
    test_proxy::run_child(
        "capture::tests::cloud_outage::backs_up_behind_a_refusing_proxy",
        server.address,
        &variables,
    );
    assert_eq!(server.requests(), [""; 0]);
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn backs_up_behind_a_refusing_proxy() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xb5) else { return };
    let mut away = f.params.clone();
    away["workerUrl"] = json!(test_proxy::server_url());
    let environment = capture_environment_token(&f.state, &away);
    for run in 1..=CAPTURE_FAILURE_CEILING {
        f.change();
        // As after a sign-in that still worked: the proxy refuses the upload.
        let (code, detail) = f
            .state
            .backup_run(&away, engram_store::CaptureCaller::Scheduler, environment)
            .unwrap_err();
        assert_eq!(code, "publish_cloud_health_failed", "{detail}");
        let fault = https::LocalFault::marked_in(&detail);
        assert_eq!(fault, Some(https::LocalFault::Refused), "{detail}");
        assert_eq!(f.waiting(), run);
        assert_eq!(f.streak(), 0);
    }
    // The proxy refuses the sign-in.
    f.tick_with(away);
    assert_eq!(f.waiting(), CAPTURE_FAILURE_CEILING + 1);
    assert_eq!(
        f.attempt().outcome_code.as_deref(),
        Some(engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE)
    );

    f.tick();
    assert_eq!(f.waiting(), 0, "{:?}", f.attempt());
}
