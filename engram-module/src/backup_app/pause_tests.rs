//! What stops a running upload: a pause, or a metered network if the schedule
//! started it. Against the real Worker.

use super::scheduling_tests::approve_action;
use super::{pause, UPLOAD_PAUSED_SENTENCE};
use crate::{test_support::*, *};
use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault, RecordingProxy};
use engram_worker_harness::WorkerHarness;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

const GOES_ON: &str = "The backup that was uploading goes on after that.";

fn puts(requests: &[ProxiedRequest]) -> BTreeMap<String, usize> {
    let mut puts = BTreeMap::new();
    for request in requests {
        if request.method == "PUT" && request.path.starts_with("/o/") {
            *puts.entry(request.path.clone()).or_default() += 1;
        }
    }
    puts
}

struct Fixture {
    _worker: WorkerHarness,
    path: PathBuf,
    state: Arc<EngramState>,
    proxy: RecordingProxy,
    params: Value,
    /// Every upload after the first ones gets no reply until this is opened,
    /// as on a line too slow for them.
    line: Arc<(Mutex<bool>, Condvar)>,
}

const FIRST_UPLOADS: usize = 5;

impl Fixture {
    fn new(marker: u8) -> Self {
        let (worker, path, mut state, mut params) =
            upload_retry_fixture([marker; 16]).expect("a real Worker is required");
        let mut large = Vec::new();
        for block in 0..750_000u32 {
            large.extend_from_slice(blake3::hash(&block.to_le_bytes()).as_bytes());
        }
        std::fs::write(path.join("upload-source/tree/large.bin"), large).unwrap();
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let line = Arc::new((Mutex::new(false), Condvar::new()));
        let mut seen = 0;
        let slow = Arc::clone(&line);
        proxy.hold_responses(Box::new(move |request| {
            if request.method != "PUT" || !request.path.starts_with("/o/") {
                return None;
            }
            seen += 1;
            let slow = Arc::clone(&slow);
            (seen > FIRST_UPLOADS).then(|| {
                Box::new(move || {
                    let (open, changed) = &*slow;
                    let _open = changed
                        .wait_timeout_while(
                            open.lock().unwrap(),
                            Duration::from_secs(120),
                            |open| !*open,
                        )
                        .unwrap();
                }) as Box<dyn FnOnce() + Send>
            })
        }));
        params["workerUrl"] = json!(proxy.url());
        state.settings.test_cloud_url(&proxy.url());
        state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
        Self {
            _worker: worker,
            path,
            state: Arc::new(state),
            proxy,
            params,
            line,
        }
    }

    fn open_line(&self) {
        *self.line.0.lock().unwrap() = true;
        self.line.1.notify_all();
    }

    fn overview(&self) -> Value {
        self.state.overview(&json!({}), None, None).unwrap().1.value
    }

    fn press(&self, runtime: &tokio::runtime::Runtime, method: &str, params: Value) -> Value {
        runtime.block_on(async {
            let (tx, mut rx) = mpsc::channel(8);
            approve_action(&self.state, &tx, &mut rx, method, 7, params).await
        })
    }

    /// Runs the scheduler from now on, as the daemon does.
    fn scheduler(&self, runtime: &tokio::runtime::Runtime) -> tokio::task::JoinHandle<()> {
        runtime.spawn(capture::scheduler::scheduler_loop_with_params(
            Arc::clone(&self.state),
            self.params.clone(),
        ))
    }

    fn published(&self) -> Option<u64> {
        let store = self.state.store.as_ref().unwrap();
        let newest = store.newest_published_generation().unwrap();
        newest.map(|row| row.device_seq)
    }

    /// The upload goes on long before the scheduler's next five-minute look.
    fn wait_for_publication(&self) {
        let waited = Instant::now();
        while self.published().is_none() {
            assert!(
                waited.elapsed() < Duration::from_secs(60),
                "the upload didn't go on when the pause ended"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn pausing_stops_an_upload_on_a_slow_line_and_resuming_continues_it_at_once() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let f = Fixture::new(0x7a);
    let runtime = runtime();
    let backup = {
        let (state, params) = (Arc::clone(&f.state), f.params.clone());
        std::thread::spawn(move || state.backup_run_management(&params))
    };
    // The first uploads are confirmed, and the slow ones are on their way.
    let mut requests = Vec::new();
    while puts(&requests).len() <= FIRST_UPLOADS
        || f.overview()["progress"]["objectsUploaded"] != FIRST_UPLOADS
    {
        assert!(!backup.is_finished(), "the backup ended before the pause");
        requests.extend(f.proxy.take_requests());
        std::thread::sleep(Duration::from_millis(10));
    }

    let paused_at = Instant::now();
    f.press(&runtime, pause::PAUSE, json!({"requestKey":"pause"}));
    let now = f.overview();
    assert_eq!(now["state"], "paused", "{now}");
    assert_eq!(now["code"], "paused");
    assert_eq!(now["progress"]["phase"], "uploading");
    assert_eq!(
        now["sentence"],
        format!("Backups are paused until you resume them. {GOES_ON}")
    );

    let reply = backup.join().unwrap().unwrap();
    assert!(
        paused_at.elapsed() < Duration::from_secs(20),
        "the replies still don't arrive, so the requests must have been cut off"
    );
    assert_eq!(reply["published"], false);
    assert_eq!(reply["uploadSteppedAside"], true);
    assert_eq!(reply["detail"], UPLOAD_PAUSED_SENTENCE);
    let history = f.state.backup_history(&json!({"limit": 1})).unwrap();
    assert_eq!(history["items"][0]["code"], "upload_stepped_aside");
    assert_eq!(history["items"][0]["reason"], UPLOAD_PAUSED_SENTENCE);
    let stopped = f.overview();
    assert_eq!(stopped["state"], "paused", "{stopped}");
    assert!(stopped.get("progress").is_none());
    assert_eq!(stopped["sentence"], now["sentence"]);

    requests.extend(f.proxy.take_requests());
    let before = puts(&requests);
    assert!(before.values().all(|&times| times == 1), "{before:?}");
    let on_their_way = before.len() - FIRST_UPLOADS;
    f.open_line();

    // The scheduler neither uploads nor loses the cloud's place, however long
    // the pause is.
    let store = f.state.store.as_ref().unwrap();
    let place = || {
        let waiting = store.waiting_publication_reservations().unwrap();
        assert_eq!(waiting.len(), 1);
        waiting[0].reservation.expires_at
    };
    let first_end = place();
    // Seven hours later the scheduler asks for more time, pause or not.
    let later = backup_app::now_ms() + 7 * 3_600_000;
    f.proxy.set_fault(Some(Box::new(move |request| {
        request
            .path
            .ends_with("/publish")
            .then_some(ProxyFault::ForwardAt(later))
    })));
    cloud::TEST_RESERVATION_CLOCK.set(Some(Arc::new(AtomicU64::new(later))));
    f.state.extend_waiting_reservations(&f.params);
    cloud::TEST_RESERVATION_CLOCK.set(None);
    f.proxy.set_fault(None);
    assert!(place() > first_end, "the place is held for the long pause");
    f.proxy.take_requests();
    assert!(!runtime.block_on(publication::drain_staged_backlog(
        Arc::clone(&f.state),
        f.params.clone()
    )));
    assert!(puts(&f.proxy.take_requests()).is_empty());

    let scheduler = f.scheduler(&runtime);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(f.published(), None);
    f.press(&runtime, pause::RESUME, json!({"requestKey":"resume"}));
    f.wait_for_publication();
    scheduler.abort();

    let mut all = before;
    for (path, times) in puts(&f.proxy.take_requests()) {
        *all.entry(path).or_default() += times;
    }
    assert!(all.values().all(|&times| times <= 2), "{all:?}");
    let twice = all.values().filter(|&&times| times == 2).count();
    assert!(
        twice <= on_their_way,
        "only what was on its way goes twice, not a confirmed object: {all:?}"
    );
    drop(runtime);
    let path = f.path.clone();
    drop(f);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_backup_paused_while_it_reads_uploads_when_the_time_is_over() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let f = Fixture::new(0x7b);
    f.open_line();
    let runtime = runtime();
    let (reading, read) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let backup = {
        let (state, params) = (Arc::clone(&f.state), f.params.clone());
        std::thread::spawn(move || {
            let mut once = Some((reading, released));
            capture::run::capture_pass_test_hook::set(move |_, _, _| {
                if let Some((reading, released)) = once.take() {
                    reading.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(60)).unwrap();
                }
            });
            let reply = state.backup_run_management(&params);
            capture::run::capture_pass_test_hook::clear();
            reply
        })
    };
    read.recv_timeout(Duration::from_secs(60)).unwrap();
    let until = backup_app::now_ms() + 20_000;
    f.press(
        &runtime,
        pause::PAUSE,
        json!({"requestKey":"pause","until":until}),
    );
    let now = f.overview();
    assert_eq!(now["state"], "paused", "{now}");
    assert_eq!(now["progress"]["phase"], "reading");
    let sentence = now["sentence"].as_str().unwrap();
    assert!(
        sentence.ends_with("The newest backup is uploaded after that."),
        "{sentence}"
    );
    release.send(()).unwrap();

    let reply = backup.join().unwrap().unwrap();
    assert!(
        backup_app::now_ms() < until,
        "the capture outlasted the pause"
    );
    assert!(reply["generation"].is_u64(), "it finished reading: {reply}");
    assert_eq!(reply["uploadSteppedAside"], true);
    assert!(puts(&f.proxy.take_requests()).is_empty());
    assert_eq!(f.published(), None);

    let scheduler = f.scheduler(&runtime);
    f.wait_for_publication();
    assert!(backup_app::now_ms() >= until);
    scheduler.abort();
    drop(runtime);
    let path = f.path.clone();
    drop(f);
    std::fs::remove_dir_all(path).unwrap();
}

/// The schedule uploads, and the computer changes to a phone's hotspot. The
/// upload goes on from where it was after the computer has changed back.
#[test]
fn a_scheduled_upload_stops_on_a_metered_network_and_goes_on_after_it() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let f = Fixture::new(0x7c);
    let metered = Arc::new(AtomicBool::new(false));
    let answer = Arc::clone(&metered);
    *f.state.signals.test_network.lock().unwrap() = Some(Box::new(move || {
        if answer.load(Ordering::SeqCst) {
            signals::Network::Metered
        } else {
            signals::Network::Unmetered
        }
    }));
    let changes_network = |to| {
        metered.store(to, Ordering::SeqCst);
        // The last look was more than a minute ago.
        f.state.signals.last.lock().unwrap().take();
    };
    let mut local = f.params.clone();
    local["captureOnly"] = json!(true);
    f.state.backup_run_management(&local).unwrap();
    let runtime = runtime();
    let upload = runtime.spawn(publication::drain_staged_backlog(
        Arc::clone(&f.state),
        f.params.clone(),
    ));
    let mut requests = Vec::new();
    while puts(&requests).len() <= FIRST_UPLOADS
        || f.overview()["progress"]["objectsUploaded"] != FIRST_UPLOADS
    {
        assert!(!upload.is_finished(), "the upload ended before the change");
        requests.extend(f.proxy.take_requests());
        std::thread::sleep(Duration::from_millis(10));
    }
    let changed_at = Instant::now();
    changes_network(true);
    assert!(!runtime.block_on(upload).unwrap());
    assert!(
        changed_at.elapsed() < Duration::from_secs(20),
        "the replies still don't arrive, so the requests must have been cut off"
    );
    let history = f.state.backup_history(&json!({"limit": 1})).unwrap();
    assert_eq!(history["items"][0]["outcome"], "staged");
    assert_eq!(history["items"][0]["code"], "upload_stepped_aside");
    assert_eq!(history["items"][0]["reason"], super::METERED_SENTENCE);
    let waits = f.overview();
    assert_eq!(waits["code"], "network_metered", "{waits}");
    assert_eq!(waits["sentence"], super::METERED_SENTENCE);
    requests.extend(f.proxy.take_requests());
    let before = puts(&requests);
    let on_their_way = before.len() - FIRST_UPLOADS;
    f.open_line();

    let scheduler = f.scheduler(&runtime);
    std::thread::sleep(HELD_LOOK_EVERY * 2);
    assert_eq!(f.published(), None);
    assert!(f.proxy.take_requests().is_empty(), "nothing asks the cloud");
    changes_network(false);
    f.wait_for_publication();
    scheduler.abort();
    let mut all = before;
    for (path, times) in puts(&f.proxy.take_requests()) {
        *all.entry(path).or_default() += times;
    }
    let twice = all.values().filter(|&&times| times == 2).count();
    assert!(
        twice <= on_their_way && all.values().all(|&times| times <= 2),
        "only what was on its way goes twice, not a confirmed object: {all:?}"
    );
    drop(runtime);
    let path = f.path.clone();
    drop(f);
    std::fs::remove_dir_all(path).unwrap();
}
