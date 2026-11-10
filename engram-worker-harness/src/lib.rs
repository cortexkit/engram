//! Real-worker end-to-end harness for `engram-worker`.
//!
//! Run it with:
//!
//! ```text
//! npm ci --prefix engram-worker
//! cargo test -p engram-worker --test real_worker_e2e -- --nocapture --test-threads=1
//! ```
//!
//! The test binary also runs as part of `cargo test -p engram-worker`. If the
//! pinned `engram-worker/node_modules/.bin/wrangler` executable is absent or is
//! not version 4.151.3, every named test is reported as ignored with a `SKIPPED`
//! reason that names the missing prerequisite. Once Wrangler is present, a
//! startup or Worker-build failure is a test failure; there is no simulated
//! fallback. The pinned Wrangler resolves configuration and manages local R2;
//! one direct Miniflare runtime serves requests without Wrangler's HTTP proxy.
//! Set ENGRAM_RUNTIME_PROXY=1 only for transport comparisons with wrangler dev.
//! All listeners bind to `127.0.0.1`, and every R2 management command includes
//! `--local`, so the harness cannot address a deployed Worker or remote bucket.
//!
//! When a test fails, or the local runtime dies under it, the harness keeps
//! Wrangler's and workerd's own logs in
//! `target/real-worker-failures/<test>-<time>/` and prints that path; nothing
//! deletes those directories automatically. See `evidence`.

mod evidence;
mod processes;
pub mod proxy;

use ed25519_dalek::{Signer, SigningKey};
use engram_core::control::{record_from_bytes, RecordBody};
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::HeaderMap;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::Value;
use std::fs::{self, OpenOptions};

/// A stored roster key binding: (device public key, roster pseudonym).
pub type RosterKeyBinding = ([u8; 32], [u8; 16]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseRowCounters {
    pub rows_read: u64,
    pub rows_written: u64,
    pub peak_rows_materialised: u64,
    pub residual_live_rows: u64,
    pub instance_nonce: String,
}
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

thread_local! {
    static SCENARIO: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static RUNTIME_ACCESS: std::cell::Cell<Option<(usize, RuntimeAccess)>> = const { std::cell::Cell::new(None) };
}

/// Associates locks acquired by a scenario with its name, including during unwinding.
pub fn in_scenario<T>(name: &'static str, run: impl FnOnce() -> T) -> T {
    struct Reset(Option<&'static str>);
    impl Drop for Reset {
        fn drop(&mut self) {
            SCENARIO.set(self.0);
        }
    }
    let previous = SCENARIO.replace(Some(name));
    let _reset = Reset(previous);
    run()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeAccess {
    Shared,
    Exclusive,
}

/// Join a fixture thread without allowing teardown to hang the entire suite.
/// The deadline is a hang stop, never an assertion about execution speed.
pub fn join_test_thread<T>(thread: JoinHandle<T>) -> std::thread::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !thread.is_finished() {
        assert!(Instant::now() < deadline, "fixture thread never completed");
        std::thread::sleep(Duration::from_millis(5));
    }
    thread.join()
}

/// Keeps a scenario's requests on one live runtime while allowing readers to overlap.
#[derive(Default)]
pub struct RuntimeGate {
    lock: RwLock<()>,
    last_restart_owner: Mutex<Option<&'static str>>,
}

impl RuntimeGate {
    pub fn run<T>(&self, access: RuntimeAccess, run: impl FnOnce() -> T) -> T {
        // ScenarioMutex rejects access to a fixture poisoned by a panic. Recovering
        // this scheduling lock does not make that poisoned fixture usable again.
        let _read;
        let _write;
        match access {
            RuntimeAccess::Shared => _read = self.lock.read().unwrap_or_else(|p| p.into_inner()),
            RuntimeAccess::Exclusive => {
                _write = self.lock.write().unwrap_or_else(|p| p.into_inner())
            }
        }
        struct Reset(Option<(usize, RuntimeAccess)>);
        impl Drop for Reset {
            fn drop(&mut self) {
                RUNTIME_ACCESS.set(self.0);
            }
        }
        let _reset = Reset(RUNTIME_ACCESS.replace(Some((self as *const Self as usize, access))));
        run()
    }

    fn require_exclusive(&self, operation: &str) {
        if let Some((_, access)) = RUNTIME_ACCESS
            .get()
            .filter(|(gate, _)| *gate == self as *const Self as usize)
        {
            assert!(
                access == RuntimeAccess::Exclusive,
                "scenario {} requires exclusive runtime access to {operation}",
                SCENARIO.get().unwrap_or("unknown scenario")
            );
        }
        // Startup and separate, scenario-owned runtimes do not share the suite gate.
    }

    fn restart_owner(&self) -> &'static str {
        self.last_restart_owner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unwrap_or("initial harness startup (no scenario restart)")
    }
}

/// A poisoned live fixture cannot safely be reused after a scenario panics.
pub struct ScenarioMutex<T> {
    inner: Mutex<T>,
    poisoned_by: Mutex<Option<&'static str>>,
}

impl<T> ScenarioMutex<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: Mutex::new(value),
            poisoned_by: Mutex::new(None),
        }
    }

    pub fn lock(&self) -> Result<ScenarioGuard<'_, T>, String> {
        let guard = self.inner.lock().map_err(|_| {
            let cause = self.poisoned_by.lock().unwrap_or_else(|p| p.into_inner());
            format!(
                "harness unusable: poisoned by a panic in {}",
                cause.unwrap_or("unknown scenario")
            )
        })?;
        Ok(ScenarioGuard {
            guard,
            poisoned_by: &self.poisoned_by,
        })
    }
}

pub struct ScenarioGuard<'a, T> {
    guard: MutexGuard<'a, T>,
    poisoned_by: &'a Mutex<Option<&'static str>>,
}

impl<T> std::ops::Deref for ScenarioGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> std::ops::DerefMut for ScenarioGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for ScenarioGuard<'_, T> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let mut cause = self.poisoned_by.lock().unwrap_or_else(|p| p.into_inner());
            if cause.is_none() {
                *cause = Some(SCENARIO.get().unwrap_or("unknown scenario"));
            }
        }
    }
}

/// Must match `engram-worker/package.json`. Wrangler 4.130.0 is the floor:
/// before it, `wrangler dev` exited whenever its proxy's forwarded request to
/// the Worker runtime failed. That proxy reuses keep-alive connections to the
/// runtime, and both sides drop an idle connection after 5 seconds, so a
/// request forwarded on a connection idle for about 5 seconds can meet the
/// runtime's close and fail with "Network connection lost" (workers-sdk issues
/// 4562 and 14641). Under 4.120 that killed the runtime in the middle of a
/// test; since 4.130 the proxy retries a GET or HEAD that hit this, and any
/// other failed request is answered with a 500 while the dev server keeps
/// running (workers-sdk pull requests 15207 and 15252).
/// `engram-worker/tests/proxy-idle-race.sh` reproduces it against any Wrangler.
const WRANGLER_VERSION: &str = "4.151.3";
const JWT_KID: &str = "engram-real-worker-e2e";
const JWT_SEED: [u8; 32] = [0xA5; 32];
const WORKER_TOKEN_SEED: [u8; 32] = [0xC7; 32];
const RECEIPT_KEY: [u8; 32] = [0xD9; 32];
const STARTUP_TIMEOUT: Duration = Duration::from_secs(240);

/// Serialises port allocation through Wrangler's bind within this process.
/// `available_port` binds port 0 and releases it, so two harnesses starting on
/// parallel test threads can be handed the same ephemeral port before either
/// Wrangler binds it (seen in CI as `::bind ... Address already in use`).
/// Holding this lock from allocation until the worker answers /health removes
/// that window; the residual cross-process race is retried below.
static START_LOCK: Mutex<()> = Mutex::new(());
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// How many fresh port allocations `start` tries when Wrangler dies at bind
/// with EADDRINUSE. Other failures are never retried.
const PORT_COLLISION_RETRIES: usize = 3;

/// Name of the ownership record every harness writes beside its state so a
/// later run can tell a live harness from the residue of a test process that
/// died without running `Drop` (a killed session, a timed-out worker). Wrangler
/// and workerd survive their parent on macOS, so without this record a cut
/// test run leaves a runtime at full CPU until someone notices.
const OWNER_RECORD: &str = "owner.json";
#[cfg(unix)]
const HARNESS_DIR_PREFIX: &str = "engram-real-worker-e2e-";

/// The Worker is compiled once per test process, not by `wrangler dev`.
///
/// `engram-worker/wrangler.toml` has a `[build]` command (`cargo metadata`,
/// `cargo install worker-build`, `worker-build --release`) that Wrangler runs
/// on every start, including the restarts a test performs to cold-start a
/// Durable Object. Parallel tests then queue on cargo's target-directory lock,
/// and under host load a start could exceed `STARTUP_TIMEOUT` before the test
/// body ran. Instead, the first harness start in a process runs the same build
/// steps once, copies the output into a directory private to this process,
/// and starts Wrangler from a config derived from the real one with `[build]`
/// removed. Each build first clears `engram-worker/build/`, so a later
/// `cargo test` never serves output left by an earlier run of older source.
///
/// The one deliberate difference from the deploy build is the Worker's
/// `test-hooks` feature: the tests drive the Worker through its test controls,
/// which a deploy build compiles out.
static WORKER_BUILD: OnceLock<Result<WorkerBuild, String>> = OnceLock::new();
/// Number of times this process has run the Worker build. The harness refuses
/// to start a Worker if it is anything but 1, and prints it in every Wrangler
/// log header, so a restart that rebuilt would be visible.
static WORKER_BUILD_INVOCATIONS: AtomicUsize = AtomicUsize::new(0);
/// Prefix of the per-process directory holding a copy of the built Worker and
/// the derived Wrangler config. The owning process id follows the prefix, so a
/// later run can remove the directories of processes that have exited.
const WORKER_SNAPSHOT_PREFIX: &str = "engram-worker-snapshot-";

/// This process's copy of the built Worker and the config that serves it.
struct WorkerBuild {
    /// Derived `wrangler.toml` with no `[build]` section and absolute paths.
    config: PathBuf,
    /// Directory holding `config` and the copied build output; Wrangler runs
    /// with it as the working directory.
    dir: PathBuf,
}

struct OwnerRecord {
    owner_pid: u32,
    worker_pgid: i32,
    identity: String,
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    // kill(pid, 0) probes existence without signalling. ESRCH is the only
    // "dead" answer; EPERM means alive but not ours, which we treat as alive
    // so a reused pid can never be mistaken for our dead owner.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Kill the runtimes of harness directories whose owning test process is gone,
/// then remove the directories. Only process groups our own owner records
/// name are ever signalled; nothing is matched by name.
#[cfg(unix)]
pub fn reap_orphaned_harnesses() -> usize {
    reap_orphaned_harnesses_in(&std::env::temp_dir())
}

#[cfg(unix)]
fn reap_orphaned_harnesses_in(directory: &Path) -> usize {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = fs::read_dir(directory) else {
        return 0;
    };
    let mut reaped = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let is_harness_dir = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(HARNESS_DIR_PREFIX));
        if !is_harness_dir {
            continue;
        }
        let private_owned_directory = fs::symlink_metadata(&path).is_ok_and(|metadata| {
            metadata.is_dir()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o777 == 0o700
        });
        if !private_owned_directory {
            continue;
        }
        let Ok(bytes) = fs::read(path.join(OWNER_RECORD)) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let Some(owner_pid) = value
            .get("owner_pid")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
        else {
            continue;
        };
        let Some(worker_pgid) = value
            .get("worker_pgid")
            .and_then(serde_json::Value::as_i64)
            .and_then(|value| i32::try_from(value).ok())
        else {
            continue;
        };
        let record = OwnerRecord {
            owner_pid,
            worker_pgid,
            identity: value
                .get("identity")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .into(),
        };
        if process_alive(record.owner_pid) {
            continue;
        }
        // Old records and reused PIDs cannot prove that this is our runtime.
        // Leave them alone rather than signal an unrelated process group.
        if !processes::owned_group(record.worker_pgid, &record.identity, &path) {
            continue;
        }
        processes::signal_group(record.worker_pgid, libc::SIGTERM);
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && processes::group_alive(record.worker_pgid) {
            thread::sleep(Duration::from_millis(100));
        }
        if processes::group_alive(record.worker_pgid) {
            processes::signal_group(record.worker_pgid, libc::SIGKILL);
        }
        eprintln!(
            "real_worker harness: reaped orphaned runtime pgid {} (owner pid {} is dead) at {}",
            record.worker_pgid,
            record.owner_pid,
            path.display()
        );
        let _ = fs::remove_dir_all(&path);
        reaped += 1;
    }
    reaped
}

#[cfg(not(unix))]
pub fn reap_orphaned_harnesses() -> usize {
    0
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub method: String,
    pub path: String,
    pub elapsed: Duration,
}

#[derive(Default)]
struct FailureContext {
    panic: Option<String>,
    rpc: Option<String>,
    failing_rpc: Option<String>,
}

thread_local! {
    static FAILURE_CONTEXT: std::cell::RefCell<FailureContext> = std::cell::RefCell::default();
}

fn install_failure_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            FAILURE_CONTEXT.with(|context| context.borrow_mut().panic = Some(info.to_string()));
            previous(info);
        }));
    });
}

/// Record complete RPC replies before asserting on their frame or JSON.
/// `failed` identifies an Error frame; later successes do not erase that reply.
/// Replies and panic messages are associated with the calling test thread.
/// The integration tests drive RPCs in their root future, not spawned tasks.
pub fn record_rpc_reply(method: &str, reply: &[u8], failed: bool) {
    FAILURE_CONTEXT.with(|context| {
        let mut context = context.borrow_mut();
        let reply = format!("{method}: {}", String::from_utf8_lossy(reply));
        if failed {
            context.failing_rpc = Some(reply.clone());
        }
        context.rpc = Some(reply);
    });
}

fn failure_reason() -> String {
    FAILURE_CONTEXT.with(|context| {
        let context = context.borrow();
        format!(
            "{}\nlast RPC reply: {}\nlast failing RPC reply: {}",
            context.panic.as_deref().unwrap_or("test failure"),
            context.rpc.as_deref().unwrap_or("<none>"),
            context.failing_rpc.as_deref().unwrap_or("<none>")
        )
    })
}

/// Redact credentials before bounding diagnostic output, so truncation cannot
/// leave the prefix of a secret visible.
fn diagnostic_body(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let mut output = String::new();
    let mut bearer = false;
    for part in
        text.split_inclusive(|c: char| !(c.is_ascii_alphanumeric() || "-_.~+/=".contains(c)))
    {
        let token =
            part.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || "-_.~+/=".contains(c)));
        let suffix = &part[token.len()..];
        let jwt = token.split('.').count() == 3
            && token.split('.').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            });
        if (bearer && !token.is_empty()) || jwt {
            output.push_str("[REDACTED]");
            bearer = false;
        } else {
            output.push_str(token);
            if token.eq_ignore_ascii_case("bearer") {
                bearer = true;
            }
        }
        output.push_str(suffix);
    }
    if output.len() > 4096 {
        let mut end = 4096;
        while !output.is_char_boundary(end) {
            end -= 1;
        }
        output.truncate(end);
        output.push_str("… [truncated]");
    }
    output
}

pub fn assert_response(response: &HttpResponse, expected: u16, label: &str) -> Result<(), String> {
    if response.status == expected {
        return Ok(());
    }
    Err(format!(
        "{label}: {} {}: expected HTTP {expected}, got {} after {:?}; body: {}",
        response.method,
        response.path,
        response.status,
        response.elapsed,
        diagnostic_body(&response.body)
    ))
}

impl HttpResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body)
            .map_err(|error| format!("response is not JSON (status {}): {error}", self.status))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    pub fn row_counters(&self) -> Option<ResponseRowCounters> {
        let read = self.header("x-engram-rows-read")?.parse::<u64>().ok()?;
        let written = self.header("x-engram-rows-written")?.parse::<u64>().ok()?;
        let peak = self
            .header("x-engram-peak-rows-materialised")?
            .parse::<u64>()
            .ok()?;
        let residual = self
            .header("x-engram-residual-live-rows")?
            .parse::<u64>()
            .ok()?;
        let nonce = self.header("x-engram-instance-nonce")?.to_string();
        Some(ResponseRowCounters {
            rows_read: read,
            rows_written: written,
            peak_rows_materialised: peak,
            residual_live_rows: residual,
            instance_nonce: nonce,
        })
    }
}

pub struct R2Fixture {
    pub key: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct HeadCasPersistence {
    pub head_object: Option<[u8; 16]>,
    pub reservation_state: Option<i64>,
    pub reservation_pin_rows: i64,
    pub reservation_upload_rows: i64,
    pub pin_counts: Vec<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ObjectReservePersistence {
    pub reservation_state: i64,
    pub reserved_bytes: u64,
    pub reservation_pin_rows: i64,
    pub reservation_upload_rows: i64,
    pub used_bytes: u64,
    pub pin_counts: Vec<i64>,
    pub object_states: Vec<i64>,
    pub pending_delete_rows: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RestorePinPersistence {
    pub pin_counts: Vec<i64>,
    pub pin_rows: i64,
    pub registry_states: Vec<i64>,
    pub registry_generation: u64,
    pub pin_generation: u64,
    pub gc_generation: u64,
}

pub enum RuntimeAvailability {
    Available(PathBuf),
    Missing(String),
}

fn worker_manifest_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worker harness crate has a workspace parent")
        .join("engram-worker")
}

/// Whether a missing local Worker runtime may be skipped for this run.
///
/// Real-Worker tests require the runtime unless a caller explicitly sets the
/// opt-out, so a green test run cannot hide an unexecuted integration test.
pub fn worker_runtime_required() -> bool {
    !std::env::var("ENGRAM_ALLOW_WORKER_RUNTIME_SKIP").is_ok_and(|value| value == "1")
}

/// The local Worker runtime for a test that can skip when it is absent.
///
/// Returns `None` only when the runtime is missing and the caller explicitly
/// opted out. Otherwise, a missing runtime panics with the installation command
/// and the opt-out needed on machines that cannot run npm.
pub fn runtime_or_skip() -> Option<PathBuf> {
    match runtime_availability() {
        RuntimeAvailability::Available(wrangler) => Some(wrangler),
        RuntimeAvailability::Missing(reason) => {
            if worker_runtime_required() {
                panic!(
                    "real Worker runtime is required; {reason}. Install it with `npm ci --prefix engram-worker --ignore-scripts`, or set `ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1` to explicitly allow these tests to skip."
                );
            }
            eprintln!("SKIP real-Worker test: {reason}");
            None
        }
    }
}

pub fn runtime_availability() -> RuntimeAvailability {
    let manifest_dir = worker_manifest_dir();
    let binary = if cfg!(windows) {
        manifest_dir.join("node_modules/.bin/wrangler.cmd")
    } else {
        manifest_dir.join("node_modules/.bin/wrangler")
    };
    if !binary.is_file() {
        return RuntimeAvailability::Missing(format!(
            "{} is missing; run `npm ci --prefix engram-worker --ignore-scripts`",
            binary.display()
        ));
    }
    let output = match Command::new(&binary).arg("--version").output() {
        Ok(output) => output,
        Err(error) => {
            return RuntimeAvailability::Missing(format!(
                "cannot execute {}: {error}; run `npm ci --prefix engram-worker --ignore-scripts`",
                binary.display()
            ));
        }
    };
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() || version != WRANGLER_VERSION {
        return RuntimeAvailability::Missing(format!(
            "Wrangler {WRANGLER_VERSION} is required, but {} reported `{version}`; run `npm ci --prefix engram-worker --ignore-scripts`",
            binary.display()
        ));
    }
    RuntimeAvailability::Available(binary)
}

/// How many times this process has run the Worker build: 0 before the first
/// harness start, 1 after it, however many restarts follow.
pub fn worker_build_invocations() -> usize {
    WORKER_BUILD_INVOCATIONS.load(Ordering::SeqCst)
}

/// The process-wide Worker build, run on first use. A failed build is kept, so
/// every later start in the process reports the same build output rather than
/// retrying or starting a Worker from older output.
fn worker_build() -> Result<&'static WorkerBuild, String> {
    WORKER_BUILD
        .get_or_init(build_worker_once)
        .as_ref()
        .map_err(|error| format!("Worker build failed, so no Worker was started:\n{error}"))
}

fn build_worker_once() -> Result<WorkerBuild, String> {
    let invocation = WORKER_BUILD_INVOCATIONS.fetch_add(1, Ordering::SeqCst) + 1;
    let started = Instant::now();
    eprintln!(
        "real_worker harness: Worker build #{invocation} in process {}",
        std::process::id()
    );
    #[cfg(unix)]
    reap_orphaned_worker_snapshots();
    let manifest_dir = worker_manifest_dir();
    let config_path = manifest_dir.join("wrangler.toml");
    let config_text = fs::read_to_string(&config_path)
        .map_err(|error| format!("read {}: {error}", config_path.display()))?;
    // The usage-ingest stand-in is passed to Wrangler as written. It must stay
    // build-free, or Wrangler would compile on every start again.
    let stub_path = manifest_dir.join("tests/usage-ingest-stub/wrangler.toml");
    let stub_text = fs::read_to_string(&stub_path)
        .map_err(|error| format!("read {}: {error}", stub_path.display()))?;
    if declares_build(&stub_text) {
        return Err(format!(
            "{} declares a build step; the harness only prebuilds engram-worker, so Wrangler would rebuild on every start",
            stub_path.display()
        ));
    }
    let dir = std::env::temp_dir().join(format!(
        "{WORKER_SNAPSHOT_PREFIX}{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir_all(&dir)
        .map_err(|error| format!("create Worker snapshot {}: {error}", dir.display()))?;
    {
        // Test binaries run as separate processes, each with its own build.
        // They may share `engram-worker/build/`, which worker-build rewrites
        // in place, so building and copying happen under one cross-process
        // lock and this process then reads only its private copy.
        let _lock = BuildLock::acquire(&manifest_dir)?;
        let output = manifest_dir.join("build");
        // A gate may supply a fresh, invocation-private cache directory. All
        // shards test the same sources, so reuse the first completed build,
        // including wasm-opt, while keeping each process's serving copy private.
        // Do not reuse this directory across gate runs or source edits.
        let cache = std::env::var_os("ENGRAM_TEST_WORKER_BUILD_CACHE").map(PathBuf::from);
        snapshot_worker_build(&output, &dir.join("build"), cache.as_deref(), || {
            clear_build_output(&output)?;
            run_worker_build(&manifest_dir)
        })?;
    }
    let config = dir.join("wrangler.toml");
    fs::write(
        &config,
        derive_dev_config(&config_text, &manifest_dir, &dir)?,
    )
    .map_err(|error| format!("write {}: {error}", config.display()))?;
    eprintln!(
        "real_worker harness: Worker build #{invocation} finished in {} ms; serving {}",
        started.elapsed().as_millis(),
        dir.display()
    );
    Ok(WorkerBuild { config, dir })
}

/// The steps of the `[build]` command in `engram-worker/wrangler.toml`, run
/// directly, plus the `test-hooks` feature. Refuse a different worker-build
/// version even when it is on PATH.
fn run_worker_build(manifest_dir: &Path) -> Result<(), String> {
    // Refuse a stale Cargo.lock before building: worker-build's cargo call
    // would otherwise rewrite it silently (see the comment in wrangler.toml).
    run_build_step(
        manifest_dir,
        "cargo",
        &[
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--manifest-path",
            "../Cargo.toml",
        ],
    )?;
    let installed = Command::new("worker-build")
        .arg("--version")
        .output()
        .is_ok_and(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "0.8.7"
        });
    if !installed {
        run_build_step(
            manifest_dir,
            "cargo",
            &[
                "install",
                "-q",
                "worker-build",
                "--version",
                "0.8.7",
                "--locked",
            ],
        )?;
    }
    let mut command = Command::new("worker-build");
    command.args(["--release", "--features", "test-hooks"]);
    configure_worker_build_binaries(&mut command, manifest_dir);
    run_build_command(
        manifest_dir,
        "worker-build --release --features test-hooks",
        command,
    )
}

fn run_build_step(manifest_dir: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    let spelled = format!("{program} {}", args.join(" "));
    let mut command = Command::new(program);
    command.args(args);
    run_build_command(manifest_dir, &spelled, command)
}

fn run_build_command(
    manifest_dir: &Path,
    spelled: &str,
    mut command: Command,
) -> Result<(), String> {
    let output = command
        .current_dir(manifest_dir)
        .output()
        .map_err(|error| format!("run `{spelled}`: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "`{spelled}` in {} failed with {}\nstdout:\n{}\nstderr:\n{}",
        manifest_dir.display(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

/// Reuse local Worker build tools without changing worker-build's normal
/// downloads or cache behavior, and never override a caller's explicit paths.
fn configure_worker_build_binaries(command: &mut Command, manifest_dir: &Path) {
    if std::env::var_os("WASM_BINDGEN_BIN").is_none() {
        let lock_path = manifest_dir
            .parent()
            .map(|workspace| workspace.join("Cargo.lock"));
        if let Some(version) = lock_path
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|lockfile| locked_package_version(&lockfile, "wasm-bindgen"))
        {
            if wasm_bindgen_version_matches(&version) {
                command.env("WASM_BINDGEN_BIN", "wasm-bindgen");
            }
        }
    }

    if std::env::var_os("WASM_OPT_BIN").is_none()
        && Command::new("wasm-opt").arg("--version").output().is_ok()
    {
        command.env("WASM_OPT_BIN", "wasm-opt");
    }

    if std::env::var_os("ESBUILD_BIN").is_none() {
        let esbuild = manifest_dir.join("node_modules/.bin/esbuild");
        if esbuild.is_file() {
            command.env("ESBUILD_BIN", esbuild);
        }
    }
}

fn locked_package_version(lockfile: &str, package_name: &str) -> Option<String> {
    let name_line = format!("name = \"{package_name}\"");
    lockfile
        .split("[[package]]")
        .find(|package| package.lines().any(|line| line.trim() == name_line))?
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("version = \"")
                .and_then(|version| version.strip_suffix('"'))
                .map(str::to_owned)
        })
}

fn wasm_bindgen_version_matches(expected: &str) -> bool {
    Command::new("wasm-bindgen")
        .arg("--version")
        .output()
        .is_ok_and(|output| {
            wasm_bindgen_version_output_matches(output.status.success(), &output.stdout, expected)
        })
}

fn wasm_bindgen_version_output_matches(success: bool, stdout: &[u8], expected: &str) -> bool {
    success && String::from_utf8_lossy(stdout).trim() == format!("wasm-bindgen {expected}")
}

/// Remove the Worker build output before building, so every file present after
/// the build was written by it and nothing left over from an earlier build of
/// older source can be served. File times cannot prove this: Linux stamps
/// mtimes from a coarse clock, so a file written just after a timestamp can
/// carry an earlier one. A missing directory is already empty.
fn clear_build_output(output: &Path) -> Result<(), String> {
    match fs::remove_dir_all(output) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("clear {}: {error}", output.display())),
    }
}

/// Build and snapshot once, optionally sharing a completed gate-local build.
fn snapshot_worker_build(
    output: &Path,
    snapshot: &Path,
    cache: Option<&Path>,
    build: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if let Some(cache) = cache {
        let ready = cache.join("ready");
        if !ready.is_dir() {
            build()?;
            let pending = cache.join("pending");
            clear_build_output(&pending)?;
            copy_build_output(output, &pending)?;
            fs::rename(&pending, &ready)
                .map_err(|error| format!("publish Worker cache: {error}"))?;
        }
        copy_build_output(&ready, snapshot)
    } else {
        build()?;
        copy_build_output(output, snapshot)
    }
}

/// Copy the Worker build output into this process's snapshot. The entry point
/// must exist, so a build that produced nothing fails here rather than as a
/// Wrangler startup error.
fn copy_build_output(source: &Path, target: &Path) -> Result<(), String> {
    let shim = source.join("worker/shim.mjs");
    if !shim.is_file() {
        return Err(format!(
            "the Worker build wrote no {}, so there is nothing to serve",
            shim.display()
        ));
    }
    copy_tree(source, target)
}

fn copy_tree(source: &Path, target: &Path) -> Result<(), String> {
    fs::create_dir_all(target).map_err(|error| format!("create {}: {error}", target.display()))?;
    let entries =
        fs::read_dir(source).map_err(|error| format!("read {}: {error}", source.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("read {}: {error}", source.display()))?;
        let path = entry.path();
        let metadata = entry
            .metadata()
            .map_err(|error| format!("stat {}: {error}", path.display()))?;
        let destination = target.join(entry.file_name());
        if metadata.is_dir() {
            copy_tree(&path, &destination)?;
            continue;
        }
        fs::copy(&path, &destination).map_err(|error| {
            format!(
                "copy {} to {}: {error}",
                path.display(),
                destination.display()
            )
        })?;
    }
    Ok(())
}

/// A table header line. Headers start in column 0 in both configs; indented
/// lines starting with `[` are array continuation lines, not headers.
fn table_name(line: &str) -> Option<&str> {
    let header = line.split('#').next().unwrap_or("").trim_end();
    if !header.starts_with('[') {
        return None;
    }
    Some(header.trim_start_matches('[').trim_end_matches(']').trim())
}

/// The key of a `key = value` line, if the line is one.
fn line_key(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') || trimmed.starts_with('[') {
        return None;
    }
    trimmed
        .split_once('=')
        .map(|(key, _)| key.trim())
        .filter(|key| !key.is_empty() && !key.contains(['{', '"', ' ']))
}

fn declares_build(text: &str) -> bool {
    let mut table: Option<&str> = None;
    text.lines().any(|line| {
        if let Some(name) = table_name(line) {
            table = Some(name);
            return name == "build" || name.starts_with("build.");
        }
        table.is_none()
            && line_key(line).is_some_and(|key| key == "build" || key.starts_with("build."))
    })
}

/// Derive the config the harness serves from the real `wrangler.toml` text:
/// the `[build]` table is dropped and `main` is rewritten to an absolute path,
/// into `snapshot_dir` when it names build output and into `manifest_dir`
/// otherwise. Everything else is copied verbatim. A key that holds another
/// relative path is refused rather than copied, since it would resolve against
/// the snapshot directory and silently point at nothing.
fn derive_dev_config(
    text: &str,
    manifest_dir: &Path,
    snapshot_dir: &Path,
) -> Result<String, String> {
    const PATH_TABLES: &[&str] = &[
        "site",
        "assets",
        "alias",
        "rules",
        "wasm_modules",
        "text_blobs",
        "data_blobs",
    ];
    const PATH_KEYS: &[&str] = &["base_dir", "tsconfig", "migrations_dir", "directory"];
    let mut derived = String::with_capacity(text.len());
    let mut table: Option<&str> = None;
    let mut rewrote_main = false;
    for line in text.lines() {
        if let Some(name) = table_name(line) {
            table = Some(name);
            if PATH_TABLES.contains(&name) {
                return Err(format!(
                    "engram-worker/wrangler.toml has a `[{name}]` table, whose paths the harness does not rebase; extend derive_dev_config"
                ));
            }
        }
        let in_build = table.is_some_and(|name| name == "build" || name.starts_with("build."));
        if in_build {
            continue;
        }
        let key = line_key(line);
        if table.is_none() && key.is_some_and(|key| key == "build" || key.starts_with("build.")) {
            return Err("engram-worker/wrangler.toml sets a top-level build key; the harness only removes a `[build]` table".into());
        }
        if let Some(key) = key.filter(|key| PATH_KEYS.contains(key)) {
            return Err(format!(
                "engram-worker/wrangler.toml sets `{key}`, a path the harness does not rebase; extend derive_dev_config"
            ));
        }
        if table.is_none() && key == Some("main") {
            let value = line
                .split_once('=')
                .map(|(_, value)| value.trim())
                .and_then(|value| value.strip_prefix('"'))
                .and_then(|value| value.strip_suffix('"'))
                .ok_or_else(|| format!("cannot read `main` from `{line}`"))?;
            let relative = Path::new(value);
            let absolute = match relative.strip_prefix("build") {
                Ok(inside_build) => snapshot_dir.join("build").join(inside_build),
                Err(_) => manifest_dir.join(relative),
            };
            let absolute = absolute.to_string_lossy();
            derived.push_str(&format!(
                "main = \"{}\"\n",
                absolute.replace('\\', "\\\\").replace('"', "\\\"")
            ));
            rewrote_main = true;
            continue;
        }
        derived.push_str(line);
        derived.push('\n');
    }
    if !rewrote_main {
        return Err("engram-worker/wrangler.toml has no top-level `main`".into());
    }
    Ok(derived)
}

/// Exclusive lock shared by every process building from the same checkout,
/// held while worker-build rewrites `engram-worker/build/` and the output is
/// copied out. Released when the file closes, including when the process dies.
struct BuildLock {
    _file: fs::File,
}

impl BuildLock {
    fn acquire(manifest_dir: &Path) -> Result<Self, String> {
        // One lock per checkout: separate worktrees have separate build
        // directories and need not wait on each other.
        let digest = blake3::hash(manifest_dir.to_string_lossy().as_bytes()).to_hex();
        let path = std::env::temp_dir().join(format!("engram-worker-build-{}.lock", &digest[..16]));
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|error| format!("open build lock {}: {error}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EINTR) {
                    return Err(format!("lock {}: {error}", path.display()));
                }
            }
        }
        Ok(Self { _file: file })
    }
}

/// Remove Worker snapshot directories whose owning test process has exited.
/// Each process leaves its snapshot behind, since statics are never dropped.
#[cfg(unix)]
fn reap_orphaned_worker_snapshots() {
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(owner_pid) = name
            .to_str()
            .and_then(|name| name.strip_prefix(WORKER_SNAPSHOT_PREFIX))
            .and_then(|rest| rest.split('-').next())
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        if owner_pid != std::process::id() && !process_alive(owner_pid) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

type AccountClaimMap = std::collections::HashMap<(u64, [u8; 16]), String>;
static ACCOUNT_CLAIMS: OnceLock<Mutex<AccountClaimMap>> = OnceLock::new();
static NEXT_CLAIM_SCOPE: AtomicU64 = AtomicU64::new(0);

/// A stable identity across moves and runtime restarts, unique to one harness.
struct AccountClaims(u64);

impl AccountClaims {
    fn new() -> Self {
        Self(NEXT_CLAIM_SCOPE.fetch_add(1, Ordering::Relaxed))
    }

    fn claim(&self, account_id: [u8; 16]) {
        let current = thread::current();
        // The scenario runner uses main or unnamed threads, so its explicit
        // context takes precedence over the ordinary libtest thread name.
        let name = SCENARIO.get().or_else(|| {
            let name = current.name()?;
            // Libtest paths are Rust identifiers separated by `::`. Ignore
            // main and runtime workers such as `tokio-runtime-worker`.
            (name != "main"
                && name.split("::").all(|part| {
                    let mut chars = part.chars();
                    chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
                        && chars.all(|c| c == '_' || c.is_alphanumeric())
                }))
            .then_some(name)
        });
        let Some(name) = name else {
            return;
        };
        let previous = {
            let mut claims = ACCOUNT_CLAIMS
                .get_or_init(|| Mutex::new(AccountClaimMap::new()))
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            claims
                .entry((self.0, account_id))
                .or_insert_with(|| name.to_owned())
                .clone()
        };
        // Panic after releasing the registry lock so one collision cannot
        // poison ownership checks for unrelated harnesses or accounts.
        assert_eq!(
            previous,
            name,
            "account {} claimed by tests {previous} and {name}",
            hex(&account_id)
        );
    }
}

impl Drop for AccountClaims {
    fn drop(&mut self) {
        if let Some(claims) = ACCOUNT_CLAIMS.get() {
            claims
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .retain(|(scope, _), _| *scope != self.0);
        }
    }
}

pub struct WorkerHarness {
    runtime_gate: Arc<RuntimeGate>,
    account_claims: AccountClaims,
    wrangler: PathBuf,
    manifest_dir: PathBuf,
    root: PathBuf,
    persist_dir: PathBuf,
    log_path: PathBuf,
    port: u16,
    jwks: Option<LocalJwks>,
    worker: Option<WorkerProcess>,
    /// How many times this harness has started Wrangler; every start after
    /// the first is a restart and is marked as one in the log.
    wrangler_starts: usize,
    spawn_log_start: u64,
    spawn_collision: bool,
    test_clock: bool,
    bindings: HarnessBindings,
    session_databases: std::collections::BTreeMap<String, PathBuf>,
    /// Script Wrangler runs as `workerd` so its own output is kept (see
    /// `evidence`); `None` when it could not be written, with the reason in
    /// the log.
    workerd_wrapper: Option<PathBuf>,
}

/// Optional bindings default to the ordinary runtime-test configuration.
#[derive(Clone, Copy, Debug)]
pub struct HarnessBindings {
    pub test_row_counters: bool,
    pub worker_token_seed: bool,
    /// Override the local Worker's plane without changing deployment configuration.
    pub cloud_plane_version: u64,
}

impl Default for HarnessBindings {
    fn default() -> Self {
        Self {
            test_row_counters: true,
            worker_token_seed: true,
            cloud_plane_version: 2,
        }
    }
}

impl WorkerHarness {
    pub fn start(wrangler: PathBuf, fixtures: &[R2Fixture]) -> Result<Self, String> {
        Self::start_with_clock(wrangler, fixtures, true)
    }

    pub fn start_with_bindings(
        wrangler: PathBuf,
        fixtures: &[R2Fixture],
        bindings: HarnessBindings,
    ) -> Result<Self, String> {
        Self::start_configured(wrangler, fixtures, true, bindings)
    }

    pub fn start_without_test_clock(
        wrangler: PathBuf,
        fixtures: &[R2Fixture],
    ) -> Result<Self, String> {
        Self::start_with_clock(wrangler, fixtures, false)
    }

    fn start_with_clock(
        wrangler: PathBuf,
        fixtures: &[R2Fixture],
        test_clock: bool,
    ) -> Result<Self, String> {
        Self::start_configured(wrangler, fixtures, test_clock, HarnessBindings::default())
    }

    fn start_configured(
        wrangler: PathBuf,
        fixtures: &[R2Fixture],
        test_clock: bool,
        bindings: HarnessBindings,
    ) -> Result<Self, String> {
        // Build before creating any state, so a build failure fails the test
        // with the build output rather than as a Wrangler startup error.
        install_failure_hook();
        FAILURE_CONTEXT.with(|context| *context.borrow_mut() = FailureContext::default());
        worker_build()?;
        let manifest_dir = worker_manifest_dir();
        let root = unique_temp_dir()?;
        let persist_dir = root.join("state");
        fs::create_dir_all(&persist_dir)
            .map_err(|error| format!("create persistence directory: {error}"))?;
        let version = Command::new(&wrangler)
            .arg("--version")
            .output()
            .map(|output| {
                format!(
                    "status: {}\n{}{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            })
            .unwrap_or_else(|error| format!("Wrangler version unavailable: {error}"));
        fs::write(root.join("WRANGLER_VERSION.txt"), version)
            .map_err(|error| format!("record Wrangler version: {error}"))?;
        let log_path = root.join(evidence::WRANGLER_LOG);
        let workerd_wrapper = match evidence::write_workerd_wrapper(&wrangler) {
            Ok(path) => Some(path),
            Err(error) => {
                evidence::record(
                    &root,
                    &format!("workerd output will not be captured: {error}"),
                );
                None
            }
        };
        let jwks = LocalJwks::start()?;
        let mut harness = Self {
            runtime_gate: Arc::new(RuntimeGate::default()),
            account_claims: AccountClaims::new(),
            wrangler,
            manifest_dir,
            root,
            persist_dir,
            log_path,
            port: 0,
            jwks: Some(jwks),
            worker: None,
            wrangler_starts: 0,
            spawn_log_start: 0,
            spawn_collision: false,
            test_clock,
            bindings,
            session_databases: std::collections::BTreeMap::new(),
            workerd_wrapper,
        };
        for fixture in fixtures {
            harness.r2_put(&fixture.key, &fixture.bytes)?;
        }
        let _serialised = START_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        reap_orphaned_harnesses();
        let mut attempt = 0;
        loop {
            harness.port = available_port()?;
            match harness.spawn_worker() {
                Ok(()) => return Ok(harness),
                Err(_) if harness.spawn_collision && attempt < PORT_COLLISION_RETRIES => {
                    attempt += 1;
                    eprintln!(
                        "real_worker harness: port {} taken between allocation and bind; retry {attempt}/{PORT_COLLISION_RETRIES}",
                        harness.port
                    );
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub fn runtime_gate(&self) -> Arc<RuntimeGate> {
        Arc::clone(&self.runtime_gate)
    }

    pub fn client_for_account(&self, account_id: [u8; 16]) -> Result<WorkerClient, String> {
        self.account_claims.claim(account_id);
        let mut client = WorkerClient::new(
            self.base_url(),
            mint_account_jwt(account_id),
            self.worker
                .as_ref()
                .map(|worker| Arc::downgrade(&worker.child)),
            self.log_path.clone(),
        )?;
        client.runtime_gate = Some(Arc::clone(&self.runtime_gate));
        Ok(client)
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn persist_dir(&self) -> &Path {
        &self.persist_dir
    }

    /// Open a child-process diagnostic log that will be copied into failure bundles.
    pub fn diagnostic_log(&self, name: &str) -> std::io::Result<fs::File> {
        assert!(
            !name.is_empty() && !name.contains(['/', '\\']),
            "diagnostic log needs a file name"
        );
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join(name))
    }

    /// Restarting the local runtime is the only supported way to force a cold
    /// Durable Object while preserving its SQLite storage. The first account
    /// mutation after this method returns therefore enters through the real
    /// Worker and hydrates durable state before becoming ready again.
    pub fn restart(&mut self) -> Result<(), String> {
        self.stop_worker();
        self.spawn_worker()
    }

    #[allow(dead_code)]
    pub fn with_worker_stopped<T>(
        &mut self,
        action: impl FnOnce(&Path) -> Result<T, String>,
    ) -> Result<T, String> {
        self.stop_worker();
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(&self.persist_dir)));
        let restart = self.spawn_worker();
        match outcome {
            Ok(result) => finish_offline_operation("with_worker_stopped", result, restart),
            Err(payload) => {
                let _ =
                    finish_offline_operation("with_worker_stopped after panic", Ok(()), restart);
                std::panic::resume_unwind(payload)
            }
        }
    }

    fn with_restore_pin_sql<T>(
        &mut self,
        account_id: [u8; 16],
        action: impl FnOnce(&Connection) -> Result<T, String>,
    ) -> Result<T, String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = open_account_do(&self.persist_dir, account_id)
            .and_then(|(connection, _)| action(&connection));
        let restart = self.spawn_worker();
        finish_offline_operation(
            &format!("offline account SQL for {}", hex(&account_id)),
            result,
            restart,
        )
    }

    /// Delete every stored roster key binding, leaving the roster itself
    /// intact: the state of an account created before the Worker recorded
    /// which key the chain binds to each roster pseudonym. Returns the number
    /// of bindings removed.
    pub fn clear_roster_key_bindings(&mut self, account_id: [u8; 16]) -> Result<usize, String> {
        self.with_restore_pin_sql(account_id, |connection| {
            connection
                .execute("DELETE FROM v2_roster_keys", [])
                .map_err(|error| format!("clear roster key bindings: {error}"))
        })
    }

    /// The stored roster key bindings, sorted by device key.
    pub fn roster_key_bindings(
        &mut self,
        account_id: [u8; 16],
    ) -> Result<Vec<RosterKeyBinding>, String> {
        self.with_restore_pin_sql(account_id, |connection| {
            let mut statement = connection
                .prepare("SELECT pubkey, device FROM v2_roster_keys ORDER BY pubkey")
                .map_err(|error| error.to_string())?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|error| error.to_string())?;
            let mut bindings = Vec::new();
            for row in rows {
                let (pubkey, device) = row.map_err(|error| error.to_string())?;
                bindings.push((
                    pubkey
                        .try_into()
                        .map_err(|_| "stored binding key is not 32 bytes".to_string())?,
                    device
                        .try_into()
                        .map_err(|_| "stored binding pseudonym is not 16 bytes".to_string())?,
                ));
            }
            Ok(bindings)
        })
    }

    /// Count rows in every `v2_` table the account Durable Object actually
    /// holds, enumerated from `sqlite_master` rather than from a list of names
    /// a caller remembered. `Ok(None)` means the database itself is gone.
    ///
    /// A purge that clears the families its own code names, and returns 200,
    /// is indistinguishable from a complete one when the assertion is written
    /// against the same list. Deriving the list from the schema is what makes
    /// the residue measurable instead of reported.
    pub fn v2_row_residue(
        &mut self,
        account_id: [u8; 16],
    ) -> Result<Option<Vec<(String, i64)>>, String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let opened = open_account_do(&self.persist_dir, account_id);
        let result: Result<Option<Vec<(String, i64)>>, String> = match opened {
            Err(_) => Ok(None),
            Ok((connection, _)) => (|| {
                let mut names = Vec::new();
                {
                    let mut statement = connection
                        .prepare(
                            "SELECT name FROM sqlite_master WHERE type='table' \
                             AND name LIKE 'v2\\_%' ESCAPE '\\' ORDER BY name",
                        )
                        .map_err(|error| error.to_string())?;
                    let mut rows = statement.query([]).map_err(|error| error.to_string())?;
                    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
                        names.push(row.get::<_, String>(0).map_err(|error| error.to_string())?);
                    }
                }
                let mut counts = Vec::new();
                for name in names {
                    let count: i64 = connection
                        .query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |row| {
                            row.get(0)
                        })
                        .map_err(|error| error.to_string())?;
                    counts.push((name, count));
                }
                Ok(Some(counts))
            })(),
        };
        let restart = self.spawn_worker();
        let value = result?;
        restart?;
        Ok(value)
    }

    /// Count session rows from the stored schema. Remember the database path
    /// before purge: deleteAll can erase Miniflare's name row along with data,
    /// so rediscovering by name afterwards would mistake lost identity for proof
    /// that every application row was deleted.
    pub fn session_row_residue(
        &mut self,
        account: [u8; 16],
        session: [u8; 16],
    ) -> Result<Vec<(String, i64)>, String> {
        self.account_claims.claim(account);
        let name = format!("{}:{}", hex(&account), hex(&session));
        let known = self.session_databases.get(&name).cloned();
        let (path, counts) = self.with_worker_stopped(|persist_dir| {
            let (connection, path) = match known {
                Some(path) => {
                    match fs::metadata(&path) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((path, Vec::new())),
                        Err(error) => return Err(error.to_string()),
                        Ok(_) => {}
                    }
                    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
                    (connection, path)
                }
                None => open_named_do(persist_dir, &name)?,
            };
            let mut statement = connection.prepare("SELECT name FROM sqlite_master WHERE type='table' AND substr(name,1,3)='v2_' ORDER BY name").map_err(|e| e.to_string())?;
            let names = statement.query_map([], |row| row.get::<_, String>(0)).map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
            let counts = names.into_iter().map(|name| {
                let count = connection.query_row(&format!("SELECT COUNT(*) FROM \"{}\"", name.replace('"', "\"\"")), [], |row| row.get::<_, i64>(0)).map_err(|e| e.to_string())?;
                Ok((name, count))
            }).collect::<Result<Vec<_>, String>>()?;
            Ok((path, counts))
        })?;
        self.session_databases.insert(name, path);
        Ok(counts)
    }

    pub fn set_restore_pin_object_state(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
        state: i64,
    ) -> Result<(), String> {
        self.with_restore_pin_sql(account_id, |connection| {
            let changed = connection
                .execute(
                    "UPDATE objects SET state=?2 WHERE object_id=?1",
                    params![object_id.to_vec(), state],
                )
                .map_err(|error| error.to_string())?;
            if changed != 1 {
                return Err(format!("restore pin fixture changed {changed} object rows"));
            }
            Ok(())
        })
    }

    /// Rank zero is outside a two-generation window rooted at rank three.
    /// The oldest entry starts eligible so pin acquisition must promote it.
    pub fn seed_restore_pin_registry(
        &mut self,
        account_id: [u8; 16],
        device: [u8; 16],
        manifests: &[[u8; 16]; 4],
    ) -> Result<(), String> {
        self.with_restore_pin_sql(account_id, |connection| {
            for (rank, manifest) in manifests.iter().enumerate() {
                connection.execute("INSERT OR REPLACE INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL,NULL)", params![device.to_vec(), (rank as u64).to_be_bytes().to_vec(), manifest.to_vec(), vec![0u8;16], serde_json::to_vec(&vec![*manifest]).unwrap(), 1u64.to_be_bytes().to_vec(), if rank == 0 {1} else {0}, 0u64.to_be_bytes().to_vec()]).map_err(|error| error.to_string())?;
            }
            let payload: Vec<u8> = connection.query_row("SELECT payload FROM registers WHERE id=1", [], |row| row.get(0)).map_err(|error| error.to_string())?;
            let mut register: Value = serde_json::from_slice(&payload).map_err(|error| error.to_string())?;
            register["retention_n"] = serde_json::json!(2);
            register["retention_registry_generation"] = serde_json::json!([[device.to_vec(), 27]]);
            connection.execute("UPDATE registers SET payload=?1 WHERE id=1", params![serde_json::to_vec(&register).unwrap()]).map_err(|error| error.to_string())?;
            Ok(())
        })
    }

    pub fn read_restore_pin_persistence(
        &mut self,
        account_id: [u8; 16],
        device: [u8; 16],
        objects: &[[u8; 16]],
    ) -> Result<RestorePinPersistence, String> {
        self.with_restore_pin_sql(account_id, |connection| {
            let pin_counts = objects
                .iter()
                .map(|object| {
                    connection
                        .query_row(
                            "SELECT pin_count FROM objects WHERE object_id=?1",
                            params![object.to_vec()],
                            |row| row.get(0),
                        )
                        .map_err(|error| error.to_string())
                })
                .collect::<Result<Vec<i64>, _>>()?;
            let pin_rows = connection
                .query_row("SELECT COUNT(*) FROM restore_pins", [], |row| row.get(0))
                .map_err(|error| error.to_string())?;
            let payload: Vec<u8> = connection
                .query_row("SELECT payload FROM registers WHERE id=1", [], |row| {
                    row.get(0)
                })
                .map_err(|error| error.to_string())?;
            let register: Value =
                serde_json::from_slice(&payload).map_err(|error| error.to_string())?;
            let mut statement = connection
                .prepare(
                    "SELECT state FROM generation_registry WHERE device_pseudonym=?1 ORDER BY rank",
                )
                .map_err(|error| error.to_string())?;
            let registry_states = statement
                .query_map(params![device.to_vec()], |row| row.get(0))
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<i64>, _>>()
                .map_err(|error| error.to_string())?;
            let generations: Vec<(Vec<u8>, u64)> =
                serde_json::from_value(register["retention_registry_generation"].clone())
                    .map_err(|error| error.to_string())?;
            let registry_generation = generations
                .into_iter()
                .find(|(key, _)| *key == device)
                .map(|(_, generation)| generation)
                .unwrap_or(0);
            Ok(RestorePinPersistence {
                pin_counts,
                pin_rows,
                registry_states,
                registry_generation,
                pin_generation: register["pin_generation"].as_u64().unwrap(),
                gc_generation: register["gc_protection_generation"].as_u64().unwrap(),
            })
        })
    }

    /// Corrupt one populated object's stored digest and restart the runtime.
    /// Full hydration rejects the malformed `wire_b3`; narrow routes that do
    /// not select this object or column can continue.
    pub fn poison_object_hydration(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = poison_object_hydration(&self.persist_dir, account_id, object_id, false);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Seed one valid retention-registry fact while poisoning an unrelated
    /// object column that full hydration must decode.
    pub fn poison_object_hydration_and_seed_registry(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
        device: [u8; 16],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = poison_object_hydration(&self.persist_dir, account_id, object_id, false)
            .and_then(|()| {
                seed_registry_projection(&self.persist_dir, account_id, object_id, device)
            });
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Force the next DeviceAuth request to rebuild the roster projection from
    /// the control chain and the mint-state projection from register fields,
    /// while leaving a populated object row that makes accidental full Gateway
    /// hydration fail deterministically.
    pub fn poison_object_hydration_and_clear_mint_projection(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = poison_object_hydration(&self.persist_dir, account_id, object_id, true);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Reset persisted retention state to simulate an account that predates the
    /// registry while preserving its existing live objects and device head.
    pub fn clear_retention_registry_for_migration(
        &mut self,
        account_id: [u8; 16],
        device: [u8; 16],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = clear_retention_registry_for_migration(&self.persist_dir, account_id, device);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Seed enough valid object facts to exercise a keyed lookup against the
    /// real Durable Object runtime without issuing hundreds of HTTP uploads.
    pub fn seed_live_historical_objects(
        &mut self,
        account_id: [u8; 16],
        object_ids: &[[u8; 16]],
        object_type: i64,
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result =
            seed_live_historical_objects(&self.persist_dir, account_id, object_ids, object_type);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Insert a registered current-head row whose parent does not connect to
    /// the accepted migration frontier.
    pub fn seed_registered_parent_gap(
        &mut self,
        account_id: [u8; 16],
        device: [u8; 16],
        manifest_id: [u8; 16],
        parent_manifest: [u8; 16],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = seed_registered_parent_gap(
            &self.persist_dir,
            account_id,
            device,
            manifest_id,
            parent_manifest,
        );
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Set the specified rows to `Quarantined` and `DeletePending`, then corrupt
    /// the quarantined row's `wire_b3` so full hydration fails.
    pub fn poison_object_hydration_and_set_quarantine_states(
        &mut self,
        account_id: [u8; 16],
        quarantined_id: [u8; 16],
        delete_pending_id: [u8; 16],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = poison_object_hydration_and_set_quarantine_states(
            &self.persist_dir,
            account_id,
            quarantined_id,
            delete_pending_id,
        );
        let restart = self.spawn_worker();
        result.and(restart)
    }

    pub fn set_journal_object_state(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
        state: i64,
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = update_object_field(&self.persist_dir, account_id, object_id, "state", state);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    pub fn set_head_cas_object_state(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
        state: i64,
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result =
            update_head_cas_object_field(&self.persist_dir, account_id, object_id, "state", state);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    pub fn set_head_cas_pin_count(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
        pin_count: i64,
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = update_head_cas_object_field(
            &self.persist_dir,
            account_id,
            object_id,
            "pin_count",
            pin_count,
        );
        let restart = self.spawn_worker();
        result.and(restart)
    }

    pub fn mismatch_head_cas_binding_attempt(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = mismatch_head_cas_binding_attempt(&self.persist_dir, account_id, object_id);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    pub fn read_head_cas_persistence(
        &mut self,
        account_id: [u8; 16],
        device: [u8; 16],
        pub_id: [u8; 16],
        attempt: u32,
        pins: &[[u8; 16]],
    ) -> Result<HeadCasPersistence, String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result =
            read_head_cas_persistence(&self.persist_dir, account_id, device, pub_id, attempt, pins);
        let restart = self.spawn_worker();
        match (result, restart) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    /// Append a valid control record directly while deliberately retaining the
    /// roster projection at its prior head. The next cold DeviceAuth request
    /// must detect that mismatch and rebuild from the control chain.
    pub fn read_object_reserve_persistence(
        &mut self,
        account_id: [u8; 16],
        pub_id: [u8; 16],
        attempt: u32,
        pins: &[[u8; 16]],
        objects: &[[u8; 16]],
    ) -> Result<ObjectReservePersistence, String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = read_object_reserve_persistence(
            &self.persist_dir,
            account_id,
            pub_id,
            attempt,
            pins,
            objects,
        );
        let restart = self.spawn_worker();
        match (result, restart) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    pub fn read_journal_intents(
        &mut self,
        account_id: [u8; 16],
        device: [u8; 16],
    ) -> Result<Vec<(u64, [u8; 16], u8)>, String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = read_journal_intents(&self.persist_dir, account_id, device);
        let restart = self.spawn_worker();
        match (result, restart) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    pub fn set_object_reserve_object_field(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
        field: &str,
        value: i64,
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = update_object_field(&self.persist_dir, account_id, object_id, field, value);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    pub fn set_object_reserve_register(
        &mut self,
        account_id: [u8; 16],
        locator: [u8; 16],
        field: &str,
        value: u64,
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result =
            update_object_reserve_register(&self.persist_dir, account_id, locator, field, value);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    pub fn retire_object_id_for_reserve(
        &mut self,
        account_id: [u8; 16],
        locator: [u8; 16],
        object_id: [u8; 16],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = insert_retired_object_id(&self.persist_dir, account_id, locator, object_id);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Insert a refcount-zero `ProtectedUnknown` object row (state code 3):
    /// the only kind of object an unknown-object reclaim may queue for
    /// deletion. The maintained per-state totals are not adjusted, so use a
    /// dedicated account.
    pub fn seed_v2_protected_unknown_object(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
    ) -> Result<(), String> {
        self.with_restore_pin_sql(account_id, |connection| {
            connection
                .execute(
                    "INSERT INTO v2_objects (object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since,session_provenance,claim_expiry) VALUES (?1,1,3,4,?2,0,0,NULL,NULL,NULL)",
                    params![object_id.to_vec(), vec![0u8; 32]],
                )
                .map(|_| ())
                .map_err(|error| format!("seed protected-unknown object: {error}"))
        })
    }

    /// The stored state code of one `v2_objects` row, if the row exists.
    pub fn v2_object_state(
        &mut self,
        account_id: [u8; 16],
        object_id: [u8; 16],
    ) -> Result<Option<i64>, String> {
        self.with_restore_pin_sql(account_id, |connection| {
            connection
                .query_row(
                    "SELECT state FROM v2_objects WHERE object_id=?1",
                    params![object_id.to_vec()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| format!("read object state: {error}"))
        })
    }

    pub fn append_control_record_leaving_roster_projection_stale(
        &mut self,
        account_id: [u8; 16],
        seq: u64,
        wire: &[u8],
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = append_control_record_leaving_roster_projection_stale(
            &self.persist_dir,
            account_id,
            seq,
            wire,
        );
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Model a process loss after an R2 PUT landed but before the account DO
    /// finalized its upload claim. The runtime must be stopped while the local
    /// R2 fixture and Durable Object expiry are advanced so workerd cannot hold
    /// either SQLite database open or cache the pre-expiry gateway.
    pub fn land_claimed_bytes_and_expire_reservation(
        &mut self,
        account_id: [u8; 16],
        r2_key: &str,
        claimed_bytes: &[u8],
        pub_id: [u8; 16],
        attempt: u32,
    ) -> Result<(), String> {
        self.account_claims.claim(account_id);
        self.stop_worker();
        let result = (|| {
            self.r2_put(r2_key, claimed_bytes)?;
            expire_reservation_in_local_do(&self.persist_dir, account_id, pub_id, attempt)
        })();
        let restart = self.spawn_worker();
        result.and(restart)
    }

    /// Advance one account's server clock by `by_ms` as the reclamation
    /// scheduler sees it: every stored time the scheduler compares with "now"
    /// moves `by_ms` into the past, together, while the runtime is stopped.
    /// Relative order is unchanged, so this is exactly the rows a real clock
    /// `by_ms` later would read. The runtime cannot fake `Date.now()`, and the
    /// grace window (`RECLAMATION_GRACE_MS`, seven days) is far longer than
    /// any test can wait.
    pub fn age_account_clock(&mut self, account_id: [u8; 16], by_ms: u64) -> Result<(), String> {
        self.with_restore_pin_sql(account_id, |connection| age_clock(connection, by_ms))
    }

    /// [`Self::age_account_clock`], then wake the account so its alarm runs
    /// without waiting for the test's next request. The local runtime re-arms
    /// a Durable Object's alarm only once something instantiates the object
    /// after the restart; production Cloudflare fires alarms without that.
    /// Use this only in tests that wait for the alarm alone. A test whose next
    /// step is its own account request must not wake first, or the alarm can
    /// run before that request and take the work the request meant to do.
    pub fn age_account_clock_and_wake(
        &mut self,
        account_id: [u8; 16],
        by_ms: u64,
    ) -> Result<(), String> {
        self.age_account_clock(account_id, by_ms)?;
        let account = self.client_for_account(account_id)?;
        assert_response(&account.state(account_id)?, 200, "wake aged account alarms")
    }

    /// [`Self::account_rows`] then [`Self::age_account_clock`] in one runtime
    /// stop: every stop restarts the runtime, the slow part of the
    /// reclamation trials.
    pub fn read_then_age_account_clock(
        &mut self,
        account_id: [u8; 16],
        sql: &str,
        by_ms: u64,
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        self.with_restore_pin_sql(account_id, |connection| {
            let rows = read_rows(connection, sql)?;
            age_clock(connection, by_ms)?;
            Ok(rows)
        })
    }

    /// Read rows of one account's Durable Object with the runtime stopped.
    /// Every column comes back as text (blobs as lowercase hex), which keeps
    /// assertions independent of SQLite column types.
    pub fn account_rows(
        &mut self,
        account_id: [u8; 16],
        sql: &str,
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        self.with_restore_pin_sql(account_id, |connection| read_rows(connection, sql))
    }

    pub fn spawn_worker(&mut self) -> Result<(), String> {
        self.runtime_gate.require_exclusive("spawn_worker");
        if self.worker.is_some() {
            return Err("Wrangler process is already running".into());
        }
        let jwks_url = self
            .jwks
            .as_ref()
            .map(LocalJwks::url)
            .ok_or_else(|| "local JWKS server is not running".to_string())?;
        let build = worker_build()?;
        let builds = worker_build_invocations();
        if builds != 1 {
            return Err(format!(
                "the Worker was built {builds} times in this process; exactly one build per process is expected"
            ));
        }
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
            .map_err(|error| format!("open Wrangler log: {error}"))?;
        self.spawn_log_start = log.metadata().map_err(|error| error.to_string())?.len();
        self.spawn_collision = false;
        self.wrangler_starts += 1;
        // Timestamped, and every start after the first is called a restart,
        // so a failure log shows whether the failure followed one.
        let kind = if self.wrangler_starts == 1 {
            "start".to_string()
        } else {
            format!("RESTART (start #{})", self.wrangler_starts)
        };
        let proxy_runtime = std::env::var_os("ENGRAM_RUNTIME_PROXY").is_some();
        let runtime_name = if proxy_runtime {
            "wrangler"
        } else {
            "direct Miniflare"
        };
        evidence::record(
            &self.root,
            &format!(
                "harness {kind}: starting {runtime_name} on port {} (Worker builds in this process: {builds})",
                self.port
            ),
        );
        let stderr = log
            .try_clone()
            .map_err(|error| format!("clone Wrangler log handle: {error}"))?;
        // ENGRAM_RUNTIME_PROXY retains Wrangler's forwarding proxy for comparing
        // idle-boundary and unread-body failures against the direct runtime.
        // Normal tests address Miniflare's user runtime directly, so mutations
        // cannot fail on a stale pooled socket in an extra forwarding hop.
        let mut command = if proxy_runtime {
            Command::new(&self.wrangler)
        } else {
            Command::new("node")
        };
        if proxy_runtime {
            command
                .current_dir(&build.dir)
                .arg("dev")
                .arg("--local")
                .arg("--ip")
                .arg("127.0.0.1")
                .arg("--port")
                .arg(self.port.to_string())
                .arg("--inspector-port")
                // Keep the inspector kernel-allocated at bind time. A port
                // selected then released here can be taken by Miniflare's
                // loopback server before workerd starts, leaving runtime.ready
                // waiting forever for the inspector's listen event.
                .arg("0")
                .arg("--persist-to")
                .arg(&self.persist_dir)
                // The derived config: no `[build]`, so this start compiles nothing.
                .arg("--config")
                .arg(&build.config)
                // A second worker in the same process: the stand-in for the
                // account service's usage ingest, which the engram Worker's
                // USAGE_INGEST service binding resolves to by service name.
                .arg("--config")
                .arg(
                    self.manifest_dir
                        .join("tests/usage-ingest-stub/wrangler.toml"),
                )
                .arg("--var")
                .arg(format!("ACCOUNT_JWKS_URL:{jwks_url}"))
                .arg("--var")
                .arg("ENGRAM_ENFORCE_ATTESTATION:0")
                .arg("--var")
                .arg(format!(
                    "ENGRAM_CLOUD_PLANE_VERSION:{}",
                    self.bindings.cloud_plane_version
                ))
                .arg("--var")
                .arg(format!("RECEIPT_KEY:{}", hex(&RECEIPT_KEY)))
                // `--log-level debug` captures runtime diagnostics for failure bundles:
                // Wrangler prints workerd's debug and info lines too, not only its
                // warnings, and makes miniflare start workerd with `--verbose`.
                // miniflare still drops some workerd lines (stack dumps, for
                // one), which is why workerd's raw output is also copied by the
                // wrapper below. Wrangler's whole stdout and stderr go to
                // `wrangler.log`.
                .arg("--log-level")
                .arg("debug")
                .arg("--show-interactive-dev-session=false");
            if self.bindings.worker_token_seed {
                command
                    .arg("--var")
                    .arg(format!("WORKER_TOKEN_SEED:{}", hex(&WORKER_TOKEN_SEED)));
            }
            if self.bindings.test_row_counters {
                command.arg("--var").arg("TEST_ROW_COUNTERS:1");
            }
        } else {
            let mut bindings = serde_json::json!({
                "ACCOUNT_JWKS_URL": jwks_url,
                "ENGRAM_ENFORCE_ATTESTATION": "0",
                "ENGRAM_CLOUD_PLANE_VERSION": self.bindings.cloud_plane_version.to_string(),
                "RECEIPT_KEY": hex(&RECEIPT_KEY),
            });
            if self.bindings.worker_token_seed {
                bindings["WORKER_TOKEN_SEED"] = hex(&WORKER_TOKEN_SEED).into();
            }
            if self.bindings.test_row_counters {
                bindings["TEST_ROW_COUNTERS"] = "1".into();
            }
            if self.test_clock {
                bindings["TEST_CLOCK"] = "1".into();
            }
            command
                .current_dir(&build.dir)
                .arg(self.manifest_dir.join("tests/direct-runtime.cjs"))
                .arg(&build.config)
                .arg(
                    self.manifest_dir
                        .join("tests/usage-ingest-stub/wrangler.toml"),
                )
                .arg(&self.persist_dir)
                .arg(self.port.to_string())
                .arg("0")
                .arg(bindings.to_string());
        }
        command
            .env("CI", "1")
            .env("NO_COLOR", "1")
            .env("ENGRAM_WORKERD_LOG", self.root.join(evidence::WORKERD_LOG))
            .env("ENGRAM_WORKERD_LOG_DIR", &self.root)
            .env("ENGRAM_WRANGLER_LOG", &self.log_path)
            // Wrangler's timestamped debug log file, which otherwise lands
            // in the user's global Wrangler directory, goes into the harness
            // directory so a kept failure includes it. A path ending in
            // `.log` is used as the file itself.
            .env(
                "WRANGLER_LOG_PATH",
                self.root.join(evidence::WRANGLER_DEBUG_LOG),
            )
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr));
        if self.test_clock && proxy_runtime {
            command.arg("--var").arg("TEST_CLOCK:1");
        }
        // miniflare runs `MINIFLARE_WORKERD_PATH` in place of its bundled
        // workerd; the wrapper copies workerd's raw output, which Wrangler
        // filters, into `workerd.log`.
        if let Some(wrapper) = &self.workerd_wrapper {
            command.env("MINIFLARE_WORKERD_PATH", wrapper);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = command
            .spawn()
            .map_err(|error| format!("start Wrangler: {error}"))?;
        // Install Drop before recording metadata, so even a filesystem error
        // after spawn tears down the process group.
        let pgid = child.id() as i32;
        self.worker = Some(WorkerProcess {
            child: Arc::new(Mutex::new(child)),
        });
        // The record must exist before we wait on readiness: a test process
        // killed during startup is exactly the case the reaper is for.
        let record = OwnerRecord {
            owner_pid: std::process::id(),
            worker_pgid: pgid,
            identity: processes::identity(pgid).unwrap_or_default(),
        };
        fs::write(
            self.root.join(OWNER_RECORD),
            serde_json::json!({
                "owner_pid": record.owner_pid,
                "worker_pgid": record.worker_pgid,
                "identity": record.identity,
            })
            .to_string(),
        )
        .map_err(|error| format!("write harness owner record: {error}"))?;
        self.wait_until_ready()
    }

    fn wait_until_ready(&mut self) -> Result<(), String> {
        let client = local_http_client()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(1))
            .build()
            .map_err(|error| format!("build startup HTTP client: {error}"))?;
        let started = Instant::now();
        let deadline = started + STARTUP_TIMEOUT;
        while Instant::now() < deadline {
            let exited = self
                .worker
                .as_mut()
                .ok_or_else(|| "Wrangler process disappeared".to_string())?
                .child
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .try_wait()
                .map_err(|error| format!("poll Wrangler process: {error}"))?;
            if let Some(status) = exited {
                self.worker.take();
                self.spawn_collision = spawn_has_collision(&self.log_path, self.spawn_log_start);
                let reason = format!("Wrangler exited during startup with {status}");
                return Err(self.failure_report(&reason));
            }
            if let Ok(response) = client.get(format!("{}/health", self.base_url())).send() {
                let status = response.status().as_u16();
                let body = response.text().unwrap_or_default();
                let pgid = self
                    .worker
                    .as_ref()
                    .unwrap()
                    .child
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .id() as i32;
                if health_is_ready(
                    status,
                    &body,
                    self.bindings.cloud_plane_version,
                    pgid,
                    self.port,
                ) {
                    // The /health body and the time to healthy are printed so a
                    // run shows which Worker build answered and how long each
                    // runtime start took.
                    eprintln!(
                        "real_worker harness: worker on port {} healthy after {} ms: {}",
                        self.port,
                        started.elapsed().as_millis(),
                        body.trim()
                    );
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(200));
        }
        self.stop_worker();
        Err(format!(
            "Wrangler did not become healthy within {} seconds\n{}",
            STARTUP_TIMEOUT.as_secs(),
            self.logs()
        ))
    }

    pub fn stop_worker(&mut self) {
        self.runtime_gate.require_exclusive("stop_worker");
        *self
            .runtime_gate
            .last_restart_owner
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = SCENARIO.get();
        if let Some(worker) = self.worker.take() {
            let pid = worker.child.lock().unwrap_or_else(|p| p.into_inner()).id();
            evidence::record(&self.root, &format!("harness stopping wrangler pid {pid}"));
            drop(worker);
        }
    }

    /// Preserve a fresh bundle for a scenario returning an ordinary error.
    /// Keep the runtime gate locked until the copy finishes, so another scenario
    /// cannot restart Wrangler while its processes and logs are being captured.
    pub fn preserve_scenario_failure(&mut self, reason: &str) -> String {
        evidence::forget_kept_dir(&self.root);
        self.failure_report(reason)
    }

    /// Where this harness kept its failure evidence, if it has kept any.
    pub fn kept_failure_dir(&self) -> Option<PathBuf> {
        evidence::kept_dir(&self.root)
    }

    /// Keep every log of this harness under the target directory and return
    /// the failure report: the Wrangler process state, the restart timeline,
    /// the tails of Wrangler's and workerd's own output, and the kept path.
    pub fn failure_report(&mut self, reason: &str) -> String {
        let exited = self.worker.as_mut().map(|worker| {
            worker
                .child
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .try_wait()
        });
        let workerd = match evidence::dead_workerd(&self.root, self.port) {
            Some(pid) => format!("workerd pid {pid} has exited"),
            None => format!("workerds {:?}", evidence::workerds(&self.root, self.port)),
        };
        let runtime = serde_json::json!({
            "owner_pid": std::process::id(),
            "wrangler_pid": self.worker.as_ref().map(|worker| worker.child.lock().unwrap_or_else(|p| p.into_inner()).id()),
            "worker_port": self.port,
            "inspector_port": 0,
            "wrangler_starts": self.wrangler_starts,
            "workerds": format!("{:?}", evidence::workerds(&self.root, self.port)),
        });
        let metadata = fs::write(self.root.join("RUNTIME.json"), runtime.to_string())
            .err()
            .map(|error| format!("runtime metadata NOT written: {error}"))
            .unwrap_or_default();
        let kept = format!("{}\n{metadata}", evidence::keep_line(&self.root, reason));
        let (count, wrangler_tail) = evidence::tail(&self.log_path, 60);
        format!(
            "real Worker on port {} at {reason}: process {exited:?}, {workerd}\n{}\n--- last {count} lines of the Wrangler log ---\n{wrangler_tail}\n{}\n{kept}",
            self.port,
            evidence::timeline(&self.root),
            evidence::workerd_tail(&self.root, self.port),
        )
    }

    /// Land bytes independently of an upload response, with the runtime
    /// stopped so its R2 cache cannot hide the newly written fixture.
    pub fn put_r2_fixture(&mut self, key: &str, bytes: &[u8]) -> Result<(), String> {
        self.stop_worker();
        let result = self.r2_put(key, bytes);
        let restart = self.spawn_worker();
        result.and(restart)
    }

    fn r2_put(&self, key: &str, bytes: &[u8]) -> Result<(), String> {
        let fixture_path = self.root.join(format!(
            "r2-fixture-{}-{}.bin",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::write(&fixture_path, bytes)
            .map_err(|error| format!("write R2 fixture {}: {error}", fixture_path.display()))?;
        let output = Command::new(&self.wrangler)
            .current_dir(&self.manifest_dir)
            .arg("r2")
            .arg("object")
            .arg("put")
            .arg(format!("engram-objects/{key}"))
            .arg("--file")
            .arg(&fixture_path)
            .arg("--local")
            .arg("--persist-to")
            .arg(&self.persist_dir)
            .arg("--config")
            .arg(self.manifest_dir.join("wrangler.toml"))
            .arg("--force")
            .env("CI", "1")
            .env("NO_COLOR", "1")
            .output()
            .map_err(|error| format!("run local R2 put: {error}"))?;
        let _ = fs::remove_file(&fixture_path);
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "local R2 fixture put failed with {}\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ))
        }
    }

    pub fn logs(&self) -> String {
        fs::read_to_string(&self.log_path)
            .unwrap_or_else(|error| format!("<cannot read Wrangler log: {error}>"))
    }
}

impl Drop for WorkerHarness {
    fn drop(&mut self) {
        // Cleanup below deletes the only record of why the runtime failed. A
        // test that panics because the Worker stopped answering would
        // otherwise report just "error sending request", with the Worker's
        // own exit status and log gone. So on a test failure, or when
        // Wrangler exited without the harness stopping it, keep the logs and
        // print the report first.
        let exited_unexpectedly = self.worker.as_mut().is_some_and(|worker| {
            matches!(
                worker
                    .child
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .try_wait(),
                Ok(Some(_))
            )
        });
        if std::thread::panicking() || exited_unexpectedly {
            let reason = if std::thread::panicking() {
                failure_reason()
            } else {
                "unexpected Wrangler exit".to_string()
            };
            eprintln!("{}", self.failure_report(&reason));
        }
        self.stop_worker();
        drop(self.jwks.take());
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct WorkerProcess {
    child: Arc<Mutex<Child>>,
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        let mut child = self.child.lock().unwrap_or_else(|p| p.into_inner());
        #[cfg(unix)]
        {
            processes::signal_group(child.id() as i32, libc::SIGTERM);
        }
        #[cfg(not(unix))]
        {
            let _ = child.kill();
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        #[cfg(unix)]
        {
            // A leader's exit says nothing about a descendant that ignored TERM.
            processes::signal_group(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

struct LocalJwks {
    address: SocketAddr,
    stop: Sender<()>,
    thread: Option<JoinHandle<()>>,
    /// Lets tests observe that the accept thread released the listening
    /// socket, without reconnecting to a port another test may have reused.
    #[cfg(test)]
    listener: Weak<TcpListener>,
}

impl LocalJwks {
    fn start() -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|error| format!("bind local JWKS server: {error}"))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("read local JWKS address: {error}"))?;
        let key = SigningKey::from_bytes(&JWT_SEED);
        let body = format!(
            "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"use\":\"sig\",\"kid\":\"{JWT_KID}\",\"x\":\"{}\"}}]}}",
            engram_core::jwt::b64url_encode(&key.verifying_key().to_bytes())
        );
        let listener = Arc::new(listener);
        #[cfg(test)]
        let listener_probe = Arc::downgrade(&listener);
        let (stop_tx, stop_rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("engram-e2e-jwks".into())
            .spawn(move || {
                while let Ok((mut stream, _)) = listener.accept() {
                    if stop_rx.try_recv().is_ok() {
                        break;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let mut request = [0u8; 2048];
                    let _ = stream.read(&mut request);
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes());
                }
            })
            .map_err(|error| format!("start local JWKS thread: {error}"))?;
        Ok(Self {
            address,
            stop: stop_tx,
            thread: Some(thread),
            #[cfg(test)]
            listener: listener_probe,
        })
    }

    fn url(&self) -> String {
        format!("http://{}/jwks.json", self.address)
    }
}

impl Drop for LocalJwks {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        // Wake the blocking accept after publishing shutdown. The wakeup is
        // consumed before request handling, so it creates no synthetic request.
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = join_test_thread(thread);
        }
    }
}

pub struct WorkerClient {
    http: Client,
    base_url: String,
    account_jwt: String,
    worker_token: Option<String>,
    nonce_counter: u64,
    worker: Option<Weak<Mutex<Child>>>,
    log_path: PathBuf,
    runtime_gate: Option<Arc<RuntimeGate>>,
}

pub enum V2Credential {
    AccountJwt,
    WorkerToken,
    None,
}

impl WorkerClient {
    fn new(
        base_url: String,
        account_jwt: String,
        worker: Option<Weak<Mutex<Child>>>,
        log_path: PathBuf,
    ) -> Result<Self, String> {
        let http = local_http_client()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|error| format!("build Worker HTTP client: {error}"))?;
        Ok(Self {
            http,
            base_url,
            account_jwt,
            worker_token: None,
            nonce_counter: 0,
            runtime_gate: None,
            worker,
            log_path,
        })
    }

    pub fn account_jwt(&self) -> &str {
        &self.account_jwt
    }

    pub fn worker_token(&self) -> Option<&str> {
        self.worker_token.as_deref()
    }

    pub fn post_v2_bytes(
        &self,
        account_id: [u8; 16],
        route: &str,
        body: Vec<u8>,
        credential: V2Credential,
    ) -> Result<HttpResponse, String> {
        let request = self
            .http
            .post(format!(
                "{}/a/{}/{}",
                self.base_url,
                hex(&account_id),
                route.trim_start_matches('/')
            ))
            .header("content-type", "application/octet-stream")
            .body(body);
        self.send_with_v2_credential(request, credential)
    }

    pub fn post_v2_with_header(
        &self,
        account_id: [u8; 16],
        route: &str,
        body: &serde_json::Value,
        credential: V2Credential,
        name: &str,
        value: &str,
    ) -> Result<HttpResponse, String> {
        let request = self
            .http
            .post(format!(
                "{}/a/{}/{}",
                self.base_url,
                hex(&account_id),
                route.trim_start_matches('/')
            ))
            .header("content-type", "application/json")
            .header(name, value)
            .body(body.to_string());
        self.send_with_v2_credential(request, credential)
    }

    pub fn post_v2(
        &self,
        account_id: [u8; 16],
        route: &str,
        body: &serde_json::Value,
        credential: V2Credential,
    ) -> Result<HttpResponse, String> {
        self.post_v2_with_timeout(account_id, route, body, credential, Duration::from_secs(15))
    }

    /// Override the deadline for one request, without retrying or changing the
    /// client's other deadlines. Cold enrollment setup can need extra time on
    /// a contended build host; operations under test keep the ordinary deadline.
    pub fn post_v2_with_timeout(
        &self,
        account_id: [u8; 16],
        route: &str,
        body: &serde_json::Value,
        credential: V2Credential,
        timeout: Duration,
    ) -> Result<HttpResponse, String> {
        let request = self.v2_post_request(account_id, route, body, timeout);
        self.send_with_v2_credential(request, credential)
    }

    fn v2_post_request(
        &self,
        account_id: [u8; 16],
        route: &str,
        body: &serde_json::Value,
        timeout: Duration,
    ) -> RequestBuilder {
        self.http
            .post(format!(
                "{}/a/{}/{}",
                self.base_url,
                hex(&account_id),
                route.trim_start_matches('/')
            ))
            .header("content-type", "application/json")
            .body(body.to_string())
            .timeout(timeout)
    }

    pub fn delete_v2(
        &self,
        account_id: [u8; 16],
        route: &str,
        credential: V2Credential,
    ) -> Result<HttpResponse, String> {
        let request = self.http.delete(format!(
            "{}/a/{}/{}",
            self.base_url,
            hex(&account_id),
            route.trim_start_matches('/')
        ));
        self.send_with_v2_credential(request, credential)
    }

    pub fn get_v2_with_header(
        &self,
        account_id: [u8; 16],
        route: &str,
        credential: V2Credential,
        name: &str,
        value: &str,
    ) -> Result<HttpResponse, String> {
        let request = self
            .http
            .get(format!(
                "{}/a/{}/{}",
                self.base_url,
                hex(&account_id),
                route.trim_start_matches('/')
            ))
            .header(name, value);
        self.send_with_v2_credential(request, credential)
    }

    pub fn get_v2(
        &self,
        account_id: [u8; 16],
        route: &str,
        credential: V2Credential,
    ) -> Result<HttpResponse, String> {
        let request = self.http.get(format!(
            "{}/a/{}/{}",
            self.base_url,
            hex(&account_id),
            route.trim_start_matches('/')
        ));
        self.send_with_v2_credential(request, credential)
    }

    fn send_with_v2_credential(
        &self,
        request: RequestBuilder,
        credential: V2Credential,
    ) -> Result<HttpResponse, String> {
        let request = match credential {
            V2Credential::AccountJwt => request.bearer_auth(&self.account_jwt),
            V2Credential::WorkerToken => request.bearer_auth(
                self.worker_token
                    .as_deref()
                    .ok_or_else(|| "worker token has not been minted".to_string())?,
            ),
            V2Credential::None => request,
        };
        self.send(request)
    }

    pub fn mint_worker_token(
        &mut self,
        account_id: [u8; 16],
        device: &SigningKey,
        control_head: [u8; 32],
        account_generation: u32,
    ) -> Result<(), String> {
        self.mint_worker_token_with_timeout(
            account_id,
            device,
            control_head,
            account_generation,
            Duration::from_secs(15),
        )
    }

    /// Mint a setup token with a per-request deadline, leaving subsequent
    /// authenticated operations on the client's ordinary deadline.
    pub fn mint_worker_token_with_timeout(
        &mut self,
        account_id: [u8; 16],
        device: &SigningKey,
        control_head: [u8; 32],
        account_generation: u32,
        timeout: Duration,
    ) -> Result<(), String> {
        let context = engram_core::client_ops::OpContext {
            account_id,
            control_head,
            account_generation,
            expiry_do_ms: now_ms().saturating_add(120_000),
        };
        let idempotency = self.next_idempotency();
        let nonce = self.next_nonce();
        let body = engram_core::client_ops::device_auth(
            device,
            &context,
            "engram-worker",
            900,
            idempotency,
            nonce,
        )?;
        let response = self.send(
            self.http
                .post(format!("{}/a/{}/auth", self.base_url, hex(&account_id)))
                .body(body)
                .timeout(timeout),
        )?;
        if response.status != 200 {
            return Err(format!(
                "device-auth returned {}: {}",
                response.status,
                response.text()
            ));
        }
        let value = response.json()?;
        self.worker_token = value["token"]
            .as_str()
            .or_else(|| value["workerToken"].as_str())
            .map(str::to_string);
        if self.worker_token.is_none() {
            return Err("device-auth response did not contain a worker token".into());
        }
        Ok(())
    }

    pub fn post_device_auth(
        &self,
        account_id: [u8; 16],
        body: Vec<u8>,
    ) -> Result<HttpResponse, String> {
        self.send(
            self.http
                .post(format!("{}/a/{}/auth", self.base_url, hex(&account_id)))
                .body(body),
        )
    }

    pub fn post_signed_operation(
        &self,
        account_id: [u8; 16],
        body: Vec<u8>,
    ) -> Result<HttpResponse, String> {
        self.send(
            self.authorized(
                self.http
                    .post(format!("{}/account/{}/op", self.base_url, hex(&account_id))),
                false,
            )
            .body(body),
        )
    }

    #[allow(dead_code)]
    pub fn post_reclamation(
        &self,
        account_id: [u8; 16],
        body: &serde_json::Value,
    ) -> Result<HttpResponse, String> {
        self.send(
            self.authorized(
                self.http.post(format!(
                    "{}/account/{}/reclamation",
                    self.base_url,
                    hex(&account_id)
                )),
                true,
            )
            .header("content-type", "application/json")
            .body(serde_json::to_vec(body).map_err(|error| error.to_string())?),
        )
    }

    pub fn post_account_signed_operation(
        &self,
        account_id: [u8; 16],
        body: Vec<u8>,
    ) -> Result<HttpResponse, String> {
        self.send(
            self.authorized(
                self.http
                    .post(format!("{}/account/{}/op", self.base_url, hex(&account_id))),
                true,
            )
            .body(body),
        )
    }

    /// Post a signed operation carrying an engram-enable attestation header.
    ///
    /// The edge cannot forward the inbound request object, so it rebuilds one
    /// and copies selected headers. Anything omitted from that copy vanishes
    /// silently: the Durable Object sees absence, not a mismatch. This is the
    /// only client surface that can observe whether the header survived the
    /// rebuild, because the DO verifies the attestation on its own side.
    pub fn post_account_signed_operation_with_attestation(
        &self,
        account_id: [u8; 16],
        body: Vec<u8>,
        attestation: &str,
    ) -> Result<HttpResponse, String> {
        self.send(
            self.authorized(
                self.http
                    .post(format!("{}/account/{}/op", self.base_url, hex(&account_id))),
                true,
            )
            .header("x-engram-enable-attestation", attestation)
            .body(body),
        )
    }

    pub fn purge_execute_with_worker_token(
        &self,
        account_id: [u8; 16],
        cursor: Option<&str>,
    ) -> Result<HttpResponse, String> {
        let mut request = self.http.delete(format!(
            "{}/account/{}/purge",
            self.base_url,
            hex(&account_id)
        ));
        if let Some(cursor) = cursor {
            request = request.query(&[("cursor", cursor)]);
        }
        self.send(self.authorized(request, false))
    }

    pub fn state(&self, account_id: [u8; 16]) -> Result<HttpResponse, String> {
        self.send(
            self.authorized(
                self.http
                    .get(format!("{}/a/{}/state", self.base_url, hex(&account_id))),
                false,
            ),
        )
    }

    pub fn retain_test_row(&self, account_id: [u8; 16]) -> Result<HttpResponse, String> {
        self.send(self.authorized(
            self.http.get(format!(
                "{}/account/{}/state?test_retain=1",
                self.base_url,
                hex(&account_id)
            )),
            false,
        ))
    }

    /// Make the account object panic on purpose (the test binding only), so a
    /// trial can check that the panic's message reaches the runtime log.
    pub fn panic_test_object(&self, account_id: [u8; 16]) -> Result<HttpResponse, String> {
        self.send(self.authorized(
            self.http.get(format!(
                "{}/a/{}/state?test_panic=1",
                self.base_url,
                hex(&account_id)
            )),
            false,
        ))
    }

    pub fn session_reseed_status(&self, account_id: [u8; 16]) -> Result<HttpResponse, String> {
        self.send(self.authorized(
            self.http.get(format!(
                "{}/account/{}/session-reseed-status",
                self.base_url,
                hex(&account_id)
            )),
            false,
        ))
    }

    pub fn registry_projection(
        &self,
        account_id: [u8; 16],
        device: [u8; 16],
    ) -> Result<HttpResponse, String> {
        self.send(self.authorized(
            self.http.get(format!(
                "{}/account/{}/registry-projection?device={}",
                self.base_url,
                hex(&account_id),
                hex(&device),
            )),
            false,
        ))
    }

    pub fn gc_snapshot(
        &self,
        account_id: [u8; 16],
        lease_id: [u8; 16],
        cursor: Option<[u8; 16]>,
        previous_digest: [u8; 32],
        page_size: usize,
    ) -> Result<HttpResponse, String> {
        let mut url = format!(
            "{}/account/{}/gc-snapshot?lease={}&previousDigest={}&pageSize={page_size}",
            self.base_url,
            hex(&account_id),
            hex(&lease_id),
            hex(&previous_digest)
        );
        if let Some(cursor) = cursor {
            url.push_str("&cursor=");
            url.push_str(&hex(&cursor));
        }
        self.send(self.authorized(self.http.get(url), false))
    }

    pub fn get_chain(&self, account_id: [u8; 16], from_seq: u64) -> Result<HttpResponse, String> {
        self.send(self.authorized(
            self.http.get(format!(
                "{}/account/{}/chain?from={from_seq}",
                self.base_url,
                hex(&account_id)
            )),
            false,
        ))
    }

    pub fn put_gc_plan_preimage(
        &self,
        account_id: [u8; 16],
        digest: &str,
        body: &[u8],
    ) -> Result<HttpResponse, String> {
        self.send(
            self.authorized(
                self.http.put(format!(
                    "{}/account/{}/gc-plan-preimage/{digest}",
                    self.base_url,
                    hex(&account_id)
                )),
                false,
            )
            .body(body.to_vec()),
        )
    }

    pub fn get_gc_plan(&self, account_id: [u8; 16], digest: &str) -> Result<HttpResponse, String> {
        self.send(self.authorized(
            self.http.get(format!(
                "{}/account/{}/gc-plan/{digest}",
                self.base_url,
                hex(&account_id)
            )),
            false,
        ))
    }

    pub fn put_wrapper(
        &self,
        locator: &[u8; 32],
        wire: &[u8],
        credential: V2Credential,
    ) -> Result<HttpResponse, String> {
        let request = self
            .http
            .put(format!("{}/wrapper/{}", self.base_url, hex(locator)))
            .body(wire.to_vec());
        self.send_with_v2_credential(request, credential)
    }

    pub fn get_wrapper(
        &self,
        locator: &[u8; 32],
        credential: V2Credential,
    ) -> Result<HttpResponse, String> {
        let request = self
            .http
            .get(format!("{}/wrapper/{}", self.base_url, hex(locator)));
        self.send_with_v2_credential(request, credential)
    }

    pub fn put_object(
        &self,
        object_id: &str,
        wire: &[u8],
        authority: Option<(
            &engram_core::client_ops::ClaimReceipt,
            &[engram_core::client_ops::PublishClaim],
        )>,
    ) -> Result<HttpResponse, String> {
        let domain = authority.map(|(receipt, _)| match receipt.domain {
            engram_core::client_ops::ReceiptDomain::Publish => "publish",
            engram_core::client_ops::ReceiptDomain::Session => "session",
        });
        self.put_object_with_domain(object_id, wire, authority, domain)
    }

    pub fn put_object_with_domain(
        &self,
        object_id: &str,
        wire: &[u8],
        authority: Option<(
            &engram_core::client_ops::ClaimReceipt,
            &[engram_core::client_ops::PublishClaim],
        )>,
        domain: Option<&str>,
    ) -> Result<HttpResponse, String> {
        let mut request = self.authorized(
            self.http.put(format!("{}/o/{object_id}", self.base_url)),
            false,
        );
        if let Some(domain) = domain {
            request = request.header("x-engram-claim-domain", domain);
        }
        if let Some((receipt, claims)) = authority {
            let receipt = serde_json::to_vec(receipt).map_err(|error| error.to_string())?;
            let claims = serde_json::to_vec(claims).map_err(|error| error.to_string())?;
            request = request
                .header(
                    "x-engram-claim-receipt",
                    engram_core::jwt::b64url_encode(&receipt),
                )
                .header(
                    "x-engram-claim-batch",
                    engram_core::jwt::b64url_encode(&claims),
                );
        }
        self.send(request.body(wire.to_vec()))
    }

    pub fn get_object(&self, object_id: &str) -> Result<HttpResponse, String> {
        self.send(self.authorized(
            self.http.get(format!("{}/o/{object_id}", self.base_url)),
            false,
        ))
    }

    pub fn drain_gc_deletes(&self, account_id: [u8; 16]) -> Result<HttpResponse, String> {
        self.send(self.authorized(
            self.http.post(format!(
                "{}/account/{}/gc-delete",
                self.base_url,
                hex(&account_id)
            )),
            true,
        ))
    }

    pub fn next_nonce(&mut self) -> [u8; 24] {
        self.nonce_counter = self.nonce_counter.saturating_add(1);
        let mut value = [0u8; 24];
        value[..8].copy_from_slice(&self.nonce_counter.to_le_bytes());
        value[8..16].copy_from_slice(&now_ms().to_le_bytes());
        value[16..].copy_from_slice(&(!self.nonce_counter).to_le_bytes());
        value
    }

    fn next_idempotency(&mut self) -> [u8; 16] {
        let nonce = self.next_nonce();
        nonce[..16].try_into().expect("idempotency slice length")
    }

    fn authorized(&self, request: RequestBuilder, account_only: bool) -> RequestBuilder {
        let bearer = if account_only {
            &self.account_jwt
        } else {
            self.worker_token.as_ref().unwrap_or(&self.account_jwt)
        };
        request.bearer_auth(bearer)
    }

    /// The error for a request that failed. If the runtime this client was
    /// made for failed under it (Wrangler exited, or a workerd it started has
    /// exited), the logs are kept and the error says so, names the scenario,
    /// and carries the runtime's own last output; otherwise it is just
    /// `plain`.
    fn request_failure(&self, plain: String) -> String {
        // Only a runtime the harness still owns counts: after a deliberate
        // stop or restart the old handle no longer upgrades.
        let Some(worker) = self.worker.as_ref().and_then(Weak::upgrade) else {
            return plain;
        };
        let root = self.log_path.parent().unwrap_or(Path::new("."));
        let port = self
            .base_url
            .rsplit(':')
            .next()
            .and_then(|port| port.parse().ok())
            .unwrap_or(0);
        // A dying workerd drops its connections before its parent reaps it,
        // and until then it still counts as alive; so a request can fail a
        // moment before the death is visible. Look again for up to a second.
        // Only a failed request against a runtime the harness still owns
        // pays this.
        let deadline = Instant::now() + Duration::from_secs(1);
        let exited = loop {
            let exited = worker.lock().unwrap_or_else(|p| p.into_inner()).try_wait();
            if matches!(exited, Ok(Some(_)))
                || evidence::dead_workerd(root, port).is_some()
                || Instant::now() >= deadline
            {
                break exited;
            }
            thread::sleep(Duration::from_millis(50));
        };
        let what = match exited {
            Ok(Some(status)) => format!("local Worker runtime exited ({status})"),
            // Wrangler can outlive its workerd for a while, or replace it; a
            // dead workerd is the runtime failing all the same.
            _ => match evidence::dead_workerd(root, port) {
                Some(pid) => format!(
                    "local Worker runtime's workerd (pid {pid}) has exited, Wrangler still running; {plain};"
                ),
                None => return plain,
            },
        };
        let (count, tail) = evidence::tail(&self.log_path, 60);
        let thread = thread::current();
        let scenario = SCENARIO
            .get()
            .or_else(|| thread.name())
            .unwrap_or("unknown scenario");
        let kept = evidence::keep_line(root, &format!("Worker request failed during {scenario}"));
        format!(
            "{what} during {scenario}; last runtime restart owner: {}\n{}\n--- last {count} lines of the Wrangler log ---\n{tail}\n{}\n{kept}",
            self.runtime_gate.as_ref().map_or("untracked standalone runtime", |gate| gate.restart_owner()),
            evidence::timeline(root),
            evidence::workerd_tail(root, port)
        )
    }

    fn send(&self, request: RequestBuilder) -> Result<HttpResponse, String> {
        let request = request.build().map_err(|error| error.to_string())?;
        let setup = request
            .timeout()
            .is_some_and(|timeout| *timeout > Duration::from_secs(15));
        let method = request.method().to_string();
        let path = request.url().path().to_string();
        let started = Instant::now();
        let response = self.http.execute(request).map_err(|error| {
            self.request_failure(transport_failure(
                "Worker request failed",
                &error,
                &self.base_url,
            ))
        })?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        // The runtime can die after the headers and before the body.
        let body = response
            .bytes()
            .map_err(|error| {
                self.request_failure(transport_failure(
                    "read Worker response",
                    &error,
                    &self.base_url,
                ))
            })?
            .to_vec();
        let response = HttpResponse {
            status,
            headers,
            body,
            method,
            path,
            elapsed: started.elapsed(),
        };
        if setup {
            if let Some(diagnostic) = slow_setup_diagnostic(&response) {
                eprintln!("{diagnostic}");
            }
        }
        Ok(response)
    }
}

fn slow_setup_diagnostic(response: &HttpResponse) -> Option<String> {
    if response.elapsed <= Duration::from_secs(15) || !(200..300).contains(&response.status) {
        return None;
    }
    let thread = thread::current();
    let scenario = SCENARIO
        .get()
        .or_else(|| thread.name())
        .unwrap_or("unknown scenario");
    Some(format!(
        "real_worker harness: slow setup during {scenario}: {} {} succeeded with HTTP {} after {:?}",
        response.method, response.path, response.status, response.elapsed,
    ))
}

/// HTTP transport for local-runtime tests, including raw route probes.
/// Production clients deliberately do not use this builder.
pub fn local_http_client() -> reqwest::blocking::ClientBuilder {
    let mut headers = reqwest::header::HeaderMap::new();
    // workerd can close a connection after an unread request body is refused.
    // Immediate reuse then resets the next POST; explicit close prevents reuse
    // without replaying a mutation whose outcome may be unknown.
    headers.insert(
        reqwest::header::CONNECTION,
        reqwest::header::HeaderValue::from_static("close"),
    );
    Client::builder()
        .no_proxy()
        .default_headers(headers)
        // Zero idle capacity discards a socket after its response, even when
        // workerd omits the Connection: close response header.
        .pool_max_idle_per_host(0)
        // Keep a 2 s idle limit if an experiment re-enables caching: it retires
        // sockets before workerd's HTTP server closes them after 5 s idle.
        .pool_idle_timeout(Duration::from_secs(2))
}

fn transport_failure(context: &str, error: &reqwest::Error, destination: &str) -> String {
    use std::error::Error;
    let mut chain = format!("{error:?}");
    let mut source = error.source();
    while let Some(cause) = source {
        chain.push_str(&format!("\ncaused by: {cause}"));
        source = cause.source();
    }
    // Reqwest does not expose a failed connection's local socket. Preserve the
    // process's live TCP local/remote addresses and ports; a closed socket
    // will be absent rather than incorrectly attributed to another connection.
    let sockets = Command::new("lsof")
        .args(["-nP", "-a", "-p", &std::process::id().to_string(), "-iTCP"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_else(|error| format!("socket snapshot unavailable: {error}"));
    format!("{context}: {error}; at {}; destination={destination}; pid={}\n{chain}\nTCP socket snapshot (closed sockets may be absent):\n{sockets}", evidence::now_utc(), std::process::id())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn mint_account_jwt(account_id: [u8; 16]) -> String {
    let key = SigningKey::from_bytes(&JWT_SEED);
    let iat = now_ms() / 1_000;
    let header = format!(r#"{{"alg":"EdDSA","kid":"{JWT_KID}"}}"#);
    let payload = format!(
        r#"{{"iss":"https://account.cortexkit.io","aud":"cortexkit-fed","sub":"{}","iat":{iat},"exp":{}}}"#,
        hex(&account_id),
        iat + 900
    );
    let signing_input = format!(
        "{}.{}",
        engram_core::jwt::b64url_encode(header.as_bytes()),
        engram_core::jwt::b64url_encode(payload.as_bytes())
    );
    let signature = key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        engram_core::jwt::b64url_encode(&signature.to_bytes())
    )
}

// Miniflare names each SQLite file after the opaque Durable Object ID and
// records the original `id_from_name` input inside that database. Matching the
// stored account name scopes fault injection before any application row is read.
pub fn open_account_do(
    persist_dir: &Path,
    account_id: [u8; 16],
) -> Result<(Connection, PathBuf), String> {
    open_named_do(persist_dir, &hex(&account_id))
}

fn open_named_do(persist_dir: &Path, account_name: &str) -> Result<(Connection, PathBuf), String> {
    let mut files = Vec::new();
    collect_files(persist_dir, &mut files)?;
    let mut matched = None;
    for file in files {
        if file.extension().and_then(|extension| extension.to_str()) != Some("sqlite") {
            continue;
        }
        let connection = match Connection::open_with_flags(
            &file,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(connection) => connection,
            Err(_) => continue,
        };
        let stored_name = connection
            .query_row(
                "SELECT name FROM __miniflare_do_name WHERE id=1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional();
        if !matches!(stored_name, Ok(Some(ref name)) if name == account_name) {
            continue;
        }
        if matched.is_some() {
            return Err(format!(
                "account Durable Object {account_name} matched more than one local database"
            ));
        }
        matched = Some((connection, file));
    }
    matched.ok_or_else(|| {
        format!("account Durable Object {account_name} was not found in local persistence")
    })
}

/// Parameterized fixture generator producing Miniflare object row fixtures at scale
/// (e.g. 5k, 50k, >=250k rows). Never executed against live accounts.
pub fn generate_scale_fixture(
    persist_dir: &Path,
    account_id: [u8; 16],
    row_count: usize,
) -> Result<usize, String> {
    let (mut connection, _) = open_account_do(persist_dir, account_id)?;
    let tx = connection.transaction().map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT OR REPLACE INTO objects (object_id, object_type, state, wire_bytes, wire_b3, upload_seq, pin_count)
                 VALUES (?1, 1, 1, ?2, ?3, ?4, 0)",
            )
            .map_err(|e| e.to_string())?;

        let dummy_wire = vec![0u8; 1024];
        let dummy_b3 = [0x5Au8; 32];
        for i in 0..row_count {
            let mut obj_id = [0u8; 16];
            let bytes = (i as u64).to_be_bytes();
            obj_id[8..16].copy_from_slice(&bytes);
            let seq_bytes = (i as u64).to_be_bytes();
            stmt.execute(params![
                obj_id.to_vec(),
                dummy_wire,
                dummy_b3.to_vec(),
                seq_bytes.to_vec()
            ])
            .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(row_count)
}

/// Move every stored time the reclamation scheduler compares with "now"
/// `by_ms` into the past; see `WorkerHarness::age_account_clock`.
fn age_clock(connection: &Connection, by_ms: u64) -> Result<(), String> {
    let by = i64::try_from(by_ms).map_err(|_| "clock shift overflows i64".to_string())?;
    for statement in [
        "UPDATE v2_objects SET unreferenced_since=unreferenced_since-?1 WHERE unreferenced_since IS NOT NULL",
        "UPDATE v2_objects SET claim_expiry=claim_expiry-?1 WHERE claim_expiry IS NOT NULL",
        "UPDATE v2_generation_entries SET state_at=state_at-?1 WHERE state_at IS NOT NULL",
        "UPDATE v2_generations SET published_at=published_at-?1",
        "UPDATE v2_tasks SET deadline=deadline-?1",
        "UPDATE v2_reservations SET created_at=created_at-?1, expires_at=expires_at-?1",
        "UPDATE v2_pins SET created_at=created_at-?1, expires_at=expires_at-?1",
        "UPDATE v2_deletes SET scheduled_at=scheduled_at-?1",
    ] {
        connection
            .execute(statement, params![by])
            .map_err(|error| format!("age account clock: {statement}: {error}"))?;
    }
    let has_progress = connection.query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name='v2_session_claim_expiry_sweep'",[], |_| Ok(true)).optional().map_err(|error| error.to_string())?.unwrap_or(false);
    if has_progress {
        // The expiry sweep stores its next wake time and its cursor as claim
        // timestamps. Shift them back with the object claims, or the aged
        // claims stay behind the cursor and never expire in the fixture.
        connection.execute("UPDATE v2_session_claim_expiry_sweep SET value=json_set(value,'$.wake_at',MAX(0,json_extract(value,'$.wake_at')-?1),'$.after[0]',MAX(0,json_extract(value,'$.after[0]')-?1))",params![by]).map_err(|error| error.to_string())?;
    }
    Ok(())
}

// Both failures matter: a bad SQL action must not hide a failed restart, and
// callers that handle the returned error still need its cause in captured logs.
fn finish_offline_operation<T>(
    operation: &str,
    result: Result<T, String>,
    restart: Result<(), String>,
) -> Result<T, String> {
    let result = match (result, restart) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(format!("{operation}: {error}")),
        (Ok(_), Err(error)) => Err(format!("{operation}: restart failed: {error}")),
        (Err(error), Err(restart)) => Err(format!(
            "{operation}: {error}; restart also failed: {restart}"
        )),
    };
    if let Err(error) = &result {
        eprintln!("real_worker harness: {error}");
    }
    result
}

/// Run a read-only query, returning every column as text (blobs as hex).
fn read_rows(connection: &Connection, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
    use rusqlite::types::ValueRef;
    let mut statement = connection
        .prepare(sql)
        .map_err(|error| format!("prepare {sql}: {error}"))?;
    let width = statement.column_count();
    let mut rows = statement
        .query([])
        .map_err(|error| format!("query {sql}: {error}"))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
        let mut values = Vec::with_capacity(width);
        for index in 0..width {
            values.push(
                match row.get_ref(index).map_err(|error| error.to_string())? {
                    ValueRef::Null => None,
                    ValueRef::Integer(value) => Some(value.to_string()),
                    ValueRef::Real(value) => Some(value.to_string()),
                    ValueRef::Text(value) => Some(String::from_utf8_lossy(value).into_owned()),
                    ValueRef::Blob(value) => Some(hex(value)),
                },
            );
        }
        out.push(values);
    }
    Ok(out)
}

fn expire_reservation_in_local_do(
    persist_dir: &Path,
    account_id: [u8; 16],
    pub_id: [u8; 16],
    attempt: u32,
) -> Result<(), String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let has_v2_reservations = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='v2_reservations')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    if has_v2_reservations {
        let updated = connection
            .execute(
                "UPDATE v2_reservations SET expires_at=0 WHERE pub_id=?1",
                params![pub_id.to_vec()],
            )
            .map_err(|error| format!("expire v2 reservation in {}: {error}", file.display()))?;
        connection
            .execute("UPDATE v2_tasks SET deadline=0 WHERE kind=11", [])
            .map_err(|error| {
                format!("expire v2 publication task in {}: {error}", file.display())
            })?;
        return if updated == 1 {
            Ok(())
        } else {
            Err(format!(
                "expected exactly one local v2 reservation row in account {account_name}, updated {updated}"
            ))
        };
    }
    let has_reservations = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='reservations')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let updated = if has_reservations {
        connection
            .execute(
                "UPDATE reservations SET expires_at_ms=?1 WHERE pub_id=?2 AND attempt=?3",
                params![vec![0u8; 8], pub_id.to_vec(), attempt as i64],
            )
            .map_err(|error| format!("expire reservation in {}: {error}", file.display()))?
    } else {
        0
    };
    if updated == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected exactly one local Durable Object reservation row in account {account_name}, updated {updated}"
        ))
    }
}

fn update_head_cas_object_field(
    persist_dir: &Path,
    account_id: [u8; 16],
    object_id: [u8; 16],
    field: &str,
    value: i64,
) -> Result<(), String> {
    if !matches!(field, "state" | "pin_count") {
        return Err("unsupported head CAS object field".into());
    }
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let query = format!("UPDATE objects SET {field}=?1 WHERE object_id=?2");
    let updated = connection
        .execute(&query, params![value, object_id.to_vec()])
        .map_err(|error| format!("update head CAS object in {}: {error}", file.display()))?;
    if updated == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected exactly one head CAS object row update in account {account_name}, updated {updated}"
        ))
    }
}

fn mismatch_head_cas_binding_attempt(
    persist_dir: &Path,
    account_id: [u8; 16],
    object_id: [u8; 16],
) -> Result<(), String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let binding = connection
        .query_row(
            "SELECT binding FROM objects WHERE object_id=?1",
            params![object_id.to_vec()],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()
        .map_err(|error| format!("read head CAS binding in {}: {error}", file.display()))?
        .flatten();
    let updated = if let Some(binding) = binding {
        let mut binding: Value = serde_json::from_slice(&binding)
            .map_err(|error| format!("decode head CAS binding: {error}"))?;
        let attempt = binding["attempt"]
            .as_u64()
            .ok_or_else(|| "head CAS binding has no numeric attempt".to_string())?;
        binding["attempt"] = (attempt.saturating_add(1)).into();
        let binding = serde_json::to_vec(&binding)
            .map_err(|error| format!("encode head CAS binding: {error}"))?;
        connection
            .execute(
                "UPDATE objects SET binding=?1 WHERE object_id=?2",
                params![binding, object_id.to_vec()],
            )
            .map_err(|error| format!("write mismatched head CAS binding: {error}"))?
    } else {
        0
    };
    if updated == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected exactly one head CAS binding update in account {account_name}, updated {updated}"
        ))
    }
}

fn read_head_cas_persistence(
    persist_dir: &Path,
    account_id: [u8; 16],
    device: [u8; 16],
    pub_id: [u8; 16],
    attempt: u32,
    pins: &[[u8; 16]],
) -> Result<HeadCasPersistence, String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let reservation_state = connection
        .query_row(
            "SELECT state FROM reservations WHERE pub_id=?1 AND attempt=?2",
            params![pub_id.to_vec(), attempt as i64],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|error| {
            format!(
                "read head CAS reservation in account {account_name} ({}): {error}",
                file.display()
            )
        })?;
    if reservation_state.is_none() {
        return Err(format!(
            "head CAS reservation was not found in account {account_name}"
        ));
    }
    let head_object = connection
        .query_row(
            "SELECT object_id FROM heads WHERE device_pseudonym=?1",
            params![device.to_vec()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(|error| format!("read persisted head: {error}"))?
        .map(|value| {
            value
                .try_into()
                .map_err(|_| "persisted head object id has wrong width".to_string())
        })
        .transpose()?;
    let reservation_pin_rows = connection
        .query_row(
            "SELECT COUNT(*) FROM reservation_pins WHERE pub_id=?1 AND attempt=?2",
            params![pub_id.to_vec(), attempt as i64],
            |row| row.get(0),
        )
        .map_err(|error| format!("count persisted reservation pins: {error}"))?;
    let reservation_upload_rows = connection
        .query_row(
            "SELECT COUNT(*) FROM reservation_uploads WHERE pub_id=?1 AND attempt=?2",
            params![pub_id.to_vec(), attempt as i64],
            |row| row.get(0),
        )
        .map_err(|error| format!("count persisted reservation uploads: {error}"))?;
    let pin_counts = pins
        .iter()
        .map(|pin| {
            connection
                .query_row(
                    "SELECT pin_count FROM objects WHERE object_id=?1",
                    params![pin.to_vec()],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(|error| format!("read persisted pin count: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(HeadCasPersistence {
        head_object,
        reservation_state,
        reservation_pin_rows,
        reservation_upload_rows,
        pin_counts,
    })
}

fn read_object_reserve_persistence(
    persist_dir: &Path,
    account_id: [u8; 16],
    pub_id: [u8; 16],
    attempt: u32,
    pins: &[[u8; 16]],
    objects: &[[u8; 16]],
) -> Result<ObjectReservePersistence, String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let has_reservations = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='reservations')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let reservation = if has_reservations {
        connection
            .query_row(
                "SELECT state,reserved_bytes FROM reservations WHERE pub_id=?1 AND attempt=?2",
                params![pub_id.to_vec(), attempt as i64],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(|error| {
                format!(
                    "read object reserve row in account {account_name} ({}): {error}",
                    file.display()
                )
            })?
    } else {
        None
    };
    let Some((reservation_state, reserved_bytes)) = reservation else {
        return Err(format!(
            "object reserve row was not found in account {account_name}"
        ));
    };
    let reserved_bytes = reserved_bytes
        .try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| "object reserve byte count has wrong width".to_string())?;
    let reservation_pin_rows = connection
        .query_row(
            "SELECT COUNT(*) FROM reservation_pins WHERE pub_id=?1 AND attempt=?2",
            params![pub_id.to_vec(), attempt as i64],
            |row| row.get(0),
        )
        .map_err(|error| format!("count object reserve pins: {error}"))?;
    let reservation_upload_rows = connection
        .query_row(
            "SELECT COUNT(*) FROM reservation_uploads WHERE pub_id=?1 AND attempt=?2",
            params![pub_id.to_vec(), attempt as i64],
            |row| row.get(0),
        )
        .map_err(|error| format!("count object reserve uploads: {error}"))?;
    let register_payload: Vec<u8> = connection
        .query_row("SELECT payload FROM registers WHERE id=1", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("read object reserve register: {error}"))?;
    let register: Value = serde_json::from_slice(&register_payload)
        .map_err(|error| format!("decode object reserve register: {error}"))?;
    let used_bytes = register["used_bytes"]
        .as_u64()
        .ok_or_else(|| "object reserve register has no used_bytes".to_string())?;
    let pin_counts = pins
        .iter()
        .map(|object_id| {
            connection
                .query_row(
                    "SELECT pin_count FROM objects WHERE object_id=?1",
                    params![object_id.to_vec()],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(|error| format!("read object reserve pin count: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let object_states = objects
        .iter()
        .map(|object_id| {
            connection
                .query_row(
                    "SELECT state FROM objects WHERE object_id=?1",
                    params![object_id.to_vec()],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(|error| format!("read object reserve object state: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let pending_delete_rows = connection
        .query_row("SELECT COUNT(*) FROM pending_r2_delete", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("count object reserve delete rows: {error}"))?;
    Ok(ObjectReservePersistence {
        reservation_state,
        reserved_bytes,
        reservation_pin_rows,
        reservation_upload_rows,
        used_bytes,
        pin_counts,
        object_states,
        pending_delete_rows,
    })
}

fn read_journal_intents(
    persist_dir: &Path,
    account_id: [u8; 16],
    device: [u8; 16],
) -> Result<Vec<(u64, [u8; 16], u8)>, String> {
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let mut statement = connection
        .prepare(
            "SELECT intent_seq,object_id,kind FROM journal_intents WHERE device_id=?1 ORDER BY intent_seq",
        )
        .map_err(|error| format!("prepare journal intent read in {}: {error}", file.display()))?;
    let rows = statement
        .query_map(params![device.to_vec()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(|error| format!("read journal intents in {}: {error}", file.display()))?;
    rows.map(|row| {
        let (seq, object_id, kind) =
            row.map_err(|error| format!("decode journal intent SQL row: {error}"))?;
        let seq = seq
            .try_into()
            .map(u64::from_be_bytes)
            .map_err(|_| "journal intent sequence has wrong width".to_string())?;
        let object_id = object_id
            .try_into()
            .map_err(|_| "journal intent object id has wrong width".to_string())?;
        let kind = u8::try_from(kind)
            .map_err(|_| "journal intent kind is outside the wire range".to_string())?;
        Ok((seq, object_id, kind))
    })
    .collect()
}

fn update_object_field(
    persist_dir: &Path,
    account_id: [u8; 16],
    object_id: [u8; 16],
    field: &str,
    value: i64,
) -> Result<(), String> {
    if !matches!(field, "state" | "pin_count" | "object_type") {
        return Err("unsupported object reserve field".into());
    }
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let query = format!("UPDATE objects SET {field}=?1 WHERE object_id=?2");
    let updated = connection
        .execute(&query, params![value, object_id.to_vec()])
        .map_err(|error| {
            format!(
                "update object reserve object in {}: {error}",
                file.display()
            )
        })?;
    if updated == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected exactly one object reserve row update in account {account_name}, updated {updated}"
        ))
    }
}

fn update_object_reserve_register(
    persist_dir: &Path,
    account_id: [u8; 16],
    locator: [u8; 16],
    field: &str,
    value: u64,
) -> Result<(), String> {
    if !matches!(
        field,
        "used_bytes" | "quota_bytes" | "pin_generation" | "gc_protection_generation"
    ) {
        return Err("unsupported object reserve register field".into());
    }
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let has_registers = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='registers')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let owns_locator = has_registers
        && connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE object_id=?1)",
                params![locator.to_vec()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            != 0;
    let updated = if owns_locator {
        let payload = connection
            .query_row("SELECT payload FROM registers WHERE id=1", [], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .optional()
            .map_err(|error| {
                format!(
                    "read object reserve register in {}: {error}",
                    file.display()
                )
            })?;
        if let Some(payload) = payload {
            let mut register: Value = serde_json::from_slice(&payload)
                .map_err(|error| format!("decode object reserve register for update: {error}"))?;
            register[field] = value.into();
            let payload = serde_json::to_vec(&register)
                .map_err(|error| format!("encode object reserve register update: {error}"))?;
            connection
                .execute(
                    "UPDATE registers SET payload=?1 WHERE id=1",
                    params![payload],
                )
                .map_err(|error| format!("update object reserve register: {error}"))?
        } else {
            0
        }
    } else {
        0
    };
    if updated == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected exactly one object reserve register update in account {account_name}, updated {updated}"
        ))
    }
}

fn insert_retired_object_id(
    persist_dir: &Path,
    account_id: [u8; 16],
    locator: [u8; 16],
    object_id: [u8; 16],
) -> Result<(), String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let has_table = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='retired_ids')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let owns_locator = has_table
        && connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE object_id=?1)",
                params![locator.to_vec()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            != 0;
    let inserted = if owns_locator {
        connection
            .execute(
                "INSERT OR IGNORE INTO retired_ids(object_id) VALUES(?1)",
                params![object_id.to_vec()],
            )
            .map_err(|error| {
                format!(
                    "insert retired object reserve id in {}: {error}",
                    file.display()
                )
            })?
    } else {
        0
    };
    if inserted == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected one retired object reserve row in account {account_name}, inserted {inserted}"
        ))
    }
}

fn poison_object_hydration(
    persist_dir: &Path,
    account_id: [u8; 16],
    object_id: [u8; 16],
    clear_mint_projection: bool,
) -> Result<(), String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let has_objects = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='objects')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let poisoned = if has_objects {
        connection
            .execute(
                "UPDATE objects SET wire_b3=?1 WHERE object_id=?2",
                params![vec![0xFFu8; 31], object_id.to_vec()],
            )
            .map_err(|error| format!("poison object row in {}: {error}", file.display()))?
    } else {
        0
    };
    if poisoned == 1 && clear_mint_projection {
        for table in ["mint_roster_devices", "mint_roster_meta", "mint_state"] {
            connection
                .execute(&format!("DELETE FROM {table}"), [])
                .map_err(|error| {
                    format!("clear {table} projection in {}: {error}", file.display())
                })?;
        }
    }
    if poisoned == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected exactly one populated Durable Object row to poison in account {account_name}, updated {poisoned}"
        ))
    }
}

fn seed_registry_projection(
    persist_dir: &Path,
    account_id: [u8; 16],
    object_id: [u8; 16],
    device: [u8; 16],
) -> Result<(), String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let has_registry = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='generation_registry')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let owns_object = has_registry
        && connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE object_id=?1)",
                params![object_id.to_vec()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            != 0;
    let seeded = if owns_object {
        let payload: Vec<u8> = connection
            .query_row("SELECT payload FROM registers WHERE id=1", [], |row| {
                row.get(0)
            })
            .map_err(|error| format!("read registers in {}: {error}", file.display()))?;
        let mut register: Value = serde_json::from_slice(&payload)
            .map_err(|error| format!("decode registers in {}: {error}", file.display()))?;
        register["retention_registry_generation"] = serde_json::json!([[device.to_vec(), 27u64]]);
        let payload = serde_json::to_vec(&register)
            .map_err(|error| format!("encode registers in {}: {error}", file.display()))?;
        connection
            .execute(
                "UPDATE registers SET payload=?1 WHERE id=1",
                params![payload],
            )
            .map_err(|error| format!("write registers in {}: {error}", file.display()))?;
        let rank = 0u64.to_be_bytes().to_vec();
        let closure = serde_json::to_vec(&vec![object_id])
            .map_err(|error| format!("encode registry closure in {}: {error}", file.display()))?;
        connection
            .execute(
                "INSERT OR REPLACE INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) VALUES(?1,?2,?3,?4,?5,?6,0,?7,NULL,NULL,NULL)",
                params![
                    device.to_vec(),
                    rank.clone(),
                    vec![0x61u8; 16],
                    vec![0u8; 16],
                    closure,
                    321u64.to_be_bytes().to_vec(),
                    1_234u64.to_be_bytes().to_vec(),
                ],
            )
            .map_err(|error| format!("seed registry in {}: {error}", file.display()))?;
        connection
            .execute(
                "INSERT OR REPLACE INTO generation_registry_closures(device_pseudonym,rank,object_id) VALUES(?1,?2,?3)",
                params![device.to_vec(), rank.clone(), object_id.to_vec()],
            )
            .map_err(|error| {
                format!("seed registry closure index in {}: {error}", file.display())
            })?;
        1
    } else {
        0
    };
    if seeded == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected exactly one local Durable Object registry to seed in account {account_name}, matched {seeded}"
        ))
    }
}

fn seed_live_historical_objects(
    persist_dir: &Path,
    account_id: [u8; 16],
    object_ids: &[[u8; 16]],
    object_type: i64,
) -> Result<(), String> {
    let (mut connection, file) = open_account_do(persist_dir, account_id)?;
    let transaction = connection.transaction().map_err(|error| {
        format!(
            "begin historical object seed in {}: {error}",
            file.display()
        )
    })?;
    {
        let mut insert = transaction
            .prepare(
                "INSERT INTO objects(object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding) VALUES(?1,?2,1,?3,?4,?5,0,NULL,NULL,NULL)",
            )
            .map_err(|error| {
                format!(
                    "prepare historical object seed in {}: {error}",
                    file.display()
                )
            })?;
        for (ordinal, object_id) in object_ids.iter().enumerate() {
            let upload_seq = u64::try_from(ordinal)
                .map_err(|_| "historical object seed ordinal overflow".to_string())?
                .saturating_add(1_000_000);
            insert
                .execute(params![
                    object_id.to_vec(),
                    object_type,
                    1u64.to_be_bytes().to_vec(),
                    vec![0u8; 32],
                    upload_seq.to_be_bytes().to_vec(),
                ])
                .map_err(|error| {
                    format!("seed historical object in {}: {error}", file.display())
                })?;
        }
    }
    transaction.commit().map_err(|error| {
        format!(
            "commit historical object seed in {}: {error}",
            file.display()
        )
    })
}

fn seed_registered_parent_gap(
    persist_dir: &Path,
    account_id: [u8; 16],
    device: [u8; 16],
    manifest_id: [u8; 16],
    parent_manifest: [u8; 16],
) -> Result<(), String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let owns_manifest = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM objects WHERE object_id=?1)",
            params![manifest_id.to_vec()],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    if !owns_manifest {
        return Err(format!(
            "current-head manifest is absent from account {account_name}"
        ));
    }
    let rank = 1u64.to_be_bytes().to_vec();
    let closure = serde_json::to_vec(&vec![manifest_id])
        .map_err(|error| format!("encode parent-gap closure in {}: {error}", file.display()))?;
    connection
        .execute(
            "INSERT OR REPLACE INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) VALUES(?1,?2,?3,?4,?5,?6,0,?7,NULL,NULL,NULL)",
            params![
                device.to_vec(),
                rank.clone(),
                manifest_id.to_vec(),
                parent_manifest.to_vec(),
                closure,
                1u64.to_be_bytes().to_vec(),
                1_234u64.to_be_bytes().to_vec(),
            ],
        )
        .map_err(|error| format!("seed parent-gap registry row in {}: {error}", file.display()))?;
    connection
        .execute(
            "INSERT OR REPLACE INTO generation_registry_closures(device_pseudonym,rank,object_id) VALUES(?1,?2,?3)",
            params![device.to_vec(), rank, manifest_id.to_vec()],
        )
        .map_err(|error| format!("seed parent-gap closure in {}: {error}", file.display()))?;
    Ok(())
}

fn clear_retention_registry_for_migration(
    persist_dir: &Path,
    account_id: [u8; 16],
    device: [u8; 16],
) -> Result<(), String> {
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let payload: Vec<u8> = connection
        .query_row("SELECT payload FROM registers WHERE id=1", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("read migration registers in {}: {error}", file.display()))?;
    let mut register: Value = serde_json::from_slice(&payload)
        .map_err(|error| format!("decode migration registers in {}: {error}", file.display()))?;
    register["retention_migration_pending"] = Value::Bool(false);
    register["migration_pending_devices"] = serde_json::json!([]);
    register["migration_registration_frontiers"] = serde_json::json!([]);
    register["retention_registry_generation"] = serde_json::json!([]);
    register["registry_incomplete"] = serde_json::json!([]);
    let payload = serde_json::to_vec(&register)
        .map_err(|error| format!("encode migration registers in {}: {error}", file.display()))?;
    connection
        .execute(
            "DELETE FROM generation_registry_closures WHERE device_pseudonym=?1",
            params![device.to_vec()],
        )
        .map_err(|error| {
            format!(
                "clear migration closure index in {}: {error}",
                file.display()
            )
        })?;
    let deleted = connection
        .execute(
            "DELETE FROM generation_registry WHERE device_pseudonym=?1",
            params![device.to_vec()],
        )
        .map_err(|error| format!("clear migration registry in {}: {error}", file.display()))?;
    connection
        .execute(
            "DELETE FROM rank_hi WHERE device_pseudonym=?1",
            params![device.to_vec()],
        )
        .map_err(|error| format!("clear migration rank in {}: {error}", file.display()))?;
    connection
        .execute(
            "UPDATE registers SET payload=?1 WHERE id=1",
            params![payload],
        )
        .map_err(|error| format!("write migration registers in {}: {error}", file.display()))?;
    if deleted == 0 {
        return Err(format!(
            "pre-registry migration fixture removed no rows in {}",
            file.display()
        ));
    }
    Ok(())
}

fn poison_object_hydration_and_set_quarantine_states(
    persist_dir: &Path,
    account_id: [u8; 16],
    quarantined_id: [u8; 16],
    delete_pending_id: [u8; 16],
) -> Result<(), String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let has_objects = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='objects')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let (quarantined, delete_pending) = if has_objects {
        let quarantined = connection
            .execute(
                "UPDATE objects SET state=2,wire_b3=?1,quarantined_at_ms=?2,q_plan_digest=?3 WHERE object_id=?4",
                params![
                    vec![0xFFu8; 31],
                    1u64.to_be_bytes().to_vec(),
                    vec![0xD8u8; 32],
                    quarantined_id.to_vec()
                ],
            )
            .map_err(|error| format!("poison quarantined row in {}: {error}", file.display()))?;
        let delete_pending = connection
            .execute(
                "UPDATE objects SET state=3 WHERE object_id=?1",
                params![delete_pending_id.to_vec()],
            )
            .map_err(|error| format!("mark delete-pending row in {}: {error}", file.display()))?;
        (quarantined, delete_pending)
    } else {
        (0, 0)
    };
    if quarantined == 1 && delete_pending == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected both lifecycle rows in account {account_name} ({}), updated {quarantined} quarantined and {delete_pending} delete-pending",
            file.display()
        ))
    }
}

fn append_control_record_leaving_roster_projection_stale(
    persist_dir: &Path,
    account_id: [u8; 16],
    seq: u64,
    wire: &[u8],
) -> Result<(), String> {
    let account_name = hex(&account_id);
    let (connection, file) = open_account_do(persist_dir, account_id)?;
    let genesis_wire = connection
        .query_row(
            "SELECT wire FROM control_chain WHERE seq=?1",
            params![0u64.to_be_bytes().to_vec()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(|error| format!("read genesis control row in {}: {error}", file.display()))?;
    let belongs_to_account = genesis_wire
        .as_deref()
        .and_then(record_from_bytes)
        .is_some_and(|record| {
            matches!(record.body, RecordBody::Genesis { account_id: id, .. } if id == account_id)
        });
    let appended = if belongs_to_account {
        connection
            .execute(
                "INSERT INTO control_chain(seq,wire,committed_at_ms) VALUES(?1,?2,NULL)",
                params![seq.to_be_bytes().to_vec(), wire],
            )
            .map_err(|error| format!("append control row in {}: {error}", file.display()))?
    } else {
        0
    };
    if appended == 1 {
        Ok(())
    } else {
        Err(format!(
            "expected exactly one local Durable Object control chain in account {account_name}, appended {appended}"
        ))
    }
}

fn collect_files(path: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in fs::read_dir(path)
        .map_err(|error| format!("read persistence directory {}: {error}", path.display()))?
    {
        let entry = entry.map_err(|error| format!("read persistence entry: {error}"))?;
        let file_type = entry
            .file_type()
            .map_err(|error| format!("read persistence entry type: {error}"))?;
        if file_type.is_dir() {
            collect_files(&entry.path(), files)?;
        } else if file_type.is_file() {
            files.push(entry.path());
        }
    }
    Ok(())
}

fn available_port() -> Result<u16, String> {
    TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .map_err(|error| format!("allocate local Worker port: {error}"))
}

fn unique_temp_dir() -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for _ in 0..16 {
        let suffix = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "engram-real-worker-e2e-{}-{nanos}-{suffix}",
            std::process::id()
        ));
        match fs::create_dir(&path) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                        .map_err(|error| format!("secure harness directory: {error}"))?;
                }
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "create harness directory {}: {error}",
                    path.display()
                ))
            }
        }
    }
    Err("could not allocate a unique real-Worker harness directory".into())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn spawn_has_collision(path: &Path, start: u64) -> bool {
    use std::io::{Seek, SeekFrom};
    let Ok(mut log) = fs::File::open(path) else {
        return false;
    };
    if log.seek(SeekFrom::Start(start)).is_err() {
        return false;
    }
    let mut output = String::new();
    log.read_to_string(&mut output).is_ok() && output.contains("Address already in use")
}

fn health_is_ready(status: u16, body: &str, plane: u64, pgid: i32, port: u16) -> bool {
    status == 200
        && serde_json::from_str::<Value>(body).ok()
            == Some(serde_json::json!({"status": "ok", "version": plane}))
        && processes::owns_listener(pgid, port)
}

#[cfg(test)]
mod worker_build_tests {
    use super::*;

    #[test]
    fn gate_cache_builds_once_and_keeps_serving_snapshots_private() {
        let dir = unique_temp_dir().unwrap();
        let output = dir.join("output");
        let cache = dir.join("cache");
        let first = dir.join("first");
        let second = dir.join("second");
        snapshot_worker_build(&output, &first, Some(&cache), || {
            fs::create_dir_all(output.join("worker")).unwrap();
            fs::write(output.join("worker/shim.mjs"), "fresh").unwrap();
            Ok(())
        })
        .unwrap();
        fs::write(first.join("worker/shim.mjs"), "changed private copy").unwrap();
        fs::write(output.join("worker/shim.mjs"), "changed build output").unwrap();
        snapshot_worker_build(&output, &second, Some(&cache), || {
            panic!("completed gate cache must not rebuild")
        })
        .unwrap();
        assert_eq!(
            fs::read_to_string(second.join("worker/shim.mjs")).unwrap(),
            "fresh"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_gate_build_is_not_cached() {
        let dir = unique_temp_dir().unwrap();
        let cache = dir.join("cache");
        let result = snapshot_worker_build(
            &dir.join("output"),
            &dir.join("snapshot"),
            Some(&cache),
            || Err("deliberate build failure".into()),
        );
        assert_eq!(result.unwrap_err(), "deliberate build failure");
        assert!(!cache.join("ready").exists());
        assert!(!dir.join("snapshot").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn locked_package_version_comes_from_the_exact_lockfile_entry() {
        let lockfile = r#"
[[package]]
name = "wasm-bindgen-shared"
version = "0.2.126"

[[package]]
name = "wasm-bindgen"
version = "0.2.126"
"#;
        assert_eq!(
            locked_package_version(lockfile, "wasm-bindgen").as_deref(),
            Some("0.2.126")
        );
        assert_eq!(locked_package_version(lockfile, "missing"), None);
    }

    #[test]
    fn wasm_bindgen_binary_must_report_the_exact_locked_version() {
        assert!(wasm_bindgen_version_output_matches(
            true,
            b"wasm-bindgen 0.2.126\n",
            "0.2.126"
        ));
        assert!(!wasm_bindgen_version_output_matches(
            true,
            b"wasm-bindgen 0.2.127\n",
            "0.2.126"
        ));
        assert!(!wasm_bindgen_version_output_matches(
            true,
            b"wasm-bindgen 0.2.126 (modified)\n",
            "0.2.126"
        ));
        assert!(!wasm_bindgen_version_output_matches(
            false,
            b"wasm-bindgen 0.2.126\n",
            "0.2.126"
        ));
    }

    #[test]
    fn derived_config_drops_the_build_table_and_rebases_main() {
        let manifest_dir = worker_manifest_dir();
        let text = fs::read_to_string(manifest_dir.join("wrangler.toml")).unwrap();
        assert!(
            declares_build(&text),
            "the real config is expected to build"
        );
        let snapshot = Path::new("/snapshot");
        let derived = derive_dev_config(&text, &manifest_dir, snapshot).unwrap();
        assert!(!declares_build(&derived), "{derived}");
        assert!(!derived.contains("worker-build"), "{derived}");
        let main = snapshot.join("build/worker/shim.mjs");
        assert!(
            derived.contains(&format!("main = \"{}\"\n", main.display())),
            "{derived}"
        );
        // Everything outside `[build]` and `main` is carried over unchanged.
        let lines: Vec<&str> = text.lines().collect();
        let build_start = lines.iter().position(|line| *line == "[build]").unwrap();
        let build_end = lines[build_start + 1..]
            .iter()
            .position(|line| line.starts_with('['))
            .map_or(lines.len(), |offset| build_start + 1 + offset);
        let expected: Vec<&str> = lines[..build_start]
            .iter()
            .chain(&lines[build_end..])
            .copied()
            .filter(|line| !line.starts_with("main ="))
            .collect();
        let kept: Vec<&str> = derived
            .lines()
            .filter(|line| !line.starts_with("main ="))
            .collect();
        assert_eq!(kept, expected);
        assert!(derived.contains("[observability]"));
        assert!(derived.contains("[[migrations]]"));
    }

    #[test]
    fn build_detection_covers_tables_and_top_level_keys() {
        assert!(declares_build(
            "name = \"x\"\n[build]\ncommand = \"make\"\n"
        ));
        assert!(declares_build("[build.upload]\nformat = \"modules\"\n"));
        assert!(declares_build("build.command = \"make\"\n"));
        assert!(!declares_build("[vars]\nbuild.command = \"not a build\"\n"));
        let stub = worker_manifest_dir().join("tests/usage-ingest-stub/wrangler.toml");
        assert!(!declares_build(&fs::read_to_string(stub).unwrap()));
    }

    #[test]
    fn unrebased_relative_paths_are_refused() {
        let dir = Path::new("/manifest");
        let snapshot = Path::new("/snapshot");
        let with_assets = "main = \"build/worker/shim.mjs\"\n[assets]\ndirectory = \"public\"\n";
        assert!(derive_dev_config(with_assets, dir, snapshot).is_err());
        let with_tsconfig = "main = \"build/worker/shim.mjs\"\ntsconfig = \"t.json\"\n";
        assert!(derive_dev_config(with_tsconfig, dir, snapshot).is_err());
        let without_main = "name = \"x\"\n";
        assert!(derive_dev_config(without_main, dir, snapshot).is_err());
    }

    #[test]
    fn build_output_from_an_earlier_build_is_never_served() {
        let root = unique_temp_dir().unwrap();
        let source = root.join("build");
        // Output left by an earlier build, including a file the next build
        // would not write.
        fs::create_dir_all(source.join("worker")).unwrap();
        fs::write(source.join("worker/shim.mjs"), "old").unwrap();
        fs::write(source.join("worker/leftover.wasm"), "old").unwrap();
        clear_build_output(&source).unwrap();
        assert!(!source.exists());
        // A build that wrote nothing is refused rather than served empty.
        let error = copy_build_output(&source, &root.join("empty")).unwrap_err();
        assert!(error.contains("wrote no"), "{error}");
        // What the build writes is exactly what gets copied.
        fs::create_dir_all(source.join("worker")).unwrap();
        fs::write(source.join("worker/shim.mjs"), "new").unwrap();
        copy_build_output(&source, &root.join("copy")).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("copy/worker/shim.mjs")).unwrap(),
            "new"
        );
        assert!(!root.join("copy/worker/leftover.wasm").exists());
        // Clearing an absent directory is not an error.
        clear_build_output(&root.join("never-built")).unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod cascade_tests {
    use super::*;

    fn claim_on_named_thread(claims: Arc<AccountClaims>, name: &str) -> thread::Result<()> {
        thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || claims.claim([0xBA; 16]))
            .unwrap()
            .join()
    }

    #[test]
    fn different_tests_cannot_claim_the_same_account() {
        let claims = Arc::new(AccountClaims::new());
        claim_on_named_thread(Arc::clone(&claims), "suite::first_test").unwrap();
        let panic = claim_on_named_thread(claims, "suite::second_test").unwrap_err();
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.contains("suite::first_test"), "{message}");
        assert!(message.contains("suite::second_test"), "{message}");
        assert!(
            message.contains("babababababababababababababababa"),
            "{message}"
        );
    }

    #[test]
    fn main_thread_scenarios_cannot_claim_the_same_account() {
        // Ordinary libtest tests have named threads; reproduce the serial
        // scenario runner's main-thread identity explicitly.
        let panic = thread::Builder::new()
            .name("main".to_owned())
            .spawn(|| {
                let claims = AccountClaims::new();
                in_scenario("first_scenario", || {
                    claims.claim([0xBA; 16]);
                    claims.claim([0xBA; 16]);
                });
                let independent = AccountClaims::new();
                in_scenario("second_scenario", || independent.claim([0xBA; 16]));
                in_scenario("second_scenario", || claims.claim([0xBA; 16]));
            })
            .unwrap()
            .join()
            .unwrap_err();
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.contains("first_scenario"), "{message}");
        assert!(message.contains("second_scenario"), "{message}");
        assert!(
            message.contains("babababababababababababababababa"),
            "{message}"
        );
    }

    #[test]
    fn same_test_can_claim_the_same_account_twice() {
        let claims = Arc::new(AccountClaims::new());
        thread::Builder::new()
            .name("top_level_test".to_owned())
            .spawn(move || {
                claims.claim([0xBA; 16]);
                claims.claim([0xBA; 16]);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn different_harnesses_can_claim_the_same_account() {
        let first = Arc::new(AccountClaims::new());
        let second = Arc::new(AccountClaims::new());
        claim_on_named_thread(Arc::clone(&first), "suite::first_test").unwrap();
        claim_on_named_thread(Arc::clone(&second), "suite::second_test").unwrap();
    }

    #[test]
    fn non_test_threads_do_not_claim_or_check_accounts() {
        let claims = Arc::new(AccountClaims::new());
        claim_on_named_thread(Arc::clone(&claims), "tokio-runtime-worker").unwrap();
        let unnamed = Arc::clone(&claims);
        thread::spawn(move || unnamed.claim([0xBA; 16]))
            .join()
            .unwrap();
        claim_on_named_thread(Arc::clone(&claims), "suite::first_test").unwrap();
        claim_on_named_thread(claims, "tokio-runtime-worker").unwrap();
    }

    #[test]
    fn poisoned_scenario_names_original_panic() {
        let harness = ScenarioMutex::new(());
        let panic = std::panic::catch_unwind(|| {
            in_scenario("first_scenario", || {
                let _guard = harness.lock().unwrap();
                panic!("deliberate scenario panic");
            })
        });
        assert!(panic.is_err());
        let error = in_scenario("later_scenario", || harness.lock().err().unwrap());
        assert_eq!(
            error,
            "harness unusable: poisoned by a panic in first_scenario"
        );
    }

    #[test]
    fn exited_child_request_names_scenario_and_logs_without_runtime() {
        let root = unique_temp_dir().unwrap();
        let log_path = root.join("wrangler.log");
        fs::write(&log_path, "runtime crashed\n").unwrap();
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        let worker = WorkerProcess {
            child: Arc::new(Mutex::new(child)),
        };
        let client = WorkerClient::new(
            "http://127.0.0.1:1".into(),
            "token".into(),
            Some(Arc::downgrade(&worker.child)),
            log_path,
        )
        .unwrap();
        worker.child.lock().unwrap().kill().unwrap();
        worker.child.lock().unwrap().wait().unwrap();
        let error = in_scenario("killed_worker_scenario", || {
            client.state([0x99; 16]).unwrap_err()
        });
        assert!(error.contains("local Worker runtime exited ("), "{error}");
        assert!(error.contains("during killed_worker_scenario"), "{error}");
        assert!(error.contains("runtime crashed"), "{error}");
        assert!(!error.contains("error sending request"), "{error}");
        let kept = evidence::kept_dir(&root).expect("failure evidence kept");
        assert!(error.contains(&kept.display().to_string()), "{error}");
        drop(worker);
        fs::remove_dir_all(root).unwrap();
        // The failure here is deliberate; remove its kept evidence so test
        // runs do not accumulate directories.
        fs::remove_dir_all(kept).unwrap();
    }

    #[test]
    fn exited_runtime_request_names_scenario_and_logs() {
        let RuntimeAvailability::Available(wrangler) = runtime_availability() else {
            if worker_runtime_required() {
                panic!("required runtime missing");
            }
            return;
        };
        let harness = WorkerHarness::start(wrangler, &[]).unwrap();
        let client = harness.client_for_account([0x99; 16]).unwrap();
        let worker = harness.worker.as_ref().unwrap();
        #[cfg(unix)]
        unsafe {
            libc::kill(-(worker.child.lock().unwrap().id() as i32), libc::SIGKILL);
        }
        #[cfg(not(unix))]
        worker.child.lock().unwrap().kill().unwrap();
        worker.child.lock().unwrap().wait().unwrap();
        let error = in_scenario("killed_worker_scenario", || {
            client.state([0x99; 16]).unwrap_err()
        });
        assert!(error.contains("local Worker runtime exited ("), "{error}");
        assert!(error.contains("during killed_worker_scenario"), "{error}");
        assert!(
            error.contains("last ") && error.contains("lines of the Wrangler log"),
            "{error}"
        );
        assert!(!error.contains("error sending request"), "{error}");
        let kept = harness.kept_failure_dir().expect("failure evidence kept");
        drop(harness);
        // The failure here is deliberate; remove its kept evidence so test
        // runs do not accumulate directories.
        fs::remove_dir_all(kept).unwrap();
    }

    /// Killing workerd itself, not Wrangler, while requests are in flight
    /// must leave its own crash output in a kept directory and name that
    /// directory in the failure.
    #[cfg(unix)]
    #[test]
    fn killed_workerd_keeps_its_own_output_and_names_the_kept_dir() {
        let RuntimeAvailability::Available(wrangler) = runtime_availability() else {
            if worker_runtime_required() {
                panic!("required runtime missing");
            }
            return;
        };
        let mut harness = WorkerHarness::start(wrangler, &[]).unwrap();
        let client = harness.client_for_account([0x9A; 16]).unwrap();
        let wrangler_pid = harness.worker.as_ref().unwrap().child.lock().unwrap().id();
        let started = evidence::workerds(&harness.root, harness.port);
        let workerd = started
            .runtime()
            .expect("wrapper recorded the Worker runtime");
        // The default runtime is one direct Miniflare process: there is no
        // Wrangler dev proxy in front of the Worker runtime.
        assert!(started.proxy().is_none(), "{started:?}");
        assert_ne!(
            workerd, wrangler_pid,
            "the pid must be workerd's, not Wrangler's"
        );
        // The account is never enrolled, so the Worker answers 404 "account
        // not found"; any HTTP answer shows the runtime is serving.
        assert_eq!(client.state([0x9A; 16]).unwrap().status, 404);

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let requests = thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                in_scenario("killed_workerd_scenario", || {
                    let mut last = None;
                    while !stop.load(Ordering::Relaxed) {
                        last = Some(client.state([0x9A; 16]).map(|response| response.status));
                        if matches!(last, Some(Err(_))) {
                            break;
                        }
                    }
                    last
                })
            }
        });
        thread::sleep(Duration::from_millis(300));
        // SIGSEGV runs workerd's own crash handler, which writes a
        // `*** Received signal` banner to its stderr before it dies.
        unsafe {
            libc::kill(workerd as libc::pid_t, libc::SIGSEGV);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while process_alive(workerd) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(!process_alive(workerd), "workerd survived SIGSEGV");
        thread::sleep(Duration::from_millis(500));
        stop.store(true, Ordering::Relaxed);
        let in_flight = join_test_thread(requests).unwrap();

        let report = harness.failure_report("deliberate workerd kill");
        let kept = harness.kept_failure_dir().expect("failure evidence kept");
        assert!(report.contains(&kept.display().to_string()), "{report}");
        assert!(report.contains("lines of workerd's own output"), "{report}");
        // SIGSEGV usually makes workerd's crash handler print a `*** Received
        // signal` banner, but not always: on a loaded Linux runner it can die
        // before writing it. What this test owns is that the killed runtime's
        // own output is kept apart from its replacement's. So assert on a line
        // workerd itself wrote while it was alive, read from the killed pid's
        // log, and that the replacement's output did not stand in for it.
        let workerd_log = fs::read_to_string(kept.join(format!("workerd-{workerd}.log"))).unwrap();
        assert!(
            workerd_log.contains(&format!("workerd pid {workerd} starting")),
            "{workerd_log}"
        );
        assert!(
            workerd_log.contains("Inspector is listening"),
            "{workerd_log}"
        );
        assert_eq!(
            workerd_log.matches("starting: serve").count(),
            1,
            "the killed runtime's log must hold only its own start: {workerd_log}"
        );
        assert!(
            report.contains(&format!("Worker runtime, pid {workerd}")),
            "{report}"
        );
        assert!(kept.join(evidence::WORKERD_LOG).is_file());
        let wrangler_log = fs::read_to_string(kept.join(evidence::WRANGLER_LOG)).unwrap();
        assert!(
            wrangler_log.contains("harness start: starting direct Miniflare"),
            "{wrangler_log}"
        );
        assert!(
            wrangler_log.contains(&format!("workerd pid {workerd} closed its output")),
            "{wrangler_log}"
        );
        // Named after whichever failed first: the in-flight request's
        // scenario or this test.
        let name = kept.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            name.starts_with("killed_workerd_scenario-")
                || name.starts_with("cascade_tests__killed_workerd_keeps"),
            "{}",
            kept.display()
        );
        assert_eq!(
            kept.parent().unwrap().file_name().unwrap(),
            "real-worker-failures"
        );
        // A request that fails once the runtime is gone names the kept
        // directory. Whether one fails is up to Wrangler: so far it has
        // either dropped the connection and exited, or replaced the runtime
        // first and then exited, so neither request is required to fail. The
        // in-flight one may also fail before workerd's banner reaches the
        // log, so only the later one is held to containing it.
        let after = client_error_after_kill(&harness);
        if let Some(Err(error)) = &in_flight {
            assert!(error.contains(&kept.display().to_string()), "{error}");
        }
        if let Some(error) = &after {
            assert!(error.contains(&kept.display().to_string()), "{error}");
            assert!(error.contains("Received signal"), "{error}");
        }
        eprintln!("in-flight request: {in_flight:?}\nrequest after the kill: {after:?}");
        drop(harness);
        assert!(
            kept.join(evidence::WORKERD_LOG).is_file(),
            "kept dir removed on drop"
        );
        // The failure here is deliberate; remove its kept evidence so test
        // runs do not accumulate directories.
        fs::remove_dir_all(kept).unwrap();
    }

    /// A request after workerd died fails, unless Wrangler has replaced the
    /// runtime in the meantime.
    #[cfg(unix)]
    fn client_error_after_kill(harness: &WorkerHarness) -> Option<String> {
        let client = harness.client_for_account([0x9A; 16]).unwrap();
        client.state([0x9A; 16]).err()
    }
}

#[cfg(test)]
mod runtime_gate_tests {
    use super::*;

    #[test]
    fn shared_scenario_cannot_stop_runtime() {
        let root = unique_temp_dir().unwrap();
        let mut harness = WorkerHarness {
            runtime_gate: Arc::new(RuntimeGate::default()),
            account_claims: AccountClaims::new(),
            wrangler: PathBuf::new(),
            manifest_dir: PathBuf::new(),
            persist_dir: root.join("state"),
            log_path: root.join(evidence::WRANGLER_LOG),
            root,
            port: 0,
            jwks: None,
            worker: None,
            wrangler_starts: 0,
            spawn_log_start: 0,
            spawn_collision: false,
            test_clock: true,
            bindings: HarnessBindings::default(),
            session_databases: Default::default(),
            workerd_wrapper: None,
        };
        let gate = harness.runtime_gate();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            in_scenario("misclassified_reader", || {
                gate.run(RuntimeAccess::Shared, || harness.stop_worker());
            });
        }))
        .expect_err("shared scenarios must not stop the runtime");
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.contains("misclassified_reader"), "{message}");
        assert!(
            message.contains("exclusive runtime access to stop_worker"),
            "{message}"
        );
    }

    #[test]
    fn shared_runtime_exit_names_reader_and_restart_owner() {
        let root = unique_temp_dir().unwrap();
        let log_path = root.join(evidence::WRANGLER_LOG);
        fs::write(&log_path, "runtime exited\n").unwrap();
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        let child = Arc::new(Mutex::new(child));
        let gate = Arc::new(RuntimeGate::default());
        *gate.last_restart_owner.lock().unwrap() = Some("restart_scenario");
        let mut client = WorkerClient::new(
            "http://127.0.0.1:1".into(),
            "token".into(),
            Some(Arc::downgrade(&child)),
            log_path,
        )
        .unwrap();
        client.runtime_gate = Some(Arc::clone(&gate));
        let error = in_scenario("reader_scenario", || {
            gate.run(RuntimeAccess::Shared, || {
                client.state([0x88; 16]).unwrap_err()
            })
        });
        assert!(error.contains("during reader_scenario"), "{error}");
        assert!(
            error.contains("last runtime restart owner: restart_scenario"),
            "{error}"
        );
        if let Some(kept) = evidence::kept_dir(&root) {
            fs::remove_dir_all(kept).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_gate_waits_in_both_directions_and_allows_shared_overlap() {
        let gate = Arc::new(RuntimeGate::default());
        for (holder, waiter) in [
            (RuntimeAccess::Shared, RuntimeAccess::Exclusive),
            (RuntimeAccess::Exclusive, RuntimeAccess::Shared),
        ] {
            let (held_tx, held_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let holder_released = Arc::clone(&released);
            let (done_tx, done_rx) = mpsc::channel();
            let holder_gate = Arc::clone(&gate);
            let holding = thread::spawn(move || {
                holder_gate.run(holder, || {
                    held_tx.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    holder_released.store(true, std::sync::atomic::Ordering::Release);
                });
                done_tx.send(()).unwrap();
            });
            held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            if holder == RuntimeAccess::Shared {
                gate.run(RuntimeAccess::Shared, || ());
            }
            let (attempt_tx, attempt_rx) = mpsc::channel();
            let (entered_tx, entered_rx) = mpsc::channel();
            let waiter_gate = Arc::clone(&gate);
            let waiting = thread::spawn(move || {
                attempt_tx.send(()).unwrap();
                waiter_gate.run(waiter, || {
                    assert!(
                        released.load(std::sync::atomic::Ordering::Acquire),
                        "waiter entered before holder released"
                    );
                    entered_tx.send(()).unwrap();
                });
            });
            attempt_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            // Inspect the held lock, not how long the waiter takes to run.
            // Then assert the waiter observes the holder's release inside its
            // critical section; the receive deadlines only prevent hangs.
            assert!(gate.lock.try_write().is_err());
            if holder == RuntimeAccess::Exclusive {
                assert!(gate.lock.try_read().is_err());
            }
            release_tx.send(()).unwrap();
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            join_test_thread(holding).unwrap();
            join_test_thread(waiting).unwrap();
        }
    }
}

#[cfg(test)]
mod response_diagnostic_tests {
    use super::*;

    #[test]
    fn mismatched_response_includes_body_and_redacts_credentials() {
        let response = HttpResponse {
            status: 500,
            headers: HeaderMap::new(),
            body: br#"{"code":"internal_error","route":"HeadCasBegin","authorization":"Bearer secret-value+/=","jwt":"eyJhbGci.eyJzdWI.signature"}"#.to_vec(),
            method: "POST".into(),
            path: "/head/begin".into(),
            elapsed: Duration::from_millis(42),
        };
        let error = assert_response(&response, 200, "generation begin").unwrap_err();
        for expected in [
            "POST /head/begin",
            "500",
            "42ms",
            "internal_error",
            "HeadCasBegin",
            "[REDACTED]",
        ] {
            assert!(error.contains(expected), "missing {expected}: {error}");
        }
        assert!(!error.contains("secret-value"), "{error}");
        assert!(!error.contains("+/="), "{error}");
        assert!(!error.contains("eyJhbGci"), "{error}");
        assert!(assert_response(&response, 500, "expected failure").is_ok());
    }

    #[test]
    fn successful_rpc_does_not_erase_last_failing_reply() {
        FAILURE_CONTEXT.with(|context| *context.borrow_mut() = FailureContext::default());
        record_rpc_reply("backup.run", br#"{"error":"Worker returned 500"}"#, true);
        record_rpc_reply("status", br#"{"ok":true}"#, false);
        let reason = failure_reason();
        assert!(
            reason.contains("last RPC reply: status: {\"ok\":true}"),
            "{reason}"
        );
        assert!(
            reason.contains(
                "last failing RPC reply: backup.run: {\"error\":\"Worker returned 500\"}"
            ),
            "{reason}"
        );
    }

    #[test]
    fn response_body_is_bounded_on_utf8_boundaries() {
        let body = "é".repeat(3000);
        let diagnostic = diagnostic_body(body.as_bytes());
        assert!(diagnostic.len() < 4200);
        assert!(diagnostic.ends_with("[truncated]"));
    }
}

#[cfg(test)]
mod request_timeout_tests {
    use super::*;

    #[test]
    fn v2_post_request_deadlines_are_per_request() {
        let client = WorkerClient::new(
            "http://127.0.0.1:1".into(),
            "test-jwt".into(),
            None,
            PathBuf::new(),
        )
        .unwrap();
        let body = serde_json::json!({"operation": "genesis_create"});
        for seconds in [60, 15] {
            let request = client
                .v2_post_request(
                    [0x31; 16],
                    "/lifecycle",
                    &body,
                    Duration::from_secs(seconds),
                )
                .build()
                .unwrap();
            assert_eq!(request.timeout(), Some(&Duration::from_secs(seconds)));
            assert_eq!(request.method(), reqwest::Method::POST);
            assert_eq!(
                request.url().path(),
                "/a/31313131313131313131313131313131/lifecycle"
            );
            assert_eq!(
                request.body().unwrap().as_bytes(),
                Some(body.to_string().as_bytes())
            );
        }
    }

    #[test]
    fn slow_setup_success_names_scenario_route_and_elapsed() {
        let mut response = HttpResponse {
            status: 200,
            headers: HeaderMap::new(),
            body: Vec::new(),
            method: "POST".into(),
            path: "/a/31313131313131313131313131313131/lifecycle".into(),
            elapsed: Duration::from_millis(15_001),
        };
        let line = in_scenario("cold_enrollment", || slow_setup_diagnostic(&response)).unwrap();
        for expected in ["cold_enrollment", "POST /a/3131", "/lifecycle", "15.001s"] {
            assert!(line.contains(expected), "{line}");
        }
        assert_eq!(line.lines().count(), 1);
        response.elapsed = Duration::from_secs(15);
        assert!(slow_setup_diagnostic(&response).is_none());
        response.elapsed = Duration::from_secs(16);
        response.status = 500;
        assert!(slow_setup_diagnostic(&response).is_none());
    }
}

#[cfg(test)]
mod lifecycle_tests;

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn clock_shift_ages_claim_expiry_progress_and_preserves_nulls() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE v2_objects(unreferenced_since INTEGER,claim_expiry INTEGER);
            CREATE TABLE v2_generation_entries(state_at INTEGER);
            CREATE TABLE v2_generations(published_at INTEGER);
            CREATE TABLE v2_tasks(deadline INTEGER);
            CREATE TABLE v2_reservations(created_at INTEGER,expires_at INTEGER);
            CREATE TABLE v2_pins(created_at INTEGER,expires_at INTEGER);
            CREATE TABLE v2_deletes(scheduled_at INTEGER);
            CREATE TABLE v2_session_claim_expiry_sweep(id INTEGER PRIMARY KEY,value TEXT);
            INSERT INTO v2_objects VALUES(NULL,1000);",
            )
            .unwrap();
        let value = serde_json::json!({"after":(900,[7u8;16]),"held_seen":true,"wake_at":1000});
        connection
            .execute(
                "INSERT INTO v2_session_claim_expiry_sweep VALUES(1,?1)",
                [value.to_string()],
            )
            .unwrap();
        age_clock(&connection, 250).unwrap();
        let value: String = connection
            .query_row(
                "SELECT value FROM v2_session_claim_expiry_sweep",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let value: Value = serde_json::from_str(&value).unwrap();
        assert_eq!(
            value["wake_at"], 750,
            "expiry progress wake must age with claims"
        );
        assert_eq!(value["after"][0], 650);
        assert_eq!(value["after"][1], serde_json::json!(([7u8; 16])));
        assert_eq!(value["held_seen"], true);
        let nulls = serde_json::json!({"after":null,"held_seen":false,"wake_at":null});
        connection
            .execute(
                "UPDATE v2_session_claim_expiry_sweep SET value=?1",
                [nulls.to_string()],
            )
            .unwrap();
        age_clock(&connection, 250).unwrap();
        let value: String = connection
            .query_row(
                "SELECT value FROM v2_session_claim_expiry_sweep",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&value).unwrap(), nulls);
    }
}
