#![forbid(unsafe_code)]
// The daemon logs through `tracing` (see `logging`). Only the command line prints.
#![cfg_attr(not(test), deny(clippy::print_stderr, clippy::print_stdout))]

//! ck-engram — the wire binary for CortexKit's engram module.
//!
//! Lifecycle (the canonical module handshake, same shape as every
//! shipped sibling):
//!   1. `--version` prints and exits before any runtime setup so packaging
//!      can smoke-check the binary before placement (scripts/stage-binary.sh);
//!   2. read `--subc <connection-file>`, HMAC-authenticate to subc;
//!   3. send `HELLO { manifest }` registering a ManagementSurface
//!      (`backup.status` query; `backup.run`, `backup.publish`, and
//!      `restore.run` mutates), await ack;
//!   4. serve channel-0 control (route.bind → ack, PING → PONG,
//!      health.check) and route-channel management requests.
//!
//! Domain logic lives in engram-core; this binary is wire glue. Public
//! management operation schemas and refusal codes are specified in
//! `SCHEMAS.stage2.md` and `RESTORE_CONTRACT.md`; ops answer from real
//! state or return typed errors, never fabricated results.

mod approval;
mod archive;
mod backup_app;
mod backup_enable;
mod backup_join;
use backup_app::project_files;
mod backup_thread;
mod backup_wipe;
mod capture_hold;
mod capture_manifest;
mod cli;
mod cloud;
mod cloud_address;
use cloud::object_read_metrics::ObjectReadCaller;
mod config;
mod cut_ops;
mod database_logs;
mod doctor;
mod entry_floors;
mod export;
mod fleet;
mod generation_deletions;
mod https;
mod hub_cut_jobs;
// Receiver-side key opening and object reads are not yet dispatched.
#[allow(dead_code)]
mod hub_keys;
#[allow(dead_code)]
mod hub_objects;
#[cfg(test)]
mod hub_test_vectors;
mod keystore;
mod logging;
use engram_store::LogLimit;
use logging::log_recovered_lock;
mod operator_confirm;
mod outgoing;
mod owner_call;
mod private_data;
mod reply;
mod repo_budget;
mod repos;
mod request_budget;
#[cfg(test)]
mod secret_scan;
mod session;
mod session_door;
mod session_offsets_watch;
mod settings;
mod signals;
mod thread_protection;
mod upload_gate;
use upload_gate::UploadHold;

use std::{
    error::Error,
    ffi::OsString,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::Deserialize;
use serde_json::json;
use subc_protocol::{
    manifest::{
        build_provenance_from_source, BuildGitShaSource, CapabilityDeclarations, Concurrency,
        IdentityScope, ManagementOperation, ManagementOperationKind, ManifestProvenance,
        ModuleManifest, ProviderRole,
    },
    scope::BIND_NO_PROJECT_CAPABILITY,
    session::{
        HealthStatus, ModuleControlRequest, ModuleControlRequestFromModule, ModuleControlResponse,
        MODULE_CONTROL_OP_HEALTH_CHECK,
    },
    ErrorBody, Flags, Frame, FrameType, ModuleHelloAckBody, ModuleHelloBody, Priority,
    PROTOCOL_VERSION, SUBC_MODULE_ID_ENV,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter},
    sync::mpsc,
};

mod capture;
use capture::*;
mod enrollment;
use enrollment::*;
mod health;
use health::*;
mod management;
use management::*;
mod publication;
use publication::*;
mod restore_runtime;
use restore_runtime::*;
mod session_runtime;
use session_runtime::*;
mod startup;
use startup::*;
mod verification;
#[cfg(test)]
use verification::*;
mod state;
use state::*;

pub(crate) const HELLO_CORR: u64 = 1;

/// Correlation id of the `catalog.update` that declares this module ready,
/// separate from operator confirmations and outgoing consumer claim requests.
pub(crate) const READY_CORR: u64 = 2;

pub(crate) const EGRESS_BUFFER: usize = 64;

#[allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "answers the command line, and tells whoever started the daemon why it stopped"
)]
pub(crate) fn main() -> std::process::ExitCode {
    subc_os::process_name::restore();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some((command, doctor_args)) = args.split_first() {
        if command == "doctor" {
            return doctor::run(doctor_args);
        }
    }
    // `--help` and `-h` print the usage above and exit 0 before any store,
    // network or daemon contact, and an unknown option is refused by name
    // with exit 2. Both run before thread protection and the TLS provider
    // so help works on any machine that can execute the binary.
    if cli::wants_help(&args) {
        cli::print_usage();
        std::process::exit(0);
    }
    if let Some(unknown) = cli::unknown_option(&args) {
        eprintln!("ck-engram: unknown option `{unknown}`");
        std::process::exit(2);
    }
    // `ck-engram --version` prints one line — the version plus the 12-hex
    // build commit when the build stamped one — and exits 0 before any runtime
    // setup, so test harnesses can check the binary's version without a daemon.
    if cli::wants_version(&args) {
        println!("{}", cli::version_line());
        std::process::exit(0);
    }
    // `ck-engram --manifest` prints the registration manifest as one JSON
    // line and exits 0 before thread protection, the TLS provider and any
    // store work, so `ck daemon lint` can read it offline with stdin closed.
    if cli::wants_manifest(&args) {
        match printed_manifest().map(|manifest| manifest.to_string()) {
            Ok(json) => {
                println!("{json}");
                std::process::exit(0);
            }
            Err(error) => {
                eprintln!("ck-engram: manifest: {error}");
                std::process::exit(1);
            }
        }
    }
    if cli::wants_causes(&args) {
        return match cli::write_causes() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("ck-engram: causes: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    if let Err(error) = real_main() {
        // Print through `Display`, never `Debug`, so a missing `--subc`
        // reads as a plain sentence instead of `Message("...")`. The reason
        // is in the log too, but the CortexKit daemon keeps the last stderr
        // lines of a module that stopped, and shows them.
        eprintln!("ck-engram: {error}");
        std::process::exit(1);
    }
    std::process::ExitCode::SUCCESS
}

fn real_main() -> Result<(), ModuleError> {
    let process_started_at = std::time::Instant::now();
    // A command line that is refused opens no log: nothing has started.
    let config = ModuleConfig::from_env()?;
    logging::start();
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        build_version = cli::build_commit(),
        "the module is starting"
    );
    let result = run_daemon(config, process_started_at);
    match &result {
        Ok(()) => tracing::info!(
            elapsed_ms = process_started_at.elapsed().as_millis() as u64,
            "the module stopped"
        ),
        Err(error) => tracing::error!(error = %error, "the module stopped because of an error"),
    }
    result
}

fn run_daemon(
    config: ModuleConfig,
    process_started_at: std::time::Instant,
) -> Result<(), ModuleError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // Protect the main thread before startup work: it must not be open to
    // same-user programs. A failure stops the module with an error.
    thread_protection::try_protect_current_thread("main").map_err(ModuleError::Message)?;

    #[cfg(unix)]
    {
        use rustix::{fs::Mode, process::umask};
        // POSIX reads the old mask by changing it. Restore it immediately,
        // before building the runtime and starting any worker threads.
        let mask = umask(Mode::from_bits_truncate(0o777));
        umask(mask);
        engram_core::restore::cache_restore_umask(mask.bits());
    }

    run_to_completion(run(config, process_started_at))
}

/// How long a finished module waits, in total, for queued replies to flush
/// and for blocking work still running on the runtime (a publish or capture
/// started on `spawn_blocking`) before exiting.
const BLOCKING_WORK_EXIT_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Run the module to completion, then exit promptly even if blocking work is
/// still running.
///
/// Dropping a Tokio runtime waits for every `spawn_blocking` task to finish.
/// A publish runs for hours on that pool, so when the daemon closed the
/// connection (every daemon restart) the module outlived its own EOF until the
/// supervisor's 25 s deadline and was killed by SIGTERM, which records as an
/// unclean exit. Abandoning the blocking work after a short grace is exactly
/// what that SIGTERM did anyway, and the work is built to survive it: a publish
/// resumes from its first unconfirmed batch and SQLite writes are atomic.
pub(crate) fn run_to_completion<F>(future: F) -> Result<(), ModuleError>
where
    F: std::future::Future<Output = Result<(), ModuleError>>,
{
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .on_thread_start(|| thread_protection::protect_current_thread("module runtime"))
        .enable_all()
        .build()
        .map_err(|e| ModuleError::Message(format!("runtime: {e}")))?;
    let result = runtime.block_on(future);
    runtime.shutdown_timeout(shutdown_budget_remaining());
    result
}

pub(crate) async fn run(
    config: ModuleConfig,
    process_started_at: std::time::Instant,
) -> Result<(), ModuleError> {
    let stream = connect_to_subc(&config.connection_file_path).await?;
    let (mut read_half, write_half) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel::<Frame>(EGRESS_BUFFER);
    let writer = tokio::spawn(drain_writer(write_half, rx));

    let loop_result = module_loop(&mut read_half, tx.clone(), &config, process_started_at).await;
    outgoing::close();
    drop(tx);
    let writer_result = finish_egress(writer, shutdown_budget_remaining()).await;
    match (loop_result, writer_result) {
        (Err(loop_err), _) => Err(loop_err),
        (Ok(()), writer_result) => writer_result,
    }
}

/// When the frame loop ended, which starts the shutdown budget that the egress
/// drain and the runtime's blocking-work grace share.
static SHUTDOWN_STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// What is left of `BLOCKING_WORK_EXIT_GRACE` since the frame loop ended
/// (the whole grace if it has not ended), so the egress drain and the
/// blocking-pool shutdown together never wait longer than the one cap.
fn shutdown_budget_remaining() -> std::time::Duration {
    let started = SHUTDOWN_STARTED.get_or_init(std::time::Instant::now);
    BLOCKING_WORK_EXIT_GRACE.saturating_sub(started.elapsed())
}

/// Let the egress writer flush what the finished loop queued, for at most
/// `cap`. The writer ends only when every sender is dropped, and each
/// in-flight management task holds one until its op returns, which for a
/// publish is hours away; waiting for that kept the process alive past its
/// EOF until the supervisor killed it. Replies still owed when the cap runs
/// out have no reader anyway: the connection they would travel on is closed.
pub(crate) async fn finish_egress(
    writer: tokio::task::JoinHandle<Result<(), ModuleError>>,
    cap: std::time::Duration,
) -> Result<(), ModuleError> {
    match tokio::time::timeout(cap, writer).await {
        // The loop has ended, so the service may be gone already, for example
        // when the computer shuts down. That is an ordinary end, not a fault.
        Ok(Ok(result)) => {
            if let Err(error) = result {
                tracing::info!(
                    detail = %error,
                    "the CortexKit service closed the connection before the last answers were sent"
                );
            }
            Ok(())
        }
        Ok(Err(join)) => Err(ModuleError::Message(join.to_string())),
        Err(_) => {
            tracing::warn!(
                timeout_ms = cap.as_millis() as u64,
                "stopped waiting for unanswered requests while shutting down"
            );
            Ok(())
        }
    }
}

const BACKGROUND_RESTART_PAUSE: std::time::Duration = std::time::Duration::from_secs(30);

fn background_task<T, F>(
    name: &'static str,
    input: T,
    run: impl Fn(T) -> F + Send + Sync + 'static,
) -> tokio::task::JoinHandle<()>
where
    T: Clone + Send + Sync + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    use futures_util::FutureExt;
    // Keep the worker inside the supervisor's future so aborting it on
    // shutdown also drops the worker and its store reference.
    tokio::spawn(async move {
        loop {
            let result = std::panic::AssertUnwindSafe(async { run(input.clone()).await })
                .catch_unwind()
                .await;
            tracing::error!(
                task = name,
                panicked = result.is_err(),
                "a background task stopped unexpectedly; restarting it"
            );
            tokio::time::sleep(BACKGROUND_RESTART_PAUSE).await;
        }
    })
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn background_task_restarts_after_a_panic_and_an_early_return() {
    let (tx, mut rx) = mpsc::channel(1);
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let task = background_task("test", (tx, count), |(tx, count)| async move {
        let run = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tx.send((run, tokio::time::Instant::now())).await.unwrap();
        assert_ne!(run, 0, "first run panics");
    });
    let mut previous = tokio::time::Instant::now();
    for expected in 0..3 {
        let (run, started) = tokio::time::timeout(BACKGROUND_RESTART_PAUSE * 2, rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run, expected);
        if run > 0 {
            assert!(started.duration_since(previous) >= BACKGROUND_RESTART_PAUSE);
        }
        previous = started;
    }
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

async fn supervisor_stop() {
    // The supervisor sends SIGTERM for a plain module stop, rather than a
    // control-channel goodbye. Use the same cleanup for both on Unix.
    #[cfg(all(unix, not(test)))]
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut terminate) => {
            terminate.recv().await;
            return;
        }
        Err(error) => tracing::warn!(error = %error, "could not listen for the signal to stop"),
    }
    std::future::pending().await
}

async fn connect_to_subc(
    connection_file_path: &PathBuf,
) -> Result<Box<dyn subc_client_rs::ModuleStream>, ModuleError> {
    let mut stream = outgoing::adopt()?;
    let conn = connection_file::read(connection_file_path)
        .map_err(|e| ModuleError::Message(format!("reading connection file: {e}")))?;
    authenticate_client(&mut stream, &conn, std::time::Duration::from_secs(2))
        .await
        .map_err(|e| ModuleError::Message(format!("authenticate: {e}")))?;
    Ok(stream)
}

pub(crate) async fn module_loop<R>(
    read_half: &mut R,
    writer: mpsc::Sender<Frame>,
    config: &ModuleConfig,
    process_started_at: std::time::Instant,
) -> Result<(), ModuleError>
where
    R: AsyncRead + Unpin,
{
    send_hello(&writer, config).await?;
    let ack = expect_hello_ack(read_half).await?;
    outgoing::install(writer.clone())?;
    let settings = settings::Session::new(
        config.module_id.clone(),
        ack.negotiated_ver,
        &ack.subc_capabilities,
    );

    // Open the module store from the daemon-resolved descriptor
    // (managed storage). A missing descriptor is served honestly as
    // storeReady=false; a FAILING open is a startup error — a module
    // that cannot hold its journals must not pretend otherwise.
    let (store, data_dir) = match ack.storage {
        Some(raw) => {
            let descriptor: cortexkit_store_types::StorageDescriptor =
                serde_json::from_value(raw).map_err(ModuleError::Json)?;
            let store = engram_store::EngramStore::open(&descriptor)
                .map_err(|e| ModuleError::Message(format!("open store: {e}")))?;
            // The SQLite parent is engram's private data directory, not a
            // source of files to back up. It exists independently of enrollment.
            let data_dir = match &descriptor.backend {
                cortexkit_store_types::StorageBackend::Sqlite { path } => {
                    std::path::Path::new(path)
                        .parent()
                        .map(std::path::Path::to_path_buf)
                }
                _ => None,
            };
            // Nothing else can be reading the store yet, and a reader would
            // keep the file from shrinking.
            if let Some(dir) = &data_dir {
                doctor::compact_at_startup(&store, dir);
            }
            (Some(store), data_dir)
        }
        None => (None, None),
    };
    let keystore = data_dir
        .as_ref()
        .map(|dir| keystore::KeystoreFile::for_module(dir, &config.connection_file_path));
    let catalog_write_error = keystore
        .as_ref()
        .and_then(|keystore| initialize_catalog(&keystore.data_dir()));
    let mut keystore = keystore;
    if let Some(keystore) = keystore.as_mut() {
        keystore.machine = ack
            .machine_id
            .as_deref()
            .and_then(|id| subc_protocol::machine_id::MachineId::parse(id).ok());
        repair_private_data(store.as_ref(), keystore);
    }
    let state = Arc::new(EngramState {
        operator: operator_confirm::Connection::new(&ack.subc_ops),
        restore_preview: restore_runtime::preview::Runtime::registered(),
        confirmed_restore: restore_runtime::confirmed::Runtime::registered(
            writer.clone(),
            ack.negotiated_ver,
            &ack.subc_ops,
        ),
        settings: Default::default(),
        signals: Default::default(),
        store,
        keystore,
        catalog_write_error,
        retired_cache_warnings: Default::default(),
        connection_file_path: config.connection_file_path.clone(),
        #[cfg(test)]
        repo_roots_override: Default::default(),
        run_slot: Default::default(),
        active_run: Default::default(),
        backup_jobs: Default::default(),
        backup_request_keys: Default::default(),
        unrecovered_restore_runs: Default::default(),
        restore_recovery_failures: Default::default(),
        restore_cleanup_pending: Default::default(),
        restore_recovery_ambiguities: Default::default(),
        #[cfg(test)]
        run_acquisitions: Default::default(),
        #[cfg(test)]
        capture_environment_derivations: Default::default(),
        #[cfg(test)]
        verify_cloud_override: Default::default(),
        health_cache: Default::default(),
        backup_usage_cache: Default::default(),
        backup_activity: Default::default(),
        backup_browse_cache: Default::default(),
        process_started_at: tokio::time::Instant::from_std(process_started_at),
        backup_setup: Default::default(),
        backup_join_incoming: Default::default(),
        membership: Default::default(),
        key_change: Default::default(),
        key_refresh: Default::default(),
        replacement: Default::default(),
        capture_failure_gate: Default::default(),
        in_flight_ops: Default::default(),
        session_lane: Default::default(),
        session_handoff_fence: Default::default(),
        session_progress_health: Default::default(),
        session_background: Default::default(),
        session_door_stale_head: Default::default(),
        hub_cuts: Default::default(),
        archive_tickets: Default::default(),
        session_routes: Default::default(),
        management_routes: Default::default(),
        request_budget: Default::default(),
        offsets_watches: Default::default(),
        session_door_metrics: Default::default(),
        repo_listing_cache: Default::default(),
        journal_summaries: Default::default(),
        #[cfg(test)]
        repo_piece_decode_count: Default::default(),
        consecutive_stale_dedup_self_heals: Default::default(),
        upload_outage: Default::default(),
        readiness_refusal: Default::default(),
    });
    // Before anything reads the records of an enrollment that is being replaced.
    if let Err((code, detail)) = state.clear_replaced_records() {
        tracing::error!(
            code = %code,
            detail = %detail,
            "could not clear the records of this computer's earlier place in the backup"
        );
    }
    backup_wipe::settle_adopted_wipe(&state);
    if let Some(store) = &state.store {
        store
            .recover_hub_source_uploads()
            .map_err(|e| ModuleError::Message(format!("hub cut startup recovery: {e}")))?;
        if let Some(dir) = &data_dir {
            hub_cut_jobs::archive::clean_up_at_startup(&state, store, dir);
        }
    }
    state.refresh_startup_health_cache();
    state.refresh_hub_cut_delete_count();
    // The guard is claimed before the frame loop reads its first request, so
    // no run can start ahead of the recovery it would race.
    let (claimed_tx, claimed_rx) = tokio::sync::oneshot::channel::<()>();
    let recovery_state = Arc::clone(&state);
    let mut boot_task = tokio::task::spawn_blocking(move || {
        let guard = RunGuard::acquire(&recovery_state, RunKind::BootRecovery).map_err(
            |(code, detail)| {
                ModuleError::Message(format!("boot recovery guard [{code}]: {detail}"))
            },
        )?;
        // The receiver only waits for the claim; if it is gone the loop has
        // already ended and there is nobody left to tell.
        let _ = claimed_tx.send(());
        let result = boot_recovery(&recovery_state);
        drop(guard);
        if result.is_ok() {
            recovery_state.refresh_health_cache();
        }
        result
    });
    // A closed channel means the task failed before claiming; its error is
    // returned when the loop below awaits the task.
    let _ = claimed_rx.await;
    // The frame loop below is the first thing that reads a route.bind, so only
    // now can a bind be answered. Until this declaration the daemon refuses
    // route.open as `module_warming` (retryable) instead of relaying binds
    // that would sit unread through the store open and migrations above.
    declare_ready(&writer, config).await?;
    tracing::info!(
        elapsed_ms = process_started_at.elapsed().as_millis() as u64,
        "the module is ready for requests"
    );
    let settings_task = settings.start(Arc::clone(&state), writer.clone());
    // From here the loop below reads every reply, including those to the self
    // claims that outgoing calls such as the vault's mint.
    outgoing::mark_serving();
    let mut boot_finished = false;
    let mut background_tasks = vec![
        backup_enable::start_recovery(&state),
        tokio::spawn(Arc::clone(&state).retry_vault()),
        tokio::spawn(enrollment::replace::resume(Arc::clone(&state))),
        background_task(
            "archive import cleanup",
            Arc::clone(&state),
            archive::import::expiry_loop,
        ),
        background_task("object read metrics", (), |()| {
            cloud::object_read_metrics::log_hourly()
        }),
    ];
    if state.store.is_some() {
        background_tasks.push(background_task(
            "hub jobs",
            (Arc::clone(&state), data_dir),
            |(state, dir)| hub_cut_jobs::run(state, dir),
        ));
    }
    background_tasks.extend(settings_task);
    let boot_outcome = |joined: Result<Result<(), ModuleError>, tokio::task::JoinError>| {
        let result = joined
            .map_err(|join| ModuleError::Message(format!("boot recovery panicked: {join}")))?;
        boot_recovery_allows_work(&state, result)
    };

    let stop = supervisor_stop();
    tokio::pin!(stop);
    let result = async {
        loop {
            // The read is pinned outside the select so a boot completion
            // mid-read never drops a partly read frame.
            let read = read_frame(read_half);
            tokio::pin!(read);
            let frame = loop {
                tokio::select! {
                    biased;
                    _ = &mut stop => break Ok(None),
                    joined = &mut boot_task, if !boot_finished => {
                        boot_finished = true;
                        let allow_work = boot_outcome(joined)?;
                        // Background capture scheduler: a cadence loop sampling OS
                        // signals and driving fleet captures. It lives as long
                        // as the module loop (aborted on exit) and shares the
                        // run guard with manual runs. See ARCHITECTURE.md Capture.
                        if allow_work {
                            background_tasks.push(background_task("backup schedule", Arc::clone(&state), scheduler_loop));
                            background_tasks.push(tokio::spawn(publication::uploaded_staging::free_disk_at_startup(Arc::clone(&state))));
                            background_tasks.push(background_task("conversation writer", Arc::clone(&state), session_scheduler_loop));
                            background_tasks.push(background_task("recovery key check", Arc::clone(&state), enrollment::recovery_renewal::run));
                            if state.store.is_some() {
                                background_tasks.push(background_task("backup join", Arc::clone(&state), backup_join::run));
                            }
                            background_tasks.push(background_task("backup key refresh", Arc::clone(&state), backup_enable::refresh_keys));
                            background_tasks.push(background_task("confirmed restore", Arc::clone(&state), restore_runtime::confirmed::maintain));
                        }
                    }
                    frame = &mut read => break frame,
                }
            };
            let frame = frame.map_err(|e| ModuleError::Message(e.to_string()))?;
            // A supervisor stop, clean EOF, or graceful goodbye.
            // A recovery still running is finished first: it is rolling back
            // or reclaiming state, and a failure must still end in an error.
            let keep_serving = match frame {
                Some(frame) if settings.handle(&frame, &writer) => true,
                Some(frame) => handle_frame(frame, &writer, &state).await?,
                None => false,
            };
            if !keep_serving {
                if !boot_finished {
                    boot_finished = true;
                    boot_outcome((&mut boot_task).await)?;
                }
                return Ok(());
            }
        }
    }
    .await;
    // Wait for each aborted task to drop: each holds a reference to `state`,
    // and with it the store lease, which a caller may reacquire as soon as
    // this returns. A vault retry already running on a blocking thread keeps
    // its own reference until that call returns (bounded by the vault's
    // call deadline); abort cannot stop it.
    state.backup_setup.stop();
    state.restore_preview.stop();
    for task in &background_tasks {
        task.abort();
    }
    for task in background_tasks {
        let _ = task.await;
    }
    // Both queues hold the store lease through active jobs. Cancel jobs still
    // waiting and give verifications and journaled upload passes the same exit budget.
    let verification = Arc::clone(&state.session_background.verification);
    let uploads = Arc::clone(&state.session_background.uploads);
    let budget = shutdown_budget_remaining();
    let release = async {
        // In-process protocol tests share their process and the device
        // registry with other tests; the supervised process exits here.
        if !cfg!(test) && result.is_ok() {
            session::device_lease::release_on_shutdown(state.store.clone(), budget).await;
        }
    };
    let (verifying, uploading, ()) = tokio::join!(
        tokio::task::spawn_blocking(move || verification.stop(budget)),
        tokio::task::spawn_blocking(move || uploads.stop(budget)),
        release,
    );
    let (verifying, uploading) = (verifying.unwrap_or(0), uploading.unwrap_or(0));
    if verifying > 0 || uploading > 0 {
        tracing::warn!(
            n_checks = verifying,
            n_uploads = uploading,
            timeout_ms = budget.as_millis() as u64,
            "stopped waiting for session checks and uploads while shutting down"
        );
    }
    state.operator.close();
    result
}

pub(crate) async fn drain_writer<W>(
    write_half: W,
    mut rx: mpsc::Receiver<Frame>,
) -> Result<(), ModuleError>
where
    W: AsyncWrite + Unpin,
{
    let mut writer = BufWriter::new(write_half);
    while let Some(mut frame) = rx.recv().await {
        write_one(&mut writer, &mut frame).await?;
        while let Ok(mut frame) = rx.try_recv() {
            write_one(&mut writer, &mut frame).await?;
        }
        writer
            .flush()
            .await
            .map_err(|e| ModuleError::Message(e.to_string()))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    Ok(())
}

/// Replies whose body carries a recovery code, by channel and correlation id.
/// The writer sends each one past its buffer and wipes the body once written.
static SECRET_REPLIES: std::sync::Mutex<Vec<(u16, u64)>> = std::sync::Mutex::new(Vec::new());
/// How many entries `SECRET_REPLIES` holds, so ordinary frames skip its lock.
static SECRET_REPLIES_PENDING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub(crate) fn mark_secret_reply(channel: u16, corr: u64) {
    SECRET_REPLIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((channel, corr));
    SECRET_REPLIES_PENDING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

fn take_secret_reply(frame: &Frame) -> bool {
    if SECRET_REPLIES_PENDING.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return false;
    }
    let mut pending = SECRET_REPLIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = (frame.header.channel, frame.header.corr);
    let Some(index) = pending.iter().position(|entry| *entry == key) else {
        return false;
    };
    pending.swap_remove(index);
    SECRET_REPLIES_PENDING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    true
}

/// Write one frame. A reply marked by `mark_secret_reply` goes straight to the
/// connection, so the buffer never holds a copy of it, and its body is wiped
/// as soon as it is written.
pub(crate) async fn write_one<W>(
    writer: &mut BufWriter<W>,
    frame: &mut Frame,
) -> Result<(), ModuleError>
where
    W: AsyncWrite + Unpin,
{
    let failed = |e: std::io::Error| ModuleError::Message(e.to_string());
    if !take_secret_reply(frame) {
        return write_frame(writer, frame)
            .await
            .map_err(|e| ModuleError::Message(e.to_string()));
    }
    writer.flush().await.map_err(failed)?;
    let written = write_frame(writer.get_mut(), frame).await;
    zeroize::Zeroize::zeroize(&mut frame.body);
    written.map_err(|e| ModuleError::Message(e.to_string()))
}

/// The private registration channel proves the supervised spawn's identity;
/// HELLO carries no launch nonce.
pub(crate) fn hello_body(config: &ModuleConfig) -> ModuleHelloBody {
    let mut manifest = manifest(&config.module_id);
    // Registered but not yet routable. The daemon registers the module when it
    // answers this HELLO, but the module can only open its store from the
    // descriptor in the HELLO_ACK and does not read frames until that is done.
    // A manifest that left readiness unset reads as ready, so a route.open in
    // that window was relayed as a route.bind nobody read, and failed as
    // `module_timeout` when opening and migrating the store outlasted the
    // daemon's bind budget. `declare_ready` flips this once the frame loop runs.
    manifest.ready = Some(false);
    let mut control_ops = vec![MODULE_CONTROL_OP_HEALTH_CHECK.to_string()];
    if settings::ENABLE_MANAGED_SETTINGS {
        control_ops.push(subc_protocol::config::CONFIG_REVIEW_OP.into());
    }
    ModuleHelloBody {
        manifest,
        protocol_ver: PROTOCOL_VERSION,
        control_ops: Some(control_ops),
        launch_nonce: None,
        module_capabilities: None,
        resume_token: None,
    }
}

async fn send_hello(
    writer: &mpsc::Sender<Frame>,
    config: &ModuleConfig,
) -> Result<(), ModuleError> {
    let body = serde_json::to_vec(&hello_body(config)).map_err(ModuleError::Json)?;
    let frame = Frame::build(FrameType::Hello, control_flags(), 0, 0, HELLO_CORR, body)
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, frame).await
}

/// Tell the daemon this module now accepts new routes: a `catalog.update`
/// that repeats the HELLO's roles unchanged and sets `ready`. The daemon's
/// reply arrives in the frame loop; see `handle_frame`.
async fn declare_ready(
    writer: &mpsc::Sender<Frame>,
    config: &ModuleConfig,
) -> Result<(), ModuleError> {
    let body = serde_json::to_vec(&ModuleControlRequestFromModule::CatalogUpdate {
        provides: manifest(&config.module_id).provides,
        capabilities: None,
        ready: Some(true),
    })
    .map_err(ModuleError::Json)?;
    let frame = Frame::build(FrameType::Request, control_flags(), 0, 0, READY_CORR, body)
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, frame).await
}

async fn expect_hello_ack<R>(reader: &mut R) -> Result<ModuleHelloAckBody, ModuleError>
where
    R: AsyncRead + Unpin,
{
    let frame = read_frame(reader)
        .await
        .map_err(|e| ModuleError::Message(e.to_string()))?
        .ok_or_else(|| ModuleError::Message("connection closed before HELLO_ACK".into()))?;
    match frame.header.ty {
        FrameType::HelloAck => serde_json::from_slice(&frame.body).map_err(ModuleError::Json),
        FrameType::Error => {
            let body =
                serde_json::from_slice::<ErrorBody>(&frame.body).map_err(ModuleError::Json)?;
            Err(ModuleError::Message(format!(
                "subc rejected HELLO: {} — {}",
                body.code, body.message
            )))
        }
        ty => Err(ModuleError::Message(format!(
            "unexpected frame {ty:?} awaiting HELLO_ACK"
        ))),
    }
}

/// Returns `Ok(false)` to stop the loop (graceful goodbye / EOF).
pub(crate) async fn handle_frame(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
) -> Result<bool, ModuleError> {
    if state.operator.reply(&frame) {
        return Ok(true);
    }
    if outgoing::reply(&frame) {
        return Ok(true);
    }
    match frame.header.ty {
        FrameType::Ping if frame.header.channel == 0 => {
            let pong = Frame::build_with_version(
                frame.header.ver,
                FrameType::Pong,
                frame.header.flags,
                0,
                0,
                frame.header.corr,
                Vec::new(),
            )
            .map_err(|e| ModuleError::Message(e.to_string()))?;
            send(writer, pong).await?;
            Ok(true)
        }
        FrameType::Goodbye if frame.header.channel == 0 => {
            let channels: Vec<_> = state
                .management_routes
                .lock()
                .unwrap()
                .keys()
                .copied()
                .collect();
            for channel in channels {
                state.offsets_watches.close_route(channel, None);
                state.backup_jobs.watches.close_route(channel, None);
            }
            Ok(false)
        }
        FrameType::Goodbye => {
            state
                .offsets_watches
                .close_route(frame.header.channel, Some(frame.header.epoch));
            state
                .backup_jobs
                .watches
                .close_route(frame.header.channel, Some(frame.header.epoch));
            state
                .management_routes
                .lock()
                .unwrap()
                .retain(|&channel, binding| {
                    channel != frame.header.channel || binding.epoch != frame.header.epoch
                });
            if let Ok(mut routes) = state.session_routes.lock() {
                routes.remove(&frame.header.channel);
            }
            Ok(true)
        }
        FrameType::Cancel => {
            state.offsets_watches.cancel(&frame);
            state.backup_jobs.watches.cancel(&frame);
            Ok(true)
        }
        FrameType::Request if frame.header.channel == 0 => {
            handle_control_request(frame, writer, state).await?;
            Ok(true)
        }
        // The daemon accepted the readiness declaration sent by `declare_ready`:
        // new routes are admitted from now on, and there is nothing to record.
        // Operator confirmations use separate correlations, so a channel-0
        // Response with this correlation id can only be that reply. A refusal
        // recorded earlier is cleared, though engram declares only once.
        FrameType::Response if frame.header.channel == 0 && frame.header.corr == READY_CORR => {
            if let Ok(mut refusal) = state.readiness_refusal.write() {
                *refusal = None;
            }
            Ok(true)
        }
        // The daemon refused the readiness declaration sent by `declare_ready`.
        // Retrying cannot help (the declaration repeats the roles the daemon
        // already accepted in the HELLO), and exiting would only restart into
        // the same refusal. So the module keeps running and records the
        // refusal, which health reports as degraded with the daemon's code and
        // message, because the daemon now refuses every route.open to engram
        // (session-door and management alike) as warming.
        FrameType::Error if frame.header.channel == 0 && frame.header.corr == READY_CORR => {
            let refusal = serde_json::from_slice::<ErrorBody>(&frame.body)
                .map(|error| format!("{}: {}", error.code, error.message))
                .unwrap_or_else(|_| {
                    format!("undecodable: {}", String::from_utf8_lossy(&frame.body))
                });
            tracing::error!(
                detail = %refusal,
                "the CortexKit daemon did not accept that this module is ready; it gets no new \
                requests"
            );
            if let Ok(mut recorded) = state.readiness_refusal.write() {
                *recorded = Some(refusal);
            }
            Ok(true)
        }
        FrameType::Request => {
            // Dispatch management requests CONCURRENTLY: a wire-driven
            // backup/publish/restore runs for minutes, and awaiting it here
            // parks the frame read loop — channel-0 health probes are never
            // read, three consecutive 5s probe deadlines blow, and the
            // supervisor tears the module down mid-run (observed twice at
            // ~100s into a publish: exactly three ~35s probe cycles).
            // Responses carry corr ids through the shared writer, so
            // concurrent completion is wire-safe; RunGuard still serializes
            // the runs themselves.
            // If a table of the connections is poisoned, nobody knows who
            // sent the request. Then it is refused, because the connection of a module
            // must not pass for that of the operator.
            let channel = frame.header.channel;
            let caller = match state.session_routes.lock() {
                Ok(routes) => match routes.get(&channel) {
                    Some(binding) => Ok((Some(binding.clone()), None)),
                    None => state
                        .management_routes
                        .lock()
                        .map(|routes| (None, routes.get(&channel).cloned()))
                        .map_err(drop),
                },
                Err(_) => Err(()),
            };
            let Ok((session_binding, management_binding)) = caller else {
                let Frame { header, body } = frame;
                drop(body);
                management::refuse_unknown_caller(writer, &header).await?;
                return Ok(true);
            };
            let Some(permit) = state.request_budget.try_admit(frame.body.len()) else {
                let Frame { header, body } = frame;
                drop(body);
                // Refuse stale or unknown callers without decoding the method.
                // Method-specific caller checks still run for admitted requests.
                let error = if let Some(binding) = session_binding {
                    let caller = if binding.epoch == header.epoch {
                        session_door::stream(binding.principal.as_ref(), binding.scoped)
                    } else {
                        Err(json!({"error": "caller_forbidden"}))
                    };
                    caller.err().map(session_door::error_body)
                } else if management_binding.is_none_or(|binding| binding.epoch != header.epoch) {
                    Some(json!({
                        "code": "caller_forbidden",
                        "message": "management operation requires an operator connection",
                    }))
                } else {
                    None
                };
                // Admission never waits for bytes to become available. Like any
                // other reply, the refusal can still wait for bounded egress.
                send_route_error_body(
                    writer,
                    header.ver,
                    header.channel,
                    header.epoch,
                    header.corr,
                    error.unwrap_or_else(|| {
                        json!({
                            "code": "unavailable",
                            "message": "Engram is processing too many request bytes; try again.",
                            "detail": {"retryable": true},
                        })
                    }),
                    None,
                )
                .await?;
                return Ok(true);
            };
            let session_route = session_binding.is_some();
            if session_route {
                if let Some((code, reason)) = state.recovery_request_refusal() {
                    session_door::record_recovery_refusal(state, &frame, &code);
                    send_route_error(
                        writer,
                        frame.header.ver,
                        frame.header.channel,
                        frame.header.epoch,
                        frame.header.corr,
                        &code,
                        &reason,
                    )
                    .await?;
                    return Ok(true);
                }
            }
            if !session_route && session_offsets_watch::is_request(&frame) {
                management::handle_management_request_from(
                    frame,
                    writer,
                    state,
                    management_binding,
                )
                .await?;
                return Ok(true);
            }
            // Classify module callers before spawning, and hand the binding on: a
            // following route close removes it, and must not change what a queued
            // request may do.
            let admitted_pair = management_binding.as_ref().is_some_and(|binding| {
                management::paired_project_request(binding, &frame)
                    || management::paired_computer_request(binding, &frame)
            });
            let module_management = management_binding.as_ref().is_some_and(|binding| {
                let restricted = binding.epoch != frame.header.epoch
                    || binding.scoped
                    || matches!(
                        binding.principal,
                        Some(subc_protocol::Principal::Reserved { .. })
                    );
                restricted
                    && !admitted_pair
                    && !management::local_project_request(binding, &frame)
                    && !management::restore_key_try_request(state, binding, &frame)
            });
            if module_management {
                management::refuse_restricted_caller(
                    writer,
                    &frame,
                    if session_route {
                        None
                    } else {
                        management_binding.as_ref()
                    },
                )
                .await?;
                return Ok(true);
            }
            let writer = writer.clone();
            let state = Arc::clone(state);
            tokio::spawn(async move {
                let _input_permit = permit;
                let result = if session_route {
                    session_door::serve(frame, &writer, &state).await
                } else {
                    management::handle_management_request_from(
                        frame,
                        &writer,
                        &state,
                        management_binding,
                    )
                    .await
                };
                if let Err(error) = result {
                    tracing::warn!(error = %error, "could not answer a request");
                }
            });
            Ok(true)
        }
        _ => Ok(true),
    }
}

/// Send an op's outcome on its route: a Response carrying `{result}`, or an
/// Error frame. A result too large to frame is still answered, with an error,
/// so the caller is never left waiting on a reply that was never sent.
pub(crate) async fn send_route_result(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    result: Result<serde_json::Value, (String, String)>,
) -> Result<(), ModuleError> {
    let value = match result {
        Ok(value) => value,
        Err((code, message)) => {
            return send_route_error(writer, ver, channel, epoch, corr, &code, &message).await
        }
    };
    send_route_response(writer, ver, channel, epoch, corr, value, None).await
}

async fn send_route_response(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    value: serde_json::Value,
    enriched: Option<serde_json::Value>,
) -> Result<(), ModuleError> {
    let mut reply =
        serde_json::Value::Object(serde_json::Map::from_iter([("result".into(), value)]));
    let mut enriched = enriched.map(|value| json!({"result": value}));
    let serialized = reply::body_with_causes(FrameType::Response, &reply, enriched.as_ref());
    // Recovery codes and the blobs returned by operator enrollment and paired
    // joins must not linger in freed memory. Wipe the value now and have the
    // writer wipe the framed body after sending it.
    let secret =
        scrub_recovery_code(&mut reply["result"]) | backup_join::scrub_reply(&mut reply["result"]);
    if let Some(enriched) = &mut enriched {
        scrub_recovery_code(&mut enriched["result"]);
        backup_join::scrub_reply(&mut enriched["result"]);
    }
    let (ty, body) = serialized?;
    match Frame::build_with_version(
        ver,
        ty,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        body,
    ) {
        Ok(response) => {
            if secret {
                mark_secret_reply(channel, corr);
            }
            send(writer, response).await
        }
        Err(error) => {
            send_route_error(
                writer,
                ver,
                channel,
                epoch,
                corr,
                "response_unframeable",
                &format!("the op completed but its reply could not be framed: {error}"),
            )
            .await
        }
    }
}

/// Wipe a reply's `recoveryCode` in place once its body has been serialized,
/// and say whether there was one.
pub(crate) fn scrub_recovery_code(result: &mut serde_json::Value) -> bool {
    match result.get_mut("recoveryCode") {
        Some(serde_json::Value::String(code)) => {
            zeroize::Zeroize::zeroize(code);
            true
        }
        _ => false,
    }
}

pub(crate) async fn send_route_error(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    code: &str,
    message: &str,
) -> Result<(), ModuleError> {
    let error = route_error_body(code, message)?;
    send_route_error_body(writer, ver, channel, epoch, corr, error, None).await
}

fn route_error_body(code: &str, message: &str) -> Result<serde_json::Value, ModuleError> {
    let mut error =
        serde_json::to_value(ErrorBody::new(code, message)).map_err(ModuleError::Json)?;
    if code == "archive_unreadable" && matches!(message, "password" | "account" | "damaged") {
        error["message"] = json!("archive could not be opened");
        error["detail"] = json!({ "reason": message });
    }
    if code == "invalid_request" && archive::import::is_refusal_reason(message) {
        error["message"] = json!("archive import request refused");
        error["detail"] = json!({ "reason": message });
    }
    if matches!(
        code,
        "operator_declined" | "operator_presence_unavailable" | "operator_confirm_failed"
    ) {
        error["message"] = json!(operator_confirm::REFUSAL_MESSAGE);
        error["detail"] = json!({ "daemonCode": message });
    }
    if code == "offset_mismatch" {
        if let Ok(offset) = serde_json::from_str::<serde_json::Value>(message) {
            error["expectedOffset"] = offset["expectedOffset"].clone();
            error["stream"] = offset["stream"].clone();
        }
    }
    if matches!(code, "target_in_use" | "target_unsupported_reparse_point") {
        if let Ok(refusal) = serde_json::from_str::<serde_json::Value>(message) {
            error["message"] = refusal["message"].clone();
            error["detail"] = json!({ "path": refusal["path"].clone() });
        }
    }
    // Restore read failures travel as JSON; verify still sends plain text
    // under the same codes, which stays as it is.
    if matches!(code, "cloud_read_error" | "local_read_error") {
        if let Ok(refusal) = serde_json::from_str::<serde_json::Value>(message) {
            error["message"] = refusal["message"].clone();
            error["detail"] = json!({
                "object": refusal["object"].clone(),
                "retryable": refusal["retryable"].clone(),
            });
        }
    }
    if code == "restore_recovery_pending" {
        if let Ok(refusal) = serde_json::from_str::<serde_json::Value>(message) {
            error["message"] = refusal["message"].clone();
            error["detail"] = json!({
                "entryId": refusal["entryId"],
                "live": refusal["live"],
                "undo": refusal["undo"],
                "tempRoot": refusal["tempRoot"],
            });
        }
    }
    if code == restore_runtime::damaged::REFUSED {
        if let Ok(refusal) = serde_json::from_str::<serde_json::Value>(message) {
            error["message"] = refusal["message"].clone();
            error["detail"] = json!({ "damaged": refusal["damaged"].clone() });
        }
    }
    if code == "quota_below_used" {
        if let Ok(refusal) = serde_json::from_str::<serde_json::Value>(message) {
            error["message"] = refusal["message"].clone();
            error["detail"] = refusal["detail"].clone();
        }
    }
    Ok(error)
}

/// Every refusal leaves through here, so this is where a fault of this computer's
/// proxy or clock gets its code and words. Inside the module it keeps the code of an
/// unreachable cloud, which the retries and offline readings go by.
fn name_local_fault_in(error: &mut serde_json::Value) -> Option<https::LocalFault> {
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
    let fault = https::local_fault_behind(&text(&error["code"]), &text(&error["message"]));
    if let Some(fault) = fault {
        error["code"] = json!(fault.code());
        error["message"] = json!(fault.message());
        // Some refusals say their message in the detail as well.
        if let Some(message) = error.get_mut("detail").and_then(|d| d.get_mut("message")) {
            *message = json!(fault.message());
        }
    }
    fault
}

async fn send_route_error_body(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    mut error: serde_json::Value,
    cause: Option<management::app_causes::RefusalContext<'_>>,
) -> Result<(), ModuleError> {
    let fault = name_local_fault_in(&mut error);
    let enriched = cause.and_then(|cause| cause.enrich(&error, fault));
    let (ty, body) = reply::body_with_causes(FrameType::Error, &error, enriched.as_ref())?;
    let frame = Frame::build_with_version(
        ver,
        ty,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, frame).await
}

pub(crate) async fn send(writer: &mpsc::Sender<Frame>, frame: Frame) -> Result<(), ModuleError> {
    let frame = reply::bound_frame(frame)?;
    writer
        .send(frame)
        .await
        .map_err(|_| ModuleError::Message("egress channel closed".into()))
}

pub(crate) fn control_flags() -> Flags {
    Flags::new(false, Priority::Passive, false)
}

/// The operations a paired CortexKit app may call, each with the title and
/// description that Connected Devices shows where a person switches off what
/// an app may do. It takes at most 60 and 120 characters.
const PAIRED_APP_OPERATIONS: [(&str, &str, &str); 10] = [
    (
        capture::project::OPERATION,
        "Back up a project folder",
        "Back up one project's files on this computer now.",
    ),
    (
        project_files::PREVIEW,
        "See what bringing project files would change",
        "Compare a project's files here with those from another of your computers.",
    ),
    (
        project_files::BRING,
        "Bring project files",
        "Copy a project's files from another computer's backup into its folder here.",
    ),
    (
        project_files::SOURCES,
        "See which computers have a project's files",
        "List your computers that backed up a project, and when.",
    ),
    (
        BACKUP_COMPUTERS_OP,
        "See your backed-up computers",
        "List the computers in your backup account and their newest backups.",
    ),
    (
        BACKUP_OVERVIEW_OP,
        "See backup status",
        "Show whether backup is on, the newest backup and the storage used.",
    ),
    (
        backup_app::watch::WATCH,
        "Follow backup status",
        "Keep the backup status up to date while its page is open.",
    ),
    (
        backup_enable::ENABLE,
        "Turn on backup",
        "Start cloud backup for this computer. You confirm it's you first.",
    ),
    (
        backup_enable::CANCEL,
        "Cancel turning on backup",
        "Stop setting up cloud backup before it has finished.",
    ),
    (
        backup_enable::JOIN,
        "Use another computer's backups",
        "Ask one of your computers to let this one use the same backup account.",
    ),
];

/// The module's capability manifest: a ManagementSurface exposing the
/// backup ops. Project-scoped identity (backups are per-project catalog
/// entries; `engram-catalog.json` descriptors are read per project root).
/// Storage is the module-owned SQLite holding generations, publication
/// state, the restore journal and the dedup map (owns_schema: true —
/// engram defines those tables; see `ARCHITECTURE.md` "Crates").
pub(crate) fn manifest(module_id: &str) -> ModuleManifest {
    manifest_with_restore_preview(module_id, restore_runtime::confirmed::ENABLED)
}

fn manifest_with_restore_preview(module_id: &str, preview: bool) -> ModuleManifest {
    let mut grants = vec![
        json!({"audience":"cortexkit-account:backup-read", "operation":"account_token"}),
        json!({"audience":"cortexkit-account:backup-enable", "operation":"account_token"}),
    ];
    // Older versions of Credential Vault reject the entire declaration if
    // any audience is unknown, including the two audiences they support.
    if preview {
        grants.push(json!({"audience":engram_core::restore_preview::TOKEN_AUD, "operation":"account_token"}));
    }
    // Built through the builder rather than a struct literal because
    // ModuleManifest is #[non_exhaustive]: builder setters are additive, so a
    // field landing upstream no longer breaks this construction site the way
    // self_signals did one wave ago.
    ModuleManifest::builder(module_id, env!("CARGO_PKG_VERSION"))
    .protocol_ver(PROTOCOL_VERSION)
    // The person-facing name the apps show where engram holds a grant.
    .display_name(Some("Backup and Restore".into()))
    .expect("the static display name is valid")
    .module_name(Some("Engram".into()))
    .expect("the static module name is valid")
    // A Lucide icon name; the apps draw it beside the module's Settings row.
    .icon("database-backup")
    .expect("the static icon name is valid")
    .hosts_third_party_code(false)
    .provider_declarations(Some(std::collections::BTreeMap::from([(
        "callosum".into(),
        json!({"version": 1, "phone_operations": PAIRED_APP_OPERATIONS.map(
            |(name, title, description)| json!({
                "surface": "management",
                "name": name,
                "audience": ["app"],
                "title": title,
                "description": description,
            }),
        )}).as_object().expect("static Callosum declaration is an object").clone(),
      ), (
          "claustrum".into(),
          json!({"v":1,"grants":grants}).as_object().expect("static Credential Vault declaration is an object").clone(),
      )])))
    .provides(vec![ProviderRole::InternalService {
        service_id: session_door::SERVICE_ID.into(),
        transport: subc_protocol::manifest::InternalTransport::Bulk,
        agent_facing: false,
        operations: session_door::METHODS.iter().map(|s| (*s).into()).collect(),
    }, ProviderRole::ManagementSurface {
            // Concurrent delivery is load-bearing, not merely tolerated: a
            // wire-driven publish runs for minutes, and serial delivery would
            // park channel-0 health probes behind it until the supervisor tore
            // the module down mid-run. The frame loop therefore spawns each
            // management request, and RunGuard — not the transport — serializes
            // the runs themselves. That is exactly the ModuleManaged contract:
            // subc keeps FIFO submission per channel, the module schedules.
            concurrency: Concurrency::ModuleManaged,
            operations: vec![
                ManagementOperation {
                    name: session_door::OFFSETS_WATCH.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Watch the daemon-attested module's durable and cloud offsets without polling.".to_string()),
                },
                ManagementOperation {
                    name: archive::tickets::TICKET_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Issue an in-memory ticket for a local password archive or restore.".to_string()),
                },
                ManagementOperation {
                    name: archive::ops::LIST_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("List published local Fonso archives and whether each can be opened.".to_string()),
                },
                ManagementOperation {
                    name: archive::ops::READ_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Read a chunk of a published Fonso archive's encrypted file.".to_string()),
                },
                ManagementOperation {
                    name: archive::ops::DELETE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Delete a published Fonso archive not in use by a cut.".to_string()),
                },
                ManagementOperation {
                    name: archive::import::BEGIN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Start or resume staging an encrypted Fonso archive.".to_string()),
                },
                ManagementOperation {
                    name: archive::import::APPEND_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Append a chunk to a Fonso archive upload.".to_string()),
                },
                ManagementOperation {
                    name: archive::import::STATUS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report the durable byte count and state of a Fonso archive upload.".to_string()),
                },
                ManagementOperation {
                    name: archive::import::COMMIT_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Verify and publish a staged Fonso archive.".to_string()),
                },
                ManagementOperation {
                    name: BACKUP_STATUS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report capture, publish, retention and GC state for this device.".to_string()),
                },
                ManagementOperation {
                    name: BACKUP_USAGE_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report the account's backup storage use, limit and growth forecast.".to_string()),
                },
                ManagementOperation {
                    name: BACKUP_OVERVIEW_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Summarize backup health, timing, storage use and the recovery key id of the current recovery copy.".to_string()),
                },
                ManagementOperation {
                    name: backup_app::watch::WATCH.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Watch backup health, timing and progress.".into()),
                },
                ManagementOperation {
                    name: backup_app::history::HISTORY.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("List one page of this computer's recent backup runs.".into()),
                },
                ManagementOperation {
                    name: backup_app::pause::PAUSE.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Pause scheduled backups on this computer.".into()),
                },
                ManagementOperation {
                    name: backup_app::pause::RESUME.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Resume scheduled backups on this computer.".into()),
                },
                ManagementOperation {
                    name: BACKUP_LIST_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("List one page of restore points across the account's computers.".to_string()),
                },
                ManagementOperation {
                    name: backup_app::delete_restore_points::OPERATION.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Preview or confirm deletion of old restore points on one computer.".into()),
                },
                ManagementOperation {
                    name: BACKUP_BROWSE_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Browse entries or one directory of a published restore point.".to_string()),
                },
                ManagementOperation {
                    name: BACKUP_COMPUTERS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("List the computers in this account's verified roster.".to_string()),
                },
                ManagementOperation {
                    name: project_files::PREVIEW.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Preview merging another computer's backed-up files into a local project folder.".into()),
                },
                ManagementOperation {
                    name: project_files::BRING.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Bring backed-up files into a local project folder without overwriting local edits.".into()),
                },
                ManagementOperation {
                    name: project_files::SOURCES.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("List the last file source for each folder brought into a local project.".into()),
                },
                ManagementOperation {
                    name: project_files::WATCH.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Watch completed file brings on this computer.".into()),
                },
                ManagementOperation {
                    name: BACKUP_WIPE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Wipe backup and session data while preserving account enrollment and control history.".to_string()),
                },
                ManagementOperation {
                    name: BACKUP_RUN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Capture a new generation from the fleet catalog and publish it.".to_string()),
                },
                ManagementOperation {
                    name: capture::project::OPERATION.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Back up this project's folders on this computer now.".into()),
                },
                ManagementOperation {
                    name: BACKUP_PUBLISH_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Publish an already-captured generation without recapturing.".to_string()),
                },
                ManagementOperation {
                    name: EXPORT_GENERATION_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Export one of this device's generations, its complete encrypted closure and keystore, to a private directory.".to_string()),
                },
                ManagementOperation {
                    name: GENERATION_RETIREMENT_BACKFILL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Record a tombstone for a generation whose local row was swept after it landed.".to_string()),
                },
                ManagementOperation {
                    name: RESTORE_RUN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Restore a generation, or selected paths from it, to a target tree. `generation` numbers are per device: `device` names whose generation to restore, and omitting it means this device. For vault recovery, use `privateTarget: true` and an existing empty, user-owned 0700 `targetRoot`. `dryRun: true` previews without writing or asking for confirmation.".to_string()),
                },
                ManagementOperation {
                    name: backup_app::jobs::RESTORE_START.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Start a background restore.".into()),
                },
                ManagementOperation {
                    name: backup_app::jobs::RESTORE_STATUS.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report a restore job's status.".into()),
                },
                ManagementOperation {
                    name: backup_app::jobs::RESTORE_CANCEL.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Cancel a restore before it starts installing.".into()),
                },
                ManagementOperation {
                    name: backup_app::jobs::EXPORT_START.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Start a background export of this computer's backup.".into()),
                },
                ManagementOperation {
                    name: backup_app::jobs::EXPORT_STATUS.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report an export job's status.".into()),
                },
                ManagementOperation {
                    name: backup_app::jobs::EXPORT_CANCEL.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Cancel an unfinished export.".into()),
                },
                ManagementOperation {
                    name: backup_app::jobs::WATCH.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Watch a restore or export job through its terminal status.".into()),
                },
                ManagementOperation {
                    name: RETENTION_SET_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Set account retention: required keepGenerations (integer >= 1) and optional keepDays (integer 1..=4294967295). A generation is kept while it is among the newest generations or younger than the age window. Requires an account JWT and this device's signature.".to_string()),
                },
                ManagementOperation {
                    name: RETAINED_ENTRIES_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("List retired entries still held by a cloud floor, by capturing device and rank, with uncompressed logical sizes.".to_string()),
                },
                ManagementOperation {
                    name: RELEASE_ENTRY_FLOORS_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Release selected retired entry floors by device, entryId and rank. Requires operator confirmation; deletion follows normal retention grace.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Development only: enroll with caller-supplied credentials or create a local-only account.".into()),
                },
                ManagementOperation {
                    name: backup_enable::ENABLE.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Start turning on backup for this computer. The Credential Vault asks the person to confirm.".into()),
                },
                ManagementOperation {
                    name: backup_enable::CANCEL.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Cancel turning on backup before the first upload starts.".into()),
                },
                ManagementOperation {
                    name: backup_enable::JOIN.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Use a paired computer's backup on this computer.".into()),
                },
                ManagementOperation {
                    name: RECOVER_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Recover account access and install this computer's operational key in one call. Supply `accountId`, `accountJwt` and `derivedKey` from the Credential Vault, or `recoveryCode` only for an unmoved account.".to_string()),
                },
                ManagementOperation {
                    name: backup_join::REQUEST.into(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Request to use this computer's backups, or the changed backup keys for a computer that uses them already.".into()),
                },
                ManagementOperation {
                    name: backup_join::STATUS.into(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Read a backup join request or check whether this computer is in backup.".into()),
                },
                ManagementOperation {
                    name: ENROLL_REQUEST_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Begin enrolling a second device and return its enrollment request.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_CHALLENGE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Answer an enrollment request with the challenge the new device must confirm.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_APPROVE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Approve an enrolling device once its verification code has been compared.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_COMPLETE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Finish enrollment on the new device after approval.".to_string()),
                },
                ManagementOperation {
                    name: REVOKE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Revoke a device and rotate the backup keys away from it, sealing the next recovery copy with the Credential Vault's recovery key. Only an unmoved account without a vault recovery key retains the legacy fallback.".to_string()),
                },
                ManagementOperation {
                    name: RECOVERY_CONFIRM_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Finish a pending legacy recovery-code confirmation.".to_string()),
                },
                ManagementOperation {
                    name: RECOVERY_MOVE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("With the computer's check, append RecoveryRenew to move backup recovery to the vault's recovery key without rotating backup keys. Every enrolled computer must have updated; the old backup recovery code then stops working.".to_string()),
                },
                ManagementOperation {
                    name: PURGE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Permanently delete this account and every object it holds in the cloud.".to_string()),
                },
                ManagementOperation {
                    name: UNENROLL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Clear local enrollment state after the account has been purged.".to_string()),
                },
                ManagementOperation {
                    name: QUOTA_SET_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Set the account's data quota (quotaBytes); never below the bytes already stored. Requires an account JWT and this device's signature.".to_string()),
                },
                ManagementOperation {
                    name: VERIFY_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Check that one of this device's published generations is fully restorable from the cloud.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_ADMIT_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Admit a session for durable streaming under this device's lease.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_READ_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Read authenticated session records from the cloud, optionally filtered by stream.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_STOP_EVAL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Evaluate whether a session may stop and release its lease.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_SEED_FENCE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Seed the fence a session's writer must satisfy before it may write.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_STATUS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report lease, writer and token state for admitted sessions.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_REGISTER_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Register a session with the cloud session gateway.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_HANDOFF_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Hand a session's lease to another device.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_FORCE_TAKE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Take a session's lease from a device that did not release it.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_PARK_REPAIR_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Repair a session parked in an uncertain lease state.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_FORK_PUBLISH_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Publish a forked session under a new session identity.".to_string()),
                },
                ManagementOperation {
                    name: ROOTS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report the storage roots this module reads and writes.".to_string()),
                },
            ].into_iter().chain(preview.then_some(restore_runtime::preview::OPS).into_iter().flatten().map(|name| ManagementOperation {
                name: name.into(),
                kind: ManagementOperationKind::Query,
                description: None,
            })).chain(preview.then_some(restore_runtime::confirmed::OPS).into_iter().flatten().map(|name| ManagementOperation {
                name: name.into(),
                kind: ManagementOperationKind::Mutate,
                description: None,
            })).collect(),
            config_schema: json!({ "type": "object" }),
            observability: Vec::new(),
            identity_scope: vec![IdentityScope::Project],
        }])
    // Route callers are keyed by the daemon-attested principal, never by a
    // project field in the bind identity.
    .capabilities(Some(CapabilityDeclarations {
        provides: vec![
            // Backup and Restore is installed on this computer.
            "backup/v1".to_string(),
            "engram-backup-enable/v1".to_string(),
            "engram-backup-join/v1".to_string(),
            "doctor/v1".to_string(),
            BIND_NO_PROJECT_CAPABILITY.to_string(),
            "engram-hub-cuts/v1".to_string(),
            subc_protocol::peer::OPERATOR_APP_CAPABILITY.to_string(),
            subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY.to_string(),
        ],
        requires: Vec::new(),
        must_never_reach: Vec::new(),
    }))
    .role_declarations(std::collections::BTreeMap::from([
        ("peer-sharing/v1".into(), backup_join::share_declaration()),
    ]))
    // consumes and self_signals remain undeclared rather than asserting an
    // authoritative empty list.
    .provenance(Some(manifest_provenance()))
    .registration_channel(true)
    .confirm_operations(Some(approval::ROUTINE_CONFIRM_OPERATIONS.iter().map(|name| (*name).into()).collect()))
    .operation_delivery(std::collections::BTreeMap::from([
        (session_door::OFFSETS_WATCH.into(), subc_protocol::manifest::OperationDelivery::WATCH),
         (backup_app::jobs::WATCH.into(), subc_protocol::manifest::OperationDelivery::WATCH),
         (backup_app::watch::WATCH.into(), subc_protocol::manifest::OperationDelivery::WATCH),
         (project_files::WATCH.into(), subc_protocol::manifest::OperationDelivery::WATCH),
    ]))
    .build()
}

/// Build facts this binary can state about itself. `wire_crate_version` is the
/// linked subc-protocol constant, filled in by the helper; `store_schema_version`
/// is the newest migration compiled in, so a supervisor comparing it with the
/// live store sees a stale binary directly; and the commit is the one build.rs
/// read at compile time, attested only when the tree was clean. The lock digest
/// is omitted rather than read from the source tree beside the binary, which
/// would describe that tree, not this build.
fn manifest_provenance() -> ManifestProvenance {
    let schema = engram_store::EngramStore::binary_schema_head().to_string();
    let source = build_git_sha_source(
        option_env!("ENGRAM_BUILD_REV"),
        option_env!("ENGRAM_BUILD_TREE"),
    );
    build_provenance_from_source(source, None, Some(&schema))
        // build.rs only stamps a 40-character hex commit, so this should not
        // fail; if it ever does, declare the commit absent rather than refuse
        // to start.
        .or_else(|_| {
            build_provenance_from_source(BuildGitShaSource::NeverDerived, None, Some(&schema))
        })
        .expect("provenance with no SHA and no lock digest has nothing to reject")
}

/// The registration manifest as `--manifest` prints it: with one more fact, for
/// the release script (`scripts/release/assets.py`), which declares this number to
/// the installer. The registration can't carry it, because the shared manifest type
/// has no field for it. Readers of that type ignore it.
fn printed_manifest() -> Result<serde_json::Value, serde_json::Error> {
    let mut printed = serde_json::to_value(manifest(DEFAULT_MODULE_ID))?;
    printed["provenance"]["release_store_format"] =
        engram_store::RELEASE_STORE_FORMAT.to_string().into();
    Ok(printed)
}

/// Map build.rs's stamps to a provenance source. No commit means the build had
/// no git checkout; a tree state other than `clean` is treated as dirty, so an
/// unexpected value can never attest a commit.
pub(crate) fn build_git_sha_source<'a>(
    revision: Option<&'a str>,
    tree: Option<&str>,
) -> BuildGitShaSource<'a> {
    match revision {
        None => BuildGitShaSource::NoGitDir,
        Some(revision) => BuildGitShaSource::Git {
            revision,
            tree_state: if tree == Some("clean") {
                subc_protocol::manifest::GitTreeState::Clean
            } else {
                subc_protocol::manifest::GitTreeState::Dirty
            },
        },
    }
}

#[derive(Debug)]
pub(crate) enum ModuleError {
    MissingRegistrationChannel,
    Message(String),
    Json(serde_json::Error),
}

impl fmt::Display for ModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRegistrationChannel => f.write_str(
                "missing subc registration channel; engram must be launched by the daemon",
            ),
            Self::Message(m) => write!(f, "{m}"),
            Self::Json(e) => write!(f, "json: {e}"),
        }
    }
}

impl Error for ModuleError {}

#[cfg(test)]
mod test_support;

// The Windows-only half of `private_data` lives in its own file so that its
// test fixtures, which start Windows helper programs, read as a test module to
// the source scan that checks every shipped child process clears its
// environment. The file's own code is gated the same way its parent is.
#[cfg(windows)]
#[path = "private_data/windows.rs"]
pub(crate) mod private_windows;

#[cfg(test)]
mod health_detail_tests;

#[cfg(test)]
use session_runtime::tests::fold::fold_scale_worker;
