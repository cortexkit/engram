#![allow(dead_code)]

#[path = "../../../engram-core/src/test_support.rs"]
mod kdf_support;
pub(crate) use kdf_support::kdf;

#[path = "test_supervisor.rs"]
mod supervisor_support;

#[path = "module_log.rs"]
mod module_log;
#[path = "stub_vault.rs"]
pub(crate) mod stub_vault;
#[allow(unused_imports)]
pub(crate) use module_log::{data_home_env, log_dir, log_lines, module_output, ModuleLog};
// Shared with the daemon's unit tests, which scan the files engram writes for
// keys the same way.
#[path = "../../src/secret_scan.rs"]
pub(crate) mod secret_scan;
// Not every test target that includes this support module stages keystores.
#[allow(unused_imports)]
pub(crate) use stub_vault::{keystore_bytes, write_keystore};

use std::{
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde_json::Value;
use subc_daemon::{serve_listeners, ControlHandler, Registry, Router, ServerAuth};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{
    authenticate_client, connection_file, generate_daemon_id, generate_key, read_frame,
    write_atomic, write_frame, ConnectionInfo, Endpoint, SCHEMA_VERSION,
};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout, Instant},
};

pub(crate) const MODULE_ID: &str = "engram";
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn assert_vault_enrolled(reply: &Value) {
    let result = &reply["result"];
    assert_eq!(result["complete"], true);
    assert!(result.get("recoveryCode").is_none());
    assert!(result.get("recoveryConfirmationRequired").is_none());
}

/// Stage a confirmed enrollment written by a build that still made recovery codes.
pub(crate) fn stage_legacy_cloud_enrollment(temp_dir: &Path, jwt: &str, quota: u64) -> String {
    use ed25519_dalek::SigningKey;
    use engram_core::{
        account::{create_account, GenesisEntropy},
        control,
        jwt::b64url_decode,
        wrapper::ArgonParams,
    };

    fn random<const N: usize>() -> [u8; N] {
        let mut bytes = [0; N];
        getrandom::getrandom(&mut bytes).unwrap();
        bytes
    }

    let claims: Value =
        serde_json::from_slice(&b64url_decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap();
    let sub = claims["sub"].as_str().unwrap();
    let account_id = engram_core::wire_hex::decode(sub)
        .or_else(|| engram_core::ulid::decode(sub))
        .unwrap();
    let device_seed = random();
    let public = SigningKey::from_bytes(&device_seed)
        .verifying_key()
        .to_bytes();
    let device_pseudonym = engram_core::cloud::sync::device_pseudonym(&public);
    let keyset_id = random();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64;
    let out = create_account(
        account_id,
        GenesisEntropy {
            bmk: random(),
            device_seed,
            recovery_seed: random(),
            code: random(),
            device_pseudonym,
            keyset_id,
            wrapper_salt: random(),
            wrapper_nonce: random(),
            locator_salt: random(),
        },
        ArgonParams::default(),
        ts,
    )
    .unwrap();
    let state = serde_json::json!({
        "account_id": account_id,
        "keyset_id": keyset_id,
        "device_pseudonym": device_pseudonym,
        "device_seed": device_seed,
        "bmks": [(0, *out.bmk)],
        "wrapper_locator": out.wrapper_locator,
        "control_head": control::record_hash(&out.genesis),
        "control_seq": 0,
        "verified_key_epoch": 0,
        "genesis_wire": control::record_to_bytes(&out.genesis),
        "wrapper_wire": out.wrapper_wire,
        "roster_devices": [(public, device_pseudonym)],
        "genesis_recovery_confirmed": true,
        "cloud_quota_bytes": quota,
    });
    let path = temp_dir.join("data/cortexkit/engram/keystore.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    assert!(!path.exists());
    let staging = path.with_extension("legacy-fixture");
    let file = engram_core::private_fs::open_options()
        .create_new(true)
        .open(&staging)
        .unwrap();
    serde_json::to_writer(file, &state).unwrap();
    std::fs::rename(staging, &path).unwrap();
    #[cfg(windows)]
    engram_core::private_fs::verify_private(&path).unwrap();
    out.recovery_code.to_string()
}

/// Re-run this libtest case from an immutable ckdev copy before any fixture is
/// built. The daemon refuses its scripted presence provider in other binaries;
/// running there could otherwise fall back to the real Touch ID on a
/// developer's macOS machine.
pub(crate) fn run_as_ckdev_test() -> bool {
    run_as_ckdev_test_with_env([])
}

pub(crate) fn run_as_ckdev_test_with_env<const N: usize>(env: [(&str, &str); N]) -> bool {
    let executable = std::env::current_exe().unwrap();
    if executable
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("ckdev-")
    {
        return false;
    }
    let thread = std::thread::current();
    let name = thread.name().expect("libtest names the test thread");
    // Keep the real-Worker scenarios serialized across their staged children,
    // just as cloud_v2's in-process serial guard serialized the original suite.
    static CLOUD_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _cloud = name
        .starts_with("cloud_v2::")
        .then(|| CLOUD_TEST.lock().unwrap_or_else(|p| p.into_inner()));
    // The parent libtest process already applied ignore filtering. Its exact
    // selection must still execute when the selected case is an opt-in test.
    let output = std::process::Command::new(cortexkit_test_support::ckdev_binary(&executable))
        .envs(env)
        .args([
            "--exact",
            name,
            "--include-ignored",
            "--nocapture",
            "--color",
            "never",
        ])
        .output()
        .expect("run the staged integration test");
    // Label child output to distinguish it from the outer test's verdict,
    // while keeping the child's assertion and daemon diagnostics on failure.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for line in stdout.lines().chain(stderr.lines()) {
        eprintln!("ckdev child | {line}");
    }
    assert!(
        output.status.success(),
        "ckdev test {name} failed: {}",
        output.status
    );
    // A successful libtest exit can also mean an exact filter selected nothing.
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")),
        "ckdev child did not execute exactly one passing test: {name}"
    );
    true
}

/// Refuse to build a test daemon outside the re-run copy on macOS, where a
/// daemon could reach the real presence prompt. Elsewhere there is no prompt to
/// reach, and the daemon's own fixtures (a temporary directory, an unprivileged
/// port, a connection file and the helper binaries the harness spawns) go
/// through the same host facilities on every platform.
fn assert_scripted_test_process() {
    let executable = std::env::current_exe().unwrap();
    if cfg!(target_os = "macos") {
        assert!(executable.file_name().unwrap().to_string_lossy().starts_with("ckdev-"),
            "refusing to construct a daemon outside a ckdev test process: OS presence must never be used by tests");
    }
}

/// A subc supervisor for the harness's in-process daemon, launching through the
/// test privacy trampoline on macOS (see `test_supervisor.rs`). Cargo builds
/// that binary for integration tests and names its path at compile time.
pub(crate) fn test_supervisor(
    registry: std::sync::Arc<subc_daemon::Registry>,
    policy: subc_daemon::RestartPolicy,
) -> subc_daemon::Supervisor {
    supervisor_support::supervisor_with_test_trampoline(registry, policy, || {
        env!("CARGO_BIN_EXE_ckdev-privacy-trampoline").into()
    })
}

/// Engram development builds take their cloud address from this variable.
pub(crate) const DEV_CLOUD_URL_ENV: &str = "ENGRAM_DEV_CLOUD_URL";

/// Where the harness remembers which Worker a test's Engram should use. Only
/// the harness reads this file; Engram sees the environment variable.
fn dev_cloud_file(config_home: &Path) -> PathBuf {
    config_home.join("ckdev-cloud-url")
}

/// Record the Worker the Engram launched with `config_home` should use.
pub(crate) fn use_dev_cloud(config_home: &Path, url: &str) {
    std::fs::create_dir_all(config_home).unwrap();
    std::fs::write(dev_cloud_file(config_home), url).unwrap();
}

/// The cloud address variable for an Engram launched with `config_home`.
/// Without a recorded Worker it is empty, which a development build reads as
/// "no cloud address": a test Engram never reaches the production cloud, and
/// a cloud-enrolled test computer stays offline unless its test names a Worker.
pub(crate) fn dev_cloud_env(config_home: &Path) -> (String, String) {
    let url = std::fs::read_to_string(dev_cloud_file(config_home)).unwrap_or_default();
    (DEV_CLOUD_URL_ENV.into(), url)
}

/// Acquire a fresh owner-only directory; its caller owns cleanup.
pub(crate) fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = temp_root();
    unique_temp_dir_in(&root, label, process::id(), &COUNTER).unwrap_or_else(|error| {
        panic!(
            "create private {label} fixture in {}: {error}",
            root.display()
        )
    })
}

pub(crate) fn unique_temp_dir_in(
    root: &Path,
    label: &str,
    pid: u32,
    counter: &AtomicU64,
) -> io::Result<PathBuf> {
    // Drop the temp root's trailing separator on Windows without
    // canonicalizing the path passed to child tools.
    #[cfg(windows)]
    let parent = {
        let path = root.components().as_path();
        engram_core::windows_file::open_directory_no_follow(path)?
    };
    loop {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        let name = format!("{label}-{pid}-{n}");
        let path = root.join(&name);
        // A killed process or a failed cleanup can leave this name behind for
        // a future process with the same PID. Only use a name we created.
        #[cfg(not(windows))]
        let created = engram_core::private_fs::create_dir(&path);
        #[cfg(windows)]
        let created =
            cortexkit_lease::create_private_dir_at(&parent, std::ffi::OsStr::new(&name)).map(drop);
        match created {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
}

/// The computer's temporary folder. On macOS its usual path goes through a link,
/// and engram backs up no project whose path does.
pub(crate) fn temp_root() -> PathBuf {
    let root = std::env::temp_dir();
    // Not on Windows: there the result starts with `\\?\`, which many programs don't
    // accept in a path.
    #[cfg(unix)]
    let root = root.canonicalize().unwrap_or(root);
    root
}

pub(crate) struct TestDaemon {
    pub(crate) registry: std::sync::Arc<Registry>,
    pub(crate) connection_file_path: PathBuf,
    pub(crate) temp_dir: PathBuf,
    pub(crate) operator_events: PathBuf,
    /// The stand-in for claustrum that holds an enrolled engram's keys.
    pub(crate) vault: stub_vault::StubVault,
    /// Extra environment for the Engram launched next for this daemon.
    engram_env: Vec<(String, String)>,
    supervisor: subc_daemon::SupervisorHandle,
    forwarding: std::sync::Arc<subc_daemon::ForwardingTable>,
    task: tokio::task::JoinHandle<Result<(), subc_daemon::ServerError>>,
    _temp_parent: tempfile::TempDir,
}

impl TestDaemon {
    /// Seed the file before launching Engram. This harness has no settings
    /// delivery service, so Engram takes its one-time startup fallback.
    pub(crate) fn write_startup_settings(&self, settings: Value) {
        let path = self.temp_dir.join("config/cortexkit/engram.jsonc");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(&settings).unwrap()).unwrap();
    }

    /// Point the Engram launched next for this daemon at a local Worker.
    /// Call it before launching Engram; see [`dev_cloud_env`].
    pub(crate) fn use_dev_cloud(&self, url: &str) {
        use_dev_cloud(&self.temp_dir.join("config"), url);
    }

    /// Launch Engram with this config home instead of the daemon's own.
    pub(crate) fn use_config_home(&mut self, path: &Path) {
        self.engram_env
            .push(("XDG_CONFIG_HOME".into(), path.display().to_string()));
    }

    pub(crate) fn use_dev_account(&mut self, url: &str) {
        self.engram_env
            .push(("ENGRAM_DEV_ACCOUNT_URL".into(), url.into()));
    }

    /// Make the Engram launched next for this daemon close every page-map leaf
    /// at 2,048 rows, as builds before the byte budget did. Published backups
    /// still hold such maps, so restoring and patching them must keep working.
    /// Call it before launching Engram.
    pub(crate) fn write_page_maps_like_older_builds(&mut self) {
        self.engram_env
            .push(("ENGRAM_TEST_PAGE_MAP_LEAF_ROWS".into(), "2048".into()));
    }

    /// Share the router's control-channel (channel 0) request forwarding table.
    /// Supervised health probes need it to route RPCs to the modules they check.
    pub(crate) fn forwarding(&self) -> std::sync::Arc<subc_daemon::ForwardingTable> {
        std::sync::Arc::clone(&self.forwarding)
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) async fn start_daemon() -> TestDaemon {
    start_daemon_inner(false).await
}

pub(crate) async fn start_daemon_with_storage() -> TestDaemon {
    start_daemon_inner(true).await
}

/// A daemon whose channel-0 handler checks HELLOs and consumer identities
/// against the launch nonces `supervisor` records when it spawns a module,
/// as the real daemon does for the modules it supervises.
pub(crate) async fn start_daemon_with_supervisor(
    supervisor: subc_daemon::SupervisorHandle,
) -> TestDaemon {
    start_daemon_with(false, Some(supervisor)).await
}

/// `start_daemon_with_supervisor` with managed storage, for supervised
/// modules that need a store: engram without one refuses `backup.run` with
/// `no_storage`.
pub(crate) async fn start_daemon_with_storage_and_supervisor(
    supervisor: subc_daemon::SupervisorHandle,
) -> TestDaemon {
    start_daemon_with(true, Some(supervisor)).await
}

async fn start_daemon_inner(with_storage: bool) -> TestDaemon {
    start_daemon_with(with_storage, None).await
}

/// A daemon with managed storage whose route.bind relay budget is `budget`
/// instead of the production 12s, so a test can make a bind that waits on
/// module startup fail in seconds.
pub(crate) async fn start_daemon_with_storage_and_bind_budget(budget: Duration) -> TestDaemon {
    start_daemon_configured(true, None, Some(budget)).await
}

async fn start_daemon_with(
    with_storage: bool,
    supervisor: Option<subc_daemon::SupervisorHandle>,
) -> TestDaemon {
    start_daemon_configured(with_storage, supervisor, None).await
}

async fn start_daemon_configured(
    with_storage: bool,
    supervisor: Option<subc_daemon::SupervisorHandle>,
    bind_budget: Option<Duration>,
) -> TestDaemon {
    start_daemon_with_operator_script(with_storage, supervisor, bind_budget, None, None).await
}

pub(crate) async fn start_daemon_with_operator_script(
    with_storage: bool,
    supervisor: Option<subc_daemon::SupervisorHandle>,
    bind_budget: Option<Duration>,
    script: Option<&str>,
    limits: Option<subc_daemon::operator_confirm::OperatorLimits>,
) -> TestDaemon {
    start_daemon_for_test(
        with_storage,
        supervisor,
        bind_budget,
        script,
        limits,
        None,
        &temp_root(),
    )
    .await
}

pub(crate) async fn start_daemon_with_operator_script_in(root: &Path, script: &str) -> TestDaemon {
    start_daemon_for_test(true, None, None, Some(script), None, None, root).await
}

pub(crate) async fn start_daemon_for_backup_join(
    supervisor: subc_daemon::SupervisorHandle,
    machine: &str,
) -> TestDaemon {
    start_daemon_for_test(
        true,
        Some(supervisor),
        None,
        None,
        None,
        Some(machine),
        &temp_root(),
    )
    .await
}

async fn start_daemon_for_test(
    with_storage: bool,
    supervisor: Option<subc_daemon::SupervisorHandle>,
    bind_budget: Option<Duration>,
    script: Option<&str>,
    limits: Option<subc_daemon::operator_confirm::OperatorLimits>,
    machine: Option<&str>,
    root: &Path,
) -> TestDaemon {
    assert_scripted_test_process();
    // Reserve a fresh parent even if an earlier test process left files behind
    // and its PID was recycled. Keep the path short for Windows.
    let temp_parent = tempfile::Builder::new()
        .prefix("eg")
        .tempdir_in(root)
        .unwrap();
    let temp_dir = temp_parent.path().join("d");
    // The connection file must live in an owner-only directory, even when
    // this fixture's temporary parent has a broader Windows ACL.
    cortexkit_lease::create_private_dir(&temp_dir).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connection_file_path = temp_dir.join("subc-conn.json");
    let conn = ConnectionInfo {
        schema: SCHEMA_VERSION,
        endpoints: vec![Endpoint {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port,
        }],
        key: generate_key().unwrap(),
        daemon_id: generate_daemon_id().unwrap(),
        pid: process::id(),
        daemon_ver: "0.50.3".to_owned(),
        wire_version: Some(subc_protocol::PROTOCOL_VERSION),
    };
    write_atomic(&connection_file_path, &conn).unwrap();

    let registry = std::sync::Arc::new(Registry::default());
    let operator_script = temp_dir.join("operator.script");
    let operator_events = temp_dir.join("operator.events");
    std::fs::write(
        &operator_script,
        script
            .map(str::to_owned)
            .unwrap_or_else(|| "approve\n".repeat(4096)),
    )
    .unwrap();
    let forwarding = std::sync::Arc::new(subc_daemon::ForwardingTable::default());
    forwarding.configure_operator_script(&operator_script, Some(&operator_events), limits);
    let mut control = ControlHandler::with_forwarding(std::sync::Arc::clone(&registry), forwarding);
    if let Some(machine) = machine {
        control = control.with_machine_id(Some(machine.parse().unwrap()));
    }
    if with_storage {
        control =
            control.with_storage_config(Some(subc_daemon::daemon_config::StorageConfig::Sqlite {
                data_home: temp_dir.join("data"),
            }));
    }
    let supervisor = supervisor.unwrap_or_default();
    control = control.with_supervisor(supervisor.clone());
    if let Some(budget) = bind_budget {
        control = control.with_route_bind_relay_timeout(budget);
    }
    let router = std::sync::Arc::new(Router::with_control_handler(std::sync::Arc::new(control)));
    let forwarding = router.forwarding();
    let auth = ServerAuth::new(conn.key, conn.daemon_id, conn.daemon_ver);
    record_daemon_start(port, &temp_dir);
    let task = tokio::spawn(serve_listeners(vec![listener], router, auth));
    // Listener startup installs the supervisor's registration-channel service.
    // Complete a handshake before any child can try to adopt its channel.
    drop(connect_consumer(&connection_file_path).await);
    let vault = stub_vault::StubVault::start(&connection_file_path).await;
    TestDaemon {
        registry,
        connection_file_path,
        temp_dir,
        operator_events,
        vault,
        engram_env: Vec::new(),
        supervisor,
        forwarding,
        task,
        _temp_parent: temp_parent,
    }
}

pub(crate) struct ModuleProcess {
    child: ModuleChild,
}

impl ModuleProcess {
    pub(crate) fn supervised_status(&self) -> subc_daemon::supervise::ModuleStatus {
        let ModuleChild::Supervised(module) = &self.child else {
            panic!("expected a supervised module");
        };
        module.status().expect("read supervised process status")
    }

    pub(crate) async fn stop(&self) {
        let ModuleChild::Supervised(module) = &self.child else {
            panic!("orderly shutdown needs a supervised module");
        };
        module.stop().await.expect("stop the module");
    }
}

enum ModuleChild {
    Direct(Box<Child>),
    Supervised(subc_daemon::SupervisedModule),
}

impl ModuleChild {
    fn kill_supervised(
        module: &subc_daemon::SupervisedModule,
        required: bool,
    ) -> std::io::Result<()> {
        use std::io::Error;

        let status = module.status().map_err(Error::other)?;
        let Some(pid) = status.pid else {
            return if required {
                Err(Error::other(
                    "supervised module has no running process to kill",
                ))
            } else {
                Ok(())
            };
        };
        // Check the supervisor's recorded start time just before stopping the
        // module, not its descendants. Linux uses a process file descriptor
        // when available; Windows retains a limited-access process handle.
        let start = status
            .process_start_time
            .ok_or_else(|| Error::other("supervised process has no recorded creation time"))?;
        let process = subc_os::Process::open(pid)?
            .ok_or_else(|| Error::other("supervised process is no longer present"))?;
        if process.observe().map(|observation| observation.start_time) != Some(start) {
            return Err(Error::other(
                "supervised process creation time did not match",
            ));
        }
        #[cfg(unix)]
        if !process.signal(subc_os::Signal::Kill)? {
            return Err(Error::other("supervised process exited before termination"));
        }
        #[cfg(windows)]
        {
            if !process.terminate_with_exit_code(1)? {
                return Err(Error::other("supervised process exited before termination"));
            }
            if !process.wait_for_exit(SETUP_TIMEOUT)? {
                return Err(Error::other("terminated supervised process did not exit"));
            }
        }
        Ok(())
    }

    async fn kill(&mut self) -> std::io::Result<()> {
        match self {
            Self::Direct(child) => child.kill().await,
            Self::Supervised(module) => Self::kill_supervised(module, true),
        }
    }
}

impl Drop for ModuleProcess {
    fn drop(&mut self) {
        let result = match &mut self.child {
            ModuleChild::Direct(child) => child.start_kill(),
            ModuleChild::Supervised(module) => ModuleChild::kill_supervised(module, false),
        };
        if let Err(error) = result {
            eprintln!("could not terminate test module during cleanup: {error}");
        }
    }
}

/// Give a stand-in daemon the same private registration transport a supervisor
/// would give engram, without imposing the real daemon's control replies.
pub(crate) async fn spawn_engram_on_registration(
    subc_connection_file: &Path,
) -> (ModuleProcess, Box<dyn subc_client_rs::ModuleStream>) {
    use subc_os::registration_channel as channel;
    let mut command = Command::new(cortexkit_test_support::ckdev_binary(env!(
        "CARGO_BIN_EXE_ck-engram"
    )));
    command
        .arg("--subc")
        .arg(subc_connection_file)
        .env("SUBC_MODULE_ID", MODULE_ID)
        .env(channel::DAEMON_PID_ENV, std::process::id().to_string())
        .env(
            "XDG_CONFIG_HOME",
            subc_connection_file.parent().unwrap().join("config"),
        )
        .envs([
            data_home_env(subc_connection_file.parent().unwrap()),
            dev_cloud_env(&subc_connection_file.parent().unwrap().join("config")),
        ])
        .stderr(process::Stdio::inherit())
        .kill_on_drop(true);
    #[cfg(unix)]
    let stream = {
        let (parent, child, value) = channel::registration_socketpair().unwrap();
        command.env(channel::REGISTRATION_FD_ENV, value);
        let mut slots = channel::ChildDescriptorSlots::default();
        slots.channel(child).unwrap();
        slots.install(command.as_std_mut());
        parent.set_nonblocking(true).unwrap();
        Box::new(tokio::net::UnixStream::from_std(parent).unwrap())
            as Box<dyn subc_client_rs::ModuleStream>
    };
    #[cfg(windows)]
    let stream = {
        let name = format!(
            r"\\.\pipe\engram-registration-{}-{}",
            std::process::id(),
            subc_connection_file
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
        );
        let server = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        command.env(channel::REGISTRATION_PIPE_ENV, name);
        server
    };
    let child = command.spawn().expect("spawn ckdev-engram");
    drop(command);
    #[cfg(windows)]
    let stream = {
        timeout(SETUP_TIMEOUT, stream.connect())
            .await
            .unwrap()
            .unwrap();
        Box::new(stream) as Box<dyn subc_client_rs::ModuleStream>
    };
    (
        ModuleProcess {
            child: ModuleChild::Direct(Box::new(child)),
        },
        stream,
    )
}

/// How long a registered module may take to declare itself ready. For engram
/// that is opening and migrating its managed store, which on a loaded build
/// server has taken longer than the daemon's 12s route.bind budget. Before
/// engram declared readiness, that store work was bounded by the bind budget
/// on the first route.open, and failed with `module_timeout` when it ran over.
/// The bound here only stops a module that never becomes ready from hanging
/// the test; it does not stand in for a readiness signal.
const READINESS_TIMEOUT: Duration = Duration::from_secs(60);

/// Wait until `module_id` is registered (within `wait`) AND has declared
/// itself ready for new routes (within `READINESS_TIMEOUT` of registering),
/// which is the daemon's own admission signal for `route.open`.
///
/// Registration alone is not enough: the daemon registers engram when it
/// answers engram's HELLO, but engram then opens and migrates its managed
/// store before its frame loop reads anything. A route.open sent in that
/// window was relayed as a route.bind nobody read and, when the store work
/// outlasted the daemon's 12s bind budget on a loaded machine, failed as
/// `module_timeout`. Engram now registers as not ready and declares itself
/// ready once its frame loop runs; until then the daemon refuses route.open
/// as `module_warming`. A module that never declares readiness (the stub
/// modules some tests register) reads as ready from registration on.
pub(crate) async fn wait_for_registration(registry: &Registry, module_id: &str, wait: Duration) {
    let registered_by = Instant::now() + wait;
    while registry.get_module(module_id).unwrap().is_none() {
        assert!(
            Instant::now() < registered_by,
            "module {module_id} did not register within {wait:?}"
        );
        sleep(Duration::from_millis(20)).await;
    }
    let registered_at = Instant::now();
    loop {
        match registry.get_module(module_id).unwrap() {
            Some(registration) if registration.ready => return,
            registration => assert!(
                registered_at.elapsed() < READINESS_TIMEOUT,
                "module {module_id} registered but did not declare itself ready within \
                 {READINESS_TIMEOUT:?} (still registered: {})",
                registration.is_some()
            ),
        }
        sleep(Duration::from_millis(20)).await;
    }
}

pub(crate) async fn connect_consumer(connection_file_path: &Path) -> TcpStream {
    let conn = connection_file::read(connection_file_path).unwrap();
    let endpoint = conn.endpoints.first().unwrap();
    let mut stream = timeout(
        READ_TIMEOUT,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .expect("consumer connection must not hang")
    .unwrap();
    authenticate_client(&mut stream, &conn, Duration::from_secs(2))
        .await
        .unwrap();
    stream
}

async fn read_frame_timeout(stream: &mut TcpStream) -> subc_protocol::Frame {
    read_frame_timeout_with(stream, READ_TIMEOUT).await
}

pub(crate) async fn read_frame_timeout_with(
    stream: &mut TcpStream,
    wait: Duration,
) -> subc_protocol::Frame {
    timeout(wait, async {
        read_frame(stream)
            .await
            .unwrap()
            .expect("connection should stay open")
    })
    .await
    .expect("timed out waiting for a frame")
}

pub(crate) async fn control_rpc(
    stream: &mut TcpStream,
    corr: u64,
    body: Value,
) -> subc_protocol::Frame {
    let request = subc_protocol::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    timeout(READ_TIMEOUT, async {
        write_frame(stream, &request).await.unwrap();
        loop {
            let frame = read_frame_timeout(stream).await;
            if frame.header.channel == 0
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
                && frame.header.corr == corr
            {
                // The internal services aren't there before the end of the start. A
                // refusal as `module_warming` comes earlier; one test looks at it.
                let refusal = serde_json::from_slice::<Value>(&frame.body);
                if refusal.is_ok_and(|r| r["code"] == "busy" && still_starting(&r)) {
                    sleep(Duration::from_millis(50)).await;
                    write_frame(stream, &request).await.unwrap();
                    continue;
                }
                return frame;
            }
        }
    })
    .await
    .expect("control RPC never received its correlated reply")
}

/// When each test daemon started listening and its temp directory, keyed by
/// its port, so a setup failure on a consumer stream can say how long after
/// daemon start it came and find that daemon's managed store.
type DaemonStarts = std::collections::HashMap<u16, (Instant, PathBuf)>;

fn daemon_starts() -> &'static std::sync::Mutex<DaemonStarts> {
    static STARTS: std::sync::OnceLock<std::sync::Mutex<DaemonStarts>> = std::sync::OnceLock::new();
    STARTS.get_or_init(Default::default)
}

pub(crate) fn record_daemon_start(port: u16, temp_dir: &Path) {
    daemon_starts()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .insert(port, (Instant::now(), temp_dir.to_path_buf()));
}

fn daemon_of(stream: &TcpStream) -> Option<(Instant, PathBuf)> {
    let peer = stream.peer_addr().ok()?;
    daemon_starts()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(&peer.port())
        .cloned()
}

fn since_daemon_start(stream: &TcpStream) -> String {
    match daemon_of(stream) {
        Some((started, _)) => format!("{:?}", started.elapsed()),
        None => "unknown (no daemon recorded for this stream)".to_owned(),
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// When the engram module's managed store applied its schema migrations,
/// relative to `sent_unix` (when the refused request was sent), read from the
/// `applied_at_unix` column the store's migration runner stamps on each one.
/// The module opens and migrates its store after the daemon has registered
/// it and before its frame loop reads anything, so this says whether that
/// startup work was still running while the request waited.
fn store_migration_timeline(stream: &TcpStream, sent_unix: i64) -> String {
    let Some((_, temp_dir)) = daemon_of(stream) else {
        return "store: unknown daemon".to_owned();
    };
    let path = temp_dir
        .join("data/cortexkit")
        .join(MODULE_ID)
        .join("store.db");
    if !path.exists() {
        return format!("store: none at {}", path.display());
    }
    let read = || -> rusqlite::Result<(i64, Option<i64>, Option<i64>)> {
        let conn = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        conn.busy_timeout(Duration::from_secs(2))?;
        conn.query_row(
            "SELECT COUNT(*), MIN(applied_at_unix), MAX(applied_at_unix) FROM cortexkit_schema_version",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
    };
    let now = unix_now_secs() - sent_unix;
    match read() {
        Ok((count, Some(first), Some(last))) => format!(
            "store: {count} migrations applied from {:+}s to {:+}s relative to the request \
             (now {now:+}s)",
            first - sent_unix,
            last - sent_unix,
        ),
        Ok(_) => format!("store: no migration applied yet (now {now:+}s after the request)"),
        // A store whose first migration has not committed yet may not even
        // have the version table.
        Err(error) => format!("store: unreadable at {}: {error}", path.display()),
    }
}

/// Return a control reply's JSON body, or panic naming what the daemon said
/// instead: the decoded subc `ErrorBody` (code, message, detail), the request
/// that was refused, and how long after daemon start the refusal came.
fn expect_control_response(
    stream: &TcpStream,
    frame: &subc_protocol::Frame,
    request: &str,
    context: impl FnOnce() -> String,
) -> Value {
    if frame.header.ty == FrameType::Response {
        return serde_json::from_slice(&frame.body).unwrap();
    }
    let elapsed = since_daemon_start(stream);
    let context = context();
    match serde_json::from_slice::<subc_protocol::ErrorBody>(&frame.body) {
        Ok(error) if frame.header.ty == FrameType::Error => panic!(
            "{request} refused {elapsed} after daemon start: code={} message={:?} detail={}; {context}",
            error.code,
            error.message,
            error
                .detail
                .map_or_else(|| "none".to_owned(), |detail| detail.to_string()),
        ),
        _ => panic!(
            "{request} answered with a {:?} frame {elapsed} after daemon start, not a Response: {}; {context}",
            frame.header.ty,
            String::from_utf8_lossy(&frame.body)
        ),
    }
}

pub(crate) async fn catalog_list(stream: &mut TcpStream, corr: u64) -> Vec<Value> {
    let frame = control_rpc(stream, corr, serde_json::json!({ "op": "catalog.list" })).await;
    let value = expect_control_response(stream, &frame, "catalog.list", String::new);
    value["modules"].as_array().cloned().unwrap_or_default()
}

pub(crate) async fn route_open(stream: &mut TcpStream, corr: u64) -> (u16, u32) {
    let target = RouteTarget::ManagementSurface {
        module_id: MODULE_ID.to_string(),
    };
    let identity = BindIdentity::new("engram-e2e", "session-1");
    let sent_unix = unix_now_secs();
    let frame = control_rpc(
        stream,
        corr,
        serde_json::json!({ "op": "route.open", "target": target, "identity": identity }),
    )
    .await;
    let value = expect_control_response(
        stream,
        &frame,
        &format!("route.open of the {MODULE_ID} management surface"),
        || store_migration_timeline(stream, sent_unix),
    );
    (
        value["route_channel"].as_u64().unwrap() as u16,
        value["route_epoch"].as_u64().unwrap_or(0) as u32,
    )
}

/// A frame deadline for requests that do REAL WORK behind the wire.
///
/// `READ_TIMEOUT` is sized for management calls that answer from memory. A
/// `backup.run` against a live Worker captures the fleet, seals objects, pages a
/// declaration, uploads, and commits a head inside ONE request/response pair, so
/// thirty seconds is not a slow answer, it is the wrong question. Measured at
/// 111s and 120s solo for the real-Worker trial; under a parallel gate it is
/// longer still, and the timeout fired there while passing in isolation.
pub(crate) const CLOUD_WORK_TIMEOUT: Duration = Duration::from_secs(600);

pub(crate) async fn route_request(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
) -> subc_protocol::Frame {
    route_request_with(stream, route, corr, body, READ_TIMEOUT).await
}

pub(crate) async fn route_request_with(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
    wait: Duration,
) -> subc_protocol::Frame {
    let gated = expects_operator_prompt(&body);
    let wait = if gated {
        wait.max(Duration::from_secs(300))
    } else {
        wait
    };
    let events = daemon_of(stream).map(|(_, dir)| dir.join("operator.events"));
    let prompts_before = events
        .as_deref()
        .map(prompt_events)
        .map(|events| events.len())
        .unwrap_or(0);
    let frame = subc_protocol::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    // A stream of unrelated frames must not reset the request's hang deadline.
    let reply = timeout(wait, async {
        write_frame(stream, &frame).await.unwrap();
        loop {
            let reply = read_frame_timeout_with(stream, wait).await;
            if reply.header.corr == corr
                && matches!(reply.header.ty, FrameType::Response | FrameType::Error)
            {
                let refused = reply.header.ty == FrameType::Error;
                engram_worker_harness::record_rpc_reply(
                    body["method"].as_str().unwrap_or("<unknown>"),
                    &reply.body,
                    refused,
                );
                // How long the start takes depends on the computer.
                if refused && serde_json::from_slice(&reply.body).is_ok_and(|r| still_starting(&r))
                {
                    sleep(Duration::from_millis(50)).await;
                    write_frame(stream, &frame).await.unwrap();
                    continue;
                }
                return reply;
            }
        }
    })
    .await
    .expect("route RPC never received its correlated reply");
    if gated && reply.header.ty == FrameType::Response {
        let events = events.expect("a gated management call belongs to a scripted test daemon");
        assert!(prompt_events(&events).len() > prompts_before,
            "successful {} had no scripted prompt_shown event; a real OS provider or a missing gate is not a test approval", body["method"]);
    }
    reply
}

fn expects_operator_prompt(body: &Value) -> bool {
    match body["method"].as_str().unwrap_or_default() {
        "restore.run" => body["params"]["dryRun"] != true,
        "engram.enroll_complete" => body["params"].get("approveBlob").is_some(),
        "engram.enroll"
        | "engram.enroll_approve"
        | "engram.recover"
        | "engram.recovery_confirm"
        | "engram.revoke"
        | "engram.purge"
        | "engram.unenroll"
        | "engram.retention_set"
        | "engram.release_entry_floors"
        | "engram.quota_set"
        | "engram.export_generation"
        | "engram.generation_retirement_backfill"
        | "session.force_take"
        | "session.park_repair" => true,
        _ => false,
    }
}

/// Whether a refusal only says that engram has just started: first it isn't
/// ready for routes, then it finishes interrupted restores. A client asks
/// again, and so does a test.
pub(crate) fn still_starting(refusal: &Value) -> bool {
    let message = refusal["message"].as_str().unwrap_or_default();
    match refusal["code"].as_str() {
        Some("module_warming") => true,
        Some("busy") => message.starts_with("boot recovery is running"),
        _ => false,
    }
}

pub(crate) fn prompt_events(path: &Path) -> Vec<Value> {
    match std::fs::read_to_string(path) {
        Ok(contents) => contents
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).expect("scripted provider emits JSON events")
            })
            .filter(|event| event["event"] == "prompt_shown")
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(error) => panic!("read scripted provider events: {error}"),
    }
}

pub(crate) async fn open_engram_route() -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    open_route_on(start_daemon().await).await
}

pub(crate) async fn open_engram_route_with_storage(
) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    open_route_on(start_daemon_with_storage().await).await
}

/// `open_engram_route_with_storage` whose Engram uses `worker_url` as its
/// cloud address.
pub(crate) async fn open_engram_route_with_dev_cloud(
    worker_url: &str,
) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    let daemon = start_daemon_with_storage().await;
    daemon.use_dev_cloud(worker_url);
    open_route_on(daemon).await
}

/// `open_engram_route_with_storage` with the module's log, for tests that
/// assert on what the module logs.
pub(crate) async fn open_engram_route_with_storage_logged(
) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32), ModuleLog) {
    open_route_on_logged(start_daemon_with_storage().await).await
}

pub(crate) async fn open_route_on_logged(
    daemon: TestDaemon,
) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32), ModuleLog) {
    let log = ModuleLog::new(&daemon.temp_dir);
    let (module, consumer, route) = start_module_route(&daemon).await;
    (daemon, module, consumer, route, log)
}

pub(crate) async fn open_route_on(
    daemon: TestDaemon,
) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    let (module, consumer, route) = start_module_route(&daemon).await;
    (daemon, module, consumer, route)
}

/// Force the module to exit, as a crash would, and start a new module
/// process on the SAME daemon, so it finds the dead process's keystore and
/// SQLite store exactly as they were left. Returns the new process and a fresh
/// route to it; the old consumer's route died with the old process.
///
/// The daemon refuses a second active registration under one module id, so
/// the new process is started only after the daemon has noticed the old
/// connection drop and removed its registration.
pub(crate) async fn crash_and_restart_engram_route(
    daemon: &TestDaemon,
    mut module: ModuleProcess,
) -> (ModuleProcess, TcpStream, (u16, u32)) {
    module.child.kill().await.expect("kill the module process");
    let deadline = Instant::now() + SETUP_TIMEOUT;
    while daemon.registry.get_module(MODULE_ID).unwrap().is_some() {
        assert!(
            Instant::now() < deadline,
            "the killed module's registration did not clear within {SETUP_TIMEOUT:?}"
        );
        sleep(Duration::from_millis(20)).await;
    }
    start_module_route(daemon).await
}

async fn start_module_route(daemon: &TestDaemon) -> (ModuleProcess, TcpStream, (u16, u32)) {
    let module = spawn_supervised_engram(daemon);
    wait_for_registration(&daemon.registry, MODULE_ID, SETUP_TIMEOUT).await;
    let mut consumer = connect_consumer(&daemon.connection_file_path).await;
    let modules = catalog_list(&mut consumer, 1).await;
    assert!(
        modules
            .iter()
            .any(|module| module["module_id"] == MODULE_ID),
        "engram should be in the catalog: {modules:?}"
    );
    let route = route_open(&mut consumer, 2).await;
    (module, consumer, route)
}

pub(crate) fn spawn_supervised_engram(daemon: &TestDaemon) -> ModuleProcess {
    spawn_supervised_engram_at(
        daemon,
        cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram")),
    )
}

pub(crate) fn spawn_supervised_engram_at(daemon: &TestDaemon, program: PathBuf) -> ModuleProcess {
    let logs = daemon.temp_dir.join("module-logs");
    let mut env = vec![
        (
            "XDG_CONFIG_HOME".into(),
            daemon.temp_dir.join("config").display().to_string(),
        ),
        data_home_env(&daemon.temp_dir),
        dev_cloud_env(&daemon.temp_dir.join("config")),
    ];
    env.extend(daemon.engram_env.iter().cloned());
    let spec = subc_daemon::ModuleSpec {
        module_id: MODULE_ID.into(),
        program,
        args: vec![],
        env,
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
        script: None,
        carry_containment: false,
    };
    let module = test_supervisor(
        daemon.registry.clone(),
        subc_daemon::RestartPolicy::new(0, Duration::from_millis(50)),
    )
    .with_handle(daemon.supervisor.clone())
    .with_forwarding(daemon.forwarding())
    .with_connection_file_path(&daemon.connection_file_path)
    .with_capture_logs_dir(&logs)
    .spawn(spec)
    .expect("supervisor spawns reserved engram");
    ModuleProcess {
        child: ModuleChild::Supervised(module),
    }
}
