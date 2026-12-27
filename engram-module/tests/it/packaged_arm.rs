use std::{path::PathBuf, time::Duration};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_protocol::FrameType;

use crate::support::{self, MODULE_ID};

#[cfg(target_os = "linux")]
fn image_file(pid: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/exe"))
}

#[cfg(windows)]
fn image_file(pid: u32) -> PathBuf {
    let output = std::process::Command::new("pwsh")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "[Console]::OutputEncoding = [Text.Encoding]::UTF8; \
                 (Get-Process -Id {pid} -ErrorAction Stop).MainModule.FileName"
            ),
        ])
        .output()
        .expect("query the running process image with PowerShell");
    assert!(
        output.status.success(),
        "cannot query image of process {pid}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    assert!(path.is_absolute(), "no image path for process {pid}");
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the verified release package and its manifest"]
async fn starts_verified_package_and_answers_health() {
    let program = PathBuf::from(
        std::env::var_os("ENGRAM_PACKAGED_BINARY").expect("set the verified packaged binary path"),
    );
    assert!(program.is_absolute(), "pass an absolute package path");
    let identity_path = program.canonicalize().expect("locate the packaged binary");
    let cargo_binary = PathBuf::from(env!("CARGO_BIN_EXE_ck-engram"));
    assert_ne!(identity_path, cargo_binary.canonicalize().unwrap());
    let expected_digest = std::env::var("ENGRAM_PACKAGED_SHA256").expect("set the package digest");
    let expected_schema: u32 = std::env::var("ENGRAM_PACKAGED_STORE_SCHEMA")
        .expect("set the package's store schema version")
        .parse()
        .unwrap();
    assert!(expected_schema > 0);

    let daemon = support::start_daemon_with_storage().await;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            daemon.temp_dir.metadata().unwrap().permissions().mode() & 0o077,
            0,
            "the test store must be under an owner-only directory"
        );
    }
    #[cfg(windows)]
    engram_core::private_fs::verify_private(&daemon.temp_dir).expect("owner-only test directory");
    let store = daemon.temp_dir.join("data/cortexkit/engram/store.db");
    assert!(
        !store.try_exists().unwrap(),
        "store must not exist before launch"
    );

    let module = support::spawn_supervised_engram_at(&daemon, program);
    support::wait_for_registration(&daemon.registry, MODULE_ID, Duration::from_secs(10)).await;
    let before = module.supervised_status();
    let pid = before.pid.expect("packaged process must be running");

    // This asks the daemon to forward health.check, rather than reading the
    // supervisor's cached status. The supervisor never restarts this process.
    let mut consumer = support::connect_consumer(&daemon.connection_file_path).await;
    let reply = support::control_rpc(
        &mut consumer,
        1,
        json!({"op": "supervisor.health_probe", "module_id": MODULE_ID}),
    )
    .await;
    assert_eq!(
        reply.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let health: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(health["status"], "ok", "{health}");
    assert!(
        health["detail"]
            .as_str()
            .is_some_and(|detail| !detail.is_empty()),
        "{health}"
    );
    assert_eq!(health["metrics"]["enrolled"], false, "{health}");

    let after = module.supervised_status();
    let start_time = before
        .process_start_time
        .expect("measure process creation time");
    assert_eq!(
        (after.pid, after.process_start_time),
        (Some(pid), Some(start_time))
    );
    let image = image_file(pid);
    assert_eq!(
        image.canonicalize().expect("resolve running process image"),
        identity_path
    );
    let digest = format!("{:x}", Sha256::digest(std::fs::read(image).unwrap()));
    assert_eq!(
        digest, expected_digest,
        "running image differs from the archive member"
    );

    // Read without CREATE: observing the database must not create it.
    let db =
        rusqlite::Connection::open_with_flags(&store, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("the package must create the managed store");
    let schema: u32 = db
        .query_row(
            "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace = 'engram'",
            [],
            |row| row.get(0),
        )
        .expect("read Engram's applied migrations");
    assert_eq!(schema, expected_schema);
    drop(db);
    module.stop().await;

    println!(
        "\nPACKAGED_ENGRAM_PROOF sha256={digest} pid={pid} health=ok store_schema={schema} image={}",
        identity_path.display()
    );
}
