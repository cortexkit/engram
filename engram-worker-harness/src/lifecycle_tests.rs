use super::*;
#[cfg(unix)]
use std::io::{BufRead, BufReader};
#[cfg(unix)]
use std::os::unix::process::CommandExt;

#[cfg(unix)]
fn python(script: &str) -> (WorkerProcess, BufReader<std::process::ChildStdout>) {
    let mut child = Command::new("python3")
        .args(["-u", "-c", script])
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    (
        WorkerProcess {
            child: Arc::new(Mutex::new(child)),
        },
        stdout,
    )
}

#[cfg(unix)]
fn running(pid: i32) -> bool {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "stat="])
        .output()
        .unwrap();
    output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .trim()
            .chars()
            .next()
            .is_some_and(|state| state != 'Z')
}

#[cfg(unix)]
#[test]
fn readiness_requires_worker_body_and_spawned_listener() {
    let (server, mut stdout) = python("import socket,time\ns=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(); print(s.getsockname()[1]); time.sleep(60)");
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let port = line.trim().parse().unwrap();
    let pid = server.child.lock().unwrap().id() as i32;
    let health = r#"{"status":"ok","version":2}"#;
    assert_eq!(HarnessBindings::default().cloud_plane_version, 2);
    assert!(health_is_ready(200, health, 2, pid, port));
    let retention_health = r#"{"status":"ok","version":3}"#;
    assert!(health_is_ready(200, retention_health, 3, pid, port));
    assert!(!health_is_ready(200, health, 3, pid, port));
    assert!(!health_is_ready(200, retention_health, 2, pid, port));
    for body in [
        "foreign service",
        r#"{"status":"ok","version":1}"#,
        r#"{"status":"ok","version":2,"foreign":true}"#,
    ] {
        assert!(!health_is_ready(200, body, 2, pid, port), "accepted {body}");
    }
    assert!(!health_is_ready(503, health, 2, pid, port));
    let (unrelated, _) = python("import time; time.sleep(60)");
    let unrelated_pid = unrelated.child.lock().unwrap().id() as i32;
    assert!(
        !health_is_ready(200, health, 2, unrelated_pid, port),
        "a foreign listener passed readiness"
    );
}

#[cfg(unix)]
#[test]
fn drop_kills_descendant_after_group_leader_exits() {
    let (worker, mut stdout) = python("import os,signal,time\npid=os.fork()\nif pid == 0:\n signal.signal(signal.SIGTERM,signal.SIG_IGN); print(os.getpid()); time.sleep(60)\nelse:\n time.sleep(60)");
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let descendant: i32 = line.trim().parse().unwrap();
    assert!(running(descendant));
    drop(worker);
    let deadline = Instant::now() + Duration::from_secs(5);
    while running(descendant) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let survived = running(descendant);
    // A failing teardown must not leave the deliberately stubborn fixture alive.
    unsafe {
        libc::kill(descendant, libc::SIGKILL);
    }
    assert!(!survived, "descendant survived harness Drop");
}

#[test]
fn collision_detection_ignores_previous_spawn_output() {
    let root = unique_temp_dir().unwrap();
    let path = root.join("wrangler.log");
    fs::write(&path, "old spawn: Address already in use\n").unwrap();
    let start = fs::metadata(&path).unwrap().len();
    writeln!(
        OpenOptions::new().append(true).open(&path).unwrap(),
        "current spawn: unrelated failure"
    )
    .unwrap();
    assert!(!spawn_has_collision(&path, start));
    writeln!(
        OpenOptions::new().append(true).open(&path).unwrap(),
        "current spawn: Address already in use"
    )
    .unwrap();
    assert!(spawn_has_collision(&path, start));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn offline_operations_retain_action_and_restart_errors() {
    assert_eq!(finish_offline_operation("rows", Ok(7), Ok(())), Ok(7));
    for (action, restart, expected) in [
        (Err("bad SQL".into()), Ok(()), "rows: bad SQL"),
        (
            Ok(()),
            Err("inspector unavailable".into()),
            "rows: restart failed: inspector unavailable",
        ),
        (
            Err("bad SQL".into()),
            Err("inspector unavailable".into()),
            "rows: bad SQL; restart also failed: inspector unavailable",
        ),
    ] {
        assert_eq!(
            finish_offline_operation("rows", action, restart).unwrap_err(),
            expected
        );
    }
}

#[cfg(unix)]
#[test]
fn orphan_reaper_refuses_unsafe_and_unowned_groups() {
    use std::os::unix::fs::PermissionsExt;
    let directory = unique_temp_dir().unwrap();
    let (foreign, _) = python("import time; time.sleep(60)");
    let foreign_pid = foreign.child.lock().unwrap().id() as i32;
    for (index, pgid) in [0, 1, -1, unsafe { libc::getpgrp() }, foreign_pid]
        .into_iter()
        .enumerate()
    {
        let root = directory.join(format!("{HARNESS_DIR_PREFIX}{index}-{pgid}"));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            root.join(OWNER_RECORD),
            serde_json::json!({
                "owner_pid": i32::MAX, "worker_pgid": pgid,
                "identity": processes::identity(foreign_pid).unwrap()
            })
            .to_string(),
        )
        .unwrap();
    }
    assert!(!processes::safe_pgid(0));
    assert!(!processes::safe_pgid(1));
    assert!(!processes::safe_pgid(-1));
    assert!(!processes::safe_pgid(unsafe { libc::getpgrp() }));
    assert_eq!(reap_orphaned_harnesses_in(&directory), 0);
    assert!(running(foreign_pid), "unowned process was signalled");
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn orphan_reaper_accepts_recorded_process_instance_only() {
    use std::os::unix::fs::PermissionsExt;
    let directory = unique_temp_dir().unwrap();
    let root = directory.join(format!("{HARNESS_DIR_PREFIX}owned"));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = Command::new("python3");
    command
        .args(["-u", "-c", "import time; print('ready'); time.sleep(60)"])
        .stdout(Stdio::piped())
        .arg(root.join("state"))
        .process_group(0);
    let mut child = command.spawn().unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "ready");
    let pid = child.id() as i32;
    let worker = WorkerProcess {
        child: Arc::new(Mutex::new(child)),
    };
    let identity = processes::identity(pid).unwrap();
    assert!(
        processes::owned_group(pid, &identity, &root),
        "recorded {identity:?}; current {:?}; pgid {}",
        processes::identity(pid),
        unsafe { libc::getpgid(pid) }
    );
    assert!(!processes::owned_group(
        pid,
        &(identity.clone() + " stale"),
        &root
    ));
    fs::write(
        root.join(OWNER_RECORD),
        serde_json::json!({
            "owner_pid": i32::MAX, "worker_pgid": pid, "identity": identity
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(reap_orphaned_harnesses_in(&directory), 1);
    assert!(!running(pid));
    drop(worker);
    fs::remove_dir_all(directory).unwrap();
}

// Reconnecting to the freed port after Drop proves nothing: a parallel test may
// already have bound the same ephemeral port. Instead, Drop itself must return,
// which only happens once the woken accept thread has exited (the join panics
// with "fixture thread never completed" otherwise), and the listener that thread
// owned must be gone, which closes the socket.
#[test]
fn jwks_shutdown_wakes_idle_accept() {
    let fixture = LocalJwks::start().unwrap();
    let listener = fixture.listener.clone();
    assert!(
        listener.upgrade().is_some(),
        "JWKS listener not yet running"
    );
    drop(fixture);
    assert!(listener.upgrade().is_none(), "JWKS listener survived Drop");
}

// Same reasoning as the JWKS test above: check the listener the accept thread
// owned, not whatever now answers on its old port.
#[test]
fn proxy_shutdown_wakes_idle_accept_without_recording_wakeup() {
    let fixture = proxy::RecordingProxy::start("http://127.0.0.1:1".into()).unwrap();
    let listener = fixture.listener.clone();
    assert!(
        listener.upgrade().is_some(),
        "proxy listener not yet running"
    );
    drop(fixture);
    assert!(listener.upgrade().is_none(), "proxy listener survived Drop");
}
