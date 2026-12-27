use super::*;
use crate::WorkerProcess;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::process::Stdio;
use std::sync::mpsc;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;

const FIXTURE_MODE: &str = "ENGRAM_TEST_WINDOWS_LISTENER_FIXTURE";

fn fixture(mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "processes::windows::tests::listener_fixture",
            "--nocapture",
        ])
        .env(FIXTURE_MODE, mode);
    command
}

#[test]
fn listener_fixture() {
    match std::env::var(FIXTURE_MODE).as_deref() {
        Ok("launcher") => {
            // Return without waiting, so cleanup must target the job even
            // after its initial process exits.
            #[expect(
                clippy::zombie_processes,
                reason = "the fixture tests job cleanup after parent exit"
            )]
            let _child = fixture("listener").spawn().unwrap();
        }
        Ok(mode @ ("listener" | "wildcard")) => {
            let address = if mode == "listener" {
                Ipv4Addr::LOCALHOST
            } else {
                Ipv4Addr::UNSPECIFIED
            };
            let listener = TcpListener::bind((address, 0)).unwrap();
            println!("\nlistener port {}", listener.local_addr().unwrap().port());
            thread::sleep(Duration::from_secs(60));
            drop(listener);
        }
        _ => {}
    }
}

fn start_fixture(mode: &str) -> (WorkerProcess, u16) {
    let worker = WorkerProcess::spawn(fixture(mode).stdout(Stdio::piped())).unwrap();
    let stdout = worker.child.lock().unwrap().stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(port) = line.strip_prefix("listener port ") {
                let _ = tx.send(port.parse::<u16>().unwrap());
                return;
            }
        }
    });
    let port = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    (worker, port)
}

#[test]
fn job_accepts_own_exact_loopback_listener_only() {
    let (worker, port) = start_fixture("listener");
    let listener = worker
        .job
        .listener(port)
        .expect("owned listener was rejected");
    assert_eq!(listener.pid, worker.child.lock().unwrap().id());
    assert!(listener.still_listening());

    let unrelated = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let unrelated_addr = unrelated.local_addr().unwrap();
    assert_eq!(
        listener_pid(unrelated_addr.port()),
        Some(std::process::id())
    );
    assert!(worker.job.listener(unrelated_addr.port()).is_none());
    drop(unrelated);
    assert!(worker.job.listener(unrelated_addr.port()).is_none());

    drop(worker);
    assert_eq!(
        unsafe { WaitForSingleObject(listener.process.as_raw_handle(), 5_000) },
        WAIT_OBJECT_0
    );
    assert!(!listener.still_listening());
}

#[test]
fn job_does_not_accept_its_own_wildcard_listener() {
    let (worker, port) = start_fixture("wildcard");
    assert!(TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, port).into(),
        Duration::from_secs(1)
    )
    .is_ok());
    assert!(worker.job.listener(port).is_none());
}

#[test]
fn job_owns_and_cleans_up_listener_after_launcher_exits() {
    let unrelated = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (worker, port) = start_fixture("launcher");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = worker.child.lock().unwrap().try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "fixture launcher did not exit");
        thread::sleep(Duration::from_millis(20));
    }
    let listener = worker
        .job
        .listener(port)
        .expect("owned descendant was rejected");
    assert_ne!(listener.pid, worker.child.lock().unwrap().id());
    assert!(listener.still_listening());
    drop(worker);
    assert_eq!(
        unsafe { WaitForSingleObject(listener.process.as_raw_handle(), 5_000) },
        WAIT_OBJECT_0
    );
    assert!(!listener.still_listening());
    assert!(
        TcpStream::connect_timeout(&unrelated.local_addr().unwrap(), Duration::from_secs(1))
            .is_ok()
    );
}
