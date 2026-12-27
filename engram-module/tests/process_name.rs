#![cfg(target_os = "linux")]

use std::{
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn descriptor_launch_restores_process_name() {
    let temp = tempfile::tempdir().unwrap();
    let executable = temp.path().join("ckdev-engram");
    std::fs::copy(env!("CARGO_BIN_EXE_ck-engram"), &executable).unwrap();
    let file = std::fs::File::open(&executable).unwrap();
    let descriptor_path = format!("/proc/self/fd/{}", file.as_raw_fd());

    // Fill stdout so --version cannot exit before the process name is sampled.
    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    loop {
        match writer.write(&[0; 4096]) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill stdout: {error}"),
        }
    }
    writer.set_nonblocking(false).unwrap();
    let stdout: std::os::fd::OwnedFd = writer.into();
    let mut child = ChildGuard(
        Command::new(&descriptor_path)
            .env_clear()
            .arg0(&executable)
            .arg("--version")
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let _reader = reader;
    let comm = format!("/proc/{}/comm", child.0.id());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let name = std::fs::read_to_string(&comm).unwrap();
        let name = name.trim();
        if name == "ckdev-engram" {
            eprintln!("descriptor launch {descriptor_path}: process name {name}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "descriptor launch {descriptor_path}: expected ckdev-engram, observed {name}"
        );
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "child exited before sampling"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
