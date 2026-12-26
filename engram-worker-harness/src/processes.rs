//! Process identity checks for local test runtimes. Failed probes refuse ownership.
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(unix)]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::Job;

#[cfg(unix)]
pub(crate) fn safe_pgid(pgid: i32) -> bool {
    pgid > 1 && pgid != unsafe { libc::getpgrp() }
}

#[cfg(unix)]
pub(crate) fn group_alive(pgid: i32) -> bool {
    safe_pgid(pgid)
        && (unsafe { libc::kill(-pgid, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH))
}

#[cfg(unix)]
pub(crate) fn signal_group(pgid: i32, signal: i32) {
    if safe_pgid(pgid) {
        unsafe { libc::kill(-pgid, signal) };
    }
}

/// A PID alone can be reused. Record its birth time and command, including the
/// private persistence directory, before trusting an orphan's ownership record.
#[cfg(target_os = "macos")]
pub(crate) fn identity(pid: i32) -> Option<String> {
    if pid <= 1 {
        return None;
    }
    let output = Command::new("ps")
        .env("LC_ALL", "C")
        .args(["-p", &pid.to_string(), "-o", "lstart=", "-o", "args="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    (!value.trim().is_empty()).then(|| value.trim().to_owned())
}

#[cfg(target_os = "linux")]
pub(crate) fn identity(pid: i32) -> Option<String> {
    if pid <= 1 {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name can contain spaces and parentheses. Fields after its
    // final ')' begin at field 3; starttime is field 22.
    let start = stat.rsplit_once(')')?.1.split_whitespace().nth(19)?;
    let args = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args = String::from_utf8(args).ok()?.replace('\0', " ");
    Some(format!("{start} {args}"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn identity(_pid: i32) -> Option<String> {
    None
}

#[cfg(unix)]
pub(crate) fn owned_group(pgid: i32, recorded: &str, root: &Path) -> bool {
    safe_pgid(pgid)
        && unsafe { libc::getpgid(pgid) } == pgid
        && recorded.contains(&root.join("state").to_string_lossy().to_string())
        && identity(pgid).as_deref() == Some(recorded)
}

#[cfg(target_os = "linux")]
fn listeners(port: u16) -> Option<Vec<i32>> {
    let mut inodes = Vec::new();
    for table in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
        for line in fs::read_to_string(table).ok()?.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() > 9
                && fields[3] == "0A"
                && fields[1].rsplit_once(':')?.1 == format!("{port:04X}")
            {
                inodes.push(format!("socket:[{}]", fields[9]));
            }
        }
    }
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        if fds.flatten().any(|fd| {
            fs::read_link(fd.path())
                .ok()
                .is_some_and(|link| inodes.iter().any(|inode| link == Path::new(inode)))
        }) {
            found.push(pid);
        }
    }
    Some(found)
}

#[cfg(target_os = "macos")]
fn listeners(port: u16) -> Option<Vec<i32>> {
    let output = Command::new("/usr/sbin/lsof")
        .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-t"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()?
        .lines()
        .map(|pid| pid.parse().ok())
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn owns_listener(pgid: i32, port: u16) -> bool {
    safe_pgid(pgid)
        && listeners(port).is_some_and(|pids| {
            !pids.is_empty()
                && pids
                    .iter()
                    .all(|pid| unsafe { libc::getpgid(*pid) } == pgid)
        })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn owns_listener(_pgid: i32, _port: u16) -> bool {
    false
}
