//! Keeping the local runtime's own evidence when a real-Worker test fails.
//!
//! `wrangler dev` is two processes deep: Wrangler (Node) supervises `workerd`,
//! the runtime that actually executes the Worker. A crash, abort or kill of
//! `workerd` is reported by `workerd` itself on its stderr, but Wrangler only
//! re-logs the lines its log level admits and drops some outright (stack
//! dumps, for one). And the harness directory holding every log is deleted
//! when the harness drops. So the harness
//!
//! * starts `workerd` through a small wrapper script that copies its raw
//!   stdout and stderr into `workerd*.log` and stamps every runtime start and
//!   every close of its output (which is the moment it exited) into both
//!   `workerd.log` and the harness's `wrangler.log`;
//! * points Wrangler's own debug log file at the harness directory; and
//! * on a test failure or an unexpected runtime exit, copies every log in the
//!   harness directory to `<target>/real-worker-failures/<test>-<time>/`, which
//!   nothing ever deletes automatically.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Wrangler's stdout and stderr, plus the harness's timestamped start, stop
/// and restart markers.
pub(crate) const WRANGLER_LOG: &str = "wrangler.log";
/// Raw stdout and stderr of every `workerd` this harness started, unfiltered
/// and interleaved; `workerd-<pid>.log` holds one process's alone.
pub(crate) const WORKERD_LOG: &str = "workerd.log";
/// Wrangler's debug log file (`WRANGLER_LOG_PATH`); every message Wrangler
/// logs is written here with a timestamp, whatever the console log level.
pub(crate) const WRANGLER_DEBUG_LOG: &str = "wrangler-debug.log";
/// Holds the path of the directory this harness's evidence was kept in, so
/// every later report from the same harness refreshes that one directory
/// instead of making another.
const KEPT_MARKER: &str = "kept-failure-dir";
const FAILURES_DIR: &str = "real-worker-failures";

/// Milliseconds since the Unix epoch as `2026-10-01T15:30:45.123Z`.
pub(crate) fn utc_timestamp(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    let in_day = ms % 86_400_000;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        in_day / 3_600_000,
        in_day / 60_000 % 60,
        in_day / 1_000 % 60,
        in_day % 1_000
    )
}

pub(crate) fn now_utc() -> String {
    utc_timestamp(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
    )
}

/// Append one timestamped harness marker line to the Wrangler log and to the
/// combined workerd log, so each reads as a complete timeline and `workerds`
/// can tell which runtimes belong to the current Wrangler.
pub(crate) fn record(root: &Path, event: &str) {
    let line = format!("=== {} {event} ===", now_utc());
    for name in [WRANGLER_LOG, WORKERD_LOG] {
        if let Ok(mut log) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join(name))
        {
            let _ = writeln!(log, "{line}");
        }
    }
}

/// The `workerd` binary Wrangler would run: the one its own `miniflare`
/// dependency resolves, unless `MINIFLARE_WORKERD_PATH` already overrides it.
/// Resolved once per process.
#[cfg(unix)]
fn real_workerd(wrangler: &Path) -> Result<PathBuf, String> {
    static REAL: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    REAL.get_or_init(|| {
        if let Some(path) = std::env::var_os("MINIFLARE_WORKERD_PATH") {
            return Ok(PathBuf::from(path));
        }
        // Resolve from Wrangler's real location the way miniflare does at
        // runtime, so a nested copy of either package is honoured.
        let script = "const fs=require('fs'),path=require('path');\
            const w=path.dirname(fs.realpathSync(process.argv[1]));\
            const m=require.resolve('miniflare',{paths:[w]});\
            const d=require.resolve('workerd',{paths:[path.dirname(m)]});\
            process.stdout.write(require(d).default)";
        let output = Command::new("node")
            .arg("-e")
            .arg(script)
            .arg(wrangler)
            .output()
            .map_err(|error| format!("run node to locate workerd: {error}"))?;
        let path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
        if output.status.success() && path.is_file() {
            Ok(path)
        } else {
            Err(format!(
                "could not locate workerd ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    })
    .clone()
}

#[cfg(unix)]
fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

/// Write the script that Wrangler is told to run as `workerd`
/// (`MINIFLARE_WORKERD_PATH`) and return its path.
///
/// One `wrangler dev` runs two `workerd` processes, and restarts either of
/// them on its own: the Worker runtime, and the proxy that listens on the
/// harness's port and forwards to the runtime. Every one of them goes through
/// this script. It stamps the start with its pid and arguments, then `exec`s
/// the real binary, so `workerd` keeps the pid, the control pipe on fd 3 and
/// the config on stdin exactly as miniflare set them up. Its stdout and
/// stderr still reach miniflare unchanged; `tee` only adds a copy in
/// `workerd.log` and in `workerd-<pid>.log`. When `workerd` exits, the stderr
/// copy sees end-of-file and stamps the time, so a runtime that died or was
/// restarted inside one `wrangler dev` shows up in the timeline even though
/// the harness never restarted anything.
#[cfg(unix)]
pub(crate) fn write_workerd_wrapper(wrangler: &Path) -> Result<PathBuf, String> {
    cached_workerd_wrapper(&real_workerd(wrangler)?)
}

/// Write a script that can be started right away. Another process writes it,
/// because Linux refuses to start a file that anybody has open for writing
/// ("Text file busy"): a program that another test thread starts meanwhile
/// would briefly inherit this process's open file.
#[cfg(unix)]
fn write_executable(path: &Path, script: &str) -> std::io::Result<()> {
    let mut shell = Command::new("/bin/sh")
        .args(["-c", r#"umask 077 && cat > "$1" && chmod 700 "$1""#, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()?;
    let written = shell
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(script.as_bytes());
    let status = shell.wait()?;
    written?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "the shell ended with {status}"
        )))
    }
}

#[cfg(unix)]
fn cached_workerd_wrapper(real: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let real = shell_quote(real);
    let script = format!(
        r#"#!/bin/bash
workerd_log="$ENGRAM_WORKERD_LOG"
own_log="${{ENGRAM_WORKERD_LOG_DIR}}/workerd-$$.log"
harness_log="$ENGRAM_WRANGLER_LOG"
stamp() {{ date -u +%Y-%m-%dT%H:%M:%SZ; }}
echo "=== $(stamp) workerd pid $$ starting: $* ===" | tee -a "$workerd_log" "$own_log" >> "$harness_log"
exec {real} "$@" \
  > >(tee -a "$workerd_log" "$own_log") \
  2> >(tee -a "$workerd_log" "$own_log" >&2; echo "=== $(stamp) workerd pid $$ closed its output (exited) ===" | tee -a "$workerd_log" "$own_log" >> "$harness_log")
"#
    );
    let hash = blake3::hash(script.as_bytes()).to_hex().to_string();
    let cache = target_dir().join("engram-workerd-wrapper");
    fs::create_dir_all(&cache).map_err(|error| format!("create wrapper cache: {error}"))?;
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("secure wrapper cache: {error}"))?;
    let path = cache.join(format!("engram-workerd-wrapper-{hash}.sh"));
    if !path.exists() {
        let temporary = cache.join(format!(
            ".wrapper-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let result = (|| {
            write_executable(&temporary, &script)
                .map_err(|error| format!("write workerd wrapper: {error}"))?;
            match fs::rename(&temporary, &path) {
                Ok(()) => Ok(()),
                Err(_) if path.exists() => {
                    let _ = fs::remove_file(&temporary);
                    Ok(())
                }
                Err(error) => Err(format!("publish workerd wrapper: {error}")),
            }
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
    }
    Ok(path)
}

#[cfg(not(unix))]
pub(crate) fn write_workerd_wrapper(_wrangler: &Path) -> Result<PathBuf, String> {
    Err("workerd output capture needs a Unix shell".into())
}

/// Processes recorded by the workerd wrapper's timestamped startup log lines.
/// A harness start or stop line resets the list to the current runtime session.
/// With Wrangler's proxy enabled, the proxy listens on the requested harness
/// port and the user runtime chooses another port. With direct Miniflare, the
/// sole process is the user runtime and listens on the harness port.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Workerds {
    pub runtimes: Vec<u32>,
    pub proxies: Vec<u32>,
}

impl Workerds {
    #[cfg(all(test, unix))]
    pub fn runtime(&self) -> Option<u32> {
        self.runtimes.last().copied()
    }

    pub fn proxy(&self) -> Option<u32> {
        self.proxies.last().copied()
    }
}

pub(crate) fn workerds(root: &Path, port: u16) -> Workerds {
    let text = fs::read_to_string(root.join(WORKERD_LOG)).unwrap_or_default();
    let proxy_socket = format!("--socket-addr=entry=127.0.0.1:{port} ");
    let mut found = Workerds::default();
    let mut direct = false;
    for line in text.lines().filter(|line| line.starts_with("=== ")) {
        let Some((_, rest)) = line.split_once(" workerd pid ") else {
            // A harness marker: Wrangler was (re)started or stopped.
            found = Workerds::default();
            direct = line.contains("starting direct Miniflare");
            continue;
        };
        let Some((pid, args)) = rest.split_once(" starting: ") else {
            continue;
        };
        let Ok(pid) = pid.parse() else {
            continue;
        };
        if !direct && args.contains(&proxy_socket) {
            found.proxies.push(pid);
        } else {
            found.runtimes.push(pid);
        }
    }
    found
}

/// A `workerd` started under the harness's current Wrangler that has since
/// exited, if any. Wrangler replaces a crashed runtime by itself, so a
/// request can fail because of a dead runtime while its replacement is
/// already up; any exit inside one Wrangler run therefore counts.
#[cfg(unix)]
pub(crate) fn dead_workerd(root: &Path, port: u16) -> Option<u32> {
    let found = workerds(root, port);
    found
        .runtimes
        .iter()
        .chain(&found.proxies)
        .copied()
        .find(|pid| !super::process_alive(*pid))
}

#[cfg(not(unix))]
pub(crate) fn dead_workerd(_root: &Path, _port: u16) -> Option<u32> {
    None
}

/// The last `count` lines of `path`, or a note saying why there are none.
pub(crate) fn tail(path: &Path, count: usize) -> (usize, String) {
    match fs::read(path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let lines: Vec<&str> = text.lines().rev().take(count).collect();
            (
                lines.len(),
                lines.into_iter().rev().collect::<Vec<_>>().join("\n"),
            )
        }
        Err(error) => (0, format!("<cannot read {}: {error}>", path.display())),
    }
}

/// The last lines of `workerd`'s own output, headed for a failure message.
///
/// 60 lines from each Worker runtime the current Wrangler started (the last
/// three at most), and 20 from its latest proxy. Wrangler replaces a crashed
/// runtime by itself, so the latest runtime alone would hide the crash; and
/// each tail is read from that process's own log, so the proxy's flood of
/// "Network connection lost" after the runtime dies cannot push the
/// runtime's last words out of view.
pub(crate) fn workerd_tail(root: &Path, port: u16) -> String {
    let found = workerds(root, port);
    let runtimes = &found.runtimes[found.runtimes.len().saturating_sub(3)..];
    let mut shown: Vec<(&str, Option<u32>, usize)> = runtimes
        .iter()
        .map(|pid| ("Worker runtime", Some(*pid), 60))
        .collect();
    if runtimes.is_empty() {
        shown.push(("Worker runtime", None, 60));
    }
    shown.push(("proxy", found.proxy(), 20));
    let mut out = Vec::new();
    for (role, pid, count) in shown {
        match pid {
            Some(pid) => {
                let (lines, text) = tail(&root.join(format!("workerd-{pid}.log")), count);
                out.push(format!(
                    "--- last {lines} lines of workerd's own output ({role}, pid {pid}) ---\n{text}"
                ));
            }
            None => out.push(format!("--- no {role} workerd output was captured ---")),
        }
    }
    out.join("\n")
}

/// Every harness and wrapper marker in the Wrangler log: when each runtime
/// started, stopped or exited, so a failure shows whether it followed a
/// restart.
pub(crate) fn timeline(root: &Path) -> String {
    let text = fs::read_to_string(root.join(WRANGLER_LOG)).unwrap_or_default();
    let markers: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("=== "))
        .collect();
    format!(
        "--- runtime start/stop timeline ({} events) ---\n{}",
        markers.len(),
        markers.join("\n")
    )
}

/// Start a new scenario bundle without deleting earlier failure evidence.
pub(crate) fn forget_kept_dir(root: &Path) {
    let _ = fs::remove_file(root.join(KEPT_MARKER));
}

/// The directory a failure of this harness was already kept in, if any.
pub(crate) fn kept_dir(root: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(root.join(KEPT_MARKER)).ok()?;
    let path = PathBuf::from(text.trim());
    (!text.trim().is_empty()).then_some(path)
}

/// Cargo's target directory for this test binary: the nearest ancestor of the
/// executable holding the `CACHEDIR.TAG` Cargo writes there, else the
/// workspace's `target`.
fn target_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe
            .ancestors()
            .skip(1)
            .find(|dir| dir.join("CACHEDIR.TAG").is_file())
        {
            return dir.to_path_buf();
        }
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("target")
}

/// The failing test's name, safe for a directory name.
fn test_label() -> String {
    let thread = std::thread::current();
    let name = super::SCENARIO
        .get()
        .or_else(|| thread.name())
        .unwrap_or("unknown-test");
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn new_kept_dir() -> Result<PathBuf, String> {
    let parent = target_dir().join(FAILURES_DIR);
    fs::create_dir_all(&parent).map_err(|error| format!("create {}: {error}", parent.display()))?;
    let base = format!("{}-{}", test_label(), now_utc().replace([':', '.'], "-"));
    for attempt in 0..100 {
        let name = if attempt == 0 {
            base.clone()
        } else {
            format!("{base}-{attempt}")
        };
        let path = parent.join(name);
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("create {}: {error}", path.display())),
        }
    }
    Err(format!(
        "no free failure directory under {}",
        parent.display()
    ))
}

/// Debug log files Wrangler announced in its output (`Writing logs to "…"`,
/// `Logs were written to "…"`). The harness points `WRANGLER_LOG_PATH` into
/// its own directory, so these normally name a file already copied; one
/// named elsewhere is copied too.
fn announced_debug_logs(wrangler_log: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in wrangler_log.lines() {
        for phrase in ["Logs were written to \"", "Writing logs to \""] {
            if let Some(start) = line.find(phrase) {
                let rest = &line[start + phrase.len()..];
                if let Some(end) = rest.find('"') {
                    let path = PathBuf::from(&rest[..end]);
                    if !paths.contains(&path) {
                        paths.push(path);
                    }
                }
            }
        }
    }
    paths
}

/// Copy every log in the harness directory `root` (not the persisted
/// Worker state) to the kept failure directory, creating it on first use,
/// and return its path. Later calls for the same harness refresh the same
/// directory, so the copy taken when the harness finally drops is complete.
/// Nothing in the harness ever deletes a kept directory.
pub(crate) fn keep(root: &Path, reason: &str) -> Result<PathBuf, String> {
    let kept = match kept_dir(root) {
        Some(path) => path,
        None => {
            let path = new_kept_dir()?;
            fs::write(root.join(KEPT_MARKER), path.display().to_string())
                .map_err(|error| format!("record kept failure directory: {error}"))?;
            path
        }
    };
    fs::create_dir_all(&kept).map_err(|error| format!("create {}: {error}", kept.display()))?;
    let entries =
        fs::read_dir(root).map_err(|error| format!("list {}: {error}", root.display()))?;
    for entry in entries.flatten() {
        let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
        if is_file && entry.file_name() != KEPT_MARKER {
            fs::copy(entry.path(), kept.join(entry.file_name()))
                .map_err(|error| format!("copy {}: {error}", entry.path().display()))?;
        }
    }
    let wrangler_log = fs::read_to_string(root.join(WRANGLER_LOG)).unwrap_or_default();
    for path in announced_debug_logs(&wrangler_log) {
        if path.starts_with(root) || !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name() {
            fs::copy(&path, kept.join(name))
                .map_err(|error| format!("copy {}: {error}", path.display()))?;
        }
    }
    fs::write(kept.join("TIMELINE.txt"), timeline(root))
        .map_err(|error| format!("write failure timeline: {error}"))?;
    let mut reasons = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(kept.join("REASONS.txt"))
        .map_err(|error| format!("open failure reasons: {error}"))?;
    writeln!(reasons, "{} {reason}", now_utc())
        .map_err(|error| format!("write failure reason: {error}"))?;
    eprintln!(
        "real_worker harness: kept failure evidence in {}",
        kept.display()
    );
    Ok(kept)
}

/// `keep`, rendered for a failure message whether or not it worked.
pub(crate) fn keep_line(root: &Path, reason: &str) -> String {
    match keep(root, reason) {
        Ok(path) => format!("failure evidence kept in {}", path.display()),
        Err(error) => format!("failure evidence NOT kept: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn wrapper_cache_reuses_path_and_inode() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("engram-wrapper-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let binary = dir.join("fake-workerd");
        write_executable(&binary, "#!/bin/sh\necho fake-workerd-output\n").unwrap();
        let first = cached_workerd_wrapper(&binary).unwrap();
        let second = cached_workerd_wrapper(&binary).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            fs::metadata(&first).unwrap().ino(),
            fs::metadata(&second).unwrap().ino()
        );
        let syntax = Command::new("bash").arg("-n").arg(&first).status().unwrap();
        assert!(syntax.success(), "generated wrapper must pass bash -n");
        let run = dir.join("run-one");
        fs::create_dir_all(&run).unwrap();
        let output = Command::new(&first)
            .env("ENGRAM_WORKERD_LOG", run.join(WORKERD_LOG))
            .env("ENGRAM_WORKERD_LOG_DIR", &run)
            .env("ENGRAM_WRANGLER_LOG", run.join(WRANGLER_LOG))
            .output()
            .unwrap();
        assert!(output.status.success());
        let logs = fs::read_to_string(run.join(WORKERD_LOG)).unwrap();
        assert!(
            logs.contains("workerd pid") && logs.contains("fake-workerd-output"),
            "{logs}"
        );
        assert!(fs::read_to_string(run.join(WRANGLER_LOG))
            .unwrap()
            .contains("starting"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn process_roles_follow_the_runtime_topology_after_restart() {
        let root = std::env::temp_dir().join(format!(
            "engram-process-roles-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let direct = "=== now harness start: starting direct Miniflare on port 1234 ===\n\
            === now workerd pid 42 starting: serve --socket-addr=entry=127.0.0.1:1234 --verbose ===\n";
        fs::write(root.join(WORKERD_LOG), direct).unwrap();
        assert_eq!(
            workerds(&root, 1234),
            Workerds {
                runtimes: vec![42],
                proxies: vec![]
            }
        );
        let proxy = format!("{direct}=== now harness RESTART: starting wrangler on port 1234 ===\n\
            === now workerd pid 43 starting: serve --socket-addr=entry=127.0.0.1:1234 --verbose ===\n\
            === now workerd pid 44 starting: serve --socket-addr=entry=127.0.0.1:0 --verbose ===\n");
        fs::write(root.join(WORKERD_LOG), proxy).unwrap();
        assert_eq!(
            workerds(&root, 1234),
            Workerds {
                runtimes: vec![44],
                proxies: vec![43]
            }
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn timestamps_render_as_utc_calendar_time() {
        assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00.000Z");
        // 2026-10-01T15:30:45.123Z
        assert_eq!(utc_timestamp(1_790_868_645_123), "2026-10-01T15:30:45.123Z");
        // Leap day.
        assert_eq!(utc_timestamp(951_782_400_000), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn announced_debug_logs_are_parsed() {
        let log = "x\n\u{1FAB5}  Logs were written to \"/a/b/wrangler-1.log\"\n\
            \u{1FAB5}  Writing logs to \"/c/d.log\"\nLogs were written to \"/a/b/wrangler-1.log\"\n";
        assert_eq!(
            announced_debug_logs(log),
            vec![
                PathBuf::from("/a/b/wrangler-1.log"),
                PathBuf::from("/c/d.log")
            ]
        );
    }
}
