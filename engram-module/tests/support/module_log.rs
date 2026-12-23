//! Reading what a module process under test wrote: its log files, and the
//! stderr that the supervisor captured.

use std::path::{Path, PathBuf};

/// The data home for an Engram launched in `root`. The daemon under test keeps
/// its stores there, and without this variable the module would write its log
/// into the data folder of whoever runs the tests.
pub(crate) fn data_home_env(root: &Path) -> (String, String) {
    (
        "XDG_DATA_HOME".into(),
        root.join("data").display().to_string(),
    )
}

/// The folder of the module's log files, for a module launched with
/// [`data_home_env`].
pub(crate) fn log_dir(root: &Path) -> PathBuf {
    root.join("data/cortexkit/engram/logs")
}

/// Every line in the module's log files, oldest first; empty before the first.
pub(crate) fn log_lines(root: &Path) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(log_dir(root)) else {
        return Vec::new();
    };
    let mut files: Vec<_> = dir.map(|entry| entry.unwrap().path()).collect();
    // The day in a file's name sorts them by age.
    files.sort();
    files
        .iter()
        .flat_map(|file| {
            let text = std::fs::read_to_string(file).unwrap();
            text.lines().map(str::to_owned).collect::<Vec<_>>()
        })
        .collect()
}

/// The module's log and its captured stderr, for the message of a failed test.
/// `captures` is the folder the daemon captures module output in.
pub(crate) fn module_output(root: &Path, captures: &Path) -> String {
    let stderr = captures.join("engram.stderr.log");
    format!(
        "ck-engram log:\n{}\nck-engram stderr ({}):\n{}",
        log_lines(root).join("\n"),
        stderr.display(),
        std::fs::read_to_string(&stderr).unwrap_or_else(|error| error.to_string()),
    )
}

/// The log of the module a test started, whose lines are shown if it fails.
pub(crate) struct ModuleLog(PathBuf);

impl ModuleLog {
    pub(crate) fn new(root: &Path) -> Self {
        Self(root.to_path_buf())
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        log_lines(&self.0)
    }
}

impl Drop for ModuleLog {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("ck-engram log:\n{}", self.lines().join("\n"));
        }
    }
}
