//! Unit tests must never resolve configuration through the operator's HOME.
use std::path::PathBuf;

#[path = "../../engram-core/src/test_support.rs"]
mod kdf_support;
pub(crate) use kdf_support::kdf;

thread_local! {
    static CONFIG_ROOT: PathBuf = {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!("engram-unit-config-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::create_dir_all(&root).unwrap();
        root
    };
}

pub(crate) fn config_home() -> Option<PathBuf> {
    CONFIG_ROOT.with(|root| {
        crate::config::config_home_from(
            &|key| (key == "XDG_CONFIG_HOME").then(|| root.as_os_str().to_owned()),
            cfg!(windows),
        )
    })
}

#[test]
fn hostile_home_config_is_not_read_by_module_unit_tests() {
    if std::env::var_os("ENGRAM_TEST_HOSTILE_HOME_CHILD").is_some() {
        // The child's own test run still needs a real config path to check.
        let config = crate::config::default_path()
            .expect("no config path resolved under the planted HOME/APPDATA");
        assert!(
            crate::config::load(&config).unwrap().is_none(),
            "read hostile HOME config"
        );
        let status = crate::EngramState::default().status(&serde_json::json!({}));
        assert!(status.is_object());
        return;
    }
    let root = std::env::temp_dir().join(format!("engram-hostile-home-{}", std::process::id()));
    // Plant the hostile config wherever the operator's environment could
    // point: HOME on Unix, APPDATA and USERPROFILE on Windows.
    let app_data = root.join("AppData").join("Roaming");
    for config_home in [root.join(".config"), app_data.clone()] {
        let config = config_home.join("cortexkit");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("engram.jsonc"), r#"{"unknownHostileKey":true}"#).unwrap();
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .env_clear()
        .args([
            "--exact",
            "test_support::hostile_home_config_is_not_read_by_module_unit_tests",
            "--nocapture",
        ])
        .env("HOME", &root)
        .env("USERPROFILE", &root)
        .env("APPDATA", &app_data)
        .env("ENGRAM_TEST_HOSTILE_HOME_CHILD", "1");
    // Windows needs its system root and a temporary directory to start a
    // process and create scratch space; neither names a config location.
    for key in ["SystemRoot", "TEMP", "TMP"] {
        if let (true, Some(value)) = (cfg!(windows), std::env::var_os(key)) {
            child.env(key, value);
        }
    }
    let output = child.output().unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(
        output.status.success(),
        "hostile-HOME child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

/// Re-run this libtest case from an immutable ckdev copy before any fixture is
/// built. The daemon refuses its scripted presence provider in other binaries;
/// running there could otherwise fall back to the real Touch ID on a
/// developer's macOS machine, or a Worker scenario would run unguarded beside
/// a plain test process.
pub(crate) fn run_as_ckdev_test() -> bool {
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
    // One Worker runtime hosts one Worker, so scenarios that start a local
    // Worker take turns even when the caller asks libtest for threads.
    static WORKER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _worker = name.starts_with("tests::").then(|| {
        WORKER_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    });
    // The parent libtest process already applied ignore filtering. Its exact
    // selection must still execute when the selected case is an opt-in test.
    let output = std::process::Command::new(cortexkit_test_support::ckdev_binary(&executable))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The config filter the module ships, driven with fixed environment
    /// lookups so the case reads the same on every OS. A hostile HOME, or
    /// APPDATA on Windows, must not become the config location.
    #[test]
    fn hostile_home_or_app_data_does_not_resolve_to_operator_config() {
        let home = PathBuf::from("/home/operator");
        let app_data = PathBuf::from("/app-data/roaming");
        let profile = PathBuf::from("/users/operator");
        let env = |pairs: Vec<(&'static str, &'static str)>| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| std::ffi::OsString::from(*value))
            }
        };
        // Nothing else names a config location, so it falls through the OS
        // defaults: HOME/.config on Unix, APPDATA on Windows.
        let hostile = vec![
            ("HOME", "/home/operator"),
            ("APPDATA", "/app-data/roaming"),
            ("USERPROFILE", "/users/operator"),
        ];
        let expected = if cfg!(windows) {
            app_data.clone()
        } else {
            home.join(".config")
        };
        assert_eq!(
            crate::config::config_home_from(&env(hostile.clone()), cfg!(windows)),
            Some(expected.clone())
        );
        // An explicitly set XDG config home wins on every OS.
        let mut explicit = hostile.clone();
        explicit.push(("XDG_CONFIG_HOME", "/app-data/roaming"));
        assert_eq!(
            crate::config::config_home_from(&env(explicit), cfg!(windows)),
            Some(app_data)
        );
        // An empty variable counts as unset.
        let mut blank = hostile;
        blank.push(("XDG_CONFIG_HOME", ""));
        assert_eq!(
            crate::config::config_home_from(&env(blank), cfg!(windows)),
            Some(expected)
        );
        // An environment that names nothing has no config location at all.
        assert_eq!(
            crate::config::config_home_from(&env(Vec::new()), cfg!(windows)),
            None
        );
    }
}
