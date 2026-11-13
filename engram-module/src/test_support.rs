//! Unit tests must never resolve configuration through the operator's HOME.
use std::path::PathBuf;

#[path = "../../engram-core/src/test_support.rs"]
mod kdf_support;
pub(crate) use kdf_support::kdf;

#[path = "../tests/support/test_supervisor.rs"]
mod supervisor_support;

/// A subc supervisor for unit tests that embed a daemon, launching through the
/// test privacy trampoline on macOS (see `tests/support/test_supervisor.rs`).
/// Cargo neither builds that binary for this crate's unit tests nor names its
/// path, so the tests look for it in the Cargo profile directory, regardless of
/// where Cargo places the unit-test executable.
/// `cargo build -p engram-module` or any integration-test build puts it there.
pub(crate) fn test_supervisor(
    registry: std::sync::Arc<subc_daemon::Registry>,
    policy: subc_daemon::RestartPolicy,
) -> subc_daemon::Supervisor {
    supervisor_support::supervisor_with_test_trampoline(registry, policy, privacy_trampoline_path)
}

fn privacy_trampoline_path() -> PathBuf {
    let path = cortexkit_test_support::cargo_profile_bin("ckdev-privacy-trampoline");
    // Without it every macOS launch is refused, and the test would fail
    // later on a module that never started, which names the wrong cause.
    #[cfg(target_os = "macos")]
    assert!(
        path.exists(),
        "ckdev-privacy-trampoline is not built at {}: run `cargo build -p engram-module \
         --bin ckdev-privacy-trampoline` first",
        path.display()
    );
    path
}

#[test]
fn privacy_trampoline_lookup_supports_both_cargo_layouts() {
    const EXPECTED: &str = "ENGRAM_TEST_EXPECTED_TRAMPOLINE";
    if let Some(expected) = std::env::var_os(EXPECTED) {
        let path = privacy_trampoline_path();
        assert_eq!(path, PathBuf::from(expected));
        assert!(path.is_file());
        return;
    }

    let root = cortexkit_test_support::ScratchDir::new("engram-trampoline-layout");
    for (layout, relative_exe) in [
        ("legacy", "deps/ckdev-layout-test"),
        ("nested", "build/engram-module/hash/out/ckdev-layout-test"),
    ] {
        let profile = root.path().join(layout).join("debug");
        let executable = profile.join(format!("{relative_exe}{}", std::env::consts::EXE_SUFFIX));
        std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
        // Each fixture has only its own layout, so the nested case cannot
        // accidentally resolve through a deps directory left by an older Cargo.
        let expected = profile.join(format!(
            "ckdev-privacy-trampoline{}",
            std::env::consts::EXE_SUFFIX
        ));
        std::fs::write(&expected, b"lookup fixture, never executed").unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        // The child gets a cleared environment, as every child engram starts
        // must (the launch-nonce source scan enforces it); Windows still
        // needs SYSTEMROOT to load system libraries.
        let output = std::process::Command::new(&executable)
            .env_clear()
            .envs(std::env::var_os("SYSTEMROOT").map(|root| ("SYSTEMROOT", root)))
            .args([
                "--exact",
                "test_support::privacy_trampoline_lookup_supports_both_cargo_layouts",
                "--nocapture",
            ])
            .env(EXPECTED, &expected)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{layout} layout: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    }
}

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
        let config = crate::config::default_path().unwrap();
        assert!(
            crate::config::load(&config).unwrap().is_none(),
            "read hostile HOME config"
        );
        let status = crate::EngramState::default().status(&serde_json::json!({}));
        assert!(status.is_object());
        return;
    }
    let root = std::env::temp_dir().join(format!("engram-hostile-home-{}", std::process::id()));
    // Plant the hostile config wherever the operator's environment would point
    // a real daemon: HOME's .config on Unix, and APPDATA on Windows.
    for config in [root.join(".config/cortexkit"), root.join("cortexkit")] {
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("engram.jsonc"), r#"{"unknownHostileKey":true}"#).unwrap();
    }
    // Windows resolves the temp directory from TMP or TEMP and otherwise falls
    // back to the system directory, which an ordinary account can't write; the
    // child needs a writable temp directory for its private config root.
    let windows_env: Vec<(&str, PathBuf)> = if cfg!(windows) {
        vec![
            ("APPDATA", root.clone()),
            ("TMP", std::env::temp_dir()),
            ("TEMP", std::env::temp_dir()),
        ]
    } else {
        Vec::new()
    };
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .args([
            "--exact",
            "test_support::hostile_home_config_is_not_read_by_module_unit_tests",
            "--nocapture",
            "--color",
            "never",
        ])
        .env("HOME", &root)
        .env("ENGRAM_TEST_HOSTILE_HOME_CHILD", "1")
        .envs(windows_env)
        .output()
        .unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(
        output.status.success(),
        "hostile-HOME child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    // A successful libtest exit can also mean the exact filter selected
    // nothing, so require the summary line of exactly one passing test.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")),
        "hostile-HOME child did not execute exactly one passing test: {stdout}"
    );
}
