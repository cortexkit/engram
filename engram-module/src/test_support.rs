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
    let config = root.join(".config/cortexkit");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("engram.jsonc"), r#"{"unknownHostileKey":true}"#).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "test_support::hostile_home_config_is_not_read_by_module_unit_tests",
            "--nocapture",
        ])
        .env("HOME", &root)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("APPDATA")
        .env_remove("USERPROFILE")
        .env("ENGRAM_TEST_HOSTILE_HOME_CHILD", "1")
        .output()
        .unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(
        output.status.success(),
        "hostile-HOME child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}
