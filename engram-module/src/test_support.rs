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
