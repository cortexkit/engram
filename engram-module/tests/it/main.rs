#[path = "../support/mod.rs"]
mod support;

mod backup_enable;
mod backup_join;
mod ckdev_names;
mod cloud_v2;
mod fixture_temp_dir;
#[cfg(unix)]
mod launch_nonce_e2e;
mod launch_nonce_source_scan;
#[cfg(windows)]
mod launch_nonce_windows;
mod module_log;
mod operator_confirm_e2e;
#[cfg(target_os = "linux")]
mod process_name;
#[cfg(unix)]
mod project_files;
mod recovery_lock;
mod skeleton_e2e;
mod startup_readiness_e2e;
#[cfg(all(debug_assertions, feature = "doctor-conformance"))]
mod store_repair;
mod v3_session_scenarios;
mod vault_contract;
