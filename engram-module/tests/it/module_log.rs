//! What a real module process writes to its log, and what the public report of
//! `ck doctor --issue` keeps of it.

use std::time::Duration;

use cortexkit_doctor::{build_report, CheckOutput, Manifest, ModuleId, ReportContext, ReportInput};
use cortexkit_log::ParsedLevel;
use serde_json::Value;

use crate::support;

const MANIFEST: &str = include_str!("../../doctor-manifest.json");

/// A person's name and a repository's name, planted in the path of the
/// settings file, which the module names when it cannot read that file.
const PERSON: &str = "jane-doe-home";
const REPOSITORY: &str = "acme-secret-repo";

const STARTING: &str = "the module is starting";
const READY: &str = "the module is ready for requests";
const REMOVED: &str = "removed a folder that is no longer used";
const SETTINGS: &str = "the settings are not valid; the last valid ones stay in use";

/// Start the real module on unreadable settings and a leftover folder, and
/// wait until it has logged both and is ready.
async fn start() -> (
    support::TestDaemon,
    support::ModuleProcess,
    support::ModuleLog,
) {
    let mut daemon = support::start_daemon_with_storage().await;
    let config_home = daemon.temp_dir.join(PERSON).join(REPOSITORY);
    std::fs::create_dir_all(config_home.join("cortexkit")).unwrap();
    std::fs::write(config_home.join("cortexkit/engram.jsonc"), b"{ not json").unwrap();
    daemon.use_config_home(&config_home);
    std::fs::create_dir_all(daemon.temp_dir.join("data/cortexkit/engram/claims")).unwrap();

    let log = support::ModuleLog::new(&daemon.temp_dir);
    let module = support::spawn_supervised_engram(&daemon);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let lines = log.lines();
        if [STARTING, READY, REMOVED, SETTINGS]
            .iter()
            .all(|text| lines.iter().any(|line| line.contains(text)))
        {
            return (daemon, module, log);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the module did not log what it did: {lines:#?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_module_logs_levels_texts_and_fields_to_its_log_file_only() {
    if support::run_as_ckdev_test() {
        return;
    }
    let (daemon, _module, log) = start().await;
    let lines = log.lines();
    let line = |text: &str| {
        let line = lines.iter().find(|line| line.contains(text)).unwrap();
        cortexkit_log::parse_line(line).unwrap_or_else(|error| panic!("{line}: {error}"))
    };

    let starting = line(STARTING);
    assert_eq!(starting.module_id, "engram");
    assert_eq!(starting.level, ParsedLevel::Info);
    assert!(
        starting
            .body
            .starts_with(&format!("{STARTING} version={}", env!("CARGO_PKG_VERSION"))),
        "{}",
        starting.body
    );
    let settings = line(SETTINGS);
    assert_eq!(settings.level, ParsedLevel::Warn);
    assert!(
        settings
            .body
            .starts_with(&format!("{SETTINGS} detail=\"settings conversion refused")),
        "{}",
        settings.body
    );
    assert!(settings.body.contains(REPOSITORY), "{}", settings.body);

    let stderr =
        std::fs::read_to_string(daemon.temp_dir.join("module-logs/engram.stderr.log")).unwrap();
    assert!(!stderr.contains(STARTING), "written twice: {stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_module_starts_without_a_usable_log_folder_and_says_so_once() {
    if support::run_as_ckdev_test() {
        return;
    }
    let daemon = support::start_daemon_with_storage().await;
    let logs = support::log_dir(&daemon.temp_dir);
    std::fs::create_dir_all(logs.parent().unwrap()).unwrap();
    std::fs::write(&logs, b"a file where the folder should be").unwrap();
    // The route opens only once the module is ready.
    let (daemon, _module, mut consumer, route) = support::open_route_on(daemon).await;
    let status = support::route_request(
        &mut consumer,
        route,
        3,
        serde_json::json!({ "method": "backup.status" }),
    )
    .await;
    let status: Value = serde_json::from_slice(&status.body).unwrap();
    assert!(status["result"].is_object(), "{status}");

    let stderr =
        std::fs::read_to_string(daemon.temp_dir.join("module-logs/engram.stderr.log")).unwrap();
    assert_eq!(
        stderr.matches("log directory unavailable").count(),
        1,
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_report_keeps_the_texts_and_drops_private_data() {
    if support::run_as_ckdev_test() {
        return;
    }
    let (daemon, _module, log) = start().await;
    let tail = log.lines().join("\n");
    let home = daemon.temp_dir.display().to_string();
    for private in [PERSON, REPOSITORY, &home, "conversion refused"] {
        assert!(tail.contains(private), "{private} was not planted: {tail}");
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let context = ReportContext::new(
        [7; 32],
        now.as_millis() as i64,
        daemon.temp_dir.join("data"),
        daemon.temp_dir.join("config"),
        "/nowhere",
    );
    let module = ModuleId::new("engram").unwrap();
    let manifest = Manifest::decode(MANIFEST.as_bytes()).unwrap();
    let check = CheckOutput::new(Vec::new()).unwrap();
    let tails = [tail.as_str()];
    let input = ReportInput::new(&module, &manifest, "title", "text", Ok(&check), 60_000)
        .with_log_tails(&tails);
    let bytes = build_report(&context, &input).unwrap();
    let report = String::from_utf8(bytes).unwrap();
    for private in [PERSON, REPOSITORY, &home, "conversion refused"] {
        assert!(!report.contains(private), "{private} is public: {report}");
    }

    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["omitted_lines"], 0, "{report}");
    assert_eq!(report["dropped_values"], 0, "{report}");
    let logs = report["logs"].as_array().unwrap();
    let entry = |text: &str| {
        logs.iter()
            .find(|entry| entry["text"] == text)
            .unwrap_or_else(|| panic!("the report lacks {text:?}: {logs:#?}"))
    };
    assert_eq!(entry(STARTING)["level"], "info");
    assert_eq!(
        entry(STARTING)["fields"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert!(entry(READY)["fields"]["elapsed_ms"].is_number());
    let path = entry(REMOVED)["fields"]["path"].as_str().unwrap();
    assert!(path.starts_with("data/#"), "{path}");
    assert_eq!(entry(SETTINGS)["level"], "warn");
    assert_eq!(entry(SETTINGS)["fields"], serde_json::json!({}));
}
