use crate::{control_flags, handle_frame, operator_confirm, test_support, EngramState, RunGuard};
use ed25519_dalek::SigningKey;
use engram_core::control::{self, RecordBody};
use engram_worker_harness::{
    proxy::{ProxyFault, RecordingProxy},
    RuntimeAvailability, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use subc_protocol::{session::OperatorConfirmReply, Flags, Frame, FrameType, FLAG_SUBSCRIPTION};
use tokio::sync::mpsc;

mod account_removal;
#[cfg(unix)]
mod project_files;
mod removal;
#[cfg(unix)]
mod vault_restore;

const CONTRACT: &str = "engram-backup-app-v5";
const V1: &str = "engram-backup-app-v1";
const V2: &str = "engram-backup-app-v2";
const V3: &str = "engram-backup-app-v3";
const V4: &str = "engram-backup-app-v4";
const V1_REPLIES_SHA256: &str = "f80424b0b241240389563da66e3a1059597363f3d2f77a780ce7c0c59042fe29";
const V2_REPLIES_SHA256: &str = "3207cfd6d2c74f54aa3a4b6eb1929a9a64bcfb23a75d0a38d33a4d5e97d7a0bc";
const V3_REPLIES_SHA256: &str = "7b1d250bab8b1dd32b99068426a77813d3e4545ad578873f53323da38d25f644";
const V4_REPLIES_SHA256: &str = "7d8f6cebd68a0d8be63549cd50d228a02ddfd0cd236c0842b3dedd4bcb732d11";
const VAULT_RECOVERY_KEY: &[u8] =
    include_bytes!("../enrollment/tests/recovery-derived-key-v1/success.json");
const RECOVERY_KEY_ID: &str = "98eb754175c8f03265af4994858466a0";
const SAMPLE_AT: u64 = 1_800_000_000_000;
const WAIT: Duration = Duration::from_secs(30);

fn sample_dir(contract: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract-samples")
        .join(contract)
}

fn verify_previous(contract: &str, digest: &str) -> Value {
    // Desktop builds pin the historical fixtures. Current handlers are only
    // a source for the new contract, never a way to regenerate old replies.
    let dir = sample_dir(contract);
    let bytes = fs::read(dir.join("replies.json")).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), digest);
    assert_eq!(
        fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        format!("{digest}  replies.json\n"),
    );
    serde_json::from_slice(&bytes).unwrap()
}

fn assert_no_unexpected_nulls(
    value: &Value,
    at: &str,
    embedded_result: Option<&str>,
    method: &str,
) {
    if Some(at) == embedded_result {
        assert!(value.is_object(), "{at} must embed a legacy reply object");
        return;
    }
    match value {
        Value::Null => panic!("unexpected null at {at}"),
        Value::Object(fields) => {
            let item_row = at
                .strip_prefix("/result/items/")
                .is_some_and(|row| !row.contains('/'));
            for (field, child) in fields {
                if at == "/result/credit"
                    && value["state"] == "ok"
                    && matches!(field.as_str(), "sinceMs" | "deleteAfterMs")
                {
                    assert!(child.is_null(), "accounts with credit have no deadline");
                    continue;
                }
                if method == "backup.list"
                    && item_row
                    && field == "deletableReason"
                    && value["deletable"] == true
                {
                    assert!(child.is_null(), "deletable rows have no blocker");
                    continue;
                }
                if method == "backup.computers" && item_row && field == "machine" && child.is_null()
                {
                    continue;
                }
                if matches!(at, "/result/recoveryKey" | "/recoveryKey")
                    && field == "id"
                    && value["set"] == false
                {
                    assert!(child.is_null(), "an unset recovery key has no id");
                    continue;
                }
                assert_no_unexpected_nulls(
                    child,
                    &format!("{at}/{field}"),
                    embedded_result,
                    method,
                );
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                assert_no_unexpected_nulls(
                    child,
                    &format!("{at}/{index}"),
                    embedded_result,
                    method,
                );
            }
        }
        _ => {}
    }
}

struct Samples<'a> {
    root: &'a Path,
    ids: BTreeMap<String, String>,
    replies: BTreeMap<String, Value>,
}

impl Samples<'_> {
    fn save(&mut self, name: &str, method: &str, ty: FrameType, observed: &Value) {
        let frame = match ty {
            FrameType::Response => "response",
            FrameType::Error => "error",
            FrameType::StreamData => "stream_data",
            FrameType::StreamEnd => "stream_end",
            _ => panic!("not a sample reply: {ty:?}"),
        };
        let embedded_result = match (method, ty) {
            (
                "restore.status" | "restore.cancel" | "export.status" | "export.cancel",
                FrameType::Response,
            ) if observed["result"]["phase"] == "done" => Some("/result/result"),
            ("job.watch", FrameType::StreamData) if observed["phase"] == "done" => Some("/result"),
            _ => None,
        };
        assert_no_unexpected_nulls(observed, "", embedded_result, method);
        if ty == FrameType::Error {
            assert!(observed["code"].is_string() && observed["detail"].is_object());
        }
        if matches!(method, "restore.start" | "export.start") && ty == FrameType::Response {
            let id = observed["result"]["jobId"].as_str().unwrap();
            assert!(crate::hex_to_16(id).is_some());
            let fixture = format!("{:032x}", self.ids.len() + 1);
            self.ids.entry(id.into()).or_insert(fixture);
        }
        let mut reply = observed.clone();
        // The backup-app tags predate setup; its additive member has its own
        // contract set. Keep recording the frames those tags describe.
        let overview = match (method, ty) {
            ("backup.overview", FrameType::Response) => reply.get_mut("result"),
            ("backup.overview_watch", FrameType::StreamData) => Some(&mut reply),
            _ => None,
        };
        if let Some(overview) = overview {
            let expected = match name {
                "overview-key-change-needs-person" => {
                    Some(("key_change_needs_person", "permission"))
                }
                "overview-key-change-owed" => Some(("key_change_owed", "wait")),
                "overview-local-only" => Some(("publish_cloud_not_configured", "settings")),
                "overview-module-left-out" | "overview-module-never-backed-up" => {
                    Some(("backup_files_left_out", "other"))
                }
                "overview-project-git-refused"
                | "overview-project-git-unavailable"
                | "overview-project-untracked-list"
                | "overview-projects-not-listed" => Some(("backup_project_skipped", "other")),
                "overview-project-folder-did-not-fit" | "overview-project-folder-never-saved" => {
                    Some(("backup_project_over_limit", "limit"))
                }
                "overview-not-enough-disk-space" => Some(("not_enough_disk_space", "disk")),
                _ => None,
            };
            super::overview_tests::undo_causes(overview, expected);
            assert!(overview["setup"].get("invitation").is_none(), "{name}");
            overview.as_object_mut().unwrap().remove("setup");
        }
        if method == "backup.computers" {
            for row in reply["result"]["items"].as_array_mut().unwrap() {
                let own = row["thisComputer"] == true;
                if let Some(name) = row.get_mut("name") {
                    assert!(name.is_string());
                    *name = json!(if own {
                        "Example computer"
                    } else {
                        "Example peer"
                    });
                }
            }
        }
        // Manifest IDs are random. They aren't added to `ids`, because a job gets
        // its fixture ID from the number of entries there.
        let fix_manifest = |id: &mut Value| {
            assert!(id.as_str().and_then(crate::hex_to_16).is_some());
            *id = json!("11".repeat(16));
        };
        if (method, ty) == ("backup.list", FrameType::Response) {
            for item in reply["result"]["items"].as_array_mut().unwrap() {
                fix_manifest(&mut item["manifestId"]);
            }
        }
        if (method, ty) == ("backup.browse", FrameType::Response) {
            for item in reply["result"]["items"].as_array_mut().unwrap() {
                for option in item["restoreOptions"].as_array_mut().unwrap() {
                    fix_manifest(&mut option["params"]["manifestId"]);
                }
            }
        }
        self.normalize(&mut reply, "");
        if method == "backup.computers" {
            reply["result"]["items"]
                .as_array_mut()
                .unwrap()
                .sort_by_cached_key(|row| row["computer"].as_str().unwrap().to_owned());
        }
        assert!(self
            .replies
            .insert(
                name.into(),
                json!({"method":method, "frame":frame, "reply":reply})
            )
            .is_none());
    }

    fn normalize(&self, value: &mut Value, field: &str) {
        match value {
            Value::Object(fields) => {
                // The notes directory's fingerprint stores two flags on Windows
                // and a four-byte mode in the recorded Unix reply.
                #[cfg(windows)]
                if field == "plan"
                    && fields.get("entry").and_then(Value::as_str) == Some("configs/tree")
                    && fields.get("path").and_then(Value::as_str) == Some("notes")
                {
                    assert_eq!(fields.get("bytes").and_then(Value::as_u64), Some(2));
                    fields.insert("bytes".into(), json!(4));
                }
                for (field, value) in fields {
                    self.normalize(value, field);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.normalize(item, field);
                }
            }
            Value::String(s) => {
                if let Some(fixture_id) = self.ids.get(s) {
                    s.clone_from(fixture_id);
                } else if field == "nextCursor" {
                    *s = "<opaque-cursor>".into();
                } else if field == "viewDigest" {
                    assert!(crate::cloud::hex_array::<32>(s).is_some());
                    assert_eq!(*s, s.to_ascii_lowercase());
                    *s = "aa".repeat(32);
                } else if let Some(path) = s.strip_prefix(self.root.to_str().unwrap()) {
                    #[cfg(windows)]
                    let path = path.replace('\\', "/");
                    *s = if path
                        .strip_prefix("/restore-backups/")
                        .and_then(crate::hex_to_16)
                        .is_some()
                    {
                        "/example/restore-backups/00000000000000000000000000000001".into()
                    } else {
                        format!("/example{path}")
                    };
                }
            }
            // Keep timestamps numeric without recording when this test ran.
            Value::Number(n) => {
                let at = match field {
                    "addedAt" | "setAt" => SAMPLE_AT - 60_000,
                    "capturedAt" | "lastBackupAt" | "startedAt" => SAMPLE_AT,
                    "endedAt" => SAMPLE_AT + 1_000,
                    "nextBackupAt" => SAMPLE_AT + 86_400_000,
                    "lastSavedAt" => SAMPLE_AT - 86_400_000,
                    "sinceMs" => credit_sample_at(chrono::Utc) - 30 * 86_400_000,
                    "deleteAfterMs" | "deletedForCreditAtMs" => credit_sample_at(chrono::Utc),
                    _ => return,
                };
                assert!(
                    n.as_u64()
                        .is_some_and(|at| (1_000_000_000_000..10_000_000_000_000).contains(&at)),
                    "fixture {field} must be an epoch-millisecond timestamp"
                );
                *n = at.into();
            }
            _ => {}
        }
    }

    fn check(mut self, previous: &Value) {
        for scenario in previous["samples"].as_object().unwrap().keys() {
            assert!(
                self.replies.contains_key(scenario),
                "missing {scenario} in {CONTRACT}"
            );
        }
        let fixture = fs::read_to_string(sample_dir(CONTRACT).join("replies.json")).unwrap();
        let legacy: Value = serde_json::from_str(&fixture).unwrap();
        use crate::management::started::Stage::{Before, Uncertain};
        for (sample, code, stage) in [
            (
                "delete-already-removing",
                "restore_point_deleted",
                Some(Before),
            ),
            ("delete-changed", "restore_point_changed", Some(Before)),
            ("delete-in-use", "restore_point_in_use", Some(Before)),
            (
                "delete-last-copy",
                "restore_point_holds_last_copy",
                Some(Before),
            ),
            ("delete-newest", "restore_point_is_newest", Some(Before)),
            ("job-watch-unknown", "unknown_job", None),
            (
                "quota-above-account-limit",
                "quota_above_account_limit",
                Some(Before),
            ),
            ("quota-below-used", "quota_below_used", Some(Uncertain)),
            ("restore-busy", "busy", Some(Before)),
            (
                "restore-start-deleted-point",
                "restore_point_deleted",
                Some(Before),
            ),
        ] {
            crate::management::app_causes::undo_refusal_cause(
                &mut self.replies.get_mut(sample).unwrap()["reply"],
                &legacy["samples"][sample]["reply"],
                code,
                stage,
            );
        }
        for (sample, code, group) in [
            (
                "restore-child-missing-status",
                "restore_paths_unmatched",
                "not_found",
            ),
            ("restore-child-hostile-status", "invalid_request", "input"),
            ("export-status-failed", "export_failed", "other"),
            (
                "export-status-interrupted-after-absence",
                "interrupted_by_restart",
                "other",
            ),
        ] {
            let status = self.replies.get_mut(sample).unwrap()["reply"]["result"]
                .as_object_mut()
                .unwrap();
            assert_eq!(
                status.remove("causes"),
                Some(json!([{"code":code,"group":group,"started":"yes"}])),
                "{sample}"
            );
        }
        let detail = self
            .replies
            .get_mut("restore-private-damaged-database")
            .unwrap()["reply"]["detail"]
            .as_object_mut()
            .unwrap();
        assert_eq!(
            detail.get("causes"),
            Some(&json!([{
                "code":"restored_database_damaged", "group":"other", "started":"unknown",
                "values":{"module":{"id":"cingulate"}}
            }]))
        );
        remove_database_cause(
            &mut detail.get_mut("damaged").unwrap()[0],
            "restored_database_damaged",
        );
        detail.remove("causes");
        let status = &mut self
            .replies
            .get_mut("restore-status-damaged-database")
            .unwrap()["reply"]["result"];
        remove_database_cause(&mut status["damaged"][0], "restore_database_damaged_as_is");
        remove_database_cause(
            &mut status["result"]["damaged"][0],
            "restore_database_damaged_as_is",
        );
        let mut bytes =
            serde_json::to_vec_pretty(&json!({"contract":CONTRACT, "samples":self.replies}))
                .unwrap();
        bytes.push(b'\n');
        if let Some(path) = std::env::var_os("ENGRAM_BACKUP_APP_SAMPLE_OUTPUT") {
            let path = Path::new(&path);
            assert!(!path.exists(), "sample output must be a new file");
            fs::write(path, bytes).unwrap();
        } else {
            let dir = sample_dir(CONTRACT);
            assert_eq!(
                fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
                format!("{:x}  replies.json\n", Sha256::digest(fixture.as_bytes())),
            );
            assert_eq!(String::from_utf8(bytes).unwrap(), fixture);
        }
    }
}

fn remove_database_cause(row: &mut Value, code: &str) {
    let expected = json!([{"code":code,"group":"other","values":{"module":{"id":"cingulate"}}}]);
    assert_eq!(row.get("causes"), Some(&expected));
    row.as_object_mut().unwrap().remove("causes");
}

async fn backup_replies(route: &mut Route, samples: &mut Samples<'_>, generation: u64) {
    let usage = route
        .call(samples, "usage", "backup.usage", json!({}), None)
        .await;
    assert_eq!(usage["result"]["maxQuotaBytes"], 100_000_000_000u64);
    let overview = route
        .call(samples, "overview", "backup.overview", json!({}), None)
        .await;
    assert_eq!(
        overview["result"]["recoveryKey"],
        json!({"set":true, "id":RECOVERY_KEY_ID})
    );
    assert!(overview["result"].get("recoveryCode").is_none());
    let points = route
        .call(samples, "restore-points", "backup.list", json!({}), None)
        .await;
    route
        .call(samples, "computers", "backup.computers", json!({}), None)
        .await;

    let browse = route
        .call(
            samples,
            "browse-entries",
            "backup.browse",
            json!({"generation":generation}),
            None,
        )
        .await;
    let logical_size: u64 = browse["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["size"].as_u64().unwrap())
        .sum();
    let listed = &points["result"]["items"][0];
    assert_eq!(logical_size, 96_014);
    assert_eq!(listed["sizeBytes"], logical_size);
    assert_ne!(listed["sizeBytes"], listed["newBytes"]);
    let query = json!({"generation":generation,"entry":"configs/tree", "limit":1});
    let first = route
        .call(
            samples,
            "browse-children",
            "backup.browse",
            query.clone(),
            None,
        )
        .await;
    let mut second = query.clone();
    second["cursor"] = first["result"]["nextCursor"].clone();
    assert!(second["cursor"].is_string());
    route
        .call(
            samples,
            "browse-children-next",
            "backup.browse",
            second,
            None,
        )
        .await;
    let mut missing = query;
    missing["path"] = json!("missing");
    route
        .call(
            samples,
            "browse-missing-path",
            "backup.browse",
            missing,
            Some("browse_path_not_found"),
        )
        .await;
    route
        .call(samples, "history", "backup.history", json!({}), None)
        .await;
    route
        .call(
            samples,
            "history-invalid-cursor",
            "backup.history",
            json!({"cursor":"bad"}),
            Some("invalid_cursor"),
        )
        .await;

    route
        .call(
            samples,
            "pause",
            "backup.pause",
            json!({"requestKey":"pause"}),
            None,
        )
        .await;
    let corr = route.request("backup.overview_watch", json!({})).await;
    let event = route.next(corr, FrameType::StreamData).await;
    assert_eq!(event["state"], "paused");
    assert_eq!(event["recoveryKey"], overview["result"]["recoveryKey"]);
    assert!(event.get("recoveryCode").is_none());
    samples.save(
        "overview-watch",
        "backup.overview_watch",
        FrameType::StreamData,
        &event,
    );
    route.cancel_watch(corr).await;
    assert_eq!(route.next(corr, FrameType::StreamEnd).await, json!({}));
    route
        .call(
            samples,
            "resume",
            "backup.resume",
            json!({"requestKey":"resume"}),
            None,
        )
        .await;
    route
        .call(
            samples,
            "pause-key-reused",
            "backup.pause",
            json!({"requestKey":"pause", "until":1}),
            Some("request_key_reused"),
        )
        .await;
}

async fn finished_job(route: &mut Route, id: &Value, phase: &str) -> Value {
    let corr = route.request("job.watch", json!({"jobId":id})).await;
    let terminal = loop {
        let value = route.next(corr, FrameType::StreamData).await;
        if matches!(
            value["phase"].as_str(),
            Some("done" | "cancelled" | "failed")
        ) {
            assert_eq!(value["phase"], phase, "{value}");
            break value;
        }
    };
    let end = route.next(corr, FrameType::StreamEnd).await;
    assert_eq!(end, json!({}));
    // The terminal status is written before the job releases the shared guard.
    tokio::time::timeout(WAIT, async {
        while RunGuard::check_available(&route.state).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    terminal
}

async fn job_replies(
    route: &mut Route,
    samples: &mut Samples<'_>,
    generation: u64,
    missing_copy_url: &str,
) {
    let restore = route.call(samples, "restore-start", "restore.start", json!({
        "requestKey":"restore", "generation": generation, "targetRoot": samples.root.join("restore")
    }), None).await;
    let id = &restore["result"]["jobId"];
    let terminal = finished_job(route, id, "done").await;
    let status = route
        .call(
            samples,
            "restore-status",
            "restore.status",
            json!({"jobId":id}),
            None,
        )
        .await;
    assert_eq!(status["result"], terminal);
    let cancel = route
        .call(
            samples,
            "restore-cancel-after-finish",
            "restore.cancel",
            json!({"jobId":id,"requestKey":"late-restore-cancel"}),
            None,
        )
        .await;
    assert_eq!(cancel, status);

    let restored = samples.root.join("restore-children");
    let key = engram_core::restore::restore_entry_key("configs/tree").unwrap();
    for (name, child, expected) in [
        ("file", "data.bin", "data.bin"),
        ("folder", "notes", "notes/notes.txt"),
    ] {
        let start = route
            .call(
                samples,
                &format!("restore-child-{name}-start"),
                "restore.start",
                json!({
                    "requestKey":format!("restore-child-{name}"), "generation": generation,
                    "paths":[format!("configs/tree/{child}")], "targetRoot":restored,
                }),
                None,
            )
            .await;
        let id = &start["result"]["jobId"];
        let terminal = finished_job(route, id, "done").await;
        let status = route
            .call(
                samples,
                &format!("restore-child-{name}-status"),
                "restore.status",
                json!({"jobId":id}),
                None,
            )
            .await;
        assert_eq!(status["result"], terminal);
        assert_eq!(
            fs::read(restored.join(&key).join(expected)).unwrap(),
            fs::read(samples.root.join("upload-source/tree").join(expected)).unwrap()
        );
        if name == "file" {
            assert!(!restored.join(&key).join("notes").exists());
        } else {
            assert_eq!(
                fs::read(restored.join(&key).join("data.bin")).unwrap(),
                vec![0x5a; 96_000]
            );
        }
    }
    for (name, child, code) in [
        ("missing", "missing", "restore_paths_unmatched"),
        ("hostile", "notes/../data.bin", "invalid_request"),
    ] {
        let start = route
            .call(
                samples,
                &format!("restore-child-{name}-start"),
                "restore.start",
                json!({
                    "requestKey":format!("restore-child-{name}"), "generation":generation,
                    "paths":[format!("configs/tree/{child}")], "targetRoot":restored,
                }),
                None,
            )
            .await;
        let id = &start["result"]["jobId"];
        let terminal = finished_job(route, id, "failed").await;
        assert_eq!(terminal["refusal"]["code"], code);
        let status = route
            .call(
                samples,
                &format!("restore-child-{name}-status"),
                "restore.status",
                json!({"jobId":id}),
                None,
            )
            .await;
        assert_eq!(status["result"], terminal);
    }

    for (start_name, status_name, phase) in [
        ("export-start", "export-status", "done"),
        (
            "export-start-with-missing-copy",
            "export-status-failed",
            "failed",
        ),
    ] {
        let mut params = json!({
            "requestKey":start_name, "generationSeq":generation, "dir":samples.root.join(start_name)
        });
        if phase == "failed" {
            params["workerUrl"] = json!(missing_copy_url);
        }
        let export = route
            .call(samples, start_name, "export.start", params, None)
            .await;
        let id = &export["result"]["jobId"];
        let terminal = finished_job(route, id, phase).await;
        if phase == "failed" {
            assert_eq!(terminal["refusal"]["code"], "export_failed");
        }
        let status = route
            .call(
                samples,
                status_name,
                "export.status",
                json!({"jobId":id}),
                None,
            )
            .await;
        assert_eq!(status["result"], terminal);
    }

    // Hold the export at planning so the busy and cancel samples do not race
    // its object reads. Releasing it runs the ordinary cancellation path.
    let (release, wait) = std::sync::mpsc::channel();
    *route.state.backup_jobs.test_before_run.lock().unwrap() = Some(Box::new(move || {
        wait.recv_timeout(WAIT).unwrap();
    }));
    let export = route.call(samples, "export-start-for-cancel", "export.start", json!({
        "requestKey":"export", "generationSeq": generation, "dir": samples.root.join("export")
    }), None).await;
    let id = &export["result"]["jobId"];
    let busy = route.call(samples, "restore-busy", "restore.start", json!({
        "requestKey":"busy-restore", "generation": generation, "targetRoot": samples.root.join("restore-busy")
    }), Some("busy")).await;
    assert_eq!(busy["detail"]["jobId"], *id);
    route
        .call(
            samples,
            "export-cancel",
            "export.cancel",
            json!({"jobId":id,"requestKey":"export-cancel"}),
            None,
        )
        .await;
    release.send(()).unwrap();
    let terminal = finished_job(route, id, "cancelled").await;
    let status = route
        .call(
            samples,
            "export-status-cancelled",
            "export.status",
            json!({"jobId":id}),
            None,
        )
        .await;
    assert_eq!(status["result"], terminal);
    let corr = route.request("job.watch", json!({"jobId":id})).await;
    let event = route.next(corr, FrameType::StreamData).await;
    assert_eq!(event, terminal);
    samples.save(
        "job-watch-terminal",
        "job.watch",
        FrameType::StreamData,
        &event,
    );
    let end = route.next(corr, FrameType::StreamEnd).await;
    samples.save("job-watch-end", "job.watch", FrameType::StreamEnd, &end);
    let corr = route
        .request(
            "job.watch",
            json!({"jobId": "ffffffffffffffffffffffffffffffff"}),
        )
        .await;
    let error = route.next(corr, FrameType::Error).await;
    assert_eq!(error["code"], "unknown_job");
    samples.save("job-watch-unknown", "job.watch", FrameType::Error, &error);
}

fn worker_hook(client: &WorkerClient, account: [u8; 16], request: Value) {
    let response = client
        .post_v2(account, "test-v3", &request, V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(response.status, 200, "{request}: {}", response.text());
}

async fn delete_replies(
    route: &mut Route,
    samples: &mut Samples<'_>,
    worker: &WorkerHarness,
    client: &WorkerClient,
    first: &engram_store::GenerationRow,
    head: u64,
) {
    const DELETE: &str = "backup.delete_restore_points";
    let ks = route.state.enrollment().unwrap();
    let device = ks.device_pseudonym;
    let computer = crate::hex16(&device);
    let rank = first.device_seq;
    samples
        .ids
        .insert(crate::hex16(&first.manifest_object_id), "11".repeat(16));

    let list = route
        .call(
            samples,
            "restore-points-with-deletion-status",
            "backup.list",
            json!({}),
            None,
        )
        .await;
    let items = list["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["deletable"], true);
    assert_eq!(items[0].get("deletableReason"), Some(&Value::Null));
    assert_eq!(items[1]["deletableReason"], "newest");

    for (name, generations, code) in [
        ("delete-newest", vec![head], "restore_point_is_newest"),
        (
            "delete-changed",
            vec![head, head + 1],
            "restore_point_changed",
        ),
    ] {
        route
            .call(
                samples,
                name,
                DELETE,
                json!({"computer": computer, "generations": generations, "requestKey":name}),
                Some(code),
            )
            .await;
    }

    let fixture = |data| {
        tokio::task::block_in_place(|| {
            worker_hook(
                client,
                ks.account_id,
                json!({"operation":"retention_fixture", "data":data}),
            );
        })
    };
    // Add each blocker to the same point, then remove it so the next sample
    // exercises its own check against the live Worker's generations page.
    fixture(json!({"action":"source", "device":device, "rank":rank, "open":true}));
    route
        .call(
            samples,
            "delete-in-use",
            DELETE,
            json!({"computer":computer,"generations":[rank],"requestKey":"in-use"}),
            Some("restore_point_in_use"),
        )
        .await;
    fixture(json!({"action":"source", "device":device, "rank":rank, "open":false}));

    let entry = [0x44u8; 16];
    fixture(json!({"action":"floors", "device":device, "rank":rank, "entries":[[entry,0]]}));
    route
        .call(
            samples,
            "delete-last-copy",
            DELETE,
            json!({"computer":computer,"generations":[rank],"requestKey":"last-copy"}),
            Some("restore_point_holds_last_copy"),
        )
        .await;
    fixture(json!({"action":"release", "device":device, "rank":rank, "entry":entry}));

    let preview = route
        .call(
            samples,
            "delete-preview",
            DELETE,
            json!({"computer":computer,"olderThan":u64::MAX,"dryRun":true,"requestKey":"preview"}),
            None,
        )
        .await;
    let plan = &preview["result"];
    assert_eq!(plan["delete"][0]["generation"], rank);
    assert_eq!(plan["keep"], json!([{"generation":head,"reason":"newest"}]));
    assert_eq!(plan["freesAboutBytes"], plan["delete"][0]["newBytes"]);
    let act = |key| {
        json!({
            "computer":computer, "olderThan":u64::MAX, "viewDigest":plan["viewDigest"], "requestKey":key,
        })
    };
    let peer = SigningKey::from_bytes(&[0x47; 32]);
    let peer_id = engram_core::cloud::sync::device_pseudonym(peer.verifying_key().as_bytes());
    samples.ids.insert(crate::hex16(&peer_id), "22".repeat(16));
    let roster_add = tokio::task::block_in_place(|| {
        let target = crate::cloud::CloudTarget::new(worker.base_url(), String::new(), None);
        target.ensure_worker_token(&ks).unwrap();
        let own = SigningKey::from_bytes(&ks.device_seed);
        let record = control::sign_record(
            ks.control_head,
            ks.control_seq + 1,
            &own,
            RecordBody::RosterAdd {
                new_pubkey: peer.verifying_key().to_bytes(),
                device_pseudonym: peer_id,
                ts: (SAMPLE_AT - 60_000) * 1000,
            },
        );
        target
            .control_append(
                ks.account_id,
                &own,
                ks.control_head,
                control::record_to_bytes(&record),
            )
            .unwrap();
        record
    });
    let unsupported = route
        .call(
            samples,
            "delete-unsupported-computers",
            DELETE,
            act("unsupported"),
            Some("delete_not_supported_by_all_computers"),
        )
        .await;
    assert_eq!(
        unsupported["detail"]["computers"],
        json!([crate::hex16(&peer_id)])
    );

    const PEER_MACHINE: &str = "0123456789abcdef0123456789abcdef";
    tokio::task::block_in_place(|| {
        let target = crate::cloud::CloudTarget::new(worker.base_url(), String::new(), None);
        let mut peer_ks = ks;
        peer_ks.device_seed = peer.to_bytes();
        peer_ks.device_pseudonym = peer_id;
        peer_ks.control_head = control::record_hash(&roster_add);
        peer_ks.control_seq = roster_add.seq;
        target.ensure_worker_token(&peer_ks).unwrap();
        let epoch = peer_ks.verified_key_epoch.unwrap();
        let record = engram_core::device_name::seal_with_machine(
            peer_ks.bmk_ref_for_epoch(epoch).unwrap(),
            &peer_ks.keyset_id,
            &peer_ks.account_id,
            peer_id,
            epoch,
            "Example peer",
            Some(PEER_MACHINE),
        )
        .unwrap();
        target
            .put_device_name(&peer_ks.account_id, &record)
            .unwrap();
    });
    let computers = route
        .call(
            samples,
            "computers-with-names",
            "backup.computers",
            json!({}),
            None,
        )
        .await;
    let rows = computers["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .any(|row| row["thisComputer"] == true && row["name"].is_string()));
    assert!(rows.iter().any(|row| row["thisComputer"] == false
        && row["name"] == "Example peer"
        && row["machine"] == PEER_MACHINE));
    let deleted = route
        .call(samples, "delete-committed", DELETE, act("delete"), None)
        .await;
    assert_eq!(deleted["result"]["deleted"], true);
    assert_eq!(deleted["result"]["delete"], plan["delete"]);
    let removing = route
        .call(
            samples,
            "restore-points-after-deletion",
            "backup.list",
            json!({}),
            None,
        )
        .await;
    let rows = removing["result"]["items"].as_array().unwrap();
    assert_eq!(rows[0]["generation"], rank);
    assert_eq!(rows[0]["state"], "removing");
    assert_eq!(rows[0]["deletableReason"], "removing");
    assert_eq!(rows[1]["generation"], head);
    assert_eq!(rows[1]["state"], "kept");
    route
        .call(
            samples,
            "delete-already-removing",
            DELETE,
            json!({"computer":computer,"generations":[rank],"requestKey":"removing"}),
            Some("restore_point_deleted"),
        )
        .await;
    route.call(samples, "restore-start-deleted-point", "restore.start", json!({"generation":rank,"requestKey":"restore-deleted","targetRoot":samples.root.join("deleted-restore")}), Some("restore_point_deleted")).await;
    let empty = route
        .call(
            samples,
            "delete-no-matches",
            DELETE,
            json!({"computer":computer,"olderThan":0,"requestKey":"no-match"}),
            None,
        )
        .await;
    assert_eq!(empty["result"]["deleted"], false);
}

#[test]
fn restore_start_refuses_a_standalone_symlink_child() {
    use engram_core::commit::{ItemKind, SignedCommit, PIECED_INDEX};
    use engram_core::envelope::{Encoding, ObjectContext, ObjectType};
    let _kdf = test_support::kdf();
    let (path, state, row) = test_support::staged_local_publication();
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    let reservation = store.reserve_generation().unwrap();
    let generation = reservation.device_seq();
    let manifest = [0x4c; 16];
    let pub_id = [0x4d; 16];
    let mut entry = test_support::restore_test_entry("configs/tree", [0x4e; 16]);
    let link = &mut entry.items[0];
    link.path = "link".into();
    link.kind = ItemKind::Symlink;
    link.raw_len = 0;
    link.data.clear();
    link.symlink_target = "data.bin".into();
    let mut header = test_support::staged_manifest_commit(&state, &row).header;
    header.fmt_features &= !PIECED_INDEX;
    header.writer_device_seq = generation;
    let entries = [entry];
    let signed =
        SignedCommit::build(header, &entries, &SigningKey::from_bytes(&ks.device_seed)).unwrap();
    let context = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: manifest,
        object_type: ObjectType::Manifest,
        key_epoch: row.key_epoch,
        encoding: Encoding::Zstd,
    };
    let wire = engram_core::envelope::seal(
        &ks.bmk_for_epoch(row.key_epoch).unwrap(),
        &context,
        &[0x4f; 24],
        &signed.to_manifest_plaintext(&entries).unwrap(),
    )
    .unwrap();
    let staging = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(crate::hex16(&pub_id));
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join(crate::hex16(&manifest)), &wire).unwrap();
    store
        .record_generation_full(
            reservation,
            pub_id,
            signed.commit_hash(),
            manifest,
            row.key_epoch,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            wire.len() as u64,
            &[],
            None,
        )
        .unwrap();
    let mut route = Route::new(state);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let target = path.join("restore-link");
        let corr = route
            .request(
                "restore.start",
                json!({
                    "generation":generation, "paths":["configs/tree/link"],
                    "requestKey":"standalone-symlink", "targetRoot":target,
                }),
            )
            .await;
        let start = route.next(corr, FrameType::Response).await;
        let job = finished_job(&mut route, &start["result"]["jobId"], "failed").await;
        assert_eq!(job["refusal"]["code"], "invalid_request");
        assert!(job["refusal"]["detail"]["message"]
            .as_str()
            .unwrap()
            .contains("unsafe restore child path"));
        assert!(!target.exists());
    });
    drop(route);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn backup_app_contract_samples_match_production_replies() {
    verify_previous(V1, V1_REPLIES_SHA256);
    verify_previous(V2, V2_REPLIES_SHA256);
    verify_previous(V3, V3_REPLIES_SHA256);
    let v4 = verify_previous(V4, V4_REPLIES_SHA256);
    let _kdf = test_support::kdf();
    let runtime = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required()
                    && std::env::var_os("ENGRAM_BACKUP_APP_SAMPLE_OUTPUT").is_none(),
                "backup app samples require a local Worker: {reason}"
            );
            eprintln!("SKIP backup app samples: {reason}");
            return;
        }
    };
    let worker = WorkerHarness::start(runtime.clone(), &[]).unwrap();
    let worker_runtime = runtime;
    let account = [0x19; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt();
    let (path, state) = test_support::ceremony_test_state();
    state.settings.test_cloud_url(&worker.base_url());
    let quota = 1_000_000_000;
    let enrolled = crate::enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || {
        state.enroll(&json!({"accountJwt":jwt,"quotaBytes":quota}))
    })
    .unwrap();
    assert_eq!(enrolled["complete"], true);
    assert!(enrolled.get("recoveryCode").is_none());
    let enrollment = state.enrollment().unwrap();
    let bootstrap = crate::cloud::CloudTarget::new(worker.base_url(), jwt.into(), None);
    bootstrap
        .put_wrapper(&enrollment.wrapper_locator, &enrollment.wrapper_wire)
        .unwrap();
    crate::cloud::publish_genesis_blocking(
        &bootstrap,
        account,
        enrollment.device_seed,
        enrollment.genesis_wire.clone(),
        quota,
    )
    .unwrap();

    let source = path.join("upload-source");
    fs::create_dir_all(source.join("tree/notes")).unwrap();
    fs::write(source.join("tree/data.bin"), vec![0x5a; 96_000]).unwrap();
    fs::write(source.join("tree/notes/notes.txt"), b"Example notes\n").unwrap();
    let descriptor = path.join("sample-catalog.json");
    fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
    let params = json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":worker.base_url(),"accountJwt":jwt});
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    test_support::count_generations_as_full(&state);
    let first = state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap();
    let generation = first.device_seq;
    let mut samples = Samples {
        root: &path,
        ids: [(
            crate::hex16(&enrollment.device_pseudonym),
            format!("{:032x}", 1),
        )]
        .into(),
        replies: BTreeMap::new(),
    };
    // Hide just the recovery copy for the failure sample, without changing
    // enrollment or publication in the Worker used by the successful export.
    let missing_copy = RecordingProxy::start(worker.base_url()).unwrap();
    missing_copy.set_fault(Some(Box::new(|request| {
        (request.method == "GET" && request.path.starts_with("/wrapper/"))
            .then_some(ProxyFault::Status(404))
    })));
    let mut route = Route::new(state);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (local_path, local) = test_support::ceremony_test_state();
    crate::enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || {
        local.enroll(&json!({"localOnly":true})).unwrap();
    });
    let mut local = Route::new(local);
    runtime.block_on(async {
        let reply = local
            .call(
                &mut samples,
                "overview-local-only",
                "backup.overview",
                json!({}),
                None,
            )
            .await;
        assert_eq!(
            reply["result"]["recoveryKey"],
            json!({"set":false, "id":null})
        );
        backup_replies(&mut route, &mut samples, generation).await;
        job_replies(&mut route, &mut samples, generation, &missing_copy.url()).await;
    });
    drop(local);
    fs::remove_dir_all(local_path).unwrap();
    worker_hook(
        &client,
        account,
        json!({"operation":"manual_alarms", "paused":true}),
    );
    fs::write(source.join("tree/data.bin"), vec![0x34; 96_000]).unwrap();
    assert_eq!(
        route.state.backup_run_management(&params).unwrap()["published"],
        true
    );
    test_support::count_generations_as_full(&route.state);
    let head = route
        .state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap()
        .device_seq;
    runtime.block_on(delete_replies(
        &mut route,
        &mut samples,
        &worker,
        &client,
        &first,
        head,
    ));
    runtime.block_on(removed_computer_replies(
        &mut route,
        &mut samples,
        &client,
        account,
    ));
    runtime.block_on(own_old_entry_reply(&mut route, &mut samples));
    runtime.block_on(owed_key_change_replies(&mut route, &mut samples, account));
    paused_upload_replies(&runtime, &mut samples);
    damaged_database_replies(&runtime, &mut samples);
    runtime.block_on(quota_replies(&mut route, &mut samples));
    runtime.block_on(left_out_replies(&mut route, &mut samples, account));
    runtime.block_on(credit_replies(&mut route, &mut samples, account));
    recovery_move_reply(&worker, &runtime, &mut samples, &params);
    credit_enable_replies(worker_runtime, &runtime, &mut samples, &params);
    removal::replies(&worker, &runtime, &mut samples, &params);
    account_removal::replies(&worker, &runtime, &mut samples, &params);
    drop(route);
    fs::remove_dir_all(&path).unwrap();
    samples.check(&v4);
}

fn credit_sample_at(zone: impl chrono::TimeZone) -> u64 {
    zone.with_ymd_and_hms(2030, 2, 20, 12, 0, 0)
        .unwrap()
        .timestamp_millis() as u64
}

fn recovery_move_reply(
    worker: &WorkerHarness,
    runtime: &tokio::runtime::Runtime,
    samples: &mut Samples<'_>,
    source: &Value,
) {
    let account = [0x1c; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt();
    let (path, state) = test_support::ceremony_test_state();
    state.settings.test_cloud_url(&worker.base_url());
    let enrolled = state
        .enroll_legacy(&json!({"accountJwt":jwt,"quotaBytes":1_000_000_000}))
        .unwrap();
    state
        .recovery_confirm(&json!({"recoveryCode":enrolled["recoveryCode"]}))
        .unwrap();
    let mut params = source.clone();
    params["accountJwt"] = jwt.into();
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    test_support::count_generations_as_full(&state);
    state
        .keystore
        .as_ref()
        .unwrap()
        .update_recovery_move(account, |record| {
            record.gate = Some(crate::keystore::RecoveryMoveGate::Ready);
        })
        .unwrap();
    let mut route = Route::new(state);
    let overview = runtime.block_on(route.call(
        samples,
        "overview-recovery-move-ready",
        "backup.overview",
        json!({}),
        None,
    ));
    assert_eq!(
        overview["result"]["recoveryKey"],
        json!({"set":false,"id":null})
    );
    assert_eq!(
        overview["result"]["recoveryMove"],
        json!({"state":"ready","waitingFor":[]})
    );
    drop(route);
    fs::remove_dir_all(path).unwrap();
}

async fn credit_replies(route: &mut Route, samples: &mut Samples<'_>, account: [u8; 16]) {
    let at = credit_sample_at(chrono::Local);
    let since = at - 30 * 86_400_000;
    for (name, state, expected) in [
        (
            "overview-not-billed",
            json!({"credit":{"mode":"not_billed","state":"ok","sinceMs":null,"deleteAfterMs":null}}),
            "up_to_date",
        ),
        (
            "overview-out-of-credit",
            json!({"credit":{"mode":"prepaid","state":"out_of_credit","sinceMs":since,"deleteAfterMs":at}}),
            "out_of_credit",
        ),
        (
            "overview-never-funded",
            json!({"credit":{"mode":"prepaid","state":"out_of_credit","sinceMs":since,"deleteAfterMs":at,"neverFunded":true}}),
            "out_of_credit",
        ),
        (
            "overview-deleted-for-credit",
            json!({"credit":{"mode":"prepaid","state":"out_of_credit","sinceMs":since,"deleteAfterMs":at,"deletedForCreditAtMs":at},"v3":{},"calling_device_head":null}),
            "out_of_credit",
        ),
    ] {
        route
            .state
            .backup_usage_cache
            .credit
            .observe(account, &state);
        let reply = route
            .call(samples, name, "backup.overview", json!({}), None)
            .await;
        assert_eq!(reply["result"]["credit"], state["credit"]);
        assert_eq!(reply["result"]["state"], expected, "{reply}");
    }
}

fn credit_enable_replies(
    worker_runtime: PathBuf,
    runtime: &tokio::runtime::Runtime,
    samples: &mut Samples<'_>,
    source: &Value,
) {
    let worker = WorkerHarness::start_with_credit(worker_runtime, &[]).unwrap();
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../engram-worker/tests/fixtures/usage-credit-vectors-v1/samples.json"
    ))
    .unwrap();
    for (marker, case, name, message) in [
        (
            0x1a,
            "prepaid_no_row",
            "enable-never-funded",
            "Your CortexKit account has no credit yet. Add credit to turn on cloud backup.",
        ),
        (
            0x1b,
            "prepaid_out_of_credit",
            "enable-out-of-credit",
            "Add credit to your CortexKit account to turn on cloud backup.",
        ),
    ] {
        let account = [marker; 16];
        let client = worker.client_for_account(account).unwrap();
        let controls = client
            .post_v2(
                account,
                "test-usage",
                &json!({"op":"stub","path":"/__stub/rules","body":{
                    "account": engram_core::ulid::encode(account), "creditSample": vectors[case]
                }}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        engram_worker_harness::assert_response(&controls, 200, "set ledger credit recording")
            .unwrap();

        let (path, state) = test_support::ceremony_test_state();
        state.settings.test_cloud_url(&worker.base_url());
        let jwt = client.account_jwt();
        let enrolled = state
            .enroll_legacy(&json!({"accountJwt":jwt,"quotaBytes":1_000_000_000}))
            .unwrap();
        state
            .recovery_confirm(&json!({"recoveryCode":enrolled["recoveryCode"]}))
            .unwrap();
        let mut params = source.clone();
        params["workerUrl"] = worker.base_url().into();
        params["accountJwt"] = jwt.into();
        let mut route = Route::new(state);
        let reply = runtime.block_on(route.call(
            samples,
            name,
            "backup.run",
            params,
            Some("credit_exhausted"),
        ));
        assert_eq!(reply["message"], message);
        if case == "prepaid_no_row" {
            assert_eq!(reply["detail"], json!({"neverFunded":true}));
        } else {
            assert_eq!(reply["detail"], json!({}));
        }
        drop(route);
        fs::remove_dir_all(path).unwrap();
    }
}

/// What the app shows while the newest backup lacks something, or can't be made
/// for want of disk space. The causes are stored as a capture stores them.
async fn left_out_replies(route: &mut Route, samples: &mut Samples<'_>, account: [u8; 16]) {
    use engram_store::GenerationCaptureSkipCause as Cause;
    let state = Arc::clone(&route.state);
    let store = state.store.as_ref().unwrap();
    let write = |sql: &str, value: Option<Vec<u8>>| {
        let database = state.keystore.as_ref().unwrap().data_dir().join("store.db");
        let changed = rusqlite::Connection::open(database)
            .unwrap()
            .execute(sql, [value])
            .unwrap();
        assert_eq!(changed, 1);
        state.refresh_health_cache();
    };
    const SKIPS: &str = "UPDATE generations SET capture_skips_json = ?1 WHERE device_seq = \
                         (SELECT MAX(device_seq) FROM generations WHERE full_backup = 1)";
    let project = Path::new(if cfg!(windows) {
        r"C:\example\shop"
    } else {
        "/example/shop"
    });
    let folder = crate::repos::entry_id(project, "");
    let no_copy = crate::NEVER_BACKED_UP;
    let kept = crate::capture::set_aside::PROJECTS_KEPT;
    for (name, entry_id, cause, reason) in [
        (
            "overview-module-left-out",
            "cingulate/store",
            Cause::PortableSourceUnreadable,
            "last good copy carried unchanged from generation 1",
        ),
        (
            "overview-module-never-backed-up",
            "cingulate/store",
            Cause::PortableSourceUnreadable,
            no_copy,
        ),
        (
            "overview-project-untracked-list",
            &folder,
            Cause::RepoUntrackedInclude,
            ".engram must be tracked in git",
        ),
        (
            "overview-project-git-unavailable",
            &folder,
            Cause::GitUnavailable,
            "git rev-parse: not found",
        ),
        (
            "overview-project-git-refused",
            &folder,
            Cause::RepoGitRefused,
            "fatal: detected dubious ownership in repository",
        ),
        (
            "overview-projects-not-listed",
            "repo",
            Cause::EntorhinalUnavailable,
            kept,
        ),
    ] {
        let skips = [engram_store::GenerationCaptureSkip {
            entry_id: entry_id.into(),
            cause,
            reason: reason.into(),
            repo_limit: None,
        }];
        write(SKIPS, Some(serde_json::to_vec(&skips).unwrap()));
        let reply = route
            .call(samples, name, "backup.overview", json!({}), None)
            .await;
        assert_eq!(reply["result"]["state"], "failing", "{reply}");
        assert_eq!(reply["result"]["code"], "backup_health_degraded");
    }
    let earlier = tokio::task::block_in_place(|| store.newest_published_generation())
        .unwrap()
        .unwrap();
    let docs = crate::repos::entry_id(project, "docs");
    let over_limit = |earlier_copy| {
        let skips = [engram_store::GenerationCaptureSkip {
            entry_id: docs.clone(),
            cause: Cause::RepoOverBackupLimit,
            reason: crate::repo_budget::left_out_sentence(&docs).unwrap(),
            repo_limit: Some(engram_store::RepoBackupLimitSkip {
                checkout_path: "/example/shop".into(),
                included_path: "docs".into(),
                projected_objects: 70_000,
                limit: 65_536,
                carried: false,
                earlier_copy: Some(earlier_copy),
            }),
        }];
        Some(serde_json::to_vec(&skips).unwrap())
    };
    for (name, copy, has_time) in [
        (
            "overview-project-folder-did-not-fit",
            engram_store::EarlierCopy::InBackup {
                generation: earlier.device_seq,
                manifest_object_id: earlier.manifest_object_id,
                read_at_ms: super::now_ms() - 86_400_000,
            },
            true,
        ),
        (
            "overview-project-folder-never-saved",
            engram_store::EarlierCopy::NoneKnown,
            false,
        ),
    ] {
        write(SKIPS, over_limit(copy));
        let reply = route
            .call(samples, name, "backup.overview", json!({}), None)
            .await;
        assert_eq!(reply["result"]["code"], "backup_health_degraded", "{reply}");
        assert_eq!(reply["result"]["lastSavedAt"].is_u64(), has_time);
    }
    write(SKIPS, Some(b"[]".to_vec()));

    let code = engram_store::NOT_ENOUGH_DISK_SPACE_CODE;
    let record = |code: Option<&str>, detail: Option<&str>| {
        store
            .record_capture_attempt_with_cost(
                code,
                detail,
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
        state.refresh_health_cache();
    };
    let sentence = crate::capture::space::sentence(3_400_000_000, 1_200_000_000);
    record(Some(code), Some(&sentence));
    let reply = route
        .call(
            samples,
            "overview-not-enough-disk-space",
            "backup.overview",
            json!({}),
            None,
        )
        .await;
    assert_eq!(reply["result"]["code"], code, "{reply}");
    assert_eq!(reply["result"]["sentence"], sentence);
    let at = super::now_ms();
    super::history::record(
        store,
        account,
        engram_store::BackupRun {
            started_at_ms: at,
            ended_at_ms: at,
            trigger: engram_store::BackupRunTrigger::Capture(
                engram_store::GenerationTrigger::Scheduled,
            ),
            outcome: engram_store::BackupRunOutcome::Staged,
            generation: Some(3),
            bytes_uploaded: 4_194_304,
            objects_uploaded: 7,
            code: Some(super::STEPPED_ASIDE_CODE.into()),
            reason: Some(super::STEPPED_ASIDE_SENTENCE.into()),
        },
    );
    route
        .call(
            samples,
            "history-upload-stepped-aside",
            "backup.history",
            json!({"limit":1}),
            None,
        )
        .await;
    super::history::record_skip(store, account, code, crate::capture::space::SKIP_REASON);
    route
        .call(
            samples,
            "history-not-enough-disk-space",
            "backup.history",
            json!({"limit":1}),
            None,
        )
        .await;
    record(None, None);
}

/// The last backup of a computer that is no longer on the account.
async fn removed_computer_replies(
    route: &mut Route,
    samples: &mut Samples<'_>,
    client: &WorkerClient,
    account: [u8; 16],
) {
    const GONE: [u8; 16] = [0x66; 16];
    let computer = crate::hex16(&GONE);
    let hook = |request| tokio::task::block_in_place(|| worker_hook(client, account, request));
    let (manifest, entry) = ([0x67u8; 16], [0x68u8; 16]);
    hook(json!({"operation":"retention_fixture", "data":{
        "action":"seed", "device":GONE, "rank":5, "manifest":manifest, "full":[manifest],
        "generation_section":[manifest], "sections":[[entry, [manifest]]],
        "state":0, "published_at":SAMPLE_AT, "head":true, "captured":[entry],
    }}));
    let list = route
        .call(
            samples,
            "restore-points-removed-computer",
            "backup.list",
            json!({"computer":computer}),
            None,
        )
        .await;
    assert_eq!(list["result"]["items"][0]["deletable"], true);
    let preview = route
        .call(
            samples,
            "delete-preview-removed-computer",
            "backup.delete_restore_points",
            json!({"computer":computer,"generations":[5],"dryRun":true,"requestKey":"gone"}),
            None,
        )
        .await;
    assert_eq!(preview["result"]["removesLast"], true);

    // It had stopped backing up something that only an older backup still has.
    let (manifest, entry) = ([0x6Au8; 16], [0x6Bu8; 16]);
    hook(json!({"operation":"retention_fixture", "data":{
        "action":"seed", "device":GONE, "rank":4, "manifest":manifest, "full":[manifest],
        "generation_section":[manifest], "sections":[[entry, [manifest]]],
        "state":0, "published_at":SAMPLE_AT - 86_400_000, "head":false, "captured":[entry],
    }}));
    let list = route
        .call(
            samples,
            "restore-points-removed-computer-last-copies",
            "backup.list",
            json!({"computer":computer}),
            None,
        )
        .await;
    for row in list["result"]["items"].as_array().unwrap() {
        assert_eq!(row["deletableReason"], "holds_last_copy", "{row}");
    }
    let kept = route
        .call(
            samples,
            "delete-preview-removed-computer-keeps-last-copy",
            "backup.delete_restore_points",
            json!({"computer":computer,"generations":[4],"dryRun":true,"requestKey":"gone-old"}),
            None,
        )
        .await;
    assert_eq!(kept["result"]["delete"], json!([]));
    assert_eq!(
        kept["result"]["keep"],
        json!([{"generation":4,"reason":"holds_last_copy"}])
    );
    let everything = route
        .call(
            samples,
            "delete-preview-removed-computer-everything",
            "backup.delete_restore_points",
            json!({"computer":computer,"olderThan":SAMPLE_AT + 1,"dryRun":true,"requestKey":"gone-all"}),
            None,
        )
        .await;
    assert_eq!(everything["result"]["keep"], json!([]));
    assert_eq!(everything["result"]["removesLast"], true);
    for table in ["v3_generations", "v3_entry_floors", "v3_floors"] {
        hook(json!({"operation":"sweep_fixture", "data":{
            "action":"sql", "sql":format!("DELETE FROM {table} WHERE device=x'{computer}'"),
        }}));
    }
}

/// This computer had lost its keys and got a new entry, and the list still has the
/// earlier one.
async fn own_old_entry_reply(route: &mut Route, samples: &mut Samples<'_>) {
    let kf = route.state.keystore.clone().unwrap();
    let old = tokio::task::block_in_place(|| {
        let ks = kf.load().unwrap().unwrap();
        let own = ks.device_pseudonym;
        let mut others = ks.roster_devices.iter().filter(|(_, id)| *id != own);
        let (key, _) = *others.next().unwrap();
        kf.note_old_entry_for_test(key);
        key
    });
    let computers = route
        .call(
            samples,
            "computers-own-old-entry",
            "backup.computers",
            json!({}),
            None,
        )
        .await;
    let rows = computers["result"]["items"].as_array().unwrap();
    let this = rows.iter().find(|row| row["thisComputer"] == true).unwrap();
    let marked: Vec<_> = rows
        .iter()
        .filter(|row| row.get("replacedBy").is_some())
        .collect();
    assert_eq!(marked.len(), 1);
    assert_eq!(marked[0]["thisComputer"], false);
    assert_eq!(marked[0]["replacedBy"], this["computer"]);
    tokio::task::block_in_place(|| kf.forget_old_entry(old).unwrap());
}

/// A computer was removed, and the backup keys haven't changed since: once while
/// that finishes by itself, and once when a person has to repeat the removal.
async fn owed_key_change_replies(route: &mut Route, samples: &mut Samples<'_>, account: [u8; 16]) {
    const GONE: [u8; 16] = [0x66; 16];
    let state = Arc::clone(&route.state);
    let note = |owed: &[([u8; 32], [u8; 16])], needs_person| {
        tokio::task::block_in_place(|| {
            let kf = state.keystore.as_ref().unwrap();
            let since = super::now_ms() - 20 * 60_000;
            kf.note_owed_removals(account, owed, since).unwrap();
            state.key_change.set_needs_person(needs_person);
            state.refresh_health_cache();
        })
    };
    note(&[([0x69; 32], GONE)], false);
    let overview = route
        .call(
            samples,
            "overview-key-change-owed",
            "backup.overview",
            json!({}),
            None,
        )
        .await;
    assert_eq!(overview["result"]["code"], "key_change_owed");
    note(&[([0x69; 32], GONE)], true);
    route
        .call(
            samples,
            "overview-key-change-needs-person",
            "backup.overview",
            json!({}),
            None,
        )
        .await;
    let computers = route
        .call(
            samples,
            "computers-key-change-needs-person",
            "backup.computers",
            json!({}),
            None,
        )
        .await;
    let rows = computers["result"]["items"].as_array().unwrap();
    assert!(rows.iter().any(|row| row["keyChangeOwed"] == true));
    note(&[], false);
}

/// A pause while a backup uploads: first the upload still ends, then it waits.
fn paused_upload_replies(runtime: &tokio::runtime::Runtime, samples: &mut Samples<'_>) {
    let (path, state) =
        crate::enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || {
            test_support::publish_staleness_fixture(Some(3_600), 1)
        });
    test_support::mark_cloud_enrollment(&state);
    state.settings.test_cloud_url("http://offline.invalid");
    let account = state.enrollment().unwrap().account_id;
    let store = state.store.clone().unwrap();
    let waiting = store.list_unpublished_generations().unwrap().remove(0);
    store
        .put_publication_sources(waiting.pub_id, b"[]")
        .unwrap();
    store
        .put_publication_reservation(&engram_store::PublicationReservationRow {
            pub_id: waiting.pub_id,
            bytes: 1,
            expires_at: super::now_ms() + 86_400_000,
        })
        .unwrap();
    store.mark_publication_reserved(waiting.pub_id).unwrap();
    let mut route = Route::new(state);
    let state = Arc::clone(&route.state);
    let guard = RunGuard::acquire(&state, crate::RunKind::Backup).unwrap();
    let activity = state.backup_activity.start(account, false);
    activity_totals(&state);
    let uploading = state.begin_upload();
    let mut unsaved = Samples {
        root: samples.root,
        ids: BTreeMap::new(),
        replies: BTreeMap::new(),
    };
    runtime.block_on(route.call(
        &mut unsaved,
        "pause",
        "backup.pause",
        json!({"requestKey":"pause"}),
        None,
    ));
    let ending = runtime.block_on(route.call(
        samples,
        "overview-paused-upload-ending",
        "backup.overview",
        json!({}),
        None,
    ));
    assert_eq!(ending["result"]["state"], "paused");
    assert_eq!(ending["result"]["progress"]["phase"], "uploading");
    drop((uploading, activity, guard));
    let waits = runtime.block_on(route.call(
        samples,
        "overview-paused-upload-waits",
        "backup.overview",
        json!({}),
        None,
    ));
    assert_eq!(waits["result"]["sentence"], ending["result"]["sentence"]);
    let keys = state.enrollment().unwrap();
    state
        .keystore
        .as_ref()
        .unwrap()
        .update_upload_lapses(&keys, |_| crate::keystore::UploadLapses {
            generation: 3,
            count: 2,
            uploaded: Some(7),
            total: Some(19),
        })
        .unwrap();
    state.refresh_health_cache();
    let after_lapses = runtime.block_on(route.call(
        samples,
        "overview-paused-after-upload-lapses",
        "backup.overview",
        json!({}),
        None,
    ));
    assert_eq!(after_lapses["result"]["state"], "paused");
    assert!(after_lapses["result"]["sentence"]
        .as_str()
        .unwrap()
        .contains("7 of 19 pieces"));
    let then = super::now_ms() - 8 * 86_400_000;
    let job_id = [0x45; 16];
    store.with_backup_app_write(account, |write| {
        write.insert_job(&engram_store::BackupJob {
            job_id,
            kind: engram_store::BackupJobKind::Export,
            started_at_ms: then,
            status: serde_json::to_vec(&json!({"phase":"planning", "startedAt":then, "bytesDone":0, "objectsDone":0})).unwrap(),
        }, then)
    }).unwrap();
    super::jobs::recover_jobs(&state).unwrap();
    let interrupted = runtime.block_on(route.call(
        samples,
        "export-status-interrupted-after-absence",
        "export.status",
        json!({"jobId":crate::hex16(&job_id)}),
        None,
    ));
    assert_eq!(
        interrupted["result"]["refusal"]["code"],
        "interrupted_by_restart"
    );
    let at = super::now_ms();
    super::history::record(
        &store,
        account,
        engram_store::BackupRun {
            started_at_ms: at,
            ended_at_ms: at,
            trigger: engram_store::BackupRunTrigger::Capture(
                engram_store::GenerationTrigger::Scheduled,
            ),
            outcome: engram_store::BackupRunOutcome::Staged,
            generation: Some(3),
            bytes_uploaded: 4_194_304,
            objects_uploaded: 7,
            code: Some(super::STEPPED_ASIDE_CODE.into()),
            reason: Some(super::UPLOAD_PAUSED_SENTENCE.into()),
        },
    );
    runtime.block_on(route.call(
        samples,
        "history-upload-paused",
        "backup.history",
        json!({"limit":1}),
        None,
    ));
    drop((route, state, store));
    // The last reply can arrive before the handler releases its store clone.
    test_support::wait_for_store_closed(&path);
    fs::remove_dir_all(path).unwrap();
}

/// A module's database that was damaged when it was backed up.
fn damaged_database_replies(runtime: &tokio::runtime::Runtime, samples: &mut Samples<'_>) {
    let damaged = crate::restore_runtime::tests::damaged::backed_up("b");
    let home = damaged.home.clone();
    let private = home.join("private");
    engram_core::private_fs::create_dir(&private).unwrap();
    let mut request = damaged.request(&home.join("restored"));
    let mut refused = damaged.request(&private);
    refused["privateTarget"] = json!(true);
    let data = home.join("engram");
    let mut own = Samples {
        root: &data,
        ids: [(
            crate::hex16(&damaged.state.enrollment().unwrap().device_pseudonym),
            format!("{:032x}", 1),
        )]
        .into(),
        replies: BTreeMap::new(),
    };
    // Consume the entire fixture so its source database closes before cleanup.
    let mut route = Route::new(damaged.into_state());
    runtime.block_on(async {
        request["requestKey"] = json!("damaged");
        let started = route
            .call(&mut own, "start", "restore.start", request, None)
            .await;
        let id = &started["result"]["jobId"];
        finished_job(&mut route, id, "done").await;
        let done = route
            .call(
                &mut own,
                "restore-status-damaged-database",
                "restore.status",
                json!({"jobId":id}),
                None,
            )
            .await;
        assert_eq!(
            done["result"]["damaged"],
            done["result"]["result"]["damaged"]
        );
        route
            .call(
                &mut own,
                "restore-private-damaged-database",
                "restore.run",
                refused,
                Some("restored_database_damaged"),
            )
            .await;
    });
    own.replies.remove("start");
    // The size of the encrypted lists changes a little from run to run.
    let status = &mut own
        .replies
        .get_mut("restore-status-damaged-database")
        .unwrap()["reply"]["result"];
    assert_eq!(status["bytesDone"], status["bytesTotal"]);
    status["bytesDone"] = json!(24_834);
    status["bytesTotal"] = json!(24_834);
    samples.replies.append(&mut own.replies);
    drop(route);
    fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn restore_run_sends_database_causes_for_findings_but_not_for_a_preview() {
    let _kdf_slot = crate::test_support::kdf();
    for (index, restored, refused) in [
        (
            "b",
            "restore_database_damaged_as_is",
            "restored_database_damaged",
        ),
        (
            "a COLLATE only_there",
            "restore_database_unchecked_as_is",
            "restore_database_unchecked",
        ),
    ] {
        let fixture = crate::restore_runtime::tests::damaged::backed_up(index);
        let home = fixture.home.clone();
        let private = home.join("private");
        engram_core::private_fs::create_dir(&private).unwrap();
        let mut request = fixture.request(&private);
        request["privateTarget"] = json!(true);
        let mut route = Route::new(fixture.into_state());

        request["dryRun"] = json!(true);
        let corr = route.request("restore.run", request.clone()).await;
        let preview = route.next(corr, FrameType::Response).await;
        assert!(preview["result"].get("damaged").is_none());

        request.as_object_mut().unwrap().remove("dryRun");
        let corr = route.request("restore.run", request.clone()).await;
        let refusal = route.next(corr, FrameType::Error).await;
        assert_eq!(refusal["code"], "restored_database_damaged");
        let row_cause =
            json!({"code":refused,"group":"other","values":{"module":{"id":"cingulate"}}});
        assert_eq!(
            refusal["detail"]["damaged"][0]["causes"],
            json!([row_cause])
        );
        let mut aggregate = row_cause;
        aggregate["started"] = json!("unknown");
        assert_eq!(refusal["detail"]["causes"], json!([aggregate]));
        assert!(fs::read_dir(&private).unwrap().next().is_none());

        request["allowDamaged"] = json!(true);
        let corr = route.request("restore.run", request).await;
        let mut reply = route.next(corr, FrameType::Response).await;
        assert!(reply["result"].get("causes").is_none());
        remove_database_cause(&mut reply["result"]["damaged"][0], restored);
        assert!(private
            .join("cingulate_approvals/cingulate/approvals")
            .is_file());
        drop(route);
        fs::remove_dir_all(home).unwrap();
    }
}

fn activity_totals(state: &EngramState) {
    let objects = [([1; 16], 3_000_000), ([2; 16], 1_000_000)];
    state.backup_activity.upload_totals(objects.into_iter());
}

async fn quota_replies(route: &mut Route, samples: &mut Samples<'_>) {
    const METHOD: &str = "engram.quota_set";
    for (name, quota) in [
        ("quota-raise", 2_000_000_000u64),
        ("quota-lower", 1_000_000_000),
    ] {
        let request = json!({"quotaBytes":quota});
        let reply = route
            .call(samples, name, METHOD, request.clone(), None)
            .await;
        assert_eq!(reply["result"]["ok"], true);
        assert_eq!(reply["result"]["quotaBytes"], quota);
        samples.replies.get_mut(name).unwrap()["request"] = request;
    }
    let request = json!({"quotaBytes":0});
    let reply = route
        .call(
            samples,
            "quota-below-used",
            METHOD,
            request.clone(),
            Some("quota_below_used"),
        )
        .await;
    assert_eq!(reply["detail"]["quotaBytes"], 0);
    let expected_used = samples.replies["usage"]["reply"]["result"]["usedBytes"]
        .as_u64()
        .unwrap();
    assert!(reply["detail"]["usedBytes"].as_u64().unwrap() >= expected_used && expected_used > 0);
    samples.replies.get_mut("quota-below-used").unwrap()["request"] = request;

    let request = json!({"quotaBytes":100_000_000_001u64});
    let approvals = route.approvals.len();
    let reply = route
        .call(
            samples,
            "quota-above-account-limit",
            METHOD,
            request.clone(),
            Some("quota_above_account_limit"),
        )
        .await;
    assert_eq!(
        route.approvals.len(),
        approvals,
        "a known refusal must not prompt"
    );
    assert_eq!(reply["message"], "One account can store at most 100 GB for now. Write to help@cortexkit.io if you need more.");
    assert_eq!(reply["detail"]["maxQuotaBytes"], 100_000_000_000u64);
    assert_eq!(reply["detail"]["quotaBytes"], request["quotaBytes"]);
    assert!(reply["detail"]["causes"][0]["values"]["maximum"]
        .to_string()
        .contains("100000000000"));
    samples
        .replies
        .get_mut("quota-above-account-limit")
        .unwrap()["request"] = request;
}

struct Route {
    state: Arc<EngramState>,
    tx: mpsc::Sender<Frame>,
    rx: mpsc::Receiver<Frame>,
    corr: u64,
    approvals: Vec<String>,
}

impl Route {
    fn new(mut state: EngramState) -> Self {
        state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
        crate::test_support::bind_operator(&state, 10, 2);
        let (tx, rx) = mpsc::channel(16);
        Self {
            state: Arc::new(state),
            tx,
            rx,
            corr: 0,
            approvals: Vec::new(),
        }
    }

    async fn request(&mut self, method: &str, params: Value) -> u64 {
        self.corr += 1;
        let flags = Flags(
            control_flags().0
                | if matches!(method, "backup.overview_watch" | "job.watch") {
                    FLAG_SUBSCRIPTION
                } else {
                    0
                },
        );
        let frame = Frame::build(
            FrameType::Request,
            flags,
            10,
            2,
            self.corr,
            serde_json::to_vec(&json!({"method":method, "params":params})).unwrap(),
        )
        .unwrap();
        handle_frame(frame, &self.tx, &self.state).await.unwrap();
        self.corr
    }

    async fn next(&mut self, corr: u64, expected: FrameType) -> Value {
        loop {
            let frame = tokio::time::timeout(WAIT, self.rx.recv())
                .await
                .expect("management reply timed out")
                .unwrap();
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            if frame.header.ty == FrameType::Request && frame.header.channel == 0 {
                assert_eq!(body["op"], "operator.confirm");
                self.approvals
                    .push(body["summary"].as_str().unwrap().into());
                let approval = Frame::build(
                    FrameType::Response,
                    control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
                )
                .unwrap();
                assert!(self.state.operator.reply(&approval));
                continue;
            }
            assert_eq!(frame.header.corr, corr);
            assert_eq!(frame.header.ty, expected, "{body}");
            return body;
        }
    }

    async fn call(
        &mut self,
        samples: &mut Samples<'_>,
        name: &str,
        method: &str,
        params: Value,
        refusal: Option<&str>,
    ) -> Value {
        let corr = self.request(method, params).await;
        let ty = match refusal {
            Some(_) => FrameType::Error,
            None => FrameType::Response,
        };
        let reply = self.next(corr, ty).await;
        if let Some(code) = refusal {
            assert_eq!(reply["code"], code);
        }
        samples.save(name, method, ty, &reply);
        reply
    }

    async fn cancel_watch(&self, corr: u64) {
        let frame =
            Frame::build(FrameType::Cancel, control_flags(), 10, 2, corr, Vec::new()).unwrap();
        handle_frame(frame, &self.tx, &self.state).await.unwrap();
    }
}
