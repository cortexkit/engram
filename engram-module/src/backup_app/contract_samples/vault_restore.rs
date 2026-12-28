use super::{test_support, FrameType, Route, Value, WorkerHarness, VAULT_RECOVERY_KEY};
use crate::{cloud, decode_verified_chain, enrollment, hex16, RECOVER_OP, RESTORE_RUN_OP};
use engram_store::PendingRecoveryConfirm;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const CONTRACT: &str = "engram-recover-vault-key-v1";
const PATHS: [&str; 2] = ["claustrum/store", "claustrum/trust"];
const SAMPLE_ROOT: &str = "/example/vault-recovery";
const OUTPUT: &str = "ENGRAM_VAULT_RESTORE_SAMPLE_OUTPUT";

#[test]
fn vault_restore_contract_samples_match_production_replies() {
    let Some(runtime) = engram_worker_harness::runtime_or_skip() else {
        assert!(
            std::env::var_os(OUTPUT).is_none(),
            "sample generation requires the Worker runtime"
        );
        return;
    };
    let _kdf = test_support::kdf();
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0x11; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt();
    let url = worker.base_url();
    let home = test_support::ceremony_test_dir();
    let (_, source) = test_support::ceremony_test_state_at(home.join("engram"));
    enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || {
        source
            .enroll(&json!({"accountJwt":jwt,"quotaBytes":1_000_000_000}))
            .unwrap();
    });
    test_support::write_fleet_module_entries(
        &home,
        "claustrum",
        &[(PATHS[0], "store", 0x11), (PATHS[1], "trust", 0x22)],
    );
    assert_eq!(
        source
            .backup_run_management(&json!({"workerUrl":url,"accountJwt":jwt}))
            .unwrap()["published"],
        true
    );
    let source_device = hex16(&source.enrollment().unwrap().device_pseudonym);
    let generation = source
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap()
        .device_seq;

    let (fresh_home, fresh) = test_support::ceremony_test_state();
    fresh.settings.test_cloud_url(&url);
    // With a long TMPDIR, the approval prompt can show only a count instead of
    // naming both vault entries. Use a short temporary root to keep both names.
    let temp = tempfile::Builder::new()
        .prefix("vr-")
        .tempdir_in(fs::canonicalize("/tmp").unwrap())
        .unwrap();
    let targets = temp.path().to_path_buf();
    let preview_root = make_target(&targets, "p", 0o700);
    let unsafe_root = make_target(&targets, "u", 0o755);
    let mut route = Route::new(fresh);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let derived = serde_json::from_slice::<Value>(VAULT_RECOVERY_KEY).unwrap();
        let corr = route.request(RECOVER_OP, json!({
            "accountId": hex16(&account), "accountJwt":jwt,
            "derivedKey": derived["result"]["key_b64url"],
        })).await;
        assert_eq!(route.next(corr, FrameType::Response).await["result"]["complete"], true);
        assert_eq!(route.approvals.pop().unwrap(), format!(
            "recover backup account {} using your vault's recovery key and enroll this computer with a fresh device key", hex16(&account)
        ));
        assert!(route.approvals.is_empty());
    });

    let target = cloud::CloudTarget::new(url.clone(), jwt.into(), None);
    let records =
        decode_verified_chain(&target.get_chain_with_account_jwt(&account, 0).unwrap()).unwrap();
    assert_eq!(records.len(), 3);
    let mut params = json!({"device":source_device,"generation":generation,"targetRoot":preview_root,"privateTarget":true,"paths":PATHS});
    let mut samples = serde_json::Map::new();

    // A daemon that stopped before clearing these records must refuse restore.
    let store = route.state.store.as_ref().unwrap();
    store
        .put_pending_recovery_confirm(&PendingRecoveryConfirm {
            account_id: account,
            code_hash: [0; 32],
            key_epoch: 0,
            derivation_seed: None,
            reset_record: Some(engram_core::control::record_to_bytes(&records[1])),
            rekey_record: Some(engram_core::control::record_to_bytes(&records[2])),
        })
        .unwrap();
    let pending = rt.block_on(observe(
        &mut route,
        &params,
        Some("restore_recovery_pending"),
    ));
    assert!(route.approvals.is_empty());
    assert!(fs::read_dir(&preview_root).unwrap().next().is_none());
    route
        .state
        .store
        .as_ref()
        .unwrap()
        .clear_pending_recovery_confirm()
        .unwrap();
    samples.insert("restore_recovery_pending".into(), pending);

    params["dryRun"] = json!(true);
    let preview = rt.block_on(observe(&mut route, &params, None));
    assert_eq!(preview["reply"]["result"]["dryRun"], true);
    assert!(route.approvals.is_empty());
    assert!(fs::read_dir(&preview_root).unwrap().next().is_none());
    samples.insert("dry-run".into(), preview);

    params.as_object_mut().unwrap().remove("dryRun");
    let restored = rt.block_on(observe(&mut route, &params, None));
    assert_eq!(restored["reply"]["result"]["restored"], json!(PATHS));
    assert_eq!(route.approvals.len(), 1);
    assert_eq!(route.approvals.pop().unwrap(), format!(
        "restore \"store\" of Credential Vault, \"trust\" of Credential Vault from backup {generation} of computer {} into \"{}\"; no existing file is replaced", &source_device[..8], preview_root.display()
    ));
    assert_eq!(
        fs::read(preview_root.join("claustrum_store/data.bin")).unwrap(),
        vec![0x11; 96_000]
    );
    assert_eq!(
        fs::read(preview_root.join("claustrum_trust/data.bin")).unwrap(),
        vec![0x22; 96_000]
    );
    samples.insert("success".into(), restored);

    params["targetRoot"] = json!(unsafe_root);
    samples.insert(
        "restore_target_unsafe".into(),
        rt.block_on(observe(&mut route, &params, Some("restore_target_unsafe"))),
    );
    assert!(fs::read_dir(&unsafe_root).unwrap().next().is_none());

    rt.block_on(async {
        let target = make_target(&targets, "job", 0o700);
        let corr = route
            .request(
                "restore.start",
                json!({
                    "device":source_device, "generation":generation, "targetRoot":target,
                    "paths":PATHS, "requestKey":"another-computer"
                }),
            )
            .await;
        let started = route.next(corr, FrameType::Response).await;
        let id = &started["result"]["jobId"];
        let watched = super::finished_job(&mut route, id, "done").await;
        let corr = route.request("restore.status", json!({"jobId":id})).await;
        let polled = route.next(corr, FrameType::Response).await;
        assert_eq!(polled["result"], watched);
        assert!(watched.get("causes").is_none());
        assert_eq!(
            watched["result"]["warnings"],
            json!([{
                "code":"restore_from_another_machine", "author":source_device,
                "causes":[{"code":"restore_from_another_machine","group":"other"}]
            }])
        );
    });
    drop(route);
    drop(source);
    fs::remove_dir_all(&home).unwrap();
    fs::remove_dir_all(&fresh_home).unwrap();
    temp.close().unwrap();

    let mut fixture = json!({"contract":CONTRACT, "samples":samples});
    normalize(&mut fixture, targets.to_str().unwrap(), &source_device);
    for sample in ["dry-run", "success"] {
        assert_eq!(
            fixture["samples"][sample]["reply"]["result"]["warnings"][0]
                .as_object_mut()
                .unwrap()
                .remove("causes"),
            Some(json!([{"code":"restore_from_another_machine","group":"other"}])),
            "{sample}"
        );
    }
    let frozen = fs::read_to_string(super::sample_dir(CONTRACT).join("restore-run.json")).unwrap();
    let legacy: Value = serde_json::from_str(&frozen).unwrap();
    for code in ["restore_recovery_pending", "restore_target_unsafe"] {
        crate::management::app_causes::undo_refusal_cause(
            &mut fixture["samples"][code]["reply"],
            &legacy["samples"][code]["reply"],
            code,
            Some(if code == "restore_recovery_pending" {
                crate::management::started::Stage::Before
            } else {
                crate::management::started::Stage::Uncertain
            }),
        );
    }
    let bytes = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
    if let Some(output) = std::env::var_os(OUTPUT) {
        assert!(
            !Path::new(&output).exists(),
            "sample output must be a new file"
        );
        fs::write(output, bytes).unwrap();
    } else {
        assert_eq!(bytes, frozen);
    }
}

fn make_target(parent: &Path, name: &str, mode: u32) -> PathBuf {
    let path = parent.join(name);
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

async fn observe(route: &mut Route, params: &Value, refusal: Option<&str>) -> Value {
    let request = json!({"method":RESTORE_RUN_OP, "params":params});
    let corr = route.request(RESTORE_RUN_OP, params.clone()).await;
    let (frame, ty) = if refusal.is_some() {
        ("error", FrameType::Error)
    } else {
        ("response", FrameType::Response)
    };
    let reply = route.next(corr, ty).await;
    if let Some(code) = refusal {
        assert_eq!(reply["code"], code);
    }
    json!({"frame":frame, "request":request, "reply":reply})
}

fn normalize(value: &mut Value, home: &str, source_device: &str) {
    match value {
        Value::Object(fields) => {
            for value in fields.values_mut() {
                normalize(value, home, source_device);
            }
        }
        Value::Array(values) => {
            for value in values {
                normalize(value, home, source_device);
            }
        }
        Value::String(value) if value == source_device => *value = "<source-device>".into(),
        Value::String(value) if value.starts_with(home) => {
            let name = match &value[home.len()..] {
                "/p" => "private-target",
                "/u" => "unsafe-target",
                other => panic!("unexpected path in restore reply: {other}"),
            };
            *value = format!("{SAMPLE_ROOT}/{name}");
        }
        _ => {}
    }
}
