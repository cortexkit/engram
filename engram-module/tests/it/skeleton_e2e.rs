#![forbid(unsafe_code)]

//! Module skeleton exit gate: prove the management surface end-to-end
//! over the REAL subc wire, against an IN-PROCESS subc daemon.
//!
//! Topology (consumer → subc → ck-engram → back):
//!   - stand up an in-process subc daemon (loopback TCP + HMAC auth,
//!     the real `serve_listener` + `Router` + `ControlHandler`);
//!   - spawn the REAL `ck-engram` binary as a subc client; it
//!     HELLO-registers a ManagementSurface and connects back;
//!   - authenticate a consumer, `catalog.list`, `route.open` the
//!     surface, then drive the three ops on the route channel;
//!   - assert `backup.status` answers the honest not-enrolled shape,
//!     `backup.run` refuses with the typed `not_enrolled` error, and
//!     an unknown method gets `unknown_method` — the design's
//!     stop-loudly discipline observed on the wire, not just in unit
//!     tests.

use crate::support;

use std::time::Duration;

use serde_json::Value;
use subc_protocol::{Flags, FrameType, Priority};
use subc_transport::write_frame;
use tokio::time::{sleep, timeout};

use support::*;

// ---- tests --------------------------------------------------------------------

/// The full wire path: HELLO registration → catalog → route.open →
/// backup.status answers the honest not-enrolled shape.
#[tokio::test]
async fn skeleton_round_trips_backup_status_over_the_wire() {
    let _kdf_slot = crate::support::kdf();
    let (_daemon, _module, mut consumer, route_channel) = open_engram_route().await;

    let frame = route_request(
        &mut consumer,
        route_channel,
        3,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["enrolled"], serde_json::json!(false));
    assert_eq!(
        body["result"]["stage"]["backup"],
        serde_json::json!("not_enrolled")
    );
    assert_eq!(
        body["result"]["stage"]["resume"],
        serde_json::json!("nothing_to_publish")
    );
}

/// Stop-loudly on the wire: mutates refuse with typed errors while
/// enrollment does not exist; unknown methods are named.
#[tokio::test]
async fn skeleton_mutates_refuse_and_unknown_method_names_itself() {
    let _kdf_slot = crate::support::kdf();
    let (_daemon, _module, mut consumer, route_channel) = open_engram_route().await;

    for (corr, method) in [
        (10u64, "backup.run"),
        (11, "backup.publish"),
        (12, "restore.run"),
    ] {
        let frame = route_request(
            &mut consumer,
            route_channel,
            corr,
            serde_json::json!({ "method": method, "params": {} }),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Error, "{method} must refuse");
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["code"], serde_json::json!("not_enrolled"), "{method}");
    }

    let frame = route_request(
        &mut consumer,
        route_channel,
        13,
        serde_json::json!({ "method": "bogus.op", "params": {} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("unknown_method"));

    // engram.enroll without managed storage (this daemon resolves no
    // storage descriptor): typed no_storage refusal — the keystore has
    // no home, so the ceremony must not run.
    let frame = route_request(
        &mut consumer,
        route_channel,
        14,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("no_storage"));
}

/// The enroll → backup.run → generation-advance loop over the real
/// wire: the module receives managed storage via HELLO_ACK, enrolls
/// (real ceremony: BMK, device key, recovery code), captures a real
/// source tree through the full local pipeline, and status reflects
/// every step from persisted state — including across a second
/// backup.run (device_seq advances).
#[tokio::test]
async fn enroll_and_backup_over_the_wire() {
    let _kdf_slot = crate::support::kdf();
    let (daemon, _module, mut consumer, route_channel) = open_engram_route_with_storage().await;

    // Pre-enroll: status says not enrolled, store ready.
    let frame = route_request(
        &mut consumer,
        route_channel,
        20,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["enrolled"], serde_json::json!(false));
    assert_eq!(body["result"]["storeReady"], serde_json::json!(true));

    // Enroll: a recovery code comes back and remains resumable until typed confirmation.
    let frame = route_request(
        &mut consumer,
        route_channel,
        21,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    let code = body["result"]["recoveryCode"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 34, "26+2 symbols in 7 dash-joined groups");
    let account = body["result"]["account"].as_str().unwrap().to_string();

    // An uncertain-response retry returns the identical code, not fresh material.
    let frame = route_request(
        &mut consumer,
        route_channel,
        22,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let retry: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(retry["result"]["recoveryCode"], serde_json::json!(code));

    let frame = route_request(
        &mut consumer,
        route_channel,
        220,
        serde_json::json!({ "method": "engram.recovery_confirm", "params": {"recoveryCode": code} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    // Confirmation completes enrollment and prevents subsequent enrollment attempts.
    let frame = route_request(
        &mut consumer,
        route_channel,
        221,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("already_enrolled"));

    // A real source tree + descriptor.
    let src = daemon.temp_dir.join("src");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    std::fs::write(src.join("tree/a.toml"), b"alpha = 1\n").unwrap();
    std::fs::write(src.join("tree/b.bin"), vec![7u8; 100_000]).unwrap();
    let descriptor_path = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"configs","entries":[
            {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();

    // backup.run: the full local pipeline.
    let frame = route_request(
        &mut consumer,
        route_channel,
        23,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "backup.run should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["generation"], serde_json::json!(1));
    assert_eq!(body["result"]["entries"], serde_json::json!(1));
    assert_eq!(body["result"]["published"], serde_json::json!(false));
    // Both files are small, so they share one filetree pack.
    assert_eq!(
        body["result"]["totalChunks"],
        serde_json::json!(1),
        "{body}"
    );
    assert_eq!(
        body["result"]["pinnedObjects"],
        serde_json::json!(0),
        "first run: nothing to pin"
    );

    // Run again: device_seq advances (the §6 per-device chain), and
    // the dedup map warmed by run 1 turns every unchanged chunk into a
    // pin — nothing re-uploads for identical content (§5.3).
    let frame = route_request(
        &mut consumer,
        route_channel,
        24,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["generation"], serde_json::json!(2));
    assert_eq!(
        body["result"]["pinnedObjects"], body["result"]["totalChunks"],
        "unchanged content must dedup fully on the second run: {body}"
    );
    assert_eq!(
        body["result"]["uploadObjects"],
        serde_json::json!(1),
        "only the manifest uploads"
    );

    // Status now: enrolled, same account.
    let frame = route_request(
        &mut consumer,
        route_channel,
        25,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["enrolled"], serde_json::json!(true));
    assert_eq!(body["result"]["account"], serde_json::json!(account));
    assert_eq!(
        body["result"]["stage"]["backup"],
        serde_json::json!("enrolled_local_only")
    );
    assert_eq!(
        body["result"]["stage"]["resume"],
        serde_json::json!("backup.publish")
    );
    assert_eq!(
        body["result"]["lastGeneration"]["generation"],
        serde_json::json!(2)
    );
    assert_eq!(body["result"]["staleness"], serde_json::json!("fresh"));

    // restore.run generation 1 into a fresh root: the ORIGINAL bytes
    // come back although the source tree has since changed — the
    // full backup→restore loop over the wire. First a DRY RUN: the
    // plan reports adds, nothing lands on disk.
    std::fs::write(src.join("tree/a.toml"), b"alpha = MUTATED\n").unwrap();
    let restore_root = daemon.temp_dir.join("restored");
    let frame = route_request(
        &mut consumer,
        route_channel,
        30,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": restore_root.to_string_lossy(),
            "dryRun": true,
        }}),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["dryRun"], serde_json::json!(true));
    assert_eq!(
        body["result"]["plan"][0]["action"],
        serde_json::json!("add")
    );
    assert!(!restore_root.exists(), "dry run must write nothing");

    let frame = route_request(
        &mut consumer,
        route_channel,
        26,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": restore_root.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "restore.run should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["generation"], serde_json::json!(1));
    assert_eq!(
        body["result"]["restored"],
        serde_json::json!(["configs/tree"])
    );
    let restored = std::fs::read(restore_root.join("configs_tree/a.toml")).unwrap();
    assert_eq!(
        restored, b"alpha = 1\n",
        "generation-1 bytes, not the mutated file"
    );
    let big = std::fs::read(restore_root.join("configs_tree/b.bin")).unwrap();
    assert_eq!(big, vec![7u8; 100_000]);

    // Unknown generation refuses typed.
    let frame = route_request(
        &mut consumer,
        route_channel,
        27,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 99,
            "targetRoot": restore_root.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("not_found"));

    // Restore generation 2 — its manifest references generation 1's
    // objects via dedup (cross-publication staging lookup).
    let restore_root2 = daemon.temp_dir.join("restored2");
    let frame = route_request(
        &mut consumer,
        route_channel,
        28,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 2,
            "targetRoot": restore_root2.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "restore of a dedup'd generation should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored = std::fs::read(restore_root2.join("configs_tree/b.bin")).unwrap();
    assert_eq!(restored, vec![7u8; 100_000]);

    // OVERWRITE GATE: drift a restored file, then restore again WITHOUT
    // overwrite — typed refusal naming the conflict, file untouched.
    std::fs::write(restore_root2.join("configs_tree/a.toml"), b"drifted\n").unwrap();
    let frame = route_request(
        &mut consumer,
        route_channel,
        31,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 2,
            "targetRoot": restore_root2.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("would_overwrite"));
    assert_eq!(
        std::fs::read(restore_root2.join("configs_tree/a.toml")).unwrap(),
        b"drifted\n",
        "refused restore must not touch the target"
    );

    // With overwrite:true it proceeds, and the drifted state is kept
    // in the pre-restore backup (keepBackup defaults on).
    let frame = route_request(
        &mut consumer,
        route_channel,
        32,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 2,
            "targetRoot": restore_root2.to_string_lossy(),
            "overwrite": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    let backup = body["result"]["preRestoreBackup"].as_str().unwrap();
    assert_eq!(
        std::fs::read(restore_root2.join("configs_tree/a.toml")).unwrap(),
        b"alpha = 1\n",
        "generation-2 bytes restored (captured before the mutation)"
    );
    assert_eq!(
        std::fs::read(std::path::Path::new(backup).join("configs_tree/a.toml")).unwrap(),
        b"drifted\n",
        "pre-restore state retained in the backup dir"
    );
}

/// A paths-filtered restore only reads and materializes the selected
/// manifest entry. Removing the other entry's staged chunks makes an
/// accidental over-fetch fail, while the selected entry still restores.
#[tokio::test]
async fn selective_restore_filters_entries_and_fails_closed() {
    let _kdf_slot = crate::support::kdf();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    let frame = route_request(
        &mut consumer,
        route,
        70,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    let src = daemon.temp_dir.join("selective-src");
    std::fs::create_dir_all(src.join("selected")).unwrap();
    std::fs::create_dir_all(src.join("unselected")).unwrap();
    std::fs::write(src.join("selected/selected.wal"), b"selected wal\n").unwrap();
    let mut unselected = Vec::with_capacity(100_000);
    let mut x: u64 = 0x9E3779B97F4A7C15;
    while unselected.len() < 100_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        unselected.extend_from_slice(&x.to_le_bytes());
    }
    std::fs::write(src.join("unselected/unselected.wal"), &unselected).unwrap();
    let descriptor_path = daemon.temp_dir.join("selective-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"broca","entries":[
            {"entry_id":"wal/selected.wal","class":"portable","mechanism":"filetree","path":"selected"},
            {"entry_id":"wal/unselected.wal","class":"portable","mechanism":"filetree","path":"unselected"}
        ]}"#,
    )
    .unwrap();

    let frame = route_request(
        &mut consumer,
        route,
        71,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );

    // Remove the large unselected payload from local staging. A selective
    // restore must not ask StagingSource for it.
    let staging_root = daemon.temp_dir.join("data/cortexkit/engram/staging");
    let publication_dir = std::fs::read_dir(&staging_root)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let removed = std::fs::read_dir(&publication_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().len() == 32)
                && std::fs::metadata(path).unwrap().len() > 20_000
        })
        .map(|path| std::fs::remove_file(path).unwrap())
        .count();
    assert!(
        removed > 0,
        "the unselected random WAL should have staged chunks"
    );

    let selected_root = daemon.temp_dir.join("selected-restore");
    let frame = route_request(
        &mut consumer,
        route,
        72,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": selected_root.to_string_lossy(),
            "paths": ["wal/selected.wal"],
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        body["result"]["paths"],
        serde_json::json!(["wal/selected.wal"])
    );
    assert_eq!(
        body["result"]["restored"],
        serde_json::json!(["wal/selected.wal"])
    );
    assert_eq!(
        std::fs::read(selected_root.join("wal_selected.wal/selected.wal")).unwrap(),
        b"selected wal\n"
    );
    assert_eq!(std::fs::read_dir(&selected_root).unwrap().count(), 1);

    let dry_root = daemon.temp_dir.join("selective-dry-run");
    let frame = route_request(
        &mut consumer,
        route,
        73,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": dry_root.to_string_lossy(),
            "paths": ["wal/selected.wal"],
            "dryRun": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["dryRun"], serde_json::json!(true));
    assert_eq!(
        body["result"]["paths"],
        serde_json::json!(["wal/selected.wal"])
    );
    assert!(body["result"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .all(|change| change["entry"] == "wal/selected.wal"));
    assert!(!dry_root.exists(), "dry run must not mutate the target");

    let unmatched_root = daemon.temp_dir.join("unmatched-restore");
    std::fs::create_dir_all(&unmatched_root).unwrap();
    std::fs::write(unmatched_root.join("sentinel"), b"keep").unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        74,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": unmatched_root.to_string_lossy(),
            "paths": ["wal/missing.wal"],
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("restore_paths_unmatched"));
    assert!(body["message"]
        .as_str()
        .unwrap()
        .contains("wal/missing.wal"));
    assert_eq!(
        std::fs::read(unmatched_root.join("sentinel")).unwrap(),
        b"keep"
    );

    let empty_root = daemon.temp_dir.join("empty-restore");
    std::fs::create_dir_all(&empty_root).unwrap();
    std::fs::write(empty_root.join("sentinel"), b"keep").unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        75,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": empty_root.to_string_lossy(),
            "paths": [],
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("restore_paths_unmatched"));
    assert!(body["message"].as_str().unwrap().contains("[]"));
    assert_eq!(std::fs::read(empty_root.join("sentinel")).unwrap(), b"keep");
}

/// LIVE cloud publication: the full backup.run with a real deployed
/// Worker — enroll, publish genesis, capture + publish to the cloud,
/// verify the account state advanced. `#[ignore]` because it needs a
/// deployed engram-worker + the dev JWT fixture; run explicitly:
///   ENGRAM_WORKER_URL=https://... ENGRAM_JWT_SEED=path \
///   cargo test -p engram-module --test it skeleton_e2e:: -- --ignored
#[tokio::test]
#[ignore]
async fn live_cloud_backup_publishes() {
    let Ok(worker_url) = std::env::var("ENGRAM_WORKER_URL") else {
        panic!("set ENGRAM_WORKER_URL");
    };
    let seed_path = std::env::var("ENGRAM_JWT_SEED").expect("set ENGRAM_JWT_SEED");

    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    // Enroll (local ceremony).
    let frame = route_request(
        &mut consumer,
        route,
        40,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    let account_hex = body["result"]["account"].as_str().unwrap().to_string();
    let recovery_code = body["result"]["recoveryCode"].as_str().unwrap().to_string();

    // Mint a JWT for this account with the dev fixture key.
    let seed: [u8; 32] = std::fs::read(&seed_path).unwrap().try_into().unwrap();
    let jwt = mint_fixture_jwt(&seed, &account_hex);

    let src = daemon.temp_dir.join("src");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    std::fs::write(src.join("tree/live.txt"), b"live cloud bytes\n").unwrap();
    let descriptor_path = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"configs","entries":[
            {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();

    let frame = route_request(
        &mut consumer,
        route,
        41,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "live cloud backup should publish: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        body["result"]["published"],
        serde_json::json!(true),
        "{body}"
    );
    assert_eq!(
        body["result"]["cloud"]["ok"],
        serde_json::json!("head_cas"),
        "{body}"
    );

    // THE POINT OF THE PRODUCT: delete every locally staged object
    // (simulating a fresh machine that only holds the keystore +
    // store), then restore FROM THE CLOUD.
    let staging_root = daemon.temp_dir.join("data/cortexkit/engram/staging");
    std::fs::remove_dir_all(&staging_root).expect("staged objects existed");
    assert!(!staging_root.exists());

    let restore_root = daemon.temp_dir.join("restored-from-cloud");
    let frame = route_request(
        &mut consumer,
        route,
        42,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": restore_root.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "cloud restore should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored = std::fs::read(restore_root.join("configs_tree/live.txt")).unwrap();
    assert_eq!(
        restored, b"live cloud bytes\n",
        "cloud round trip is byte-identical"
    );

    // ---- STAGED-DIR RETENTION ----------------------------------------
    // A second cloud publication sweeps the FIRST generation's staging
    // (published + older), keeps its own, and restore of generation 1
    // still works via cloud GETs.
    std::fs::write(src.join("tree/live.txt"), b"second generation\n").unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        45,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["published"], serde_json::json!(true));
    let staging_root2 = daemon.temp_dir.join("data/cortexkit/engram/staging");
    let remaining: Vec<_> = std::fs::read_dir(&staging_root2)
        .map(|rd| rd.flatten().count())
        .into_iter()
        .collect();
    assert_eq!(
        remaining,
        vec![1],
        "only the newest published staging dir survives"
    );

    let g1_root = daemon.temp_dir.join("g1-after-retention");
    let frame = route_request(
        &mut consumer,
        route,
        46,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": g1_root.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "generation 1 must restore from cloud after its staging was swept: {}",
        String::from_utf8_lossy(&frame.body)
    );
    assert_eq!(
        std::fs::read(g1_root.join("configs_tree/live.txt")).unwrap(),
        b"live cloud bytes\n"
    );

    // ---- TOTAL-LOSS DRILL --------------------------------------------
    // A SECOND daemon with a fresh, empty data home = a brand-new
    // machine holding nothing but {account id + recovery code + JWT}.
    drop(consumer);
    let (daemon2, _module2, mut consumer2, route2) = open_engram_route_with_storage().await;

    let frame = route_request(
        &mut consumer2,
        route2,
        50,
        serde_json::json!({ "method": "engram.recover", "params": {
            "accountId": account_hex,
            "recoveryCode": recovery_code,
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "total-loss recovery should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["recoveredEpochs"], serde_json::json!([0]));

    // The recovered machine's status: enrolled, same account.
    let frame = route_request(
        &mut consumer2,
        route2,
        51,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["enrolled"], serde_json::json!(true));
    assert_eq!(body["result"]["account"], serde_json::json!(account_hex));

    // DATA RECOVERY: no local generations ledger exists on this
    // machine — omitting 'generation' restores the CLOUD HEAD (the
    // lost device's last published state), signature verified against
    // the recovered roster snapshot.
    let recovered_data = daemon2.temp_dir.join("recovered-data");
    let frame = route_request(
        &mut consumer2,
        route2,
        52,
        serde_json::json!({ "method": "restore.run", "params": {
            "targetRoot": recovered_data.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "cloud-head restore on the recovered machine should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored = std::fs::read(recovered_data.join("configs_tree/live.txt")).unwrap();
    assert_eq!(
        restored, b"second generation\n",
        "the lost machine's LATEST data (the cloud head) is back from nothing but the code"
    );

    // Point-in-time by seq still refuses honestly (no local ledger).
    let frame = route_request(
        &mut consumer2,
        route2,
        53,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": daemon2.temp_dir.join("x").to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("not_found"), "{body}");
}

fn mint_fixture_jwt(seed: &[u8; 32], sub: &str) -> String {
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(seed);
    let b64 = |data: &[u8]| -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut buf = [0u8; 3];
            buf[..chunk.len()].copy_from_slice(chunk);
            let n = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
            for i in 0..(chunk.len() * 8).div_ceil(6) {
                out.push(T[((n >> (18 - 6 * i)) & 0x3F) as usize] as char);
            }
        }
        out
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let header = r#"{"alg":"EdDSA","kid":"engram-test-1"}"#;
    let payload = format!(
        "{{\"iss\":\"https://account.cortexkit.io\",\"aud\":\"cortexkit-fed\",\"sub\":\"{sub}\",\"exp\":{}}}",
        now + 3600
    );
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", b64(&sig.to_bytes()))
}

/// backup.verify: full-coverage restorability check over the wire —
/// green on an intact generation, then a corrupted staged object is
/// NAMED in the failure report (digest/AEAD class), never silently
/// passed.
#[tokio::test]
async fn verify_catches_corruption() {
    let _kdf_slot = crate::support::kdf();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    // Enroll + one generation.
    let frame = route_request(
        &mut consumer,
        route,
        60,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let src = daemon.temp_dir.join("src");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    // Incompressible content (xorshift stream) so the sealed chunk
    // stays large enough to find and corrupt mid-ciphertext — a
    // periodic pattern would compress to nearly nothing.
    let mut data = Vec::with_capacity(50_000);
    let mut x: u64 = 0x9E3779B97F4A7C15;
    while data.len() < 50_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        data.extend_from_slice(&x.to_le_bytes());
    }
    std::fs::write(src.join("tree/data.bin"), &data).unwrap();
    let descriptor_path = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"configs","entries":[
            {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        61,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    // Full verify: green.
    let frame = route_request(
        &mut consumer,
        route,
        62,
        serde_json::json!({ "method": "backup.verify", "params": { "generation": 1 } }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "verify: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["ok"], serde_json::json!(true));
    assert!(body["result"]["chunksChecked"].as_u64().unwrap() >= 1);
    assert!(body["result"]["scope"]
        .as_str()
        .unwrap()
        .starts_with("FULL"));

    // Corrupt one staged chunk on disk (flip a ciphertext byte —
    // stock storage would serve it happily; the AEAD must not).
    let staging_root = daemon.temp_dir.join("data/cortexkit/engram/staging");
    let pub_dir = std::fs::read_dir(&staging_root)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let chunk = std::fs::read_dir(&pub_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            n.len() == 32 && std::fs::metadata(p).unwrap().len() > 20_000
        })
        .expect("a staged chunk object");
    let mut bytes = std::fs::read(&chunk).unwrap();
    let at = bytes.len() - 10;
    bytes[at] ^= 1;
    std::fs::write(&chunk, &bytes).unwrap();

    let frame = route_request(
        &mut consumer,
        route,
        63,
        serde_json::json!({ "method": "backup.verify", "params": { "generation": 1 } }),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        body["result"]["ok"],
        serde_json::json!(false),
        "corruption must fail verify"
    );
    let failures = body["result"]["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["path"], serde_json::json!("data.bin"));
}

/// Fleet discovery capture: modules drop engram-catalog.json at their
/// data-dir roots; backup.run with NO params discovers, captures the
/// enrolled ones, reports the rest honestly, and restore brings a
/// discovered module's tree back byte-identical.
#[tokio::test]
async fn fleet_discovery_backup() {
    let _kdf_slot = crate::support::kdf();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    // Enroll.
    let frame = route_request(
        &mut consumer,
        route,
        50,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    // Two sibling "modules" in the daemon data home: one enrolled with
    // a descriptor + real files, one bare.
    let data_home = daemon.temp_dir.join("data/cortexkit");
    let alpha = data_home.join("alphamod");
    std::fs::create_dir_all(alpha.join("docs")).unwrap();
    std::fs::write(alpha.join("docs/readme.md"), b"alpha docs\n").unwrap();
    std::fs::create_dir_all(alpha.join("scratch")).unwrap();
    std::fs::write(
        alpha.join("engram-catalog.json"),
        r#"{"schema_version":1,"module_id":"alphamod","entries":[
            {"entry_id":"alphamod/docs","class":"portable","mechanism":"filetree","path":"docs"},
            {"entry_id":"alphamod/cache","class":"rebuild","mechanism":"filetree","path":"cache"},
            {"entry_id":"alphamod/scratch","class":"excluded","mechanism":"filetree","path":"scratch","reason":"temporary diagnostics"}
        ]}"#,
    )
    .unwrap();
    std::fs::create_dir_all(data_home.join("baremod")).unwrap();

    // Fleet backup: no params.
    let frame = route_request(
        &mut consumer,
        route,
        51,
        serde_json::json!({ "method": "backup.run", "params": {"captureOnly": true} }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "fleet backup should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        body["result"]["entries"],
        serde_json::json!(1),
        "alpha's docs entry"
    );
    let fleet = body["result"]["fleet"].as_array().unwrap();
    let statuses: Vec<(String, String)> = fleet
        .iter()
        .map(|s| {
            (
                s["module"].as_str().unwrap().to_string(),
                s["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(statuses.contains(&("alphamod".into(), "captured".into())));
    assert!(statuses.contains(&("baremod".into(), "not_enrolled".into())));

    let frame = route_request(
        &mut consumer,
        route,
        53,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let status: Value = serde_json::from_slice(&frame.body).unwrap();
    let excluded = status["result"]["excludedEntries"].as_array().unwrap();
    assert!(excluded.contains(&serde_json::json!({
        "entryId": "alphamod/scratch", "class": "Excluded", "reason": "temporary diagnostics",
        "pathPresent": true
    })));

    std::fs::remove_dir(alpha.join("scratch")).unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        54,
        serde_json::json!({ "method": "backup.run", "params": {"captureOnly": true} }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let second: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(second["result"]["entries"], 1, "{second}");
    let frame = route_request(
        &mut consumer,
        route,
        55,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let status: Value = serde_json::from_slice(&frame.body).unwrap();
    assert!(status["result"]["excludedEntries"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!({
            "entryId": "alphamod/scratch", "class": "Excluded", "reason": "temporary diagnostics",
            "pathPresent": false
        })));
    assert_eq!(
        status["result"]["lastGeneration"]["skippedEntries"], 2,
        "{status}"
    );
    assert_eq!(
        status["result"]["lastGeneration"]["skips"][0]["entryId"],
        "alphamod/scratch"
    );
    assert_eq!(
        status["result"]["lastGeneration"]["skips"][0]["cause"],
        "excluded_path_absent"
    );
    assert_eq!(
        status["result"]["lastGeneration"]["skips"][1]["entryId"],
        "repo"
    );
    assert_eq!(
        status["result"]["lastGeneration"]["skips"][1]["cause"],
        "entorhinal_unavailable"
    );

    // Restore alpha's entry into a fresh root.
    let restore_root = daemon.temp_dir.join("fleet-restored");
    let frame = route_request(
        &mut consumer,
        route,
        52,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "entry": "alphamod/docs",
            "targetRoot": restore_root.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "restore: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored = std::fs::read(restore_root.join("alphamod_docs/readme.md")).unwrap();
    assert_eq!(restored, b"alpha docs\n");
}

/// Health probes must answer while a wire-driven publication is parked at
/// the cloud. A handshake establishes the parked request before probing;
/// the mock is released only after the probes answer. Deadlines stop hangs,
/// not measure a machine's speed.
#[tokio::test]
async fn health_probe_answers_while_a_wire_publish_is_in_flight() {
    let _kdf_slot = crate::support::kdf();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    // Enroll + stage one local generation so backup.publish has work.
    let frame = route_request(
        &mut consumer,
        route,
        60,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    let src = daemon.temp_dir.join("probe-src");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    std::fs::write(src.join("tree/data.bin"), vec![7u8; 256 * 1024]).unwrap();
    let descriptor_path = daemon.temp_dir.join("probe-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"probe","entries":[
            {"entry_id":"probe/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        61,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    // Hold the publish's first HTTP call until the test releases it.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let cloud_url = format!("http://{}", listener.local_addr().unwrap());
    let (parked_tx, parked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let mock = std::thread::spawn(move || {
        let mut held = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(200);
        listener.set_nonblocking(true).unwrap();
        while std::time::Instant::now() < deadline {
            if !matches!(
                release_rx.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            ) {
                break;
            }
            if let Ok((stream, _)) = listener.accept() {
                if held.is_empty() {
                    let _ = parked_tx.send(());
                }
                held.push(stream); // never answered; reqwest waits
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });

    // Wiring sanity: the idle probe answers successfully too.
    let mut probe_stream = connect_consumer(&daemon.connection_file_path).await;
    let frame = control_rpc(
        &mut probe_stream,
        99,
        serde_json::json!({ "op": "supervisor.health_probe", "module_id": MODULE_ID }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "idle probe must answer: {}",
        String::from_utf8_lossy(&frame.body)
    );

    // Fire backup.publish WITHOUT waiting for its response.
    let (route_channel, route_epoch) = route;
    let publish = subc_protocol::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        62,
        serde_json::to_vec(&serde_json::json!({ "method": "backup.publish", "params": {
            "workerUrl": cloud_url,
            "accountJwt": "probe-jwt",
        }}))
        .unwrap(),
    )
    .unwrap();
    write_frame(&mut consumer, &publish).await.unwrap();
    tokio::task::spawn_blocking(move || parked_rx.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("publication never reached the parked cloud");

    // Hammer supervisor health probes through the daemon while the
    // publish sits in flight, including across scheduler ticks.
    let mut saw_in_flight_metric = false;
    for i in 0u64..35 {
        sleep(Duration::from_millis(2000)).await;
        let frame = control_rpc(
            &mut probe_stream,
            100 + i,
            serde_json::json!({ "op": "supervisor.health_probe", "module_id": MODULE_ID }),
        )
        .await;
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "probe {i} errored while a publish was in flight: {}",
            String::from_utf8_lossy(&frame.body)
        );
        // The wedged-op metric must surface the stuck publish (name +
        // age) so `ck health` shows a wedge instead of a waiting client
        // discovering it.
        let body = String::from_utf8_lossy(&frame.body);
        if body.contains("oldestOpMethod") && body.contains("backup.publish") {
            saw_in_flight_metric = true;
        }
        // The wedged publish never reached its reserve call (the mock parks
        // the first HTTP request), so no reservation exists and the publish
        // field must say idle in as many words — an absent field and an idle
        // publisher answer "is a restart safe" as different statements.
        assert!(
            body.contains("publishing=idle"),
            "probe {i} must state the publisher is idle: {body}"
        );
    }
    assert!(
        saw_in_flight_metric,
        "no probe reported the in-flight backup.publish via oldestOpMethod"
    );
    release_tx
        .send(())
        .expect("mock must remain parked until probes answer");

    // The publish eventually fails against the dead mock — that error
    // (not a hang, not a dropped frame) must still arrive on the wire.
    // The mock parks connections for ~20s and reqwest waits out its own
    // timeouts, so allow well past the probe window.
    eprintln!("[repro] probes done; awaiting publish terminal frame");
    let frame = timeout(Duration::from_secs(200), async {
        loop {
            let frame = read_frame_timeout_with(&mut consumer, Duration::from_secs(190)).await;
            if frame.header.corr == 62
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            {
                break frame;
            }
        }
    })
    .await
    .expect("publish must terminate on the wire, never hang");
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "mock cloud cannot succeed"
    );
    engram_worker_harness::join_test_thread(mock).unwrap();
}

async fn agent_service_route(
    daemon: &TestDaemon,
    module_id: Option<&str>,
) -> (tokio::net::TcpStream, (u16, u32)) {
    let mut stream = connect_consumer(&daemon.connection_file_path).await;
    let mut body = serde_json::json!({"op":"route.open","target":{"kind":"internal_service","module_id":"engram","service_id":"agent-sync"},
        "identity":subc_protocol::BindIdentity::new(&daemon.temp_dir,"agent-sync-e2e","direct")});
    if let Some(id) = module_id {
        let nonce = std::fs::read_to_string(daemon.temp_dir.join(format!("{id}.nonce"))).unwrap();
        body["consumer_identity"] =
            serde_json::json!({"kind":"module","module_id":id,"launch_nonce":nonce});
    }
    let frame = control_rpc(&mut stream, 900, body).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    (
        stream,
        (
            body["route_channel"].as_u64().unwrap() as u16,
            body["route_epoch"].as_u64().unwrap() as u32,
        ),
    )
}
async fn agent_rpc(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    method: &str,
    params: Value,
) -> Value {
    let frame = route_request_with(
        stream,
        route,
        901,
        serde_json::json!({"method":method,"params":params}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{method}: {}",
        String::from_utf8_lossy(&frame.body)
    );
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}
async fn agent_refusal(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    method: &str,
    params: Value,
    code: &str,
) -> subc_protocol::ErrorBody {
    let frame = route_request_with(
        stream,
        route,
        902,
        serde_json::json!({"method":method,"params":params}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "{method}: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body.code, code, "{method}: {body:?}");
    body
}
#[tokio::test]
async fn agent_sync_direct_and_unbound_callers_over_open_engram_route() {
    let _kdf_slot = crate::support::kdf();
    let (daemon, _module, mut management, route) = open_engram_route_with_storage().await;
    let enrolled = agent_rpc(
        &mut management,
        route,
        "engram.enroll",
        serde_json::json!({"localOnly":true}),
    )
    .await;
    agent_rpc(
        &mut management,
        route,
        "engram.recovery_confirm",
        serde_json::json!({"recoveryCode":enrolled["recoveryCode"]}),
    )
    .await;
    let (mut direct, service) = agent_service_route(&daemon, None).await;
    for method in ["identity_log.append", "claim.move", "claim.force"] {
        agent_refusal(&mut direct,service,method,serde_json::json!({"subject":"agent:wire","principal":"reserved:prefrontal-core","consumer_identity":{"module_id":"entorhinal"}}),"caller_forbidden").await;
    }
    let read = agent_rpc(
        &mut direct,
        service,
        "claim.read",
        serde_json::json!({"subject":"agent:wire","captureOnly":true}),
    )
    .await;
    assert_eq!(read["held_here"], false);
    // A management binding is not an agent-sync service binding, even on the same daemon.
    for method in ["identity_log.append", "claim.move"] {
        agent_refusal(
            &mut management,
            route,
            method,
            serde_json::json!({"subject":"agent:wire"}),
            "caller_forbidden",
        )
        .await;
    }
}

fn agent_spawn_reserved(
    daemon: &TestDaemon,
    handle: &subc_daemon::SupervisorHandle,
    id: &str,
) -> subc_daemon::SupervisedModule {
    use subc_daemon::{ModuleSpec, RestartPolicy, Supervisor};
    // Keep the nonce from the supervisor's descriptor, then let the real binary HELLO with it.
    let module_binary = cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram"));
    let script = format!(
        "n=$(cat <&3) && exec 3<&- && printf %s \"$n\" > '{}' && export SUBC_LAUNCH_NONCE=\"$n\" && unset SUBC_LAUNCH_NONCE_FD && exec '{}' \"$@\"",
        daemon.temp_dir.join(format!("{id}.nonce")).display(),
        module_binary.display()
    );
    Supervisor::new(
        daemon.registry.clone(),
        RestartPolicy::new(0, Duration::from_millis(50)),
    )
    .with_handle(handle.clone())
    .with_connection_file_path(&daemon.connection_file_path)
    .spawn(ModuleSpec {
        module_id: id.into(),
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script, "agent-client".into()],
        env: vec![
            ("SUBC_MODULE_ID".into(), id.into()),
            (
                "XDG_CONFIG_HOME".into(),
                daemon
                    .temp_dir
                    .join(format!("config-{id}"))
                    .display()
                    .to_string(),
            ),
        ],
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
    })
    .unwrap()
}
fn agent_bytes<const N: usize>(v: &Value, field: &str) -> [u8; N] {
    let values = v[field].as_array().unwrap();
    assert_eq!(values.len(), N);
    std::array::from_fn(|i| values[i].as_u64().unwrap() as u8)
}

static AGENT_SYNC_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn agent_sync_reserved_callers_caps_tampering_and_retries() {
    let _kdf_slot = crate::support::kdf();
    let _serial = AGENT_SYNC_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    agent_sync_daemon_scenario(false);
}

#[test]
fn agent_sync_control_head_resync_without_manual_sync() {
    let _kdf_slot = crate::support::kdf();
    let _serial = AGENT_SYNC_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    agent_sync_daemon_scenario(true);
}

fn agent_sync_daemon_scenario(require_mutation_resync: bool) {
    use engram_core::agent_sync::{limits, Envelope, Header};
    use engram_worker_harness::{
        hex, runtime_availability, RuntimeAvailability, V2Credential, WorkerHarness,
    };
    let wrangler = match runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "real-Worker runtime is required: {reason}; install it with `npm ci --prefix engram-worker --ignore-scripts`, or set `ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1` to explicitly allow this test to skip"
            );
            eprintln!("SKIP agent-sync daemon Worker E2E: {reason}");
            return;
        }
    };
    let mut worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xd4; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_string();
    let url = worker.base_url().to_string();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let handle=subc_daemon::SupervisorHandle::new();
        let daemon=start_daemon_with_storage_and_supervisor(handle.clone()).await;
        let mut modules=Vec::new();
        for id in ["engram","entorhinal","prefrontal-core","plexus"] {
            modules.push(agent_spawn_reserved(&daemon,&handle,id));
            wait_for_registration(&daemon.registry,id,Duration::from_secs(30)).await;
        }
        let mut management=connect_consumer(&daemon.connection_file_path).await;
        let route=route_open(&mut management,&daemon.temp_dir,1).await;
        let enrolled=agent_rpc(&mut management,route,"engram.enroll",serde_json::json!({"accountJwt":jwt,"quotaBytes":100_000_000})).await;
        agent_rpc(&mut management,route,"engram.recovery_confirm",serde_json::json!({"recoveryCode":enrolled["recoveryCode"]})).await;
        let src=daemon.temp_dir.join("source");std::fs::create_dir_all(src.join("tree")).unwrap();
        std::fs::write(src.join("tree/a"),b"a").unwrap();
        let descriptor=daemon.temp_dir.join("catalog.json");
        std::fs::write(&descriptor,serde_json::json!({"schema_version":1,"module_id":"fixture","entries":[{"entry_id":"fixture/tree","class":"portable","mechanism":"filetree","path":"tree","writer_interaction":"none"}]}).to_string()).unwrap();
        agent_rpc(&mut management,route,"backup.run",serde_json::json!({"descriptorPath":descriptor,"sourceRoot":src,"workerUrl":url,"accountJwt":jwt})).await;
        let keystore_path=daemon.temp_dir.join("data/cortexkit/engram/keystore.json");
        let ks:Value=serde_json::from_slice(&std::fs::read(&keystore_path).unwrap()).unwrap();
        let device=agent_bytes::<16>(&ks,"device_pseudonym");
        let signing=ed25519_dalek::SigningKey::from_bytes(&agent_bytes::<32>(&ks,"device_seed"));
        let (mut ento,er)=agent_service_route(&daemon,Some("entorhinal")).await;
        let (mut pfc,pr)=agent_service_route(&daemon,Some("prefrontal-core")).await;
        let (mut plexus,xr)=agent_service_route(&daemon,Some("plexus")).await;
        let (mut direct,dr)=agent_service_route(&daemon,None).await;
        let cloud=serde_json::json!({"workerUrl":url,"accountJwt":jwt});
        let append=|id:u8,head:u64,data:String| {let mut p=cloud.clone();p["expected_head"]=head.into();p["entry_id"]=hex(&[id;16]).into();p["entry"]=serde_json::json!({"kind":"snapshot","data":data});p};
        let claim=|subject:&str,id:u8,epoch:u64| {let mut p=cloud.clone();p["subject"]=subject.into();p["request_id"]=hex(&[id;16]).into();p["expected_epoch"]=epoch.into();p["to_device"]=hex(&device).into();p["cut"]="08".into();p["reason"]="bootstrap".into();p};
        agent_refusal(&mut pfc,pr,"identity_log.append",append(1,0,"01".into()),"caller_forbidden").await;
        agent_refusal(&mut ento,er,"claim.move",claim("agent:wire",1,0),"caller_forbidden").await;
        agent_refusal(&mut pfc,pr,"claim.force",claim("role:connector_home",1,0),"caller_forbidden").await;
        for method in ["identity_log.append","claim.move"] {agent_refusal(&mut direct,dr,method,claim("agent:wire",1,0),"caller_forbidden").await;}
        let mut read=cloud.clone();read["subject"]="agent:wire".into();
        assert_eq!(agent_rpc(&mut direct,dr,"claim.read",read.clone()).await["epoch"],0);
        assert_eq!(agent_rpc(&mut ento,er,"identity_log.append",append(1,0,"ab".repeat(limits::ENTRY_DATA_CAP))).await["position"],1);
        let too_large=agent_refusal(&mut ento,er,"identity_log.append",append(2,1,"ab".repeat(limits::ENTRY_DATA_CAP+1)),"too_large").await;
        assert_eq!(too_large.detail.unwrap(),serde_json::json!({"field":"entry.data","cap":limits::ENTRY_DATA_CAP}));
        let stale=agent_refusal(&mut ento,er,"identity_log.append",append(2,0,"01".into()),"head_moved").await;
        assert_eq!(stale.detail.unwrap()["head"],1);
        let mut role=claim("role:connector_home",3,0);
        role["cut"]="ab".repeat(limits::CUT_CAP).into();role["reason"]="r".repeat(limits::REASON_CAP).into();
        assert_eq!(agent_rpc(&mut plexus,xr,"claim.force",role.clone()).await["epoch"],1);
        let mut moved=claim("role:connector_home",4,1);moved.as_object_mut().unwrap().remove("reason");
        assert_eq!(agent_rpc(&mut plexus,xr,"claim.move",moved.clone()).await["epoch"],2);
        agent_refusal(&mut pfc,pr,"claim.move",moved,"caller_forbidden").await;
        let mut over=claim("agent:wire",5,0);over["cut"]="ab".repeat(limits::CUT_CAP+1).into();
        assert_eq!(agent_refusal(&mut pfc,pr,"claim.force",over,"too_large").await.detail.unwrap()["field"],"cut");
        let mut over=claim("agent:wire",5,0);over["reason"]="r".repeat(limits::REASON_CAP+1).into();
        assert_eq!(agent_refusal(&mut pfc,pr,"claim.force",over,"too_large").await.detail.unwrap()["field"],"reason");
        assert_eq!(agent_rpc(&mut pfc,pr,"claim.force",claim("agent:wire",5,0)).await["epoch"],1);
        assert_eq!(agent_rpc(&mut direct,dr,"claim.read",read.clone()).await["held_here"],true);
        assert_eq!(agent_rpc(&mut ento,er,"identity_log.append",append(2,1,"0102".into())).await["position"],2);

        // Corrupt persisted rows, not a mock response, and read through the daemon verifier.
        let log_read={let mut p=cloud.clone();p["after"]=0.into();p["limit"]=128.into();p};
        let original=tokio::task::block_in_place(|| worker.with_worker_stopped(|persist| {
            let (db,_)=engram_worker_harness::open_account_do(persist,account)?;
            db.query_row("SELECT wire FROM v2_identity_entries WHERE position=1",[],|r|r.get::<_,Vec<u8>>(0)).map_err(|e|e.to_string())
        })).unwrap();
        for change in [0,1,2] {
            use ed25519_dalek::Signer;
            let mut env=Envelope::decode_log(&original).unwrap();
            match change {
                0=>{env.ciphertext[0]^=1;env.signature=signing.sign(&env.signing_bytes()).to_bytes();},
                1=>env.signature[0]^=1,
                _=>{if let Header::Log{common,..}=&mut env.header{common.control_head=[0;32];}
                    env.signature=signing.sign(&env.signing_bytes()).to_bytes();}
            }
            let wire=env.encode();
            tokio::task::block_in_place(|| worker.with_worker_stopped(|persist|{let(db,_)=engram_worker_harness::open_account_do(persist,account)?;
                assert_eq!(db.execute("UPDATE v2_identity_entries SET wire=?1 WHERE position=1",rusqlite::params![wire]).map_err(|e|e.to_string())?,1);Ok(())})).unwrap();
            let error=agent_refusal(&mut ento,er,"identity_log.read",log_read.clone(),if change==0 {"decrypt_failed"} else {"verify_failed"}).await;
            assert_eq!(error.detail.unwrap()["position"],1);
        }
        tokio::task::block_in_place(|| worker.with_worker_stopped(|persist|{let(db,_)=engram_worker_harness::open_account_do(persist,account)?;
            db.execute("UPDATE v2_identity_entries SET wire=?1 WHERE position=1",rusqlite::params![original]).map_err(|e|e.to_string())?;Ok(())})).unwrap();
        let second=tokio::task::block_in_place(|| worker.with_worker_stopped(|persist| {
            let(db,_)=engram_worker_harness::open_account_do(persist,account)?;
            let second=db.query_row("SELECT wire FROM v2_identity_entries WHERE position=2",[],|r|r.get::<_,Vec<u8>>(0)).map_err(|e|e.to_string())?;
            db.execute("UPDATE v2_identity_entries SET wire=?1 WHERE position=2",rusqlite::params![original]).map_err(|e|e.to_string())?;
            Ok(second)
        })).unwrap();
        let mut relocated=log_read.clone();relocated["after"]=1.into();
        assert_eq!(agent_refusal(&mut ento,er,"identity_log.read",relocated,"verify_failed").await.detail.unwrap()["position"],2);
        tokio::task::block_in_place(|| worker.with_worker_stopped(|persist| {
            let(db,_)=engram_worker_harness::open_account_do(persist,account)?;
            db.execute("UPDATE v2_identity_entries SET wire=?1 WHERE position=2",rusqlite::params![second]).map_err(|e|e.to_string())?;
            Ok(())
        })).unwrap();
        let claim_original=tokio::task::block_in_place(|| worker.with_worker_stopped(|persist| {
            let(db,_)=engram_worker_harness::open_account_do(persist,account)?;
            let old=db.query_row("SELECT wire FROM v2_agent_claims WHERE epoch=1",[],|r|r.get::<_,Vec<u8>>(0)).map_err(|e|e.to_string())?;
            assert_eq!(db.execute("UPDATE v2_agent_claims SET epoch=2, wire=(SELECT wire FROM v2_agent_claims WHERE epoch=2) WHERE epoch=1",[]).map_err(|e|e.to_string())?,1);
            Ok(old)
        })).unwrap();
        assert_eq!(agent_refusal(&mut direct,dr,"claim.read",read.clone(),"verify_failed").await.detail.unwrap()["subject"],"agent:wire");
        tokio::task::block_in_place(|| worker.with_worker_stopped(|persist| {
            let(db,_)=engram_worker_harness::open_account_do(persist,account)?;
            let env=Envelope::decode_claim(&claim_original).map_err(|e|format!("{e:?}"))?;
            let Header::Claim{row_key,..}=env.header else {return Err("expected claim".into());};
            assert_eq!(db.execute("UPDATE v2_agent_claims SET epoch=1,wire=?1 WHERE row_key=?2",rusqlite::params![claim_original,row_key.to_vec()]).map_err(|e|e.to_string())?,1);
            Ok(())
        })).unwrap();
        // Change the roster remotely immediately before each mutation, with no intervening read or sync.
        let b=ed25519_dalek::SigningKey::from_bytes(&[0x67;32]);
        let bp=engram_core::cloud::sync::device_pseudonym(&b.verifying_key().to_bytes());
        let head=agent_bytes::<32>(&ks,"control_head");let seq=ks["control_seq"].as_u64().unwrap();
        let generation=ks["account_generation"].as_u64().unwrap().try_into().unwrap();
        tokio::task::block_in_place(|| client.mint_worker_token(account,&signing,head,generation)).unwrap();
        let record=engram_core::control::sign_record(head,seq+1,&signing,engram_core::control::RecordBody::RosterAdd {
            new_pubkey:b.verifying_key().to_bytes(),device_pseudonym:bp,ts:2 });
        let new_head=engram_core::control::record_hash(&record);
        let response=tokio::task::block_in_place(|| client.post_v2(account,"roster",&serde_json::json!({"operation":"control_head_cas","expected_head":head,"new_head":new_head,
            "seq":seq+1,"record":engram_core::control::record_to_bytes(&record),"devices":[device,bp]}),V2Credential::WorkerToken)).unwrap();
        assert_eq!(response.status,200,"{}",response.text());
        if !require_mutation_resync { agent_rpc(&mut ento,er,"identity_log.read",log_read.clone()).await; }
        assert_eq!(agent_rpc(&mut ento,er,"identity_log.append",append(7,2,"03".into())).await["position"],3);
        let c=ed25519_dalek::SigningKey::from_bytes(&[0x68;32]);
        let cp=engram_core::cloud::sync::device_pseudonym(&c.verifying_key().to_bytes());
        tokio::task::block_in_place(|| client.mint_worker_token(account,&b,new_head,generation)).unwrap();
        let record=engram_core::control::sign_record(new_head,seq+2,&b,engram_core::control::RecordBody::RosterAdd {
            new_pubkey:c.verifying_key().to_bytes(),device_pseudonym:cp,ts:3 });
        let newest=engram_core::control::record_hash(&record);
        let response=tokio::task::block_in_place(|| client.post_v2(account,"roster",&serde_json::json!({"operation":"control_head_cas","expected_head":new_head,"new_head":newest,
            "seq":seq+2,"record":engram_core::control::record_to_bytes(&record),"devices":[device,bp,cp]}),V2Credential::WorkerToken)).unwrap();
        assert_eq!(response.status,200,"{}",response.text());
        if !require_mutation_resync { agent_rpc(&mut pfc,pr,"claim.read",read.clone()).await; }
        let mut move_agent=claim("agent:wire",6,1);move_agent["to_device"]=hex(&bp).into();move_agent.as_object_mut().unwrap().remove("reason");
        assert_eq!(agent_rpc(&mut pfc,pr,"claim.move",move_agent).await["epoch"],2);
        let proxy=AgentReplyLossProxy::start(url.clone());
        let mut lost_append=append(8,3,"0405".into());lost_append["workerUrl"]=proxy.url.clone().into();
        agent_refusal(&mut ento,er,"identity_log.append",lost_append.clone(),"unavailable").await;
        let secret="agent:distinctive-lost-agent-93471";
        let mut lost_force=claim(secret,9,0);lost_force["workerUrl"]=proxy.url.clone().into();lost_force["reason"]=secret.into();lost_force["cut"]=hex(secret.as_bytes()).into();
        agent_refusal(&mut pfc,pr,"claim.force",lost_force.clone(),"unavailable").await;
        let mut lost_read=cloud.clone();lost_read["subject"]=secret.into();
        assert_eq!(agent_rpc(&mut pfc,pr,"claim.read",lost_read.clone()).await["held_here"],true);
        let mut lost_move=claim(secret,10,1);lost_move["workerUrl"]=proxy.url.clone().into();lost_move["to_device"]=hex(&bp).into();lost_move.as_object_mut().unwrap().remove("reason");
        agent_refusal(&mut pfc,pr,"claim.move",lost_move.clone(),"unavailable").await;
        assert_eq!(agent_rpc(&mut pfc,pr,"claim.read",lost_read.clone()).await["held_here"],false);
        assert_eq!(proxy.lost.load(std::sync::atomic::Ordering::SeqCst),3);
        for request in proxy.requests.lock().unwrap().iter() {
            assert!(!request.windows(secret.len()).any(|window|window==secret.as_bytes()),"typed subject leaked in HTTP request");
            assert!(!request.windows(b"distinctive-lost-agent-93471".len()).any(|window|window==b"distinctive-lost-agent-93471"),"agent id leaked in HTTP request");
        }
        tokio::task::block_in_place(|| worker.with_worker_stopped(|persist| {
            let(db,_)=engram_worker_harness::open_account_do(persist,account)?;
            let mut statement=db.prepare("SELECT wire FROM v2_agent_claims UNION ALL SELECT wire FROM v2_identity_entries UNION ALL SELECT digest FROM v2_agent_receipts").map_err(|e|e.to_string())?;
            let rows=statement.query_map([],|row|row.get::<_,Vec<u8>>(0)).map_err(|e|e.to_string())?;
            for row in rows {let row=row.map_err(|e|e.to_string())?;
                assert!(!row.windows(b"distinctive-lost-agent-93471".len()).any(|window|window==b"distinctive-lost-agent-93471"),"agent id leaked in stored bytes");
            }
            Ok(())
        })).unwrap();
        // Reconstruct receipts from the same public calls after the module process loses all memory.
        modules.remove(0).stop().await.unwrap();
        timeout(Duration::from_secs(30),async {
            while daemon.registry.get_module("engram").unwrap().is_some() {sleep(Duration::from_millis(20)).await;}
        }).await.unwrap();
        modules.push(agent_spawn_reserved(&daemon,&handle,"engram"));
        wait_for_registration(&daemon.registry,"engram",Duration::from_secs(30)).await;
        // A different roster member advances both facts after the restart and before receipt retries.
        tokio::task::block_in_place(|| {
            use engram_core::agent_sync::*;
            let bmks:Vec<(u32,[u8;32])>=serde_json::from_value(ks["bmks"].clone()).unwrap();
            let bmk=bmks[0].1;let stable=StableKeys::from_epoch_zero(Some(&bmk)).unwrap();
            let common=||CommonHeader{envelope_version:ENVELOPE_VERSION,account_id:account,signer:b.verifying_key().to_bytes(),control_head:newest,
                control_seq:seq+2,key_id:KeyId{epoch:0},nonce:fresh_nonce().unwrap()};
            let id=[11;16];let entry=Entry{kind:EntryKind::Change,data:vec![6]};
            let log=MutationRequest{request_id:id,digest:stable.request_digest(&DigestRequest::Append{id:&id,signer:&bp,expected_head:4,entry:&entry}).unwrap(),
                envelope:seal_log(Header::Log{common:common(),entry_id:id,position:5},&entry,&bmk,&b).unwrap()};
            let row_key=stable.row_key(&Subject::parse(secret).unwrap());let id=[12;16];let payload=ClaimPayload{reason:Some("advance".into()),cut:vec![9]};
            let force=MutationRequest{request_id:id,digest:stable.request_digest(&DigestRequest::Claim{id:&id,signer:&bp,expected_epoch:2,row_key:&row_key,holder:&bp,kind:ClaimKind::Force,payload:&payload}).unwrap(),
                envelope:seal_claim(Header::Claim{common:common(),row_key,kind:ClaimKind::Force,epoch:3,holder:bp},&payload,&bmk,&b).unwrap()};
            client.mint_worker_token(account,&b,newest,generation).unwrap();
            let http=reqwest::blocking::Client::builder().no_proxy().build().unwrap();
            for(path,wire)in[("identity-log/append",log.encode()),("claim/change",force.encode())] {
                let response=http.post(format!("{url}/a/{}/{path}",hex(&account))).bearer_auth(client.worker_token().unwrap()).body(wire).send().unwrap();
                assert_eq!(response.status().as_u16(),200,"{}",response.text().unwrap());
            }
        });
        let(mut ento,er)=agent_service_route(&daemon,Some("entorhinal")).await;
        let(mut pfc,pr)=agent_service_route(&daemon,Some("prefrontal-core")).await;
        let(mut plexus,xr)=agent_service_route(&daemon,Some("plexus")).await;
        assert_eq!(agent_rpc(&mut ento,er,"identity_log.append",append(1,0,"ab".repeat(limits::ENTRY_DATA_CAP))).await["position"],1);
        assert_eq!(agent_rpc(&mut pfc,pr,"claim.force",claim("agent:wire",5,0)).await["epoch"],1);
        let mut retry_move=claim("role:connector_home",4,1);retry_move.as_object_mut().unwrap().remove("reason");
        assert_eq!(agent_rpc(&mut plexus,xr,"claim.move",retry_move).await["epoch"],2);
        let mut current=cloud.clone();current["after"]=0.into();current["limit"]=128.into();
        let page=agent_rpc(&mut ento,er,"identity_log.read",current).await;
        assert_eq!(page["head"],5);assert_eq!(page["entries"].as_array().unwrap().len(),5);
        assert_eq!(agent_rpc(&mut ento,er,"identity_log.append",lost_append).await["position"],4);
        assert_eq!(agent_rpc(&mut pfc,pr,"claim.force",lost_force).await["epoch"],1);
        assert_eq!(agent_rpc(&mut pfc,pr,"claim.move",lost_move).await["epoch"],2);
        let lost_view=agent_rpc(&mut pfc,pr,"claim.read",lost_read).await;
        assert_eq!(lost_view["epoch"],3);assert_eq!(lost_view["held_here"],false);
        drop(proxy);
        assert_eq!(page["entries"][0]["entry"],"ab".repeat(limits::ENTRY_DATA_CAP));
        assert_eq!(page["entries"][0]["kind"],"snapshot");
        let view=agent_rpc(&mut pfc,pr,"claim.read",read).await;
        assert_eq!(view["epoch"],2);assert_eq!(view["held_here"],false);assert_eq!(view["holder"],hex(&bp));
        assert!(view["reason"].is_null(),"a move clears the force reason");
        drop(modules);
    });
}

/// Forward mutations to the real Worker but replace three committed replies with a transport failure.
struct AgentReplyLossProxy {
    url: String,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    requests: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    lost: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}
impl AgentReplyLossProxy {
    fn start(upstream: String) -> Self {
        use std::io::{Read, Write};
        use std::sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc, Mutex,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let lost = Arc::new(AtomicUsize::new(0));
        let (s, r, l) = (stop.clone(), requests.clone(), lost.clone());
        let thread = std::thread::spawn(move || {
            let http = reqwest::blocking::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap();
            for incoming in listener.incoming() {
                if s.load(Ordering::SeqCst) {
                    break;
                }
                let mut stream = incoming.unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    stream.read_exact(&mut b).unwrap();
                    head.push(b[0]);
                    assert!(head.len() < 65536);
                }
                let text = String::from_utf8(head.clone()).unwrap();
                let mut lines = text.split("\r\n");
                let request = lines.next().unwrap().split_whitespace().collect::<Vec<_>>();
                let mut headers = reqwest::header::HeaderMap::new();
                let mut length = 0;
                for line in lines.filter(|line| !line.is_empty()) {
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse::<usize>().unwrap();
                    } else if !name.eq_ignore_ascii_case("host")
                        && !name.eq_ignore_ascii_case("connection")
                    {
                        headers.insert(
                            reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                            value.trim().parse().unwrap(),
                        );
                    }
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                head.extend_from_slice(&body);
                r.lock().unwrap().push(head);
                let response = http
                    .request(
                        reqwest::Method::from_bytes(request[0].as_bytes()).unwrap(),
                        format!("{upstream}{}", request[1]),
                    )
                    .headers(headers)
                    .body(body)
                    .send()
                    .unwrap();
                let mut status = response.status().as_u16();
                let mut payload = response.bytes().unwrap().to_vec();
                if request[0] == "POST"
                    && (request[1].ends_with("/identity-log/append")
                        || request[1].ends_with("/claim/change"))
                    && l.load(Ordering::SeqCst) < 3
                {
                    assert_eq!(status, 200, "only committed responses may be lost");
                    l.fetch_add(1, Ordering::SeqCst);
                    status = 503;
                    payload = b"{\"error\":\"unavailable\"}".to_vec();
                }
                write!(stream,"HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",payload.len()).unwrap();
                stream.write_all(&payload).unwrap();
            }
        });
        Self {
            url,
            stop,
            thread: Some(thread),
            requests,
            lost,
        }
    }
}
impl Drop for AgentReplyLossProxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.url.trim_start_matches("http://"));
        if let Some(thread) = self.thread.take() {
            engram_worker_harness::join_test_thread(thread).unwrap();
        }
    }
}
