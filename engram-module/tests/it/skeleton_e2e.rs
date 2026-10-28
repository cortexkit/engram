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
    if crate::support::run_as_ckdev_test() {
        return;
    }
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
    if crate::support::run_as_ckdev_test() {
        return;
    }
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
    if crate::support::run_as_ckdev_test() {
        return;
    }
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
        serde_json::json!(2),
        "unchanged payload dedups to pins, but with no published base to reuse from the single shared index piece seals fresh: piece plus manifest"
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
    if crate::support::run_as_ckdev_test() {
        return;
    }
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
            {"entry_id":"broca/wal/selected.wal","class":"portable","mechanism":"filetree","path":"selected"},
            {"entry_id":"broca/wal/unselected.wal","class":"portable","mechanism":"filetree","path":"unselected"}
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
            "paths": ["broca/wal/selected.wal"],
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
        serde_json::json!(["broca/wal/selected.wal"])
    );
    assert_eq!(
        body["result"]["restored"],
        serde_json::json!(["broca/wal/selected.wal"])
    );
    assert_eq!(
        std::fs::read(selected_root.join("broca_wal_selected.wal/selected.wal")).unwrap(),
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
            "paths": ["broca/wal/selected.wal"],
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
        serde_json::json!(["broca/wal/selected.wal"])
    );
    assert!(body["result"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .all(|change| change["entry"] == "broca/wal/selected.wal"));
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
    if crate::support::run_as_ckdev_test() {
        return;
    }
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
    if crate::support::run_as_ckdev_test() {
        return;
    }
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
    if crate::support::run_as_ckdev_test() {
        return;
    }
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

/// One module's descriptor going bad must not stop the fleet's backups. Two
/// modules are captured; then one module's descriptor becomes malformed and
/// both modules' files change. The next capture publishes the valid module's
/// new data and carries the broken module's last good entry forward without
/// reading its files again, so restoring the newest generation brings back
/// the broken module's last good bytes. While the descriptor stays rejected,
/// health reads degraded and names the module and the parse error.
#[tokio::test]
async fn a_rejected_descriptor_carries_its_module_forward_and_the_fleet_keeps_capturing() {
    rejected_descriptor_carries_module_forward(
        r#"{"schema_version":1,"module_id":"flakymod"}"#,
        "missing field `entries`",
    )
    .await;
}

#[tokio::test]
async fn a_mismatched_entry_owner_rejects_only_its_module_and_carries_previous_entries() {
    rejected_descriptor_carries_module_forward(
        r#"{"schema_version":1,"module_id":"flakymod","entries":[
            {"entry_id":"goodmod/notes","class":"portable","mechanism":"filetree","path":"notes"}
        ]}"#,
        "InvalidEntryOwner",
    )
    .await;
}

async fn rejected_descriptor_carries_module_forward(bad_descriptor: &str, expected_error: &str) {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    let frame = route_request(
        &mut consumer,
        route,
        80,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    let data_home = daemon.temp_dir.join("data/cortexkit");
    let good = data_home.join("goodmod");
    std::fs::create_dir_all(good.join("docs")).unwrap();
    std::fs::write(good.join("docs/readme.md"), b"good v1\n").unwrap();
    std::fs::write(
        good.join("engram-catalog.json"),
        r#"{"schema_version":1,"module_id":"goodmod","entries":[
            {"entry_id":"goodmod/docs","class":"portable","mechanism":"filetree","path":"docs"}
        ]}"#,
    )
    .unwrap();
    // The flaky module's last good data: a small text file and an
    // incompressible binary, so a byte-for-byte restore means something.
    let flaky = data_home.join("flakymod");
    std::fs::create_dir_all(flaky.join("notes")).unwrap();
    std::fs::create_dir_all(flaky.join("secrets")).unwrap();
    let mut last_good_binary = Vec::with_capacity(80_000);
    let mut x: u64 = 0x2545F4914F6CDD1D;
    while last_good_binary.len() < 80_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        last_good_binary.extend_from_slice(&x.to_le_bytes());
    }
    std::fs::write(flaky.join("notes/a.txt"), b"flaky last good\n").unwrap();
    std::fs::write(flaky.join("notes/b.bin"), &last_good_binary).unwrap();
    // The excluded entry declares no mechanism: nothing is ever captured for
    // it, so the descriptor need not invent one.
    std::fs::write(
        flaky.join("engram-catalog.json"),
        r#"{"schema_version":1,"module_id":"flakymod","entries":[
            {"entry_id":"flakymod/notes","class":"portable","mechanism":"filetree","path":"notes"},
            {"entry_id":"flakymod/secrets","class":"excluded","path":"secrets","reason":"credentials stay on this device"}
        ]}"#,
    )
    .unwrap();

    let frame = route_request(
        &mut consumer,
        route,
        81,
        serde_json::json!({ "method": "backup.run", "params": {"captureOnly": true} }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "first fleet capture: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let first: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(first["result"]["generation"], serde_json::json!(1));
    assert_eq!(first["result"]["entries"], serde_json::json!(2), "{first}");

    // Both modules change on disk, and the flaky module's descriptor becomes
    // invalid. Its new bytes must not reach the next generation: a
    // rejected descriptor says nothing trustworthy about what to read.
    std::fs::write(good.join("docs/readme.md"), b"good v2\n").unwrap();
    std::fs::write(flaky.join("notes/a.txt"), b"written after the break\n").unwrap();
    std::fs::write(flaky.join("notes/b.bin"), b"also after the break\n").unwrap();
    std::fs::write(flaky.join("engram-catalog.json"), bad_descriptor).unwrap();

    let frame = route_request(
        &mut consumer,
        route,
        82,
        serde_json::json!({ "method": "backup.run", "params": {"captureOnly": true} }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "a rejected descriptor must not stop the fleet capture: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let second: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(second["result"]["generation"], serde_json::json!(2));

    // Restoring the NEWEST generation brings back the valid module's new data
    // and the flaky module's last good bytes, not what is on disk now.
    let restore_root = daemon.temp_dir.join("carried-restore");
    let frame = route_request(
        &mut consumer,
        route,
        85,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 2,
            "targetRoot": restore_root.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "restore of the generation that carried a module: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        restored["result"]["restored"],
        serde_json::json!(["flakymod/notes", "goodmod/docs"]),
        "restore of the newest generation must include the carried module: {restored}"
    );
    assert_eq!(
        std::fs::read(restore_root.join("goodmod_docs/readme.md")).unwrap(),
        b"good v2\n"
    );
    assert_eq!(
        std::fs::read(restore_root.join("flakymod_notes/a.txt")).unwrap(),
        b"flaky last good\n"
    );
    assert_eq!(
        std::fs::read(restore_root.join("flakymod_notes/b.bin")).unwrap(),
        last_good_binary
    );
    assert_eq!(
        second["result"]["entries"],
        serde_json::json!(2),
        "the valid module's entry plus the carried one: {second}"
    );
    // Only the valid module's changed file was sealed for payload: one new
    // pack plus the manifest. The carried entry's one pack is reused by
    // reference. Both modules seal one fresh index piece each with no
    // published base to reuse from: two pieces plus one pack plus the
    // manifest. Had the flaky module been read again, its changed files
    // would have sealed a second new pack.
    assert_eq!(
        second["result"]["uploadObjects"],
        serde_json::json!(4),
        "{second}"
    );
    assert_eq!(
        second["result"]["pinnedObjects"],
        serde_json::json!(1),
        "{second}"
    );
    let flaky_status = second["result"]["fleet"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == "flakymod")
        .unwrap_or_else(|| panic!("flakymod has a fleet row: {second}"))
        .clone();
    assert_eq!(flaky_status["status"], serde_json::json!("invalid"));
    assert!(
        flaky_status["error"]
            .as_str()
            .unwrap()
            .contains(expected_error),
        "{flaky_status}"
    );
    assert_eq!(
        flaky_status["carriedEntries"],
        serde_json::json!(["flakymod/notes"])
    );
    assert_eq!(flaky_status["carriedFromGeneration"], serde_json::json!(1));

    // backup.status reports flakymod's descriptor as rejected in generation 2,
    // and the skip record says generation 2 carried flakymod/notes forward
    // unchanged from generation 1.
    let frame = route_request(
        &mut consumer,
        route,
        83,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    let status: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(status["result"]["invalidDescriptors"], serde_json::json!(1));
    let rejection = &status["result"]["descriptorRejection"];
    assert_eq!(rejection["state"], serde_json::json!("active"), "{status}");
    assert_eq!(rejection["lastRejectedGeneration"], serde_json::json!(2));
    assert_eq!(
        rejection["modules"][0]["module"],
        serde_json::json!("flakymod")
    );
    assert!(status["result"]["lastGeneration"]["skips"]
        .as_array()
        .unwrap()
        .iter()
        .any(|skip| skip["entryId"] == "flakymod"
            && skip["cause"] == "descriptor_rejected"
            && skip["reason"]
                .as_str()
                .unwrap()
                .contains("carried 1 entries unchanged from generation 1: flakymod/notes")));

    // The summary names the module; metrics preserve the full parse error.
    let mut probe = connect_consumer(&daemon.connection_file_path).await;
    let frame = control_rpc(
        &mut probe,
        84,
        serde_json::json!({ "op": "supervisor.health_probe", "module_id": MODULE_ID }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let health = String::from_utf8_lossy(&frame.body).into_owned();
    assert!(
        health.to_lowercase().contains("degraded"),
        "a module that is not being captured degrades health: {health}"
    );
    let health: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        health["metrics"]["descriptorRejections"][0]["module"],
        "flakymod"
    );
    assert!(
        health["metrics"]["descriptorRejections"][0]["reason"]
            .as_str()
            .unwrap()
            .contains(expected_error),
        "{health}"
    );
}

/// Health probes must answer while a wire-driven publication is parked at
/// the cloud. A handshake establishes the parked request before probing;
/// the mock is released only after the probes answer. Deadlines stop hangs,
/// not measure a machine's speed.
#[tokio::test]
async fn health_probe_answers_while_a_wire_publish_is_in_flight() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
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
        // metrics must explicitly report idle rather than omit publish state.
        let health: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            health["metrics"]["publishing"]["state"], "idle",
            "probe {i}: {body}"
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
async fn agent_sync_direct_and_unbound_callers_get_expected_refusals() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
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
    agent_refusal(
        &mut direct,
        service,
        "identity_log.append",
        serde_json::json!({"expected_head":0}),
        "caller_forbidden",
    )
    .await;
    for method in ["claim.read", "claim.move", "claim.force"] {
        agent_refusal(
            &mut direct,
            service,
            method,
            serde_json::json!({"subject":"agent:wire"}),
            "invalid_request",
        )
        .await;
    }
    // A management binding is not an agent-sync service binding, even on the same daemon.
    agent_refusal(
        &mut management,
        route,
        "identity_log.append",
        serde_json::json!({"expected_head":0}),
        "caller_forbidden",
    )
    .await;
}
