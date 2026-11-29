use super::{json, rpc};
use std::path::{Path, PathBuf};

pub(super) fn catalog_fixture(home: &Path) -> (PathBuf, PathBuf) {
    let source = home.join("approve-src");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/notes.txt"), b"approval fixture\n").unwrap();
    let descriptor = home.join("approve-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
    )
    .unwrap();
    (descriptor, source)
}

pub(super) async fn assert_export(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    home: &Path,
) {
    let (descriptor, source) = catalog_fixture(home);
    let captured = rpc(
        consumer,
        route,
        26,
        "backup.run",
        json!({"descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true}),
    )
    .await;
    let generation = captured["result"]["generation"]
        .as_u64()
        .expect("captured generation");
    let dir = home.join("joined-export");
    let exported = rpc(
        consumer,
        route,
        27,
        "engram.export_generation",
        json!({"generationSeq": generation, "dir": dir}),
    )
    .await;
    assert_eq!(exported["result"]["missing"], json!([]), "{exported}");
    assert!(dir.is_dir());
}
