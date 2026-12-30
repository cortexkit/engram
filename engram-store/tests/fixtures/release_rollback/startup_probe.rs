#[tokio::test]
async fn previous_release_starts_on_renamed_store() {
    let env = Sandbox::new();
    let descriptor = store::descriptor(&env.homes.data).unwrap();
    drop(EngramStore::open(&descriptor).unwrap());
    let conn = Connection::open(env.db()).unwrap();
    conn.execute_batch(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../probe_migration.sql"
    )))
    .unwrap();
    conn.execute(
        "UPDATE cortexkit_schema_version SET version=93 WHERE namespace='engram' AND version=92",
        [],
    )
    .unwrap();
    drop(conn);
    let findings = env.check(Mode::Full);
    assert!(has(&findings, "store.newer_than_program"));
    assert!(!has(&findings, "store.corrupt"));
    let finding = findings
        .iter()
        .find(|f| f.id().as_str() == "store.newer_than_program")
        .unwrap();
    eprintln!("Previous release health: {finding:?}");
    for _ in 0..2 {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            crate::test_support::production_startup_result(&descriptor),
        )
        .await
        .expect("older runtime hung during startup")
        .expect("older runtime aborted at startup");
    }
}
