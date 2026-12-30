use rusqlite::Connection;

/// Seed the queue shape written before staged admission was enabled. Only an
/// unverified job can be used; its stream progress must be produced by import.
pub(crate) fn seed_in_place_job(db: &Connection, cut: [u8; 16]) {
    let tx = db.unchecked_transaction().unwrap();
    let columns = "cut_id,author,manifest_sha256,sealed_key,phase,job_state";
    assert_eq!(
        tx.execute(
            &format!("INSERT INTO session_hub_takeover_jobs({columns})
                  SELECT {columns} FROM session_staged_takeover_jobs
                  WHERE cut_id=?1 AND manifest_verified=0 AND phase='importing' AND failure_code IS NULL"),
            [cut],
        )
        .unwrap(),
        1
    );
    let columns = "cut_id,archive_id,protection,ticket_fingerprint,agent_id,participants_json";
    tx.execute(
        &format!(
            "INSERT INTO session_archive_restore_links({columns})
                  SELECT {columns} FROM session_staged_archive_restore_links WHERE cut_id=?1"
        ),
        [cut],
    )
    .unwrap();
    for table in [
        "session_staged_archive_restore_links",
        "session_staged_takeover_jobs",
    ] {
        tx.execute(&format!("DELETE FROM {table} WHERE cut_id=?1"), [cut])
            .unwrap();
    }
    tx.execute(
        "INSERT INTO session_in_place_takeovers(cut_id) VALUES(?1)",
        [cut],
    )
    .unwrap();
    tx.commit().unwrap();
}
