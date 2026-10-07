-- Legacy archive-only fold intents and the flat archive cache cannot
-- reproduce or recover an incremental publication, so both are dropped.
-- Session WAL records are untouched and fold again on the next pass.
-- fold_recovery_journal holds the writer's publication and settlement journal.
CREATE TABLE writer_fold_state_v46 (
    session_ref BLOB PRIMARY KEY,
    barrier_count INTEGER NOT NULL DEFAULT 0,
    tail_bytes INTEGER NOT NULL DEFAULT 0,
    last_fold_unix_ms INTEGER NOT NULL DEFAULT 0,
    fold_recovery_journal BLOB NOT NULL DEFAULT X'',
    pending_fold BLOB
) STRICT;
INSERT INTO writer_fold_state_v46
    (session_ref,barrier_count,tail_bytes,last_fold_unix_ms)
    SELECT session_ref,barrier_count,tail_bytes,last_fold_unix_ms
    FROM writer_fold_state;
DROP TABLE writer_fold_state;
ALTER TABLE writer_fold_state_v46 RENAME TO writer_fold_state;
CREATE TABLE writer_fold_watermarks (
    session_ref BLOB PRIMARY KEY,
    covered_through INTEGER NOT NULL CHECK(covered_through >= 0),
    retention_floor INTEGER NOT NULL CHECK(retention_floor > 0),
    completed_token_seq INTEGER NOT NULL CHECK(completed_token_seq >= 0),
    completed_header_hash BLOB NOT NULL CHECK(length(completed_header_hash) = 32)
) STRICT;
CREATE TABLE completed_tail_uploads (
    session_ref BLOB NOT NULL,
    object_id BLOB NOT NULL,
    binding BLOB NOT NULL,
    PRIMARY KEY(session_ref,object_id)
) STRICT;
