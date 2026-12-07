ALTER TABLE generations ADD COLUMN trigger TEXT CHECK(trigger IN ('scheduled', 'manual'));

CREATE TABLE backup_usage_samples (
    account_id BLOB NOT NULL CHECK(length(account_id) = 16),
    utc_day INTEGER NOT NULL CHECK(utc_day >= 0),
    read_at_ms INTEGER NOT NULL CHECK(read_at_ms >= 0),
    used_bytes INTEGER NOT NULL CHECK(used_bytes >= 0),
    PRIMARY KEY (account_id, utc_day)
) STRICT, WITHOUT ROWID;

CREATE TABLE request_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id BLOB NOT NULL CHECK(length(account_id) = 16),
    operation TEXT NOT NULL,
    request_key TEXT NOT NULL,
    params_hash BLOB NOT NULL CHECK(length(params_hash) = 32),
    answer BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    UNIQUE (account_id, operation, request_key)
) STRICT;
CREATE INDEX request_keys_by_age ON request_keys(account_id, created_at_ms DESC, id DESC);

CREATE TABLE backup_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id BLOB NOT NULL CHECK(length(account_id) = 16),
    job_id BLOB NOT NULL CHECK(length(job_id) = 16),
    kind TEXT NOT NULL CHECK(kind IN ('restore', 'export')),
    started_at_ms INTEGER NOT NULL CHECK(started_at_ms >= 0),
    status BLOB NOT NULL,
    UNIQUE (account_id, job_id)
) STRICT;
CREATE INDEX backup_jobs_by_age ON backup_jobs(account_id, started_at_ms DESC, id DESC);

CREATE TABLE backup_run_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id BLOB NOT NULL CHECK(length(account_id) = 16),
    started_at_ms INTEGER NOT NULL CHECK(started_at_ms >= 0),
    ended_at_ms INTEGER NOT NULL CHECK(ended_at_ms >= started_at_ms),
    trigger TEXT NOT NULL CHECK(trigger IN ('scheduled', 'manual', 'retry', 'skipped')),
    outcome TEXT NOT NULL CHECK(outcome IN ('published', 'staged', 'skipped', 'failed')),
    generation INTEGER CHECK(generation > 0),
    bytes_uploaded INTEGER NOT NULL CHECK(bytes_uploaded >= 0),
    objects_uploaded INTEGER NOT NULL CHECK(objects_uploaded >= 0),
    code TEXT,
    reason TEXT
) STRICT;
CREATE INDEX backup_run_history_by_start ON backup_run_history(account_id, started_at_ms DESC, id DESC);

CREATE TABLE backup_pause (
    account_id BLOB NOT NULL CHECK(length(account_id) = 16) PRIMARY KEY,
    started_at_ms INTEGER NOT NULL CHECK(started_at_ms >= 0),
    until_at_ms INTEGER CHECK(until_at_ms > started_at_ms)
) STRICT, WITHOUT ROWID;

CREATE TABLE recovery_code_record (
    account_id BLOB NOT NULL CHECK(length(account_id) = 16) PRIMARY KEY,
    set_at_ms INTEGER NOT NULL CHECK(set_at_ms >= 0)
) STRICT, WITHOUT ROWID;
