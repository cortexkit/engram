-- The original tables stay in place physically. Old programs must get a
-- missing-table error, not read or write the original copy of a moved session.
ALTER TABLE session_wal_records RENAME TO session_original_wal_records;
ALTER TABLE session_record_index RENAME TO session_original_record_index;
ALTER TABLE session_stream_offsets RENAME TO session_original_stream_offsets;
ALTER TABLE session_stream_floors RENAME TO session_original_stream_floors;

-- A lost compare-and-swap reply can be recovered after restart, but not
-- applied to a different history. Intents from older binaries are original.
ALTER TABLE session_cas_intents_v3 ADD COLUMN generation_id INTEGER CHECK(generation_id>0);

-- Accept needs the greatest completed-tail sequence, without walking a long
-- chain of uploads that have not been folded yet.
CREATE INDEX completed_tail_uploads_coverage ON completed_tail_uploads(
    session_ref, json_extract(CAST(binding AS TEXT),'$.claim.last_seq') DESC
);

CREATE TABLE session_history_generations (
    generation_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(generation_id>0),
    session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
    UNIQUE(generation_id,session_ref)
) STRICT;

-- No pointer means the original (generation 0). Only new copies can be pointed to.
CREATE TABLE session_live_generations (
    session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
    generation_id INTEGER NOT NULL,
    FOREIGN KEY(generation_id,session_ref) REFERENCES session_history_generations(generation_id,session_ref)
) STRICT;

CREATE TABLE session_cut_generations (
    cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
    session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
    generation_id INTEGER CHECK(generation_id>0),
    hub_latch_cut_id BLOB CHECK(length(hub_latch_cut_id)=16),
    handoff_checked INTEGER NOT NULL DEFAULT 0 CHECK(handoff_checked IN (0,1)),
    -- NULL generation means original. Saving fold retention also records when
    -- there was no retention floor, so reads cannot use a later fold's floor.
    cloud_read_mode TEXT NOT NULL DEFAULT 'live_floor' CHECK(cloud_read_mode IN ('live_floor','saved_floor','index')),
    saved_fold_floor INTEGER CHECK(saved_fold_floor IS NULL OR (saved_fold_floor>=0 AND cloud_read_mode='saved_floor')),
    PRIMARY KEY(cut_id,session_ref),
    FOREIGN KEY(generation_id,session_ref) REFERENCES session_history_generations(generation_id,session_ref)
) STRICT;
CREATE INDEX session_cut_generation_holders ON session_cut_generations(session_ref,generation_id,cut_id);

CREATE TABLE session_generation_wal_records (
    generation_id INTEGER NOT NULL,
    session_ref BLOB NOT NULL,
    seq INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    stage_owner INTEGER CHECK(stage_owner>=-1),
    PRIMARY KEY(generation_id,seq),
    FOREIGN KEY(generation_id,session_ref) REFERENCES session_history_generations(generation_id,session_ref)
) STRICT;
CREATE INDEX session_generation_wal_stage ON session_generation_wal_records(generation_id,stage_owner,seq) WHERE stage_owner IS NOT NULL;
CREATE TABLE session_generation_record_index (
    generation_id INTEGER NOT NULL,
    session_ref BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK(seq>0),
    stream TEXT NOT NULL CHECK(length(CAST(stream AS BLOB)) BETWEEN 1 AND 64),
    start_offset INTEGER NOT NULL CHECK(start_offset>=0),
    end_offset INTEGER NOT NULL CHECK(end_offset>=start_offset),
    sha_chaining BLOB NOT NULL CHECK(length(sha_chaining)=32),
    sha_tail BLOB NOT NULL CHECK(length(sha_tail)=end_offset%64),
    stage_owner INTEGER CHECK(stage_owner>=0),
    PRIMARY KEY(generation_id,seq),
    FOREIGN KEY(generation_id,session_ref) REFERENCES session_history_generations(generation_id,session_ref)
) STRICT;
CREATE INDEX session_generation_record_index_stream ON session_generation_record_index(generation_id,stream,end_offset,seq);
CREATE INDEX session_generation_index_stage ON session_generation_record_index(generation_id,stage_owner,seq) WHERE stage_owner IS NOT NULL;
CREATE TABLE session_generation_stream_offsets (
    generation_id INTEGER NOT NULL,
    session_ref BLOB NOT NULL,
    stream TEXT NOT NULL CHECK(length(CAST(stream AS BLOB)) BETWEEN 1 AND 64),
    end_offset INTEGER NOT NULL CHECK(end_offset>=0),
    PRIMARY KEY(generation_id,stream),
    FOREIGN KEY(generation_id,session_ref) REFERENCES session_history_generations(generation_id,session_ref)
) STRICT;
CREATE TABLE session_generation_stream_floors (
    generation_id INTEGER NOT NULL,
    session_ref BLOB NOT NULL,
    stream TEXT NOT NULL,
    floor INTEGER NOT NULL CHECK(floor>=0),
    sha_chaining BLOB NOT NULL CHECK(length(sha_chaining)=32),
    sha_tail BLOB NOT NULL CHECK(length(sha_tail)=floor%64),
    PRIMARY KEY(generation_id,stream),
    FOREIGN KEY(generation_id,session_ref) REFERENCES session_history_generations(generation_id,session_ref)
) STRICT;

CREATE TABLE session_cut_stream_baselines (
    cut_id BLOB NOT NULL,
    session_ref BLOB NOT NULL,
    stream TEXT NOT NULL,
    live_floor INTEGER NOT NULL CHECK(live_floor>=0),
    floor_sha_chaining BLOB NOT NULL CHECK(length(floor_sha_chaining)=32),
    floor_sha_tail BLOB NOT NULL CHECK(length(floor_sha_tail)=live_floor%64),
    stored_end INTEGER CHECK(stored_end>=0),
    arrived_end INTEGER NOT NULL CHECK(arrived_end>=live_floor),
    arrived_sha_chaining BLOB CHECK(length(arrived_sha_chaining)=32),
    arrived_sha_tail BLOB CHECK(length(arrived_sha_tail)=arrived_end%64),
    highest_local_seq INTEGER NOT NULL CHECK(highest_local_seq>=0),
    payload_present_from INTEGER NOT NULL CHECK(payload_present_from BETWEEN live_floor AND arrived_end),
    payload_present_count INTEGER NOT NULL CHECK(payload_present_count>=0),
    payload_present_bytes INTEGER NOT NULL CHECK(payload_present_bytes>=0),
    retirement_proof TEXT CHECK(retirement_proof IN ('superseded_transfer','aborted_empty_import')),
    retirement_cut_id BLOB CHECK(length(retirement_cut_id)=16),
    history_revision INTEGER NOT NULL CHECK(history_revision>=0),
    floor_present INTEGER NOT NULL CHECK(floor_present IN (0,1)),
    lowest_new_seq INTEGER CHECK(lowest_new_seq>0),
    clear_floor INTEGER CHECK(clear_floor>live_floor),
    clear_chaining BLOB CHECK(length(clear_chaining)=32),
    clear_tail BLOB CHECK(length(clear_tail)=clear_floor%64),
    clear_lost INTEGER NOT NULL DEFAULT 0 CHECK(clear_lost IN (0,1)),
    CHECK((clear_floor IS NULL)=(clear_chaining IS NULL) AND (clear_floor IS NULL)=(clear_tail IS NULL)),
    CHECK((arrived_sha_chaining IS NULL)=(arrived_sha_tail IS NULL)),
    CHECK((retirement_proof IS NULL)=(retirement_cut_id IS NULL)),
    PRIMARY KEY(cut_id,session_ref,stream),
    FOREIGN KEY(cut_id,session_ref) REFERENCES session_cut_generations(cut_id,session_ref)
) STRICT;

CREATE TABLE session_cut_parts (
    cut_id BLOB NOT NULL,
    session_ref BLOB NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','complete')),
    stream_inventory BLOB,
    unstreamed_state BLOB,
    lowest_new_seq INTEGER CHECK(lowest_new_seq>0),
    progress_seq INTEGER,
    history_revision INTEGER CHECK(history_revision>=0),
    rebuild INTEGER NOT NULL DEFAULT 0 CHECK(rebuild IN (0,1)),
    PRIMARY KEY(cut_id,session_ref),
    FOREIGN KEY(cut_id,session_ref) REFERENCES session_cut_generations(cut_id,session_ref)
) STRICT;

-- There is at most one importing or taken staged cut per session. A history
-- write normally only probes this key; writes to the candidate never count.
CREATE TABLE session_staged_live_revisions (
    session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
    cut_id BLOB NOT NULL,
    live_generation INTEGER CHECK(live_generation>0),
    revision INTEGER NOT NULL DEFAULT 0 CHECK(revision>=0),
    latch_changed INTEGER NOT NULL DEFAULT 0 CHECK(latch_changed IN (0,1)),
    authority_owed INTEGER NOT NULL DEFAULT 0 CHECK(authority_owed IN (0,1)),
    FOREIGN KEY(cut_id,session_ref) REFERENCES session_cut_generations(cut_id,session_ref)
) STRICT;
CREATE INDEX session_staged_live_revisions_cut ON session_staged_live_revisions(cut_id);

-- A later latch cannot become a proof for a cut, even if it is removed again
-- before the next import attempt. Current handoff checks normally prevent this.
CREATE TRIGGER session_stage_latch_insert AFTER INSERT ON session_hub_latches
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref)
BEGIN
    UPDATE session_staged_live_revisions SET latch_changed=1 WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_stage_latch_change AFTER UPDATE ON session_hub_latches
WHEN NEW.cut_id<>OLD.cut_id OR NEW.session_ref<>OLD.session_ref
BEGIN
    UPDATE session_staged_live_revisions SET latch_changed=1 WHERE session_ref IN (OLD.session_ref,NEW.session_ref);
END;
CREATE TRIGGER session_stage_latch_delete AFTER DELETE ON session_hub_latches
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref)
BEGIN
    UPDATE session_staged_live_revisions SET latch_changed=1 WHERE session_ref=OLD.session_ref;
END;

CREATE TRIGGER session_stage_original_wal_records_insert AFTER INSERT ON session_original_wal_records
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref AND live_generation IS NULL)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_stage_original_wal_records_update AFTER UPDATE ON session_original_wal_records
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref AND live_generation IS NULL)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_stage_original_wal_records_delete AFTER DELETE ON session_original_wal_records
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref AND live_generation IS NULL)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_stage_original_wal_records_update_move AFTER UPDATE ON session_original_wal_records
WHEN (NEW.session_ref IS NOT OLD.session_ref)
    AND EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref AND live_generation IS NULL)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_stage_original_record_index_insert AFTER INSERT ON session_original_record_index
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref AND live_generation IS NULL)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_stage_original_record_index_update AFTER UPDATE ON session_original_record_index
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref AND live_generation IS NULL)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_stage_original_record_index_delete AFTER DELETE ON session_original_record_index
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref AND live_generation IS NULL)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_stage_original_record_index_update_move AFTER UPDATE ON session_original_record_index
WHEN (NEW.session_ref IS NOT OLD.session_ref)
    AND EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref AND live_generation IS NULL)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_stage_generation_wal_records_insert AFTER INSERT ON session_generation_wal_records
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref AND live_generation=NEW.generation_id)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_stage_generation_wal_records_update AFTER UPDATE ON session_generation_wal_records
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref AND live_generation=OLD.generation_id)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_stage_generation_wal_records_delete AFTER DELETE ON session_generation_wal_records
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref AND live_generation=OLD.generation_id)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_stage_generation_wal_records_update_move AFTER UPDATE ON session_generation_wal_records
WHEN (NEW.session_ref IS NOT OLD.session_ref OR NEW.generation_id<>OLD.generation_id)
    AND EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref AND live_generation=NEW.generation_id)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_stage_generation_record_index_insert AFTER INSERT ON session_generation_record_index
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref AND live_generation=NEW.generation_id)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_stage_generation_record_index_update AFTER UPDATE ON session_generation_record_index
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref AND live_generation=OLD.generation_id)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_stage_generation_record_index_delete AFTER DELETE ON session_generation_record_index
WHEN EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=OLD.session_ref AND live_generation=OLD.generation_id)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_stage_generation_record_index_update_move AFTER UPDATE ON session_generation_record_index
WHEN (NEW.session_ref IS NOT OLD.session_ref OR NEW.generation_id<>OLD.generation_id)
    AND EXISTS (SELECT 1 FROM session_staged_live_revisions WHERE session_ref=NEW.session_ref AND live_generation=NEW.generation_id)
BEGIN
    UPDATE session_staged_live_revisions SET revision=revision+1 WHERE session_ref=NEW.session_ref;
END;

CREATE TABLE session_held_ranges (
    generation_id INTEGER NOT NULL CHECK(generation_id>=0),
    session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
    stream TEXT NOT NULL,
    live_floor INTEGER NOT NULL CHECK(live_floor>=0),
    arrived_end INTEGER NOT NULL CHECK(arrived_end>live_floor),
    arrived_digest BLOB CHECK(length(arrived_digest)=32),
    missing_end INTEGER NOT NULL CHECK(missing_end>arrived_end),
    cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
    reason TEXT NOT NULL,
    payload_present_from INTEGER CHECK(payload_present_from BETWEEN live_floor AND arrived_end),
    payload_present_count INTEGER CHECK(payload_present_count>=0),
    payload_present_bytes INTEGER CHECK(payload_present_bytes>=0),
    -- Retired ranges still fence bound reads. Generation cleanup removes the
    -- tombstone with the generation, once no cut holds it.
    retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1)),
    PRIMARY KEY(generation_id,session_ref,stream),
    CHECK((retired=0 AND payload_present_from IS NOT NULL AND payload_present_count IS NOT NULL AND payload_present_bytes IS NOT NULL)
       OR (retired=1 AND arrived_digest IS NULL AND payload_present_from IS NULL AND payload_present_count IS NULL AND payload_present_bytes IS NULL))
) STRICT;
CREATE INDEX session_held_ranges_by_session ON session_held_ranges(session_ref,stream);
CREATE VIEW session_active_held_ranges AS SELECT * FROM session_held_ranges WHERE retired=0;

CREATE TABLE session_container_deletion_numbers (
    number INTEGER PRIMARY KEY AUTOINCREMENT CHECK(number>0)
) STRICT;
CREATE TABLE session_container_records (
    session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
    state TEXT NOT NULL CHECK(state IN ('not_compared','set_aside')),
    cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
    saved_head BLOB,
    saved_head_account BLOB CHECK(length(saved_head_account)=16),
    deletion_note_number INTEGER UNIQUE REFERENCES session_container_deletion_numbers(number),
    deletion_note_account BLOB CHECK(length(deletion_note_account)=16),
    CHECK((saved_head IS NULL)=(saved_head_account IS NULL)),
    CHECK((deletion_note_number IS NULL)=(deletion_note_account IS NULL))
) STRICT;

-- Old programs must see the reserved cut identifier but never the staged job.
CREATE TABLE session_staged_takeover_jobs (
    cut_id BLOB PRIMARY KEY REFERENCES session_cuts(cut_id),
    author BLOB NOT NULL CHECK(length(author)=16),
    manifest_sha256 BLOB NOT NULL CHECK(length(manifest_sha256)=32),
    sealed_key BLOB NOT NULL CHECK(length(sealed_key) BETWEEN 80 AND 4096),
    phase TEXT NOT NULL CHECK(phase IN ('importing','taken','accepted','released','aborted')),
    job_state TEXT NOT NULL CHECK(job_state IN ('running','failed')),
    manifest_verified INTEGER NOT NULL DEFAULT 0 CHECK(manifest_verified IN (0,1)),
    failure_index INTEGER CHECK(failure_index>=0),
    failure_code TEXT,
    failure_detail TEXT,
    accept_outcome TEXT,
    release_outcome TEXT
) STRICT;
CREATE TABLE session_staged_takeover_streams (
    cut_id BLOB NOT NULL REFERENCES session_staged_takeover_jobs(cut_id),
    object_index INTEGER NOT NULL CHECK(object_index>=0),
    state TEXT NOT NULL CHECK(state IN ('pending','imported')),
    progress_seq INTEGER,
    local_progress_seq INTEGER,
    rebuild INTEGER NOT NULL DEFAULT 0 CHECK(rebuild IN (0,1)),
    PRIMARY KEY(cut_id,object_index)
) STRICT;
CREATE TABLE session_staged_archive_restore_links (
    cut_id BLOB PRIMARY KEY REFERENCES session_staged_takeover_jobs(cut_id),
    archive_id BLOB NOT NULL CHECK(length(archive_id)=16),
    protection TEXT NOT NULL CHECK(protection IN ('account_keys','password')),
    ticket_fingerprint BLOB CHECK(length(ticket_fingerprint)=32),
    agent_id TEXT NOT NULL,
    participants_json TEXT NOT NULL CHECK(json_valid(participants_json)),
    CHECK((protection='password')=(ticket_fingerprint IS NOT NULL))
) STRICT;
CREATE INDEX session_staged_archive_restore_by_archive ON session_staged_archive_restore_links(archive_id);
CREATE TABLE session_in_place_takeovers (
    cut_id BLOB PRIMARY KEY REFERENCES session_hub_takeover_jobs(cut_id)
) STRICT;
INSERT INTO session_in_place_takeovers(cut_id) SELECT cut_id FROM session_hub_takeover_jobs;

-- Zero means there is no proof, including for imports begun before this migration.
ALTER TABLE session_hub_takeover_streams ADD COLUMN empty_at_start INTEGER NOT NULL DEFAULT 0
    CHECK(empty_at_start IN (0,1));

-- Installing a staged manifest leaves the old live history and its receipt
-- intact. Acceptance needs the receipt to identify the old cloud copy.
DROP TRIGGER session_verified_head_receiver_fence;
CREATE TRIGGER session_verified_head_receiver_fence AFTER INSERT ON session_hub_receiver_fences
WHEN EXISTS (SELECT 1 FROM session_in_place_takeovers WHERE cut_id=NEW.cut_id)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;

-- The old handoff writes latches before progress. Abort the transaction, not
-- just the insert: earlier sessions of the same cut must remain writable too.
CREATE TRIGGER session_handoff_requires_live_cut BEFORE INSERT ON session_hub_handoff_progress
BEGIN
    SELECT RAISE(ROLLBACK,'cut_pending_handoff')
    WHERE EXISTS (
        SELECT 1 FROM session_hub_receiver_fences f JOIN session_staged_takeover_jobs j USING(cut_id)
        WHERE f.session_ref=NEW.session_ref AND j.phase IN ('importing','taken')
    );
    SELECT RAISE(ROLLBACK,'cut_handoff_requires_live_check')
    WHERE NOT EXISTS (
        SELECT 1 FROM session_cut_generations b
        WHERE b.cut_id=NEW.cut_id AND b.session_ref=NEW.session_ref AND b.handoff_checked=1
    ) AND (
        COALESCE((SELECT generation_id FROM session_live_generations WHERE session_ref=NEW.session_ref),0)
        <> COALESCE((SELECT generation_id FROM session_cut_generations WHERE cut_id=NEW.cut_id AND session_ref=NEW.session_ref),0)
        OR EXISTS (SELECT 1 FROM session_container_records WHERE session_ref=NEW.session_ref)
    );
END;

-- The rename preserves the original triggers. Replace only the history ones
-- so deleting an old copy, or repairing a candidate, can't drop the live receipt.
DROP TRIGGER session_verified_head_wal_prune;
DROP TRIGGER session_verified_head_index_delete;
DROP TRIGGER session_verified_head_index_change;
DROP TRIGGER session_verified_head_floor_change;
DROP TRIGGER session_verified_head_floor_insert;
DROP TRIGGER session_verified_head_floor_delete;

CREATE TRIGGER session_verified_head_wal_prune AFTER DELETE ON session_original_wal_records
WHEN NOT EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=OLD.session_ref)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_verified_head_index_delete AFTER DELETE ON session_original_record_index
WHEN NOT EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=OLD.session_ref)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_verified_head_index_change AFTER UPDATE ON session_original_record_index
WHEN NOT EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=OLD.session_ref)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_verified_head_floor_change AFTER UPDATE ON session_original_stream_floors
WHEN (NEW.floor<>OLD.floor OR NEW.sha_chaining<>OLD.sha_chaining OR NEW.sha_tail<>OLD.sha_tail)
    AND NOT EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=NEW.session_ref)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_verified_head_floor_insert AFTER INSERT ON session_original_stream_floors
WHEN NEW.floor>0 AND NOT EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=NEW.session_ref)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_verified_head_floor_delete AFTER DELETE ON session_original_stream_floors
WHEN NOT EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=OLD.session_ref)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;

CREATE TRIGGER session_verified_head_generation_wal_prune AFTER DELETE ON session_generation_wal_records
WHEN EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=OLD.session_ref AND generation_id=OLD.generation_id)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_verified_head_generation_index_delete AFTER DELETE ON session_generation_record_index
WHEN EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=OLD.session_ref AND generation_id=OLD.generation_id)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_verified_head_generation_index_change AFTER UPDATE ON session_generation_record_index
WHEN EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=OLD.session_ref AND generation_id=OLD.generation_id)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER session_verified_head_generation_floor_change AFTER UPDATE ON session_generation_stream_floors
WHEN (NEW.floor<>OLD.floor OR NEW.sha_chaining<>OLD.sha_chaining OR NEW.sha_tail<>OLD.sha_tail)
    AND EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=NEW.session_ref AND generation_id=NEW.generation_id)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_verified_head_generation_floor_insert AFTER INSERT ON session_generation_stream_floors
WHEN NEW.floor>0
    AND EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=NEW.session_ref AND generation_id=NEW.generation_id)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_verified_head_generation_floor_delete AFTER DELETE ON session_generation_stream_floors
WHEN EXISTS (SELECT 1 FROM session_live_generations WHERE session_ref=OLD.session_ref AND generation_id=OLD.generation_id)
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;

CREATE TRIGGER session_verified_head_pointer_insert AFTER INSERT ON session_live_generations
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER session_verified_head_pointer_change AFTER UPDATE ON session_live_generations
WHEN NEW.generation_id<>OLD.generation_id OR NEW.session_ref<>OLD.session_ref
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref IN (OLD.session_ref,NEW.session_ref);
END;
CREATE TRIGGER session_verified_head_pointer_delete AFTER DELETE ON session_live_generations
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
