CREATE TABLE IF NOT EXISTS session_verified_heads (
    session_ref BLOB PRIMARY KEY NOT NULL CHECK(length(session_ref)=16),
    receipt BLOB NOT NULL
) STRICT;

-- Ordinary same-device recovery and renewal keep the proof. Losing the
-- session to a peer, forcing it, or starting a handoff must not keep it.
CREATE TRIGGER IF NOT EXISTS session_verified_head_lease_change AFTER UPDATE ON lease_state
WHEN OLD.forced != 0 OR NEW.forced != 0 OR NEW.loss_cause = 'foreign_holder' OR NEW.state IN ('handoff','inactive')
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_lease_delete AFTER DELETE ON lease_state
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;

CREATE TRIGGER IF NOT EXISTS session_verified_head_union_change AFTER UPDATE ON session_protected_unions
WHEN NEW.token_object_id != OLD.token_object_id OR NEW.token_seq != OLD.token_seq OR NEW.roots != OLD.roots
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_union_delete AFTER DELETE ON session_protected_unions
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;

CREATE TRIGGER IF NOT EXISTS session_verified_head_wal_prune AFTER DELETE ON session_wal_records
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_index_delete AFTER DELETE ON session_record_index
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_index_change AFTER UPDATE ON session_record_index
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;

CREATE TRIGGER IF NOT EXISTS session_verified_head_trim_insert AFTER INSERT ON session_trim_requests
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_trim_change AFTER UPDATE ON session_trim_requests
WHEN NEW.requested_floor != OLD.requested_floor
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_floor_change AFTER UPDATE ON session_stream_floors
WHEN NEW.floor != OLD.floor OR NEW.sha_chaining != OLD.sha_chaining OR NEW.sha_tail != OLD.sha_tail
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_floor_insert AFTER INSERT ON session_stream_floors
WHEN NEW.floor>0
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_floor_delete AFTER DELETE ON session_stream_floors
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=OLD.session_ref;
END;

CREATE TRIGGER IF NOT EXISTS session_verified_head_cut AFTER INSERT ON session_cut_containers
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_handoff AFTER INSERT ON session_handed_off
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_hub_handoff AFTER INSERT ON session_hub_latches
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_receiver_fence AFTER INSERT ON session_hub_receiver_fences
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
CREATE TRIGGER IF NOT EXISTS session_verified_head_accepted_import AFTER INSERT ON session_accepted_hub_imports
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
