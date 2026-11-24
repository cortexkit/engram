-- The idle release driver sets this guard only inside the transaction that
-- changes its lease row. Ordinary handoff and inactive writes never set it.
CREATE TABLE session_idle_release_guard (
    session_ref BLOB PRIMARY KEY NOT NULL CHECK(length(session_ref)=16)
) STRICT;

DROP TRIGGER session_verified_head_lease_change;
CREATE TRIGGER session_verified_head_lease_change AFTER UPDATE ON lease_state
WHEN OLD.forced != 0 OR NEW.forced != 0 OR NEW.loss_cause = 'foreign_holder'
  OR (NEW.state IN ('handoff','inactive') AND NOT EXISTS (
        SELECT 1 FROM session_idle_release_guard WHERE session_ref=NEW.session_ref
     ))
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
