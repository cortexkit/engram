-- An idle release keeps the receipt for the next acquire. A metadata update on a
-- row already in handoff or inactive does not relinquish the lease again.
DROP TRIGGER session_verified_head_lease_change;
CREATE TRIGGER session_verified_head_lease_change AFTER UPDATE ON lease_state
WHEN OLD.forced != 0 OR NEW.forced != 0 OR NEW.loss_cause = 'foreign_holder'
  OR (OLD.state IS NOT NEW.state AND NEW.state IN ('handoff','inactive') AND NOT EXISTS (
        SELECT 1 FROM session_idle_release_guard WHERE session_ref=NEW.session_ref
     ))
BEGIN
    DELETE FROM session_verified_heads WHERE session_ref=NEW.session_ref;
END;
