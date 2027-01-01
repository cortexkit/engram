//! Second witnesses for the tables that a repair can't do without.

use crate::Migration;

/// When a page that leads to others is lost, only an index that names every row of
/// a table can prove that nothing of it is missing. Most of these tables have one
/// through a `UNIQUE` constraint or a key beside the row number. These don't: their
/// rows lie in the key itself. Each index holds all columns (SQLite adds the key),
/// so it also proves their values. Tables that a `CHECK` keeps to one row fit in
/// one page and need none.
///
/// Nothing reads these indexes, and none of them refuses a row. So a program that
/// doesn't know the step keeps working with the database.
pub(crate) const MIGRATION: Migration = Migration {
    version: 97,
    statements: "
        CREATE INDEX backup_pause_proof ON backup_pause(started_at_ms,until_at_ms);
        CREATE INDEX deleted_restore_points_proof ON deleted_restore_points(manifest_id);
        CREATE INDEX project_file_machines_proof ON project_file_machines(computer,machine,shared_machine);
        CREATE INDEX recovery_code_record_proof ON recovery_code_record(set_at_ms);
        CREATE INDEX session_container_deletion_numbers_proof ON session_container_deletion_numbers(number);
        CREATE INDEX session_fragment_checkpoints_proof ON session_fragment_checkpoints(start_offset);
        CREATE INDEX session_fragment_move_records_proof ON session_fragment_move_records(seq);
    ",
};
