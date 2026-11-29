use super::{index_error, LeaseState};
use rusqlite::{params, Connection, OptionalExtension};

pub(super) fn read(
    conn: &Connection,
    session_ref: [u8; 16],
) -> rusqlite::Result<Option<LeaseState>> {
    conn.query_row(
        "SELECT state FROM lease_state WHERE session_ref=?1",
        params![session_ref],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|state| {
        LeaseState::parse(&state)
            .ok_or_else(|| index_error(&format!("unknown lease state {state}")))
    })
    .transpose()
}
