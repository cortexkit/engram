use super::{
    index_error, session_history, store_conflict, DoorAppend, EngramStoreError, LeaseState,
    StoreConflict,
};
use rusqlite::{params, Connection, OptionalExtension};

pub(super) const AUTHORITY_LAPSED: &str = "session_door_authority_lapsed";

pub(super) fn append_error(error: EngramStoreError) -> Result<DoorAppend, EngramStoreError> {
    if matches!(
        &error,
        EngramStoreError::Conflict(StoreConflict {
            reason: AUTHORITY_LAPSED
        })
    ) {
        Ok(DoorAppend::AuthorityLapsed)
    } else {
        Err(error)
    }
}

pub(super) fn refusal(
    conn: &Connection,
    session: [u8; 16],
    authorized: impl FnOnce(Option<u64>) -> bool,
) -> rusqlite::Result<Option<DoorAppend>> {
    if session_history::generations_ready(conn)?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM session_container_records WHERE session_ref=?1)",
            [session],
            |r| r.get::<_, bool>(0),
        )?
    {
        // The accepted cut, not any lease for the old container, authorizes this write.
        return Ok(None);
    }
    let (lease, deadline) = read(conn, session)?;
    if !matches!(lease, Some(LeaseState::Active | LeaseState::Uncertain)) {
        return Ok(Some(DoorAppend::LeaseNotWritable(lease)));
    }
    if !authorized(deadline) {
        return Err(store_conflict(AUTHORITY_LAPSED));
    }
    Ok(None)
}

fn read(
    conn: &Connection,
    session_ref: [u8; 16],
) -> rusqlite::Result<(Option<LeaseState>, Option<u64>)> {
    conn.query_row(
        "SELECT state, renewal_deadline_unix_ms FROM lease_state WHERE session_ref=?1",
        params![session_ref],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)),
    )
    .optional()?
    .map_or(Ok((None, None)), |(state, deadline)| {
        LeaseState::parse(&state)
            .map(|state| (Some(state), deadline.and_then(|ms| u64::try_from(ms).ok())))
            .ok_or_else(|| index_error(&format!("unknown lease state {state}")))
    })
}
