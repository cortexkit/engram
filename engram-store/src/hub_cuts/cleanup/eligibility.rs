use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Eligibility {
    Protected,
    Unknown,
    AbortedCandidate,
    Replaced,
}

pub(super) fn check(conn: &rusqlite::Connection, key: CopyKey) -> rusqlite::Result<Eligibility> {
    use Eligibility::*;
    if !crate::container_replacement::finished_cloud_copy(conn, key.session)? {
        return Ok(Protected);
    }
    let live: Option<i64> = conn
        .query_row(
            "SELECT generation_id FROM session_live_generations WHERE session_ref=?1",
            [key.session],
            |r| r.get(0),
        )
        .optional()?;
    // Scoped reads and old-container comparisons recheck this same pointer
    // before each later read. Open SQLite reads keep their own snapshot.
    if key.generation == live {
        return Ok(Protected);
    }
    let status = match key.generation {
        Some(id) => match staged_owner(conn, key.session, id)?.as_deref() {
            Some("aborted") => AbortedCandidate,
            Some("accepted" | "released") => Replaced,
            Some("importing" | "taken") => return Ok(Protected),
            _ => return Ok(Unknown),
        },
        None => {
            match staged_owner(conn, key.session, live.expect("original is not live"))?.as_deref() {
                Some("accepted" | "released") => Replaced,
                _ => return Ok(Unknown),
            }
        }
    };
    Ok(holder(conn, key)?.unwrap_or(status))
}

fn staged_owner(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    generation: i64,
) -> rusqlite::Result<Option<String>> {
    let mut stmt = conn.prepare_cached(
        "SELECT j.phase FROM session_cut_generations b
         JOIN session_staged_takeover_jobs j USING(cut_id)
         WHERE b.session_ref=?1 AND b.generation_id=?2 LIMIT 2",
    )?;
    let mut rows = stmt.query(params![session, generation])?;
    let phase = rows.next()?.and_then(|row| row.get::<_, String>(0).ok());
    // A generation can have several readers but only one staged creator.
    if rows.next()?.is_some() {
        return Ok(None);
    }
    Ok(phase)
}

pub(super) fn holder(
    conn: &rusqlite::Connection,
    key: CopyKey,
) -> rusqlite::Result<Option<Eligibility>> {
    use Eligibility::*;
    let mut q = conn.prepare_cached(
        "WITH readers(cut_id) AS (
           SELECT cut_id FROM session_cut_generations WHERE session_ref=?1 AND generation_id IS ?2
           UNION ALL
           SELECT old.cut_id FROM (
             SELECT r.cut_id FROM session_cut_containers r JOIN session_cuts c USING(cut_id)
                WHERE r.session_ref=?1 AND c.route='hub'
             UNION SELECT cut_id FROM session_hub_receiver_reservations WHERE session_ref=?1
             UNION SELECT cut_id FROM session_hub_receiver_fences WHERE session_ref=?1
             UNION SELECT cut_id FROM session_hub_payload_pins WHERE session_ref=?1
             UNION SELECT cut_id FROM session_hub_handoff_progress WHERE session_ref=?1
           ) old
           WHERE ?2 IS NULL AND NOT EXISTS (SELECT 1 FROM session_cut_generations b
                                           WHERE b.cut_id=old.cut_id AND b.session_ref=?1)
         )
         SELECT s.phase, i.phase, a.state, u.state, u.release_outcome,
                CASE WHEN json_valid(CAST(c.data AS TEXT)) THEN CAST(c.data AS TEXT) ->> '$.state' END,
                CASE WHEN json_valid(CAST(c.data AS TEXT)) THEN CAST(c.data AS TEXT) ->> '$.local' END
         FROM readers r LEFT JOIN session_cuts c USING(cut_id)
         LEFT JOIN session_staged_takeover_jobs s USING(cut_id)
         LEFT JOIN session_hub_takeover_jobs i USING(cut_id)
         LEFT JOIN session_archive_jobs a USING(cut_id)
         LEFT JOIN session_hub_upload_jobs u USING(cut_id)",
    )?;
    let mut readers = q.query(params![key.session, key.generation])?;
    while let Some(row) = readers.next()? {
        let phase = |i| row.get::<_, Option<String>>(i);
        let (Ok(staged), Ok(in_place), Ok(archive), Ok(upload), Ok(release), Ok(state), Ok(local)) = (
            phase(0),
            phase(1),
            phase(2),
            phase(3),
            phase(4),
            phase(5),
            row.get::<_, Option<i64>>(6),
        ) else {
            return Ok(Some(Unknown));
        };
        match (
            staged.as_deref(),
            in_place.as_deref(),
            archive.as_deref(),
            upload.as_deref(),
        ) {
            (Some(p), None, None, None) | (None, Some(p), None, None) => match p {
                "aborted" | "released" => (),
                "importing" | "taken" | "accepted" => return Ok(Some(Protected)),
                _ => return Ok(Some(Unknown)),
            },
            (None, None, Some(p), None) => match p {
                "written" | "aborted" | "failed" => (),
                "writing" => return Ok(Some(Protected)),
                _ => return Ok(Some(Unknown)),
            },
            (None, None, None, Some(u)) if local == Some(1) => {
                match (state.as_deref(), u, release.as_deref()) {
                    (Some("published"), "queued" | "uploading", Some("published"))
                    | (Some("aborted"), "queued" | "uploading", None)
                    | (Some("failed"), "failed", None) => (),
                    (Some("pending" | "published"), "queued" | "uploading", None) => {
                        // A retry resets the upload job but leaves the cut pending.
                        return Ok(Some(Protected));
                    }
                    _ => return Ok(Some(Unknown)),
                }
            }
            _ => return Ok(Some(Unknown)),
        }
    }
    Ok(None)
}
