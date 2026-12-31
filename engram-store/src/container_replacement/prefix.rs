use super::*;
use crate::Migration;
use engram_core::session_index::RunningSha256;
use engram_core::session_prefix_note::{PrefixProof, PrefixProofs};

pub(crate) const PREFIX_MIGRATION: Migration = Migration {
    version: 95,
    statements: "
        ALTER TABLE session_lost_prefixes ADD COLUMN cause TEXT NOT NULL DEFAULT 'unknown'
            CHECK(cause IN ('unknown','payload_gone','cloud_floor_adopted'));
        -- No reader uses this yet; NULL leaves the acceptance time unknown.
        ALTER TABLE session_held_ranges ADD COLUMN held_since_ms INTEGER;
        CREATE TABLE session_unexplained_prefix_records (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
            stream TEXT NOT NULL,
            seq INTEGER NOT NULL,
            end_offset INTEGER NOT NULL,
            bytes BLOB NOT NULL,
            -- When this adoption put the record aside; no reader uses it yet.
            held_since_ms INTEGER NOT NULL,
            reason TEXT NOT NULL DEFAULT 'unexplained start in the cloud'
                CHECK(reason='unexplained start in the cloud'),
            PRIMARY KEY(session_ref,stream,end_offset)
        ) STRICT;
        CREATE TABLE session_prefix_notes (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
            token_id BLOB NOT NULL CHECK(length(token_id)=16),
            note BLOB CHECK(length(note)<=4096),
            trim_revision INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(session_ref,token_id)
        ) STRICT;
        CREATE TABLE session_prefix_note_refresh (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            requested INTEGER NOT NULL,
            confirmed INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE session_deferred_receiver_replacements (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            token_id BLOB NOT NULL CHECK(length(token_id)=16)
        ) STRICT;
        CREATE TABLE session_archive_restore_proofs (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id) ON DELETE CASCADE,
            observed_floors TEXT CHECK(observed_floors IS NULL OR json_valid(observed_floors))
        ) STRICT;
        INSERT INTO session_archive_restore_proofs(session_ref,cut_id)
            SELECT a.session_ref,a.cut_id FROM session_accepted_hub_imports a
            WHERE EXISTS(SELECT 1 FROM session_archive_restore_links l WHERE l.cut_id=a.cut_id)
               OR EXISTS(SELECT 1 FROM session_staged_archive_restore_links l WHERE l.cut_id=a.cut_id);
        CREATE TRIGGER session_archive_restore_proof_retired AFTER DELETE ON session_archive_restore_proofs
            BEGIN
                DELETE FROM session_deferred_receiver_replacements WHERE session_ref=OLD.session_ref;
            END;
        CREATE TRIGGER session_archive_restore_lost_lease AFTER UPDATE OF loss_cause,state ON lease_state
            WHEN (NEW.loss_cause IS 'foreign_holder' AND OLD.loss_cause IS NOT 'foreign_holder')
              OR (NEW.state='inactive' AND OLD.state IN ('handoff','ambiguous')
                  AND NOT EXISTS(SELECT 1 FROM session_idle_release_guard WHERE session_ref=NEW.session_ref))
            BEGIN
                DELETE FROM session_archive_restore_proofs WHERE session_ref=NEW.session_ref;
            END;
    ",
};

pub(super) fn running_state(
    conn: &Connection,
    session: [u8; 16],
    stream: &str,
    offset: u64,
) -> rusqlite::Result<Option<RunningSha256>> {
    if offset == 0 {
        return Ok(Some(RunningSha256::new()));
    }
    Ok(retention::indexed_state(conn, session, stream, offset)?
        .or(retention::floor_state(conn, session, stream)?.filter(|s| s.0 == offset))
        .and_then(|(_, chaining, tail)| {
            RunningSha256::from_parts(chaining.try_into().ok()?, &tail, offset)
        }))
}

impl EngramStore {
    pub fn session_prefix_note_refresh(
        &self,
        session: [u8; 16],
    ) -> Result<Option<i64>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner.with_conn_snapshot(|conn| conn.query_row(
            "SELECT requested FROM session_prefix_note_refresh WHERE session_ref=?1 AND requested>confirmed",
            [session], |r| r.get(0),
        ).optional()).map_err(Into::into)
    }

    /// Omit a first-copy stream unless this computer knows why its floor is high.
    /// For a successor, only deliberate local actions can narrow an inherited proof.
    pub fn session_prefix_proofs_for_commit(
        &self,
        session: [u8; 16],
        mut proofs: PrefixProofs,
        first_copy: Option<&SessionConfirmedState>,
    ) -> Result<PrefixProofs, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                if let Some(first) = first_copy {
                    for stream in &first.streams {
                        if hub_cuts::lost::proof_through(conn, session, &stream.label)?
                            == Some(stream.floor)
                        {
                            proofs.insert(
                                stream.label.clone(),
                                PrefixProof {
                                    deliberate: RunningSha256::new(),
                                    readable_from: stream.floor,
                                },
                            );
                        }
                    }
                }
                let mut out = PrefixProofs::new();
                for (label, mut proof) in proofs {
                    if let Some(trim) = retention::module_trim_state(conn, session, &label)? {
                        if trim.len() >= proof.readable_from {
                            continue;
                        }
                        if trim.len() > proof.deliberate.len() {
                            proof.deliberate = trim;
                        }
                    }
                    out.insert(label, proof);
                }
                Ok(out)
            })
            .map_err(Into::into)
    }

    /// None means unknown; Some(None) means this exact head carried no usable note.
    pub fn session_prefix_note(
        &self,
        session: [u8; 16],
        token: [u8; 16],
    ) -> Result<Option<Option<Vec<u8>>>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                conn.query_row(
                    "SELECT note FROM session_prefix_notes WHERE session_ref=?1 AND token_id=?2",
                    params![session, token],
                    |r| r.get(0),
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn remember_session_prefix_note(
        &self,
        session: [u8; 16],
        token: [u8; 16],
        note: Option<&[u8]>,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| save_note(conn, session, token, note))
    }

    /// Freeze the exact bytes with the CAS intent, before publication can start.
    pub fn put_noted_session_cas_intent_v3(
        &self,
        session: [u8; 16],
        request: &[u8],
        token: [u8; 16],
        previous: Option<[u8; 16]>,
        note: Option<&[u8]>,
        trim_revision: Option<i64>,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            crate::session_history::save_cas_intent(conn, session, request)?;
            conn.execute(
                "DELETE FROM session_prefix_notes WHERE session_ref=?1 AND token_id<>?2
                 AND token_id IS NOT ?3",
                params![session, token, previous],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO session_prefix_notes(session_ref,token_id,note,trim_revision)
                 VALUES(?1,?2,?3,?4)",
                params![session, token, note, trim_revision.unwrap_or(0)],
            )?;
            Ok(())
        })
    }
}

/// A deliberate trim below the already signed floor still needs a publication
/// if this head (or an in-flight CAS) can offer to restore those bytes.
pub(crate) fn refresh_note(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_prefix_note_refresh(session_ref,requested,confirmed)
         SELECT ?1,1,0 WHERE EXISTS(
             SELECT 1 FROM session_prefix_notes WHERE session_ref=?1 AND note IS NOT NULL)
         ON CONFLICT(session_ref) DO UPDATE SET requested=requested+1",
        [session],
    )?;
    Ok(())
}

pub(crate) fn confirm_note(
    conn: &Connection,
    session: [u8; 16],
    token: [u8; 16],
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE session_prefix_note_refresh SET confirmed=MAX(confirmed,COALESCE((
             SELECT trim_revision FROM session_prefix_notes WHERE session_ref=?1 AND token_id=?2),0))
         WHERE session_ref=?1",
        params![session, token],
    )?;
    Ok(())
}

pub(crate) fn save_note(
    conn: &Connection,
    session: [u8; 16],
    token: [u8; 16],
    note: Option<&[u8]>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO session_prefix_notes(session_ref,token_id,note) VALUES(?1,?2,?3)",
        params![session, token, note],
    )?;
    Ok(())
}
