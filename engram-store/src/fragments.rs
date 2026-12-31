//! Local bindings and permanent deletion markers for held session fragments.

use super::{params, EngramStore, EngramStoreError, Migration, OptionalExtension};
use engram_core::session_index::RunningSha256;
use rusqlite::Connection;

mod sources;
pub use sources::{FragmentPage, HeldFragment, HeldReason};

pub(crate) const MIGRATION: Migration = Migration {
    version: 96,
    statements: include_str!("fragments/v96.sql"),
};

#[cfg(test)]
mod tests;

pub fn deletion_key(module: &str, session: [u8; 16], lifetime: &str) -> [u8; 32] {
    let mut sha = RunningSha256::new();
    sha.update(b"engram/fragment-delete/v1");
    for part in [module.as_bytes(), &session, lifetime.as_bytes()] {
        sha.update(
            &u32::try_from(part.len())
                .expect("fragment identity fits u32")
                .to_be_bytes(),
        );
        sha.update(part);
    }
    sha.finish()
}

pub struct FragmentBinding {
    pub lifetime: String,
    pub header: String,
    pub key: [u8; 32],
}

impl EngramStore {
    pub fn bind_fragment(
        &self,
        module: &str,
        stream: &str,
        session: [u8; 16],
        lifetime: &str,
        header: &str,
        alive_since_ms: i64,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        let key = deletion_key(module, session, lifetime);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| {
                i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
            });
        self.with_conn_fenced(|conn| {
            // A replay of an old bind must not adopt a newer chat's unbound
            // records or displace its current binding.
            if known(conn, key)? {
                return retire_key(conn, key);
            }
            conn.execute(
                "UPDATE session_fragment_binds SET current=0
                 WHERE session_ref=?1 AND stream=?2 AND current=1 AND (lifetime<>?3 OR header<>?4)",
                params![session, stream, lifetime, header],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO session_fragment_binds(session_ref,stream,lifetime,header,deletion_key,bound_at_ms,alive_since_ms)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![session, stream, lifetime, header, key, now_ms, alive_since_ms],
            )?;
            let id: i64 = conn.query_row(
                "UPDATE session_fragment_binds SET alive_since_ms=MIN(alive_since_ms,?3)
                 WHERE session_ref=?1 AND stream=?2 AND current=1 RETURNING id",
                params![session, stream, alive_since_ms], |r| r.get(0),
            )?;
            conn.execute(
                "UPDATE session_held_ranges SET fragment_bind=?3 WHERE session_ref=?1 AND stream=?2
                 AND retired=0 AND held_since_ms>=?4 AND fragment_bind IS NULL",
                params![session, stream, id, alive_since_ms],
            )?;
            conn.execute(
                "UPDATE session_unexplained_prefix_records SET fragment_bind=?3 WHERE session_ref=?1 AND stream=?2
                 AND held_since_ms>=?4 AND fragment_bind IS NULL",
                params![session, stream, id, alive_since_ms],
            )?;
            Ok(())
        })?;
        self.wake_history_cleanup();
        Ok(())
    }

    pub fn delete_fragment_lifetime(
        &self,
        module: &str,
        session: [u8; 16],
        lifetime: &str,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.record_fragment_deletion(deletion_key(module, session, lifetime))
    }

    pub fn remember_fragment_deletion(&self, key: [u8; 32]) -> Result<(), EngramStoreError> {
        self.remember_fragment_deletions(&[key]).map(|_| ())
    }

    /// One fenced transaction per batch, and no transaction at all for a
    /// replay containing only keys already on this computer.
    pub fn remember_fragment_deletions(
        &self,
        keys: &[[u8; 32]],
    ) -> Result<usize, EngramStoreError> {
        let unseen = self.inner.with_conn(|conn| {
            keys.iter()
                .copied()
                .filter_map(|key| match known(conn, key) {
                    Ok(false) => Some(Ok(key)),
                    Ok(true) => None,
                    Err(error) => Some(Err(error)),
                })
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        if unseen.is_empty() {
            return Ok(0);
        }
        let added = self.with_conn_fenced(|conn| {
            let mut added = 0;
            for key in unseen {
                if conn.execute(
                    "INSERT OR IGNORE INTO fragment_deletion_keys(key,owed) VALUES(?1,0)",
                    [key],
                )? != 0
                {
                    retire_key(conn, key)?;
                    added += 1;
                }
            }
            Ok(added)
        })?;
        if added != 0 {
            self.wake_history_cleanup();
        }
        Ok(added)
    }

    fn record_fragment_deletion(&self, key: [u8; 32]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO fragment_deletion_keys(key,owed) VALUES(?1,1)
                 ON CONFLICT(key) DO UPDATE SET owed=1 WHERE owed=0",
                [key],
            )?;
            retire_key(conn, key)
        })?;
        self.wake_history_cleanup();
        Ok(())
    }

    pub fn knows_fragment_deletion(&self, key: [u8; 32]) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| known(conn, key))
            .map_err(Into::into)
    }

    /// Page in key order so re-seeding does not load the permanent list into RAM.
    pub fn fragment_deletion_keys(
        &self,
        owed_only: bool,
        after: Option<[u8; 32]>,
    ) -> Result<Vec<[u8; 32]>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let source = if owed_only { "owed=1 AND" } else { "" };
            let mut query = conn.prepare_cached(&format!(
                "SELECT key FROM fragment_deletion_keys WHERE {source} key>?1 ORDER BY key LIMIT 128"
            ))?;
            let after: &[u8] = after.as_ref().map_or(&[], |key| key.as_slice());
            let rows = query.query_map([after], |r| r.get(0))?;
            rows.collect()
        }).map_err(Into::into)
    }

    pub fn fragment_deletion_written(&self, key: [u8; 32]) -> Result<(), EngramStoreError> {
        self.fragment_deletions_written(&[key]).map(|_| ())
    }

    pub fn fragment_deletions_written(&self, keys: &[[u8; 32]]) -> Result<usize, EngramStoreError> {
        let owed = self.inner.with_conn(|conn| {
            let mut pending = conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM fragment_deletion_keys WHERE key=?1 AND owed=1)",
            )?;
            keys.iter()
                .copied()
                .filter_map(
                    |key| match pending.query_row([key], |r| r.get::<_, bool>(0)) {
                        Ok(true) => Some(Ok(key)),
                        Ok(false) => None,
                        Err(error) => Some(Err(error)),
                    },
                )
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        if owed.is_empty() {
            return Ok(0);
        }
        self.with_conn_fenced(|conn| {
            let mut update = conn.prepare_cached(
                "UPDATE fragment_deletion_keys SET owed=0 WHERE key=?1 AND owed=1",
            )?;
            owed.into_iter().try_fold(0, |count, key| {
                update.execute([key]).map(|changed| count + changed)
            })
        })
    }

    pub fn fragment_seeded_hub(&self) -> Result<Option<String>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT hub_id FROM fragment_seeded_hub WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn set_fragment_seeded_hub(&self, hub: Option<&str>) -> Result<bool, EngramStoreError> {
        if self.fragment_seeded_hub()?.as_deref() == hub {
            return Ok(false);
        }
        self.with_conn_fenced(|conn| {
            let changed = if let Some(hub) = hub {
                conn.execute(
                    "INSERT INTO fragment_seeded_hub VALUES(1,?1)
                     ON CONFLICT(singleton) DO UPDATE SET hub_id=excluded.hub_id WHERE hub_id<>excluded.hub_id",
                    [hub],
                )?
            } else {
                conn.execute("DELETE FROM fragment_seeded_hub", [])?
            };
            Ok(changed != 0)
        })
    }

    pub fn remember_fragment_boxes(
        &self,
        pairs: &[(String, String)],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            for (fingerprint, box_id) in pairs {
                conn.execute(
                    "INSERT INTO fragment_computer_boxes VALUES(?1,?2)
                     ON CONFLICT(fingerprint) DO UPDATE SET box_id=NULL WHERE box_id IS NOT NULL AND box_id<>excluded.box_id",
                    params![fingerprint,box_id],
                )?;
            }
            Ok(())
        })
    }

    pub fn fragment_box_for(&self, fingerprint: &str) -> Result<Option<String>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            conn.query_row("SELECT box_id FROM fragment_computer_boxes WHERE fingerprint=?1 AND box_id IS NOT NULL", [fingerprint], |r| r.get(0)).optional()
        }).map_err(Into::into)
    }
}

fn known(conn: &Connection, key: [u8; 32]) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fragment_deletion_keys WHERE key=?1)",
        [key],
        |r| r.get(0),
    )
}

fn retire_key(conn: &Connection, key: [u8; 32]) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE session_fragment_binds SET current=0 WHERE deletion_key=?1 AND current=1",
        [key],
    )?;
    conn.execute(
        "UPDATE session_held_ranges SET retired=1,arrived_digest=NULL,
             payload_present_from=NULL,payload_present_count=NULL,payload_present_bytes=NULL
         WHERE retired=0 AND fragment_bind IN (SELECT id FROM session_fragment_binds WHERE deletion_key=?1)",
        [key],
    )?;
    conn.execute(
        "DELETE FROM session_unexplained_prefix_records
         WHERE fragment_bind IN (SELECT id FROM session_fragment_binds WHERE deletion_key=?1)",
        [key],
    )?;
    Ok(())
}

fn ready(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='session_fragment_binds')",
        [],
        |r| r.get(0),
    )
}

pub(crate) fn retire_current_bindings(
    conn: &Connection,
    session: [u8; 16],
) -> rusqlite::Result<()> {
    if ready(conn)? {
        conn.execute(
            "UPDATE session_fragment_binds SET current=0 WHERE session_ref=?1 AND current=1",
            [session],
        )?;
    }
    Ok(())
}

pub(crate) fn attach_unexplained(
    conn: &Connection,
    session: [u8; 16],
    stream: &str,
    through: u64,
) -> rusqlite::Result<()> {
    if !ready(conn)? {
        return Ok(());
    }
    let part: [u8; 16] = conn.query_row("SELECT randomblob(16)", [], |r| r.get(0))?;
    conn.execute(
        "UPDATE session_unexplained_prefix_records SET fragment_part=?3,fragment_missing_to=?4,
           fragment_bind=(SELECT id FROM session_fragment_binds b WHERE b.session_ref=?1 AND b.stream=?2
                          AND b.current=1 AND b.alive_since_ms<=session_unexplained_prefix_records.held_since_ms)
         WHERE session_ref=?1 AND stream=?2 AND fragment_part IS NULL",
        params![session, stream, part, super::sql_u64(through)?],
    )?;
    conn.execute(
        "INSERT INTO session_fragment_parts(part,session_ref,stream,held_since_ms,missing_end,trim_floor)
         SELECT fragment_part,session_ref,stream,held_since_ms,fragment_missing_to,
                COALESCE((SELECT floor FROM session_module_trims WHERE session_ref=?2 AND stream=?3),0)
         FROM session_unexplained_prefix_records WHERE fragment_part=?1 LIMIT 1",
        params![part,session,stream],
    )?;
    conn.execute(
        "INSERT INTO session_fragment_checkpoints(part,start_offset)
         SELECT p.part,c.start_offset FROM session_fragment_parts p JOIN session_checkpoints c
            ON c.session_ref=p.session_ref AND c.stream=p.stream AND c.start_offset<p.missing_end
         WHERE p.part=?1",
        [part],
    )?;
    Ok(())
}
