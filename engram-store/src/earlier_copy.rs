//! The records that say which uploaded backup still has a project folder that
//! later ones left out.

use super::{
    decode_capture_skips, decode_generation, sql_u64, EarlierCopy, EngramStore, EngramStoreError,
    GenerationRow, GENERATION_COLUMNS,
};
use rusqlite::params;

/// How many of the newest backups `forget_earlier_copy` looks at. The first
/// record it finds decides, so more are only needed after many backups of
/// single projects in a row.
const LOOKED_AT: u32 = 100;

impl EngramStore {
    /// The newest uploaded backups with a number below `before`, newest first.
    pub fn published_generations_before(
        &self,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<GenerationRow>, EngramStoreError> {
        let before = before.map(sql_u64).transpose()?.unwrap_or(i64::MAX);
        self.inner
            .with_conn(|conn| {
                conn.prepare_cached(&format!(
                    "SELECT {GENERATION_COLUMNS} FROM generations
                     WHERE published=1 AND device_seq<?1 ORDER BY device_seq DESC LIMIT ?2"
                ))?
                .query_map(params![before, limit], decode_generation)?
                .collect()
            })
            .map_err(Into::into)
    }

    /// The copy of `entry_id` in backup `generation` is no longer kept for good.
    /// Nobody can tell from here when it goes, so the records of the later
    /// backups that left the entry out stop naming it.
    pub fn forget_earlier_copy(
        &self,
        entry_id: &str,
        generation: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let rows = conn
                .prepare(
                    "SELECT device_seq, published, capture_skips_json FROM generations
                     WHERE device_seq>?1 AND capture_skips_json IS NOT NULL
                     ORDER BY device_seq DESC LIMIT ?2",
                )?
                .query_map(params![sql_u64(generation)?, LOOKED_AT], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, bool>(1)?,
                        decode_capture_skips(row.get(2)?)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (device_seq, published, mut skips) in rows {
                let Some(limit) = skips
                    .iter_mut()
                    .filter(|skip| skip.entry_id == entry_id)
                    .find_map(|skip| skip.repo_limit.as_mut())
                else {
                    continue;
                };
                limit.earlier_copy = Some(EarlierCopy::NoneKnown);
                let skips = serde_json::to_vec(&skips)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                conn.execute(
                    "UPDATE generations SET capture_skips_json=?2 WHERE device_seq=?1",
                    params![device_seq, skips],
                )?;
                // The newest uploaded record decides. Waiting backups come before
                // it, and each of them can become the newest one.
                if published {
                    break;
                }
            }
            Ok(())
        })
    }
}
