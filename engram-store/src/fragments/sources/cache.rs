use super::{one_source, visit_prefix};
use crate::{params, sql_u64, EngramStore, EngramStoreError};
use engram_core::session_index::RunningSha256;
use rusqlite::Connection;

const LOCATOR_BATCH: usize = 512;

#[derive(Clone, Copy)]
pub(super) struct Summary {
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) digest: [u8; 32],
}

struct Built {
    epoch: i64,
    summary: Option<Summary>,
    locators: Vec<(u64, i64)>,
}

impl EngramStore {
    pub(super) fn build_fragment_cache(
        &self,
        stream: &str,
        session: [u8; 16],
        part: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        let built = self.inner.with_read_snapshot(|conn| {
            let Some(source) = one_source(conn, stream, session, part)? else {
                return Ok(None);
            };
            if source.cached.is_some() {
                return Ok(None);
            }
            let mut sha = RunningSha256::new();
            let mut locators = Vec::new();
            let bounds = visit_prefix(conn, &source, stream, |offset, data, seq| {
                sha.update(data);
                if let Some(seq) = seq {
                    locators.push((offset + data.len() as u64, seq));
                }
            })?;
            let summary = bounds.map(|(start, end)| Summary {
                start,
                end,
                digest: sha.finish(),
            });
            Ok(Some(Built {
                epoch: source.epoch,
                summary,
                locators,
            }))
        })?;
        let Some(built) = built else { return Ok(()) };

        // The scan holds only a read snapshot. Small write transactions save
        // end offsets and sequence numbers, never payloads. Each checks that
        // the part has not changed; readers ignore incomplete locators.
        for batch in built.locators.chunks(LOCATOR_BATCH) {
            if !self.with_conn_fenced(|conn| insert_batch(conn, part, built.epoch, batch))? {
                return Ok(());
            }
        }
        self.with_conn_fenced(|conn| {
            let (start,end,digest) = if let Some(summary) = built.summary {
                (Some(sql_u64(summary.start)?), Some(sql_u64(summary.end)?), Some(summary.digest))
            } else { (None,None,None) };
            conn.execute("UPDATE session_fragment_parts SET computed=1,start_offset=?3,end_offset=?4,digest=?5
                WHERE part=?1 AND epoch=?2 AND computed=0", params![part,built.epoch,start,end,digest])?;
            Ok(())
        })
    }
}

fn insert_batch(
    conn: &Connection,
    part: [u8; 16],
    epoch: i64,
    batch: &[(u64, i64)],
) -> rusqlite::Result<bool> {
    let unchanged: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM session_fragment_parts WHERE part=?1 AND epoch=?2 AND computed=0)",
        params![part,epoch], |r| r.get(0))?;
    if unchanged {
        let mut insert = conn.prepare_cached("INSERT OR IGNORE INTO session_fragment_move_records(part,end_offset,seq) VALUES(?1,?2,?3)")?;
        for (end, seq) in batch {
            insert.execute(params![part, sql_u64(*end)?, seq])?;
        }
    }
    Ok(unchanged)
}
