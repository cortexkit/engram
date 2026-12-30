//! Owner-addressed DO BLOB storage. Chunk interpretation belongs to the core codecs.

use crate::rows_sql::{SqlBackend, SqlParam, SqlRows, SQL_BIND_PARAM_CAP};
use engram_core::cloud::v3::{idset::OwnerKey, refusal::Refusal, store::Result};
use serde::Deserialize;

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v3_set_chunks (owner_key BLOB NOT NULL, chunk INTEGER NOT NULL, first_id BLOB, last_id BLOB, bytes BLOB NOT NULL, PRIMARY KEY(owner_key,chunk)) WITHOUT ROWID";

pub struct SetStore<'a, B: SqlBackend> {
    rows: &'a SqlRows<B>,
}

#[derive(Deserialize)]
struct ChunkRow {
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
}

pub(super) fn storage_error<T>(_: T) -> Refusal {
    Refusal::SetCorrupt
}

impl<'a, B: SqlBackend> SetStore<'a, B> {
    pub fn new(rows: &'a SqlRows<B>) -> Result<Self> {
        let store = Self { rows };
        store.exec(SCHEMA, &[])?;
        Ok(store)
    }

    fn exec(&self, sql: &str, params: &[SqlParam]) -> Result<()> {
        let before = super::store::read_count(self.rows);
        let written = self
            .rows
            .counting()
            .exec_direct(sql, params)
            .map_err(storage_error)?;
        super::store::note_write(self.rows, sql, written);
        super::store::note_reads(self.rows, sql, before);
        Ok(())
    }

    pub(super) fn prepared(rows: &'a SqlRows<B>) -> Self {
        Self { rows }
    }

    /// Replacing a version removes trailing chunks from an earlier, longer write.
    /// The delete and all insert pages share the caller's storage transaction.
    pub fn put_chunks(&self, owner: OwnerKey, chunks: &[impl AsRef<[u8]>]) -> Result<()> {
        self.rows.counting().atomic(|| {
            self.delete_set(owner)?;
            for (page, chunks) in chunks.chunks(SQL_BIND_PARAM_CAP / 5).enumerate() {
                let mut params = Vec::with_capacity(chunks.len() * 5);
                for (offset, bytes) in chunks.iter().enumerate() {
                    let bytes = bytes.as_ref();
                    let index = page * (SQL_BIND_PARAM_CAP / 5) + offset;
                    params.push(SqlParam::Blob(owner.encode().to_vec()));
                    params.push(SqlParam::Integer(i64::try_from(index).map_err(storage_error)?));
                    let bounds = bytes.len() >= 92 && &bytes[..4] == b"EIS1";
                    params.push(if bounds { SqlParam::Blob(bytes[44..60].to_vec()) } else { SqlParam::Null });
                    params.push(if bounds { SqlParam::Blob(bytes[60..76].to_vec()) } else { SqlParam::Null });
                    params.push(SqlParam::Blob(bytes.to_vec()));
                }
                self.exec(
                    &format!("INSERT INTO v3_set_chunks(owner_key,chunk,first_id,last_id,bytes) VALUES {}", vec!["(?,?,?,?,?)"; chunks.len()].join(",")),
                    &params,
                )?;
            }
            Ok(())
        }).map_err(storage_error)?
    }

    pub fn get_chunk(&self, owner: OwnerKey, chunk: u32) -> Result<Option<Vec<u8>>> {
        let sql = "SELECT bytes FROM v3_set_chunks WHERE owner_key=? AND chunk=?";
        let before = super::store::read_count(self.rows);
        let mut rows = self
            .rows
            .counting()
            .query_typed::<ChunkRow>(
                sql,
                &[
                    SqlParam::Blob(owner.encode().to_vec()),
                    SqlParam::Integer(i64::from(chunk)),
                ],
            )
            .map_err(storage_error)?;
        super::store::note_reads(self.rows, sql, before);
        let bytes = rows.pop().map(|row| row.into_inner().bytes);
        #[cfg(feature = "test-hooks")]
        if let Some(bytes) = &bytes {
            self.rows
                .counting()
                .counters()
                .phases
                .count_cleanup_chunk(bytes.len());
        }
        Ok(bytes)
    }

    pub fn delete_set(&self, owner: OwnerKey) -> Result<()> {
        self.exec(
            "DELETE FROM v3_set_chunks WHERE owner_key=?",
            &[SqlParam::Blob(owner.encode().to_vec())],
        )?;
        Ok(())
    }
}
