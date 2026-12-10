use super::{sql_i64, RowsError, SqlBackend, SqlParam, SqlRows, R};
use engram_core::device_name::DeviceNameRecord;
use serde::Deserialize;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v3_device_names (device BLOB PRIMARY KEY, epoch INTEGER NOT NULL, sealed BLOB NOT NULL, updated_at INTEGER NOT NULL) WITHOUT ROWID";

#[derive(Deserialize)]
struct NameRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    epoch: u32,
    #[serde(with = "serde_bytes")]
    sealed: Vec<u8>,
}

impl<B: SqlBackend> SqlRows<B> {
    pub(crate) fn device_names(&self) -> R<Vec<DeviceNameRecord>> {
        let rows = match self.counting().query_typed::<NameRow>(
            "SELECT device,epoch,sealed FROM v3_device_names ORDER BY device",
            &[],
        ) {
            Ok(rows) => rows,
            Err(error) if error.contains("no such table: v3_device_names") => return Ok(Vec::new()),
            Err(error) => return Err(RowsError::Storage(error)),
        };
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let NameRow {
                    device,
                    epoch,
                    sealed,
                } = row.into_inner();
                Some(DeviceNameRecord {
                    device: device.try_into().ok()?,
                    epoch,
                    sealed,
                })
            })
            .collect())
    }

    pub(crate) fn put_device_name(&self, record: &DeviceNameRecord, now: u64) -> R<()> {
        self.counting()
            .exec_direct(
                "INSERT INTO v3_device_names(device,epoch,sealed,updated_at) VALUES(?,?,?,?) ON CONFLICT(device) DO UPDATE SET epoch=excluded.epoch,sealed=excluded.sealed,updated_at=excluded.updated_at",
                &[
                    SqlParam::Blob(record.device.to_vec()),
                    SqlParam::Integer(record.epoch.into()),
                    SqlParam::Blob(record.sealed.clone()),
                    SqlParam::Integer(sql_i64(now)?),
                ],
            )
            .map_err(RowsError::Storage)?;
        Ok(())
    }

    pub(super) fn remove_unrostered_device_names(&self) -> R<()> {
        match self.counting().exec_direct(
            "DELETE FROM v3_device_names WHERE device NOT IN (SELECT device FROM v2_roster)",
            &[],
        ) {
            Ok(_) => Ok(()),
            Err(error) if error.contains("no such table: v3_device_names") => Ok(()),
            Err(error) => Err(RowsError::Storage(error)),
        }
    }
}
