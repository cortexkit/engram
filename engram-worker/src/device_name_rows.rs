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
        self.read_device_names(
            "SELECT device,epoch,sealed FROM v3_device_names ORDER BY device",
            &[],
        )
    }

    pub(crate) fn read_device_names(
        &self,
        query: &str,
        args: &[SqlParam],
    ) -> R<Vec<DeviceNameRecord>> {
        let rows = match self.counting().query_typed::<NameRow>(query, args) {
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

    /// Drop the names of computers that nobody needs any more. The name of a
    /// removed computer stays as long as the account holds a backup of it,
    /// because a person can still restore or delete that backup and has to know
    /// whose it is. Every step that takes a computer off the list or removes
    /// its last backup calls this or `forget_device_name` in its transaction.
    pub(crate) fn remove_unused_device_names(&self) -> R<()> {
        const UNLISTED: &str =
            "DELETE FROM v3_device_names WHERE device NOT IN (SELECT device FROM v2_roster)";
        match self.delete_device_names(
            &format!("{UNLISTED} AND NOT EXISTS (SELECT 1 FROM v3_generations g WHERE g.device=v3_device_names.device)"),
            &[],
        ) {
            // An account from before v3 has no such backups.
            Err(RowsError::Storage(error)) if error.contains("no such table: v3_generations") => {
                self.delete_device_names(UNLISTED, &[])
            }
            done => done,
        }
    }

    /// The same for one computer, right after some of its backups were removed.
    pub(crate) fn forget_device_name(&self, device: [u8; 16]) -> R<()> {
        self.delete_device_names(
            "DELETE FROM v3_device_names WHERE device=?1 AND NOT EXISTS (SELECT 1 FROM v3_generations WHERE device=?1) AND NOT EXISTS (SELECT 1 FROM v2_roster WHERE device=?1)",
            &[SqlParam::Blob(device.to_vec())],
        )
    }

    fn delete_device_names(&self, sql: &str, params: &[SqlParam]) -> R<()> {
        match self.counting().exec_direct(sql, params) {
            Ok(_) => Ok(()),
            // The first name creates the table.
            Err(error) if error.contains("no such table: v3_device_names") => Ok(()),
            Err(error) => Err(RowsError::Storage(error)),
        }
    }
}
