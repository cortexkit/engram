use super::{fixed, RowsError, SqlBackend, SqlParam, SqlRows, R};
use serde::Deserialize;

/// First control-chain reader that can decode `DeleteGenerations`.
pub const DELETE_GENERATIONS_CONTROL_READER: u32 = 1;
/// First control-chain reader that can decode `RecoveryRenew`.
#[allow(dead_code)] // Some SQL integration tests import this module without the roster route.
pub const RECOVERY_RENEW_CONTROL_READER: u32 = 2;
/// First control-chain reader that can decode `RecoveryLock`.
#[allow(dead_code)] // Some SQL integration tests import this module without the roster route.
pub const RECOVERY_LOCK_CONTROL_READER: u32 = 3;
/// First reader that can recover chat records from a journal tail.
#[allow(dead_code)] // Some SQL integration tests import this module without journal routes.
pub const JOURNAL_TAIL_CONTROL_READER: u32 = 4;

// Side table: a roster rewrite must not drop reports for unchanged keys, and
// the previous Worker must still be able to read and write the roster rows.
pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v2_control_readers (pubkey BLOB PRIMARY KEY, control_reader INTEGER NOT NULL)";

impl<B: SqlBackend> SqlRows<B> {
    pub fn store_control_reader(&self, pubkey: [u8; 32], reader: Option<u32>) -> R<()> {
        let key = SqlParam::Blob(pubkey.to_vec());
        match reader {
            Some(reader) => self.counting().exec_direct(
                "INSERT INTO v2_control_readers (pubkey,control_reader) VALUES (?,?) \
                 ON CONFLICT(pubkey) DO UPDATE SET control_reader=excluded.control_reader",
                &[key, SqlParam::Integer(i64::from(reader))],
            ),
            // A successful legacy mint can come from a downgraded device.
            None => self
                .counting()
                .exec_direct("DELETE FROM v2_control_readers WHERE pubkey=?", &[key]),
        }
        .map_err(RowsError::Storage)?;
        Ok(())
    }

    #[allow(dead_code)] // The SQL integration tests import SqlRows without lifecycle routes.
    pub(crate) fn devices_below_delete_generations_reader(&self) -> R<Vec<[u8; 16]>> {
        self.devices_below_control_reader(DELETE_GENERATIONS_CONTROL_READER)
    }

    /// An unbound device or a device whose current key has not reported also blocks the append.
    pub(crate) fn devices_below_control_reader(&self, minimum: u32) -> R<Vec<[u8; 16]>> {
        let [devices] = self.devices_below_control_readers([minimum])?;
        Ok(devices)
    }

    /// The same for several minimums with one read of the roster.
    pub(crate) fn devices_below_control_readers<const N: usize>(
        &self,
        minimums: [u32; N],
    ) -> R<[Vec<[u8; 16]>; N]> {
        let highest = minimums.iter().copied().max().unwrap_or(0);
        let rows = self
            .counting()
            .query_typed::<ReaderRow>(
                "SELECT r.device,COALESCE(c.control_reader,0) AS control_reader FROM v2_roster r \
                 LEFT JOIN v2_roster_keys k ON k.device=r.device \
                 LEFT JOIN v2_control_readers c ON c.pubkey=k.pubkey \
                 WHERE COALESCE(c.control_reader,0)<? ORDER BY r.device",
                &[SqlParam::Integer(i64::from(highest))],
            )
            .map_err(RowsError::Storage)?;
        let mut below = [const { Vec::new() }; N];
        for row in rows {
            let device = fixed(row.device.clone(), "device")?;
            for (devices, minimum) in below.iter_mut().zip(minimums) {
                if row.control_reader < i64::from(minimum) {
                    devices.push(device);
                }
            }
        }
        Ok(below)
    }
}

#[derive(Deserialize)]
struct ReaderRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    /// 0 for an unbound device and for one that has not reported.
    control_reader: i64,
}
