use super::{RowsError, SqlBackend, SqlParam, SqlRows, R};
use serde::Deserialize;

// Purge and account erasure empty v2 tables. A backup wipe keeps the roster
// and the account keys that identify its computers.
pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v2_backup_account_keys (device BLOB PRIMARY KEY, key_id BLOB NOT NULL)";

impl<B: SqlBackend> SqlRows<B> {
    pub(crate) fn backup_account_key(&self, device: [u8; 16]) -> R<Option<[u8; 16]>> {
        #[derive(Deserialize)]
        struct KeyRow {
            #[serde(with = "serde_bytes")]
            key_id: Vec<u8>,
        }
        self.counting()
            .query_typed::<KeyRow>(
                "SELECT key_id FROM v2_backup_account_keys WHERE device=?",
                &[SqlParam::Blob(device.to_vec())],
            )
            .map_err(RowsError::Storage)?
            .into_iter()
            .next()
            .map(|row| {
                row.into_inner()
                    .key_id
                    .try_into()
                    .map_err(|_| RowsError::Storage("invalid stored backup account key".into()))
            })
            .transpose()
    }

    pub(crate) fn save_backup_account_key(
        &self,
        device: [u8; 16],
        signer: [u8; 32],
        generation: u32,
        previous: Option<[u8; 16]>,
        key: [u8; 16],
    ) -> R<()> {
        // The RPC can yield to roster changes or another successful mint. Do
        // not restore a removed binding or overwrite a key saved in the meantime.
        let current_device =
            "EXISTS (SELECT 1 FROM v2_roster_keys k JOIN v2_roster r ON r.device=k.device \
            WHERE k.device=?1 AND k.pubkey=?3) AND EXISTS (SELECT 1 FROM v2_registers \
            WHERE id=1 AND account_generation=?4 AND purging=0)";
        let mut args = vec![
            SqlParam::Blob(device.to_vec()),
            SqlParam::Blob(key.to_vec()),
            SqlParam::Blob(signer.to_vec()),
            SqlParam::Integer(generation.into()),
        ];
        let sql = if let Some(previous) = previous {
            args.push(SqlParam::Blob(previous.to_vec()));
            format!("UPDATE v2_backup_account_keys SET key_id=?2 WHERE device=?1 AND key_id=?5 AND {current_device}")
        } else {
            format!("INSERT INTO v2_backup_account_keys(device,key_id) SELECT ?1,?2 WHERE {current_device} ON CONFLICT(device) DO NOTHING")
        };
        self.counting()
            .exec_direct(&sql, &args)
            .map_err(RowsError::Storage)?;
        Ok(())
    }

    pub(super) fn remove_unlisted_backup_account_keys(&self) -> R<()> {
        self.counting()
            .exec_direct(
                "DELETE FROM v2_backup_account_keys WHERE device NOT IN (SELECT device FROM v2_roster)",
                &[],
            )
            .map_err(RowsError::Storage)?;
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::super::{
        AccountRows, CountingSql, Effect, InstanceGauge, Registers, RequestCounters,
        RosterKeyBinding, RosterState,
    };
    use super::*;
    use crate::test_sqlite::Sqlite;
    use std::sync::Arc;

    #[test]
    fn a_late_account_key_save_cannot_revive_a_removed_or_overwrite_a_newer_binding() {
        let mut rows = SqlRows::new(CountingSql::new(
            Arc::new(Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("backup keys".into()))),
        ));
        let device = [1; 16];
        let other = [2; 16];
        let signer = [3; 32];
        let other_signer = [4; 32];
        let key = [5; 16];
        let other_key = [6; 16];
        let replace_roster = |devices| Effect::UpdateRoster(RosterState { devices });
        rows.apply(&[
            Effect::UpdateRegisters(Registers::default()),
            replace_roster(vec![device, other]),
        ])
        .unwrap();
        rows.replace_roster_bindings(&[
            RosterKeyBinding {
                device,
                pubkey: signer,
            },
            RosterKeyBinding {
                device: other,
                pubkey: other_signer,
            },
        ])
        .unwrap();
        rows.save_backup_account_key(device, signer, 0, None, key)
            .unwrap();
        rows.save_backup_account_key(other, other_signer, 0, None, other_key)
            .unwrap();
        rows.save_backup_account_key(device, signer, 0, None, other_key)
            .unwrap();
        assert_eq!(rows.backup_account_key(device).unwrap(), Some(key));
        // This request still saw an older key than the one saved now.
        rows.save_backup_account_key(device, signer, 0, Some([7; 16]), other_key)
            .unwrap();
        assert_eq!(rows.backup_account_key(device).unwrap(), Some(key));
        rows.save_backup_account_key(device, signer, 0, Some(key), [8; 16])
            .unwrap();
        assert_eq!(rows.backup_account_key(device).unwrap(), Some([8; 16]));
        rows.apply(&[replace_roster(vec![other])]).unwrap();
        assert_eq!(rows.backup_account_key(device).unwrap(), None);
        assert_eq!(rows.backup_account_key(other).unwrap(), Some(other_key));
        rows.save_backup_account_key(device, signer, 0, None, key)
            .unwrap();
        assert_eq!(rows.backup_account_key(device).unwrap(), None);
    }
}
