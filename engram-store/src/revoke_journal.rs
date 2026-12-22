use crate::{
    fixed_bytes, store_conflict, EngramStore, EngramStoreError, Migration, RotationWalRow,
    RotationWalState,
};
use rusqlite::{params, OptionalExtension};

pub(crate) const MIGRATION: Migration = Migration {
    version: 67,
    statements: r#"
    CREATE TABLE revoke_journal (
        id BLOB PRIMARY KEY CHECK(length(id) = 32),
        account_id BLOB NOT NULL CHECK(length(account_id) = 16),
        target BLOB NOT NULL CHECK(length(target) = 16),
        attempts BLOB NOT NULL CHECK(length(attempts) > 0),
        derivation_seed BLOB CHECK(derivation_seed IS NULL OR length(derivation_seed) = 32),
        decline_rotation INTEGER NOT NULL CHECK(decline_rotation IN (0,1)),
        capacity_blocked INTEGER NOT NULL DEFAULT 0 CHECK(capacity_blocked IN (0,1)),
        completed_decline BLOB CHECK(completed_decline IS NULL OR (decline_rotation = 1 AND length(completed_decline) = 32)),
        CHECK(decline_rotation = (derivation_seed IS NULL))
    ) STRICT;
    CREATE UNIQUE INDEX one_pending_revoke ON revoke_journal((1)) WHERE completed_decline IS NULL;
    "#,
};

pub(crate) const SUPERSEDED_MIGRATION: Migration = Migration {
    version: 71,
    statements: r#"
    ALTER TABLE revoke_journal ADD COLUMN superseded INTEGER NOT NULL DEFAULT 0
        CHECK(superseded IN (0,1) AND (superseded = 0 OR decline_rotation = 0));
    DROP INDEX one_pending_revoke;
    CREATE UNIQUE INDEX one_pending_revoke ON revoke_journal((1))
        WHERE completed_decline IS NULL AND superseded=0;
    "#,
};

pub(crate) const RECOVERY_SEAL_MIGRATION: Migration = Migration {
    version: 80,
    statements: r#"
    ALTER TABLE revoke_journal ADD COLUMN seal_format INTEGER CHECK(seal_format IN (1, 2));
    ALTER TABLE revoke_journal ADD COLUMN recovery_key_id BLOB
        CHECK(CASE seal_format WHEN 2 THEN recovery_key_id IS NOT NULL AND length(recovery_key_id) = 16
                              ELSE recovery_key_id IS NULL END);
    ALTER TABLE rotation_wal ADD COLUMN seal_format INTEGER CHECK(seal_format IN (1, 2));
    ALTER TABLE rotation_wal ADD COLUMN recovery_key_id BLOB
        CHECK(CASE seal_format WHEN 2 THEN recovery_key_id IS NOT NULL AND length(recovery_key_id) = 16
                              ELSE recovery_key_id IS NULL END);
    "#,
};

#[derive(Debug, PartialEq, Eq)]
pub struct RevokeJournal {
    /// Digest of the first signed revoke, unchanged when its parent moves.
    pub id: [u8; 32],
    pub account_id: [u8; 16],
    pub target: [u8; 16],
    pub attempts: Vec<Vec<u8>>,
    /// As in `rotation_wal.derivation_seed`, this is a non-secret input, not
    /// the key to the pseudorandom function. Deriving the backup master key,
    /// recovery signing seed and code requires the device signing seed held
    /// in the vault; the data in this row alone cannot reproduce them.
    pub derivation_seed: Option<[u8; 32]>,
    pub seal_format: Option<u8>,
    pub recovery_key_id: Option<[u8; 16]>,
    pub decline_rotation: bool,
    pub capacity_blocked: bool,
}

// Length-prefix each signed record so replacing the head can append a witness
// without decoding or reserializing the previously signed bytes.
fn encode_attempt(wire: &[u8]) -> Result<Vec<u8>, EngramStoreError> {
    let length = u32::try_from(wire.len())
        .ok()
        .filter(|length| *length != 0)
        .ok_or_else(|| EngramStoreError::InvalidData("invalid revoke witness length".into()))?;
    let mut framed = length.to_le_bytes().to_vec();
    framed.extend_from_slice(wire);
    Ok(framed)
}

fn decode_attempts(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>, EngramStoreError> {
    let invalid = || EngramStoreError::InvalidData("malformed revoke journal attempts".into());
    let mut attempts = Vec::new();
    while !bytes.is_empty() {
        let (length, rest) = bytes.split_first_chunk::<4>().ok_or_else(invalid)?;
        let length = u32::from_le_bytes(*length) as usize;
        if length == 0 || length > rest.len() {
            return Err(invalid());
        }
        let (wire, rest) = rest.split_at(length);
        attempts.push(wire.to_vec());
        bytes = rest;
    }
    if attempts.is_empty() {
        return Err(invalid());
    }
    Ok(attempts)
}

impl EngramStore {
    pub fn put_rotation_wal(&self, row: &RotationWalRow) -> Result<(), EngramStoreError> {
        let new_epoch = i64::from(row.new_epoch);
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO rotation_wal
                 (id,derivation_seed,new_epoch,control_record,state,updated_at,seal_format,recovery_key_id)
                 VALUES(1,?1,?2,?3,?4,unixepoch(),?5,?6)",
                params![
                    row.derivation_seed,
                    new_epoch,
                    row.control_record,
                    row.state.as_str(),
                    row.seal_format,
                    row.recovery_key_id,
                ],
            )?;
            Ok(())
        })?;
        match self.rotation_wal()? {
            Some(existing) if existing == *row => Ok(()),
            Some(_) => Err(EngramStoreError::InvalidData(
                "rotation WAL is already bound to different material or state".into(),
            )),
            None => Err(EngramStoreError::InvalidData(
                "rotation WAL insert disappeared".into(),
            )),
        }
    }

    pub fn rotation_wal(&self) -> Result<Option<RotationWalRow>, EngramStoreError> {
        let raw = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT derivation_seed,new_epoch,control_record,state,seal_format,recovery_key_id
                 FROM rotation_wal WHERE id=1",
                [],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get(4)?,
                        row.get::<_, Option<Vec<u8>>>(5)?,
                    ))
                },
            )
            .optional()
        })?;
        raw.map(
            |(derivation_seed, new_epoch, control_record, state, seal_format, recovery_key_id)| {
                let new_epoch = u32::try_from(new_epoch).map_err(|_| {
                    EngramStoreError::InvalidData("invalid rotation WAL epoch".into())
                })?;
                let state = RotationWalState::parse(&state).ok_or_else(|| {
                    EngramStoreError::InvalidData("invalid rotation WAL state".into())
                })?;
                Ok(RotationWalRow {
                    derivation_seed: fixed_bytes(derivation_seed, "rotation derivation seed")?,
                    new_epoch,
                    control_record,
                    state,
                    seal_format,
                    recovery_key_id: recovery_key_id
                        .map(|id| fixed_bytes(id, "rotation recovery key id"))
                        .transpose()?,
                })
            },
        )
        .transpose()
    }

    pub fn advance_rotation_wal(
        &self,
        derivation_seed: [u8; 32],
        next: RotationWalState,
    ) -> Result<(), EngramStoreError> {
        // The update below compares both the seed and the observed state, so a
        // stale snapshot refuses instead of overwriting a concurrent transition.
        let current = self
            .rotation_wal()?
            .ok_or_else(|| EngramStoreError::InvalidData("rotation WAL row is absent".into()))?;
        if current.derivation_seed != derivation_seed {
            return Err(EngramStoreError::InvalidData(
                "rotation WAL seed changed".into(),
            ));
        }
        if current.state == next {
            return Ok(());
        }
        if !current.state.can_advance(next) {
            return Err(EngramStoreError::InvalidData(format!(
                "invalid rotation WAL transition {} -> {}",
                current.state.as_str(),
                next.as_str()
            )));
        }
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE rotation_wal SET state=?1,updated_at=unixepoch()
                 WHERE id=1 AND derivation_seed=?2 AND state=?3",
                params![next.as_str(), derivation_seed, current.state.as_str()],
            )?;
            if changed != 1 {
                return Err(store_conflict("rotation WAL changed during transition"));
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Discard confirmations for the replaced code, but keep signed records
    /// needed to finish a recovery already in progress.
    pub fn clear_superseded_recovery_code(
        &self,
        account_id: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM pending_recovery_confirm WHERE id=1 AND account_id=?1
                    AND reset_record IS NULL AND rekey_record IS NULL",
                [account_id],
            )?;
            conn.execute(
                "DELETE FROM recovery_code_record WHERE account_id=?1",
                [account_id],
            )?;
            Ok(())
        })
    }

    pub fn revoke_journal(&self) -> Result<Option<RevokeJournal>, EngramStoreError> {
        let raw = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT id,account_id,target,attempts,derivation_seed,decline_rotation,capacity_blocked,
                        seal_format,recovery_key_id
                 FROM revoke_journal WHERE completed_decline IS NULL AND superseded=0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get::<_, Vec<u8>>(3)?, row.get::<_, Option<Vec<u8>>>(4)?, row.get(5)?, row.get(6)?, row.get(7)?, row.get::<_, Option<Vec<u8>>>(8)?)),
            ).optional()
        })?;
        raw.map(
            |(
                id,
                account,
                target,
                attempts,
                seed,
                decline_rotation,
                capacity_blocked,
                seal_format,
                recovery_key_id,
            )| {
                Ok(RevokeJournal {
                    id: fixed_bytes(id, "revoke journal id")?,
                    account_id: fixed_bytes(account, "revoke account")?,
                    target: fixed_bytes(target, "revoke target")?,
                    attempts: decode_attempts(&attempts)?,
                    derivation_seed: seed
                        .map(|seed| fixed_bytes(seed, "revoke derivation seed"))
                        .transpose()?,
                    decline_rotation,
                    capacity_blocked,
                    seal_format,
                    recovery_key_id: recovery_key_id
                        .map(|id| fixed_bytes(id, "revoke recovery key id"))
                        .transpose()?,
                })
            },
        )
        .transpose()
    }

    pub fn put_revoke_journal(&self, row: &RevokeJournal) -> Result<(), EngramStoreError> {
        let attempts = row
            .attempts
            .iter()
            .map(|wire| encode_attempt(wire))
            .collect::<Result<Vec<_>, _>>()?
            .concat();
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO revoke_journal(id,account_id,target,attempts,derivation_seed,decline_rotation,seal_format,recovery_key_id)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![row.id, row.account_id, row.target, attempts, row.derivation_seed, row.decline_rotation, row.seal_format, row.recovery_key_id],
            )?;
            Ok(())
        })
    }

    pub fn append_revoke_attempt(&self, id: [u8; 32], wire: &[u8]) -> Result<(), EngramStoreError> {
        let framed = encode_attempt(wire)?;
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE revoke_journal SET attempts=CAST(attempts || ?2 AS BLOB)
                 WHERE id=?1 AND completed_decline IS NULL AND superseded=0",
                params![id, framed],
            )?;
            if changed != 1 {
                return Err(store_conflict("revoke journal changed or is absent"));
            }
            Ok(())
        })
    }

    /// Bind a pending revoke's key rotation to a vault recovery key, with a new
    /// seed. The seed is what recreates the new backup key, so this refuses
    /// while a rotation signed from the old one exists: that record may still
    /// reach the account. A caller that has proven it can't passes it as
    /// `dropped`, and it goes in the same transaction.
    pub fn replace_revoke_recovery_key(
        &self,
        id: [u8; 32],
        previous_seed: [u8; 32],
        next_seed: [u8; 32],
        recovery_key_id: [u8; 16],
        dropped: Option<&RotationWalRow>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if let Some(wal) = dropped {
                let changed = conn.execute(
                    "DELETE FROM rotation_wal WHERE id=1 AND state='PREPARED'
                     AND derivation_seed=?1 AND control_record=?2",
                    params![previous_seed, wal.control_record],
                )?;
                if changed != 1 {
                    return Err(store_conflict("prepared rotation WAL changed or is absent"));
                }
            }
            let changed = conn.execute(
                "UPDATE revoke_journal SET derivation_seed=?3,seal_format=2,recovery_key_id=?4
                 WHERE id=?1 AND derivation_seed=?2
                   AND completed_decline IS NULL AND superseded=0
                   AND NOT EXISTS (SELECT 1 FROM rotation_wal)",
                params![id, previous_seed, next_seed, recovery_key_id],
            )?;
            if changed != 1 {
                return Err(store_conflict(
                    "revoke journal changed or its rotation is already signed",
                ));
            }
            Ok(())
        })
    }

    pub fn block_revoke_at_capacity(&self, id: [u8; 32]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("UPDATE revoke_journal SET capacity_blocked=1 WHERE id=?1 AND completed_decline IS NULL AND superseded=0", [id])?;
            Ok(())
        })
    }

    pub fn complete_declined_revoke(
        &self,
        id: [u8; 32],
        committed_digest: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE revoke_journal SET completed_decline=?2
                 WHERE id=?1 AND completed_decline IS NULL AND decline_rotation=1",
                params![id, committed_digest],
            )?;
            if changed != 1 {
                return Err(store_conflict(
                    "declined revoke journal changed or is absent",
                ));
            }
            Ok(())
        })
    }

    pub fn declined_revokes(
        &self,
        account_id: [u8; 16],
    ) -> Result<Vec<[u8; 32]>, EngramStoreError> {
        let raw = self.inner.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT completed_decline FROM revoke_journal WHERE account_id=?1 AND completed_decline IS NOT NULL",
            )?;
            let rows = statement.query_map([account_id], |row| row.get::<_, Vec<u8>>(0))?;
            rows.collect::<Result<Vec<_>, _>>()
        })?;
        Ok(raw
            .into_iter()
            .map(|digest| fixed_bytes(digest, "declined revoke digest"))
            .collect::<Result<_, _>>()?)
    }

    pub fn abandon_revoke(&self, id: [u8; 32]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                 "DELETE FROM revoke_journal WHERE id=?1 AND completed_decline IS NULL AND superseded=0",
                [id],
            )?;
            Ok(())
        })
    }

    pub fn rebase_revoke_rotation(
        &self,
        previous: &RotationWalRow,
        record: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE rotation_wal SET control_record=?1,updated_at=unixepoch()
                 WHERE id=1 AND state='PREPARED' AND derivation_seed=?2 AND control_record=?3",
                params![record, previous.derivation_seed, previous.control_record],
            )?;
            if changed != 1 {
                return Err(store_conflict("prepared rotation WAL changed or is absent"));
            }
            Ok(())
        })
    }

    /// Retain the landed revoke, but retire its pending slot and the exact
    /// prepared rotation together so a restart cannot retry the displaced key.
    pub fn supersede_revoke_rotation(
        &self,
        id: [u8; 32],
        derivation_seed: [u8; 32],
        wal: Option<&RotationWalRow>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if let Some(wal) = wal {
                let changed = conn.execute(
                    "DELETE FROM rotation_wal WHERE id=1 AND state='PREPARED'
                     AND derivation_seed=?1 AND new_epoch=?2 AND control_record=?3",
                    params![derivation_seed, wal.new_epoch, wal.control_record],
                )?;
                if changed != 1 {
                    return Err(store_conflict(
                        "superseded rotation WAL changed or is absent",
                    ));
                }
            }
            let changed = conn.execute(
                "UPDATE revoke_journal SET superseded=1
                 WHERE id=?1 AND derivation_seed=?2 AND completed_decline IS NULL AND superseded=0
                   AND NOT EXISTS (SELECT 1 FROM rotation_wal)",
                params![id, derivation_seed],
            )?;
            if changed != 1 {
                return Err(store_conflict(
                    "superseded revoke journals changed or are absent",
                ));
            }
            Ok(())
        })
    }

    pub fn finish_revoke_rotation(
        &self,
        id: [u8; 32],
        derivation_seed: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let rotation = conn.execute(
                "DELETE FROM rotation_wal WHERE id=1 AND derivation_seed=?1 AND state='APPLIED'",
                [derivation_seed],
            )?;
            let revoke = conn.execute(
                "DELETE FROM revoke_journal WHERE id=?1 AND derivation_seed=?2 AND completed_decline IS NULL AND superseded=0",
                params![id, derivation_seed],
            )?;
            if rotation != 1 || revoke != 1 {
                return Err(store_conflict("applied revoke rotation journals changed or are absent"));
            }
            Ok(())
        })
    }

    pub fn clear_rotation_wal(&self, derivation_seed: [u8; 32]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "DELETE FROM rotation_wal WHERE id=1 AND derivation_seed=?1",
                params![derivation_seed],
            )?;
            if changed != 1 {
                return Err(store_conflict("rotation WAL seed changed or is absent"));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::{descriptor_at, store_dir},
        MIGRATIONS,
    };

    #[test]
    fn a_revoke_takes_another_recovery_key_only_before_its_rotation_is_signed() {
        let dir = store_dir();
        let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
        let mut revoke = RevokeJournal {
            id: [1; 32],
            account_id: [2; 16],
            target: [3; 16],
            attempts: vec![vec![4]],
            derivation_seed: Some([5; 32]),
            seal_format: Some(1),
            recovery_key_id: None,
            decline_rotation: false,
            capacity_blocked: false,
        };
        store.put_revoke_journal(&revoke).unwrap();
        let replace = |from, to, key, dropped| {
            store.replace_revoke_recovery_key([1; 32], from, to, key, dropped)
        };
        assert!(replace([9; 32], [7; 32], [8; 16], None).is_err());
        assert_eq!(store.revoke_journal().unwrap().unwrap(), revoke);
        replace([5; 32], [7; 32], [8; 16], None).unwrap();
        revoke.derivation_seed = Some([7; 32]);
        revoke.seal_format = Some(2);
        revoke.recovery_key_id = Some([8; 16]);
        assert_eq!(store.revoke_journal().unwrap().unwrap(), revoke);

        let wal = RotationWalRow {
            derivation_seed: [7; 32],
            new_epoch: 1,
            control_record: vec![1],
            state: RotationWalState::Prepared,
            seal_format: Some(2),
            recovery_key_id: Some([8; 16]),
        };
        store.put_rotation_wal(&wal).unwrap();
        let another = RotationWalRow {
            control_record: vec![2],
            ..wal.clone()
        };
        for dropped in [None, Some(&another)] {
            assert!(replace([7; 32], [5; 32], [6; 16], dropped).is_err());
        }
        assert_eq!(store.revoke_journal().unwrap().unwrap(), revoke);
        assert_eq!(store.rotation_wal().unwrap().unwrap(), wal);

        // The exact prepared rotation goes together with the old seed, but
        // never one that is known to have landed.
        replace([7; 32], [5; 32], [6; 16], Some(&wal)).unwrap();
        revoke.derivation_seed = Some([5; 32]);
        revoke.recovery_key_id = Some([6; 16]);
        assert_eq!(store.revoke_journal().unwrap().unwrap(), revoke);
        assert!(store.rotation_wal().unwrap().is_none());
        let landed = RotationWalRow {
            derivation_seed: [5; 32],
            ..wal.clone()
        };
        store.put_rotation_wal(&landed).unwrap();
        store
            .advance_rotation_wal([5; 32], RotationWalState::RecordCommitted)
            .unwrap();
        assert!(replace([5; 32], [7; 32], [8; 16], Some(&landed)).is_err());
        assert_eq!(store.revoke_journal().unwrap().unwrap(), revoke);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn recovery_seal_migration_preserves_legacy_rows_and_old_open() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        assert_eq!(RECOVERY_SEAL_MIGRATION.version, 80);
        let through_78 =
            &MIGRATIONS[..MIGRATIONS.partition_point(|migration| migration.version <= 78)];
        let through_79 =
            &MIGRATIONS[..MIGRATIONS.partition_point(|migration| migration.version <= 79)];
        assert_eq!(through_78.last().unwrap().version, 78);
        assert_eq!(through_79.last().unwrap().version, 79);
        let old = EngramStore::open_with_chain(&descriptor, through_78).unwrap();
        assert_eq!(old.schema_head().unwrap(), 78);
        let seed = [6u8; 32];
        old.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO revoke_journal(id,account_id,target,attempts,derivation_seed,decline_rotation)
                 VALUES(zeroblob(32),zeroblob(16),zeroblob(16),x'0100000005',?1,0)",
                [seed],
            )?;
            conn.execute(
                "INSERT INTO rotation_wal(id,derivation_seed,new_epoch,control_record,state,updated_at)
                 VALUES(1,?1,1,x'04','PREPARED',unixepoch())",
                [seed],
            )?;
            Ok(())
        }).unwrap();
        drop(old);
        let new = EngramStore::open(&descriptor).unwrap();
        let upgraded_head = new.schema_head().unwrap();
        assert!(upgraded_head >= 80);
        let account = [3; 16];
        assert_eq!(new.adopted_credit_wipe_at(account).unwrap(), None);
        assert!(new.adopt_credit_wipe(account, 7_000).unwrap());
        let mut revoke = new.revoke_journal().unwrap().unwrap();
        let mut rotation = new.rotation_wal().unwrap().unwrap();
        assert_eq!((revoke.seal_format, revoke.recovery_key_id), (None, None));
        assert_eq!(
            (rotation.seal_format, rotation.recovery_key_id),
            (None, None)
        );
        new.abandon_revoke(revoke.id).unwrap();
        new.clear_rotation_wal(seed).unwrap();
        revoke.seal_format = Some(2);
        revoke.recovery_key_id = Some([9; 16]);
        rotation.seal_format = revoke.seal_format;
        rotation.recovery_key_id = revoke.recovery_key_id;
        new.put_revoke_journal(&revoke).unwrap();
        new.put_rotation_wal(&rotation).unwrap();
        assert_eq!(new.revoke_journal().unwrap(), Some(revoke));
        assert_eq!(new.rotation_wal().unwrap(), Some(rotation));
        drop(new);

        let old = EngramStore::open_with_chain(&descriptor, through_79).unwrap();
        assert_eq!(old.schema_head().unwrap(), upgraded_head);
        assert_eq!(old.adopted_credit_wipe_at(account).unwrap(), Some(7_000));
        old.inner.with_conn(|conn| {
            let legacy_attempts: Vec<u8> = conn.query_row(
                "SELECT attempts FROM revoke_journal WHERE completed_decline IS NULL AND superseded=0",
                [], |row| row.get(0),
            )?;
            let legacy_record: Vec<u8> = conn.query_row(
                "SELECT control_record FROM rotation_wal WHERE id=1", [], |row| row.get(0),
            )?;
            assert_eq!(legacy_attempts, [1, 0, 0, 0, 5]);
            assert_eq!(legacy_record, [4]);
            Ok(())
        }).unwrap();
        drop(old);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
