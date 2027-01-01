//! The library makes sure that settling changes no promise. Settling has to add
//! rows to the guarded tables, so this does the same for them, except for the
//! chats and backups that were settled.

use std::collections::{BTreeMap, BTreeSet};

use cortexkit_store::repair::{refusal, Missing, RepairRefusal};
use engram_core::session_index::RunningSha256;
use rusqlite::{types::ValueRef, Connection};

use super::{
    failed,
    tables::{entry, Group},
    Session,
};

/// Whom a row belongs to.
enum Owner {
    Chat,
    /// By the part of a chat that it is about.
    Part,
    Backup,
}

const GUARDED: &[(&str, Owner)] = &[
    ("generation_retirement_tombstones", Owner::Backup),
    ("session_fragment_checkpoints", Owner::Part),
    ("session_fragment_parts", Owner::Chat),
    ("session_local_only_floors", Owner::Chat),
    ("session_lost_prefixes", Owner::Chat),
    ("session_unexplained_prefix_records", Owner::Chat),
];

/// The chats and backups whose rows may change.
#[derive(Default)]
pub(super) struct Settling {
    pub(super) chats: BTreeSet<Session>,
    pub(super) backups: BTreeSet<u64>,
}

/// One digest over the rows of each owner in each guarded table.
pub(super) struct Snapshot(BTreeMap<(&'static str, Vec<u8>), [u8; 32]>);

/// A guarded table that misses something, or has a row in doubt, ends the repair
/// like a promise.
pub(super) fn check_whole(missing: &[Missing]) -> Result<(), RepairRefusal> {
    let broken = missing
        .iter()
        .find(|one| matches!(entry(&one.table), Some((_, Group::Guarded))));
    let Some(one) = broken else {
        return Ok(());
    };
    let misses = !(one.ranges.is_empty() && one.key_ranges.is_empty() && one.rows.is_empty());
    Err(RepairRefusal::new(
        if misses {
            refusal::PROMISE_MISSING
        } else {
            refusal::PROMISE_IN_DOUBT
        },
        Some(&one.table),
        "nobody can say what the loss of a row of this table means",
    ))
}

impl Snapshot {
    pub(super) fn take(conn: &Connection) -> rusqlite::Result<Self> {
        let mut digests = BTreeMap::new();
        for (table, owner) in GUARDED {
            let owner = match owner {
                Owner::Chat => "t.session_ref".to_owned(),
                Owner::Part => {
                    "(SELECT p.session_ref FROM session_fragment_parts p WHERE p.part=t.part)"
                        .to_owned()
                }
                Owner::Backup => "t.device_seq".to_owned(),
            };
            let mut query = conn.prepare(&format!("SELECT {owner},t.* FROM {table} t"))?;
            let columns = query.column_count();
            let mut rows = query.query([])?;
            // The order of rows means nothing, so it isn't part of what is compared.
            let mut found: BTreeMap<Vec<u8>, BTreeSet<[u8; 32]>> = BTreeMap::new();
            while let Some(row) = rows.next()? {
                let mut digest = RunningSha256::new();
                for column in 1..columns {
                    add(&mut digest, row.get_ref(column)?);
                }
                let mut owner = RunningSha256::new();
                add(&mut owner, row.get_ref(0)?);
                found
                    .entry(owner.finish().to_vec())
                    .or_default()
                    .insert(digest.finish());
            }
            for (owner, rows) in found {
                let mut digest = RunningSha256::new();
                rows.iter().for_each(|row| digest.update(row));
                digests.insert((*table, owner), digest.finish());
            }
        }
        Ok(Self(digests))
    }

    /// Nothing but rows of `settling` may have changed since.
    pub(super) fn check(
        mut self,
        conn: &Connection,
        settling: &Settling,
    ) -> Result<(), RepairRefusal> {
        let mut now = Self::take(conn).map_err(failed)?;
        for (table, owner) in GUARDED {
            let settled: Vec<Vec<u8>> = match owner {
                Owner::Backup => settling
                    .backups
                    .iter()
                    .filter_map(|seq| i64::try_from(*seq).ok())
                    .map(|seq| owner_digest(ValueRef::Integer(seq)))
                    .collect(),
                Owner::Chat | Owner::Part => settling
                    .chats
                    .iter()
                    .map(|chat| owner_digest(ValueRef::Blob(chat)))
                    .collect(),
            };
            for owner in settled {
                let key = (*table, owner);
                self.0.remove(&key);
                now.0.remove(&key);
            }
        }
        if self.0 == now.0 {
            return Ok(());
        }
        let changed = self
            .0
            .iter()
            .find(|(key, digest)| now.0.get(*key) != Some(digest))
            .or_else(|| now.0.iter().find(|(key, _)| !self.0.contains_key(*key)));
        Err(RepairRefusal::new(
            refusal::PROMISE_CHANGED,
            changed.map(|((table, _), _)| *table),
            "settling has changed rows that belong to nothing that was settled",
        ))
    }
}

fn owner_digest(owner: ValueRef<'_>) -> Vec<u8> {
    let mut digest = RunningSha256::new();
    add(&mut digest, owner);
    digest.finish().to_vec()
}

fn add(digest: &mut RunningSha256, value: ValueRef<'_>) {
    let mut add = |kind: u8, bytes: &[u8]| {
        digest.update(&[kind]);
        digest.update(&(bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    };
    match value {
        ValueRef::Null => add(0, &[]),
        ValueRef::Integer(number) => add(1, &number.to_be_bytes()),
        ValueRef::Real(number) => add(2, &number.to_bits().to_be_bytes()),
        ValueRef::Text(text) => add(3, text),
        ValueRef::Blob(blob) => add(4, blob),
    }
}
