use super::*;
use serde::Serialize;

/// Declaration order is refusal precedence, from highest to lowest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DeleteBlocker {
    Changed,
    Removing,
    Newest,
    InUse,
    HoldsLastCopy,
}

impl DeleteBlocker {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Removing => "removing",
            Self::Newest => "newest",
            Self::InUse => "in_use",
            Self::HoldsLastCopy => "holds_last_copy",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Changed => "restore_point_changed",
            Self::Removing => "restore_point_deleted",
            Self::Newest => "restore_point_is_newest",
            Self::InUse => "restore_point_in_use",
            Self::HoldsLastCopy => "restore_point_holds_last_copy",
        }
    }
}

/// Whether the account's current roster lists this computer. The caller's
/// transaction decides, so a computer that is on the roster when the signed
/// act lands is protected whatever the signer saw before.
fn on_roster<B: SqlBackend>(rows: &SqlRows<B>, device: Id) -> R<bool> {
    rows.device_enrolled(&device)
}

/// Whether nothing of `device` stays once the generations in `named` are gone.
/// One that is being removed already doesn't count.
fn takes_everything<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    named: &BTreeSet<u64>,
) -> R<bool> {
    #[derive(Deserialize)]
    struct Rank {
        rank: u64,
    }
    // One more than is named proves that something stays.
    let left = query::<_, Rank>(
        rows,
        "SELECT rank FROM v3_generations WHERE device=? AND state<>3 ORDER BY rank LIMIT ?",
        &[blob(device), number(named.len() as u64 + 1)?],
    )?;
    Ok(left.iter().all(|row| named.contains(&row.rank)))
}

/// Whether deleting the generations in `named` together may take the last copies
/// that they hold. A computer that was taken off the account never backs up
/// again, so no newer backup would ever release them. They still stay as long as
/// any backup of it does, so that something it had stopped backing up doesn't go
/// unnoticed with an old one. Only a deletion of everything it has takes them.
pub(super) fn may_take_last_copies<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    named: &BTreeSet<u64>,
) -> R<bool> {
    Ok(!on_roster(rows, device)? && takes_everything(rows, device, named)?)
}

/// What keeps one generation from being deleted by itself. An incomplete source
/// scan cannot establish that a generation is unused.
///
/// "Newest" protects a computer that will back up again, so it doesn't apply to
/// one that was taken off the account. The roster is read only for a head.
pub(super) fn delete_blocker<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: GenerationKey,
    manifest: &[u8],
    state: GenerationState,
    sources: Option<&BTreeSet<GenerationKey>>,
    legacy: impl FnOnce() -> R<Vec<Id>>,
) -> R<Option<DeleteBlocker>> {
    let store = super::super::store::SqlStore::existing(rows);
    Ok(if state == GenerationState::Removing {
        Some(DeleteBlocker::Removing)
    } else if store
        .head(key.device)
        .map_err(core_error)?
        .is_some_and(|id| id.as_slice() == manifest)
        && on_roster(rows, key.device)?
    {
        Some(DeleteBlocker::Newest)
    } else if sources.is_none_or(|sources| sources.contains(&key))
        || alarm_pages::live_pin(rows, key, rows.request_time())?
    {
        Some(DeleteBlocker::InUse)
    } else if alarm_pages::active_floor_with_legacy(rows, key, legacy)? {
        Some(DeleteBlocker::HoldsLastCopy)
    } else {
        None
    })
}

#[derive(Serialize)]
pub(crate) struct DeleteRefusal {
    code: &'static str,
    detail: DeleteDetail,
}

#[derive(Serialize)]
#[serde(untagged)]
enum DeleteDetail {
    Computers { computers: Vec<String> },
    Ranks { ranks: Vec<RankRefusal> },
}

#[derive(Serialize)]
struct RankRefusal {
    generation: u64,
    reason: &'static str,
}

#[derive(Deserialize)]
struct RankRow {
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    state: u8,
    quarantined_at: Option<u64>,
}

pub(crate) struct DeleteGenerations {
    pub(crate) device: Id,
    pub(crate) ranks: Vec<(u64, Id)>,
}

impl DeleteGenerations {
    /// Validate every rank before writing. The lifecycle transaction also
    /// appends the verified record and rolls back these writes if it cannot.
    pub(crate) fn apply<B: SqlBackend>(self, rows: &SqlRows<B>) -> R<Option<DeleteRefusal>> {
        super::super::admission_fence(rows).map_err(core_error)?;
        let computers = rows.devices_below_delete_generations_reader()?;
        if !computers.is_empty() {
            return Ok(Some(DeleteRefusal {
                code: "delete_not_supported_by_all_computers",
                detail: DeleteDetail::Computers {
                    computers: computers.iter().map(|id| crate::hex(id)).collect(),
                },
            }));
        }

        let sources = alarm_pages::sources(rows)?;
        let now = rows.request_time();
        let mut legacy = None;
        let mut refused = Vec::new();
        for &(rank, manifest) in &self.ranks {
            let key = GenerationKey {
                device: self.device,
                rank,
            };
            if let Some(reason) = first_blocker(rows, key, manifest, sources.as_ref(), &mut legacy)?
            {
                refused.push((rank, reason));
            }
        }
        let holds = |(_, reason): &(u64, DeleteBlocker)| *reason == DeleteBlocker::HoldsLastCopy;
        if refused.iter().any(holds) {
            let named = self.ranks.iter().map(|(rank, _)| *rank).collect();
            if may_take_last_copies(rows, self.device, &named)? {
                refused.retain(|row| !holds(row));
            }
        }
        if let Some(highest) = refused.iter().map(|(_, reason)| *reason).min() {
            let ranks = refused
                .into_iter()
                .map(|(generation, reason)| RankRefusal {
                    generation,
                    reason: reason.reason(),
                })
                .collect();
            return Ok(Some(DeleteRefusal {
                code: highest.code(),
                detail: DeleteDetail::Ranks { ranks },
            }));
        }

        if !on_roster(rows, self.device)? {
            release_removed_computer(rows, self.device, &self.ranks)?;
        }
        let scan = alarm_pages::scan_number(rows)?;
        for (rank, _) in self.ranks {
            transition(
                rows,
                GenerationKey {
                    device: self.device,
                    rank,
                },
                3,
                Some(scan),
            )?;
        }
        arm(rows, now)?;
        Ok(None)
    }
}

/// Let go of what else holds the named generations of a computer that is no
/// longer on the roster. Removal waits while an entry floor or the stored head
/// names a generation, and for this computer no later backup would move them.
///
/// The rows keep the shape every earlier Worker reads: a floor released at its
/// own rank, and a floors row without a head, as before a first publication.
fn release_removed_computer<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    ranks: &[(u64, Id)],
) -> R<()> {
    let named: BTreeSet<u64> = ranks.iter().map(|(rank, _)| *rank).collect();
    let mut legacy = legacy_floors(rows, device)?;
    let held: Vec<Id> = legacy
        .iter()
        .filter(|(_, floor)| named.contains(&floor.captured) && floor.captured != floor.released)
        .map(|(entry, _)| *entry)
        .collect();
    // A keyed row is newer than the legacy entry it masks.
    let masked = named_floor_rows(rows, device, &held)?;
    for entry in &held {
        let floor = legacy.remove(entry).ok_or_else(corrupt)?;
        if !masked.contains_key(entry) {
            let released = floor.captured;
            put_floor(rows, device, *entry, Floor { released, ..floor })?;
        }
    }
    if !held.is_empty() {
        write_legacy_floors(rows, device, &legacy)?;
    }
    for rank in &named {
        exec(
            rows,
            "UPDATE v3_entry_floors INDEXED BY v3_entry_floors_active_rank
             SET released=rank WHERE device=? AND rank=? AND rank<>released",
            &[blob(device), number(*rank)?],
        )?;
    }
    let head = super::super::store::SqlStore::existing(rows)
        .head(device)
        .map_err(core_error)?;
    if head.is_some_and(|head| ranks.iter().any(|(_, manifest)| *manifest == head)) {
        exec(
            rows,
            "UPDATE v3_floors SET head=NULL WHERE device=?",
            &[blob(device)],
        )?;
    }
    Ok(())
}

fn first_blocker<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: GenerationKey,
    manifest: Id,
    sources: Option<&BTreeSet<GenerationKey>>,
    legacy: &mut Option<BTreeMap<u64, Vec<Id>>>,
) -> R<Option<DeleteBlocker>> {
    // The Worker's SQL binding cannot address larger integer ranks.
    if key.rank > crate::rows_sql::MAX_SQL_INTEGER as u64 {
        return Ok(Some(DeleteBlocker::Changed));
    }
    let row = query::<_, RankRow>(
        rows,
        "SELECT manifest_id,state,quarantined_at FROM v3_generations WHERE device=? AND rank=?",
        &[blob(key.device), number(key.rank)?],
    )?
    .pop();
    let Some(row) = row.filter(|row| row.manifest_id == manifest) else {
        return Ok(Some(DeleteBlocker::Changed));
    };
    let state = generation_state(row.state, row.quarantined_at).map_err(core_error)?;
    delete_blocker(rows, key, &manifest, state, sources, || {
        // All ranks address one device. Decode its legacy block at most once,
        // and only if the keyed active-floor probe did not already block it.
        if legacy.is_none() {
            let mut by_rank = BTreeMap::<_, Vec<_>>::new();
            for (entry, floor) in legacy_floors(rows, key.device)? {
                if floor.captured != floor.released {
                    by_rank.entry(floor.captured).or_default().push(entry);
                }
            }
            *legacy = Some(by_rank);
        }
        Ok(legacy
            .as_mut()
            .unwrap()
            .remove(&key.rank)
            .unwrap_or_default())
    })
}
