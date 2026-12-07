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

/// An incomplete source scan cannot establish that a generation is unused.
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
        let mut highest = None;
        let mut ranks = Vec::new();
        for &(rank, manifest) in &self.ranks {
            let key = GenerationKey {
                device: self.device,
                rank,
            };
            if let Some(reason) = first_blocker(rows, key, manifest, sources.as_ref(), &mut legacy)?
            {
                highest = Some(highest.map_or(reason, |prior: DeleteBlocker| prior.min(reason)));
                ranks.push(RankRefusal {
                    generation: rank,
                    reason: reason.reason(),
                });
            }
        }
        if let Some(reason) = highest {
            return Ok(Some(DeleteRefusal {
                code: reason.code(),
                detail: DeleteDetail::Ranks { ranks },
            }));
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
