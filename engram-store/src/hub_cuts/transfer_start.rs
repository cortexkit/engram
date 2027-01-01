use super::*;
use engram_core::hub_cut::{CutIdentity, ManifestItem};

/// Selected starts, keyed by index in the request's cut items.
pub type TransferStarts = BTreeMap<usize, TransferStart>;

#[derive(Clone, Copy)]
pub struct TransferStart {
    pub floor: u64,
    pub expires_at: std::time::Instant,
}

type ConfirmedSequence = fn(Option<&[u8]>) -> Result<u64, String>;

#[derive(Clone, Copy)]
pub enum TransferCoverage<'a> {
    BackupOff,
    Confirmed {
        confirmed_seq: ConfirmedSequence,
        wipe_pending: &'a dyn Fn() -> bool,
    },
}

pub type SealAttempt = Result<SealSessionCut, RetrySeal>;

/// Positions whose hints no longer apply. Empty means the sized range as
/// a whole changed, without proving any particular hint unusable.
#[derive(Debug)]
pub struct RetrySeal(pub Vec<usize>);

pub(super) struct TransferSelection<'a> {
    pub(super) starts: &'a TransferStarts,
    coverage: TransferCoverage<'a>,
    sized: Option<&'a [ManifestItem]>,
}

impl TransferSelection<'_> {
    pub(super) fn invalid(
        &self,
        conn: &rusqlite::Connection,
        items: &[CutItem],
    ) -> rusqlite::Result<Vec<usize>> {
        let mut invalid = Vec::new();
        let now = std::time::Instant::now();
        for (&index, start) in self.starts {
            if start.expires_at <= now
                || !items.get(index).map_or(Ok(false), |item| {
                    valid(conn, item, start.floor, self.coverage)
                })?
            {
                invalid.push(index);
            }
        }
        Ok(invalid)
    }

    pub(super) fn matches_size(&self, item: &CutItem, range: &HubSourceRange) -> bool {
        self.sized.is_none_or(|sized| {
            sized
                .binary_search_by(|other| {
                    (other.session_ref, &other.stream).cmp(&(item.session_ref, &item.stream))
                })
                .is_ok_and(|at| {
                    let sized = &sized[at];
                    sized.end_offset == item.end_offset
                        && sized.digest == item.digest
                        && sized.floor == range.floor
                        && sized.seq_head == range.seq_head
                        && sized.midstate.chaining == range.chaining
                        && sized.midstate.tail == range.tail
                        && sized.records == range.records
                })
        })
    }
}

fn valid(
    conn: &rusqlite::Connection,
    item: &CutItem,
    start: u64,
    coverage: TransferCoverage<'_>,
) -> rusqlite::Result<bool> {
    let session = item.session_ref;
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    if start == 0
        || start >= item.end_offset
        || stream_end(conn, &history, item)? != Some(item.end_offset)
    {
        return Ok(false);
    }
    let seq_head = conn.query_row(&history.wal_head_sql(), [session], |row| {
        get_unsigned(row, 0)
    })?;
    let Some(origin) = floor_start(conn, &history, item, seq_head, Some(start))? else {
        return Ok(false);
    };
    if !index_starts_at_floor(conn, &history, item, seq_head, &origin)?
        || !index_checkpoint(conn, &history, item, seq_head, &origin, item.end_offset)?
            .is_some_and(|(_, state)| state.finish() == item.digest)
        || lost::lost_through(conn, session, &item.stream)?.is_some()
        || hub_writer_refusal(conn, session)?.is_some()
        || handed_off_cut(conn, session)?.is_some()
        || retention::has_compaction_plan(conn, session)?
        || retention::reserving_cuts(conn, session)?.len() >= 16
    {
        return Ok(false);
    }
    let blocked: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1
          AND (loss_cause='foreign_holder' OR state NOT IN
               ('active','uncertain','acquire_ambiguous','inactive','local_only')))",
        [session],
        |row| row.get(0),
    )?;
    if blocked {
        return Ok(false);
    }
    let live_floor =
        retention::floor_state_in(conn, &history, session, &item.stream)?.map_or(0, |row| row.0);
    if start == live_floor {
        return Ok(true);
    }
    match coverage {
        TransferCoverage::BackupOff => Ok(true),
        TransferCoverage::Confirmed {
            confirmed_seq,
            wipe_pending,
        } => {
            // A wipe invalidates the remembered cloud coverage before the
            // store's recovery has cleared its confirmation journal on disk.
            Ok(!wipe_pending()
                && visibility::known_cloud_offset(conn, session, &item.stream, confirmed_seq)?
                    >= start
                && !wipe_pending())
        }
    }
}

impl EngramStore {
    pub fn transfer_cut_exists(&self, id: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_cuts WHERE cut_id=?1)",
                    [id],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }

    pub fn transfer_start_valid(
        &self,
        item: &CutItem,
        start: u64,
        coverage: TransferCoverage<'_>,
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(item.session_ref)?;
        self.inner
            .with_read_snapshot(|conn| valid(conn, item, start, coverage))
            .map_err(Into::into)
    }

    pub fn transfer_start_validity(
        &self,
        item: &CutItem,
        start: u64,
        previous: Option<(&CutItem, u64)>,
        coverage: TransferCoverage<'_>,
    ) -> Result<(bool, bool), EngramStoreError> {
        self.require_session_scope(item.session_ref)?;
        if let Some((item, _)) = previous {
            self.require_session_scope(item.session_ref)?;
        }
        self.inner
            .with_read_snapshot(|conn| {
                let current = valid(conn, item, start, coverage)?;
                let previous = if let Some((item, start)) = previous.filter(|_| current) {
                    valid(conn, item, start, coverage)?
                } else {
                    false
                };
                Ok((current, previous))
            })
            .map_err(Into::into)
    }

    pub fn seal_hub_transfer(
        &self,
        identity: CutIdentity,
        items: &[CutItem],
        starts: &TransferStarts,
        sized: &[ManifestItem],
        coverage: TransferCoverage<'_>,
        owner: Option<&super::owner::CutOwner>,
    ) -> Result<SealAttempt, EngramStoreError> {
        self.seal_cut(
            identity.cut_id,
            items,
            identity.author_box,
            SealDestination::Hub(identity.receiver_box, owner),
            Some(TransferSelection {
                starts,
                coverage,
                sized: Some(sized),
            }),
        )
    }

    pub fn seal_archive_transfer(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        author: [u8; 16],
        request: &ArchiveSealRequest<'_>,
        starts: &TransferStarts,
        coverage: TransferCoverage<'_>,
    ) -> Result<SealAttempt, EngramStoreError> {
        self.seal_cut(
            id,
            items,
            author,
            SealDestination::Archive(request),
            Some(TransferSelection {
                starts,
                coverage,
                sized: None,
            }),
        )
    }
}
