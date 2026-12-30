use super::*;

#[derive(Debug)]
pub struct HubReceiverManifest {
    pub author: [u8; 16],
    pub items: Vec<(CutItem, u64)>,
}

#[derive(Debug)]
pub struct HubReceiverPage {
    pub item: CutItem,
    pub through: u64,
    pub range: HubSourceRange,
    pub archive_id: Option<[u8; 16]>,
}

struct ReadCut {
    mode: ReceiverMode,
    author: [u8; 16],
    row: CutRow,
    accepted: bool,
    pending: &'static str,
}

impl ReadCut {
    fn open(conn: &rusqlite::Connection, id: [u8; 16], manifest: bool) -> rusqlite::Result<Self> {
        let mode = ReceiverMode::for_cut(conn, id)?;
        let (phase, verified, author, failure): (String, bool, _, Option<String>) = conn
            .query_row(
                &format!(
                    "SELECT phase,manifest_verified,author,failure_code FROM {} WHERE cut_id=?1",
                    mode.jobs()
                ),
                [id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        fixed_bytes(r.get(2)?, "invalid takeover author")?,
                        r.get(3)?,
                    ))
                },
            )?;
        if !matches!(phase.as_str(), "importing" | "taken" | "accepted") {
            return Err(store_conflict(if manifest {
                "cut_not_published"
            } else {
                "cut_takeover_closed"
            }));
        }
        let restore = archives::session_cut_kind(conn, id)? == Some(SessionCutKind::Restore);
        if manifest
            && restore
            && phase == "importing"
            && failure.as_deref() == Some("archive_ticket_unknown")
        {
            return Err(store_conflict("archive_ticket_unknown"));
        }
        let pending = if failure
            .as_deref()
            .is_some_and(|code| !HubTakeoverFailure::retryable_code(code))
        {
            "cut_takeover_closed"
        } else {
            "cut_import_pending"
        };
        if !verified {
            return Err(store_conflict(if manifest {
                "cut_not_published"
            } else {
                pending
            }));
        }
        let row = cut_load(conn, id)?.ok_or_else(|| index_error("missing takeover cut"))?;
        Ok(Self {
            mode,
            author: if restore { [0; 16] } else { author },
            row,
            accepted: phase == "accepted",
            pending,
        })
    }

    fn items(&self) -> rusqlite::Result<Vec<CutItem>> {
        let mut items = cut_items(&self.row)?;
        if !self.row.hub_stream_indexes.is_empty() {
            items.sort_by_key(|item| {
                self.row
                    .hub_stream_indexes
                    .get(&hub_floor_key(item))
                    .copied()
            });
        }
        Ok(items)
    }

    fn imported(
        &self,
        conn: &rusqlite::Connection,
        item: &CutItem,
        position: usize,
    ) -> rusqlite::Result<bool> {
        let index = self
            .row
            .hub_stream_indexes
            .get(&hub_floor_key(item))
            .copied()
            .unwrap_or(position);
        conn.query_row(
            &format!(
                "SELECT state='imported' FROM {} WHERE cut_id=?1 AND object_index=?2",
                self.mode.streams()
            ),
            params![self.row.cut_id, sql_u64(index)?],
            |r| r.get(0),
        )
    }

    fn history<'a>(
        &self,
        conn: &'a rusqlite::Connection,
        item: &CutItem,
    ) -> rusqlite::Result<ResolvedHistory<'a>> {
        let history = resolve_history(conn, HistoryScope::Cut(item.session_ref, self.row.cut_id))?;
        if self.mode == ReceiverMode::Staged {
            let live = resolve_history(conn, HistoryScope::Live(item.session_ref))?.generation();
            if history.generation().sql_id().is_none()
                || (!self.accepted && live == history.generation())
            {
                return Err(index_error(
                    "staged range has no private candidate generation",
                ));
            }
        }
        Ok(history)
    }

    fn range(
        &self,
        conn: &rusqlite::Connection,
        history: &ResolvedHistory<'_>,
        item: &CutItem,
        take: std::ops::Range<u64>,
    ) -> rusqlite::Result<HubSourceRange> {
        let seq_head = self
            .row
            .hub_seq_heads
            .get(&cut_hex(&item.session_ref))
            .copied()
            .ok_or_else(|| index_error("missing takeover sequence head"))?;
        let floor = if self.mode == ReceiverMode::Staged && !self.accepted {
            let end: u64 = conn.query_row(
                &format!(
                    "SELECT end_offset FROM {} WHERE session_ref=?1 AND stream=?2",
                    history.offsets
                ),
                params![item.session_ref, item.stream],
                |r| get_unsigned(r, 0),
            )?;
            if end != item.end_offset {
                return Err(index_error("staged stream end differs from its manifest"));
            }
            let staged = retention::floor_state_in(conn, history, item.session_ref, &item.stream)?
                .ok_or_else(|| index_error("missing staged stream floor"))?
                .0;
            Some(staged::receiver_floor(conn, &self.row, item, staged)?)
        } else {
            None
        };
        read_source_range(conn, history, item, seq_head, floor, take)?
            .ok_or_else(|| store_conflict("unavailable"))
    }
}

impl EngramStore {
    /// Resolve progress and read the complete manifest in the same snapshot.
    pub fn hub_receiver_manifest(
        &self,
        id: [u8; 16],
    ) -> Result<HubReceiverManifest, EngramStoreError> {
        self.read_staging(|conn| {
            let cut = ReadCut::open(conn, id, true)?;
            let mut floors = Vec::new();
            for (position, item) in cut.items()?.into_iter().enumerate() {
                let history = cut.history(conn, &item)?;
                let floor = if cut.imported(conn, &item, position)? {
                    if let Some(floor) =
                        held::frozen_floor(conn, &history, item.session_ref, &item.stream)?
                    {
                        if floor > item.end_offset {
                            return Err(store_conflict("unavailable"));
                        }
                        floor
                    } else {
                        // An empty page checks the end digest without loading payload bytes.
                        cut.range(conn, &history, &item, item.end_offset..item.end_offset)?
                            .floor
                    }
                } else {
                    cut.row
                        .hub_manifest_floor(&item)
                        .map_err(|e| index_error(&e.to_string()))?
                };
                floors.push((item, floor));
            }
            Ok(HubReceiverManifest {
                author: cut.author,
                items: floors,
            })
        })
    }

    /// Even a pending or empty page is authorized against the current cut.
    pub fn read_hub_receiver_page(
        &self,
        id: [u8; 16],
        session: [u8; 16],
        stream: &str,
        from: u64,
        limit: usize,
    ) -> Result<HubReceiverPage, EngramStoreError> {
        self.require_session_scope(session)?;
        self.read_staging(|conn| {
            let cut = ReadCut::open(conn, id, false)?;
            let (position, item) = cut
                .items()?
                .into_iter()
                .enumerate()
                .find(|(_, item)| item.session_ref == session && item.stream == stream)
                .ok_or_else(|| store_conflict("cut_item_missing"))?;
            let history = cut.history(conn, &item)?;
            if !cut.imported(conn, &item, position)? {
                return Err(store_conflict(cut.pending));
            }
            if held::frozen_floor(conn, &history, item.session_ref, &item.stream)?.is_some() {
                return Err(store_conflict("cut_range_not_local"));
            }
            let through = from.saturating_add(limit as u64).min(item.end_offset);
            let range = cut.range(conn, &history, &item, from.min(through)..through)?;
            let archive_id = archives::restore_link(conn, id)?.map(|link| link.archive_id);
            Ok(HubReceiverPage {
                item,
                through,
                range,
                archive_id,
            })
        })
    }

    #[cfg(test)]
    pub(super) fn read_hub_receiver_range(
        &self,
        id: [u8; 16],
        item: &CutItem,
        span: std::ops::Range<u64>,
    ) -> Result<Option<HubSourceRange>, EngramStoreError> {
        match self.read_hub_receiver_page(
            id,
            item.session_ref,
            &item.stream,
            span.start,
            (span.end - span.start) as usize,
        ) {
            Ok(page) if page.item == *item => Ok(Some(page.range)),
            Ok(_) => Ok(None),
            Err(EngramStoreError::Conflict(c))
                if matches!(
                    c.reason,
                    "unavailable" | "cut_import_pending" | "cut_item_missing"
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}
