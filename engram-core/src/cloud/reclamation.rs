//! Row-backed Cloud Plane v2 retention and reclamation decisions.
//!
//! Every function returns one atomic effect batch. The worker owns R2 I/O,
//! while this module owns the row predicates and quota transitions.

use crate::cloud::rows::{
    AccountRows, Effect, EntryPseudonym, EntryState, GenerationState, IdSet, ObjectId, ObjectState,
    Pseudonym, RetiredRow, RowsError, TaskKind,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaObservation {
    pub used_bytes: u64,
    pub invariant_bytes: u64,
}

pub fn quota_observation<S: AccountRows>(
    rows: &S,
    admitted_ids: &IdSet<256>,
) -> Result<QuotaObservation, RowsError> {
    let mut object_bytes = 0u64;
    for row in rows.objects(admitted_ids)?.into_iter().flatten() {
        if matches!(
            row.state,
            ObjectState::Claimed
                | ObjectState::Live
                | ObjectState::DeletePending
                | ObjectState::ProtectedUnknown
        ) && !rows.object_refunded(&row.object_id)?
        {
            object_bytes = object_bytes
                .checked_add(row.wire_len)
                .ok_or_else(|| RowsError::InvalidInput("quota invariant overflow".into()))?;
        }
    }
    let stream_bytes = rows.stream_wire_bytes()?;
    let invariant_bytes = object_bytes
        .checked_add(rows.open_reservation_unspent()?)
        .and_then(|bytes| bytes.checked_add(stream_bytes))
        .ok_or_else(|| RowsError::InvalidInput("quota invariant overflow".into()))?;
    let registers = rows.registers()?;
    Ok(QuotaObservation {
        used_bytes: registers.used_bytes,
        invariant_bytes,
    })
}

pub fn assert_quota_invariant<S: AccountRows>(
    rows: &S,
    admitted_ids: &IdSet<256>,
) -> Result<(), RowsError> {
    let observation = quota_observation(rows, admitted_ids)?;
    if observation.used_bytes != observation.invariant_bytes {
        return Err(RowsError::Conflict(format!(
            "used_bytes {} does not equal counted storage bytes {}",
            observation.used_bytes, observation.invariant_bytes
        )));
    }
    Ok(())
}

pub fn demote_entry<S: AccountRows>(
    rows: &S,
    device: Pseudonym,
    rank: u64,
    entry: EntryPseudonym,
    now_ms: u64,
) -> Result<Vec<Effect>, RowsError> {
    crate::cloud::rows::require_sql_integer("now_ms", now_ms)?;
    crate::cloud::rows::require_sql_integer("rank", rank)?;
    let generation = rows
        .generation(&device, rank)?
        .ok_or_else(|| RowsError::NotFound("generation".into()))?;
    if generation.state != GenerationState::Retained {
        return Err(RowsError::Conflict("generation is not retained".into()));
    }
    if generation_pinned(rows, &device, rank, now_ms)? {
        return Err(RowsError::Conflict("generation_pinned".into()));
    }
    let entry_row = rows
        .generation_entry(&device, rank, &entry)?
        .ok_or_else(|| RowsError::NotFound("generation entry".into()))?;
    if entry_row.entry_state != EntryState::Retained {
        return Err(RowsError::Conflict("entry is not retained".into()));
    }

    let mut effects = vec![Effect::UpdateEntryState {
        dev: device,
        rank,
        entry,
        state: EntryState::Quarantined(now_ms),
    }];
    // A full page may have an empty continuation; one lookahead suffices to
    // distinguish that boundary from an entry requiring paged demotion.
    let support = rows.entry_support(&device, rank, &entry, None)?;
    if let Some(cursor) = support.next.clone() {
        let next = rows.entry_support(&device, rank, &entry, Some(cursor))?;
        if !next.rows.is_empty() {
            return Err(RowsError::CapacityExceeded {
                cap: crate::cloud::rows::PAGE_CAP,
                actual: support.rows.len() + next.rows.len(),
            });
        }
    }
    let ids = IdSet::new(support.rows)?;
    let supports: std::collections::BTreeMap<_, _> = rows
        .support(&device, rank, &ids)?
        .into_iter()
        .map(|row| (row.object_id, row))
        .collect();
    let objects: std::collections::BTreeMap<_, _> = rows
        .objects(&ids)?
        .into_iter()
        .flatten()
        .map(|row| (row.object_id, row))
        .collect();
    for object_id in ids.iter().copied() {
        let support = supports
            .get(&object_id)
            .ok_or_else(|| RowsError::Conflict("entry support has no support row".into()))?;
        if support.active_entries == 0 {
            return Err(RowsError::Conflict(
                "support refcount is already zero".into(),
            ));
        }
        effects.push(Effect::UpdateSupportActiveEntries {
            dev: device,
            rank,
            id: object_id,
            delta: -1,
        });
        if support.active_entries == 1 {
            effects.push(Effect::UpdateObjectRefcount {
                id: object_id,
                delta: -1,
            });
            // §4: only a refcount REACHING zero stamps `unreferenced_since`.
            // An object another generation still supports stays unstamped, so
            // the delete-claim walk never has to revisit it.
            let object = objects
                .get(&object_id)
                .ok_or_else(|| RowsError::NotFound("supported object".into()))?;
            if object.refcount == 0 {
                return Err(RowsError::Conflict("object_refcount_underflow".into()));
            }
            if object.refcount == 1 {
                effects.push(Effect::UpdateObjectUnreferencedSince {
                    id: object_id,
                    at: Some(now_ms),
                });
            }
        }
    }
    Ok(effects)
}

/// §7.2 `grace_days`: how many days an unreferenced object waits before it
/// may be claimed for deletion. Retention has already released the data by
/// then; the grace is an undo window on the cloud's own deletion decision.
/// This is the one place the length is written: every other grace value,
/// including the reduced-width model's and the test clocks, is derived from it.
pub const RECLAMATION_GRACE_DAYS: u64 = 7;

/// [`RECLAMATION_GRACE_DAYS`] in milliseconds: an unreferenced object is
/// claimable for deletion only this long after `unreferenced_since`, on the
/// server clock.
pub const RECLAMATION_GRACE_MS: u64 = RECLAMATION_GRACE_DAYS * 24 * 60 * 60 * 1000;

/// Scan every pin page and compare expiry with the decision's server clock.
pub fn generation_pinned<S: AccountRows>(
    rows: &S,
    device: &Pseudonym,
    rank: u64,
    now_ms: u64,
) -> Result<bool, RowsError> {
    let mut after = None;
    loop {
        let page = rows.pins_on(device, rank, after)?;
        if page.rows.iter().any(|pin| pin.expires_at > now_ms) {
            return Ok(true);
        }
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(false),
        }
    }
}

/// Whether a restore pin covers any generation referencing the object.
/// Walks EVERY page of `object_generations` (each at most 256 rows): a pin on
/// a generation past the first page protects the object just the same.
pub fn any_referencing_generation_pinned<S: AccountRows>(
    rows: &S,
    object_id: &ObjectId,
    now_ms: u64,
) -> Result<bool, RowsError> {
    let mut after = None;
    loop {
        let page = rows.object_generations(object_id, after)?;
        for (device, rank) in &page.rows {
            if generation_pinned(rows, device, *rank, now_ms)? {
                return Ok(true);
            }
        }
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(false),
        }
    }
}

pub fn claim_delete<S: AccountRows>(
    rows: &S,
    object_id: ObjectId,
    now_ms: u64,
) -> Result<Vec<Effect>, RowsError> {
    crate::cloud::rows::require_sql_integer("now_ms", now_ms)?;
    let object = rows
        .object(&object_id)?
        .ok_or_else(|| RowsError::NotFound("object".into()))?;
    if rows.task(TaskKind::Freeze)?.is_some() {
        return Err(RowsError::Conflict("reclamation_frozen".into()));
    }
    // A manifest belongs to its generation, not to an entry's support graph.
    // Only generation deletion may nominate it by moving it to DeletePending.
    if object.object_type == crate::envelope::ObjectType::Manifest as u8
        && object.state != ObjectState::DeletePending
    {
        return Err(RowsError::Conflict(
            "manifest_requires_generation_delete".into(),
        ));
    }
    if rows.delete_claim(&object_id)?.is_some() {
        return Err(RowsError::Conflict("delete_already_claimed".into()));
    }
    if rows.session_hold_protected(&object_id)? {
        return Err(RowsError::Conflict("session_settle_held".into()));
    }
    if rows.session_root_protected(&object_id)? {
        return Err(RowsError::Conflict("session_root_protected".into()));
    }
    if object.state == ObjectState::ProtectedUnknown
        && rows.object_generations(&object_id, None)?.rows.is_empty()
    {
        return Err(RowsError::Conflict("unknown_requires_human_reclaim".into()));
    }
    if !matches!(
        object.state,
        ObjectState::Live | ObjectState::ProtectedUnknown | ObjectState::DeletePending
    ) || object.refcount != 0
        || object
            .unreferenced_since
            .is_none_or(|unreferenced| unreferenced > now_ms)
    {
        return Err(RowsError::Conflict("object_not_delete_candidate".into()));
    }
    if object.session_provenance.is_some()
        && object.claim_expiry.is_none_or(|expiry| now_ms < expiry)
    {
        return Err(RowsError::Conflict("session_claim_unexpired".into()));
    }
    if !rows.open_holds_on(&object_id, None)?.rows.is_empty() {
        return Err(RowsError::Conflict("object_has_open_hold".into()));
    }
    if any_referencing_generation_pinned(rows, &object_id, now_ms)? {
        return Err(RowsError::Conflict("object_generation_pinned".into()));
    }
    // Refcount counts only Retained entries, so a Quarantined (or otherwise
    // transitional) entry still referencing the object is invisible to it.
    // §4 makes such objects claimable only once every entry holding them has
    // left the protective set.
    if rows.protective_reference(&object_id)? {
        return Err(RowsError::Conflict("object_protectively_referenced".into()));
    }
    // Only abandoned session claims bypass grace: ones the expiry sweep found
    // no head had named (see `SessionClaimFate`). A settled Live tail, and a
    // claim a superseded head named, may still be fetched by a reader of an
    // older head and must wait like other Live data.
    let abandoned = object.session_provenance.is_some()
        && object.state == ObjectState::DeletePending
        && rows.session_claim_fate(&object_id)?
            == Some(crate::cloud::rows::SessionClaimFate::Abandoned);
    if !abandoned
        && object
            .unreferenced_since
            .is_none_or(|since| since.saturating_add(RECLAMATION_GRACE_MS) > now_ms)
    {
        return Err(RowsError::Conflict("delete_grace_not_elapsed".into()));
    }
    let mut registers = rows.registers()?;
    registers.delete_episode_seq = registers
        .delete_episode_seq
        .checked_add(1)
        .filter(|seq| *seq <= crate::cloud::rows::MAX_SQL_INTEGER)
        .ok_or_else(|| RowsError::Conflict("delete_episode_exhausted".into()))?;
    let token = crate::cloud::rows::DeleteToken {
        object_id,
        wire_b3: object.wire_b3,
        account_generation: registers.account_generation,
        episode_seq: registers.delete_episode_seq,
    };
    Ok(vec![
        Effect::UpdateRegisters(registers),
        Effect::UpdateObjectState {
            id: object_id,
            state: ObjectState::DeletePending,
        },
        Effect::InsertDelete(crate::cloud::rows::DeleteRow {
            object_id,
            scheduled_at: now_ms,
            token,
        }),
    ])
}

pub const EDGE_UPLOAD_WINDOW_MS: u64 = 3 * 60 * 1000;

pub fn confirm_delete<S: AccountRows>(
    rows: &S,
    token: &crate::cloud::rows::DeleteToken,
    now_ms: u64,
) -> Result<Vec<Effect>, RowsError> {
    let object_id = token.object_id;
    crate::cloud::rows::require_sql_integer("now_ms", now_ms)?;
    let object = rows
        .object(&object_id)?
        .ok_or_else(|| RowsError::NotFound("object".into()))?;
    if object.state != ObjectState::DeletePending
        || rows
            .delete_claim(&object_id)?
            .is_none_or(|row| row.token != *token)
        || object.wire_b3 != token.wire_b3
        || rows.registers()?.account_generation != token.account_generation
    {
        return Err(RowsError::Conflict("delete_token_mismatch".into()));
    }
    if rows.task(TaskKind::Freeze)?.is_some() {
        return Err(RowsError::Conflict("reclamation_frozen".into()));
    }
    if object
        .claim_expiry
        .is_some_and(|expiry| now_ms < expiry.saturating_add(EDGE_UPLOAD_WINDOW_MS))
    {
        return Err(RowsError::Conflict("edge_upload_window_open".into()));
    }
    if object.refcount != 0 || !rows.open_holds_on(&object_id, None)?.rows.is_empty() {
        return Err(RowsError::Conflict("object_regained_protection".into()));
    }
    // Recheck protection after the claim: session roots naming a finalized
    // leaf index protect its children; roots naming a finalized super index
    // protect its leaves and their children.
    if rows.session_hold_protected(&object_id)? {
        return Err(RowsError::Conflict("session_settle_held".into()));
    }
    if rows.session_root_protected(&object_id)? {
        return Err(RowsError::Conflict("session_root_protected".into()));
    }
    if any_referencing_generation_pinned(rows, &object_id, now_ms)? {
        return Err(RowsError::Conflict("object_generation_pinned".into()));
    }
    if rows.protective_reference(&object_id)? {
        return Err(RowsError::Conflict("object_protectively_referenced".into()));
    }
    confirmed_delete_effects(rows, &object, now_ms)
}

/// Row effects that record an object as gone from R2: the `DeletePending →
/// Deleted` transition, its retired-id evidence, and the one `used_bytes`
/// decrement of the object's lifetime, all in one batch (§7.3 "Quota").
///
/// An upload refunded when its publication expired left `used_bytes` at that
/// moment, so it is not subtracted a second time here; its refund marker is
/// cleared instead. Registers are read at call time, so a caller that has
/// awaited R2 I/O since validating must call this afresh rather than reuse an
/// earlier batch, or it would overwrite register changes made meanwhile.
pub fn confirmed_delete_effects<S: AccountRows>(
    rows: &S,
    object: &crate::cloud::rows::ObjectRow,
    now_ms: u64,
) -> Result<Vec<Effect>, RowsError> {
    crate::cloud::rows::require_sql_integer("now_ms", now_ms)?;
    let object_id = object.object_id;
    let refunded = rows.object_refunded(&object_id)?;
    let mut registers = rows.registers()?;
    if !refunded {
        registers.used_bytes = registers
            .used_bytes
            .checked_sub(object.wire_len)
            .ok_or_else(|| RowsError::Conflict("used_bytes_underflow".into()))?;
    }
    let mut effects = vec![
        Effect::UpdateObjectState {
            id: object_id,
            state: ObjectState::Deleted,
        },
        Effect::UpdateRegisters(registers),
        Effect::RemoveDelete(object_id),
        Effect::RecordRetired(RetiredRow {
            object_id,
            retired_at: now_ms,
        }),
    ];
    if refunded {
        effects.push(Effect::SetObjectRefunded {
            id: object_id,
            refunded: false,
        });
    }
    Ok(effects)
}

pub fn delete_generation<S: AccountRows>(
    rows: &S,
    device: Pseudonym,
    rank: u64,
) -> Result<Vec<Effect>, RowsError> {
    crate::cloud::rows::require_sql_integer("request_time", rows.request_time())?;
    // Timestamp zero is the uninitialized adapter clock, not evidence that
    // grace elapsed. Production sets the server clock before this decision.
    if rows.request_time() == 0 {
        return Err(RowsError::Conflict("server_clock_unset".into()));
    }
    let generation = rows
        .generation(&device, rank)?
        .ok_or_else(|| RowsError::NotFound("generation".into()))?;
    if !matches!(generation.state, GenerationState::Deleting(_)) {
        return Err(RowsError::Conflict("generation_not_deleting".into()));
    }
    let entries = rows.generation_entries(&device, rank, None)?;
    if entries.next.is_some() {
        return Err(RowsError::Conflict(
            "generation_entry_cleanup_page_required".into(),
        ));
    }
    if entries
        .rows
        .iter()
        .any(|entry| !matches!(entry.entry_state, EntryState::Retired | EntryState::Lost))
    {
        return Err(RowsError::Conflict("generation_has_live_entries".into()));
    }
    let closure = rows.closure_page(&device, rank, None)?;
    if closure.next.is_some() {
        return Err(RowsError::Conflict(
            "generation_support_cleanup_page_required".into(),
        ));
    }
    let support_ids = IdSet::<256>::new(closure.rows.clone())?;
    if rows
        .support(&device, rank, &support_ids)?
        .iter()
        .any(|support| support.active_entries != 0)
    {
        return Err(RowsError::Conflict("generation_has_active_support".into()));
    }
    let manifest = rows
        .object(&generation.manifest_id)?
        .ok_or_else(|| RowsError::NotFound("generation_manifest".into()))?;
    if manifest.object_type != crate::envelope::ObjectType::Manifest as u8 {
        return Err(RowsError::Conflict("generation_manifest_type".into()));
    }

    let mut effects = entries
        .rows
        .into_iter()
        .map(|entry| Effect::DeleteGenerationEntry {
            dev: device,
            rank,
            entry: entry.entry_pseudonym,
        })
        .collect::<Vec<_>>();
    effects.extend(closure.rows.into_iter().map(|id| Effect::DeleteSupport {
        dev: device,
        rank,
        id,
    }));
    let mut after = None;
    let shared_manifest = loop {
        let page = rows.generations_by_manifest(&generation.manifest_id, after)?;
        if page.rows.iter().any(|key| *key != (device, rank)) {
            break true;
        }
        match page.next {
            Some(next) => after = Some(next),
            None => break false,
        }
    };
    if !shared_manifest {
        effects.extend([
            Effect::UpdateObjectState {
                id: generation.manifest_id,
                state: ObjectState::DeletePending,
            },
            Effect::UpdateObjectUnreferencedSince {
                id: generation.manifest_id,
                at: Some(rows.request_time()),
            },
        ]);
    }
    effects.push(Effect::DeleteGeneration { dev: device, rank });
    Ok(effects)
}
