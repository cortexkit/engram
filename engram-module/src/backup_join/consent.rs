use super::{
    incoming::{finished, save},
    ports::{refusal, unavailable, Modules, Refusal},
    DAY_MS,
};
use engram_store::{BackupJoinOffer, BackupJoinPhase as Phase, EngramStore};
use serde_json::{json, Value};

fn card(offer: &BackupJoinOffer, remaining: u64) -> Value {
    // Dedup compares display content too. Reuse the labels saved before filing,
    // even if a rename or a new pairing has made a name ambiguous since then.
    let here = &offer.approver_name;
    let peer = &offer.requester_name;
    let mut facts = vec![json!({"label": "Computer", "value": peer})];
    if let Some(introducer) = &offer.paired_through {
        // The person never compared codes with this computer here, so say
        // where the pairing comes from.
        facts.push(json!({"label": "Paired through", "value": introducer}));
    }
    facts.extend([
        json!({"label": "What it can read", "value": "Everything in all your backups, from all your computers"}),
        json!({"label": "This computer", "value": format!("{here} keeps backing up as before")}),
    ]);
    json!({
        "kind": "consent",
        "title": "Use your backups on another computer",
        "prompt": format!("Let {peer} use your backups?"),
        "target": {"kind": "computer", "label": peer},
        "scope": {"operation": "backup.join"},
        "facts": facts,
        "options": [
            {"id": "allow", "effect": "grant", "label": "Let it use my backups",
                "detail": format!("{peer} starts backing up too, and your storage limit then counts for both")},
            {"id": "deny", "effect": "decline", "label": "Don't allow"}
        ],
        "default": "deny",
        "no_answer": format!("{peer} can't use your backups. You can ask again."),
        "require_presence": true,
        "material_damage": true,
        "on_expiry": "deny",
        "late_execution": "execute",
        "urgency": "normal",
        "expires_in_ms": remaining,
        "dedup_key": &offer.request,
        "binding": {"request": &offer.request, "computer": &offer.computer},
    })
}

pub(super) async fn require_capability(modules: &dyn Modules) -> Result<(), Refusal> {
    if modules.can_file().await? {
        Ok(())
    } else {
        Err(refusal(
            "update_required",
            "Update Approvals on this computer to join its backup.",
        ))
    }
}

fn binding_matches(offer: &BackupJoinOffer, record: &Value) -> bool {
    record.get("binding") == Some(&json!({"request": &offer.request, "computer": &offer.computer}))
}

fn is_unknown_card(error: &Refusal) -> bool {
    matches!(
        error.0.as_str(),
        "elicitation_not_found" | "elicitation_not_owner"
    )
}

/// Ask again if Approvals no longer knows the card of `offer`, because an older
/// state of its data was put back. Nobody could answer that card any more. Call
/// this after `answers`, so that a card that was only settled isn't taken for one.
pub(super) async fn replace_unknown_card(
    modules: &dyn Modules,
    store: &EngramStore,
    offer: &mut BackupJoinOffer,
    now: fn() -> u64,
) -> Result<(), Refusal> {
    match modules
        .consent("consent.get", json!({"elicitation_id": &offer.card_id}))
        .await
    {
        Err(error) if is_unknown_card(&error) => {
            offer.card_id = None;
            save(store, offer)?;
            recover_filing(modules, store, offer, now).await
        }
        known => known.map(drop),
    }
}

fn card_id(record: &Value) -> Result<&str, Refusal> {
    record["elicitation_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .ok_or_else(unavailable)
}

fn apply_record(
    store: &EngramStore,
    offer: &mut BackupJoinOffer,
    record: &Value,
    now: u64,
    is_card_read: bool,
) -> Result<(), Refusal> {
    if offer.phase != Phase::Pending {
        return Ok(());
    }
    let id = card_id(record)?;
    let bound = binding_matches(offer, record);
    if !bound && offer.card_id.as_deref() != Some(id) {
        return Ok(());
    }
    let phase = match record["state"].as_str() {
        _ if record["binding"].is_null() && record["answered_choice_id"].is_null() => {
            Phase::TimedOut
        }
        Some("answered")
            if bound
                && record["answered_choice_id"] == "allow"
                && record["presence"] == "verified" =>
        {
            Phase::Authorized
        }
        Some("answered") => Phase::Declined,
        Some("expired") => Phase::TimedOut,
        Some("withdrawn") => Phase::Withdrawn,
        Some("pending") if is_card_read && bound => {
            offer.expires_at_ms = record["expires_at_ms"].as_u64().ok_or_else(unavailable)?;
            return save(store, offer);
        }
        _ => Phase::Declined,
    };
    offer.answer_id = Some(id.into());
    if let Some(expires_at_ms) = record["expires_at_ms"].as_u64() {
        offer.expires_at_ms = expires_at_ms;
    }
    let settled_at = record["answered_at_ms"].as_u64().unwrap_or(now).min(now);
    finished(offer, phase, settled_at);
    save(store, offer)
}

/// A lost filing reply can settle before another filing reaches Approvals.
/// Apply answers in feed order and persist the first decision before ack.
///
/// Approvals numbers its answers. If its newest number is below the one saved
/// here, its data was put back from a backup or is new, and it can take long
/// until an answer reaches the saved number. So they are read from the beginning
/// again. That is safe: an answer only settles a request that still waits for it.
pub(super) async fn answers(
    modules: &dyn Modules,
    store: &EngramStore,
    now: u64,
) -> Result<(), Refusal> {
    let mut started_over = false;
    loop {
        let since = store
            .backup_join_consent_cursor()
            .map_err(crate::store_error)?;
        let page = modules
            .consent("consent.answers", json!({"since": since}))
            .await?;
        let records = page["records"].as_array().ok_or_else(unavailable)?;
        let cursor = page["cursor"].as_u64().ok_or_else(unavailable)?;
        if cursor < since {
            if std::mem::replace(&mut started_over, true) {
                return Err(unavailable());
            }
            store
                .restart_backup_join_consent_cursor()
                .map_err(crate::store_error)?;
            continue;
        }
        let more = page.get("continuation").is_some();
        if more && (page["continuation"].as_u64() != Some(cursor) || cursor <= since) {
            return Err(unavailable());
        }
        for record in records {
            let id = card_id(record)?;
            let mut offer = match record.pointer("/binding/request").and_then(Value::as_str) {
                Some(request) => store
                    .backup_join_offer(request)
                    .map_err(crate::store_error)?,
                None => None,
            };
            if offer
                .as_ref()
                .is_none_or(|offer| !binding_matches(offer, record))
            {
                // A tombstone has no binding; associate it only with an id
                // this store already knows, never as evidence of approval.
                offer = store
                    .backup_join_offer_for_card(id)
                    .map_err(crate::store_error)?;
            }
            if let Some(mut offer) = offer {
                apply_record(store, &mut offer, record, now, false)?;
            }
        }
        store
            .save_backup_join_consent_cursor(cursor)
            .map_err(crate::store_error)?;
        if cursor != 0 {
            let _ = modules
                .consent("consent.ack", json!({"cursor": cursor}))
                .await;
        }
        if !more {
            return Ok(());
        }
    }
}

pub(super) async fn recover_filing(
    modules: &dyn Modules,
    store: &EngramStore,
    offer: &mut BackupJoinOffer,
    now: fn() -> u64,
) -> Result<(), Refusal> {
    let read_at = now();
    answers(modules, store, read_at).await?;
    *offer = store
        .backup_join_offer(&offer.request)
        .map_err(crate::store_error)?
        .ok_or_else(unavailable)?;
    if offer.phase != Phase::Pending {
        return Ok(());
    }
    let remaining = offer.expires_at_ms.saturating_sub(now()).min(DAY_MS);
    if remaining == 0 {
        if read_at < offer.expires_at_ms {
            return Err(unavailable());
        }
        finished(offer, Phase::TimedOut, now());
        return save(store, offer);
    }
    require_capability(modules).await?;
    let filed = modules
        .consent("consent.request", card(offer, remaining))
        .await?;
    offer.card_id = Some(card_id(&filed)?.into());
    save(store, offer)?;
    answers(modules, store, now()).await?;
    *offer = store
        .backup_join_offer(&offer.request)
        .map_err(crate::store_error)?
        .ok_or_else(unavailable)?;
    withdraw_duplicate(modules, store, offer).await?;
    if offer.phase == Phase::Pending {
        let record = modules
            .consent("consent.get", json!({"elicitation_id": &offer.card_id}))
            .await;
        match record {
            Ok(record) => apply_record(store, offer, &record, now(), true)?,
            Err(error) if error.0 == "elicitation_not_found" => {
                // The record may have settled and been consumed by the feed.
                // Re-read before treating a missing record as expiry.
                answers(modules, store, now()).await?;
                *offer = store
                    .backup_join_offer(&offer.request)
                    .map_err(crate::store_error)?
                    .ok_or_else(unavailable)?;
                if offer.phase == Phase::Pending {
                    return Err(unavailable());
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(super) async fn withdraw_duplicate(
    modules: &dyn Modules,
    store: &EngramStore,
    offer: &mut BackupJoinOffer,
) -> Result<(), Refusal> {
    let (Some(answer), Some(card)) = (&offer.answer_id, &offer.card_id) else {
        return Ok(());
    };
    if answer != card {
        match modules
            .consent("consent.withdraw", json!({"elicitation_id": card}))
            .await
        {
            Ok(_) => (),
            Err(error) if is_unknown_card(&error) => {}
            Err(error) => return Err(error),
        }
        offer.card_id = Some(answer.clone());
        save(store, offer)?;
    }
    Ok(())
}

pub(super) async fn withdraw(
    modules: &dyn Modules,
    store: &EngramStore,
    offer: &mut BackupJoinOffer,
    now: u64,
) -> Result<(), Refusal> {
    let Some(card) = offer.card_id.as_deref() else {
        return Err(unavailable());
    };
    match modules
        .consent("consent.withdraw", json!({"elicitation_id": card}))
        .await
    {
        Ok(record) => apply_record(store, offer, &record, now, false)?,
        Err(error) if is_unknown_card(&error) => {
            answers(modules, store, now).await?;
            *offer = store
                .backup_join_offer(&offer.request)
                .map_err(crate::store_error)?
                .ok_or_else(unavailable)?;
            if offer.phase == Phase::Pending {
                // Nobody can answer a card that Approvals doesn't know.
                finished(offer, Phase::Withdrawn, now);
                save(store, offer)?;
            }
        }
        Err(error) => return Err(error),
    }
    if offer.phase == Phase::Pending {
        return Err(unavailable());
    }
    Ok(())
}
