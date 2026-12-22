use super::*;
use crate::typed_error;
use crate::wrapper_routes::{self, SignedHeaders};
use ed25519_dalek::{Signature, VerifyingKey};
use rows_sql::{AccountRows, Effect, RowsError, WrapperRow};
use worker::{Method, Request, Response, Result};

// Two bootstrap slots bound accounts that never complete enrollment; enrolled
// accounts retain a bounded rotation history, charged against their quota.
const BOOTSTRAP_WRAPPERS: u64 = 2;
const ENROLLED_WRAPPERS: u64 = 64;
/// The refusal for an unsigned wrapper upload to an account that has a
/// control head.
const WRAPPER_SIGNATURE_REQUIRED: &str = "wrapper_signature_required";
const COUNT_LIMIT: &str = "wrapper_count_limit";
/// How many stored headers one upload to a full account reads at most.
const HEADERS_PER_UPLOAD: usize = 16;
/// Enough of a copy to parse its header, in either format.
const HEADER_BYTES: u64 = 64;

/// `signed_epoch_allowed` is `None` for an unsigned account sign-in upload.
fn wrapper_effects(
    rows: &impl AccountRows,
    account: &str,
    row: &WrapperRow,
    signed_epoch_allowed: Option<bool>,
) -> rows_sql::R<Vec<Effect>> {
    let mut registers = rows.registers()?;
    if registers.purging {
        return Err(RowsError::Conflict("purge_in_progress".into()));
    }
    let enrolled = rows.control_head()? != [0; 32];
    // The unsigned upload is the bootstrap path, before genesis commits a
    // control head. After that only a roster device's signed upload may bind
    // a wrapper: unsigned copies are never named by a control record, so they
    // are never retired, and a table filled with them would refuse the next
    // revoke or key rotation for good. A byte-identical repeat of the
    // bootstrap upload is refused too; the daemon never sends one after
    // genesis.
    if enrolled && signed_epoch_allowed.is_none() {
        return Err(RowsError::Conflict(WRAPPER_SIGNATURE_REQUIRED.into()));
    }
    if let Some(existing) = rows.wrapper(&row.locator)? {
        // Older rows were never charged; the caps bound that legacy storage.
        // Returning no effects also keeps charged rows' retries from paying twice.
        return if existing == *row {
            Ok(Vec::new())
        } else {
            Err(RowsError::Conflict(
                "wrapper_locator_bound_differently".into(),
            ))
        };
    }
    if signed_epoch_allowed == Some(false) {
        return Err(RowsError::Conflict("wrapper_epoch_mismatch".into()));
    }
    let (count, _) = rows.wrapper_totals()?;
    if count
        >= if enrolled {
            ENROLLED_WRAPPERS
        } else {
            BOOTSTRAP_WRAPPERS
        }
    {
        return Err(RowsError::Conflict(COUNT_LIMIT.into()));
    }
    let mut effects = vec![Effect::UpsertWrapper(row.clone())];
    if enrolled {
        // `quota_bytes` is the account's fixed storage safety ceiling, not a
        // plan allowance; see `rows_sql::STORAGE_CEILING_EXCEEDED`. A stored 0
        // means the default ceiling, exactly as publish reservations read it.
        let ceiling = rows_sql::effective_quota(registers.quota_bytes);
        let used_bytes = registers.used_bytes;
        let projected = used_bytes
            .checked_add(row.wire_len)
            .filter(|projected| *projected <= ceiling);
        let Some(projected) = projected else {
            rows_sql::log_storage_ceiling(account, ceiling, used_bytes, row.wire_len);
            return Err(RowsError::Conflict(
                rows_sql::STORAGE_CEILING_EXCEEDED.into(),
            ));
        };
        registers.used_bytes = projected;
        registers.wrapper_bytes += row.wire_len;
        effects.push(Effect::UpdateRegisters(registers));
    }
    Ok(effects)
}

fn upload_epoch_allowed(format_2_epoch: Option<u32>, requested: u64, current: u32) -> bool {
    // Rotation keeps the existing next-epoch admission. A new copy at the
    // current epoch is only for renewal and must say so in its format-2 frame.
    requested == u64::from(current) + 1
        || (requested == u64::from(current) && format_2_epoch == Some(current))
}

/// Free slots in a full account from copies that no record names. Returns
/// whether it freed any. The caller holds the wrapper writer lock, which every
/// append of a control record takes too.
///
/// A landed rotation leaves no such copy behind. These come from before it did
/// that, or from rotations and renewals that never landed at this key epoch.
/// Copies of past epochs go first: nothing can name them any more. One of the
/// current epoch could only be named by a renewal, which is refused without its
/// copy and then uploads it again. One for the next epoch always stays, since
/// another computer's rotation may be about to name it.
async fn make_room<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    account: &str,
    named: [u8; 32],
    epoch: u32,
) -> Result<bool> {
    let storage = |error: RowsError| worker::Error::RustError(error.to_string());
    let bucket = account_do.env.bucket("ENGRAM_OBJECTS")?;
    let mut stored = rows.wrapper_locators().map_err(storage)?;
    // Headers known from earlier uploads are lost when this instance ends, and
    // a renewal tries only once a day. Starting anywhere lets such uploads get
    // past any number of copies that must stay.
    let mut start = [0; 8];
    getrandom::getrandom(&mut start)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let start = u64::from_le_bytes(start) % stored.len().max(1) as u64;
    stored.rotate_left(start as usize);
    account_do
        .wrapper_epochs
        .borrow_mut()
        .retain(|locator, _| stored.contains(locator));
    let (mut past, mut current) = (Vec::new(), Vec::new());
    let mut reads = 0;
    for locator in stored.into_iter().filter(|locator| *locator != named) {
        let known = account_do.wrapper_epochs.borrow().get(&locator).copied();
        let sealed_for = match known {
            Some(sealed_for) => sealed_for,
            None if reads == HEADERS_PER_UPLOAD => continue,
            None => {
                reads += 1;
                rows.counting()
                    .counters()
                    .add_usage(crate::metering::MeterDelta {
                        r2_class_b_ops: 1,
                        ..Default::default()
                    });
                let object = bucket
                    .get(wrapper_routes::key(account, &hex(&locator)))
                    .range(worker::Range::OffsetWithLength {
                        offset: 0,
                        length: HEADER_BYTES,
                    })
                    .execute()
                    .await?;
                let Some(body) = object.as_ref().and_then(|object| object.body()) else {
                    // A row without bytes protects nothing.
                    past.push(locator);
                    continue;
                };
                let sealed_for = engram_core::wrapper::parse_wrapper_frame(&body.bytes().await?)
                    .ok()
                    .map(|frame| frame.wrapper_epoch);
                account_do
                    .wrapper_epochs
                    .borrow_mut()
                    .insert(locator, sealed_for);
                sealed_for
            }
        };
        match sealed_for {
            Some(sealed_for) if sealed_for < epoch => past.push(locator),
            Some(sealed_for) if sealed_for == epoch => current.push(locator),
            _ => {}
        }
    }
    let retired = if past.is_empty() { current } else { past };
    if retired.is_empty() {
        return Ok(false);
    }
    let locators = retired.clone();
    account_do
        .in_ownership_transaction(rows, move |page| page.retire_wrapper_rows(locators, None))
        .await
        .map_err(storage)?;
    if let Err(error) = account_do
        .delete_retired_wrappers(rows, account, retired)
        .await
    {
        // The alarm finishes the committed batch.
        worker::console_error!("deleting unnamed recovery copies: {error}");
    }
    Ok(true)
}

fn active_signing_key(
    roster: &engram_core::control::RosterState,
    device: &[u8; 16],
) -> rows_sql::R<[u8; 32]> {
    roster
        .devices
        .iter()
        .find_map(|(key, pseudonym)| (pseudonym == device).then_some(*key))
        .ok_or_else(|| RowsError::Conflict("wrapper_signer_inactive".into()))
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/wrapper-bind") {
        return None;
    }
    Some(store(req, rows, account_do).await)
}

async fn store<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    let enable_deadline = crate::auth::enable_deadline(req)?;
    let Some(locator) = req
        .headers()
        .get("x-engram-wrapper-locator")?
        .and_then(|value| crate::decode_hex::<32>(&value))
    else {
        return typed_error(400, "malformed_wrapper_binding");
    };
    let Some(body) =
        crate::read_limited_body(req, crate::wrapper_routes::MAX_WRAPPER_BYTES).await?
    else {
        return typed_error(413, "wrapper_body_too_large");
    };
    if body.len() < wrapper_routes::MIN_WRAPPER_BYTES || !body.starts_with(b"ENGW") {
        return typed_error(400, "malformed_wrapper_binding");
    }
    let signed_device = req.headers().get(wrapper_routes::SIGNER_HEADER)?;
    let row = WrapperRow {
        locator,
        wire_b3: *blake3::hash(&body).as_bytes(),
        wire_len: body.len() as u64,
    };
    // Hold only wrapper writers across the R2 await. Different locators share
    // an account cap; identical locators must never race different ciphertext.
    let _writer = account_do.wrapper_writer.lock().await;
    // A wrapper upload can enter the account object before deletion and wait
    // on this lock. Recheck deletion before writing bytes to R2.
    if account_do.is_account_deleted()? {
        return typed_error(403, "account_deleted");
    }
    let pending = crate::do_rows::storage(&account_do.state)
        .get::<super::super::purge_lifecycle::Followup>("purge_followup")
        .await?
        .is_some();
    if let Err(error) = super::super::purge_lifecycle::refuse_ownership(pending) {
        return wrapper_error(error);
    }
    let path = req.path();
    let account = path
        .trim_matches('/')
        .split('/')
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    let mut authorization = None;
    let mut signed_epoch_allowed = None;
    let mut now = None;
    if let Some(device) = signed_device {
        let Some(device) = crate::decode_hex::<16>(&device) else {
            return typed_error(400, "malformed_wrapper_binding");
        };
        let Some(headers) = SignedHeaders::parse(req.headers())? else {
            return typed_error(400, "wrapper_header_invalid");
        };
        let Some(account_id) = engram_core::wire_hex::decode::<16>(&account) else {
            return typed_error(400, "malformed_wrapper_binding");
        };
        let fold = match verified_fold(rows, Some(&account_do.verified_fold)) {
            Ok(fold) => fold,
            Err(error) => return crate::internal_error("wrapper roster", &error),
        };
        let roster = fold.state();
        let pubkey = match active_signing_key(roster, &device) {
            Ok(key) => key,
            Err(error) => return wrapper_error(error),
        };
        let message = engram_core::wrapper_put::signing_message(
            &account_id,
            &locator,
            &row.wire_b3,
            headers.epoch,
        );
        if !VerifyingKey::from_bytes(&pubkey).is_ok_and(|key| {
            key.verify_strict(&message, &Signature::from_bytes(&headers.signature))
                .is_ok()
        }) {
            return typed_error(403, "wrapper_signature_invalid");
        }
        let frame_epoch = wrapper_routes::format_2_epoch(&body);
        authorization = Some((device, pubkey, headers.epoch, frame_epoch));
        signed_epoch_allowed = Some(upload_epoch_allowed(
            frame_epoch,
            headers.epoch,
            roster.key_epoch,
        ));
        now = Some((roster.wrapper_locator, roster.key_epoch));
    }
    let mut admitted = wrapper_effects(rows, &account, &row, signed_epoch_allowed);
    let mut bootstrap_eviction = None;
    if matches!(&admitted, Err(RowsError::Conflict(code)) if code == COUNT_LIMIT)
        && enable_deadline.is_some()
    {
        if crate::auth::enable_expired(enable_deadline) {
            return typed_error(401, crate::auth::ENABLE_EXPIRED);
        }
        bootstrap_eviction =
            crate::bootstrap_wrappers::oldest(rows, &account_do.env, &account).await?;
    }
    if let (Err(RowsError::Conflict(code)), Some((named, epoch))) = (&admitted, now) {
        if code == COUNT_LIMIT && make_room(rows, account_do, &account, named, epoch).await? {
            admitted = wrapper_effects(rows, &account, &row, signed_epoch_allowed);
        }
    }
    if bootstrap_eviction.is_none() {
        if let Err(error) = admitted {
            return wrapper_error(error);
        }
    }
    if crate::auth::enable_expired(enable_deadline) {
        return typed_error(401, crate::auth::ENABLE_EXPIRED);
    }
    let key = wrapper_routes::key(&account, &hex(&locator));
    let bucket = account_do.env.bucket("ENGRAM_OBJECTS")?;
    rows.counting()
        .counters()
        .add_usage(crate::metering::MeterDelta {
            r2_class_b_ops: 1,
            ..Default::default()
        });
    let existing = bucket.head(&key).await?;
    if existing.as_ref().is_some_and(|object| {
        object.size() != row.wire_len
            || object
                .custom_metadata()
                .ok()
                .and_then(|m| m.get("ct_b3").cloned())
                .as_deref()
                != Some(hex(&row.wire_b3).as_str())
    }) {
        return typed_error(409, "wrapper_locator_bound_differently");
    }
    let stored = existing.is_none();
    if stored {
        // The runtime suite exercises an interrupted R2 write without creating
        // persistent ownership for bytes the object store never accepted.
        if crate::test_hooks_enabled(&account_do.env)
            && req
                .headers()
                .get("x-engram-test-wrapper-write-failure")?
                .is_some()
        {
            return crate::internal_error("wrapper R2 write", &"injected wrapper R2 write failure");
        }
        rows.counting()
            .counters()
            .add_usage(crate::metering::MeterDelta {
                r2_class_a_ops: 1,
                ..Default::default()
            });
        if crate::test_hooks_enabled(&account_do.env) {
            account_do.test_wrapper_put_pause.wait().await?;
        }
        if crate::auth::enable_expired(enable_deadline) {
            return typed_error(401, crate::auth::ENABLE_EXPIRED);
        }
        bucket
            .put(&key, body)
            .custom_metadata([("ct_b3".into(), hex(&row.wire_b3))])
            .execute()
            .await?;
    }
    // No ownership row or quota debit exists until R2 accepts the bytes.
    // Recheck after R2: the control chain or ownership may have changed while
    // the write was pending. The signature remains valid only for the same key.
    if crate::test_hooks_enabled(&account_do.env) {
        account_do.test_wrapper_commit_pause.wait().await?;
    }
    let cache = std::rc::Rc::clone(&account_do.verified_fold);
    let account_for_write = account.clone();
    let committed = async {
        if bootstrap_eviction.is_some() {
            crate::bootstrap_wrappers::arm(account_do)
                .await
                .map_err(|error| RowsError::Storage(error.to_string()))?;
        }
        account_do
            .in_ownership_transaction(rows, move |page| {
                if crate::auth::enable_expired(enable_deadline) {
                    return Err(RowsError::Conflict(crate::auth::ENABLE_EXPIRED.into()));
                }
                let signed_epoch_allowed =
                    if let Some((device, signed_by, epoch, frame_epoch)) = authorization {
                        let fold = verified_fold(&*page, Some(&cache))?;
                        let roster = fold.state();
                        if active_signing_key(roster, &device)? != signed_by {
                            return Err(RowsError::Conflict("wrapper_signature_invalid".into()));
                        }
                        Some(upload_epoch_allowed(frame_epoch, epoch, roster.key_epoch))
                    } else {
                        None
                    };
                if let Some(oldest) = bootstrap_eviction {
                    if page.account_exists()? {
                        return Err(RowsError::Conflict(WRAPPER_SIGNATURE_REQUIRED.into()));
                    }
                    page.queue_wrapper_deletion(vec![oldest], None)?;
                    page.record_account_identity(&account_for_write)?;
                }
                let effects =
                    wrapper_effects(&*page, &account_for_write, &row, signed_epoch_allowed)?;
                page.apply(&effects)?;
                // A new binding can reuse a locator whose old ownership was
                // retired. The writer lock keeps an R2 delete from racing it.
                page.ack_wrapper_deletes(&[row.locator])
            })
            .await
    }
    .await;
    if let Err(error) = committed {
        if stored {
            let cleanup = if crate::test_hooks_enabled(&account_do.env)
                && account_do.test_wrapper_rollback_failure.get()
            {
                account_do
                    .test_wrapper_rollback_failures
                    .set(account_do.test_wrapper_rollback_failures.get() + 1);
                Err(worker::Error::RustError(
                    "injected wrapper rollback DELETE failure".into(),
                ))
            } else {
                bucket.delete(&key).await
            };
            if let Err(cleanup) = cleanup {
                worker::console_error!("wrapper rollback cleanup failed: {cleanup}");
            }
        }
        return wrapper_error(error);
    }
    if let Some(oldest) = bootstrap_eviction {
        if crate::test_hooks_enabled(&account_do.env) {
            account_do.test_wrapper_retirement_pause.wait().await?;
        }
        if let Err(error) = account_do
            .delete_wrapper_page(rows, &account, vec![oldest])
            .await
        {
            worker::console_error!("deleting replaced bootstrap recovery copy: {error}");
        }
    }
    Response::ok(if stored { "stored" } else { "exists" })
}

fn wrapper_error(error: RowsError) -> Result<Response> {
    match error {
        RowsError::Conflict(code) if code == crate::auth::ENABLE_EXPIRED => typed_error(401, &code),
        RowsError::Conflict(code)
            if matches!(
                code.as_str(),
                "wrapper_signer_inactive"
                    | "wrapper_signature_invalid"
                    | WRAPPER_SIGNATURE_REQUIRED
            ) =>
        {
            typed_error(403, &code)
        }
        RowsError::Conflict(code) => typed_error(409, &code),
        RowsError::InvalidInput(code) => typed_error(400, &code),
        error => crate::internal_error("wrapper", &error),
    }
}

#[cfg(test)]
mod tests {
    use super::rows_sql::{
        effective_quota, AccountRows, Effect, MemRows, RowsError, WrapperRow, DEFAULT_QUOTA_BYTES,
    };
    use super::wrapper_effects;

    /// An enrolled account (non-zero control head) whose registers keep the
    /// stored quota at 0 and have `used_bytes` already charged.
    fn enrolled_zero_quota(used_bytes: u64) -> MemRows {
        let mut rows = MemRows::new();
        let mut registers = rows.registers().unwrap();
        assert_eq!(registers.quota_bytes, 0);
        registers.used_bytes = used_bytes;
        rows.apply(&[
            Effect::SetControlHead([7; 32]),
            Effect::UpdateRegisters(registers),
        ])
        .unwrap();
        rows
    }

    fn wrapper(locator: u8, wire_len: u64) -> WrapperRow {
        WrapperRow {
            locator: [locator; 32],
            wire_b3: [locator; 32],
            wire_len,
        }
    }

    const SIGNED: Option<bool> = Some(true);

    /// A stored quota of 0 means the default 10 GiB ceiling, as publish
    /// reservations read it: a wrapper that lands exactly on that ceiling is
    /// charged, the stored quota stays 0, and one byte more is refused.
    #[test]
    fn zero_quota_wrapper_upload_uses_the_default_ceiling() {
        assert_eq!(effective_quota(0), DEFAULT_QUOTA_BYTES);
        let fresh = enrolled_zero_quota(0);
        let effects = wrapper_effects(&fresh, "acct", &wrapper(1, 96), SIGNED).unwrap();
        assert!(
            matches!(effects.last(), Some(Effect::UpdateRegisters(registers)) if registers.used_bytes == 96 && registers.quota_bytes == 0),
            "{effects:?}"
        );

        let rows = enrolled_zero_quota(DEFAULT_QUOTA_BYTES - 100);
        let effects = wrapper_effects(&rows, "acct", &wrapper(2, 100), SIGNED).unwrap();
        assert!(
            matches!(effects.last(), Some(Effect::UpdateRegisters(registers)) if registers.used_bytes == DEFAULT_QUOTA_BYTES && registers.quota_bytes == 0),
            "{effects:?}"
        );
        assert_eq!(
            wrapper_effects(&rows, "acct", &wrapper(3, 101), SIGNED),
            Err(RowsError::Conflict(
                super::rows_sql::STORAGE_CEILING_EXCEEDED.into()
            ))
        );
    }

    /// An unsigned upload binds only before genesis; afterwards it is refused
    /// even when it repeats a row that is already bound.
    #[test]
    fn unsigned_upload_binds_only_without_a_control_head() {
        let bootstrap = MemRows::new();
        assert!(wrapper_effects(&bootstrap, "acct", &wrapper(1, 96), None).is_ok());
        let mut rows = enrolled_zero_quota(0);
        rows.apply(&[Effect::UpsertWrapper(wrapper(1, 96))])
            .unwrap();
        for row in [wrapper(1, 96), wrapper(2, 96)] {
            assert_eq!(
                wrapper_effects(&rows, "acct", &row, None),
                Err(RowsError::Conflict(
                    super::WRAPPER_SIGNATURE_REQUIRED.into()
                ))
            );
        }
        assert_eq!(
            wrapper_effects(&rows, "acct", &wrapper(1, 96), SIGNED),
            Ok(Vec::new()),
            "a signed byte-identical retry is still answered"
        );
    }
}
