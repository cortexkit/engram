use super::{
    check_genesis_quota, commit_genesis, genesis_bindings, genesis_credit_denial,
    lifecycle_effects, quota_refusal, refusal, LifecycleRequest,
};
use crate::account_do::rows_sql::{self, AccountRows, RowsError, SqlRows};
use crate::{account_do::EngramAccountDo, auth, typed_error};
use engram_core::jwt::Attestation;
use serde::Deserialize;
use worker::{Response, Result};

fn first_record<B: rows_sql::SqlBackend>(rows: &SqlRows<B>) -> rows_sql::R<Option<Vec<u8>>> {
    #[derive(Deserialize)]
    struct First {
        #[serde(with = "serde_bytes")]
        wire: Vec<u8>,
    }
    rows.counting()
        .query_typed::<First>("SELECT wire FROM v2_control_chain WHERE seq=0", &[])
        .map(|mut found| found.pop().map(|record| record.into_inner().wire))
        .map_err(RowsError::Storage)
}

pub(super) async fn apply<B: rows_sql::SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account_do: &EngramAccountDo,
    account_id: [u8; 16],
    request: LifecycleRequest,
    attestation: Attestation,
    deadline: u64,
    account_limit: u64,
) -> Result<Response> {
    let LifecycleRequest::GenesisCreate {
        quota_bytes,
        control_head,
        ref control_record,
        ..
    } = request
    else {
        return typed_error(403, auth::ENABLE_FORBIDDEN);
    };
    if !auth::ENABLE_QUOTA_BYTES.contains(&quota_bytes) {
        return typed_error(400, auth::QUOTA_OUT_OF_RANGE);
    }

    // A replay doesn't ask for new storage: running out of credit must not
    // turn a lost success reply into a refusal. Recheck during the transaction.
    let credit_checked = match first_record(rows) {
        Ok(None) => {
            // Refuse before arming cleanup for unused bootstrap copies.
            if let Err(error) = check_genesis_quota(quota_bytes, account_limit) {
                return quota_refusal(error, account_limit, Some(quota_bytes));
            }
            if let Some(response) = genesis_credit_denial(&account_do.env, account_id).await {
                return response;
            }
            true
        }
        Ok(Some(_)) => false,
        Err(error) => return refusal(error),
    };
    // Nothing may evict or delete a copy between checking its ownership and
    // committing the record that names it. Purge still has its own write fence.
    let _writer = account_do.wrapper_writer.lock().await;
    let retired = if credit_checked {
        match rows.wrapper_locators() {
            Ok(locators) => locators
                .into_iter()
                .filter(|locator| *locator != attestation.wrapper_locator)
                .collect::<Vec<_>>(),
            Err(error) => return refusal(error),
        }
    } else {
        Vec::new()
    };
    if !retired.is_empty() {
        crate::bootstrap_wrappers::arm(account_do).await?;
    }
    if crate::test_hooks_enabled(&account_do.env) {
        account_do.test_genesis_commit_pause.wait().await?;
    }
    let retired_in_transaction = retired.clone();
    let wire = control_record.clone();
    let applied = account_do
        .in_ownership_transaction(rows, move |page| {
            if auth::enable_expired(Some(deadline)) {
                return Err(RowsError::Conflict(auth::ENABLE_EXPIRED.into()));
            }
            if page.registers()?.purging {
                return Err(RowsError::Conflict("purge_in_progress".into()));
            }
            if let Some(first) = first_record(page)? {
                return if first == wire {
                    Ok(None)
                } else {
                    Err(RowsError::Conflict("genesis_exists".into()))
                };
            }
            if !credit_checked {
                // The account was reset between the earlier read and this write.
                return Err(RowsError::Conflict("purge_in_progress".into()));
            }
            if !page
                .wrapper(&attestation.wrapper_locator)?
                .is_some_and(|row| row.wire_b3 == attestation.wrapper_ct_hash)
            {
                return Err(RowsError::Conflict("recovery_copy_missing".into()));
            }
            page.queue_wrapper_deletion(retired_in_transaction, Some(0))?;
            let bindings = genesis_bindings(&wire);
            let effects = lifecycle_effects(page, account_id, request, account_limit)?;
            commit_genesis(page, &effects, &bindings)?;
            crate::backup_started::Pending::enqueue(page, account_id, control_head).map(Some)
        })
        .await;
    match applied {
        Ok(pending) => {
            if let Some(pending) = pending {
                pending.send_in_background(account_do, rows);
                if let Err(error) = account_do
                    .delete_retired_wrappers(rows, &crate::hex(&account_id), retired)
                    .await
                {
                    worker::console_error!("retiring unnamed bootstrap recovery copies: {error}");
                }
            }
            Response::from_json(&serde_json::json!({"applied": true}))
        }
        Err(RowsError::Conflict(code)) if code == auth::ENABLE_EXPIRED => typed_error(401, &code),
        Err(error) => quota_refusal(error, account_limit, Some(quota_bytes)),
    }
}
