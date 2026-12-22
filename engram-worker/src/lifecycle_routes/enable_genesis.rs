use super::{
    commit_genesis, genesis_bindings, genesis_credit_denial, lifecycle_effects, refusal,
    LifecycleRequest,
};
use crate::account_do::rows_sql::{self, AccountRows, RowsError, SqlRows};
use crate::{account_do::EngramAccountDo, auth, typed_error};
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
    deadline: u64,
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
            if let Some(response) = genesis_credit_denial(&account_do.env, account_id).await {
                return response;
            }
            true
        }
        Ok(Some(_)) => false,
        Err(error) => return refusal(error),
    };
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
            let bindings = genesis_bindings(&wire);
            let effects = lifecycle_effects(page, account_id, request)?;
            commit_genesis(page, &effects, &bindings)?;
            crate::backup_started::Pending::enqueue(page, account_id, control_head).map(Some)
        })
        .await;
    match applied {
        Ok(pending) => {
            if let Some(pending) = pending {
                pending.send_in_background(account_do, rows);
            }
            Response::from_json(&serde_json::json!({"applied": true}))
        }
        Err(RowsError::Conflict(code)) if code == auth::ENABLE_EXPIRED => typed_error(401, &code),
        Err(error) => refusal(error),
    }
}
