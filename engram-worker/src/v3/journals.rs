//! Device-authenticated journal claims and append. Credit may require I/O;
//! the lease, account fences, proof and tail effects are checked after it.

use super::{
    leases, routes::Route, sessions, set_store::storage_error, settlement, store::SqlStore,
};
use crate::{
    account_do::EngramAccountDo,
    rows_sql::{control_reader::JOURNAL_TAIL_CONTROL_READER, AccountRows, SqlBackend, SqlRows},
};
use engram_core::cloud::v3::{
    claim::{self, ReceiptContext, ReceiptKeys},
    decide::{self, tails, Receipts},
    journal_wire::{JournalReply, JournalRequest},
    refusal::Refusal,
    session::Hex,
    session_wire::Reply,
    store::{BatchKey, BatchState, Domain, SeqKey, Store, Writer},
};
use worker::{Request, Response, Result};

pub(super) const TAIL_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v3_chat_tails (
    session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16 OR (length(session_ref)=17 AND substr(session_ref,17,1)=x'00')),
    copy_id BLOB CHECK(copy_id IS NULL OR length(copy_id)=16),
    object_id BLOB, wire_len INTEGER, wire_b3 BLOB, key_epoch INTEGER, encoding INTEGER,
    last_seq INTEGER NOT NULL, unread_bind_gen INTEGER,
    CHECK((object_id IS NULL AND wire_len IS NULL AND wire_b3 IS NULL AND key_epoch IS NULL AND encoding IS NULL AND last_seq=0 AND unread_bind_gen IS NULL)
      OR (object_id IS NOT NULL AND length(object_id)=16 AND wire_len IS NOT NULL AND wire_len>0 AND wire_len<=5242880
          AND wire_b3 IS NOT NULL AND length(wire_b3)=32 AND key_epoch IS NOT NULL AND key_epoch BETWEEN 0 AND 4294967295
          AND encoding IS NOT NULL AND encoding=1 AND last_seq>0 AND (unread_bind_gen IS NULL OR unread_bind_gen>0)))
) WITHOUT ROWID";

fn respond<T: serde::Serialize>(result: std::result::Result<T, Refusal>) -> Result<Response> {
    match result {
        Ok(reply) => Response::from_json(&reply),
        Err(code) => crate::typed_error(code.http_status(), code.code()),
    }
}

pub(crate) async fn handle<B: SqlBackend + 'static>(
    route: Route,
    body: Option<serde_json::Value>,
    req: &mut Request,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
) -> Result<Response> {
    if route == Route::TailAppend
        && account
            .env
            .var("ENGRAM_REFUSE_JOURNAL")
            .is_ok_and(|value| value.to_string() == "1")
    {
        return Response::error("not found", 404);
    }
    let parsed = super::session_request_body(req, body)
        .await
        .and_then(|body| serde_json::from_value::<JournalRequest>(body).ok());
    let Some(parsed) = parsed else {
        return respond::<Reply>(Err(Refusal::InvalidInput));
    };
    account.test_v3_body_pause().await?;
    if let Some(refused) = super::admission_refusal(rows)? {
        return Ok(refused);
    }
    let device = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)?
        .and_then(|v| crate::decode_hex::<16>(&v));
    let (Some(device), Some((account_id, generation))) = (device, sessions::trusted_context(req)?)
    else {
        return crate::typed_error(403, "device_token_required");
    };
    let store = match SqlStore::new(rows) {
        Ok(store) => store,
        Err(e) => return respond::<Reply>(Err(e)),
    };
    let keys = ReceiptKeys::derive(&crate::receipt_key(&account.env)?);
    let now = rows.request_time();
    let fence = |writer, control_head, account_generation, now| {
        let current_generation = super::admission_generation(rows)?;
        leases::renew_in_transaction(&store, writer, now, false)?;
        if rows.control_head().map_err(storage_error)? != control_head {
            return Err(Refusal::StaleControlHead);
        }
        if generation != account_generation || current_generation != account_generation {
            return Err(Refusal::StaleAccountGeneration);
        }
        Ok(())
    };
    match parsed {
        JournalRequest::Claim {
            term,
            instance_id,
            control_head,
            account_generation,
            client_key,
            claim,
        } if route == Route::JournalClaim => {
            let writer = Writer {
                device,
                term,
                instance: instance_id.0,
            };
            let key = BatchKey {
                domain: Domain::Journal,
                owner: device,
                seq_key: SeqKey::ClientKey(client_key.0),
            };
            if let Some(response) =
                crate::credit::upload_refusal(rows, &account.env, account_id, now, || {
                    Ok(store.batch(key)?.is_some())
                })
                .await?
            {
                return Ok(response);
            }
            let now = crate::request_now(req, &account.env)?;
            #[cfg(feature = "test-hooks")]
            let now = account.v3_hooks.borrow().clock(&account.env, now);
            if let Some(refused) = super::admission_refusal(rows)? {
                return Ok(refused);
            }
            respond(store.transaction(|| {
                fence(writer, control_head.0, account_generation, now)?;
                if store.batch(key)?.is_none()
                    && !rows
                        .devices_below_control_reader(JOURNAL_TAIL_CONTROL_READER)
                        .map_err(storage_error)?
                        .is_empty()
                {
                    return Err(Refusal::TailReadersPending);
                }
                let mut batch_id = [0; 16];
                getrandom::getrandom(&mut batch_id).map_err(storage_error)?;
                let effects = decide::claim_admission(
                    &store,
                    decide::ClaimRequest {
                        key,
                        batch_id,
                        device,
                        claims: vec![claim],
                        writer: Some(writer),
                    },
                    now,
                )?;
                store.apply(&effects)?;
                let batch = store.batch(key)?.ok_or(Refusal::SetCorrupt)?;
                if batch.state != BatchState::Open || batch.expires_at <= now {
                    return Err(Refusal::ClaimExpired);
                }
                settlement::arm_session_expiry(rows, batch.expires_at).map_err(storage_error)?;
                let context = ReceiptContext::from_verified_account(account_id, generation);
                Ok(Reply::Claimed {
                    batch_id: Hex(batch.batch_id),
                    expires_at: batch.expires_at,
                    receipts: batch
                        .claims
                        .iter()
                        .map(|c| {
                            Hex(claim::mac(
                                &keys.claim,
                                &claim::claim_mac_input(
                                    context,
                                    batch.batch_id,
                                    c,
                                    batch.expires_at,
                                ),
                            ))
                        })
                        .collect(),
                })
            }))
        }
        JournalRequest::Append {
            term,
            instance_id,
            control_head,
            account_generation,
            object,
            receipt,
            entries,
        } if route == Route::TailAppend => respond(store.transaction(|| {
            let writer = Writer {
                device,
                term,
                instance: instance_id.0,
            };
            fence(writer, control_head.0, account_generation, now)?;
            let result = tails::append(
                &store,
                tails::Append {
                    writer,
                    object,
                    receipt,
                    entries: &entries,
                },
                Receipts {
                    account: account_id,
                    keys: &keys,
                },
                now,
            )?;
            store.apply(&result.effects)?;
            Ok(JournalReply::TailAppended {
                accepted: result.accepted,
            })
        })),
        _ => respond::<Reply>(Err(Refusal::InvalidInput)),
    }
}
