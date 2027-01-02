//! Opt-in fields are removed before the strict legacy decoder sees a body.
//! Replies without the opt-in still use the legacy serializer directly.

use super::{routes::Route, store::SqlStore};
use crate::rows_sql::SqlBackend;
use engram_core::cloud::v3::{
    decide::tails,
    journal_wire::{TailOptions, TailView, WithTail},
    refusal::Refusal,
    store::{ChatTail, Result},
};
use serde::Serialize;
use serde_json::{Map, Value};
use worker::Response;

pub(super) fn take_options(route: Route, body: &mut Value) -> Result<TailOptions> {
    let fields = body.as_object_mut().ok_or(Refusal::InvalidInput)?;
    let allowed: &[&str] = match route {
        Route::ContainerRead => &["with_tail"],
        Route::ContainerBind => &["with_tail", "tail_given_up"],
        Route::ContainerTake | Route::CutTakeover => &["with_tail", "tail", "tail_given_up"],
        Route::ContainerReplace => &["with_tail", "tail"],
        Route::ContainerRemove | Route::ContainerDiscard => &["tail"],
        Route::SessionClaimBatch | Route::SessionCas => &["tail_read"],
        _ => &[],
    };
    let options = allowed
        .iter()
        .filter_map(|&name| fields.remove(name).map(|value| (name.into(), value)))
        .collect::<Map<_, _>>();
    serde_json::from_value(Value::Object(options)).map_err(|_| Refusal::InvalidInput)
}

pub(super) fn compare_take(tail: Option<ChatTail>, options: TailOptions) -> Result<()> {
    if options.with_tail && options.tail.is_none() {
        return Err(Refusal::TailChanged);
    }
    tails::compare(tail, options.tail)
}

pub(super) fn acquire<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    key: &[u8],
    bind_gen: u64,
    options: TailOptions,
    tail: Option<ChatTail>,
) -> Result<Option<TailView>> {
    let updated = tails::after_acquire(tail, bind_gen, options)?;
    if let Some(tail) = updated {
        store.put_chat_tail(key, tail)?;
    }
    Ok(updated.or(tail).map(|t| t.view))
}

pub(super) fn binding_reply<T: Serialize>(
    reply: T,
    tail: Option<TailView>,
    options: TailOptions,
) -> worker::Result<Response> {
    if options.tail_given_up.is_some() {
        worker::console_log!("session journal tail given up");
    }
    if options.with_tail {
        Response::from_json(&WithTail { reply, tail })
    } else {
        Response::from_json(&reply)
    }
}
