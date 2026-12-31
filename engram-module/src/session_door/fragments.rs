use super::{
    invalid_field, refusal, stored_offset, RefusalNext, Result, RetentionRefusal, MAX_CALL_BYTES,
};
use crate::{fragment_deletions::Decision, EngramState};
use engram_store::fragments::{FragmentPage, HeldReason};
use serde_json::{json, Value};

const BIND: &str = "session.fragment_bind";
const DELETE: &str = "session.fragment_delete";
const LIST: &str = "session.fragments";
const READ: &str = "session.fragment_read";
const DROP: &str = "session.fragment_drop";
pub(super) const METHODS: &[&str] = &[BIND, DELETE, LIST, READ, DROP];
const PAGE: usize = 32;
const MAX_HEADER: usize = 4096;
const DELETION_UNKNOWN: &str = "deletion_unknown";
const NOT_BOUND: &str = "not_bound";
const FRAGMENT_GONE: &str = "fragment_gone";

pub(super) const REFUSALS: &[RetentionRefusal] = &[
    RetentionRefusal {
        code: "invalid_request",
        methods: METHODS,
        meaning: "Fix the malformed request field.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "caller_forbidden",
        methods: METHODS,
        meaning: "Use a current unscoped route for the owning module.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "stream_label_too_long",
        methods: METHODS,
        meaning: "The attested module id is too long to name a stream.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: "unavailable",
        methods: METHODS,
        meaning: "The local store could not answer.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: "offset_out_of_range",
        methods: &[READ],
        meaning: "Use an offset within the part's listed bounds.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: DELETION_UNKNOWN,
        methods: &[READ],
        meaning: "The current hub could not prove the part is readable; retry later.",
        next: RefusalNext::Retry,
    },
    RetentionRefusal {
        code: NOT_BOUND,
        methods: &[READ],
        meaning: "A lifetime has not claimed this held part.",
        next: RefusalNext::Stop,
    },
    RetentionRefusal {
        code: FRAGMENT_GONE,
        methods: &[READ],
        meaning: "The part does not exist in this module's stream anymore.",
        next: RefusalNext::Stop,
    },
];

#[cfg(test)]
pub(crate) mod fragment_tests;

fn unavailable(_: impl std::fmt::Display) -> Value {
    refusal("unavailable")
}

fn lifetime(params: &Value) -> Result<&str> {
    params["lifetime"]
        .as_str()
        .filter(|value| {
            (1..=64).contains(&value.len())
                && value
                    .bytes()
                    .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
        })
        .ok_or_else(|| invalid_field("lifetime"))
}

fn id(params: &Value, field: &str) -> Result<[u8; 16]> {
    params[field]
        .as_str()
        .and_then(engram_core::wire_hex::decode::<16>)
        .ok_or_else(|| invalid_field(field))
}

pub(super) async fn execute(
    state: &EngramState,
    stream: &str,
    method: &str,
    params: &Value,
) -> Result<Value> {
    let module = stream
        .strip_prefix("reserved:")
        .ok_or_else(|| refusal("caller_forbidden"))?;
    if let Some(error) = state.absent_store_door_refusal() {
        return Err(error);
    }
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    if !params.is_object() {
        return Err(invalid_field("params"));
    }
    if method == LIST {
        return list(state, store, stream, params).await;
    }
    let session = EngramState::session_ref(params).map_err(|_| invalid_field("sessionRef"))?;
    match method {
        BIND => {
            let lifetime = lifetime(params)?;
            let header = &params["header"];
            let encoded = header.to_string();
            if !header.is_object() || encoded.len() > MAX_HEADER {
                return Err(invalid_field("header"));
            }
            let alive = stored_offset(params, "alive_since_ms")? as i64;
            store
                .bind_fragment(module, stream, session, lifetime, &encoded, alive)
                .map_err(unavailable)?;
            Ok(json!({"accepted":true}))
        }
        DELETE => {
            store
                .delete_fragment_lifetime(module, session, lifetime(params)?)
                .map_err(unavailable)?;
            state.fragment_deletions.has_work();
            Ok(json!({"accepted":true}))
        }
        DROP => Ok(
            json!({"dropped":store.drop_fragment(stream, session, id(params, "part")?).map_err(unavailable)?}),
        ),
        READ => {
            let part = id(params, "part")?;
            let from = stored_offset(params, "start")?;
            let limit = stored_offset(params, "limit")?;
            if !(1..=MAX_CALL_BYTES as u64).contains(&limit) {
                return Err(invalid_field("limit"));
            }
            let binding = store
                .fragment_binding(stream, session, part)
                .map_err(unavailable)?
                .ok_or_else(|| refusal(FRAGMENT_GONE))?
                .ok_or_else(|| refusal(NOT_BOUND))?;
            let decisions = state
                .fragment_deletions
                .check(store, &state.connection_file_path, &[binding.key])
                .await;
            match decisions[0] {
                Decision::Unknown => return Err(refusal(DELETION_UNKNOWN)),
                Decision::Deleted => return Err(refusal(FRAGMENT_GONE)),
                Decision::Allowed => (),
            }
            let store = store.clone();
            let stream = stream.to_owned();
            let page = tokio::task::spawn_blocking(move || {
                store.read_fragment(&stream, session, part, binding.key, from, limit as usize)
            })
            .await
            .map_err(unavailable)?
            .map_err(unavailable)?;
            match page {
                FragmentPage::Gone => Err(refusal(FRAGMENT_GONE)),
                FragmentPage::NotBound => Err(refusal(NOT_BOUND)),
                FragmentPage::OutOfRange { end } => {
                    Err(json!({"error":"offset_out_of_range","streamEnd":end}))
                }
                FragmentPage::Bytes { end, bytes } => Ok(json!({"bytes":crate::hex_bytes(&bytes),
                    "fromOffset":from,"endOffset":from + bytes.len() as u64,"streamEnd":end})),
            }
        }
        _ => Err(super::unknown_method(super::SERVICE_ID, method)),
    }
}

async fn list(
    state: &EngramState,
    store: &engram_store::EngramStore,
    stream: &str,
    params: &Value,
) -> Result<Value> {
    let after = params
        .get("after")
        .filter(|value| !value.is_null())
        .map(|_| id(params, "after"))
        .transpose()?;
    let (reader, label) = (store.clone(), stream.to_owned());
    let mut fragments =
        tokio::task::spawn_blocking(move || reader.held_fragments(&label, after, PAGE + 1))
            .await
            .map_err(unavailable)?
            .map_err(unavailable)?;
    let next = if fragments.len() > PAGE {
        fragments.pop();
        Some(crate::hex16(&fragments[PAGE - 1].part))
    } else {
        None
    };
    let keys: Vec<_> = fragments
        .iter()
        .filter_map(|row| row.binding.as_ref().map(|bind| bind.key))
        .collect();
    let decisions = state
        .fragment_deletions
        .check(store, &state.connection_file_path, &keys)
        .await;
    let mut decisions = decisions.into_iter();
    let mut rows = Vec::new();
    for row in fragments {
        let (lifetime, header, readable) = if let Some(binding) = row.binding {
            let readable = match decisions.next().expect("decision for each bound part") {
                Decision::Deleted => continue,
                Decision::Allowed => json!(true),
                Decision::Unknown => json!({"code":DELETION_UNKNOWN}),
            };
            (
                Some(binding.lifetime),
                serde_json::from_str::<Value>(&binding.header).map_err(unavailable)?,
                readable,
            )
        } else {
            (None, Value::Null, json!({"code":NOT_BOUND}))
        };
        let reason = match row.reason {
            HeldReason::UnprovenGap => "unproven_gap",
            HeldReason::UnexplainedStartInCloud => "unexplained_start_in_cloud",
        };
        rows.push(json!({"sessionRef":crate::hex16(&row.session),"part":crate::hex16(&row.part),
            "lifetime":lifetime,"header":header,"start":row.start,"end":row.end,"digest":crate::hex_bytes(&row.digest),
            "missing":{"from":row.end,"to":row.missing_to},"reason":reason,
            "held_since_ms":row.held_since_ms,"readable":readable}));
    }
    Ok(json!({"rows":rows,"nextAfter":next}))
}
