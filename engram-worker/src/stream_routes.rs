//! Binary device-stream routes. The token owns the writer namespace. Reads need
//! current membership; exact append resends remain available after removal.
use super::*;
use engram_core::cloud::device_stream::{self as decisions, StreamDecision};
use engram_core::device_stream::{
    StreamAppendRequest, StreamHeadsRequest, STREAM_APPEND_BODY_CAP, STREAM_COUNT_CAP,
};
use rows_sql::{RowsError, SqlBackend, SqlRows, R};
use serde_json::{json, Value};

const HEADS_BODY_CAP: usize = crate::STREAM_HEADS_BODY_CAP as usize;

#[derive(Debug, PartialEq)]
pub(super) enum Reply {
    Json(u16, Value),
    Binary(Vec<u8>),
}

impl Reply {
    fn error(status: u16, code: &str) -> Self {
        Self::Json(status, json!({"error":code}))
    }

    fn invalid(field: &str) -> Self {
        Self::Json(422, json!({"error":"invalid_request","field":field}))
    }

    fn too_large() -> Self {
        Self::Json(413, json!({"error":"too_large","field":"body"}))
    }

    pub(super) fn response(self) -> Result<Response> {
        match self {
            Self::Json(status, body) => Ok(Response::from_json(&body)?.with_status(status)),
            Self::Binary(bytes) => {
                let mut response = Response::from_bytes(bytes)?;
                response
                    .headers_mut()
                    .set("Content-Type", "application/octet-stream")?;
                Ok(response)
            }
        }
    }
}

pub(super) fn unavailable(route: &str, error: &impl std::fmt::Display) -> Reply {
    #[cfg(target_arch = "wasm32")]
    worker::console_error!("{route} unavailable: {error}");
    #[cfg(not(target_arch = "wasm32"))]
    eprintln!("{route} unavailable: {error}");
    Reply::error(503, "unavailable")
}

fn storage_error(error: RowsError) -> worker::Error {
    worker::Error::RustError(error.to_string())
}

pub(super) fn route_name(path: &str) -> Option<&'static str> {
    let mut parts = path.trim_matches('/').split('/');
    if parts.next()? != "a" {
        return None;
    }
    parts.next()?;
    match parts.next()? {
        "stream" if parts.next() == Some("append") => Some("stream.append"),
        "stream" => Some("stream.read"),
        "stream-heads" => Some("stream-heads"),
        _ => None,
    }
}

fn token_writer(value: Option<&str>) -> std::result::Result<[u8; 16], Reply> {
    value
        .and_then(crate::decode_hex::<16>)
        .ok_or_else(|| Reply::error(403, "not_member"))
}

fn decode_append(body: &[u8]) -> std::result::Result<StreamAppendRequest, Reply> {
    if body.len() > STREAM_APPEND_BODY_CAP {
        return Err(Reply::too_large());
    }
    StreamAppendRequest::decode(body).map_err(|_| Reply::invalid("body"))
}

fn decode_heads(body: &[u8]) -> std::result::Result<StreamHeadsRequest, Reply> {
    if body.len() > HEADS_BODY_CAP {
        return Err(Reply::too_large());
    }
    StreamHeadsRequest::decode(body).map_err(|_| Reply::invalid("body"))
}

fn prepare_append<B: SqlBackend>(rows: &SqlRows<B>, request: &StreamAppendRequest) -> R<()> {
    if request.fence.is_some() {
        rows.prepare_agent_sync_schema()?;
    }
    rows.prepare_stream_schema()
}

fn append<B: SqlBackend>(
    rows: &mut SqlRows<B>,
    request: &StreamAppendRequest,
    account: [u8; 16],
    writer: [u8; 16],
) -> R<Reply> {
    let decision = decisions::append(rows, account, writer, request, |key| {
        agent_sync_routes::authorized_signer(rows, key, Some(writer))
    })?;
    rows.apply(&decision.effects)?;
    Ok(match decision.result {
        Ok(success) => Reply::Json(200, json!({"seq_end":success.seq_end})),
        Err(refusal) => Reply::Json(refusal.status(), refusal.body()),
    })
}

fn binary<T>(
    decision: StreamDecision<T>,
    encode: impl FnOnce(T) -> std::result::Result<Vec<u8>, engram_core::device_stream::Error>,
) -> R<Reply> {
    match decision.result {
        Ok(value) => encode(value)
            .map(Reply::Binary)
            .map_err(|error| RowsError::Storage(error.to_string())),
        Err(refusal) => Ok(Reply::Json(refusal.status(), refusal.body())),
    }
}

#[derive(Debug, PartialEq)]
struct ReadQuery {
    writer: [u8; 16],
    tag: [u8; 32],
    after: u64,
    limit: usize,
}

fn lower_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if !value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    crate::decode_hex(value)
}

fn decimal(value: Option<&str>) -> Option<u64> {
    let value = value.filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))?;
    value
        .parse()
        .ok()
        .filter(|n| crate::bounded_sql_integer(*n).is_ok())
}

fn read_query(
    writer: &str,
    pairs: impl IntoIterator<Item = (String, String)>,
) -> std::result::Result<ReadQuery, Reply> {
    let writer = lower_hex(writer).ok_or_else(|| Reply::invalid("writer"))?;
    let (mut tag, mut after, mut limit) = (None, None, None);
    for (key, value) in pairs {
        let slot = match key.as_str() {
            "tag" => &mut tag,
            "after" => &mut after,
            "limit" => &mut limit,
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(Reply::invalid(&key));
        }
    }
    let tag = tag
        .as_deref()
        .and_then(lower_hex)
        .ok_or_else(|| Reply::invalid("tag"))?;
    let after = decimal(after.as_deref()).ok_or_else(|| Reply::invalid("after"))?;
    let limit = decimal(limit.as_deref())
        .filter(|n| (1..=STREAM_COUNT_CAP as u64).contains(n))
        .ok_or_else(|| Reply::invalid("limit"))? as usize;
    Ok(ReadQuery {
        writer,
        tag,
        after,
        limit,
    })
}

fn prepare_read<B: SqlBackend>(rows: &SqlRows<B>, reader: &[u8; 16]) -> R<Option<Reply>> {
    match require_enrolled(rows, reader) {
        Ok(()) => {
            rows.prepare_stream_schema()?;
            Ok(None)
        }
        Err(RowsError::Conflict(_)) => Ok(Some(Reply::error(403, "not_member"))),
        Err(error) => Err(error),
    }
}

fn read_page<B: SqlBackend>(rows: &SqlRows<B>, reader: &[u8; 16], query: &ReadQuery) -> R<Reply> {
    if let Some(refusal) = prepare_read(rows, reader)? {
        return Ok(refusal);
    }
    binary(
        decisions::page(rows, &query.writer, &query.tag, query.after, query.limit)?,
        |page| page.encode(),
    )
}

fn heads<B: SqlBackend>(
    rows: &SqlRows<B>,
    reader: &[u8; 16],
    request: &StreamHeadsRequest,
) -> R<Reply> {
    if let Some(refusal) = prepare_read(rows, reader)? {
        return Ok(refusal);
    }
    binary(decisions::heads(rows, request)?, |heads| heads.encode())
}

pub async fn dispatch<B: SqlBackend + 'static>(
    req: &mut Request,
    rows: &SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    let route = route_name(&path)?;
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    Some(
        async {
            let token = req.headers().get(crate::DEVICE_PSEUDONYM_HEADER)?;
            let writer = match token_writer(token.as_deref()) {
                Ok(writer) => writer,
                Err(reply) => return reply.response(),
            };
            if req.method() == Method::Post
                && parts.as_slice().get(2..) == Some(&["stream", "append"])
            {
                let Some(body) =
                    crate::read_limited_body(req, STREAM_APPEND_BODY_CAP as u64).await?
                else {
                    return Reply::too_large().response();
                };
                let request = match decode_append(&body) {
                    Ok(request) => request,
                    Err(reply) => return reply.response(),
                };
                let Some(account) = parts.get(1).and_then(|s| lower_hex(s)) else {
                    return Reply::invalid("account").response();
                };
                prepare_append(rows, &request).map_err(storage_error)?;
                // The fence version read and the resulting writes share the DO
                // transaction. No record CAS can commit between those steps.
                let reply = account_do
                    .in_row_transaction(rows, move |rows| append(rows, &request, account, writer))
                    .await
                    .map_err(storage_error)?;
                return reply.response();
            }
            if req.method() == Method::Get && parts.len() == 4 && parts[2] == "stream" {
                let query = match read_query(parts[3], req.url()?.query_pairs().into_owned()) {
                    Ok(query) => query,
                    Err(reply) => return reply.response(),
                };
                return read_page(rows, &writer, &query)
                    .map_err(storage_error)?
                    .response();
            }
            if req.method() == Method::Post && parts.as_slice().get(2..) == Some(&["stream-heads"])
            {
                let Some(body) = crate::read_limited_body(req, HEADS_BODY_CAP as u64).await? else {
                    return Reply::too_large().response();
                };
                let request = match decode_heads(&body) {
                    Ok(request) => request,
                    Err(reply) => return reply.response(),
                };
                return heads(rows, &writer, &request)
                    .map_err(storage_error)?
                    .response();
            }
            Reply::error(404, "not_found").response()
        }
        .await
        .or_else(|error| unavailable(route, &error).response()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::device_stream::{
        seal_stream, CommonHeader, KeyId, StreamFence, StreamHead, StreamHeader,
        StreamHeadsResponse, StreamPage,
    };
    use rows_sql::{AgentRecordRow, ChainRow, Effect, Registers, RosterKeyBinding, RosterState};

    const ACCOUNT: [u8; 16] = [1; 16];
    const WRITER: [u8; 16] = [2; 16];
    const OTHER: [u8; 16] = [3; 16];
    const TAG: [u8; 32] = [4; 32];
    const CONTROL: [u8; 32] = [5; 32];
    const FENCE: [u8; 32] = [6; 32];

    fn signer() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7; 32])
    }

    fn fixture() -> SqlRows<super::super::agent_sync_tests::Sqlite> {
        let (_, mut rows) = super::super::agent_sync_tests::sql();
        rows.apply(&[
            Effect::UpdateRegisters(Registers::default()),
            Effect::UpdateRoster(RosterState {
                devices: vec![WRITER, OTHER],
            }),
            Effect::InsertChain(ChainRow {
                seq: 1,
                wire: vec![1],
            }),
            Effect::SetControlHead(CONTROL),
        ])
        .unwrap();
        rows.replace_roster_bindings(&[RosterKeyBinding {
            pubkey: signer().verifying_key().to_bytes(),
            device: WRITER,
        }])
        .unwrap();
        rows
    }

    fn request(seq: u64) -> StreamAppendRequest {
        StreamAppendRequest {
            module_tag: TAG,
            seq,
            fence: None,
            entries: vec![seal_stream(
                StreamHeader {
                    common: CommonHeader {
                        envelope_version: 1,
                        account_id: ACCOUNT,
                        signer: signer().verifying_key().to_bytes(),
                        control_head: CONTROL,
                        control_seq: 1,
                        key_id: KeyId { epoch: 0 },
                        nonce: [8; 24],
                    },
                    writer: WRITER,
                    module_tag: TAG,
                    seq,
                    entry_digest: [9; 32],
                },
                &[0xff, 0, 0xfe],
                &[10; 32],
                &signer(),
            )
            .unwrap()
            .encode()],
        }
    }

    fn table_exists(rows: &SqlRows<impl SqlBackend>, name: &str) -> bool {
        !rows
            .counting()
            .query_typed::<Value>(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                &[rows_sql::SqlParam::Text(name.into())],
            )
            .unwrap()
            .is_empty()
    }

    #[test]
    fn unfenced_append_never_creates_agent_records() {
        let mut rows = fixture();
        let request = decode_append(&request(1).encode().unwrap()).unwrap();
        assert!(!table_exists(&rows, "v2_agent_records"));
        assert!(!table_exists(&rows, "v2_stream_entries"));
        prepare_append(&rows, &request).unwrap();
        assert_eq!(
            append(&mut rows, &request, ACCOUNT, WRITER).unwrap(),
            Reply::Json(200, json!({"seq_end":1}))
        );
        assert!(table_exists(&rows, "v2_stream_entries"));
        assert!(!table_exists(&rows, "v2_agent_records"));
        assert_eq!(rows.stream_head(&WRITER, &TAG).unwrap(), 1);
        assert_eq!(
            rows.registers().unwrap().used_bytes,
            request.entries[0].len() as u64
        );
    }

    #[test]
    fn fenced_append_without_records_returns_version_zero() {
        let mut rows = fixture();
        let mut request = request(1);
        request.fence = Some(StreamFence {
            row_key: FENCE,
            version: 3,
        });
        let request = decode_append(&request.encode().unwrap()).unwrap();
        assert!(!table_exists(&rows, "v2_agent_records"));
        prepare_append(&rows, &request).unwrap();
        assert!(table_exists(&rows, "v2_agent_records"));
        assert_eq!(
            append(&mut rows, &request, ACCOUNT, WRITER).unwrap(),
            Reply::Json(409, json!({"error":"fence_stale","version":0}))
        );
        assert_eq!(rows.stream_head(&WRITER, &TAG).unwrap(), 0);
        assert_eq!(rows.registers().unwrap().used_bytes, 0);
    }

    #[test]
    fn fenced_append_uses_record_version_not_record_wire() {
        let mut rows = fixture();
        let mut request = request(1);
        request.fence = Some(StreamFence {
            row_key: FENCE,
            version: 3,
        });
        prepare_append(&rows, &request).unwrap();
        rows.apply(&[Effect::UpsertAgentRecord(AgentRecordRow {
            row_key: FENCE,
            version: 3,
            author: OTHER,
            wire: vec![0xff],
        })])
        .unwrap();
        assert_eq!(
            append(&mut rows, &request, ACCOUNT, WRITER).unwrap(),
            Reply::Json(200, json!({"seq_end":1}))
        );
        rows.apply(&[Effect::UpsertAgentRecord(AgentRecordRow {
            row_key: FENCE,
            version: 4,
            author: OTHER,
            wire: vec![0xfe],
        })])
        .unwrap();
        let mut stale = self::request(2);
        stale.fence = request.fence.clone();
        assert_eq!(
            append(&mut rows, &stale, ACCOUNT, WRITER).unwrap(),
            Reply::Json(409, json!({"error":"fence_stale","version":4}))
        );
        assert_eq!(rows.stream_head(&WRITER, &TAG).unwrap(), 1);
        assert_eq!(
            rows.registers().unwrap().used_bytes,
            request.entries[0].len() as u64
        );
    }

    #[test]
    fn token_owns_writer_and_removed_device_can_replay() {
        let mut rows = fixture();
        let request = request(1);
        prepare_append(&rows, &request).unwrap();
        assert_eq!(
            append(&mut rows, &request, ACCOUNT, OTHER).unwrap(),
            Reply::Json(403, json!({"error":"not_member"}))
        );
        assert_eq!(rows.stream_head(&OTHER, &TAG).unwrap(), 0);
        assert_eq!(rows.stream_head(&WRITER, &TAG).unwrap(), 0);
        assert_eq!(
            append(&mut rows, &request, ACCOUNT, WRITER).unwrap(),
            Reply::Json(200, json!({"seq_end":1}))
        );
        rows.apply(&[Effect::UpdateRoster(RosterState {
            devices: vec![OTHER],
        })])
        .unwrap();
        assert_eq!(
            append(&mut rows, &request, ACCOUNT, WRITER).unwrap(),
            Reply::Json(200, json!({"seq_end":1}))
        );
        assert_eq!(
            append(&mut rows, &self::request(2), ACCOUNT, WRITER).unwrap(),
            Reply::Json(403, json!({"error":"not_member"}))
        );
        assert_eq!(
            rows.registers().unwrap().used_bytes,
            request.entries[0].len() as u64
        );
    }

    #[test]
    fn missing_token_is_not_member() {
        assert_eq!(token_writer(None), Err(Reply::error(403, "not_member")));
        assert_eq!(
            token_writer(Some("bad")),
            Err(Reply::error(403, "not_member"))
        );
        assert_eq!(token_writer(Some(&hex(&WRITER))), Ok(WRITER));
    }

    #[test]
    fn append_decode_failures_are_invalid_request_and_body_cap_is_typed() {
        let wire = request(1).encode().unwrap();
        assert!(decode_append(&wire).is_ok());
        let mut trailing = wire.clone();
        trailing.push(0);
        let mut bad_flag = wire.clone();
        bad_flag[41] = 2;
        let mut zero_seq = wire.clone();
        zero_seq[33..41].fill(0);
        for malformed in [&wire[..wire.len() - 1], &trailing, &bad_flag, &zero_seq] {
            assert_eq!(decode_append(malformed), Err(Reply::invalid("body")));
        }
        assert_eq!(
            decode_append(&vec![0; STREAM_APPEND_BODY_CAP]),
            Err(Reply::invalid("body"))
        );
        assert_eq!(
            decode_append(&vec![0; STREAM_APPEND_BODY_CAP + 1]),
            Err(Reply::too_large())
        );
    }

    fn query(
        writer: &str,
        tag: &str,
        after: &str,
        limit: &str,
    ) -> std::result::Result<ReadQuery, Reply> {
        read_query(
            writer,
            [("tag", tag), ("after", after), ("limit", limit)].map(|(k, v)| (k.into(), v.into())),
        )
    }

    #[test]
    fn read_requires_lowercase_hex_and_bounded_decimal_parameters() {
        let writer = "ab".repeat(16);
        let tag = "cd".repeat(32);
        assert_eq!(
            query(&writer, &tag, "0", "256"),
            Ok(ReadQuery {
                writer: [0xab; 16],
                tag: [0xcd; 32],
                after: 0,
                limit: 256,
            })
        );
        for invalid in [writer.to_uppercase(), "ab".repeat(15), "gg".repeat(16)] {
            assert_eq!(
                query(&invalid, &tag, "0", "1"),
                Err(Reply::invalid("writer"))
            );
        }
        for invalid in [tag.to_uppercase(), "cd".repeat(31), "gg".repeat(32)] {
            assert_eq!(
                query(&writer, &invalid, "0", "1"),
                Err(Reply::invalid("tag"))
            );
        }
        for invalid in [
            "",
            "-1",
            "+1",
            "1.5",
            " 1",
            "1e0",
            "9007199254740992",
            "18446744073709551616",
        ] {
            assert_eq!(
                query(&writer, &tag, invalid, "1"),
                Err(Reply::invalid("after"))
            );
        }
        for invalid in ["0", "257", "-1", "+1", "1.5", "", "9007199254740992"] {
            assert_eq!(
                query(&writer, &tag, "0", invalid),
                Err(Reply::invalid("limit"))
            );
        }
        for missing in ["tag", "after", "limit"] {
            let pairs = [("tag", tag.as_str()), ("after", "0"), ("limit", "1")];
            assert_eq!(
                read_query(
                    &writer,
                    pairs
                        .into_iter()
                        .filter(|(k, _)| *k != missing)
                        .map(|(k, v)| (k.into(), v.into()))
                ),
                Err(Reply::invalid(missing))
            );
        }
        assert_eq!(
            read_query(&writer, [("tag".into(), tag.clone()), ("tag".into(), tag)]),
            Err(Reply::invalid("tag"))
        );
    }

    #[test]
    fn read_and_heads_are_binary_even_after_writer_removal() {
        let mut rows = fixture();
        let request = request(1);
        prepare_append(&rows, &request).unwrap();
        append(&mut rows, &request, ACCOUNT, WRITER).unwrap();
        rows.apply(&[Effect::UpdateRoster(RosterState {
            devices: vec![OTHER],
        })])
        .unwrap();
        let mut query = ReadQuery {
            writer: WRITER,
            tag: TAG,
            after: 0,
            limit: 256,
        };
        let Reply::Binary(wire) = read_page(&rows, &OTHER, &query).unwrap() else {
            panic!("expected binary page")
        };
        let page = StreamPage::decode(&wire).unwrap();
        assert_eq!(page.head, 1);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].seq, 1);
        assert_eq!(page.entries[0].wire, request.entries[0]);
        query.after = 2;
        assert_eq!(
            read_page(&rows, &OTHER, &query).unwrap(),
            Reply::Json(
                422,
                json!({"error":"invalid_request","field":"after","head":1})
            )
        );
        let request = StreamHeadsRequest {
            module_tag: TAG,
            writers: vec![OTHER, WRITER],
        };
        let Reply::Binary(wire) = heads(&rows, &OTHER, &request).unwrap() else {
            panic!("expected binary heads")
        };
        assert_eq!(
            StreamHeadsResponse::decode(&wire).unwrap().heads,
            vec![
                StreamHead {
                    writer: OTHER,
                    head: 0
                },
                StreamHead {
                    writer: WRITER,
                    head: 1
                }
            ]
        );
        assert!(!table_exists(&rows, "v2_agent_records"));
    }

    #[test]
    fn removed_token_cannot_read_or_list_heads_but_can_resend_without_writes() {
        use std::sync::atomic::Ordering;

        let mut rows = fixture();
        let request = request(1);
        prepare_append(&rows, &request).unwrap();
        assert_eq!(
            append(&mut rows, &request, ACCOUNT, WRITER).unwrap(),
            Reply::Json(200, json!({"seq_end":1}))
        );
        rows.apply(&[Effect::UpdateRoster(RosterState {
            devices: vec![OTHER],
        })])
        .unwrap();
        let reader = token_writer(Some(&hex(&WRITER))).unwrap();
        let counters = rows.counting().counters().clone();
        let statements = counters.phases.sql_statements.load(Ordering::SeqCst);
        let reads = counters.rows_read.load(Ordering::SeqCst);
        let writes = counters.rows_written.load(Ordering::SeqCst);
        let query = ReadQuery {
            writer: OTHER,
            tag: TAG,
            after: 0,
            limit: 1,
        };
        assert_eq!(
            read_page(&rows, &reader, &query).unwrap(),
            Reply::Json(403, json!({"error":"not_member"}))
        );
        // The current roster is the only SQL read permitted before refusal.
        assert_eq!(
            counters.phases.sql_statements.load(Ordering::SeqCst),
            statements + 1
        );
        assert_eq!(counters.rows_read.load(Ordering::SeqCst), reads + 1);
        assert_eq!(
            heads(
                &rows,
                &reader,
                &StreamHeadsRequest {
                    module_tag: TAG,
                    writers: vec![WRITER, OTHER],
                }
            )
            .unwrap(),
            Reply::Json(403, json!({"error":"not_member"}))
        );
        assert_eq!(
            counters.phases.sql_statements.load(Ordering::SeqCst),
            statements + 2
        );
        assert_eq!(counters.rows_read.load(Ordering::SeqCst), reads + 2);
        assert_eq!(
            append(&mut rows, &request, ACCOUNT, reader).unwrap(),
            Reply::Json(200, json!({"seq_end":1}))
        );
        assert_eq!(counters.rows_written.load(Ordering::SeqCst), writes);
        assert_eq!(rows.stream_head(&WRITER, &TAG).unwrap(), 1);
        assert_eq!(
            rows.stream_entries(&WRITER, &TAG, 1, 1, 1).unwrap()[0].wire,
            request.entries[0]
        );
        assert_eq!(
            rows.registers().unwrap().used_bytes,
            request.entries[0].len() as u64
        );
        assert_eq!(
            append(&mut rows, &self::request(2), ACCOUNT, reader).unwrap(),
            Reply::Json(403, json!({"error":"not_member"}))
        );
        assert_eq!(counters.rows_written.load(Ordering::SeqCst), writes);
    }

    #[test]
    fn heads_decode_rejects_duplicates_trailing_truncation_and_oversize() {
        let request = StreamHeadsRequest {
            module_tag: TAG,
            writers: vec![WRITER, OTHER],
        };
        let wire = request.encode().unwrap();
        assert_eq!(decode_heads(&wire), Ok(request));
        let mut duplicate = wire.clone();
        duplicate[53..69].copy_from_slice(&WRITER);
        let mut trailing = wire.clone();
        trailing.push(0);
        for malformed in [&wire[..wire.len() - 1], &trailing, &duplicate] {
            assert_eq!(decode_heads(malformed), Err(Reply::invalid("body")));
        }
        assert_eq!(
            decode_heads(&vec![0; HEADS_BODY_CAP]),
            Err(Reply::invalid("body"))
        );
        assert_eq!(
            decode_heads(&vec![0; HEADS_BODY_CAP + 1]),
            Err(Reply::too_large())
        );
    }

    #[test]
    fn storage_failures_are_unavailable_without_storage_details() {
        let rows = fixture();
        rows.counting()
            .exec_direct("CREATE TABLE v2_stream_heads (invalid INTEGER)", &[])
            .unwrap();
        let result = read_page(
            &rows,
            &WRITER,
            &ReadQuery {
                writer: WRITER,
                tag: TAG,
                after: 0,
                limit: 1,
            },
        );
        let error = result.unwrap_err();
        assert_eq!(
            unavailable("stream.read", &error),
            Reply::Json(503, json!({"error":"unavailable"}))
        );
    }

    #[test]
    fn stream_route_names_are_distinct_from_other_account_routes() {
        assert_eq!(route_name("/a/id/stream/append"), Some("stream.append"));
        assert_eq!(route_name("/a/id/stream/writer"), Some("stream.read"));
        assert_eq!(route_name("/a/id/stream-heads"), Some("stream-heads"));
        assert_eq!(route_name("/a/id/record/cas"), None);
        assert_eq!(route_name("/a/id/publish"), None);
    }
}
