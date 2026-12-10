//! Meter unpinned object GETs without an account-object hop on the read path.

use std::future::Future;

use serde::{Deserialize, Serialize};
use worker::*;

use crate::metering::{hour_start, HOUR_MS};

pub(crate) const PATH: &str = "/meter-reads";
const LOOKBACK_HOURS: i64 = 24;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReadCount {
    pub source_hour: i64,
    pub reads: u64,
}

pub(crate) fn write_point(env: &Env, account: &str, body_bytes: u64) {
    let written = env.analytics_engine("ENGRAM_READS").and_then(|dataset| {
        AnalyticsEngineDataPointBuilder::new()
            .indexes([account])
            .doubles([1.0, body_bytes as f64])
            .write_to(&dataset)
    });
    if let Err(error) = written {
        console_error!("object read analytics write skipped: {error}");
    }
}

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let token = env
        .secret("ENGRAM_ANALYTICS_TOKEN")
        .ok()
        .map(|s| s.to_string());
    let account = env.var("CF_ACCOUNT_ID").ok().map(|s| s.to_string());
    if let Err(error) = collect_reads(
        event.schedule() as i64,
        account.as_deref(),
        token.as_deref(),
        query_api,
        |account, count| post_read_count(env.clone(), account, count),
    )
    .await
    {
        console_error!("object read analytics collection skipped: {error}");
    }
}

fn query_sql(start: i64) -> String {
    let start_seconds = start / 1000;
    let end_seconds = (start + HOUR_MS) / 1000;
    format!(
        "SELECT index1 AS account, SUM(_sample_interval) AS reads, \
         SUM(_sample_interval * double2) AS bytes FROM engram_reads \
         WHERE timestamp >= toDateTime({start_seconds}, 'UTC') \
         AND timestamp < toDateTime({end_seconds}, 'UTC') GROUP BY account FORMAT JSON"
    )
}

async fn collect_reads<Q, Query, P, Post>(
    scheduled_ms: i64,
    cf_account: Option<&str>,
    token: Option<&str>,
    mut query: Q,
    mut post: P,
) -> Result<()>
where
    Q: FnMut(String, String, String) -> Query,
    Query: Future<Output = Result<SqlReply>>,
    P: FnMut(String, ReadCount) -> Post,
    Post: Future<Output = Result<()>>,
{
    let token = token
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| Error::RustError("ENGRAM_ANALYTICS_TOKEN is unset".into()))?;
    let cf_account = cf_account
        .filter(|value| crate::canonical_account_id(value))
        .ok_or_else(|| {
            Error::RustError("CF_ACCOUNT_ID must be a lowercase hex account ID".into())
        })?;
    let endpoint =
        format!("https://api.cloudflare.com/client/v4/accounts/{cf_account}/analytics_engine/sql");
    let current_hour = hour_start(scheduled_ms);
    // Finish querying before posting any counts. If a query fails, the whole
    // window can be retried next run without charging a partial window now.
    let mut counts = Vec::new();
    for hours_ago in 1..=LOOKBACK_HOURS {
        let source_hour = current_hour - hours_ago * HOUR_MS;
        let reply = query(endpoint.clone(), token.to_owned(), query_sql(source_hour)).await?;
        for row in reply.data {
            let reads = row.reads.count()?;
            if reads > 0 && crate::canonical_account_id(&row.account) {
                counts.push((row.account, ReadCount { source_hour, reads }));
            }
        }
    }
    for (account, count) in counts {
        if let Err(error) = post(account, count).await {
            console_error!(
                "object read analytics report for hour {} failed: {error}",
                count.source_hour
            );
        }
    }
    Ok(())
}

fn sql_request(endpoint: &str, token: &str, sql: String) -> Result<Request> {
    let headers = Headers::new();
    headers.set("Authorization", &format!("Bearer {token}"))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(sql.into()));
    Request::new_with_init(endpoint, &init)
}

#[derive(Deserialize)]
struct SqlReply {
    data: Vec<SqlRow>,
}

#[derive(Deserialize)]
struct SqlRow {
    account: String,
    reads: SqlCount,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SqlCount {
    Number(u64),
    Text(String),
}

impl SqlCount {
    fn count(self) -> Result<u64> {
        let value = match self {
            Self::Number(value) => value,
            Self::Text(value) => value
                .parse::<u64>()
                .map_err(|_| Error::RustError("invalid Analytics Engine read count".into()))?,
        };
        crate::bounded_sql_integer(value).map_err(|error| Error::RustError(error.into()))?;
        Ok(value)
    }
}

async fn query_api(endpoint: String, token: String, sql: String) -> Result<SqlReply> {
    let request = sql_request(&endpoint, &token, sql)?;
    let mut response = Fetch::Request(request).send().await?;
    if response.status_code() != 200 {
        return Err(Error::RustError(format!(
            "Analytics Engine SQL returned {}",
            response.status_code()
        )));
    }
    response.json().await
}

async fn post_read_count(env: Env, account: String, count: ReadCount) -> Result<()> {
    let ns = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = ns.id_from_name(&account)?.get_stub()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(serde_json::to_string(&count)?.into()));
    let request = Request::new_with_init(&format!("https://do{PATH}"), &init)?;
    let response = stub.fetch_with_request(request).await?;
    match response.status_code() {
        // The account's permanent refusal record returns 403.
        200 | 403 => Ok(()),
        status => Err(Error::RustError(format!(
            "object read analytics report returned {status}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_executor::block_on;
    use std::future::{ready, Ready};

    const ACCOUNT: &str = "00112233445566778899aabbccddeeff";
    const OTHER: &str = "ffeeddccbbaa99887766554433221100";
    // 2026-01-02T00:10:00Z, so the lookback crosses midnight.
    const SCHEDULED: i64 = 1_767_312_600_000;

    #[test]
    fn queries_each_complete_utc_hour_and_posts_each_nonzero_account_once() {
        let mut queries = Vec::new();
        let mut posts = Vec::new();
        block_on(collect_reads(
            SCHEDULED,
            Some(ACCOUNT),
            Some("read-token"),
            |url, token, sql| {
                assert_eq!(url, format!("https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/analytics_engine/sql"));
                assert_eq!(token, "read-token");
                let reply = match queries.len() {
                    0 => serde_json::json!({"data": [
                        {"account": ACCOUNT, "reads": "12", "bytes": 1300},
                        {"account": OTHER, "reads": 0},
                    ]}),
                    1 => serde_json::json!({"data": [
                        {"account": ACCOUNT, "reads": 3},
                        {"account": OTHER, "reads": 6},
                    ]}),
                    _ => serde_json::json!({"data": []}),
                };
                queries.push(sql);
                ready(Ok(serde_json::from_value(reply).unwrap()))
            },
            |account, count| {
                posts.push((account, count));
                ready(Ok(()))
            },
        )).unwrap();
        assert_eq!(queries.len(), 24);
        for (i, sql) in queries.into_iter().enumerate() {
            let end = 1_767_312_000 - i as i64 * 3600;
            assert_eq!(
                sql,
                format!(
                    "SELECT index1 AS account, SUM(_sample_interval) AS reads, \
                SUM(_sample_interval * double2) AS bytes FROM engram_reads \
                WHERE timestamp >= toDateTime({}, 'UTC') AND timestamp < toDateTime({end}, 'UTC') \
                GROUP BY account FORMAT JSON",
                    end - 3600
                )
            );
        }
        assert_eq!(
            posts,
            [
                (
                    ACCOUNT.into(),
                    ReadCount {
                        source_hour: 1_767_308_400_000,
                        reads: 12
                    }
                ),
                (
                    ACCOUNT.into(),
                    ReadCount {
                        source_hour: 1_767_304_800_000,
                        reads: 3
                    }
                ),
                (
                    OTHER.into(),
                    ReadCount {
                        source_hour: 1_767_304_800_000,
                        reads: 6
                    }
                ),
            ]
        );
    }

    #[test]
    fn missing_token_or_late_query_failure_delivers_no_counts() {
        for token in [None, Some("read-token")] {
            let mut queries = 0;
            let result = block_on(collect_reads(
                SCHEDULED,
                Some(ACCOUNT),
                token,
                |_, _, _| {
                    queries += 1;
                    ready(if queries == 24 {
                        Err(Error::RustError("fake query failure".into()))
                    } else {
                        Ok(SqlReply {
                            data: vec![SqlRow {
                                account: ACCOUNT.into(),
                                reads: SqlCount::Number(1),
                            }],
                        })
                    })
                },
                |_, _| -> Ready<Result<()>> { panic!("a failed window must deliver no counts") },
            ));
            assert!(result.is_err());
            assert_eq!(queries, if token.is_some() { 24 } else { 0 });
        }
    }
}
