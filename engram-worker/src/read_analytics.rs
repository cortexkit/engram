//! Meter unpinned object GETs and object PUTs without per-request account-object hops.

use std::future::Future;

use serde::{Deserialize, Serialize};
use worker::*;

use crate::metering::{hour_start, HOUR_MS};

pub(crate) const PATH: &str = "/meter-reads";
const LOOKBACK_HOURS: i64 = 24;
// Account intake refuses hours older than 48 hours. Leave room for the cron
// offset and for the collection to finish before the oldest hours age out.
const CATCH_UP_HOURS: i64 = 46;

fn lookback_hours(current_hour: i64) -> i64 {
    if current_hour.div_euclid(HOUR_MS).rem_euclid(24) == 12 {
        CATCH_UP_HOURS
    } else {
        LOOKBACK_HOURS
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ObjectCount {
    pub source_hour: i64,
    #[serde(alias = "reads")]
    pub worker_requests: u64,
    #[serde(default)]
    pub r2_class_a_ops: u64,
    pub r2_class_b_ops: Option<u64>,
}

pub(crate) fn write_point(env: &Env, account: &str, body_bytes: u64) {
    write_operation_point(
        env,
        AnalyticsEngineDataPointBuilder::new()
            .indexes([account])
            .doubles([1.0, body_bytes as f64]),
    );
}

pub(crate) fn write_put_point(env: &Env, account: &str, costs: crate::metering::MeterDelta) {
    write_operation_point(
        env,
        AnalyticsEngineDataPointBuilder::new()
            .indexes([account])
            .blobs(["put"])
            .doubles([
                costs.worker_requests as f64,
                0.0,
                costs.r2_class_a_ops as f64,
                (costs.r2_class_b_ops - 1) as f64,
            ]),
    );
}

fn write_operation_point(env: &Env, point: AnalyticsEngineDataPointBuilder) {
    let written = env
        .analytics_engine("ENGRAM_READS")
        .and_then(|dataset| point.write_to(&dataset));
    if let Err(error) = written {
        console_error!("object request analytics write skipped: {error}");
    }
}

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let token = env
        .secret("ENGRAM_ANALYTICS_TOKEN")
        .ok()
        .map(|s| s.to_string());
    let account = env.var("CF_ACCOUNT_ID").ok().map(|s| s.to_string());
    if let Err(error) = collect_counts(
        event.schedule() as i64,
        account.as_deref(),
        token.as_deref(),
        query_api,
        |account, count| post_object_count(env.clone(), account, count),
    )
    .await
    {
        let scheduled_ms = event.schedule() as i64;
        let oldest = hour_start(scheduled_ms) - CATCH_UP_HOURS * HOUR_MS;
        let age_hours = (Date::now().as_millis() as i64).saturating_sub(oldest) / HOUR_MS;
        console_error!(
            "object request analytics collection failed; oldest possibly uncounted hour is \
             {age_hours} hours old (starts at {oldest} ms UTC): {error}"
        );
    }
}

fn query_sql(start: i64) -> String {
    let start_seconds = start / 1000;
    let end_seconds = (start + HOUR_MS) / 1000;
    // Every point, including a legacy read, represents one request and one
    // Class B operation. Only PUT points carry additions in double3/double4;
    // a read point never writes them, so they read as zero without a branch.
    format!(
        "SELECT index1 AS account, SUM(_sample_interval) AS requests, \
         SUM(_sample_interval * double3) AS class_a, \
         SUM(_sample_interval * (1 + double4)) AS class_b FROM engram_reads \
         WHERE timestamp >= toDateTime({start_seconds}, 'UTC') \
         AND timestamp < toDateTime({end_seconds}, 'UTC') GROUP BY account FORMAT JSON"
    )
}

async fn collect_counts<Q, Query, P, Post>(
    scheduled_ms: i64,
    cf_account: Option<&str>,
    token: Option<&str>,
    mut query: Q,
    mut post: P,
) -> Result<()>
where
    Q: FnMut(String, String, String) -> Query,
    Query: Future<Output = Result<SqlReply>>,
    P: FnMut(String, ObjectCount) -> Post,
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
    for hours_ago in 1..=lookback_hours(current_hour) {
        let source_hour = current_hour - hours_ago * HOUR_MS;
        let reply = query(endpoint.clone(), token.to_owned(), query_sql(source_hour)).await?;
        for row in reply.data {
            let worker_requests = row.requests.count()?;
            if worker_requests > 0 && crate::canonical_account_id(&row.account) {
                counts.push((
                    row.account,
                    ObjectCount {
                        source_hour,
                        worker_requests,
                        r2_class_a_ops: row.class_a.count()?,
                        r2_class_b_ops: Some(row.class_b.count()?),
                    },
                ));
            }
        }
    }
    let mut oldest_failure = None;
    for (account, count) in counts {
        if let Err(error) = post(account, count).await {
            oldest_failure = Some((count.source_hour, error));
        }
    }
    match oldest_failure {
        Some((source_hour, error)) => Err(Error::RustError(format!(
            "oldest failed report starts at {source_hour} ms UTC: {error}"
        ))),
        None => Ok(()),
    }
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
    requests: SqlCount,
    class_a: SqlCount,
    class_b: SqlCount,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SqlCount {
    Number(u64),
    Double(f64),
    Text(String),
}

impl SqlCount {
    fn count(self) -> Result<u64> {
        let value = match self {
            Self::Number(value) => value,
            Self::Double(value) => Self::whole_double(value)?,
            Self::Text(value) => match value.parse::<u64>() {
                Ok(value) => value,
                Err(_) => Self::whole_double(value.parse().unwrap_or(f64::NAN))?,
            },
        };
        crate::bounded_sql_integer(value).map_err(|error| Error::RustError(error.into()))?;
        Ok(value)
    }

    // The operation columns are doubles in Analytics Engine, but the weighted
    // sums are whole counts. Accept their floating-point representation only
    // when it is safe to store as an integer.
    fn whole_double(value: f64) -> Result<u64> {
        if (0.0..=crate::MAX_SQL_INTEGER as f64).contains(&value) && value.fract() == 0.0 {
            Ok(value as u64)
        } else {
            Err(Error::RustError(
                "invalid Analytics Engine operation count".into(),
            ))
        }
    }
}

async fn query_api(endpoint: String, token: String, sql: String) -> Result<SqlReply> {
    let request = sql_request(&endpoint, &token, sql)?;
    let mut response = Fetch::Request(request).send().await?;
    let status = response.status_code();
    if status != 200 {
        // The refusal body names the failing clause; keep a bounded copy so a
        // rejected query can be diagnosed from the Worker log alone.
        let body = response.text().await.unwrap_or_default();
        let body: String = body.chars().take(500).collect();
        return Err(Error::RustError(format!(
            "Analytics Engine SQL returned {status}: {body}"
        )));
    }
    response.json().await
}

async fn post_object_count(env: Env, account: String, count: ObjectCount) -> Result<()> {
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
            "object request analytics report returned {status}"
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
        block_on(collect_counts(
            SCHEDULED,
            Some(ACCOUNT),
            Some("read-token"),
            |url, token, sql| {
                assert_eq!(url, format!("https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/analytics_engine/sql"));
                assert_eq!(token, "read-token");
                let reply = match queries.len() {
                    0 => serde_json::json!({"data": [
                        {"account": ACCOUNT, "requests": "12", "class_a": "3e0", "class_b": 14.0},
                        {"account": OTHER, "requests": 0, "class_a": 0, "class_b": 0},
                    ]}),
                    1 => serde_json::json!({"data": [
                        {"account": ACCOUNT, "requests": 3, "class_a": 1, "class_b": 3},
                        {"account": OTHER, "requests": 6, "class_a": 0, "class_b": 6},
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
                    "SELECT index1 AS account, SUM(_sample_interval) AS requests, \
                SUM(_sample_interval * double3) AS class_a, \
                SUM(_sample_interval * (1 + double4)) AS class_b FROM engram_reads \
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
                    ObjectCount {
                        source_hour: 1_767_308_400_000,
                        worker_requests: 12,
                        r2_class_a_ops: 3,
                        r2_class_b_ops: Some(14),
                    }
                ),
                (
                    ACCOUNT.into(),
                    ObjectCount {
                        source_hour: 1_767_304_800_000,
                        worker_requests: 3,
                        r2_class_a_ops: 1,
                        r2_class_b_ops: Some(3),
                    }
                ),
                (
                    OTHER.into(),
                    ObjectCount {
                        source_hour: 1_767_304_800_000,
                        worker_requests: 6,
                        r2_class_a_ops: 0,
                        r2_class_b_ops: Some(6),
                    }
                ),
            ]
        );
    }

    #[test]
    fn noon_collection_looks_back_past_a_one_day_outage() {
        let noon = SCHEDULED + 12 * HOUR_MS;
        let mut queries = Vec::new();
        block_on(collect_counts(
            noon,
            Some(ACCOUNT),
            Some("read-token"),
            |_, _, sql| {
                queries.push(sql);
                ready(Ok(SqlReply { data: vec![] }))
            },
            |_, _| ready(Ok(())),
        ))
        .unwrap();
        assert_eq!(queries.len(), 46);
        assert_eq!(
            queries.last(),
            Some(&query_sql(hour_start(noon) - 46 * HOUR_MS))
        );
    }

    #[test]
    fn missing_token_or_late_query_failure_delivers_no_counts() {
        for token in [None, Some("read-token")] {
            let mut queries = 0;
            let result = block_on(collect_counts(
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
                                requests: SqlCount::Number(1),
                                class_a: SqlCount::Number(0),
                                class_b: SqlCount::Number(1),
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
