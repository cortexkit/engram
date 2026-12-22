//! Uncharged recovery copies uploaded before an account's first record.

use crate::account_do::rows_sql::{self, SqlBackend, SqlRows};
use crate::account_do::EngramAccountDo;
use crate::{hex, wrapper_routes};
use worker::{Env, Error, Result};

pub(crate) async fn oldest<B: SqlBackend>(
    rows: &SqlRows<B>,
    env: &Env,
    account: &str,
) -> Result<Option<[u8; 32]>> {
    let bucket = env.bucket("ENGRAM_OBJECTS")?;
    let mut oldest = None;
    // At most the two bootstrap slots. Missing bytes go first, then the oldest
    // upload: this prefers leftovers older than ten minutes whenever present.
    for locator in rows
        .wrapper_locators()
        .map_err(|error| Error::RustError(error.to_string()))?
    {
        rows.counting()
            .counters()
            .add_usage(rows_sql::metering::MeterDelta {
                r2_class_b_ops: 1,
                ..Default::default()
            });
        let uploaded = bucket
            .head(wrapper_routes::key(account, &hex(&locator)))
            .await?
            .map(|object| object.uploaded().as_millis());
        let candidate = (uploaded, locator);
        if oldest.is_none_or(|current| candidate < current) {
            oldest = Some(candidate);
        }
    }
    Ok(oldest.map(|(_, locator)| locator))
}

/// Arm before committing queued deletions, while holding the wrapper writer
/// lock. The alarm takes the same lock, so it sees either the queue or a rollback.
pub(crate) async fn arm(account: &EngramAccountDo) -> Result<()> {
    arm_in(account, 1).await
}

pub(crate) async fn arm_retry(account: &EngramAccountDo) -> Result<()> {
    // Let an R2 outage recover without burning a tight loop of alarm retries.
    arm_in(account, 30_000).await
}

async fn arm_in(account: &EngramAccountDo, delay_ms: i64) -> Result<()> {
    let storage = crate::do_rows::storage(&account.state);
    let now = worker::Date::now().as_millis() as i64;
    if storage
        .get_alarm()
        .await?
        .is_none_or(|due| due > now + delay_ms)
    {
        storage.set_alarm(delay_ms).await?;
    }
    Ok(())
}
