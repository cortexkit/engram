//! Look at an account's backup, and delete it by hand so that the person can
//! turn on backup again. This is for a backup that no computer can open any
//! more, so no computer is left that could sign its purge.
//!
//! There is no second way to delete here. `start_over` commits the same state
//! that a signed purge commits, and the account's alarm goes on from there as
//! it does for a purge whose computer never asks for a page.
use super::{
    account_erase, cleanup_control, purge_lifecycle, routes_v2, rows_sql, EngramAccountDo,
};
use crate::cleanup_control_rpc::{ShownComputer, StartOver};
use purge_lifecycle::{Followup, STARTED_OVER};
use rows_sql::{RowsError, SqlBackend, SqlRows, R};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc, sync::Arc};
use worker::{Error, Result};

fn failed(error: RowsError) -> Error {
    Error::RustError(error.to_string())
}

/// What the account object holds, as far as deleting it by hand is concerned.
enum Found {
    Refused(&'static str),
    /// A computer signed the deletion of all backups. They are gone, and until
    /// this time an upload that was allowed before can still arrive.
    Wiped(u64),
    /// An earlier `start_over` is still deleting the backup with this first record.
    Running {
        genesis: String,
        reply: Value,
    },
    Backup(Genesis),
}

/// How the transaction of `start_over` ended.
enum Commit {
    Done,
    /// Another backup or a deletion took its place after the caller looked.
    AccountChanged,
    StillUsed(Value),
}

struct Genesis {
    hash: String,
    /// By the clock of the computer that began the backup.
    began_at_ms: u64,
}

fn genesis<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<Genesis>> {
    use engram_core::control::{record_from_bytes, record_hash, RecordBody};
    #[derive(Deserialize)]
    struct First {
        #[serde(with = "serde_bytes")]
        wire: Vec<u8>,
    }
    let first = rows
        .counting()
        .query_typed::<First>("SELECT wire FROM v2_control_chain WHERE seq=0", &[])
        .map_err(RowsError::Storage)?;
    let Some(first) = first.first() else {
        return Ok(None);
    };
    let record = record_from_bytes(&first.wire)
        .ok_or_else(|| RowsError::Storage("stored_control_chain_invalid".into()))?;
    let RecordBody::Genesis { ts, .. } = &record.body else {
        return Err(RowsError::Storage("stored_control_chain_invalid".into()));
    };
    Ok(Some(Genesis {
        hash: crate::hex(&record_hash(&record)),
        // Control records count in microseconds.
        began_at_ms: ts / 1_000,
    }))
}

fn running(genesis: &str, followup: Option<&Followup>) -> Value {
    let (step, until) = match followup {
        None => ("objects", None),
        // Usage that the account service has not confirmed yet.
        Some(f) if f.wipe.is_none() => ("usage", None),
        Some(f) if !f.ready => ("rows", Some(f.deadline)),
        Some(f) => ("late_uploads", Some(f.deadline)),
    };
    json!({
        "ok": true,
        "state": "running",
        "genesis": genesis,
        "step": step,
        "late_uploads_until_ms": until,
    })
}

fn find<B: SqlBackend>(
    rows: &SqlRows<B>,
    followup: Option<&Followup>,
    frozen: bool,
    started_over: Option<String>,
) -> R<Found> {
    if account_erase::record(rows)?.is_some() {
        return Ok(Found::Refused("account_deleted"));
    }
    if let Some(genesis) = followup
        .and_then(|f| f.started_over.clone())
        .or(started_over)
    {
        let reply = running(&genesis, followup);
        return Ok(Found::Running { genesis, reply });
    }
    if let Some(code) = cleanup_control::removal(rows, followup.is_some() || frozen)? {
        return Ok(Found::Refused(code));
    }
    if let Some(until) = crate::v3::wipe::draining(rows)? {
        return Ok(Found::Wiped(until));
    }
    Ok(match genesis(rows)? {
        Some(genesis) => Found::Backup(genesis),
        None => Found::Refused("unknown_account"),
    })
}

/// A computer that was here this recently is probably still in use, and then
/// it can let the person in.
const RECENT_MS: u64 = 14 * 24 * 60 * 60 * 1_000;

/// An account that was only ever used in the older format may lack the tables.
fn existing<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
) -> R<Vec<T>> {
    match rows.counting().query_typed::<T>(sql, &[]) {
        Ok(found) => Ok(found.into_iter().map(|row| row.into_inner()).collect()),
        Err(error) if error.contains("no such table") => Ok(Vec::new()),
        Err(error) => Err(RowsError::Storage(error)),
    }
}

/// The computers on the account's list, with the last sign of each.
fn computers<B: SqlBackend>(rows: &SqlRows<B>) -> R<Vec<ShownComputer>> {
    #[derive(Deserialize)]
    struct Seen {
        #[serde(with = "serde_bytes")]
        device: Vec<u8>,
        at: u64,
    }
    let seen = |sql| -> R<BTreeMap<Vec<u8>, u64>> {
        Ok(existing::<_, Seen>(rows, sql)?
            .into_iter()
            .map(|row| (row.device, row.at))
            .collect())
    };
    let backups =
        seen("SELECT device,MAX(published_at) AS at FROM v3_generations GROUP BY device")?;
    // The session lease is the only trace of a visit that is stored per
    // computer. One that never opened a conversation has none.
    let contacts = seen("SELECT device,renewed_at AS at FROM v3_device_leases")?;
    Ok(routes_v2::verified_roster(rows)?
        .devices
        .values()
        .map(|device| ShownComputer {
            device: crate::hex(device),
            newest_backup_at_ms: backups.get(device.as_slice()).copied(),
            last_contact_at_ms: contacts.get(device.as_slice()).copied(),
        })
        .collect())
}

/// Why the backup can't be deleted yet: a computer that the maintainer didn't
/// name was here lately, or was here again after the maintainer looked. A
/// computer without any known contact stops nothing here, because nobody can
/// tell when it was used. The maintainer sees that before.
fn still_used<B: SqlBackend>(rows: &SqlRows<B>, asked: &StartOver, now: u64) -> R<Option<Value>> {
    let last = |computer: &ShownComputer| {
        computer
            .newest_backup_at_ms
            .max(computer.last_contact_at_ms)
    };
    let refusal = |code: &str, devices: Vec<String>| {
        (!devices.is_empty()).then(|| json!({"ok": false, "code": code, "computers": devices}))
    };
    let current: Vec<_> = computers(rows)?
        .into_iter()
        .filter(|computer| !asked.although_recent.contains(&computer.device))
        .collect();
    let devices = |matches: &dyn Fn(&ShownComputer) -> bool| {
        let matching = current.iter().filter(|computer| matches(computer));
        matching.map(|computer| computer.device.clone()).collect()
    };
    let changed = devices(&|computer| {
        asked
            .shown
            .iter()
            .find(|shown| shown.device == computer.device)
            .is_none_or(|shown| {
                // Each on its own: a contact newer than the one that was shown
                // counts also if the backup that was shown is newer still.
                computer.newest_backup_at_ms > shown.newest_backup_at_ms
                    || computer.last_contact_at_ms > shown.last_contact_at_ms
            })
    });
    let recent =
        devices(&|computer| last(computer).is_some_and(|at| at > now.saturating_sub(RECENT_MS)));
    Ok(refusal("computers_changed", changed).or_else(|| refusal("computer_recent", recent)))
}

/// What a maintainer compares with the person's own account of their computers
/// and backups. The names of the computers are sealed, so their ids have to do.
fn describe<B: SqlBackend>(rows: &SqlRows<B>, genesis: &Genesis) -> R<Value> {
    #[derive(Deserialize)]
    struct Number {
        n: i64,
    }
    let number = |sql| -> R<i64> {
        Ok(existing::<_, Number>(rows, sql)?
            .first()
            .map_or(0, |row| row.n))
    };
    // Backups in the older format aren't counted, so their number is unknown.
    let current = rows.read_account_state()?.v3_ready;
    let count = |sql| current.then(|| number(sql)).transpose();
    Ok(json!({
        "ok": true,
        "state": "present",
        "genesis": genesis.hash,
        "began_at_ms": genesis.began_at_ms,
        "computers": computers(rows)?,
        "backups": count("SELECT COUNT(*) AS n FROM v3_generations")?,
        "sessions": count("SELECT COUNT(*) AS n FROM v3_containers WHERE length(session_ref)=16")?,
        "used_bytes": number("SELECT used_bytes AS n FROM v2_registers WHERE id=1")?,
    }))
}

/// Whether this attempt of the transaction may delete the backup. If not,
/// `outcome` says why. An attempt that was rolled back may have left its own result
/// there, so that is cleared before anything else.
async fn may_start_over<B: SqlBackend>(
    rows: &SqlRows<B>,
    asked: &StartOver,
    now: u64,
    removing: impl std::future::Future<Output = Result<bool>>,
    outcome: &RefCell<Commit>,
) -> Result<bool> {
    outcome.replace(Commit::AccountChanged);
    if removing.await? {
        return Ok(false);
    }
    match find(rows, None, false, None).map_err(failed)? {
        Found::Backup(genesis) if genesis.hash == asked.expected_genesis => {}
        _ => return Ok(false),
    }
    if let Some(refusal) = still_used(rows, asked, now).map_err(failed)? {
        outcome.replace(Commit::StillUsed(refusal));
        return Ok(false);
    }
    Ok(true)
}

fn refused(code: &str) -> Value {
    json!({"ok": false, "code": code})
}

fn wiped(until: u64) -> Value {
    json!({"ok": false, "code": "backup_wipe_running", "late_uploads_until_ms": until})
}

impl EngramAccountDo {
    fn start_over_rows(&self) -> SqlRows<impl SqlBackend + 'static> {
        #[cfg(target_arch = "wasm32")]
        let backend = Arc::new(self.worker_sql.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = Arc::new(rows_sql::MockSqlBackend::new());
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));
        SqlRows::new(rows_sql::CountingSql::new(backend, counters))
    }

    /// The rows are read after the last await in here. A caller that awaits
    /// before it acts on the answer has to check it again.
    async fn find_backup<B: SqlBackend>(&self, rows: &SqlRows<B>) -> Result<Found> {
        let started_over = crate::do_rows::storage(&self.state)
            .get::<String>(STARTED_OVER)
            .await?;
        let (followup, frozen) = self.purge_runtime_state().await?;
        find(rows, followup.as_ref(), frozen, started_over).map_err(failed)
    }

    pub(super) async fn show_backup(&self) -> Result<Value> {
        let rows = self.start_over_rows();
        match self.find_backup(&rows).await? {
            Found::Refused(code) => Ok(refused(code)),
            Found::Wiped(until) => Ok(wiped(until)),
            Found::Running { reply, .. } => Ok(reply),
            Found::Backup(genesis) => describe(&rows, &genesis).map_err(failed),
        }
    }

    pub(super) async fn start_over(&self, asked: StartOver) -> Result<Value> {
        let rows = self.start_over_rows();
        let expected = asked.expected_genesis.clone();
        let answer = |found| match found {
            Found::Refused(code) => Some(refused(code)),
            Found::Wiped(until) => Some(wiped(until)),
            Found::Running { genesis, reply } if genesis == expected => Some(reply),
            Found::Backup(genesis) if genesis.hash == expected => None,
            Found::Running { .. } | Found::Backup(_) => Some(refused("genesis_changed")),
        };
        if let Some(reply) = answer(self.find_backup(&rows).await?) {
            return Ok(reply);
        }
        // The deadline for late uploads is read from columns that an account
        // may still lack if nothing has woken it since they were added.
        self.ensure_claim_schema()?;
        // As for a signed purge: arm before the commit, so that a restart right
        // after it can't leave a purge that nobody continues.
        self.purge_signed.set(true);
        let committed = match self.arm_purge_retry().await {
            Ok(()) => self.commit_start_over(&rows, asked).await,
            Err(error) => Err(error),
        };
        if !matches!(committed, Ok(Commit::Done)) {
            // A computer may have signed a purge meanwhile, which needs the flag.
            let purging = rows.account_removal().map_err(failed)?;
            self.purge_signed
                .set(purging.is_some_and(|removal| removal.purging));
        }
        match committed? {
            Commit::Done => {
                worker::console_log!("backup_start_over genesis={expected}");
                // A signed purge gives its computer a minute to ask for the pages.
                // Nobody asks here.
                crate::do_rows::storage(&self.state).set_alarm(1i64).await?;
            }
            Commit::StillUsed(refusal) => return Ok(refusal),
            Commit::AccountChanged => {}
        }
        answer(self.find_backup(&rows).await?)
            .ok_or_else(|| Error::RustError("start over was not committed".into()))
    }

    /// Commit what a signed `PurgeRequest` commits, except for its record.
    async fn commit_start_over<B: SqlBackend + 'static>(
        &self,
        rows: &SqlRows<B>,
        asked: StartOver,
    ) -> Result<Commit> {
        let committed = Rc::new(RefCell::new(Commit::AccountChanged));
        let outcome = Rc::clone(&committed);
        let page = rows.fork();
        let now = worker::Date::now().as_millis();
        crate::do_rows::storage(&self.state)
            .transaction(move |txn| async move {
                let removing = async {
                    let names = vec!["purge_followup", "purge_usage_frozen", STARTED_OVER];
                    Ok(txn.get_multiple(names).await?.size() != 0)
                };
                if !may_start_over(&page, &asked, now, removing, &outcome).await? {
                    return Ok(());
                }
                // The alarm finds the account's objects by this id. An idle
                // account from before it was stored may not have it.
                page.record_account_identity(&asked.account)
                    .map_err(failed)?;
                page.counting()
                    .exec_direct("UPDATE v2_registers SET purging=1 WHERE id=1", &[])
                    .map_err(Error::RustError)?;
                purge_lifecycle::preserve_receipt_deadline(&page).map_err(failed)?;
                txn.put(STARTED_OVER, asked.expected_genesis.clone())
                    .await?;
                *outcome.borrow_mut() = Commit::Done;
                Ok(())
            })
            .await?;
        let committed = committed.replace(Commit::AccountChanged);
        Ok(committed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_attempt_that_stops_early_reports_nothing_of_an_earlier_one() {
        let asked = StartOver {
            account: String::new(),
            expected_genesis: String::new(),
            shown: Vec::new(),
            although_recent: Vec::new(),
        };
        let gauge = Arc::new(rows_sql::InstanceGauge::new("start over".into()));
        let rows = SqlRows::new(rows_sql::CountingSql::new(
            Arc::new(rows_sql::MockSqlBackend::new()),
            rows_sql::RequestCounters::new(gauge),
        ));
        for earlier in [Commit::Done, Commit::StillUsed(refused("computer_recent"))] {
            let outcome = RefCell::new(earlier);
            let removing = std::future::ready(Ok(true));
            let goes_on = may_start_over(&rows, &asked, 0, removing, &outcome);
            assert!(!futures_executor::block_on(goes_on).unwrap());
            assert!(matches!(outcome.into_inner(), Commit::AccountChanged));
        }
    }
}
