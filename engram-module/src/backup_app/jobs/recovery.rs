use super::{now_ms, storage, Phase, Refusal, Scope, Status};
use crate::{EngramState, ModuleError};
use engram_store::BackupJobKind;

pub(crate) fn recover(state: &EngramState) -> Result<(), ModuleError> {
    let result = match Scope::read(state) {
        Ok(scope) => recover_scoped(state, scope),
        Err(error) if matches!(error.code.as_str(), "not_enrolled" | "no_storage") => Ok(()),
        Err(error) if error.code == "keystore_unreadable" => {
            // Journal recovery still runs without the vault. If the account
            // itself cannot be read, it cannot authorize a job table update.
            tracing::warn!(
                detail = %error.detail,
                "interrupted restores and exports are not looked at yet, because the backup setup \
                could not be read"
            );
            Ok(())
        }
        Err(error) => Err(error),
    };
    result.map_err(|error| ModuleError::Message(format!("recover backup jobs: {}", error.detail)))
}

fn recover_scoped(state: &EngramState, scope: Scope) -> Result<(), Refusal> {
    let now = now_ms();
    let rows = scope
        .store
        .backup_jobs_for_recovery(scope.account)
        .map_err(storage)?;
    for row in rows {
        // A newer build may have written it, before this older one was put
        // back. Leave it as it is, so that build still finds it.
        let mut status: Status = match serde_json::from_slice(&row.status) {
            Ok(status) => status,
            Err(error) => {
                tracing::warn!(
                    job_id = %crate::hex16(&row.job_id),
                    error = %error,
                    "this version cannot read a restore or export record; it is left unchanged"
                );
                continue;
            }
        };
        if status.phase.terminal() {
            continue;
        }
        let mut interruption = Refusal::new(
            "interrupted_by_restart",
            "The job stopped when Backup and Restore restarted.",
        );
        let mut committed = false;
        if row.kind == BackupJobKind::Restore {
            // A job and its restore journal use the same id. Treat the
            // journal as authoritative if the crash came between its first
            // Installing write and the job status update.
            let (entries, detail) = scope
                .store
                .restore_rows_shared(row.job_id)
                .map_err(storage)?;
            status.damaged = installed_damaged(&entries, detail.as_deref());
            if let Some(refusal) = state.job_recovery_refusal(row.job_id) {
                interruption = refusal.into();
            } else if !entries.is_empty() && entries.iter().all(|entry| entry.state == "committed")
            {
                committed = true;
            } else if status.phase == Phase::Installing
                || entries.iter().any(|entry| entry.state != "prepared")
            {
                interruption = if entries.iter().any(|entry| {
                    matches!(
                        entry.state.as_str(),
                        "installing" | "installed" | "validated_offline"
                    )
                }) {
                    Refusal::new(
                        "restore_recovery_pending",
                        "The restore journal still needs recovery.",
                    )
                } else if entries.iter().any(|entry| entry.state == "committed") {
                    Refusal::new("restore_failed", "The restore stopped after installing some entries; other entries were not restored.")
                } else {
                    Refusal::new(
                        "restore_failed",
                        "The restore was undone after a restart; your files are as they were.",
                    )
                };
            }
        }
        if committed {
            status.phase = Phase::Done;
            status.eta_seconds = None;
            status.bytes_done = status.bytes_total.unwrap_or(status.bytes_done);
            status.objects_done = status.objects_total.unwrap_or(status.objects_done);
            status.recovered = true;
        } else {
            status.fail(interruption);
        }
        scope
            .store
            .with_backup_app_write(scope.account, |write| {
                write.finish_recovered_job(&row, &status.encode(), now)
            })
            .map_err(storage)?;
    }
    Ok(())
}

/// The damaged databases among the entries that the interrupted restore put in
/// place. Journals of older builds name none.
pub(super) fn installed_damaged(
    entries: &[engram_store::RestoreRow],
    detail: Option<&[u8]>,
) -> Vec<crate::restore_runtime::damaged::DamagedDatabase> {
    let Some(mut detail) = detail.and_then(|detail| {
        serde_json::from_slice::<crate::restore_runtime::RestoreJournalDetail>(detail).ok()
    }) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| entry.state == "committed")
        .filter_map(|entry| detail.damaged.remove(&entry.entry_id))
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recovered_damage_causes_only_describe_committed_journal_entries() {
        let database = |entry| {
            json!({
                "entryId": entry, "path": "state.db", "detail": "not sound", "sentence": "Damaged."
            })
        };
        let journal = serde_json::to_vec(&json!({
            "targetRoot":"/example", "keepBackup":false,
            "damaged":{
                "first/database":[database("first/database")],
                "second/database":[database("second/database")],
                "third/database":[database("third/database")]
            }
        }))
        .unwrap();
        let row = |entry: &str, state: &str| engram_store::RestoreRow {
            restore_id: [1; 16],
            entry_id: entry.into(),
            state: state.into(),
            detail_blob: None,
        };
        let prepared = row("first/database", "prepared");
        assert!(installed_damaged(std::slice::from_ref(&prepared), Some(&journal)).is_empty());

        let mut status = Status::planning(1);
        status.fail(Refusal::new(
            "restore_failed",
            "Not all entries were restored.",
        ));
        status.damaged = installed_damaged(
            &[
                prepared,
                row("second/database", "committed"),
                row("third/database", "rolled_back"),
            ],
            Some(&journal),
        );
        let reply = super::super::with_status_causes(&status.json()).unwrap();
        assert_eq!(reply["damaged"].as_array().unwrap().len(), 1);
        assert_eq!(reply["damaged"][0]["entryId"], "second/database");
        assert_eq!(
            reply["damaged"][0]["causes"],
            json!([{
                "code":"restore_database_damaged_as_is","group":"other",
                "values":{"module":{"id":"second"}}
            }])
        );
    }
}
