use super::run::RunContext;
use crate::backup_app::{
    jobs,
    request_keys::{Answer, Refusal, RequestKey, Scope},
    ACCOUNT_GONE_CODE, ACCOUNT_GONE_SENTENCE,
};
use crate::https::LocalFault;
use crate::publication::waiting::WAITING_BACKUP_CODE;
use crate::{hex_bytes, hex_decode, repos, EngramState};
use engram_core::staging::{FiletreeStatus, Journal};
use engram_store::{CaptureCaller, GenerationCaptureSkip};
use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

pub(crate) const OPERATION: &str = "backup.project_run";

#[derive(Clone, Copy)]
pub(super) struct ProjectCapture<'a> {
    pub id: &'a str,
    pub account: [u8; 16],
}

pub(crate) async fn handle(state: &Arc<EngramState>, mut params: Value) -> Answer {
    let request = RequestKey::parse(OPERATION, &mut params)?;
    let scope = jobs::blocking(state, |state| {
        if state.setup_of_a_gone_account().is_some() {
            return Err(Refusal::new(ACCOUNT_GONE_CODE, ACCOUNT_GONE_SENTENCE));
        }
        state
            .enrollment_checked()?
            .filter(|ks| ks.is_cloud_enrollment() && !ks.cloud_purged)
            .ok_or_else(|| {
                Refusal::new(
                    "not_enrolled",
                    "This computer is not enrolled in cloud backup.",
                )
            })?;
        Scope::read(state)
    })
    .await??;
    let locked = state
        .backup_request_keys
        .gate(scope.account, &request)
        .lock_owned()
        .await;
    jobs::backup(state, move |state| {
        // Keep the key serialized even if the client drops the request while
        // the blocking capture is still running.
        let _locked = locked;
        if let Some(answer) = request.replay(&scope)? {
            return answer;
        }
        let result = run(state, &params, scope.account);
        // Nothing ran, so the key stays unused and the same request can be
        // sent again.
        if result
            .as_ref()
            .is_err_and(|error| error.detail["retryable"] == true)
        {
            return result;
        }
        // An external publication cannot join this SQLite write. If the
        // daemon dies after publish but before recording the reply, retry
        // may make another complete restore point.
        request.commit(&scope, |_, _| Ok(result))
    })
    .await?
}

fn run(state: &EngramState, params: &Value, account: [u8; 16]) -> Answer {
    let id = params["projectId"]
        .as_str()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| {
            Refusal::new("invalid_request", "projectId must be a nonempty string").before()
        })?;
    // The request selects a project, not the capture mode, source, or cloud
    // destination. The pipeline reads the computer's own settings.
    let capture_params = json!({});
    state
        .backup_run_selected(
            &capture_params,
            &mut RunContext::new(CaptureCaller::Management),
            None,
            Some(ProjectCapture { id, account }),
        )
        .map(|mut reply| {
            reply
                .as_object_mut()
                .expect("project reply is an object")
                .remove("published");
            reply
        })
        .map_err(|error| {
            let mut answer = refusal(error.legacy).at(error.stage);
            if answer.code == WAITING_BACKUP_CODE {
                answer.waiting_upload_stop =
                    crate::management::app_causes::BackupObservation::upload_stop(
                        error.backup_observation,
                    );
            }
            answer
        })
}

fn refusal(failure: (String, String)) -> Refusal {
    let (code, message) = crate::https::name_local_fault(failure);
    match code.as_str() {
        "busy" | WAITING_BACKUP_CODE => {
            Refusal::with_detail(code, json!({"message": message, "retryable": true}))
        }
        // Their messages are sentences for the person.
        engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE
        | engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE => Refusal::new("unavailable", message),
        _ if LocalFault::from_code(&code).is_some() => Refusal::new("unavailable", message),
        "not_enrolled" | "project_not_here" | "nothing_listed" | "unavailable" => {
            Refusal::new(code, message)
        }
        _ => Refusal::new("unavailable", format!("{code}: {message}")),
    }
}

impl EngramState {
    pub(super) fn discover_project(&self, id: &str) -> Result<repos::Discovery, (String, String)> {
        #[cfg(test)]
        if let Some(Ok(roots)) = self.repo_roots_override.lock().unwrap().clone() {
            if !roots.is_empty() {
                return Ok(repos::discover_for_project(Ok(roots)));
            }
        }
        let roots = repos::enumerate_project(&self.connection_file_path, id).map_err(
            |(cause, reason)| {
                (
                    "unavailable".into(),
                    format!("{}: {reason}", cause.as_str()),
                )
            },
        )?;
        if roots.is_empty() {
            return Err((
                "project_not_here".into(),
                "No folder for this project is bound on this computer.".into(),
            ));
        }
        let discovery = repos::discover_for_project(Ok(roots));
        if discovery.plan.include.is_empty() {
            if discovery.roots.len() == discovery.unlisted_roots.len() {
                return Err((
                    "nothing_listed".into(),
                    "No project folder has a tracked .engram list.".into(),
                ));
            }
            return Err((
                "unavailable".into(),
                format!(
                    "No listed project paths can be captured: {:?}",
                    discovery.skips
                ),
            ));
        }
        Ok(discovery)
    }
}

#[derive(Serialize)]
pub(super) struct Folder {
    path: PathBuf,
    files: usize,
    bytes: u64,
    skipped: Vec<Skipped>,
}

#[derive(Serialize)]
struct Skipped {
    path: PathBuf,
    reason: String,
}

type FileCounts = BTreeMap<String, (usize, u64)>;

/// Count the files just read, before earlier copies of unreadable files join
/// their folders. Whole entries dropped later are excluded by `folder_report`.
pub(super) fn file_counts(journal: &Journal) -> FileCounts {
    journal
        .filetree
        .keys()
        .filter(|id| id.starts_with("repo/"))
        .map(|id| {
            let items = &journal.entries[id];
            (
                id.clone(),
                (items.len(), items.iter().map(|item| item.raw_len).sum()),
            )
        })
        .collect()
}

pub(super) fn folder_report(
    roots: &[PathBuf],
    unlisted: &[PathBuf],
    counts: &FileCounts,
    filetrees: &BTreeMap<String, FiletreeStatus>,
    skips: &[GenerationCaptureSkip],
) -> Vec<Folder> {
    let mut folders = roots
        .iter()
        .map(|root| Folder {
            path: root.to_string_lossy().as_ref().into(),
            files: 0,
            bytes: 0,
            skipped: Vec::new(),
        })
        .collect::<Vec<_>>();
    let indices = roots
        .iter()
        .enumerate()
        .map(|(i, root)| (hex_bytes(root.to_string_lossy().as_bytes()), i))
        .collect::<BTreeMap<_, _>>();
    let index = |id: &str| {
        let (root, path) = id.strip_prefix("repo/")?.split_once('/')?;
        let relative =
            hex_decode(path.split_once('/')?.1).and_then(|bytes| String::from_utf8(bytes).ok());
        Some((*indices.get(root)?, relative))
    };
    // Only a filetree that survived budgeting has a run status.
    for id in filetrees.keys() {
        if let (Some((i, _)), Some(&(files, bytes))) = (index(id), counts.get(id)) {
            folders[i].files += files;
            folders[i].bytes += bytes;
        }
    }
    for skip in skips {
        if let Some((i, relative)) = index(&skip.entry_id) {
            let mut path = folders[i].path.clone();
            if let Some(relative) =
                relative.filter(|relative| !relative.is_empty() && relative != ".")
            {
                path.push(relative);
            }
            folders[i].skipped.push(Skipped {
                path,
                reason: skip.reason.clone(),
            });
        }
    }
    for root in unlisted {
        let i = indices[&hex_bytes(root.to_string_lossy().as_bytes())];
        if folders[i].skipped.is_empty() {
            folders[i].skipped.push(Skipped {
                path: root.join(".engram"),
                reason: "No tracked .engram list.".into(),
            });
        }
    }
    folders
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proxy_that_stops_a_projects_backup_is_named_in_a_sentence() {
        let failure = |text: &str| ("publish_cloud_health_failed".into(), text.into());
        let fault = LocalFault::Unreachable;
        let refused = refusal(failure(&fault.mark("no tunnel")));
        assert_eq!(refused.code, "unavailable");
        assert_eq!(refused.detail, json!({"message": fault.message()}));
        let refused = refusal(failure("reset"));
        let message = "publish_cloud_health_failed: reset";
        assert_eq!(refused.detail, json!({ "message": message }));
    }
}
