use super::request_keys::{Answer, Refusal, RequestKey, Scope};
use crate::{approval, hex16, hex_to_16, repos, store_error, EngramState, RunGuard, RunKind};
use engram_store::project_files::ProjectFileSource;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::{Component, PathBuf},
    sync::Arc,
};
use subc_protocol::Frame;
use tokio::sync::mpsc;

mod merge;
mod source;
mod target;
mod watch;
pub(crate) use watch::{start as start_watch, WATCH};

type Error = (String, String);
pub(crate) const PREVIEW: &str = "project_files.preview";
pub(crate) const BRING: &str = "project_files.bring";
pub(crate) const SOURCES: &str = "project_files.sources";

pub(crate) fn has_cloud_overrides(params: &Value) -> bool {
    [
        "workerUrl",
        "accountJwt",
        "enableAttestation",
        "stageOnly",
        "captureOnly",
    ]
    .iter()
    .any(|field| params.get(*field).is_some())
}

#[derive(Deserialize)]
struct FromComputer {
    computer: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Request {
    pub(crate) project_id: String,
    from: FromComputer,
    pub(crate) target_root: PathBuf,
    pub(crate) generation: Option<u64>,
}

impl Request {
    pub(crate) fn parse(params: &Value) -> Result<Self, Error> {
        let invalid = |message: &str| ("invalid_request".into(), message.into());
        let request = Self::deserialize(params).map_err(|error| invalid(&error.to_string()))?;
        let bytes = request.from.path.as_bytes();
        let absolute = bytes.starts_with(b"/")
            || bytes.starts_with(b"\\\\")
            || matches!(bytes, [a, b':', b'\\' | b'/', ..] if a.is_ascii_alphabetic());
        if !absolute || bytes.contains(&0) {
            return Err(invalid(
                "from.path must be the source computer's absolute path",
            ));
        }
        if !request.target_root.is_absolute()
            || request
                .target_root
                .components()
                .any(|part| part == Component::ParentDir)
        {
            return Err(target_not_project_folder());
        }
        if request.project_id.is_empty()
            || request
                .generation
                .is_some_and(|rank| rank == 0 || rank > i64::MAX as u64)
        {
            return Err(invalid(
                "projectId must not be empty and generation must be a positive rank",
            ));
        }
        request.computer()?;
        Ok(request)
    }

    pub(crate) fn computer(&self) -> Result<[u8; 16], Error> {
        hex_to_16(&self.from.computer).ok_or((
            "invalid_request".into(),
            "from.computer must be a computer id".into(),
        ))
    }

    pub(crate) fn source_path(&self) -> &str {
        &self.from.path
    }

    fn bound_target(&self, state: &EngramState) -> Result<PathBuf, Error> {
        repos::enumerate_project(&state.connection_file_path, &self.project_id)
            .map_err(|(code, detail)| (code.as_str().into(), detail))?
            .into_iter()
            .find(|root| root == &self.target_root)
            .ok_or_else(target_not_project_folder)
    }
}

fn target_not_project_folder() -> Error {
    (
        "target_not_project_folder".into(),
        "targetRoot is not a bound folder of this project on this computer".into(),
    )
}

fn not_enrolled() -> Error {
    (
        "not_enrolled".into(),
        crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
    )
}

pub(crate) fn retryable_busy(message: &str) -> Refusal {
    Refusal::with_detail("busy", json!({"message":message, "retryable":true}))
}

pub(crate) fn sources(state: &EngramState, params: &Value) -> Result<Value, Error> {
    let project = params["projectId"]
        .as_str()
        .filter(|id| !id.is_empty())
        .ok_or(("invalid_request".into(), "projectId required".into()))?;
    let store = state
        .store
        .as_ref()
        .ok_or(("no_storage".into(), "no managed storage".into()))?;
    let rows = store.project_file_sources(project).map_err(store_error)?;
    Ok(Value::Array(rows.into_iter().map(|row| json!({
        "targetRoot": row.target_root, "generation": row.generation, "broughtAtMs": row.brought_at_ms,
        "from": { "computer": hex16(&row.computer), "machine": row.machine, "name": row.name, "path": row.path },
        "lastBring": row.outcome,
    })).collect()))
}

fn preflight(state: &EngramState, request: &Request) -> Result<PathBuf, Error> {
    state.check_recovery_rekey_pending()?;
    state.check_global_restore_recovery()?;
    let target = request.bound_target(state)?;
    state.check_restore_recovery_paths([&target])?;
    Ok(target)
}

struct Transfer {
    report: merge::Report,
    record: ProjectFileSource,
    _pin: Option<crate::cloud::CloudRestorePin>,
}

fn transfer(
    state: &EngramState,
    params: &Value,
    request: &Request,
    mut report: merge::Report,
    scope: Option<&Scope>,
) -> Result<Transfer, Error> {
    let ks = state.enrollment_checked()?.ok_or_else(not_enrolled)?;
    if scope.is_some_and(|scope| scope.account != ks.account_id) {
        return Err((
            "enrollment_changed".into(),
            "the backup account changed during confirmation".into(),
        ));
    }
    let target = preflight(state, request)?;
    let root = target::Root::open(&target)
        .map_err(|error| ("restore_target_unsafe".into(), error.to_string()))?;
    let cloud = state
        .cloud_target_for_read(params)?
        .filter(|_| ks.is_cloud_enrollment())
        .ok_or((
            "source_not_backed_up".into(),
            "this computer is not connected to a backup account".into(),
        ))?;
    let source::Incoming {
        mut record,
        entries,
        source,
        listed,
    } = source::load(
        state,
        cloud,
        Arc::new(ks),
        request,
        &target,
        scope.is_some(),
    )?;
    if scope.is_some() {
        state.note_generation_read(
            source.keystore.account_id,
            record.computer,
            record.generation,
        );
    }
    let store = scope
        .map(|scope| &scope.store)
        .or(state.store.as_ref())
        .ok_or(("no_storage".into(), "no managed storage".into()))?;
    merge::run(
        &root,
        store,
        &record,
        &listed,
        entries,
        &source,
        scope.is_some(),
        &mut report,
    )?;
    record.brought_at_ms = super::now_ms();
    record.outcome = report.outcome(record.brought_at_ms);
    Ok(Transfer {
        report,
        record,
        _pin: source.restore_pin,
    })
}

pub(crate) fn preview(state: &EngramState, params: &Value) -> Result<Value, Error> {
    let request = Request::parse(params)?;
    let page = merge::Page::parse(params)?;
    let Transfer { report, record, .. } = state.explain_read(transfer(
        state,
        params,
        &request,
        merge::Report::with_page(page),
        None,
    ))?;
    Ok(report.reply(record.generation))
}

fn bring_error(error: Error) -> Refusal {
    if error.0 == "busy" {
        retryable_busy(&error.1)
    } else {
        error.into()
    }
}

pub(crate) async fn bring(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    mut params: Value,
    peer: Option<&str>,
) -> Answer {
    use super::jobs::blocking;
    let key = RequestKey::parse(BRING, &mut params)?;
    let scope = blocking(state, |state| Scope::read(state)).await??;
    let gate = state.backup_request_keys.gate(scope.account, &key);
    let _locked = gate.lock().await;
    let peer = peer.map(str::to_owned);
    let (key, scope, params, reply) = blocking(state, move |state| {
        if let Some(answer) = key.replay(&scope)? {
            return Ok::<_, Refusal>((key, scope, params, Err(answer)));
        }
        let request = Request::parse(&params).map_err(|error| Refusal::from(error).before())?;
        if merge::Page::parse(&params)
            .map_err(|error| Refusal::from(error).before())?
            .is_some()
        {
            return Err(
                Refusal::new("invalid_request", "only preview accepts a list selector").before(),
            );
        }
        RunGuard::wait_for_account_work(state);
        RunGuard::check_available_over_upload(state)
            .map_err(|error| bring_error(error).before())?;
        preflight(state, &request).map_err(|error| Refusal::from(error).before())?;
        let summary = approval::project_files_summary(&request, &params, peer.as_deref())
            .map_err(|error| Refusal::from(error).before())?;
        Ok((key, scope, params, Ok((request, summary))))
    })
    .await??;
    let (request, summary) = match reply {
        Ok(ready) => ready,
        Err(answer) => return answer,
    };
    state
        .operator
        .confirm(writer, frame, summary, None)
        .await
        .map_err(|refusal| {
            let code = if refusal.code == "operator_declined" {
                refusal.code
            } else {
                "operator_presence_unavailable"
            };
            let mut reply = Refusal::new(code, "operator confirmation refused this bring");
            refusal.add_reason(&mut reply.detail);
            reply.before()
        })?;
    blocking(state, move |state| {
        let _guard = RunGuard::acquire_over_upload(state, RunKind::Restore)
            .map_err(|error| bring_error(error).before())?;
        let Transfer {
            report,
            record,
            _pin,
        } = state
            .explain_read(transfer(
                state,
                &params,
                &request,
                merge::Report::default(),
                Some(&scope),
            ))
            .map_err(|error| bring_error(error).redact_params(&params).uncertain())?;
        let answer = key.commit(&scope, |write, _| {
            write.record_project_file_source(&record)?;
            Ok(Ok(report.reply(record.generation)))
        });
        if answer.is_ok() {
            state.backup_activity.notify();
        }
        answer
    })
    .await
    .map_err(Refusal::uncertain)?
}
