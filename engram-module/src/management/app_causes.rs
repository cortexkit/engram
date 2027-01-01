use super::started::{Operation, Stage};
use crate::https::LocalFault;
use crate::restore_runtime::damaged::{DamagedDatabase, REFUSED as RESTORE_DAMAGE};
use crate::state::UploadStopReason;
use crate::{session_offsets_watch::Binding, EngramState, ModuleError};
use cortexkit_causes::{Cause, Causes, MAX_CAUSES};
use engram_module::causes::{self, Observations, OuterCode};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, Principal};
use tokio::sync::mpsc;

/// Facts from the current backup attempt, kept separately from its legacy answer.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BackupObservation {
    DiskSpace { free: u64, needed: u64 },
    StorageCeiling,
    UploadStopped(UploadStopReason),
}

impl BackupObservation {
    pub(crate) fn upload_stop(observation: Option<Self>) -> Option<UploadStopReason> {
        match observation {
            Some(Self::UploadStopped(reason)) => Some(reason),
            _ => None,
        }
    }
}

impl UploadStopReason {
    fn cause(self, stage: Option<Stage>) -> Option<Cause> {
        let code = match self {
            Self::Paused => "upload_paused_by_person",
            Self::AccountChanged => crate::enrollment::account_change::CODE,
            Self::Metered => "network_metered",
            Self::WaitingRequest => "upload_yielded",
            Self::Unknown => "upload_stepped_aside",
        };
        causes::entry(
            Some(code),
            None,
            Observations::default(),
            stage.map(Stage::wire),
        )
    }
}

/// Proof that the management route and method may send app-facing causes.
/// A subscription retains the proof from its opening request.
#[derive(Clone, Copy)]
pub(crate) struct AppContext {
    operation: Option<Operation>,
    started: Option<Stage>,
}

impl AppContext {
    pub(crate) fn for_request(
        header: &EnvelopeHeader,
        method: Option<&str>,
        binding: Option<&Binding>,
    ) -> Option<Self> {
        let binding = binding?;
        let operation = method.and_then(Operation::classify);
        if header.channel == 0
            || binding.epoch != header.epoch
            || operation == Some(Operation::Excluded)
        {
            return None;
        }
        let operator = !binding.scoped
            && !binding.local_module
            && !matches!(binding.principal, Some(Principal::Reserved { .. }));
        (operator || binding.paired_desktop).then_some(Self {
            operation,
            started: None,
        })
    }

    pub(super) fn before_caller_check(
        header: &EnvelopeHeader,
        method: Option<&str>,
        admitted: Option<&Binding>,
        state: &EngramState,
    ) -> Option<Self> {
        if let Some(binding) = admitted {
            // A replacement may belong to a different caller. Even a negative
            // eligibility decision must be based on the captured binding.
            return Self::for_request(header, method, Some(binding));
        }
        let routes = state.management_routes.lock().ok()?;
        Self::for_request(header, method, routes.get(&header.channel))
    }

    pub(super) fn before_operation(mut self, method: &str, dry_run: bool) -> Self {
        self.operation = self.operation.map(|op| op.for_params(method, dry_run));
        self.started = (self.operation == Some(Operation::Mutation)).then_some(Stage::Before);
        self
    }

    pub(crate) fn with_stage(mut self, stage: Option<Stage>) -> Self {
        if matches!(
            self.operation,
            Some(Operation::Mutation | Operation::KeyedMutation)
        ) {
            self.started = stage.or(self.started);
        }
        self
    }

    pub(crate) fn classify(self, code: &str) -> RefusalContext<'_> {
        RefusalContext {
            app: self,
            code: OuterCode::Classified(code),
            observed_fault: None,
            backup_observation: None,
            restore_damage: &[],
            detail_origin: None,
        }
    }

    pub(super) fn stopped_upload(self, value: &Value, reason: UploadStopReason) -> Option<Value> {
        let cause = reason.cause(None)?;
        let mut enriched = value.clone();
        enriched
            .as_object_mut()?
            .insert("causes".into(), json!([cause]));
        Some(enriched)
    }
}

/// The caller's eligibility and the provenance of the code are separate facts.
pub(crate) struct RefusalContext<'a> {
    app: AppContext,
    code: OuterCode<'a>,
    observed_fault: Option<LocalFault>,
    backup_observation: Option<BackupObservation>,
    restore_damage: &'a [DamagedDatabase],
    /// The producer of the existing detail, when known independently of its JSON.
    pub(super) detail_origin: Option<&'a str>,
}

impl<'a> RefusalContext<'a> {
    pub(crate) fn with_local_fault(mut self, fault: Option<LocalFault>) -> Self {
        self.observed_fault = fault;
        self
    }

    pub(crate) fn with_backup_observation(
        mut self,
        observation: Option<BackupObservation>,
    ) -> Self {
        self.backup_observation = observation;
        self
    }

    pub(crate) fn with_restore_damage(mut self, damage: &'a [DamagedDatabase]) -> Self {
        self.restore_damage = damage;
        self
    }

    pub(crate) fn enrich(self, error: &Value, legacy_fault: Option<LocalFault>) -> Option<Value> {
        // Legacy fault naming searches diagnostic text, which does not prove a fault.
        if self.observed_fault.is_none()
            && legacy_fault.is_some()
            && self.backup_observation.is_none()
        {
            return None;
        }
        let tls = self
            .observed_fault
            .and_then(LocalFault::tls_cause)
            .map(|cause| match self.app.started {
                Some(started) => cause.with_started(started.wire()),
                None => cause,
            });
        if matches!(self.code, OuterCode::Classified(RESTORE_DAMAGE))
            && !self.restore_damage.is_empty()
        {
            if let Some(enriched) = self.enrich_restore_damage(error, tls.clone()) {
                return Some(enriched);
            }
        }
        let code = match (self.observed_fault, self.code) {
            (Some(LocalFault::Clock), _) => Some(OuterCode::Classified("clock_wrong")),
            // The old outer code can also come from a token in legacy Worker text.
            (_, OuterCode::Classified("clock_wrong" | "publish_storage_ceiling_exceeded")) => None,
            (_, code) => Some(code),
        };
        let (specific, observations, related) = match self.backup_observation {
            Some(BackupObservation::DiskSpace { free, needed }) => (
                Some("not_enough_disk_space"),
                Observations {
                    free: Some(free),
                    needed: Some(needed),
                    ..Observations::default()
                },
                None,
            ),
            Some(BackupObservation::StorageCeiling) => (
                Some("publish_storage_ceiling_exceeded"),
                Observations::default(),
                None,
            ),
            Some(BackupObservation::UploadStopped(reason)) => (
                None,
                Observations::default(),
                reason.cause(self.app.started),
            ),
            None => (
                None,
                Observations {
                    // This module writes the whole refusal with this code.
                    maximum: matches!(
                        code,
                        Some(OuterCode::Classified("quota_above_account_limit"))
                    )
                    .then(|| error["detail"]["maxQuotaBytes"].as_u64())
                    .flatten(),
                    ..Observations::default()
                },
                None,
            ),
        };
        let own = causes::entry(
            specific,
            code,
            observations,
            self.app.started.map(Stage::wire),
        );
        merge_refusal_causes(error, tls, own, related, self.detail_origin)
    }

    fn enrich_restore_damage(&self, error: &Value, tls: Option<Cause>) -> Option<Value> {
        let rows = error["detail"]["damaged"].as_array()?;
        if rows.len() != self.restore_damage.len() || !rows.iter().all(Value::is_object) {
            return None;
        }
        let row_causes = self
            .restore_damage
            .iter()
            .map(|database| database.reply_cause(false))
            .collect::<Option<Vec<_>>>()?;
        let aggregate =
            row_causes
                .iter()
                .take(MAX_CAUSES)
                .cloned()
                .map(|cause| match self.app.started {
                    Some(started) => cause.with_started(started.wire()),
                    None => cause,
                });
        // A database is a row, not a (module, code) identity. Identical
        // entries still each represent a separate finding in the aggregate.
        let mut enriched = merge_refusal_causes(error, tls, None, aggregate, self.detail_origin)?;
        for (row, cause) in enriched["detail"]["damaged"]
            .as_array_mut()?
            .iter_mut()
            .zip(row_causes)
        {
            row["causes"] = json!([cause]);
        }
        Some(enriched)
    }
}

fn merge_refusal_causes(
    error: &Value,
    tls: Option<Cause>,
    own: Option<Cause>,
    related: impl IntoIterator<Item = Cause>,
    origin: Option<&str>,
) -> Option<Value> {
    let mut related = related.into_iter().peekable();
    if tls.is_none() && own.is_none() && related.peek().is_none() {
        return None;
    }
    let existing = match error.get("detail") {
        Some(Value::Object(detail)) => detail.get("causes"),
        None | Some(Value::Null) => None,
        _ => return None,
    };

    let mut first = None;
    let mut rest = Vec::new();
    if let Some(existing) = existing {
        let wire = existing.as_array()?;
        if wire.len() > MAX_CAUSES {
            return None;
        }
        let checked = Causes::deserialize(existing).ok()?;
        checked.check().ok()?;
        // Pair each checked identity with its original entry only if decoding
        // kept every element. A skipped element would shift the pairing.
        if checked.len() != wire.len() {
            return None;
        }
        for (mut cause, wire) in checked.into_iter().zip(wire) {
            // The shared deserializer ignores optional members of the wrong type.
            // They are malformed here, not missing fields we can fill in.
            if wire.get("module").is_some_and(|v| !v.is_string())
                || wire.get("started").is_some_and(|v| !v.is_string())
                || wire.get("values").is_some_and(|v| !v.is_object())
            {
                return None;
            }

            // Use the checked entry for identity, but keep the original JSON
            // so optional fields and extensions are not lost on reserialization.
            let mut wire = wire.clone();
            if cause.module.is_none() {
                let origin = origin?;
                cause = cause.with_module(origin);
                cause.check().ok()?;
                wire["module"] = json!(origin);
            }
            if tls
                .as_ref()
                .is_some_and(|tls| tls.module == cause.module && tls.code == cause.code)
            {
                continue;
            }
            if first.is_none()
                && cause.module.as_deref() == Some(crate::DEFAULT_MODULE_ID)
                && own.as_ref().is_some_and(|own| cause.code == own.code)
            {
                let Value::Object(wire) = wire else {
                    return None;
                };
                first = Some(wire);
            } else {
                rest.push(wire);
            }
        }
    }

    let own = own.map(|own| {
        let own = own.to_json_value();
        if let Some(mut promoted) = first {
            // Only the first entry speaks for this operation. When TLS goes
            // first, the following origin entry retains its recorded stage.
            if tls.is_none() {
                if let Some(started) = own.get("started") {
                    promoted.insert("started".into(), started.clone());
                } else {
                    promoted.remove("started");
                }
            }
            Value::Object(promoted)
        } else {
            own
        }
    });
    let merged: Vec<_> = tls
        .into_iter()
        .map(|cause| cause.to_json_value())
        .chain(own)
        .chain(related.map(|cause| cause.to_json_value()))
        .chain(rest)
        .take(MAX_CAUSES)
        .collect();
    let mut enriched = error.clone();
    enriched["detail"]["causes"] = Value::Array(merged);
    Some(enriched)
}

pub(super) async fn refuse(
    writer: &mpsc::Sender<Frame>,
    header: &EnvelopeHeader,
    app: Option<AppContext>,
    code: &str,
    message: &str,
) -> Result<(), ModuleError> {
    let cause = app.map(|app| app.classify(code));
    send_shaped_refusal(writer, header, code, message, cause).await
}

pub(super) async fn send_shaped_refusal(
    writer: &mpsc::Sender<Frame>,
    header: &EnvelopeHeader,
    code: &str,
    message: &str,
    cause: Option<RefusalContext<'_>>,
) -> Result<(), ModuleError> {
    crate::send_route_error_body(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        crate::route_error_body(code, message)?,
        cause,
    )
    .await
}

/// Verify `detail.causes` before comparing the remaining fields to the checked-in reply.
#[cfg(test)]
pub(crate) fn undo_refusal_cause(
    actual: &mut Value,
    legacy: &Value,
    code: &str,
    stage: Option<Stage>,
) {
    let expected = causes::entry(
        None,
        Some(OuterCode::Classified(code)),
        Observations {
            maximum: actual["detail"]["maxQuotaBytes"].as_u64(),
            ..Observations::default()
        },
        stage.map(Stage::wire),
    )
    .expect("a recorded refusal cause is active");
    assert_eq!(actual["detail"]["causes"], json!([expected]), "{code}");
    let detail = actual["detail"].as_object_mut().unwrap();
    detail.remove("causes");
    if detail.is_empty() {
        match legacy.get("detail") {
            None => {
                actual.as_object_mut().unwrap().remove("detail");
            }
            Some(Value::Null) => actual["detail"] = Value::Null,
            _ => (),
        }
    }
}
