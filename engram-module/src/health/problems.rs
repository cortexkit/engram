use cortexkit_causes::{Cause, MAX_CAUSES};
use engram_module::causes::{self, Observations, OuterCode};

type Problem<'a> = (&'a str, &'a str);

/// Collect the old display choice and the causes in the same priority order.
#[derive(Default)]
pub(super) struct BackupProblems<'a> {
    pub(super) selected: Option<Problem<'a>>,
    pub(super) causes: Vec<Cause>,
}

impl<'a> BackupProblems<'a> {
    pub(super) fn classified(&mut self, problem: Option<Problem<'a>>) {
        if let Some((code, sentence)) = problem {
            self.consider((code, sentence), || [outer_cause(code)]);
        }
    }

    pub(super) fn consider<I: IntoIterator<Item = Option<Cause>>>(
        &mut self,
        problem: Problem<'a>,
        entries: impl FnOnce() -> I,
    ) {
        if self.selected.is_none() {
            self.selected = Some(problem);
        } else if self.causes.is_empty() || self.causes.len() == MAX_CAUSES {
            // An unmapped first problem does not let a lower one speak for it.
            return;
        }
        for entry in entries().into_iter().flatten() {
            self.push(entry);
        }
    }

    pub(super) fn metered_uploads_waiting(&mut self) {
        // Metering explains upload delay but does not select a problem.
        if !self.causes.is_empty() && self.causes.len() < MAX_CAUSES {
            if let Some(entry) = specific_cause("network_metered", Observations::default()) {
                self.push(entry);
            }
        }
    }

    fn push(&mut self, entry: Cause) {
        if self.causes.len() < MAX_CAUSES && !self.causes.iter().any(|old| old.code == entry.code) {
            self.causes.push(entry);
        }
    }
}

pub(super) fn specific_cause(code: &'static str, observations: Observations<'_>) -> Option<Cause> {
    causes::entry(Some(code), None, observations, None)
}

pub(super) fn outer_cause(code: &str) -> Option<Cause> {
    causes::entry(
        None,
        Some(OuterCode::Classified(code)),
        Observations::default(),
        None,
    )
}

/// Attempt outcomes have only a legacy code. Clock and quota facts require
/// typed evidence, and the health report uses the specific capture gates
/// instead of the generic capture halt.
pub(super) fn attempt_cause(code: &str) -> Option<Cause> {
    match code {
        "clock_wrong"
        | "publish_storage_ceiling_exceeded"
        | "quota_below_used"
        | "capture_halted" => None,
        _ => outer_cause(code),
    }
}
