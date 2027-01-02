//! Offline diagnostics: no daemon, vault, settings initialization or store open.

mod disk;
mod local;
mod permissions;
pub(crate) mod repair;
mod store;
mod summaries;
#[cfg(test)]
mod tests;

pub(crate) use store::compact_at_startup;

use std::{
    ffi::OsStr,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use cortexkit_doctor::{
    module::{self, CheckError, FixOutcome, FixRefusal, PreflightError},
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, PathCategory, Severity,
};

const MANIFEST: &str = include_str!("../../doctor-manifest.json");

pub(super) fn run(args: &[impl AsRef<OsStr>]) -> ExitCode {
    if let [fix, help] = args {
        if fix.as_ref() == "fix" && (help.as_ref() == "--help" || help.as_ref() == "-h") {
            let _ = writeln!(
                std::io::stderr(),
                "Stop Backup and Restore before repairing its database."
            );
        }
    }
    let check = |mode| Homes::from_env()?.check(mode);
    let preflight = |finding: &Finding| {
        Homes::from_env()
            .map_err(|_| PreflightError::Failed)?
            .preflight(finding)
    };
    let fix = |finding| match Homes::from_env() {
        Ok(homes) => homes.fix(finding),
        Err(_) => failed("invalid_homes"),
    };
    #[cfg(all(debug_assertions, feature = "doctor-conformance"))]
    if std::env::var_os("CORTEXKIT_DOCTOR_CONFORMANCE").as_deref() == Some(OsStr::new("1")) {
        let presence = std::env::var("CORTEXKIT_DOCTOR_TEST_PRESENCE");
        if matches!(
            presence.as_deref(),
            Ok("no_presence" | "approved" | "declined")
        ) {
            return module::run_with(
                args,
                check,
                preflight,
                fix,
                MANIFEST,
                module::Hooks {
                    presence: std::sync::Arc::new(move |_, _| match presence.as_deref() {
                        Ok("approved") => module::Outcome::Approved,
                        Ok("declined") => module::Outcome::Declined,
                        _ => module::Outcome::NoPresence,
                    }),
                    ..module::Hooks::default()
                },
            );
        }
    }
    module::run(args, check, preflight, fix, MANIFEST)
}

struct Homes {
    fleet: PathBuf,
    data: PathBuf,
    config: PathBuf,
}

impl Homes {
    fn new(data: &Path, config: &Path) -> Self {
        // SQLite refuses to open a database without following links if any folder
        // above it is one, for example a data folder moved to another disk. Windows
        // has no such rule, and its resolved paths have another form.
        let resolved = cfg!(unix).then(|| data.canonicalize().ok()).flatten();
        let fleet = resolved.as_deref().unwrap_or(data).join("cortexkit");
        Self {
            data: fleet.join(crate::DEFAULT_MODULE_ID),
            fleet,
            config: config.join("cortexkit"),
        }
    }

    fn from_env() -> Result<Self, CheckError> {
        fn home(var: &str) -> Result<PathBuf, CheckError> {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .ok_or(CheckError)
        }
        Ok(Self::new(
            &home("XDG_DATA_HOME")?,
            &home("XDG_CONFIG_HOME")?,
        ))
    }

    fn check(&self, mode: Mode) -> Result<Vec<Finding>, CheckError> {
        self.check_with_space(mode, disk::space)
    }

    fn check_with_space(
        &self,
        mode: Mode,
        space: impl Fn(&Path) -> std::io::Result<disk::Space>,
    ) -> Result<Vec<Finding>, CheckError> {
        let mut findings = Vec::new();
        if disk::directory(&self.fleet) && disk::directory(&self.data) {
            store::check(&self.data, mode, &mut findings)?;
            permissions::check(&self.data, &mut findings)?;
            local::check_data(&self.data, &mut findings)?;
            repair::copies::check(&self.data, &mut findings)?;
        } else {
            findings.push(store::missing()?);
        }
        if disk::directory(&self.config) {
            local::check_settings(&self.config, &mut findings)?;
        }
        if disk::directory(&self.fleet) {
            local::check_catalogs(&self.fleet, &mut findings)?;
        }
        // A fresh install has no module directory yet. The configured data home
        // still identifies the volume, without resolving any legacy home.
        let volume = if disk::directory(&self.fleet) && disk::directory(&self.data) {
            &self.data
        } else {
            self.fleet.parent().ok_or(CheckError)?
        };
        if let Ok(space) = space(volume) {
            disk::check_space(space, &mut findings)?;
        }
        Ok(findings)
    }

    fn preflight(&self, finding: &Finding) -> Result<(), PreflightError> {
        if !disk::directory(&self.fleet) || !disk::directory(&self.data) {
            return Err(PreflightError::Failed);
        }
        // A stopped process can leave its SQLite write-ahead log behind. The repair
        // checks the actual store lease, not the presence of that file.
        if repair::copies::is_copy(finding) || finding.id().as_str() == repair::CORRUPT {
            return Ok(());
        }
        if store::in_use(&self.data).map_err(|_| PreflightError::Failed)? {
            return Err(PreflightError::ModuleRunning);
        }
        match finding.id().as_str() {
            store::FREE_SPACE | permissions::NOT_OWNER_ONLY => Ok(()),
            _ => Err(PreflightError::Failed),
        }
    }

    fn fix(&self, finding: Finding) -> FixOutcome {
        if !disk::directory(&self.fleet) || !disk::directory(&self.data) {
            return FixOutcome::refused(FixRefusal::PlanChanged);
        }
        match finding.id().as_str() {
            store::FREE_SPACE => store::compact(&self.data, disk::space),
            repair::CORRUPT => repair::apply(&self.data),
            permissions::NOT_OWNER_ONLY => permissions::tighten(&self.data, &finding),
            _ if repair::copies::is_copy(&finding) => repair::copies::delete(&self.data, &finding),
            _ => FixOutcome::refused(FixRefusal::PlanChanged),
        }
    }
}

fn evidence(name: &str, value: EvidenceValue) -> Result<Evidence, CheckError> {
    Evidence::new(name, value).map_err(|_| CheckError)
}

fn path_evidence(name: &str, category: PathCategory, path: &Path) -> Result<Evidence, CheckError> {
    evidence(
        name,
        EvidenceValue::Path {
            category,
            path: path.to_string_lossy().into_owned(),
        },
    )
}

fn report(
    id: &str,
    severity: Severity,
    summary: &str,
    evidence: Vec<Evidence>,
) -> Result<Finding, CheckError> {
    finding(id, severity, summary, evidence, None)
}

fn finding(
    id: &str,
    severity: Severity,
    summary: &str,
    evidence: Vec<Evidence>,
    plan: Option<(bool, &str, u64)>,
) -> Result<Finding, CheckError> {
    let id = FindingId::new(id).map_err(|_| CheckError)?;
    let fix = match plan {
        Some((needs_stop, step, timeout)) => {
            Fix::safe(&id, needs_stop, vec![step.into()], timeout).map_err(|_| CheckError)?
        }
        None => Fix::none(false),
    };
    Finding::new(id, severity, summary, evidence, fix).map_err(|_| CheckError)
}

fn failed(code: &'static str) -> FixOutcome {
    FixOutcome::failed(code, Vec::new()).expect("fixed failure code")
}

#[cfg(test)]
pub(crate) fn check_store_for_test(data: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    store::check(data, Mode::Quick, &mut findings).unwrap();
    findings
}

fn risky(
    id: &str,
    severity: Severity,
    summary: &str,
    evidence: Vec<Evidence>,
    needs_stop: bool,
    steps: &[&str],
    timeout_ms: u64,
) -> Result<Finding, CheckError> {
    let id = FindingId::new(id).map_err(|_| CheckError)?;
    let steps = steps.iter().map(|step| (*step).into()).collect();
    let fix = Fix::risky(&id, needs_stop, steps, timeout_ms).map_err(|_| CheckError)?;
    Finding::new(id, severity, summary, evidence, fix).map_err(|_| CheckError)
}
