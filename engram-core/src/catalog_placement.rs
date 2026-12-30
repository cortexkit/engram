//! Where a descriptor sits relative to the module it declares.
//!
//! A descriptor whose `module_id` does not match the directory holding it is
//! never captured under either name. What happens next is not a single answer:
//! if the module it names is separately ENROLLED from its own directory, this
//! directory is a copy of that module and capture passes over it; if nothing
//! enrolled that name, the directory may be the module RENAMED in place, and
//! silently skipping it would stop backing that module up. Capture then treats
//! the directory as a rejected module: it is not captured under either name,
//! its last good entries are carried forward unchanged, and backup.status and
//! health report it until the descriptor is fixed. (Before carry-forward this
//! case refused the whole fleet capture.)
//!
//! That rule has two callers and they must answer identically:
//!
//! - the daemon's fleet discovery (`engram-module/src/fleet.rs`), which acts on
//!   the answer at capture time, and
//! - the `catalog_check` pre-flight example, which tells a module owner what
//!   capture will do BEFORE they place a descriptor.
//!
//! The rule lived only in the daemon, and the pre-flight tool parsed each
//! descriptor in isolation: it never compared `module_id` against the directory
//! at all. On 2026-09-19 one copied module directory refused every module's
//! capture for hours while the tool, run on the same disk, reported "OK: every
//! descriptor parses". A pre-flight check that answers OK for the failure mode
//! that takes the whole fleet down is worse than none, because it turns a
//! deployable mistake into a confident one. Writing the comparison a second
//! time in the tool would have fixed that day and set up the next one: two
//! implementations of one rule agree until they drift, and the operator tool is
//! the side nobody notices has drifted. So the rule lives here once, and both
//! callers reach it.
//!
//! ## Scope: the third answer
//!
//! The daemon always asks this question over a walk of the whole fleet, so
//! "no enrolled owner was found" means there is none. A pre-flight scan can be
//! pointed anywhere, and inside some staging root the absence of the named
//! module says nothing about the fleet. Absence of evidence is reported as
//! [`ScanPlacement::Unresolved`] rather than folded into either of the answers
//! that pretend to know. [`settle_over_scan`] is defined in terms of
//! [`settle_over_fleet`], so the only difference the scan is allowed to have is
//! that downgrade.
//!
//! ## Why a directory walk lives in engram-core
//!
//! This crate is otherwise pure logic, and a filesystem scan is a poor fit for
//! it. It sits here because the pre-flight tool is a cargo EXAMPLE: nothing can
//! import an example, so a tool whose scan lived in its own file could never be
//! run beside `fleet::discover` over one fixture, and "both callers agree" would
//! be a claim no test could make. With [`preflight`] here, the daemon's own test
//! module runs the tool's scan and the daemon's discovery over the same
//! directory and compares the verdicts.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::catalog::{self, CapturePlan, CatalogError};
use crate::staging::{foreign_settings_paths, share_settings_exclusions, CaptureRoots};

/// The filename every enrolled module places at its data-dir root.
pub const DESCRIPTOR_FILENAME: &str = "engram-catalog.json";

#[path = "catalog_coverage.rs"]
mod coverage;

/// How much of the fleet one walk saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanCoverage {
    /// Every directory a fleet capture would walk was read. "No enrolled owner
    /// here" therefore means "no enrolled owner", and a mismatch that finds
    /// none is a module the daemon will not capture (its last good entries
    /// are carried forward instead).
    WholeFleet,
    /// Some smaller or unrelated root was read. A module absent from it may be
    /// enrolled and captured perfectly well elsewhere, so a mismatch that finds
    /// no owner here is unresolved rather than fatal.
    PartOfTheFleet,
}

/// The modules a walk found ENROLLED: a descriptor that parsed and declared the
/// very directory it sits in.
///
/// Only such a module is captured under its own name, and that is what makes a
/// copy of it redundant. A directory that merely exists under the name, or
/// exists and was itself rejected, leaves the named module uncaptured, so a
/// mismatch naming it stays fatal.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EnrolledModules(BTreeSet<String>);

impl EnrolledModules {
    /// Whether `module_id` was enrolled from its own directory in this walk.
    pub fn contains(&self, module_id: &str) -> bool {
        self.0.contains(module_id)
    }
}

impl FromIterator<String> for EnrolledModules {
    fn from_iter<I: IntoIterator<Item = String>>(ids: I) -> Self {
        Self(ids.into_iter().collect())
    }
}

/// A descriptor that parsed but declared a module other than its directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MisplacedDescriptor {
    /// The directory holding the descriptor, named as it sits on disk.
    pub directory: String,
    /// The module the descriptor declared.
    pub claimed_module_id: String,
}

/// The module that a misplaced descriptor names, if there can be one with this id.
/// An id is also the name of the module's folders, so one like `""` or `".."` names
/// no module. As a path it would mean the folder of all modules.
pub fn claimed_module(id: &str) -> Option<&str> {
    crate::native_paths::windows_component_ok(id).then_some(id)
}

/// The verdict over a walk that covered the whole fleet: what capture does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FleetPlacement {
    /// A copy of a module that is enrolled elsewhere. Capture passes over this
    /// directory and every other module is captured.
    SkippedCopy { reason: String },
    /// Possibly a renamed module. Capture does not capture this directory: it
    /// is reported as a rejected descriptor, its last good entries are carried
    /// forward, and health stays degraded until it is fixed. Skipping it
    /// quietly would stop backing up whatever module this directory holds.
    Fatal { reason: String },
}

/// The verdict over a scan that may have covered less than the fleet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanPlacement {
    /// Same as [`FleetPlacement::SkippedCopy`]: the named module was found
    /// enrolled in this very scan, which is positive evidence and does not
    /// depend on having seen the rest of the fleet.
    SkippedCopy { reason: String },
    /// Same as [`FleetPlacement::Fatal`], and proven: the scan covered the
    /// fleet, so the missing owner is missing everywhere.
    Fatal { reason: String },
    /// A mismatch whose owner was not in this scan, from a scan that did not
    /// cover the fleet. It is one of the two answers above and this scan cannot
    /// say which.
    Unresolved { reason: String },
}

impl ScanPlacement {
    /// The operator-facing sentence, whichever answer this is.
    pub fn reason(&self) -> &str {
        match self {
            Self::SkippedCopy { reason } | Self::Fatal { reason } | Self::Unresolved { reason } => {
                reason
            }
        }
    }

    /// The short label the report prints in front of [`Self::reason`].
    ///
    /// Three distinct words for three distinct outcomes: an operator reading a
    /// failed pre-flight needs to tell "this module stops being captured" from
    /// "this is a copy and is skipped" from "I cannot tell from what you pointed
    /// me at".
    pub fn label(&self) -> &'static str {
        match self {
            Self::SkippedCopy { .. } => "SKIPPED COPY",
            Self::Fatal { .. } => "NOT CAPTURED",
            Self::Unresolved { .. } => "UNRESOLVED",
        }
    }
}

/// THE RULE, as the daemon asks it: over a walk covering the whole fleet, is a
/// misplaced descriptor a copy to skip, or a possibly renamed module that is
/// not captured (`Fatal`)?
///
/// Two copies naming the same unenrolled module need no separate ambiguity
/// rule: neither can be shown redundant, so both come back `Fatal`, and nothing
/// is captured under a guessed name.
pub fn settle_over_fleet(
    misplaced: &MisplacedDescriptor,
    enrolled: &EnrolledModules,
) -> FleetPlacement {
    let MisplacedDescriptor {
        directory,
        claimed_module_id,
    } = misplaced;
    if enrolled.contains(claimed_module_id) {
        FleetPlacement::SkippedCopy {
            reason: format!(
                "descriptor module_id '{claimed_module_id}' does not match directory \
                 '{directory}'; module '{claimed_module_id}' is separately enrolled \
                 from its own directory and is captured from there, so this copy was \
                 skipped without dropping a module"
            ),
        }
    } else {
        FleetPlacement::Fatal {
            reason: format!(
                "descriptor module_id '{claimed_module_id}' does not match directory \
                 '{directory}'; no enrolled '{claimed_module_id}' directory was \
                 discovered, so this may be a renamed module and skipping it would \
                 silently stop capturing it"
            ),
        }
    }
}

/// The same rule, for a scan that may have read less than the whole fleet.
///
/// This calls [`settle_over_fleet`] and changes exactly one thing: a `Fatal`
/// verdict reached by a scan that did not cover the fleet becomes
/// [`ScanPlacement::Unresolved`], because that verdict rests on not having
/// found the named module, and a scan of one staging root never looked. Calling
/// that "fatal" trains operators to ignore the answer; calling it "fine" is the
/// defect this whole module exists to remove.
pub fn settle_over_scan(
    misplaced: &MisplacedDescriptor,
    enrolled: &EnrolledModules,
    coverage: ScanCoverage,
) -> ScanPlacement {
    match settle_over_fleet(misplaced, enrolled) {
        FleetPlacement::SkippedCopy { reason } => ScanPlacement::SkippedCopy { reason },
        FleetPlacement::Fatal { reason } => match coverage {
            ScanCoverage::WholeFleet => ScanPlacement::Fatal { reason },
            ScanCoverage::PartOfTheFleet => ScanPlacement::Unresolved {
                reason: format!(
                    "descriptor module_id '{claimed}' does not match directory '{directory}'; \
                     no enrolled '{claimed}' directory was found in what this scan covered, \
                     but this scan is not the fleet data home, so '{claimed}' may be enrolled \
                     and captured somewhere this scan cannot see. Unresolved: this is either a \
                     copy the daemon skips or a renamed module the daemon stops capturing \
                     (carrying its last good entries forward). Re-run against the fleet data \
                     home to find out which",
                    claimed = misplaced.claimed_module_id,
                    directory = misplaced.directory,
                ),
            },
        },
    }
}

/// What one directory of a pre-flight scan turned out to be.
#[derive(Debug)]
pub enum Finding {
    /// The descriptor parsed and declares the module whose directory it is in.
    Enrolled(CapturePlan),
    /// The descriptor parsed and declares some other module.
    Misplaced {
        claimed_module_id: String,
        placement: ScanPlacement,
    },
    /// `catalog::plan` refused the descriptor. The module is not captured:
    /// the daemon carries its last good entries forward unchanged and reports
    /// the rejection until the descriptor is fixed.
    Rejected(CatalogError),
    /// The descriptor is there and could not be read. Reported rather than
    /// treated as absent; an absent descriptor is a non-event, an unreadable
    /// one is a finding.
    Unreadable(String),
}

/// One directory the scan read, in the order the walk saw it.
#[derive(Debug)]
pub struct DirectoryFinding {
    /// The directory name as it sits on disk.
    pub directory: String,
    /// The descriptor path, for messages an operator has to act on.
    pub descriptor_path: PathBuf,
    pub finding: Finding,
    /// Portable sources capture would refuse because their resolved path is absent.
    pub missing_portable_sources: Vec<(String, PathBuf)>,
    /// Every page-db entry with `exclude_tables` whose source exists, checked
    /// against its live database read-only.
    pub table_exclusions: Vec<TableExclusionCheck>,
    /// (entry id, key) for every entry key this build does not know. Capture
    /// ignores them; the report warns, since a misspelled key (for example
    /// `excludeTables` for `exclude_tables`) silently does nothing.
    pub unknown_entry_keys: Vec<(String, String)>,
    coverage_warnings: coverage::Warnings,
}

/// What the pre-flight found for one page-db entry's `exclude_tables`.
#[derive(Debug)]
pub struct TableExclusionCheck {
    pub entry_id: String,
    /// The tables the entry declares.
    pub tables: Vec<String>,
    pub outcome: TableExclusionOutcome,
}

/// The answer for one entry's `exclude_tables`, as capture would reach it.
#[derive(Debug)]
pub enum TableExclusionOutcome {
    /// The tables can be emptied in the backed-up image.
    Planned {
        /// Every b-tree that would be emptied, one line each: the table and
        /// every index on it, resolved from the database's current schema.
        trees: Vec<String>,
        /// Pages those b-trees hold now.
        tree_pages: u64,
        /// Triggers that write across the exclusion boundary.
        warnings: Vec<String>,
    },
    /// Capture would skip the entry and carry its last good copy forward.
    Refused(String),
    /// The database could not be opened or read, so nothing was checked.
    Unreadable(String),
    /// This build cannot open databases (no `capture-db` feature).
    Unchecked,
}

/// Everything one pre-flight scan established.
#[derive(Debug)]
pub struct Preflight {
    /// The root that was walked.
    pub root: PathBuf,
    /// Whether that root is the fleet data home a capture walks.
    pub coverage: ScanCoverage,
    /// Directories holding a descriptor, in walk order. A directory with no
    /// descriptor is not enrolled and is not a pre-flight finding, so it is
    /// absent here.
    pub directories: Vec<DirectoryFinding>,
}

/// Module-directory rule shared by daemon discovery and pre-flight. Directory
/// symlinks are supported, but unreadable entries or targets invalidate the walk:
/// treating an unknown directory as absent would silently omit a module.
pub fn module_directories(root: &Path) -> Result<ModuleDirectories, String> {
    module_directories_except(root, |_| false)
}

/// Skip named entries before following symlinks or opening module directories.
pub fn module_directories_except(
    root: &Path,
    skip: impl Fn(&std::ffi::OsStr) -> bool,
) -> Result<ModuleDirectories, String> {
    let entries = std::fs::read_dir(root).map_err(|error| error.to_string())?;
    let mut dirs = Vec::new();
    let mut unreadable_links = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("reading module directory entry: {error}"))?;
        if skip(&entry.file_name()) {
            continue;
        }
        let kind = entry
            .file_type()
            .map_err(|error| format!("reading {} type: {error}", entry.path().display()))?;
        if kind.is_dir() {
            dirs.push(entry.path());
        } else if kind.is_symlink() {
            match std::fs::metadata(entry.path()) {
                Ok(metadata) if metadata.is_dir() => dirs.push(entry.path()),
                Ok(_) => {}
                // A dangling link points at nothing, so it can hold no module
                // data and passing over it drops nothing. Failing the walk over
                // it stopped capture for every module in the fleet.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                // A target that exists but cannot be inspected might be a
                // module. It is reported by name through its own row, as an
                // unreadable descriptor is, rather than hiding every other
                // module's verdict.
                Err(error) => unreadable_links.push((entry.path(), error.to_string())),
            }
        }
    }
    dirs.sort();
    unreadable_links.sort();
    Ok(ModuleDirectories {
        dirs,
        unreadable_links,
    })
}

/// The fleet data root's module directories, in name order, and the symlinked
/// entries whose target exists but could not be inspected.
#[derive(Debug, Default)]
pub struct ModuleDirectories {
    pub dirs: Vec<PathBuf>,
    pub unreadable_links: Vec<(PathBuf, String)>,
}

/// Read every descriptor, settle misplaced ones, and check enrolled portable
/// sources. The only databases opened are page-db sources whose entries declare
/// `exclude_tables`, read only, to check the exclusion as capture will. Directory-walk errors abort discovery; descriptor
/// failures are findings so the scan can report all of them. Coverage is supplied,
/// never inferred.
pub fn preflight(root: &Path, coverage: ScanCoverage) -> Result<Preflight, String> {
    let config_home = conventional_fleet_config_home();
    preflight_with_config_home(root, coverage, config_home.as_deref())
}

/// Run the catalog scan and check portable sources against the same roots as capture.
/// A caller can provide the daemon-resolved config home when it differs from this
/// process's conventional environment.
pub fn preflight_with_config_home(
    root: &Path,
    coverage: ScanCoverage,
    config_home: Option<&Path>,
) -> Result<Preflight, String> {
    let ModuleDirectories {
        dirs,
        unreadable_links,
    } = module_directories(root)?;

    // First pass: read what is on disk. A mismatch cannot be judged yet — the
    // module it names may be enrolled in a directory this walk has not reached,
    // since a copy can sort before the directory that owns its module.
    enum Read {
        Settled(Finding),
        Misplaced(String),
    }
    let mut read = Vec::new();
    for (link, error) in unreadable_links {
        let directory = link
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| link.display().to_string());
        read.push((
            directory,
            link.join(DESCRIPTOR_FILENAME),
            Read::Settled(Finding::Unreadable(format!(
                "reading symlink target: {error}"
            ))),
            Vec::new(),
            coverage::Warnings::default(),
        ));
    }
    for dir in dirs {
        let directory = dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| dir.display().to_string());
        let descriptor_path = dir.join(DESCRIPTOR_FILENAME);
        let raw = match std::fs::read_to_string(&descriptor_path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                read.push((
                    directory,
                    descriptor_path,
                    Read::Settled(Finding::Unreadable(error.to_string())),
                    Vec::new(),
                    coverage::Warnings::default(),
                ));
                continue;
            }
        };
        let outcome = match catalog::plan(&raw) {
            Err(error) => Read::Settled(Finding::Rejected(error)),
            Ok(plan) if plan.module_id == directory => Read::Settled(Finding::Enrolled(plan)),
            Ok(plan) => Read::Misplaced(plan.module_id),
        };
        // A descriptor that does not parse has no entries to look at.
        let unknown_entry_keys = catalog::unknown_entry_keys(&raw).unwrap_or_default();
        let coverage_warnings = match &outcome {
            Read::Settled(Finding::Enrolled(plan)) => coverage::Warnings::check(&dir, plan, &raw),
            _ => coverage::Warnings::default(),
        };
        read.push((
            directory,
            descriptor_path,
            outcome,
            unknown_entry_keys,
            coverage_warnings,
        ));
    }

    let enrolled: EnrolledModules = read
        .iter()
        .filter_map(|(directory, _, outcome, ..)| match outcome {
            Read::Settled(Finding::Enrolled(_)) => Some(directory.clone()),
            _ => None,
        })
        .collect();

    // As capture does it, so that the report shows what the settings backup really
    // leaves out.
    let rejected: Vec<String> = read
        .iter()
        .flat_map(|(directory, _, outcome, ..)| match outcome {
            Read::Settled(Finding::Rejected(_) | Finding::Unreadable(_)) => {
                vec![directory.clone()]
            }
            // Neither module has a usable list, unless the named one has its own.
            Read::Misplaced(claimed) if !enrolled.contains(claimed) => {
                std::iter::once(directory.as_str())
                    .chain(claimed_module(claimed))
                    .map(str::to_owned)
                    .collect()
            }
            _ => Vec::new(),
        })
        .collect();
    share_settings_exclusions(
        read.iter_mut()
            .filter_map(|(_, _, outcome, ..)| match outcome {
                Read::Settled(Finding::Enrolled(plan)) => Some(plan),
                _ => None,
            }),
        rejected.iter().map(String::as_str),
    );

    // Second pass: the shared rule, once the walk can answer "is the named
    // module enrolled elsewhere?".
    let directories = read
        .into_iter()
        .map(
            |(directory, descriptor_path, outcome, unknown_entry_keys, coverage_warnings)| {
                let finding = match outcome {
                    Read::Settled(finding) => finding,
                    Read::Misplaced(claimed_module_id) => {
                        let misplaced = MisplacedDescriptor {
                            directory: directory.clone(),
                            claimed_module_id,
                        };
                        let placement = settle_over_scan(&misplaced, &enrolled, coverage);
                        Finding::Misplaced {
                            claimed_module_id: misplaced.claimed_module_id,
                            placement,
                        }
                    }
                };
                let missing_portable_sources = match &finding {
                    Finding::Enrolled(plan) => {
                        let data_dir = root.join(&directory);
                        // Reuse capture's resolver so typed roots and relative paths
                        // cannot drift between this report and the next generation.
                        CaptureRoots::new(&data_dir, config_home)
                            .absent_portable_sources(plan)
                            .map_err(|error| {
                                format!("checking portable sources for {directory}: {error:?}")
                            })?
                    }
                    Finding::Misplaced { .. } | Finding::Rejected(_) | Finding::Unreadable(_) => {
                        Vec::new()
                    }
                };
                let table_exclusions = match &finding {
                    Finding::Enrolled(plan) => table_exclusion_checks(
                        &CaptureRoots::new(&root.join(&directory), config_home),
                        plan,
                    ),
                    Finding::Misplaced { .. } | Finding::Rejected(_) | Finding::Unreadable(_) => {
                        Vec::new()
                    }
                };
                // Only an enrolled module is captured, so only its keys matter.
                let unknown_entry_keys = match &finding {
                    Finding::Enrolled(_) => unknown_entry_keys,
                    Finding::Misplaced { .. } | Finding::Rejected(_) | Finding::Unreadable(_) => {
                        Vec::new()
                    }
                };
                Ok(DirectoryFinding {
                    directory,
                    descriptor_path,
                    finding,
                    missing_portable_sources,
                    table_exclusions,
                    unknown_entry_keys,
                    coverage_warnings,
                })
            },
        )
        .collect::<Result<Vec<_>, String>>()?;

    Ok(Preflight {
        root: root.to_path_buf(),
        coverage,
        directories,
    })
}

/// The report lines under one page-db entry that declares `exclude_tables`.
fn write_table_exclusion(out: &mut String, check: &TableExclusionCheck) {
    let tables = check.tables.join(", ");
    match &check.outcome {
        TableExclusionOutcome::Planned {
            trees,
            tree_pages,
            warnings,
        } => {
            let _ = writeln!(
                out,
                "      exclude_tables [{tables}]: {} b-trees, {tree_pages} pages emptied in the backup",
                trees.len()
            );
            for tree in trees {
                let _ = writeln!(out, "        {tree}");
            }
            for warning in warnings {
                let _ = writeln!(out, "        WARNING {warning}");
            }
        }
        TableExclusionOutcome::Refused(reason) => {
            let _ = writeln!(
                out,
                "      exclude_tables [{tables}]: REFUSED, entry not captured; last good copy \
                 carried forward: {reason}"
            );
        }
        TableExclusionOutcome::Unreadable(error) => {
            let _ = writeln!(
                out,
                "      exclude_tables [{tables}]: NOT CHECKED, the database could not be read: \
                 {error}"
            );
        }
        TableExclusionOutcome::Unchecked => {
            let _ = writeln!(
                out,
                "      exclude_tables [{tables}]: not checked; this build cannot open databases"
            );
        }
    }
}

/// Check every page-db entry's `exclude_tables` against its live database,
/// read only, with capture's own planner and walk.
#[cfg(feature = "capture-db")]
fn table_exclusion_checks(
    roots: &CaptureRoots<'_>,
    plan: &CapturePlan,
) -> Vec<TableExclusionCheck> {
    roots
        .page_db_exclusion_checks(plan)
        .into_iter()
        .map(|(entry_id, tables, result)| {
            let outcome = match result {
                Ok((plan, image)) => TableExclusionOutcome::Planned {
                    trees: plan
                        .trees
                        .iter()
                        .map(|tree| {
                            format!(
                                "{} (table {}, root page {}, {} b-tree)",
                                tree.name,
                                tree.table,
                                tree.root,
                                match tree.kind {
                                    crate::page_exclude::TreeKind::Table => "table",
                                    crate::page_exclude::TreeKind::Index => "index",
                                }
                            )
                        })
                        .collect(),
                    tree_pages: image.tree_pages,
                    warnings: plan.warnings.iter().map(ToString::to_string).collect(),
                },
                Err(crate::capture_db::DbCaptureError::ExclusionRefused { refusal, .. }) => {
                    TableExclusionOutcome::Refused(refusal.to_string())
                }
                Err(error) => TableExclusionOutcome::Unreadable(format!("{error:?}")),
            };
            TableExclusionCheck {
                entry_id,
                tables,
                outcome,
            }
        })
        .collect()
}

/// Without SQLite in this build, every declared exclusion is reported as
/// unchecked rather than silently passed.
#[cfg(not(feature = "capture-db"))]
fn table_exclusion_checks(
    _roots: &CaptureRoots<'_>,
    plan: &CapturePlan,
) -> Vec<TableExclusionCheck> {
    plan.include
        .iter()
        .filter(|entry| !entry.exclude_tables.is_empty())
        .map(|entry| TableExclusionCheck {
            entry_id: entry.entry_id.clone(),
            tables: entry.exclude_tables.clone(),
            outcome: TableExclusionOutcome::Unchecked,
        })
        .collect()
}

/// Counted outcomes of a scan, as the report prints them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub with_descriptor: usize,
    /// Unreadable or `catalog::plan`-rejected descriptors.
    pub rejected: usize,
    pub skipped_copies: usize,
    pub fleet_fatal: usize,
    pub unresolved: usize,
    pub planned_entries: usize,
    pub uncapturable_entries: usize,
    /// Planned portable entries whose resolved source paths are absent.
    pub missing_portable_entries: usize,
    /// Page-db entries whose `exclude_tables` capture would refuse, or that
    /// could not be checked because their database could not be read.
    pub refused_table_exclusions: usize,
    /// Entry keys this build does not know. A warning, not a failure: capture
    /// ignores them.
    pub unknown_entry_keys: usize,
}

impl Preflight {
    /// Tally the findings.
    pub fn counts(&self) -> Counts {
        let mut counts = Counts {
            with_descriptor: self.directories.len(),
            ..Counts::default()
        };
        for directory in &self.directories {
            match &directory.finding {
                Finding::Enrolled(plan) => {
                    counts.planned_entries += plan.include.len();
                    counts.uncapturable_entries += plan
                        .include
                        .iter()
                        .filter(|entry| !entry.mechanism.is_implemented())
                        .count();
                    counts.missing_portable_entries += directory.missing_portable_sources.len();
                    counts.unknown_entry_keys += directory.unknown_entry_keys.len();
                    counts.refused_table_exclusions += directory
                        .table_exclusions
                        .iter()
                        .filter(|check| {
                            matches!(
                                check.outcome,
                                TableExclusionOutcome::Refused(_)
                                    | TableExclusionOutcome::Unreadable(_)
                            )
                        })
                        .count();
                }
                Finding::Misplaced { placement, .. } => match placement {
                    ScanPlacement::SkippedCopy { .. } => counts.skipped_copies += 1,
                    ScanPlacement::Fatal { .. } => counts.fleet_fatal += 1,
                    ScanPlacement::Unresolved { .. } => counts.unresolved += 1,
                },
                Finding::Rejected(_) | Finding::Unreadable(_) => counts.rejected += 1,
            }
        }
        counts
    }

    /// The process status callers can use to stop an unsafe fleet backup.
    /// Zero means at least one descriptor was checked and the scan found none of
    /// the failures listed below. One means it found a rejected or unreadable
    /// descriptor, a not-captured (`Fatal`) or unresolved placement, a missing portable
    /// source, an `exclude_tables` that capture would refuse or that could not be
    /// checked, or no descriptors at all.
    ///
    /// A partial scan cannot tell whether a misplaced descriptor is a harmless
    /// copy or a renamed module, so it returns the same non-zero status as a
    /// proven not-captured placement instead of allowing the caller to proceed
    /// on uncertainty.
    pub fn exit_code(&self) -> i32 {
        let counts = self.counts();
        let clear = counts.rejected == 0
            && counts.fleet_fatal == 0
            && counts.unresolved == 0
            && counts.missing_portable_entries == 0
            && counts.refused_table_exclusions == 0
            && counts.with_descriptor > 0;
        i32::from(!clear)
    }

    /// The whole operator-facing report, ending in a newline.
    ///
    /// Rendering lives here, not in the example, so the words an operator reads
    /// are under test. The sentence "OK: every descriptor parses" was true,
    /// tested by nobody, and wrong about the only failure that mattered.
    pub fn report(&self) -> String {
        let mut out = String::new();
        let counts = self.counts();

        for directory in &self.directories {
            match &directory.finding {
                Finding::Enrolled(plan) => {
                    for entry in &plan.include {
                        let implemented = entry.mechanism.is_implemented();
                        let status = if let Some((_, path)) = directory
                            .missing_portable_sources
                            .iter()
                            .find(|(entry_id, _)| entry_id == &entry.entry_id)
                        {
                            format!(
                                "missing: not captured; last good copy carried forward ({})",
                                path.display()
                            )
                        } else if implemented {
                            "capturable".to_string()
                        } else {
                            "UNCAPTURABLE".to_string()
                        };
                        let capture = match entry.capture {
                            Some(crate::catalog::CaptureOrder::AfterDatabases) => {
                                " capture: after_databases"
                            }
                            None => "",
                        };
                        let filled = if entry.filled_by_people {
                            " filled_by_people"
                        } else {
                            ""
                        };
                        let _ = writeln!(
                            out,
                            "  {:<34} {:<12} {:<22} {}{}{filled}",
                            entry.entry_id,
                            format!("{:?}", entry.mechanism),
                            format!("{:?}", entry.writer_interaction),
                            status,
                            capture
                        );
                        if let Some(check) = directory
                            .table_exclusions
                            .iter()
                            .find(|check| check.entry_id == entry.entry_id)
                        {
                            write_table_exclusion(&mut out, check);
                        }
                    }
                    for path in plan.settings_exclusions.paths() {
                        let _ = writeln!(
                            out,
                            "  {:<34} {:<12} left out of the settings backup, as its module asks",
                            path.display(),
                            "-",
                        );
                    }
                    for path in plan.settings_exclusions.unread() {
                        let _ = writeln!(
                            out,
                            "  {:<34} {:<12} not read for the settings backup, because the list \
                             of its module can't be used",
                            path.display(),
                            "-",
                        );
                    }
                    for (entry_id, path) in foreign_settings_paths(plan) {
                        let _ = writeln!(
                            out,
                            "  WARNING {entry_id}: {} is backed up with the settings; a module can \
                             only leave out what is in cortexkit/{}",
                            path.display(),
                            plan.module_id
                        );
                    }
                    for (entry_id, key) in &directory.unknown_entry_keys {
                        let _ = writeln!(
                            out,
                            "  WARNING {entry_id}: unknown key {key:?} is ignored by capture; \
                             check its spelling"
                        );
                    }
                    directory
                        .coverage_warnings
                        .write(&mut out, &directory.directory);
                    for (entry_id, exclusion) in &plan.excluded {
                        let reason = exclusion
                            .reason
                            .as_deref()
                            .map(|reason| format!(": {reason}"))
                            .unwrap_or_default();
                        let _ = writeln!(
                            out,
                            "  {entry_id:<34} {:<12} excluded ({:?}){reason}",
                            "-", exclusion.class,
                        );
                    }
                }
                Finding::Misplaced { placement, .. } => {
                    let _ = writeln!(
                        out,
                        "  {} {}: {}",
                        placement.label(),
                        directory.directory,
                        placement.reason()
                    );
                }
                Finding::Rejected(error) => {
                    let _ = writeln!(out, "  REJECTED {}: {error:?}", directory.directory);
                }
                Finding::Unreadable(error) => {
                    let _ = writeln!(
                        out,
                        "  UNREADABLE {}: {error}",
                        directory.descriptor_path.display()
                    );
                }
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "modules with a descriptor  : {}",
            counts.with_descriptor
        );
        let _ = writeln!(out, "descriptors rejected       : {}", counts.rejected);
        let _ = writeln!(
            out,
            "misplaced, skipped as copy : {}",
            counts.skipped_copies
        );
        let _ = writeln!(out, "misplaced, not captured    : {}", counts.fleet_fatal);
        let _ = writeln!(out, "misplaced, unresolved      : {}", counts.unresolved);
        let _ = writeln!(
            out,
            "planned entries            : {}",
            counts.planned_entries
        );
        let _ = writeln!(
            out,
            "uncapturable entries       : {}",
            counts.uncapturable_entries
        );
        let _ = writeln!(
            out,
            "missing portable entries  : {}",
            counts.missing_portable_entries
        );
        let _ = writeln!(
            out,
            "exclude_tables refused    : {}",
            counts.refused_table_exclusions
        );
        let _ = writeln!(
            out,
            "unknown entry keys        : {}",
            counts.unknown_entry_keys
        );
        let _ = writeln!(out);

        // A rejected descriptor and an unowned mismatch both stop their module
        // being captured, so neither is advisory; each needs its own cause and
        // repair.
        if counts.rejected > 0 {
            let _ = writeln!(
                out,
                "MODULE NOT CAPTURED: a rejected or unreadable descriptor stops its module\n  \
                 being captured. The rest of the fleet is captured; the module's last good\n  \
                 entries are carried forward unchanged, so new writes to it are not backed up\n  \
                 and backup.status and health report it until the descriptor is fixed."
            );
        }
        if counts.missing_portable_entries > 0 {
            let _ = writeln!(
                out,
                "ENTRY NOT CAPTURED: a declared portable source is missing. The daemon captures\n  \
                 the rest of the fleet, skips each listed entry, carries its last good copy forward\n  \
                 unchanged (none if it was never captured), and reports it on backup.status\n  \
                 (absentPortableSources) and health until the path exists. Create the listed path\n  \
                 or remove/correct its descriptor entry."
            );
        }
        if counts.refused_table_exclusions > 0 {
            let _ = writeln!(
                out,
                "ENTRY NOT CAPTURED: a page-db entry's exclude_tables cannot be emptied (or its\n  \
                 database could not be read to check). Capture skips that entry alone, names the\n  \
                 refusal in the generation's skips on backup.status, and carries its last good\n  \
                 copy forward unchanged (none if it was never captured). Fix the database or the\n  \
                 exclude_tables list as the refusal says."
            );
        }
        if counts.unknown_entry_keys > 0 {
            let _ = writeln!(
                out,
                "UNKNOWN ENTRY KEYS: each WARNING above names a key this build does not know.\n  \
                 Capture ignores it, so a misspelled key silently does nothing: a misspelled\n  \
                 exclude_tables backs every table up. Correct or remove each one."
            );
        }
        if counts.fleet_fatal > 0 {
            let _ = writeln!(
                out,
                "MODULE NOT CAPTURED: each NOT CAPTURED directory above declares a module no\n  \
                 other directory enrolled. That cannot be told apart from a module renamed in\n  \
                 place, so the directory is reported as rejected and its last good entries are\n  \
                 carried forward rather than quietly dropped.\n  \
                 If it is a copy, the module it names must be enrolled in its own directory --\n  \
                 or delete the copy."
            );
        }
        if counts.unresolved > 0 {
            let _ = writeln!(
                out,
                "CANNOT TELL FROM THIS ROOT: the UNRESOLVED directories above name modules this\n  \
                 scan did not cover. Each is either a copy the daemon skips or a rename that\n  \
                 the daemon stops capturing. Re-run against the fleet data home -- this scan\n  \
                 was not it -- and this check will say which."
            );
        }
        if counts.skipped_copies > 0 && counts.fleet_fatal == 0 && counts.unresolved == 0 {
            let _ = writeln!(
                out,
                "SKIPPED COPIES ARE NOT FAILURES: each names a module that IS enrolled from its\n  \
                 own directory and is captured from there, so the daemon passes over the copy,\n  \
                 names it on backup.status, and captures the rest of the fleet."
            );
        }
        if counts.with_descriptor == 0 {
            let _ = writeln!(
                out,
                "NO DESCRIPTORS FOUND: nothing was validated, which is not the same as OK."
            );
        }
        if self.exit_code() == 0 {
            let _ = writeln!(
                out,
                "OK: every descriptor parses, sits in the directory it declares or is a copy of\n  \
                 an enrolled module, and every planned entry is capturable."
            );
        }
        out
    }

    /// The header an operator needs before reading anything else: which root
    /// was walked, and whether this scan could speak for the fleet.
    pub fn header(root: &Path, coverage: ScanCoverage, fleet_data_home: Option<&Path>) -> String {
        let mut out = format!("scanned root   : {}\n", root.display());
        match coverage {
            ScanCoverage::WholeFleet => {
                let _ = writeln!(
                    out,
                    "fleet coverage : this IS the fleet data home, so a mismatch with no enrolled\n  \
                     owner here is a module capture will not capture"
                );
            }
            ScanCoverage::PartOfTheFleet => {
                let conventional = fleet_data_home
                    .map(|home| home.display().to_string())
                    .unwrap_or_else(|| "undeterminable from this environment".to_string());
                let _ = writeln!(
                    out,
                    "fleet coverage : this is NOT the fleet data home ({conventional}); modules\n  \
                     outside this root are invisible here, so a mismatch naming one cannot be\n  \
                     settled from this scan"
                );
            }
        }
        out
    }
}

/// Whether `root` is the fleet data home a capture walks.
///
/// Compared after canonicalization so a symlinked, relative or trailing-slash
/// spelling of the same directory is the same directory. Anything that cannot
/// be canonicalized, and an environment that cannot name the fleet data home at
/// all, count as [`ScanCoverage::PartOfTheFleet`]: an unproven "unresolved" is
/// the safe direction, an unproven "fatal" is not.
pub fn scan_coverage(root: &Path, fleet_data_home: Option<&Path>) -> ScanCoverage {
    let Some(home) = fleet_data_home else {
        return ScanCoverage::PartOfTheFleet;
    };
    let (Ok(root), Ok(home)) = (root.canonicalize(), home.canonicalize()) else {
        return ScanCoverage::PartOfTheFleet;
    };
    if root == home {
        ScanCoverage::WholeFleet
    } else {
        ScanCoverage::PartOfTheFleet
    }
}

/// The fleet data home for this environment: `<data home>/cortexkit`, by the
/// same rules as the daemon that hands every module its data directory. `None`
/// if the environment names no home.
pub fn conventional_fleet_data_home() -> Option<PathBuf> {
    fleet_home_in(&cortexkit_store_types::resolve_data_home())
}

/// Without any home, the resolver answers a path relative to the current
/// directory, which says nothing about where the fleet keeps its data.
fn fleet_home_in(data_home: &str) -> Option<PathBuf> {
    let data_home = Path::new(data_home);
    (data_home != Path::new(".local/share")).then(|| data_home.join("cortexkit"))
}

/// The source root for ConfigHome entries, using the same home-directory ladder
/// as the module's config loader. The staging resolver still joins entry paths.
pub fn conventional_fleet_config_home() -> Option<PathBuf> {
    fleet_config_home_from(
        non_empty_env("XDG_CONFIG_HOME"),
        non_empty_env("APPDATA"),
        non_empty_env("USERPROFILE"),
        non_empty_env("HOME"),
    )
}

fn fleet_config_home_from(
    xdg_config_home: Option<OsString>,
    app_data: Option<OsString>,
    user_profile: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    if let Some(config_home) = xdg_config_home {
        return Some(PathBuf::from(config_home));
    }
    if cfg!(windows) {
        if let Some(app_data) = app_data {
            return Some(PathBuf::from(app_data));
        }
        if let Some(user_profile) = user_profile {
            return Some(PathBuf::from(user_profile).join("AppData").join("Roaming"));
        }
    }
    home.map(|home| PathBuf::from(home).join(".config"))
}

fn non_empty_env(key: &str) -> Option<OsString> {
    let value = std::env::var_os(key)?;
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-placement-test-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A directory holding a descriptor that declares `claimed`.
    fn write_descriptor(root: &Path, directory: &str, claimed: &str) {
        let dir = root.join(directory);
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::write(
            dir.join(DESCRIPTOR_FILENAME),
            format!(
                r#"{{"schema_version":1,"module_id":"{claimed}","entries":[
                    {{"entry_id":"{claimed}/tree","class":"portable","mechanism":"filetree","path":"docs"}}
                ]}}"#
            ),
        )
        .unwrap();
    }

    #[test]
    fn preflight_warns_only_about_unnamed_top_level_data() {
        let root = tempdir();
        let owner = root.join("owner");
        for folder in [
            "agents/nested",
            "docs",
            "logs",
            "local",
            "discarded",
            "staging",
        ] {
            std::fs::create_dir_all(owner.join(folder)).unwrap();
        }
        for file in [
            "agents/nested/also-unnamed",
            "docs/named-by-parent",
            "store.db",
            "store.db-wal",
            "store.db-shm",
            "store.db-journal",
            "other.db-wal",
            "notes.txt",
            "engram-catalog.json.bak.123",
            "store.lease",
            ".DS_Store",
        ] {
            std::fs::write(owner.join(file), b"").unwrap();
        }
        std::fs::write(
            owner.join(DESCRIPTOR_FILENAME),
            r#"{"schema_version":1,"module_id":"owner","entries":[
                {"entry_id":"owner/tree","class":"portable","mechanism":"filetree","path":"docs"},
                {"entry_id":"owner/store","class":"rebuild","mechanism":"whole-db","path":"store.db"},
                {"entry_id":"owner/local","class":"device-local","path":"local"},
                {"entry_id":"owner/skip","class":"excluded","path":"discarded","reason":"kept on this computer"},
                {"entry_id":"owner/config","class":"excluded","root":"config-home","path":"notes.txt","reason":"kept on this computer"}
            ]}"#,
        )
        .unwrap();
        let preflight = preflight_with_config_home(&root, ScanCoverage::WholeFleet, None).unwrap();
        let report = preflight.report();
        assert_eq!(preflight.exit_code(), 0, "{report}");
        assert_eq!(
            report
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("WARNING owner:"))
                .collect::<Vec<_>>(),
            [
                "WARNING owner: 'agents' isn't named by any entry, so nobody backs it up",
                "WARNING owner: 'notes.txt' isn't named by any entry, so nobody backs it up",
                "WARNING owner: 'other.db-wal' isn't named by any entry, so nobody backs it up",
                "WARNING owner: 'staging' isn't named by any entry, so nobody backs it up",
            ],
            "{report}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preflight_warns_with_a_count_when_there_are_many_unnamed_files() {
        let root = tempdir();
        write_descriptor(&root, "owner", "owner");
        for index in 0..25 {
            std::fs::write(
                root.join("owner").join(format!("config.json.{index:04x}")),
                b"",
            )
            .unwrap();
        }
        let preflight = preflight(&root, ScanCoverage::WholeFleet).unwrap();
        let report = preflight.report();
        assert_eq!(preflight.exit_code(), 0, "{report}");
        assert_eq!(
            report.matches("isn't named by any entry").count(),
            20,
            "{report}"
        );
        assert!(report.contains("5 other names"), "{report}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preflight_warns_about_the_rest_of_a_partly_named_folder() {
        let root = tempdir();
        let owner = root.join("owner");
        for folder in ["agents/nested", "named/nested"] {
            std::fs::create_dir_all(owner.join(folder)).unwrap();
        }
        for path in [
            "agents/nested/settings",
            "agents/nested/other",
            "named/nested/all",
        ] {
            std::fs::write(owner.join(path), b"").unwrap();
        }
        let descriptor = owner.join(DESCRIPTOR_FILENAME);
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"owner","entries":[
                {"entry_id":"owner/settings","class":"device-local","path":"agents/nested/settings"},
                {"entry_id":"owner/all","class":"rebuild","path":"named/nested/all"}
            ]}"#,
        )
        .unwrap();
        let preflight_report = || {
            let checked = preflight(&root, ScanCoverage::WholeFleet).unwrap();
            assert_eq!(checked.exit_code(), 0);
            checked.report()
        };
        let report = preflight_report();
        assert!(report.contains(
            "WARNING owner: only parts of 'agents' are named by an entry; the rest isn't backed up"
        ), "{report}");
        assert!(!report.contains("'named'"), "{report}");

        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"owner","entries":[
                {"entry_id":"owner/local","class":"device-local","path":"."}
            ]}"#,
        )
        .unwrap();
        let report = preflight_report();
        assert!(!report.contains("WARNING owner:"), "{report}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preflight_says_what_modules_leave_out_of_the_settings_backup() {
        let root = tempdir();
        for (module, entries) in [
            // Before the module in the order of the walk.
            (
                "engram",
                r#"{"entry_id":"engram/settings","class":"portable","mechanism":"filetree","root":"config-home","path":"cortexkit"}"#,
            ),
            (
                "example",
                r#"{"entry_id":"example/local","class":"excluded","root":"config-home","path":"cortexkit/example/local","reason":"belongs to this computer"},
                   {"entry_id":"example/other","class":"excluded","root":"config-home","path":"cortexkit/notes","reason":"of another module"}"#,
            ),
        ] {
            let dir = root.join(module);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join(DESCRIPTOR_FILENAME),
                format!(r#"{{"schema_version":1,"module_id":"{module}","entries":[{entries}]}}"#),
            )
            .unwrap();
        }
        let config = root.join("config");
        let preflight =
            preflight_with_config_home(&root, ScanCoverage::WholeFleet, Some(&config)).unwrap();
        let report = preflight.report();
        let line = |text: &str| report.lines().find(|line| line.contains(text));
        let left_out = line("left out of the settings backup").expect("the omission is named");
        let own = Path::new("cortexkit/example/local").display().to_string();
        assert!(left_out.contains(&own), "{report}");
        assert!(
            line("WARNING example/other").is_some_and(|line| line.contains("cortexkit/example")),
            "{report}"
        );
        assert_eq!(report.matches("settings backup, as").count(), 1, "{report}");
        assert_eq!(preflight.exit_code(), 0, "a warning is no failure");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_claimed_module_has_the_name_of_one_folder() {
        for id in ["", ".", "..", "a/b", "/", "a\\b", "C:"] {
            assert_eq!(claimed_module(id), None, "{id:?}");
        }
        assert_eq!(claimed_module("example-2.old"), Some("example-2.old"));
    }

    /// Capture doesn't read the settings folder of such a module, so the report has
    /// to say so.
    #[test]
    fn preflight_names_the_settings_of_a_module_whose_list_is_in_a_renamed_folder() {
        let root = tempdir();
        write_descriptor(&root, "example-old", "example");
        write_descriptor(&root, "notes", "notes");
        write_descriptor(&root, "notes-copy", "notes");
        std::fs::create_dir_all(root.join("engram")).unwrap();
        std::fs::write(
            root.join("engram").join(DESCRIPTOR_FILENAME),
            r#"{"schema_version":1,"module_id":"engram","entries":[
                {"entry_id":"engram/settings","class":"portable","mechanism":"filetree","root":"config-home","path":"cortexkit"}
            ]}"#,
        )
        .unwrap();
        let config = root.join("config");
        let preflight =
            preflight_with_config_home(&root, ScanCoverage::WholeFleet, Some(&config)).unwrap();
        let unread = preflight
            .directories
            .iter()
            .find_map(|found| match &found.finding {
                Finding::Enrolled(plan) if plan.module_id == "engram" => {
                    Some(plan.settings_exclusions.unread().to_vec())
                }
                _ => None,
            });
        assert_eq!(
            unread.unwrap(),
            ["example-old", "example"].map(|module| Path::new("cortexkit").join(module)),
            "the copy of an enrolled module changes nothing"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn preflight_follows_module_directory_symlinks_skips_dangling_and_names_unreadable_links() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempdir();
        let outside = tempdir();
        write_descriptor(&outside, "owner", "owner");
        std::os::unix::fs::symlink(outside.join("owner"), root.join("owner")).unwrap();
        assert_eq!(
            preflight(&root, ScanCoverage::WholeFleet)
                .unwrap()
                .directories
                .len(),
            1
        );
        // A dangling link can hold no module data, so the walk passes over it
        // exactly as the daemon's fleet discovery does.
        std::os::unix::fs::symlink(outside.join("absent"), root.join("dangling")).unwrap();
        assert_eq!(
            preflight(&root, ScanCoverage::WholeFleet)
                .unwrap()
                .directories
                .len(),
            1
        );
        // A target that exists behind an unreadable directory might be a
        // module, so it is named as its own unreadable finding.
        let locked = outside.join("locked");
        std::fs::create_dir_all(locked.join("hidden")).unwrap();
        std::os::unix::fs::symlink(locked.join("hidden"), root.join("behind_lock")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let scan = preflight(&root, ScanCoverage::WholeFleet);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        let directories = scan.unwrap().directories;
        let unreadable = directories
            .iter()
            .find(|found| found.directory == "behind_lock")
            .expect("an uninspectable link target is reported by name");
        assert!(matches!(unreadable.finding, Finding::Unreadable(_)));
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn missing_portable_source_is_reported_and_fails_the_preflight() {
        let root = tempdir();
        let module_dir = root.join("owner");
        std::fs::create_dir_all(module_dir.join("present")).unwrap();
        std::fs::write(module_dir.join(DESCRIPTOR_FILENAME), r#"{"schema_version":1,"module_id":"owner","entries":[
            {"entry_id":"owner/present","class":"portable","mechanism":"filetree","path":"present"},
            {"entry_id":"owner/absent","class":"portable","mechanism":"filetree","path":"m/absent"},
            {"entry_id":"owner/local","class":"device-local","mechanism":"filetree","path":"local"},
            {"entry_id":"owner/excluded","class":"excluded","mechanism":"filetree","path":"excluded","reason":"not backup data"}
        ]}"#).unwrap();

        let preflight = preflight_with_config_home(&root, ScanCoverage::WholeFleet, None)
            .expect("source paths are readable");
        let report = preflight.report();
        let absent_path = module_dir.join("m/absent");

        assert_eq!(preflight.counts().missing_portable_entries, 1, "{report}");
        assert_eq!(preflight.exit_code(), 1, "{report}");
        let absent_line = report
            .lines()
            .find(|line| line.contains("owner/absent"))
            .expect("the missing portable entry is listed");
        assert!(
            absent_line.contains(&format!(
                "missing: not captured; last good copy carried forward ({})",
                absent_path.display()
            )),
            "{absent_line}"
        );
        let present_line = report
            .lines()
            .find(|line| line.contains("owner/present"))
            .expect("the present portable entry is listed");
        assert!(present_line.contains("capturable"), "{present_line}");
        assert!(report.contains("owner/local"), "{report}");
        assert!(report.contains("excluded (DeviceLocal)"), "{report}");
        assert!(
            report.contains("excluded (Excluded): not backup data"),
            "{report}"
        );
        assert!(report.contains("missing portable entries  : 1"), "{report}");
        assert!(report.contains("ENTRY NOT CAPTURED"), "{report}");

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn preflight_knows_folders_that_people_fill() {
        let root = tempdir();
        let module_dir = root.join("owner");
        std::fs::create_dir_all(module_dir.join("files")).unwrap();
        let report = |mechanism: &str, path: &str| {
            std::fs::write(
                module_dir.join(DESCRIPTOR_FILENAME),
                format!(
                    r#"{{"schema_version":1,"module_id":"owner","entries":[
                        {{"entry_id":"owner/files","class":"portable","mechanism":"{mechanism}","path":"{path}","filled_by_people":true}}
                    ]}}"#
                ),
            )
            .unwrap();
            let preflight = preflight(&root, ScanCoverage::WholeFleet).unwrap();
            (preflight.exit_code(), preflight.report())
        };
        let (code, text) = report("filetree", "files");
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("capturable filled_by_people"), "{text}");
        assert!(!text.contains("WARNING"), "{text}");
        std::fs::write(module_dir.join("a.db"), b"").unwrap();
        let (code, text) = report("whole-db", "a.db");
        assert_eq!(code, 1, "{text}");
        assert!(
            text.contains("REJECTED owner: InvalidFilledByPeople")
                && text.contains("only valid on portable filetree entries"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn preflight_reports_after_databases_filetree_capture() {
        let root = tempdir();
        let module_dir = root.join("owner");
        std::fs::create_dir_all(module_dir.join("removals")).unwrap();
        std::fs::write(module_dir.join("removals/journal"), b"\n").unwrap();
        std::fs::write(
            module_dir.join(DESCRIPTOR_FILENAME),
            r#"{"schema_version":1,"module_id":"owner","entries":[
                {"entry_id":"owner/removals-journal","class":"portable","mechanism":"filetree","path":"removals/journal","capture":"after_databases"}
            ]}"#,
        )
        .unwrap();

        let preflight = preflight(&root, ScanCoverage::WholeFleet).unwrap();
        let report = preflight.report();
        let entry_line = report
            .lines()
            .find(|line| line.contains("owner/removals-journal"))
            .expect("the descriptor entry is listed");
        assert!(
            entry_line.contains("capture: after_databases"),
            "{entry_line}"
        );
        assert_eq!(preflight.exit_code(), 0, "{report}");

        let _ = std::fs::remove_dir_all(root);
    }

    /// A WAL database left with its write-ahead log in place, so the check
    /// reads rows through the pager as capture does.
    #[cfg(feature = "capture-db")]
    fn wal_database(path: &Path, sql: &str) -> rusqlite::Connection {
        let connection = rusqlite::Connection::open(path).unwrap();
        connection
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
            .unwrap();
        connection.execute_batch(sql).unwrap();
        connection
    }

    /// The pre-flight reads each page-db entry's exclude_tables against the
    /// live file: a plan lists every b-tree capture would empty (indexes
    /// found from the schema) and the trigger warnings; a refusal reports the
    /// entry as not captured and fails the check. The file is not written.
    #[cfg(feature = "capture-db")]
    #[test]
    fn page_db_exclude_tables_are_checked_against_the_live_database() {
        let root = tempdir();
        let module_dir = root.join("owner");
        std::fs::create_dir_all(&module_dir).unwrap();
        let planned = wal_database(
            &module_dir.join("planned.db"),
            "CREATE TABLE state(id INTEGER PRIMARY KEY, v TEXT);
             CREATE TABLE log(id INTEGER PRIMARY KEY, msg TEXT UNIQUE, at INTEGER);
             CREATE INDEX log_at ON log(at);
             CREATE TRIGGER state_log AFTER INSERT ON state BEGIN
               INSERT INTO log(msg, at) VALUES (new.v, 0);
             END;
             INSERT INTO state(v) VALUES ('a'), ('b');",
        );
        let refused = wal_database(
            &module_dir.join("refused.db"),
            "CREATE TABLE parent(id INTEGER PRIMARY KEY);
             CREATE TABLE child(id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id));",
        );
        let before = std::fs::read(module_dir.join("planned.db-wal")).unwrap();
        std::fs::write(
            module_dir.join(DESCRIPTOR_FILENAME),
            r#"{"schema_version":1,"module_id":"owner","entries":[
                {"entry_id":"owner/planned","class":"portable","mechanism":"page-db","path":"planned.db","writer_interaction":"read-transaction-live","exclude_tables":["log"]},
                {"entry_id":"owner/refused","class":"portable","mechanism":"page-db","path":"refused.db","writer_interaction":"read-transaction-live","exclude_tables":["parent"]}
            ]}"#,
        )
        .unwrap();

        let preflight = preflight_with_config_home(&root, ScanCoverage::WholeFleet, None).unwrap();
        let report = preflight.report();
        assert_eq!(preflight.counts().refused_table_exclusions, 1, "{report}");
        assert_eq!(preflight.exit_code(), 1, "{report}");
        assert!(
            report.contains("exclude_tables [log]: 3 b-trees,"),
            "the table, its explicit index and its UNIQUE autoindex: {report}"
        );
        for tree in [
            "log (table log, root page",
            "log_at (table log, root page",
            "sqlite_autoindex_log_1 (table log, root page",
        ] {
            assert!(report.contains(tree), "{tree}: {report}");
        }
        assert!(
            report.contains("WARNING trigger state_log on state writes log:"),
            "{report}"
        );
        assert!(
            report.contains(
                "exclude_tables [parent]: REFUSED, entry not captured; last good copy carried \
                 forward: table \"child\" has a foreign key into excluded table \"parent\""
            ),
            "{report}"
        );
        assert!(report.contains("exclude_tables refused    : 1"), "{report}");
        assert_eq!(
            std::fs::read(module_dir.join("planned.db-wal")).unwrap(),
            before,
            "the check only reads"
        );
        drop((planned, refused));
        let _ = std::fs::remove_dir_all(root);
    }

    /// A key capture does not know is ignored by capture, so the pre-flight
    /// names it, entry by entry. A warning, not a failure: the descriptor
    /// still plans and the check can still pass.
    #[test]
    fn unknown_entry_keys_are_warned_about_by_name() {
        let root = tempdir();
        let module_dir = root.join("owner");
        std::fs::create_dir_all(module_dir.join("tree")).unwrap();
        std::fs::write(
            module_dir.join(DESCRIPTOR_FILENAME),
            r#"{"schema_version":1,"module_id":"owner","entries":[
                {"entry_id":"owner/tree","class":"portable","mechanism":"filetree","path":"tree","excludeTables":["log"]},
                {"entry_id":"owner/clean","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let preflight = preflight_with_config_home(&root, ScanCoverage::WholeFleet, None).unwrap();
        let report = preflight.report();
        assert_eq!(preflight.counts().unknown_entry_keys, 1, "{report}");
        assert_eq!(preflight.exit_code(), 0, "{report}");
        assert!(
            report.contains(
                "WARNING owner/tree: unknown key \"excludeTables\" is ignored by capture; \
                 check its spelling"
            ),
            "{report}"
        );
        assert!(!report.contains("WARNING owner/clean"), "{report}");
        assert!(report.contains("unknown entry keys        : 1"), "{report}");
        assert!(report.contains("UNKNOWN ENTRY KEYS"), "{report}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn preflight_report_names_deliberate_exclusion_and_reason() {
        let root = tempdir();
        let dir = root.join("owner");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(DESCRIPTOR_FILENAME),
            r#"{"schema_version":1,"module_id":"owner","entries":[
                {"entry_id":"owner/scratch","class":"excluded","mechanism":"filetree","path":"scratch","reason":"disposable diagnostics"}
            ]}"#,
        ).unwrap();
        let report = preflight(&root, ScanCoverage::WholeFleet).unwrap().report();
        assert!(report.contains("owner/scratch"));
        assert!(report.contains("excluded (Excluded): disposable diagnostics"));
    }

    fn enrolled(ids: &[&str]) -> EnrolledModules {
        ids.iter().map(|id| (*id).to_string()).collect()
    }

    fn misplaced(directory: &str, claimed: &str) -> MisplacedDescriptor {
        MisplacedDescriptor {
            directory: directory.to_string(),
            claimed_module_id: claimed.to_string(),
        }
    }

    fn placement_of<'a>(preflight: &'a Preflight, directory: &str) -> &'a ScanPlacement {
        preflight
            .directories
            .iter()
            .find_map(|found| match &found.finding {
                Finding::Misplaced { placement, .. } if found.directory == directory => {
                    Some(placement)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{directory} must be a misplaced descriptor: {preflight:?}"))
    }

    /// Both arms of the rule the daemon acts on. An implementation that always
    /// skipped would pass the first and re-create the silent-drop defect; one
    /// that always returned `Fatal` would pass the second and report every
    /// copy as an uncaptured module, even one whose module is captured from
    /// its own directory.
    #[test]
    fn the_fleet_rule_skips_a_copy_and_refuses_a_possible_rename() {
        let copy = misplaced("claustrum-premigration-20260919-185240", "claustrum");

        let skipped = settle_over_fleet(&copy, &enrolled(&["claustrum"]));
        assert!(
            matches!(&skipped, FleetPlacement::SkippedCopy { reason }
                if reason.contains("separately enrolled")),
            "an enrolled owner makes the copy redundant: {skipped:?}"
        );

        let refused = settle_over_fleet(&copy, &enrolled(&["someone-else"]));
        assert!(
            matches!(&refused, FleetPlacement::Fatal { reason }
                if reason.contains("renamed module")),
            "with no enrolled owner the copy may be a rename: {refused:?}"
        );
    }

    /// The scan's extra answer, and its limits: coverage changes ONLY the
    /// no-owner arm. Finding the owner is positive evidence and reads the same
    /// from any root.
    #[test]
    fn coverage_downgrades_only_the_verdict_that_rests_on_absence() {
        let copy = misplaced("claustrum-copy-x", "claustrum");
        let owner_present = enrolled(&["claustrum"]);
        let owner_absent = enrolled(&[]);

        for coverage in [ScanCoverage::WholeFleet, ScanCoverage::PartOfTheFleet] {
            assert!(
                matches!(
                    settle_over_scan(&copy, &owner_present, coverage),
                    ScanPlacement::SkippedCopy { .. }
                ),
                "a found owner does not depend on how much was scanned ({coverage:?})"
            );
        }

        assert!(matches!(
            settle_over_scan(&copy, &owner_absent, ScanCoverage::WholeFleet),
            ScanPlacement::Fatal { .. }
        ));
        let unresolved = settle_over_scan(&copy, &owner_absent, ScanCoverage::PartOfTheFleet);
        assert!(
            matches!(&unresolved, ScanPlacement::Unresolved { reason }
                if reason.contains("may be enrolled") && reason.contains("Re-run against the fleet data home")),
            "an unscanned owner is unknown, not absent: {unresolved:?}"
        );
    }

    /// A copy beside its enrolled owner is named as skippable and does not
    /// fail the check. This is the shape that once stopped every module's
    /// capture, when a pre-migration copy of a module's directory sat beside
    /// the real one.
    ///
    /// Both orderings of copy and owner are present because the walk is sorted:
    /// a rule applied while walking would answer differently depending on which
    /// side of the owner the copy landed.
    #[test]
    fn a_copy_of_an_enrolled_module_is_reported_skippable_and_exits_zero() {
        let root = tempdir();
        write_descriptor(&root, "claustrum", "claustrum");
        write_descriptor(&root, "archived-claustrum-20260901", "claustrum");
        write_descriptor(&root, "claustrum-copy-x", "claustrum");

        let preflight = preflight(&root, ScanCoverage::WholeFleet).expect("root is readable");
        for copy in ["archived-claustrum-20260901", "claustrum-copy-x"] {
            let placement = placement_of(&preflight, copy);
            assert!(
                matches!(placement, ScanPlacement::SkippedCopy { .. }),
                "{copy} is a copy of an enrolled module: {placement:?}"
            );
        }
        assert_eq!(preflight.counts().skipped_copies, 2);
        assert_eq!(preflight.counts().fleet_fatal, 0);
        assert_eq!(
            preflight.exit_code(),
            0,
            "a skipped copy does not stop a capture: {}",
            preflight.report()
        );

        let report = preflight.report();
        assert!(report.contains("SKIPPED COPY claustrum-copy-x"), "{report}");
        assert!(
            report.contains("SKIPPED COPIES ARE NOT FAILURES"),
            "the report must say a copy is survivable: {report}"
        );
        assert!(
            !report.contains("MODULE NOT CAPTURED"),
            "a copy is not a fleet failure: {report}"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    /// The control. With no enrolled owner in a scan that covered the fleet,
    /// the same descriptor may be a module RENAMED in place, which the daemon
    /// stops capturing (carrying its last good entries forward). A fix that
    /// makes every mismatch benign passes the test above and fails here.
    #[test]
    fn a_misplaced_descriptor_with_no_owner_is_fatal_over_the_whole_fleet() {
        let root = tempdir();
        write_descriptor(&root, "claustrum-copy-x", "claustrum");

        let preflight = preflight(&root, ScanCoverage::WholeFleet).expect("root is readable");
        let placement = placement_of(&preflight, "claustrum-copy-x");
        assert!(
            matches!(placement, ScanPlacement::Fatal { reason }
                if reason.contains("renamed module")),
            "a mismatch nothing owns must be named fatal: {placement:?}"
        );
        assert_ne!(
            preflight.exit_code(),
            0,
            "CI gates on this: {}",
            preflight.report()
        );

        let report = preflight.report();
        assert!(report.contains("NOT CAPTURED claustrum-copy-x"), "{report}");
        assert!(report.contains("MODULE NOT CAPTURED"), "{report}");
        assert!(
            !report.contains("CANNOT TELL FROM THIS ROOT"),
            "a proven refusal must not read as an unknown: {report}"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    /// The third outcome, over the SAME fixture as the control: all that
    /// changed is that this root is not the fleet, so the tool says it cannot
    /// tell rather than calling a possibly-enrolled module a rename.
    #[test]
    fn the_same_fixture_is_unresolved_when_the_scan_is_not_the_fleet() {
        let root = tempdir();
        write_descriptor(&root, "claustrum-copy-x", "claustrum");

        let preflight = preflight(&root, ScanCoverage::PartOfTheFleet).expect("root is readable");
        let placement = placement_of(&preflight, "claustrum-copy-x");
        assert!(
            matches!(placement, ScanPlacement::Unresolved { .. }),
            "an owner outside the scan is unknown, not absent: {placement:?}"
        );
        assert_ne!(
            preflight.exit_code(),
            0,
            "unknown is not OK: {}",
            preflight.report()
        );

        let report = preflight.report();
        assert!(report.contains("UNRESOLVED claustrum-copy-x"), "{report}");
        assert!(report.contains("CANNOT TELL FROM THIS ROOT"), "{report}");
        assert!(
            !report.contains("MODULE NOT CAPTURED"),
            "unknown must not be reported as the proven refusal: {report}"
        );
        assert!(
            !report.contains("SKIPPED COPY"),
            "unknown must not be reported as the benign copy: {report}"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn an_entry_owner_mismatch_is_reported_by_name_and_rejects_only_its_descriptor() {
        let root = tempdir();
        write_descriptor(&root, "goodmod", "goodmod");
        let broken = root.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(
            broken.join(DESCRIPTOR_FILENAME),
            r#"{"schema_version":1,"module_id":"broken","entries":[
                {"entry_id":"goodmod/data","class":"portable","mechanism":"filetree","path":"data"}
            ]}"#,
        )
        .unwrap();
        let preflight = preflight(&root, ScanCoverage::WholeFleet).unwrap();
        assert_eq!(preflight.counts().rejected, 1);
        assert_ne!(preflight.exit_code(), 0);
        let report = preflight.report();
        assert!(report.contains("REJECTED broken"), "{report}");
        assert!(report.contains("InvalidEntryOwner"), "{report}");
        assert!(report.contains("goodmod/data"), "{report}");
        let _ = std::fs::remove_dir_all(root);
    }

    /// The pre-flight's original job, unchanged: a descriptor the parser
    /// refuses is still fatal, and a directory with no descriptor is not a
    /// finding at all.
    #[test]
    fn a_rejected_descriptor_still_fails_and_a_bare_directory_is_not_a_finding() {
        let root = tempdir();
        write_descriptor(&root, "goodmod", "goodmod");
        std::fs::create_dir_all(root.join("bare")).unwrap();
        let broken = root.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join(DESCRIPTOR_FILENAME), "{").unwrap();

        let preflight = preflight(&root, ScanCoverage::WholeFleet).expect("root is readable");
        assert_eq!(
            preflight.counts().with_descriptor,
            2,
            "the bare directory holds no descriptor: {preflight:?}"
        );
        assert_eq!(preflight.counts().rejected, 1);
        assert_ne!(preflight.exit_code(), 0);
        assert!(preflight.report().contains("REJECTED broken"));
        assert!(preflight.report().contains("MODULE NOT CAPTURED"));

        let _ = std::fs::remove_dir_all(root);
    }

    /// Nothing scanned is not OK, and says so.
    #[test]
    fn an_empty_root_is_not_an_endorsement() {
        let root = tempdir();
        let preflight = preflight(&root, ScanCoverage::WholeFleet).expect("root is readable");
        assert_ne!(preflight.exit_code(), 0);
        assert!(preflight.report().contains("NO DESCRIPTORS FOUND"));
        let _ = std::fs::remove_dir_all(root);
    }

    /// Coverage is the switch between "fatal" and "cannot tell", so both arms
    /// are pinned: the fleet home itself, some other root, and an environment
    /// that cannot name a fleet home at all.
    #[test]
    fn coverage_recognizes_the_fleet_data_home_and_nothing_else() {
        let root = tempdir();
        let fleet_home = root.join("cortexkit");
        let elsewhere = root.join("staging");
        std::fs::create_dir_all(&fleet_home).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();

        assert_eq!(
            scan_coverage(&fleet_home, Some(&fleet_home)),
            ScanCoverage::WholeFleet
        );
        // The same directory reached through a different spelling is the same
        // directory; canonicalization is what makes that true.
        let indirect = root.join("staging").join("..").join("cortexkit");
        assert_eq!(
            scan_coverage(&indirect, Some(&fleet_home)),
            ScanCoverage::WholeFleet
        );
        assert_eq!(
            scan_coverage(&elsewhere, Some(&fleet_home)),
            ScanCoverage::PartOfTheFleet
        );
        assert_eq!(
            scan_coverage(&fleet_home, None),
            ScanCoverage::PartOfTheFleet
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn an_environment_without_a_home_names_no_fleet() {
        assert_eq!(
            fleet_home_in("/rig/data"),
            Some(Path::new("/rig/data").join("cortexkit"))
        );
        let relative = Path::new(".local").join("share");
        assert_eq!(fleet_home_in(relative.to_str().unwrap()), None);
    }
}
