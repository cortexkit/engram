//! Read-only preflight for the daemon's fleet backup capture. A capture generation
//! is one backup published from the modules' declared data. Before that work
//! starts, this command runs the same descriptor parser and placement check used
//! by the daemon.
//!
//! A descriptor can parse correctly and still prevent a fleet backup. If its
//! module ID differs from the directory name, a whole-fleet scan can tell a
//! copied directory from a possible rename: a copy has an enrolled owner in its
//! proper directory, while a renamed module has none. A scan of only part of the
//! fleet cannot tell whether that owner is outside the scanned root, so it marks
//! the mismatch unresolved. Both a proven fatal mismatch and an unresolved one
//! stop this check with a non-zero status.
//!
//! The preflight also resolves every portable path with capture's typed-root
//! resolver. A portable entry promises that its source exists. If it does not,
//! fleet capture skips that entry and carries its last good copy forward (and
//! an explicit single-descriptor run refuses), so this report names the absent
//! path before the next fleet backup begins.
//!
//! The preflight also checks every page-db entry that declares
//! `exclude_tables`: it opens that database read only (`mode=ro`, the way
//! capture opens it), resolves the b-trees capture would empty from the
//! database's current schema, walks them, and lists them with any trigger
//! warnings. If capture would refuse the exclusion, the entry is reported as
//! not captured with the refusal, because capture skips that entry alone and
//! carries its last good copy forward.
//!
//! Every entry key this build does not know is printed as a WARNING with its
//! entry id. Capture ignores such keys, so a misspelling silently does nothing
//! (a misspelled `exclude_tables` backs every table up); the warning is the
//! only place it shows. Warnings do not change the exit status.
//! The check also warns about top-level data that no entry names, and folders
//! that the entries only cover in part. If data belongs only on this computer,
//! name it in an `excluded` entry with a reason to clear the warning.
//!
//! Scan and report logic lives in `engram_core::catalog_placement`, not in this
//! example, so daemon tests can compare the check with `fleet::discover` over the
//! same fixture. This example only chooses the root, prints the report, and
//! returns its status.
//!
//! The command makes no network calls and opens only the page-db databases
//! whose entries declare `exclude_tables`, read only. Usage:
//!   cargo run -p engram-core --example catalog_check -- [fleet-data-home]
//!
//! Exit 0 means the scan found nothing that would leave a module or entry
//! uncaptured. Exit 1 is returned for a
//! rejected descriptor, an absent portable source, an `exclude_tables` capture
//! would refuse or could not check, a fatal or unresolved module
//! mismatch, or a root with no descriptors.

use std::path::PathBuf;

use engram_core::catalog_placement::{self, Preflight};

#[path = "support/cli.rs"]
mod cli;

fn main() {
    const USAGE: &str = "usage: catalog_check [--help] [fleet-data-home]\n\
        Read-only preflight for the daemon's fleet backup capture. Warns about data that no entry \
        names. To keep it on this computer and clear the warning, name it in an excluded entry \
        with a reason.";
    let args: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&args, USAGE);
    for arg in &args {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    let fleet_data_home = catalog_placement::conventional_fleet_data_home();
    let root = match args.first().map(PathBuf::from) {
        Some(root) => root,
        None => match fleet_data_home.clone() {
            Some(home) => home,
            None => {
                // With no argument and no environment to derive one from, there
                // is no root to check. Guessing one and reporting on it is how
                // a pre-flight ends up validating a directory nobody captures.
                println!(
                    "NO ROOT TO CHECK: no environment variable names your home folder, so the fleet\n  \
                     data home cannot be derived. Pass it: catalog_check <fleet-data-home>"
                );
                std::process::exit(1);
            }
        },
    };

    // The coverage question decides whether a mismatch with no owner in this
    // root is a proven refusal or something this root cannot settle, so it is
    // answered before anything is read, and printed where it is read first.
    let coverage = catalog_placement::scan_coverage(&root, fleet_data_home.as_deref());
    print!(
        "{}",
        Preflight::header(&root, coverage, fleet_data_home.as_deref())
    );
    println!();

    match catalog_placement::preflight(&root, coverage) {
        Ok(preflight) => {
            print!("{}", preflight.report());
            std::process::exit(preflight.exit_code());
        }
        Err(error) => {
            println!("READING {} FAILED: {error}", root.display());
            std::process::exit(1);
        }
    }
}
