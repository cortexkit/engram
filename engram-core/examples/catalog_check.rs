//! Read-only pre-flight: validate every fleet descriptor through the SAME
//! parser AND the SAME placement rule capture uses, before an operation that
//! cannot be cheaply retried.
//!
//! The motivating failure: a descriptor edit is easy to eyeball as correct
//! (valid JSON, plausible fields) while being rejected by `catalog::plan`, and
//! a rejected descriptor fails the WHOLE fleet capture rather than its own
//! entry. Eyeballing answers "is this JSON well-formed"; only the parser
//! answers "will capture accept this", and those are different questions.
//!
//! The second motivating failure, which this tool was blind to for months: a
//! descriptor can parse perfectly and still refuse every module's capture,
//! because its `module_id` does not match the directory it sits in. Parsing a
//! descriptor in isolation cannot see that, so this tool reported "OK: every
//! descriptor parses" on a disk whose fleet capture had been refusing for
//! hours. It now walks the root it is pointed at and applies
//! `engram_core::catalog_placement` — the very rule the daemon applies — to
//! every mismatch it finds.
//!
//! Scanning and reporting live in `engram_core::catalog_placement` rather than
//! in this file. An example cannot be imported, and the daemon's fleet tests
//! have to run this scan beside `fleet::discover` over one fixture to prove the
//! operator tool and the daemon still agree. What is left here is the operator
//! interface: which root to read, and what this process exits with.
//!
//! Runs no network calls and opens no databases. Usage:
//!   cargo run -p engram-core --example catalog_check -- [fleet-data-home]
//!
//! Exits 0 only when nothing found can stop a capture. Non-zero for a rejected
//! descriptor, for a mismatch proven fatal, for a mismatch this root cannot
//! settle, and for a root holding no descriptors at all.

use std::path::PathBuf;

use engram_core::catalog_placement::{self, Preflight};

fn main() {
    let fleet_data_home = catalog_placement::conventional_fleet_data_home();
    let root = match std::env::args().nth(1).map(PathBuf::from) {
        Some(root) => root,
        None => match fleet_data_home.clone() {
            Some(home) => home,
            None => {
                // With no argument and no environment to derive one from, there
                // is no root to check. Guessing one and reporting on it is how
                // a pre-flight ends up validating a directory nobody captures.
                println!(
                    "NO ROOT TO CHECK: neither XDG_DATA_HOME nor HOME is set, so the fleet data\n  \
                     home cannot be derived. Pass it: catalog_check <fleet-data-home>"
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
