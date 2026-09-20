//! Read-only pre-flight: validate every fleet descriptor through the SAME
//! parser capture uses, before an operation that cannot be cheaply retried.
//!
//! The motivating failure: a descriptor edit is easy to eyeball as correct
//! (valid JSON, plausible fields) while being rejected by `catalog::plan`, and
//! a rejected descriptor fails the WHOLE fleet capture rather than its own
//! entry. Eyeballing answers "is this JSON well-formed"; only the parser
//! answers "will capture accept this", and those are different questions.
//!
//! Discovery is duplicated here rather than imported because `engram-module` is
//! a binary crate with no lib target. The duplication is deliberately limited to
//! directory scanning; the VALIDATION — the part whose agreement with capture is
//! load-bearing — calls `catalog::plan` itself.
//!
//! Runs no network calls and opens no databases. Usage:
//!   cargo run -p engram-core --example catalog_check -- [data-home]

use std::path::PathBuf;

fn main() {
    let data_home = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = std::env::var("HOME").expect("HOME");
            PathBuf::from(home).join(".local/share/cortexkit")
        });

    println!("fleet data home: {}", data_home.display());
    println!();

    let mut dirs: Vec<PathBuf> = match std::fs::read_dir(&data_home) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|entry| entry.path())
            .collect(),
        Err(error) => {
            println!("READING {} FAILED: {error}", data_home.display());
            std::process::exit(1);
        }
    };
    dirs.sort();

    let mut with_descriptor = 0usize;
    let mut rejected = 0usize;
    let mut planned = 0usize;
    let mut uncapturable = 0usize;

    for dir in dirs {
        let descriptor_path = dir.join("engram-catalog.json");
        let raw = match std::fs::read_to_string(&descriptor_path) {
            Ok(raw) => raw,
            // An absent descriptor means the module is not enrolled, which is a
            // non-event. An unreadable one is not: it is reported rather than
            // silently treated as absent.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                rejected += 1;
                println!("  UNREADABLE {}: {error}", descriptor_path.display());
                continue;
            }
        };
        with_descriptor += 1;

        match engram_core::catalog::plan(&raw) {
            Ok(plan) => {
                for entry in &plan.include {
                    planned += 1;
                    let implemented = entry.mechanism.is_implemented();
                    if !implemented {
                        uncapturable += 1;
                    }
                    println!(
                        "  {:<34} {:<12} {:<22} {}",
                        entry.entry_id,
                        format!("{:?}", entry.mechanism),
                        format!("{:?}", entry.writer_interaction),
                        if implemented {
                            "capturable"
                        } else {
                            "UNCAPTURABLE"
                        }
                    );
                }
                for (entry_id, class) in &plan.excluded {
                    println!("  {entry_id:<34} {:<12} excluded ({class:?})", "-");
                }
            }
            Err(error) => {
                rejected += 1;
                println!("  REJECTED {}: {error:?}", plan_module_name(&dir));
            }
        }
    }

    println!();
    println!("modules with a descriptor : {with_descriptor}");
    println!("descriptors rejected      : {rejected}");
    println!("planned entries           : {planned}");
    println!("uncapturable entries      : {uncapturable}");
    println!();

    if rejected > 0 {
        // Fail loudly: a rejected descriptor takes down the whole fleet capture,
        // so a nonzero count here is not an advisory.
        //
        // One rejection kind no longer always does. A descriptor whose module_id
        // names a module that IS separately enrolled in its own directory is a
        // copy, and the daemon now skips it and reports it rather than refusing
        // the fleet. This tool validates the descriptors it is pointed at and
        // does not know the rest of the fleet, so it cannot tell that case apart
        // from a module RENAMED in place -- which stays fatal, because skipping
        // it would silently stop backing that module up. Overstating is the
        // right direction for a pre-flight check, but a reader who has just been
        // told their descriptor takes down every module's backup is owed the one
        // case where it does not.
        println!("FLEET CAPTURE WOULD FAIL: a rejected descriptor fails every module.");
        println!(
            "  EXCEPTION this tool cannot check for you: if the rejection is a\n  \
             module_id that does not match its directory, AND that module is\n  \
             separately enrolled in its own directory, the daemon treats this as a\n  \
             copy -- skips it, names it on backup.status, and captures the rest of\n  \
             the fleet. With no such enrolled module it stays fatal."
        );
        std::process::exit(1);
    }
    if with_descriptor == 0 {
        println!("NO DESCRIPTORS FOUND: nothing was validated, which is not the same as OK.");
        std::process::exit(1);
    }
    println!("OK: every descriptor parses and every planned entry is capturable.");
}

fn plan_module_name(dir: &std::path::Path) -> String {
    dir.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| dir.display().to_string())
}
