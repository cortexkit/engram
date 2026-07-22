//! Fleet catalog discovery (SUBC ruling, option (a)): each module
//! ships `engram-catalog.json` at its own data-dir root, and engram
//! walks the daemon data home's module directories. The layout
//! `<data_home>/cortexkit/<module_id>/` is CONTRACT (the same storage
//! convention subc delivers via HELLO_ACK descriptors), not an
//! implementation accident. The eventual replacement — descriptors
//! declared through the HELLO surface — is SUBC-owned and will arrive
//! as a subc-protocol change.
//!
//! Two pins from the ruling, both fail-loud:
//! - a module data dir WITHOUT a descriptor is NOT ENROLLED (reported
//!   as such, never guessed at);
//! - a descriptor whose module_id mismatches its directory name is an
//!   ERROR (never captured under either name).

use std::path::{Path, PathBuf};

/// One module's discovery outcome.
#[derive(Debug)]
pub enum ModuleCatalog {
    /// Parsed + validated capture plan, ready for the §7 pipeline.
    Enrolled {
        module_id: String,
        data_dir: PathBuf,
        plan: engram_core::catalog::CapturePlan,
    },
    /// Data dir exists, no descriptor — honest status line, no capture.
    NotEnrolled { module_id: String },
    /// Descriptor present but rejected — loud, blocks nothing else.
    Invalid { module_id: String, error: String },
}

/// Walk `<data_home>/cortexkit/*/engram-catalog.json`.
pub fn discover(cortexkit_data_home: &Path) -> Vec<ModuleCatalog> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(cortexkit_data_home) else {
        return out;
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let module_id = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let descriptor_path = dir.join("engram-catalog.json");
        if !descriptor_path.exists() {
            out.push(ModuleCatalog::NotEnrolled { module_id });
            continue;
        }
        let outcome = match std::fs::read_to_string(&descriptor_path) {
            Err(e) => ModuleCatalog::Invalid {
                module_id,
                error: format!("unreadable descriptor: {e}"),
            },
            Ok(json) => match engram_core::catalog::plan(&json) {
                Err(e) => ModuleCatalog::Invalid {
                    module_id,
                    error: format!("descriptor rejected: {e:?}"),
                },
                Ok(plan) => {
                    // Ruling pin: module_id must match the dir name.
                    if plan.module_id != module_id {
                        ModuleCatalog::Invalid {
                            module_id: module_id.clone(),
                            error: format!(
                                "descriptor module_id '{}' does not match directory '{}'",
                                plan.module_id, module_id
                            ),
                        }
                    } else {
                        ModuleCatalog::Enrolled {
                            module_id,
                            data_dir: dir,
                            plan,
                        }
                    }
                }
            },
        };
        out.push(outcome);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-fleet-test-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn discovery_classifies_enrolled_missing_and_mismatched() {
        let home = tempdir();
        // Enrolled module.
        let good = home.join("goodmod");
        std::fs::create_dir_all(&good).unwrap();
        std::fs::write(
            good.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"goodmod","entries":[
                {"entry_id":"goodmod/tree","class":"portable","mechanism":"filetree","path":"docs"}
            ]}"#,
        )
        .unwrap();
        // Not enrolled (no descriptor).
        std::fs::create_dir_all(home.join("bare")).unwrap();
        // module_id mismatch — fail loud.
        let evil = home.join("evilmod");
        std::fs::create_dir_all(&evil).unwrap();
        std::fs::write(
            evil.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"goodmod","entries":[]}"#,
        )
        .unwrap();
        // Unparseable descriptor — invalid, never a guess.
        let broken = home.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join("engram-catalog.json"), "{").unwrap();

        let found = discover(&home);
        assert_eq!(found.len(), 4);
        assert!(
            matches!(&found[0], ModuleCatalog::NotEnrolled { module_id } if module_id == "bare")
        );
        assert!(
            matches!(&found[1], ModuleCatalog::Invalid { module_id, .. } if module_id == "broken")
        );
        assert!(
            matches!(&found[2], ModuleCatalog::Invalid { module_id, error } if module_id == "evilmod" && error.contains("does not match")),
            "mismatch must fail loud: {:?}",
            found[2]
        );
        assert!(
            matches!(&found[3], ModuleCatalog::Enrolled { module_id, plan, .. } if module_id == "goodmod" && plan.include.len() == 1)
        );
    }

    #[test]
    fn missing_home_is_empty_not_error() {
        assert!(discover(Path::new("/nonexistent/engram-test")).is_empty());
    }
}
