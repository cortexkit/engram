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
    /// Descriptor present or expected but unreadable/rejected — fleet capture must refuse.
    Invalid { module_id: String, error: String },
}

/// The complete result of one fleet walk, or the reason no complete result exists.
#[derive(Debug)]
pub struct FleetDiscovery {
    pub modules: Vec<ModuleCatalog>,
    pub error: Option<String>,
}

/// Walk `<data_home>/cortexkit/*/engram-catalog.json`.
pub fn discover(cortexkit_data_home: &Path) -> FleetDiscovery {
    let entries = match std::fs::read_dir(cortexkit_data_home) {
        Ok(entries) => entries,
        Err(error) => {
            return FleetDiscovery {
                modules: Vec::new(),
                error: Some(format!(
                    "reading fleet data home {}: {error}",
                    cortexkit_data_home.display()
                )),
            };
        }
    };
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                return FleetDiscovery {
                    modules: Vec::new(),
                    error: Some(format!("reading fleet data home entry: {error}")),
                };
            }
        };
        match entry.file_type() {
            Ok(file_type) if file_type.is_dir() => dirs.push(entry.path()),
            Ok(_) => {}
            Err(error) => {
                return FleetDiscovery {
                    modules: Vec::new(),
                    error: Some(format!(
                        "reading fleet entry type for {}: {error}",
                        entry.path().display()
                    )),
                };
            }
        }
    }
    dirs.sort();
    let mut modules = Vec::new();
    for dir in dirs {
        let module_id = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let descriptor_path = dir.join("engram-catalog.json");
        match std::fs::metadata(&descriptor_path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                modules.push(ModuleCatalog::NotEnrolled { module_id });
                continue;
            }
            Err(error) => {
                modules.push(ModuleCatalog::Invalid {
                    module_id,
                    error: format!(
                        "reading descriptor metadata {}: {error}",
                        descriptor_path.display()
                    ),
                });
                continue;
            }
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
        modules.push(outcome);
    }
    FleetDiscovery {
        modules,
        error: None,
    }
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

        let discovery = discover(&home);
        assert_eq!(discovery.error, None);
        let found = discovery.modules;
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
    fn missing_home_has_no_modules_and_marks_walk_incomplete() {
        let discovery = discover(Path::new("/nonexistent/engram-test"));
        assert!(discovery.modules.is_empty());
        assert!(discovery.error.is_some());
    }
}
