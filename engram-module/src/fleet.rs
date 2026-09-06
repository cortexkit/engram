//! Fleet catalog discovery (SUBC ruling, option (a)): each module
//! ships `engram-catalog.json` at its own data-dir root, and engram
//! walks the daemon data home's module directories. The layout
//! `<data_home>/cortexkit/<module_id>/` is CONTRACT (the same storage
//! convention subc delivers via HELLO_ACK descriptors), not an
//! implementation accident. The eventual replacement — descriptors
//! declared through the HELLO surface — is SUBC-owned and will arrive
//! as a subc-protocol change.
//!
//! This layout is a COPIED fact, not a called one: engram derives the
//! fleet root by taking the parent of its own HELLO_ACK data dir, and
//! nothing links that derivation to subc's writer. A divergence would be
//! silent by construction -- discovery would walk a directory that is
//! internally consistent and simply not where the fleet lives. So the
//! date below is the only mechanism: re-derive against a running daemon
//! (keystore dir sits exactly one level under the fleet root, and
//! discovery finds every enrolled module) whenever subc's storage
//! convention is touched. Last re-derived 2026-09-06 (16 modules found).
//!
//! The copy is also CROSS-CHECKED at runtime against the callable that
//! exists (`cortexkit_store_types::module_data_dir`), which is the
//! writer's answer -- where this module's env says its data dir WOULD
//! be. HELLO_ACK stays authoritative because it is where the daemon
//! actually put us; the callable is a witness, not a source. When they
//! disagree the daemon logs it, so the silent-by-construction divergence
//! above becomes loud without a human remembering to re-derive.
//!
//! Two pins from the ruling, both fail-loud:
//! - a module data dir WITHOUT a descriptor is NOT ENROLLED (reported
//!   as such, never guessed at);
//! - a descriptor whose module_id mismatches its directory name is an
//!   ERROR (never captured under either name).

use std::path::{Path, PathBuf};

/// Compare the daemon-delivered module data dir against the conventional
/// one. `Some(diagnostic)` means the copied layout fact and the fleet's
/// resolver no longer agree; the caller keeps using `delivered`.
pub fn layout_divergence(delivered: &Path, module_id: &str) -> Option<String> {
    let conventional = PathBuf::from(cortexkit_store_types::module_data_dir(module_id));
    if delivered == conventional {
        return None;
    }
    Some(format!(
        "module data dir from HELLO_ACK ({}) differs from the fleet resolver's ({}); \
         discovery trusts HELLO_ACK, but the copied layout fact in fleet.rs may be stale",
        delivered.display(),
        conventional.display()
    ))
}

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
    ///
    /// `stores` counts top-level SQLite databases in the directory. It is the
    /// difference between a module whose data is unprotected and a scratch
    /// directory that was never meant to be captured, and without it the two are
    /// one undifferentiated list: this walk reports ~35 entries on a working
    /// machine, of which most are `bin`, `logs`, `run`, `staging`, `models` and
    /// worktrees. A genuinely unprotected module sat in that list for weeks
    /// reading exactly like `logs/`, which is how a 1.2 GB write-ahead log and
    /// later a credential vault both went unbacked while every surface reported
    /// healthy backups.
    NotEnrolled { module_id: String, stores: usize },
    /// Descriptor present or expected but unreadable/rejected — fleet capture must refuse.
    Invalid { module_id: String, error: String },
}

/// The complete result of one fleet walk, or the reason no complete result exists.
#[derive(Debug)]
pub struct FleetDiscovery {
    pub modules: Vec<ModuleCatalog>,
    pub error: Option<String>,
}

/// Counts top-level SQLite databases in a directory that declares no descriptor.
///
/// Top-level only, and deliberately: a module keeps its store beside its
/// descriptor, while scratch directories accumulate databases at depth (staging
/// trees, worktrees holding checkouts of this very repo). Recursing would put
/// every worktree back in the list and undo the separation this exists to make.
///
/// A read failure counts as zero rather than refusing. This feeds a status
/// figure, not a capture decision, and a directory that cannot be listed is
/// already reported through its own row; failing the fleet walk over an
/// unreadable scratch directory would be a worse trade than under-reporting one.
fn count_top_level_stores(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            entry.path().extension().is_some_and(|ext| ext == "db")
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
        .count()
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
                let stores = count_top_level_stores(&dir);
                modules.push(ModuleCatalog::NotEnrolled { module_id, stores });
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

    /// The cross-check must agree with the resolver on the conventional
    /// path and disagree on any other -- both arms, or a checker that
    /// always returns None passes the first and is worthless.
    #[test]
    fn layout_divergence_is_silent_on_the_conventional_dir_and_loud_off_it() {
        let conventional = PathBuf::from(cortexkit_store_types::module_data_dir("engram"));
        assert_eq!(layout_divergence(&conventional, "engram"), None);

        let elsewhere = conventional.parent().unwrap().join("not-engram");
        let diag = layout_divergence(&elsewhere, "engram").expect("divergence reported");
        assert!(
            diag.contains("not-engram"),
            "names the delivered dir: {diag}"
        );
        assert!(
            diag.contains("trusts HELLO_ACK"),
            "states which side wins: {diag}"
        );
    }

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

    /// The discriminator that separates an unprotected module from a scratch
    /// directory. Both are `NotEnrolled`; only one is a finding.
    ///
    /// Three arms over one fleet root so the only variable is what each
    /// directory contains. The scratch arm is the control: without it, counting
    /// every descriptor-less directory would satisfy the store-holding arm while
    /// reproducing the undifferentiated list this exists to replace.
    #[test]
    fn not_enrolled_counts_only_top_level_stores() {
        let home = tempdir();

        // A module holding its store beside where its descriptor would go.
        let unprotected = home.join("vaultmod");
        std::fs::create_dir_all(&unprotected).unwrap();
        std::fs::write(unprotected.join("store.db"), b"x").unwrap();

        // Scratch: files, but no database. The common case in this walk.
        let scratch = home.join("logs");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::write(scratch.join("today.log"), b"x").unwrap();

        // Databases at depth, which is what a worktree or staging tree looks
        // like. Recursing would put these back in the list.
        let nested = home.join("worktrees");
        std::fs::create_dir_all(nested.join("checkout")).unwrap();
        std::fs::write(nested.join("checkout").join("store.db"), b"x").unwrap();

        let found = discover(&home);
        assert!(found.error.is_none(), "the walk must succeed: {found:?}");

        let count = |name: &str| {
            found
                .modules
                .iter()
                .find_map(|module| match module {
                    ModuleCatalog::NotEnrolled { module_id, stores } if module_id == name => {
                        Some(*stores)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{name} must be reported as not enrolled"))
        };

        assert_eq!(
            count("vaultmod"),
            1,
            "a module holding a store is unprotected data"
        );
        assert_eq!(count("logs"), 0, "a directory with no database is scratch");
        assert_eq!(
            count("worktrees"),
            0,
            "databases at depth belong to a checkout, not to the module"
        );

        let _ = std::fs::remove_dir_all(home);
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
            matches!(&found[0], ModuleCatalog::NotEnrolled { module_id, .. } if module_id == "bare")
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
