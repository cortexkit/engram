//! Each module ships `engram-catalog.json` at its own data-directory root.
//! Engram walks the CortexKit daemon's module directories, following the
//! `<data_home>/cortexkit/<module_id>/` layout used by `HELLO_ACK`.
//!
//! Engram derives the common root from the parent of its `HELLO_ACK` data
//! directory, not from the daemon code that creates those directories. When
//! the daemon's layout changes, verify against a running daemon that the
//! keystore directory is still one level below the root and discovery still
//! finds every enrolled module. Otherwise discovery can walk the wrong root.
//!
//! The copy is also CROSS-CHECKED at runtime against the callable that
//! exists (`cortexkit_store_types::module_data_dir`), which is the
//! writer's answer -- where this module's env says its data dir WOULD
//! be. HELLO_ACK stays authoritative because it is where the daemon
//! actually put us; the callable is a witness, not a source. When they
//! disagree the daemon logs it, so the silent-by-construction divergence
//! above becomes loud without a human remembering to re-derive.
//!
//! Discovery reports missing and invalid catalogs rather than guessing:
//! - a module data dir WITHOUT a descriptor is NOT ENROLLED (reported
//!   as such, never guessed at);
//! - a descriptor whose module_id mismatches its directory name is an
//!   ERROR (never captured under either name), with the single narrow
//!   exception described on `ModuleCatalog::SkippedCopy`.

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
    /// Parsed + validated capture plan, ready for local staging.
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
    /// Descriptor present or expected but unreadable/rejected. The module is
    /// not captured; fleet capture carries its last good entries forward from
    /// the generation it builds on and records the rejection loudly.
    Invalid {
        module_id: String,
        /// The module that the descriptor names, if that is another one than its
        /// directory and there can be one with this id. Nothing says then what that
        /// module keeps on this computer.
        claimed_module_id: Option<String>,
        error: String,
    },
    /// A descriptor naming a module that is enrolled from its OWN directory:
    /// a copy of that module's directory, not a module. Capture passes over it.
    ///
    /// This is the ONLY descriptor rejection that is ever skipped, and it is
    /// skipped only when the named module was independently discovered and
    /// enrolled, so nothing goes uncaptured by passing over this directory.
    /// A mismatch with no enrolled owner stays `Invalid`: that shape cannot be
    /// told apart from a module that was renamed, and skipping it would stop
    /// backing that module up while every surface still read healthy.
    ///
    /// The alternative — refusing the whole walk — is what a single stray
    /// directory copy did on a live box: one `claustrum-premigration-<date>/`
    /// snapshot beside the real `claustrum/` failed fleet capture for all 20+
    /// modules until it was removed by hand.
    SkippedCopy {
        /// The directory holding the copy, named as it sits on disk.
        directory: String,
        /// The module its descriptor declared, which is enrolled elsewhere.
        claimed_module_id: String,
        /// Why passing over this directory dropped nothing.
        reason: String,
    },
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
/// SQLite files carry no one extension: modules in this fleet name theirs
/// `.db`, `.sqlite` or `.sqlite3`, and
/// `.db3` is SQLite's own suggestion, so all four count.
///
/// A read failure counts as zero rather than refusing. This feeds a status
/// figure, not a capture decision, and a directory that cannot be listed is
/// already reported through its own row; failing the fleet walk over an
/// unreadable scratch directory would be a worse trade than under-reporting one.
const SQLITE_EXTENSIONS: [&str; 4] = ["db", "sqlite", "sqlite3", "db3"];

fn count_top_level_stores(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|ext| SQLITE_EXTENSIONS.iter().any(|known| ext == *known))
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
        .count()
}

/// Walk `<data_home>/cortexkit/*/engram-catalog.json`.
pub fn discover(cortexkit_data_home: &Path) -> FleetDiscovery {
    discover_except(cortexkit_data_home, |_| false)
}

pub(crate) fn discover_except(
    cortexkit_data_home: &Path,
    skip: impl Fn(&str) -> bool,
) -> FleetDiscovery {
    let engram_core::catalog_placement::ModuleDirectories {
        dirs,
        unreadable_links,
    } = match engram_core::catalog_placement::module_directories_except(
        cortexkit_data_home,
        |name| name.to_str().is_some_and(&skip),
    ) {
        Ok(found) => found,
        Err(error) => {
            return FleetDiscovery {
                modules: Vec::new(),
                error: Some(error),
            }
        }
    };
    let mut walked = Vec::new();
    for (link, error) in unreadable_links {
        walked.push(Walked::Classified(Box::new(ModuleCatalog::Invalid {
            claimed_module_id: None,
            module_id: link
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            error: format!(
                "reading fleet symlink target for {}: {error}",
                link.display()
            ),
        })));
    }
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
                walked.push(Walked::Classified(Box::new(ModuleCatalog::NotEnrolled {
                    module_id,
                    stores,
                })));
                continue;
            }
            Err(error) => {
                walked.push(Walked::Classified(Box::new(ModuleCatalog::Invalid {
                    module_id,
                    claimed_module_id: None,
                    error: format!(
                        "reading descriptor metadata {}: {error}",
                        descriptor_path.display()
                    ),
                })));
                continue;
            }
        }
        let outcome = match std::fs::read_to_string(&descriptor_path) {
            Err(e) => Walked::Classified(Box::new(ModuleCatalog::Invalid {
                module_id,
                claimed_module_id: None,
                error: format!("unreadable descriptor: {e}"),
            })),
            Ok(json) => match engram_core::catalog::plan(&json) {
                Err(e) => Walked::Classified(Box::new(ModuleCatalog::Invalid {
                    module_id,
                    claimed_module_id: None,
                    error: format!("descriptor rejected: {e:?}"),
                })),
                Ok(plan) => {
                    if skip(&plan.module_id) {
                        continue;
                    }
                    // The module ID must match the directory name. The verdict
                    // on a mismatch depends on whether the named module turns up
                    // enrolled somewhere else in this same walk, which is not
                    // known until every directory has been read, so the decision
                    // waits for the second pass below.
                    if plan.module_id != module_id {
                        Walked::ModuleIdMismatch {
                            directory: module_id,
                            claimed_module_id: plan.module_id,
                        }
                    } else {
                        Walked::Classified(Box::new(ModuleCatalog::Enrolled {
                            module_id,
                            data_dir: dir,
                            plan,
                        }))
                    }
                }
            },
        };
        walked.push(outcome);
    }
    FleetDiscovery {
        modules: settle_module_id_mismatches(walked),
        error: None,
    }
}

/// A directory read during the walk, before mismatched descriptors are judged.
enum Walked {
    Classified(Box<ModuleCatalog>),
    /// A descriptor that parsed but declared a module other than its directory.
    ModuleIdMismatch {
        directory: String,
        claimed_module_id: String,
    },
}

/// Decide every module_id/directory mismatch against the modules this SAME
/// walk enrolled. This is where the "is the named module enrolled elsewhere?"
/// question is answered, and it needs the finished walk: a copy can sort before
/// the directory that owns its module.
///
/// The rule itself — which mismatch is a skippable copy and which is a possible
/// rename that must refuse — lives in `engram_core::catalog_placement`, because
/// the `catalog_check` pre-flight example answers the same question for module
/// owners before they place a descriptor. It used to answer it by not asking:
/// it parsed each descriptor alone and reported OK while this walk was refusing
/// every module's capture. A second copy of the comparison would have agreed on
/// the day it was written and drifted afterwards, so both callers reach one
/// implementation. This function only maps that verdict onto discovery's own
/// outcome type.
fn settle_module_id_mismatches(walked: Vec<Walked>) -> Vec<ModuleCatalog> {
    let enrolled: engram_core::catalog_placement::EnrolledModules = walked
        .iter()
        .filter_map(|entry| match entry {
            Walked::Classified(module) => match &**module {
                ModuleCatalog::Enrolled { module_id, .. } => Some(module_id.clone()),
                _ => None,
            },
            Walked::ModuleIdMismatch { .. } => None,
        })
        .collect();
    walked
        .into_iter()
        .map(|entry| match entry {
            Walked::Classified(module) => *module,
            Walked::ModuleIdMismatch {
                directory,
                claimed_module_id,
            } => {
                let misplaced = engram_core::catalog_placement::MisplacedDescriptor {
                    directory,
                    claimed_module_id,
                };
                // The daemon's walk always covers the whole fleet, so it asks
                // the two-answer form of the rule: there is no third "the owner
                // might be somewhere I did not look" for a walk that looked
                // everywhere capture will.
                match engram_core::catalog_placement::settle_over_fleet(&misplaced, &enrolled) {
                    engram_core::catalog_placement::FleetPlacement::SkippedCopy { reason } => {
                        ModuleCatalog::SkippedCopy {
                            reason,
                            directory: misplaced.directory,
                            claimed_module_id: misplaced.claimed_module_id,
                        }
                    }
                    engram_core::catalog_placement::FleetPlacement::Fatal { reason } => {
                        ModuleCatalog::Invalid {
                            error: reason,
                            claimed_module_id: engram_core::catalog_placement::claimed_module(
                                &misplaced.claimed_module_id,
                            )
                            .map(str::to_owned),
                            module_id: misplaced.directory,
                        }
                    }
                }
            }
        })
        .collect()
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

    #[cfg(unix)]
    #[test]
    fn discovery_follows_symlinked_module_directory() {
        let home = tempdir();
        let data = tempdir();
        std::fs::write(data.join("store.db"), b"x").unwrap();
        std::os::unix::fs::symlink(&data, home.join("linked-module")).unwrap();
        let found = discover(&home);
        assert!(found.error.is_none(), "{found:?}");
        assert_eq!(found.modules.len(), 1);
        std::fs::remove_dir_all(home).unwrap();
        std::fs::remove_dir_all(data).unwrap();
    }

    /// A link whose target is gone holds no module data; the walk passes over
    /// it and still reports every real module.
    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_does_not_fail_the_fleet_walk() {
        let home = tempdir();
        std::fs::create_dir_all(home.join("realmod")).unwrap();
        std::os::unix::fs::symlink(home.join("gone"), home.join("dangling")).unwrap();
        let found = discover(&home);
        assert!(found.error.is_none(), "{found:?}");
        assert!(
            matches!(
                found.modules.as_slice(),
                [ModuleCatalog::NotEnrolled { module_id, .. }] if module_id == "realmod"
            ),
            "{found:?}"
        );
        std::fs::remove_dir_all(home).unwrap();
    }

    /// Every SQLite naming the fleet uses counts as a store.
    #[test]
    fn not_enrolled_counts_every_sqlite_extension() {
        let home = tempdir();
        let module = home.join("mc");
        std::fs::create_dir_all(&module).unwrap();
        for name in ["a.db", "b.sqlite", "c.sqlite3", "d.db3", "notes.txt"] {
            std::fs::write(module.join(name), b"x").unwrap();
        }
        let found = discover(&home);
        assert!(
            matches!(
                found.modules.as_slice(),
                [ModuleCatalog::NotEnrolled { stores: 4, .. }]
            ),
            "{found:?}"
        );
        std::fs::remove_dir_all(home).unwrap();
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
        // module_id mismatch naming a module nothing enrolled — fail loud.
        // (The name it claims is deliberately absent from this walk: a mismatch
        // naming an ENROLLED module is the skippable copy case, which
        // `a_copy_of_an_enrolled_module_is_skipped_not_fatal` covers.)
        let evil = home.join("evilmod");
        std::fs::create_dir_all(&evil).unwrap();
        std::fs::write(
            evil.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"absentmod","entries":[]}"#,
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
            matches!(&found[2], ModuleCatalog::Invalid { module_id, error, .. } if module_id == "evilmod" && error.contains("does not match")),
            "mismatch must fail loud: {:?}",
            found[2]
        );
        assert!(
            matches!(&found[3], ModuleCatalog::Enrolled { module_id, plan, .. } if module_id == "goodmod" && plan.include.len() == 1)
        );
    }

    /// Write a directory holding a descriptor that declares `claimed`.
    fn write_descriptor(home: &Path, directory: &str, claimed: &str) {
        let dir = home.join(directory);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("engram-catalog.json"),
            format!(r#"{{"schema_version":1,"module_id":"{claimed}","entries":[]}}"#),
        )
        .unwrap();
    }

    /// The unblock: a snapshot copy of an enrolled module's directory is a copy,
    /// not a module. The module it names is captured from its own directory, so
    /// the copy is skipped instead of failing the walk for every module on the
    /// box.
    ///
    /// One copy sorts before the owning directory and one after, because the
    /// walk reads directories in sorted order: judging a mismatch while walking
    /// would answer differently depending on which side of the owner it landed.
    #[test]
    fn a_copy_of_an_enrolled_module_is_skipped_not_fatal() {
        let home = tempdir();
        let owner = home.join("claustrum");
        std::fs::create_dir_all(owner.join("docs")).unwrap();
        std::fs::write(
            owner.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"claustrum","entries":[
                {"entry_id":"claustrum/tree","class":"portable","mechanism":"filetree","path":"docs"}
            ]}"#,
        )
        .unwrap();
        write_descriptor(&home, "archived-claustrum-20260901", "claustrum");
        write_descriptor(&home, "claustrum-premigration-20260919-185240", "claustrum");

        let discovery = discover(&home);
        assert_eq!(discovery.error, None);
        let found = discovery.modules;
        assert_eq!(found.len(), 3);

        let skipped = |directory: &str| {
            found
                .iter()
                .find_map(|module| match module {
                    ModuleCatalog::SkippedCopy {
                        directory: found_dir,
                        claimed_module_id,
                        reason,
                    } if found_dir == directory => Some((claimed_module_id, reason)),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{directory} must be skipped, not fatal: {found:?}"))
        };
        for directory in [
            "archived-claustrum-20260901",
            "claustrum-premigration-20260919-185240",
        ] {
            let (claimed, reason) = skipped(directory);
            assert_eq!(claimed, "claustrum");
            assert!(
                reason.contains("separately enrolled"),
                "the reason must say why skipping dropped nothing: {reason}"
            );
        }
        assert!(
            found.iter().any(|module| matches!(module,
                ModuleCatalog::Enrolled { module_id, plan, .. }
                    if module_id == "claustrum" && plan.include.len() == 1)),
            "the real module is still captured from its own directory: {found:?}"
        );

        let _ = std::fs::remove_dir_all(home);
    }

    /// The control, and the one that matters: with no enrolled `claustrum`, the
    /// same descriptor may be a module that was RENAMED. Skipping it would stop
    /// capturing that module while every surface still reported healthy, which
    /// is the defect the fail-closed rule exists to prevent.
    #[test]
    fn a_mismatch_with_no_enrolled_owner_stays_fatal() {
        let home = tempdir();
        write_descriptor(&home, "claustrum-premigration-20260919-185240", "claustrum");

        let discovery = discover(&home);
        assert_eq!(discovery.error, None);
        let found = discovery.modules;
        assert_eq!(found.len(), 1);
        assert!(
            matches!(&found[0], ModuleCatalog::Invalid { module_id, error, .. }
                if module_id == "claustrum-premigration-20260919-185240"
                    && error.contains("does not match directory")
                    && error.contains("renamed module")),
            "a mismatch nothing owns must fail loud: {:?}",
            found[0]
        );

        let _ = std::fs::remove_dir_all(home);
    }

    /// The settings folder and the earlier backups are searched by the claimed id. An
    /// empty one would match those of every module.
    #[test]
    fn only_an_id_that_can_be_a_folder_name_claims_a_module() {
        let home = tempdir();
        for (directory, claimed) in [("a", ""), ("b", "."), ("c", "x/y"), ("d", "example")] {
            write_descriptor(&home, directory, claimed);
        }
        let claims: Vec<_> = discover(&home)
            .modules
            .into_iter()
            .map(|module| match module {
                ModuleCatalog::Invalid {
                    module_id,
                    claimed_module_id,
                    ..
                } => (module_id, claimed_module_id),
                other => panic!("all of them are rejected: {other:?}"),
            })
            .collect();
        assert_eq!(
            claims,
            [
                ("a".to_owned(), None),
                ("b".to_owned(), None),
                ("c".to_owned(), None),
                ("d".to_owned(), Some("example".to_owned())),
            ]
        );
        let _ = std::fs::remove_dir_all(home);
    }

    /// A directory that merely EXISTS under the claimed name does not make the
    /// copy safe: nothing captures that module either way, so the copy could
    /// still be the only descriptor a renamed module has.
    #[test]
    fn an_owner_directory_that_is_not_enrolled_does_not_make_a_copy_skippable() {
        let home = tempdir();
        std::fs::create_dir_all(home.join("claustrum")).unwrap();
        write_descriptor(&home, "claustrum-premigration-20260919-185240", "claustrum");

        let discovery = discover(&home);
        assert_eq!(discovery.error, None);
        assert!(
            discovery.modules.iter().any(|module| matches!(
                module,
                ModuleCatalog::Invalid { module_id, .. }
                    if module_id == "claustrum-premigration-20260919-185240"
            )),
            "only an ENROLLED owner makes the copy redundant: {:?}",
            discovery.modules
        );

        let _ = std::fs::remove_dir_all(home);
    }

    /// Two directories naming the same module with no enrolled owner: neither
    /// can be shown redundant, and choosing one to capture under would be a
    /// guess. Both stay fatal.
    #[test]
    fn two_copies_of_an_unenrolled_module_are_both_fatal() {
        let home = tempdir();
        write_descriptor(&home, "claustrum-copy-a", "claustrum");
        write_descriptor(&home, "claustrum-copy-b", "claustrum");

        let discovery = discover(&home);
        assert_eq!(discovery.error, None);
        let fatal = discovery
            .modules
            .iter()
            .filter(|module| matches!(module, ModuleCatalog::Invalid { .. }))
            .count();
        assert_eq!(
            fatal, 2,
            "both ambiguous copies must refuse: {:?}",
            discovery.modules
        );

        let _ = std::fs::remove_dir_all(home);
    }

    /// The skip is allowed for exactly one rejection kind. A descriptor that
    /// cannot be parsed never names a module, so nothing can be shown to own
    /// it — even in a directory that otherwise looks exactly like a copy of an
    /// enrolled module.
    #[test]
    fn an_unparseable_descriptor_beside_an_enrolled_module_stays_fatal() {
        let home = tempdir();
        write_descriptor(&home, "claustrum", "claustrum");
        let copy = home.join("claustrum-premigration-20260919-185240");
        std::fs::create_dir_all(&copy).unwrap();
        std::fs::write(copy.join("engram-catalog.json"), "{").unwrap();

        let discovery = discover(&home);
        assert_eq!(discovery.error, None);
        assert!(
            discovery.modules.iter().any(|module| matches!(
                module,
                ModuleCatalog::Invalid { module_id, error, .. }
                    if module_id == "claustrum-premigration-20260919-185240"
                        && error.contains("descriptor rejected")
            )),
            "only a module_id/directory mismatch is ever skippable: {:?}",
            discovery.modules
        );

        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn missing_home_has_no_modules_and_marks_walk_incomplete() {
        let discovery = discover(Path::new("/nonexistent/engram-test"));
        assert!(discovery.modules.is_empty());
        assert!(discovery.error.is_some());
    }

    /// The two callers of the placement rule, run over ONE directory, must
    /// reach the same verdict with the same words.
    ///
    /// This is the test that keeps the operator's pre-flight honest. The tool
    /// and the daemon answered differently for months — the tool never asked at
    /// all — and nothing failed, because nothing ran them side by side. Calling
    /// one shared function is what makes them agree; this fixture is what
    /// notices if a future edit gives either side its own opinion again.
    ///
    /// The fixture carries both mismatch verdicts plus the directories that are
    /// not mismatches, so an implementation that finds no mismatch at all
    /// cannot pass by agreeing about nothing.
    #[test]
    fn the_preflight_tool_and_the_daemon_settle_one_fixture_identically() {
        use engram_core::catalog_placement::{self, Finding, ScanCoverage, ScanPlacement};

        let home = tempdir();
        write_descriptor(&home, "claustrum", "claustrum");
        // A copy of the enrolled module: skippable on both sides.
        write_descriptor(&home, "claustrum-premigration-20260919-185240", "claustrum");
        // A mismatch naming a module nothing enrolled: fatal on both sides.
        write_descriptor(&home, "orphan-copy", "ghostmod");
        // Neither a mismatch nor enrolled, and present so the two walks have to
        // agree about a directory the rule never sees.
        let broken = home.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join("engram-catalog.json"), "{").unwrap();
        std::fs::create_dir_all(home.join("bare")).unwrap();

        let daemon = discover(&home);
        assert_eq!(daemon.error, None);
        // The tool is pointed at the fleet root here, which is the case where
        // it claims to speak for capture; that claim is what is under test.
        let tool = catalog_placement::preflight(&home, ScanCoverage::WholeFleet)
            .expect("the fixture root is readable");

        let mut compared = 0usize;
        for found in &tool.directories {
            let Finding::Misplaced { placement, .. } = &found.finding else {
                continue;
            };
            compared += 1;
            let directory = &found.directory;
            match placement {
                ScanPlacement::SkippedCopy { reason } => assert!(
                    daemon.modules.iter().any(|module| matches!(module,
                        ModuleCatalog::SkippedCopy { directory: daemon_dir, reason: daemon_reason, .. }
                            if daemon_dir == directory && daemon_reason == reason)),
                    "the tool calls {directory} a skipped copy; the daemon must too, \
                     word for word: {:?}",
                    daemon.modules
                ),
                ScanPlacement::Fatal { reason } => assert!(
                    daemon.modules.iter().any(|module| matches!(module,
                        ModuleCatalog::Invalid { module_id, error, .. }
                            if module_id == directory && error == reason)),
                    "the tool calls {directory} fleet-fatal; the daemon must too, \
                     word for word: {:?}",
                    daemon.modules
                ),
                ScanPlacement::Unresolved { .. } => panic!(
                    "a scan of the whole fleet has nothing left unresolved: {placement:?}"
                ),
            }
        }
        assert_eq!(
            compared, 2,
            "both mismatches in the fixture must reach the rule: {tool:?}"
        );

        // And the other half of agreement: who each side considers enrolled,
        // which is the input the rule decides against.
        let mut daemon_enrolled: Vec<&str> = daemon
            .modules
            .iter()
            .filter_map(|module| match module {
                ModuleCatalog::Enrolled { module_id, .. } => Some(module_id.as_str()),
                _ => None,
            })
            .collect();
        let mut tool_enrolled: Vec<&str> = tool
            .directories
            .iter()
            .filter_map(|found| match &found.finding {
                Finding::Enrolled(_) => Some(found.directory.as_str()),
                _ => None,
            })
            .collect();
        daemon_enrolled.sort_unstable();
        tool_enrolled.sort_unstable();
        assert_eq!(
            daemon_enrolled, tool_enrolled,
            "the rule is only as shared as the enrollment both sides feed it"
        );
        assert_eq!(daemon_enrolled, ["claustrum"]);

        let _ = std::fs::remove_dir_all(home);
    }
}
