use super::*;
use crate::restore_runtime::RestoreOrigin;
use engram_core::commit::{DataRef, ObjRef};
use engram_core::envelope::ObjectType;
use engram_core::restore::{restore_entry_key, ChunkSource, RestoreError};
use std::fs;

const NAME: &str = "claustrum";
const ENTRY: &str = "claustrum/store";
const JSON: &[u8] = br#"{"test":"verified"}"#;
type Error = PublicationError<&'static str>;

struct Fixture {
    _home: tempfile::TempDir,
    home: PathBuf,
    parent: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        // macOS's usual temp path goes through the /var symlink.
        let home = temp.path().canonicalize().unwrap();
        let parent = home.join("handoffs");
        private_dir(&parent);
        Self {
            _home: temp,
            home,
            parent,
        }
    }

    fn publish(&self) -> Result<(PathBuf, usize), Error> {
        publish(&self.parent, OsStr::new(NAME), |stage| self.content(stage))
    }

    fn at(
        &self,
        checkpoint: impl FnMut(Point, &Path) -> io::Result<()>,
    ) -> Result<(PathBuf, usize), Error> {
        publish_at(
            &self.parent,
            OsStr::new(NAME),
            |stage| self.content(stage),
            checkpoint,
        )
    }

    fn content(&self, stage: &mut StagingTarget) -> Result<(usize, Vec<u8>), &'static str> {
        struct Source;
        impl ChunkSource for Source {
            fn fetch(&self, _: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
                Ok(vec![42])
            }
        }
        let mut entry = crate::test_support::restore_test_entry(ENTRY, [1; 16]);
        let digest = *blake3::hash(&[42]).as_bytes();
        entry.items[0].digest = digest;
        let DataRef::Whole { obj } = &mut entry.items[0].data[0] else {
            unreachable!()
        };
        obj.digest = digest;
        stage
            .restore(Request {
                restore_root: &self.home.join("scratch"),
                restore_id: [0; 16],
                entries: vec![entry],
                requested: None,
                source: &Source,
                generation_label: 1,
                origin: RestoreOrigin {
                    author: [0; 16],
                    this_machine: Some(false),
                },
                warnings: vec![],
                dry_run: false,
                allow_damaged: false,
            })
            .map_err(|_| "verified content restore failed")?;
        Ok((1, JSON.to_vec()))
    }

    fn children(&self) -> Vec<OsString> {
        let mut names: Vec<_> = fs::read_dir(&self.parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    }

    fn assert_complete(&self, dest: &Path) {
        assert_eq!(dest, self.parent.join(NAME));
        assert_eq!(fs::read(dest.join(DESCRIPTOR)).unwrap(), JSON);
        assert_eq!(fs::read(payload(dest)).unwrap(), [42]);
    }
}

fn private_dir(path: &Path) {
    engram_core::private_fs::create_dir(path).unwrap();
}

fn payload(root: &Path) -> PathBuf {
    root.join(restore_entry_key(ENTRY).unwrap()).join("payload")
}

fn interrupted() -> io::Result<()> {
    Err(io::Error::other("injected interruption"))
}

#[test]
fn publishes_verified_content_then_descriptor_beside_sibling() {
    let f = Fixture::new();
    private_dir(&f.parent.join("other-module"));
    let (dest, count) = f
        .at(|point, stage| {
            match point {
                Point::BeforeDescriptor => {
                    assert_eq!(fs::read(payload(stage)).unwrap(), [42]);
                    assert!(!stage.join(DESCRIPTOR).exists());
                    assert!(!f.parent.join(NAME).exists());
                }
                Point::BeforeRename => {
                    assert_eq!(fs::read(stage.join(DESCRIPTOR)).unwrap(), JSON);
                    assert!(!f.parent.join(NAME).exists());
                }
                _ => {}
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(count, 1);
    f.assert_complete(&dest);
    assert_eq!(f.children(), [NAME, "other-module"].map(OsString::from));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in [
            (dest.clone(), 0o700),
            (dest.join(DESCRIPTOR), 0o600),
            (payload(&dest), 0o600),
        ] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
    }
    #[cfg(windows)]
    {
        use cortexkit_lease::test_support::assert_owner_only;
        assert_owner_only(&dest, true, true);
        assert_owner_only(&dest.join(DESCRIPTOR), false, true);
        assert_owner_only(&payload(&dest), false, true);
    }
}

#[test]
fn refuses_existing_destination_with_or_without_descriptor() {
    let f = Fixture::new();
    let dest = f.parent.join(NAME);
    private_dir(&dest);
    for completed in [false, true] {
        if completed {
            fs::write(dest.join(DESCRIPTOR), b"not this attempt").unwrap();
        }
        assert_eq!(f.publish(), Err(Error::Occupied));
        assert_eq!(f.children(), [OsString::from(NAME)]);
        if completed {
            assert_eq!(
                fs::read(dest.join(DESCRIPTOR)).unwrap(),
                b"not this attempt"
            );
        } else {
            assert!(fs::read_dir(&dest).unwrap().next().is_none());
        }
    }
}

#[test]
fn competing_empty_destination_is_not_replaced() {
    let f = Fixture::new();
    let dest = f.parent.join(NAME);
    let mut created = None;
    let result = f.at(|point, _| {
        if point == Point::BeforeRename {
            private_dir(&dest);
            created = Some(fs::metadata(&dest).unwrap());
        }
        Ok(())
    });
    assert_eq!(result, Err(Error::Occupied));
    // The usual Unix rename could replace an empty directory; a marker
    // inside it would make that incorrect implementation refuse too.
    let after = fs::metadata(&dest).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(after.ino(), created.unwrap().ino());
    }
    #[cfg(windows)]
    assert_eq!(
        after.created().unwrap(),
        created.unwrap().created().unwrap()
    );
    assert!(fs::read_dir(&dest).unwrap().next().is_none());
    assert_eq!(f.children(), [OsString::from(NAME)]);
}

#[test]
fn refuses_names_that_are_not_fixed_safe_components() {
    let f = Fixture::new();
    for name in [
        "",
        ".",
        "..",
        "./name",
        "name/",
        "name/other",
        "name:stream",
        "name.",
        "LPT1.txt",
        ".ENGRAM-HANDOFF-abc",
    ] {
        assert_eq!(
            publish(&f.parent, OsStr::new(name), |stage| f.content(stage)),
            Err(Error::InvalidDestination)
        );
    }
    assert!(f.children().is_empty());
}

#[test]
fn failure_at_each_prepublication_step_removes_owned_staging() {
    let f = Fixture::new();
    let result = publish(&f.parent, OsStr::new(NAME), |stage| {
        f.content(stage)?;
        Err::<(usize, Vec<u8>), _>("writer interrupted")
    });
    assert_eq!(result, Err(Error::Content("writer interrupted")));
    assert!(f.children().is_empty());

    for (stop, expected) in [
        (Point::DescriptorCreated, Error::Descriptor),
        (Point::BeforeStagingFlush, Error::FlushStaging),
        (Point::BeforeRename, Error::Rename),
    ] {
        let result = f.at(|point, stage| {
            if point == stop {
                if point == Point::DescriptorCreated {
                    assert_eq!(fs::metadata(stage.join(DESCRIPTOR)).unwrap().len(), 0);
                }
                assert!(!f.parent.join(NAME).exists());
                return interrupted();
            }
            Ok(())
        });
        assert_eq!(result, Err(expected));
        assert!(f.children().is_empty());
    }
}

#[test]
fn unexpected_child_is_never_removed_on_rollback() {
    let f = Fixture::new();
    let mut leftover = None;
    let result = f.at(|point, stage| {
        if point == Point::BeforeRename {
            fs::write(stage.join("unexpected"), b"not ours").unwrap();
            leftover = Some(stage.to_path_buf());
        }
        Ok(())
    });
    assert_eq!(result, Err(Error::StagingChanged));
    let leftover = leftover.unwrap();
    assert!(!f.parent.join(NAME).exists());
    assert_eq!(fs::read(leftover.join("unexpected")).unwrap(), b"not ours");
    assert!(!payload(&leftover).exists());
    assert!(!leftover.join(DESCRIPTOR).exists());
}

#[test]
fn parent_flush_failure_leaves_complete_destination_and_retry_refuses() {
    let f = Fixture::new();
    let result = f.at(|point, path| {
        if point == Point::BeforeParentFlush {
            f.assert_complete(path);
            return interrupted();
        }
        Ok(())
    });
    assert_eq!(result, Err(Error::PublishedDurabilityUnconfirmed));
    f.assert_complete(&f.parent.join(NAME));
    assert_eq!(f.publish(), Err(Error::Occupied));
    assert_eq!(f.children(), [OsString::from(NAME)]);
}

#[test]
fn restart_preserves_abandoned_staging_from_each_interruption_point() {
    for stop in [
        Point::BeforeContent,
        Point::DescriptorCreated,
        Point::BeforeRename,
    ] {
        let f = Fixture::new();
        let result = std::panic::catch_unwind(|| {
            f.at(|point, stage| {
                if point == stop {
                    fs::write(stage.join("crash-marker"), b"abandoned").unwrap();
                    panic!("interrupted before publication");
                }
                Ok(())
            })
        });
        assert!(result.is_err());
        let names = f.children();
        assert_eq!(names.len(), 1);
        assert!(names[0].to_str().unwrap().starts_with(STAGING_PREFIX));
        let leftover = f.parent.join(&names[0]);
        let (dest, _) = f
            .at(|point, stage| {
                if point == Point::BeforeContent {
                    assert_ne!(stage, leftover);
                }
                Ok(())
            })
            .unwrap();
        f.assert_complete(&dest);
        assert_eq!(
            fs::read(leftover.join("crash-marker")).unwrap(),
            b"abandoned"
        );
        assert_eq!(f.children(), [names[0].clone(), NAME.into()]);
    }
}

#[cfg(unix)]
#[test]
fn refuses_unsafe_unix_parent_and_parent_ancestors() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    fs::set_permissions(&f.parent, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(f.publish(), Err(Error::UnsafeParent));
    fs::set_permissions(&f.parent, fs::Permissions::from_mode(0o700)).unwrap();
    let link = f.home.join("link");
    symlink(&f.parent, &link).unwrap();
    assert_eq!(
        publish(&link, OsStr::new(NAME), |stage| f.content(stage)),
        Err(Error::UnsafeParent)
    );
    let inside = f.parent.join("inside");
    private_dir(&inside);
    assert_eq!(
        publish(&link.join("inside"), OsStr::new(NAME), |stage| f
            .content(stage)),
        Err(Error::UnsafeParent)
    );
    assert!(fs::read_dir(inside).unwrap().next().is_none());
}

#[cfg(unix)]
#[test]
fn refuses_dangling_destination_without_following_it() {
    let f = Fixture::new();
    let target = f.home.join("absent");
    let dest = f.parent.join(NAME);
    std::os::unix::fs::symlink(&target, &dest).unwrap();
    assert_eq!(f.publish(), Err(Error::Occupied));
    assert_eq!(fs::read_link(dest).unwrap(), target);
    assert!(!target.exists());
}

#[cfg(unix)]
#[test]
fn refuses_stage_replacement_before_writer_descriptor_or_rename() {
    use std::os::unix::fs::symlink;
    for stop in [
        Point::BeforeContent,
        Point::BeforeDescriptor,
        Point::BeforeRename,
    ] {
        let f = Fixture::new();
        let moved = f.home.join("moved");
        let foreign = f.home.join("foreign");
        private_dir(&foreign);
        fs::write(foreign.join("marker"), b"not ours").unwrap();
        let mut substituted = None;
        let result = f.at(|point, stage| {
            if point == stop {
                fs::rename(stage, &moved).unwrap();
                if stop == Point::BeforeRename {
                    private_dir(stage);
                    fs::write(stage.join("marker"), b"replacement").unwrap();
                } else {
                    symlink(&foreign, stage).unwrap();
                }
                substituted = Some(stage.to_path_buf());
            }
            Ok(())
        });
        assert_eq!(result, Err(Error::StagingChanged));
        let substituted = substituted.unwrap();
        assert!(!f.parent.join(NAME).exists());
        assert!(moved.is_dir());
        assert_eq!(fs::read(foreign.join("marker")).unwrap(), b"not ours");
        assert_eq!(fs::read_dir(&foreign).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&substituted).unwrap().count(), 1);
    }
}

#[cfg(unix)]
#[test]
fn refuses_stage_mode_change_before_descriptor() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let result = f.at(|point, stage| {
        if point == Point::BeforeDescriptor {
            fs::set_permissions(stage, fs::Permissions::from_mode(0o750)).unwrap();
        }
        Ok(())
    });
    assert_eq!(result, Err(Error::StagingChanged));
    assert!(f.children().is_empty());
}

#[cfg(unix)]
#[test]
fn changed_name_after_rename_does_not_trigger_rollback() {
    let f = Fixture::new();
    let moved = f.home.join("moved");
    let result = f.at(|point, dest| {
        if point == Point::AfterRename {
            fs::rename(dest, &moved).unwrap();
            private_dir(dest);
            fs::write(dest.join("foreign"), b"untouched").unwrap();
        }
        Ok(())
    });
    assert_eq!(result, Err(Error::PublishedIdentityUnconfirmed));
    assert_eq!(fs::read(payload(&moved)).unwrap(), [42]);
    assert_eq!(
        fs::read(f.parent.join(NAME).join("foreign")).unwrap(),
        b"untouched"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_refuses_acl_grants_even_when_the_mode_is_private() {
    let f = Fixture::new();
    let add_acl = |path: &Path| {
        assert!(std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow list,search"])
            .arg(path)
            .status()
            .unwrap()
            .success());
    };
    let result = f.at(|point, stage| {
        if point == Point::BeforeDescriptor {
            add_acl(stage);
        }
        Ok(())
    });
    assert_eq!(result, Err(Error::StagingChanged));
    assert!(f.children().is_empty());
    add_acl(&f.parent);
    assert_eq!(f.publish(), Err(Error::UnsafeParent));
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
fn native_case_equivalent_destination_is_never_replaced() {
    let f = Fixture::new();
    let alias = f.parent.join(NAME.to_uppercase());
    private_dir(&alias);
    let is_equivalent = f.parent.join(NAME).is_dir();
    fs::remove_dir(&alias).unwrap();
    // APFS can be case-sensitive as a volume option. Such a volume does not
    // alias the two names, so the exact-name competing-destination test applies.
    #[cfg(target_os = "macos")]
    if !is_equivalent {
        return;
    }
    #[cfg(windows)]
    assert!(
        is_equivalent,
        "Windows fixture must be on a case-insensitive directory"
    );
    assert_eq!(
        f.at(|point, _| {
            if point == Point::BeforeRename {
                private_dir(&alias);
            }
            Ok(())
        }),
        Err(Error::Occupied)
    );
    assert!(fs::read_dir(&alias).unwrap().next().is_none());
    assert_eq!(f.children(), [OsString::from(NAME.to_uppercase())]);
}

#[cfg(windows)]
#[test]
fn windows_rename_helper_rejects_non_component_names() {
    use engram_core::windows_file::{open_directory_no_follow, rename_directory_no_replace};
    let f = Fixture::new();
    let source = f.parent.join("source");
    private_dir(&source);
    let src_handle = open_directory_no_follow(&source).unwrap();
    let parent_handle = open_directory_no_follow(&f.parent).unwrap();
    for invalid in [
        "",
        ".",
        "..",
        "dir\\child",
        "C:child",
        "name:stream",
        "name.",
        "LPT1.txt",
    ] {
        let error = rename_directory_no_replace(
            &src_handle,
            &parent_handle,
            &f.parent,
            OsStr::new(invalid),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{invalid:?}");
    }
    assert_eq!(f.children(), [OsString::from("source")]);
}

#[cfg(windows)]
#[test]
fn windows_refuses_reparse_ancestry_and_occupied_junction() {
    use crate::private_windows::windowstests::junction;
    let f = Fixture::new();
    let link = f.home.join("link");
    let inside = f.parent.join("inside");
    private_dir(&inside);
    junction(&link, &f.parent);
    assert_eq!(
        publish(&link, OsStr::new(NAME), |stage| f.content(stage)),
        Err(Error::UnsafeParent)
    );
    assert_eq!(
        publish(&link.join("inside"), OsStr::new(NAME), |stage| f
            .content(stage)),
        Err(Error::UnsafeParent)
    );
    let dest = f.parent.join(NAME);
    junction(&dest, &inside);
    assert_eq!(f.publish(), Err(Error::Occupied));
    assert!(engram_core::native_paths::is_link(
        &fs::symlink_metadata(dest).unwrap()
    ));
    assert!(fs::read_dir(inside).unwrap().next().is_none());
}

#[cfg(windows)]
#[test]
fn windows_refuses_permissive_parent_and_changed_staging_dacl() {
    use cortexkit_lease::test_support::grant_everyone;
    let f = Fixture::new();
    let result = f.at(|point, stage| {
        if point == Point::BeforeDescriptor {
            grant_everyone(stage);
        }
        Ok(())
    });
    assert_eq!(result, Err(Error::StagingChanged));
    assert!(f.children().is_empty());
    grant_everyone(&f.parent);
    assert_eq!(f.publish(), Err(Error::UnsafeParent));
}
