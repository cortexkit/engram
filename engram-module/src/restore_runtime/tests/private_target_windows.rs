use super::private_target::{empty, request, scratch_empty, setup};
use super::*;
use crate::private_windows::windowstests::junction;
use crate::restore_runtime::{AFTER_PRIVATE_TARGET_WRITE, BEFORE_PRIVATE_TARGET_PUBLISH};
use cortexkit_lease::test_support::grant_everyone;
use std::fs;

struct Fixture {
    state: EngramState,
    _home: ProvisionalDirectory,
    targets: ProvisionalDirectory,
    generation: u64,
}

impl Fixture {
    fn new() -> Self {
        let (home, state, generation) = setup();
        let home = ProvisionalDirectory::new(home);
        let targets = ProvisionalDirectory::new(short_test_dir("pt"));
        fs::create_dir(&targets.path).unwrap();
        Self {
            state,
            _home: home,
            targets,
            generation,
        }
    }

    fn target(&self, name: &str) -> PathBuf {
        let path = self.targets.path.join(name);
        fs::create_dir(&path).unwrap();
        cortexkit_lease::protect_dir_only(&path).unwrap();
        cortexkit_lease::verify_private(&path).unwrap();
        path
    }

    fn refused(&self, root: &Path) {
        let refusal = self
            .state
            .restore_run(&request(self.generation, root))
            .unwrap_err();
        assert_eq!(refusal.0, "restore_target_unsafe", "{root:?}: {refusal:?}");
        assert!(scratch_empty(&self.state));
    }
}

#[test]
fn restores_selected_vault_entries_with_private_acls_and_no_scratch() {
    let _kdf_slot = kdf();
    let fixture = Fixture::new();
    let root = fixture.target("target");
    let mut params = request(fixture.generation, &root);
    params["dryRun"] = json!(true);
    let preview = fixture.state.restore_run(&params).unwrap();
    assert_eq!(preview["dryRun"], true);
    assert!(empty(&root));
    assert!(scratch_empty(&fixture.state));

    params["dryRun"] = json!(false);
    let result = fixture.state.restore_run(&params).unwrap();
    assert_eq!(result["generation"], fixture.generation);
    assert_eq!(result["restored"], json!(["claustrum/store"]));
    assert_eq!(result["paths"], result["restored"]);
    assert_eq!(result["plan"][0]["action"], "add");
    assert!(result["preRestoreBackup"].is_null());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    let entry = root.join("claustrum_store");
    let file = entry.join("data.bin");
    assert_eq!(fs::read(&file).unwrap(), vec![0x11; 96_000]);
    cortexkit_lease::verify_private(&entry).unwrap();
    cortexkit_lease::verify_private(&file).unwrap();
    assert!(scratch_empty(&fixture.state));
}

#[test]
fn refuses_a_nonempty_private_target() {
    let _kdf_slot = kdf();
    let fixture = Fixture::new();
    let root = fixture.target("full");
    let unrelated = root.join("unrelated");
    fs::write(&unrelated, b"keep me").unwrap();
    fixture.refused(&root);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    assert_eq!(fs::read(unrelated).unwrap(), b"keep me");
}

#[test]
fn refuses_an_inherited_or_permissive_dacl() {
    let _kdf_slot = kdf();
    let fixture = Fixture::new();
    let parent = fixture.target("parent");
    let inherited = parent.join("inherited");
    fs::create_dir(&inherited).unwrap();
    cortexkit_lease::protect_dir_only(&inherited).unwrap();
    cortexkit_lease::reset_to_inherited(&inherited, false).unwrap();
    assert!(matches!(
        cortexkit_lease::verify_private(&inherited),
        Err(cortexkit_lease::NotPrivate::Unprotected)
    ));
    let permissive = fixture.target("permissive");
    grant_everyone(&permissive);
    assert!(matches!(
        cortexkit_lease::verify_private(&permissive),
        Err(cortexkit_lease::NotPrivate::Access { .. })
    ));
    for root in [&inherited, &permissive] {
        fixture.refused(root);
        assert!(empty(root));
    }
}

#[test]
fn refuses_a_junction_without_writing_through_it() {
    let _kdf_slot = kdf();
    let fixture = Fixture::new();
    let decoy = fixture.target("decoy");
    let link = fixture.targets.path.join("junction");
    junction(&link, &decoy);
    fixture.refused(&link);
    assert!(empty(&decoy));
    fs::remove_dir(link).unwrap();
}

#[test]
fn refuses_a_target_replaced_by_a_junction_and_cleans_verified_scratch() {
    let _kdf_slot = kdf();
    let fixture = Fixture::new();
    let root = fixture.target("target");
    let decoy = fixture.target("decoy");
    let moved = fixture.targets.path.join("moved");
    let restore = fixture
        .state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("restore");
    let (at_publish, moved_at_publish, decoy_at_publish) =
        (root.clone(), moved.clone(), decoy.clone());
    BEFORE_PRIVATE_TARGET_PUBLISH.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let work = fs::read_dir(restore)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let staged = work.join("tmp").join("claustrum_store").join("data.bin");
            assert_eq!(fs::read(staged).unwrap(), vec![0x11; 96_000]);
            fs::rename(&at_publish, &moved_at_publish).unwrap();
            junction(&at_publish, &decoy_at_publish);
        }));
    });
    fixture.refused(&root);
    assert!(empty(&decoy));
    assert!(empty(&moved));
    fs::remove_dir(root).unwrap();
}

#[test]
fn rechecks_contents_and_dacl_after_preparing() {
    let _kdf_slot = kdf();
    let fixture = Fixture::new();
    let added = fixture.target("initially-empty");
    let widened = fixture.target("initially-private");
    for (root, add_file) in [(&added, true), (&widened, false)] {
        let at_publish = root.to_path_buf();
        BEFORE_PRIVATE_TARGET_PUBLISH.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                if add_file {
                    fs::write(at_publish.join("concurrent"), b"keep me").unwrap();
                } else {
                    grant_everyone(&at_publish);
                }
            }));
        });
        fixture.refused(root);
    }
    assert_eq!(fs::read(added.join("concurrent")).unwrap(), b"keep me");
    assert_eq!(fs::read_dir(added).unwrap().count(), 1);
    assert!(empty(&widened));
}

#[test]
fn rolls_back_only_its_output_if_the_target_changes_after_writing() {
    let _kdf_slot = kdf();
    let fixture = Fixture::new();
    let root = fixture.target("target");
    let concurrent = root.join("concurrent");
    let root_after_write = root.clone();
    let concurrent_after_write = concurrent.clone();
    AFTER_PRIVATE_TARGET_WRITE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let file = root_after_write.join("claustrum_store").join("data.bin");
            assert_eq!(fs::read(file).unwrap(), vec![0x11; 96_000]);
            fs::write(concurrent_after_write, b"keep me").unwrap();
            grant_everyone(&root_after_write);
        }));
    });
    fixture.refused(&root);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    assert_eq!(fs::read(concurrent).unwrap(), b"keep me");
}
