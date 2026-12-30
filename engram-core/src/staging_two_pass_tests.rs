//! A tree that changes between the pass that hashes it and the pass that seals it.

use super::*;

fn tempdir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("engram-two-pass-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Capture a tree of `files` with `between` run on the tree directory
/// after the hash pass and before the sealing pass.
pub(super) fn capture(
    label: &str,
    files: &[(&str, Vec<u8>)],
    mut between: impl FnMut(&Path) + 'static,
) -> (Journal, Staging<'static>, PathBuf) {
    static BMK: [u8; 32] = [0x31; 32];
    let root = tempdir(label);
    let tree = root.join("tree");
    fs::create_dir_all(&tree).unwrap();
    for (name, content) in files {
        fs::write(tree.join(name), content).unwrap();
    }
    let staging = Staging {
        bmk: &BMK,
        chunker_bmk_epoch0: &BMK,
        account_id: [1; 16],
        keyset_id: [2; 16],
        key_epoch: 0,
        dir: root.join("stage"),
    };
    let plan = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"m","entries":[
            {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    let mut n = 0u128;
    let mut ids = || {
        n += 1;
        n.to_le_bytes()
    };
    let hook_tree = tree.clone();
    between_filetree_passes::set(move |_| between(&hook_tree));
    let journal =
        staging.capture_filetrees_uncommitted(&plan, CaptureRoots::data(&root), &mut ids, None);
    between_filetree_passes::clear();
    (journal.unwrap(), staging, tree)
}

fn item<'j>(journal: &'j Journal, path: &str) -> Option<&'j StagedItem> {
    journal.entries["m/tree"]
        .iter()
        .find(|item| item.path == path)
}

#[test]
fn workspace_folder_removed_during_capture_skips_only_that_entry() {
    let root = tempdir("vanished-workspace");
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("module-tree")).unwrap();
    fs::write(root.join("docs/note"), b"optional document").unwrap();
    fs::write(root.join("module-tree/state"), b"critical module bytes").unwrap();
    let mut plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"engram","entries":[
        {"entry_id":"engram/workspace/Projects/repo/internal-docs","class":"portable","mechanism":"filetree","path":"docs"},
        {"entry_id":"engram/module/state","class":"portable","mechanism":"filetree","path":"module-tree"}
    ]}"#).unwrap();
    plan.include[0].root = EntryRoot::Workspace(0);
    let workspaces = [root.clone()];
    let roots = CaptureRoots::data(&root).with_workspaces(&workspaces);
    assert!(roots.absent_portable_sources(&plan).unwrap().is_empty());
    let needs = roots.filetree_pack_reserves(&plan).unwrap();
    let mut head = NoPublishedHead;
    let mut budgeted = BudgetedHeadMaps::new(
        &mut head,
        PageDbClosureBudget::new(8, &BTreeMap::new(), needs).unwrap(),
    );
    let staging = Staging {
        bmk: &[7; 32],
        chunker_bmk_epoch0: &[7; 32],
        account_id: [1; 16],
        keyset_id: [2; 16],
        key_epoch: 0,
        dir: root.join("stage"),
    };
    let removed = root.join("docs");
    let mut once = false;
    between_filetree_passes::set(move |_| {
        if !once {
            fs::remove_dir_all(&removed).unwrap();
            once = true;
        }
    });
    let mut n = 0u128;
    let result = staging.capture_pass_uncommitted(
        &plan,
        roots,
        &mut || {
            n += 1;
            n.to_le_bytes()
        },
        None,
        CaptureHoldContext {
            hold: &mut NoCaptureHold,
            capture_id: "workspace-race",
        },
        &mut budgeted,
        CapturePass::All,
    );
    between_filetree_passes::clear();
    let journal = result.expect("vanished workspace folders must not refuse module capture");
    assert_eq!(
        journal
            .entries
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["engram/module/state"]
    );
    assert_eq!(
        staging
            .read_item(&journal.entries["engram/module/state"][0])
            .unwrap(),
        b"critical module bytes"
    );
    assert_eq!(
        journal.skip_reports["engram/workspace/Projects/repo/internal-docs"][0].0,
        CaptureSkipCause::WorkspaceUnavailable
    );
    assert!(roots.absent_portable_sources(&plan).unwrap().is_empty());
    assert_eq!(
        roots.filetree_pack_reserves(&plan).unwrap()
            ["engram/workspace/Projects/repo/internal-docs"]
            .estimate,
        0
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn workspace_capture_does_not_hide_staging_output_errors() {
    let root = tempdir("workspace-output-error");
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs/note"), b"optional document").unwrap();
    let mut plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"engram","entries":[
        {"entry_id":"engram/workspace/Projects/repo/internal-docs","class":"portable","mechanism":"filetree","path":"docs"}
    ]}"#).unwrap();
    plan.include[0].root = EntryRoot::Workspace(0);
    let workspaces = [root.clone()];
    let staging = Staging {
        bmk: &[7; 32],
        chunker_bmk_epoch0: &[7; 32],
        account_id: [1; 16],
        keyset_id: [2; 16],
        key_epoch: 0,
        dir: root.join("stage"),
    };
    fs::create_dir_all(staging.dir.join(hex(&[1; 16]))).unwrap();
    let error = staging
        .capture_filetrees_uncommitted(
            &plan,
            CaptureRoots::data(&root).with_workspaces(&workspaces),
            &mut || [1; 16],
            None,
        )
        .expect_err("staging-output errors must remain fatal");
    assert!(matches!(error, StageError::Io(_)), "{error:?}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_file_appended_between_the_passes_is_captured_with_its_sealing_read() {
    let (journal, staging, tree) = capture(
        "appended",
        &[("log", vec![b'a'; 10_000]), ("other", vec![b'o'; 3_000])],
        |tree| {
            let mut file = fs::OpenOptions::new()
                .append(true)
                .open(tree.join("log"))
                .unwrap();
            file.write_all(&[b'b'; 5_000]).unwrap();
        },
    );
    let log = item(&journal, "log").unwrap();
    let expected = fs::read(tree.join("log")).unwrap();
    assert_eq!(expected.len(), 15_000);
    assert_eq!(
        log.raw_len, 15_000,
        "the length comes from the sealing read"
    );
    assert_eq!(log.digest, *blake3::hash(&expected).as_bytes());
    assert!(log.chunks[0].slice.is_some(), "still a pack member");
    assert_eq!(
        staging.read_item(log).unwrap(),
        expected,
        "restores byte-exact"
    );
}

#[test]
fn a_file_grown_past_the_member_limit_between_the_passes_is_chunked() {
    let (journal, staging, tree) = capture(
        "grown",
        &[("grows", vec![b'g'; 4_000]), ("other", vec![b'o'; 3_000])],
        |tree| {
            let grown: Vec<u8> = (0..2 * crate::filetree_pack::PACK_MEMBER_MAX)
                .map(|index| (index % 251) as u8)
                .collect();
            fs::write(tree.join("grows"), grown).unwrap();
        },
    );
    let grows = item(&journal, "grows").unwrap();
    assert!(
        grows.chunks.iter().all(
            |reference| reference.slice.is_none() && reference.object_type == ObjectType::Chunk
        ),
        "a file past PACK_MEMBER_MAX is never packed"
    );
    assert_eq!(journal.filetree["m/tree"].large_files, 1);
    assert_eq!(
        staging.read_item(grows).unwrap(),
        fs::read(tree.join("grows")).unwrap()
    );
    // The pack holds only the file that stayed small.
    let other = item(&journal, "other").unwrap();
    assert_eq!(other.chunks[0].raw_len, 3_000);
}

#[test]
fn a_file_deleted_between_the_passes_is_left_out_without_failing() {
    let (journal, staging, _tree) = capture(
        "deleted",
        &[("gone", vec![b'x'; 4_000]), ("kept", vec![b'k'; 3_000])],
        |tree| fs::remove_file(tree.join("gone")).unwrap(),
    );
    assert!(item(&journal, "gone").is_none());
    let kept = item(&journal, "kept").unwrap();
    assert_eq!(staging.read_item(kept).unwrap(), vec![b'k'; 3_000]);
    assert_eq!(journal.entries["m/tree"].len(), 1);
}

/// An entry's closure share is checked against a projection made from the
/// hash pass. A file that grows past the pack member limit before the
/// sealing pass adds chunks that projection did not count, so the count
/// taken after sealing must refuse the entry rather than let one over its
/// share reach the generation.
#[test]
fn a_sealed_filetree_over_its_share_is_refused_after_sealing() {
    static BMK: [u8; 32] = [0x32; 32];
    let root = tempdir("over-share");
    let tree = root.join("tree");
    fs::create_dir_all(&tree).unwrap();
    for name in ["a", "b", "c"] {
        fs::write(tree.join(name), vec![name.as_bytes()[0]; 2_000]).unwrap();
    }
    let plan = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"m","entries":[
            {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    let roots = CaptureRoots::data(&root);
    let reserves = roots.filetree_pack_reserves(&plan).unwrap();
    assert_eq!(reserves["m/tree"].estimate, 1);
    let mut no_head = NoPublishedHead;
    let mut budgeted = BudgetedHeadMaps::new(
        &mut no_head,
        PageDbClosureBudget::new(1, &BTreeMap::new(), reserves).unwrap(),
    );
    let staging = Staging {
        bmk: &BMK,
        chunker_bmk_epoch0: &BMK,
        account_id: [1; 16],
        keyset_id: [2; 16],
        key_epoch: 0,
        dir: root.join("stage"),
    };
    let hook_tree = tree.clone();
    between_filetree_passes::set(move |_| {
        let grown: Vec<u8> = (0..3 * crate::filetree_pack::PACK_MEMBER_MAX)
            .map(|index| (index % 253) as u8)
            .collect();
        fs::write(hook_tree.join("b"), grown).unwrap();
    });
    let mut n = 0u128;
    let result = staging.capture_pass_uncommitted(
        &plan,
        roots,
        &mut || {
            n += 1;
            n.to_le_bytes()
        },
        None,
        CaptureHoldContext {
            hold: &mut NoCaptureHold,
            capture_id: "",
        },
        &mut budgeted,
        CapturePass::FiletreeOnly,
    );
    between_filetree_passes::clear();
    let Err(StageError::GenerationClosureOverCap(refusal)) = result else {
        panic!("an entry sealed over its share must be refused: {result:?}");
    };
    assert_eq!(refusal.limit, 1);
    assert!(refusal.used > 1, "{refusal}");
    assert!(refusal.detail.contains("sealed"), "{refusal}");
}

#[test]
fn a_file_emptied_between_the_passes_is_an_empty_item() {
    let (journal, _staging, _tree) =
        capture("emptied", &[("emptied", vec![b'e'; 4_000])], |tree| {
            fs::write(tree.join("emptied"), b"").unwrap()
        });
    let emptied = item(&journal, "emptied").unwrap();
    assert_eq!(emptied.raw_len, 0);
    assert!(emptied.chunks.is_empty());
}
