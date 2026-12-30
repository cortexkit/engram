use super::filled::{first_of_same_names, INDEX_PIECE_RESERVE};
use super::*;
use std::collections::BTreeSet;

const MIB: usize = 1024 * 1024;

/// Bytes without repetitions, so that no piece of a file occurs twice.
fn noise(seed: u8, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    blake3::Hasher::new_keyed(&[seed; 32])
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

/// The earlier copy that a daemon would hand out, and what capture said about it.
#[derive(Default)]
struct Earlier {
    copy: Option<Vec<StagedItem>>,
    left_out: Vec<String>,
}

impl SourceFaults for Earlier {
    fn set_aside(&mut self, _: SourceFault) -> Result<Option<Vec<StagedItem>>, StageError> {
        Ok(self.copy.clone())
    }
    fn last_copy(&mut self, _: &str) -> Result<Option<Vec<StagedItem>>, StageError> {
        Ok(self.copy.clone())
    }
    fn copy_left_out(&mut self, entry_id: &str) {
        self.left_out.push(entry_id.into());
    }
}

/// An item of an earlier backup with `objects` pieces.
fn earlier_item(objects: u8) -> StagedItem {
    StagedItem {
        path: "earlier".into(),
        raw_len: 10,
        chunks: (0..objects)
            .map(|index| ChunkRef {
                object_type: ObjectType::Chunk,
                object_id: [200 + index; 16],
                digest: [index; 32],
                raw_len: 10,
                encoding_id: Encoding::Zstd as u8,
                key_epoch: 0,
                slice: None,
                wire_len: Some(10),
                wire_b3: Some([index; 32]),
                staged_locally: false,
            })
            .collect(),
        ..empty_item(String::new())
    }
}

struct Fixture {
    root: PathBuf,
    plan: CapturePlan,
}

const FOLDER: &str = r#"{"entry_id":"m/files","class":"portable","mechanism":"filetree","path":"files","filled_by_people":true}"#;

#[test]
fn a_pack_too_large_for_the_disk_keeps_the_smallest_members_that_fit() {
    let fixture = Fixture::new("pack-disk", FOLDER);
    for (name, seed, kib) in [
        ("a", 1, 200),
        ("b", 2, 160),
        ("c", 3, 150),
        ("d", 4, 150),
        ("e", 5, 150),
    ] {
        fixture.write(&format!("files/{name}"), &noise(seed, kib * 1024));
    }
    let mut id = 0u128;
    let journal = fixture
        .staging()
        .capture_pass_with_faults_and_room(
            &fixture.plan,
            CaptureRoots::data(&fixture.root),
            &mut || {
                id += 1;
                id.to_le_bytes()
            },
            None,
            CaptureHoldContext {
                hold: &mut NoCaptureHold,
                capture_id: "",
            },
            &mut NoPublishedHead,
            CapturePass::All,
            &mut Earlier::default(),
            Some(&|| 650 * 1024),
        )
        .unwrap();
    let paths = journal.entries["m/files"]
        .iter()
        .map(|item| item.path.as_str())
        .collect::<Vec<_>>();
    assert_eq!(paths, ["b", "c", "d", "e"]);
    assert_eq!(
        fixture.objects_on_disk().len(),
        1,
        "trial packs are never written"
    );
    assert_eq!(
        journal.skip_reports["m/files"][0].0,
        CaptureSkipCause::FilesOverDiskSpace
    );
    assert!(journal.skip_reports["m/files"][0].1.ends_with("'a'"));
}

impl Fixture {
    fn new(label: &str, entries: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("engram-filled-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("files")).unwrap();
        Self {
            root,
            plan: crate::catalog::plan(&format!(
                r#"{{"schema_version":1,"module_id":"m","entries":[{entries}]}}"#
            ))
            .unwrap(),
        }
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn staging(&self) -> Staging<'static> {
        static BMK: [u8; 32] = [0x31; 32];
        Staging {
            bmk: &BMK,
            chunker_bmk_epoch0: &BMK,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: self.root.join("stage"),
        }
    }

    /// Capture with `objects` left for the folders, or without a limit.
    fn capture(&self, objects: Option<u64>, earlier: &mut Earlier) -> Result<Journal, StageError> {
        let _ = fs::remove_dir_all(self.root.join("stage"));
        let roots = CaptureRoots::data(&self.root);
        let needs = roots.filetree_pack_reserves(&self.plan).unwrap();
        let mut no_head = NoPublishedHead;
        let mut budgeted;
        let mut unlimited = NoPublishedHead;
        let head_maps: &mut dyn PageDbHeadMaps = match objects {
            Some(objects) => {
                let limit = objects + INDEX_PIECE_RESERVE;
                budgeted = BudgetedHeadMaps::new(
                    &mut no_head,
                    PageDbClosureBudget::new(limit, &BTreeMap::new(), needs).unwrap(),
                );
                &mut budgeted
            }
            None => &mut unlimited,
        };
        let mut n = 0u128;
        self.staging().capture_pass_with_faults(
            &self.plan,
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
            head_maps,
            CapturePass::All,
            earlier,
        )
    }

    fn objects_on_disk(&self) -> BTreeSet<String> {
        fs::read_dir(self.root.join("stage"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn paths<'j>(journal: &'j Journal, entry_id: &str) -> Vec<&'j str> {
    journal.entries[entry_id]
        .iter()
        .map(|item| item.path.as_str())
        .collect()
}

fn objects(items: &[StagedItem]) -> u64 {
    entry_closure(items)
        .map(|reference| reference.object_id)
        .collect::<BTreeSet<_>>()
        .len() as u64
}

fn pieces(journal: &Journal, path: &str) -> u64 {
    let item = journal.entries["m/files"]
        .iter()
        .find(|item| item.path == path)
        .unwrap();
    item.chunks.len() as u64
}

/// The names are in the opposite order of the sizes, so neither the order of the
/// walk nor that of the names can pass for the order of the sizes.
#[test]
fn only_the_largest_files_are_left_out() {
    let fixture = Fixture::new("largest", FOLDER);
    fixture.write("files/notes/plan.md", b"plan");
    fixture.write("files/z.txt", b"small");
    fixture.write("files/a-large.mov", &noise(1, 9 * MIB));
    fixture.write("files/b-middle.mov", &noise(2, 5 * MIB));
    fixture.write("files/c-smallest.mov", &noise(3, 2 * MIB));

    let all = fixture.capture(None, &mut Earlier::default()).unwrap();
    assert!(all.skip_reports.is_empty(), "{:?}", all.skip_reports);
    let total = objects(&all.entries["m/files"]);
    let (large, middle) = (pieces(&all, "a-large.mov"), pieces(&all, "b-middle.mov"));
    assert!(large > 1 && middle > 1, "{large} {middle}");

    for (room, kept, left_out) in [
        (
            total,
            &[
                "a-large.mov",
                "b-middle.mov",
                "c-smallest.mov",
                "notes/plan.md",
                "z.txt",
            ][..],
            None,
        ),
        (
            total - 1,
            &["b-middle.mov", "c-smallest.mov", "notes/plan.md", "z.txt"],
            Some("did not fit into the backup: 'a-large.mov'"),
        ),
        (
            total - large - 1,
            &["c-smallest.mov", "notes/plan.md", "z.txt"],
            Some("did not fit into the backup: 'a-large.mov', 'b-middle.mov'"),
        ),
        (
            1,
            &["notes/plan.md", "z.txt"],
            Some("did not fit into the backup: 'a-large.mov', 'b-middle.mov', 'c-smallest.mov'"),
        ),
    ] {
        let journal = fixture
            .capture(Some(room), &mut Earlier::default())
            .unwrap();
        assert_eq!(paths(&journal, "m/files"), kept, "room for {room}");
        assert_eq!(
            journal.skip_reports.get("m/files").map(Vec::as_slice),
            left_out
                .map(|reason| [(CaptureSkipCause::FilesOverBackupLimit, reason.to_owned())])
                .as_ref()
                .map(|reports| &reports[..]),
            "room for {room}"
        );
        let items = &journal.entries["m/files"];
        assert!(objects(items) <= room);
        // The pieces of a file that turned out not to fit are gone again.
        assert_eq!(
            fixture.objects_on_disk(),
            entry_closure(items)
                .map(|reference| hex(&reference.object_id))
                .collect()
        );
        for item in items {
            assert_eq!(
                fixture.staging().read_item(item).unwrap(),
                fs::read(fixture.root.join("files").join(&item.path)).unwrap()
            );
        }
    }
}

/// The same folder without the member still refuses the backup.
#[test]
fn a_folder_that_a_module_fills_is_still_refused_as_a_whole() {
    let fixture = Fixture::new("module", &FOLDER.replace(r#","filled_by_people":true"#, ""));
    fixture.write("files/small", b"small");
    fixture.write("files/large", &noise(1, 9 * MIB));
    let limit = 1;
    let refused = {
        let roots = CaptureRoots::data(&fixture.root);
        let needs = roots.filetree_pack_reserves(&fixture.plan).unwrap();
        assert_eq!(needs["m/files"].estimate, 1);
        let mut head = NoPublishedHead;
        let mut budgeted = BudgetedHeadMaps::new(
            &mut head,
            PageDbClosureBudget::new(limit, &BTreeMap::new(), needs).unwrap(),
        );
        let mut n = 0u128;
        fixture.staging().capture_pass_with_faults(
            &fixture.plan,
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
            &mut Earlier::default(),
        )
    };
    assert!(matches!(
        refused,
        Err(StageError::GenerationClosureOverCap(_))
    ));
}

fn folder_skip(journal: &Journal) -> &str {
    let [(CaptureSkipCause::FolderOverBackupLimit, reason)] =
        journal.skip_reports["m/files"].as_slice()
    else {
        panic!("{:?}", journal.skip_reports);
    };
    reason
}

#[test]
fn small_files_that_are_too_much_leave_the_last_copy() {
    let fixture = Fixture::new("packs", FOLDER);
    for index in 0..6 {
        fixture.write(&format!("files/{index}"), &noise(index, 900 * 1024));
    }
    fixture.write("files/video", &noise(9, 2 * MIB));

    let mut never = Earlier::default();
    let journal = fixture.capture(Some(2), &mut never).unwrap();
    assert!(!journal.entries.contains_key("m/files"));
    assert!(folder_skip(&journal).ends_with("; there is no earlier copy to keep"));
    assert_eq!(fixture.objects_on_disk(), BTreeSet::new());

    let mut kept = Earlier {
        copy: Some(vec![earlier_item(2)]),
        ..Default::default()
    };
    let journal = fixture.capture(Some(2), &mut kept).unwrap();
    assert_eq!(journal.entries["m/files"], [earlier_item(2)]);
    assert!(folder_skip(&journal).ends_with("; its last copy is kept"));
    assert!(kept.left_out.is_empty());

    let mut too_big = Earlier {
        copy: Some(vec![earlier_item(3)]),
        ..Default::default()
    };
    let journal = fixture.capture(Some(2), &mut too_big).unwrap();
    assert!(!journal.entries.contains_key("m/files"));
    assert!(folder_skip(&journal).ends_with("doesn't fit either and stays only there"));
    assert_eq!(too_big.left_out, ["m/files"]);
}

/// An entry that is empty only for want of room would replace the last copy.
#[test]
fn a_folder_of_which_nothing_fits_never_looks_empty() {
    let fixture = Fixture::new("videos", FOLDER);
    let empty = fixture.capture(Some(0), &mut Earlier::default()).unwrap();
    assert_eq!(empty.entries["m/files"], [], "it really is empty");
    assert!(empty.skip_reports.is_empty());

    fixture.write("files/.keep", b"");
    fixture.write("files/video", &noise(9, 2 * MIB));
    let mut earlier = Earlier {
        copy: Some(vec![earlier_item(1)]),
        ..Default::default()
    };
    let journal = fixture.capture(Some(1), &mut earlier).unwrap();
    assert_eq!(journal.entries["m/files"], [earlier_item(1)]);
    folder_skip(&journal);
}

/// A folder that vanished or can't be read also takes its last copy only if
/// that fits: refusing would cost everything else its backup.
#[test]
fn the_copy_of_an_unusable_folder_has_to_fit_too() {
    let fixture = Fixture::new("vanished", FOLDER);
    fs::remove_dir(fixture.root.join("files")).unwrap();
    for (room, stays) in [(2, true), (1, false)] {
        let mut earlier = Earlier {
            copy: Some(vec![earlier_item(2)]),
            ..Default::default()
        };
        let journal = fixture.capture(Some(room), &mut earlier).unwrap();
        assert_eq!(journal.entries.contains_key("m/files"), stays);
        assert_eq!(earlier.left_out.is_empty(), stays);
    }
}

#[test]
fn two_folders_share_the_room_in_the_order_of_their_ids() {
    let fixture = Fixture::new(
        "two",
        r#"{"entry_id":"m/b","class":"portable","mechanism":"filetree","path":"b","filled_by_people":true},
           {"entry_id":"m/a","class":"portable","mechanism":"filetree","path":"a","filled_by_people":true},
           {"entry_id":"m/z-module","class":"portable","mechanism":"filetree","path":"module"}"#,
    );
    fixture.write("module/state", b"state");
    for (folder, seed) in [("a", 1), ("b", 2)] {
        fixture.write(&format!("{folder}/note"), folder.as_bytes());
        fixture.write(&format!("{folder}/video"), &noise(seed, 2 * MIB));
    }
    let all = fixture.capture(None, &mut Earlier::default()).unwrap();
    let first = objects(&all.entries["m/a"]);
    // One object for the module, everything of the first folder, and only the
    // small file of the second one.
    let journal = fixture
        .capture(Some(1 + first + 1), &mut Earlier::default())
        .unwrap();
    assert_eq!(paths(&journal, "m/z-module"), ["state"]);
    assert_eq!(paths(&journal, "m/a"), ["note", "video"]);
    assert_eq!(paths(&journal, "m/b"), ["note"]);
    assert_eq!(
        journal.skip_reports.keys().collect::<Vec<_>>(),
        ["m/b"],
        "{:?}",
        journal.skip_reports
    );
}

#[test]
fn these_folders_have_the_last_pass_to_themselves() {
    let folder = |name: &str, more: &str| {
        format!(
            r#"{{"entry_id":"m/{name}","class":"portable","mechanism":"filetree","path":"{name}"{more}}}"#
        )
    };
    let plan = crate::catalog::plan(&format!(
        r#"{{"schema_version":1,"module_id":"m","entries":[{},{},{},{},
            {{"entry_id":"m/db","class":"portable","mechanism":"whole-db","path":"db"}},
            {{"entry_id":"m/pages","class":"portable","mechanism":"page-db","path":"p","writer_interaction":"read-transaction-live"}}]}}"#,
        folder("filled", r#","filled_by_people":true"#),
        folder(
            "filled-late",
            r#","filled_by_people":true,"capture":"after_databases""#
        ),
        folder("late", r#","capture":"after_databases""#),
        folder("ordinary", ""),
    ))
    .unwrap();
    let walked = FLEET_CAPTURE_PASSES.map(|pass| {
        plan.include
            .iter()
            .filter(|entry| pass.walks(entry))
            .map(|entry| entry.entry_id.as_str())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        walked,
        [
            vec!["m/db"],
            vec!["m/ordinary"],
            vec!["m/pages"],
            vec!["m/late"],
            vec!["m/filled", "m/filled-late"],
        ]
    );
}

/// A file can grow past the size of a pack member after the packs are planned.
#[test]
fn a_file_that_grows_during_the_capture_has_to_fit_as_a_large_one() {
    let fixture = Fixture::new("grows", FOLDER);
    fixture.write("files/grows", b"small");
    fixture.write("files/other", b"other");
    let grows = fixture.root.join("files/grows");
    between_filetree_passes::set(move |_| fs::write(&grows, noise(1, 5 * MIB)).unwrap());
    let journal = fixture.capture(Some(1), &mut Earlier::default());
    between_filetree_passes::clear();
    let journal = journal.unwrap();
    assert_eq!(paths(&journal, "m/files"), ["other"]);
    assert_eq!(
        journal.skip_reports["m/files"],
        [(
            CaptureSkipCause::FilesOverBackupLimit,
            "did not fit into the backup: 'grows'".to_owned()
        )]
    );
}

/// On the list of files, because macOS and Windows can't hold such names side by
/// side.
#[test]
fn the_first_of_the_same_names_is_backed_up() {
    let candidates = |paths: &[&str]| {
        paths
            .iter()
            .map(|path| (PathBuf::from("root").join(path), (*path).to_owned()))
            .collect::<Vec<_>>()
    };
    let (kept, left_out) = first_of_same_names(
        "m/files",
        candidates(&[
            "readme",
            "docs/plan.md",
            "docs/new/idea.md",
            "Docs/plan.md",
            "Docs/other.md",
            "README",
            "notes",
        ]),
    );
    assert_eq!(
        kept.iter()
            .map(|(_, path)| path.as_str())
            .collect::<Vec<_>>(),
        ["Docs/other.md", "Docs/plan.md", "README", "notes"]
    );
    // `docs/new/idea.md` has no twin, but restoring it would merge two folders
    // whose names differ, which a restore refuses.
    assert_eq!(
        left_out,
        candidates(&["docs/new/idea.md", "docs/plan.md", "readme"])
            .into_iter()
            .map(|(file, _)| file)
            .collect::<Vec<_>>()
    );
    crate::restore::validate_restore_item_paths(
        "m/files",
        kept.iter().map(|(_, path)| path.as_str()),
    )
    .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_pair_of_names_costs_only_the_second_file() {
    let fixture = Fixture::new("pair", FOLDER);
    fixture.write("files/Docs/plan.md", b"first");
    fixture.write("files/docs/plan.md", b"second");
    fixture.write("files/notes", b"notes");
    let journal = fixture.capture(None, &mut Earlier::default()).unwrap();
    assert_eq!(paths(&journal, "m/files"), ["Docs/plan.md", "notes"]);
    let [(CaptureSkipCause::NamePairLeftOut, reason)] = journal.skip_reports["m/files"].as_slice()
    else {
        panic!("{:?}", journal.skip_reports);
    };
    assert!(reason.ends_with(": 'docs/plan.md'"), "{reason}");

    let module = Fixture::new(
        "pair-module",
        &FOLDER.replace(r#","filled_by_people":true"#, ""),
    );
    module.write("files/Docs/plan.md", b"first");
    module.write("files/docs/plan.md", b"second");
    let mut earlier = Earlier {
        copy: Some(vec![earlier_item(1)]),
        ..Default::default()
    };
    let journal = module.capture(None, &mut earlier).unwrap();
    assert_eq!(journal.entries["m/files"], [earlier_item(1)]);
}

/// A person who put a link there expects its content in the backup.
#[cfg(unix)]
#[test]
fn links_are_reported() {
    let fixture = Fixture::new("links", FOLDER);
    fixture.write("elsewhere", b"not in the folder");
    fixture.write("files/note", b"note");
    std::os::unix::fs::symlink(
        fixture.root.join("elsewhere"),
        fixture.root.join("files/shortcut"),
    )
    .unwrap();
    let journal = fixture.capture(None, &mut Earlier::default()).unwrap();
    assert_eq!(paths(&journal, "m/files"), ["note"]);
    let [(CaptureSkipCause::NonRegularFilesystemEntry, reason)] =
        journal.skip_reports["m/files"].as_slice()
    else {
        panic!("{:?}", journal.skip_reports);
    };
    assert!(reason.contains("'shortcut'"), "{reason}");
}
