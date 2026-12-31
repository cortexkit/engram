use super::{tests::*, *};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

#[derive(Clone, Default)]
struct CountedPacks {
    reads: Rc<RefCell<Vec<u8>>>,
    max_pending: Rc<std::cell::Cell<usize>>,
    ahead: bool,
    bad_pack: Option<(u8, bool)>,
}

struct QueuedPacks {
    source: CountedPacks,
    pending: VecDeque<Result<Vec<u8>, RestoreError>>,
}

fn pack(id: u8) -> Vec<u8> {
    (0..=127).flat_map(|member| [member ^ id; 4096]).collect()
}

impl ChunkSource for CountedPacks {
    fn fetch(&self, object: &ObjRef, kind: ObjectType) -> Result<Vec<u8>, RestoreError> {
        assert_eq!(kind, ObjectType::Slab);
        let id = object.object_id[0];
        self.reads.borrow_mut().push(id);
        let mut bytes = pack(id);
        if let Some((bad, corrupt)) = self.bad_pack {
            if id == bad && !corrupt {
                return Err(RestoreError::ObjectCorrupt(object.object_id));
            } else if id == bad {
                bytes[0] ^= 1;
            }
        }
        Ok(bytes)
    }

    fn read_ahead_width(&self) -> usize {
        if self.ahead {
            8
        } else {
            1
        }
    }

    fn ordered_reads(&self) -> Option<Box<dyn OrderedReads>> {
        Some(Box::new(QueuedPacks {
            source: self.clone(),
            pending: VecDeque::new(),
        }))
    }
}

impl OrderedReads for QueuedPacks {
    fn submit(&mut self, object: ObjRef, kind: ObjectType) {
        self.pending.push_back(self.source.fetch(&object, kind));
        let max = &self.source.max_pending;
        max.set(max.get().max(self.pending.len()));
    }

    fn next(&mut self) -> Result<Vec<u8>, RestoreError> {
        self.pending.pop_front().unwrap()
    }
}

fn restore_selected(
    id_order: impl IntoIterator<Item = u8>,
    source: &CountedPacks,
    fail_at: Option<usize>,
) {
    let root = tempdir("selected-packs");
    let lookup = (0..5)
        .map(|pack_id| {
            let (item, _) = item_for("pack", &pack(pack_id), [pack_id; 16]);
            let DataRef::Whole { obj } = item.data.into_iter().next().unwrap() else {
                unreachable!();
            };
            obj
        })
        .collect::<Vec<_>>();
    let mut targets = BTreeMap::new();
    let mut expected = Vec::new();
    let entries = id_order
        .into_iter()
        .enumerate()
        .map(|(index, pack_id)| {
            let member = (index / 2) as u8;
            let name = format!("file-{index:04}");
            let id = crate::repo_backup::selected_file_id(&index.to_string(), &name);
            targets.insert(id.clone(), root.join(&name));
            let bytes = [member ^ pack_id; 4096];
            expected.push(bytes);
            let (mut item, _) = item_for(&name, &bytes, [pack_id; 16]);
            item.data = vec![DataRef::Slice {
                slab: lookup[usize::from(pack_id)].clone(),
                offset: u64::from(member) * 4096,
                len: 4096,
            }];
            entry(&id, vec![item])
        })
        .collect::<Vec<_>>();
    let run = RestoreRun {
        scratch_dirs: Default::default(),
        targets,
        work_dir: root.join("work"),
        source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let mut journal = MemJournal::default();
    let result = run.prepare(&entries, &mut journal);
    let prepared = if let Some(index) = fail_at {
        let failed = &entries[index];
        assert!(
            matches!(result, Err(RestoreError::PackedFileRead { entry_id, path, source })
            if entry_id == failed.entry_id && path == failed.items[0].path
                && matches!(*source, RestoreError::ObjectCorrupt(_)))
        );
        assert!(!run.temp_root(&failed.entry_id).unwrap().exists());
        index
    } else {
        result.unwrap();
        entries.len()
    };
    assert_eq!(journal.states().len(), prepared);
    for (entry, expected) in entries.iter().take(prepared).zip(expected) {
        let id = &entry.entry_id;
        assert_eq!(journal.states()[id], RestoreState::Prepared);
        assert_eq!(fs::read(run.temp_root(id).unwrap()).unwrap(), expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_selected_packs_read_hot_and_cold_packs_once() {
    let source = CountedPacks {
        ahead: true,
        ..Default::default()
    };
    restore_selected((0..256).map(|index| (index % 2) as u8), &source, None);
    let reads = source.reads.borrow();
    assert_eq!(reads.len(), 2, "pack requests");
    assert_eq!(*reads, [0, 1]);
    assert_eq!(source.max_pending.get(), 2, "pack reads started ahead");
}

#[test]
fn restore_selected_packs_evict_the_oldest_of_four_packs() {
    let source = CountedPacks::default();
    restore_selected([0, 1, 2, 3, 4, 0, 4], &source, None);
    assert_eq!(*source.reads.borrow(), [0, 1, 2, 3, 4, 0]);
}

#[test]
fn restore_selected_packs_report_the_file_that_needs_a_bad_pack() {
    for corrupt in [false, true] {
        let source = CountedPacks {
            ahead: true,
            bad_pack: Some((1, corrupt)),
            ..Default::default()
        };
        restore_selected([0, 1, 0], &source, Some(1));
        restore_selected([0, 0, 1], &source, Some(2));
        assert_eq!(*source.reads.borrow(), [0, 1, 0, 1]);
    }
}
