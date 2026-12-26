//! Backup objects that one bring or restore needs again after reading others.

use engram_core::{
    commit::{Item, ItemKind, ObjRef},
    envelope::ObjectType,
    restore::{data_ref_parts, page_map_tip, RestoreError},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, PoisonError},
};

const KEPT_BYTES: usize = 32 * 1024 * 1024;

type Request = (ObjRef, ObjectType);

/// Keeps the contents of objects that a run reads more than once, up to a fixed
/// number of bytes. After renames and edits, the files of a small project lie in
/// their packs in any order. Read in the order of their names, they would
/// download the same few packs again for almost every file.
pub(crate) struct RepeatedReads {
    /// Each lock is held while its object is read, so that equal requests at
    /// the same time share one read.
    repeated: HashMap<Request, Mutex<()>>,
    limit: usize,
    kept: Mutex<Kept>,
}

#[derive(Default)]
struct Kept {
    bytes: usize,
    /// The one that was used longest ago comes first.
    objects: VecDeque<(Request, Arc<Vec<u8>>)>,
}

/// The objects that `items` are read from, in that order. A database that is
/// stored page by page has its own way of reading them.
pub(crate) fn object_requests<'a>(
    items: impl Iterator<Item = &'a Item>,
) -> impl Iterator<Item = (&'a ObjRef, ObjectType)> {
    items
        .filter(|item| {
            !matches!(item.kind, ItemKind::Tombstone | ItemKind::Symlink)
                && page_map_tip(item).is_none()
        })
        .flat_map(|item| &item.data)
        .map(|data| {
            let (object, kind, _, _) = data_ref_parts(data);
            (object, kind)
        })
}

impl RepeatedReads {
    /// `None` if a run with these requests never comes back to an object.
    pub(crate) fn of<'a>(
        requests: impl Iterator<Item = (&'a ObjRef, ObjectType)>,
    ) -> Option<Arc<Self>> {
        Self::with_limit(requests, KEPT_BYTES).map(Arc::new)
    }

    fn with_limit<'a>(
        requests: impl Iterator<Item = (&'a ObjRef, ObjectType)>,
        limit: usize,
    ) -> Option<Self> {
        let mut seen = HashSet::new();
        let mut repeated = HashMap::new();
        let mut previous = None;
        for request in requests {
            // The reader still has the object it has just read.
            if previous.replace(request) == Some(request) {
                continue;
            }
            if !seen.insert(request) {
                repeated.insert((request.0.clone(), request.1), Mutex::new(()));
            }
        }
        (!repeated.is_empty()).then(|| Self {
            repeated,
            limit,
            kept: Mutex::default(),
        })
    }

    /// The contents of `object`, from an earlier read or from `read`. An object
    /// is kept only after its contents matched the whole reference. `may_reuse`
    /// decides whether kept contents may still be used: the checks that `read`
    /// makes on its way don't run then.
    pub(super) fn fetch(
        &self,
        object: &ObjRef,
        kind: ObjectType,
        may_reuse: impl FnOnce() -> Result<(), RestoreError>,
        read: impl FnOnce() -> Result<Vec<u8>, RestoreError>,
    ) -> Result<Vec<u8>, RestoreError> {
        let request = (object.clone(), kind);
        let Some(reading) = self.repeated.get(&request) else {
            return read();
        };
        let _reading = reading.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bytes) = self.reuse(&request) {
            may_reuse()?;
            return Ok(bytes.to_vec());
        }
        let bytes = read()?;
        if bytes.len() as u64 == object.raw_len && *blake3::hash(&bytes).as_bytes() == object.digest
        {
            self.keep(request, &bytes);
        }
        Ok(bytes)
    }

    fn reuse(&self, request: &Request) -> Option<Arc<Vec<u8>>> {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let position = kept.objects.iter().position(|(have, _)| have == request)?;
        let hit = kept.objects.remove(position)?;
        let bytes = Arc::clone(&hit.1);
        kept.objects.push_back(hit);
        Some(bytes)
    }

    fn keep(&self, request: Request, bytes: &[u8]) {
        if bytes.len() > self.limit {
            return;
        }
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        while kept.bytes + bytes.len() > self.limit {
            let Some((_, oldest)) = kept.objects.pop_front() else {
                break;
            };
            kept.bytes -= oldest.len();
        }
        kept.bytes += bytes.len();
        kept.objects.push_back((request, Arc::new(bytes.to_vec())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::{
        commit::DataRef,
        restore::{ChunkSource, FileItemReader},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MEMBER: usize = 16;

    fn contents(id: u8) -> Vec<u8> {
        (0..=255u8)
            .flat_map(|member| [member ^ id; MEMBER])
            .collect()
    }

    fn object(id: u8) -> ObjRef {
        let bytes = contents(id);
        ObjRef {
            object_id: [id; 16],
            digest: *blake3::hash(&bytes).as_bytes(),
            raw_len: bytes.len() as u64,
            wire_len: 1,
            wire_b3: [0; 32],
            key_epoch: 0,
            encoding_id: 0,
        }
    }

    struct Source {
        repeated: RepeatedReads,
        reads: AtomicUsize,
    }

    impl ChunkSource for Source {
        fn fetch(&self, object: &ObjRef, kind: ObjectType) -> Result<Vec<u8>, RestoreError> {
            self.repeated.fetch(
                object,
                kind,
                || Ok(()),
                || {
                    self.reads.fetch_add(1, Ordering::SeqCst);
                    Ok(contents(object.object_id[0]))
                },
            )
        }
    }

    /// Five packs with 256 small files each. The names alternate between the
    /// packs, and the files are brought one after the other in that order.
    #[test]
    fn files_that_alternate_between_packs_read_each_pack_once() {
        let items: Vec<Item> = (0..256 * 5)
            .map(|index| {
                let (pack, member) = ((index % 5) as u8, index / 5);
                let offset = member * MEMBER;
                let bytes = &contents(pack)[offset..offset + MEMBER];
                Item {
                    path: format!("{index:04}"),
                    kind: ItemKind::File,
                    mode: 0o644,
                    digest: *blake3::hash(bytes).as_bytes(),
                    raw_len: MEMBER as u64,
                    data: vec![DataRef::Slice {
                        slab: object(pack),
                        offset: offset as u64,
                        len: MEMBER as u64,
                    }],
                    symlink_target: String::new(),
                }
            })
            .collect();
        let source = Source {
            repeated: RepeatedReads::with_limit(object_requests(items.iter()), KEPT_BYTES).unwrap(),
            reads: AtomicUsize::new(0),
        };
        let mut reader = FileItemReader::default();
        for item in &items {
            reader.copy(&source, item, &mut std::io::sink()).unwrap();
        }
        assert_eq!(source.reads.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn only_objects_that_come_back_are_kept_and_never_more_than_the_limit() {
        let objects = [1, 2, 3, 4].map(object);
        let order = [0, 0, 1, 2, 1, 3, 2];
        let requests = || order.map(|index| (&objects[index], ObjectType::Chunk));
        let size = contents(1).len();
        for (limit, expected) in [(2 * size, 5), (size, 7)] {
            let repeated = RepeatedReads::with_limit(requests().into_iter(), limit).unwrap();
            assert_eq!(repeated.repeated.len(), 2, "the first was read in a row");
            let source = Source {
                repeated,
                reads: AtomicUsize::new(0),
            };
            for (object, kind) in requests() {
                source.fetch(object, kind).unwrap();
                assert!(source.repeated.kept.lock().unwrap().bytes <= limit);
            }
            assert_eq!(source.reads.load(Ordering::SeqCst), expected);
        }
        assert!(RepeatedReads::of([(&objects[0], ObjectType::Chunk)].into_iter()).is_none());
    }

    #[test]
    fn neither_a_failed_read_nor_wrong_contents_are_kept() {
        let object = object(1);
        let other = self::object(2);
        let chunk = ObjectType::Chunk;
        let requests = [(&object, chunk), (&other, chunk), (&object, chunk)];
        let repeated = RepeatedReads::of(requests.into_iter()).unwrap();
        let fetch = |result: Result<Vec<u8>, RestoreError>| {
            repeated.fetch(&object, chunk, || Ok(()), || result)
        };
        assert!(fetch(Err(RestoreError::ObjectCorrupt([1; 16]))).is_err());
        assert_eq!(fetch(Ok(contents(2))).unwrap(), contents(2));
        assert_eq!(fetch(Ok(contents(1))).unwrap(), contents(1));
        // Kept now: the read that would fail doesn't run.
        let unread = || Err(RestoreError::ObjectCorrupt([1; 16]));
        assert_eq!(fetch(unread()).unwrap(), contents(1));
        // Another reference to the same object is another request.
        let mut conflicting = object.clone();
        conflicting.digest[0] ^= 1;
        assert!(repeated
            .fetch(&conflicting, chunk, || Ok(()), unread)
            .is_err());
        // When `may_reuse` fails, kept contents aren't used either.
        assert!(repeated
            .fetch(&object, chunk, || unread().map(|_: Vec<u8>| ()), unread)
            .is_err());
    }

    #[test]
    fn equal_requests_at_the_same_time_share_one_read() {
        let objects = [object(1), object(2)];
        let requests = [0, 1, 0].map(|index| (&objects[index], ObjectType::Chunk));
        let repeated = RepeatedReads::of(requests.into_iter()).unwrap();
        let reads = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    repeated
                        .fetch(
                            &objects[0],
                            ObjectType::Chunk,
                            || Ok(()),
                            || {
                                reads.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(std::time::Duration::from_millis(50));
                                Ok(contents(1))
                            },
                        )
                        .unwrap();
                });
            }
        });
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }
}
