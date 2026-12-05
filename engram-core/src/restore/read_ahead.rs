use super::{check_object_bytes, data_ref_parts, restore_bytes, RestoreError, SlabCache};
use crate::commit::{Item, ItemKind, ObjRef};
use crate::envelope::ObjectType;
use std::{iter::Peekable, rc::Rc};

type Request = (ObjRef, ObjectType);
type Buffered = Result<Rc<Vec<u8>>, RestoreError>;

/// Resolves a chunk ObjRef to verified plaintext (staging dir or cloud;
/// the engine re-verifies digests regardless — never trust the source).
pub trait ChunkSource {
    fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError>;

    /// Maximum number of independent objects to read ahead. A source that
    /// does not benefit from overlapping reads need not buffer any objects.
    fn read_ahead_width(&self) -> usize {
        1
    }

    /// Read independent objects in request order. Each result belongs to the
    /// corresponding request, including failures.
    fn fetch_batch(&self, objects: &[(ObjRef, ObjectType)]) -> Vec<Result<Vec<u8>, RestoreError>> {
        objects
            .iter()
            .map(|(object, kind)| self.fetch(object, *kind))
            .collect()
    }

    /// Fetch objects with bounded lookahead and hand off each result once.
    /// The consumer receives request indices and must accept completion order.
    /// No background read may outlive this call, including on consumer error.
    fn fetch_for_writer(
        &self,
        objects: &[(ObjRef, ObjectType)],
        consume: &mut ObjectConsumer<'_>,
    ) -> Result<(), RestoreError> {
        let width = self.read_ahead_width().max(1);
        for (window, group) in objects.chunks(width).enumerate() {
            let results = self.fetch_batch(group);
            assert_eq!(group.len(), results.len(), "one result per fetch request");
            for (position, result) in results.into_iter().enumerate() {
                consume(window * width + position, result)?;
            }
        }
        Ok(())
    }
}

pub type ObjectConsumer<'a> =
    dyn FnMut(usize, Result<Vec<u8>, RestoreError>) -> Result<(), RestoreError> + 'a;

/// Plan only reads the materializer will actually make, in its write order.
pub(super) fn data_requests<'a>(
    items: impl Iterator<Item = &'a Item> + 'a,
) -> impl Iterator<Item = Option<Request>> + 'a {
    items
        .filter(|item| !matches!(item.kind, ItemKind::Tombstone | ItemKind::Symlink))
        .flat_map(|item| {
            #[cfg(feature = "capture-db")]
            let page_db = super::page_map_tip(item).is_some();
            #[cfg(not(feature = "capture-db"))]
            let page_db = false;
            page_db.then_some(None).into_iter().chain(
                item.data.iter().filter(move |_| !page_db).map(|data| {
                    let (object, kind, _, _) = data_ref_parts(data);
                    Some((object.clone(), kind))
                }),
            )
        })
}

/// A window covers consecutive plan positions naming at most `width`
/// distinct references. Repeated pages or pack members don't consume slots.
/// Fetch results are retained only until the window has been consumed.
pub(super) struct ReadAhead<I: Iterator<Item = Option<Request>>> {
    plan: Peekable<I>,
    width: usize,
    remaining: usize,
    window: Vec<(Request, Option<Buffered>)>,
}

impl<I: Iterator<Item = Option<Request>>> ReadAhead<I> {
    pub(super) fn new(source: &dyn ChunkSource, plan: I) -> Self {
        Self {
            plan: plan.peekable(),
            width: source.read_ahead_width(),
            remaining: 0,
            window: Vec::new(),
        }
    }

    /// Leave no ordinary-item plaintext buffered during a page-db restore,
    /// which has a separate window and slab cache of its own.
    #[cfg(feature = "capture-db")]
    pub(super) fn page_db_boundary(&mut self, cache: &mut SlabCache) {
        if self.width > 1 {
            assert!(
                self.remaining == 0 && self.plan.next().is_some_and(|barrier| barrier.is_none())
            );
            self.window.clear();
            cache.slabs.clear();
        }
    }

    pub(super) fn next(
        &mut self,
        source: &dyn ChunkSource,
        cache: &SlabCache,
        object: &ObjRef,
        kind: ObjectType,
    ) -> Result<Option<Rc<Vec<u8>>>, RestoreError> {
        restore_bytes(object, self.next_verified(source, cache, object, kind))
    }

    /// Return the original fetch or validation error for callers such as
    /// cloud verification that distinguish transport failures from corruption.
    pub(super) fn next_verified(
        &mut self,
        source: &dyn ChunkSource,
        cache: &SlabCache,
        object: &ObjRef,
        kind: ObjectType,
    ) -> Result<Option<Rc<Vec<u8>>>, RestoreError> {
        if self.width <= 1 {
            return Ok(None);
        }
        if self.remaining == 0 {
            self.refill(source, cache);
        }
        self.remaining -= 1;
        let (_, result) = self
            .window
            .iter_mut()
            .find(|((reference, ty), _)| reference == object && *ty == kind)
            .expect("every consumed reference is in the ordered read-ahead plan");
        match result
            .as_ref()
            .expect("the materializer stops at a failed read")
        {
            Ok(bytes) => Ok(Some(Rc::clone(bytes))),
            Err(_) => result.take().expect("buffered failure").map(Some),
        }
    }

    fn refill(&mut self, source: &dyn ChunkSource, cache: &SlabCache) {
        self.window.clear();
        let mut misses = Vec::new();
        while let Some(Some(request)) = self.plan.peek() {
            if self.window.iter().any(|(key, _)| key == request) {
                self.remaining += 1;
                self.plan.next();
                continue;
            }
            if self.window.len() == self.width {
                break;
            }
            let cached = if request.1 == ObjectType::Slab {
                cache.slabs.iter().find(|cached| cached.slab == request.0)
            } else {
                None
            };
            let bytes = cached.map(|cached| Ok(Rc::clone(&cached.bytes)));
            let request = self.plan.next().unwrap().unwrap();
            if bytes.is_none() {
                misses.push(request.clone());
            }
            self.window.push((request, bytes));
            self.remaining += 1;
        }
        if !misses.is_empty() {
            let results = source.fetch_batch(&misses);
            assert_eq!(misses.len(), results.len(), "one result per fetch request");
            for (((object, _), pending), result) in self
                .window
                .iter_mut()
                .filter(|(_, value)| value.is_none())
                .zip(results)
            {
                *pending = Some(
                    result
                        .and_then(|bytes| check_object_bytes(object, bytes))
                        .map(Rc::new),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::DataRef;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Source {
        batches: RefCell<Vec<Vec<ObjRef>>>,
    }

    impl ChunkSource for Source {
        fn fetch(&self, object: &ObjRef, _kind: ObjectType) -> Result<Vec<u8>, RestoreError> {
            Ok(vec![object.object_id[0]; 3])
        }

        fn read_ahead_width(&self) -> usize {
            2
        }

        fn fetch_batch(&self, requests: &[Request]) -> Vec<Result<Vec<u8>, RestoreError>> {
            self.batches
                .borrow_mut()
                .push(requests.iter().map(|(object, _)| object.clone()).collect());
            requests
                .iter()
                .map(|(object, kind)| self.fetch(object, *kind))
                .collect()
        }
    }

    fn reference(id: u8) -> ObjRef {
        let (item, _) = super::super::tests::item_for("file", &[id; 3], [id; 16]);
        let DataRef::Whole { obj } = &item.data[0] else {
            unreachable!()
        };
        obj.clone()
    }

    #[test]
    fn bounded_window_checks_conflicting_references_in_plan_order() {
        let source = Source::default();
        let cache = SlabCache::default();
        let good = reference(1);
        let mut invalid = good.clone();
        invalid.digest[0] ^= 1;
        let outside = reference(2);
        let plan = [&good, &good, &invalid, &outside]
            .map(|object| Some((object.clone(), ObjectType::Chunk)));
        let mut ahead = ReadAhead::new(&source, plan.into_iter());

        for _ in 0..2 {
            let bytes = ahead
                .next(&source, &cache, &good, ObjectType::Chunk)
                .unwrap()
                .unwrap();
            assert_eq!(&**bytes, &[1; 3]);
        }
        assert!(matches!(
            ahead.next(&source, &cache, &invalid, ObjectType::Chunk),
            Err(RestoreError::ObjectCorrupt([1, ..]))
        ));
        assert_eq!(*source.batches.borrow(), vec![vec![good, invalid]]);
    }
}
