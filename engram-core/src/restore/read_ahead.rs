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

    /// A pool that keeps up to `read_ahead_width` reads running while the
    /// caller consumes earlier results in order. `None` reads ahead in
    /// batches through `fetch_batch` instead.
    fn ordered_reads(&self) -> Option<Box<dyn OrderedReads>> {
        None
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

/// Reads that run on a pool owned by the source while the caller consumes
/// earlier results. Results come back in `submit` order. Dropping the pool
/// must stop dispatching and join every running read.
pub trait OrderedReads {
    /// Start reading one more object.
    fn submit(&mut self, object: ObjRef, object_type: ObjectType);

    /// The result of the oldest submitted read not yet returned, waiting for
    /// it if it is still running.
    fn next(&mut self) -> Result<Vec<u8>, RestoreError>;
}

/// Plan positions a rolling read-ahead may take from the plan beyond the
/// reads it has started. Positions that reuse an object (pack members of one
/// slab, a chunk repeated in a row) start no read, so this only bounds the
/// bookkeeping for very long runs of them.
const MAX_PENDING_POSITIONS: usize = 4096;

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
///
/// A source with an [`OrderedReads`] pool reads on a rolling queue instead:
/// at most `width` reads are started and not yet consumed, and each
/// consumption starts the next read before the caller writes, so a slow read
/// holds back only the reads behind it, never a whole window.
pub(super) struct ReadAhead<I: Iterator<Item = Option<Request>>> {
    plan: Peekable<I>,
    width: usize,
    remaining: usize,
    window: Vec<(Request, Option<Buffered>)>,
    rolling: Option<Rolling>,
}

struct Rolling {
    reads: Box<dyn OrderedReads>,
    /// Plan positions taken from the plan and not yet consumed, oldest
    /// first, each marked with whether it started a read.
    pending: std::collections::VecDeque<(Request, bool)>,
    /// Reads started and not yet consumed.
    outstanding: usize,
    /// The last object handed out, for the positions that reuse it.
    last: Option<(Request, Rc<Vec<u8>>)>,
}

impl<I: Iterator<Item = Option<Request>>> ReadAhead<I> {
    pub(super) fn new(source: &dyn ChunkSource, plan: I) -> Self {
        let width = source.read_ahead_width();
        Self {
            plan: plan.peekable(),
            width,
            remaining: 0,
            window: Vec::new(),
            rolling: (width > 1)
                .then(|| source.ordered_reads())
                .flatten()
                .map(|reads| Rolling {
                    reads,
                    pending: Default::default(),
                    outstanding: 0,
                    last: None,
                }),
        }
    }

    /// Leave no ordinary-item plaintext buffered during a page-db restore,
    /// which has a separate window and slab cache of its own.
    #[cfg(feature = "capture-db")]
    pub(super) fn page_db_boundary(&mut self, cache: &mut SlabCache) {
        if self.width > 1 {
            let rolling_idle = self.rolling.as_mut().is_none_or(|rolling| {
                rolling.last = None;
                rolling.pending.is_empty() && rolling.outstanding == 0
            });
            assert!(
                rolling_idle
                    && self.remaining == 0
                    && self.plan.next().is_some_and(|barrier| barrier.is_none())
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
        if self.rolling.is_some() {
            return self.next_rolling(cache, object, kind);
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

    /// Hand out the next plan position from the rolling queue, then start
    /// reads for the freed slots before the caller writes these bytes.
    fn next_rolling(
        &mut self,
        cache: &SlabCache,
        object: &ObjRef,
        kind: ObjectType,
    ) -> Result<Option<Rc<Vec<u8>>>, RestoreError> {
        self.top_up(cache);
        let rolling = self.rolling.as_mut().expect("rolling read-ahead");
        let (request, started) = rolling
            .pending
            .pop_front()
            .expect("every consumed reference is in the ordered read-ahead plan");
        assert!(
            request.0 == *object && request.1 == kind,
            "the materializer consumes the read-ahead plan in order"
        );
        let bytes = if started {
            rolling.outstanding -= 1;
            let read = rolling.reads.next();
            Rc::new(read.and_then(|bytes| check_object_bytes(object, bytes))?)
        } else {
            let cached = (kind == ObjectType::Slab)
                .then(|| cache.slabs.iter().find(|cached| cached.slab == *object))
                .flatten()
                .map(|cached| Rc::clone(&cached.bytes));
            match (&rolling.last, cached) {
                (Some((last, bytes)), _) if *last == request => Rc::clone(bytes),
                (_, Some(bytes)) => bytes,
                // A reused slab left the cache before its turn; the caller
                // reads it inline.
                _ => return Ok(None),
            }
        };
        rolling.last = Some((request, Rc::clone(&bytes)));
        self.top_up(cache);
        Ok(Some(bytes))
    }

    /// Take plan positions up to the next page-db barrier, starting a read
    /// for each one that does not reuse the object before it or a cached
    /// slab, while fewer than `width` started reads are unconsumed.
    fn top_up(&mut self, cache: &SlabCache) {
        let rolling = self.rolling.as_mut().expect("rolling read-ahead");
        while rolling.outstanding < self.width && rolling.pending.len() < MAX_PENDING_POSITIONS {
            let Some(Some(_)) = self.plan.peek() else {
                break;
            };
            let request = self.plan.next().flatten().expect("peeked request");
            let previous = rolling
                .pending
                .back()
                .map(|(previous, _)| previous)
                .or(rolling.last.as_ref().map(|(previous, _)| previous));
            let reuse = previous == Some(&request)
                || (request.1 == ObjectType::Slab
                    && (cache.slabs.iter().any(|cached| cached.slab == request.0)
                        || rolling
                            .pending
                            .iter()
                            .any(|(pending, _)| pending == &request)));
            if !reuse {
                rolling.reads.submit(request.0.clone(), request.1);
                rolling.outstanding += 1;
            }
            rolling.pending.push_back((request, !reuse));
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

    #[derive(Default)]
    struct ReadLog {
        submitted: Vec<u8>,
        outstanding: usize,
        most_outstanding: usize,
    }

    struct LoggedReads(Rc<RefCell<ReadLog>>, std::collections::VecDeque<ObjRef>);

    impl OrderedReads for LoggedReads {
        fn submit(&mut self, object: ObjRef, _: ObjectType) {
            let mut log = self.0.borrow_mut();
            log.submitted.push(object.object_id[0]);
            log.outstanding += 1;
            log.most_outstanding = log.most_outstanding.max(log.outstanding);
            self.1.push_back(object);
        }

        fn next(&mut self) -> Result<Vec<u8>, RestoreError> {
            self.0.borrow_mut().outstanding -= 1;
            let object = self.1.pop_front().expect("a submitted read");
            match object.object_id[0] {
                9 => Err(RestoreError::ObjectReadUnavailable(
                    crate::restore::ObjectReadError {
                        from: crate::restore::ObjectReadSource::Cloud,
                        object_id: object.object_id,
                        detail: "transport".into(),
                    },
                )),
                id => Ok(vec![id; 3]),
            }
        }
    }

    struct RollingSource(Rc<RefCell<ReadLog>>);

    impl ChunkSource for RollingSource {
        fn fetch(&self, _: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
            panic!("a rolling source reads only through its pool")
        }

        fn read_ahead_width(&self) -> usize {
            2
        }

        fn ordered_reads(&self) -> Option<Box<dyn OrderedReads>> {
            Some(Box::new(LoggedReads(
                Rc::clone(&self.0),
                Default::default(),
            )))
        }
    }

    #[test]
    fn rolling_reads_start_the_next_read_before_handing_out_bytes() {
        let log = Rc::new(RefCell::new(ReadLog::default()));
        let source = RollingSource(Rc::clone(&log));
        let cache = SlabCache::default();
        let ids = [1, 1, 2, 3, 4];
        let plan = ids.map(|id| Some((reference(id), ObjectType::Chunk)));
        let mut ahead = ReadAhead::new(&source, plan.into_iter());

        let first = ahead
            .next(&source, &cache, &reference(1), ObjectType::Chunk)
            .unwrap()
            .unwrap();
        assert_eq!(&**first, &[1; 3]);
        // Consuming the first read freed a slot, and the read for 3 started
        // before these bytes were handed out. The repeated 1 started none.
        assert_eq!(log.borrow().submitted, [1, 2, 3]);
        for id in [1, 2, 3, 4] {
            let bytes = ahead
                .next(&source, &cache, &reference(id), ObjectType::Chunk)
                .unwrap()
                .unwrap();
            assert_eq!(&**bytes, &[id; 3]);
        }
        assert_eq!(log.borrow().submitted, [1, 2, 3, 4]);
        assert_eq!(log.borrow().most_outstanding, 2);
        assert_eq!(log.borrow().outstanding, 0);
    }

    #[test]
    fn rolling_read_failure_is_returned_at_its_own_position() {
        let log = Rc::new(RefCell::new(ReadLog::default()));
        let source = RollingSource(Rc::clone(&log));
        let cache = SlabCache::default();
        let plan = [1, 9, 2].map(|id| Some((reference(id), ObjectType::Chunk)));
        let mut ahead = ReadAhead::new(&source, plan.into_iter());
        assert!(ahead
            .next(&source, &cache, &reference(1), ObjectType::Chunk)
            .unwrap()
            .is_some());
        assert!(matches!(
            ahead.next(&source, &cache, &reference(9), ObjectType::Chunk),
            Err(RestoreError::ObjectReadUnavailable(_))
        ));
    }
}
