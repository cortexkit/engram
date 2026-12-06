use engram_core::{
    commit::ObjRef,
    envelope::ObjectType,
    restore::{OrderedReads, RestoreError},
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
};

type ReadObject = Arc<dyn Fn(&ObjRef, ObjectType) -> Result<Vec<u8>, RestoreError> + Send + Sync>;
type Job = (u64, ObjRef, ObjectType);
type Done = (u64, std::thread::Result<Result<Vec<u8>, RestoreError>>);

/// The pool behind a restore's rolling read-ahead: at most `width` threads,
/// started as reads are submitted, with results handed back in submit order.
/// The read-ahead keeps at most `width` reads started and unconsumed, so no
/// more plaintext than that waits here. Dropping the pool skips reads not yet
/// started and joins the running ones.
pub(crate) struct PoolReads {
    width: usize,
    read: ReadObject,
    jobs: Option<mpsc::Sender<Job>>,
    queue: Arc<Mutex<mpsc::Receiver<Job>>>,
    finished: mpsc::Sender<Done>,
    results: mpsc::Receiver<Done>,
    arrived: BTreeMap<u64, Result<Vec<u8>, RestoreError>>,
    submitted: u64,
    returned: u64,
    cancel: Arc<AtomicBool>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl PoolReads {
    pub(crate) fn new(width: usize, read: ReadObject) -> Self {
        let (jobs, queue) = mpsc::channel();
        let (finished, results) = mpsc::channel();
        Self {
            width: width.max(1),
            read,
            jobs: Some(jobs),
            queue: Arc::new(Mutex::new(queue)),
            finished,
            results,
            arrived: BTreeMap::new(),
            submitted: 0,
            returned: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            workers: Vec::new(),
        }
    }

    fn spawn_worker(&mut self) {
        let queue = Arc::clone(&self.queue);
        let finished = self.finished.clone();
        let cancel = Arc::clone(&self.cancel);
        let read = Arc::clone(&self.read);
        self.workers.push(std::thread::spawn(move || {
            crate::thread_protection::protect_current_thread("restore object read");
            loop {
                let job = queue.lock().expect("restore read queue").recv();
                let Ok((sequence, object, kind)) = job else {
                    break;
                };
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                // Report a panic to the consumer rather than leaving it
                // waiting for a result this worker cannot deliver.
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&object, kind)));
                if finished.send((sequence, result)).is_err() {
                    break;
                }
            }
        }));
    }
}

impl OrderedReads for PoolReads {
    fn submit(&mut self, object: ObjRef, object_type: ObjectType) {
        if self.workers.len() < self.width {
            self.spawn_worker();
        }
        self.jobs
            .as_ref()
            .expect("an open restore read queue")
            .send((self.submitted, object, object_type))
            .expect("restore read workers outlive the pool's queue");
        self.submitted += 1;
    }

    fn next(&mut self) -> Result<Vec<u8>, RestoreError> {
        assert!(
            self.returned < self.submitted,
            "a result was taken before its read"
        );
        let result = loop {
            if let Some(result) = self.arrived.remove(&self.returned) {
                break result;
            }
            let (sequence, result) = self
                .results
                .recv()
                .expect("the pool holds a sender for its results");
            match result {
                Ok(result) => {
                    self.arrived.insert(sequence, result);
                }
                Err(panic) => {
                    self.cancel.store(true, Ordering::Release);
                    std::panic::resume_unwind(panic);
                }
            }
        };
        self.returned += 1;
        result
    }
}

impl Drop for PoolReads {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        // Closing the queue ends every idle worker; a running read finishes
        // and is discarded. Join them all before the caller cleans up.
        drop(self.jobs.take());
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

/// Hand the writer completed reads as they arrive. A slot stays occupied
/// until the writer has consumed the bytes, so even a stalled writer cannot
/// leave a second window of slabs buffered behind it.
pub(super) fn read_while_consuming<R: Send, E>(
    count: usize,
    width: usize,
    read: impl Fn(usize) -> R + Sync,
    consume: &mut dyn FnMut(usize, R) -> Result<(), E>,
) -> Result<(), E> {
    let width = width.min(count);
    if width <= 1 {
        return (0..count).try_for_each(|index| consume(index, read(index)));
    }
    std::thread::scope(|scope| {
        let (jobs, pending) = mpsc::sync_channel(width);
        let (done, results) = mpsc::sync_channel(width);
        let pending = Arc::new(Mutex::new(pending));
        let cancel = Arc::new(AtomicBool::new(false));
        for _ in 0..width {
            let pending = Arc::clone(&pending);
            let cancel = Arc::clone(&cancel);
            let done = done.clone();
            let read = &read;
            scope.spawn(move || {
                crate::thread_protection::protect_current_thread("restore slab read");
                loop {
                    let index = pending.lock().expect("restore work queue").recv();
                    let Ok(index) = index else { break };
                    if cancel.load(Ordering::Acquire) {
                        break;
                    }
                    // Report panics to the consumer rather than leaving it
                    // waiting for an index the worker cannot deliver.
                    let result =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(index)));
                    if done.send((index, result)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(done);
        drop(pending);
        for index in 0..width {
            jobs.send(index).expect("initial restore slot");
        }

        let mut next = width;
        let result = (0..count).try_for_each(|_| {
            let (index, result) = results.recv().expect("one result per restore slot");
            match result {
                Ok(result) => consume(index, result)?,
                Err(panic) => {
                    cancel.store(true, Ordering::Release);
                    std::panic::resume_unwind(panic);
                }
            }
            if next != count {
                jobs.send(next).expect("released restore slot");
                next += 1;
            }
            Ok(())
        });
        cancel.store(true, Ordering::Release);
        drop(jobs);
        drop(results);
        // The scope joins every running read before the caller can clean up.
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::atomic::AtomicUsize, time::Duration};

    #[test]
    fn rolling_reads_stop_dispatch_and_join_peers_on_writer_failure() {
        let started = AtomicUsize::new(0);
        let finished = AtomicUsize::new(0);
        let result = read_while_consuming(
            24,
            8,
            |_| {
                started.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
                finished.fetch_add(1, Ordering::SeqCst);
            },
            &mut |_, ()| Err("writer failed"),
        );
        assert_eq!(result, Err("writer failed"));
        assert!((1..=8).contains(&started.load(Ordering::SeqCst)));
        assert_eq!(
            started.load(Ordering::SeqCst),
            finished.load(Ordering::SeqCst)
        );
    }

    fn object(id: u8) -> ObjRef {
        ObjRef {
            object_id: [id; 16],
            digest: [0; 32],
            raw_len: 1,
            wire_len: 1,
            wire_b3: [0; 32],
            key_epoch: 0,
            encoding_id: 0,
        }
    }

    #[test]
    fn pool_reads_return_in_submit_order_and_join_on_drop() {
        let started = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicUsize::new(0));
        let (counting_start, counting_finish) = (started.clone(), finished.clone());
        let mut pool = PoolReads::new(
            4,
            Arc::new(move |object: &ObjRef, _| {
                counting_start.fetch_add(1, Ordering::SeqCst);
                // Earlier objects take longer, so they complete last.
                let id = u64::from(object.object_id[0]);
                std::thread::sleep(Duration::from_millis(40 - 10 * id));
                counting_finish.fetch_add(1, Ordering::SeqCst);
                Ok(vec![object.object_id[0]])
            }),
        );
        for id in 0..4 {
            pool.submit(object(id), ObjectType::Chunk);
        }
        for id in 0..4 {
            assert_eq!(pool.next().unwrap(), vec![id]);
        }
        for id in 0..4 {
            pool.submit(object(id), ObjectType::Chunk);
        }
        drop(pool);
        assert_eq!(
            started.load(Ordering::SeqCst),
            finished.load(Ordering::SeqCst),
            "no read outlives the pool"
        );
    }
}
