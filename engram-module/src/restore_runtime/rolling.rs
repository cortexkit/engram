use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc, Mutex,
};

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
}
