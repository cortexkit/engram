use engram_worker_harness::{runtime_or_skip, WorkerHarness};
use std::{sync::Barrier, thread, time::Instant};

#[test]
fn parallel_restarts_use_kernel_allocated_inspectors() {
    let Some(wrangler) = runtime_or_skip() else {
        return;
    };
    let workers = 4;
    let rounds = 5;
    let barrier = Barrier::new(workers);
    let harnesses: Vec<_> = (0..workers)
        .map(|_| WorkerHarness::start(wrangler.clone(), &[]).expect("start runtime"))
        .collect();
    thread::scope(|scope| {
        let threads: Vec<_> = harnesses
            .into_iter()
            .enumerate()
            .map(|(worker, mut harness)| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for round in 0..rounds {
                        let started = Instant::now();
                        harness.restart().expect("restart runtime under load");
                        eprintln!(
                            "parallel restart worker={worker} round={round} elapsed_ms={}",
                            started.elapsed().as_millis()
                        );
                    }
                    let log = harness.logs();
                    let starts: Vec<_> = log
                        .lines()
                        .filter(|line| {
                            line.contains(" workerd pid ") && line.contains(" starting: ")
                        })
                        .collect();
                    assert_eq!(starts.len(), rounds + 1, "{log}");
                    // A released, fixed inspector port can be claimed by
                    // Miniflare's loopback server during the next start. Port 0
                    // lets workerd bind atomically, even across parallel tests.
                    for start in starts {
                        assert!(
                            start.contains("--inspector-addr=127.0.0.1:0 "),
                            "inspector was not kernel-allocated: {start}"
                        );
                    }
                    assert_eq!(engram_worker_harness::worker_build_invocations(), 1);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    });
}
