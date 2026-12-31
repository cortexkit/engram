//! Traffic generator for scripts/check-uploads-line.sh, not a CI unit test.

use std::io::{self, Write};
use std::sync::{Barrier, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::super::{cut_off::CutOffClient, Bytes};

const OBJECT_BYTES: usize = 512 * 1024;
const UPLOADERS: usize = 8;
const PROBE_EVERY: Duration = Duration::from_millis(250);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

static PACING_TRACE: OnceLock<Mutex<Vec<(Instant, String)>>> = OnceLock::new();

pub(super) fn record_pacing_sample(at: Instant, detail: impl FnOnce() -> String) {
    if let Some(trace) = PACING_TRACE.get() {
        trace.lock().unwrap().push((at, detail()));
    }
}

struct PageProbe {
    started: Instant,
    latency: Duration,
}

#[test]
#[ignore = "needs a shaped link in network namespaces"]
fn measure_uploads_on_a_shaped_line() {
    let url = std::env::var("ENGRAM_LINE_URL").unwrap();
    let duration = Duration::from_secs(
        std::env::var("ENGRAM_LINE_SECONDS")
            .unwrap()
            .parse()
            .unwrap(),
    );
    let giving_way = match std::env::var("ENGRAM_LINE_CLIENT").unwrap().as_str() {
        "new" => true,
        "previous" => false,
        _ => panic!("unknown upload client"),
    };
    let (upload, download) = match std::env::var("ENGRAM_LINE_TRAFFIC").unwrap().as_str() {
        "download" => (false, true),
        "upload" => (true, false),
        "both" => (true, true),
        _ => panic!("unknown traffic mix"),
    };
    let ramp_mbps = std::env::var("ENGRAM_LINE_RAMP_MBPS")
        .ok()
        .map_or(0.0, |value| value.parse::<f64>().unwrap());
    if std::env::var_os("ENGRAM_LINE_TRACE").is_some_and(|trace| trace == "1") {
        PACING_TRACE.get_or_init(Mutex::default);
    }

    let background = giving_way.then(|| CutOffClient::new().unwrap());
    if let Some(background) = &background {
        assert!(
            background.lane_ceiling() >= UPLOADERS,
            "TCP pacing is unavailable"
        );
    }
    let ordinary = crate::https::client_builder()
        .connect_timeout(super::CONNECT_TIMEOUT)
        .build()
        .unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let body = Bytes::from(vec![0; OBJECT_BYTES]);
    let start = Barrier::new(1 + if upload { UPLOADERS } else { 0 } + 2 * usize::from(download));
    let deadline = OnceLock::new();

    let (down, mut completions, mut probes) = std::thread::scope(|scope| {
        let lanes: Vec<_> = (0..if upload { UPLOADERS } else { 0 })
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    let mut completions = Vec::new();
                    while let Some(left) = deadline
                        .get()
                        .copied()
                        .and_then(|at: Instant| at.checked_duration_since(Instant::now()))
                    {
                        let success = if let Some(wire) = &background {
                            wire.send(wire.client().put(&url).timeout(left).body(body.clone()))
                                .is_some_and(|reply| reply.is_ok_and(|reply| reply.status == 200))
                        } else {
                            runtime.block_on(async {
                                match ordinary
                                    .put(&url)
                                    .timeout(left)
                                    .body(body.clone())
                                    .send()
                                    .await
                                {
                                    Ok(reply) if reply.status() == 200 => {
                                        reply.bytes().await.is_ok()
                                    }
                                    _ => false,
                                }
                            })
                        };
                        if success {
                            if ramp_mbps > 0.0 {
                                completions.push(Instant::now());
                            }
                        } else {
                            break;
                        }
                    }
                    completions
                })
            })
            .collect();
        let reader = download.then(|| {
            scope.spawn(|| {
                start.wait();
                let mut size = 0;
                runtime.block_on(async {
                    // Bound the entire read, not the time between chunks. Drop
                    // the response at the deadline instead of draining it.
                    let at = tokio::time::Instant::from_std(*deadline.get().unwrap());
                    let read = async {
                        let mut reader = ordinary.get(&url).send().await?.error_for_status()?;
                        while let Some(chunk) = reader.chunk().await? {
                            size += chunk.len();
                        }
                        Ok::<_, reqwest::Error>(())
                    };
                    if let Ok(Err(error)) = tokio::time::timeout_at(at, read).await {
                        panic!("download failed before the measurement ended: {error}");
                    }
                });
                size
            })
        });
        let probes = download.then(|| {
            scope.spawn(|| {
                let url = reqwest::Url::parse(&url).unwrap().join("/small").unwrap();
                start.wait();
                runtime.block_on(probe_pages(&ordinary, url, *deadline.get().unwrap()))
            })
        });
        deadline.set(Instant::now() + duration).unwrap();
        start.wait();
        let mut completions = Vec::new();
        for lane in lanes {
            completions.extend(lane.join().unwrap());
        }
        let down = reader.map_or(0, |reader| reader.join().unwrap());
        let probes = probes.map_or_else(Vec::new, |probe| probe.join().unwrap());
        (down, completions, probes)
    });
    let mbits = |bytes| bytes as f64 * 8.0 / duration.as_secs_f64() / 1_000_000.0;
    probes.sort_unstable_by_key(|probe| probe.latency);
    let ms = |time: Duration| time.as_secs_f64() * 1_000.0;
    let probe_ms = |percent| ms(percentile(&probes, percent));
    let started = *deadline.get().unwrap() - duration;
    writeln!(
        io::stdout(),
        "UPLOAD_LINE {:.3} {:.2} {:.2}",
        mbits(down),
        probe_ms(50),
        probe_ms(95),
    )
    .unwrap();

    if let Some(trace) = PACING_TRACE.get() {
        let mut out = io::stdout().lock();
        probes.sort_unstable_by_key(|probe| probe.started);
        for probe in &probes {
            writeln!(
                out,
                "UPLOAD_PAGE {:.1} {:.1}",
                ms(probe.started.duration_since(started)),
                ms(probe.latency)
            )
            .unwrap();
        }
        for (at, detail) in trace.lock().unwrap().iter() {
            if let Some(elapsed) = at.checked_duration_since(started) {
                writeln!(out, "UPLOAD_PACING {:.1} {detail}", ms(elapsed)).unwrap();
            }
        }
    }

    if ramp_mbps > 0.0 {
        completions.sort_unstable();
        let target = ramp_mbps * 0.8;
        let seconds = ramp_time(started, &completions, target);
        let result =
            seconds.map_or_else(|| "not reached".into(), |seconds| format!("{seconds:.2} s"));
        writeln!(
            io::stdout(),
            "UPLOAD_RAMP {target:.0} Mbit/s for a one-second window: {result}"
        )
        .unwrap();
    }
}

async fn probe_pages(
    client: &reqwest::Client,
    url: reqwest::Url,
    deadline: Instant,
) -> Vec<PageProbe> {
    let mut ticks = tokio::time::interval(PROBE_EVERY);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut requests = tokio::task::JoinSet::new();
    while ticks.tick().await.into_std() + PROBE_TIMEOUT < deadline {
        let client = client.clone();
        let url = url.clone();
        requests.spawn(async move {
            let started = Instant::now();
            let request = async {
                client
                    .get(url)
                    .header(reqwest::header::CONNECTION, "close")
                    .send()
                    .await?
                    .error_for_status()?
                    .bytes()
                    .await
            };
            let latency = match tokio::time::timeout(PROBE_TIMEOUT, request).await {
                Ok(Ok(body)) => {
                    assert_eq!(body.len(), 50 * 1024);
                    started.elapsed()
                }
                // A failed request is no better than a two-second timeout.
                _ => PROBE_TIMEOUT,
            };
            PageProbe { started, latency }
        });
    }
    let mut times = Vec::new();
    while let Some(time) = requests.join_next().await {
        times.push(time.unwrap());
    }
    assert!(
        !times.is_empty(),
        "the case didn't allow any small requests"
    );
    times
}

fn percentile(sorted: &[PageProbe], percent: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    sorted[(sorted.len() * percent).div_ceil(100) - 1].latency
}

fn ramp_time(start: Instant, completions: &[Instant], mbps: f64) -> Option<f64> {
    let window = Duration::from_secs(1);
    let mut first = 0;
    for (last, &end) in completions.iter().enumerate() {
        if end.duration_since(start) < window {
            continue;
        }
        while end.duration_since(completions[first]) > window {
            first += 1;
        }
        let bytes = (last - first + 1) * OBJECT_BYTES;
        if bytes as f64 * 8.0 / 1_000_000.0 >= mbps {
            return Some(end.duration_since(start).as_secs_f64());
        }
    }
    None
}
