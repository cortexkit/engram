use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use engram_module::upload_socket::{set_pacing_rate as set_rate, tcp_info, TcpInfo};
use tokio::net::TcpSocket;

use super::Priority;

const SAMPLE: Duration = Duration::from_millis(100);
const HISTORY: Duration = Duration::from_secs(120);
const QUEUE_LIMIT: Duration = Duration::from_millis(40);
const EARLY_QUEUE: Duration = Duration::from_millis(10);
const MIN_DELIVERY_SAMPLE: u64 = 64 * 1024;
const FLOOR: u32 = 64 * 1024;
const START: u32 = 512 * 1024;
const INCREASE: u32 = 64 * 1024;

struct Delay {
    rtt: Duration,
    baseline: Duration,
}

struct Sample<'a> {
    delays: &'a [Delay],
    sending_rate: u64,
    delivered_rate: Option<u64>,
    window: DeliveryWindow,
}

#[derive(Clone, Copy, Default)]
struct DeliveryWindow {
    sent: u64,
    acked: u64,
}

impl DeliveryWindow {
    fn falling_behind(self) -> bool {
        self.sent >= MIN_DELIVERY_SAMPLE && u128::from(self.acked) * 10 < u128::from(self.sent) * 9
    }

    fn add(&mut self, other: Self) {
        self.sent = self.sent.saturating_add(other.sent);
        self.acked = self.acked.saturating_add(other.acked);
    }

    fn since(self, earlier: Self) -> Option<Self> {
        Some(Self {
            sent: self.sent.checked_sub(earlier.sent)?,
            acked: self.acked.checked_sub(earlier.acked)?,
        })
    }

    fn observe(previous: &mut Option<Self>, info: &TcpInfo) -> Option<Self> {
        // Compare equal sampling windows and the same set of sockets. Don't
        // count a socket that wasn't established at both ends of the window.
        let current = if info.established {
            info.bytes_sent
                .zip(info.bytes_acked)
                .map(|(sent, acked)| Self { sent, acked })
        } else {
            None
        };
        let earlier = std::mem::replace(previous, current);
        current?.since(earlier?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Startup,
    Draining,
    Probe,
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    Grow,
    Hold,
    Cut(Duration),
}

fn decide(
    rate: u32,
    phase: Phase,
    last_cut: (Duration, Duration),
    sample: Sample<'_>,
) -> (u32, Phase, Change) {
    let (since_cut, previous_rtt) = last_cut;
    let falling_behind = sample.window.falling_behind();
    let queued_rtt = sample
        .delays
        .iter()
        .filter(|delay| {
            let extra = delay.rtt.saturating_sub(delay.baseline);
            extra > QUEUE_LIMIT || (extra > EARLY_QUEUE && falling_behind)
        })
        .map(|delay| delay.rtt)
        .max();
    match queued_rtt {
        Some(rtt) if phase != Phase::Draining && since_cut >= rtt.max(previous_rtt) => {
            let cut = sample.delivered_rate.map_or(rate / 2, |delivered| {
                (delivered.saturating_mul(4) / 5).min(u64::from(rate)) as u32
            });
            (cut.max(FLOOR), Phase::Draining, Change::Cut(rtt))
        }
        Some(_) => (rate, phase, Change::Hold),
        None if sample.delays.is_empty() => (rate, phase, Change::Hold),
        None if phase == Phase::Startup
            && sample.sending_rate.saturating_mul(2) < u64::from(rate) =>
        {
            (rate, phase, Change::Hold)
        }
        None => {
            let (step, next) = if phase == Phase::Startup {
                (rate / 4, Phase::Startup)
            } else {
                ((rate / 50).max(INCREASE), Phase::Probe)
            };
            // u32::MAX is the kernel's sentinel for unlimited pacing.
            (
                rate.saturating_add(step).min(u32::MAX - 1),
                next,
                Change::Grow,
            )
        }
    }
}

fn share(rate: u32, count: usize, index: usize) -> u32 {
    let count = count as u32;
    (rate / count + u32::from((index as u32) < rate % count)).max(1)
}

#[derive(Default)]
struct Baseline(VecDeque<(Instant, Duration)>);

impl Baseline {
    fn observe(&mut self, now: Instant, rtt: Duration) -> Duration {
        while self
            .0
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= HISTORY)
        {
            self.0.pop_front();
        }
        // A more recent, lower observation outlives and supersedes a higher one.
        while self.0.back().is_some_and(|(_, earlier)| *earlier >= rtt) {
            self.0.pop_back();
        }
        self.0.push_back((now, rtt));
        self.0[0].1
    }
}

pub(super) struct Pacing(Arc<Mutex<Controller>>);

struct OpenSocket {
    fd: OwnedFd,
    priority: Weak<Priority>,
    baseline: Baseline,
    previous_sent: u64,
    previous_delivery: Option<DeliveryWindow>,
}

struct Controller {
    sockets: HashMap<u64, OpenSocket>,
    next_id: u64,
    rate: u32,
    phase: Phase,
    sampled_at: Option<Instant>,
    last_cut: Option<(Instant, Duration)>,
}

impl Pacing {
    pub(super) fn shared() -> Self {
        // Overlapping backup and chat uploads share one rate. Only a live
        // upload holds it, so the next run starts without stale route estimates.
        static LIVE: Mutex<Weak<Mutex<Controller>>> = Mutex::new(Weak::new());
        let mut live = LIVE.lock().unwrap();
        let state = live.upgrade().unwrap_or_else(|| {
            let state = Arc::new(Mutex::new(Controller {
                sockets: HashMap::new(),
                next_id: 0,
                rate: START,
                phase: Phase::Startup,
                sampled_at: None,
                last_cut: None,
            }));
            *live = Arc::downgrade(&state);
            state
        });
        Self(state)
    }

    pub(super) fn sample_while_running(priority: &Arc<Priority>) {
        let priority = Arc::downgrade(priority);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SAMPLE).await;
                let Some(priority) = priority.upgrade() else {
                    break;
                };
                priority.linux.0.lock().unwrap().sample(Instant::now());
            }
        });
    }

    pub(super) fn register(
        &self,
        socket: &TcpSocket,
        priority: &Arc<Priority>,
    ) -> io::Result<Registration> {
        let fd = socket.as_fd().try_clone_to_owned()?;
        let mut state = self.0.lock().unwrap();
        let id = state.next_id;
        state.next_id += 1;
        // Apply the cap before connect and before a single byte can be queued.
        set_rate(fd.as_fd(), share(state.rate, state.sockets.len() + 1, 0))?;
        state.sockets.insert(
            id,
            OpenSocket {
                fd,
                priority: Arc::downgrade(priority),
                baseline: Baseline::default(),
                previous_sent: 0,
                previous_delivery: None,
            },
        );
        state.apply_rates();
        Ok(Registration {
            state: Arc::clone(&self.0),
            id,
        })
    }
}

impl Controller {
    fn sample(&mut self, now: Instant) {
        if self
            .sampled_at
            .is_some_and(|last| now.duration_since(last) < SAMPLE)
        {
            return;
        }
        let elapsed = self
            .sampled_at
            .replace(now)
            .map_or(SAMPLE, |last| now.duration_since(last));
        let mut delays = Vec::new();
        let mut bytes_sent = 0u64;
        let mut delivered_rate: Option<u64> = None;
        let mut window = DeliveryWindow::default();
        for socket in self.sockets.values_mut() {
            match tcp_info(socket.fd.as_fd()) {
                Ok(info) => {
                    if let Some(delta) =
                        DeliveryWindow::observe(&mut socket.previous_delivery, &info)
                    {
                        window.add(delta);
                    }
                    let sent = info.bytes_sent.or(info.bytes_acked).map_or(0, |total| {
                        let sent = total.saturating_sub(socket.previous_sent);
                        socket.previous_sent = total;
                        sent
                    });
                    bytes_sent = bytes_sent.saturating_add(sent);
                    // Idle pooled connections retain their last round-trip
                    // time, which is not evidence of current congestion. Data
                    // waiting for its pacing timer may not be unacknowledged yet.
                    let active = sent > 0 || info.unacked > 0 || info.not_sent.unwrap_or(0) > 0;
                    if info.rtt_us == 0 || (!active && !socket.baseline.0.is_empty()) {
                        continue;
                    }
                    let rtt = Duration::from_micros(u64::from(info.rtt_us));
                    let baseline = socket.baseline.observe(now, rtt);
                    if active {
                        delays.push(Delay { rtt, baseline });
                        if let Some(rate) = info.delivery_rate {
                            delivered_rate = Some(delivered_rate.unwrap_or(0).saturating_add(rate));
                        }
                    }
                }
                Err(error) => {
                    socket.previous_delivery = None;
                    socket.refused(&error);
                }
            }
        }
        let last_cut = self
            .last_cut
            .map_or((Duration::MAX, Duration::ZERO), |(last, rtt)| {
                (now.duration_since(last), rtt)
            });
        let sending_rate = bytes_sent.saturating_mul(1_000_000_000) / (elapsed.as_nanos() as u64);
        let (rate, phase, change) = decide(
            self.rate,
            self.phase,
            last_cut,
            Sample {
                delays: &delays,
                sending_rate,
                delivered_rate,
                window,
            },
        );
        #[cfg(test)]
        super::super::line_measurement::record_pacing_sample(now, || {
            let worst = delays
                .iter()
                .max_by_key(|delay| delay.rtt.saturating_sub(delay.baseline));
            let (rtt, baseline) = worst.map_or((0.0, 0.0), |delay| {
                (
                    delay.rtt.as_secs_f64() * 1000.0,
                    delay.baseline.as_secs_f64() * 1000.0,
                )
            });
            let mbits = |bytes| bytes as f64 * 8.0 / 1_000_000.0;
            let delivered =
                delivered_rate.map_or_else(|| "n/a".into(), |rate| format!("{:.2}", mbits(rate)));
            format!("cap {:.2} -> {:.2}, sent {:.2}, delivered {delivered} Mbit/s; window sent {}, acknowledged {} bytes; RTT {rtt:.1}, baseline {baseline:.1}, extra {:.1} ms; {phase:?}",
                mbits(u64::from(self.rate)), mbits(u64::from(rate)), mbits(sending_rate), window.sent, window.acked, rtt - baseline)
        });
        if let Change::Cut(rtt) = change {
            self.last_cut = Some((now, rtt));
        }
        self.rate = rate;
        self.phase = phase;
        self.apply_rates();
    }

    fn apply_rates(&self) {
        let count = self.sockets.len();
        for (index, socket) in self.sockets.values().enumerate() {
            let rate = if socket.priority.upgrade().is_some_and(|p| p.unavailable()) {
                u32::MAX
            } else {
                share(self.rate, count, index)
            };
            if let Err(error) = set_rate(socket.fd.as_fd(), rate) {
                socket.refused(&error);
            }
        }
    }
}

impl OpenSocket {
    fn refused(&self, error: &io::Error) {
        if let Some(priority) = self.priority.upgrade() {
            priority.refused(error);
        }
    }
}

pub(in super::super) struct Registration {
    state: Arc<Mutex<Controller>>,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        state.sockets.remove(&self.id);
        state.apply_rates();
    }
}

pub(super) fn probe(socket: &TcpSocket) -> io::Result<()> {
    set_rate(socket.as_fd(), START)?;
    tcp_info(socket.as_fd()).map(|_| ())
}

#[cfg(test)]
mod tests;
