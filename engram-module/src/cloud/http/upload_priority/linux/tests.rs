use super::*;

const NO_CUT: (Duration, Duration) = (Duration::MAX, Duration::ZERO);

fn delay(baseline: u64, rtt: u64) -> Delay {
    Delay {
        baseline: Duration::from_millis(baseline),
        rtt: Duration::from_millis(rtt),
    }
}

fn sample(delays: &[Delay]) -> Sample<'_> {
    Sample {
        delays,
        sending_rate: u64::from(START),
        delivered_rate: None,
        window: DeliveryWindow::default(),
    }
}

fn feedback(delays: &[Delay], sent: u64, acked: u64) -> Sample<'_> {
    Sample {
        delays,
        sending_rate: sent * 10,
        delivered_rate: Some(acked * 10),
        window: DeliveryWindow { sent, acked },
    }
}

#[test]
fn grows_by_a_quarter_at_start_when_the_uplink_is_busy() {
    assert_eq!(
        decide(START, Phase::Startup, NO_CUT, sample(&[delay(20, 60)])),
        (START * 5 / 4, Phase::Startup, Change::Grow)
    );
    assert_eq!(
        decide(START, Phase::Startup, NO_CUT, sample(&[])),
        (START, Phase::Startup, Change::Hold)
    );
}

#[test]
fn startup_holds_while_less_than_half_the_rate_is_used() {
    let delays = [delay(20, 20)];
    let half = u64::from(START / 2);
    let measured = |sending_rate| Sample {
        sending_rate,
        ..sample(&delays)
    };
    assert_eq!(
        decide(START, Phase::Startup, NO_CUT, measured(half - 1)),
        (START, Phase::Startup, Change::Hold)
    );
    assert_eq!(
        decide(START, Phase::Startup, NO_CUT, measured(half)),
        (START * 5 / 4, Phase::Startup, Change::Grow)
    );
}

#[test]
fn one_queued_connection_halves_the_whole_limit_without_a_delivery_sample() {
    assert_eq!(
        decide(
            START,
            Phase::Probe,
            NO_CUT,
            sample(&[delay(30, 30), delay(20, 61)])
        ),
        (
            START / 2,
            Phase::Draining,
            Change::Cut(Duration::from_millis(61))
        )
    );
}

#[test]
fn reduces_to_eighty_percent_of_the_measured_delivery_rate() {
    let delays = [delay(20, 70)];
    let measured = Sample {
        delivered_rate: Some(400_000),
        ..sample(&delays)
    };
    assert_eq!(
        decide(START, Phase::Startup, NO_CUT, measured),
        (
            320_000,
            Phase::Draining,
            Change::Cut(Duration::from_millis(70))
        )
    );
}

#[test]
fn rising_delay_and_a_delivery_shortfall_cut_earlier_in_startup() {
    let delays = [Delay {
        baseline: Duration::from_millis(20),
        rtt: Duration::from_micros(32_700),
    }];
    // At 0.910 s: cap 25.00 Mbit/s, sent 24.80, delivered 18.95.
    let measured = feedback(&delays, 310_000, 236_875);
    assert_eq!(
        decide(3_125_000, Phase::Startup, NO_CUT, measured),
        (
            1_895_000,
            Phase::Draining,
            Change::Cut(Duration::from_micros(32_700))
        )
    );
}

#[test]
fn rising_delay_cuts_the_later_probe_only_once_delivery_falls_behind() {
    // The first two samples still deliver at least 90%, although the delay rises.
    for (rtt_us, cap, sent, acked) in [
        (31_300, 2_772_500, 228_750, 235_500),
        (37_100, 2_837_500, 251_500, 229_000),
    ] {
        let delays = [Delay {
            baseline: Duration::from_millis(20),
            rtt: Duration::from_micros(rtt_us),
        }];
        assert_eq!(
            decide(cap, Phase::Probe, NO_CUT, feedback(&delays, sent, acked)).2,
            Change::Grow
        );
    }
    // At 9.715 s: cap 23.22 Mbit/s, sent 21.95, delivered 18.44.
    let delays = [delay(20, 45)];
    assert_eq!(
        decide(
            2_902_500,
            Phase::Probe,
            NO_CUT,
            feedback(&delays, 274_375, 230_500)
        ),
        (
            1_844_000,
            Phase::Draining,
            Change::Cut(Duration::from_millis(45))
        )
    );
}

#[test]
fn thirty_ms_of_jitter_is_not_a_queue_if_delivery_keeps_up() {
    let delays = [delay(20, 50)];
    for acked in [90_000, 100_000] {
        assert_eq!(
            decide(
                START,
                Phase::Probe,
                NO_CUT,
                feedback(&delays, 100_000, acked)
            ),
            (START + INCREASE, Phase::Probe, Change::Grow)
        );
    }
}

#[test]
fn ack_lag_does_not_cut_a_growing_long_line_without_a_queue() {
    let delays = [delay(200, 209)];
    assert_eq!(
        decide(
            1_000_000,
            Phase::Startup,
            NO_CUT,
            feedback(&delays, 100_000, 80_000)
        ),
        (1_250_000, Phase::Startup, Change::Grow)
    );
}

#[test]
fn a_short_window_has_too_few_packets_to_signal_an_early_cut() {
    let delays = [delay(20, 45)];
    assert_eq!(
        decide(
            START,
            Phase::Probe,
            NO_CUT,
            feedback(&delays, MIN_DELIVERY_SAMPLE - 1, 0)
        )
        .2,
        Change::Grow
    );
    assert_eq!(
        decide(
            START,
            Phase::Probe,
            NO_CUT,
            feedback(&delays, MIN_DELIVERY_SAMPLE, 0)
        )
        .2,
        Change::Cut(Duration::from_millis(45))
    );
}

#[test]
fn the_window_counters_skip_connections_that_open_or_close_between_samples() {
    let info = |established, sent, acked| TcpInfo {
        established,
        rtt_us: 0,
        unacked: 0,
        not_sent: None,
        bytes_sent: Some(sent),
        bytes_acked: Some(acked),
        delivery_rate: None,
    };
    let mut previous = None;
    assert!(DeliveryWindow::observe(&mut previous, &info(false, 0, 0)).is_none());
    assert!(DeliveryWindow::observe(&mut previous, &info(true, 100_000, 40_000)).is_none());
    let whole_window =
        DeliveryWindow::observe(&mut previous, &info(true, 250_000, 130_000)).unwrap();
    assert_eq!((whole_window.sent, whole_window.acked), (150_000, 90_000));
    assert!(DeliveryWindow::observe(&mut previous, &info(false, 300_000, 250_000)).is_none());
}

#[test]
fn holds_until_the_queue_drains_then_probes_more_slowly() {
    assert_eq!(
        decide(START, Phase::Draining, NO_CUT, sample(&[delay(20, 100)])),
        (START, Phase::Draining, Change::Hold)
    );
    assert_eq!(
        decide(START, Phase::Draining, NO_CUT, sample(&[delay(20, 60)])),
        (START + 64 * 1024, Phase::Probe, Change::Grow)
    );
    let rate = 4_000_000;
    assert_eq!(
        decide(rate, Phase::Probe, NO_CUT, sample(&[delay(20, 30)])),
        (4_080_000, Phase::Probe, Change::Grow)
    );
}

#[test]
fn cuts_at_most_once_per_round_trip() {
    let delays = [delay(50, 180), delay(5, 65)];
    let since = |ms| (Duration::from_millis(ms), Duration::ZERO);
    assert_eq!(
        decide(START, Phase::Probe, since(179), sample(&delays)),
        (START, Phase::Probe, Change::Hold)
    );
    assert_eq!(
        decide(START, Phase::Probe, since(180), sample(&delays)),
        (
            START / 2,
            Phase::Draining,
            Change::Cut(Duration::from_millis(180))
        )
    );
    assert_eq!(
        decide(
            START,
            Phase::Probe,
            (Duration::from_millis(100), Duration::from_millis(180)),
            sample(&delays[1..])
        ),
        (START, Phase::Probe, Change::Hold)
    );
}

#[test]
fn connections_share_one_limit_instead_of_getting_one_each() {
    let cap = START + 1;
    let rates: Vec<_> = (0..8).map(|index| share(cap, 8, index)).collect();
    assert_eq!(
        rates,
        [65537, 65536, 65536, 65536, 65536, 65536, 65536, 65536]
    );
    assert_eq!(rates.iter().sum::<u32>(), cap);
}

#[test]
fn repeated_cuts_cannot_starve_uploads() {
    assert_eq!(
        decide(FLOOR + 1, Phase::Probe, NO_CUT, sample(&[delay(10, 100)])),
        (
            64 * 1024,
            Phase::Draining,
            Change::Cut(Duration::from_millis(100))
        )
    );
}

#[test]
fn learns_a_higher_route_baseline_after_two_minutes() {
    let mut baseline = Baseline::default();
    let now = Instant::now();
    let old = Duration::from_millis(10);
    let new = Duration::from_millis(70);
    assert_eq!(baseline.observe(now, old), old);
    assert_eq!(baseline.observe(now + Duration::from_secs(119), new), old);
    assert_eq!(baseline.observe(now + Duration::from_secs(120), new), new);
}

#[test]
fn learns_a_faster_route_without_waiting_for_the_old_minimum_to_expire() {
    let mut baseline = Baseline::default();
    let now = Instant::now();
    assert_eq!(
        baseline.observe(now, Duration::from_millis(70)),
        Duration::from_millis(70)
    );
    assert_eq!(
        baseline.observe(now + SAMPLE, Duration::from_millis(10)),
        Duration::from_millis(10)
    );
}

/// Not the shared one, which the uploads of other tests use at the same time.
fn own_priority() -> Arc<Priority> {
    Arc::new(Priority {
        unavailable: false.into(),
        linux: Pacing(Arc::new(Mutex::new(Controller {
            sockets: HashMap::new(),
            next_id: 0,
            rate: START,
            phase: Phase::Probe,
            sampled_at: None,
            last_cut: None,
        }))),
    })
}

#[tokio::test]
async fn the_system_is_told_the_share_of_every_open_connection() {
    use engram_module::upload_socket::pacing_rate;
    let priority = own_priority();
    let sockets = [(); 3].map(|()| TcpSocket::new_v4().unwrap());
    let mut open: Vec<_> = sockets
        .iter()
        .map(|socket| priority.linux.register(socket, &priority).unwrap())
        .collect();
    let told = |sockets: &[TcpSocket]| -> u64 {
        sockets
            .iter()
            .map(|socket| pacing_rate(socket.as_fd()).unwrap())
            .sum()
    };
    assert_eq!(told(&sockets), u64::from(START));
    // A closed connection leaves its share to the others.
    open.pop();
    assert_eq!(told(&sockets[..2]), u64::from(START));
}

#[tokio::test]
async fn an_idle_connection_says_nothing_about_the_line() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let priority = own_priority();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    let _open = priority.linux.register(&socket, &priority).unwrap();
    let mut stream = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut edge, _) = listener.accept().await.unwrap();
    stream.write_all(b"object").await.unwrap();
    edge.read_exact(&mut [0; 6]).await.unwrap();
    edge.write_all(b"ok").await.unwrap();
    stream.read_exact(&mut [0; 2]).await.unwrap();

    let start = Instant::now();
    let rate_at = |ms| {
        let mut controller = priority.linux.0.lock().unwrap();
        controller.sample(start + Duration::from_millis(ms));
        controller.rate
    };
    let while_it_sent = rate_at(0);
    assert!(while_it_sent > START);
    // Without this, a rest between two batches would let the rate grow until
    // the next one floods the line.
    assert_eq!(rate_at(200), while_it_sent);
    assert_eq!(rate_at(400), while_it_sent);
}
