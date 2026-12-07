use chrono::{Local, TimeZone, Timelike};
use engram_core::scheduler::{self, Decision, SchedulerInputs, FULL_CAPTURE_CADENCE_MS, HOURLY_MS};

const MIN_GAP: u64 = 12 * HOURLY_MS;
const MAX_GAP: u64 = 36 * HOURLY_MS;

pub(crate) fn due(inputs: &SchedulerInputs, hour: Option<u8>) -> bool {
    if hour.is_none() || inputs.event_trigger_pending {
        return scheduler::decide(inputs) == Decision::RunFull;
    }
    next_capture_at(inputs.now_ms, inputs.last_full_capture_ms, hour) == inputs.now_ms
}

pub(crate) fn next_capture_at(now: u64, last: u64, hour: Option<u8>) -> u64 {
    next_in_zone(now, last, hour, &Local)
}

fn next_in_zone<T: TimeZone>(now: u64, last: u64, hour: Option<u8>, zone: &T) -> u64 {
    if last == 0 || last > now {
        return now;
    }
    let Some(hour) = hour.map(u32::from) else {
        return now.max(last.saturating_add(FULL_CAPTURE_CADENCE_MS));
    };
    let deadline = last.saturating_add(MAX_GAP);
    if now >= deadline {
        return now;
    }
    let earliest = now.max(last.saturating_add(MIN_GAP));
    let Some(start) = i64::try_from(earliest)
        .ok()
        .and_then(|ms| zone.timestamp_millis_opt(ms).single())
    else {
        return deadline;
    };
    if start.hour() == hour {
        return earliest;
    }
    // Work in local dates rather than adding 24 hours to an occurrence. An
    // hour can repeat or be skipped, including a partial skip at a DST change.
    let mut date = start.date_naive();
    for _ in 0..3 {
        for minute in 0..60 {
            let Some(wall) = date.and_hms_opt(hour, minute, 0) else {
                break;
            };
            let occurrence = zone.from_local_datetime(&wall);
            if let Some(at) = [occurrence.clone().earliest(), occurrence.latest()]
                .into_iter()
                .flatten()
                .filter_map(|at| {
                    // A nominal offset at the edge of a forward clock change
                    // can resolve to a different local hour. Only use real
                    // occurrences of the wall minute we're looking for.
                    let ms = at.timestamp_millis();
                    if zone.timestamp_millis_opt(ms).single()?.naive_local() != wall {
                        return None;
                    }
                    u64::try_from(ms).ok()
                })
                .filter(|&at| at >= earliest)
                .min()
            {
                return at.min(deadline);
            }
        }
        let Some(next) = date.succ_opt() else {
            break;
        };
        date = next;
    }
    deadline
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(text: &str) -> u64 {
        chrono::DateTime::parse_from_rfc3339(text)
            .unwrap()
            .timestamp_millis() as u64
    }

    #[test]
    fn preferred_hour_respects_minimum_and_maximum_elapsed_time() {
        let zone = chrono::FixedOffset::west_opt(5 * 3600).unwrap();
        let now = utc("2026-03-06T07:15:00Z");
        let due = |age, hour| next_in_zone(now, now - age, hour, &zone);
        assert_eq!(due(12 * HOURLY_MS, Some(2)), now);
        assert_eq!(due(12 * HOURLY_MS - 1, Some(2)), now + 1);
        assert_eq!(due(11 * HOURLY_MS, Some(2)), utc("2026-03-07T07:00:00Z"));
        assert_eq!(due(36 * HOURLY_MS - 1, Some(7)), now + 1);
        assert_eq!(due(36 * HOURLY_MS, Some(7)), now);
        assert_eq!(due(12 * HOURLY_MS, None), now + 12 * HOURLY_MS);
    }

    #[cfg(unix)]
    #[test]
    fn daylight_saving_skip_falls_back_to_elapsed_time() {
        // Pin TZ in a subprocess so concurrent tests keep their own zone. The
        // POSIX rule also pins the transition independently of host tzdata.
        const CHILD: &str = "ENGRAM_TEST_BACKUP_HOUR_DST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "backup_app::schedule::tests::daylight_saving_skip_falls_back_to_elapsed_time",
                ])
                .env(CHILD, "1")
                .env("TZ", "EST5EDT,M3.2.0/2,M11.1.0/2")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}"
            );
            return;
        }
        let last = utc("2026-03-07T07:00:00Z"); // Saturday 02:00 EST.
        let sample = utc("2026-03-08T07:00:00Z"); // Sunday 03:00 EDT.
        assert_eq!(Local.timestamp_millis_opt(sample as i64).unwrap().hour(), 3);
        assert_eq!(
            next_capture_at(sample, last, Some(2)),
            utc("2026-03-08T19:00:00Z")
        );
        assert_eq!(
            next_capture_at(last + 36 * HOURLY_MS, last, Some(2)),
            last + 36 * HOURLY_MS
        );
    }
}
