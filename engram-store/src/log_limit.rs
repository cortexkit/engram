use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Lets one log call through at most once a minute, for a line that would
/// otherwise repeat for as long as a fault lasts. Put one in a `static` beside
/// the call it limits.
pub struct LogLimit(Mutex<Option<Instant>>);

impl LogLimit {
    const PAUSE: Duration = Duration::from_secs(60);

    pub const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// Whether the line may be written now. Saying yes starts the next pause.
    pub fn allow(&self) -> bool {
        self.allow_at(Instant::now())
    }

    fn allow_at(&self, now: Instant) -> bool {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let allowed = last.is_none_or(|last| now.duration_since(last) >= Self::PAUSE);
        if allowed {
            *last = Some(now);
        }
        allowed
    }
}

impl Default for LogLimit {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_passes_once_a_minute() {
        let limit = LogLimit::new();
        let start = Instant::now();
        assert!(limit.allow_at(start));
        assert!(!limit.allow_at(start + Duration::from_secs(59)));
        assert!(limit.allow_at(start + Duration::from_secs(60)));
        assert!(!limit.allow_at(start + Duration::from_secs(61)));
    }
}
