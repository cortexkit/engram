//! What this process has learnt about the Worker at an address. Workers are
//! updated and rolled back while daemons keep running, so a "no" expires.

use super::*;

/// How long an answer that the Worker doesn't know something stays valid.
pub(crate) const UNSUPPORTED_RECHECK: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Feature {
    ContainerRemove,
    /// `moved` on a release, and `with_moved` on a read.
    Moved,
}

/// The same for a conversation that can't go on before the Worker knows it.
pub(crate) const WAITING_RECHECK: Duration = Duration::from_secs(2 * 60);

/// When a Worker last said that it doesn't know a feature, or `None` once it
/// has answered a request for it.
type Answers = HashMap<(String, Feature), Option<Instant>>;

fn answers() -> std::sync::MutexGuard<'static, Answers> {
    static ANSWERS: OnceLock<Mutex<Answers>> = OnceLock::new();
    ANSWERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn note(target: &CloudTarget, feature: Feature, supported: bool) {
    let refused = (!supported).then(|| GrantTime::now().instant);
    answers().insert((target.base_url.clone(), feature), refused);
}

/// The Worker's last answer, unless there is none or it is too old.
pub(super) fn known(target: &CloudTarget, feature: Feature) -> Option<bool> {
    known_within(target, feature, UNSUPPORTED_RECHECK)
}

/// Like `known`, for a caller to whom a "no" is worth asking again after `age`.
pub(super) fn known_within(target: &CloudTarget, feature: Feature, age: Duration) -> Option<bool> {
    match answers().get(&(target.base_url.clone(), feature))? {
        None => Some(true),
        Some(at) => (at.elapsed() < age).then_some(false),
    }
}

/// As if the last answers had become too old, or the process had started again.
#[cfg(test)]
pub(crate) fn forget_answers() {
    answers().clear();
}

/// As if the Worker had given its last answers `by` earlier.
#[cfg(test)]
pub(crate) fn age_answers(by: Duration) {
    for at in answers().values_mut().flatten() {
        *at = at.checked_sub(by).expect("the machine runs long enough");
    }
}
