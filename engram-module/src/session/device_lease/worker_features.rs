//! What this process has learnt about the Worker at an address. Workers are
//! updated and rolled back while daemons keep running, so a "no" expires.

use super::*;

/// How long an answer that the Worker doesn't know something stays valid.
pub(crate) const UNSUPPORTED_RECHECK: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::session) enum Feature {
    ContainerDiscard,
    ContainerReplace,
    PrefixNote,
    ChatTail,
    /// `moved` on a release, and `with_moved` on a read.
    Moved,
}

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

pub(in crate::session) fn note(target: &CloudTarget, feature: Feature, supported: bool) {
    let refused = (!supported).then(|| GrantTime::now().instant);
    answers().insert((target.base_url.clone(), feature), refused);
}

/// The Worker's last answer, unless there is none or it is too old.
pub(in crate::session) fn known(target: &CloudTarget, feature: Feature) -> Option<bool> {
    known_within(target, feature, UNSUPPORTED_RECHECK)
}

/// How a Worker answers a request with a member that it doesn't know.
pub(in crate::session) fn unknown_member(error: &CloudError) -> bool {
    matches!(error, CloudError::Rejected(400, body)
        if serde_json::from_str::<serde_json::Value>(body)
            .is_ok_and(|body| body["code"] == "invalid_input"))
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
