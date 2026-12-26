//! Whether another computer still works under this computer's earlier entry.
//!
//! After its vault lost the keys, a computer gets a new entry and the old one is
//! of no use to anybody. A computer that was set up from a copy of another one's
//! disk looks exactly the same, and there the other computer goes on under the
//! old entry, or will do so when somebody switches it on again.

use crate::cloud::LastContact;
use crate::keystore::replacement::QuietEntry;

pub(super) const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

/// On how many days this computer has to find the entry quiet before it goes. A
/// holiday or a repair takes less. Only days on which it looked count, so
/// the entry of a computer isn't taken off because this one was off as well.
pub(super) const QUIET_DAYS: u32 = 30;

pub(super) enum Verdict {
    /// Another computer works under the entry.
    InUse,
    /// Save this and look again tomorrow.
    Wait(QuietEntry),
    /// Nobody has used it for `QUIET_DAYS`.
    Unused,
}

/// What the last contact under the entry and its newest backup mean after what was
/// noted before.
pub(super) fn judge(
    noted: Option<QuietEntry>,
    newest: Option<(u64, [u8; 16])>,
    contact: &LastContact,
) -> Verdict {
    // An older one than noted only means that somebody deleted a backup.
    if noted.as_ref().is_some_and(|noted| noted.newest < newest) {
        return Verdict::InUse;
    }
    let day = contact.now_ms / DAY_MS;
    // A note from an older version has no days, and its time is that of the
    // clock here. The count starts again.
    let Some((mut noted, days)) = noted.and_then(|noted| Some((noted.clone(), noted.days?))) else {
        return Verdict::Wait(QuietEntry {
            since_ms: contact.now_ms,
            newest,
            days: Some((0, day)),
        });
    };
    if contact.renewed_at_ms > Some(noted.since_ms) {
        return Verdict::InUse;
    }
    let (count, last) = days;
    let count = count.saturating_add(u32::from(day > last));
    if count >= QUIET_DAYS
        && contact.now_ms.saturating_sub(noted.since_ms) >= u64::from(QUIET_DAYS) * DAY_MS
    {
        return Verdict::Unused;
    }
    noted.days = Some((count, last.max(day)));
    Verdict::Wait(noted)
}
