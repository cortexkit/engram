//! Whether another computer still works under this computer's earlier entry.
//!
//! After its vault lost the keys, a computer gets a new entry and the old one is
//! of no use to anybody. A computer that was set up from a copy of another one's
//! disk looks exactly the same, and there the other computer goes on under the
//! old entry, or will do so when somebody switches it on again.

use crate::keystore::replacement::QuietEntry;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;

type Refusal = (String, String);

pub(super) const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

/// On how many days this computer has to find the entry quiet before it goes. A
/// holiday or a repair takes less. Only days on which it looked count, so
/// the entry of a computer isn't taken off because this one was off as well.
pub(super) const QUIET_DAYS: u32 = 30;

/// How many conversations one look may read in the cloud. A computer has one
/// lease for all of its conversations, so one that it holds is enough.
const CONVERSATIONS: usize = 16;

/// What the cloud says about the computer that has the earlier entry.
pub(super) struct Look {
    /// The cloud's clock. This computer's own may be wrong or be put forward.
    pub(super) now_ms: u64,
    /// A conversation that the entry holds.
    held: Option<[u8; 16]>,
    /// When its lease was last renewed. A computer that was shut down in order gave the
    /// lease back, and the cloud doesn't tell when. Then this is 0.
    contact_ms: u64,
}

/// Look for a sign of `device` in the conversations that both computers know. A
/// computer that was copied has the same ones as its copy.
///
/// The Worker keeps the time of the last renewal for each computer, but no route
/// returns it. So a computer that only opens conversations which are
/// unknown here leaves no sign, except for its backups.
pub(super) fn look(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    device: [u8; 16],
    noted: Option<&QuietEntry>,
) -> Result<Look, Refusal> {
    let mut sessions: Vec<[u8; 16]> = noted.and_then(|noted| noted.held).into_iter().collect();
    sessions.extend(
        store
            .some_sessions_with_history(CONVERSATIONS)
            .map_err(store_error)?,
    );
    if sessions.is_empty() {
        // The answer about one that doesn't exist has the time, too.
        sessions.push([0; 16]);
    }
    let mut now_ms = 0;
    for session in sessions {
        let (now, container) = session::device_lease::read(target, ks.account_id, session)
            .map_err(cloud_route_error)?;
        now_ms = now;
        if let Some(container) = container.filter(|found| found.holder_device.0 == device) {
            return Ok(Look {
                now_ms,
                held: Some(session),
                contact_ms: container
                    .holder_lease_expires_at
                    .saturating_sub(LEASE_TTL_MS),
            });
        }
    }
    Ok(Look {
        now_ms,
        held: None,
        contact_ms: 0,
    })
}

pub(super) enum Verdict {
    /// Another computer works under the entry.
    InUse,
    /// Save this and look again tomorrow.
    Wait(QuietEntry),
    /// Nobody has used it for `QUIET_DAYS`.
    Unused,
}

/// What `look` and `newest`, the entry's newest backup, mean after what was noted before.
pub(super) fn judge(
    noted: Option<QuietEntry>,
    newest: Option<(u64, [u8; 16])>,
    look: &Look,
) -> Verdict {
    // An older one than noted only means that somebody deleted a backup.
    if noted.as_ref().is_some_and(|noted| noted.newest < newest) {
        return Verdict::InUse;
    }
    let day = look.now_ms / DAY_MS;
    // A note from an older version has no days, and its time is that of the
    // clock here. The count starts again.
    let Some((mut noted, days)) = noted.and_then(|noted| Some((noted.clone(), noted.days?))) else {
        return Verdict::Wait(QuietEntry {
            since_ms: look.now_ms,
            newest,
            days: Some((0, day)),
            held: look.held,
        });
    };
    if look.contact_ms > noted.since_ms {
        return Verdict::InUse;
    }
    let (count, last) = days;
    let count = count.saturating_add(u32::from(day > last));
    if count >= QUIET_DAYS
        && look.now_ms.saturating_sub(noted.since_ms) >= u64::from(QUIET_DAYS) * DAY_MS
    {
        return Verdict::Unused;
    }
    noted.days = Some((count, last.max(day)));
    noted.held = look.held;
    Verdict::Wait(noted)
}
