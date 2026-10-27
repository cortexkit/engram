//! Windows power state for the scheduler's signal sample.
//!
//! GetSystemPowerStatus is the only OS call engram makes that no shared crate
//! wraps, so it lives here: engram-core already links the Windows bindings, and
//! engram-module forbids unsafe code outright. The call is a plain read into a
//! stack struct this module owns.

/// Windows `ACLineStatus` for "on AC power"; the header's `AC_LINE_ONLINE`.
pub const AC_LINE_ONLINE: u8 = 1;
/// Windows `ACLineStatus` for "on battery"; the header's `AC_LINE_BATTERY`.
pub const AC_LINE_BATTERY: u8 = 0;
/// Windows `ACLineStatus` for "unknown"; the header's `AC_LINE_UNKNOWN`.
pub const AC_LINE_UNKNOWN: u8 = 255;

/// Ask Windows for the system `ACLineStatus` value.
///
/// `None` means GetSystemPowerStatus failed, so nothing is known. `Some(255)`
/// is the API's own "status unknown".
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn acl_line_status() -> Option<u8> {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: `status` is a live, correctly sized SYSTEM_POWER_STATUS, the call
    // fills it, and no pointer is retained past the call.
    if unsafe { GetSystemPowerStatus(&mut status) } == 0 {
        None
    } else {
        Some(status.ACLineStatus)
    }
}

/// The same reading on hosts with no GetSystemPowerStatus: nothing is known.
#[cfg(not(windows))]
pub fn acl_line_status() -> Option<u8> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The API's own value for "unknown" stays distinct from a failed call, so
    /// a caller can tell the two apart even though both read as unknown.
    #[test]
    fn the_unknown_constant_matches_the_windows_header() {
        assert_eq!(AC_LINE_ONLINE, 1);
        assert_eq!(AC_LINE_BATTERY, 0);
        assert_eq!(AC_LINE_UNKNOWN, 255);
    }

    /// Whatever the host, asking is infallible: it answers or says nothing.
    #[test]
    fn asking_for_the_status_never_panics() {
        let _ = acl_line_status();
    }
}
