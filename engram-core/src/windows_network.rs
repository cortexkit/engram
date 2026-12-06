//! Read the Windows Internet connection profile's cost on the current thread.

use windows::{
    Networking::Connectivity::{NetworkCostType, NetworkInformation},
    Win32::System::WinRT::{
        RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED, RO_INIT_SINGLETHREADED,
    },
};

struct Apartment;

impl Apartment {
    fn enter() -> Option<Self> {
        // SAFETY: the guard stays on the calling thread. A successful call,
        // including an already initialized apartment, has one matching leave.
        // Try the STA mode only if entering the usual worker MTA failed.
        if unsafe {
            RoInitialize(RO_INIT_MULTITHREADED).is_ok()
                || RoInitialize(RO_INIT_SINGLETHREADED).is_ok()
        } {
            Some(Self)
        } else {
            None
        }
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: enter produced this guard after a successful RoInitialize
        // on this thread. The profile and cost objects have already dropped.
        unsafe { RoUninitialize() };
    }
}

/// Sample the WinRT `NetworkCostType` discriminant and `Roaming` flag. No
/// Internet profile or an unavailable provider leaves the cost unknown.
pub fn internet_cost() -> Option<(i32, bool)> {
    let _apartment = Apartment::enter()?;
    let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
    let cost = profile.GetConnectionCost().ok()?;
    let kind = cost.NetworkCostType().unwrap_or(NetworkCostType::Unknown);
    Some((kind.0, cost.Roaming().unwrap_or(false)))
}
