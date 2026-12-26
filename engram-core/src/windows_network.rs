//! Read the Windows Internet connection profile's cost on the current thread.

use windows::Networking::Connectivity::{NetworkCostType, NetworkInformation};

/// Sample the WinRT `NetworkCostType` discriminant and `Roaming` flag. No
/// Internet profile or an unavailable provider leaves the cost unknown.
///
/// The thread isn't put into a COM apartment here. The `windows` crate keeps the
/// system's `NetworkInformation` object for the life of the process, and Windows
/// unloads the library behind it when the last apartment ends. With an apartment
/// of our own around each call, the second one read freed memory. Without one, the
/// crate starts the process-wide apartment itself and never ends it.
pub fn internet_cost() -> Option<(i32, bool)> {
    let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
    let cost = profile.GetConnectionCost().ok()?;
    let kind = cost.NetworkCostType().unwrap_or(NetworkCostType::Unknown);
    Some((kind.0, cost.Roaming().unwrap_or(false)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The schedule asks every few minutes, each time from whichever thread is free.
    /// The crash needed a pause in which Windows unloaded its library.
    #[test]
    fn the_cost_can_be_asked_again_from_new_threads() {
        for _ in 0..3 {
            let asked = std::thread::spawn(internet_cost).join();
            assert!(asked.is_ok());
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
}
