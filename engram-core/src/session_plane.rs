//! Cloud-plane capabilities shared by session format writers and door methods.

/// New session history formats and retention operations need a coordinated
/// roster upgrade before the operator enables cloud-plane version 3.
pub const SESSION_RETENTION_PLANE_VERSION: u64 = 3;
pub const PLANE_VERSION_UNSUPPORTED: &str = "plane_version_unsupported";

pub fn require_session_retention_plane(version: u64) -> Result<(), &'static str> {
    if version < SESSION_RETENTION_PLANE_VERSION {
        Err(PLANE_VERSION_UNSUPPORTED)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_requires_plane_three() {
        for version in [0, 1, 2] {
            assert_eq!(
                require_session_retention_plane(version),
                Err("plane_version_unsupported")
            );
        }
        for version in [3, 4, u64::MAX] {
            assert_eq!(require_session_retention_plane(version), Ok(()));
        }
    }
}
