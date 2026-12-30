//! Volume checks for disk budgeting and restore validation.
use std::{io, path::Path};

/// Whether to charge two allocations to the same filesystem. An unknown
/// Windows volume counts as shared for budgeting, not as proof that a rename
/// is safe.
#[cfg(any(unix, windows))]
pub fn same_volume(a: &Path, b: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::{fs, os::unix::fs::MetadataExt};

        Ok(fs::metadata(a)?.dev() == fs::metadata(b)?.dev())
    }
    #[cfg(windows)]
    {
        use crate::restore_windows::volume_name;

        Ok(match (volume_name(a)?, volume_name(b)?) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        })
    }
}

#[cfg(any(windows, test))]
pub(crate) fn ensure_same_filesystem_using(
    prepared: &Path,
    live: &Path,
    identity: impl Fn(&Path) -> io::Result<Option<String>>,
) -> Result<(), crate::restore::RestoreError> {
    let missing = |path: &Path| {
        crate::restore::RestoreError::ValidationFailed(format!(
        "{}: missing volume identity; restore target and work directory must share a filesystem; no live data was parked", path.display()))
    };
    let source = identity(prepared)?.ok_or_else(|| missing(prepared))?;
    let destination = identity(live)?.ok_or_else(|| missing(live))?;
    if source != destination {
        return Err(crate::restore::RestoreError::ValidationFailed("target-local sibling scratch could not be placed on the target filesystem; restore target and work directory must share a filesystem; no live data was parked".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_names_not_serial_numbers_prove_rename_compatibility() {
        let root = std::env::temp_dir().join(format!("engram-volume-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let prepared = root.join("prepared");
        let live = root.join("live");
        let undo = root.join("undo");
        std::fs::write(&prepared, b"replacement").unwrap();
        std::fs::write(&live, b"original").unwrap();
        // Identical device serials are deliberately insufficient evidence.
        let volumes = [(42, Some("volume-a")), (42, Some("volume-b"))];
        let refusal = ensure_same_filesystem_using(&prepared, &live, |path| {
            Ok(volumes[usize::from(path == live)].1.map(str::to_owned))
        });
        assert!(
            matches!(refusal, Err(crate::restore::RestoreError::ValidationFailed(message)) if message.contains("share a filesystem"))
        );
        for missing_source in [true, false] {
            let refusal = ensure_same_filesystem_using(&prepared, &live, |path| {
                Ok(if (path == prepared) == missing_source {
                    None
                } else {
                    Some("volume-a".into())
                })
            });
            assert!(
                matches!(refusal, Err(crate::restore::RestoreError::ValidationFailed(message)) if message.contains("missing volume identity"))
            );
        }
        ensure_same_filesystem_using(&prepared, &live, |_| Ok(Some("volume-a".into()))).unwrap();
        assert_eq!(std::fs::read(&prepared).unwrap(), b"replacement");
        assert_eq!(std::fs::read(&live).unwrap(), b"original");
        assert!(!undo.exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
