//! Upgrade the permission boundaries of data written by older engram versions.
use std::path::{Path, PathBuf};

/// Restrict the data root, every directory directly inside it, and the per-run
/// directories inside the staging, restore-work and backup containers. Restored
/// contents below those keep their own modes. Symlinks are not followed because
/// their targets may belong to another module.
pub fn tighten_directories(data: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut tightened = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fn tighten(path: &Path, changed: &mut Vec<PathBuf>) -> std::io::Result<()> {
            let metadata = match std::fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            if metadata.is_dir() && metadata.permissions().mode() & 0o077 != 0 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
                changed.push(path.to_path_buf());
            }
            Ok(())
        }
        tighten(data, &mut tightened)?;
        if std::fs::symlink_metadata(data).is_ok_and(|metadata| metadata.is_dir()) {
            for child in std::fs::read_dir(data)? {
                tighten(&child?.path(), &mut tightened)?;
            }
        }
        for name in [
            "staging",
            "restore",
            "restore-backups",
            "restore-unconsented",
        ] {
            let root = data.join(name);
            let metadata = match std::fs::symlink_metadata(&root) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if !metadata.is_dir() {
                continue;
            }
            for child in std::fs::read_dir(root)? {
                tighten(&child?.path(), &mut tightened)?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = data;
    tightened.sort();
    Ok(tightened)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn startup_tightening_is_idempotent_and_preserves_parked_modes() {
        let root = std::env::temp_dir().join(format!("engram-tighten-{}", std::process::id()));
        let parked = root.join("restore-backups/run/module");
        std::fs::create_dir_all(&parked).unwrap();
        std::fs::create_dir_all(root.join("staging/generation")).unwrap();
        std::fs::create_dir_all(root.join("restore/run")).unwrap();
        std::fs::create_dir_all(root.join("page-map-cache")).unwrap();
        for path in [
            &root,
            &root.join("staging"),
            &root.join("staging/generation"),
            &root.join("restore"),
            &root.join("restore/run"),
            &root.join("page-map-cache"),
            &root.join("restore-backups"),
            &root.join("restore-backups/run"),
            &parked,
        ] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let original = parked.join("original");
        std::fs::write(&original, b"original").unwrap();
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o644)).unwrap();
        let unreadable = root.join("staging/unreadable");
        std::fs::create_dir(&unreadable).unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        let changed = tighten_directories(&root).unwrap();
        assert_eq!(changed.len(), 8);
        for path in changed {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert!(tighten_directories(&root).unwrap().is_empty());
        assert_eq!(
            std::fs::metadata(parked).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(original).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::metadata(&unreadable).unwrap().permissions().mode() & 0o777,
            0o000
        );
        std::fs::set_permissions(unreadable, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
