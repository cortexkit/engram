//! Creation-time permissions for engram-owned data and scratch storage.
#[cfg(not(windows))]
use std::fs::DirBuilder;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

/// Create missing ancestors owner-only without changing existing directories.
pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    #[cfg(windows)]
    {
        let path = path.as_ref();
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() && !crate::native_paths::is_link(&metadata) => Ok(()),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a plain directory", path.display()),
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                cortexkit_lease::create_private_dir(path)
            }
            Err(error) => Err(error),
        }
    }
    #[cfg(not(windows))]
    {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)
    }
}

/// Create a single owner-only directory, refusing an existing destination.
pub fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    #[cfg(windows)]
    {
        let path = path.as_ref();
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} already exists", path.display()),
                ))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        cortexkit_lease::create_private_dir(path)
    }
    #[cfg(not(windows))]
    {
        let builder = DirBuilder::new();
        #[cfg(unix)]
        let mut builder = builder;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)
    }
}

/// Restrict an engram-owned container, never a tree containing moved originals.
pub fn protect_directory(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        cortexkit_lease::create_private_dir(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(any(unix, windows)))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{}: private directories unsupported", path.display()),
    ))
}

/// Check an engram-owned object's security descriptor without repairing it.
#[cfg(windows)]
pub fn verify_private(path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{}: owner-only verification not yet available from cortexkit-lease",
            path.display()
        ),
    ))
}

/// Reconstructed payload must inherit from the destination after installation.
/// Originals moved to undo must never pass through this operation.
#[cfg(windows)]
pub fn reset_to_inherited(path: &Path, _recursive: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{}: reset to inherited DACL not yet available from cortexkit-lease",
            path.display()
        ),
    ))
}

/// Open a writable new or truncated file. New Unix files are 0600; existing
/// Unix modes are unchanged. Windows requires a verified private parent until
/// commons provides an atomic private-file opener.
pub fn create_file(path: impl AsRef<Path>) -> io::Result<File> {
    let mut options = open_options();
    options.create(true).truncate(true).open(path)
}

/// Private creation options; callers choose exclusivity and access flags.
pub fn open_options() -> PrivateOpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    PrivateOpenOptions(options)
}

/// Private-file options keep permission enforcement at the open boundary,
/// including exclusive temporary files and SQLite's initially empty databases.
pub struct PrivateOpenOptions(std::fs::OpenOptions);

impl PrivateOpenOptions {
    pub fn create(&mut self, enabled: bool) -> &mut Self {
        self.0.create(enabled);
        self
    }
    pub fn create_new(&mut self, enabled: bool) -> &mut Self {
        self.0.create_new(enabled);
        self
    }
    pub fn truncate(&mut self, enabled: bool) -> &mut Self {
        self.0.truncate(enabled);
        self
    }
    pub fn read(&mut self, enabled: bool) -> &mut Self {
        self.0.read(enabled);
        self
    }
    pub fn write(&mut self, enabled: bool) -> &mut Self {
        self.0.write(enabled);
        self
    }

    pub fn open(&self, path: impl AsRef<Path>) -> io::Result<File> {
        let path = path.as_ref();
        #[cfg(windows)]
        {
            let parent = path.parent().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{}: private file has no parent", path.display()),
                )
            })?;
            verify_private(parent)?;
            // A private parent does not narrow an existing child's explicit
            // DACL. Refuse unverifiable objects before opening or truncating.
            match std::fs::symlink_metadata(path) {
                Ok(_) => verify_private(path)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let file = self.0.open(path)?;
        #[cfg(windows)]
        cortexkit_lease::protect_file(path)?;
        Ok(file)
    }
}

/// Write an engram-owned file with private creation permissions.
pub fn write(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) -> io::Result<()> {
    create_file(path)?.write_all(bytes.as_ref())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_creation_modes_include_missing_ancestors() {
        let root = std::env::temp_dir().join(format!("engram-private-fs-{}", std::process::id()));
        let nested = root.join("parent/child");
        create_dir_all(&nested).unwrap();
        create_dir(nested.join("single")).unwrap();
        write(nested.join("file"), b"secret").unwrap();
        for path in [&root, &root.join("parent"), &nested, &nested.join("single")] {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(
            std::fs::metadata(nested.join("file"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}

/// Lowercase object/path spelling shared by local persistence paths.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

// Windows private creation uses inherited and protected DACLs, not Unix modes.
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use cortexkit_lease::test_support::{assert_owner_only, grant_everyone, read_acl};

    #[test]
    fn private_creation_inventory_and_both_file_open_paths_are_owner_only() {
        let root =
            std::env::temp_dir().join(format!("engram-private-windows-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        grant_everyone(&root);
        for relative in [
            "data/staging/run",
            "data/restore/run",
            "data/restore-backups/run",
            "data/restore-unconsented/run",
            "target-scratch/restore-backups",
            "target-scratch/restore-unconsented",
            "handoff",
            "plaintext-db",
        ] {
            let directory = root.join(relative);
            create_dir_all(&directory).unwrap();
            assert_owner_only(&directory, true, true);
            write(directory.join("file"), b"private").unwrap();
            assert_owner_only(&directory.join("file"), false, true);
        }
        let private_parent = root.join("exclusive-open");
        create_dir_all(&private_parent).unwrap();
        let file_path = private_parent.join("private-file");
        let mut file = open_options().create_new(true).open(&file_path).unwrap();
        file.write_all(b"private").unwrap();
        drop(file);
        assert_owner_only(&file_path, false, true);
        for path in [root.join("data/staging/run/file"), file_path] {
            let acl = read_acl(&path);
            assert!(acl
                .aces
                .iter()
                .all(|ace| ace.sid == cortexkit_lease::test_support::current_user_sid()));
            assert_eq!(std::fs::read(path).unwrap(), b"private");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn non_private_parent_creation_is_refused_without_output() {
        let root = std::env::temp_dir().join(format!(
            "engram-private-parent-refusal-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        grant_everyone(&root);
        let destination = root.join("must-not-be-created");
        let error = create_file(&destination).unwrap_err();
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::Unsupported
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::InvalidInput
            ),
            "{error}"
        );
        assert!(!destination.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "capture-db")]
    #[test]
    fn masked_database_plaintext_is_private_before_it_is_returned() {
        let root =
            std::env::temp_dir().join(format!("engram-masked-private-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        grant_everyone(&root);
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .execute_batch("CREATE TABLE kept(value TEXT); INSERT INTO kept VALUES ('plaintext');")
            .unwrap();
        let (_, image) = crate::page_exclude::mask_connection(&connection, &[]).unwrap();
        let destination = root.join("masked.db");
        assert!(
            crate::page_exclude::write_masked_file(&connection, &image, &destination).unwrap() > 0
        );
        assert_owner_only(&destination, false, true);
        let restored = rusqlite::Connection::open(&destination).unwrap();
        let value: String = restored
            .query_row("SELECT value FROM kept", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "plaintext");
        drop(restored);
        drop(connection);
        std::fs::remove_dir_all(root).unwrap();
    }
}
