//! Creation-time permissions for engram-owned data and scratch storage.
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Create missing ancestors owner-only without changing existing directories.
pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Create a single owner-only directory, refusing an existing destination.
pub fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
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

/// Open a writable new or truncated file. New files are owner-only on Unix;
/// truncating an existing file preserves its permissions, so callers that own
/// sensitive pre-existing files must restrict those permissions explicitly.
pub fn create_file(path: impl AsRef<Path>) -> io::Result<File> {
    let mut options = open_options();
    options.create(true).truncate(true).open(path)
}

/// Private creation options; callers choose exclusivity and access flags.
pub fn open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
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
