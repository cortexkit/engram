//! Command-line handling for `ck-engram`.
//!
//! `--help` and `-h` print this level's own usage, listing every accepted
//! option with a one-line description, and exit 0 before any store, network
//! or daemon contact. An unknown option is refused by name with exit 2. A
//! missing `--subc` keeps its existing plain sentence; the binary entry
//! point prints errors through `Display` so the message never renders with
//! debug formatting.

use std::ffi::OsString;

/// Short usage printed for `--help` and `-h`.
pub(crate) const USAGE: &str = "\
ck-engram is the Backup and Restore module, started by the CortexKit daemon, not run by hand.
Usage: ck-engram --subc <connection-file>
       ck-engram doctor --help
Options:
  --subc <connection-file>  Path to the daemon-supplied connection file (also spelled --subc=<connection-file>)
  --version                 Print the binary version and exit
  --manifest                Print the module manifest as JSON and exit
  --causes                  Print the published cause list as JSON and exit
  --help, -h                Print this help and exit";

/// Print the usage text to stdout. The caller exits 0 immediately after, so
/// no store, network or daemon contact happens on the help path.
#[allow(clippy::print_stdout, reason = "`--help` answers on stdout")]
pub(crate) fn print_usage() {
    println!("{USAGE}");
}

/// Whether any argument asks for help. Checked before anything else so
/// `--help` is never mistaken for a connection-file value or an unknown flag.
pub(crate) fn wants_help(args: &[OsString]) -> bool {
    args.iter().any(|arg| arg == "--help" || arg == "-h")
}

/// Whether any argument asks for the version.
pub(crate) fn wants_version(args: &[OsString]) -> bool {
    args.iter().any(|arg| arg == "--version")
}

/// The `--version` line: `ck-engram <version> (<12-hex commit>)`, so release
/// tooling and fresh-install logs can tell which build is running. The commit
/// is the 12-character prefix of the
/// `ENGRAM_BUILD_REV` stamp build.rs read at compile time (from git, or from
/// `CK_REMOTE_SOURCE_COMMIT` where git could not see a repository). Any tree
/// state other than `clean` keeps a `-dirty` mark instead of dropping the
/// commit: the running code may differ from the commit (a dirty tree, or a
/// `.git`-less remote copy whose tree state is unknown), and the mark says
/// so. With no stamped commit the line is the bare version, as before.
pub(crate) fn version_line() -> String {
    format_version(
        env!("CARGO_PKG_VERSION"),
        option_env!("ENGRAM_BUILD_REV"),
        option_env!("ENGRAM_BUILD_TREE"),
    )
}

/// The commit this binary was built from, as [`version_line`] shows it.
pub(crate) fn build_commit() -> Option<String> {
    commit_label(
        option_env!("ENGRAM_BUILD_REV"),
        option_env!("ENGRAM_BUILD_TREE"),
    )
}

/// Pure form of [`version_line`] so unit tests can cover every stamp state
/// without rebuilding. The output always matches
/// `ck-engram <version>[ (<12-hex>[-dirty])]`.
pub(crate) fn format_version(
    pkg_version: &str,
    revision: Option<&str>,
    tree: Option<&str>,
) -> String {
    match commit_label(revision, tree) {
        Some(commit) => format!("ck-engram {pkg_version} ({commit})"),
        None => format!("ck-engram {pkg_version}"),
    }
}

/// Only the stamp contract build.rs writes — exactly 40 lowercase hex
/// characters — names a commit; anything else names none rather than a
/// made-up one.
fn commit_label(revision: Option<&str>, tree: Option<&str>) -> Option<String> {
    let short = revision
        .filter(|revision| {
            revision.len() == 40
                && revision
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .map(|revision| &revision[..12])?;
    Some(if tree == Some("clean") {
        short.to_owned()
    } else {
        format!("{short}-dirty")
    })
}

/// Whether any argument asks for the module manifest. Checked before any
/// store, network or daemon contact so `ck daemon lint` can read the manifest offline.
pub(crate) fn wants_manifest(args: &[OsString]) -> bool {
    args.iter().any(|arg| arg == "--manifest")
}

pub(crate) fn wants_causes(args: &[OsString]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--subc" {
            args.next();
        } else if arg == "--causes" {
            return true;
        }
    }
    false
}

pub(crate) fn write_causes() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;

    let mut stdout = std::io::stdout().lock();
    stdout.write_all(engram_module::causes::registry_bytes()?)?;
    stdout.flush()?;
    Ok(())
}

/// The first unknown option, if any.
///
/// Accepted today are `--subc <file>`, `--subc=<file>`, `--version`,
/// `--manifest`, `--causes`, `--help` and `-h`. The value following a bare
/// `--subc` belongs to that flag even when it starts with a dash, so it is
/// skipped here the same way the connection-file parser consumes it.
pub(crate) fn unknown_option(args: &[OsString]) -> Option<String> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--subc" {
            // Skip the flag and its value, whatever the value looks like.
            index += 2;
            continue;
        }
        if arg == "--version"
            || arg == "--manifest"
            || arg == "--causes"
            || arg == "--help"
            || arg == "-h"
        {
            index += 1;
            continue;
        }
        if let Some(text) = arg.to_str() {
            if text.starts_with("--subc=") {
                index += 1;
                continue;
            }
            if text.starts_with('-') {
                return Some(text.to_owned());
            }
        } else if arg.as_os_str().as_encoded_bytes().first() == Some(&b'-') {
            return Some(arg.to_string_lossy().into_owned());
        }
        index += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_line_names_the_commit_and_keeps_the_dirty_mark() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            format_version("0.1.0", Some(sha), Some("clean")),
            "ck-engram 0.1.0 (0123456789ab)"
        );
        assert_eq!(
            format_version("0.1.0", Some(sha), Some("dirty")),
            "ck-engram 0.1.0 (0123456789ab-dirty)"
        );
        // A `.git`-less remote copy stamps the fallback commit with no tree
        // state; like any state other than `clean` it keeps the dirty mark.
        assert_eq!(
            format_version("0.1.0", Some(sha), None),
            "ck-engram 0.1.0 (0123456789ab-dirty)"
        );
        assert_eq!(format_version("0.1.0", None, None), "ck-engram 0.1.0");
        assert_eq!(
            format_version("0.1.0", None, Some("clean")),
            "ck-engram 0.1.0"
        );
    }

    #[test]
    fn version_line_prints_no_commit_for_a_malformed_stamp() {
        // Too short, non-hex, uppercase, and non-ASCII all mean the stamp is
        // not a commit: print the bare version, never a made-up one.
        for revision in [
            "abc123",
            "0123456789ab0123456789ab0123456789abxx",
            "0123456789ABCDEF0123456789ABCDEF01234567",
            "\u{e9}90123456789abcdef0123456789abcdef0123456",
        ] {
            assert_eq!(
                format_version("0.1.0", Some(revision), Some("clean")),
                "ck-engram 0.1.0",
                "malformed stamp must print no commit: {revision:?}"
            );
        }
    }

    #[test]
    fn manifest_is_an_accepted_option() {
        let args = vec![OsString::from("--manifest")];
        assert!(wants_manifest(&args));
        assert_eq!(unknown_option(&args), None);
    }

    #[test]
    fn causes_is_an_option_but_can_be_the_connection_file() {
        let args = [OsString::from("--causes")];
        assert!(wants_causes(&args));
        assert_eq!(unknown_option(&args), None);
        let args = [OsString::from("--subc"), OsString::from("--causes")];
        assert!(!wants_causes(&args));
    }
}
