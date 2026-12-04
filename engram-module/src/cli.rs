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
Options:
  --subc <connection-file>  Path to the daemon-supplied connection file (also spelled --subc=<connection-file>)
  --version                 Print the binary version and exit
  --manifest                Print the module manifest as JSON and exit
  --help, -h                Print this help and exit";

/// Print the usage text to stdout. The caller exits 0 immediately after, so
/// no store, network or daemon contact happens on the help path.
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

/// Whether any argument asks for the module manifest. Checked before any
/// store, network or daemon contact so `ck daemon lint` can read the manifest offline.
pub(crate) fn wants_manifest(args: &[OsString]) -> bool {
    args.iter().any(|arg| arg == "--manifest")
}

/// The first unknown option, if any.
///
/// Accepted today are `--subc <file>`, `--subc=<file>`, `--version`,
/// `--manifest`, `--help` and `-h`. The value following a bare `--subc` belongs to that
/// flag even when it starts with a dash, so it is skipped here the same way
/// the connection-file parser consumes it.
pub(crate) fn unknown_option(args: &[OsString]) -> Option<String> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--subc" {
            // Skip the flag and its value, whatever the value looks like.
            index += 2;
            continue;
        }
        if arg == "--version" || arg == "--manifest" || arg == "--help" || arg == "-h" {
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
    fn manifest_is_an_accepted_option() {
        let args = vec![OsString::from("--manifest")];
        assert!(wants_manifest(&args));
        assert_eq!(unknown_option(&args), None);
    }
}
