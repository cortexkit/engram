//! Lossless native-path encoding and the Windows filesystem name policy.

use std::path::{Component, Path};

/// Encode native relative components, not a display string: on Unix a literal
/// backslash is a filename byte, whereas on Windows it separates components.
pub fn protocol_path(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        let name = name.to_str()?;
        if name.contains(['/', '\\']) || name.contains('\0') {
            return None;
        }
        #[cfg(windows)]
        if !windows_component_ok(name) {
            return None;
        }
        parts.push(name);
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Windows normalizes these spellings or interprets them as devices or streams.
/// Keep the predicate portable so its complete table can run on every host.
pub fn windows_component_ok(name: &str) -> bool {
    if name.is_empty()
        || name.ends_with(['.', ' '])
        || name
            .chars()
            .any(|c| c <= '\u{1f}' || "<>:\"|?*/\\".contains(c))
    {
        return false;
    }
    let base = name.split('.').next().unwrap().to_ascii_uppercase();
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return false;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(suffix) = base.strip_prefix(prefix) {
            let mut chars = suffix.chars();
            if chars
                .next()
                .is_some_and(|c| c.is_ascii_digit() || "⁰¹²³⁴⁵⁶⁷⁸⁹".contains(c))
                && chars.next().is_none()
            {
                return false;
            }
        }
    }
    true
}

/// Junctions and mount points must be treated like links, never as directories
/// to descend into. symlink_metadata supplies the attributes of the link itself.
pub fn is_link(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_component_policy_table() {
        for c in "<>:\"|?*/\\".chars().chain((0..=31).map(char::from)) {
            assert!(!windows_component_ok(&format!("a{c}b")), "{c:?}");
        }
        let mut devices = vec![
            "CON".into(),
            "PRN".into(),
            "AUX".into(),
            "NUL".into(),
            "CONIN$".into(),
            "CONOUT$".into(),
        ];
        for prefix in ["COM", "LPT"] {
            for digit in "0123456789⁰¹²³⁴⁵⁶⁷⁸⁹".chars() {
                devices.push(format!("{prefix}{digit}"));
            }
        }
        for base in devices {
            for spelling in [base.clone(), base.to_lowercase()] {
                for extension in ["", ".txt", ".a.b"] {
                    let name = format!("{spelling}{extension}");
                    assert!(!windows_component_ok(&name), "device {name}");
                }
            }
        }
        for name in ["", ".", "..", "x.", "x ", "x. "] {
            assert!(!windows_component_ok(name), "{name:?}");
        }
        for name in [
            "CONSOLE",
            "com10",
            "LPT10.txt",
            "a.b",
            "x.y.z",
            "COM¹x",
            "auxiliary",
            "CONIN",
            "CONOUT$x",
            "é",
        ] {
            assert!(windows_component_ok(name), "safe near miss {name}");
        }
    }

    #[test]
    fn native_components_are_protocol_separated() {
        assert_eq!(
            protocol_path(&Path::new("one").join("two").join("three")),
            Some("one/two/three".into())
        );
        assert_eq!(protocol_path(Path::new("")), None);
        assert_eq!(protocol_path(Path::new("../outside")), None);
    }

    // Unix can store backslashes and non-UTF-8 bytes as literal filename bytes.
    #[cfg(unix)]
    #[test]
    fn unix_unrepresentable_components_are_not_split_or_lossy() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(protocol_path(Path::new("literal\\name")), None);
        assert_eq!(
            protocol_path(Path::new(std::ffi::OsStr::from_bytes(b"bad\xff"))),
            None
        );
        assert_eq!(
            protocol_path(Path::new("dir/a:stream")),
            Some("dir/a:stream".into())
        );
    }
}
