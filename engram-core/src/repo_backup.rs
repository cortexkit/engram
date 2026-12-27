//! `.engram` v1 is a UTF-8 include list: one repo-relative file or directory
//! per line, with an optional trailing `/`. Directories are recursive. `#`
//! starts a comment; whitespace around paths and blank lines are ignored.
//! Globs (`*`, `?`, `[`), negation (`!`), absolute paths, `..` segments,
//! `.git` components and `.engram` itself are refused by name. One invalid
//! line rejects the repo's whole list, so a typo cannot silently narrow backup.
//! Missing paths are notes at capture time. Filesystem validation additionally
//! refuses linked roots/path components; links inside directories are skipped.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Include {
    pub path: String,
    /// A trailing slash requires a directory; without it either type is valid.
    pub directory: bool,
    pub line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Glob,
    Negation,
    Absolute,
    Traversal,
    Git,
    SelfInclude,
    InvalidPath,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Glob => "engram_glob_refused",
            Self::Negation => "engram_negation_refused",
            Self::Absolute => "engram_absolute_path_refused",
            Self::Traversal => "engram_traversal_refused",
            Self::Git => "engram_git_path_refused",
            Self::SelfInclude => "engram_self_include_refused",
            Self::InvalidPath => "engram_invalid_path",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub reason: Refusal,
}

pub fn parse(text: &str) -> Result<Vec<Include>, ParseError> {
    let mut includes = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let path = line.split('#').next().unwrap_or("").trim();
        if path.is_empty() {
            continue;
        }
        let directory = path.ends_with('/');
        let path = path.trim_end_matches('/');
        let reason = if path.contains(['*', '?', '[']) {
            Some(Refusal::Glob)
        } else if path.starts_with('!') {
            Some(Refusal::Negation)
        } else if line.trim_start().starts_with('/')
            || path.starts_with('\\')
            || (path.as_bytes().get(1) == Some(&b':'))
        {
            Some(Refusal::Absolute)
        } else if path.split('/').any(|part| part == "..") {
            Some(Refusal::Traversal)
        } else if path
            .split('/')
            .any(|part| part.eq_ignore_ascii_case(".git"))
        {
            Some(Refusal::Git)
        } else if path.eq_ignore_ascii_case(".engram") {
            Some(Refusal::SelfInclude)
        } else if path.contains(['\0', '\\'])
            || path.split('/').any(|part| part.is_empty() || part == ".")
        {
            Some(Refusal::InvalidPath)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(ParseError {
                line: index + 1,
                reason,
            });
        }
        includes.push(Include {
            path: path.into(),
            directory,
            line: index + 1,
        });
    }
    Ok(includes)
}

/// Discovery names the install shape in the entry ID. Capture must not
/// reinterpret that entry as the other shape if its source was replaced.
#[cfg(feature = "client")]
pub(crate) fn root_is_file(entry_id: &str) -> Option<bool> {
    let mut parts = entry_id.split('/');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some("repo"), Some(_), Some("file"), Some(_), None) => Some(true),
        (Some("repo"), Some(_), Some("tree"), Some(_), None) => Some(false),
        _ => None,
    }
}

/// File-root repo entries need a file install, not the wrapper directory used
/// by module filetrees. The `file` segment in the entry ID records the captured
/// root's shape even when the checkout is missing or its current type changed.
///
/// A file taken out of a folder can have any name, such as `[id].tsx` or `a#b`,
/// also one that an include list refuses as a pattern or a comment.
#[cfg(feature = "client")]
pub fn file_basename(entry_id: &str) -> Option<String> {
    let parts = entry_id.split('/').collect::<Vec<_>>();
    if parts.len() != 4 || parts[0] != "repo" || parts[2] != "file" {
        return None;
    }
    let hex = parts[3].as_bytes();
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let relative = String::from_utf8(bytes).ok()?;
    let is_file = if parts[1].starts_with(EARLIER_SELECTION) {
        parse(&relative).is_ok_and(|list| matches!(&list[..], [only] if only.path == relative))
    } else {
        crate::restore::validate_restore_path(&relative) && !relative.contains('\0')
    };
    if !is_file {
        return None;
    }
    relative.rsplit('/').next().map(str::to_owned)
}

/// How the second part of an ID began that an earlier version gave to a file it
/// restored out of a folder. That version read the name like a line of an include
/// list, and a file whose name the list refuses was installed as a folder. Its
/// journal can still wait for recovery, which has to find the shape that is on
/// the disk.
#[cfg(feature = "client")]
const EARLIER_SELECTION: &str = "restore-";

/// The ID under which a restore installs one file that it takes out of an entry.
/// It only appears in the journal of that restore. `key` tells the files of one
/// restore apart.
#[cfg(feature = "client")]
pub fn selected_file_id(key: &str, name: &str) -> String {
    use std::fmt::Write as _;
    let mut id = format!("repo/selected-{key}/file/");
    for byte in name.bytes() {
        let _ = write!(id, "{byte:02x}");
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "client")]
    #[test]
    fn a_selected_file_is_a_file_whatever_its_name_is() {
        for name in [
            "[id].tsx",
            "a]b",
            "a*b",
            "why?",
            "#1 notes.md",
            "page#2",
            "!draft",
            " spaces ",
            "two\nlines",
            ".engram",
            "plain.txt",
        ] {
            let id = selected_file_id("00", name);
            assert_eq!(file_basename(&id).as_deref(), Some(name), "{id}");
            // An earlier version restored it as a folder if the list refuses it.
            let earlier = id.replacen("selected-", "restore-", 1);
            let expected = matches!(name, "plain.txt" | "a]b").then_some(name);
            assert_eq!(file_basename(&earlier).as_deref(), expected, "{earlier}");
        }
        for name in ["", "..", "/a", "a/../b", "a\\b", "a\0b"] {
            assert_eq!(file_basename(&selected_file_id("00", name)), None);
        }
    }

    #[test]
    fn parser_refuses_every_unsupported_form_by_name() {
        for (path, reason) in [
            ("docs/*", Refusal::Glob),
            ("doc?", Refusal::Glob),
            ("[abc]", Refusal::Glob),
            ("!docs", Refusal::Negation),
            ("/docs", Refusal::Absolute),
            ("C:/docs", Refusal::Absolute),
            ("\\docs", Refusal::Absolute),
            ("docs/../secret", Refusal::Traversal),
            (".git/config", Refusal::Git),
            ("sub/.git", Refusal::Git),
            (".engram", Refusal::SelfInclude),
            (".engram/", Refusal::SelfInclude),
            ("./docs", Refusal::InvalidPath),
            ("docs//file", Refusal::InvalidPath),
        ] {
            assert_eq!(
                parse(path),
                Err(ParseError { line: 1, reason }),
                "unsupported form must be refused by name: {path}"
            );
            assert!(reason.as_str().starts_with("engram_"));
        }
    }

    #[test]
    fn parser_handles_comments_blanks_files_and_directories() {
        assert_eq!(
            parse("# header\n\n docs/ # recursive\n file.txt\n docs\n").unwrap(),
            vec![
                Include {
                    path: "docs".into(),
                    directory: true,
                    line: 3
                },
                Include {
                    path: "file.txt".into(),
                    directory: false,
                    line: 4
                },
                Include {
                    path: "docs".into(),
                    directory: false,
                    line: 5
                },
            ],
            "include list must preserve file/directory intent and ignore comments"
        );
    }
}
