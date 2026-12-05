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
    let includes = parse(&relative).ok()?;
    if includes.len() != 1 || includes[0].path != relative {
        return None;
    }
    relative.rsplit('/').next().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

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
