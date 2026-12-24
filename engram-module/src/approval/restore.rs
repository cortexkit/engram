//! The question a person answers before a restore writes anything.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    enrollment::{chain::hex_decode, device_name},
    operator_confirm::{quoted, quoted_to_fit, width, SUMMARY_LIMIT},
};

/// Everything the question states, already validated.
pub(super) struct Restore<'a> {
    /// Restore selectors: an entry ID, or a path inside an entry. `None`
    /// restores the whole backup.
    pub(super) selectors: Option<Vec<String>>,
    /// The backup's number, or `None` for the newest one.
    pub(super) generation: Option<u64>,
    /// The computer whose backup it is, from `computer`, or `None` for this one.
    pub(super) computer: Option<String>,
    /// The chosen folder, or `None` to write into the original project folder.
    pub(super) target: Option<&'a str>,
    pub(super) overwrite: bool,
    pub(super) keep_copies: bool,
}

/// Another computer in words. A long name may not take the room that the
/// question needs to state everything else.
pub(super) fn computer(device: &[u8; 16]) -> String {
    format!("computer {}", device_name::in_words(device, 20))
}

/// One selector in words. The encoded ID of a project folder means nothing to
/// a person, and alone it nearly fills the question.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Project { folder: String, path: String },
    Settings { path: String },
    Module { selector: String },
}

impl Part {
    /// Reads the parts of an ID without checking that it is a canonical one
    /// for this system: a backup of a Mac can be restored on Windows, where
    /// the folder is not an absolute path. A restore finds its entries by the
    /// whole ID, so a made-up one names nothing here and restores nothing.
    fn parse(selector: &str) -> Self {
        let decode = |hex: &str| hex_decode(hex).and_then(|bytes| String::from_utf8(bytes).ok());
        let mut fields = selector.splitn(5, '/');
        if fields.next() == Some("repo") {
            if let (Some(folder), Some("tree" | "file"), Some(path)) = (
                fields.next().and_then(decode),
                fields.next(),
                fields.next().and_then(decode),
            ) {
                let path = fields
                    .next()
                    .map_or(path.clone(), |rest| format!("{path}/{rest}"));
                return Self::Project { folder, path };
            }
        }
        match selector.strip_prefix("engram/settings") {
            Some("") => Self::Settings { path: "".into() },
            Some(rest) if rest.starts_with('/') => Self::Settings {
                path: rest[1..].into(),
            },
            _ => Self::Module {
                selector: selector.into(),
            },
        }
    }

    /// The path to restore, then what it belongs to: fixed words and, for a
    /// project, its name. The path is empty for all of the settings.
    fn words(&self) -> (&str, &'static str, &str) {
        match self {
            Self::Project { folder, path } => (path, " of project ", last_component(folder)),
            Self::Settings { path } => (path, " of the CortexKit settings", ""),
            Self::Module { selector } => (selector, "", ""),
        }
    }

    fn owner(&self) -> String {
        match self {
            Self::Project { folder, .. } => format!("project {}", quoted(last_component(folder))),
            Self::Settings { .. } => "the CortexKit settings".into(),
            Self::Module { selector } => quoted(selector.split('/').next().unwrap_or_default()),
        }
    }
}

/// The folder can come from another system, so both separators count.
fn last_component(folder: &str) -> &str {
    folder
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(folder)
}

impl Restore<'_> {
    pub(super) fn question(&self) -> String {
        let parts = self
            .selectors
            .iter()
            .flatten()
            .map(|selector| Part::parse(selector))
            .collect::<BTreeSet<_>>();
        let mut only = parts.iter();
        match (only.next(), only.next(), self.target) {
            (Some(part), None, Some(target)) => self.one_part(part, target),
            // It goes back to where it came from, and that folder says more
            // than the project's name.
            (Some(Part::Project { folder, path }), None, None) => {
                let into = "its project folder ";
                let [path, folder] = quoted_to_fit(self.room("", into), [path, folder]);
                self.ask(&path, &format!("{into}{folder}"))
            }
            _ => self.several_parts(&parts),
        }
    }

    fn one_part(&self, part: &Part, target: &str) -> String {
        let (path, of, name) = part.words();
        match (path, name) {
            ("", _) => {
                let what = part.owner();
                let [target] = quoted_to_fit(self.room(&what, ""), [target]);
                self.ask(&what, &target)
            }
            (_, "") => {
                let [path, target] = quoted_to_fit(self.room(of, ""), [path, target]);
                self.ask(&format!("{path}{of}"), &target)
            }
            _ => {
                let [path, name, target] = quoted_to_fit(self.room(of, ""), [path, name, target]);
                self.ask(&format!("{path}{of}{name}"), &target)
            }
        }
    }

    fn several_parts(&self, parts: &BTreeSet<Part>) -> String {
        let whole = self
            .target
            .map_or_else(|| "the original project folders".into(), quoted);
        let what = if self.selectors.is_none() {
            "everything".into()
        } else {
            let named = parts.iter().map(|part| match part.words() {
                ("", ..) => part.owner(),
                (path, of, "") => format!("{}{of}", quoted(path)),
                (path, of, name) => format!("{}{of}{}", quoted(path), quoted(name)),
            });
            let mut owners = BTreeMap::<String, usize>::new();
            for part in parts {
                *owners.entry(part.owner()).or_default() += 1;
            }
            let counted = owners.iter().map(|(owner, count)| match count {
                1 => format!("1 part of {owner}"),
                _ => format!("{count} parts of {owner}"),
            });
            // Leaving a part out would let it through unseen, so a list that
            // does not fit becomes a count, which is still complete.
            [
                named.collect::<Vec<_>>().join(", "),
                counted.collect::<Vec<_>>().join(", "),
            ]
            .into_iter()
            .find(|what| width(&self.ask(what, &whole)) <= SUMMARY_LIMIT)
            .unwrap_or_else(|| {
                format!(
                    "{} parts of {} modules and projects",
                    parts.len(),
                    owners.len()
                )
            })
        };
        match self.target {
            None => self.ask(&what, &whole),
            Some(target) => {
                let [target] = quoted_to_fit(self.room(&what, ""), [target]);
                self.ask(&what, &target)
            }
        }
    }

    /// The characters that the question takes around the values still to come.
    fn room(&self, what: &str, target: &str) -> usize {
        width(&self.ask(what, target))
    }

    fn ask(&self, what: &str, target: &str) -> String {
        let backup = self
            .generation
            .map_or_else(|| "the newest backup".into(), |n| format!("backup {n}"));
        let computer = self.computer.as_deref().unwrap_or("this computer");
        let files = match (self.overwrite, self.keep_copies) {
            (false, _) => "no existing file is replaced",
            (true, true) => "existing files are replaced or deleted, copies stay 7 days",
            (true, false) => "existing files are replaced or deleted, without a copy",
        };
        format!("restore {what} from {backup} of {computer} into {target}; {files}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator_confirm::summary;

    fn id(folder: &str, kind: &str, path: &str) -> String {
        let hex = |text: &str| crate::hex_bytes(text.as_bytes());
        format!("repo/{}/{kind}/{}", hex(folder), hex(path))
    }

    fn ask(selectors: &[String], target: Option<&str>) -> String {
        let question = |computer, generation| {
            let question = Restore {
                selectors: Some(selectors.to_vec()),
                generation,
                computer,
                target,
                overwrite: target.is_none(),
                keep_copies: true,
            }
            .question();
            summary(question).expect("every restore must be askable")
        };
        // The longest way to name a computer and its backup must fit, too.
        for computer in ["computer \"Mac...rk 2\"", "computer \"M...2\" (06fb2c1a)"] {
            question(Some(computer.into()), None);
            question(Some(computer.into()), Some(12_345));
        }
        question(None, Some(42))
    }

    const APP: &str = "/Users/mira/Work/garden-shop";

    #[test]
    fn a_project_folder_reads_as_a_person_would_say_it() {
        let mockups = id(APP, "tree", "design/mockups");
        assert_eq!(
            ask(
                std::slice::from_ref(&mockups),
                Some("/Users/mira/Desktop/Restore")
            ),
            "restore \"design/mockups\" of project \"garden-shop\" from backup 42 of this \
             computer into \"/Users/mira/Desktop/Restore\"; no existing file is replaced"
        );
        assert_eq!(
            ask(&[format!("{mockups}/v2/home.png")], None),
            "restore \"design/mockups/v2/home.png\" from backup 42 of this computer into its \
             project folder \"/Users/mira/Work/garden-shop\"; existing files are replaced or \
             deleted, copies stay 7 days"
        );
        // A backup of another system: that folder is no absolute path here.
        for folder in [r"C:\Users\ada\shop", "/home/ada/shop/"] {
            assert!(ask(&[id(folder, "file", "notes.md")], Some("/tmp/x"))
                .starts_with("restore \"notes.md\" of project \"shop\" from"));
        }
    }

    #[test]
    fn modules_settings_and_a_whole_backup_have_their_own_words() {
        for (selector, words) in [
            ("astrocyte/store", "\"astrocyte/store\""),
            ("engram/settings", "the CortexKit settings"),
            (
                "engram/settings/subc.jsonc",
                "\"subc.jsonc\" of the CortexKit settings",
            ),
            ("engram/settings-old", "\"engram/settings-old\""),
            // Not one of our project IDs, so it shows as it was sent.
            ("repo/xyz/tree/00", "\"repo/xyz/tree/00\""),
        ] {
            let question = ask(&[selector.into()], Some("/tmp/x"));
            assert!(
                question.starts_with(&format!("restore {words} from backup 42 of")),
                "{question}"
            );
        }
        let everything = Restore {
            selectors: None,
            generation: None,
            computer: Some(computer(&[0xAB; 16])),
            target: Some("/tmp/x"),
            overwrite: true,
            keep_copies: false,
        };
        assert_eq!(
            everything.question(),
            "restore everything from the newest backup of computer abababab into \"/tmp/x\"; \
             existing files are replaced or deleted, without a copy"
        );
    }

    #[test]
    fn several_parts_are_all_named_or_all_counted() {
        let vault = ["claustrum/store".to_string(), "claustrum/trust".into()];
        let words = |selectors: &[String]| {
            let question = ask(selectors, Some("/tmp/x"));
            let (what, _) = question.split_once(" from backup").unwrap();
            what.to_owned()
        };
        assert_eq!(
            words(&vault),
            "restore \"claustrum/store\", \"claustrum/trust\""
        );
        // The same part twice is one part.
        assert_eq!(
            words(&[vault[0].clone(), vault[0].clone()]),
            "restore \"claustrum/store\""
        );
        let mut many = vault.to_vec();
        many.push("astrocyte/store".into());
        many.extend((0..11).map(|n| id(APP, "tree", &format!("design/mockups/{n}"))));
        assert_eq!(
            words(&many),
            "restore 1 part of \"astrocyte\", 2 parts of \"claustrum\", 11 parts of project \
             \"garden-shop\""
        );
        many.extend((0..9).map(|n| format!("a-module-with-a-long-name-{n}/store")));
        assert_eq!(words(&many), "restore 23 parts of 12 modules and projects");
    }

    #[test]
    fn a_list_of_any_length_fits_whether_named_or_counted() {
        // Growing by one part at a time meets the limit from both sides.
        for name in ["a", "a-longer-name"] {
            let mut selectors = vec!["claustrum/store".to_string()];
            for n in 0..40 {
                selectors.push(format!("{name}{n}/store"));
                ask(&selectors, Some("/tmp/x"));
                ask(&selectors, None);
            }
        }
    }

    #[test]
    fn no_folder_is_too_deep_or_too_foreign_to_restore() {
        let deep = "Kunden/\u{4e2d}\u{6587}\u{6587}\u{4ef6} \u{30}/".repeat(30);
        let folder = format!("/Users/ada/{deep}shop");
        let target = format!("/Volumes/Backup/{deep}back");
        let one = id(&folder, "tree", &format!("{deep}drafts"));
        for selectors in [
            vec![one.clone()],
            vec![one, "a/b".into()],
            vec!["a/b".into()],
        ] {
            for target in [Some(target.as_str()), None] {
                let question = ask(&selectors, target);
                if target.is_some() {
                    assert!(question.contains("into \"/Volumes/"), "{question}");
                    assert!(question.contains("back\"; no existing"), "{question}");
                }
            }
        }
    }
}
