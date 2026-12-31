use super::{one_child_beneath, refuse_symlinks_beneath, RestoreError};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

const SUFFIX: &str = ".engram-restore-";
const MAX_COMPONENT: usize = 255;

/// Derive a private scratch sibling of a target, keeping both swap renames on
/// the target's filesystem. The run name must be a single ordinary component.
pub fn target_scratch_dir(target: &Path, run_name: &str) -> Result<PathBuf, RestoreError> {
    let (parent, name) = parts(target, run_name)?;
    let scratch = parent.join(bounded_name(name, run_name)?);
    refuse_symlinks_beneath(parent, &scratch)?;
    Ok(scratch)
}

/// Recognize a restore scratch component, including names with a shortened
/// target prefix and older names that used the whole target name.
pub fn is_target_scratch_name(name: &OsStr) -> bool {
    if Path::new(name).file_name() != Some(name) {
        return false;
    }
    let (head, run) = name
        .as_encoded_bytes()
        .split_at(name.len().saturating_sub(32));
    run.len() == 32
        && run.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        && head
            .strip_prefix(b".")
            .and_then(|head| head.strip_suffix(SUFFIX.as_bytes()))
            .is_some_and(|target| !target.is_empty())
}

/// Validate the location in a local journal before using it. Older builds did
/// not bound the name by bytes; Windows could create some of those longer
/// names because its limit is in UTF-16 units.
pub fn validate_target_scratch_dir(
    target: &Path,
    run_name: &str,
    recorded: &Path,
) -> Result<(), RestoreError> {
    let (parent, name) = parts(target, run_name)?;
    if recorded != parent.join(bounded_name(name, run_name)?)
        && recorded != parent.join(sibling_name(name, run_name))
    {
        return Err(RestoreError::ValidationFailed(
            "journal scratch location does not match target sibling".into(),
        ));
    }
    refuse_symlinks_beneath(parent, recorded)
}

fn parts<'a>(target: &'a Path, run_name: &str) -> Result<(&'a Path, &'a OsStr), RestoreError> {
    let parent = target.parent().ok_or_else(|| {
        RestoreError::ValidationFailed("restore target has no parent for sibling scratch".into())
    })?;
    let name = target.file_name().ok_or_else(|| {
        RestoreError::ValidationFailed("restore target has no name for sibling scratch".into())
    })?;
    if one_child_beneath(parent, run_name).is_none() {
        return Err(RestoreError::ValidationFailed(
            "unsafe scratch run name".into(),
        ));
    }
    Ok((parent, name))
}

fn bounded_name(name: &OsStr, run_name: &str) -> Result<OsString, RestoreError> {
    let budget = MAX_COMPONENT.saturating_sub(1 + SUFFIX.len() + run_name.len());
    // The UTF-8 byte limit also bounds UTF-16 units, including on Windows
    // where OsStr may encode an unpaired surrogate using three bytes.
    if name.len() <= budget {
        return Ok(sibling_name(name, run_name));
    }
    let prefix_len = budget.checked_sub(17).ok_or_else(|| {
        RestoreError::ValidationFailed("scratch run name leaves no space for target name".into())
    })?;
    let name = name.as_encoded_bytes();
    let prefix = &name[..prefix_len];
    // Do not split a character or copy an invalid native byte sequence into
    // the shortened prefix. Hash the entire original name either way.
    let prefix = std::str::from_utf8(prefix)
        .unwrap_or_else(|error| std::str::from_utf8(&prefix[..error.valid_up_to()]).unwrap());
    let hash = blake3::hash(name).to_hex();
    let short = format!("{prefix}~{}", &hash[..16]);
    Ok(sibling_name(OsStr::new(&short), run_name))
}

fn sibling_name(name: &OsStr, run_name: &str) -> OsString {
    let mut sibling = OsString::from(".");
    sibling.push(name);
    sibling.push(SUFFIX);
    sibling.push(run_name);
    sibling
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_names_with_the_same_start_get_folders_of_their_own() {
        let parent = std::env::temp_dir();
        let run = "0".repeat(32);
        let long = "n".repeat(240);
        let folder = |name: &str| target_scratch_dir(&parent.join(name), &run).unwrap();
        let (one, other) = (folder(&format!("{long}x")), folder(&format!("{long}y")));
        assert_ne!(one, other);
        for folder in [one, other] {
            let name = folder.file_name().unwrap();
            assert!(name.len() <= MAX_COMPONENT);
            assert!(is_target_scratch_name(name));
        }
    }

    #[test]
    fn a_recorded_folder_is_accepted_under_its_older_long_name_only() {
        let parent = std::env::temp_dir();
        let run = "0".repeat(32);
        let name = "n".repeat(240);
        let target = parent.join(&name);
        let accepts = |recorded: &Path| validate_target_scratch_dir(&target, &run, recorded);
        accepts(&target_scratch_dir(&target, &run).unwrap()).unwrap();
        // Too long to exist here, so only its name can be checked.
        let older = parent.join(sibling_name(OsStr::new(&name), &run));
        assert!(!matches!(
            accepts(&older),
            Err(RestoreError::ValidationFailed(_))
        ));
        let foreign = parent.join(sibling_name(OsStr::new("another"), &run));
        assert!(matches!(
            accepts(&foreign),
            Err(RestoreError::ValidationFailed(_))
        ));
    }
}
