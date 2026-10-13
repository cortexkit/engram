//! Engram owns checkout-local documents because module catalogs cannot address
//! paths outside their data/config roots. Only portable IDs survive capture;
//! absolute workspace locations remain machine-local configuration.

use engram_core::catalog::{CapturePlan, EntryRoot};
use engram_store::{GenerationCaptureSkip, GenerationCaptureSkipCause as Cause};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

const FOLDERS: [&str; 2] = ["internal-docs", "scripts"];

pub fn root_name(root: &Path) -> Result<&str, String> {
    if !root.is_absolute()
        || root.components().any(|part| {
            !matches!(
                part,
                Component::RootDir | Component::Prefix(_) | Component::Normal(_)
            )
        })
    {
        return Err(format!(
            "workspace root must be an absolute directory without traversal: {}",
            root.display()
        ));
    }
    let name = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "workspace root must have a portable final component".to_string())?;
    if !engram_core::restore::validate_restore_path(name) {
        return Err(format!("workspace root name is not portable: {name}"));
    }
    Ok(name)
}

pub fn validate_roots(roots: &[PathBuf]) -> Result<(), String> {
    let ids = roots
        .iter()
        .map(|root| root_name(root).map(|name| format!("workspace/{name}/.root/internal-docs")))
        .collect::<Result<Vec<_>, _>>()?;
    engram_core::restore::validate_restore_entry_ids(ids.iter().map(String::as_str))
        .map_err(|error| format!("workspace root names collide: {error:?}"))
}

pub struct Discovery {
    pub plan: CapturePlan,
    pub skips: Vec<GenerationCaptureSkip>,
}

fn skip(skips: &mut Vec<GenerationCaptureSkip>, id: &str, cause: Cause, reason: impl Into<String>) {
    skips.push(GenerationCaptureSkip {
        entry_id: id.into(),
        cause,
        reason: reason.into(),
    });
}

// Treat the configured workspace directory as the capture base, checking it
// and every relative component without following links, as filetree capture
// does. A linked `.cortexkit` parent must not hide a linked leaf folder.
fn directory(base: &Path, rel: &Path) -> Result<bool, (Cause, String)> {
    let mut path = base.to_path_buf();
    let components = std::iter::once(None).chain(rel.components().map(Some));
    for part in components {
        if let Some(part) = part {
            path.push(part);
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err((
                    Cause::WorkspaceSymlink,
                    format!("symlink refused: {}", path.display()),
                ))
            }
            Ok(meta) if !meta.is_dir() => {
                return Err((
                    Cause::WorkspaceUnavailable,
                    format!("not a directory: {}", path.display()),
                ))
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err((
                    Cause::WorkspaceUnavailable,
                    format!("{}: {error}", path.display()),
                ))
            }
        }
    }
    Ok(true)
}

fn folders(
    root: &Path,
    root_key: &str,
    repo: &str,
    index: usize,
    entries: &mut Vec<serde_json::Value>,
    indexes: &mut Vec<usize>,
    skips: &mut Vec<GenerationCaptureSkip>,
) {
    for folder in FOLDERS {
        let rel = if repo == ".root" {
            PathBuf::new()
        } else {
            PathBuf::from(repo)
        }
        .join(".cortexkit")
        .join(folder);
        let id = format!("workspace/{root_key}/{repo}/{folder}");
        match directory(root, &rel) {
            Ok(true) => {
                entries.push(serde_json::json!({"entry_id": id, "class": "portable", "mechanism": "filetree", "path": rel.to_str().expect("portable components")}));
                indexes.push(index);
            }
            Ok(false) => {}
            Err((cause, reason)) => skip(skips, &id, cause, reason),
        }
    }
}

pub fn discover(roots: &[PathBuf]) -> Result<Discovery, String> {
    validate_roots(roots)?;
    let mut entries = Vec::new();
    let mut indexes = Vec::new();
    let mut skips = Vec::new();
    for (index, root) in roots.iter().enumerate() {
        let key = root_name(root)?;
        let root_id = format!("workspace/{key}/.root");
        match directory(root, Path::new("")) {
            Ok(true) => {}
            Ok(false) => {
                skip(
                    &mut skips,
                    &root_id,
                    Cause::WorkspaceUnavailable,
                    "workspace root is absent",
                );
                continue;
            }
            Err((cause, reason)) => {
                skip(&mut skips, &root_id, cause, reason);
                continue;
            }
        }
        folders(
            root,
            key,
            ".root",
            index,
            &mut entries,
            &mut indexes,
            &mut skips,
        );
        let children = fs::read_dir(root)
            .map_err(|error| format!("reading workspace {}: {error}", root.display()))?;
        let mut children = children
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        children.sort_by_key(|child| child.file_name());
        for child in children {
            let name = child.file_name();
            let repo = name.to_string_lossy();
            let id = format!("workspace/{key}/{repo}");
            let meta = fs::symlink_metadata(child.path()).map_err(|error| error.to_string())?;
            if meta.file_type().is_symlink() {
                skip(
                    &mut skips,
                    &id,
                    Cause::WorkspaceSymlink,
                    "symlinked child refused",
                );
                continue;
            }
            if !meta.is_dir() || repo == ".cortexkit" {
                continue;
            }
            if name.to_str().is_none()
                || repo == ".root"
                || !engram_core::restore::validate_restore_path(&repo)
            {
                skip(
                    &mut skips,
                    &id,
                    Cause::WorkspaceInvalidName,
                    "checkout name is not portable or uses reserved .root",
                );
                continue;
            }
            match fs::symlink_metadata(child.path().join(".git")) {
                Ok(meta) if meta.file_type().is_symlink() => skip(
                    &mut skips,
                    &id,
                    Cause::WorkspaceSymlink,
                    "symlinked .git refused",
                ),
                Ok(meta) if meta.is_file() => skip(
                    &mut skips,
                    &id,
                    Cause::WorkspaceLinkedWorktree,
                    "linked worktree (.git file) skipped",
                ),
                Ok(meta) if meta.is_dir() => folders(
                    root,
                    key,
                    &repo,
                    index,
                    &mut entries,
                    &mut indexes,
                    &mut skips,
                ),
                Ok(_) => skip(
                    &mut skips,
                    &id,
                    Cause::WorkspaceNotGitCheckout,
                    "not a main git checkout (.git directory required)",
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => skip(
                    &mut skips,
                    &id,
                    Cause::WorkspaceNotGitCheckout,
                    "not a git checkout (.git absent)",
                ),
                Err(error) => skip(
                    &mut skips,
                    &id,
                    Cause::WorkspaceUnavailable,
                    format!("reading .git: {error}"),
                ),
            }
        }
    }
    // Use catalog validation, including filesystem-folded ID collision checks,
    // before assigning the capture-local typed root to engram's own entries.
    let descriptor =
        serde_json::json!({"schema_version": 1, "module_id": "engram", "entries": entries});
    let mut plan = engram_core::catalog::plan(&descriptor.to_string())
        .map_err(|error| format!("workspace catalog: {error:?}"))?;
    for (entry, index) in plan.include.iter_mut().zip(indexes) {
        entry.root = EntryRoot::Workspace(index);
    }
    Ok(Discovery { plan, skips })
}

pub fn original_target(id: &str, roots: &[PathBuf]) -> Result<PathBuf, (String, String)> {
    let parts = id.split('/').collect::<Vec<_>>();
    if parts.len() != 4
        || parts[0] != "workspace"
        || !FOLDERS.contains(&parts[3])
        || !engram_core::restore::validate_restore_path(id)
    {
        return Err((
            "workspace_entry_invalid".into(),
            format!("cannot resolve workspace entry: {id}"),
        ));
    }
    let root = roots
        .iter()
        .find(|root| root_name(root).ok() == Some(parts[1]))
        .ok_or_else(|| {
            (
                "workspace_root_unconfigured".into(),
                format!(
                    "{id}: workspace root {} is not configured on this machine",
                    parts[1]
                ),
            )
        })?;
    let rel = if parts[2] == ".root" {
        PathBuf::new()
    } else {
        PathBuf::from(parts[2])
    }
    .join(".cortexkit")
    .join(parts[3]);
    // A missing leaf is restorable, but an existing symlink must never redirect
    // a journaled install to a directory outside the configured workspace.
    directory(root, &rel)
        .map_err(|(_, reason)| ("workspace_target_refused".into(), format!("{id}: {reason}")))?;
    Ok(root.join(rel))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::getrandom(&mut random).unwrap();
            let dir =
                std::env::temp_dir().join(format!("workspace-discovery-{}", crate::hex16(&random)));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn root(&self) -> PathBuf {
            let root = self.0.join("Projects");
            fs::create_dir_all(&root).unwrap();
            root
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn checkout(root: &Path, repo: &str) {
        fs::create_dir_all(root.join(repo).join(".git")).unwrap();
        for folder in FOLDERS {
            fs::create_dir_all(root.join(repo).join(".cortexkit").join(folder)).unwrap();
        }
    }

    #[test]
    fn discovery_covers_only_root_and_immediate_main_checkouts() {
        let fixture = Fixture::new();
        let root = fixture.root();
        checkout(&root, "main");
        let linked = root.join("linked");
        fs::create_dir_all(linked.join(".cortexkit/internal-docs")).unwrap();
        fs::write(linked.join(".git"), "gitdir: /elsewhere").unwrap();
        fs::create_dir_all(root.join("plain/.cortexkit/scripts")).unwrap();
        checkout(&root.join("plain"), "nested");
        let discovery = discover(std::slice::from_ref(&root)).unwrap();
        let ids = discovery
            .plan
            .include
            .iter()
            .map(|entry| entry.entry_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            [
                "workspace/Projects/main/internal-docs",
                "workspace/Projects/main/scripts"
            ],
            "only main checkout folders may be captured"
        );
        assert!(discovery
            .plan
            .include
            .iter()
            .all(|entry| entry.root == EntryRoot::Workspace(0) && !entry.rel_path.is_absolute()));
        assert!(discovery
            .skips
            .iter()
            .any(|skip| skip.entry_id == "workspace/Projects/linked"
                && skip.cause == Cause::WorkspaceLinkedWorktree));
        assert!(discovery
            .skips
            .iter()
            .any(|skip| skip.entry_id == "workspace/Projects/plain"
                && skip.cause == Cause::WorkspaceNotGitCheckout));
        fs::create_dir_all(root.join(".cortexkit/internal-docs")).unwrap();
        let discovery = discover(&[root]).unwrap();
        assert_eq!(discovery.plan.include.len(), 3);
        assert_eq!(
            discovery.plan.include[0].entry_id,
            "workspace/Projects/.root/internal-docs"
        );
    }

    #[cfg(unix)]
    #[test]
    fn discovery_refuses_symlinked_folders_parents_children_and_roots() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let root = fixture.root();
        checkout(&root, "main");
        let outside = fixture.0.join("outside");
        fs::create_dir_all(outside.join("internal-docs")).unwrap();
        fs::write(outside.join("internal-docs/secret"), b"not workspace data").unwrap();
        fs::remove_dir(root.join("main/.cortexkit/internal-docs")).unwrap();
        symlink(
            outside.join("internal-docs"),
            root.join("main/.cortexkit/internal-docs"),
        )
        .unwrap();
        fs::create_dir_all(root.join("parent/.git")).unwrap();
        symlink(&outside, root.join("parent/.cortexkit")).unwrap();
        symlink(root.join("main"), root.join("linked-child")).unwrap();
        let discovery = discover(std::slice::from_ref(&root)).unwrap();
        assert_eq!(
            discovery
                .plan
                .include
                .iter()
                .map(|entry| entry.entry_id.as_str())
                .collect::<Vec<_>>(),
            ["workspace/Projects/main/scripts"],
            "symlinked folders must not become workspace entries"
        );
        assert_eq!(
            discovery
                .skips
                .iter()
                .filter(|skip| skip.cause == Cause::WorkspaceSymlink)
                .count(),
            4
        );
        let linked_root = fixture.0.join("LinkedProjects");
        symlink(&root, &linked_root).unwrap();
        let discovery = discover(&[linked_root]).unwrap();
        assert!(discovery.plan.include.is_empty());
        assert_eq!(discovery.skips[0].cause, Cause::WorkspaceSymlink);
        assert_eq!(
            original_target("workspace/Projects/main/internal-docs", &[root])
                .unwrap_err()
                .0,
            "workspace_target_refused"
        );
    }

    #[test]
    fn root_order_and_location_do_not_change_workspace_ids() {
        let fixture = Fixture::new();
        let a = fixture.root();
        let b = fixture.0.join("Other");
        checkout(&a, "repo");
        checkout(&b, "repo");
        let ids = |roots: &[PathBuf]| {
            let mut ids = discover(roots)
                .unwrap()
                .plan
                .include
                .into_iter()
                .map(|entry| entry.entry_id)
                .collect::<Vec<_>>();
            ids.sort();
            ids
        };
        assert_eq!(ids(&[a.clone(), b.clone()]), ids(&[b, a.clone()]));
        let moved = fixture.0.join("moved/Projects");
        fs::create_dir_all(moved.parent().unwrap()).unwrap();
        fs::rename(&a, &moved).unwrap();
        assert_eq!(
            ids(std::slice::from_ref(&moved)),
            [
                "workspace/Projects/repo/internal-docs",
                "workspace/Projects/repo/scripts"
            ]
        );
        assert!(validate_roots(&[moved.clone(), fixture.0.join("different/Projects")]).is_err());
        assert_eq!(
            original_target("workspace/Missing/repo/scripts", &[moved])
                .unwrap_err()
                .0,
            "workspace_root_unconfigured"
        );
    }
}
