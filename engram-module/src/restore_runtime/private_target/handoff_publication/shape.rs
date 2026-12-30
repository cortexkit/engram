use std::{collections::BTreeMap, fs, io, path::Path};

use serde::{Deserialize, Serialize};

use super::{Directory, Payload, DESCRIPTOR};

/// A metadata-only receipt for the tree whose bytes were verified when written:
/// one digest over every name, kind and file size. A folder can hold hundreds of
/// thousands of files, and the record with the receipts is read every few
/// seconds during a restore, so it doesn't list them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::restore_runtime) struct FolderShape(String);

#[derive(Default)]
struct Tree(BTreeMap<String, Child>);

enum Child {
    Directory(Tree),
    File(u64),
}

impl FolderShape {
    pub(super) fn staged(dir: &Directory) -> Option<Self> {
        Tree::staged(dir).map(|tree| tree.shape())
    }

    pub(in crate::restore_runtime) fn matches(&self, root: &Path) -> io::Result<bool> {
        Ok(Self::read_verified(root)?.is_some_and(|found| found == *self))
    }

    /// The shape of a published folder, or `None` if it holds anything but plain
    /// files and folders. Keep I/O failures separate from a changed tree.
    pub(in crate::restore_runtime) fn read_verified(root: &Path) -> io::Result<Option<Self>> {
        if !plain_metadata(&root.join(DESCRIPTOR))?.is_some_and(|meta| meta.is_file()) {
            return Ok(None);
        }
        Ok(Tree::read(root, true)?.map(|tree| tree.shape()))
    }
}

impl Tree {
    fn shape(&self) -> FolderShape {
        let mut hash = blake3::Hasher::new_derive_key("engram/restore-folder-shape/v1");
        self.hash(&mut hash);
        FolderShape(hash.finalize().to_hex().to_string())
    }

    /// Every field has a length or a fixed width, so two trees can't read alike.
    fn hash(&self, hash: &mut blake3::Hasher) {
        hash.update(&(self.0.len() as u64).to_le_bytes());
        for (name, child) in &self.0 {
            hash.update(&(name.len() as u64).to_le_bytes());
            hash.update(name.as_bytes());
            match child {
                Child::Directory(inner) => {
                    hash.update(&[0]);
                    inner.hash(hash);
                }
                Child::File(bytes) => {
                    hash.update(&[1]);
                    hash.update(&bytes.to_le_bytes());
                }
            }
        }
    }

    fn staged(dir: &Directory) -> Option<Self> {
        let entries = dir
            .0
            .iter()
            .map(|(name, node)| {
                let child = match &node.payload {
                    Payload::Directory(dir) => Child::Directory(Self::staged(dir)?),
                    Payload::File(_, prepared) if !prepared.symlink => Child::File(prepared.bytes),
                    _ => return None,
                };
                Some((name.to_str()?.to_owned(), child))
            })
            .collect::<Option<_>>()?;
        Some(Self(entries))
    }

    fn read(dir: &Path, root: bool) -> io::Result<Option<Self>> {
        let mut tree = Self::default();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                return Ok(None);
            };
            if root && name == DESCRIPTOR {
                continue;
            }
            let Some(metadata) = plain_metadata(&entry.path())? else {
                return Ok(None);
            };
            let child = if metadata.is_dir() {
                let Some(child) = Self::read(&entry.path(), false)? else {
                    return Ok(None);
                };
                Child::Directory(child)
            } else if metadata.is_file() {
                Child::File(metadata.len())
            } else {
                return Ok(None);
            };
            tree.0.insert(name, child);
        }
        Ok(Some(tree))
    }
}

fn plain_metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // A reparse point can redirect a directory even if its file type
        // appears ordinary to this process.
        if metadata.file_attributes() & 0x400 != 0 {
            return Ok(None);
        }
    }
    Ok(Some(metadata))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shape_changes_with_every_name_kind_and_size_and_stays_small() {
        let root = std::env::temp_dir().join(format!("engram-shape-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join(DESCRIPTOR), b"{}").unwrap();
        fs::write(root.join("a/one"), b"12").unwrap();
        fs::write(root.join("two"), b"3").unwrap();
        let shape = FolderShape::read_verified(&root).unwrap().unwrap();
        assert!(shape.matches(&root).unwrap());
        assert_eq!(serde_json::to_vec(&shape).unwrap().len(), 66);

        fs::write(root.join("two"), b"33").unwrap();
        assert!(!shape.matches(&root).unwrap());
        fs::write(root.join("two"), b"4").unwrap();
        // Only sizes are compared; a real preparation checks the contents.
        assert!(shape.matches(&root).unwrap());
        fs::rename(root.join("a/one"), root.join("a/b/one")).unwrap();
        assert!(!shape.matches(&root).unwrap());
        fs::rename(root.join("a/b/one"), root.join("a/one")).unwrap();
        fs::remove_dir(root.join("a/b")).unwrap();
        fs::write(root.join("a/b"), b"").unwrap();
        assert!(!shape.matches(&root).unwrap());
        fs::remove_file(root.join("a/b")).unwrap();
        fs::create_dir(root.join("a/b")).unwrap();
        assert!(shape.matches(&root).unwrap());
        fs::remove_file(root.join(DESCRIPTOR)).unwrap();
        assert_eq!(
            shape.matches(&root).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
