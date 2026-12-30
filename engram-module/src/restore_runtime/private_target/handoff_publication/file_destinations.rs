use std::{ffi::OsStr, fs, path::Path};

use super::{ContentError, Directory, Node, Payload};

/// A file destination carries one direct file, even when the manifest's item
/// path is nested. Rename the verified scratch file before the one verified
/// copy into the private directory beside the final handoff folder, which
/// can be on a different volume from the scratch file.
pub(super) fn normalize(
    work: &Path,
    output: &mut Directory,
    destinations: &[(&str, &str)],
) -> Result<(), ContentError> {
    if destinations.is_empty() {
        return Ok(());
    }
    let files = work.join("handoff-files");
    engram_core::private_fs::create_dir(&files).map_err(|_| ContentError::Scratch)?;
    for (index, (entry, destination)) in destinations.iter().enumerate() {
        let name = destination.rsplit('/').next().unwrap_or_default();
        if !engram_core::native_paths::windows_component_ok(name) {
            return Err(ContentError::FileDestinationShape);
        }
        let Some(Payload::Directory(dir)) = output
            .0
            .get_mut(OsStr::new(entry))
            .map(|node| &mut node.payload)
        else {
            return Err(ContentError::FileDestinationShape);
        };
        let mut file = only_file(std::mem::take(dir))?;
        let Payload::File(source, _) = &mut file.payload else {
            unreachable!("only_file returned a directory")
        };
        let normalized = files.join(index.to_string());
        fs::rename(&*source, &normalized).map_err(|_| ContentError::Write)?;
        *source = normalized;
        dir.0.insert(name.into(), file);
    }
    Ok(())
}

fn only_file(mut dir: Directory) -> Result<Node, ContentError> {
    loop {
        if dir.0.len() != 1 {
            return Err(ContentError::FileDestinationShape);
        }
        let (_, node) = dir.0.pop_first().expect("one node");
        match node.payload {
            Payload::Directory(child) => dir = child,
            Payload::File(_, ref file) if !file.symlink => return Ok(node),
            _ => return Err(ContentError::FileDestinationShape),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::restore::PreparedNode;

    fn file(dir: &mut Directory, root: &Path, path: &str, symlink: bool) {
        let source = root.join(path);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"verified").unwrap();
        dir.insert(
            Path::new(path),
            Payload::File(
                source,
                PreparedNode {
                    digest: *blake3::hash(b"verified").as_bytes(),
                    bytes: 8,
                    symlink,
                },
            ),
        )
        .unwrap();
    }

    #[test]
    fn a_file_destination_rejects_two_payloads_or_a_link() {
        for extra in [false, true] {
            let scratch = tempfile::tempdir().unwrap();
            let mut output = Directory::default();
            file(
                &mut output,
                scratch.path(),
                "entry/nested/source.db",
                !extra,
            );
            if extra {
                file(&mut output, scratch.path(), "entry/second/payload", false);
            }
            assert_eq!(
                normalize(
                    scratch.path(),
                    &mut output,
                    &[("entry", "db/destination.db")]
                ),
                Err(ContentError::FileDestinationShape)
            );
            assert!(scratch.path().join("entry/nested/source.db").is_file());
            assert!(fs::read_dir(scratch.path().join("handoff-files"))
                .unwrap()
                .next()
                .is_none());
        }
    }

    #[test]
    fn a_single_nested_payload_takes_the_file_destination_name_only() {
        let scratch = tempfile::tempdir().unwrap();
        let mut output = Directory::default();
        file(&mut output, scratch.path(), "file/nested/source.db", false);
        file(
            &mut output,
            scratch.path(),
            "folder/nested/source.db",
            false,
        );
        normalize(
            scratch.path(),
            &mut output,
            &[("file", "db/destination.db")],
        )
        .unwrap();

        let Payload::Directory(file) = &output.0[OsStr::new("file")].payload else {
            panic!("missing file entry")
        };
        let Payload::File(source, expected) = &file.0[OsStr::new("destination.db")].payload else {
            panic!("missing direct file")
        };
        assert_eq!(expected.bytes, 8);
        assert_eq!(file.0.len(), 1);
        assert_eq!(fs::read(source).unwrap(), b"verified");
        assert!(!scratch.path().join("file/nested/source.db").exists());

        let Payload::Directory(folder) = &output.0[OsStr::new("folder")].payload else {
            panic!("missing folder entry")
        };
        let Payload::Directory(nested) = &folder.0[OsStr::new("nested")].payload else {
            panic!("folder's path changed")
        };
        assert!(nested.0.contains_key(OsStr::new("source.db")));
        assert!(scratch.path().join("folder/nested/source.db").is_file());
    }
}
