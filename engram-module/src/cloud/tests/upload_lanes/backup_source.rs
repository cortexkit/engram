use super::*;
use crate::test_support::captured_log;
use engram_core::backup_source::SEALED_LEN;
use engram_core::staging::BACKUP_SOURCE_FILE;
use std::fs;
use std::path::{Path, PathBuf};

const WARNING: &str = "WARN could not read staged backup source; uploading the manifest without it";
const OPAQUE: [u8; SEALED_LEN] = [0xAB; SEALED_LEN];

fn staged_source(publication: &Publication) -> PathBuf {
    publication
        .directory
        .join("staging")
        .join(BACKUP_SOURCE_FILE)
}

fn source_warnings(work: impl FnOnce()) -> Vec<String> {
    captured_log(work)
        .into_iter()
        .filter(|line| line.starts_with("WARN ") && line.contains("staged backup source"))
        .collect()
}

#[test]
fn manifest_retries_send_the_same_opaque_snapshot() {
    let (_directory, publication) = Publication::staged("source-retries", &[100]);
    let path = staged_source(&publication);
    fs::write(&path, OPAQUE).unwrap();
    let attempts = AtomicUsize::new(0);
    let (edge, url) = Edge::answering(move |_, put| {
        if put.id == hex(&MANIFEST_ID) {
            match attempts.fetch_add(1, SeqCst) {
                0 => {
                    fs::write(&path, b"now truncated").unwrap();
                    return PutReply::Drop;
                }
                1 => return PutReply::Drop,
                _ => {}
            }
        }
        PutReply::Stored
    });
    let warnings = source_warnings(|| {
        let response = publication.publish(&url, 1, ONE_MINUTE).unwrap();
        assert_eq!(response["transferredObjects"], 2);
        assert_eq!(response["transferredBytes"], 104);
        assert_eq!(response["objectUploadRetries"], 2);
    });
    assert!(warnings.is_empty(), "{warnings:?}");
    let puts = edge.seen.puts.lock().unwrap();
    assert_eq!(puts.len(), 4);
    assert_eq!(puts[0].id, object_id(0));
    assert_eq!(puts[0].backup_source, None);
    let expected = "ab".repeat(137);
    for put in &puts[1..] {
        assert_eq!(put.id, hex(&MANIFEST_ID));
        assert_eq!(put.backup_source.as_deref(), Some(expected.as_str()));
    }
}

#[test]
fn unusable_snapshot_warns_once_and_is_read_again_after_restart() {
    let (directory, publication) = Publication::staged("source-restart", &[100]);
    let path = staged_source(&publication);
    fs::write(&path, b"truncated").unwrap();
    let attempts = AtomicUsize::new(0);
    let (edge, url) = Edge::answering(move |_, put| {
        if put.id == hex(&MANIFEST_ID) {
            match attempts.fetch_add(1, SeqCst) {
                0 => {
                    fs::write(&path, OPAQUE).unwrap();
                    return PutReply::Drop;
                }
                1 => return PutReply::Drop,
                2 => return PutReply::Status(400, r#"{"code":"invalid_request"}"#),
                _ => {}
            }
        }
        PutReply::Stored
    });
    assert_eq!(
        source_warnings(|| {
            publication.publish(&url, 1, ONE_MINUTE).unwrap_err();
        }),
        [WARNING]
    );
    assert_eq!(publication.receipts(), BTreeSet::from([object_id(0)]));
    drop(publication);

    let reopened = Publication::open(directory.0.clone());
    assert!(source_warnings(|| {
        let response = reopened.publish(&url, 1, ONE_MINUTE).unwrap();
        assert_eq!(response["resumedObjects"], 1);
        assert_eq!(response["transferredObjects"], 1);
    })
    .is_empty());
    let puts = edge.seen.puts.lock().unwrap();
    assert_eq!(puts.len(), 5);
    assert!(puts[..4].iter().all(|put| put.backup_source.is_none()));
    assert_eq!(puts[4].id, hex(&MANIFEST_ID));
    assert_eq!(
        puts[4].backup_source.as_deref(),
        Some("ab".repeat(137).as_str())
    );
}

fn assert_upload_without_source(publication: &Publication, expected_warnings: &[&str]) {
    let (edge, url) = Edge::answering(|_, _| PutReply::Stored);
    assert_eq!(
        source_warnings(|| {
            let response = publication.publish(&url, 1, ONE_MINUTE).unwrap();
            assert_eq!(response["transferredObjects"], 1);
        }),
        expected_warnings
    );
    assert_eq!(edge.put_ids(), [hex(&MANIFEST_ID)]);
    assert_eq!(edge.seen.puts.lock().unwrap()[0].backup_source, None);
}

#[test]
fn absent_or_unusable_source_does_not_block_the_manifest() {
    fn absent(_: &Path) {}
    fn short(path: &Path) {
        fs::write(path, [0; SEALED_LEN - 1]).unwrap();
    }
    fn oversized(path: &Path) {
        fs::write(path, [0; SEALED_LEN + 1]).unwrap();
    }
    fn directory(path: &Path) {
        fs::create_dir(path).unwrap();
    }
    for (name, prepare) in [
        ("absent", absent as fn(&Path)),
        ("short", short),
        ("oversized", oversized),
        ("directory", directory),
    ] {
        let (_directory, publication) = Publication::staged(name, &[]);
        prepare(&staged_source(&publication));
        let warnings: &[_] = if name == "absent" { &[] } else { &[WARNING] };
        assert_upload_without_source(&publication, warnings);
    }
}

#[cfg(unix)]
#[test]
fn links_are_not_followed_even_when_their_target_is_a_valid_size() {
    for target_exists in [false, true] {
        let (directory, publication) = Publication::staged("source-link", &[]);
        let target = directory.0.join("target");
        if target_exists {
            fs::write(&target, OPAQUE).unwrap();
        }
        std::os::unix::fs::symlink(&target, staged_source(&publication)).unwrap();
        assert_upload_without_source(&publication, &[WARNING]);
    }
}

#[cfg(unix)]
#[test]
fn an_unreadable_source_does_not_block_the_manifest() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_directory, publication) = Publication::staged("unreadable-source", &[]);
    let path = staged_source(&publication);
    fs::write(&path, OPAQUE).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(
        fs::File::open(&path).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_upload_without_source(&publication, &[WARNING]);
}

#[test]
fn landed_and_receipted_manifests_do_not_read_the_source_or_resend() {
    for landed in [true, false] {
        let (_directory, publication) = Publication::staged("source-already-sent", &[100]);
        // A probe that tried to read this file would warn.
        fs::write(staged_source(&publication), b"truncated").unwrap();
        let (edge, url) = Edge::answering(|_, _| PutReply::Stored);
        if landed {
            *edge.seen.head.lock().unwrap() = Some((MANIFEST_ID, [0xC0; 32]));
        } else {
            publication
                .store
                .put_publication_upload_receipt(PUB_ID, MANIFEST_ID, MANIFEST_ID)
                .unwrap();
        }
        let warnings = source_warnings(|| {
            let response = publication.publish(&url, 1, ONE_MINUTE).unwrap();
            assert_eq!(response["resumedObjects"], if landed { 2 } else { 1 });
        });
        assert!(warnings.is_empty(), "{warnings:?}");
        let puts = edge.seen.puts.lock().unwrap();
        assert_eq!(puts.len(), usize::from(!landed));
        if !landed {
            assert_eq!(puts[0].id, object_id(0));
            assert_eq!(puts[0].backup_source, None);
        }
    }
}
