//! Session-plane drivers.  The module owns persistence and scheduling; the
//! core crate owns the lease transition and token wire rules.
pub(crate) mod device_lease;
pub mod lease_driver;
pub mod read_cache;
pub mod records;
pub(crate) mod renewal;
pub mod state;
pub mod writer;

#[cfg(test)]
mod wall_clock_tests;

/// Test databases need cleanup even when an assertion panics. The store is
/// bound after this owner so its connection drops before the directory.
#[cfg(test)]
pub(crate) struct TestDirectory(pub std::path::PathBuf);
#[cfg(test)]
impl AsRef<std::path::Path> for TestDirectory {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}
#[cfg(test)]
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Bind deterministic retries to the exact plaintext. If the untrusted cloud
/// repeats an object ID, different plaintext must not reuse its encryption
/// key/nonce pair. Readers decrypt using the nonce transmitted in the header.
pub(crate) fn content_nonce(domain: &[u8], identity: &[u8], plaintext: &[u8]) -> [u8; 24] {
    let mut hash = blake3::Hasher::new();
    hash.update(domain);
    hash.update(identity);
    hash.update(blake3::hash(plaintext).as_bytes());
    hash.finalize().as_bytes()[..24].try_into().unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriterDeferral {
    LeaseNotActive(engram_store::LeaseState),
    PublicationBlocked(engram_store::LeasePubOk),
}

impl WriterDeferral {
    pub(crate) fn for_row(row: &engram_store::LeaseRow) -> Option<Self> {
        if row.state != engram_store::LeaseState::Active {
            Some(Self::LeaseNotActive(row.state))
        } else if row.pub_ok != engram_store::LeasePubOk::Ok {
            Some(Self::PublicationBlocked(row.pub_ok))
        } else {
            None
        }
    }
    pub(crate) fn json(self) -> serde_json::Value {
        match self {
            Self::LeaseNotActive(state) => {
                serde_json::json!({"deferred": "lease_not_active", "leaseState": state.as_str()})
            }
            Self::PublicationBlocked(value) => {
                serde_json::json!({"deferred": "publication_blocked", "pubOk": value.as_str()})
            }
        }
    }
}

pub(crate) enum WriterOutcome {
    Uploaded(usize),
    Deferred(WriterDeferral),
    /// Nothing holds back this session, but Engram uploads nothing now.
    Held(crate::UploadHold),
}

impl WriterOutcome {
    pub(crate) fn json(self) -> serde_json::Value {
        match self {
            Self::Uploaded(count) => serde_json::json!({"uploaded": count}),
            Self::Deferred(reason) => reason.json(),
            Self::Held(hold) => serde_json::json!({"deferred": hold.code()}),
        }
    }
    pub(crate) fn require_upload(self) -> Result<(), (String, String)> {
        match self {
            Self::Uploaded(_) => Ok(()),
            outcome @ (Self::Deferred(_) | Self::Held(_)) => {
                let detail = outcome.json();
                Err((
                    detail["deferred"].as_str().unwrap().into(),
                    detail.to_string(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod nonce_tests {
    #[test]
    fn session_tail_seal_binds_bytes_at_identical_positions() {
        let uploader = super::lease_driver::CloudTailUploader {
            target: crate::cloud::CloudTarget::new("http://unused".into(), String::new(), None),
            account_id: [1; 16],
            account_generation: 0,
            keyset_id: [2; 16],
            key_epoch: 0,
            bmk: [4; 32],
        };
        let mut upload = super::writer::TailUpload {
            object_id: [3; 16],
            session_ref: [5; 16],
            claim_seq: 1,
            first_seq: 1,
            last_seq: 1,
            bytes: b"first".to_vec(),
        };
        let first = uploader.seal_tail(&upload).unwrap();
        assert_eq!(first, uploader.seal_tail(&upload).unwrap());
        upload.bytes = b"other".to_vec();
        let second = uploader.seal_tail(&upload).unwrap();
        assert_ne!(
            engram_core::envelope::parse_header(&first).unwrap().nonce,
            engram_core::envelope::parse_header(&second).unwrap().nonce
        );
        assert_ne!(
            first[engram_core::fmt::OBJECT_HEADER_LEN..],
            second[engram_core::fmt::OBJECT_HEADER_LEN..]
        );
    }

    #[test]
    fn session_nonce_binds_exact_sealed_bytes_and_retries() {
        use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
        let context = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id: [3; 16],
            object_type: ObjectType::Slab,
            key_epoch: 0,
            encoding: Encoding::Raw,
        };
        for domain in [
            b"engram/tail-nonce".as_slice(),
            b"engram/fold-commit-nonce".as_slice(),
        ] {
            let first = super::content_nonce(domain, &[3; 24], b"first bytes");
            let second = super::content_nonce(domain, &[3; 24], b"other bytes");
            assert_ne!(first, second, "different plaintext at identical positions");
            let wire = envelope::seal(&[4; 32], &context, &first, b"first bytes").unwrap();
            let retry = envelope::seal(
                &[4; 32],
                &context,
                &super::content_nonce(domain, &[3; 24], b"first bytes"),
                b"first bytes",
            )
            .unwrap();
            assert_eq!(wire, retry);
            assert_ne!(
                wire,
                envelope::seal(&[4; 32], &context, &second, b"other bytes").unwrap()
            );
        }
    }
}
