//! Read and compact opaque session records without interpreting producer data.
//!
//! A fold is a signed WalSegment commit stored in a Slab envelope, rather
//! than a generation Manifest. Its CommitRef lives in TokenBody::folded_commit
//! and its data slabs are included in the session's protected object set.

use super::writer::{TailUpload, TailUploader, WalSource, WriterLoop, TAIL_BYTE_BUDGET};
use crate::{cloud::CloudTarget, keystore::Keystore};
use engram_core::commit::{
    CommitHeader, CommitRef, DataRef, Entry, Item, ItemKind, ObjRef, SignedCommit,
};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};

fn open_object(
    target: &CloudTarget,
    ks: &Keystore,
    id: [u8; 16],
    epoch: u32,
    encoding: u8,
    kind: ObjectType,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let wire = target
        .get_object(&id)
        .map_err(|error| format!("session object fetch: {error:?}"))?
        .ok_or("session object is missing")?;
    let bmk = ks
        .bmk_for_epoch(epoch)
        .ok_or("session key epoch is unavailable")?;
    let context = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: id,
        object_type: kind,
        key_epoch: epoch,
        encoding: Encoding::from_u8(encoding).ok_or("invalid session encoding")?,
    };
    let raw = envelope::open(&bmk, &context, &wire)
        .map_err(|error| format!("session object authentication: {error:?}"))?;
    Ok((raw, wire))
}

pub fn fold_refs(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
) -> Result<Vec<ObjRef>, String> {
    let (raw, _) = open_object(
        target,
        ks,
        reference.object_id,
        reference.key_epoch,
        reference.encoding_id,
        ObjectType::Slab,
    )?;
    let (commit, entries) =
        engram_core::commit::decode_manifest_plaintext(&raw).ok_or("session fold decode failed")?;
    if commit.commit_hash() != reference.commit_hash
        || !commit.body_matches(&entries)
        || !ks.roster_devices.iter().any(|(key, _)| {
            ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| commit.verify(&key))
        })
    {
        return Err("session fold signature or body is invalid".into());
    }
    let mut refs = Vec::new();
    for entry in entries {
        for item in entry.items {
            if item.kind != ItemKind::WalSegment {
                return Err("session fold contains a non-WAL item".into());
            }
            for data in item.data {
                match data {
                    DataRef::Whole { obj } => refs.push(obj),
                    _ => return Err("session fold contains a partial record slab".into()),
                }
            }
        }
    }
    Ok(refs)
}

pub fn read_bytes(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
) -> Result<Vec<u8>, String> {
    let mut refs = body
        .folded_commit
        .as_ref()
        .map(|reference| fold_refs(target, ks, reference))
        .transpose()?
        .unwrap_or_default();
    refs.extend(body.tails.clone());
    let mut bytes = Vec::new();
    for reference in refs {
        let (raw, wire) = open_object(
            target,
            ks,
            reference.object_id,
            reference.key_epoch,
            reference.encoding_id,
            ObjectType::Slab,
        )?;
        if raw.len() as u64 != reference.raw_len
            || *blake3::hash(&raw).as_bytes() != reference.digest
            || wire.len() as u64 != reference.wire_len
            || *blake3::hash(&wire).as_bytes() != reference.wire_b3
        {
            return Err("session tail reference is corrupt".into());
        }
        bytes.extend(raw);
    }
    Ok(bytes)
}

#[derive(Debug)]
pub enum FoldError {
    Invalid(String),
    ClaimConflict { watermark: u64 },
}
impl From<String> for FoldError {
    fn from(error: String) -> Self {
        Self::Invalid(error)
    }
}
impl From<&str> for FoldError {
    fn from(error: &str) -> Self {
        Self::Invalid(error.into())
    }
}
impl From<crate::cloud::CloudError> for FoldError {
    fn from(error: crate::cloud::CloudError) -> Self {
        Self::from(super::lease_driver::upload_cloud_error(error))
    }
}
impl From<super::writer::UploadError> for FoldError {
    fn from(error: super::writer::UploadError) -> Self {
        match error {
            super::writer::UploadError::ClaimSeqConflict { watermark } => {
                Self::ClaimConflict { watermark }
            }
            other => Self::Invalid(format!("fold upload: {other:?}")),
        }
    }
}

pub fn compact<W: WalSource, U: TailUploader>(
    target: &CloudTarget,
    ks: &Keystore,
    body: &mut engram_core::cloud::token::TokenBody,
    writer: &mut WriterLoop<W, U>,
    store: &engram_store::EngramStore,
) -> Result<Vec<[u8; 16]>, FoldError> {
    let bytes = read_bytes(target, ks, body)?;
    let records = super::records::decode(&bytes)?;
    super::records::stream_ends(&records)?;
    let (epoch, bmk) = ks.write_key().ok_or("session write key is unavailable")?;
    let mut slabs: Vec<Vec<u8>> = vec![];
    for record in records {
        let encoded = super::records::encode(&record)?;
        if slabs
            .last()
            .is_none_or(|slab| slab.len() + encoded.len() > TAIL_BYTE_BUDGET)
        {
            slabs.push(Vec::new());
        }
        slabs.last_mut().unwrap().extend(encoded);
    }
    let generation = body.account_generation;
    let uploader = super::lease_driver::CloudTailUploader {
        target: target.clone(),
        account_id: ks.account_id,
        account_generation: generation,
        keyset_id: ks.keyset_id,
        key_epoch: epoch,
        bmk,
    };
    let mut refs = Vec::new();
    for raw in slabs {
        let seq = writer.consume_claim_seq();
        writer
            .persist_claim_seq(store)
            .map_err(|error| error.to_string())?;
        let mut material = body.session_ref.to_vec();
        material.extend_from_slice(&seq.to_le_bytes());
        material.extend_from_slice(b"fold-slab");
        let id = blake3::hash(&material).as_bytes()[..16].try_into().unwrap();
        let mut upload = TailUpload {
            object_id: id,
            session_ref: body.session_ref,
            claim_seq: seq,
            first_seq: 0,
            last_seq: body.last_seq,
            bytes: raw.clone(),
        };
        upload.bytes = uploader
            .seal_tail(&upload)
            .map_err(|error| format!("fold slab seal: {error:?}"))?;
        let reference = ObjRef {
            object_id: id,
            digest: *blake3::hash(&raw).as_bytes(),
            encoding_id: Encoding::Raw as u8,
            key_epoch: epoch,
            raw_len: raw.len() as u64,
            wire_len: upload.bytes.len() as u64,
            wire_b3: *blake3::hash(&upload.bytes).as_bytes(),
        };
        target
            .put_session_tail(ks.account_id, generation, upload)
            .map_err(FoldError::from)?;
        refs.push(reference);
    }
    let ids = refs.iter().map(|reference| reference.object_id).collect();
    let entries = vec![Entry {
        entry_id: "session/wal".into(),
        adapter_version: 1,
        class: 0,
        capture_stamp: 0,
        cursor_authority: 0,
        items: vec![Item {
            path: "records".into(),
            kind: ItemKind::WalSegment,
            mode: 0,
            raw_len: bytes.len() as u64,
            digest: *blake3::hash(&bytes).as_bytes(),
            data: refs.into_iter().map(|obj| DataRef::Whole { obj }).collect(),
            symlink_target: String::new(),
        }],
    }];
    let header = CommitHeader {
        fmt_features: 0,
        writer_device_id: ks.device_pseudonym,
        writer_device_seq: body.token_seq,
        control_head: ks.control_head,
        parents: vec![],
        key_epoch: epoch,
        entries_hash: [0; 32],
        state_root: [0; 32],
        checkpoint: true,
        checkpoint_anchors: vec![],
        header_archives: vec![],
    };
    let commit = SignedCommit::build(
        header,
        &entries,
        &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
    );
    let seq = writer.consume_claim_seq();
    writer
        .persist_claim_seq(store)
        .map_err(|error| error.to_string())?;
    let mut material = body.session_ref.to_vec();
    material.extend_from_slice(&seq.to_le_bytes());
    material.extend_from_slice(b"fold-commit");
    let id = blake3::hash(&material).as_bytes()[..16].try_into().unwrap();
    let context = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: id,
        object_type: ObjectType::Slab,
        key_epoch: epoch,
        encoding: Encoding::Zstd,
    };
    let plaintext = commit.to_manifest_plaintext(&entries);
    let nonce = super::content_nonce(b"engram/fold-commit-nonce", &material, &plaintext);
    let sealed = envelope::seal(&bmk, &context, &nonce, &plaintext)
        .map_err(|error| format!("fold commit seal: {error:?}"))?;
    target
        .put_session_tail(
            ks.account_id,
            generation,
            TailUpload {
                object_id: id,
                session_ref: body.session_ref,
                claim_seq: seq,
                first_seq: 0,
                last_seq: body.last_seq,
                bytes: sealed,
            },
        )
        .map_err(|error| FoldError::from(super::lease_driver::upload_cloud_error(error)))?;
    body.folded_commit = Some(CommitRef {
        object_id: id,
        commit_hash: commit.commit_hash(),
        key_epoch: epoch,
        encoding_id: Encoding::Zstd as u8,
    });
    body.tails.clear();
    Ok(ids)
}
