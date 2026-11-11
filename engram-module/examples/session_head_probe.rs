//! Read-only session-head diagnostic. Minting a short-lived bearer token is the
//! only POST outside the session read route; no lease is acquired or renewed,
//! no roots are attested, and no local store or read cache is opened.
//!
//! ENGRAM_WORKER_URL=https://worker.example cargo run -p engram-module \
//!   --example session_head_probe -- <data-dir-or-keystore.json> <session-ref>...

// Include the daemon's client and key loader rather than inventing another
// authentication or HTTP protocol for an operator diagnostic.
#[allow(dead_code)]
#[path = "../src/cloud.rs"]
mod cloud;
#[allow(dead_code)]
#[path = "../src/session/device_lease.rs"]
pub(crate) mod device_lease_impl;
#[allow(dead_code)]
#[path = "../src/keystore.rs"]
mod keystore;
#[allow(dead_code)]
#[path = "../src/private_data.rs"]
mod private_data;
#[allow(dead_code)]
#[path = "../src/session/writer.rs"]
pub(crate) mod writer_impl;
mod session {
    pub(crate) use crate::device_lease_impl as device_lease;
    pub(crate) use crate::writer_impl as writer;
}
#[cfg(windows)]
#[path = "../src/private_data/windows.rs"]
mod private_windows;

use engram_core::cloud::{session_gateway::TokenCasRequest, token::TokenBlob};
use engram_core::envelope::{ObjectContext, ObjectType};
use serde_json::{json, Value};
use std::path::Path;

type ProbeResult<T> = Result<T, String>;

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn session_wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after Unix epoch")
        .as_millis() as u64
}

fn keystore_genesis_wire(out: &engram_core::account::GenesisOutput) -> Vec<u8> {
    engram_core::control::record_to_bytes(&out.genesis)
}

fn fixed_hex<const N: usize>(text: &str) -> ProbeResult<[u8; N]> {
    cloud::hex_decode_public(text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("expected {} hexadecimal characters: {text}", N * 2))
}

fn open_object(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    id: [u8; 16],
    kind: ObjectType,
) -> ProbeResult<Vec<u8>> {
    let wire = target
        .get_object(&id)
        .map_err(|error| format!("object {}: {error:?}", hex_bytes(&id)))?
        .ok_or_else(|| format!("object {} is absent", hex_bytes(&id)))?;
    let header = engram_core::envelope::parse_header(&wire)
        .map_err(|error| format!("object header: {error:?}"))?;
    if header.object_type != kind {
        return Err("object has an unexpected envelope type".into());
    }
    let bmk = ks
        .bmk_for_epoch(header.key_epoch)
        .ok_or("object key epoch is unavailable")?;
    engram_core::envelope::open(
        &bmk,
        &ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: id,
            object_type: kind,
            key_epoch: header.key_epoch,
            encoding: header.encoding,
        },
        &wire,
    )
    .map_err(|error| format!("object authenticated open: {error:?}"))
}

fn main() {
    if let Err(error) = run() {
        eprintln!("session_head_probe: {error}");
        std::process::exit(1);
    }
}

fn run() -> ProbeResult<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        return Err("usage: session_head_probe <data-dir-or-keystore.json> <32-hex-session-ref>...; set ENGRAM_WORKER_URL".into());
    }
    let sessions = args[1..]
        .iter()
        .map(|text| fixed_hex::<16>(text))
        .collect::<ProbeResult<Vec<_>>>()?;
    let path = Path::new(&args[0]);
    let data_dir = if path.file_name().is_some_and(|name| name == "keystore.json") {
        path.parent().ok_or("keystore path has no parent")?
    } else {
        path
    };
    let ks = keystore::KeystoreFile::new(data_dir)
        .load()
        .map_err(|error| format!("load keystore: {error:?}"))?
        .ok_or("keystore is absent")?;
    let base = std::env::var("ENGRAM_WORKER_URL").map_err(|_| "set ENGRAM_WORKER_URL")?;
    let target = cloud::CloudTarget::new(base, String::new(), None);
    target
        .ensure_worker_token(&ks)
        .map_err(|error| format!("mint worker token: {error:?}"))?;
    let mut failed = false;
    for session in sessions {
        let output = match probe(&target, &ks, session) {
            Ok(output) => output,
            Err(error) => {
                failed = true;
                json!({"session_ref": hex_bytes(&session), "error": error})
            }
        };
        println!("{}", serde_json::to_string(&output).unwrap());
    }
    if failed {
        return Err("one or more session reads failed (see JSON output)".into());
    }
    Ok(())
}

fn probe(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
) -> ProbeResult<Value> {
    // lease_read is the daemon's read-only session status operation. Supplying
    // the device also asks for its attested roots; it does not acquire a term.
    let status = target
        .session_request(
            ks.account_id,
            &json!({"operation": "lease_read", "session_ref": session,
                "device": ks.device_pseudonym}),
        )
        .map_err(|error| format!("lease read: {error:?}"))?;
    let mut output = json!({"session_ref": hex_bytes(&session), "lease_read": status});
    let Some(id) = status["currentObjectId"].as_str() else {
        if status["tokenSeq"].as_u64() != Some(0) {
            return Err("nonempty session has no current token object id".into());
        }
        output["head"] = Value::Null;
        return Ok(output);
    };
    let object_id = fixed_hex::<16>(id)?;
    let wire = target
        .get_object(&object_id)
        .map_err(|error| format!("token fetch: {error:?}"))?
        .ok_or("current token object is absent")?;
    let blob =
        TokenBlob::from_wire(object_id, wire).map_err(|error| format!("token blob: {error:?}"))?;
    let header = engram_core::envelope::parse_header(&blob.wire)
        .map_err(|error| format!("token envelope: {error:?}"))?;
    let bmk = ks
        .bmk_for_epoch(header.key_epoch)
        .ok_or("token key epoch is unavailable")?;
    let token = blob
        .open(
            &bmk,
            &ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                object_id,
                object_type: ObjectType::Token,
                key_epoch: header.key_epoch,
                encoding: header.encoding,
            },
        )
        .map_err(|error| format!("token authenticated open: {error:?}"))?;
    if token.body.session_ref != session
        || token.body.account_id != ks.account_id
        || header.object_type != ObjectType::Token
        || !ks.roster_devices.iter().any(|(key, holder)| {
            *holder == token.body.holder
                && ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| token.verify(&key))
        })
    {
        return Err("token signature, envelope type or account/session binding is invalid".into());
    }
    let head_hash = fixed_hex::<32>(
        status["currentHeaderHash"]
            .as_str()
            .ok_or("head header hash is missing")?,
    )?;
    let interval = status["headerInterval"]
        .as_array()
        .ok_or("header interval is missing")?;
    let mut head = None;
    for value in interval {
        let bytes = value
            .as_str()
            .and_then(cloud::hex_decode_public)
            .ok_or("invalid header interval encoding")?;
        let decoded = engram_core::cloud::token::AncestryHeader::decode(&bytes)
            .map_err(|error| format!("ancestry header: {error:?}"))?;
        if decoded
            .hash()
            .map_err(|error| format!("header hash: {error:?}"))?
            == head_hash
        {
            head = Some(decoded);
        }
    }
    let head = head.ok_or("current signed header is missing from the live interval")?;
    if head.token_blob_b3 != blob.wire_b3()
        || head.body
            != token
                .body
                .header_body_with_predecessor_hash(head.body.predecessor_header_hash)
                .map_err(|error| format!("token header body: {error:?}"))?
        || !ks.roster_devices.iter().any(|(key, holder)| {
            *holder == head.body.holder
                && ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| head.verify(&key))
        })
        || status["tokenSeq"].as_u64() != Some(token.body.token_seq)
        || status["currentBlobB3"].as_str() != Some(hex_bytes(&blob.wire_b3()).as_str())
    {
        return Err("signed header, token and cloud head disagree".into());
    }
    let roots = TokenCasRequest::protected_union_for(&token.body, None)
        .map_err(|error| format!("token roots: {error:?}"))?;
    let archives = status["cumulativeArchiveIndex"]
        .as_array()
        .ok_or("cumulative archive index is missing")?
        .iter()
        .map(|value| fixed_hex::<16>(value.as_str().ok_or("invalid archive id")?))
        .collect::<ProbeResult<Vec<_>>>()?;
    let mut folded_refs = Vec::new();
    if let Some(reference) = &token.body.folded_commit {
        let raw = open_object(target, ks, reference.object_id, ObjectType::Slab)?;
        let commit = engram_core::commit::DecodedSessionCommit::decode_plaintext(&raw)
            .map_err(|error| format!("folded commit: {error:?}"))?;
        let hash = match &commit {
            engram_core::commit::DecodedSessionCommit::V1(commit) => commit.commit_hash(),
            engram_core::commit::DecodedSessionCommit::V2(commit) => commit.commit_hash(),
        }
        .map_err(str::to_owned)?;
        if hash != reference.commit_hash
            || !ks.roster_devices.iter().any(|(key, _)| {
                ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| commit.verify(&key))
            })
        {
            return Err("folded commit hash or signature is invalid".into());
        }
        let history = commit.history();
        folded_refs.extend(
            history
                .closed_super_indexes
                .iter()
                .chain(history.open_super_index.iter())
                .chain(history.open_leaf.iter())
                .chain(history.open_slab.iter())
                .map(|reference| reference.object_id),
        );
    }
    // Build the union exactly as the daemon does when it adopts a cloud head
    // after re-taking a lease (`import_verified_session_head` in main.rs):
    // token tails and folded commit, the token object, archive roots, and the
    // folded commit's top-level roots. Finalized session indexes protect their
    // slab and archive children through the account's stored index memberships.
    let mut union = roots.clone();
    union.push(object_id);
    union.extend(&archives);
    union.extend(&folded_refs);
    union.sort_unstable();
    union.dedup();
    let hex_ids = |ids: &[[u8; 16]]| ids.iter().map(|id| hex_bytes(id)).collect::<Vec<_>>();
    output["head"] = json!({"object_id": id, "seq": token.body.token_seq,
        "blob_b3": hex_bytes(&blob.wire_b3()), "header_hash": hex_bytes(&head_hash)});
    output["token"] = json!({"last_seq": token.body.last_seq, "term": token.body.term,
        "holder": hex_bytes(&token.body.holder), "roots": hex_ids(&roots),
        "tails": token.body.tails.iter().map(|r| hex_bytes(&r.object_id)).collect::<Vec<_>>(),
        "folded_commit": token.body.folded_commit.as_ref().map(|r| hex_bytes(&r.object_id))});
    output["archives"] = json!(hex_ids(&archives));
    output["folded_refs"] = json!(hex_ids(&folded_refs));
    output["takeover_union"] = json!(hex_ids(&union));
    let readback = target
        .session_status(ks.account_id, session)
        .map_err(|error| format!("final head read: {error:?}"))?;
    output["head_stable_during_probe"] = json!([
        "tokenSeq",
        "currentObjectId",
        "currentBlobB3",
        "currentHeaderHash",
        "cumulativeArchiveIndex"
    ]
    .iter()
    .all(|key| readback[*key] == status[*key]));
    Ok(output)
}
