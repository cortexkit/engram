//! Read-only device-stream diagnostic: what does the cloud hold for one
//! module's memory stream from this device? Minting a short-lived worker token
//! is the only POST besides the stream-heads read; nothing is appended.
//!
//! ENGRAM_WORKER_URL=https://worker.example cargo run -p engram-module \
//!   --example stream_head_probe -- <data-dir> [module-id]
//!
//! Prints the cloud head for this device, then every stored entry's sequence,
//! sealed size and opened plaintext length. Plaintext is never printed: it is
//! the module's own data.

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

use engram_core::device_stream::{
    open_stream, StreamEnvelope, StreamHeadsRequest, StreamHeadsResponse, StreamPage,
    StreamStableKeys,
};
use std::path::Path;

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
use hex_bytes as hex;

fn session_wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after Unix epoch")
        .as_millis() as u64
}

fn keystore_genesis_wire(out: &engram_core::account::GenesisOutput) -> Vec<u8> {
    engram_core::control::record_to_bytes(&out.genesis)
}

fn main() {
    if let Err(error) = run() {
        eprintln!("stream_head_probe: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let data_dir = args
        .first()
        .ok_or("usage: stream_head_probe <data-dir> [module-id]; set ENGRAM_WORKER_URL")?;
    let module_id = args.get(1).map(String::as_str).unwrap_or("magic-context");
    let ks = keystore::KeystoreFile::new(Path::new(data_dir))
        .load()
        .map_err(|error| format!("load keystore: {error:?}"))?
        .ok_or("keystore is absent")?;
    let base = std::env::var("ENGRAM_WORKER_URL").map_err(|_| "set ENGRAM_WORKER_URL")?;
    let target = cloud::CloudTarget::new(base, String::new(), None);
    target
        .ensure_worker_token(&ks)
        .map_err(|error| format!("mint worker token: {error:?}"))?;

    // The module tag is keyed by the epoch-zero key, exactly as the daemon
    // derives it, so this reads the same stream the daemon appends to.
    let stable = StreamStableKeys::from_epoch_zero(ks.bmk_for_epoch(0).as_ref())
        .map_err(|error| format!("stream keys: {error:?}"))?;
    let tag = stable.module_tag(module_id);
    let device = ks.device_pseudonym;

    let request = StreamHeadsRequest {
        module_tag: tag,
        writers: vec![device],
    };
    let body = request.encode().map_err(|e| format!("encode: {e:?}"))?;
    let reply = target
        .device_stream_request(ks.account_id, "stream-heads", Some(body))
        .map_err(|error| format!("stream-heads: {error:?}"))?;
    let heads = StreamHeadsResponse::decode(&reply).map_err(|e| format!("heads decode: {e:?}"))?;
    let head = heads.heads.first().map(|row| row.head).unwrap_or(0);
    println!(
        "module {module_id} device {} cloud head {head}",
        hex(&device)
    );

    let path = format!(
        "stream/{}?tag={}&after=0&limit=256",
        hex(&device),
        hex(&tag)
    );
    let page = target
        .device_stream_request(ks.account_id, &path, None)
        .map_err(|error| format!("stream read: {error:?}"))?;
    let page = StreamPage::decode(&page).map_err(|e| format!("page decode: {e:?}"))?;
    println!("page head {} entries {}", page.head, page.entries.len());
    for row in &page.entries {
        let opened = StreamEnvelope::decode(&row.wire)
            .map_err(|e| format!("{e:?}"))
            .and_then(|envelope| {
                let length = open_stream(&envelope, |epoch| ks.bmk_for_epoch(epoch))
                    .map(|bytes| bytes.len())
                    .map_err(|e| format!("{e:?}"));
                length.map(|length| (envelope.header.seq, length))
            });
        match opened {
            Ok((seq, length)) => println!(
                "  row seq {} header seq {seq} sealed {} B plaintext {length} B",
                row.seq,
                row.wire.len()
            ),
            Err(error) => println!("  row seq {} FAILED to open: {error}", row.seq),
        }
    }
    Ok(())
}
