//! Shared input reader for offline diagnostics. The state file provides public
//! metadata; backup keys come only from its authenticated recovery wrapper.

use std::fs;
use std::path::Path;

use engram_core::account::parse_wrapper_payload;
use engram_core::commit::PieceKeys;
use engram_core::envelope::parse_header;
use engram_core::staging::{Journal, Staging};
use zeroize::{Zeroize, Zeroizing};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(serde::Deserialize)]
struct State {
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    device_pseudonym: [u8; 16],
    #[serde(default)]
    roster_devices: Vec<([u8; 32], [u8; 16])>,
    #[serde(default)]
    wrapper_wire: Vec<u8>,
}

pub struct Keys {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub device_pseudonym: [u8; 16],
    pub roster_devices: Vec<([u8; 32], [u8; 16])>,
    pub bmks: Vec<(u32, [u8; 32])>,
}

impl Drop for Keys {
    fn drop(&mut self) {
        for (_, key) in &mut self.bmks {
            key.zeroize();
        }
    }
}

impl Keys {
    pub fn load(path: &Path, code: &str) -> Result<Self> {
        let bytes = Zeroizing::new(fs::read(path)?);
        let state: State = serde_json::from_slice(&bytes)?;
        if state.wrapper_wire.is_empty() {
            return Err(
                "state file has an empty recovery wrapper; use state with a recovery wrapper"
                    .into(),
            );
        }
        let (_, plaintext) = engram_core::wrapper::open_wrapper(
            code,
            &state.account_id,
            &state.keyset_id,
            &state.wrapper_wire,
        )
        .map_err(|error| format!("cannot open the recovery wrapper: {error:?}"))?;
        let mut payload =
            parse_wrapper_payload(&plaintext).ok_or("malformed recovery wrapper payload")?;
        if payload.bmks.is_empty() {
            return Err("recovery wrapper contains no backup keys".into());
        }
        Ok(Self {
            account_id: state.account_id,
            keyset_id: state.keyset_id,
            device_pseudonym: state.device_pseudonym,
            roster_devices: state.roster_devices,
            bmks: std::mem::take(&mut payload.bmks),
        })
    }

    pub fn load_private(path: &Path, code: &str) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                return Err("keystore must not be accessible to group or other users".into());
            }
        }
        Self::load(path, code)
    }

    pub fn bmk(&self, epoch: u32) -> std::result::Result<&[u8; 32], String> {
        self.bmks
            .iter()
            .find(|(e, _)| *e == epoch)
            .map(|(_, key)| key)
            .ok_or_else(|| format!("recovery wrapper has no backup key for epoch {epoch}; use a wrapper that covers this generation"))
    }

    pub fn signers(&self) -> Vec<ed25519_dalek::VerifyingKey> {
        self.roster_devices
            .iter()
            .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok())
            .collect()
    }

    pub fn with_piece_keys<T>(&self, use_keys: impl FnOnce(&PieceKeys) -> T) -> T {
        struct Scrub(PieceKeys);
        impl Drop for Scrub {
            fn drop(&mut self) {
                for key in self.0.bmks.values_mut() {
                    key.zeroize();
                }
            }
        }
        let keys = Scrub(PieceKeys {
            bmks: self.bmks.iter().copied().collect(),
            account_id: self.account_id,
            keyset_id: self.keyset_id,
        });
        use_keys(&keys.0)
    }
}

pub fn positional<const N: usize>(usage: &str) -> Result<([String; N], Zeroizing<String>)> {
    // `--help` and `-h` print the usage and exit 0 before anything is
    // opened, so they are never mistaken for a positional path.
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{usage}");
        std::process::exit(0);
    }
    let mut args = raw.into_iter();
    let mut positional = Vec::new();
    let mut code = None;
    while let Some(arg) = args.next() {
        if arg == "--recovery-code" {
            if code.is_some() {
                return Err("duplicate --recovery-code".into());
            }
            code = args.next().map(Zeroizing::new);
        } else if arg.starts_with('-') {
            eprintln!("unknown option `{arg}`");
            std::process::exit(2);
        } else {
            positional.push(arg);
        }
    }
    Ok((
        positional.try_into().map_err(|_| usage.to_owned())?,
        code.ok_or_else(|| usage.to_owned())?,
    ))
}

pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| {
            Some(
                ((pair[0] as char).to_digit(16)? as u8) << 4
                    | (pair[1] as char).to_digit(16)? as u8,
            )
        })
        .collect()
}

pub fn decode_id<const N: usize>(text: &str) -> Option<[u8; N]> {
    decode_hex(text)?.try_into().ok()
}

pub fn journal(dir: &Path, keys: &Keys) -> Result<Journal> {
    let framed = fs::read(dir.join("journal.bin"))?;
    let wire = if framed.starts_with(b"EJ03") || framed.starts_with(b"EJ02") {
        framed.get(20..).ok_or("truncated framed journal")?
    } else {
        &framed
    };
    let epoch = parse_header(wire)?.key_epoch;
    Ok(Staging {
        bmk: keys.bmk(epoch)?,
        chunker_bmk_epoch0: keys.bmk(0)?,
        account_id: keys.account_id,
        keyset_id: keys.keyset_id,
        key_epoch: epoch,
        dir: dir.to_owned(),
    }
    .resume()
    .map_err(|error| format!("read staging journal: {error:?}"))?)
}

#[cfg(test)]
pub fn fixture_state(
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    device_pseudonym: [u8; 16],
    roster_devices: &[([u8; 32], [u8; 16])],
    bmks: &[(u32, [u8; 32])],
) -> (serde_json::Value, Zeroizing<String>) {
    use engram_core::wrapper::{generate_code, seal_wrapper, ArgonParams};

    let code = generate_code(&[0x29; 16]);
    let payload = engram_core::account::build_wrapper_payload(
        &keyset_id,
        bmks,
        &ed25519_dalek::SigningKey::from_bytes(&[0x26; 32]),
        &[0x27; 32],
    );
    let wrapper_wire = seal_wrapper(
        &code,
        &account_id,
        &keyset_id,
        bmks.iter().map(|(epoch, _)| *epoch).max().unwrap(),
        ArgonParams::default(),
        [0x28; 16],
        [0x30; 24],
        &payload,
    )
    .unwrap();
    let state = serde_json::json!({
        "account_id": account_id, "keyset_id": keyset_id, "device_pseudonym": device_pseudonym,
        "wrapper_wire": wrapper_wire, "roster_devices": roster_devices,
        "wrapper_locator": ([0u8; 32]), "control_head": ([0u8; 32]), "control_seq": 0,
    });
    (state, code)
}
