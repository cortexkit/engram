use std::{
    io::{self, Write},
    path::PathBuf,
};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const LIMIT_BYTES: u64 = 200_000_000;

#[derive(serde::Serialize, serde::Deserialize)]
struct Usage {
    day: u64,
    bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gate_closed_at: Option<u64>,
}

pub(super) struct Budget {
    path: PathBuf,
    usage: Usage,
}

impl Budget {
    pub(super) fn load(directory: PathBuf, device: [u8; 16], now: u64) -> io::Result<Self> {
        let day = now / DAY_MS;
        let path = directory.join(format!("journal-upload-{}.json", crate::hex16(&device)));
        let new = Usage {
            day,
            bytes: 0,
            gate_closed_at: None,
        };
        // The file only limits costs. One that is damaged, or that a wrong clock has
        // dated into the future, must not end the journals for good.
        let usage: Usage = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(new),
            Err(error) if error.kind() == io::ErrorKind::NotFound => new,
            Err(error) => return Err(error),
        };
        let usage = if usage.day == day {
            usage
        } else {
            Usage {
                day,
                bytes: 0,
                ..usage
            }
        };
        Ok(Self { path, usage })
    }

    pub(super) fn remaining(&self) -> u64 {
        LIMIT_BYTES.saturating_sub(self.usage.bytes)
    }

    pub(super) fn gate_closed_at(&self) -> Option<u64> {
        self.usage.gate_closed_at
    }

    pub(super) fn close_gate(&mut self, now: u64) -> io::Result<()> {
        self.usage.gate_closed_at = Some(now);
        self.persist(crate::session::writer::fresh_object_id())
    }

    /// Reserve before the PUT; a crash or a lost reply must not send bytes
    /// for free. Restarts use this same counter, not the current tail pointers.
    pub(super) fn reserve(&mut self, bytes: u64, object: [u8; 16]) -> io::Result<()> {
        if bytes > self.remaining() {
            return Err(io::Error::other("journal upload budget exhausted"));
        }
        self.usage.bytes += bytes;
        self.persist(object)
    }

    fn persist(&self, temporary_id: [u8; 16]) -> io::Result<()> {
        let body = serde_json::to_vec(&self.usage)?;
        let temporary = self
            .path
            .with_extension(format!("{}.tmp", crate::hex16(&temporary_id)));
        engram_core::durability::replace(&temporary, &self.path, |file| file.write_all(&body))
    }
}
