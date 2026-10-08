//! Canonical token-root storage shared by enrollment and root gossip.
//!
//! Root bytes are deliberately hand encoded.  A device can compare the
//! version and lengths before it accepts a peer's roots, and a persisted
//! root can never be changed by a non-monotonic update.

use std::collections::BTreeMap;

pub const ROOTS_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenRoot {
    pub session_ref: [u8; 16],
    pub token_hash: [u8; 32],
    pub token_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RetiredTokenRoot {
    pub session_ref: [u8; 16],
    /// The session DO-visible ancestry-header commitment at retirement.
    pub terminal_header_hash: [u8; 32],
    pub terminal_token_seq: u64,
}

impl RetiredTokenRoot {
    /// Account-ledger terminal root: ancestry-header hash followed by the
    /// terminal token sequence in the fixed 48-byte retirement format. This
    /// account-ledger format uses big-endian sequence bytes, unlike RootSet's
    /// little-endian wire counters; both encodings are established protocols.
    pub fn terminal_root_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&self.terminal_header_hash);
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&self.terminal_token_seq.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RootSet {
    pub live: Vec<TokenRoot>,
    pub retired: Vec<RetiredTokenRoot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootError {
    Malformed,
    UnsupportedVersion,
    OverCap,
    DuplicateSession,
    Regression,
    TerminalContinuation,
}

pub const MAX_ROOTS: usize = 256;

impl RootSet {
    /// Encode roots in a stable session order.  Sorting here is part of the
    /// wire contract, rather than a caller convention.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, RootError> {
        if self.live.len() > MAX_ROOTS || self.retired.len() > MAX_ROOTS {
            return Err(RootError::OverCap);
        }
        let mut live = self.live.clone();
        live.sort();
        let mut retired = self.retired.clone();
        retired.sort();
        if live
            .windows(2)
            .any(|w| w[0].session_ref == w[1].session_ref)
            || retired
                .windows(2)
                .any(|w| w[0].session_ref == w[1].session_ref)
            || live
                .iter()
                .any(|root| retired.iter().any(|r| r.session_ref == root.session_ref))
        {
            return Err(RootError::DuplicateSession);
        }
        let mut out = Vec::with_capacity(9 + (live.len() + retired.len()) * 56);
        out.push(ROOTS_VERSION);
        put_u32(&mut out, live.len() as u32);
        for root in live {
            out.extend_from_slice(&root.session_ref);
            out.extend_from_slice(&root.token_hash);
            put_u64(&mut out, root.token_seq);
        }
        put_u32(&mut out, retired.len() as u32);
        for root in retired {
            out.extend_from_slice(&root.session_ref);
            out.extend_from_slice(&root.terminal_header_hash);
            put_u64(&mut out, root.terminal_token_seq);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RootError> {
        let mut c = Cursor { bytes, at: 0 };
        if c.u8()? != ROOTS_VERSION {
            return Err(RootError::UnsupportedVersion);
        }
        let live_count = c.u32()? as usize;
        if live_count > MAX_ROOTS {
            return Err(RootError::OverCap);
        }
        let mut live = Vec::with_capacity(live_count);
        for _ in 0..live_count {
            live.push(TokenRoot {
                session_ref: c.fixed()?,
                token_hash: c.fixed()?,
                token_seq: c.u64()?,
            });
        }
        let retired_count = c.u32()? as usize;
        if retired_count > MAX_ROOTS {
            return Err(RootError::OverCap);
        }
        let mut retired = Vec::with_capacity(retired_count);
        for _ in 0..retired_count {
            retired.push(RetiredTokenRoot {
                session_ref: c.fixed()?,
                terminal_header_hash: c.fixed()?,
                terminal_token_seq: c.u64()?,
            });
        }
        if !c.done() {
            return Err(RootError::Malformed);
        }
        let roots = Self { live, retired };
        if roots.canonical_bytes()? != bytes {
            return Err(RootError::Malformed);
        }
        Ok(roots)
    }

    /// Compare a peer's roots against the roots already verified locally.
    /// A peer may advance a live root, but may not regress it or continue a
    /// retired chain without an explicit same-reference continuation.
    pub fn compare_monotonic(&self, peer: &Self) -> Result<(), RootError> {
        let current_live: BTreeMap<_, _> = self.live.iter().map(|r| (r.session_ref, r)).collect();
        let current_retired: BTreeMap<_, _> =
            self.retired.iter().map(|r| (r.session_ref, r)).collect();
        for root in &peer.live {
            if let Some(previous) = current_live.get(&root.session_ref) {
                if root.token_seq < previous.token_seq
                    || (root.token_seq == previous.token_seq
                        && root.token_hash != previous.token_hash)
                {
                    return Err(RootError::Regression);
                }
            }
            if let Some(terminal) = current_retired.get(&root.session_ref) {
                // Live roots use plaintext token hashes, while retired roots
                // use the DO-visible header hash. They are different domains,
                // so any live root at or beyond the terminal sequence is a
                // continuation attempt rather than a hash comparison.
                if root.token_seq >= terminal.terminal_token_seq {
                    return Err(RootError::TerminalContinuation);
                }
            }
        }
        for root in &peer.retired {
            if let Some(previous) = current_retired.get(&root.session_ref) {
                if root.terminal_token_seq > previous.terminal_token_seq {
                    return Err(RootError::TerminalContinuation);
                }
                if root.terminal_token_seq < previous.terminal_token_seq {
                    return Err(RootError::Regression);
                }
                if root.terminal_header_hash != previous.terminal_header_hash {
                    return Err(RootError::Regression);
                }
            }
            if let Some(previous) = current_live.get(&root.session_ref) {
                if root.terminal_token_seq < previous.token_seq {
                    return Err(RootError::Regression);
                }
            }
        }
        Ok(())
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, value: u64) {
    // RootSet counters are little-endian; account-ledger terminal roots use
    // a separate big-endian format and must not be encoded through this helper.
    out.extend_from_slice(&value.to_le_bytes());
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn bytes(&mut self, len: usize) -> Result<&'a [u8], RootError> {
        let end = self.at.checked_add(len).ok_or(RootError::Malformed)?;
        let value = self.bytes.get(self.at..end).ok_or(RootError::Malformed)?;
        self.at = end;
        Ok(value)
    }
    fn u8(&mut self) -> Result<u8, RootError> {
        Ok(self.bytes(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, RootError> {
        Ok(u32::from_le_bytes(
            self.bytes(4)?
                .try_into()
                .map_err(|_| RootError::Malformed)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, RootError> {
        Ok(u64::from_le_bytes(
            self.bytes(8)?
                .try_into()
                .map_err(|_| RootError::Malformed)?,
        ))
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], RootError> {
        self.bytes(N)?.try_into().map_err(|_| RootError::Malformed)
    }
    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn golden_vector_is_stable() {
        let roots = RootSet {
            live: vec![TokenRoot {
                session_ref: [1; 16],
                token_hash: [2; 32],
                token_seq: 3,
            }],
            retired: vec![RetiredTokenRoot {
                session_ref: [4; 16],
                terminal_header_hash: [5; 32],
                terminal_token_seq: 6,
            }],
        };
        let bytes = roots.canonical_bytes().unwrap();
        assert_eq!(bytes[0], ROOTS_VERSION);
        assert_eq!(RootSet::decode(&bytes).unwrap(), roots);
        let terminal = roots.retired[0].terminal_root_bytes();
        assert_eq!(terminal.len(), 48);
        assert_eq!(&terminal[..32], &[5; 32]);
        assert_eq!(&terminal[32..40], &[0; 8]);
        assert_eq!(&terminal[40..], &6u64.to_be_bytes());
    }
    #[test]
    fn regression_is_loud() {
        let base = RootSet {
            live: vec![TokenRoot {
                session_ref: [1; 16],
                token_hash: [2; 32],
                token_seq: 3,
            }],
            retired: vec![],
        };
        let peer = RootSet {
            live: vec![TokenRoot {
                session_ref: [1; 16],
                token_hash: [9; 32],
                token_seq: 2,
            }],
            retired: vec![],
        };
        assert_eq!(base.compare_monotonic(&peer), Err(RootError::Regression));
    }

    #[test]
    fn retired_root_cannot_change_or_continue() {
        let base = RootSet {
            retired: vec![RetiredTokenRoot {
                session_ref: [1; 16],
                terminal_header_hash: [2; 32],
                terminal_token_seq: 3,
            }],
            ..RootSet::default()
        };
        let changed = RootSet {
            retired: vec![RetiredTokenRoot {
                session_ref: [1; 16],
                terminal_header_hash: [9; 32],
                terminal_token_seq: 3,
            }],
            ..RootSet::default()
        };
        assert_eq!(base.compare_monotonic(&changed), Err(RootError::Regression));
        let continued = RootSet {
            retired: vec![RetiredTokenRoot {
                session_ref: [1; 16],
                terminal_header_hash: [2; 32],
                terminal_token_seq: 4,
            }],
            ..RootSet::default()
        };
        assert_eq!(
            base.compare_monotonic(&continued),
            Err(RootError::TerminalContinuation)
        );
    }
}
