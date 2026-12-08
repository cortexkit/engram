//! The recovery wrapper is the encrypted copy of the account's backup keys and
//! recovery authority. It uses its own frame instead of the object envelope
//! because recovery must work before the backup master keys are available.
//!
//! Frame (byte-exact):
//!   magic "ENGW" | fmt u8=1 | wrapper_epoch u32 |
//!   argon2id{version u8=0x13, m_kib u32, t u32, p u32} | salt[16] |
//!   nonce[24]                                          = 62 bytes
//!   magic "ENGW" | fmt u8=2 | wrapper_epoch u32 |
//!   recovery_key_id[16] | nonce[24]                    = 49 bytes
//! All integers are little-endian. Both formats encrypt the same payload
//! with XChaCha20-Poly1305 and AAD = frame || account_id || keyset_id.
//! Format 2 uses the vault's derived key directly, without Argon2.
//!
//! KEK = Argon2id(normalize(code), salt). Recovery code: generated
//! 128-bit, Crockford base32 (26 symbols), 2-symbol checksum, grouped
//! presentation; normalization strips separators, uppercases, folds
//! I/L→1 and O→0, and verifies the checksum BEFORE the expensive KDF.
//!
//! Floors and ceilings (F7): writing params below m=256 MiB / t=3 /
//! p=1 is refused; opening a wrapper CLAIMING m>1 GiB or t>10 is
//! refused as KDF-DoS (attacker-influenceable claims, §4.4).

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

pub const WRAPPER_FRAME_LEN: usize = 62;
pub const WRAPPER_FRAME_V2_LEN: usize = 49;
pub const WRAPPER_FORMAT_V1: u8 = 1;
pub const WRAPPER_FORMAT_V2: u8 = 2;

// Write floors (refuse to create weaker) and open ceilings (refuse to
// honor stronger-than-sane claims — KDF-DoS guard).
pub const ARGON_M_FLOOR_KIB: u32 = 256 * 1024;
pub const ARGON_T_FLOOR: u32 = 3;
pub const ARGON_P_FLOOR: u32 = 1;
pub const ARGON_M_CEIL_KIB: u32 = 1024 * 1024;
pub const ARGON_T_CEIL: u32 = 10;
pub const ARGON_P_CEIL: u32 = 8;
const ARGON_VERSION: u8 = Version::V0x13 as u8;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug, PartialEq, Eq)]
pub enum WrapperError {
    /// Code failed checksum / decode — caught before the KDF runs.
    BadCode,
    /// Frame malformed, wrong magic/fmt, or params out of bounds.
    BadFrame,
    /// Params below write floor (create) or above ceiling (open).
    ParamsOutOfBounds,
    /// AEAD failure — wrong key or code, tampered body, or spliced AAD.
    OpenFailed,
    Kdf,
}

/// Unauthenticated metadata from the wrapper's cleartext frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrapperFrame {
    pub format: u8,
    pub wrapper_epoch: u32,
    pub recovery_key_id: Option<[u8; 16]>,
}

/// Read a complete frame prefix without a key or ciphertext. A successful parse
/// does not authenticate the metadata or establish that the copy can be opened.
pub fn parse_wrapper_frame(wire: &[u8]) -> Result<WrapperFrame, WrapperError> {
    if !wire.starts_with(&crate::fmt::WRAPPER_MAGIC) {
        return Err(WrapperError::BadFrame);
    }
    let format = *wire.get(4).ok_or(WrapperError::BadFrame)?;
    let recovery_key_id = match format {
        WRAPPER_FORMAT_V1 if wire.len() >= WRAPPER_FRAME_LEN => None,
        WRAPPER_FORMAT_V2 if wire.len() >= WRAPPER_FRAME_V2_LEN => {
            Some(wire[9..25].try_into().unwrap())
        }
        _ => return Err(WrapperError::BadFrame),
    };
    Ok(WrapperFrame {
        format,
        wrapper_epoch: u32::from_le_bytes(wire[5..9].try_into().unwrap()),
        recovery_key_id,
    })
}

/// Generate a recovery code from 128 bits of entropy: 26 Crockford
/// symbols + 2 checksum symbols, grouped 4-4-4-4-4-4-4 for display.
pub fn generate_code(entropy: &[u8; 16]) -> Zeroizing<String> {
    // 128 bits → 26 symbols (130 bit capacity, top 2 bits zero-padded).
    let mut bits = Zeroizing::new(Vec::with_capacity(130));
    bits.push(false);
    bits.push(false);
    for byte in entropy {
        for i in (0..8).rev() {
            bits.push((byte >> i) & 1 == 1);
        }
    }
    let mut symbols = Zeroizing::new(Vec::with_capacity(28));
    symbols.extend(bits.chunks(5).map(|c| {
        let mut v = 0u8;
        for b in c {
            v = (v << 1) | (*b as u8);
        }
        CROCKFORD[v as usize]
    }));
    // Checksum: BLAKE3 of the 26 payload symbols, 2 symbols appended.
    let digest = blake3::hash(&symbols);
    symbols.push(CROCKFORD[(digest.as_bytes()[0] & 0x1F) as usize]);
    symbols.push(CROCKFORD[(digest.as_bytes()[1] & 0x1F) as usize]);

    let mut display = Zeroizing::new(String::with_capacity(34));
    for (index, &symbol) in symbols.iter().enumerate() {
        if index > 0 && index % 4 == 0 {
            display.push('-');
        }
        display.push(symbol as char);
    }
    display
}

/// Normalize + checksum-verify a typed code (§4.5): strip separators
/// and whitespace, uppercase, fold I/L→1 and O→0, verify the 2-symbol
/// checksum. Returns the canonical 28-symbol string.
pub fn normalize_code(input: &str) -> Result<Zeroizing<String>, WrapperError> {
    let mut symbols = Zeroizing::new(String::with_capacity(28));
    for ch in input.chars() {
        let c = match ch.to_ascii_uppercase() {
            '-' | ' ' | '_' => continue,
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        };
        if !c.is_ascii() || !CROCKFORD.contains(&(c as u8)) {
            return Err(WrapperError::BadCode);
        }
        if symbols.len() == 28 {
            return Err(WrapperError::BadCode);
        }
        symbols.push(c);
    }
    if symbols.len() != 28 {
        return Err(WrapperError::BadCode);
    }
    let (payload, check) = symbols.as_bytes().split_at(26);
    let digest = blake3::hash(payload);
    if check[0] != CROCKFORD[(digest.as_bytes()[0] & 0x1F) as usize]
        || check[1] != CROCKFORD[(digest.as_bytes()[1] & 0x1F) as usize]
    {
        return Err(WrapperError::BadCode);
    }
    Ok(symbols)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgonParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for ArgonParams {
    /// The write floor is the default; creation calibrates UP from
    /// here to ≥1s on the creating device (§4.5), never down.
    fn default() -> Self {
        Self {
            m_kib: ARGON_M_FLOOR_KIB,
            t: ARGON_T_FLOOR,
            p: ARGON_P_FLOOR,
        }
    }
}

impl ArgonParams {
    fn allowed(self) -> bool {
        (ARGON_M_FLOOR_KIB..=ARGON_M_CEIL_KIB).contains(&self.m_kib)
            && (ARGON_T_FLOOR..=ARGON_T_CEIL).contains(&self.t)
            && (ARGON_P_FLOOR..=ARGON_P_CEIL).contains(&self.p)
    }
}

fn kek(
    code_canonical: &str,
    salt: &[u8; 16],
    p: ArgonParams,
) -> Result<Zeroizing<[u8; 32]>, WrapperError> {
    let params = Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| WrapperError::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(code_canonical.as_bytes(), salt, out.as_mut())
        .map_err(|_| WrapperError::Kdf)?;
    Ok(out)
}

fn encode_frame(wrapper_epoch: u32, p: ArgonParams, salt: &[u8; 16], nonce: &[u8; 24]) -> Vec<u8> {
    let mut f = Vec::with_capacity(WRAPPER_FRAME_LEN);
    f.extend_from_slice(&crate::fmt::WRAPPER_MAGIC);
    f.push(WRAPPER_FORMAT_V1);
    f.extend_from_slice(&wrapper_epoch.to_le_bytes());
    f.push(ARGON_VERSION); // Argon2id's pinned wire version
    f.extend_from_slice(&p.m_kib.to_le_bytes());
    f.extend_from_slice(&p.t.to_le_bytes());
    f.extend_from_slice(&p.p.to_le_bytes());
    f.extend_from_slice(salt);
    f.extend_from_slice(nonce);
    f
}

/// Seal a wrapper. `payload` is the §4.5 inside (keyset, bmk epochs,
/// recovery privkey, roster + roots snapshots, genesis statement) —
/// serialized by the caller; this function is payload-agnostic.
#[allow(clippy::too_many_arguments)] // §4.5's frame fields, all required
pub fn seal_wrapper(
    code: &str,
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    wrapper_epoch: u32,
    params: ArgonParams,
    salt: [u8; 16],
    nonce: [u8; 24],
    payload: &[u8],
) -> Result<Vec<u8>, WrapperError> {
    if !params.allowed() {
        return Err(WrapperError::ParamsOutOfBounds);
    }
    let canonical = normalize_code(code)?;
    let frame = encode_frame(wrapper_epoch, params, &salt, &nonce);
    let key = kek(&canonical, &salt, params)?;
    seal_frame(&key, account_id, keyset_id, frame, &nonce, payload)
}

/// Seal a format-2 wrapper using the vault's derived key, not a recovery code.
pub fn seal_wrapper_v2(
    derived_key: &Zeroizing<[u8; 32]>,
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    wrapper_epoch: u32,
    recovery_key_id: [u8; 16],
    nonce: [u8; 24],
    payload: &[u8],
) -> Result<Vec<u8>, WrapperError> {
    let mut frame = Vec::with_capacity(WRAPPER_FRAME_V2_LEN);
    frame.extend_from_slice(&crate::fmt::WRAPPER_MAGIC);
    frame.push(WRAPPER_FORMAT_V2);
    frame.extend_from_slice(&wrapper_epoch.to_le_bytes());
    frame.extend_from_slice(&recovery_key_id);
    frame.extend_from_slice(&nonce);
    seal_frame(derived_key, account_id, keyset_id, frame, &nonce, payload)
}

fn wrapper_aad(frame: &[u8], account_id: &[u8; 16], keyset_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(frame.len() + account_id.len() + keyset_id.len());
    aad.extend_from_slice(frame);
    aad.extend_from_slice(account_id);
    aad.extend_from_slice(keyset_id);
    aad
}

fn seal_frame(
    key: &Zeroizing<[u8; 32]>,
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    mut frame: Vec<u8>,
    nonce: &[u8; 24],
    payload: &[u8],
) -> Result<Vec<u8>, WrapperError> {
    let aad = wrapper_aad(&frame, account_id, keyset_id);
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: payload,
                aad: &aad,
            },
        )
        .map_err(|_| WrapperError::OpenFailed)?;

    frame.extend_from_slice(&ct);
    Ok(frame)
}

/// Open a wrapper: parse + bound-check the frame BEFORE the KDF runs
/// (a hostile wrapper cannot make us burn >1 GiB / t>10), then derive
/// and decrypt.
pub fn open_wrapper(
    code: &str,
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    wire: &[u8],
) -> Result<(u32, Zeroizing<Vec<u8>>), WrapperError> {
    if wire.len() < WRAPPER_FRAME_LEN + crate::fmt::TAG_LEN {
        return Err(WrapperError::BadFrame);
    }
    let metadata = parse_wrapper_frame(wire)?;
    if metadata.format != WRAPPER_FORMAT_V1 {
        return Err(WrapperError::BadFrame);
    }
    let (frame, ciphertext) = wire.split_at(WRAPPER_FRAME_LEN);
    if frame[9] != ARGON_VERSION {
        return Err(WrapperError::BadFrame);
    }
    let params = ArgonParams {
        m_kib: u32::from_le_bytes(frame[10..14].try_into().unwrap()),
        t: u32::from_le_bytes(frame[14..18].try_into().unwrap()),
        p: u32::from_le_bytes(frame[18..22].try_into().unwrap()),
    };
    // Ceiling check BEFORE the KDF (KDF-DoS guard, F7). Floor check
    // too: a below-floor CLAIM is hostile (§4.4 — claims are
    // attacker-influenceable; our own writes never go below floor).
    if !params.allowed() {
        return Err(WrapperError::ParamsOutOfBounds);
    }
    let salt: [u8; 16] = frame[22..38].try_into().unwrap();
    let nonce: [u8; 24] = frame[38..62].try_into().unwrap();

    let canonical = normalize_code(code)?;
    let key = kek(&canonical, &salt, params)?;

    let pt = open_frame(&key, account_id, keyset_id, frame, &nonce, ciphertext)?;
    Ok((metadata.wrapper_epoch, pt))
}

/// Open a format-2 wrapper and authenticate its frame and account/keyset binding.
pub fn open_wrapper_v2(
    derived_key: &Zeroizing<[u8; 32]>,
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    wire: &[u8],
) -> Result<(u32, Zeroizing<Vec<u8>>), WrapperError> {
    if wire.len() < WRAPPER_FRAME_V2_LEN + crate::fmt::TAG_LEN {
        return Err(WrapperError::BadFrame);
    }
    let metadata = parse_wrapper_frame(wire)?;
    if metadata.format != WRAPPER_FORMAT_V2 {
        return Err(WrapperError::BadFrame);
    }
    let (frame, ciphertext) = wire.split_at(WRAPPER_FRAME_V2_LEN);
    let nonce = frame[25..49].try_into().unwrap();
    let pt = open_frame(derived_key, account_id, keyset_id, frame, nonce, ciphertext)?;
    Ok((metadata.wrapper_epoch, pt))
}

fn open_frame(
    key: &Zeroizing<[u8; 32]>,
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    frame: &[u8],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WrapperError> {
    let aad = wrapper_aad(frame, account_id, keyset_id);
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| WrapperError::OpenFailed)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
#[path = "test_support.rs"]
pub(crate) mod test_support;

#[cfg(test)]
mod format2_tests {
    use super::*;

    const ACCOUNT: [u8; 16] = [0xa1; 16];
    const KEYSET: [u8; 16] = [0xb2; 16];
    const KEY_ID: [u8; 16] = [0xc3; 16];
    const NONCE: [u8; 24] = [0xd4; 24];
    const EPOCH: u32 = 0x1234_5678;
    const PLAINTEXT: &[u8] = b"unchanged recovery payload";

    #[cfg(feature = "client")]
    #[test]
    fn format2_uses_exact_frame_and_direct_claustrum_key() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        #[derive(serde::Deserialize)]
        struct Vector<'a> {
            key_b64url: &'a str,
            purpose: &'a str,
            #[serde(with = "crate::wire_hex")]
            recovery_key_id: [u8; 16],
        }

        // The Credential Vault's own derivation vector: a fixed test recovery
        // key and the key it derives for `engram/recovery-copy/v1`. Sealing
        // under that derived key proves engram uses the vault's key unchanged.
        // Copied from the vault repository (claustrum) at commit 1f69ee8c,
        // `crates/credentials-module/tests/fixtures/recovery-derived-key-v1/derivation.json`.
        let vector: Vector<'_> = serde_json::from_str(include_str!(
            "../tests/vectors/recovery-derived-key-v1.json"
        ))
        .unwrap();
        assert_eq!(vector.purpose, "engram/recovery-copy/v1");
        let mut key = Zeroizing::new([0; 32]);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode_slice(vector.key_b64url, key.as_mut())
                .unwrap(),
            32
        );
        let wire = seal_wrapper_v2(
            &key,
            &ACCOUNT,
            &KEYSET,
            EPOCH,
            vector.recovery_key_id,
            NONCE,
            PLAINTEXT,
        )
        .unwrap();
        let mut frame = b"ENGW\x02\x78\x56\x34\x12".to_vec();
        frame.extend_from_slice(&vector.recovery_key_id);
        frame.extend_from_slice(&NONCE);
        assert_eq!(&wire[..49], frame);
        assert_eq!(wire.len(), 49 + PLAINTEXT.len() + 16);

        // Check the expected AAD independently: a round trip alone would miss
        // an AAD field omitted by both the writer and the reader.
        let aad = [frame.as_slice(), &ACCOUNT, &KEYSET].concat();
        let ciphertext = XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(
                XNonce::from_slice(&NONCE),
                Payload {
                    msg: PLAINTEXT,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(&wire[49..], ciphertext);

        let (epoch, plaintext) = open_wrapper_v2(&key, &ACCOUNT, &KEYSET, &wire).unwrap();
        assert_eq!(epoch, EPOCH);
        assert_eq!(&*plaintext, PLAINTEXT);
        fn assert_zeroizes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        assert_zeroizes_on_drop(&plaintext);
    }

    #[test]
    fn format2_rejects_tampered_frame_and_account_binding() {
        let key = Zeroizing::new([0x42; 32]);
        let wire =
            seal_wrapper_v2(&key, &ACCOUNT, &KEYSET, EPOCH, KEY_ID, NONCE, PLAINTEXT).unwrap();
        for offset in [5, 9] {
            let mut tampered = wire.clone();
            tampered[offset] ^= 0x01;
            assert_eq!(
                open_wrapper_v2(&key, &ACCOUNT, &KEYSET, &tampered),
                Err(WrapperError::OpenFailed),
                "altered frame byte {offset}"
            );
        }
        for (account, keyset) in [([0; 16], KEYSET), (ACCOUNT, [0; 16])] {
            assert_eq!(
                open_wrapper_v2(&key, &account, &keyset, &wire),
                Err(WrapperError::OpenFailed)
            );
        }
    }

    #[test]
    fn parses_both_frame_formats_without_key_or_ciphertext() {
        let frame1 = encode_frame(EPOCH, ArgonParams::default(), &[0; 16], &NONCE);
        let frame2 = [b"ENGW\x02\x78\x56\x34\x12".as_slice(), &KEY_ID, &NONCE].concat();
        for (frame, format, recovery_key_id) in [(frame1, 1, None), (frame2, 2, Some(KEY_ID))] {
            assert_eq!(
                parse_wrapper_frame(&frame),
                Ok(WrapperFrame {
                    format,
                    wrapper_epoch: EPOCH,
                    recovery_key_id,
                })
            );
            assert_eq!(
                parse_wrapper_frame(&frame[..frame.len() - 1]),
                Err(WrapperError::BadFrame)
            );
            let mut unknown = frame;
            unknown[4] = 3;
            assert_eq!(parse_wrapper_frame(&unknown), Err(WrapperError::BadFrame));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_regression_recovery_code_is_zeroizing() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[7; 16]);
        assert!(std::any::type_name_of_val(&code).starts_with("zeroize::Zeroizing<"));
        let canonical = normalize_code(&code).unwrap();
        assert!(std::any::type_name_of_val(&canonical).starts_with("zeroize::Zeroizing<"));
    }

    #[test]
    fn wrapper_plaintext_is_zeroizing() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[7; 16]);
        let wire = seal_wrapper(
            &code,
            &[1; 16],
            &[2; 16],
            0,
            ArgonParams::default(),
            [3; 16],
            [4; 24],
            b"secret",
        )
        .unwrap();
        let (_, plaintext) = open_wrapper(&code, &[1; 16], &[2; 16], &wire).unwrap();
        assert_eq!(&*plaintext, b"secret");
        assert!(std::any::type_name_of_val(&plaintext).starts_with("zeroize::Zeroizing<"));
    }

    /// Fast params for tests: the floor Argon2id run costs ~1s; tests
    /// exercise the CODE and FRAME paths with a reduced-memory profile
    /// via the internal functions (floors are asserted separately).
    fn fast() -> ArgonParams {
        ArgonParams {
            m_kib: 8 * 1024,
            t: 1,
            p: 1,
        }
    }

    /// Test-only seal that bypasses the write-floor check to keep the
    /// suite fast; the floor checks themselves are covered below.
    fn seal_fast(code: &str, account: &[u8; 16], keyset: &[u8; 16], payload: &[u8]) -> Vec<u8> {
        let canonical = normalize_code(code).unwrap();
        let salt = [0x51; 16];
        let nonce = [0x52; 24];
        let frame = encode_frame(3, fast(), &salt, &nonce);
        let key = kek(&canonical, &salt, fast()).unwrap();
        let mut aad = frame.clone();
        aad.extend_from_slice(account);
        aad.extend_from_slice(keyset);
        let cipher = XChaCha20Poly1305::new(key.as_ref().into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: payload,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut wire = frame;
        wire.extend_from_slice(&ct);
        wire
    }

    /// Opening a fast-params wrapper fails the floor check — proves
    /// open_wrapper refuses below-floor CLAIMS. (The dedicated
    /// open-path tests below therefore use open_fast, mirroring
    /// open_wrapper minus bounds.)
    #[test]
    fn below_floor_claim_is_hostile() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[1; 16]);
        let wire = seal_fast(&code, &[1; 16], &[2; 16], b"x");
        // The frame bound check fires before any KDF work, even with
        // the correct code in hand.
        let r = open_wrapper(&code, &[1; 16], &[2; 16], &wire);
        assert_eq!(r, Err(WrapperError::ParamsOutOfBounds));
    }

    fn open_fast(
        code: &str,
        account: &[u8; 16],
        keyset: &[u8; 16],
        wire: &[u8],
    ) -> Result<Vec<u8>, WrapperError> {
        let frame = &wire[..WRAPPER_FRAME_LEN];
        let params = ArgonParams {
            m_kib: u32::from_le_bytes(frame[10..14].try_into().unwrap()),
            t: u32::from_le_bytes(frame[14..18].try_into().unwrap()),
            p: u32::from_le_bytes(frame[18..22].try_into().unwrap()),
        };
        let salt: [u8; 16] = frame[22..38].try_into().unwrap();
        let nonce: [u8; 24] = frame[38..62].try_into().unwrap();
        let canonical = normalize_code(code)?;
        let key = kek(&canonical, &salt, params)?;
        let mut aad = frame.to_vec();
        aad.extend_from_slice(account);
        aad.extend_from_slice(keyset);
        let cipher = XChaCha20Poly1305::new(key.as_ref().into());
        cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &wire[WRAPPER_FRAME_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| WrapperError::OpenFailed)
    }

    #[test]
    fn code_generate_normalize_roundtrip() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[0x42; 16]);
        assert_eq!(code.len(), 26 + 2 + 6, "26+2 symbols in 7 groups of 4");
        let canonical = normalize_code(&code).unwrap();
        assert_eq!(canonical.len(), 28);
        // Confusable folding: lowercase + I/L/O substitutions decode
        // to the same canonical form.
        let mangled = code.to_lowercase().replace('1', "l").replace('0', "o");
        assert_eq!(normalize_code(&mangled).unwrap(), canonical);
    }

    #[test]
    fn code_typo_caught_before_kdf() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[0x42; 16]);
        // Flip one payload symbol to a different valid symbol.
        let mut chars: Vec<char> = code.chars().collect();
        let pos = 2;
        chars[pos] = if chars[pos] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert_eq!(normalize_code(&typo), Err(WrapperError::BadCode));
        // Wrong length too.
        assert_eq!(normalize_code("ABCD"), Err(WrapperError::BadCode));
    }

    #[test]
    fn wrapper_roundtrip_and_wrong_code() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[7; 16]);
        let wire = seal_fast(&code, &[1; 16], &[2; 16], b"bmk-payload");
        assert_eq!(
            open_fast(&code, &[1; 16], &[2; 16], &wire).unwrap(),
            b"bmk-payload"
        );

        let wrong = generate_code(&[8; 16]);
        assert_eq!(
            open_fast(&wrong, &[1; 16], &[2; 16], &wire),
            Err(WrapperError::OpenFailed)
        );
    }

    /// AAD splice: the same wrapper presented under a different
    /// account or keyset fails (server cannot splice wrappers).
    #[test]
    fn cross_account_splice_fails() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[7; 16]);
        let wire = seal_fast(&code, &[1; 16], &[2; 16], b"payload");
        assert_eq!(
            open_fast(&code, &[9; 16], &[2; 16], &wire),
            Err(WrapperError::OpenFailed)
        );
        assert_eq!(
            open_fast(&code, &[1; 16], &[9; 16], &wire),
            Err(WrapperError::OpenFailed)
        );
    }

    /// KDF-DoS: a hostile frame claiming huge params is refused before
    /// any KDF work; write floors are refused at seal.
    #[test]
    fn param_bounds_enforced() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[7; 16]);
        // Hostile claim on open.
        let mut wire = seal_fast(&code, &[1; 16], &[2; 16], b"x");
        wire[10..14].copy_from_slice(&(2 * 1024 * 1024u32).to_le_bytes()); // 2 GiB claim
        assert_eq!(
            open_wrapper(&code, &[1; 16], &[2; 16], &wire),
            Err(WrapperError::ParamsOutOfBounds)
        );
        // Below-floor write refused.
        assert_eq!(
            seal_wrapper(&code, &[1; 16], &[2; 16], 1, fast(), [0; 16], [0; 24], b"x"),
            Err(WrapperError::ParamsOutOfBounds)
        );
    }

    #[test]
    fn frame_tamper_fails() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[7; 16]);
        let mut wire = seal_fast(&code, &[1; 16], &[2; 16], b"payload");
        wire[5] ^= 1; // wrapper_epoch bit — part of frame = AAD
        assert_eq!(
            open_fast(&code, &[1; 16], &[2; 16], &wire),
            Err(WrapperError::OpenFailed)
        );
    }

    /// One REAL floor-params seal/open — the production path end to
    /// end. ~2s of Argon2id; one test carries that cost deliberately.
    #[test]
    fn floor_params_production_roundtrip() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let code = generate_code(&[3; 16]);
        let wire = seal_wrapper(
            &code,
            &[1; 16],
            &[2; 16],
            1,
            ArgonParams::default(),
            [0x61; 16],
            [0x62; 24],
            b"production-payload",
        )
        .unwrap();
        let (epoch, pt) = open_wrapper(&code, &[1; 16], &[2; 16], &wire).unwrap();
        assert_eq!(epoch, 1);
        assert_eq!(&*pt, b"production-payload");
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    #[test]
    fn seal_rejects_parameters_above_open_ceiling() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        for params in [
            ArgonParams {
                m_kib: ARGON_M_CEIL_KIB + 1,
                ..Default::default()
            },
            ArgonParams {
                t: ARGON_T_CEIL + 1,
                ..Default::default()
            },
            ArgonParams {
                p: 9,
                ..Default::default()
            },
        ] {
            assert_eq!(
                seal_wrapper("invalid", &[0; 16], &[0; 16], 0, params, [0; 16], [0; 24], b""),
                Err(WrapperError::ParamsOutOfBounds)
            );
        }
    }
    #[test]
    fn non_ascii_recovery_symbols_are_rejected() {
        let _kdf_slot = crate::wrapper::test_support::kdf();
        let payload = "A".repeat(26);
        let digest = blake3::hash(payload.as_bytes());
        let code = format!(
            "{payload}{}{}",
            CROCKFORD[(digest.as_bytes()[0] & 31) as usize] as char,
            CROCKFORD[(digest.as_bytes()[1] & 31) as usize] as char
        );
        assert!(normalize_code(&code).is_ok());
        assert_eq!(
            normalize_code(&code.replacen('A', "Ł", 1)),
            Err(WrapperError::BadCode)
        );
    }
}
