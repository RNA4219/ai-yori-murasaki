//! TOTP factor primitives: seed generation, recovery codes, code digests,
//! and RFC 6238 verification over a 30-second window.
//!
//! Pure Rust port of the cryptographic helpers in `monitor_factors.py`.
//! Cryptographic primitives come from `hmac`, `sha1`, `sha2`, and `subtle`;
//! randomness from `getrandom`; base32 from `data-encoding`; hex from `hex`.

use data_encoding::{BASE32, BASE32_NOPAD};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// RFC 6238 time step in seconds.
const STEP: u64 = 30;
/// Verification window: offsets -1, 0, +1 around the current step.
const WINDOW: i64 = 1;
/// Number of ASCII digits in a TOTP code.
const CODE_LEN: usize = 6;
/// Number of recovery codes generated per enrollment.
const RECOVERY_COUNT: usize = 10;
/// Random bytes per recovery code (128-bit strength).
const RECOVERY_BYTES: usize = 16;
/// Random bytes per TOTP seed (160-bit strength, matches SHA-1).
const SEED_BYTES: usize = 20;

type HmacSha1 = Hmac<Sha1>;

/// Fill a buffer with cryptographically secure random bytes.
fn fill_random(buf: &mut [u8]) -> Result<(), &'static str> {
    getrandom::getrandom(buf).map_err(|_| "random source failure")
}

fn decode_seed(seed: &str) -> Option<Vec<u8>> {
    let upper = seed.to_ascii_uppercase();
    if upper.is_empty() {
        return None;
    }
    if upper.ends_with('=') {
        BASE32.decode(upper.as_bytes()).ok()
    } else {
        BASE32_NOPAD.decode(upper.as_bytes()).ok()
    }
}

/// Generate a fresh base32 TOTP seed (20 random bytes, unpadded).
pub(super) fn new_seed() -> Result<String, &'static str> {
    let mut buf = [0u8; SEED_BYTES];
    fill_random(&mut buf)?;
    Ok(BASE32_NOPAD.encode(&buf))
}

/// Generate `RECOVERY_COUNT` single-use recovery codes, grouped as
/// `XXXX-XXXX-XXXX-XXXX` from 16 random bytes each, base32 without padding.
pub(super) fn recovery_codes() -> Result<Vec<String>, &'static str> {
    let mut codes = Vec::with_capacity(RECOVERY_COUNT);
    let mut buf = [0u8; RECOVERY_BYTES];
    for _ in 0..RECOVERY_COUNT {
        fill_random(&mut buf)?;
        let text = BASE32_NOPAD.encode(&buf);
        let grouped: Vec<String> = text
            .as_bytes()
            .chunks(4)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect();
        codes.push(grouped.join("-"));
    }
    Ok(codes)
}

/// Hex (lowercase) SHA-256 of the normalized code: trimmed, uppercased,
/// with ASCII spaces and hyphens removed.
pub(super) fn digest(code: &str) -> String {
    let text = code
        .trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        .to_uppercase()
        .replace([' ', '-'], "");
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let out = hasher.finalize();
    hex::encode(out)
}

/// Compute the RFC 6238 HOTP value for `counter` over `key` (SHA-1, 6 digits).
fn hotp(key: &[u8], counter: u64) -> Option<[u8; CODE_LEN]> {
    let mut mac = HmacSha1::new_from_slice(key).ok()?;
    mac.update(&counter.to_be_bytes());
    let sum = mac.finalize().into_bytes();
    let bytes = sum.as_slice();
    // Dynamic truncation per RFC 4226 section 5.3.
    let offset = (bytes[bytes.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(bytes[offset]) & 0x7f) << 24)
        | (u32::from(bytes[offset + 1]) & 0xff) << 16
        | (u32::from(bytes[offset + 2]) & 0xff) << 8
        | u32::from(bytes[offset + 3]);
    let digits = bin % 1_000_000;
    let mut out = [0u8; CODE_LEN];
    let formatted = format!("{:06}", digits);
    out.copy_from_slice(formatted.as_bytes());
    Some(out)
}

/// Verify a 6-digit ASCII code against the seed across steps
/// `current - WINDOW ..= current + WINDOW`, returning the matched step.
///
/// Invalid seeds, malformed codes, or non-matching codes yield `None`.
pub(super) fn match_step(seed: &str, code: &str, now: f64) -> Option<i64> {
    // Code must be exactly six ASCII digits.
    let code_bytes = code.as_bytes();
    if code.len() != CODE_LEN {
        return None;
    }
    for &b in code_bytes {
        if !b.is_ascii_digit() {
            return None;
        }
    }
    // `now` must be a usable, finite timestamp.
    if !now.is_finite() || now < 0.0 {
        return None;
    }
    let current = (now as u64) / STEP;
    let key = decode_seed(seed)?;
    for offset in -WINDOW..=WINDOW {
        let step = i64::try_from(current).ok()? + offset;
        if step < 0 {
            continue;
        }
        let counter = step as u64;
        let expected = hotp(&key, counter)?;
        if expected.ct_eq(code_bytes).into() {
            return Some(step);
        }
    }
    None
}
