use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::crypto::random_bytes;

pub const SECRET_LEN: usize = 20;

pub fn new_secret() -> [u8; SECRET_LEN] {
    random_bytes::<SECRET_LEN>()
}

pub fn base32(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

pub fn otpauth_url(secret: &[u8], issuer: &str, account: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits=6&period=30",
        base32(secret)
    )
}

pub fn code_at(secret: &[u8], counter: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("hmac key");
    mac.update(&counter.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    let off = (tag[19] & 0x0f) as usize;
    let bin = ((tag[off] as u32 & 0x7f) << 24)
        | ((tag[off + 1] as u32) << 16)
        | ((tag[off + 2] as u32) << 8)
        | (tag[off + 3] as u32);
    bin % 1_000_000
}

pub fn code_now(secret: &[u8]) -> u32 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    code_at(secret, now / 30)
}

pub fn verify(secret: &[u8], code: &str, now_secs: u64) -> bool {
    // Leading zeros are not carried by an integer, so accept 1..6 digits and
    // compare the numeric value against the truncated HMAC.
    let text = code.trim();
    if text.is_empty() || text.len() > 6 || !text.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let code: u32 = match text.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let counter = now_secs / 30;
    // One step of clock skew in each direction.
    (counter.saturating_sub(1)..=counter + 1).any(|c| code_at(secret, c) == code)
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector_truncated_to_six_digits() {
        // RFC 6238 appendix B, SHA-1 secret "12345678901234567890", T=59 -> 94287082.
        let secret = b"12345678901234567890";
        assert_eq!(code_at(secret, 59 / 30), 287082);
        assert!(verify(secret, "287082", 59));
        assert!(!verify(secret, "287083", 59));
    }
}
