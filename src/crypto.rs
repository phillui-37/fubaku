use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::header::ROOT_LEN;
use crate::CHUNK_SIZE;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).expect("os rng");
    out
}

pub fn seal(key: &[u8; ROOT_LEN], nonce: &[u8; 24], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, ()> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| ())?;
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload { msg: pt, aad },
        )
        .map_err(|_| ())
}

pub fn open(key: &[u8; ROOT_LEN], nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| ())?;
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload { msg: ct, aad },
        )
        .map_err(|_| ())?;
    Ok(Zeroizing::new(pt))
}

/// Nonce is unique per (object key, version, chunk). A new version is a new nonce space.
pub fn chunk_nonce(version: u64, chunk_index: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..8].copy_from_slice(&version.to_le_bytes());
    nonce[8..16].copy_from_slice(&chunk_index.to_le_bytes());
    nonce
}

pub fn chunk_aad(object_id: &[u8; 16], version: u64, chunk_index: u64) -> [u8; 32] {
    let mut aad = [0u8; 32];
    aad[..16].copy_from_slice(object_id);
    aad[16..24].copy_from_slice(&version.to_le_bytes());
    aad[24..32].copy_from_slice(&chunk_index.to_le_bytes());
    aad
}

pub fn chunk_count(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        (len + CHUNK_SIZE - 1) / CHUNK_SIZE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binds_chunk() {
        let key = random_bytes::<32>();
        let id = random_bytes::<16>();
        let nonce = chunk_nonce(1, 0);
        let aad = chunk_aad(&id, 1, 0);
        let ct = seal(&key, &nonce, &aad, b"hello").unwrap();
        let pt = open(&key, &nonce, &aad, &ct).unwrap();
        assert_eq!(&pt[..], b"hello");
        let bad = chunk_aad(&id, 1, 1);
        assert!(open(&key, &nonce, &bad, &ct).is_err());
    }
}
