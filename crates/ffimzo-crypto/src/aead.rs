//! AEAD sealing and the container's deterministic nonce derivation.
//!
//! # Nonce scheme (normative — see `docs/security/03_file_format_v1.md`)
//!
//! One random *base nonce* of the cipher's nonce length is generated per file
//! and stored in the header. The nonce for data chunk `i` (0-based) is the base
//! nonce with its **last 8 bytes replaced by `i` as a big-endian `u64`**; the
//! final file tag uses the reserved counter `u64::MAX`.
//!
//! This makes nonce uniqueness **unforgeable by construction**: within a file
//! every chunk has a distinct counter value, and across files the derived key is
//! unique because the salt is random. There is no counter value collision between
//! data chunks (`0..u64::MAX`) and the final tag (`u64::MAX`).

use aead::{Aead, KeyInit, Nonce, Payload};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::XChaCha20Poly1305;
use ffimzo_core::CipherId;

use crate::error::CryptoError;

/// Authentication tag length in bytes (128-bit for both algorithms).
pub const TAG_LEN: usize = 16;

/// Reserved counter value for the whole-file final tag (never used by a data chunk).
pub const FINAL_COUNTER: u64 = u64::MAX;

/// Bytes of the nonce reserved for the counter.
const COUNTER_BYTES: usize = 8;

/// Derive the nonce for chunk `counter` from a base nonce.
///
/// # Panics
/// Panics in debug builds if `base` is shorter than 8 bytes. Callers always pass
/// a cipher nonce (12 or 24 bytes).
#[must_use]
pub fn nonce_for_counter(base: &[u8], counter: u64) -> Vec<u8> {
    debug_assert!(base.len() >= COUNTER_BYTES);
    let mut nonce = base.to_vec();
    let split = nonce.len() - COUNTER_BYTES;
    nonce[split..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// Encrypt `plaintext` with `cipher` under `key`, binding `aad`.
///
/// Returns `ciphertext || tag`.
///
/// # Errors
/// Returns [`CryptoError::InvalidKeyLength`], [`CryptoError::InvalidNonceLength`]
/// or [`CryptoError::Aead`].
pub fn seal(
    cipher: CipherId,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match cipher {
        CipherId::Aes256Gcm => {
            let c = Aes256Gcm::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
            let n = Nonce::<Aes256Gcm>::try_from(nonce)
                .map_err(|_| CryptoError::InvalidNonceLength(nonce.len()))?;
            c.encrypt(
                &n,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(CryptoError::Aead)
        }
        CipherId::XChaCha20Poly1305 => {
            let c = XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
            let n = Nonce::<XChaCha20Poly1305>::try_from(nonce)
                .map_err(|_| CryptoError::InvalidNonceLength(nonce.len()))?;
            c.encrypt(
                &n,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(CryptoError::Aead)
        }
    }
}

/// Decrypt `ciphertext || tag` with `cipher` under `key`, checking `aad`.
///
/// # Errors
/// Returns [`CryptoError::InvalidKeyLength`], [`CryptoError::InvalidNonceLength`]
/// or [`CryptoError::Aead`] when authentication fails.
pub fn open(
    cipher: CipherId,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match cipher {
        CipherId::Aes256Gcm => {
            let c = Aes256Gcm::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
            let n = Nonce::<Aes256Gcm>::try_from(nonce)
                .map_err(|_| CryptoError::InvalidNonceLength(nonce.len()))?;
            c.decrypt(
                &n,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(CryptoError::Aead)
        }
        CipherId::XChaCha20Poly1305 => {
            let c = XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
            let n = Nonce::<XChaCha20Poly1305>::try_from(nonce)
                .map_err(|_| CryptoError::InvalidNonceLength(nonce.len()))?;
            c.decrypt(
                &n,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(CryptoError::Aead)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_counter_is_big_endian_in_last_8_bytes() {
        let base = [0xAAu8; 12];
        let n = nonce_for_counter(&base, 1);
        assert_eq!(n.len(), 12);
        assert_eq!(&n[..4], &[0xAA, 0xAA, 0xAA, 0xAA]);
        assert_eq!(&n[4..], &1u64.to_be_bytes());
    }

    #[test]
    fn nonce_counter_differs_for_every_counter() {
        let base = [0x00u8; 24];
        let mut seen = std::collections::HashSet::new();
        for c in 0..10_000u64 {
            assert!(seen.insert(nonce_for_counter(&base, c)));
        }
        assert!(seen.insert(nonce_for_counter(&base, FINAL_COUNTER)));
    }

    #[test]
    fn seal_open_roundtrip_both_ciphers() {
        let key = [7u8; 32];
        for cipher in [CipherId::Aes256Gcm, CipherId::XChaCha20Poly1305] {
            let nonce = vec![3u8; cipher.nonce_len()];
            let ct = seal(cipher, &key, &nonce, b"aad", b"hello").unwrap();
            assert_eq!(ct.len(), 5 + TAG_LEN);
            let pt = open(cipher, &key, &nonce, b"aad", &ct).unwrap();
            assert_eq!(pt, b"hello");
            // Wrong AAD must fail.
            assert!(open(cipher, &key, &nonce, b"XX", &ct).is_err());
        }
    }
}
