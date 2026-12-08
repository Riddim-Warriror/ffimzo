//! Cryptographic primitives for ffimzo.
//!
//! Scope: **only** well-reviewed RustCrypto crates plus a thin, fully specified
//! composition layer. No primitive is implemented here. Specifically this crate
//! provides
//!
//! * [`kdf`] — Argon2id (RFC 9106) password → 256-bit key derivation.
//! * [`aead`] — AES-256-GCM / XChaCha20-Poly1305 sealing, plus the deterministic
//!   per-chunk nonce derivation used by the container format.
//! * OS-CSPRNG randomness helpers.
//!
//! Key material is held in [`zeroize::Zeroizing`] so it is wiped on drop, and no
//! function in this crate formats key or password bytes into an error message.

#![forbid(unsafe_code)]

pub mod aead;
pub mod error;
pub mod kdf;

pub use error::CryptoError;
pub use kdf::{argon2id_into, derive_key, Argon2Params, KEY_LEN};

/// Fill a fixed-size array with operating-system CSPRNG bytes.
///
/// # Errors
/// Returns [`CryptoError::Random`] if the OS random source fails.
pub fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out)?;
    Ok(out)
}

/// Return `len` operating-system CSPRNG bytes.
///
/// # Errors
/// Returns [`CryptoError::Random`] if the OS random source fails.
pub fn random_vec(len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut out = vec![0u8; len];
    getrandom::fill(&mut out)?;
    Ok(out)
}
