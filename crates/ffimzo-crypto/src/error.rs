//! Error type for the crypto layer.
//!
//! None of these variants renders password, key or plaintext bytes; only lengths
//! and algorithm-level failures appear in messages, so an error can be logged
//! safely.

use thiserror::Error;

/// A cryptographic operation failure.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Key slice length did not match the algorithm's key size.
    #[error("invalid key length {0} bytes")]
    InvalidKeyLength(usize),

    /// Nonce slice length did not match the algorithm's nonce size.
    #[error("invalid nonce length {0} bytes")]
    InvalidNonceLength(usize),

    /// The AEAD reported an authentication failure or rejected the input sizes.
    /// Deliberately opaque (see `aead::Error`).
    #[error("AEAD operation failed (authentication failure or malformed input)")]
    Aead(#[from] aead::Error),

    /// Argon2id rejected the parameters or the password/salt length.
    #[error("key derivation failed: {0}")]
    Kdf(#[source] argon2::Error),

    /// The operating-system CSPRNG was unavailable.
    #[error("operating-system CSPRNG unavailable: {0}")]
    Random(#[from] getrandom::Error),
}

impl From<argon2::Error> for CryptoError {
    fn from(value: argon2::Error) -> Self {
        CryptoError::Kdf(value)
    }
}
