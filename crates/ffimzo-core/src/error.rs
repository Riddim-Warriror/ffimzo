//! Errors raised while parsing or validating the v1 container header.
//!
//! These are *structural* errors (bad magic, unknown identifiers, truncated or
//! out-of-range fields) and are raised **before** any key is derived. They are
//! distinct from authentication failures, which are reported by the file layer.

use thiserror::Error;

/// A structural problem with a container header.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FormatError {
    /// The file does not start with the OMZIFF magic bytes.
    #[error("not an OMZIFF container: bad magic")]
    BadMagic,

    /// A format version this build does not support.
    #[error("unsupported container format version {0} (this build supports {supported})", supported = crate::format::FORMAT_VERSION)]
    UnsupportedVersion(u16),

    /// Unknown cipher identifier.
    #[error("unknown cipher identifier {0}")]
    UnknownCipher(u8),

    /// Unknown KDF identifier.
    #[error("unknown KDF identifier {0}")]
    UnknownKdf(u8),

    /// The header ended before all declared fields were present.
    #[error("truncated container header: need {need} bytes, have {have}")]
    TruncatedHeader {
        /// Bytes required.
        need: usize,
        /// Bytes available.
        have: usize,
    },

    /// Salt length field is not the expected fixed length.
    #[error("invalid salt length {0}")]
    BadSaltLength(u8),

    /// Nonce length field does not match the selected cipher.
    #[error("invalid nonce length {0} for the selected cipher")]
    BadNonceLength(u8),

    /// Chunk size is outside the accepted range.
    #[error("chunk size {0} is outside the accepted range")]
    BadChunkSize(u32),

    /// Argon2id parameters are unusable (e.g. `m < 8*p`, `t == 0`, `p == 0`).
    #[error("invalid Argon2id parameters (m={m_cost}, t={t_cost}, p={p_cost})")]
    BadKdfParams {
        /// Memory cost (KiB).
        m_cost: u32,
        /// Iterations.
        t_cost: u32,
        /// Parallelism.
        p_cost: u32,
    },
}
