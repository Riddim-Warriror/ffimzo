//! Boundary crate for legacy Omziff compatibility.
//!
//! # This crate is a boundary, not an implementation
//!
//! It deliberately contains **no** legacy decryption code and makes **no**
//! compatibility claim. In particular it contains none of the following, all of
//! which are excluded by the clean-room boundary in
//! `docs/security/01_legal_and_clean_room.md`:
//!
//! * Omziff source, disassembly or decompiled translations;
//! * Omziff assets, icons, DFM layouts or UI strings copied as product copy;
//! * the legacy DCPcrypt cipher set as a new-file default.
//!
//! Legacy `.oss`/`.omf` split/join and legacy encrypted-file decryption are
//! **Phase 4** work and are *blocked*: they require an authorised, disposable
//! Windows sandbox to obtain real ciphertext/plaintext vectors, which this host
//! does not have. Until then this crate exists only so the workspace records the
//! intended dependency direction (UI → business logic → crypto → filesystem →
//! legacy) without an unbuildable or claim-making stub.
//!
//! See `docs/reverse_engineering/07_formats_and_features.md` for what *is*
//! evidenced about the legacy formats (docs only, no code reuse).

#![forbid(unsafe_code)]

use std::fmt;

/// Reasons a legacy-compatibility request cannot be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyError {
    /// Legacy decryption is not implemented in this build.
    NotImplemented,
    /// Legacy compatibility is blocked pending an authorised Windows sandbox.
    BlockedPendingWindowsVectors,
}

impl fmt::Display for LegacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LegacyError::NotImplemented => {
                "legacy Omziff decryption is not implemented in this build"
            }
            LegacyError::BlockedPendingWindowsVectors => {
                "legacy Omziff compatibility is blocked pending an authorised Windows sandbox"
            }
        })
    }
}

impl std::error::Error for LegacyError {}

/// Whether this build can read legacy Omziff encrypted files.
///
/// Always `false` in Phase 5 — no legacy decryption requirement is satisfied.
#[must_use]
pub const fn legacy_read_supported() -> bool {
    false
}

/// Placeholder entry point for a future legacy decryption path.
///
/// It exists so callers can wire the boundary now and receive an explicit,
/// honest error instead of a silent wrong answer.
///
/// # Errors
/// Always returns [`LegacyError::NotImplemented`].
pub fn decrypt_legacy(_input: &[u8], _passphrase: &[u8]) -> Result<Vec<u8>, LegacyError> {
    Err(LegacyError::NotImplemented)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_read_is_unsupported_and_says_so() {
        assert!(!legacy_read_supported());
        assert_eq!(
            decrypt_legacy(b"not really an ffimzo file", b"pw"),
            Err(LegacyError::NotImplemented)
        );
    }
}
