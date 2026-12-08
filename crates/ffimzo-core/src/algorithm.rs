//! Cipher and KDF identifiers used by the v1 container format.
//!
//! The numeric values are **part of the wire format** and must never be
//! renumbered once released; new values are appended.

use core::fmt;

/// AEAD algorithm identifier stored in the container header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CipherId {
    /// AES-256-GCM (NIST SP 800-38D), 96-bit nonce, 128-bit tag.
    Aes256Gcm = 1,
    /// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03), 192-bit nonce, 128-bit tag.
    XChaCha20Poly1305 = 2,
}

impl CipherId {
    /// Wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse a wire value; `None` for an unknown identifier.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(CipherId::Aes256Gcm),
            2 => Some(CipherId::XChaCha20Poly1305),
            _ => None,
        }
    }

    /// Nonce length in bytes for this algorithm.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            CipherId::Aes256Gcm => 12,
            CipherId::XChaCha20Poly1305 => 24,
        }
    }

    /// Key length in bytes. Both supported algorithms use 256-bit keys.
    #[must_use]
    pub const fn key_len(self) -> usize {
        32
    }

    /// Authentication tag length in bytes. Both supported algorithms use a 128-bit tag.
    #[must_use]
    pub const fn tag_len(self) -> usize {
        16
    }

    /// Stable human-readable name (also used by the CLI and `info` output).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            CipherId::Aes256Gcm => "AES-256-GCM",
            CipherId::XChaCha20Poly1305 => "XChaCha20-Poly1305",
        }
    }
}

impl fmt::Display for CipherId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Key-derivation identifier stored in the container header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KdfId {
    /// Argon2id (RFC 9106), version 0x13, variable memory/iterations/lanes.
    Argon2id = 1,
}

impl KdfId {
    /// Wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse a wire value; `None` for an unknown identifier.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(KdfId::Argon2id),
            _ => None,
        }
    }

    /// Stable human-readable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            KdfId::Argon2id => "Argon2id",
        }
    }
}

impl fmt::Display for KdfId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_wire_values_are_stable() {
        assert_eq!(CipherId::Aes256Gcm.as_u8(), 1);
        assert_eq!(CipherId::XChaCha20Poly1305.as_u8(), 2);
        assert_eq!(KdfId::Argon2id.as_u8(), 1);
        // Round-trip and unknown rejection.
        assert_eq!(CipherId::from_u8(1), Some(CipherId::Aes256Gcm));
        assert_eq!(CipherId::from_u8(2), Some(CipherId::XChaCha20Poly1305));
        assert_eq!(CipherId::from_u8(0), None);
        assert_eq!(CipherId::from_u8(3), None);
        assert_eq!(KdfId::from_u8(1), Some(KdfId::Argon2id));
        assert_eq!(KdfId::from_u8(9), None);
    }

    #[test]
    fn nonce_and_tag_lengths() {
        assert_eq!(CipherId::Aes256Gcm.nonce_len(), 12);
        assert_eq!(CipherId::XChaCha20Poly1305.nonce_len(), 24);
        assert_eq!(CipherId::Aes256Gcm.key_len(), 32);
        assert_eq!(CipherId::XChaCha20Poly1305.tag_len(), 16);
    }
}
