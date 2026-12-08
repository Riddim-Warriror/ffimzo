//! The OMZIFF v1 container header: definition, serialisation and validation.
//!
//! This module is the single source of truth for the byte layout. It mirrors
//! `docs/security/03_file_format_v1.md`; if the two ever disagree the document
//! is normative and this module is the bug.
//!
//! # Layout (all integers little-endian)
//!
//! ```text
//! offset (from 0)  size            field
//! 0                6               magic = "OMZIFF"
//! 6                2               format_version (u16) = 1
//! 8                1               cipher_id (u8)   1 = AES-256-GCM, 2 = XChaCha20-Poly1305
//! 9                1               kdf_id (u8)      1 = Argon2id
//! 10               4               argon2 m_cost (KiB, u32)
//! 14               4               argon2 t_cost (iterations, u32)
//! 18               4               argon2 p_cost (lanes, u32)
//! 22               1               salt_len (u8) = 16
//! 23               16              salt
//! 39               1               nonce_len (u8) = 12 or 24 (must equal cipher_id's nonce length)
//! 40               nonce_len       base_nonce (random)
//! 40+nonce_len     4               chunk_size (u32, bytes of plaintext per chunk)
//! 44+nonce_len     8               plaintext_len (u64, total plaintext bytes, authenticated)
//! ```
//!
//! Total header length is `52 + nonce_len` bytes. The header is **not secret**
//! (salt and nonce are public by design) but it **is authenticated**: the exact
//! serialised bytes are supplied as associated data to every chunk and to the
//! final file tag, so any modification makes decryption fail.

use crate::algorithm::{CipherId, KdfId};
use crate::error::FormatError;

/// Magic bytes at the start of every container.
pub const MAGIC: [u8; 6] = *b"OMZIFF";

/// Container format version implemented by this build.
pub const FORMAT_VERSION: u16 = 1;

/// Fixed salt length (128-bit, per RFC 9106 recommendation).
pub const SALT_LEN: usize = 16;

/// Default plaintext chunk size (64 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

/// Smallest accepted chunk size (1 KiB).
pub const MIN_CHUNK_SIZE: u32 = 1024;

/// Largest accepted chunk size (64 MiB) — a parse-time sanity bound so a
/// tampered header cannot force an unbounded allocation.
pub const MAX_CHUNK_SIZE: u32 = 64 * 1024 * 1024;

/// Fixed number of header bytes preceding the variable-length nonce field.
const PREFIX_LEN: usize = 40;
/// Fixed number of header bytes following the nonce field (chunk_size + plaintext_len).
const SUFFIX_LEN: usize = 12;

/// A parsed and validated OMZIFF v1 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerHeader {
    /// Format version (validated to equal [`FORMAT_VERSION`] on parse).
    pub format_version: u16,
    /// AEAD algorithm.
    pub cipher: CipherId,
    /// Key-derivation function.
    pub kdf: KdfId,
    /// Argon2id memory cost in kibibytes.
    pub m_cost: u32,
    /// Argon2id iteration count.
    pub t_cost: u32,
    /// Argon2id degree of parallelism (lanes).
    pub p_cost: u32,
    /// Random 128-bit salt.
    pub salt: [u8; SALT_LEN],
    /// Random base nonce; length equals `cipher.nonce_len()`.
    pub base_nonce: Vec<u8>,
    /// Plaintext bytes per chunk.
    pub chunk_size: u32,
    /// Total plaintext length in bytes (authenticated as part of the header AAD).
    pub plaintext_len: u64,
}

impl ContainerHeader {
    /// Total serialised header length for this header's cipher.
    #[must_use]
    pub fn header_len(&self) -> usize {
        PREFIX_LEN + self.base_nonce.len() + SUFFIX_LEN
    }

    /// Serialise to the canonical byte representation.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.push(self.cipher.as_u8());
        out.push(self.kdf.as_u8());
        out.extend_from_slice(&self.m_cost.to_le_bytes());
        out.extend_from_slice(&self.t_cost.to_le_bytes());
        out.extend_from_slice(&self.p_cost.to_le_bytes());
        out.push(u8::try_from(self.salt.len()).expect("salt length fits in u8"));
        out.extend_from_slice(&self.salt);
        out.push(u8::try_from(self.base_nonce.len()).expect("nonce length fits in u8"));
        out.extend_from_slice(&self.base_nonce);
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
        out.extend_from_slice(&self.plaintext_len.to_le_bytes());
        debug_assert_eq!(out.len(), self.header_len());
        out
    }

    /// Number of `chunk_size`-sized data chunks implied by `plaintext_len`.
    #[must_use]
    pub fn chunk_count(&self) -> u64 {
        let cs = u64::from(self.chunk_size);
        debug_assert!(cs > 0);
        self.plaintext_len.div_ceil(cs)
    }

    /// Bytes the container spends on framing alone: the header plus the
    /// obligatory final tag, ignoring the per-chunk tags.
    ///
    /// This is the *minimum* container size for any file with this header, and
    /// it is computed without arithmetic that can wrap.
    #[must_use]
    pub fn minimum_container_size(&self) -> u64 {
        self.header_len() as u64 + self.cipher.tag_len() as u64
    }

    /// Largest `plaintext_len` that could possibly fit in a file of
    /// `file_size` bytes, given this header's framing.
    ///
    /// A header that declares more plaintext than this cannot describe the file
    /// it was found in, whatever the password is — which makes it refusable
    /// *before* any Argon2id work (review finding F1's free pre-check).
    #[must_use]
    pub fn max_possible_plaintext_len(&self, file_size: u64) -> u64 {
        file_size.saturating_sub(self.minimum_container_size())
    }

    /// Whether the declared `plaintext_len` could fit in a `file_size`-byte file.
    #[must_use]
    pub fn declared_plaintext_fits(&self, file_size: u64) -> bool {
        self.plaintext_len <= self.max_possible_plaintext_len(file_size)
    }

    /// Exact container size implied by this header, per the format's size
    /// formula (`H + plaintext_len + 16 * chunk_count + 16`).
    ///
    /// Returns `None` when that sum is not representable as a `u64`. Nothing in
    /// the header is authenticated at parse time, so `plaintext_len` is an
    /// arbitrary `u64` chosen by whoever wrote the file: this **must not** panic
    /// in debug or wrap in release (review finding F4).
    #[must_use]
    pub fn expected_container_size(&self) -> Option<u64> {
        let tag_len = self.cipher.tag_len() as u64;
        self.chunk_count()
            .checked_mul(tag_len)?
            .checked_add(self.header_len() as u64)?
            .checked_add(self.plaintext_len)?
            .checked_add(tag_len)
    }

    /// Saturating [`ContainerHeader::expected_container_size`], for reporting a
    /// figure for a header that is not representable (it reports `u64::MAX`
    /// rather than wrapping to a small, misleading number).
    #[must_use]
    pub fn expected_container_size_saturating(&self) -> u64 {
        let tag_len = self.cipher.tag_len() as u64;
        self.chunk_count()
            .saturating_mul(tag_len)
            .saturating_add(self.header_len() as u64)
            .saturating_add(self.plaintext_len)
            .saturating_add(tag_len)
    }

    /// Parse a header from a buffer that starts with the container magic.
    ///
    /// Returns the header and the number of bytes it consumed. Structural and
    /// range validation happens here, **before** any key material exists.
    ///
    /// # Errors
    /// Returns [`FormatError`] for bad magic, unknown identifiers, an
    /// unsupported version, a truncated header, or out-of-range parameters.
    pub fn parse(buf: &[u8]) -> Result<(Self, usize), FormatError> {
        if buf.len() < PREFIX_LEN {
            return Err(FormatError::TruncatedHeader {
                need: PREFIX_LEN,
                have: buf.len(),
            });
        }
        if buf[0..6] != MAGIC {
            return Err(FormatError::BadMagic);
        }
        let format_version = u16::from_le_bytes([buf[6], buf[7]]);
        if format_version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(format_version));
        }
        let cipher = CipherId::from_u8(buf[8]).ok_or(FormatError::UnknownCipher(buf[8]))?;
        let kdf = KdfId::from_u8(buf[9]).ok_or(FormatError::UnknownKdf(buf[9]))?;
        let m_cost = u32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]);
        let t_cost = u32::from_le_bytes([buf[14], buf[15], buf[16], buf[17]]);
        let p_cost = u32::from_le_bytes([buf[18], buf[19], buf[20], buf[21]]);

        if m_cost < p_cost.saturating_mul(8) || p_cost == 0 || t_cost == 0 {
            return Err(FormatError::BadKdfParams {
                m_cost,
                t_cost,
                p_cost,
            });
        }

        let salt_len = buf[22];
        if usize::from(salt_len) != SALT_LEN {
            return Err(FormatError::BadSaltLength(salt_len));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&buf[23..39]);

        let nonce_len = buf[39];
        if usize::from(nonce_len) != cipher.nonce_len() {
            return Err(FormatError::BadNonceLength(nonce_len));
        }

        let header_len = PREFIX_LEN + usize::from(nonce_len) + SUFFIX_LEN;
        if buf.len() < header_len {
            return Err(FormatError::TruncatedHeader {
                need: header_len,
                have: buf.len(),
            });
        }

        let nonce_start = PREFIX_LEN;
        let nonce_end = nonce_start + usize::from(nonce_len);
        let base_nonce = buf[nonce_start..nonce_end].to_vec();

        let chunk_size = u32::from_le_bytes([
            buf[nonce_end],
            buf[nonce_end + 1],
            buf[nonce_end + 2],
            buf[nonce_end + 3],
        ]);
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(FormatError::BadChunkSize(chunk_size));
        }

        let len_off = nonce_end + 4;
        let plaintext_len = u64::from_le_bytes([
            buf[len_off],
            buf[len_off + 1],
            buf[len_off + 2],
            buf[len_off + 3],
            buf[len_off + 4],
            buf[len_off + 5],
            buf[len_off + 6],
            buf[len_off + 7],
        ]);

        Ok((
            ContainerHeader {
                format_version,
                cipher,
                kdf,
                m_cost,
                t_cost,
                p_cost,
                salt,
                base_nonce,
                chunk_size,
                plaintext_len,
            },
            header_len,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ContainerHeader {
        ContainerHeader {
            format_version: FORMAT_VERSION,
            cipher: CipherId::Aes256Gcm,
            kdf: KdfId::Argon2id,
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
            salt: [0xAB; SALT_LEN],
            base_nonce: vec![0x11; 12],
            chunk_size: DEFAULT_CHUNK_SIZE,
            plaintext_len: 123_456,
        }
    }

    #[test]
    fn roundtrip_aes() {
        let h = sample();
        let bytes = h.serialize();
        assert_eq!(bytes.len(), 52 + 12);
        let (parsed, n) = ContainerHeader::parse(&bytes).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!(parsed, h);
    }

    #[test]
    fn roundtrip_xchacha() {
        let mut h = sample();
        h.cipher = CipherId::XChaCha20Poly1305;
        h.base_nonce = vec![0x22; 24];
        let bytes = h.serialize();
        assert_eq!(bytes.len(), 52 + 24);
        let (parsed, n) = ContainerHeader::parse(&bytes).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!(parsed, h);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = sample().serialize();
        bytes[0] = b'X';
        assert_eq!(ContainerHeader::parse(&bytes), Err(FormatError::BadMagic));
    }

    #[test]
    fn rejects_version_bump() {
        let mut bytes = sample().serialize();
        bytes[6..8].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            ContainerHeader::parse(&bytes),
            Err(FormatError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn rejects_unknown_cipher_and_kdf() {
        let mut bytes = sample().serialize();
        bytes[8] = 99;
        assert_eq!(
            ContainerHeader::parse(&bytes),
            Err(FormatError::UnknownCipher(99))
        );
        let mut bytes = sample().serialize();
        bytes[9] = 99;
        assert_eq!(
            ContainerHeader::parse(&bytes),
            Err(FormatError::UnknownKdf(99))
        );
    }

    #[test]
    fn rejects_nonce_len_mismatch() {
        let mut bytes = sample().serialize();
        bytes[39] = 24; // AES-256-GCM expects 12
        assert_eq!(
            ContainerHeader::parse(&bytes),
            Err(FormatError::BadNonceLength(24))
        );
    }

    #[test]
    fn rejects_bad_chunk_size() {
        let mut bytes = sample().serialize();
        // chunk_size begins right after the 12-byte nonce.
        bytes[52..56].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            ContainerHeader::parse(&bytes),
            Err(FormatError::BadChunkSize(0))
        );
    }

    #[test]
    fn rejects_truncated() {
        let bytes = sample().serialize();
        assert!(matches!(
            ContainerHeader::parse(&bytes[..10]),
            Err(FormatError::TruncatedHeader { .. })
        ));
    }

    /// Review finding F4: `plaintext_len` is unauthenticated and unbounded at
    /// parse time, so the size formula must not panic in a debug build nor wrap
    /// silently in a release build.
    #[test]
    fn size_formula_never_panics_nor_wraps_on_a_hostile_length() {
        let h = sample(); // 123_456 bytes of plaintext, 64 KiB chunks => 2 chunks
        let expected = 64 + 123_456 + 2 * 16 + 16;
        assert_eq!(h.expected_container_size(), Some(expected));
        assert_eq!(h.expected_container_size_saturating(), expected);
        assert!(h.declared_plaintext_fits(expected));

        let mut hostile = sample();
        hostile.plaintext_len = u64::MAX;
        assert_eq!(hostile.expected_container_size(), None, "must not wrap");
        assert_eq!(
            hostile.expected_container_size_saturating(),
            u64::MAX,
            "saturates instead of wrapping to a small number"
        );
        assert!(!hostile.declared_plaintext_fits(4_096));
        assert_eq!(hostile.max_possible_plaintext_len(4_096), 4_096 - 64 - 16);

        // Just above what the file could hold.
        let mut slightly_too_long = sample();
        slightly_too_long.plaintext_len = 4_096;
        assert!(!slightly_too_long.declared_plaintext_fits(4_096));
    }
}
