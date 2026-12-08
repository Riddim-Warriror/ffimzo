//! Container inspection that needs **no password**: it parses only the header.
//!
//! Everything here is arithmetic on *unauthenticated* public data, so it must be
//! overflow-safe: a crafted `plaintext_len` is an arbitrary `u64` chosen by
//! whoever wrote the file (review finding F4 — `info` used to panic in a debug
//! build and silently wrap in a release build).

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use ffimzo_core::{ContainerHeader, KdfCostExceeded, KdfCostLimits};

use crate::container::read_header;
use crate::error::FileError;

/// Non-secret facts about a container file.
#[derive(Debug, Clone)]
pub struct ContainerInfo {
    /// Parsed header.
    pub header: ContainerHeader,
    /// Total file size on disk.
    pub file_size: u64,
}

impl ContainerInfo {
    /// Size this container *should* have, given its header
    /// (header + one tag per chunk + one final tag + plaintext).
    ///
    /// Saturates at [`u64::MAX`] for a header whose declared length is not
    /// representable, so a crafted header can never wrap this into a small,
    /// misleading number. Use [`ContainerInfo::expected_size_exact`] when the
    /// difference matters.
    #[must_use]
    pub fn expected_size(&self) -> u64 {
        self.header.expected_container_size_saturating()
    }

    /// [`ContainerInfo::expected_size`], or `None` when the header's declared
    /// `plaintext_len` cannot be represented as a container size at all.
    #[must_use]
    pub fn expected_size_exact(&self) -> Option<u64> {
        self.header.expected_container_size()
    }

    /// Whether the on-disk size matches what the header implies.
    ///
    /// A header whose size is not representable is never consistent.
    #[must_use]
    pub fn size_consistent(&self) -> bool {
        self.expected_size_exact() == Some(self.file_size)
    }

    /// Bytes of framing overhead (everything that is not plaintext).
    #[must_use]
    pub fn overhead_bytes(&self) -> u64 {
        self.expected_size()
            .saturating_sub(self.header.plaintext_len)
    }

    /// Largest plaintext length a file of this size could possibly hold.
    #[must_use]
    pub fn max_possible_plaintext(&self) -> u64 {
        self.header.max_possible_plaintext_len(self.file_size)
    }

    /// Whether the declared `plaintext_len` could fit in a file of this size.
    ///
    /// `false` is the "declared plaintext_len cannot fit in this file" verdict:
    /// the header cannot describe this file, whatever the password is.
    #[must_use]
    pub fn declared_plaintext_fits(&self) -> bool {
        self.header.declared_plaintext_fits(self.file_size)
    }

    /// The Argon2id cost bound this header would violate under `limits`, if any.
    ///
    /// Reporting only: `info` never derives a key, so it must never refuse to
    /// describe a container — it prints the hostile values *and* flags them.
    #[must_use]
    pub fn kdf_cost_violation(&self, limits: &KdfCostLimits) -> Option<KdfCostExceeded> {
        limits
            .check(self.header.m_cost, self.header.t_cost, self.header.p_cost)
            .err()
    }
}

/// Inspect a container file's header without decrypting it.
///
/// # Errors
/// [`FileError::Format`] / [`FileError::Truncated`] for a non-container or
/// malformed file, [`FileError::Io`] for filesystem problems.
pub fn info(path: &Path) -> Result<ContainerInfo, FileError> {
    let file = File::open(path)?;
    let file_size = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let (header, _) = read_header(&mut reader)?;
    Ok(ContainerInfo { header, file_size })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ffimzo_core::{CipherId, KdfId, DEFAULT_CHUNK_SIZE};

    fn crafted_header(plaintext_len: u64) -> ContainerHeader {
        ContainerHeader {
            format_version: ffimzo_core::FORMAT_VERSION,
            cipher: CipherId::Aes256Gcm,
            kdf: KdfId::Argon2id,
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
            salt: [0x11; 16],
            base_nonce: vec![0x22; 12],
            chunk_size: DEFAULT_CHUNK_SIZE,
            plaintext_len,
        }
    }

    /// Review finding F4: a crafted `plaintext_len` must not panic in a debug
    /// build (this test is run with overflow checks on) nor wrap in release.
    #[test]
    fn hostile_plaintext_len_neither_panics_nor_wraps() {
        let info = ContainerInfo {
            header: crafted_header(u64::MAX),
            file_size: 1096,
        };
        assert_eq!(info.expected_size_exact(), None);
        assert_eq!(info.expected_size(), u64::MAX);
        assert!(!info.size_consistent());
        assert!(!info.declared_plaintext_fits());
        assert_eq!(info.max_possible_plaintext(), 1096 - 64 - 16);
        // Saturating arithmetic: overhead collapses to 0 rather than wrapping.
        assert_eq!(info.overhead_bytes(), 0);
    }

    /// A length that is only *just* too large for the file.
    #[test]
    fn plaintext_len_just_above_the_file_size_is_reported_as_not_fitting() {
        let info = ContainerInfo {
            header: crafted_header(1096),
            file_size: 1096,
        };
        assert!(!info.declared_plaintext_fits());
        assert!(!info.size_consistent());
        assert_eq!(info.expected_size(), 1096 + 64 + 16 + 16);
    }

    /// A legitimate container still reports consistent numbers.
    #[test]
    fn honest_header_is_consistent() {
        let plaintext = 300_000u64;
        // 5 chunks at 64 KiB: 4 full + 1 partial.
        let chunks = 5u64;
        let size = 64 + plaintext + chunks * 16 + 16;
        let info = ContainerInfo {
            header: crafted_header(plaintext),
            file_size: size,
        };
        assert_eq!(info.expected_size_exact(), Some(size));
        assert!(info.size_consistent());
        assert!(info.declared_plaintext_fits());
        assert_eq!(info.overhead_bytes(), size - plaintext);
    }

    /// The hostile Argon2id costs of findings F1/F2 are *reported*, not applied.
    #[test]
    fn hostile_kdf_costs_are_reported_without_deriving_a_key() {
        let mut header = crafted_header(0);
        header.m_cost = u32::MAX;
        header.t_cost = u32::MAX;
        let info = ContainerInfo {
            header,
            file_size: 1096,
        };
        let violation = info
            .kdf_cost_violation(&KdfCostLimits::DEFAULT)
            .expect("hostile costs must be flagged");
        assert_eq!(violation.field, ffimzo_core::CostField::Memory);
        assert_eq!(violation.value, u64::from(u32::MAX));
        // And with the opt-out policy there is nothing to report.
        assert!(info.kdf_cost_violation(&KdfCostLimits::UNLIMITED).is_none());
    }
}
