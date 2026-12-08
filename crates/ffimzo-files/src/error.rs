//! Errors from the container/file layer.
//!
//! [`FileError::Authentication`] is deliberately distinct: it is the expected,
//! *non-alarming* outcome of a wrong password or a tampered file. Callers can
//! map it to a plain "wrong password or corrupted file" message without leaking
//! which chunk failed.

use std::path::PathBuf;

use ffimzo_core::{FormatError, KdfCostExceeded};
use ffimzo_crypto::CryptoError;
use thiserror::Error;

/// A container read/write failure.
#[derive(Debug, Error)]
pub enum FileError {
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Structural header problem (bad magic, unknown algorithm, bad version, ...).
    #[error("invalid container: {0}")]
    Format(#[from] FormatError),

    /// A cryptographic primitive failed for a reason other than authentication.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    /// AEAD authentication failed: wrong password, or corrupted/tampered data.
    #[error("authentication failed: wrong password or corrupted/tampered file")]
    Authentication,

    /// The input ended before the format said it would.
    #[error("truncated container: unexpected end of input")]
    Truncated,

    /// Bytes remaining after the final authentication tag.
    #[error("trailing data after the final authentication tag")]
    TrailingData,

    /// The plaintext source produced fewer/more bytes than its declared length.
    #[error("plaintext source length does not match the declared length")]
    SourceLengthMismatch,

    /// An invalid option (e.g. out-of-range chunk size).
    #[error("invalid option: {0}")]
    BadOption(String),

    /// The input path is not a regular file.
    #[error("input path is not a regular file: {0}")]
    NotAFile(PathBuf),

    /// The header declares more plaintext than a file of this size can hold.
    ///
    /// This is a *pre-authentication* refusal: it is decided from the header and
    /// the file size alone, so no Argon2id work is spent (review finding F1).
    #[error("declared plaintext length {declared} bytes cannot fit in this {file_size}-byte file")]
    PlaintextTooLarge {
        /// `plaintext_len` as declared in the header.
        declared: u64,
        /// Size of the container on disk.
        file_size: u64,
    },

    /// The container's size does not match the size its header implies.
    #[error("container size mismatch: the header implies {expected} bytes but the file is {actual} bytes")]
    SizeMismatch {
        /// Container size implied by the header (saturating).
        expected: u64,
        /// Size of the container on disk.
        actual: u64,
    },

    /// The destination filesystem has no room for the plaintext the header
    /// declares.
    ///
    /// A *pre-authentication* refusal decided from public data (the declared
    /// `plaintext_len`) and the destination filesystem alone: no key is derived
    /// and no byte is written. The number of plaintext bytes a container makes
    /// the reader write is exactly its declared length, so this bounds the disk
    /// amplification a hostile container can buy (security review follow-up §7
    /// item 1). It is a *reader policy*, like [`FileError::KdfCostPolicy`]: the
    /// container may be perfectly valid, and the CLI opt-out is
    /// `--allow-low-disk`.
    #[error(
        "decryption refused by the output-size policy: the container declares {declared} plaintext bytes but only {available} bytes are free on the destination filesystem {dir}"
    )]
    OutputAboveFreeSpace {
        /// `plaintext_len` as declared in the header.
        declared: u64,
        /// Bytes available to this process on the destination filesystem.
        available: u64,
        /// The destination directory whose filesystem was measured.
        dir: PathBuf,
    },

    /// The header's Argon2id cost exceeds the reader's decryption policy.
    ///
    /// A *policy* refusal, not corruption and not an authentication failure: the
    /// container may be perfectly valid, it just asks for more KDF work than this
    /// reader will spend on an unauthenticated header (review findings F1/F2).
    /// `KdfCostLimits::UNLIMITED` (CLI: `--allow-kdf-cost`) lifts it.
    #[error("decryption refused by the KDF cost policy: {0}")]
    KdfCostPolicy(#[from] KdfCostExceeded),

    // --- split / merge (format `omsf` v1; see `split.rs`) ---
    /// A split/merge output already exists and `--force` was not given.
    #[error("output already exists: {0}")]
    OutputExists(PathBuf),

    /// The requested part size is below the enforced floor.
    #[error("part size {requested} bytes is below the minimum of {minimum} bytes")]
    PartSizeTooSmall {
        /// The refused part size.
        requested: u64,
        /// The enforced minimum.
        minimum: u64,
    },

    /// The split manifest is malformed or was tampered with.
    #[error("malformed split manifest: {0}")]
    SplitManifest(String),

    /// A part file the manifest requires is absent.
    #[error("missing part {index}: expected {path}")]
    SplitMissingPart {
        /// 1-based part index.
        index: u64,
        /// The path where it was expected.
        path: PathBuf,
    },

    /// An unexpected part file is present.
    #[error("unexpected extra part {index}: {path}")]
    SplitExtraPart {
        /// The out-of-range index the file name parsed to.
        index: u64,
        /// The offending path.
        path: PathBuf,
    },

    /// More than one file maps to the same part index.
    #[error("duplicate part {index}: {paths:?}")]
    SplitDuplicatePart {
        /// The contested 1-based index.
        index: u64,
        /// The colliding paths.
        paths: Vec<PathBuf>,
    },

    /// A part's content does not match the digest the manifest records.
    #[error("part {index} failed verification: {path} does not match the manifest hash")]
    SplitPartHashMismatch {
        /// 1-based part index.
        index: u64,
        /// The offending path.
        path: PathBuf,
    },

    /// A part's length does not match what the manifest records.
    #[error(
        "part {index} length mismatch: manifest says {expected} bytes, file has {actual} ({path})"
    )]
    SplitPartLengthMismatch {
        /// 1-based part index.
        index: u64,
        /// Length recorded in the manifest.
        expected: u64,
        /// Length actually found.
        actual: u64,
        /// The offending path.
        path: PathBuf,
    },

    /// The reassembled file's digest does not match the manifest.
    #[error("reassembled file failed verification: whole-file hash {actual} does not match the manifest's {expected}")]
    SplitWholeHashMismatch {
        /// Digest recorded in the manifest.
        expected: String,
        /// Digest actually computed.
        actual: String,
    },

    // --- append (format `oapx` v1; see `append.rs`) ---
    /// The target's append record chain cannot be parsed or does not reach EOF.
    ///
    /// A refusal, not corruption of *our* output: nothing has been written when
    /// this is returned. The message says exactly what is inconsistent.
    #[error("the target's append chain is damaged: {detail}")]
    AppendDamagedTail {
        /// What is inconsistent, in words.
        detail: String,
    },

    /// An appended payload no longer matches the digest its trailer records.
    #[error("append record {index} ({name}) failed verification at offset {offset}: the payload does not match the recorded SHA-256")]
    AppendPayloadHashMismatch {
        /// 1-based record index (`0` when the failing region is the original payload).
        index: u64,
        /// Recorded name, or a description of the region.
        name: String,
        /// Offending offset in the target.
        offset: u64,
    },

    /// The requested record index is not present.
    #[error("append record {index} does not exist (the target has {count} record(s))")]
    AppendRecordOutOfRange {
        /// The requested 1-based index.
        index: u64,
        /// Number of records actually present.
        count: u64,
    },

    /// The target has no append records, so nothing records the original length.
    #[error("no append records in {0}: the original payload boundary is unknown")]
    AppendNoRecords(PathBuf),

    /// The target cannot safely be replaced.
    #[error("refusing to append to {path}: {reason}")]
    AppendTargetUnsupported {
        /// The refused path.
        path: PathBuf,
        /// Why it was refused.
        reason: String,
    },

    /// The target changed between inspection and commit.
    #[error("refusing to append to {0}: the target changed while it was being read; nothing was written")]
    AppendTargetChanged(PathBuf),

    // --- decoy generation (see `decoy.rs`) ---
    /// The decoy root is missing or is not a directory.
    #[error("decoy root is not a directory: {0}")]
    DecoyRootNotDirectory(PathBuf),

    /// A decoy option exceeds an enforced cap.
    #[error("decoy {what} {value} exceeds the limit of {limit}")]
    DecoyLimit {
        /// The option name.
        what: String,
        /// The requested value.
        value: u64,
        /// The cap.
        limit: u64,
    },

    // --- random-byte generation (see `randbytes.rs`) ---
    /// A `randbytes` option exceeds an enforced cap.
    #[error("randbytes {what} {value} exceeds the limit of {limit}")]
    RandLimit {
        /// The option name.
        what: String,
        /// The requested value.
        value: u64,
        /// The cap.
        limit: u64,
    },

    /// Decoy writing was attempted without explicit confirmation.
    #[error("decoy generation writes files and requires explicit confirmation (--yes); nothing was written")]
    DecoyNotConfirmed,

    /// A planned decoy path already exists; decoys never overwrite.
    #[error("refusing to overwrite an existing path with a decoy: {0}; nothing was written")]
    DecoyExists(PathBuf),

    /// A decoy manifest is malformed.
    #[error("malformed decoy manifest: {0}")]
    DecoyManifest(String),

    /// The caller's progress callback asked the operation to stop.
    #[error("operation cancelled by the caller")]
    Cancelled,
}

impl FileError {
    /// Map a crypto error: an AEAD failure becomes [`FileError::Authentication`],
    /// everything else is preserved.
    #[must_use]
    pub(crate) fn from_crypto(err: CryptoError) -> Self {
        match err {
            CryptoError::Aead(_) => FileError::Authentication,
            other => FileError::Crypto(other),
        }
    }
}
