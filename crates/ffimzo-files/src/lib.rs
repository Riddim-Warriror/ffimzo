//! Container I/O for ffimzo: streaming chunked AEAD, the versioned
//! on-disk format, and atomic output.
//!
//! This is the *business-logic / filesystem* layer. It owns reading and writing
//! files, but never implements a cryptographic primitive — it composes
//! [`ffimzo_crypto`] primitives according to `docs/security/03_file_format_v1.md`.
//!
//! # The one non-negotiable rule
//!
//! **Partial or unauthenticated plaintext is never surfaced as a successful
//! output.** Decryption streams into a temporary file in the destination
//! directory — unnamed (`O_TMPFILE`) where the filesystem supports it — and gives
//! it the target name with `linkat(AT_EMPTY_PATH)` (or a staged `rename(2)` when
//! replacing an existing target) only after *every* chunk tag and the whole-file
//! final tag have verified. Any error drops the temp file. That is a *per-path*
//! guarantee: [`tempout`] states exactly what holds on the unnamed path, on the
//! named fallback and in the staging windows. See
//! [`container::decrypt_reader_to_path`].

#![forbid(unsafe_code)]

pub mod append;
pub mod cleanup;
pub mod container;
pub mod decoy;
pub mod error;
pub mod hash;
pub mod info;
pub mod randbytes;
pub mod shred;
pub mod split;
pub mod tempout;

pub use append::{
    append_files, append_files_with, extract_all, extract_all_with, extract_original,
    extract_original_with, extract_record, extract_record_with, list_append, list_append_with,
    AppendRecord, AppendReport, ChainReport, ChainState, ExtractReport, TRAILER_LEN,
};
pub use cleanup::{
    apply, classify, member_stat, scan, ApplyMode, ApplyReport, Candidate, CleanupError,
    ConsentToken, DeclaredRoot, FileKind, MediaHint, MemberKind, MemberStat, Package, Plan,
    Quarantine, RuleSet, CAVEAT as CLEANUP_CAVEAT,
};
pub use container::{
    decrypt_bytes, decrypt_file, decrypt_file_with, decrypt_reader_to_path,
    decrypt_reader_to_path_with, decrypt_reader_to_writer, decrypt_reader_to_writer_with,
    encrypt_bytes, encrypt_file, encrypt_reader_to_path, encrypt_reader_to_writer, read_header,
    DecryptOptions, EncryptOptions,
};
pub use decoy::{
    plan_decoy, plan_decoy_with, remove_decoy, write_decoy, DecoyFile, DecoyOptions, DecoyPlan,
    DecoyReport, Entropy, OsEntropy,
};
pub use error::FileError;
pub use hash::{hash_bytes, hash_file, hash_reader, HashAlgorithm};
pub use info::{info, ContainerInfo};
pub use randbytes::{
    base64_encode, encode, generate, indexed_output, random_bytes, validate, write_atomic,
    OutputEncoding, MAX_BYTES as RANDBYTES_MAX_BYTES, MAX_COUNT as RANDBYTES_MAX_COUNT,
    MAX_TOTAL_BYTES as RANDBYTES_MAX_TOTAL_BYTES,
};
pub use split::{
    merge_file, merge_file_with, split_file, split_reader_to_path, MergeReport, SplitOptions,
    SplitReport, DEFAULT_PART_SIZE, MANIFEST_EXT, MIN_PART_SIZE,
};
pub use tempout::{TempEvent, TempMode, TempWatcher};
