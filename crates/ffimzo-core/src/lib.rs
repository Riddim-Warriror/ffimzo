//! Shared, dependency-light types for the ffimzo encrypted container.
//!
//! This crate holds the *format vocabulary* only: the algorithm/KDF identifiers,
//! the serialised header, its parse/validate rules and the format error type.
//! It deliberately contains **no cryptography and no I/O** so that both the
//! `ffimzo-crypto` primitives and the `ffimzo-files` container layer (and any
//! future independent implementation) can share one canonical definition of the
//! on-disk format described in `docs/security/03_file_format_v1.md`.
//!
//! Nothing here is derived from the legacy Omziff binary; see
//! `docs/security/01_legal_and_clean_room.md`.

#![forbid(unsafe_code)]

pub mod algorithm;
pub mod error;
pub mod format;
pub mod policy;

pub use algorithm::{CipherId, KdfId};
pub use error::FormatError;
pub use format::{
    ContainerHeader, DEFAULT_CHUNK_SIZE, FORMAT_VERSION, MAGIC, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE,
    SALT_LEN,
};
pub use policy::{CostField, KdfCostExceeded, KdfCostLimits};
