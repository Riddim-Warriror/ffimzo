//! Streaming file hashing: SHA-256, SHA-512 (FIPS 180-4) and BLAKE3.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256, Sha512};

use crate::error::FileError;

/// Supported digest algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
    /// BLAKE3 (256-bit default output).
    Blake3,
}

impl HashAlgorithm {
    /// Canonical CLI name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha512 => "sha512",
            HashAlgorithm::Blake3 => "blake3",
        }
    }

    /// Parse a CLI name (case-insensitive).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => Some(HashAlgorithm::Sha256),
            "sha512" | "sha-512" => Some(HashAlgorithm::Sha512),
            "blake3" => Some(HashAlgorithm::Blake3),
            _ => None,
        }
    }
}

const HASH_BUF: usize = 64 * 1024;

/// Hash a reader, returning lowercase hex.
///
/// # Errors
/// [`FileError::Io`] if reading fails.
pub fn hash_reader<R: Read>(reader: &mut R, alg: HashAlgorithm) -> Result<String, FileError> {
    let mut buf = vec![0u8; HASH_BUF];
    match alg {
        HashAlgorithm::Sha256 => {
            let mut h = Sha256::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
        HashAlgorithm::Sha512 => {
            let mut h = Sha512::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
        HashAlgorithm::Blake3 => {
            let mut h = blake3::Hasher::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize().as_bytes()))
        }
    }
}

/// Hash an in-memory slice, returning lowercase hex.
///
/// # Errors
/// Currently infallible, but returns a `Result` for API symmetry.
pub fn hash_bytes(bytes: &[u8], alg: HashAlgorithm) -> Result<String, FileError> {
    let mut src = bytes;
    hash_reader(&mut src, alg)
}

/// Hash a file, returning lowercase hex.
///
/// # Errors
/// [`FileError::Io`] if the file cannot be read.
pub fn hash_file(path: &Path, alg: HashAlgorithm) -> Result<String, FileError> {
    let mut reader = BufReader::new(File::open(path)?);
    hash_reader(&mut reader, alg)
}
