//! Streaming, chunked, authenticated container encryption and decryption.
//!
//! # Construction (normative — see `docs/security/03_file_format_v1.md`)
//!
//! * One random 128-bit salt and one random base nonce per file, both in the header.
//! * Key = Argon2id(password, salt, params from the header).
//! * Data chunk `i` (0-based) is `AEAD(key, nonce_i, chunk_aad, plaintext_i)` where
//!   `nonce_i` is the base nonce with its last 8 bytes replaced by `i` (big-endian
//!   `u64`) and `chunk_aad = "omziff/v1/chunk" || header_bytes`.
//! * After the last data chunk, a 16-byte **final tag** is appended:
//!   `AEAD(key, final_nonce, final_aad, "")` where `final_nonce` uses the reserved
//!   counter `u64::MAX` and `final_aad = "omziff/v1/final" || header_bytes || SHA-256(all chunk ciphertexts)`.
//!
//! The final tag binds the whole ciphertext stream, so **truncation** and chunk
//! reordering (which is also caught by the position-dependent nonce) both fail.

use std::fs::File;
use std::io::{BufWriter, ErrorKind, Read, Write};
use std::path::Path;

use ffimzo_core::{
    CipherId, ContainerHeader, KdfCostLimits, KdfId, DEFAULT_CHUNK_SIZE, FORMAT_VERSION, MAGIC,
    MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, SALT_LEN,
};
use ffimzo_crypto::aead::{self, FINAL_COUNTER, TAG_LEN};
use ffimzo_crypto::{derive_key, random_array, random_vec, Argon2Params};
use sha2::{Digest, Sha256};

use crate::error::FileError;
use crate::tempout::{parent_dir, TempMode, TempOutput, TempWatcher};

/// AAD domain separator for data chunks.
const AAD_DOMAIN_CHUNK: &[u8] = b"omziff/v1/chunk";
/// AAD domain separator for the whole-file final tag.
const AAD_DOMAIN_FINAL: &[u8] = b"omziff/v1/final";

/// Fixed header bytes before the variable-length nonce field.
const HEADER_PREFIX: usize = 40;
/// Fixed header bytes after the nonce field (`chunk_size` + `plaintext_len`).
const HEADER_SUFFIX: usize = 12;

/// Options controlling encryption.
#[derive(Debug, Clone, Copy)]
pub struct EncryptOptions {
    /// AEAD algorithm.
    pub cipher: CipherId,
    /// Key-derivation function.
    pub kdf: KdfId,
    /// Argon2id cost parameters (written into the header).
    pub kdf_params: Argon2Params,
    /// Plaintext bytes per chunk.
    pub chunk_size: u32,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            cipher: CipherId::Aes256Gcm,
            kdf: KdfId::Argon2id,
            kdf_params: Argon2Params::DEFAULT,
            chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }
}

impl EncryptOptions {
    fn validate(&self) -> Result<(), FileError> {
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(FileError::BadOption(format!(
                "chunk size {} outside {}..={}",
                self.chunk_size, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE
            )));
        }
        Ok(())
    }
}

/// Policy and placement options for decryption.
///
/// [`DecryptOptions::default`] is the secure default: the documented Argon2id
/// cost ceiling ([`KdfCostLimits::DEFAULT`]) and `O_TMPFILE` temp placement where
/// the filesystem supports it.
///
/// The ceiling exists because the header of an untrusted container chooses the
/// KDF cost, and the cost is paid *before* any tag can be checked (security
/// review findings F1/F2). It is a reader policy: the wire format still permits
/// any cost, and [`KdfCostLimits::UNLIMITED`] accepts it.
#[derive(Debug, Clone, Copy)]
pub struct DecryptOptions {
    /// Ceiling on the Argon2id cost a header may declare.
    pub kdf_limits: KdfCostLimits,
    /// Where the temporary output file may live.
    pub temp_mode: TempMode,
    /// Observer for the fallback temp path, so a process-level signal handler can
    /// remove it on a catchable signal. Ignored by the `O_TMPFILE` path, which
    /// has no path to report.
    pub watch_temp: Option<TempWatcher>,
    /// Refuse, before any key is derived and before a byte is written, a
    /// container whose declared `plaintext_len` is larger than the free space on
    /// the destination filesystem. `true` in [`DecryptOptions::default`]; the CLI
    /// turns it off with `--allow-low-disk`.
    ///
    /// The number of plaintext bytes a container makes the reader write is
    /// *exactly* its declared `plaintext_len` (a lying length produces a shorter
    /// stream, which the final tag rejects — never more written bytes), so this
    /// is an exact bound on the disk amplification a hostile container can buy
    /// (review follow-up §7 item 1). The check is skipped when the destination's
    /// free space cannot be determined.
    pub enforce_free_space: bool,
}

impl Default for DecryptOptions {
    fn default() -> Self {
        Self {
            kdf_limits: KdfCostLimits::default(),
            temp_mode: TempMode::default(),
            watch_temp: None,
            enforce_free_space: true,
        }
    }
}

/// Read exactly `buf.len()` bytes, mapping a short read to [`FileError::Truncated`].
fn read_exact_or_truncated<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), FileError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Err(FileError::Truncated),
        Err(e) => Err(FileError::Io(e)),
    }
}

/// Read exactly `buf.len()` bytes from the *plaintext source*, mapping a short
/// read to [`FileError::SourceLengthMismatch`] (the source disagreed with its
/// declared length).
fn read_exact_source<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), FileError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Err(FileError::SourceLengthMismatch),
        Err(e) => Err(FileError::Io(e)),
    }
}

/// Read and parse a container header, returning it plus its exact serialised bytes.
///
/// The returned bytes are the AAD bound into every chunk and the final tag, so
/// the caller must use *these* bytes, not a re-serialisation.
///
/// # Errors
/// [`FileError::Format`] for structural problems, [`FileError::Truncated`] if the
/// stream ends inside the header.
pub fn read_header<R: Read>(reader: &mut R) -> Result<(ContainerHeader, Vec<u8>), FileError> {
    let mut buf = vec![0u8; HEADER_PREFIX];
    read_exact_or_truncated(reader, &mut buf)?;

    if buf[0..6] != MAGIC {
        return Err(FileError::Format(ffimzo_core::FormatError::BadMagic));
    }
    // A wrong cipher id would make the nonce length unknown; fail structurally now.
    let cipher = CipherId::from_u8(buf[8]).ok_or(FileError::Format(
        ffimzo_core::FormatError::UnknownCipher(buf[8]),
    ))?;

    let nonce_len = cipher.nonce_len();
    let mut rest = vec![0u8; nonce_len + HEADER_SUFFIX];
    read_exact_or_truncated(reader, &mut rest)?;
    buf.extend_from_slice(&rest);

    let (header, consumed) = ContainerHeader::parse(&buf)?;
    debug_assert_eq!(consumed, buf.len());
    Ok((header, buf))
}

/// Encrypt a plaintext stream of known length into `writer`.
///
/// `chunk_aad`/`final_aad` and the final tag are documented in the module docs.
///
/// # Errors
/// [`FileError::SourceLengthMismatch`] if the source yields a different number of
/// bytes than `plaintext_len`, [`FileError::Io`] on write failure, and other
/// variants for invalid options or cryptographic failures.
pub fn encrypt_reader_to_writer<R: Read, W: Write>(
    reader: &mut R,
    plaintext_len: u64,
    writer: &mut W,
    password: &[u8],
    opts: &EncryptOptions,
) -> Result<ContainerHeader, FileError> {
    opts.validate()?;

    let salt = random_array::<SALT_LEN>().map_err(FileError::from_crypto)?;
    let base_nonce = random_vec(opts.cipher.nonce_len()).map_err(FileError::from_crypto)?;

    let header = ContainerHeader {
        format_version: FORMAT_VERSION,
        cipher: opts.cipher,
        kdf: opts.kdf,
        m_cost: opts.kdf_params.m_cost,
        t_cost: opts.kdf_params.t_cost,
        p_cost: opts.kdf_params.p_cost,
        salt,
        base_nonce,
        chunk_size: opts.chunk_size,
        plaintext_len,
    };
    let header_bytes = header.serialize();

    let key = derive_key(header.kdf, password, &header.salt, opts.kdf_params)
        .map_err(FileError::from_crypto)?;

    writer.write_all(&header_bytes)?;

    let mut chunk_aad = Vec::with_capacity(AAD_DOMAIN_CHUNK.len() + header_bytes.len());
    chunk_aad.extend_from_slice(AAD_DOMAIN_CHUNK);
    chunk_aad.extend_from_slice(&header_bytes);

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; opts.chunk_size as usize];
    let mut remaining = plaintext_len;
    let mut counter: u64 = 0;

    while remaining > 0 {
        let n = usize::try_from(remaining.min(u64::from(opts.chunk_size)))
            .expect("chunk size fits in usize");
        read_exact_source(reader, &mut buf[..n])?;
        let nonce = aead::nonce_for_counter(&header.base_nonce, counter);
        let ct = aead::seal(header.cipher, &key[..], &nonce, &chunk_aad, &buf[..n])
            .map_err(FileError::from_crypto)?;
        hasher.update(&ct);
        writer.write_all(&ct)?;
        remaining -= n as u64;
        counter += 1;
    }

    // The source must not have grown since its length was measured.
    let mut probe = [0u8; 1];
    match reader.read(&mut probe) {
        Ok(0) | Err(_) => {}
        Ok(_) => return Err(FileError::SourceLengthMismatch),
    }

    let digest = hasher.finalize();
    let final_nonce = aead::nonce_for_counter(&header.base_nonce, FINAL_COUNTER);
    let mut final_aad = Vec::with_capacity(AAD_DOMAIN_FINAL.len() + header_bytes.len() + 32);
    final_aad.extend_from_slice(AAD_DOMAIN_FINAL);
    final_aad.extend_from_slice(&header_bytes);
    final_aad.extend_from_slice(&digest);
    let final_tag = aead::seal(header.cipher, &key[..], &final_nonce, &final_aad, &[])
        .map_err(FileError::from_crypto)?;
    debug_assert_eq!(final_tag.len(), TAG_LEN);
    writer.write_all(&final_tag)?;
    writer.flush()?;

    Ok(header)
}

/// Decrypt a container stream into `writer`.
///
/// Every chunk tag and the whole-file final tag must verify before this returns
/// `Ok`. Because this writes to `writer` as it goes, callers that must never
/// surface partial plaintext should use [`decrypt_reader_to_path`], which writes
/// to a temp file and renames atomically.
///
/// The header's declared Argon2id cost is checked against
/// [`KdfCostLimits::DEFAULT`] *before* the key is derived; use
/// [`decrypt_reader_to_writer_with`] to lift that ceiling for a trusted file.
///
/// # Errors
/// [`FileError::Authentication`] on a wrong password or any tampering,
/// [`FileError::Truncated`] if the stream ends early, [`FileError::TrailingData`]
/// if bytes follow the final tag, [`FileError::KdfCostPolicy`] if the header
/// declares a KDF cost above the policy.
pub fn decrypt_reader_to_writer<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    password: &[u8],
) -> Result<ContainerHeader, FileError> {
    decrypt_reader_to_writer_with(reader, writer, password, &DecryptOptions::default())
}

/// [`decrypt_reader_to_writer`] with an explicit decryption policy.
///
/// Note that a stream has no known length, so the cheap size pre-check that
/// [`decrypt_file_with`] performs is not available here.
///
/// # Errors
/// As [`decrypt_reader_to_writer`].
pub fn decrypt_reader_to_writer_with<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    password: &[u8],
    opts: &DecryptOptions,
) -> Result<ContainerHeader, FileError> {
    let (header, header_bytes) = read_header(reader)?;
    decrypt_after_header(
        reader,
        writer,
        header,
        &header_bytes,
        password,
        &opts.kdf_limits,
    )
}

/// The shared decryption tail, starting from an already-parsed header.
///
/// The policy is applied first, so an over-cost container is refused before any
/// Argon2id work happens — the KDF parameters come from a header that is only
/// authenticated as associated data, i.e. from the attacker's own claim.
fn decrypt_after_header<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    header: ContainerHeader,
    header_bytes: &[u8],
    password: &[u8],
    limits: &KdfCostLimits,
) -> Result<ContainerHeader, FileError> {
    limits.check(header.m_cost, header.t_cost, header.p_cost)?;
    let params = Argon2Params::new(header.m_cost, header.t_cost, header.p_cost);
    let key =
        derive_key(header.kdf, password, &header.salt, params).map_err(FileError::from_crypto)?;

    let mut chunk_aad = Vec::with_capacity(AAD_DOMAIN_CHUNK.len() + header_bytes.len());
    chunk_aad.extend_from_slice(AAD_DOMAIN_CHUNK);
    chunk_aad.extend_from_slice(header_bytes);

    let mut hasher = Sha256::new();
    let expected_chunks = header.chunk_count();
    let mut remaining = header.plaintext_len;
    let chunk_size = u64::from(header.chunk_size);

    for counter in 0..expected_chunks {
        let n = usize::try_from(remaining.min(chunk_size)).expect("chunk size fits in usize");
        let mut ct = vec![0u8; n + TAG_LEN];
        read_exact_or_truncated(reader, &mut ct)?;
        let nonce = aead::nonce_for_counter(&header.base_nonce, counter);
        let pt = aead::open(header.cipher, &key[..], &nonce, &chunk_aad, &ct)
            .map_err(FileError::from_crypto)?;
        hasher.update(&ct);
        writer.write_all(&pt)?;
        remaining -= n as u64;
    }
    debug_assert_eq!(remaining, 0);

    let digest = hasher.finalize();
    let mut final_tag = [0u8; TAG_LEN];
    read_exact_or_truncated(reader, &mut final_tag)?;
    let final_nonce = aead::nonce_for_counter(&header.base_nonce, FINAL_COUNTER);
    let mut final_aad = Vec::with_capacity(AAD_DOMAIN_FINAL.len() + header_bytes.len() + 32);
    final_aad.extend_from_slice(AAD_DOMAIN_FINAL);
    final_aad.extend_from_slice(header_bytes);
    final_aad.extend_from_slice(&digest);
    aead::open(
        header.cipher,
        &key[..],
        &final_nonce,
        &final_aad,
        &final_tag,
    )
    .map_err(|_| FileError::Authentication)?;

    // Nothing may follow the final tag.
    let mut probe = [0u8; 1];
    match reader.read(&mut probe) {
        Ok(0) | Err(_) => {}
        Ok(_) => return Err(FileError::TrailingData),
    }

    writer.flush()?;
    Ok(header)
}

/// Run `f` against an unnamed temp file in the destination directory, then give
/// it the target name only if `f` succeeded.
///
/// The temp file lives in the destination directory (so the final `linkat`/
/// `rename` never crosses a filesystem) but, on the primary `O_TMPFILE` path, it
/// has **no directory entry at all** until that instant. See [`crate::tempout`]
/// for exactly what is and is not guaranteed.
fn atomic_write_with<T>(
    out_path: &Path,
    temp_mode: TempMode,
    watcher: Option<TempWatcher>,
    f: impl FnOnce(&mut BufWriter<&mut File>) -> Result<T, FileError>,
) -> Result<T, FileError> {
    let mut tmp = TempOutput::create(out_path, temp_mode, watcher)?;
    let value = {
        let mut writer = BufWriter::new(tmp.file_mut());
        let value = f(&mut writer)?;
        writer.flush()?;
        value
    };
    tmp.file_mut().sync_all()?;
    let dir = parent_dir(out_path);
    tmp.commit(out_path)?;
    // Best-effort directory durability for the link/rename.
    if let Ok(dir_handle) = File::open(&dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(value)
}

/// [`atomic_write_with`] with the default temp placement.
///
/// Encryption uses this: an interrupted encryption leaves ciphertext, which is
/// not a disclosure, but the same no-directory-entry placement is used anyway so
/// that a failed run is invisible either way.
fn atomic_write<T>(
    out_path: &Path,
    f: impl FnOnce(&mut BufWriter<&mut File>) -> Result<T, FileError>,
) -> Result<T, FileError> {
    atomic_write_with(out_path, TempMode::Auto, None, f)
}

/// Encrypt a reader of known length, writing atomically to `out_path`.
///
/// # Errors
/// As [`encrypt_reader_to_writer`], plus I/O errors creating/renaming the output.
pub fn encrypt_reader_to_path<R: Read>(
    reader: &mut R,
    plaintext_len: u64,
    out_path: &Path,
    password: &[u8],
    opts: &EncryptOptions,
) -> Result<ContainerHeader, FileError> {
    atomic_write(out_path, |w| {
        encrypt_reader_to_writer(reader, plaintext_len, w, password, opts)
    })
}

/// Decrypt a container from a reader, writing atomically to `out_path`.
///
/// This is the function that guarantees "no partial plaintext": plaintext is
/// written only to a temp file that has no directory entry at all, and is given
/// the target name only after full authentication (see [`crate::tempout`]).
///
/// # Errors
/// As [`decrypt_reader_to_writer`], plus I/O errors creating/renaming the output.
pub fn decrypt_reader_to_path<R: Read>(
    reader: &mut R,
    out_path: &Path,
    password: &[u8],
) -> Result<ContainerHeader, FileError> {
    decrypt_reader_to_path_with(reader, out_path, password, &DecryptOptions::default())
}

/// [`decrypt_reader_to_path`] with an explicit decryption policy.
///
/// A stream has no known length, so the cheap *container-size* pre-check that
/// [`decrypt_file_with`] performs is not available here (its size can never
/// disagree with a stream). The KDF cost policy and the destination free-space
/// policy are still applied, before any key is derived.
///
/// # Errors
/// As [`decrypt_reader_to_path`].
pub fn decrypt_reader_to_path_with<R: Read>(
    reader: &mut R,
    out_path: &Path,
    password: &[u8],
    opts: &DecryptOptions,
) -> Result<ContainerHeader, FileError> {
    let (header, header_bytes) = read_header(reader)?;
    precheck_output_capacity(out_path, header.plaintext_len, opts.enforce_free_space)?;
    atomic_write_with(out_path, opts.temp_mode, opts.watch_temp, |w| {
        decrypt_after_header(reader, w, header, &header_bytes, password, &opts.kdf_limits)
    })
}

/// Encrypt a file to a new file.
///
/// # Errors
/// [`FileError::NotAFile`] if `in_path` is not a regular file; otherwise as
/// [`encrypt_reader_to_path`].
pub fn encrypt_file(
    in_path: &Path,
    out_path: &Path,
    password: &[u8],
    opts: &EncryptOptions,
) -> Result<ContainerHeader, FileError> {
    let meta = std::fs::metadata(in_path)?;
    if !meta.is_file() {
        return Err(FileError::NotAFile(in_path.to_path_buf()));
    }
    let mut reader = std::io::BufReader::new(File::open(in_path)?);
    encrypt_reader_to_path(&mut reader, meta.len(), out_path, password, opts)
}

/// Decrypt a container file to a new file.
///
/// Unlike the stream-based entry points this one knows the container's length
/// when it is a **regular file**, so it applies the free pre-authentication
/// checks before spending any Argon2id work on an untrusted header:
///
/// 1. a declared `plaintext_len` that cannot fit in a file of this size is
///    refused ([`FileError::PlaintextTooLarge`]);
/// 2. any other size that disagrees with the header's own size formula is refused
///    ([`FileError::SizeMismatch`]).
///
/// Those two are arithmetic on a *length*, so they need a regular file. A pipe,
/// FIFO, character device or `/dev/stdin` has no length (`st_size` is 0) and is
/// therefore decrypted as a **stream**: checks 1 and 2 are unavailable there, and
/// the error message would be a lie, so they are skipped rather than applied to a
/// meaningless zero ([`FileError::NotAFile`] is not raised — reading a container
/// from a pipe is a supported input class).
///
/// What still bounds an untrusted container in every case:
///
/// * [`KdfCostLimits::DEFAULT`] on the declared Argon2id cost, and
/// * the destination free-space policy ([`FileError::OutputAboveFreeSpace`]),
///   which needs no length of the *input*: the reader writes exactly the
///   container's declared `plaintext_len` bytes.
///
/// # Errors
/// As [`decrypt_reader_to_path`], plus the pre-checks above.
pub fn decrypt_file(
    in_path: &Path,
    out_path: &Path,
    password: &[u8],
) -> Result<ContainerHeader, FileError> {
    decrypt_file_with(in_path, out_path, password, &DecryptOptions::default())
}

/// [`decrypt_file`] with an explicit decryption policy.
///
/// # Errors
/// As [`decrypt_file`].
pub fn decrypt_file_with(
    in_path: &Path,
    out_path: &Path,
    password: &[u8],
    opts: &DecryptOptions,
) -> Result<ContainerHeader, FileError> {
    let file = File::open(in_path)?;
    let meta = file.metadata()?;
    let mut reader = std::io::BufReader::new(file);
    // Every free pre-check runs before a temp file is created: nothing is written
    // and nothing is named for a container that cannot describe its source.
    let (header, header_bytes) = read_header(&mut reader)?;
    if meta.is_file() {
        precheck_declared_size(&header, meta.len())?;
    }
    precheck_output_capacity(out_path, header.plaintext_len, opts.enforce_free_space)?;
    atomic_write_with(out_path, opts.temp_mode, opts.watch_temp, |w| {
        decrypt_after_header(
            &mut reader,
            w,
            header,
            &header_bytes,
            password,
            &opts.kdf_limits,
        )
    })
}

/// Refuse, from the header and the file size alone, a container that cannot
/// describe the file it was found in.
///
/// Both checks are pure arithmetic on public data, so they cost nothing and
/// happen before key derivation (review finding F1's "cheap pre-check").
///
/// # Errors
/// [`FileError::PlaintextTooLarge`] or [`FileError::SizeMismatch`].
fn precheck_declared_size(header: &ContainerHeader, file_size: u64) -> Result<(), FileError> {
    if !header.declared_plaintext_fits(file_size) {
        return Err(FileError::PlaintextTooLarge {
            declared: header.plaintext_len,
            file_size,
        });
    }
    let expected = header.expected_container_size_saturating();
    if expected != file_size {
        return Err(FileError::SizeMismatch {
            expected,
            actual: file_size,
        });
    }
    Ok(())
}

/// Refuse, from the header's declared length and the destination filesystem's
/// free space alone, a container that would make the reader write more plaintext
/// than the destination can hold.
///
/// This is the disk axis of the same resource defect as F1/F2 (review follow-up
/// §7 item 1): before it, a hostile container of size *N* made the reader write
/// ≈*N* bytes of plaintext into the destination directory before the final tag
/// could reject it. It is an **exact** bound rather than a heuristic, because the
/// number of plaintext bytes a container makes the reader write is exactly its
/// declared `plaintext_len`: the reader writes `chunk_count` chunks whose lengths
/// are implied by `plaintext_len` and `chunk_size`. A container that lies about
/// the length produces a *shorter* stream (caught by `Truncated`/the final tag),
/// never more written bytes — so nothing here depends on the attacker telling the
/// truth.
///
/// It is a *reader policy*, like the KDF ceiling: the container may be perfectly
/// valid. When the free space cannot be determined, or the caller has switched
/// the check off, it is skipped — this guard must never be the reason a
/// legitimate decryption fails on a filesystem whose numbers we cannot read.
///
/// # Errors
/// [`FileError::OutputAboveFreeSpace`].
fn precheck_output_capacity(
    out_path: &Path,
    declared: u64,
    enforce: bool,
) -> Result<(), FileError> {
    if !enforce {
        return Ok(());
    }
    let dir = parent_dir(out_path);
    let Some(available) = available_bytes(&dir) else {
        return Ok(());
    };
    if declared > available {
        return Err(FileError::OutputAboveFreeSpace {
            declared,
            available,
            dir,
        });
    }
    Ok(())
}

/// Bytes available to a non-privileged process on the filesystem holding `dir`,
/// or `None` when that cannot be determined.
///
/// `statvfs(2)`'s `f_bavail` (not `f_bfree`) is used deliberately: it is the
/// space actually available to this user, so the guard cannot promise space the
/// process could not use.
#[cfg(unix)]
fn available_bytes(dir: &Path) -> Option<u64> {
    let stats = rustix::fs::statvfs(dir).ok()?;
    Some(stats.f_bavail.saturating_mul(stats.f_frsize))
}

/// Non-POSIX platforms cannot answer this question, so the check is skipped.
#[cfg(not(unix))]
fn available_bytes(_dir: &Path) -> Option<u64> {
    None
}

/// Convenience: encrypt an in-memory slice, returning the container bytes.
///
/// # Errors
/// As [`encrypt_reader_to_writer`].
pub fn encrypt_bytes(
    plaintext: &[u8],
    password: &[u8],
    opts: &EncryptOptions,
) -> Result<Vec<u8>, FileError> {
    let mut out = Vec::new();
    let mut src = plaintext;
    encrypt_reader_to_writer(&mut src, plaintext.len() as u64, &mut out, password, opts)?;
    Ok(out)
}

/// Convenience: decrypt an in-memory container, returning the plaintext bytes.
///
/// # Errors
/// As [`decrypt_reader_to_writer`].
pub fn decrypt_bytes(container: &[u8], password: &[u8]) -> Result<Vec<u8>, FileError> {
    let mut out = Vec::new();
    let mut src = container;
    decrypt_reader_to_writer(&mut src, &mut out, password)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// The destination free-space guard must refuse exactly what cannot fit, name
    /// both numbers in the error, and be switchable off — without ever writing
    /// anything.
    ///
    /// The *boundary* itself is pinned separately on a filesystem whose free space
    /// is a stable zero (procfs), because a live filesystem's free space moves
    /// under the test.
    #[test]
    fn free_space_guard_refuses_what_cannot_fit() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.bin");
        let available = available_bytes(dir.path()).expect("tmpdir must report free space");
        assert!(
            available > 1024 * 1024,
            "this test needs a filesystem with free space"
        );

        // Comfortably inside the free space: allowed, and nothing is created.
        precheck_output_capacity(&out, available / 2, true).unwrap();
        assert!(!out.exists(), "the check must not create anything");

        // Beyond it: refused, naming the declared size and the free space.
        let declared = available + 1024 * 1024;
        let err = precheck_output_capacity(&out, declared, true).unwrap_err();
        match err {
            FileError::OutputAboveFreeSpace {
                declared: reported,
                available: free,
                dir: reported_dir,
            } => {
                assert_eq!(reported, declared);
                assert!(
                    free < declared,
                    "the reported free space must be below the refused size"
                );
                assert_eq!(reported_dir, dir.path());
            }
            other => panic!("expected an output-capacity refusal, got {other:?}"),
        }

        // The opt-out really opts out, for any declared size.
        precheck_output_capacity(&out, u64::MAX, false).unwrap();
        assert_eq!(dir_entries(dir.path()), Vec::<String>::new());
    }

    /// The comparison is exact (`declared > available`), pinned on a filesystem
    /// whose free space is a stable zero — procfs — so no other process can move
    /// the boundary under the test.
    #[cfg(target_os = "linux")]
    #[test]
    fn free_space_guard_boundary_is_exact_on_a_zero_free_filesystem() {
        let dir = Path::new("/proc/self");
        assert_eq!(
            available_bytes(dir),
            Some(0),
            "this test needs a filesystem that reports zero free space"
        );
        let out = dir.join("ffimzo-test.out");
        // Fits exactly (an empty output): allowed.
        precheck_output_capacity(&out, 0, true).unwrap();
        // One byte more: refused, with both numbers reported.
        match precheck_output_capacity(&out, 1, true).unwrap_err() {
            FileError::OutputAboveFreeSpace {
                declared,
                available,
                dir: reported_dir,
            } => {
                assert_eq!(declared, 1);
                assert_eq!(available, 0);
                assert_eq!(reported_dir, dir);
            }
            other => panic!("expected an output-capacity refusal, got {other:?}"),
        }
        assert!(
            !out.exists(),
            "the check must never write to the destination"
        );
    }

    /// A destination whose free space cannot be read (here: it does not exist)
    /// must skip the guard rather than refuse or fail: the guard is a policy, not
    /// a correctness gate, and the real problem is reported by the write itself.
    #[test]
    fn unknown_free_space_skips_the_guard() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-directory");
        assert!(available_bytes(&missing).is_none());
        precheck_output_capacity(&missing.join("out.bin"), u64::MAX, true)
            .expect("an unreadable free space must skip the check, not refuse");
    }
}
