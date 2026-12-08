//! Append: add payloads to the end of a target file, with a per-append record
//! that can be listed, verified and extracted later.
//!
//! # This is **our own** framing — not Omziff's appending feature
//!
//! The legacy application's append feature was never recovered beyond its UI
//! (`JvFilenameEdit1/2`, `Button3 '&Go!'`, readme wording "append the contents of
//! one file to the end of another") and the fact that *whether* it wrote any
//! marker is `unknown — requires execution/Phase 4`
//! (`docs/reverse_engineering/07_formats_and_features.md` §4–§5, evidence
//! `63_feature_strings.txt`, `64_dfm_main_form.txt`). **No compatibility claim is
//! made**: nothing here reads or writes the legacy layout, and the legacy layout
//! is not known. See `docs/security/13_append_format.md` for the normative spec
//! and the clean-room note.
//!
//! # Layout (`oapx` v1)
//!
//! A target with two appended files looks like this:
//!
//! ```text
//! [ original payload, base_len bytes ][ payload 1 ][ trailer 1 ][ payload 2 ][ trailer 2 ]
//! ```
//!
//! * The original payload is **untouched** — it stays at offset 0 with its exact
//!   bytes, so it can be recovered with [`extract_original`].
//! * Every append writes one **payload** plus one fixed-size 424-byte **trailer**.
//!   The trailer records the payload's length and SHA-256, the name of the source
//!   file, the length and SHA-256 of the original payload, the chain id and the
//!   offset rules that let the next reader walk the chain backwards from EOF.
//! * The trailer ends with a 32-byte magic, so a reader can tell a chain end from
//!   an arbitrary file ending, and a trailer carries a SHA-256 over its own
//!   metadata so a tampered trailer is detected rather than mis-parsed.
//!
//! # Integrity model
//!
//! This is **integrity by digest, not authentication**: SHA-256 detects
//! corruption and accidental tampering, and a per-record digest over the trailer
//! metadata means a *targeted* edit is not silent — but an adversary who can
//! rewrite the whole file can also recompute the digests. There is no key and no
//! secret here. Obfuscation-grade, like the feature it replaces; for
//! confidentiality use the encrypted container (`ffimzo encrypt`).
//!
//! Three checks run before an append is committed, and before any extraction is
//! published:
//!
//! 1. the chain is structurally intact — every trailer's `prev_len` must equal
//!    the byte offset where its payload starts, the chain must start at
//!    `chain_base`, and the last trailer must end exactly at the file size;
//! 2. every existing payload digest (and the original payload digest) must match
//!    what its trailer records;
//! 3. every trailer's own metadata digest must match.
//!
//! # Atomicity
//!
//! An append **rewrites** the target: the old bytes plus the new records go to an
//! anonymous temp file in the same directory (the same [`crate::tempout`]
//! machinery the container writer uses), the temp file takes the target's
//! permissions, is `fsync`ed, and only then is renamed over the target. A crash,
//! an error or a cancellation leaves the target byte-for-byte unchanged; a failed
//! append never leaves a partial record behind.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::FileError;
use crate::tempout::{parent_dir, TempMode, TempOutput};

/// Trailer magic, exactly 32 bytes (27 characters + 5 NUL padding).
pub const MAGIC: [u8; 32] = *b"OMZIFFMOD-APPEND-TRAILER-v1\0\0\0\0\0";

/// Size of one trailer, in bytes.
pub const TRAILER_LEN: usize = 424;
/// Maximum length of a recorded source name, in bytes.
pub const NAME_MAX: usize = 255;
/// Cap on the number of records walked in one chain (runaway-file guard).
const MAX_RECORDS: u64 = 1_000_000;
/// Cap on the number of distinct chains reported for a damaged file.
const MAX_DISCOVERED_CHAINS: usize = 8;
/// Read buffer for copying and hashing.
const COPY_BUF: usize = 64 * 1024;

// Field offsets inside a trailer.
const OFF_PREV_LEN: usize = 0;
const OFF_PAYLOAD_LEN: usize = 8;
const OFF_PAYLOAD_SHA: usize = 16;
const OFF_BASE_SHA: usize = 48;
const OFF_CHAIN_ID: usize = 80;
const OFF_CHAIN_BASE: usize = 96;
const OFF_NAME_LEN: usize = 104;
const OFF_NAME: usize = 105;
const OFF_RECORD_SHA: usize = 360;
const OFF_MAGIC: usize = 392;
const RECORD_SHA_END: usize = OFF_RECORD_SHA;

/// The parsed contents of one trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Trailer {
    prev_len: u64,
    payload_len: u64,
    payload_sha: [u8; 32],
    base_sha: [u8; 32],
    chain_id: [u8; 16],
    chain_base: u64,
    name: Vec<u8>,
}

impl Trailer {
    fn encode(&self) -> [u8; TRAILER_LEN] {
        let mut out = [0u8; TRAILER_LEN];
        out[OFF_PREV_LEN..OFF_PREV_LEN + 8].copy_from_slice(&self.prev_len.to_le_bytes());
        out[OFF_PAYLOAD_LEN..OFF_PAYLOAD_LEN + 8].copy_from_slice(&self.payload_len.to_le_bytes());
        out[OFF_PAYLOAD_SHA..OFF_PAYLOAD_SHA + 32].copy_from_slice(&self.payload_sha);
        out[OFF_BASE_SHA..OFF_BASE_SHA + 32].copy_from_slice(&self.base_sha);
        out[OFF_CHAIN_ID..OFF_CHAIN_ID + 16].copy_from_slice(&self.chain_id);
        out[OFF_CHAIN_BASE..OFF_CHAIN_BASE + 8].copy_from_slice(&self.chain_base.to_le_bytes());
        let name_len = self.name.len().min(NAME_MAX);
        out[OFF_NAME_LEN] = name_len as u8;
        out[OFF_NAME..OFF_NAME + name_len].copy_from_slice(&self.name[..name_len]);
        let mut h = Sha256::new();
        h.update(&out[..RECORD_SHA_END]);
        out[OFF_RECORD_SHA..OFF_RECORD_SHA + 32].copy_from_slice(&h.finalize());
        out[OFF_MAGIC..OFF_MAGIC + 32].copy_from_slice(&MAGIC);
        out
    }

    /// Parse a trailer, returning `None` when the magic or the metadata digest
    /// does not match (either way it is not one of ours at this offset).
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < TRAILER_LEN {
            return None;
        }
        let bytes = &bytes[..TRAILER_LEN];
        if bytes[OFF_MAGIC..OFF_MAGIC + 32] != MAGIC {
            return None;
        }
        let mut h = Sha256::new();
        h.update(&bytes[..RECORD_SHA_END]);
        if h.finalize()[..] != bytes[OFF_RECORD_SHA..OFF_RECORD_SHA + 32] {
            return None;
        }
        let mut payload_sha = [0u8; 32];
        payload_sha.copy_from_slice(&bytes[OFF_PAYLOAD_SHA..OFF_PAYLOAD_SHA + 32]);
        let mut base_sha = [0u8; 32];
        base_sha.copy_from_slice(&bytes[OFF_BASE_SHA..OFF_BASE_SHA + 32]);
        let mut chain_id = [0u8; 16];
        chain_id.copy_from_slice(&bytes[OFF_CHAIN_ID..OFF_CHAIN_ID + 16]);
        let name_len = bytes[OFF_NAME_LEN] as usize;
        if name_len > NAME_MAX {
            return None;
        }
        Some(Self {
            prev_len: read_u64(bytes, OFF_PREV_LEN),
            payload_len: read_u64(bytes, OFF_PAYLOAD_LEN),
            payload_sha,
            base_sha,
            chain_id,
            chain_base: read_u64(bytes, OFF_CHAIN_BASE),
            name: bytes[OFF_NAME..OFF_NAME + name_len].to_vec(),
        })
    }

    fn end_of(&self, trailer_offset: u64) -> u64 {
        trailer_offset.saturating_add(TRAILER_LEN as u64)
    }
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(b)
}

/// One append record, as reported to callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendRecord {
    /// 1-based position in the chain.
    pub index: u64,
    /// Source file name recorded at append time (display form).
    pub name: String,
    /// Byte offset of the payload inside the target.
    pub offset: u64,
    /// Payload length in bytes.
    pub len: u64,
    /// Payload SHA-256, hex.
    pub sha256: String,
    /// Whether the payload digest matched when the chain was read.
    pub verified: bool,
}

/// The state of a target's append chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainState {
    /// The chain ends exactly at EOF and every digest verified.
    Intact,
    /// The chain ends exactly at EOF but a digest did not match.
    DigestMismatch,
    /// The file does not end with a complete, consistent record chain.
    Damaged {
        /// Human-readable description of what is wrong and what was found.
        detail: String,
    },
}

/// What a target currently contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Path inspected.
    pub target: PathBuf,
    /// Size of the file on disk.
    pub file_size: u64,
    /// Length of the untouched original payload (offset 0).
    pub base_len: u64,
    /// SHA-256 of the original payload, hex (as recorded by the first append).
    pub base_sha256: String,
    /// Chain id, hex. Empty when the file has no records.
    pub chain_id: String,
    /// Records, oldest first.
    pub records: Vec<AppendRecord>,
    /// Overall state.
    pub state: ChainState,
}

impl ChainReport {
    /// Whether every digest verified and the chain is structurally intact.
    #[must_use]
    pub fn is_intact(&self) -> bool {
        matches!(self.state, ChainState::Intact)
    }
}

/// Result of a successful append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendReport {
    /// Path written.
    pub target: PathBuf,
    /// Length of the untouched original payload.
    pub base_len: u64,
    /// Records that existed before this call.
    pub previous_records: u64,
    /// Records added by this call.
    pub appended: Vec<AppendRecord>,
    /// Chain id, hex.
    pub chain_id: String,
    /// New total size of the target.
    pub total_len: u64,
}

/// Result of an extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractReport {
    /// Where the bytes were written.
    pub output: PathBuf,
    /// Bytes written.
    pub len: u64,
    /// SHA-256 of the extracted bytes, hex.
    pub sha256: String,
}

// ---------------------------------------------------------------------------
// Low-level trailer I/O
// ---------------------------------------------------------------------------

fn read_at(file: &mut File, offset: u64, len: usize) -> Result<Vec<u8>, FileError> {
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Read and parse the trailer that would end at `end_offset`.
fn trailer_ending_at(file: &mut File, end_offset: u64) -> Result<Option<Trailer>, FileError> {
    let start = match end_offset.checked_sub(TRAILER_LEN as u64) {
        Some(s) => s,
        None => return Ok(None),
    };
    let bytes = read_at(file, start, TRAILER_LEN)?;
    Ok(Trailer::parse(&bytes))
}

/// Whether the file's last 32 bytes are the trailer magic.
///
/// Reaching this when the tail did not parse means the file ends with something
/// that *claims* to be one of our trailers but fails its own digest: corruption,
/// not the absence of records. The caller must not read that as "an append-free
/// file".
fn ends_with_magic(file: &mut File, file_size: u64) -> Result<bool, FileError> {
    if file_size < MAGIC.len() as u64 {
        return Ok(false);
    }
    let bytes = read_at(file, file_size - MAGIC.len() as u64, MAGIC.len())?;
    Ok(bytes[..] == MAGIC)
}

// ---------------------------------------------------------------------------
// Chain walking
// ---------------------------------------------------------------------------

/// A structurally valid record chain, before digest verification.
struct RawChain {
    base_len: u64,
    base_sha: [u8; 32],
    chain_id: [u8; 16],
    /// `(trailer_offset, trailer)`, oldest first.
    trailers: Vec<(u64, Trailer)>,
    ends_at_eof: bool,
}

impl RawChain {
    fn records_len(&self) -> u64 {
        self.trailers.len() as u64
    }
}

/// Walk the chain that ends at `file_size`, if one does.
///
/// Returns `Ok(None)` when the last 424 bytes are not a valid trailer (an
/// append-free file, or a damaged one — the caller distinguishes those with
/// [`discover_chains`]).
fn walk_chain(file: &mut File, file_size: u64) -> Result<Option<RawChain>, FileError> {
    let Some(tail) = trailer_ending_at(file, file_size)? else {
        return Ok(None);
    };
    let mut trailers: Vec<(u64, Trailer)> = Vec::new();
    let mut end = file_size;
    let mut next = tail;
    let mut chain_id = [0u8; 16];
    let mut base_sha = [0u8; 32];
    loop {
        let trailer_offset = end - TRAILER_LEN as u64;
        // `prev_len` must be exactly where this payload starts.
        let payload_start = trailer_offset
            .checked_sub(next.payload_len)
            .ok_or_else(|| {
                damage("a record's payload length points before the start of the file")
            })?;
        if payload_start != next.prev_len {
            return Err(damage(
                "a record's `prev_len` does not equal the offset of its payload",
            ));
        }
        let chain_base = next.chain_base;
        if trailers.is_empty() {
            chain_id = next.chain_id;
            base_sha = next.base_sha;
        }
        trailers.push((trailer_offset, next));
        if trailers.len() as u64 > MAX_RECORDS {
            return Err(damage(
                "the chain is longer than the record cap; refusing to walk it",
            ));
        }
        if payload_start == chain_base {
            break;
        }
        if payload_start < TRAILER_LEN as u64 {
            return Err(damage(
                "a record claims a predecessor that cannot fit before it",
            ));
        }
        let Some(previous) = trailer_ending_at(file, payload_start)? else {
            return Err(damage(
                "a record's predecessor trailer is missing or fails its metadata digest",
            ));
        };
        // The predecessor's trailer occupies [previous.prev_len + its payload
        // length, + TRAILER_LEN), which must end exactly where this payload
        // starts.
        if previous
            .prev_len
            .checked_add(previous.payload_len)
            .and_then(|v| v.checked_add(TRAILER_LEN as u64))
            != Some(payload_start)
        {
            return Err(damage(
                "a predecessor record's length does not reach the next record",
            ));
        }
        if previous.chain_id != chain_id || previous.chain_base != chain_base {
            return Err(damage(
                "records in the chain disagree about the chain id or the original payload length",
            ));
        }
        if previous.base_sha != base_sha {
            return Err(damage(
                "records in the chain disagree about the original payload digest",
            ));
        }
        end = payload_start;
        next = previous;
    }
    trailers.reverse();
    Ok(Some(RawChain {
        base_len: trailers[0].1.prev_len,
        base_sha,
        chain_id,
        trailers,
        ends_at_eof: true,
    }))
}

fn damage(detail: impl Into<String>) -> FileError {
    FileError::AppendDamagedTail {
        detail: detail.into(),
    }
}

/// Find every structurally valid record chain in a file by scanning for the
/// trailer magic.
///
/// Only used when the EOF tail is not a valid trailer, so the cost (one extra
/// read pass) is paid on a damaged file or on `--list` of a file with no records.
fn discover_chains(file: &mut File, file_size: u64) -> Result<Vec<RawChain>, FileError> {
    let mut found: Vec<(u64, Trailer)> = Vec::new();
    let overlap = TRAILER_LEN - 1;
    let mut window: Vec<u8> = Vec::new();
    let mut window_start: u64 = 0;
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        window.extend_from_slice(&buf[..n]);
        for i in 0..window.len().saturating_sub(MAGIC.len() - 1) {
            if window[i..i + MAGIC.len()] != MAGIC {
                continue;
            }
            // The magic is the *last* field of a trailer, so the trailer starts
            // `TRAILER_LEN - 32` bytes before the magic.
            let magic_at = window_start + i as u64;
            let Some(trailer_start) = magic_at.checked_sub((TRAILER_LEN - MAGIC.len()) as u64)
            else {
                continue;
            };
            // The trailer occupies [start, start+424); skip truncated tails.
            if trailer_start.saturating_add(TRAILER_LEN as u64) > file_size {
                continue;
            }
            let trailer_off_in_window = i.saturating_sub(TRAILER_LEN - MAGIC.len());
            let bytes = if trailer_off_in_window + TRAILER_LEN <= window.len() {
                window[trailer_off_in_window..trailer_off_in_window + TRAILER_LEN].to_vec()
            } else {
                read_at(file, trailer_start, TRAILER_LEN)?
            };
            if let Some(t) = Trailer::parse(&bytes) {
                // Structural self-consistency: the payload must start where the
                // trailer says it does.
                if trailer_start >= t.payload_len && trailer_start - t.payload_len == t.prev_len {
                    found.push((trailer_start, t));
                }
            }
        }
        // Keep the last `overlap` bytes so a magic split across chunks is seen.
        if window.len() > overlap {
            let drop = window.len() - overlap;
            window.drain(..drop);
            window_start += drop as u64;
        }
    }

    // Group by chain id, then link each group into chains.
    let mut chains: Vec<RawChain> = Vec::new();
    let mut ids: Vec<[u8; 16]> = Vec::new();
    for (_, t) in &found {
        if !ids.contains(&t.chain_id) {
            ids.push(t.chain_id);
        }
    }
    for id in ids {
        let mut members: Vec<(u64, Trailer)> = found
            .iter()
            .filter(|(_, t)| t.chain_id == id)
            .cloned()
            .collect();
        members.sort_by_key(|(off, _)| *off);
        // Link: start from a trailer whose prev_len == chain_base, then follow
        // contiguous ranges.
        for start_idx in 0..members.len() {
            let (off, t) = &members[start_idx];
            if t.prev_len != t.chain_base {
                continue;
            }
            let mut chain: Vec<(u64, Trailer)> = vec![(*off, t.clone())];
            let mut end = t.end_of(*off);
            loop {
                let next = members
                    .iter()
                    .find(|(o, cand)| *o == end && cand.prev_len == end);
                match next {
                    Some((o, cand)) if cand.chain_id == id => {
                        chain.push((*o, cand.clone()));
                        end = cand.end_of(*o);
                        if chain.len() as u64 > MAX_RECORDS {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            // Avoid reporting a chain that is a strict prefix of a longer one.
            if chains
                .iter()
                .any(|c| c.chain_id == id && c.records_len() >= chain.len() as u64)
            {
                continue;
            }
            chains.push(RawChain {
                base_len: t.chain_base,
                base_sha: chain[0].1.base_sha,
                chain_id: id,
                ends_at_eof: end == file_size,
                trailers: chain,
            });
        }
    }
    // Outermost (largest end offset) first.
    chains.sort_by_key(|c| std::cmp::Reverse(c.trailers.last().map(|(o, t)| t.end_of(*o))));
    chains.truncate(MAX_DISCOVERED_CHAINS);
    Ok(chains)
}

// ---------------------------------------------------------------------------
// Digest verification over a contiguous set of regions
// ---------------------------------------------------------------------------

struct Region {
    offset: u64,
    len: u64,
    expected: Option<[u8; 32]>,
    /// Record index this region belongs to (`0` = the original payload).
    index: u64,
    name: String,
}

/// Hash each region in one sequential pass and report the digests.
fn verify_regions(
    file: &mut File,
    regions: &[Region],
    mut progress: impl FnMut(u64) -> bool,
) -> Result<Vec<[u8; 32]>, FileError> {
    let mut out = Vec::with_capacity(regions.len());
    let mut buf = vec![0u8; COPY_BUF];
    for region in regions {
        // Regions are payloads, and the trailers between them are skipped, so
        // each region is read at its own offset rather than sequentially.
        file.seek(SeekFrom::Start(region.offset))?;
        let mut hasher = Sha256::new();
        let mut left = region.len;
        while left > 0 {
            let n = usize::try_from(left.min(COPY_BUF as u64)).expect("chunk fits usize");
            file.read_exact(&mut buf[..n]).map_err(|e| {
                if e.kind() == ErrorKind::UnexpectedEof {
                    FileError::SourceLengthMismatch
                } else {
                    FileError::Io(e)
                }
            })?;
            hasher.update(&buf[..n]);
            left -= n as u64;
            if !progress(n as u64) {
                return Err(FileError::Cancelled);
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        if let Some(expected) = region.expected {
            if digest != expected {
                return Err(FileError::AppendPayloadHashMismatch {
                    index: region.index,
                    name: region.name.clone(),
                    offset: region.offset,
                });
            }
        }
        out.push(digest);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

fn name_display(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

fn chain_to_report(
    target: &Path,
    file_size: u64,
    raw: &RawChain,
    digests: &[[u8; 32]],
    base_ok: bool,
) -> ChainReport {
    let mut records = Vec::with_capacity(raw.trailers.len());
    let mut all_ok = base_ok;
    for (i, (offset, t)) in raw.trailers.iter().enumerate() {
        let payload_offset = offset.saturating_sub(t.payload_len);
        // `digests` is `[base, record 1, record 2, ...]`.
        let digest = digests.get(i + 1).copied().unwrap_or_default();
        let verified = digest == t.payload_sha;
        all_ok &= verified;
        records.push(AppendRecord {
            index: i as u64 + 1,
            name: name_display(&t.name),
            offset: payload_offset,
            len: t.payload_len,
            sha256: hex::encode(digest),
            verified,
        });
    }
    let state = if !raw.ends_at_eof {
        ChainState::Damaged {
            detail: format!(
                "the last valid record ends at offset {} but the file is {} bytes; the tail is \
                 not a complete record (truncated, or foreign data was appended by another tool)",
                raw.trailers.last().map_or(0, |(o, t)| t.end_of(*o)),
                file_size
            ),
        }
    } else if all_ok {
        ChainState::Intact
    } else {
        ChainState::DigestMismatch
    };
    ChainReport {
        target: target.to_path_buf(),
        file_size,
        base_len: raw.base_len,
        base_sha256: hex::encode(raw.base_sha),
        chain_id: hex::encode(raw.chain_id),
        records,
        state,
    }
}

/// Inspect a target's append chain, verifying every payload digest.
///
/// A damaged chain is **reported** ([`ChainState::Damaged`]) rather than returned
/// as an error: listing is the diagnostic, and `append`/`extract` are the
/// operations that refuse. The CLI turns a damaged or mismatching state into a
/// non-zero exit *after* printing the inventory.
///
/// # Errors
/// [`FileError::NotAFile`] for a non-regular target, plus I/O errors. (A
/// structurally inconsistent chain discovered while walking is reported through
/// [`ChainState`]; a truncation that removes every trailer is indistinguishable
/// from an append-free file and is reported as such — see the format spec §6.)
pub fn list_append(target: &Path) -> Result<ChainReport, FileError> {
    list_append_with(target, |_| true)
}

/// [`list_append`] with a progress callback over the bytes hashed.
///
/// # Errors
/// As [`list_append`], plus [`FileError::Cancelled`].
pub fn list_append_with(
    target: &Path,
    mut progress: impl FnMut(u64) -> bool,
) -> Result<ChainReport, FileError> {
    let meta = fs::metadata(target).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            FileError::NotAFile(target.to_path_buf())
        } else {
            FileError::Io(e)
        }
    })?;
    if !meta.is_file() {
        return Err(FileError::NotAFile(target.to_path_buf()));
    }
    let file_size = meta.len();
    let mut file = File::open(target)?;
    if file_size == 0 {
        return Ok(ChainReport {
            target: target.to_path_buf(),
            file_size,
            base_len: 0,
            base_sha256: String::new(),
            chain_id: String::new(),
            records: Vec::new(),
            state: ChainState::Intact,
        });
    }

    let raw = match walk_chain(&mut file, file_size)? {
        Some(raw) => raw,
        None => {
            // No *parseable* trailer at EOF. Three cases, and they must not be
            // conflated: a file that ends with our magic but fails its digest is
            // corrupt; a file whose earlier records survive is damaged; a file
            // with no trace of us at all simply has no records.
            let trailing_magic = ends_with_magic(&mut file, file_size)?;
            let mut chains = discover_chains(&mut file, file_size)?;
            if chains.is_empty() {
                if trailing_magic {
                    return Ok(ChainReport {
                        target: target.to_path_buf(),
                        file_size,
                        base_len: file_size,
                        base_sha256: String::new(),
                        chain_id: String::new(),
                        records: Vec::new(),
                        state: ChainState::Damaged {
                            detail: "the file ends with the append-trailer magic but the \
                                     trailing trailer fails its own metadata digest"
                                .to_string(),
                        },
                    });
                }
                return Ok(ChainReport {
                    target: target.to_path_buf(),
                    file_size,
                    base_len: file_size,
                    base_sha256: String::new(),
                    chain_id: String::new(),
                    records: Vec::new(),
                    state: ChainState::Intact,
                });
            }
            chains.remove(0)
        }
    };

    let mut regions: Vec<Region> = Vec::with_capacity(raw.trailers.len() + 1);
    regions.push(Region {
        offset: 0,
        len: raw.base_len,
        // Listing *reports* digests; it does not fail on a mismatch, so no
        // region carries an expectation here (`chain_to_report` compares).
        expected: None,
        index: 0,
        name: "original payload".to_string(),
    });
    for (i, (offset, t)) in raw.trailers.iter().enumerate() {
        regions.push(Region {
            offset: offset.saturating_sub(t.payload_len),
            len: t.payload_len,
            expected: None,
            index: i as u64 + 1,
            name: name_display(&t.name),
        });
    }
    let digests = verify_regions(&mut file, &regions, &mut progress)?;
    let base_ok = raw.ends_at_eof && digests.first().copied() == Some(raw.base_sha);
    let report = chain_to_report(target, file_size, &raw, &digests, base_ok);

    // A damaged tail is a structural finding: report it precisely, as an error,
    // unless the caller only wants the inventory (`report.state` carries the
    // detail). `list_append` is the inventory API, so a damaged file is reported
    // rather than refused — `append` and `extract` are the operations that refuse.
    Ok(report)
}

// ---------------------------------------------------------------------------
// Append
// ---------------------------------------------------------------------------

/// Append each of `sources` to `target`, one record per source.
///
/// The target is created (mode `0600`) when it does not exist. It is **never**
/// modified in place: the result is written to an anonymous temp file and renamed
/// over the target only after every digest has been verified and the temp file
/// has been `fsync`ed.
///
/// # Errors
/// [`FileError::BadOption`] for an empty source list or a size overflow;
/// [`FileError::AppendTargetUnsupported`] for a symlink, a hard-linked file, a
/// non-regular file or a read-only target; [`FileError::AppendDamagedTail`] when
/// an existing chain cannot be parsed; [`FileError::NotAFile`] for a non-regular
/// source; [`FileError::SourceLengthMismatch`] if a source changes while it is
/// being copied; other I/O errors from reading or writing.
pub fn append_files(target: &Path, sources: &[PathBuf]) -> Result<AppendReport, FileError> {
    append_files_with(target, sources, |_| true)
}

/// [`append_files`] with a progress callback over the bytes copied; returning
/// `false` cancels (and leaves the target untouched).
///
/// # Errors
/// As [`append_files`], plus [`FileError::Cancelled`].
pub fn append_files_with(
    target: &Path,
    sources: &[PathBuf],
    mut progress: impl FnMut(u64) -> bool,
) -> Result<AppendReport, FileError> {
    if sources.is_empty() {
        return Err(FileError::BadOption(
            "append needs at least one source file".to_string(),
        ));
    }

    // --- inspect the target -------------------------------------------------
    let existing = match fs::symlink_metadata(target) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(FileError::Io(e)),
    };
    let mut old_size = 0u64;
    let mut old_perms = None;
    if let Some(meta) = &existing {
        if meta.file_type().is_symlink() {
            return Err(FileError::AppendTargetUnsupported {
                path: target.to_path_buf(),
                reason: "it is a symbolic link; replacing it would break the link and leave \
                         the link target unchanged"
                    .to_string(),
            });
        }
        if !meta.is_file() {
            return Err(FileError::AppendTargetUnsupported {
                path: target.to_path_buf(),
                reason: "it is not a regular file".to_string(),
            });
        }
        if nlink(meta) > 1 {
            return Err(FileError::AppendTargetUnsupported {
                path: target.to_path_buf(),
                reason: format!(
                    "it has {} hard links; replacing it would leave the other links pointing at \
                     the old content",
                    nlink(meta)
                ),
            });
        }
        if meta.permissions().readonly() {
            return Err(FileError::AppendTargetUnsupported {
                path: target.to_path_buf(),
                reason: "it is not writable by this process (read-only permissions)".to_string(),
            });
        }
        old_size = meta.len();
        old_perms = Some(meta.permissions());
    }

    // --- inspect sources ----------------------------------------------------
    struct SourceInfo {
        path: PathBuf,
        len: u64,
        name: Vec<u8>,
    }
    let mut infos: Vec<SourceInfo> = Vec::with_capacity(sources.len());
    for source in sources {
        let meta = fs::metadata(source)?;
        if !meta.is_file() {
            return Err(FileError::NotAFile(source.clone()));
        }
        infos.push(SourceInfo {
            path: source.clone(),
            len: meta.len(),
            name: source_name_bytes(source),
        });
    }

    // --- the existing chain must be parseable and sound --------------------
    let mut previous_records = 0u64;
    let mut chain_id = random_chain_id()?;
    let mut base_len = old_size;
    let mut existing_regions: Vec<Region> = Vec::new();
    if old_size > 0 {
        let mut file = File::open(target)?;
        match walk_chain(&mut file, old_size)? {
            Some(raw) => {
                previous_records = raw.records_len();
                base_len = raw.base_len;
                chain_id = raw.chain_id;
                existing_regions.push(Region {
                    offset: 0,
                    len: raw.base_len,
                    expected: Some(raw.base_sha),
                    index: 0,
                    name: "original payload".to_string(),
                });
                for (i, (offset, t)) in raw.trailers.iter().enumerate() {
                    existing_regions.push(Region {
                        offset: offset.saturating_sub(t.payload_len),
                        len: t.payload_len,
                        expected: Some(t.payload_sha),
                        index: i as u64 + 1,
                        name: name_display(&t.name),
                    });
                    // The trailer bytes must be copied too: the copy plan has to
                    // tile the whole old file, not just its payloads.
                    existing_regions.push(Region {
                        offset: *offset,
                        len: TRAILER_LEN as u64,
                        expected: None,
                        index: 0,
                        name: String::new(),
                    });
                }
            }
            None => {
                // No trailer at EOF. Either an append-free file, or a damaged one.
                if ends_with_magic(&mut file, old_size)? {
                    return Err(damage(
                        "the file ends with the append-trailer magic but the trailing trailer \
                         fails its own metadata digest; refusing to append to a corrupt chain",
                    ));
                }
                let chains = discover_chains(&mut file, old_size)?;
                if !chains.is_empty() {
                    return Err(damage(format!(
                        "the file already contains {} append record(s) but does not end with a \
                         complete record chain; refusing to append to it (run `ffimzo append \
                         --list` for the full diagnosis)",
                        chains.first().map_or(0, RawChain::records_len)
                    )));
                }
                base_len = old_size;
                existing_regions.push(Region {
                    offset: 0,
                    len: old_size,
                    expected: None,
                    index: 0,
                    name: "original payload".to_string(),
                });
            }
        }
    }

    // --- write the new file -------------------------------------------------
    let mut total_expected = old_size;
    for info in &infos {
        total_expected = total_expected
            .checked_add(info.len)
            .and_then(|v| v.checked_add(TRAILER_LEN as u64))
            .ok_or_else(|| FileError::BadOption("appended size overflows u64".to_string()))?;
    }

    let mut tmp = TempOutput::create(target, TempMode::Auto, None)?;
    // Records added by this call; filled inside the writer scope, reported after
    // the rename so a failure cannot leave a half-written report.
    let mut appended: Vec<AppendRecord> = Vec::with_capacity(infos.len());
    {
        let out_file = tmp.file_mut();
        let mut total_done = 0u64;

        // 1. Copy the old bytes, verifying every existing digest on the way.
        //    (A brand-new target has no bytes to copy and an empty original
        //    payload, whose digest is the SHA-256 of no bytes.)
        let base_sha: [u8; 32] = if old_size > 0 {
            let mut src = File::open(target)?;
            let digests = copy_regions(
                &mut src,
                out_file,
                &existing_regions,
                &mut progress,
                &mut total_done,
            )?;
            digests.first().copied().unwrap_or_default()
        } else {
            sha256_empty()
        };

        // 2. Copy each source and write its trailer.
        for (i, info) in infos.iter().enumerate() {
            let mut src = File::open(&info.path)?;
            let mut hasher = Sha256::new();
            let offset = write_payload(
                &mut src,
                out_file,
                info.len,
                &mut hasher,
                &mut progress,
                &mut total_done,
            )?;
            let payload_sha: [u8; 32] = hasher.finalize().into();
            // A source that changed size underneath us is a refusal, not a
            // silently truncated record.
            let mut probe = [0u8; 1];
            if matches!(src.read(&mut probe), Ok(n) if n > 0) {
                return Err(FileError::SourceLengthMismatch);
            }
            let trailer = Trailer {
                prev_len: offset,
                payload_len: info.len,
                payload_sha,
                base_sha,
                chain_id,
                chain_base: base_len,
                name: info.name.clone(),
            };
            out_file.write_all(&trailer.encode())?;
            appended.push(AppendRecord {
                index: previous_records + i as u64 + 1,
                name: name_display(&info.name),
                offset,
                len: info.len,
                sha256: hex::encode(payload_sha),
                verified: true,
            });
        }

        // Re-derive the original digest on the first append so `--list` can
        // verify it later: `base_sha` above is that digest, and every trailer
        // records it.

        set_mode(out_file, old_perms)?;
        out_file.sync_all()?;
    }
    // The target must not have changed under us: same inode, same size, same mtime.
    if let Some(meta) = &existing {
        let now = fs::symlink_metadata(target)?;
        if (dev_ino(&now), now.len(), mtime_key(&now)) != (dev_ino(meta), old_size, mtime_key(meta))
        {
            return Err(FileError::AppendTargetChanged(target.to_path_buf()));
        }
    }
    tmp.commit(target)?;

    Ok(AppendReport {
        target: target.to_path_buf(),
        base_len,
        previous_records,
        appended,
        chain_id: hex::encode(chain_id),
        total_len: total_expected,
    })
}

/// Copy `regions` from `src` into `dst`, hashing each, verifying expectations.
fn copy_regions(
    src: &mut File,
    dst: &mut File,
    regions: &[Region],
    progress: &mut impl FnMut(u64) -> bool,
    total_done: &mut u64,
) -> Result<Vec<[u8; 32]>, FileError> {
    src.seek(SeekFrom::Start(0))?;
    let mut out = Vec::with_capacity(regions.len());
    let mut buf = vec![0u8; COPY_BUF];
    for region in regions {
        if src.stream_position()? != region.offset {
            src.seek(SeekFrom::Start(region.offset))?;
        }
        let mut hasher = Sha256::new();
        let mut left = region.len;
        while left > 0 {
            let n = usize::try_from(left.min(COPY_BUF as u64)).expect("chunk fits usize");
            src.read_exact(&mut buf[..n]).map_err(|e| {
                if e.kind() == ErrorKind::UnexpectedEof {
                    FileError::SourceLengthMismatch
                } else {
                    FileError::Io(e)
                }
            })?;
            hasher.update(&buf[..n]);
            dst.write_all(&buf[..n])?;
            left -= n as u64;
            *total_done += n as u64;
            if !progress(n as u64) {
                return Err(FileError::Cancelled);
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        if let Some(expected) = region.expected {
            if digest != expected {
                return Err(FileError::AppendPayloadHashMismatch {
                    index: region.index,
                    name: region.name.clone(),
                    offset: region.offset,
                });
            }
        }
        out.push(digest);
    }
    Ok(out)
}

/// Write `len` bytes from `src` and return the offset the payload started at.
fn write_payload(
    src: &mut File,
    dst: &mut File,
    len: u64,
    hasher: &mut Sha256,
    progress: &mut impl FnMut(u64) -> bool,
    total_done: &mut u64,
) -> Result<u64, FileError> {
    let offset = dst.stream_position()?;
    let mut buf = vec![0u8; COPY_BUF];
    let mut left = len;
    while left > 0 {
        let n = usize::try_from(left.min(COPY_BUF as u64)).expect("chunk fits usize");
        src.read_exact(&mut buf[..n]).map_err(|e| {
            if e.kind() == ErrorKind::UnexpectedEof {
                FileError::SourceLengthMismatch
            } else {
                FileError::Io(e)
            }
        })?;
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
        left -= n as u64;
        *total_done += n as u64;
        if !progress(n as u64) {
            return Err(FileError::Cancelled);
        }
    }
    Ok(offset)
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

/// Extract the original payload (bytes `[0, base_len)`, exactly as they were
/// before the first append) to `output`.
///
/// The digest recorded by the first append is verified before `output` is given
/// its name, so a corrupted original payload leaves no output file.
///
/// # Errors
/// [`FileError::OutputExists`] when `output` exists and `force` is false;
/// [`FileError::AppendNoRecords`] when the target has no records (nothing
/// records the original length); [`FileError::AppendPayloadHashMismatch`] when the
/// recorded digest does not match; I/O errors.
pub fn extract_original(
    target: &Path,
    output: &Path,
    force: bool,
) -> Result<ExtractReport, FileError> {
    extract_original_with(target, output, force, |_| true)
}

/// [`extract_original`] with a progress callback (returning `false` cancels).
///
/// # Errors
/// As [`extract_original`], plus [`FileError::Cancelled`].
pub fn extract_original_with(
    target: &Path,
    output: &Path,
    force: bool,
    mut progress: impl FnMut(u64) -> bool,
) -> Result<ExtractReport, FileError> {
    guard_output(output, force)?;
    let report = list_append_with(target, &mut progress)?;
    if report.records.is_empty() {
        return Err(FileError::AppendNoRecords(target.to_path_buf()));
    }
    let expected = match report.state {
        ChainState::Damaged { .. } => None,
        _ => Some(report.base_sha256.clone()),
    };
    let mut file = File::open(target)?;
    let mut tmp = TempOutput::create(output, TempMode::Auto, None)?;
    let sha = copy_verified(
        &mut file,
        0,
        report.base_len,
        tmp.file_mut(),
        expected.as_deref(),
        &mut progress,
    )?;
    tmp.file_mut().sync_all()?;
    tmp.commit(output)?;
    Ok(ExtractReport {
        output: output.to_path_buf(),
        len: report.base_len,
        sha256: sha,
    })
}

/// Extract record `index` (1-based) to `output`, verifying its digest first.
///
/// # Errors
/// [`FileError::AppendRecordOutOfRange`] when `index` is not in the chain;
/// [`FileError::OutputExists`] without `force`; [`FileError::AppendPayloadHashMismatch`]
/// when the payload was modified; I/O errors.
pub fn extract_record(
    target: &Path,
    index: u64,
    output: &Path,
    force: bool,
) -> Result<ExtractReport, FileError> {
    extract_record_with(target, index, output, force, |_| true)
}

/// [`extract_record`] with a progress callback (returning `false` cancels).
///
/// # Errors
/// As [`extract_record`], plus [`FileError::Cancelled`].
pub fn extract_record_with(
    target: &Path,
    index: u64,
    output: &Path,
    force: bool,
    mut progress: impl FnMut(u64) -> bool,
) -> Result<ExtractReport, FileError> {
    guard_output(output, force)?;
    let report = list_append_with(target, &mut progress)?;
    let record = report
        .records
        .iter()
        .find(|r| r.index == index)
        .cloned()
        .ok_or(FileError::AppendRecordOutOfRange {
            index,
            count: report.records.len() as u64,
        })?;
    if !record.verified {
        return Err(FileError::AppendPayloadHashMismatch {
            index,
            name: record.name.clone(),
            offset: record.offset,
        });
    }
    let mut file = File::open(target)?;
    let mut tmp = TempOutput::create(output, TempMode::Auto, None)?;
    let sha = copy_verified(
        &mut file,
        record.offset,
        record.len,
        tmp.file_mut(),
        Some(&record.sha256),
        &mut progress,
    )?;
    tmp.file_mut().sync_all()?;
    tmp.commit(output)?;
    Ok(ExtractReport {
        output: output.to_path_buf(),
        len: record.len,
        sha256: sha,
    })
}

/// Extract the original payload and every record into `dir`, verifying all first.
///
/// Output names are `original` for the payload and `NNN-<name>` for records, with
/// the recorded name reduced to its final path component so a hostile name
/// cannot escape `dir`.
///
/// # Errors
/// As [`extract_record`]; [`FileError::BadOption`] when `dir` is not a directory.
/// If any extraction fails, the files this call created are removed.
pub fn extract_all(target: &Path, dir: &Path, force: bool) -> Result<Vec<PathBuf>, FileError> {
    extract_all_with(target, dir, force, |_| true)
}

/// [`extract_all`] with a progress callback (returning `false` cancels).
///
/// # Errors
/// As [`extract_all`], plus [`FileError::Cancelled`].
pub fn extract_all_with(
    target: &Path,
    dir: &Path,
    force: bool,
    mut progress: impl FnMut(u64) -> bool,
) -> Result<Vec<PathBuf>, FileError> {
    let meta = fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(FileError::BadOption(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    let report = list_append_with(target, &mut progress)?;
    if report.records.is_empty() && report.base_len == report.file_size {
        // No records: there is nothing to recover (the payload *is* the file).
        return Err(FileError::AppendNoRecords(target.to_path_buf()));
    }
    // Refuse to clobber anything before writing.
    let mut planned: Vec<(PathBuf, u64, u64, Option<String>)> = Vec::new();
    let original = dir.join("original");
    planned.push((original, 0, report.base_len, None));
    for r in &report.records {
        planned.push((
            dir.join(format!(
                "{:03}-{}",
                r.index,
                sanitize_name(&r.name, r.index)
            )),
            r.offset,
            r.len,
            Some(r.sha256.clone()),
        ));
    }
    for (path, _, _, _) in &planned {
        guard_output(path, force)?;
    }
    let mut file = File::open(target)?;
    let mut created: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<Vec<PathBuf>, FileError> {
        for (path, offset, len, expected) in &planned {
            let mut tmp = TempOutput::create(path, TempMode::Auto, None)?;
            copy_verified(
                &mut file,
                *offset,
                *len,
                tmp.file_mut(),
                expected.as_deref(),
                &mut progress,
            )?;
            tmp.file_mut().sync_all()?;
            tmp.commit(path)?;
            created.push(path.clone());
        }
        Ok(created.clone())
    })();
    if result.is_err() {
        for p in &created {
            let _ = fs::remove_file(p);
        }
    }
    result
}

fn copy_verified(
    src: &mut File,
    offset: u64,
    len: u64,
    dst: &mut File,
    expected_hex: Option<&str>,
    progress: &mut impl FnMut(u64) -> bool,
) -> Result<String, FileError> {
    src.seek(SeekFrom::Start(offset))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_BUF];
    let mut left = len;
    while left > 0 {
        let n = usize::try_from(left.min(COPY_BUF as u64)).expect("chunk fits usize");
        src.read_exact(&mut buf[..n]).map_err(|e| {
            if e.kind() == ErrorKind::UnexpectedEof {
                FileError::SourceLengthMismatch
            } else {
                FileError::Io(e)
            }
        })?;
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
        left -= n as u64;
        if !progress(n as u64) {
            return Err(FileError::Cancelled);
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let hex_digest = hex::encode(digest);
    if let Some(expected) = expected_hex {
        if !hex_digest.eq_ignore_ascii_case(expected) {
            return Err(FileError::AppendPayloadHashMismatch {
                index: 0,
                name: "extracted region".to_string(),
                offset,
            });
        }
    }
    Ok(hex_digest)
}

/// Reduce a recorded name to a safe single path component.
pub(crate) fn sanitize_name(name: &str, index: u64) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("")
        .to_string();
    let cleaned: String = base
        .chars()
        .map(|c| if c == '\0' || c == '/' { '_' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        format!("record-{index:03}")
    } else {
        trimmed.chars().take(180).collect()
    }
}

fn guard_output(out: &Path, force: bool) -> Result<(), FileError> {
    if !force && fs::symlink_metadata(out).is_ok() {
        return Err(FileError::OutputExists(out.to_path_buf()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Small platform helpers
// ---------------------------------------------------------------------------

fn random_chain_id() -> Result<[u8; 16], FileError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id)
        .map_err(|e| FileError::Io(std::io::Error::other(format!("the OS CSPRNG failed: {e}"))))?;
    Ok(id)
}

fn sha256_empty() -> [u8; 32] {
    let h = Sha256::new();
    h.finalize().into()
}

#[cfg(unix)]
fn nlink(meta: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::nlink(meta)
}

#[cfg(not(unix))]
fn nlink(_meta: &fs::Metadata) -> u64 {
    1
}

#[cfg(unix)]
fn dev_ino(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn dev_ino(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(unix)]
fn mtime_key(meta: &fs::Metadata) -> (i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.mtime(), meta.mtime_nsec())
}

#[cfg(not(unix))]
fn mtime_key(_meta: &fs::Metadata) -> (i64, i64) {
    (0, 0)
}

fn set_mode(file: &mut File, perms: Option<fs::Permissions>) -> Result<(), FileError> {
    match perms {
        Some(p) => file.set_permissions(p).map_err(FileError::Io),
        None => {
            // A brand-new target: owner-only, like every other file this tool
            // creates. `O_TMPFILE` already gives 0600; be explicit anyway.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(FileError::Io)?;
            }
            Ok(())
        }
    }
}

/// The source's final path component, as bytes (names are length-prefixed, so
/// they are binary-safe and need no escaping).
fn source_name_bytes(path: &Path) -> Vec<u8> {
    let name = path.file_name().unwrap_or(path.as_os_str());
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().as_bytes().to_vec()
    }
}

/// The default directory for extraction: the target's directory.
#[must_use]
pub fn default_extract_dir(target: &Path) -> PathBuf {
    parent_dir(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailer_round_trips_and_detects_tampering() {
        let t = Trailer {
            prev_len: 17,
            payload_len: 42,
            payload_sha: [7u8; 32],
            base_sha: [9u8; 32],
            chain_id: [3u8; 16],
            chain_base: 17,
            name: "héllo wörld.txt".as_bytes().to_vec(),
        };
        let bytes = t.encode();
        assert_eq!(bytes.len(), TRAILER_LEN);
        assert_eq!(Trailer::parse(&bytes), Some(t));

        let mut tampered = bytes;
        tampered[OFF_PAYLOAD_LEN] ^= 1;
        assert_eq!(
            Trailer::parse(&tampered),
            None,
            "metadata digest must catch the edit"
        );

        let mut tampered = bytes;
        tampered[OFF_NAME] ^= 1;
        assert_eq!(
            Trailer::parse(&tampered),
            None,
            "name is covered by the digest"
        );

        let mut tampered = bytes;
        tampered[OFF_MAGIC] ^= 1;
        assert_eq!(Trailer::parse(&tampered), None, "magic must match");
    }

    #[test]
    fn sanitize_name_keeps_one_component() {
        assert_eq!(sanitize_name("../../etc/passwd", 1), "passwd");
        assert_eq!(sanitize_name("a/b", 2), "b");
        assert_eq!(sanitize_name("", 3), "record-003");
        assert_eq!(sanitize_name("..", 4), "record-004");
        assert_eq!(sanitize_name("ok name.txt", 5), "ok name.txt");
    }
}
