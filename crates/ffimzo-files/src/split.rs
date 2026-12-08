//! Split / merge: divide a file into a manifest plus numbered part files, and
//! reassemble it with full integrity verification.
//!
//! # This is **our own** format — not Omziff's `.oss`/`.omf`
//!
//! The extension (`.omsf`), the marker string, the field layout and — most
//! importantly — the **integrity layer** are all new. This module makes **no
//! compatibility claim** with the recovered legacy `.oss`/`.omf` split format;
//! the legacy formats remain only partially recovered and Phase 4 (legacy
//! decryption) is still blocked. See [`docs/security/10_split_merge_format.md`]
//! for the full statement and the clean-room note.
//!
//! # Layout (format `omsf` v1)
//!
//! Given an input `photo.raw`, `split_file` writes:
//!
//! * `photo.raw.omsf` — a **plain-text manifest**;
//! * `photo.raw.omsf.part001`, `.part002`, … — the parts, one per `part-size`
//!   slice of the input (1-based, zero-padded to at least three digits).
//!
//! The manifest is:
//!
//! ```text
//! omziff-modern split manifest v1
//! name photo.raw
//! size 104857600
//! part-size 1048576
//! part-count 100
//! whole-sha256 <64 hex>
//! part 1 1048576 <64 hex>
//! part 2 1048576 <64 hex>
//! ...
//! ```
//!
//! * `name` is the original file name, with `%`, CR and LF percent-escaped so a
//!   name containing a newline cannot break the line-oriented format.
//! * `whole-sha256` is SHA-256 over the **entire original file**.
//! * each `part` line carries the 1-based index, its exact byte length and the
//!   SHA-256 of that part's bytes.
//!
//! # Integrity before publishing
//!
//! `merge_file` verifies **every** part hash and the whole-file hash *before* the
//! output is given a name, and it never publishes a partial or a corrupt result:
//! the output goes to the same anonymous temp file the container layer uses
//! ([`crate::tempout`]) and is renamed into place only after the whole-file hash
//! matches. A missing, extra, duplicate or reordered part, a tampered part, or a
//! tampered manifest all fail with a message that names the part, and leave **no
//! output file**.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::FileError;
use crate::tempout::{parent_dir, TempMode, TempOutput};

/// The marker line that begins a manifest. This is *our* marker, deliberately
/// different from the legacy `Omziff Main File` text.
pub const MANIFEST_MAGIC: &str = "omziff-modern split manifest v1";
/// Default manifest extension, appended to the input name.
pub const MANIFEST_EXT: &str = "omsf";
/// Infix between the manifest name and the part index.
pub const PART_INFIX: &str = ".part";
/// Smallest allowed part size, in bytes.
///
/// A part smaller than this makes the manifest's per-part overhead (one line
/// with a 64-hex-digit digest) exceed the payload, so it is refused rather than
/// written.
pub const MIN_PART_SIZE: u64 = 64;
/// Default part size, in bytes (1 MiB).
pub const DEFAULT_PART_SIZE: u64 = 1 << 20;
/// Read buffer for the copy loops.
const COPY_BUF: usize = 64 * 1024;

/// Options controlling a split.
#[derive(Debug, Clone, Copy)]
pub struct SplitOptions {
    /// Bytes per part (must be `>=` [`MIN_PART_SIZE`]).
    pub part_size: u64,
    /// Overwrite an existing manifest / part files.
    pub force: bool,
}

impl Default for SplitOptions {
    fn default() -> Self {
        Self {
            part_size: DEFAULT_PART_SIZE,
            force: false,
        }
    }
}

/// Non-secret facts about a completed split.
#[derive(Debug, Clone)]
pub struct SplitReport {
    /// Path of the manifest that was written.
    pub manifest_path: PathBuf,
    /// Number of part files written.
    pub part_count: u64,
    /// Part size that was used.
    pub part_size: u64,
    /// Size of the original file.
    pub original_size: u64,
    /// SHA-256 of the whole original file.
    pub whole_sha256: String,
}

/// Non-secret facts about a completed merge.
#[derive(Debug, Clone)]
pub struct MergeReport {
    /// The original file name recorded in the manifest.
    pub original_name: String,
    /// Number of parts that were read and verified.
    pub part_count: u64,
    /// Number of bytes written to the output.
    pub bytes: u64,
    /// SHA-256 of the reassembled file.
    pub whole_sha256: String,
}

/// One part's recorded metadata.
#[derive(Debug, Clone)]
struct PartInfo {
    index: u64,
    len: u64,
    sha256: String,
}

/// A parsed manifest.
#[derive(Debug, Clone)]
struct Manifest {
    name: String,
    size: u64,
    part_count: u64,
    whole_sha256: String,
    parts: Vec<PartInfo>,
}

impl Manifest {
    fn part_width(&self) -> usize {
        part_index_width(self.part_count)
    }
}

// ---------------------------------------------------------------------------
// Name escaping (so a name with a newline cannot break the line format)
// ---------------------------------------------------------------------------

/// Percent-escape the three bytes that would be ambiguous in a line-oriented
/// manifest: `%`, CR and LF. Everything else (including spaces and non-ASCII) is
/// kept verbatim so the manifest stays readable.
fn escape_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            other => out.push(other),
        }
    }
    out
}

/// Inverse of [`escape_name`].
///
/// # Errors
/// [`FileError::SplitManifest`] on a stray `%` that is not a valid escape.
fn unescape_name(s: &str) -> Result<String, FileError> {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .ok_or_else(|| FileError::SplitManifest("truncated %-escape in name".into()))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| FileError::SplitManifest("invalid %-escape in name".into()))?;
            out.push(byte as char);
            i += 3;
        } else {
            // Non-ASCII bytes are consumed a whole UTF-8 char at a time.
            let ch = s[i..].chars().next().expect("index is on a char boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Part naming
// ---------------------------------------------------------------------------

/// Zero-padded width for part indices (`>= 3`).
fn part_index_width(part_count: u64) -> usize {
    part_count.max(1).to_string().len().max(3)
}

/// The path of part `index` for a manifest at `manifest_path`.
///
/// # Errors
/// [`FileError::BadOption`] if `manifest_path` has no file name.
fn part_path(manifest_path: &Path, index: u64, width: usize) -> Result<PathBuf, FileError> {
    let name = manifest_path.file_name().ok_or_else(|| {
        FileError::BadOption(format!(
            "manifest path {} has no file name",
            manifest_path.display()
        ))
    })?;
    let mut s = name.to_os_string();
    s.push(format!("{PART_INFIX}{index:0width$}"));
    Ok(parent_dir(manifest_path).join(s))
}

/// The manifest's own file name as a string, required for scanning parts.
fn manifest_file_name(manifest_path: &Path) -> Result<String, FileError> {
    let name = manifest_path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| {
            FileError::BadOption(format!(
                "manifest path {} has no usable file name",
                manifest_path.display()
            ))
        })?;
    Ok(name.to_string())
}

// ---------------------------------------------------------------------------
// Split
// ---------------------------------------------------------------------------

/// Split `input` at `manifest_path`, writing one part file per `part-size`
/// slice.
///
/// # Errors
/// [`FileError::PartSizeTooSmall`] if `opts.part_size < MIN_PART_SIZE`;
/// [`FileError::NotAFile`] for a non-regular input; [`FileError::OutputExists`]
/// if an output exists and `opts.force` is false; other I/O errors from reading
/// or writing.
pub fn split_file(
    input: &Path,
    manifest_path: &Path,
    opts: &SplitOptions,
) -> Result<SplitReport, FileError> {
    let meta = fs::metadata(input)?;
    if !meta.is_file() {
        return Err(FileError::NotAFile(input.to_path_buf()));
    }
    let mut reader = BufReader::new(File::open(input)?);
    split_reader_to_path(&mut reader, meta.len(), manifest_path, opts)
}

/// [`split_file`] from an arbitrary reader of known length.
///
/// This is the entry point the desktop GUI uses, wrapping the reader so the
/// operation can be cancelled and its byte progress tracked (the same mechanism
/// `encrypt_reader_to_path` uses).
///
/// # Errors
/// As [`split_file`], plus [`FileError::SourceLengthMismatch`] if the reader
/// yields more bytes than `total_len`.
pub fn split_reader_to_path<R: Read>(
    reader: &mut R,
    total_len: u64,
    manifest_path: &Path,
    opts: &SplitOptions,
) -> Result<SplitReport, FileError> {
    if opts.part_size < MIN_PART_SIZE {
        return Err(FileError::PartSizeTooSmall {
            requested: opts.part_size,
            minimum: MIN_PART_SIZE,
        });
    }
    let name = manifest_file_name(manifest_path)?;
    let original_name = input_name_of(manifest_path)?;
    let part_count = if total_len == 0 {
        0
    } else {
        total_len.div_ceil(opts.part_size)
    };
    let width = part_index_width(part_count);

    // Refuse to clobber anything unless forced, before writing a byte.
    if !opts.force {
        if manifest_path.exists() {
            return Err(FileError::OutputExists(manifest_path.to_path_buf()));
        }
        for i in 1..=part_count {
            let p = part_path(manifest_path, i, width)?;
            if p.exists() {
                return Err(FileError::OutputExists(p));
            }
        }
    }

    let mut created: Vec<PathBuf> = Vec::new();
    let result = split_inner(
        reader,
        total_len,
        manifest_path,
        opts,
        part_count,
        width,
        &name,
        &original_name,
        &mut created,
    );
    if result.is_err() {
        // A failed split must not leave an orphaned part or a half manifest.
        for p in &created {
            let _ = fs::remove_file(p);
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn split_inner<R: Read>(
    reader: &mut R,
    total_len: u64,
    manifest_path: &Path,
    opts: &SplitOptions,
    part_count: u64,
    width: usize,
    _manifest_name: &str,
    original_name: &str,
    created: &mut Vec<PathBuf>,
) -> Result<SplitReport, FileError> {
    let mut whole = Sha256::new();
    let mut parts: Vec<PartInfo> = Vec::with_capacity(usize::try_from(part_count).unwrap_or(0));
    let mut remaining = total_len;
    let mut buf = vec![0u8; COPY_BUF];

    for index in 1..=part_count {
        let len = remaining.min(opts.part_size);
        let path = part_path(manifest_path, index, width)?;
        let mut tmp = TempOutput::create(&path, TempMode::Auto, None)?;
        let mut part = Sha256::new();
        {
            let mut w = BufWriter::new(tmp.file_mut());
            let mut left = len;
            while left > 0 {
                let n = usize::try_from(left.min(COPY_BUF as u64)).expect("copy chunk fits usize");
                reader.read_exact(&mut buf[..n]).map_err(|e| {
                    if e.kind() == ErrorKind::UnexpectedEof {
                        FileError::SourceLengthMismatch
                    } else {
                        FileError::Io(e)
                    }
                })?;
                part.update(&buf[..n]);
                whole.update(&buf[..n]);
                w.write_all(&buf[..n])?;
                left -= n as u64;
            }
            w.flush()?;
        }
        tmp.file_mut().sync_all()?;
        tmp.commit(&path)?;
        created.push(path);
        parts.push(PartInfo {
            index,
            len,
            sha256: hex::encode(part.finalize()),
        });
        remaining -= len;
    }

    // The source must not have grown since its length was measured.
    let mut probe = [0u8; 1];
    match reader.read(&mut probe) {
        Ok(0) | Err(_) => {}
        Ok(_) => return Err(FileError::SourceLengthMismatch),
    }

    let whole_sha256 = hex::encode(whole.finalize());
    let manifest_text = render_manifest(
        original_name,
        total_len,
        opts.part_size,
        part_count,
        &whole_sha256,
        &parts,
    );

    // The manifest is written **last**: a crash before this leaves parts but no
    // manifest, and a merge needs the manifest. It is still an atomic rename.
    let mut tmp = TempOutput::create(manifest_path, TempMode::Auto, None)?;
    tmp.file_mut().write_all(manifest_text.as_bytes())?;
    tmp.file_mut().sync_all()?;
    tmp.commit(manifest_path)?;
    created.push(manifest_path.to_path_buf());

    Ok(SplitReport {
        manifest_path: manifest_path.to_path_buf(),
        part_count,
        part_size: opts.part_size,
        original_size: total_len,
        whole_sha256,
    })
}

/// Derive the original file name a split was made from: the manifest path minus
/// its `.omsf` extension. Falls back to the manifest name when it has no such
/// extension.
fn input_name_of(manifest_path: &Path) -> Result<String, FileError> {
    if let Some(stem) = manifest_path.file_stem().and_then(OsStr::to_str) {
        if manifest_path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case(MANIFEST_EXT))
        {
            return Ok(stem.to_string());
        }
    }
    manifest_file_name(manifest_path)
}

fn render_manifest(
    original_name: &str,
    size: u64,
    part_size: u64,
    part_count: u64,
    whole_sha256: &str,
    parts: &[PartInfo],
) -> String {
    let mut out = String::new();
    out.push_str(MANIFEST_MAGIC);
    out.push('\n');
    out.push_str(&format!("name {}\n", escape_name(original_name)));
    out.push_str(&format!("size {size}\n"));
    out.push_str(&format!("part-size {part_size}\n"));
    out.push_str(&format!("part-count {part_count}\n"));
    out.push_str(&format!("whole-sha256 {whole_sha256}\n"));
    for p in parts {
        out.push_str(&format!("part {} {} {}\n", p.index, p.len, p.sha256));
    }
    out
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

/// Reassemble the file described by `manifest_path`, writing to `output` only
/// after every part hash and the whole-file hash verify.
///
/// # Errors
/// [`FileError::SplitManifest`] for a malformed/tampered manifest;
/// [`FileError::SplitMissingPart`] / [`SplitExtraPart`](FileError::SplitExtraPart)
/// / [`SplitDuplicatePart`](FileError::SplitDuplicatePart) for a wrong part set;
/// [`FileError::SplitPartHashMismatch`] /
/// [`SplitPartLengthMismatch`](FileError::SplitPartLengthMismatch) /
/// [`SplitWholeHashMismatch`](FileError::SplitWholeHashMismatch) for a tampered
/// or reordered part; [`FileError::OutputExists`] if `output` exists and `force`
/// is false.
pub fn merge_file(
    manifest_path: &Path,
    output: &Path,
    force: bool,
) -> Result<MergeReport, FileError> {
    merge_file_with(manifest_path, output, force, |_| true)
}

/// [`merge_file`] with a progress/cancel callback.
///
/// `on_progress` is called with the number of bytes just copied; returning
/// `false` aborts the merge (the temp output is dropped, so **no partial file is
/// published**) and yields [`FileError::Cancelled`]. The desktop GUI uses this to
/// drive its progress bar and its Cancel button.
///
/// # Errors
/// As [`merge_file`], plus [`FileError::Cancelled`].
pub fn merge_file_with<C: FnMut(u64) -> bool>(
    manifest_path: &Path,
    output: &Path,
    force: bool,
    mut on_progress: C,
) -> Result<MergeReport, FileError> {
    let text = fs::read_to_string(manifest_path)?;
    let manifest = parse_manifest(&text)?;
    let ordered = plan_parts(manifest_path, &manifest)?;

    if !force && output.exists() {
        return Err(FileError::OutputExists(output.to_path_buf()));
    }

    let mut tmp = TempOutput::create(output, TempMode::Auto, None)?;
    let mut whole = Sha256::new();
    let mut buf = vec![0u8; COPY_BUF];
    {
        let mut w = BufWriter::new(tmp.file_mut());
        for (position, path) in ordered.iter().enumerate() {
            let index = position as u64 + 1;
            let expected = &manifest.parts[position];
            let mut f = BufReader::new(File::open(path)?);
            let mut part = Sha256::new();
            let mut got: u64 = 0;
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                part.update(&buf[..n]);
                whole.update(&buf[..n]);
                w.write_all(&buf[..n])?;
                got += n as u64;
                if !on_progress(n as u64) {
                    return Err(FileError::Cancelled);
                }
            }
            if got != expected.len {
                return Err(FileError::SplitPartLengthMismatch {
                    index,
                    expected: expected.len,
                    actual: got,
                    path: path.clone(),
                });
            }
            let digest = hex::encode(part.finalize());
            if digest != expected.sha256 {
                return Err(FileError::SplitPartHashMismatch {
                    index,
                    path: path.clone(),
                });
            }
        }
        w.flush()?;
    }

    let whole_sha256 = hex::encode(whole.finalize());
    if whole_sha256 != manifest.whole_sha256 {
        return Err(FileError::SplitWholeHashMismatch {
            expected: manifest.whole_sha256.clone(),
            actual: whole_sha256,
        });
    }

    tmp.file_mut().sync_all()?;
    tmp.commit(output)?;
    Ok(MergeReport {
        original_name: manifest.name,
        part_count: manifest.part_count,
        bytes: manifest.size,
        whole_sha256,
    })
}

/// Check the on-disk part set against the manifest and return the part paths in
/// index order.
///
/// # Errors
/// Missing, extra or duplicate parts each produce a distinct error naming the
/// part.
fn plan_parts(manifest_path: &Path, manifest: &Manifest) -> Result<Vec<PathBuf>, FileError> {
    let name = manifest_file_name(manifest_path)?;
    let prefix = format!("{name}{PART_INFIX}");
    let dir = parent_dir(manifest_path);

    let mut by_index: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(index_str) = file_name.strip_prefix(&prefix) else {
            continue;
        };
        if index_str.is_empty() || !index_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(index) = index_str.parse::<u64>() {
            by_index.entry(index).or_default().push(entry.path());
        }
    }

    // Duplicate: two distinct names (e.g. `.part1` and `.part001`) map to one
    // index. Refuse rather than guess which one is meant.
    for (index, paths) in &by_index {
        if paths.len() > 1 {
            return Err(FileError::SplitDuplicatePart {
                index: *index,
                paths: paths.clone(),
            });
        }
    }

    let mut ordered = Vec::with_capacity(usize::try_from(manifest.part_count).unwrap_or(0));
    for index in 1..=manifest.part_count {
        match by_index.get(&index) {
            Some(paths) => ordered.push(paths[0].clone()),
            None => {
                return Err(FileError::SplitMissingPart {
                    index,
                    path: part_path(manifest_path, index, manifest.part_width())?,
                })
            }
        }
    }

    // Extra: any index outside 1..=part_count (0 included).
    for (index, paths) in &by_index {
        if *index == 0 || *index > manifest.part_count {
            return Err(FileError::SplitExtraPart {
                index: *index,
                path: paths[0].clone(),
            });
        }
    }

    Ok(ordered)
}

// ---------------------------------------------------------------------------
// Manifest parsing
// ---------------------------------------------------------------------------

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_manifest(text: &str) -> Result<Manifest, FileError> {
    let mut lines = text.lines();
    let first = lines
        .next()
        .ok_or_else(|| FileError::SplitManifest("empty manifest".into()))?;
    if first != MANIFEST_MAGIC {
        return Err(FileError::SplitManifest(format!(
            "unexpected manifest marker: {first:?}"
        )));
    }

    let mut name: Option<String> = None;
    let mut size: Option<u64> = None;
    let mut part_size: Option<u64> = None;
    let mut part_count: Option<u64> = None;
    let mut whole_sha256: Option<String> = None;
    let mut parts: Vec<PartInfo> = Vec::new();

    for line in lines {
        if line.is_empty() {
            return Err(FileError::SplitManifest("blank line in manifest".into()));
        }
        let (key, rest) = line
            .split_once(' ')
            .ok_or_else(|| FileError::SplitManifest(format!("malformed line: {line:?}")))?;
        match key {
            "name" => name = Some(unescape_name(rest)?),
            "size" => size = Some(parse_u64(rest, "size")?),
            "part-size" => part_size = Some(parse_u64(rest, "part-size")?),
            "part-count" => part_count = Some(parse_u64(rest, "part-count")?),
            "whole-sha256" => {
                let v = rest.to_ascii_lowercase();
                if !is_hex64(&v) {
                    return Err(FileError::SplitManifest("bad whole-sha256".into()));
                }
                whole_sha256 = Some(v);
            }
            "part" => {
                let mut fields = rest.split(' ');
                let index = parse_u64(field(&mut fields, "part index")?, "part index")?;
                let len = parse_u64(field(&mut fields, "part length")?, "part length")?;
                let sha = field(&mut fields, "part sha256")?.to_ascii_lowercase();
                if fields.next().is_some() || !is_hex64(&sha) {
                    return Err(FileError::SplitManifest("bad part line".into()));
                }
                parts.push(PartInfo {
                    index,
                    len,
                    sha256: sha,
                });
            }
            other => {
                return Err(FileError::SplitManifest(format!(
                    "unknown manifest field {other:?}"
                )))
            }
        }
    }

    let name = name.ok_or_else(|| FileError::SplitManifest("missing name".into()))?;
    let size = size.ok_or_else(|| FileError::SplitManifest("missing size".into()))?;
    let part_size =
        part_size.ok_or_else(|| FileError::SplitManifest("missing part-size".into()))?;
    let part_count =
        part_count.ok_or_else(|| FileError::SplitManifest("missing part-count".into()))?;
    let whole_sha256 =
        whole_sha256.ok_or_else(|| FileError::SplitManifest("missing whole-sha256".into()))?;

    if part_size == 0 {
        return Err(FileError::SplitManifest("part-size is zero".into()));
    }
    // Structural consistency: the part set must be exactly what size + part-size
    // implies, and each part line must agree with that. This catches a manifest
    // whose size/part-size/part-count were tampered with.
    let expected_count = if size == 0 {
        0
    } else {
        size.div_ceil(part_size)
    };
    if part_count != expected_count {
        return Err(FileError::SplitManifest(format!(
            "part-count {part_count} disagrees with size {size} / part-size {part_size} ({expected_count})"
        )));
    }
    if parts.len() as u64 != part_count {
        return Err(FileError::SplitManifest(format!(
            "manifest lists {} part lines but declares {part_count}",
            parts.len()
        )));
    }
    let mut sum = 0u64;
    for (i, p) in parts.iter().enumerate() {
        let want_index = i as u64 + 1;
        if p.index != want_index {
            return Err(FileError::SplitManifest(format!(
                "part lines out of order: expected index {want_index}, found {}",
                p.index
            )));
        }
        let is_last = want_index == part_count;
        let expected_len = if is_last {
            size - (part_count - 1) * part_size
        } else {
            part_size
        };
        if p.len != expected_len {
            return Err(FileError::SplitManifest(format!(
                "part {} length {} disagrees with the manifest geometry ({expected_len})",
                p.index, p.len
            )));
        }
        sum += p.len;
    }
    if sum != size {
        return Err(FileError::SplitManifest(format!(
            "part lengths sum to {sum}, manifest size is {size}"
        )));
    }

    Ok(Manifest {
        name,
        size,
        part_count,
        whole_sha256,
        parts,
    })
}

fn field<'a>(fields: &mut std::str::Split<'a, char>, what: &str) -> Result<&'a str, FileError> {
    fields
        .next()
        .ok_or_else(|| FileError::SplitManifest(format!("missing {what}")))
}

fn parse_u64(s: &str, what: &str) -> Result<u64, FileError> {
    s.parse::<u64>()
        .map_err(|_| FileError::SplitManifest(format!("bad {what}: {s:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_round_trips_awkward_names() {
        for name in [
            "plain.bin",
            "with space.txt",
            "üñîçødé-🗿.dat",
            "a%b",
            "line\nfeed",
        ] {
            let escaped = escape_name(name);
            assert!(!escaped.contains('\n'), "escaped name must be one line");
            assert_eq!(unescape_name(&escaped).unwrap(), name);
        }
    }

    #[test]
    fn manifest_render_parse_round_trips() {
        let parts = vec![
            PartInfo {
                index: 1,
                len: 64,
                sha256: "a".repeat(64),
            },
            PartInfo {
                index: 2,
                len: 36,
                sha256: "b".repeat(64),
            },
        ];
        let text = render_manifest("orig.bin", 100, 64, 2, &"c".repeat(64), &parts);
        let m = parse_manifest(&text).unwrap();
        assert_eq!(m.name, "orig.bin");
        assert_eq!(m.size, 100);
        assert_eq!(m.part_count, 2);
        assert_eq!(m.parts.len(), 2);
        assert_eq!(m.parts[1].len, 36);
    }

    #[test]
    fn empty_manifest_geometry_is_valid() {
        let text = render_manifest("empty.bin", 0, 1024, 0, &"d".repeat(64), &[]);
        let m = parse_manifest(&text).unwrap();
        assert_eq!(m.part_count, 0);
        assert!(m.parts.is_empty());
    }

    #[test]
    fn tampered_geometry_is_rejected() {
        let parts = vec![PartInfo {
            index: 1,
            len: 100,
            sha256: "a".repeat(64),
        }];
        let text = render_manifest("x.bin", 100, 100, 1, &"c".repeat(64), &parts);
        // Change the declared size without touching the part line.
        let tampered = text.replace("size 100", "size 99");
        assert!(matches!(
            parse_manifest(&tampered),
            Err(FileError::SplitManifest(_))
        ));
    }
}
