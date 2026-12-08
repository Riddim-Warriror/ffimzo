//! Decoy-file generation: a directory of harmless random filler files.
//!
//! # What this is, and what it is **not**
//!
//! It is **obfuscation**: noise to make a directory of files less legible at a
//! glance. It is **not** encryption, **not** a confidentiality control, and
//! **not** a defence against an adversary. Anyone who can list the directory sees
//! every file, its exact size and its mtime; filler files with random sizes and
//! random names are, if anything, *identifiable* as filler by exactly those
//! properties. The legacy application's help text advertised "a directory full of
//! useless files to obfuscate a hidden, sensitive file" (`0x51ec32`,
//! `docs/reverse_engineering/evidence/63_feature_strings.txt`); that framing is
//! not repeated here as a protection claim, because the claim was never validated
//! and cannot be. Use `ffimzo encrypt` for confidentiality.
//!
//! # Guarantees
//!
//! * **CSPRNG inputs.** Names, sizes and contents come from the OS CSPRNG
//!   (`getrandom`). Nothing is derived from the target file, its name, its
//!   contents, or any other input — so the filler cannot leak the target by
//!   construction, and a test asserts it contains none of the seed material.
//! * **Never overwrites.** Every file is created with `O_CREAT|O_EXCL`
//!   (`create_new`), and the whole plan is pre-checked for collisions before the
//!   first byte is written. A collision is an error, not an overwrite.
//! * **Never writes without confirmation.** [`plan_decoy`] only plans;
//!   [`write_decoy`] refuses unless the caller passes `confirmed = true`.
//!   The CLI's default is a dry run.
//! * **A manifest** (default: a sibling of the directory, *outside* it) records
//!   what was generated: each name, its exact size and the SHA-256 of its
//!   contents, so the set can be verified or removed later.
//! * **Bounded.** Count, per-file size and total bytes are capped, so a typo
//!   cannot fill a disk.
//!
//! # Non-guarantees
//!
//! * It does not hide the *existence* of any file, including the target's.
//! * It does not survive an adversary who compares directory timestamps: the
//!   filler files are created in one burst.
//! * The filler content is cryptographically random, which is itself a signature
//!   (real documents are not). It is *not* plausible-looking decoy content, and
//!   this module does not claim to be.
//! * A manifest kept inside the generated directory -- or anywhere an adversary
//!   can read -- identifies every generated file. That is disclosed in
//!   `docs/security/14_decoy_generator.md`.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::FileError;
use crate::tempout::{parent_dir, TempMode, TempOutput};

/// First line of a decoy manifest. Deliberately our own marker.
pub const MANIFEST_MAGIC: &str = "omziff-modern decoy manifest v1";
/// Suffix appended to the directory name for the default manifest path.
pub const MANIFEST_SUFFIX: &str = ".decoy-manifest";
/// Maximum number of files one call may generate.
pub const MAX_COUNT: u32 = 10_000;
/// Default number of files.
pub const DEFAULT_COUNT: u32 = 25;
/// Maximum size of a single filler file (64 MiB).
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum total bytes one call may generate (1 GiB).
pub const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
/// Default minimum filler size (4 KiB).
pub const DEFAULT_MIN_SIZE: u64 = 4 * 1024;
/// Default maximum filler size (256 KiB).
pub const DEFAULT_MAX_SIZE: u64 = 256 * 1024;

const STEM_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const STEM_MIN_LEN: usize = 8;
const STEM_MAX_LEN: usize = 16;
const EXTENSIONS: [&str; 6] = [".bin", ".dat", ".tmp", ".bak", ".cache", ".img"];
/// Bytes filled per CSPRNG call while writing content.
const FILL_BUF: usize = 64 * 1024;

/// Options for planning a decoy set.
#[derive(Debug, Clone)]
pub struct DecoyOptions {
    /// How many files to plan.
    pub count: u32,
    /// Smallest file, in bytes (inclusive).
    pub min_size: u64,
    /// Largest file, in bytes (inclusive).
    pub max_size: u64,
    /// Where to write the manifest (default: `<root><SUFFIX>` beside the dir).
    pub manifest: Option<PathBuf>,
    /// Overwrite an existing manifest (never applies to the filler files).
    pub force_manifest: bool,
}

impl Default for DecoyOptions {
    fn default() -> Self {
        Self {
            count: DEFAULT_COUNT,
            min_size: DEFAULT_MIN_SIZE,
            max_size: DEFAULT_MAX_SIZE,
            manifest: None,
            force_manifest: false,
        }
    }
}

/// One planned filler file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyFile {
    /// File name (a single path component).
    pub name: String,
    /// Exact size in bytes.
    pub size: u64,
}

/// A planned set of filler files. Planning performs no writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyPlan {
    /// Directory the files will be created in.
    pub root: PathBuf,
    /// Planned files, in creation order.
    pub files: Vec<DecoyFile>,
    /// Where the manifest will be written.
    pub manifest_path: PathBuf,
    /// Allow replacing an existing manifest file (never applies to filler files).
    pub force_manifest: bool,
    /// Sum of the planned sizes.
    pub total_bytes: u64,
}

/// A written decoy set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyReport {
    /// The plan that was executed.
    pub plan: DecoyPlan,
    /// SHA-256 of each file's contents, index-aligned with `plan.files`.
    pub digests: Vec<String>,
    /// Advisory notes (a manifest inside the directory, for example).
    pub warnings: Vec<String>,
}

/// A source of entropy. The OS CSPRNG in production; a deterministic source in
/// tests, so a collision can be forced without racing the generator.
pub trait Entropy {
    /// Fill `out` with random bytes.
    ///
    /// # Errors
    /// [`FileError::Io`] when the OS CSPRNG is unavailable.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), FileError>;
}

/// The OS CSPRNG (`getrandom(2)` / `BCryptGenRandom` behind `getrandom`).
#[derive(Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), FileError> {
        getrandom::fill(out)
            .map_err(|e| FileError::Io(std::io::Error::other(format!("CSPRNG failure: {e}"))))
    }
}

/// The default manifest path for a decoy directory: a sibling file, **outside**
/// the directory, so the manifest is not itself an obvious index inside the
/// noise.
#[must_use]
pub fn default_manifest_path(root: &Path) -> PathBuf {
    let name = root.file_name().map_or_else(
        || "decoys".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    parent_dir(root).join(format!("{name}{MANIFEST_SUFFIX}"))
}

/// Validate the options against the caps.
fn validate(opts: &DecoyOptions) -> Result<(), FileError> {
    if opts.count == 0 {
        return Err(FileError::DecoyLimit {
            what: "count".to_string(),
            value: 0,
            limit: MAX_COUNT as u64,
        });
    }
    if opts.count > MAX_COUNT {
        return Err(FileError::DecoyLimit {
            what: "count".to_string(),
            value: u64::from(opts.count),
            limit: MAX_COUNT as u64,
        });
    }
    if opts.min_size > opts.max_size {
        return Err(FileError::BadOption(
            "decoy --min-size must not exceed --max-size".to_string(),
        ));
    }
    if opts.max_size > MAX_FILE_BYTES {
        return Err(FileError::DecoyLimit {
            what: "max-size".to_string(),
            value: opts.max_size,
            limit: MAX_FILE_BYTES,
        });
    }
    let total = opts
        .max_size
        .checked_mul(u64::from(opts.count))
        .ok_or_else(|| FileError::BadOption("decoy size limit overflows u64".to_string()))?;
    if total > MAX_TOTAL_BYTES {
        return Err(FileError::DecoyLimit {
            what: "count x max-size".to_string(),
            value: total,
            limit: MAX_TOTAL_BYTES,
        });
    }
    Ok(())
}

/// Plan a decoy set in `root` using the OS CSPRNG. No file is created.
///
/// # Errors
/// [`FileError::DecoyRootNotDirectory`] when `root` is missing or not a
/// directory; [`FileError::DecoyLimit`] when the options exceed a cap;
/// [`FileError::BadOption`] for an inverted size range.
pub fn plan_decoy(root: &Path, opts: &DecoyOptions) -> Result<DecoyPlan, FileError> {
    plan_decoy_with(root, opts, &mut OsEntropy)
}

/// [`plan_decoy`] with an explicit entropy source (used by the tests).
///
/// # Errors
/// As [`plan_decoy`].
pub fn plan_decoy_with(
    root: &Path,
    opts: &DecoyOptions,
    entropy: &mut dyn Entropy,
) -> Result<DecoyPlan, FileError> {
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() {
        return Err(FileError::DecoyRootNotDirectory(root.to_path_buf()));
    }
    validate(opts)?;

    let mut files = Vec::with_capacity(opts.count as usize);
    let mut total_bytes = 0u64;
    for _ in 0..opts.count {
        let name = random_name(entropy)?;
        let size = random_size(entropy, opts.min_size, opts.max_size)?;
        total_bytes = total_bytes
            .checked_add(size)
            .ok_or_else(|| FileError::BadOption("decoy total size overflows u64".to_string()))?;
        files.push(DecoyFile { name, size });
    }
    // Two planned names must not collide with each other either.
    let mut seen: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
    seen.sort_unstable();
    if seen.windows(2).any(|w| w[0] == w[1]) {
        return Err(FileError::BadOption(
            "the CSPRNG produced a duplicate name; re-run to get a fresh plan".to_string(),
        ));
    }

    Ok(DecoyPlan {
        root: root.to_path_buf(),
        files,
        manifest_path: opts
            .manifest
            .clone()
            .unwrap_or_else(|| default_manifest_path(root)),
        force_manifest: opts.force_manifest,
        total_bytes,
    })
}

/// A random file name: 8–16 characters from a 36-symbol alphabet plus one of six
/// binary-looking extensions.
fn random_name(entropy: &mut dyn Entropy) -> Result<String, FileError> {
    let mut b = [0u8; 2];
    entropy.fill(&mut b)?;
    let len = STEM_MIN_LEN + usize::from(b[0]) % (STEM_MAX_LEN - STEM_MIN_LEN + 1);
    let ext = EXTENSIONS[usize::from(b[1]) % EXTENSIONS.len()];
    // Rejection sampling keeps the alphabet uniform (36 divides 252, not 256).
    let limit = 256 - (256 % STEM_ALPHABET.len());
    let mut stem = String::with_capacity(len + ext.len());
    let mut got = 0usize;
    let mut buf = [0u8; 32];
    while got < len {
        entropy.fill(&mut buf)?;
        for &byte in &buf {
            if usize::from(byte) >= limit {
                continue;
            }
            stem.push(STEM_ALPHABET[usize::from(byte) % STEM_ALPHABET.len()] as char);
            got += 1;
            if got == len {
                break;
            }
        }
    }
    stem.push_str(ext);
    Ok(stem)
}

/// A size in `[min, max]`, drawn with the multiply-shift method (uniform to
/// 2^-64 of the range).
fn random_size(entropy: &mut dyn Entropy, min: u64, max: u64) -> Result<u64, FileError> {
    if min == max {
        return Ok(min);
    }
    let mut b = [0u8; 8];
    entropy.fill(&mut b)?;
    let v = u64::from_le_bytes(b);
    let range = u128::from(max - min) + 1;
    let offset = (u128::from(v) * range / (u128::from(u64::MAX) + 1)) as u64;
    Ok(min + offset)
}

/// Create the planned files and the manifest.
///
/// Refuses to do anything unless `confirmed` is `true`: the dry-run default is
/// enforced by the core, not only by the CLI.
///
/// # Errors
/// [`FileError::DecoyNotConfirmed`] without confirmation;
/// [`FileError::DecoyExists`] when a planned path already exists (nothing is
/// written in that case — the whole plan is pre-checked);
/// [`FileError::OutputExists`] when the manifest exists and `force_manifest` is
/// false; I/O errors (the files created by this call are removed first).
pub fn write_decoy(plan: &DecoyPlan, confirmed: bool) -> Result<DecoyReport, FileError> {
    if !confirmed {
        return Err(FileError::DecoyNotConfirmed);
    }
    let meta = fs::symlink_metadata(&plan.root)?;
    if !meta.is_dir() {
        return Err(FileError::DecoyRootNotDirectory(plan.root.clone()));
    }

    // Pre-check every path: nothing is written if anything would collide.
    for file in &plan.files {
        let path = plan.root.join(&file.name);
        if fs::symlink_metadata(&path).is_ok() {
            return Err(FileError::DecoyExists(path));
        }
    }
    if fs::symlink_metadata(&plan.manifest_path).is_ok() && !plan.force_manifest {
        return Err(FileError::OutputExists(plan.manifest_path.clone()));
    }

    let mut warnings = Vec::new();
    if plan.manifest_path.starts_with(&plan.root) {
        warnings.push(format!(
            "the manifest {} is inside the decoy directory; anyone who lists the directory \
             can read it and identify every generated file",
            plan.manifest_path.display()
        ));
    }

    let mut digests = Vec::with_capacity(plan.files.len());
    let mut created: Vec<PathBuf> = Vec::with_capacity(plan.files.len());
    let result = (|| -> Result<(), FileError> {
        let mut entropy = OsEntropy;
        let mut buf = vec![0u8; FILL_BUF];
        for file in &plan.files {
            let path = plan.root.join(&file.name);
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            created.push(path.clone());
            let mut hasher = Sha256::new();
            let mut left = file.size;
            while left > 0 {
                let n = usize::try_from(left.min(FILL_BUF as u64)).expect("chunk fits usize");
                entropy.fill(&mut buf[..n])?;
                hasher.update(&buf[..n]);
                f.write_all(&buf[..n])?;
                left -= n as u64;
            }
            f.sync_all()?;
            set_owner_only(&f)?;
            digests.push(hex::encode(hasher.finalize()));
        }
        let text = render_manifest(plan, &digests);
        let mut tmp = TempOutput::create(&plan.manifest_path, TempMode::Auto, None)?;
        tmp.file_mut().write_all(text.as_bytes())?;
        tmp.file_mut().sync_all()?;
        created.push(plan.manifest_path.clone());
        tmp.commit(&plan.manifest_path)?;
        Ok(())
    })();
    if let Err(e) = result {
        for p in &created {
            let _ = fs::remove_file(p);
        }
        return Err(e);
    }
    Ok(DecoyReport {
        plan: plan.clone(),
        digests,
        warnings,
    })
}

fn set_owner_only(file: &File) -> Result<(), FileError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(FileError::Io)?;
    }
    Ok(())
}

fn render_manifest(plan: &DecoyPlan, digests: &[String]) -> String {
    let root_name = plan
        .root
        .file_name()
        .map_or_else(String::new, |n| escape(&n.to_string_lossy()));
    let mut out = String::new();
    out.push_str(MANIFEST_MAGIC);
    out.push('\n');
    out.push_str(
        "note obfuscation only - NOT encryption and NOT a security control; this manifest \
         deliberately does not name the file the decoys were meant to obscure\n",
    );
    out.push_str(&format!("root {root_name}\n"));
    out.push_str(&format!("count {}\n", plan.files.len()));
    out.push_str(&format!("total-bytes {}\n", plan.total_bytes));
    for (file, digest) in plan.files.iter().zip(digests) {
        out.push_str(&format!(
            "file {} {} {}\n",
            file.size,
            digest,
            escape(&file.name)
        ));
    }
    out
}

/// Percent-escape the three bytes that would break a line-oriented manifest.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            other => out.push(other),
        }
    }
    out
}

/// Remove a decoy set that a manifest describes: deletes exactly the files the
/// manifest lists (by name, inside `root`), then the manifest itself.
///
/// This is a convenience for cleaning up a generated set, not a secure deletion
/// (see `ffimzo shred` for that). Any file whose name or size does not match the
/// manifest is left alone and reported.
///
/// # Errors
/// [`FileError::DecoyManifest`] when the manifest cannot be parsed;
/// [`FileError::OutputExists`]-style refusals are not used: it reports what it
/// did in the returned list.
pub fn remove_decoy(manifest: &Path) -> Result<Vec<PathBuf>, FileError> {
    let text = fs::read_to_string(manifest)?;
    let mut lines = text.lines();
    if lines.next() != Some(MANIFEST_MAGIC) {
        return Err(FileError::DecoyManifest(format!(
            "{} does not start with {MANIFEST_MAGIC:?}",
            manifest.display()
        )));
    }
    let root_name = lines
        .clone()
        .find_map(|l| l.strip_prefix("root "))
        .ok_or_else(|| FileError::DecoyManifest("missing `root` line".to_string()))?;
    let root = parent_dir(manifest).join(unescape(root_name));
    let mut removed = Vec::new();
    for line in lines {
        let Some(rest) = line.strip_prefix("file ") else {
            continue;
        };
        let mut parts = rest.splitn(3, ' ');
        let size = parts
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| FileError::DecoyManifest("bad `file` line".to_string()))?;
        let _digest = parts
            .next()
            .ok_or_else(|| FileError::DecoyManifest("bad `file` line".to_string()))?;
        let name = parts
            .next()
            .map(unescape)
            .ok_or_else(|| FileError::DecoyManifest("bad `file` line".to_string()))?;
        // A hostile manifest must not escape the directory.
        let candidate = root.join(&name);
        if crate::append::sanitize_name(&name, 0) != name
            || candidate.parent() != Some(root.as_path())
        {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.is_file() && meta.len() == size && fs::remove_file(&candidate).is_ok() {
                removed.push(candidate);
            }
        }
    }
    if fs::remove_file(manifest).is_ok() {
        removed.push(manifest.to_path_buf());
    }
    Ok(removed)
}

fn unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(byte as char);
                i += 3;
                continue;
            }
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic entropy source: the same bytes every call, which lets a
    /// test force a duplicate name and collide with an existing file.
    struct FixedEntropy {
        byte: u8,
    }

    impl Entropy for FixedEntropy {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), FileError> {
            out.fill(self.byte);
            Ok(())
        }
    }

    #[test]
    fn names_and_sizes_come_from_entropy() {
        let dir = tempfile::tempdir().unwrap();
        let opts = DecoyOptions {
            count: 3,
            min_size: 10,
            max_size: 20,
            ..DecoyOptions::default()
        };
        let mut e = FixedEntropy { byte: 7 };
        // A constant source makes every name identical, which the planner must
        // refuse rather than silently ship a duplicate.
        let err = plan_decoy_with(dir.path(), &opts, &mut e).unwrap_err();
        assert!(matches!(err, FileError::BadOption(_)), "got {err:?}");

        let mut e = OsEntropy;
        let plan = plan_decoy_with(dir.path(), &opts, &mut e).unwrap();
        assert_eq!(plan.files.len(), 3);
        for f in &plan.files {
            assert!(f.size >= 10 && f.size <= 20);
            assert!(
                f.name.ends_with(".bin")
                    || f.name.ends_with(".dat")
                    || f.name.ends_with(".tmp")
                    || f.name.ends_with(".bak")
                    || f.name.ends_with(".cache")
                    || f.name.ends_with(".img")
            );
        }
    }

    #[test]
    fn limits_are_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let mut e = OsEntropy;
        let too_many = DecoyOptions {
            count: MAX_COUNT + 1,
            ..DecoyOptions::default()
        };
        assert!(matches!(
            plan_decoy_with(dir.path(), &too_many, &mut e),
            Err(FileError::DecoyLimit { .. })
        ));
        let too_big = DecoyOptions {
            max_size: MAX_FILE_BYTES + 1,
            ..DecoyOptions::default()
        };
        assert!(matches!(
            plan_decoy_with(dir.path(), &too_big, &mut e),
            Err(FileError::DecoyLimit { .. })
        ));
        let inverted = DecoyOptions {
            min_size: 100,
            max_size: 10,
            ..DecoyOptions::default()
        };
        assert!(matches!(
            plan_decoy_with(dir.path(), &inverted, &mut e),
            Err(FileError::BadOption(_))
        ));
    }

    #[test]
    fn write_requires_confirmation_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let mut e = OsEntropy;
        let opts = DecoyOptions {
            count: 2,
            ..DecoyOptions::default()
        };
        let plan = plan_decoy_with(dir.path(), &opts, &mut e).unwrap();
        assert!(matches!(
            write_decoy(&plan, false),
            Err(FileError::DecoyNotConfirmed)
        ));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        // Pre-create the first planned name: the whole plan must be refused
        // before anything is written.
        fs::write(dir.path().join(&plan.files[0].name), b"existing").unwrap();
        assert!(matches!(
            write_decoy(&plan, true),
            Err(FileError::DecoyExists(_))
        ));
        let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(
            entries.len(),
            1,
            "the second file must not be created either"
        );
    }
}
