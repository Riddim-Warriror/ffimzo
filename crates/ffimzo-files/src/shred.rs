//! Best-effort logical deletion, NOT media sanitisation. See SECURITY.md.
//! Shared policy, overwrite engine and JSONL records; descriptor-relative Linux
//! execution. Windows guards are fail-closed and unbuilt/untested on this host.
//! Never use this against a tree concurrently modified by an untrusted actor.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

#[cfg(target_os = "linux")]
#[path = "shred_linux.rs"]
mod platform;
#[cfg(not(target_os = "linux"))]
#[path = "shred_portable.rs"]
mod platform;

pub const CAVEAT: &str = "Logical deletion only: SSD/flash wear levelling, remapping, snapshots, backups and filesystem behaviour can retain data. Read-back verifies logical bytes, NOT physical erasure. Multiple passes are not a security property on modern media. Prefer full-disk encryption from the outset, properly managed cryptographic erasure or device-level sanitisation (NIST SP 800-88 Rev. 2).";

/// No destructive default. `allowed_root` is mandatory, never inferred.
#[derive(Clone, Debug)]
pub struct Options {
    pub allowed_root: PathBuf,
    pub deny: Vec<PathBuf>,
    pub dry_run: bool,
    pub confirmed: bool,
    pub recursive: bool,
    pub overwrite: bool,
    pub passes: u32,
    pub verify: bool,
    pub truncate: bool,
}

impl Options {
    pub fn new(allowed_root: PathBuf) -> Self {
        Self {
            allowed_root,
            deny: Vec::new(),
            dry_run: true,
            confirmed: false,
            recursive: false,
            overwrite: false,
            passes: 1,
            verify: false,
            truncate: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct Summary {
    pub planned: usize,
    pub deleted: usize,
    pub failed: usize,
    /// True when a caller-supplied stop callback asked the batch to stop between
    /// files (see [`run_with`]). The entries after the stop were not processed.
    pub stopped: bool,
}

#[derive(Clone, Debug)]
struct Entry {
    path: PathBuf,
    relative: PathBuf,
    size: u64,
    directory: bool,
    identity: (u64, u64),
    filesystem: String,
    media: String,
}

#[derive(Default)]
struct Progress {
    passes_completed: u32,
    verified: bool,
    truncated: bool,
    unlinked: bool,
}

fn absolute(path: &Path) -> Result<PathBuf> {
    // Reject rather than silently normalise traversal, including `a/../b`.
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("parent traversal (..) is refused");
    }
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    Ok(path
        .components()
        .filter(|c| *c != Component::CurDir)
        .collect())
}

/// System trees that are always refused as shred targets: any target that
/// `starts_with` one of these prefixes is protected. Exposed publicly so a front
/// end (e.g. the GUI's Shredder pane) can *display* the built-in deny list
/// instead of hard-coding a copy of it that could drift.
pub const PROTECTED_PREFIXES: &[&str] = &[
    "/dev", "/proc", "/sys", "/boot", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/root",
    "/run", "/var",
];

/// Paths that are always refused as shred targets, matched exactly.
pub const PROTECTED_EXACT: &[&str] = &["/home", "/mnt", "/media"];

fn protected(path: &Path) -> bool {
    if path.parent().is_none() {
        return true;
    }
    if PROTECTED_EXACT.iter().any(|p| path == Path::new(p)) {
        return true;
    }
    PROTECTED_PREFIXES.iter().any(|p| path.starts_with(p))
}

fn check_path(path: &Path, root: &Path, deny: &[PathBuf]) -> Result<()> {
    if protected(path) || deny.iter().any(|p| path.starts_with(p)) {
        bail!("protected/denied target");
    }
    if path == root || !path.starts_with(root) {
        bail!("target must be strictly inside the explicitly allowed root");
    }
    let parent = path.parent().context("target has no parent")?;
    if fs::canonicalize(parent)? != parent {
        bail!("canonical parent differs from requested parent (link/alias refused)");
    }
    Ok(())
}

fn collect(
    root: &platform::Root,
    path: &Path,
    opts: &Options,
    entries: &mut Vec<Entry>,
    depth: usize,
) -> Result<()> {
    if depth > 128 || entries.len() >= 100_000 {
        bail!("tree exceeds safety limit (depth 128 / 100000 entries)");
    }
    check_path(path, &opts.allowed_root, &opts.deny)?;
    let entry = root.inspect(path, opts.overwrite)?;
    if entry.directory {
        if !opts.recursive {
            bail!("directory requires --recursive");
        }
        for child in root.children(&entry)? {
            collect(root, &child, opts, entries, depth + 1)
                .with_context(|| format!("inspecting {}", child.display()))?;
        }
    }
    entries.push(entry); // postorder: only empty directories are removed
    Ok(())
}

/// Emit schema-1 JSON lines to `log` (stdout in the CLI), flush BEFORE each
/// action and after each result. A log-write failure stops further work. Paths
/// and OS error messages are metadata, not redacted secrets; content is never logged.
/// Each selected subtree is completely preflighted before any of it is changed.
/// Runtime failure stops that subtree; independent batch selections continue.
/// This is not a transaction: completed deletions and partial writes cannot roll back.
pub fn run(targets: &[PathBuf], opts: &Options, log: &mut impl Write) -> Result<Summary> {
    run_with(targets, opts, log, || true)
}

/// [`run`], plus a caller-supplied stop callback.
///
/// `should_continue` is consulted **between files** — before a target subtree is
/// preflighted and before each entry is changed — and never mid-file. When it
/// returns `false` the batch stops at the next file boundary and the returned
/// [`Summary`] has `stopped = true`. This is the honest stop boundary for an
/// irreversible batch: it can only stop *after* the current file completes, never
/// part-way through overwriting one, and it never claims to undo what it already did.
pub fn run_with(
    targets: &[PathBuf],
    opts: &Options,
    log: &mut impl Write,
    mut should_continue: impl FnMut() -> bool,
) -> Result<Summary> {
    if !opts.dry_run && !opts.confirmed {
        bail!("destructive actions require explicit --yes; use --dry-run to inspect");
    }
    if !(1..=32).contains(&opts.passes) {
        bail!("passes must be 1..=32 (resource cap, not a security rating)");
    }
    if !opts.overwrite && (opts.verify || opts.truncate || opts.passes != 1) {
        bail!("passes/verify/truncate require --overwrite");
    }
    if targets.is_empty() {
        bail!("no targets selected");
    }
    let mut opts = opts.clone();
    opts.allowed_root = absolute(&opts.allowed_root)?;
    opts.deny = opts
        .deny
        .iter()
        .map(|p| absolute(p))
        .collect::<Result<_>>()?;
    if protected(&opts.allowed_root) || fs::canonicalize(&opts.allowed_root)? != opts.allowed_root {
        bail!("allowed root is protected or contains a link/alias");
    }
    let root = platform::Root::open(&opts.allowed_root)?;
    let targets = targets
        .iter()
        .map(|p| absolute(p))
        .collect::<Result<Vec<_>>>()?;
    let mut unique = HashSet::new();
    for target in &targets {
        if !unique.insert(target)
            || targets
                .iter()
                .any(|other| other != target && target.starts_with(other))
        {
            bail!("duplicate/overlapping batch selections refused");
        }
    }
    let mut summary = Summary::default();
    for target in targets {
        // Stop between target subtrees; never mid-file.
        if !should_continue() {
            summary.stopped = true;
            break;
        }
        let started = timestamp();
        let mut entries = Vec::new();
        if let Err(err) = collect(&root, &target, &opts, &mut entries, 0) {
            record(
                log,
                &target,
                None,
                &opts,
                "refused",
                &Progress::default(),
                started,
                Some(&format!("{err:#}")),
            )?;
            summary.failed += 1;
            continue;
        }
        summary.planned += entries.len();
        for entry in entries {
            // Stop between files. A stop here is *after* the previous file
            // completed and *before* this one is touched, so no file is ever
            // interrupted part-way through an overwrite.
            if !should_continue() {
                summary.stopped = true;
                break;
            }
            let started = timestamp();
            let mut progress = Progress::default();
            record(
                log,
                &entry.path,
                Some(&entry),
                &opts,
                if opts.dry_run {
                    "would_delete"
                } else {
                    "started"
                },
                &progress,
                started,
                None,
            )?;
            if opts.dry_run {
                continue;
            }
            match root.delete(&entry, &opts, &mut progress) {
                Ok(()) => {
                    summary.deleted += 1;
                    record(
                        log,
                        &entry.path,
                        Some(&entry),
                        &opts,
                        "deleted",
                        &progress,
                        started,
                        None,
                    )?;
                }
                Err(err) => {
                    summary.failed += 1;
                    record(
                        log,
                        &entry.path,
                        Some(&entry),
                        &opts,
                        "error",
                        &progress,
                        started,
                        Some(&format!("{err:#}")),
                    )?;
                    break;
                }
            }
        }
        if summary.stopped {
            break;
        }
    }
    Ok(summary)
}

fn timestamp() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

// Small explicit JSON string encoder avoids adding a serialization dependency.
fn json(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{1f}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
fn record(
    log: &mut impl Write,
    path: &Path,
    entry: Option<&Entry>,
    opts: &Options,
    outcome: &str,
    progress: &Progress,
    started: u128,
    error: Option<&str>,
) -> io::Result<()> {
    let directory = entry.is_some_and(|e| e.directory);
    let passes = if opts.overwrite && !directory {
        opts.passes
    } else {
        0
    };
    writeln!(log, "{{\"schema\":1,\"path\":{},\"kind\":{},\"size\":{},\"action\":{},\"passes_requested\":{},\"passes_completed\":{},\"verify_requested\":{},\"verified\":{},\"truncate_requested\":{},\"truncated\":{},\"unlinked\":{},\"dry_run\":{},\"outcome\":{},\"started_unix_ms\":{},\"finished_unix_ms\":{},\"filesystem\":{},\"media\":{},\"warning\":{},\"error\":{}}}",
        json(&path.to_string_lossy()), json(if entry.is_none() { "unknown" } else if directory { "directory" } else { "file" }),
        entry.map_or("null".into(), |e| e.size.to_string()),
        json(if directory { "rmdir" } else if opts.overwrite { "overwrite_then_unlink" } else { "unlink" }),
        passes, progress.passes_completed, opts.verify && !directory, progress.verified,
        opts.truncate && !directory, progress.truncated, progress.unlinked, opts.dry_run, json(outcome), started, timestamp(),
        json(entry.map_or("unknown", |e| &e.filesystem)), json(entry.map_or("unknown", |e| &e.media)),
        json(CAVEAT), error.map_or("null".into(), json))?;
    log.flush()
}

/// One random pass by default. At most 64 KiB in memory; every full pass is
/// synced before optional full read-back hash comparison, then synced before
/// optional truncation and unlink by the caller. No content/hash enters the log.
fn overwrite(file: &mut File, size: u64, opts: &Options, progress: &mut Progress) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    for _ in 0..opts.passes {
        file.seek(SeekFrom::Start(0))?;
        let mut remaining = size;
        let mut expected = blake3::Hasher::new();
        while remaining > 0 {
            let count = remaining.min(buf.len() as u64) as usize;
            getrandom::fill(&mut buf[..count])
                .map_err(|e| anyhow::anyhow!("OS randomness failed: {e}"))?;
            file.write_all(&buf[..count])?;
            expected.update(&buf[..count]);
            remaining -= count as u64;
        }
        file.sync_all()?;
        progress.passes_completed += 1;
        if opts.verify {
            verify(file, size, expected.finalize())?;
        }
    }
    progress.verified = opts.verify;
    if file.metadata()?.len() != size {
        bail!("file size changed during overwrite");
    }
    if opts.truncate {
        file.set_len(0)?;
        file.sync_all()?;
        progress.truncated = true;
    }
    Ok(())
}

fn verify(file: &mut File, size: u64, expected: blake3::Hash) -> Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut actual = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let count = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..count])
            .context("verification short read")?;
        actual.update(&buf[..count]);
        remaining -= count as u64;
    }
    if actual.finalize() != expected || file.metadata()?.len() != size {
        bail!("verification mismatch: logical read-back differs; file NOT unlinked");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_controls() {
        assert_eq!(json("\"\\\n\r\t\0"), "\"\\\"\\\\\\n\\r\\t\\u0000\"");
    }

    #[test]
    fn one_random_pass_replaces_plaintext_in_this_file_only() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("known");
        let plaintext = b"PLAINTEXT-CANARY-ONLY-LOGICAL-BYTES".repeat(5000);
        fs::write(&path, &plaintext).unwrap();
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut opts = Options::new(temp.path().into());
        opts.overwrite = true;
        opts.verify = true;
        let mut progress = Progress::default();
        overwrite(&mut file, plaintext.len() as u64, &opts, &mut progress).unwrap();
        assert_eq!(progress.passes_completed, 1);
        assert!(progress.verified);
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len(), plaintext.len());
        assert!(!bytes.windows(32).any(|w| w == &plaintext[..32]));
        // NOT evidence of physical erasure on SSDs, snapshots or remapped HDD sectors.
    }

    #[test]
    fn verification_reports_mismatch_and_short_read() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"wrong").unwrap();
        assert!(verify(&mut file, 5, blake3::hash(b"right"))
            .unwrap_err()
            .to_string()
            .contains("mismatch"));
        assert!(verify(&mut file, 6, blake3::hash(b"right!"))
            .unwrap_err()
            .to_string()
            .contains("short read"));
    }
}
