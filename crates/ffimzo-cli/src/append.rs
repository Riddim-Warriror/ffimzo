//! `ffimzo append` — add files to the end of a target with a verifiable record
//! per append, and list/extract what is inside later.
//!
//! **Not** Omziff's appending feature: the legacy layout was never recovered
//! (only its UI and readme wording were), so this is ffimzo's own `oapx`
//! v1 framing. See `docs/security/13_append_format.md`.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Args;
use ffimzo_files::append;
use ffimzo_files::append::ChainState;

const HELP: &str = "Format: ffimzo's own `oapx` v1 append records — NOT compatible with Omziff's appending feature. The legacy tool's append layout was never recovered (only its UI labels and readme wording were), so nothing here reads or writes it; see docs/reverse_engineering/07_formats_and_features.md and docs/security/13_append_format.md.\n\nHow it works: the original file's bytes stay untouched at offset 0, and every append writes its payload plus a 424-byte trailer recording the payload's length and SHA-256, the source name, the original payload's length and SHA-256, and a digest over the trailer's own fields. `--list` walks that chain from EOF and verifies every digest; `--extract` publishes bytes only after the recorded digest matches.\n\nIntegrity, not confidentiality: the digests are unkeyed SHA-256, so they detect corruption and accidental edits, NOT a deliberate rewrite (anyone who can rewrite the file can recompute them). This hides nothing — use `ffimzo encrypt` for confidentiality.\n\nAtomicity: an append rewrites the target through an anonymous temp file in the same directory, fsyncs it, and renames it into place. A crash, error or Ctrl-C leaves the target byte-for-byte unchanged. The target must be a regular file with one link, writable, and (if it already has records) a chain that parses and verifies; otherwise nothing is written. Symbolic links and hard-linked targets are refused because replacing them would break the link rather than update it.";

#[derive(Args)]
#[command(after_help = HELP)]
pub struct AppendArgs {
    /// Target file (created with mode 0600 if it does not exist).
    pub target: PathBuf,
    /// Files whose contents are appended, one record each.
    pub files: Vec<PathBuf>,
    /// Print the chain inventory and verify every digest (writes nothing).
    #[arg(long)]
    pub list: bool,
    /// Extract previously appended bytes (use with --original, --index or --all).
    #[arg(long)]
    pub extract: bool,
    /// With --extract: recover the original payload (offset 0 .. first append).
    #[arg(long)]
    pub original: bool,
    /// With --extract: recover one record by its 1-based index.
    #[arg(long, value_name = "N")]
    pub index: Option<u64>,
    /// With --extract: recover the original payload and every record into --out-dir.
    #[arg(long)]
    pub all: bool,
    /// Output file for --original / --index.
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Output directory for --all.
    #[arg(long = "out-dir", value_name = "DIR")]
    pub out_dir: Option<PathBuf>,
    /// Overwrite an existing extraction output.
    #[arg(long)]
    pub force: bool,
}

pub fn run(args: AppendArgs) -> Result<()> {
    let extracting = args.extract || args.original || args.index.is_some() || args.all;
    if args.list && extracting {
        bail!("--list writes nothing; it cannot be combined with --extract");
    }
    if (args.original || args.index.is_some() || args.all) && !args.extract {
        bail!("--original, --index and --all are extraction selectors; add --extract");
    }
    if args.extract {
        let selectors =
            usize::from(args.original) + usize::from(args.index.is_some()) + usize::from(args.all);
        if selectors != 1 {
            bail!("--extract needs exactly one of --original, --index N or --all");
        }
        if !args.files.is_empty() {
            bail!("--extract does not append: drop the source files");
        }
    }

    if args.list {
        return list(&args.target);
    }
    if args.extract {
        return extract(&args);
    }
    if args.files.is_empty() {
        bail!("nothing to append: give one or more source files (or use --list / --extract)");
    }
    append(&args.target, &args.files)
}

fn append(target: &std::path::Path, files: &[PathBuf]) -> Result<()> {
    let report = append::append_files(target, files)
        .with_context(|| format!("appending to {}", target.display()))?;
    println!(
        "Appended {} file(s) to {} ({} new bytes; target now {} bytes)",
        report.appended.len(),
        target.display(),
        report.total_len.saturating_sub(report.base_len),
        report.total_len
    );
    for record in &report.appended {
        println!(
            "  #{:<3} {}  {} bytes at offset {}  sha256 {}",
            record.index, record.name, record.len, record.offset, record.sha256
        );
    }
    println!(
        "  original payload: {} bytes (unchanged at offset 0, sha256 verified on the next read)",
        report.base_len
    );
    println!(
        "  chain {} | record format: oapx v1 (ffimzo's own append framing; NOT \
         compatible with Omziff's appending feature)",
        report.chain_id
    );
    println!(
        "  verify or recover with `ffimzo append --list {}`",
        target.display()
    );
    Ok(())
}

fn list(target: &std::path::Path) -> Result<()> {
    let report = append::list_append(target)
        .with_context(|| format!("listing the append chain of {}", target.display()))?;
    println!(
        "target:  {} ({} bytes)",
        report.target.display(),
        report.file_size
    );
    println!("format:  ffimzo append v1 (oapx) — NOT compatible with Omziff's appending feature");
    if report.records.is_empty() {
        println!("records: 0 (no append records; the whole file is the payload)");
        if let ChainState::Damaged { detail } = &report.state {
            bail!("{detail}");
        }
        return Ok(());
    }
    println!(
        "chain:   {} | original payload: {} bytes at offset 0  sha256 {}",
        report.chain_id, report.base_len, report.base_sha256
    );
    println!("records: {}", report.records.len());
    for record in &report.records {
        println!(
            "  #{:<3} {}  {} bytes at offset {}  sha256 {}{}",
            record.index,
            record.name,
            record.len,
            record.offset,
            record.sha256,
            if record.verified {
                ""
            } else {
                "  <-- DIGEST MISMATCH"
            }
        );
    }
    match &report.state {
        ChainState::Intact => {
            println!("status:  intact — every record and the original payload verified");
            Ok(())
        }
        ChainState::DigestMismatch => bail!(
            "one or more payloads do not match the digest their record carries; the file has \
             been modified since it was appended to"
        ),
        ChainState::Damaged { detail } => bail!("the append chain is damaged: {detail}"),
    }
}

fn extract(args: &AppendArgs) -> Result<()> {
    let target = &args.target;
    if args.all {
        let dir = args
            .out_dir
            .clone()
            .ok_or_else(|| anyhow::anyhow!("--all needs --out-dir"))?;
        // Creating the named output directory is safe (nothing is overwritten);
        // the core itself still refuses anything that is not a directory.
        if std::fs::symlink_metadata(&dir).is_err() {
            std::fs::create_dir_all(&dir)
                .with_context(|| format!("creating the output directory {}", dir.display()))?;
        }
        let created = append::extract_all(target, &dir, args.force)
            .with_context(|| format!("extracting from {}", target.display()))?;
        println!(
            "Extracted {} file(s) from {} into {} (every digest verified)",
            created.len(),
            target.display(),
            dir.display()
        );
        for path in created {
            println!("  {}", path.display());
        }
        return Ok(());
    }
    let out = args
        .output
        .clone()
        .ok_or_else(|| anyhow::anyhow!("--original and --index need -o/--output"))?;
    let report = match args.index {
        Some(index) => append::extract_record(target, index, &out, args.force)
            .with_context(|| format!("extracting record {index} from {}", target.display()))?,
        None => append::extract_original(target, &out, args.force)
            .with_context(|| format!("extracting the original payload of {}", target.display()))?,
    };
    println!(
        "Extracted {} bytes to {} (sha256 {} verified)",
        report.len,
        report.output.display(),
        report.sha256
    );
    Ok(())
}
