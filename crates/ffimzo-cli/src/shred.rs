use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::Args;
use ffimzo_files::shred::{self, Options};

const HELP: &str = "Normal deletion is the default mode; --overwrite opts into best-effort logical overwriting. The overwrite default is ONE random pass: multiple passes are not a security property on modern media. SSD/flash wear levelling, remapping, snapshots and backups can retain data; verification is logical read-back, NOT physical erasure. Prefer full-disk encryption, cryptographic erasure and device-level sanitisation (NIST SP 800-88 Rev. 2).

Safety: Linux openat2 required; links, hard links, special files, mount crossings, network/FUSE/unknown filesystems refused. Whole selected subtree preflighted before writes. Never use on a concurrently modified tree. Windows guards are written but unbuilt/untested; non-Linux destructive execution is disabled. See SECURITY.md for exact policy and residual races.

stdout: schema-1 JSONL operation log; stderr: caveat and summary. Redirect stdout to a PRIVATE log OUTSIDE the allowed root (paths may be sensitive). No log file is created by the program. Dry-run does not change selected file contents or metadata. Directory enumeration requires O_NOATIME ownership/capability, otherwise it fails closed. A plan is not a promise of future I/O success. Exit 1 for any deletion refusal/error; no interactive prompt.";

#[derive(Args)]
#[command(after_help = HELP)]
pub struct ShredArgs {
    /// Explicit safety boundary; targets must be strictly below this directory.
    #[arg(long, value_name = "DIR")]
    allowed_root: PathBuf,
    /// Additional subtree to deny (repeatable); built-in system deny list cannot be disabled.
    #[arg(long, value_name = "PATH")]
    deny: Vec<PathBuf>,
    /// Report exact planned file actions without modifying/deleting them.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm irreversible deletion (never inferred from stdin).
    #[arg(long)]
    yes: bool,
    /// Select directory contents recursively; refuse entire selection if any link/unsafe object occurs.
    #[arg(long)]
    recursive: bool,
    /// Best-effort logical overwrite before unlink (only ext2/3/4 or XFS).
    #[arg(long)]
    overwrite: bool,
    /// Random passes (1..=32 resource cap); ONE by default, not a sanitisation rating.
    #[arg(long, default_value_t = 1)]
    passes: u32,
    /// Read back the entire logical file after every synced overwrite pass.
    #[arg(long, requires = "overwrite")]
    verify: bool,
    /// Truncate to zero and fsync after overwrite/verification, before unlink.
    #[arg(long, requires = "overwrite")]
    truncate: bool,
    /// File/directory selections (batch); duplicate/overlapping selections refused.
    #[arg(required = true)]
    targets: Vec<PathBuf>,
}

pub fn run(args: ShredArgs) -> Result<()> {
    let opts = Options {
        allowed_root: args.allowed_root,
        deny: args.deny,
        dry_run: args.dry_run,
        confirmed: args.yes,
        recursive: args.recursive,
        overwrite: args.overwrite,
        passes: args.passes,
        verify: args.verify,
        truncate: args.truncate,
    };
    eprintln!("warning: {}", shred::CAVEAT);
    let summary = shred::run(&args.targets, &opts, &mut std::io::stdout().lock())?;
    eprintln!(
        "shred: planned={} deleted={} failed={} dry_run={} (logical operations only)",
        summary.planned, summary.deleted, summary.failed, opts.dry_run
    );
    if summary.failed != 0 {
        bail!("one or more selections failed/refused; see JSONL log; completed actions are not rolled back");
    }
    Ok(())
}
