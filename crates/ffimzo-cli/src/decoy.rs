//! `ffimzo decoy` — generate a directory of harmless filler files.
//!
//! **Obfuscation, not encryption.** See `docs/security/14_decoy_generator.md`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use ffimzo_files::decoy::{self, DecoyOptions};

const HELP: &str = "This is OBFUSCATION, NOT ENCRYPTION and NOT a security control. It does not hide the existence of any file, and it does not stop an adversary: anyone who can list the directory sees every file with its exact size and timestamp, and a burst of random-sized, random-named, high-entropy files is if anything conspicuous. The legacy application's help text sold this as \"a directory full of useless files to obfuscate a hidden, sensitive file\"; that claim was never validated and is not repeated here. Use `ffimzo encrypt` for confidentiality.\n\nWhat it does: plans N files whose names, sizes and contents all come from the OS CSPRNG and from nothing else (no input is ever hashed, derived or embedded), pre-checks that no path collides, then creates each file with O_CREAT|O_EXCL (a race cannot overwrite either), and writes a manifest recording every name, size and SHA-256. `--dry-run` is the default; `--yes` is required to write anything, and the core refuses without it. Nothing is ever overwritten.\n\nLimits: --count 1..10000, each file up to 64 MiB, 1 GiB total per run. `--min-size`/`--max-size` accept K/M/G.\n\nThe manifest defaults to a sibling of the directory (`<dir>.decoy-manifest`), NOT inside it, because a manifest inside the filler identifies every generated file. It deliberately does not record which file the decoys were meant to obscure. `--remove <manifest>` deletes exactly the files a manifest lists (size-checked, never following a path outside its directory) and then the manifest itself; it is a convenience, not a secure deletion (use `ffimzo shred` for that).";

#[derive(Args)]
#[command(after_help = HELP)]
pub struct DecoyArgs {
    /// Directory to fill (must already exist; files are created in it, never replaced).
    #[arg(long, value_name = "DIR")]
    pub root: Option<PathBuf>,
    /// How many filler files to plan (1..=10000).
    #[arg(long, value_name = "N", default_value_t = decoy::DEFAULT_COUNT)]
    pub count: u32,
    /// Smallest filler file (K/M/G accepted).
    #[arg(long = "min-size", value_name = "SIZE", default_value = "4K", value_parser = super::parse_size)]
    pub min_size: u64,
    /// Largest filler file (K/M/G accepted).
    #[arg(long = "max-size", value_name = "SIZE", default_value = "256K", value_parser = super::parse_size)]
    pub max_size: u64,
    /// Manifest path (default: `<dir>.decoy-manifest`, beside the directory).
    #[arg(long, value_name = "PATH")]
    pub manifest: Option<PathBuf>,
    /// Replace an existing manifest (never replaces filler files).
    #[arg(long = "force-manifest")]
    pub force_manifest: bool,
    /// Actually write the files (without this it is a dry run).
    #[arg(long)]
    pub yes: bool,
    /// Delete the files a manifest describes, then the manifest.
    #[arg(long, value_name = "MANIFEST")]
    pub remove: Option<PathBuf>,
}

pub fn run(args: DecoyArgs) -> Result<()> {
    eprintln!(
        "note: decoy generation is obfuscation, not encryption and not a security control; \
         the filler is random bytes, which is itself a signature. Use `ffimzo encrypt` for \
         confidentiality."
    );

    if let Some(manifest) = &args.remove {
        let removed = decoy::remove_decoy(manifest)
            .with_context(|| format!("removing the decoy set in {}", manifest.display()))?;
        println!(
            "Removed {} path(s) described by {}",
            removed.len(),
            manifest.display()
        );
        for path in removed {
            println!("  {}", path.display());
        }
        return Ok(());
    }

    let root = args
        .root
        .clone()
        .ok_or_else(|| anyhow::anyhow!("decoy needs --root DIR (or --remove MANIFEST)"))?;
    let opts = DecoyOptions {
        count: args.count,
        min_size: args.min_size,
        max_size: args.max_size,
        manifest: args.manifest.clone(),
        force_manifest: args.force_manifest,
    };
    let plan = decoy::plan_decoy(&root, &opts)
        .with_context(|| format!("planning decoys in {}", root.display()))?;

    println!(
        "Plan: {} file(s) in {} ({} bytes total)",
        plan.files.len(),
        plan.root.display(),
        plan.total_bytes
    );
    println!("Manifest: {}", plan.manifest_path.display());
    for file in &plan.files {
        println!("  {:<24} {} bytes", file.name, file.size);
    }

    if !args.yes {
        println!();
        println!(
            "Dry run — nothing was written. Re-run with --yes to create these {} file(s).",
            plan.files.len()
        );
        return Ok(());
    }

    let report = decoy::write_decoy(&plan, true)
        .with_context(|| format!("writing decoys into {}", root.display()))?;
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    println!();
    println!(
        "Wrote {} filler file(s) ({} bytes) into {}",
        report.plan.files.len(),
        report.plan.total_bytes,
        report.plan.root.display()
    );
    println!(
        "Manifest written to {} ({} digests).",
        report.plan.manifest_path.display(),
        report.digests.len()
    );
    println!(
        "Remove the set with `ffimzo decoy --remove {}`",
        report.plan.manifest_path.display()
    );
    Ok(())
}
