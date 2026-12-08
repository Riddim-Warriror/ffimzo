//! `ffimzo randbytes` — generate random bytes from the OS CSPRNG.
//!
//! **A byte generator, not a key-derivation function.** See [`HELP`].

use std::io::Write;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Args;
use ffimzo_files::randbytes::{self as rb, OutputEncoding};

const HELP: &str =
    "This is a BYTE GENERATOR, not a key-derivation function and not a password generator.\n\
\n\
It writes N random bytes drawn only from the operating-system CSPRNG (getrandom(2) /\n\
BCryptGenRandom behind the `getrandom` crate). It is the modern replacement for the\n\
original's Utilities-tab \"Maximum No. of Bytes\" / SecureRandomBtn control, which the\n\
feature matrix classified C - replace with a safer implementation.\n\
\n\
The bytes are raw entropy. They are NOT automatically a key: if you need a key, pass\n\
the bytes (or a passphrase) to the right primitive - for this tool's container that is\n\
Argon2id (`ffimzo encrypt` does this for you). Use `ffimzo genpass` for a printable\n\
password.\n\
\n\
Output:\n\
  * default is stdout, so it pipes: `ffimzo randbytes --bytes 32 --hex | ...`\n\
  * `--output FILE` writes a file ATOMICALLY (private temp in the destination\n\
    directory + fsync + no-replace commit). Existing entries, including dangling\n\
    symlinks and concurrent creations, are refused unless `--force`. Force renames\n\
    over the final entry, never through its symlink. Temp cleanup is best effort;\n\
    a hard kill can leave a temp. Parent directories must be trusted.\n\
  * with `--count K` on a file target, K files are written with a zero-padded index\n\
    inserted before the extension: `--output out.bin --count 3` -> out.001.bin,\n\
    out.002.bin, out.003.bin. Each file is atomic; the batch is not transactional.\n\
    On stdout the K outputs are concatenated (hex/base64\n\
    records are newline-separated).\n\
\n\
Encodings: raw (default), `--hex` (lowercase, 2 chars/byte), `--base64` (standard,\n\
with `=` padding).\n\
\n\
Caps: --bytes 1..=16M per output, --count 1..=256, and 1 GiB in total per run.";

#[derive(Args)]
#[command(after_help = HELP)]
pub struct RandbytesArgs {
    /// Number of random bytes per output (K/M/G suffixes accepted; 1..=16M).
    #[arg(long, value_name = "N", value_parser = super::parse_size)]
    pub bytes: u64,
    /// Output file (default: stdout). With --count > 1 an index is inserted
    /// before the extension.
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Encode the output as lowercase hex (two characters per byte).
    #[arg(long, conflicts_with = "base64")]
    pub hex: bool,
    /// Encode the output as standard Base64 with padding.
    #[arg(long, conflicts_with = "hex")]
    pub base64: bool,
    /// Number of independent outputs to produce.
    #[arg(long, value_name = "K", default_value_t = 1)]
    pub count: u32,
    /// Overwrite an existing output file.
    #[arg(long)]
    pub force: bool,
}

/// Run `ffimzo randbytes`.
pub fn run(args: RandbytesArgs) -> Result<()> {
    let encoding = match (args.hex, args.base64) {
        (true, _) => OutputEncoding::Hex,
        (false, true) => OutputEncoding::Base64,
        (false, false) => OutputEncoding::Raw,
    };
    // Validate the whole request up front (caps) so a refusal happens before any
    // byte is drawn or written.
    rb::validate(args.bytes, args.count)?;

    match &args.output {
        Some(base) => write_files(base, &args, encoding),
        None => write_stdout(&args, encoding),
    }
}

/// Write `count` independent outputs to files named from `base`.
fn write_files(
    base: &std::path::Path,
    args: &RandbytesArgs,
    encoding: OutputEncoding,
) -> Result<()> {
    let paths: Vec<PathBuf> = (1..=args.count)
        .map(|i| rb::indexed_output(base, i, args.count))
        .collect();
    // Refuse before writing anything if any target already exists.
    if !args.force {
        if let Some(existing) = paths.iter().find(|p| p.symlink_metadata().is_ok()) {
            bail!(
                "output {} already exists (use --force to overwrite)",
                existing.display()
            );
        }
    }
    for path in &paths {
        let data = rb::generate(encoding, args.bytes)
            .with_context(|| format!("generating random bytes for {}", path.display()))?;
        rb::write_atomic(path, args.force, &data)
            .with_context(|| format!("writing {}", path.display()))?;
        println!(
            "wrote {} ({} bytes, {})",
            path.display(),
            data.len(),
            encoding.name()
        );
    }
    Ok(())
}

/// Write `count` outputs to stdout (concatenated; hex/base64 newline-separated).
fn write_stdout(args: &RandbytesArgs, encoding: OutputEncoding) -> Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for _ in 0..args.count {
        let data = rb::generate(encoding, args.bytes).context("generating random bytes")?;
        out.write_all(&data).context("writing to stdout")?;
        if encoding != OutputEncoding::Raw {
            out.write_all(b"\n").context("writing to stdout")?;
        }
    }
    out.flush().context("flushing stdout")?;
    Ok(())
}
