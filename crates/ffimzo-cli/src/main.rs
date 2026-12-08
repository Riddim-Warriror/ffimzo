//! `ffimzo` — command-line interface for the ffimzo crypto core.
//!
//! Commands: `encrypt`, `decrypt`, `info`, `hash`, `genpass`, `randbytes`,
//! `shred`, `split`, `merge`, `append`, `decoy`, `pgp`.
//!
//! # Password handling
//!
//! The password is **never** a command-line argument. Interactively it is read
//! without terminal echo; for scripting, `--password-file` reads it from a file.
//! See [`password`].
//!
//! # Destructive commands
//!
//! `shred` requires an allowed root and explicit --yes (or non-destructive
//! --dry-run). It is logical deletion, not media sanitisation. `encrypt`/`decrypt`
//! refuse to overwrite an existing output unless `--force` is given.

mod append;
mod decoy;
mod genpass;
mod password;
mod pgp;
mod randbytes;
mod shred;
mod signals;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ffimzo_core::{CipherId, KdfCostLimits, KdfId, DEFAULT_CHUNK_SIZE};
use ffimzo_crypto::Argon2Params;
use ffimzo_files::{
    decrypt_file_with, encrypt_file, hash_file, info, merge_file, split_file, DecryptOptions,
    EncryptOptions, FileError, HashAlgorithm, SplitOptions, TempMode,
};

#[derive(Parser)]
#[command(
    name = "ffimzo",
    version,
    about = "ffimzo — modern authenticated file encryption (clean-room reimplementation)",
    after_help = "Exit codes:\n  0  success\n  1  structural / I-O error (bad container, truncation, write failure)\n  2  authentication failure — wrong password or a tampered file\n  3  refused by a reader policy before authentication (the Argon2id cost policy,\n     or the destination free-space policy); the message names the limit and the\n     override flag."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a file into an OMZIFF v1 container.
    Encrypt(EncryptArgs),
    /// Decrypt an OMZIFF v1 container.
    Decrypt(DecryptArgs),
    /// Print a container header without needing the password.
    Info {
        /// Container file to inspect.
        file: PathBuf,
    },
    /// Compute a file digest.
    Hash(HashArgs),
    /// Generate a random password.
    Genpass(GenpassArgs),
    /// Generate arbitrary random bytes from the OS CSPRNG (a byte generator,
    /// not a key-derivation function).
    Randbytes(randbytes::RandbytesArgs),
    /// Delete files/directories, optionally overwriting logical bytes (NOT SSD sanitisation).
    Shred(shred::ShredArgs),
    /// Split a file into a manifest + numbered parts (ffimzo's own format,
    /// NOT the legacy .oss/.omf layout; see docs/security/10_split_merge_format.md).
    Split(SplitArgs),
    /// Reassemble a file from a manifest + parts, verifying every hash first.
    Merge(MergeArgs),
    /// Append files to a target with a verifiable record per append (ffimzo's
    /// own format, NOT the legacy appending feature).
    Append(append::AppendArgs),
    /// Generate a directory of harmless filler files (obfuscation, not protection).
    Decoy(decoy::DecoyArgs),
    /// Encrypt pasted text to an ASCII-armored public key, or decrypt an armored
    /// message with a secret key. A text transformer: no mail, no key lookup, no
    /// network call at any point.
    Pgp(pgp::PgpArgs),
}

/// AEAD choice for the CLI.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum CipherArg {
    /// AES-256-GCM (NIST SP 800-38D).
    #[value(name = "aes256gcm")]
    Aes256Gcm,
    /// XChaCha20-Poly1305 (extended 192-bit nonce).
    #[value(name = "xchacha20poly1305")]
    XChaCha20Poly1305,
}

impl From<CipherArg> for CipherId {
    fn from(value: CipherArg) -> Self {
        match value {
            CipherArg::Aes256Gcm => CipherId::Aes256Gcm,
            CipherArg::XChaCha20Poly1305 => CipherId::XChaCha20Poly1305,
        }
    }
}

/// Digest choice for the CLI.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum HashArg {
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
    /// BLAKE3.
    Blake3,
}

impl From<HashArg> for HashAlgorithm {
    fn from(value: HashArg) -> Self {
        match value {
            HashArg::Sha256 => HashAlgorithm::Sha256,
            HashArg::Sha512 => HashAlgorithm::Sha512,
            HashArg::Blake3 => HashAlgorithm::Blake3,
        }
    }
}

/// Temp-file placement for a decrypt output.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum TempModeArg {
    /// An unnamed file (`O_TMPFILE`) where the filesystem supports it, otherwise a
    /// named temp inside a private per-run directory.
    Auto,
    /// Force the named fallback (used by the test suite to exercise it).
    Named,
}

impl From<TempModeArg> for TempMode {
    fn from(value: TempModeArg) -> Self {
        match value {
            TempModeArg::Auto => TempMode::Auto,
            TempModeArg::Named => TempMode::Named,
        }
    }
}

#[derive(Args)]
struct EncryptArgs {
    /// Input file to encrypt.
    input: PathBuf,
    /// Output file (default: `<input>.ffimzo`).
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
    /// AEAD algorithm.
    #[arg(long, value_enum, default_value = "aes256gcm")]
    cipher: CipherArg,
    /// Argon2id memory cost, in KiB (default 65536 = 64 MiB).
    #[arg(long = "argon2-memory-kib", default_value_t = Argon2Params::DEFAULT_M_COST)]
    m_cost: u32,
    /// Argon2id iteration count.
    #[arg(long = "argon2-iterations", default_value_t = Argon2Params::DEFAULT_T_COST)]
    t_cost: u32,
    /// Argon2id parallelism (lanes).
    #[arg(long = "argon2-parallelism", default_value_t = Argon2Params::DEFAULT_P_COST)]
    p_cost: u32,
    /// Plaintext bytes per chunk.
    #[arg(long = "chunk-size", default_value_t = DEFAULT_CHUNK_SIZE)]
    chunk_size: u32,
    /// Read the password from a file instead of prompting (first line).
    #[arg(long = "password-file", value_name = "PATH")]
    password_file: Option<PathBuf>,
    /// Overwrite the output file if it already exists.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct DecryptArgs {
    /// Container file to decrypt. Any readable path works: a pipe, FIFO,
    /// character device or `/dev/stdin` is decrypted as a stream (only the header
    /// is inspected for a length). For a non-regular input the container-size
    /// pre-checks are unavailable — a stream has no length to compare against —
    /// so the KDF cost policy and the destination free-space policy are what bound
    /// it. The tool says so on stderr when it reads one.
    input: PathBuf,
    /// Output file (default: input without the container extension — `.ffimzo`,
    /// or the legacy `.omziff` suffix, which is still recognised).
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
    /// Read the password from a file instead of prompting (first line).
    #[arg(long = "password-file", value_name = "PATH")]
    password_file: Option<PathBuf>,
    /// Refuse a container whose Argon2id memory cost exceeds this many KiB
    /// (default 1048576 = 1 GiB). Note that the combined work budget
    /// (`--max-kdf-work`) also applies, so raising this alone cannot admit a
    /// header whose `m_cost * t_cost` is over that budget.
    #[arg(
        long = "max-kdf-memory",
        value_name = "KIB",
        default_value_t = KdfCostLimits::DEFAULT.max_m_cost
    )]
    max_kdf_memory: u32,
    /// Refuse a container whose Argon2id iteration count exceeds this many passes
    /// (default 64).
    #[arg(
        long = "max-kdf-iterations",
        value_name = "N",
        default_value_t = KdfCostLimits::DEFAULT.max_t_cost
    )]
    max_kdf_iterations: u32,
    /// Refuse a container whose Argon2id lane count exceeds this many lanes
    /// (default 64).
    #[arg(
        long = "max-kdf-parallelism",
        value_name = "N",
        default_value_t = KdfCostLimits::DEFAULT.max_p_cost
    )]
    max_kdf_parallelism: u32,
    /// Refuse a container whose Argon2id work (`m_cost * t_cost`) exceeds this
    /// many KiB-passes (default 2097152 = 2 GiB-passes, a few seconds here). This
    /// is the bound that caps wall-clock time: `--max-kdf-memory` alone cannot
    /// raise it.
    #[arg(
        long = "max-kdf-work",
        value_name = "KIB_PASSES",
        default_value_t = KdfCostLimits::DEFAULT.max_total_work
    )]
    max_kdf_work: u64,
    /// Decrypt even when the container's Argon2id cost exceeds the policy above.
    /// Only for a container you trust: the cost is paid before any tag is checked.
    #[arg(long = "allow-kdf-cost")]
    allow_kdf_cost: bool,
    /// Decrypt even when the container declares more plaintext than the
    /// destination filesystem has free space. A container makes the decryptor
    /// write exactly its declared plaintext length, so this only removes the early
    /// refusal: the write will then fail with ENOSPC if the space really is not
    /// there.
    #[arg(long = "allow-low-disk")]
    allow_low_disk: bool,
    /// Temp-file placement for the output file.
    #[arg(long = "temp-mode", value_enum, default_value = "auto")]
    temp_mode: TempModeArg,
    /// Overwrite the output file if it already exists.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct HashArgs {
    /// Digest algorithm.
    #[arg(long, value_enum, default_value = "sha256")]
    algorithm: HashArg,
    /// File to hash.
    file: PathBuf,
}

#[derive(Args)]
struct GenpassArgs {
    /// Number of characters.
    #[arg(short, long, default_value_t = 20)]
    length: usize,
    /// Character set.
    #[arg(long, value_enum, default_value = "alnum-symbols")]
    charset: genpass::Charset,
    /// Exclude visually ambiguous characters (0/O, 1/l/I, ...).
    #[arg(long)]
    exclude_ambiguous: bool,
}

/// Parse a byte size with an optional binary suffix: `512`, `64K`, `1M`, `2G`
/// (K/M/G are powers of two; a trailing `B`/`iB` is accepted).
fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty size".to_string());
    }
    let bytes = t.as_bytes();
    let (digits, suffix) = match bytes.last().copied() {
        Some(b'B' | b'b') => {
            let without_b = &t[..t.len() - 1];
            // `1KB`/`1KiB` -> strip a K/M/G before the B; else no multiplier.
            match without_b.as_bytes().last().copied() {
                Some(c @ (b'K' | b'k' | b'M' | b'm' | b'G' | b'g')) => {
                    (&without_b[..without_b.len() - 1], Some(c))
                }
                _ => (without_b, None),
            }
        }
        Some(c @ (b'K' | b'k' | b'M' | b'm' | b'G' | b'g')) => (&t[..t.len() - 1], Some(c)),
        _ => (t, None),
    };
    let n: u64 = digits
        .trim()
        .parse()
        .map_err(|_| format!("invalid size {s:?}"))?;
    let mult: u64 = match suffix {
        None => 1,
        Some(b'K' | b'k') => 1024,
        Some(b'M' | b'm') => 1024 * 1024,
        Some(b'G' | b'g') => 1024 * 1024 * 1024,
        Some(_) => unreachable!("suffix matched above"),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("size {s:?} is too large"))
}

#[derive(Args)]
struct SplitArgs {
    /// Input file to split.
    input: PathBuf,
    /// Manifest path (default: `<input>.omsf`); parts are written beside it as
    /// `<manifest>.partNNN` in ffimzo's own format (`omsf` v1), which is
    /// deliberately **not** compatible with the legacy `.oss`/`.omf` layout.
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
    /// Bytes per part (binary suffix K/M/G accepted; default 1M). Minimum 64 bytes.
    #[arg(long = "part-size", value_name = "SIZE", default_value = "1M", value_parser = parse_size)]
    part_size: u64,
    /// Overwrite an existing manifest / part files.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct MergeArgs {
    /// Manifest file (`.omsf`) naming the parts to reassemble.
    manifest: PathBuf,
    /// Output file (default: the original name recorded in the manifest, in the
    /// manifest's directory).
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
    /// Overwrite the output file if it already exists.
    #[arg(long)]
    force: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            // `ffimzo pgp decrypt` reports a wrong key / a key that did not
            // unlock / a failed integrity check as exit 2, the same value
            // `ffimzo decrypt` uses for "wrong password or tampered file". Every
            // other failure (including a copy error the armor CRC24 catches) is 1.
            match pgp::exit_status(&err) {
                2 => ExitCode::from(2),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Encrypt(args) => cmd_encrypt(args),
        Command::Decrypt(args) => cmd_decrypt(args),
        Command::Info { file } => cmd_info(&file),
        Command::Hash(args) => cmd_hash(args),
        Command::Genpass(args) => cmd_genpass(args),
        Command::Randbytes(args) => randbytes::run(args),
        Command::Shred(args) => shred::run(args),
        Command::Split(args) => cmd_split(args),
        Command::Merge(args) => cmd_merge(args),
        Command::Append(args) => append::run(args),
        Command::Decoy(args) => decoy::run(args),
        Command::Pgp(args) => pgp::run(args),
    }
}

fn default_encrypt_output(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_os_string();
    s.push(".ffimzo");
    PathBuf::from(s)
}

fn default_decrypt_output(input: &Path) -> PathBuf {
    if has_container_extension(input) {
        input.with_extension("")
    } else {
        let mut s = input.as_os_str().to_os_string();
        s.push(".decrypted");
        PathBuf::from(s)
    }
}

/// Whether `input` ends in a container extension the tool recognises: the
/// current `.ffimzo` or the pre-rename `.omziff` (WO32b), case-insensitively so
/// a mixed-case suffix is handled too.
fn has_container_extension(input: &Path) -> bool {
    input
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("ffimzo") || e.eq_ignore_ascii_case("omziff"))
}

fn cmd_encrypt(args: EncryptArgs) -> Result<()> {
    let out = args
        .output
        .clone()
        .unwrap_or_else(|| default_encrypt_output(&args.input));
    guard_output(&out, args.force)?;

    let password = password::obtain_password(true, args.password_file.as_deref())?;

    let opts = EncryptOptions {
        cipher: args.cipher.into(),
        kdf: KdfId::Argon2id,
        kdf_params: Argon2Params::new(args.m_cost, args.t_cost, args.p_cost),
        chunk_size: args.chunk_size,
    };

    let header = encrypt_file(&args.input, &out, &password, &opts)
        .with_context(|| format!("encrypting {}", args.input.display()))?;

    println!("Encrypted {} -> {}", args.input.display(), out.display());
    println!(
        "  cipher: {} | kdf: {} (m={} KiB, t={}, p={}) | chunk: {} bytes | plaintext: {} bytes",
        header.cipher,
        header.kdf,
        header.m_cost,
        header.t_cost,
        header.p_cost,
        header.chunk_size,
        header.plaintext_len
    );
    Ok(())
}

fn cmd_decrypt(args: DecryptArgs) -> Result<()> {
    let out = args
        .output
        .clone()
        .unwrap_or_else(|| default_decrypt_output(&args.input));
    guard_output(&out, args.force)?;

    let password = password::obtain_password(false, args.password_file.as_deref())?;

    // A non-regular input (a pipe, FIFO, character device, `/dev/stdin`) has no
    // length, so the container-size pre-checks cannot run; say so rather than
    // silently decrypting as a stream.
    if let Ok(meta) = std::fs::metadata(&args.input) {
        if !meta.is_file() {
            eprintln!(
                "note: {} is not a regular file — the container-size pre-checks are \
                 unavailable for a stream; the KDF cost policy and the destination \
                 free-space policy still apply",
                args.input.display()
            );
        }
    }

    // Decryption refuses, before deriving any key, a container whose *declared*
    // Argon2id cost is above this policy (review findings F1/F2). The header is
    // only authenticated as associated data, so the cost it asks for would
    // otherwise be paid by this process before the file could be rejected.
    let limits = if args.allow_kdf_cost {
        KdfCostLimits::UNLIMITED
    } else {
        KdfCostLimits {
            max_m_cost: args.max_kdf_memory,
            max_t_cost: args.max_kdf_iterations,
            max_p_cost: args.max_kdf_parallelism,
            max_total_work: args.max_kdf_work,
        }
    };
    if args.allow_kdf_cost {
        eprintln!(
            "warning: --allow-kdf-cost: the container's Argon2id cost is no longer bounded by \
             this tool's decryption policy"
        );
    }
    if args.allow_low_disk {
        eprintln!(
            "warning: --allow-low-disk: the destination free-space policy is off; a container \
             that declares more plaintext than the destination can hold will be attempted"
        );
    }

    let opts = DecryptOptions {
        kdf_limits: limits,
        temp_mode: args.temp_mode.into(),
        watch_temp: Some(signals::watch),
        enforce_free_space: !args.allow_low_disk,
    };
    signals::clear();
    signals::install();

    match decrypt_file_with(&args.input, &out, &password, &opts) {
        Ok(header) => {
            println!(
                "Decrypted {} -> {} ({} bytes, {})",
                args.input.display(),
                out.display(),
                header.plaintext_len,
                header.cipher
            );
            Ok(())
        }
        Err(FileError::Authentication) => {
            eprintln!("error: wrong password or corrupted/tampered file (no output written)");
            std::process::exit(2);
        }
        Err(err @ FileError::KdfCostPolicy(_)) => {
            // A policy refusal, not corruption: say so, and say how to override.
            eprintln!("error: {err}");
            eprintln!(
                "hint: the container is not necessarily corrupt or wrong-password — its header \
                 (which is unauthenticated until the whole file has been processed) declares an \
                 Argon2id cost above this tool's decryption policy."
            );
            eprintln!(
                "hint: re-run with --allow-kdf-cost if you trust the file, or tighten/relax the \
                 ceiling with --max-kdf-memory / --max-kdf-iterations / --max-kdf-parallelism / \
                 --max-kdf-work."
            );
            std::process::exit(3);
        }
        Err(err @ FileError::OutputAboveFreeSpace { .. }) => {
            // Also a policy refusal, but about the destination, not the container.
            eprintln!("error: {err}");
            eprintln!(
                "hint: a container makes the decryptor write exactly its declared plaintext \
                 length, so this is refused before any key is derived and before a byte is \
                 written."
            );
            eprintln!(
                "hint: decrypt to a filesystem with room, or re-run with --allow-low-disk to \
                 remove the early refusal (the write will then fail with ENOSPC if the space \
                 really is not there)."
            );
            std::process::exit(3);
        }
        Err(err) => Err(err).with_context(|| format!("decrypting {}", args.input.display())),
    }
}

fn cmd_info(file: &Path) -> Result<()> {
    let info = info(file).with_context(|| format!("reading header of {}", file.display()))?;
    let h = &info.header;
    println!("file:             {}", file.display());
    println!("magic:            OMZIFF");
    println!("format version:   {}", h.format_version);
    println!("cipher:           {} (id {})", h.cipher, h.cipher.as_u8());
    println!("kdf:              {} (id {})", h.kdf, h.kdf.as_u8());
    println!(
        "argon2id:         m={} KiB, t={}, p={}",
        h.m_cost, h.t_cost, h.p_cost
    );
    println!("salt ({} B):      {}", h.salt.len(), hex::encode(h.salt));
    println!(
        "base nonce ({} B): {}",
        h.base_nonce.len(),
        hex::encode(&h.base_nonce)
    );
    println!("chunk size:       {} bytes", h.chunk_size);
    println!("chunks:           {}", h.chunk_count());
    println!("plaintext length: {} bytes", h.plaintext_len);
    println!("file size:        {} bytes", info.file_size);
    println!(
        "declared len fits:{}",
        if info.declared_plaintext_fits() {
            " yes"
        } else {
            " no — declared plaintext_len cannot fit in this file"
        }
    );
    println!("expected size:    {} bytes", info.expected_size());
    println!("framing overhead: {} bytes", info.overhead_bytes());
    println!("size consistent:  {}", info.size_consistent());
    // Reporting only: `info` never derives a key, so it prints the hostile values
    // *and* flags them against the default decryption policy.
    match info.kdf_cost_violation(&KdfCostLimits::DEFAULT) {
        None => println!("kdf cost policy:  within the default limits"),
        Some(violation) => println!(
            "kdf cost policy:  EXCEEDS the default limits — {violation} \
             (decryption would refuse it; see --allow-kdf-cost)"
        ),
    }
    Ok(())
}

fn cmd_hash(args: HashArgs) -> Result<()> {
    let alg: HashAlgorithm = args.algorithm.into();
    let digest =
        hash_file(&args.file, alg).with_context(|| format!("hashing {}", args.file.display()))?;
    println!("{}  {}", digest, args.file.display());
    Ok(())
}

fn cmd_genpass(args: GenpassArgs) -> Result<()> {
    let alphabet = genpass::build_alphabet(args.charset, args.exclude_ambiguous);
    let pw = genpass::generate(args.length, &alphabet)?;
    println!("{pw}");
    let bits = genpass::entropy_bits(args.length, alphabet.len());
    eprintln!(
        "# length {} chars from a {}-symbol set => {:.1} bits of entropy (Shannon estimate, NIST SP 800-63B)",
        args.length,
        alphabet.len(),
        bits
    );
    Ok(())
}

fn default_split_output(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_os_string();
    s.push(".");
    s.push(ffimzo_files::MANIFEST_EXT);
    PathBuf::from(s)
}

fn cmd_split(args: SplitArgs) -> Result<()> {
    let manifest = args
        .output
        .clone()
        .unwrap_or_else(|| default_split_output(&args.input));
    let opts = SplitOptions {
        part_size: args.part_size,
        force: args.force,
    };
    let report = split_file(&args.input, &manifest, &opts)
        .with_context(|| format!("splitting {}", args.input.display()))?;
    println!(
        "Split {} -> {} ({} parts of {} bytes; whole-file sha256 {})",
        args.input.display(),
        report.manifest_path.display(),
        report.part_count,
        report.part_size,
        report.whole_sha256
    );
    println!(
        "  original: {} bytes | manifest format: omsf v1 (ffimzo's own split format; \
         NOT compatible with the legacy .oss/.omf layout) | verify with `ffimzo merge`",
        report.original_size
    );
    Ok(())
}

fn cmd_merge(args: MergeArgs) -> Result<()> {
    let output = match args.output.clone() {
        Some(o) => o,
        None => default_merge_output(&args.manifest)?,
    };
    let report = merge_file(&args.manifest, &output, args.force)
        .with_context(|| format!("merging {}", args.manifest.display()))?;
    println!(
        "Merged {} -> {} ({} parts, {} bytes verified; whole-file sha256 {})",
        args.manifest.display(),
        output.display(),
        report.part_count,
        report.bytes,
        report.whole_sha256
    );
    Ok(())
}

/// Default merge output: the original name the manifest records, beside it.
fn default_merge_output(manifest: &Path) -> Result<PathBuf> {
    let text = std::fs::read_to_string(manifest)
        .with_context(|| format!("reading manifest {}", manifest.display()))?;
    let name = text
        .lines()
        .find_map(|l| l.strip_prefix("name "))
        .ok_or_else(|| anyhow::anyhow!("manifest has no `name` line"))?;
    // Undo the manifest's %-escape so the default output matches the real name.
    let decoded = decode_manifest_name(name);
    let dir = manifest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    Ok(dir.join(decoded))
}

/// Undo `split`'s name escaping (`%25`/`%0A`/`%0D`). Best-effort: an unknown
/// escape is left as-is, because merge re-reads the manifest itself for real.
fn decode_manifest_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = &s[i + 1..i + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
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

/// Refuse to clobber an existing output unless `force` is set.
fn guard_output(out: &Path, force: bool) -> Result<()> {
    if out.exists() && !force {
        bail!(
            "output {} already exists (use --force to overwrite)",
            out.display()
        );
    }
    Ok(())
}

/// WO34a — the action-contract coverage test.
///
/// `docs/ACTION-CONTRACTS.md` is the single source of truth for what each action
/// does and does not do. This module makes an incomplete table a test failure by
/// deriving the action set from the code rather than from a hand-kept list:
///
/// * **CLI** — the subcommands of the clap definition, `Cli::command()`.
/// * **GUI** — the `Pane` and `Operation` enum variants, parsed from the GUI
///   crate's sources (`crates/ffimzo-gui/src/app.rs`, `.../logic.rs`).
///
/// It lives in this binary because the clap definition is the authority for the
/// CLI side and only this crate can see it.
#[cfg(test)]
mod contract {
    use std::path::{Path, PathBuf};

    use clap::CommandFactory;

    use crate::Cli;

    /// The contract table's header row, matched exactly so an unrelated table in
    /// the same document cannot be mistaken for the contract table.
    const TABLE_HEADER: &str = "| action | claim | limit | evidence | platform |";

    /// The only legal values of the `platform` field.
    const PLATFORMS: [&str; 3] = ["linux", "windows-untested", "both-code-only"];

    /// Words and phrases the project does not use (see the work-order rails and
    /// the review's forbidden promotional phrases). `secure` is checked as a
    /// whole word so `security` (a directory and document name) is not a hit.
    const BANNED: [&str; 5] = [
        "military-grade",
        "unbreakable",
        "guaranteed erasure",
        "all traces removed",
        "windows verified/compatible",
    ];

    fn repo_root() -> PathBuf {
        // `CARGO_MANIFEST_DIR` is `<repo>/crates/ffimzo-cli`.
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// One contract row. Every field is asserted non-empty by the structural
    /// test, so `claim`, `limit` and `evidence` are read even when only `action`
    /// drives the coverage assertion.
    #[derive(Debug)]
    struct Row {
        action: String,
        claim: String,
        limit: String,
        evidence: String,
        platform: String,
    }

    fn contract_rows() -> Vec<Row> {
        let path = repo_root().join("docs/ACTION-CONTRACTS.md");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let mut lines = text.lines();
        assert!(
            lines.any(|line| line.trim() == TABLE_HEADER),
            "{} has no contract table header {TABLE_HEADER:?}",
            path.display()
        );
        let mut rows = Vec::new();
        for line in lines {
            let trimmed = line.trim();
            if !trimmed.starts_with('|') {
                break;
            }
            let inner = trimmed
                .strip_prefix('|')
                .and_then(|s| s.strip_suffix('|'))
                .unwrap_or_else(|| panic!("not a pipe-delimited table row: {trimmed:?}"));
            let cells: Vec<&str> = inner.split('|').map(str::trim).collect();
            assert_eq!(
                cells.len(),
                5,
                "a contract row must have exactly 5 cells (a stray `|` in a cell?): {trimmed:?}"
            );
            // The separator row between the header and the first row.
            if cells
                .iter()
                .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
            {
                continue;
            }
            rows.push(Row {
                action: cells[0].to_string(),
                claim: cells[1].to_string(),
                limit: cells[2].to_string(),
                evidence: cells[3].to_string(),
                platform: cells[4].to_string(),
            });
        }
        assert!(!rows.is_empty(), "{} has no contract rows", path.display());
        rows
    }

    /// The CLI subcommands, straight from the clap definition. clap's builtin
    /// `help` subcommand is excluded: it is a clap feature, not an ffimzo action.
    fn cli_subcommands() -> Vec<String> {
        let mut names: Vec<String> = Cli::command()
            .get_subcommands()
            .map(|command| command.get_name().to_string())
            .filter(|name| name != "help")
            .collect();
        names.sort();
        names.dedup();
        assert!(
            names.len() >= 2,
            "the clap definition yielded no usable subcommands: {names:?}"
        );
        names
    }

    /// The unit variants of `pub enum <name> { .. }` in `path`.
    ///
    /// Deliberately a source parse rather than a hand-kept list: adding a variant
    /// to the enum changes this result without anyone editing the test. The parse
    /// stops at the enum's closing brace and takes each leading identifier whose
    /// remainder begins with `,`, `{` or `(` (unit, struct and tuple variants).
    fn enum_variants(path: &Path, name: &str) -> Vec<String> {
        let src = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let needle = format!("pub enum {name} {{");
        let start = src
            .find(&needle)
            .unwrap_or_else(|| panic!("{} has no `{needle}`", path.display()));
        let mut out = Vec::new();
        for line in src[start + needle.len()..].lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") {
                continue;
            }
            if trimmed == "}" {
                break;
            }
            let ident: String = trimmed
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if ident.is_empty() {
                continue;
            }
            let rest = trimmed[ident.len()..].trim_start();
            if rest.starts_with(',') || rest.starts_with('{') || rest.starts_with('(') {
                out.push(ident);
            }
        }
        assert!(
            out.len() >= 2,
            "{}: parsing `pub enum {name}` yielded no variants",
            path.display()
        );
        out
    }

    fn contains_word(haystack: &str, word: &str) -> bool {
        haystack
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .any(|token| token == word)
    }

    /// Every action the code defines has at least one contract row, and every
    /// contract row names an action the code still defines.
    #[test]
    fn contract_table_covers_every_action_and_names_no_ghost() {
        let rows = contract_rows();
        let cli = cli_subcommands();
        let gui_src = repo_root().join("crates/ffimzo-gui/src");
        let panes = enum_variants(&gui_src.join("app.rs"), "Pane");
        let operations = enum_variants(&gui_src.join("logic.rs"), "Operation");

        // -- CLI ------------------------------------------------------------
        for name in &cli {
            let needle = format!("cli:{name}");
            assert!(
                rows.iter().any(
                    |row| row.action == needle || row.action.starts_with(&format!("{needle} "))
                ),
                "no contract row for CLI subcommand `{name}`; add one to docs/ACTION-CONTRACTS.md"
            );
        }
        for row in &rows {
            if let Some(rest) = row.action.strip_prefix("cli:") {
                let sub = rest.split_whitespace().next().unwrap_or(rest);
                assert!(
                    cli.iter().any(|name| name == sub),
                    "contract row names CLI subcommand `{sub}`, which the clap definition does not have"
                );
            }
        }

        // -- GUI ------------------------------------------------------------
        for pane in &panes {
            let prefix = format!("gui:{pane}/");
            assert!(
                rows.iter().any(|row| row.action.starts_with(&prefix)),
                "no contract row for GUI pane `{pane}`; add one to docs/ACTION-CONTRACTS.md"
            );
        }
        for operation in &operations {
            let suffix = format!("/{operation}");
            assert!(
                rows.iter().any(|row| row.action.ends_with(&suffix)),
                "no contract row for GUI operation `{operation}`; add one to docs/ACTION-CONTRACTS.md"
            );
        }
        for row in &rows {
            if let Some(rest) = row.action.strip_prefix("gui:") {
                let (pane, operation) = rest.split_once('/').unwrap_or_else(|| {
                    panic!(
                        "a GUI row must read `gui:<Pane>/<Operation>`, got `{}`",
                        row.action
                    )
                });
                assert!(
                    panes.iter().any(|candidate| candidate == pane),
                    "contract row names GUI pane `{pane}`, which does not exist"
                );
                assert!(
                    operation == "-" || operations.iter().any(|candidate| candidate == operation),
                    "contract row names GUI operation `{operation}`, which does not exist"
                );
            }
        }
    }

    /// Every row carries all five fields, and the `platform` field is one of the
    /// three declared values.
    #[test]
    fn contract_rows_are_complete() {
        for row in contract_rows() {
            for (field, value) in [
                ("action", &row.action),
                ("claim", &row.claim),
                ("limit", &row.limit),
                ("evidence", &row.evidence),
            ] {
                assert!(
                    !value.trim().is_empty(),
                    "row `{}` has an empty `{field}` field",
                    row.action
                );
            }
            assert!(
                PLATFORMS.contains(&row.platform.as_str()),
                "row `{}` has unknown platform `{}`",
                row.action,
                row.platform
            );
        }
    }

    /// The table makes no unconditional claim the project's rails forbid.
    #[test]
    fn contract_table_carries_no_banned_claim() {
        let path = repo_root().join("docs/ACTION-CONTRACTS.md");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        assert!(
            !contains_word(&text, "secure"),
            "{} contains the word `secure`",
            path.display()
        );
        for phrase in BANNED {
            assert!(
                !text.to_lowercase().contains(phrase),
                "{} contains the phrase `{phrase}`",
                path.display()
            );
        }
    }
}
