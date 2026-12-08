//! `ffimzo pgp` — the manual PGP paste tool.
//!
//! Encrypt a pasted plaintext block to an ASCII-armored public key, or decrypt
//! an armored message with a secret key. **This is a text transformer, not a
//! mail client**: no sending, no SMTP/IMAP, no key server, no WKD, no address
//! book, no key generation, no signing — and **no network call at any point**,
//! at build time or at run time.
//!
//! Keys and messages are read from files (or the message and the plaintext from
//! stdin); see `docs/pgp-paste-tool.md` for the user-facing flow.
//!
//! # Secret handling
//!
//! The secret key and its passphrase are read into memory and used there. This
//! command writes no temporary file, no cache and no log, and it never prints
//! key material. The passphrase may come from a file (`--passphrase-file`, a
//! weaker channel: the secret is then on disk) or from an interactive prompt
//! with echo off (`--prompt`).

use std::io::{Read, Write};
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use ffimzo_pgp::{decrypt_text, encrypt_text, Headers, PgpError};

/// Exit status for a failure that is an authentication or integrity verdict —
/// the same 2 the container `decrypt` uses for "wrong password or tampered
/// file". Every other refusal is 1.
fn is_auth_failure(err: &PgpError) -> bool {
    matches!(
        err,
        PgpError::WrongKey | PgpError::KeyDidNotUnlock { .. } | PgpError::AuthenticationFailed
    )
}

const HELP: &str = "\
This is a TEXT TRANSFORMER, not a mail client. It has no mail transport, no key discovery, no address book, no key generation, no signing and no key store, and it makes NO NETWORK CALL — at build time (the workspace builds with --offline) or at run time.

Interoperates with GnuPG 2.4.x for encrypt/decrypt of text messages, tested on this host on 2026-11-14 against gpg 2.4.7; see docs/security/evidence/wo40/. A message header still names the recipient key ID, the timestamp and the exact length: encryption protects the text, not the fact that a message was sent or how big it was.

Encrypt preserves your line endings byte-for-byte. The output armor has no `Version:` header by default (a Version header fingerprints your tooling to the recipient); `--armor-version` adds one if you want it.

Keys are read from files. The message/plaintext is read from --input, or stdin; the result goes to --output, or stdout. The plaintext limit is 4 MiB and the armored-message limit is 8 MiB.";

#[derive(Args)]
#[command(after_help = HELP)]
pub struct PgpArgs {
    #[command(subcommand)]
    pub command: PgpCommand,
}

#[derive(Subcommand)]
pub enum PgpCommand {
    /// Encrypt pasted plaintext to one or more ASCII-armored public keys.
    Encrypt(PgpEncryptArgs),
    /// Decrypt an armored message with one ASCII-armored secret key.
    Decrypt(PgpDecryptArgs),
}

#[derive(Args)]
pub struct PgpEncryptArgs {
    /// ASCII-armored public key file. Repeatable; a file holding several
    /// certificates registers every one. Listing your own key here is how
    /// encrypt-to-self works.
    #[arg(long = "to-key", value_name = "FILE", required = true)]
    pub to_key: Vec<PathBuf>,
    /// Plaintext file to encrypt (default: stdin). `-` means stdin.
    #[arg(short, long, value_name = "FILE")]
    pub input: Option<PathBuf>,
    /// Output file for the armored block (default: stdout). `-` means stdout.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Add a `Version: <value>` armor header (omitted by default).
    #[arg(long = "armor-version", value_name = "VALUE")]
    pub armor_version: Option<String>,
}

#[derive(Args)]
pub struct PgpDecryptArgs {
    /// ASCII-armored secret key file (`-----BEGIN PGP PRIVATE KEY BLOCK-----`).
    #[arg(long, value_name = "FILE", required = true)]
    pub key: PathBuf,
    /// Read the passphrase from a file (first line) instead of prompting. A
    /// passphrase file is a weaker channel: the secret is written to disk.
    #[arg(long = "passphrase-file", value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// Prompt for the passphrase on the terminal, with echo off. Use this for a
    /// protected key when no passphrase file is wanted.
    #[arg(long, conflicts_with = "passphrase_file")]
    pub prompt: bool,
    /// Armored message file to decrypt (default: stdin). `-` means stdin.
    #[arg(short, long, value_name = "FILE")]
    pub input: Option<PathBuf>,
    /// Output file for the recovered plaintext (default: stdout). `-` means
    /// stdout.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

/// Run `ffimzo pgp`.
pub fn run(args: PgpArgs) -> Result<()> {
    match args.command {
        PgpCommand::Encrypt(a) => run_encrypt(a),
        PgpCommand::Decrypt(a) => run_decrypt(a),
    }
}

fn run_encrypt(args: PgpEncryptArgs) -> Result<()> {
    let plaintext = read_text_input(args.input.as_deref(), "plaintext")?;

    let mut keys = Vec::new();
    for path in &args.to_key {
        keys.push(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading recipient key {}", path.display()))?,
        );
    }
    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();

    let headers = match &args.armor_version {
        Some(v) => Headers::version(v),
        None => Headers::none(),
    };

    let armored = encrypt_text(&plaintext, &key_refs, &headers).map_err(refuse)?;
    write_text_output(args.output.as_deref(), &armored, "armored message")?;

    let recipients = args.to_key.len();
    eprintln!(
        "encrypted {} byte(s) of plaintext to {} key file(s); {} byte(s) of ASCII armor written \
         (CRC24 integrity footer; not authentication)",
        plaintext.len(),
        recipients,
        armored.len()
    );
    Ok(())
}

fn run_decrypt(args: PgpDecryptArgs) -> Result<()> {
    let armored = read_text_input(args.input.as_deref(), "armored message")?;
    let secret_key = std::fs::read_to_string(&args.key)
        .with_context(|| format!("reading secret key {}", args.key.display()))?;

    let passphrase = obtain_passphrase(&args)?;
    let pass_ref = passphrase.as_deref();

    let decrypted = decrypt_text(&armored, &secret_key, pass_ref).map_err(refuse)?;
    write_text_output(args.output.as_deref(), &decrypted.text, "plaintext")?;

    eprintln!(
        "decrypted {} byte(s) with key {} ({})",
        decrypted.text.len(),
        decrypted.key_fingerprint,
        decrypted
            .key_user_id
            .as_deref()
            .unwrap_or("user ID not present in the key")
    );
    eprintln!(
        "note: the key ID above is read out of the key itself; this tool cannot tell you the key \
         belongs to the person you think it does. Compare the full fingerprint out of band."
    );
    Ok(())
}

/// Obtain the passphrase: from the file, from the prompt, or none at all (an
/// unprotected key).
fn obtain_passphrase(args: &PgpDecryptArgs) -> Result<Option<String>> {
    if let Some(path) = &args.passphrase_file {
        let mut bytes = std::fs::read(path)
            .with_context(|| format!("reading passphrase file {}", path.display()))?;
        while matches!(bytes.last(), Some(b'\n') | Some(b'\r')) {
            bytes.pop();
        }
        let text = String::from_utf8(bytes)
            .with_context(|| format!("passphrase file {} is not valid UTF-8", path.display()))?;
        return Ok(Some(text));
    }
    if args.prompt {
        let p = rpassword::prompt_password("Passphrase: ")
            .context("reading passphrase from the terminal")?;
        return Ok(Some(p));
    }
    Ok(None)
}

/// Read a text input path, or stdin when the path is `None` or `-`.
fn read_text_input(path: Option<&std::path::Path>, what: &str) -> Result<String> {
    match path {
        None => read_stdin(what),
        Some(p) if p.as_os_str() == "-" => read_stdin(what),
        Some(p) => {
            std::fs::read_to_string(p).with_context(|| format!("reading {} {}", what, p.display()))
        }
    }
}

fn read_stdin(what: &str) -> Result<String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .with_context(|| format!("reading {what} from stdin"))?;
    Ok(buf)
}

/// Write a text output path, or stdout when the path is `None` or `-`.
fn write_text_output(path: Option<&std::path::Path>, text: &str, what: &str) -> Result<()> {
    match path {
        None => write_stdout(text),
        Some(p) if p.as_os_str() == "-" => write_stdout(text),
        Some(p) => {
            if p.exists() {
                bail!(
                    "output {} already exists; refusing to overwrite the {what} (remove it first)",
                    p.display()
                );
            }
            std::fs::write(p, text)
                .with_context(|| format!("writing {what} to {}", p.display()))?;
            Ok(())
        }
    }
}

fn write_stdout(text: &str) -> Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    out.write_all(text.as_bytes())
        .context("writing to stdout")?;
    out.flush().context("flushing stdout")?;
    Ok(())
}

/// Print a structured refusal so `main` can map it onto an exit status.
fn refuse(err: PgpError) -> anyhow::Error {
    anyhow::Error::new(err)
}

/// The process exit status for an error.
///
/// `2` is an authentication or integrity verdict — the same value the container
/// `decrypt` uses for "wrong password or a tampered file". Every other refusal,
/// including a copy error caught by the armor CRC24, is `1`.
#[must_use]
pub fn exit_status(err: &anyhow::Error) -> u8 {
    match err.downcast_ref::<PgpError>() {
        Some(e) if is_auth_failure(e) => 2,
        _ => 1,
    }
}
