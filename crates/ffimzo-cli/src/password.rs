//! Password acquisition for the CLI.
//!
//! Rules enforced here:
//! * the password is **never** accepted as a command-line argument (it would be
//!   visible in `ps`/`/proc/<pid>/cmdline`);
//! * interactive entry goes through [`rpassword`], which disables terminal echo;
//! * every password buffer is held in [`Zeroizing`] so it is wiped on drop;
//! * the confirmation compare uses a constant-time equality to avoid leaking a
//!   prefix-match timing signal.

use std::path::Path;

use anyhow::{bail, Context, Result};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Read a password from a file (first line, trailing CR/LF stripped).
///
/// Provided for non-interactive scripting and tests. A password file is a
/// weaker channel than interactive entry: the secret is written to disk and can
/// outlive the process. Prefer the prompt.
///
/// # Errors
/// Fails if the file cannot be read or is empty.
pub fn read_password_from_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes =
        std::fs::read(path).with_context(|| format!("reading password file {}", path.display()))?;
    while matches!(bytes.last(), Some(b'\n') | Some(b'\r')) {
        bytes.pop();
    }
    if bytes.is_empty() {
        bail!("password file {} is empty", path.display());
    }
    Ok(Zeroizing::new(bytes))
}

/// Obtain a password: from `password_file` if given, otherwise interactively.
///
/// `confirm` prompts twice and compares constant-time (for encryption, where a
/// typo would make the file unrecoverable).
///
/// # Errors
/// Fails on read errors, empty passwords, or a confirmation mismatch.
pub fn obtain_password(confirm: bool, password_file: Option<&Path>) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(path) = password_file {
        return read_password_from_file(path);
    }

    let first = Zeroizing::new(
        rpassword::prompt_password("Password: ").context("reading password from terminal")?,
    );
    if confirm {
        let second = Zeroizing::new(
            rpassword::prompt_password("Confirm password: ")
                .context("reading password from terminal")?,
        );
        if first.as_bytes().ct_eq(second.as_bytes()).unwrap_u8() != 1 {
            bail!("passwords do not match");
        }
    }
    if first.is_empty() {
        bail!("password must not be empty");
    }
    Ok(Zeroizing::new(first.as_bytes().to_vec()))
}
