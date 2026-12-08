//! Errors for the manual PGP paste tool.
//!
//! Every failure mode has its own variant and its own plain sentence. The
//! messages never carry key material, plaintext, passphrases or raw parser
//! dumps of the secret key, and a failure never yields partial plaintext: the
//! text is built into a local buffer and discarded unless the whole message
//! verified.

use std::fmt;

/// A refusal or failure from [`crate::encrypt_text`] / [`crate::decrypt_text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgpError {
    /// The plaintext is over this tool's size limit.
    PlaintextTooLarge { len: usize, limit: usize },
    /// The armored input or the secret key is over this tool's size limit.
    InputTooLarge {
        what: &'static str,
        len: usize,
        limit: usize,
    },
    /// No recipient key was supplied.
    NoRecipientKeys,
    /// The input has no `-----BEGIN PGP MESSAGE-----` line at all.
    NotArmored,
    /// The input has a BEGIN line but no matching END line.
    TruncatedArmor,
    /// The armored block is present but cannot be decoded (bad base64, a
    /// non-canonical trailing group, or a packet stream that does not parse).
    /// A CRC24 mismatch is [`PgpError::ArmorChecksumMismatch`], not this.
    MalformedArmor { detail: String },
    /// The armor block carries a CRC24 footer (RFC 4880 §6.1 / RFC 9580 §6.2)
    /// that does not match the block's own contents. `expected` is the value the
    /// footer claims; `actual` is the value computed here over the decoded body.
    /// A mismatch means a character in the copied block is wrong — or the footer
    /// was edited. This is a copy-detector, **not** authentication.
    ArmorChecksumMismatch { expected: u32, actual: u32 },
    /// The secret-key box does not hold an ASCII-armored private key block.
    NotASecretKey { detail: String },
    /// The key could not be parsed, or its own self-signatures do not verify.
    MalformedKey { detail: String },
    /// The recipient certificate has no key that can encrypt.
    NoEncryptionKey,
    /// The key uses an algorithm this build does not offer for encryption.
    UnsupportedAlgorithm { detail: String },
    /// The armored block is not a message encrypted to a public key.
    NotPublicKeyEncrypted,
    /// The message is not encrypted to the supplied secret key.
    WrongKey,
    /// A session key was addressed to this key, but the key did not unlock —
    /// the passphrase is wrong, or the secret-key packet is damaged.
    KeyDidNotUnlock { detail: String },
    /// The message authenticated as damaged: a tampered, truncated or
    /// re-ordered ciphertext fails the integrity check.
    AuthenticationFailed,
    /// The decrypted payload is not valid UTF-8 text.
    NotUtf8,
    /// Anything else rpgp reported that is not one of the above.
    Other { detail: String },
}

impl fmt::Display for PgpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlaintextTooLarge { len, limit } => write!(
                f,
                "the text is {len} bytes, over this tool's {limit}-byte limit for a pasted \
                 message; shorten it or encrypt a file instead"
            ),
            Self::InputTooLarge { what, len, limit } => write!(
                f,
                "the {what} is {len} bytes, over this tool's {limit}-byte limit"
            ),
            Self::NoRecipientKeys => write!(
                f,
                "no recipient key: supply at least one ASCII-armored public key (you can list \
                 your own key as well, to keep a readable copy)"
            ),
            Self::NotArmored => write!(
                f,
                "this is not an ASCII-armored OpenPGP message: no `-----BEGIN PGP MESSAGE-----` \
                 line was found. Copy the whole block, including that line, and paste it again"
            ),
            Self::TruncatedArmor => write!(
                f,
                "the armored block is incomplete: it has a `-----BEGIN PGP MESSAGE-----` line but \
                 no matching `-----END PGP MESSAGE-----` line. The copy was cut short"
            ),
            Self::MalformedArmor { detail } => write!(
                f,
                "the armored block is damaged and cannot be decoded: {detail}. Nothing was \
                 decrypted"
            ),
            Self::ArmorChecksumMismatch { expected, actual } => write!(
                f,
                "the armored block is damaged: its CRC24 footer says {expected:06X} but the \
                 block's contents hash to {actual:06X}, so a character in the copied block is \
                 wrong. Nothing was decrypted. (This checksum is a copy-detector, not \
                 authentication)"
            ),
            Self::NotASecretKey { detail } => write!(
                f,
                "the key box does not hold an ASCII-armored secret key \
                 (`-----BEGIN PGP PRIVATE KEY BLOCK-----`): {detail}"
            ),
            Self::MalformedKey { detail } => {
                write!(f, "the key cannot be used: {detail}")
            }
            Self::NoEncryptionKey => write!(
                f,
                "this key cannot encrypt: it has no encryption-capable subkey (its subkeys are \
                 signing-only or it has none). Nothing was encrypted"
            ),
            Self::UnsupportedAlgorithm { detail } => write!(
                f,
                "this key uses an algorithm this build does not offer for encryption: {detail}. \
                 Nothing was encrypted"
            ),
            Self::NotPublicKeyEncrypted => write!(
                f,
                "this block is not a message encrypted to a public key: it carries no public-key \
                 encrypted session key packet (it may be password-encrypted, or not encrypted at \
                 all). This tool decrypts only messages encrypted to a public key"
            ),
            Self::WrongKey => write!(
                f,
                "this message was not encrypted to the supplied secret key. Check that the pasted \
                 secret key is the one matching the recipient fingerprint, then try again"
            ),
            Self::KeyDidNotUnlock { detail } => write!(
                f,
                "the message is addressed to this key, but the key did not unlock: {detail}. The \
                 passphrase is wrong (or the secret-key block is damaged). Nothing was decrypted"
            ),
            Self::AuthenticationFailed => write!(
                f,
                "the message failed its integrity check: the ciphertext was modified, truncated \
                 or is not the message that was encrypted. Nothing was decrypted"
            ),
            Self::NotUtf8 => write!(
                f,
                "the decrypted payload is not valid UTF-8 text, so this text tool cannot show it \
                 (the message decrypted, but it is binary data)"
            ),
            Self::Other { detail } => write!(f, "the OpenPGP operation failed: {detail}"),
        }
    }
}

impl std::error::Error for PgpError {}

impl PgpError {
    /// A short, stable machine-readable tag per failure mode. Used by the CLI's
    /// exit-code mapping and by the tests that assert the modes stay distinct.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::PlaintextTooLarge { .. } => "plaintext-too-large",
            Self::InputTooLarge { .. } => "input-too-large",
            Self::NoRecipientKeys => "no-recipient-keys",
            Self::NotArmored => "not-armored",
            Self::TruncatedArmor => "truncated-armor",
            Self::MalformedArmor { .. } => "malformed-armor",
            Self::ArmorChecksumMismatch { .. } => "armor-checksum-mismatch",
            Self::NotASecretKey { .. } => "not-a-secret-key",
            Self::MalformedKey { .. } => "malformed-key",
            Self::NoEncryptionKey => "no-encryption-key",
            Self::UnsupportedAlgorithm { .. } => "unsupported-algorithm",
            Self::NotPublicKeyEncrypted => "not-public-key-encrypted",
            Self::WrongKey => "wrong-key",
            Self::KeyDidNotUnlock { .. } => "key-did-not-unlock",
            Self::AuthenticationFailed => "authentication-failed",
            Self::NotUtf8 => "not-utf8",
            Self::Other { .. } => "other",
        }
    }
}
