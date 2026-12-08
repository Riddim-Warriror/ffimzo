//! # ffimzo-pgp — the manual PGP paste tool's core
//!
//! Paste a message you copied out of webmail, give it an ASCII-armored public
//! key, get an ASCII-armored `PGP MESSAGE` block back to paste into the mail.
//! And the reverse. That is the whole surface.
//!
//! It is a **text transformer**. It has no mail transport, no key discovery, no
//! address book, no key generation, no signing and no key store, and it makes
//! **no network call at any point** — at build time or at run time.
//!
//! ## What this actually does
//!
//! OpenPGP is *hybrid* encryption: a one-off symmetric session key encrypts the
//! message, and that session key is wrapped once per recipient with the
//! recipient's public key. [`encrypt_text`] performs exactly that, for one or
//! more recipient certificates at once (listing your own key is how you keep a
//! readable copy — there is no separate "encrypt to self" switch).
//! [`decrypt_text`] unwraps the session key with one secret key and reads the
//! message back.
//!
//! ## What this does not do
//!
//! * It cannot tell you that a key belongs to the person you think it does. It
//!   shows the fingerprint and the user ID **as written in the key**, and
//!   nothing more. Confirming a fingerprint is an out-of-band act: compare it
//!   against a value you obtained by some other channel.
//! * It does not hide metadata. A message header still names the recipient key
//!   ID, the timestamp, the algorithm choices, and the exact length of the
//!   message — the encryption protects the text, not the fact that a message
//!   was sent or how big it was.
//! * It does not transport the message, it does not add forward secrecy
//!   (a stolen secret key decrypts every message ever sent to it), and it does
//!   not verify signatures: it makes no claim about who *wrote* a message.
//!
//! ## Fail closed
//!
//! A malformed block, a truncated block, a tampered ciphertext, a key that
//! cannot encrypt or a passphrase that does not unlock the key produce a
//! specific [`PgpError`] and no plaintext. On decryption the text is assembled
//! in a local buffer and is returned only when the whole message has been read
//! *and* its integrity check has passed; a failure anywhere discards the
//! buffer.
//!
//! ## Secret keys
//!
//! The secret key and its passphrase live in memory only. This crate writes no
//! file, no temporary file, no cache and no log, and it never formats key
//! material into an error message. The plaintext buffer is zeroized after the
//! text is built.

#![forbid(unsafe_code)]

mod error;

pub use error::PgpError;

use std::collections::BTreeMap;
use std::io::BufReader;

use pgp::armor::DearmorOptions;
use pgp::composed::{
    ArmorOptions, Deserializable, Message, MessageBuilder, SignedPublicKey, SignedSecretKey,
};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{EcdhPublicParams, KeyDetails, KeyId, Password, PublicParams};
use zeroize::Zeroizing;

/// Longest plaintext this tool accepts, in bytes (4 MiB).
///
/// Chosen so a pasted message stays comfortably inside a mail body once
/// armored, and so the work is bounded: a paste tool must not hang the window
/// on a 500 MiB clipboard accident. A longer message is refused with a clear
/// error rather than truncated.
pub const MAX_PLAINTEXT_BYTES: usize = 4 * 1024 * 1024;

/// Longest armored block accepted on the decrypt path, in bytes (8 MiB).
///
/// Greater than [`MAX_PLAINTEXT_BYTES`] because armoring costs about a third
/// more, plus headers and line breaks.
pub const MAX_ARMORED_BYTES: usize = 8 * 1024 * 1024;

/// Longest ASCII-armored key block accepted, in bytes (1 MiB).
pub const MAX_KEY_BYTES: usize = 1024 * 1024;

/// The symmetric algorithm this tool encrypts with: AES-256 in a v1
/// integrity-protected data packet (`SEIPDv1`, RFC 9580 §5.13), the form every
/// current OpenPGP implementation reads.
const SESSION_ALGORITHM: SymmetricKeyAlgorithm = SymmetricKeyAlgorithm::AES256;

/// Public-key algorithms this tool offers **for encryption**.
///
/// Deliberately a short, explicit list rather than "whatever the library
/// happens to accept": every entry here is exercised by a committed GnuPG
/// interop fixture, and the list is the whole of what the compatibility
/// sentence covers. Anything else is refused by name.
const OFFERED_ENCRYPTION_ALGORITHMS: [PublicKeyAlgorithm; 4] = [
    PublicKeyAlgorithm::RSA,
    PublicKeyAlgorithm::RSAEncrypt,
    PublicKeyAlgorithm::ECDH,
    PublicKeyAlgorithm::X25519,
];

/// Armor header lines to put in the output block.
///
/// Empty by default. **Decision (recorded):** this tool writes **no**
/// `Version:` header. An armor header is optional (RFC 9580 §6.2), it carries
/// no information the recipient needs, and a `Version: ffimzo` line would only
/// fingerprint the sender's tooling to anyone who reads the mail — the same
/// reason the tool writes no other identifying header. A caller that wants one
/// can add it with [`Headers::version`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(Vec<(String, String)>);

impl Headers {
    /// No armor headers at all — the default, and what the CLI and GUI use.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// A single `Version: <value>` armor header.
    #[must_use]
    pub fn version(value: &str) -> Self {
        let mut headers = Self::default();
        headers.insert("Version", value);
        headers
    }

    /// Append one header line.
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.0.push((name.into(), value.into()));
        self
    }

    /// Whether any header line is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The rpgp armor header map for these lines.
    fn as_map(&self) -> BTreeMap<String, Vec<String>> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, value) in &self.0 {
            map.entry(name.clone()).or_default().push(value.clone());
        }
        map
    }
}

/// A key's identity as this tool can read it out of the key itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// The primary key fingerprint: 40 uppercase hex digits in groups of four
    /// (a v4 key), or the longer form a newer key version defines.
    pub fingerprint: String,
    /// The primary user ID string, exactly as the key carries it.
    pub user_id: Option<String>,
    /// The algorithm of the key that would be used to encrypt.
    pub encryption_algorithm: Option<String>,
    /// Whether this key has any key that can encrypt to.
    pub can_encrypt: bool,
}

/// The text recovered from an armored message, with the identity of the key
/// that was used to read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decrypted {
    /// The plaintext, byte-for-byte as it was encrypted (line endings and all).
    pub text: String,
    /// The fingerprint of the **primary key** of the secret key that was
    /// supplied — 40 uppercase hex digits in groups of four for a v4 key. This
    /// is the value to compare out of band; see the module note.
    pub key_fingerprint: String,
    /// The primary user ID of that key, exactly as the key carries it.
    pub key_user_id: Option<String>,
}

/// Encrypt `plaintext` to every certificate in `recipient_keys` and return one
/// complete ASCII-armored `PGP MESSAGE` block, ready to paste.
///
/// Each entry of `recipient_keys` is a whole ASCII-armored public key block
/// (`-----BEGIN PGP PUBLIC KEY BLOCK-----`); a block holding several
/// certificates registers every one of them. Listing one's own key in the same
/// list is how encrypt-to-self works.
///
/// The plaintext is placed in a literal data packet **unchanged**: the line
/// endings you paste are the line endings that come back out, and the bytes a
/// recipient decrypts are the bytes that were encrypted.
///
/// The returned armor uses CRLF line endings and 64-column base64, the
/// conventional form (and the form GnuPG emits), with the CRC24 footer.
///
/// # Errors
///
/// See [`PgpError`]. Nothing is encrypted and nothing is written when a key is
/// missing, unparsable, signing-only, or uses an algorithm this build does not
/// offer.
pub fn encrypt_text(
    plaintext: &str,
    recipient_keys: &[&str],
    armor_headers: &Headers,
) -> Result<String, PgpError> {
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(PgpError::PlaintextTooLarge {
            len: plaintext.len(),
            limit: MAX_PLAINTEXT_BYTES,
        });
    }
    if recipient_keys.is_empty() {
        return Err(PgpError::NoRecipientKeys);
    }

    // Parse and screen every recipient key before any encryption starts, so a
    // bad second key cannot leave a half-built message behind.
    let mut recipients = Vec::new();
    for armored in recipient_keys {
        if armored.len() > MAX_KEY_BYTES {
            return Err(PgpError::InputTooLarge {
                what: "recipient key",
                len: armored.len(),
                limit: MAX_KEY_BYTES,
            });
        }
        recipients.extend(parse_public_keys(armored)?);
    }
    if recipients.is_empty() {
        return Err(PgpError::MalformedKey {
            detail: "the input holds no public key block".to_string(),
        });
    }

    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("", plaintext.as_bytes().to_vec())
        .seipd_v1(&mut rng, SESSION_ALGORITHM);

    for (index, cert) in recipients.iter().enumerate() {
        let subkey = select_encryption_key(cert)?;
        builder
            .encrypt_to_key(&mut rng, subkey)
            .map_err(|err| classify_encrypt_error(err, index))?;
    }

    let headers = armor_headers.as_map();
    let armor = builder
        .to_armored_string(
            &mut rng,
            ArmorOptions {
                headers: if headers.is_empty() {
                    None
                } else {
                    Some(&headers)
                },
                include_checksum: true,
            },
        )
        .map_err(|err| PgpError::Other {
            detail: err.to_string(),
        })?;

    Ok(armor_with_crlf(&armor))
}

/// Decrypt an armored `PGP MESSAGE` block with one ASCII-armored secret key.
///
/// `passphrase` is the secret key's own passphrase; `None` means the key is
/// stored unencrypted (`gpg --passphrase ''` / `%no-protection`).
///
/// # Errors
///
/// Every failure is a distinct [`PgpError`] and yields no plaintext — a wrong
/// key, a wrong passphrase, a truncated copy, a damaged or tampered armored
/// block, a message that is not encrypted to a public key, and a non-UTF-8
/// payload all report differently.
pub fn decrypt_text(
    armored: &str,
    secret_key: &str,
    passphrase: Option<&str>,
) -> Result<Decrypted, PgpError> {
    if armored.len() > MAX_ARMORED_BYTES {
        return Err(PgpError::InputTooLarge {
            what: "armored message",
            len: armored.len(),
            limit: MAX_ARMORED_BYTES,
        });
    }
    if secret_key.len() > MAX_KEY_BYTES {
        return Err(PgpError::InputTooLarge {
            what: "secret key",
            len: secret_key.len(),
            limit: MAX_KEY_BYTES,
        });
    }

    // Screen the armor envelope before handing anything to the parser, so the
    // three "the copy went wrong" cases report separately from a decrypt
    // failure: no BEGIN line, a BEGIN line with no END line, and a block that
    // is present but does not decode.
    check_armor_envelope(armored, "PGP MESSAGE")?;
    check_armor_crc24(armored, "PGP MESSAGE")?;

    let secret = parse_secret_key(secret_key)?;
    secret
        .verify_bindings()
        .map_err(|err| PgpError::MalformedKey {
            detail: format!("the key's own self-signatures do not verify ({err})"),
        })?;

    // rpgp 0.21.1's own CRC24 check (`enable_crc24_check`) rejects valid armor
    // (see [`check_armor_crc24`]), so it is left off and this crate's check above
    // is the one that runs.
    let message = Message::from_armor_with_options(
        BufReader::new(armored.as_bytes()),
        DearmorOptions::default().set_limit(MAX_ARMORED_BYTES),
    )
    .map(|(message, _headers)| message)
    .map_err(|err| classify_message_parse_error(err, armored))?;

    if !message.is_encrypted() {
        return Err(PgpError::NotPublicKeyEncrypted);
    }

    match addressed_to(&message, &secret) {
        Addressed::NoPublicKeyPacket => return Err(PgpError::NotPublicKeyEncrypted),
        Addressed::No => return Err(PgpError::WrongKey),
        Addressed::Yes => {}
    }

    let password = Password::from(passphrase.unwrap_or(""));
    let mut message = message
        .decrypt(&password, &secret)
        .map_err(classify_decrypt_error)?;

    if message.is_compressed() {
        message = message.decompress().map_err(|err| PgpError::Other {
            detail: format!("the message could not be decompressed ({err})"),
        })?;
    }

    // Read into a local buffer and only then build the text: a failure anywhere
    // here (the integrity check runs as the protected data is read) discards
    // the buffer and no plaintext is ever returned.
    let mut buffer = Zeroizing::new(Vec::new());
    std::io::Read::read_to_end(&mut message, &mut buffer)
        .map_err(|_| PgpError::AuthenticationFailed)?;

    let text = String::from_utf8(buffer.to_vec()).map_err(|_| PgpError::NotUtf8)?;
    drop(buffer);

    Ok(Decrypted {
        text,
        key_fingerprint: format_fingerprint(&secret.primary_key),
        key_user_id: primary_user_id(&secret),
    })
}

/// Read a key's identity out of the key itself, for a fingerprint readout.
///
/// # Errors
///
/// A block that is not a public key, or that does not parse.
pub fn describe_public_key(armored: &str) -> Result<KeyInfo, PgpError> {
    if armored.len() > MAX_KEY_BYTES {
        return Err(PgpError::InputTooLarge {
            what: "recipient key",
            len: armored.len(),
            limit: MAX_KEY_BYTES,
        });
    }
    let keys = parse_public_keys(armored)?;
    let cert = keys.first().ok_or_else(|| PgpError::MalformedKey {
        detail: "the input holds no public key block".to_string(),
    })?;
    let algorithm = select_encryption_key(cert)
        .ok()
        .map(|key| format!("{:?}", key.algorithm()));
    Ok(KeyInfo {
        fingerprint: format_fingerprint(cert),
        user_id: primary_user_id(cert),
        can_encrypt: algorithm.is_some(),
        encryption_algorithm: algorithm,
    })
}

/// The full fingerprint, uppercase hex in groups of four (`ABCD 1234 ...`).
#[must_use]
pub fn format_fingerprint<K: KeyDetails>(key: &K) -> String {
    let hex = format!("{:X}", key.fingerprint());
    let mut out = String::with_capacity(hex.len() + hex.len() / 4);
    for (index, group) in hex.as_bytes().chunks(4).enumerate() {
        if index > 0 {
            out.push(' ');
        }
        // `hex` is ASCII by construction.
        out.push_str(std::str::from_utf8(group).unwrap_or_default());
    }
    out
}

// ---------------------------------------------------------------------------
// internals
// ---------------------------------------------------------------------------

enum Addressed {
    /// The message carries no public-key encrypted session key packet at all.
    NoPublicKeyPacket,
    /// It carries session-key packets, but none addressed to this key.
    No,
    /// At least one session-key packet is addressed to this key.
    Yes,
}

/// Whether the message's session-key packets name any key of `secret`.
///
/// This is a comparison of the key IDs (or, for a v6 session-key packet, the
/// fingerprint) the sender recorded — it is what lets a wrong key and a wrong
/// passphrase be reported differently. It is not an authentication of anything.
fn addressed_to(message: &Message<'_>, secret: &SignedSecretKey) -> Addressed {
    let Message::Encrypted { esk, .. } = message else {
        return Addressed::NoPublicKeyPacket;
    };

    let mut saw_pkesk = false;
    for packet in esk {
        let pgp::composed::Esk::PublicKeyEncryptedSessionKey(pkesk) = packet else {
            continue;
        };
        saw_pkesk = true;
        match pkesk {
            pgp::packet::PublicKeyEncryptedSessionKey::V3 { id, .. } => {
                // An all-zero ID is the anonymous-recipient wildcard: it could
                // be ours, so it is never reported as "not addressed to you".
                if *id == KeyId::WILDCARD
                    || *id == secret.primary_key.legacy_key_id()
                    || secret
                        .secret_subkeys
                        .iter()
                        .any(|subkey| *id == subkey.legacy_key_id())
                {
                    return Addressed::Yes;
                }
            }
            pgp::packet::PublicKeyEncryptedSessionKey::V6 { fingerprint, .. } => {
                let Some(fingerprint) = fingerprint else {
                    return Addressed::Yes;
                };
                if *fingerprint == secret.primary_key.fingerprint()
                    || secret
                        .secret_subkeys
                        .iter()
                        .any(|subkey| *fingerprint == subkey.fingerprint())
                {
                    return Addressed::Yes;
                }
            }
            pgp::packet::PublicKeyEncryptedSessionKey::Other { .. } => {
                // An unknown session-key packet version: do not claim a mismatch.
                return Addressed::Yes;
            }
        }
    }

    if saw_pkesk {
        Addressed::No
    } else {
        Addressed::NoPublicKeyPacket
    }
}

/// Parse every certificate in an armored public-key block.
fn parse_public_keys(armored: &str) -> Result<Vec<SignedPublicKey>, PgpError> {
    let trimmed = armored.trim_start();
    if trimmed.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----") {
        return Err(PgpError::MalformedKey {
            detail: "that is a private key block; the recipient box takes a public key".to_string(),
        });
    }
    if !trimmed.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return Err(PgpError::MalformedKey {
            detail: "no `-----BEGIN PGP PUBLIC KEY BLOCK-----` line found".to_string(),
        });
    }
    let (keys, _headers) =
        SignedPublicKey::from_string_many(armored).map_err(|err| PgpError::MalformedKey {
            detail: format!("it does not parse as an OpenPGP certificate ({err})"),
        })?;
    let mut out = Vec::new();
    for key in keys {
        let key = key.map_err(|err| PgpError::MalformedKey {
            detail: format!("it does not parse as an OpenPGP certificate ({err})"),
        })?;
        key.verify_bindings()
            .map_err(|err| PgpError::MalformedKey {
                detail: format!("the key's own self-signatures do not verify ({err})"),
            })?;
        out.push(key);
    }
    Ok(out)
}

/// Parse the one secret key the user pasted.
fn parse_secret_key(armored: &str) -> Result<SignedSecretKey, PgpError> {
    let trimmed = armored.trim_start();
    if !trimmed.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----") {
        return Err(PgpError::NotASecretKey {
            detail: "no `-----BEGIN PGP PRIVATE KEY BLOCK-----` line found".to_string(),
        });
    }
    SignedSecretKey::from_string(armored)
        .map(|(key, _headers)| key)
        .map_err(|err| PgpError::NotASecretKey {
            detail: format!("the block does not parse as an OpenPGP secret key ({err})"),
        })
}

/// The key of `cert` that would be used to encrypt: the first encryption-capable
/// subkey, else the primary key if it can encrypt.
fn select_encryption_key(
    cert: &SignedPublicKey,
) -> Result<&pgp::composed::SignedPublicSubKey, PgpError> {
    match cert
        .public_subkeys
        .iter()
        .find(|subkey| subkey.algorithm().can_encrypt())
    {
        Some(subkey) => {
            check_offered(subkey)?;
            Ok(subkey)
        }
        // No encryption-capable subkey. A primary key that could encrypt on its
        // own is still not used: OpenPGP practice is to encrypt to a subkey, and
        // a certificate that offers none is refused rather than silently
        // encrypted to a key the recipient may have revoked for encryption.
        None => Err(PgpError::NoEncryptionKey),
    }
}

/// Refuse a key this build does not offer for encryption.
///
/// Two screens: the public-key algorithm has to be one this tool offers, and an
/// ECDH key has to be on a curve the offered set covers.
fn check_offered<K: KeyDetails>(key: &K) -> Result<(), PgpError> {
    let algorithm = key.algorithm();
    if !OFFERED_ENCRYPTION_ALGORITHMS.contains(&algorithm) {
        return Err(PgpError::UnsupportedAlgorithm {
            detail: format!(
                "{algorithm:?} is not one of the algorithms this tool offers for encryption \
                 (RSA, ECDH on Curve25519 and the NIST curves, or X25519)"
            ),
        });
    }
    if let PublicParams::ECDH(params) = key.public_params() {
        if offered_curve_name(params).is_none() {
            return Err(PgpError::UnsupportedAlgorithm {
                detail: format!(
                    "ECDH on this curve is not offered by this tool (only Curve25519 and the \
                     NIST P-256/P-384/P-521 curves are): {}",
                    ecdh_curve_label(params)
                ),
            });
        }
    }
    Ok(())
}

/// `Some(name)` when this ECDH key is on a curve the tool offers.
fn offered_curve_name(params: &EcdhPublicParams) -> Option<&'static str> {
    match params {
        EcdhPublicParams::Curve25519Legacy { .. } => Some("Curve25519"),
        EcdhPublicParams::P256 { .. } => Some("NIST P-256"),
        EcdhPublicParams::P384 { .. } => Some("NIST P-384"),
        EcdhPublicParams::P521 { .. } => Some("NIST P-521"),
        _ => None,
    }
}

/// A curve label safe to put in a message: no key material, no `Debug` dump.
fn ecdh_curve_label(params: &EcdhPublicParams) -> &'static str {
    match params {
        EcdhPublicParams::Curve25519Legacy { .. } => "Curve25519",
        EcdhPublicParams::P256 { .. } => "NIST P-256",
        EcdhPublicParams::P384 { .. } => "NIST P-384",
        EcdhPublicParams::P521 { .. } => "NIST P-521",
        EcdhPublicParams::Brainpool256 { .. } => "brainpoolP256r1",
        EcdhPublicParams::Brainpool384 { .. } => "brainpoolP384r1",
        EcdhPublicParams::Brainpool512 { .. } => "brainpoolP512r1",
        EcdhPublicParams::Unsupported { .. } => "an unrecognised curve",
    }
}

/// The armor envelope checks that run before any parsing.
fn check_armor_envelope(input: &str, block: &str) -> Result<(), PgpError> {
    let begin = format!("-----BEGIN {block}-----");
    let end = format!("-----END {block}-----");
    if !input.lines().any(|line| line.trim_end() == begin) {
        return Err(PgpError::NotArmored);
    }
    if !input.lines().any(|line| line.trim_end() == end) {
        return Err(PgpError::TruncatedArmor);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Armor integrity — the CRC24 footer (RFC 4880 §6.1 / RFC 9580 §6.2)
// ---------------------------------------------------------------------------

/// The standard OpenPGP CRC24 (RFC 4880 §6.1, carried forward by RFC 9580 §6.2)
/// of `data`.
///
/// The polynomial is `0x1864CFB` with the initial value `0xB704CE`, taken over
/// the *binary* data an armored block encodes (not over the base64 text), and
/// truncated to 24 bits. It is the value an armor footer holds.
#[must_use]
pub fn crc24(data: &[u8]) -> u32 {
    const CRC24_INIT: u32 = 0x00B7_04CE;
    const CRC24_POLY: u32 = 0x0186_4CFB;
    let mut crc = CRC24_INIT;
    for &octet in data {
        crc ^= u32::from(octet) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Decode standard-alphabet base64 (RFC 4648 §4), ignoring ASCII whitespace.
///
/// `None` on a character outside the alphabet, data after padding, or a
/// non-canonical trailing group. It exists for the armor CRC24 pre-check; the
/// OpenPGP parser has its own decoder and this one does not replace it.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn sextet(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut saw_pad = false;
    for &c in input.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return None; // data after padding is not base64
        }
        acc = (acc << 6) | sextet(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    // A single leftover sextet is not a whole group; any leftover bits must be
    // zero padding.
    if bits >= 6 || (bits > 0 && acc & ((1 << bits) - 1) != 0) {
        return None;
    }
    Some(out)
}

/// Verify an armored block's CRC24 footer, when it has one, before the block is
/// handed to the OpenPGP parser.
///
/// rpgp 0.21.1 ships a CRC24 check (`DearmorOptions::enable_crc24_check`) that
/// **rejects valid armor**: `Dearmor::read_body` accumulates the running CRC in
/// a *copy* of its inherently `Copy` hasher and then drops it, so the value it
/// compares is always the initial `0xB704CE`. That is why the option is off and
/// this pre-check exists instead.
///
/// A block with no footer is accepted — the footer is optional (RFC 9580 §6.2).
/// A footer that is present but does not match is
/// [`PgpError::ArmorChecksumMismatch`], which is the failure the deliberately
/// corrupted-footer test proves is reachable.
///
/// This is a copy-detector, not authentication: it catches a transcription
/// error, and anyone who can change the block can also recompute the footer.
fn check_armor_crc24(armored: &str, block: &str) -> Result<(), PgpError> {
    let begin = format!("-----BEGIN {block}-----");
    let end = format!("-----END {block}-----");

    let mut inside = false;
    let mut in_headers = true;
    let mut body = String::new();
    let mut footer: Option<&str> = None;

    for line in armored.lines() {
        let line = line.trim_end();
        if !inside {
            if line == begin {
                inside = true;
            }
            continue;
        }
        if line == end {
            break;
        }
        // The optional armor headers run from the BEGIN line to the first blank
        // line (RFC 9580 §6.2), and always contain a `:`.
        if in_headers {
            if line.is_empty() {
                in_headers = false;
                continue;
            }
            if line.contains(':') {
                continue;
            }
            in_headers = false; // no blank separator: treat this as the body
        }
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('=') {
            footer = Some(rest.trim());
            continue;
        }
        if footer.is_some() {
            // Data after the checksum line is a shape this pre-check does not
            // model: hand the whole block to the parser's own error instead of
            // inventing a verdict.
            return Ok(());
        }
        body.push_str(line);
    }

    let Some(footer) = footer else {
        return Ok(()); // no CRC24 footer: nothing to check
    };

    let Some(decoded) = base64_decode(&body) else {
        return Ok(()); // not decodable here: the parser reports it
    };
    let expected_bytes = base64_decode(footer).filter(|bytes| bytes.len() == 3);
    let Some(expected_bytes) = expected_bytes else {
        return Err(PgpError::MalformedArmor {
            detail: "the armor's CRC24 footer is not a base64-encoded 24-bit value".to_string(),
        });
    };
    let expected = u32::from(expected_bytes[0]) << 16
        | u32::from(expected_bytes[1]) << 8
        | u32::from(expected_bytes[2]);
    let actual = crc24(&decoded);
    if expected != actual {
        return Err(PgpError::ArmorChecksumMismatch { expected, actual });
    }
    Ok(())
}

/// Map a message-parse failure to the right failure mode.
///
/// A CRC24 mismatch never reaches here: [`check_armor_crc24`] runs first and
/// reports it as [`PgpError::ArmorChecksumMismatch`].
fn classify_message_parse_error(err: pgp::errors::Error, armored: &str) -> PgpError {
    let detail = err.to_string();
    if detail.contains("unexpected block type") {
        return PgpError::NotArmored;
    }
    if armored.contains("-----END PGP MESSAGE-----") {
        PgpError::MalformedArmor { detail }
    } else {
        PgpError::TruncatedArmor
    }
}

/// Map an encryption failure to a refusal that names the reason.
fn classify_encrypt_error(err: pgp::errors::Error, recipient_index: usize) -> PgpError {
    let detail = err.to_string();
    let lower = detail.to_lowercase();
    if lower.contains("unsupported") || lower.contains("elliptic") || lower.contains("curve") {
        return PgpError::UnsupportedAlgorithm {
            detail: format!(
                "recipient {} could not be encrypted to: {detail}",
                recipient_index + 1
            ),
        };
    }
    PgpError::Other { detail }
}

/// Map a session-key failure to the wrong-key / wrong-passphrase split.
fn classify_decrypt_error(err: pgp::errors::Error) -> PgpError {
    match err {
        pgp::errors::Error::MissingKey => PgpError::KeyDidNotUnlock {
            detail: "the session key could not be unwrapped".to_string(),
        },
        other => {
            let detail = other.to_string();
            if detail.to_lowercase().contains("unsupported") {
                return PgpError::UnsupportedAlgorithm { detail };
            }
            PgpError::KeyDidNotUnlock { detail }
        }
    }
}

/// The primary user ID string of a key, as the key carries it.
fn primary_user_id<K: SignedKeyDetailsUser>(key: &K) -> Option<String> {
    key.users_first_id()
}

/// Small shim so both `SignedPublicKey` and `SignedSecretKey` can report their
/// first user ID without a glob import of their shared details type.
pub(crate) trait SignedKeyDetailsUser {
    fn users_first_id(&self) -> Option<String>;
}

impl SignedKeyDetailsUser for SignedPublicKey {
    fn users_first_id(&self) -> Option<String> {
        self.details
            .users
            .first()
            .and_then(|user| user.id.as_str().map(str::to_string))
    }
}

impl SignedKeyDetailsUser for SignedSecretKey {
    fn users_first_id(&self) -> Option<String> {
        self.details
            .users
            .first()
            .and_then(|user| user.id.as_str().map(str::to_string))
    }
}

/// Rewrite an armored block with CRLF line endings, as armor conventionally
/// uses (and as GnuPG emits), ensuring a final line break.
fn armor_with_crlf(armor: &str) -> String {
    let normalized = armor.replace("\r\n", "\n");
    let mut out = normalized.replace('\n', "\r\n");
    if !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    out
}
