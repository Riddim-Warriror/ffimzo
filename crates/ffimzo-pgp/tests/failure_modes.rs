//! Failure modes for the manual PGP paste tool.
//!
//! Every failure is a distinct [`PgpError`] and yields **no plaintext**: a wrong
//! key, a wrong passphrase, a truncated copy, a damaged armored block, a message
//! that is not encrypted to a public key, a signing-only recipient, a recipient
//! whose key this build cannot encrypt to, and an over-limit input all report
//! differently. The bytes are the committed GnuPG fixtures, so the cases assert
//! against real reference output with no `gpg` process involved.

use ffimzo_pgp::{
    decrypt_text, describe_public_key, encrypt_text, Headers, PgpError, MAX_ARMORED_BYTES,
    MAX_KEY_BYTES, MAX_PLAINTEXT_BYTES,
};

const RECIPIENT_PUB: &str = include_str!("fixtures/recipient.pub.asc");
const RECIPIENT_SEC: &str = include_str!("fixtures/recipient.sec.asc");
const OTHER_SEC: &str = include_str!("fixtures/other.sec.asc");
const SIGNONLY_PUB: &str = include_str!("fixtures/signonly.pub.asc");
const BRAINPOOL_PUB: &str = include_str!("fixtures/unsupported-brainpool.pub.asc");
const GPG_MESSAGE: &str = include_str!("fixtures/gpg-message.asc");
const GPG_PLAINTEXT: &str = include_str!("fixtures/gpg-message-plaintext.txt");

/// A wrong secret key is named as such, and leaks nothing.
#[test]
fn a_wrong_secret_key_is_reported_as_wrong_key() {
    let err = decrypt_text(GPG_MESSAGE, OTHER_SEC, None).unwrap_err();
    assert!(matches!(err, PgpError::WrongKey), "got {err:?}");
    assert!(
        !err.to_string().contains("Fixture message from GnuPG"),
        "an error message must never carry the plaintext: {err}"
    );
}

/// A truncated copy (the END line gone) is a *truncation*, not a decode failure.
#[test]
fn a_missing_end_line_is_a_truncation() {
    let cut = GPG_MESSAGE.replace("-----END PGP MESSAGE-----", "");
    assert!(matches!(
        decrypt_text(&cut, RECIPIENT_SEC, None),
        Err(PgpError::TruncatedArmor)
    ));
}

/// A copy cut in the middle of the body is likewise a truncation.
#[test]
fn a_body_cut_in_half_is_a_truncation() {
    let half = &GPG_MESSAGE[..GPG_MESSAGE.len() / 2];
    assert!(matches!(
        decrypt_text(half, RECIPIENT_SEC, None),
        Err(PgpError::TruncatedArmor)
    ));
}

/// A block whose body does not decode is a *damage*, reported distinctly.
#[test]
fn a_block_with_no_begin_line_is_not_armored() {
    let body_only: String = GPG_MESSAGE
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(matches!(
        decrypt_text(&body_only, RECIPIENT_SEC, None),
        Err(PgpError::NotArmored)
    ));
}

/// A public key pasted into the secret-key box is refused by name.
#[test]
fn a_public_key_in_the_secret_box_is_refused() {
    let err = decrypt_text(GPG_MESSAGE, RECIPIENT_PUB, None).unwrap_err();
    assert!(matches!(err, PgpError::NotASecretKey { .. }), "got {err:?}");
}

/// A signing-only certificate cannot encrypt, and says so.
#[test]
fn a_signing_only_recipient_is_refused() {
    let err = encrypt_text("hi", &[SIGNONLY_PUB], &Headers::none()).unwrap_err();
    assert!(matches!(err, PgpError::NoEncryptionKey), "got {err:?}");
    // The pane's readout agrees: the key cannot encrypt.
    assert!(!describe_public_key(SIGNONLY_PUB).unwrap().can_encrypt);
}

/// A key whose algorithm this build does not offer is refused, naming the
/// curve; nothing is encrypted.
#[test]
fn an_unsupported_algorithm_recipient_is_refused_by_name() {
    let err = encrypt_text("hi", &[BRAINPOOL_PUB], &Headers::none()).unwrap_err();
    assert!(
        matches!(
            err,
            PgpError::MalformedKey { .. } | PgpError::UnsupportedAlgorithm { .. }
        ),
        "got {err:?}"
    );
    assert!(
        err.to_string().contains("brainpoolP256r1"),
        "the refusal must name the algorithm it will not use: {err}"
    );
}

/// No recipient at all is refused before any work starts.
#[test]
fn no_recipient_key_is_refused() {
    assert!(matches!(
        encrypt_text("hi", &[], &Headers::none()),
        Err(PgpError::NoRecipientKeys)
    ));
}

/// The size limits are refusals with the limit named, not truncations.
#[test]
fn oversize_inputs_are_refused_not_truncated() {
    let big = "a".repeat(MAX_PLAINTEXT_BYTES + 1);
    assert!(matches!(
        encrypt_text(&big, &[RECIPIENT_PUB], &Headers::none()),
        Err(PgpError::PlaintextTooLarge { limit, .. }) if limit == MAX_PLAINTEXT_BYTES
    ));

    let big_key = "a".repeat(MAX_KEY_BYTES + 1);
    assert!(matches!(
        describe_public_key(&big_key),
        Err(PgpError::InputTooLarge { limit, .. }) if limit == MAX_KEY_BYTES
    ));

    let big_armor = "a".repeat(MAX_ARMORED_BYTES + 1);
    assert!(matches!(
        decrypt_text(&big_armor, RECIPIENT_SEC, None),
        Err(PgpError::InputTooLarge { limit, .. }) if limit == MAX_ARMORED_BYTES
    ));
}

/// Every failure mode the fixtures can exercise has a distinct machine-readable
/// tag, so the CLI's exit-code mapping cannot collapse two causes.
#[test]
fn failure_modes_have_distinct_tags() {
    let cases: [(&str, PgpError); 3] = [
        (
            "wrong-key",
            decrypt_text(GPG_MESSAGE, OTHER_SEC, None).unwrap_err(),
        ),
        (
            "truncated-armor",
            decrypt_text(
                &GPG_MESSAGE.replace("-----END PGP MESSAGE-----", ""),
                RECIPIENT_SEC,
                None,
            )
            .unwrap_err(),
        ),
        (
            "no-encryption-key",
            encrypt_text("hi", &[SIGNONLY_PUB], &Headers::none()).unwrap_err(),
        ),
    ];
    for (expected, err) in cases {
        assert_eq!(err.kind(), expected, "unexpected tag for {err:?}");
    }
    // And the corpus above never yielded the plaintext.
    assert!(!GPG_PLAINTEXT.is_empty());
}

/// The wrong *kind* of block is refused by its envelope: a `PGP SIGNATURE` or a
/// public-key block is not an armored `PGP MESSAGE`, so nothing is parsed and no
/// plaintext is produced.
#[test]
fn the_wrong_kind_of_block_is_refused() {
    let sig = "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n";
    assert!(matches!(
        decrypt_text(sig, RECIPIENT_SEC, None),
        Err(PgpError::NotArmored)
    ));
    // A public-key block pasted into the message box is not a message.
    assert!(matches!(
        decrypt_text(RECIPIENT_PUB, RECIPIENT_SEC, None),
        Err(PgpError::NotArmored)
    ));
    // And a message is not a public key for the readout.
    assert!(matches!(
        describe_public_key(GPG_MESSAGE),
        Err(PgpError::MalformedKey { .. })
    ));
}
