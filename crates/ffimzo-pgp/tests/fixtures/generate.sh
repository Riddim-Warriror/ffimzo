#!/usr/bin/env bash
#
# Regenerates the committed PGP interop fixtures in this directory.
#
# These are **test keys**. They are not a real identity, they are not secret,
# and they must never be used for anything. They exist so that
# `tests/interop.rs` can prove the round trip against GnuPG and so that
# `tests/failure_modes.rs` can assert the failure modes from committed bytes
# without needing gpg at all.
#
# Requiring `gpg` here, at fixture-generation time, is deliberate: it means the
# fixtures are produced by the reference implementation rather than by our own
# code. The *test run* needs gpg only for the live interop test, which skips
# loudly when gpg is absent.
#
# Usage:  bash crates/ffimzo-pgp/tests/fixtures/generate.sh
#
# A throwaway GNUPGHOME is created under $TMPDIR and removed on exit; nothing
# is written to the user's real keyring.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
GNUPGHOME="$(mktemp -d "${TMPDIR:-/tmp}/ffimzo-wo40-fixtures.XXXXXX")"
export GNUPGHOME
chmod 700 "$GNUPGHOME"
trap 'rm -rf "$GNUPGHOME"' EXIT

PROTECTED_PASSPHRASE="ffimzo-test-passphrase"

gen() { # gen <name> <primary-algo> <primary-usage> <sub-algo> [passphrase]
    # GnuPG 2.4's `--quick-generate-key … default` makes a sign+cert primary and
    # no encryption subkey, so the encryption subkey is added explicitly. Keys
    # with an empty passphrase are stored unprotected (`--passphrase ''`).
    local name="$1" algo="$2" usage="$3" sub="${4-}" pass="${5-}"
    gpg --batch --pinentry-mode loopback --passphrase "$pass" \
        --quick-generate-key "$name" "$algo" "$usage" 0 >/dev/null 2>&1
    local fpr
    fpr="$(gpg --batch --with-colons --list-keys "$name" \
        | awk -F: '/^fpr:/{print $10; exit}')"
    if [[ -n "$sub" ]]; then
        gpg --batch --pinentry-mode loopback --passphrase "$pass" \
            --quick-add-key "$fpr" "$sub" encr 0 >/dev/null 2>&1
    fi
    printf '%s\n' "$fpr"
}

export_key() { # export_key <fingerprint> <public-file> <secret-file> [passphrase]
    local fpr="$1" pub="$2" sec="$3" pass="${4-}"
    gpg --batch --armor --export "$fpr" >"$HERE/$pub"
    if [[ -n "$pass" ]]; then
        gpg --batch --pinentry-mode loopback --passphrase "$pass" --armor \
            --export-secret-keys "$fpr" >"$HERE/$sec"
    else
        gpg --batch --pinentry-mode loopback --passphrase '' --armor \
            --export-secret-keys "$fpr" >"$HERE/$sec"
    fi
}

echo "# gpg --version" >"$HERE/gpg-version.txt"
gpg --version >>"$HERE/gpg-version.txt"

RECIPIENT="ffimzo WO40 interop fixture (TEST KEY - recipient) <wo40-recipient@example.invalid>"
OTHER="ffimzo WO40 interop fixture (TEST KEY - other) <wo40-other@example.invalid>"
PROTECTED="ffimzo WO40 interop fixture (TEST KEY - protected) <wo40-protected@example.invalid>"
SIGNONLY="ffimzo WO40 interop fixture (TEST KEY - signing only) <wo40-signonly@example.invalid>"

RSA_FPR="$(gen "$RECIPIENT" rsa2048 default rsa2048)"
OTHER_FPR="$(gen "$OTHER" rsa2048 default rsa2048)"
PROT_FPR="$(gen "$PROTECTED" ed25519 default cv25519 "$PROTECTED_PASSPHRASE")"
SIGN_FPR="$(gen "$SIGNONLY" rsa2048 sign)"

export_key "$RSA_FPR" recipient.pub.asc recipient.sec.asc
export_key "$OTHER_FPR" other.pub.asc other.sec.asc
export_key "$PROT_FPR" protected.pub.asc protected.sec.asc "$PROTECTED_PASSPHRASE"
gpg --batch --armor --export "$SIGN_FPR" >"$HERE/signonly.pub.asc"

# A key whose encryption algorithm this build does not offer. brainpool curves
# are legal OpenPGP and GnuPG can generate them; rpgp parses the curve name but
# cannot perform ECDH on it.
UNSUPPORTED_FPR="$(gen "ffimzo WO40 interop fixture (TEST KEY - brainpool) <wo40-brainpool@example.invalid>" brainpoolP256r1 default brainpoolP256r1 || true)"
if [[ -n "${UNSUPPORTED_FPR:-}" ]]; then
    gpg --batch --armor --export "$UNSUPPORTED_FPR" >"$HERE/unsupported-brainpool.pub.asc"
fi

# A message GnuPG encrypted, for the gpg -> ffimzo direction. The plaintext is
# committed beside it so the test can compare bytes.
printf 'Fixture message from GnuPG.\r\nSecond line, CRLF ending.\nThird line, LF.\n' \
    >"$HERE/gpg-message-plaintext.txt"
gpg --batch --yes --trust-model always --armor \
    --recipient "$RECIPIENT" \
    --output "$HERE/gpg-message.asc" \
    --encrypt "$HERE/gpg-message-plaintext.txt"

# A message GnuPG encrypted with the protected key, to exercise the passphrase
# path through GnuPG-produced bytes.
printf 'Fixture message for the protected key.\n' \
    >"$HERE/gpg-message-protected-plaintext.txt"
gpg --batch --yes --trust-model always --armor \
    --recipient "$PROTECTED" \
    --output "$HERE/gpg-message-protected.asc" \
    --encrypt "$HERE/gpg-message-protected-plaintext.txt"

# Record what was produced, so a reviewer can see the identities are fixtures.
{
    echo "recipient   $RSA_FPR   $RECIPIENT"
    echo "other       $OTHER_FPR   $OTHER"
    echo "protected   $PROT_FPR   $PROTECTED"
    echo "signonly    $SIGN_FPR   $SIGNONLY"
    echo "protected-passphrase  $PROTECTED_PASSPHRASE"
} >"$HERE/FINGERPRINTS.txt"

echo "fixtures written to $HERE"
ls -l "$HERE"
