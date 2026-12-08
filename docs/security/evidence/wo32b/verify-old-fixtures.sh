#!/usr/bin/env bash
#
# WO32b — the rename oracle: prove a *new* ffimzo build reads every artifact the
# *old* (pre-rename) binary wrote, byte for byte.
#
# The fixtures under ../wo32a/fixtures/ were produced by the pre-rename binary
# (target/release/omziff, size 2165304, SHA-256
# 4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34). This script
# drives the *renamed* binary against those committed bytes — never against
# fresh ones, which would prove nothing about the rename.
#
#   bash docs/security/evidence/wo32b/verify-old-fixtures.sh [path-to-ffimzo]
#
# Exit status: 0 if every check passed, 1 otherwise. One PASS/FAIL line per check.
# It writes only inside a private temp dir; it never mutates the fixtures.

set -uo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$HERE/../../../.." && pwd)"
FIX="$HERE/../wo32a/fixtures"
BIN="${1:-${FFIMZO_BIN:-${OMZIFF_BIN:-$ROOT/target/release/ffimzo}}}"
PW="$FIX/pw.txt"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ffimzo-oracle.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok() { printf 'PASS  %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf 'FAIL  %s\n' "$1"; FAIL=$((FAIL + 1)); }

if [[ ! -x "$BIN" ]]; then
    echo "FATAL: ffimzo binary is not executable: $BIN" >&2
    exit 2
fi

printf 'WRONG-PASSWORD\n' >"$WORK/wrong.txt"

echo "# WO32b rename oracle — binary: $BIN"
echo "# fixtures: $FIX"
echo

# --------------------------------------------------------- 0. fixture hashes --
if (cd "$ROOT" && sha256sum -c docs/security/evidence/wo32a/fixtures.sha256 >"$WORK/fixtures.verify" 2>&1); then
    ok "0 fixtures: all $(grep -c . docs/security/evidence/wo32a/fixtures.sha256) frozen hashes still verify"
else
    bad "0 fixtures: the frozen fixture hashes no longer verify"
    sed 's/^/      /' "$WORK/fixtures.verify"
fi

# ------------------------------------------- 1. new reads old: all containers --
# Every one of the 10 containers must decrypt to its original plaintext exactly.
for cipher in aes256gcm xchacha20poly1305; do
    for case in empty one-byte chunk-65536 chunk-plus-1 multi-chunk; do
        cont="$FIX/containers/$cipher/$case.omziff"
        plain="$FIX/plain/$case.bin"
        out="$WORK/$cipher-$case.out"
        if "$BIN" decrypt "$cont" -o "$out" --password-file "$PW" >/dev/null 2>&1 &&
            cmp -s "$out" "$plain"; then
            ok "1 decrypt $cipher/$case: byte-exact ($(stat -c %s "$plain") bytes)"
        else
            bad "1 decrypt $cipher/$case: failed or plaintext mismatch"
        fi
    done
done

# ------------------------------------------------------------ 2. negatives ----
# Two tampered containers and two wrong-password runs: exit 2, no output.
for cipher in aes256gcm xchacha20poly1305; do
    tampered="$FIX/negatives/${cipher}-multi-chunk.tampered.omziff"
    out="$WORK/$cipher-tampered.out"
    "$BIN" decrypt "$tampered" -o "$out" --password-file "$PW" >/dev/null 2>&1
    rc=$?
    if [[ $rc -eq 2 && ! -e "$out" ]]; then
        ok "2 tampered $cipher: exit 2, no output"
    else
        bad "2 tampered $cipher: exit $rc, output present=$([[ -e "$out" ]] && echo yes || echo no)"
    fi

    good="$FIX/containers/$cipher/multi-chunk.omziff"
    out="$WORK/$cipher-wrongpw.out"
    "$BIN" decrypt "$good" -o "$out" --password-file "$WORK/wrong.txt" >/dev/null 2>&1
    rc=$?
    if [[ $rc -eq 2 && ! -e "$out" ]]; then
        ok "2 wrong password $cipher: exit 2, no output"
    else
        bad "2 wrong password $cipher: exit $rc, output present=$([[ -e "$out" ]] && echo yes || echo no)"
    fi
done

# --------------------------------------------------------------- 3. info ------
# `info` must parse every old container without a password, and still print the
# frozen magic and format version.
info_ok=1
for cipher in aes256gcm xchacha20poly1305; do
    for case in empty one-byte chunk-65536 chunk-plus-1 multi-chunk; do
        cont="$FIX/containers/$cipher/$case.omziff"
        text="$("$BIN" info "$cont" 2>&1)"
        if [[ $? -ne 0 ]] ||
            ! grep -q 'magic:  *OMZIFF' <<<"$text" ||
            ! grep -q 'format version:  *1' <<<"$text"; then
            info_ok=0
            bad "3 info $cipher/$case: unexpected output"
            sed 's/^/      /' <<<"$text"
        fi
    done
done
if [[ $info_ok -eq 1 ]]; then
    ok "3 info: all 10 old containers parse; magic 'OMZIFF' and format version 1 intact"
fi

# --------------------------------------------------------- 4. split manifest --
# The old `.omsf` manifest + 4 parts must still merge byte-exact.
merged="$WORK/split-merged.bin"
if "$BIN" merge "$FIX/split/split-in.bin.omsf" -o "$merged" --force >/dev/null 2>&1 &&
    cmp -s "$merged" "$FIX/split/split-in.bin"; then
    ok "4 split: the old omsf manifest still merges byte-exact"
else
    bad "4 split: the old manifest failed to merge"
fi

# ------------------------------------------------------- 5. append carrier ----
# The old oapx carrier must still list, and its original payload + record 1 must
# still extract byte-exact.
list="$("$BIN" append --list "$FIX/append/carrier.bin" 2>&1)"
if grep -q 'status:  intact' <<<"$list" &&
    grep -q 'one.txt' <<<"$list" && grep -q 'two.bin' <<<"$list"; then
    ok "5 append --list: the old carrier's two records still verify (status intact)"
else
    bad "5 append --list: the old carrier did not list cleanly"
    sed 's/^/      /' <<<"$list"
fi

"$BIN" append "$FIX/append/carrier.bin" --extract --original -o "$WORK/ap-original" >/dev/null 2>&1 &&
    cmp -s "$WORK/ap-original" <(head -c 26 "$FIX/append/carrier.bin")
orig_rc=$?
if [[ $orig_rc -eq 0 ]]; then
    ok "5 append --extract original: byte-exact"
else
    bad "5 append --extract original: mismatch"
fi

"$BIN" append "$FIX/append/carrier.bin" --extract --index 1 -o "$WORK/ap-rec1" >/dev/null 2>&1 &&
    cmp -s "$WORK/ap-rec1" "$FIX/append/one.txt"
rec_rc=$?
if [[ $rec_rc -eq 0 ]]; then
    ok "5 append --extract record 1: byte-exact (one.txt)"
else
    bad "5 append --extract record 1: mismatch"
fi

# --------------------------------------------------------- 6. decoy manifest --
# The old decoy manifest must still enumerate: --remove on a COPY deletes exactly
# the four listed fillers (the fixtures themselves are untouched).
cp -r "$FIX/decoy" "$WORK/decoy"
if "$BIN" decoy --remove "$WORK/decoy/decoys.decoy-manifest" >/dev/null 2>&1; then
    left="$(find "$WORK/decoy/decoys" -maxdepth 1 -type f | wc -l)"
    if [[ "$left" -eq 0 ]]; then
        ok "6 decoy: the old manifest still enumerates; --remove deleted exactly its listed files"
    else
        bad "6 decoy: --remove left $left file(s) behind"
    fi
else
    bad "6 decoy: --remove refused the old manifest"
fi

echo
echo "oracle checks: $PASS passed, $FAIL failed"
if [[ $FAIL -eq 0 ]]; then
    echo "OLD-FIXTURES READ BY NEW BINARY: PASS"
    exit 0
fi
echo "OLD-FIXTURES READ BY NEW BINARY: FAIL"
exit 1
