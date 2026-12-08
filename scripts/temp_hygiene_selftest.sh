#!/usr/bin/env bash
#
# scripts/temp_hygiene_selftest.sh — prove the temp-hygiene scan is not vacuous.
#
# WO32b task 3.1 requires two things of the temp-name surface: (a) a dead-pid
# fallback directory left by the *pre-rename* build is still reclaimed (covered
# by the Rust unit test in `crates/ffimzo-files/src/tempout.rs`), and (b) a
# planted temp with the *current* prefix must make the acceptance hygiene check
# FAIL — a check that cannot fail is not a check.
#
# This script drives the same scanner the acceptance run uses
# (`scripts/temp_hygiene.sh`) and asserts, for every recognised prefix, that a
# planted left-over is reported (scan non-empty) while a clean directory and an
# unrelated file are not.
#
# Exit status: 0 if every case behaved correctly, 1 otherwise.

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/temp_hygiene.sh
source "$ROOT/scripts/temp_hygiene.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ffimzo-hygiene.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok() { printf 'PASS  %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf 'FAIL  %s\n' "$1"; FAIL=$((FAIL + 1)); }

# expect_flagged <label> <name-to-plant>   -> the scan MUST report it
expect_flagged() {
    local label="$1" name="$2"
    local dir
    dir="$(mktemp -d "$WORK/case.XXXXXX")"
    : >"$dir/$name"
    if [[ -n "$(temp_hygiene_scan "$dir")" ]]; then
        ok "$label: planted '$name' is flagged"
    else
        bad "$label: planted '$name' was NOT flagged (the check is vacuous)"
    fi
    rm -rf "$dir"
}

# expect_clean <label> <name-to-plant>      -> the scan MUST NOT report it
expect_clean() {
    local label="$1" name="$2"
    local dir
    dir="$(mktemp -d "$WORK/case.XXXXXX")"
    : >"$dir/$name"
    if [[ -z "$(temp_hygiene_scan "$dir")" ]]; then
        ok "$label: '$name' is ignored"
    else
        bad "$label: '$name' was wrongly flagged"
    fi
    rm -rf "$dir"
}

# An empty directory must scan clean.
EMPTY="$(mktemp -d "$WORK/empty.XXXXXX")"
if [[ -z "$(temp_hygiene_scan "$EMPTY")" ]]; then
    ok "clean: an empty directory scans clean"
else
    bad "clean: an empty directory was flagged"
fi

# Every prefix the code has ever written must be caught.
expect_flagged "current dir temp"  ".ffimzo-tmp-1234-deadbeef"
expect_flagged "legacy dir temp"   ".omziff-tmp-1234-deadbeef"
expect_flagged "current stage"     ".ffimzo-new-cafe"
expect_flagged "legacy stage"      ".omziff-new-cafe"
expect_flagged "current rand temp" ".noise.bin.ffimzo-rand-abc123"
expect_flagged "legacy rand temp"  ".noise.bin.omziff-rand-abc123"
expect_flagged "classic .tmp"      ".tmp1234"

# A real output file must not be mistaken for a temp.
expect_clean "ordinary output" "cipher.ffimzo"
expect_clean "ordinary output" "noise.bin"

echo
echo "hygiene self-test: $PASS passed, $FAIL failed"
if [[ $FAIL -eq 0 ]]; then
    echo "SELFTEST PASS"
    exit 0
fi
echo "SELFTEST FAIL"
exit 1
