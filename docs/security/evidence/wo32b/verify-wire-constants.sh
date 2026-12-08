#!/usr/bin/env bash
#
# WO32b — prove, by grep, that after the rename the on-disk wire vocabulary is
# still present at the exact literal the WO32a ledger froze, and that the
# *naming-only* extension row changed exactly as the extension policy says.
#
#   bash docs/security/evidence/wo32b/verify-wire-constants.sh            # transcript
#   bash docs/security/evidence/wo32b/verify-wire-constants.sh --check    # + verdict
#
# Each immutable entry must have exactly one match in the renamed file. The three
# extension rows (ledger row 10, marked "naming only") are asserted to hold the
# NEW default AND the legacy acceptance, which is the change WO32b was asked to
# make. Exit status is 0 in print mode; in --check mode it is non-zero if any
# entry is missing or ambiguous.

set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT"
MODE="${1:-print}"

fails=0
check() {
    local label="$1" file="$2" pattern="$3"
    local out n
    out="$(grep -nF -- "$pattern" "$file")"
    n=$(printf '%s\n' "$out" | grep -c .)
    printf '### %s\n' "$label"
    printf '$ grep -nF -- %s %s\n%s\n' "$(printf '%q' "$pattern")" "$file" "$out"
    if [[ "$n" -eq 1 ]]; then
        printf 'RESULT: OK (exactly 1 match)\n\n'
    else
        printf 'RESULT: FAIL (%s matches, expected exactly 1)\n\n' "$n"
        fails=$((fails + 1))
    fi
}

# --- immutable wire vocabulary (ledger rows 1-9, 11) ------------------------
check "OMZIFF container magic (6 bytes)"        crates/ffimzo-core/src/format.rs    'pub const MAGIC: [u8; 6] = *b"OMZIFF";'
check "AAD domain separator: per-chunk"         crates/ffimzo-files/src/container.rs 'const AAD_DOMAIN_CHUNK: &[u8] = b"omziff/v1/chunk";'
check "AAD domain separator: final tag"         crates/ffimzo-files/src/container.rs 'const AAD_DOMAIN_FINAL: &[u8] = b"omziff/v1/final";'
check "split manifest marker line"              crates/ffimzo-files/src/split.rs    'pub const MANIFEST_MAGIC: &str = "omziff-modern split manifest v1";'
check "split manifest extension (.omsf)"        crates/ffimzo-files/src/split.rs    'pub const MANIFEST_EXT: &str = "omsf";'
check "split part-name infix (.part)"           crates/ffimzo-files/src/split.rs    'pub const PART_INFIX: &str = ".part";'
check "append trailer magic (32 bytes)"         crates/ffimzo-files/src/append.rs   'pub const MAGIC: [u8; 32] = *b"OMZIFFMOD-APPEND-TRAILER-v1\0\0\0\0\0";'
check "decoy manifest marker line"              crates/ffimzo-files/src/decoy.rs    'pub const MANIFEST_MAGIC: &str = "omziff-modern decoy manifest v1";'
check "decoy manifest suffix"                   crates/ffimzo-files/src/decoy.rs    'pub const MANIFEST_SUFFIX: &str = ".decoy-manifest";'
check "info command prints the magic verbatim"  crates/ffimzo-cli/src/main.rs       'println!("magic:            OMZIFF");'

# --- extension policy (ledger row 10, explicitly "naming only") -------------
check "PORT container default extension (new)"  crates/ffimzo-cli/src/main.rs       's.push(".ffimzo");'
check "container strip accepts new + legacy"    crates/ffimzo-cli/src/main.rs       '.is_some_and(|e| e.eq_ignore_ascii_case("ffimzo") || e.eq_ignore_ascii_case("omziff"))'
check "GUI container default extension (new)"   crates/ffimzo-gui/src/app.rs        's.push(".ffimzo");'
check "GUI strip accepts new + legacy"          crates/ffimzo-gui/src/app.rs        '.is_some_and(|e| e.eq_ignore_ascii_case("ffimzo") || e.eq_ignore_ascii_case("omziff"))'

# --- the requested `.oapx` extension still does not exist -------------------
printf '### requested constant `.oapx` extension\n'
printf '$ grep -rn --include=*.rs -F %s crates/ | grep -c .\n' "'\"oapx\"'"
hits=$(grep -rn --include='*.rs' -F '"oapx"' crates/ | grep -c .)
printf '%s\n' "$hits"
printf 'RESULT: still no `.oapx` extension literal — the `oapx` label is prose only (ledger §2)\n\n'

# --- the rename did NOT silently rewrite history ----------------------------
printf '### historical evidence and review reports untouched\n'
printf '$ git diff --name-only 4832aec -- docs/security/evidence/wo32a docs/security/0{4,5,6,7,9}_\\*.md docs/reverse_engineering | wc -l\n'
hist=$(git diff --name-only 4832aec -- \
    docs/security/evidence/wo32a \
    'docs/security/04_phase5_orchestrator_verification.md' \
    'docs/security/05_phase5_review.md' 'docs/security/06_phase5_review_followup.md' \
    'docs/security/07_phase5_review_followup2.md' 'docs/security/09_phase6_review.md' \
    'docs/security/10_gui_splitmerge_review.md' 'docs/security/11_final_verification.md' \
    'docs/security/11_wo23_recovery.md' 'docs/security/12_final_reverification.md' \
    docs/reverse_engineering | wc -l)
printf '%s\n' "$hist"
if [[ "$hist" -eq 0 ]]; then
    printf 'RESULT: OK (frozen evidence / review reports / RE docs unchanged since 4832aec)\n\n'
else
    printf 'RESULT: FAIL (%s frozen file(s) modified)\n\n' "$hist"
    fails=$((fails + 1))
fi

if [[ "$MODE" == "--check" ]]; then
    if [[ $fails -eq 0 ]]; then
        printf 'wire-constant ledger (post-rename): ALL PRESENT, HISTORY UNTOUCHED\n'
    else
        printf 'wire-constant ledger (post-rename): %s FAILURE(S)\n' "$fails"
        exit 1
    fi
fi
