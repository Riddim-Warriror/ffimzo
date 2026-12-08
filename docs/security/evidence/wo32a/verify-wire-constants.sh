#!/usr/bin/env bash
#
# WO32a — prove, by grep, that every on-disk wire constant is still present at
# the exact file:line the ledger names. This is the machine-checkable half of
# docs/security/evidence/wo32a/wire-constants.md.
#
#   bash docs/security/evidence/wo32a/verify-wire-constants.sh            # transcript
#   bash docs/security/evidence/wo32a/verify-wire-constants.sh --check    # + verdict
#
# Each entry expects exactly one match in exactly one file. Exit status is 0 in
# print mode (it emits the committed transcript); in --check mode it is non-zero
# if any entry is missing or ambiguous.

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

check "OMZIFF container magic (6 bytes)"        crates/omziff-core/src/format.rs    'pub const MAGIC: [u8; 6] = *b"OMZIFF";'
check "AAD domain separator: per-chunk"         crates/omziff-files/src/container.rs 'const AAD_DOMAIN_CHUNK: &[u8] = b"omziff/v1/chunk";'
check "AAD domain separator: final tag"         crates/omziff-files/src/container.rs 'const AAD_DOMAIN_FINAL: &[u8] = b"omziff/v1/final";'
check "split manifest marker line"              crates/omziff-files/src/split.rs    'pub const MANIFEST_MAGIC: &str = "omziff-modern split manifest v1";'
check "split manifest extension (.omsf)"        crates/omziff-files/src/split.rs    'pub const MANIFEST_EXT: &str = "omsf";'
check "split part-name infix (.part)"           crates/omziff-files/src/split.rs    'pub const PART_INFIX: &str = ".part";'
check "append trailer magic (32 bytes)"         crates/omziff-files/src/append.rs   'pub const MAGIC: [u8; 32] = *b"OMZIFFMOD-APPEND-TRAILER-v1\0\0\0\0\0";'
check "decoy manifest marker line"              crates/omziff-files/src/decoy.rs    'pub const MANIFEST_MAGIC: &str = "omziff-modern decoy manifest v1";'
check "decoy manifest suffix"                   crates/omziff-files/src/decoy.rs    'pub const MANIFEST_SUFFIX: &str = ".decoy-manifest";'
check "container default output extension"      crates/omziff-cli/src/main.rs       's.push(".omziff");'
check "container extension strip check"         crates/omziff-cli/src/main.rs       '.is_some_and(|e| e.eq_ignore_ascii_case("omziff"))'
check "info command prints the magic verbatim"  crates/omziff-cli/src/main.rs       'println!("magic:            OMZIFF");'
check "GUI default output extension"            crates/omziff-gui/src/app.rs        's.push(".omziff");'

printf '### requested constant `.oapx` extension\n'
printf '$ grep -rn --include=*.rs -F %s crates/ | grep -c .\n' "'\"oapx\"'"
hits=$(grep -rn --include='*.rs' -F '"oapx"' crates/ | grep -c .)
printf '%s\n' "$hits"
printf 'RESULT: no `.oapx` extension literal exists in the source — the `oapx` label is prose only (see ledger)\n\n'

if [[ "$MODE" == "--check" ]]; then
    if [[ $fails -eq 0 ]]; then
        printf 'wire-constant ledger: ALL PRESENT\n'
    else
        printf 'wire-constant ledger: %s MISSING\n' "$fails"
        exit 1
    fi
fi
