#!/usr/bin/env bash
#
# scripts/wo26_fuzz.sh — re-run the WO25 coverage-guided fuzz targets for a
# bounded wall-clock budget each and keep the raw logs under
# docs/security/evidence/final/fuzz/. Same targets, same nightly toolchain and
# same commands as scripts/wo25_fuzz.sh; only the evidence directory differs,
# so the "final" evidence set carries a fresh bounded run.
#
# SANITIZER (env var) selects the sanitizer cargo-fuzz builds with; it defaults
# to `none` because AddressSanitizer cannot initialise on this host (39-bit user
# VA vs ASan's 48-bit aarch64 shadow layout) — see
# docs/security/evidence/fuzz/asan-unavailable/ and
# docs/security/08_fuzzing_approach.md.
#
# Usage: SANITIZER=none scripts/wo26_fuzz.sh [budget-seconds]   # default 60
# Exit 0 if every target ran to budget with no crash artifact.

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BUDGET="${1:-60}"
SANITIZER="${SANITIZER:-none}"
EVIDENCE="$ROOT/docs/security/evidence/final/fuzz"
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN=nightly
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER || true

mkdir -p "$EVIDENCE"
status=0

{
    echo "fuzz: date                  : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "fuzz: kernel                : $(uname -r) ($(uname -m))"
    echo "fuzz: nightly toolchain     : $(rustc +nightly --version)"
    echo "fuzz: cargo-fuzz            : $(cargo fuzz --version)"
    echo "fuzz: sanitizer             : ${SANITIZER}"
    echo "fuzz: budget per target     : ${BUDGET}s  (bounded; not an unlimited run)"
    echo
} | tee "$EVIDENCE/run-header.txt"

for target in fuzz_header fuzz_manifest fuzz_append fuzz_legacy_stub; do
    echo "== $target =="
    log="$EVIDENCE/$target.log"
    (
        cd "$ROOT" &&
        cargo +nightly fuzz run --sanitizer "$SANITIZER" "$target" -- \
            -max_total_time="${BUDGET}" \
            -print_final_stats=1 \
            -rss_limit_mb=1536
    ) >"$log" 2>&1
    rc=$?
    echo "   exit=$rc   log=$log"
    grep -E '^#[0-9]|stat::|DONE|ERROR|SUMMARY|Crash|LeakSanitizer|panicked|exec/s' "$log" | tail -8
    if [ "$rc" -ne 0 ]; then
        status=1
        echo "   NON-ZERO EXIT — inspect $log and fuzz/artifacts/$target/"
    fi
    echo
done

echo "artifacts written (if any):"
find "$ROOT/fuzz/artifacts" -type f 2>/dev/null | sort
exit "$status"
