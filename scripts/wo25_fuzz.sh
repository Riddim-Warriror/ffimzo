#!/usr/bin/env bash
#
# scripts/wo25_fuzz.sh — run the WO25 coverage-guided fuzz targets for a bounded
# wall-clock budget each, recording the run log and any crash artifact in-repo.
#
# This is the *coverage-guided* counterpart to the deterministic sweep in
# scripts/adversarial_parsers.py (Phase 10): it needs a nightly toolchain and
# `cargo-fuzz` (libFuzzer), which is why it is a separate, explicitly invoked
# script and not part of `cargo test --workspace`.
#
# SANITIZER (env var) selects the sanitizer cargo-fuzz builds with; it defaults
# to `none`. It is `none` here, not `address`, because AddressSanitizer cannot
# initialise on this host: the kernel exposes a 39-bit user virtual address space
# (`max user virtual address 7fffffffff`) while ASan's aarch64 shadow layout
# assumes 48 bits, so the runtime aborts before the first input. That failed
# attempt and its exact error text are kept under
# docs/security/evidence/fuzz/asan-unavailable/. Coverage-guided fuzzing does not
# need a sanitizer, so the targets still run; only the memory-error detection
# layer of the Phase 10 plan is unavailable on this host.
#
# Evidence layout:
#   docs/security/evidence/fuzz/<target>.log              run log (+ final stats)
#   fuzz/corpus/<target>/                                 the corpus (committed)
#   fuzz/artifacts/<target>/                              crash/hang inputs (if any)
#
# Usage:
#   SANITIZER=none scripts/wo25_fuzz.sh [budget-seconds]     # default budget 120
#
# Exit status: 0 if every target ran to its budget with no crash; non-zero if a
# target produced an artifact (which is a finding, not a flake).

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BUDGET="${1:-120}"
SANITIZER="${SANITIZER:-none}"
EVIDENCE="$ROOT/docs/security/evidence/fuzz"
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
    echo "fuzz: budget per target     : ${BUDGET}s"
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
