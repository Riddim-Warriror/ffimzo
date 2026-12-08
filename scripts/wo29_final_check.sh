#!/usr/bin/env bash
# WO29 — final self-check on the committed tree + portable-ZIP re-verification.
#
# Re-runs the Linux verification set that WO26/WO28 recorded, and additionally
# re-verifies the portable Windows ZIP by extraction, so a reader can check the
# WO29 claims against commands that were actually executed. Raw output is written
# under docs/security/evidence/wo29/.
#
# Environment (stated so the run is reproducible; nothing is installed here):
#   * PATH must already select the rustup 1.99.1 toolchain bin directory;
#   * CARGO_HOME is pinned to the in-tree, git-ignored target/wo24-cargo so the
#     build is incremental (and the release hash is the documented one);
#   * TMPDIR and all fixtures live under the git-ignored target/.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
E="docs/security/evidence/wo29"
SCRATCH="target/wo29-tmp"
mkdir -p "$E" "$SCRATCH"

export CARGO_HOME="$ROOT/target/wo24-cargo"
export TMPDIR="$ROOT/$SCRATCH"
export CARGO_BUILD_JOBS="2"
export CARGO_TERM_COLOR="never"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER

LOG="$E/gates.log"
: > "$LOG"
FAIL=0

run() { # run <name> <cmd...>
  local name="$1"; shift
  local out="$E/$name.txt"
  : > "$out"                      # truncate: a re-run must not concatenate
  echo "\$ $*" | tee -a "$LOG" "$out"
  { "$@" ; } >> "$out" 2>&1
  local rc=$?
  echo "EXIT_CODE=$rc" | tee -a "$LOG" "$out"
  [ "$rc" -eq 0 ] || { echo "!! FAILED: $name (exit $rc)" | tee -a "$LOG"; FAIL=1; }
  return 0
}

{
  echo "date -u: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname:   $(uname -a)"
  echo "cargo:   $(cargo --version)"
  echo "rustc:   $(rustc --version)"
} | tee -a "$LOG" > "$E/host.txt"
cat "$E/host.txt"

run rustc-version  rustc --version
run cargo-test     cargo test --workspace
run cargo-test-ignored cargo test --workspace -- --ignored --test-threads=1
run cargo-fmt      cargo fmt --all -- --check
run cargo-clippy   cargo clippy --workspace --all-targets -- -D warnings
run cargo-build-release cargo build --locked --release -p ffimzo-cli
run cli-acceptance bash scripts/cli_acceptance.sh

# --- both-cipher interop against the independent Python implementation --------
# A fresh fixture directory per run: the CLI refuses to clobber an existing
# container, and a regenerated plaintext would otherwise not match an older one.
FIX="$SCRATCH/interop.$$"
mkdir -p "$FIX"
head -c 300000 /dev/urandom > "$FIX/plain.bin"
printf 'disposable-wo29-interop-fixture\n' > "$FIX/pw.txt"
chmod 600 "$FIX/pw.txt"
for cipher in aes256gcm xchacha20poly1305; do
  run "encrypt-$cipher" target/release/ffimzo encrypt "$FIX/plain.bin" \
      --cipher "$cipher" --chunk-size 65536 --password-file "$FIX/pw.txt" \
      -o "$FIX/$cipher.ffimzo"
  run "interop-$cipher" env -u PYTHONPATH .venv/bin/python \
      scripts/interop_check_python.py "$FIX/$cipher.ffimzo" "$FIX/plain.bin" "$FIX/pw.txt"
done

# --- portable ZIP: integrity, extraction, hash + PE re-verification ----------
ZIP="dist/omziff-0.1.0-x86_64-msvc-portable.zip"
DEST="$SCRATCH/portable-extract"
mkdir -p "$DEST"
run unzip-list unzip -l "$ZIP"
run unzip-test unzip -t "$ZIP"
run unzip-extract unzip -q -o "$ZIP" -d "$DEST"
run sha256sum-c-exes bash -c "cd dist && sha256sum -c SHA256SUMS"
run sha256sum-c-zip bash -c "cd dist && sha256sum -c SHA256SUMS.zip"
run sha256sum-c-extracted bash -c \
  "cd '$DEST/omziff-0.1.0-x86_64-msvc-portable' && sha256sum -c SHA256SUMS"
for f in omziff-cli-x86_64-msvc.exe omziff-gui-x86_64-msvc.exe; do
  run "pe-check-extracted-$f" env -u PYTHONPATH .venv/bin/python \
      scripts/pe_signature_check.py "$DEST/omziff-0.1.0-x86_64-msvc-portable/$f" \
      --json "$E/pe-extracted-$f.json"
done

# --- packaged-vs-repo PE hash equality --------------------------------------
{
  for f in omziff-cli-x86_64-msvc.exe omziff-gui-x86_64-msvc.exe; do
    a=$(sha256sum "dist/$f"            | cut -d' ' -f1)
    b=$(sha256sum "$DEST/omziff-0.1.0-x86_64-msvc-portable/$f" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then verdict=MATCH; else verdict=MISMATCH; FAIL=1; fi
    printf '%s dist=%s extracted=%s %s\n' "$f" "$a" "$b" "$verdict"
  done
  echo "--- dist inventory ---"
  sha256sum dist/*.exe "$ZIP"
} | tee "$E/packaged-vs-repo-sha.txt" | tee -a "$LOG"

echo | tee -a "$LOG"
if [ "$FAIL" -eq 0 ]; then echo "WO29 SELF-CHECK: ALL GATES PASS" | tee -a "$LOG"; else
  echo "WO29 SELF-CHECK: FAILURES PRESENT" | tee -a "$LOG"; fi
exit "$FAIL"
