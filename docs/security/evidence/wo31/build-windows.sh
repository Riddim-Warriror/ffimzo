#!/usr/bin/env bash
# Run from repo root. Reuses the installed SDK copied into the workdir; no downloads.
set -euo pipefail
export PATH="$PWD/target/wo31-tools:$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
export CARGO_HOME="$PWD/target/wo24-cargo" CARGO_BUILD_JOBS=2 CARGO_TERM_COLOR=never
export TMPDIR="$PWD/target/wo31-tmp"
export XWIN_CACHE_DIR="$PWD/target/wo31-cache/cargo-xwin"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
E=docs/security/evidence/wo31
run() {
  local log="$1"; shift
  printf '$ %s\n' "$*" > "$E/$log"
  local rc=0
  "$@" >> "$E/$log" 2>&1 || rc=$?
  printf 'EXIT_CODE=%s\n' "$rc" >> "$E/$log"
  printf '%s EXIT_CODE=%s\n' "$log" "$rc"
  return "$rc"
}
run build-msvc-current.txt <home>/.cargo/bin/cargo-xwin xwin build --frozen --release -p omziff-cli -p omziff-gui --target x86_64-pc-windows-msvc
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
run build-gnu.txt cargo build --frozen --release -p omziff-cli --target x86_64-pc-windows-gnu
cp target/x86_64-pc-windows-msvc/release/omziff.exe dist/omziff-cli-x86_64-msvc.exe
cp target/x86_64-pc-windows-msvc/release/omziff-gui.exe dist/omziff-gui-x86_64-msvc.exe
cp target/x86_64-pc-windows-gnu/release/omziff.exe dist/omziff-cli-x86_64-gnu.exe
sha256sum dist/*.exe
