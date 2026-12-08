#!/usr/bin/env bash
#
# WO36a evidence gate run — raw output into docs/security/evidence/wo36a/.
#
# The toolchain rail (SECURITY.md) binds: the rustup 1.99.1 toolchain, selected
# explicitly off the global PATH, is what is exercised. Nothing here changes the
# global PATH, relaxes a pin, touches Windows/Electron, or adds a dependency.
#
# This script runs the WO36a gate set and captures the headless keyboard
# transcripts and the stop/partial-outcome worker-body logs. The two extra
# evidence files produced by separate, documented steps are:
#   * settings-logs.txt        — the temporary probe example (see README.md)
#   * failing-before-*.txt      — the three reverted-fix mutations (see README.md)
#   * theme-capture.txt + *.png — the per-theme grim capture on the headless output
set -uo pipefail

REPO="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
OUT="$REPO/docs/security/evidence/wo36a"
mkdir -p "$OUT"
cd "$REPO" || exit 1

# Toolchain: explicit rustup bin dir, no system-default change.
export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER

{
  echo "date: $(date -Is)"
  echo "host: $(uname -srm)"
  echo "os: $(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")"
  echo "cpu: $(grep -m1 -E 'Model|model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')  cores=$(nproc)"
  echo "mem: $(free -h | awk '/^Mem:/{print $2" total, "$7" available"}')"
  echo "display: WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-<unset>} DISPLAY=${DISPLAY:-<unset>} XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-<unset>}"
  echo "compositor outputs: $(XDG_RUNTIME_DIR=/run/user/1000 WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-0} wlr-randr 2>/dev/null | head -1 || echo '<wlr-randr unavailable>')"
  echo "commit: $(git rev-parse HEAD 2>/dev/null || echo '<uncommitted tree>')"
  echo "tree: $(git status --porcelain | wc -l) changed paths at start"
} >"$OUT/host.txt"

{
  echo "cargo --version: $(cargo --version)"
  echo "rustc --version: $(rustc --version)"
  echo "which cargo: $(command -v cargo)"
  echo "which rustc: $(command -v rustc)"
  echo "SECURITY.md authority: rustc/cargo 1.99.1; declared floor rust-version = 1.89 (metadata only)"
} >"$OUT/toolchain.txt"

run() { # run <logname> <cmd...>
  local name="$1"
  shift
  {
    echo "\$ $*"
    echo
    "$@" 2>&1
    local rc=$?
    echo
    echo "EXIT=$rc"
  } >"$OUT/$name.txt"
}

# --- the WO36a gate set -----------------------------------------------------
run 01-fmt            cargo fmt --all -- --check
run 02-clippy         cargo clippy --workspace --all-targets -- -D warnings
run 03-test           cargo test --workspace
run 04-build-cli-debug   cargo build --locked --offline -p ffimzo-cli
run 05-build-cli-release cargo build --locked --offline --release -p ffimzo-cli
run 06-build-gui-debug   cargo build --locked --offline -p ffimzo-gui
run 07-cli-acceptance bash scripts/cli_acceptance.sh

# --- keyboard transcript (the app-level headless egui tests) ----------------
# These tests print a per-pane transcript on stdout; --nocapture keeps it.
{
  echo "\$ cargo test -p ffimzo-gui --lib app::tests -- --nocapture --test-threads=1"
  echo
  cargo test -p ffimzo-gui --lib app::tests -- --nocapture --test-threads=1 2>&1
  rc=$?
  echo
  echo "EXIT=$rc"
} >"$OUT/keyboard-transcript.txt"

# --- the settings store tests ----------------------------------------------
{
  echo "\$ cargo test -p ffimzo-gui --lib settings::tests -- --nocapture --test-threads=1"
  echo
  cargo test -p ffimzo-gui --lib settings::tests -- --nocapture --test-threads=1 2>&1
  rc=$?
  echo
  echo "EXIT=$rc"
} >"$OUT/settings-tests.txt"

# --- the stop / partial-outcome worker-body tests --------------------------
{
  echo "\$ cargo test -p ffimzo-gui --lib logic::tests -- --nocapture --test-threads=1"
  echo
  cargo test -p ffimzo-gui --lib logic::tests -- --nocapture --test-threads=1 2>&1
  rc=$?
  echo
  echo "EXIT=$rc"
} >"$OUT/stop-partial-tests.txt"

echo "evidence written to $OUT"
