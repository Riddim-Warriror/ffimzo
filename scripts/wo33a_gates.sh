#!/usr/bin/env bash
# WO33a gate run — raw output into docs/security/evidence/wo33a/.
#
# The toolchain rail (SECURITY.md) binds: rustup 1.99.1 off the global PATH is what
# is exercised. Nothing here changes the PATH globally, relaxes a pin, or touches
# Windows/Electron.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$REPO/docs/security/evidence/wo33a"
mkdir -p "$OUT"
cd "$REPO" || exit 1

# Toolchain: explicit rustup bin dir, no system-default change.
export PATH="$HOME/.cargo/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER

{
  echo "date: $(date -Is)"
  echo "host: $(uname -srm)"
  echo "os: $(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")"
  echo "display: WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-<unset>} DISPLAY=${DISPLAY:-<unset>}"
  echo "commit: $(git rev-parse HEAD 2>/dev/null || echo '<uncommitted tree>')"
  echo "tree: $(git status --porcelain | wc -l) changed paths at start"
} >"$OUT/host.txt"

{
  echo "cargo --version: $(cargo --version)"
  echo "rustc --version: $(rustc --version)"
  echo "which cargo: $(command -v cargo)"
} >"$OUT/toolchain.txt"

run() { # run <logname> <cmd...>
  local name="$1"
  shift
  {
    echo "\$ $*"
    echo
    "$@" 2>&1
    local rc=$? # captured immediately: a later `echo` would overwrite $?
    echo
    echo "EXIT=$rc"
  } >"$OUT/$name.txt"
}

run cargo-fmt cargo fmt --all -- --check
run cargo-clippy cargo clippy --workspace --all-targets -- -D warnings
run cargo-test cargo test --workspace
run cargo-test-ignored cargo test --workspace -- --ignored
run build-cli-debug cargo build --locked --offline -p ffimzo-cli
run build-cli-release cargo build --locked --offline --release -p ffimzo-cli
run build-gui-debug cargo build --locked --offline -p ffimzo-gui
if cargo audit --version >/dev/null 2>&1; then
  run cargo-audit cargo audit
else
  {
    echo "\$ cargo audit"
    echo
    echo "cargo-audit is NOT installed on this host (cargo audit --version failed)."
    echo "No advisory scan was run for this order. The locked graph is unchanged by"
    echo "WO33a except for the three embedded font files, which are data, not crates."
    echo
    echo "EXIT=127"
  } >"$OUT/cargo-audit.txt"
fi

# The machine-readable contrast table, emitted by the gate itself.
FFIMZO_CONTRAST_TABLE="$OUT/contrast-table.json" \
  cargo test --offline -p ffimzo-gui --test theme_gate machine_readable_contrast_table \
  >"$OUT/contrast-table-run.txt" 2>&1

# Font hashes, exactly as embedded.
{
  echo "# exact file, byte size and SHA-256 of every embedded face"
  for f in crates/ffimzo-gui/assets/fonts/*.ttf; do
    printf '%s  %8s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c%s "$f")" "$f"
  done
  echo
  echo "# licence texts"
  for f in crates/ffimzo-gui/assets/fonts/*.txt; do
    printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"
  done
} >"$OUT/font-hashes.txt"

# Negative control: the gate must fail when a defect is planted. This is the
# real output from the two defects this order found in its own gate — recorded
# before the fix, not simulated after it.
cp /tmp/ffimzo_wo33a_test.log "$OUT/negative-control-prefix-evidence.txt" 2>/dev/null || true

echo "evidence written to $OUT"
