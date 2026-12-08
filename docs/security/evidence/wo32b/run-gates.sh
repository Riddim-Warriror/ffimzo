#!/usr/bin/env bash
#
# WO32b — the post-rename gate run, on the renamed tree.
#
# Mirrors docs/security/evidence/wo32a/run-gates.sh: the explicit rustup 1.99.1
# toolchain on PATH, an isolated CARGO_HOME under target/, one file per command
# under this directory. Runs SEQUENTIALLY (this is a 4-core Raspberry Pi).
#
#   bash docs/security/evidence/wo32b/run-gates.sh
#
# Nothing here writes outside docs/security/evidence/wo32b/ and target/.

set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT"
E="$ROOT/docs/security/evidence/wo32b"

export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER PYTHONPATH
export CARGO_HOME="$ROOT/target/wo24-cargo"
export CARGO_BUILD_JOBS=2 CARGO_TERM_COLOR=never
export TMPDIR="$ROOT/target/wo32b-tmp"
mkdir -p "$TMPDIR"

# toolchain identity
{
    echo '$ which cargo rustc'
    which cargo rustc
    echo '$ cargo --version'
    cargo --version
    echo '$ rustc --version'
    rustc --version
    echo '$ cargo clippy --version'
    cargo clippy --version
    echo '$ rustc --print sysroot'
    rustc --print sysroot
    echo "NOTE: CARGO_HOME=$CARGO_HOME (as WO32a; required for the byte-reproducible release build)"
} >"$E/toolchain.txt" 2>&1

{
    echo '$ uname -a'
    uname -a
    echo '$ nproc'
    nproc
    echo '$ git rev-parse HEAD'
    git rev-parse HEAD
} >"$E/host.txt" 2>&1

run() {
    local name="$1"; shift
    {
        printf '$ %s\n' "$*"
        "$@"
    } >"$E/$name.txt" 2>&1
    local rc=$?
    printf 'EXIT_CODE=%s\n' "$rc" >>"$E/$name.txt"
    printf '%-28s EXIT_CODE=%s\n' "$name" "$rc"
    return 0
}

run cargo-test              cargo test --workspace
run cargo-test-ignored      cargo test --workspace -- --ignored --test-threads=1
run cargo-fmt               cargo fmt --all -- --check
run cargo-clippy            cargo clippy --workspace --all-targets -- -D warnings
run cargo-build-release     cargo build --locked --offline --release -p ffimzo-cli
run cargo-build-debug       cargo build --locked --offline -p ffimzo-cli

# acceptance, and the two environment-variable names it accepts
run cli-acceptance          bash scripts/cli_acceptance.sh
run cli-acceptance-ffimzo-env \
    env "FFIMZO_BIN=$ROOT/target/debug/ffimzo" bash scripts/cli_acceptance.sh
run cli-acceptance-omziff-env \
    env "OMZIFF_BIN=$ROOT/target/debug/ffimzo" bash scripts/cli_acceptance.sh

# the temp-hygiene scan must be able to fail (WO32b task 3.1)
run temp-hygiene-selftest   bash scripts/temp_hygiene_selftest.sh

# the separate fuzz workspace (not built by the stable gates). libfuzzer-sys is
# cached in the default ~/.cargo, not the in-tree wo24-cargo.
run fuzz-check env CARGO_HOME="$HOME/.cargo" CARGO_TARGET_DIR="$ROOT/fuzz/target" \
    cargo check --manifest-path fuzz/Cargo.toml

# the rename oracle: the frozen pre-rename fixtures, read by the new binary
run old-fixtures-oracle     bash "$E/verify-old-fixtures.sh" "$ROOT/target/release/ffimzo"

# both-cipher interop, against the FROZEN fixtures
FIX="$E/../wo32a/fixtures"
for cipher in aes256gcm xchacha20poly1305; do
    run "interop-$cipher" env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py \
        "$FIX/containers/$cipher/multi-chunk.omziff" "$FIX/plain/multi-chunk.bin" "$FIX/pw.txt"
done

echo "WO32b gates complete"
