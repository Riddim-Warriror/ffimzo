#!/usr/bin/env bash
#
# WO34a — the full gate run for the machine-readable action contracts.
#
# Mirrors docs/security/evidence/wo32b/run-gates.sh: the explicit rustup 1.99.1
# toolchain on PATH (the exercised toolchain; the workspace floor is 1.89 and
# the /usr/bin 1.85.1 cannot build this tree), an isolated CARGO_HOME under
# target/, one file per command under this directory. Runs SEQUENTIALLY (this
# is a 4-core Raspberry Pi).
#
#   bash docs/security/evidence/wo34a/run-gates.sh
#
# Nothing here writes outside docs/security/evidence/wo34a/ and target/.

set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT"
E="$ROOT/docs/security/evidence/wo34a"

export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER PYTHONPATH
export CARGO_HOME="$ROOT/target/wo24-cargo"
export CARGO_BUILD_JOBS=2 CARGO_TERM_COLOR=never
export TMPDIR="$ROOT/target/wo34a-tmp"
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
    echo "NOTE: CARGO_HOME=$CARGO_HOME (as WO32b; required for the byte-reproducible release build)"
    echo "NOTE: the workspace declares rust-version = 1.89; SECURITY.md records 1.99.1 as the exercised toolchain."
} >"$E/toolchain.txt" 2>&1

{
    echo '$ uname -a'
    uname -a
    echo '$ nproc'
    nproc
    echo '$ date -u'
    date -u +%Y-%m-%dT%H:%M:%SZ
    echo '$ git rev-parse HEAD'
    git rev-parse HEAD
    echo '$ git status --porcelain'
    git status --porcelain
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

# the WO34a contract test, on its own and verbose, so its four assertions are visible
run contract-test           cargo test -p ffimzo-cli --bin ffimzo contract:: -- --nocapture

# acceptance
run cli-acceptance          bash scripts/cli_acceptance.sh

# the separate fuzz workspace (not built by the stable gates). libfuzzer-sys is
# cached in the default ~/.cargo, not the in-tree wo24-cargo.
run fuzz-check env CARGO_HOME="$HOME/.cargo" CARGO_TARGET_DIR="$ROOT/fuzz/target" \
    cargo check --manifest-path fuzz/Cargo.toml

# both-cipher interop, against the FROZEN WO32a fixtures (unchanged by this order)
FIX="$E/../wo32a/fixtures"
for cipher in aes256gcm xchacha20poly1305; do
    run "interop-$cipher" env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py \
        "$FIX/containers/$cipher/multi-chunk.omziff" "$FIX/plain/multi-chunk.bin" "$FIX/pw.txt"
done

echo "WO34a gates complete"
