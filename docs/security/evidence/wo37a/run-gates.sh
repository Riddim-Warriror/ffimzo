#!/usr/bin/env bash
#
# WO37a — gate run for the cleanup threat model and safety contract.
#
# Mirrors docs/security/evidence/wo34a/run-gates.sh: the explicit rustup 1.99.1
# toolchain on PATH (the exercised toolchain; the workspace floor is 1.89 and the
# /usr/bin 1.85.1 cannot build this tree), an isolated CARGO_HOME under target/,
# one file per command under this directory. Runs SEQUENTIALLY (4-core Pi).
#
#   bash docs/security/evidence/wo37a/run-gates.sh
#
# Nothing here writes outside docs/security/evidence/wo37a/ and target/.

set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT"
E="$ROOT/docs/security/evidence/wo37a"

export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER PYTHONPATH
export CARGO_HOME="$ROOT/target/wo24-cargo"
export CARGO_BUILD_JOBS=2 CARGO_TERM_COLOR=never
export TMPDIR="$ROOT/target/wo37a-tmp"
mkdir -p "$TMPDIR"

{
    echo '$ which cargo rustc strace'
    which cargo rustc strace
    echo '$ cargo --version'
    cargo --version
    echo '$ rustc --version'
    rustc --version
    echo '$ cargo clippy --version'
    cargo clippy --version
    echo '$ rustc --print sysroot'
    rustc --print sysroot
    echo '$ strace -V'
    strace -V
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
    printf '%-34s EXIT_CODE=%s\n' "$name" "$rc"
    return 0
}

# Whole workspace: proves the new module and suite did not break anything.
run cargo-test              cargo test --workspace
run cargo-test-ignored      cargo test --workspace -- --ignored --test-threads=1
run cargo-fmt               cargo fmt --all -- --check
run cargo-clippy            cargo clippy --workspace --all-targets -- -D warnings

# The new WO37a suite on its own: live tests, then the ignored (blocked) cases.
run cargo-test-cleanup           cargo test -p ffimzo-files --test cleanup
run cargo-test-cleanup-ignored   cargo test -p ffimzo-files --test cleanup -- --ignored --test-threads=1

echo "WO37a gates complete"
