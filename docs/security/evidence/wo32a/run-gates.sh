#!/usr/bin/env bash
#
# WO32a — the untouched-tree gate run, on the frozen pre-rename baseline.
#
# Mirrors docs/security/evidence/wo31/gates.py: the explicit rustup 1.99.1
# toolchain on PATH, an isolated CARGO_HOME under target/ so no global Cargo
# state is touched, and one file per command under this directory. Runs the
# whole set SEQUENTIALLY (this is a 4-core Raspberry Pi with ~1.6 GiB free RAM).
#
#   bash docs/security/evidence/wo32a/run-gates.sh
#
# Nothing here writes outside docs/security/evidence/wo32a/ and target/.

set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT"
E="$ROOT/docs/security/evidence/wo32a"

export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER PYTHONPATH
export CARGO_HOME="$ROOT/target/wo24-cargo"
export CARGO_BUILD_JOBS=2 CARGO_TERM_COLOR=never
export TMPDIR="$ROOT/target/wo32a-tmp"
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
    echo "NOTE: CARGO_HOME=$CARGO_HOME (isolated under target/; the committed Cargo.lock's"
    echo "      registry sources are embedded in the binary, so builds must use this same"
    echo "      CARGO_HOME to reproduce the WO31-recorded release hash byte-for-byte)"
} >"$E/toolchain.txt" 2>&1

{
    echo '$ uname -a'
    uname -a
    echo '$ nproc'
    nproc
    echo '$ free -m'
    free -m
    echo '$ df -h .'
    df -h .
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
run cargo-build-release     cargo build --locked --offline --release -p omziff-cli
run cargo-build-debug       cargo build --locked --offline -p omziff-cli
run cli-acceptance          bash scripts/cli_acceptance.sh
run cli-acceptance-release  bash scripts/cli_acceptance.sh "$ROOT/target/release/omziff"

# both-cipher interop, against the FROZEN fixtures (not fresh ones)
FIX="$E/fixtures"
for cipher in aes256gcm xchacha20poly1305; do
    run "interop-$cipher" .venv/bin/python scripts/interop_check_python.py \
        "$FIX/containers/$cipher/multi-chunk.omziff" "$FIX/plain/multi-chunk.bin" "$FIX/pw.txt"
done

# summary.json
python3 "$E/summarize.py"

echo "WO32a gates complete"
