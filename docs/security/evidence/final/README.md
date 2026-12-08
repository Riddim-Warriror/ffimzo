# Final proof run — raw gate evidence

Output of the consolidated verification sweep on the frozen tree, produced by
`scripts/wo26_final_gates.py` (Linux gates) and `scripts/wo26_fuzz.sh` (bounded
coverage-guided fuzzing). Nothing here is a summary: each `*.txt` is the literal
stdout+stderr of one command, ending in `EXIT_CODE=<n>`.

| file | command |
|---|---|
| `host.txt` | machine/kernel/RAM/disk + UTC date (so the numbers are interpretable) |
| `summary.json` | machine-readable results, test totals, release-binary hashes |
| `rustc.txt`, `cargo.txt`, `clippy-version.txt` | toolchain versions |
| `cargo-test.txt` | `cargo test --workspace` (206 passed / 0 failed / 3 ignored) |
| `cargo-test-ignored.txt` | the 3 slow/large tests run with `--ignored` (all pass) |
| `cargo-fmt.txt`, `cargo-clippy.txt` | `fmt --check`, `clippy … -D warnings` |
| `cargo-build-release.txt` | `cargo build --locked --release -p omziff-cli` |
| `cli-acceptance.txt` | `scripts/cli_acceptance.sh` (16/16) |
| `encrypt-*.txt`, `interop-*.txt` | both-cipher encrypt + independent-Python interop |
| `cargo-audit.txt` | `cargo audit` against the pinned RustSec DB (exit 0) |
| `gui-shots.txt` | `scripts/check_committed_shots.py` (17/17 captures) |
| `pe-check-*.txt` | `scripts/pe_signature_check.py` on each `dist/*.exe` |
| `runner.log` | every command above concatenated |
| `fuzz/` | `run-header.txt` + one log per libFuzzer target (bounded 60 s each) |

Host: Raspberry Pi, aarch64, 4 cores, `MemTotal` 3.9 GB, kernel
`6.18.33+rpt-rpi-v8`, microSD root, `rustc`/`cargo` **1.99.1**. Reproduce:
`env -u PYTHONPATH .venv/bin/python scripts/wo26_final_gates.py` then
`SANITIZER=none bash scripts/wo26_fuzz.sh 60`.

The cross-compiled Windows PEs checked here are **never executed, unsigned and
console subsystem**; the check parses their headers only. See
[`../../../dist/README.md`](../../../dist/README.md).
