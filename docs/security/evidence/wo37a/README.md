# WO37a — cleanup threat model and safety contract (design only)

This directory holds the raw gate output for WO37a. The deliverables are:

* `docs/cleanup-safety-contract.md` — the contract and threat model.
* `crates/ffimzo-files/src/cleanup.rs` — the frozen interface (design only,
  fail-closed; no operation touches the filesystem).
* `crates/ffimzo-files/tests/cleanup.rs` — the acceptance suite.

## What this order did and did not do

**Did:** design the safety contract and threat model for the cleanup suite,
freeze the interface (`DeclaredRoot`, `Plan`, `ConsentToken`, `Quarantine`,
`RuleSet`, `MediaHint`, `CleanupError`), implement the **read-only** policy, and
write the acceptance suite with identity canaries. Nothing was deleted, moved,
overwritten or quarantined.

**Did not:** implement the scanner (WO37b) or the destructive backend (WO37c). In
`cleanup.rs`, `scan`, `apply`, `Quarantine::restore` and `Quarantine::purge` all
return `Err(CleanupError::Unimplemented)`, so the destructive path **fails
closed**.

## Gate commands (see `run-gates.sh`)

    bash docs/security/evidence/wo37a/run-gates.sh

Reads `toolchain.txt`, `host.txt`, and one file per command. All six gates exit 0.

| file | meaning |
|---|---|
| `cargo-test.txt` | `cargo test --workspace`: 251 passed, 0 failed, 17 ignored |
| `cargo-test-ignored.txt` | `cargo test --workspace -- --ignored`: 17 passed, 0 failed |
| `cargo-fmt.txt` | `cargo fmt --all -- --check`: exit 0 |
| `cargo-clippy.txt` | `cargo clippy --workspace --all-targets -- -D warnings`: exit 0 |
| `cargo-test-cleanup.txt` | the new suite: 11 passed, 0 failed, 14 ignored |
| `cargo-test-cleanup-ignored.txt` | the new suite `--ignored`: 14 passed, 0 failed |

## How to read the ignored (BLOCKED) results

Every end-to-end case is `#[ignore]`d until WO37c exists. When run with
`--ignored`, each asserts only that the backend **fails closed** and that the
fixture tree is byte-for-byte unchanged. **A green `--ignored` run therefore
proves fail-closed, not verified safety.** Each ignored test is a tripwire: the
moment WO37c starts mutating, the `Unimplemented` assertion fails and the test
must be upgraded to its full assertion (stated in its doc comment and in
`docs/cleanup-safety-contract.md` §10).

## Positive controls

* `identity_snapshot_compares_inode_not_existence` (LIVE) — the canary snapshot
  detects a create-then-delete and an inode replacement, so a blind harness cannot
  pass the end-to-end tests.
* `c1_strace_harness_positive_control` (BLOCKED) — the strace harness observes a
  deliberately created file, so an empty/absent trace cannot read as a pass.

## Not verified

No scan or traversal ran (WO37b absent). No destructive operation ran (WO37c
absent). No real mount was refused (only the filesystem-type policy is tested).
Nothing ran on Windows. See `summary.json` → `not_verified`.
