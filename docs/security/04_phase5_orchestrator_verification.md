# Orchestrator verification — Phase 5 crypto core (pre-commit state)

**Author:** orchestrator (Hermes `default` profile) — not the implementing lane
**Subject:** the uncommitted `crates/` workspace written by work order 08, at the point the worker's tool budget ran out.
**Method:** black-box testing of the real built binary plus a *second implementation* of the format, not re-reading the worker's own tests.

## Why this exists

The worker reported "workspace builds, tests mostly pass, one test hangs, fmt/clippy/docs/commit outstanding". That is a claim about its own code. Before letting Phase 5 be committed — and before any later phase builds on it — the crypto container was exercised from outside.

## 1. Toolchain and workspace (reproduced)

- `rustc 1.85.1 (4eb161250 2025-03-15)` / `cargo 1.85.1`, installed from Debian trixie (`aarch64-unknown-linux-gnu`).
- `cargo build --workspace` → `Finished dev profile`, exit 0.
- `cargo test --workspace -- --skip tampered_header_kdf_params_fail` → **50 tests passed, 0 failed**, 1 ignored (the gated large-file test), 1 filtered (the known hang). KAT target confirmed by name: `aes256gcm_kat_against_nist_cavp`, `argon2id_kat_against_rfc9106`, `argon2id_kat_is_sensitive_to_parameters`, `xchacha20poly1305_kat_against_draft_vector`.

## 2. Black-box acceptance on the real CLI (all ten pass)

Encrypted a 300,031-byte file (300,000 random bytes + the 31-character plaintext
canary `OMZIFF-ACCEPTANCE-CANARY-6b1f9c`) with the built `omziff` binary and fast
KDF parameters. These are the figures the committed `scripts/cli_acceptance.sh`
now prints; the original hand-run used a 27-character canary and therefore quoted
300,027 / 300,187 (a 4-byte difference in both figures). Review finding F6:
quote the script's own output so the numbers are reproducible from the repo.

| check | result |
|---|---|
| encrypt | exit 0, 300,191-byte container (160 B overhead: header + per-chunk tags + final tag) |
| plaintext leakage | canary string **absent** from the container |
| decrypt round-trip | exit 0, **SHA-256 byte-identical** to the original |
| wrong password | exit 2, **no plaintext file produced** |
| tampered ciphertext byte | exit 2, **no plaintext file produced** |
| truncated container | exit 1 (rejected) |
| `info` without password | prints magic/version/cipher/KDF params/salt/base nonce/chunk size/chunks/plaintext length |
| two encryptions of the same file | containers **differ** (fresh salt + nonce) |
| temp-file hygiene | no leftover temp/partial files |
| killed decrypt (`SIGKILL` mid-stream) | destination directory left **empty** — no target, no temp entry (review finding F3 regression check) |

The "no plaintext produced" results are the important ones: an interrupted or
unauthenticated decrypt must never surface output at a path, and it does not.
The tenth check goes further than the original nine: it kills a decrypt
mid-stream with `SIGKILL` and asserts the destination directory gains no entry at
all, which is the property the `O_TMPFILE` design provides and the pre-review
implementation did not.

## 3. Cross-implementation interop (the strongest check)

`scripts/interop_check_python.py` parses a container produced by the Rust CLI, re-derives the key with a **different** Argon2id implementation, decrypts every chunk with Python `cryptography` (OpenSSL) rather than the RustCrypto crates, and validates the whole-file final tag.

Result on the same container: **INTEROP PASS** — 5 chunks, 300,031 plaintext bytes reproduced byte-for-byte, container consumed *exactly* (300,191 of 300,191 bytes, no slack). Reproduced twice, exit 0. Both cipher paths (`AESGCM` and `ChaCha20Poly1305` with the inline XChaCha nonce extension) report INTEROP PASS; the XChaCha container is 300,203 bytes (12 more: 24-byte nonce instead of 12).

That establishes the format as independently implementable, which is what the format doc (`03_file_format_v1.md`) claims and what any future interoperable tool depends on. Run it with `env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py <container> <original> <password-file>` — **the `env -u PYTHONPATH` matters**, because this host's agent runtime exports a Python 3.14 `PYTHONPATH` that otherwise makes Python resolve `cryptography`/`argon2` from the wrong venv and fail on `_cffi_backend`.

## 4. Finding worth carrying forward: the MSRV pin

The work order assumed Debian's `rustc 1.85.1` could build the current RustCrypto ecosystem. It cannot: `aes 0.9.4` requires 1.89, `ctutils 0.4.8` requires 1.87, `sha2 0.11.1` requires 1.88. The worker pinned `aes 0.9.2`, `ctutils 0.4.2`, `sha2 0.11.0` and the build works.

Assessment: the pins are patch-level behind current, not stale majors — acceptable, but they must be **recorded and justified** in `docs/security/02_dependency_decisions.md` rather than left implicit. Preferred longer-term fix: a `rustup` toolchain ≥ 1.89 so the pins can be lifted and `cargo audit` can see current advisories. `cargo-audit` is **not** packaged in Debian; a `cargo install cargo-audit` attempt (or an explicit recorded skip) is still owed.

## 5. Not verified here (do not let anyone claim otherwise)

- `cargo fmt --check` and `cargo clippy -- -D warnings` had **not been run** at this point — so the code is not yet claimed clean.
- The hanging test (`tampered_header_kdf_params_fail`) is a **test bug**, not a product bug: it writes byte 16, which is inside `t_cost` (offset 14..18), producing `t_cost = 0x00050001` = 327,681 Argon2id iterations. The fix is one offset. It was excluded from the run above and must be fixed, not deleted.
- No Windows build, no legacy Omziff compatibility, no shredding, no GUI — all out of scope and unclaimed.
- The `--ignored` large-file streaming test was not exercised.
