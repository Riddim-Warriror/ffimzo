# WO24 gate evidence

Raw output of `scripts/wo24_gates.py` on this host (Raspberry Pi, aarch64, 4
cores, 3.7 GiB RAM, microSD root), run with the explicit rustup toolchain on
`PATH` (`rustc 1.99.1`, `cargo 1.99.1`, `clippy 0.1.99`) and an isolated
`CARGO_HOME` under `target/` so no global Cargo state is touched.

Each file is the command, its complete output and `EXIT_CODE=`:

| file | command |
| --- | --- |
| `rustc.txt`, `cargo.txt`, `clippy-version.txt` | toolchain identity |
| `cargo-test.txt` | `cargo test --workspace` — **206 passed, 0 failed, 3 ignored** across 25 targets |
| `cargo-test-ignored.txt` | `cargo test --workspace -- --ignored --test-threads=1` — the 3 large-file tests |
| `cargo-fmt.txt` | `cargo fmt --all -- --check` |
| `cargo-clippy.txt` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `cargo-build.txt` | `cargo build --locked --workspace` |
| `cli-acceptance.txt` | `bash scripts/cli_acceptance.sh` — **16/16**, including checks 15 (append) and 16 (decoy) added by this work order |
| `encrypt-{cipher}.txt` | `omziff encrypt` fixtures (300 000 bytes, 64 KiB chunks) |
| `interop-{cipher}.txt` | `scripts/interop_check_python.py` — independent Python/OpenSSL implementations reading our containers: **INTEROP PASS** for AES-256-GCM and XChaCha20-Poly1305 |
| `summary.json` | machine-readable roll-up: every exit code, the test totals, and the SHA-256 of the built `omziff` / `omziff-gui` binaries |

Interop is genuinely independent: the Python script re-derives the key with its
own Argon2id, re-derives each chunk nonce from the header's base nonce, and
decrypts with OpenSSL's AES-GCM / ChaCha20-Poly1305. It consumes the container
exactly (`300160/300160` and `300172/300172` bytes) and compares the plaintext
byte-for-byte.

**What this establishes, and what it does not.** A green run means the tests,
lints, locked build, black-box acceptance checks and independent interop pass on
*this* host and *this* toolchain. It is not a Windows build (none existed at this
commit — Phase 11 not started; a cross-compiled PE was added later under `dist/`,
never executed), not a claim about the legacy formats (Phase 4 blocked),
and not physical-media erasure (see `SECURITY.md`).

The WO24 work also produced two GUI captures
(`docs/evidence/gui/dark_utilities.png`, `light_utilities.png`) from the real
binary on the live Wayland session, each verified by `scripts/gui_shot_check.py`
before publication.