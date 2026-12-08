# Deliverables — concrete inventory

Everything below describes the tree at commit
`b38279248f6564540754ac99cc6dcae597452fce` (`fix: atomic randbytes overwrite
guard; refresh windows artifacts` — the WO31 post-review fix run), **not** at
`HEAD`, which has moved on since. Sizes/hashes are from that run
(`docs/security/evidence/wo31/`), host: Raspberry Pi aarch64, `rustc`/`cargo`
1.99.1. Later work orders keep their own evidence directories: WO32a froze the
pre-rename compatibility baseline at `4832aec`, and WO32b (`docs/security/evidence/wo32b/`)
renamed the product — naming only, format unchanged. The earlier final proof run stays in `docs/security/evidence/final/` and
its WO26/WO28/WO29 figures remain in `PROGRESS.md` as historical records. The
Definition-of-Done checklist that consumes these is
[`docs/DEFINITION_OF_DONE.md`](DEFINITION_OF_DONE.md).

## 1. Source tree and crate layout

A Cargo workspace, `edition = "2021"`, `rust-version = "1.89"`, `resolver = "3"`,
**49 Rust source files / ~18,500 lines**, six crates (`Cargo.toml`):

| crate | files | owns |
|---|---|---|
| `crates/ffimzo-core` | 5 | wire-format vocabulary: `CipherId`, `KdfId`, `ContainerHeader` parse/serialise, `FormatError`, reader policy (`policy.rs`). No crypto, no I/O. |
| `crates/ffimzo-crypto` | 5 | the only place primitives are called: Argon2id (`kdf.rs`), AEAD seal/open + per-chunk nonce derivation (`aead.rs`), OS-CSPRNG helpers. |
| `crates/ffimzo-files` | 22 | container framing + streaming chunked AEAD, atomic temp output (`tempout.rs`), hashing, `omsf` split/merge, `oapx` append, decoy generator, random-byte generation (`randbytes.rs`), best-effort shred core. |
| `crates/ffimzo-cli` | 11 | the `ffimzo` binary: arg parsing, password acquisition, messages, exit codes (incl. `randbytes.rs`). |
| `crates/ffimzo-gui` | 5 | the `eframe`/`egui` desktop app; `logic.rs`/`genpass.rs` are egui-free, `app.rs` is rendering only. |
| `crates/ffimzo-legacy` | 1 | boundary only: `legacy_read_supported() == false`, `NotImplemented`/`BlockedPendingWindowsVectors`. |

Dependency direction is one-way (UI → business logic → crypto → format
vocabulary); `#![forbid(unsafe_code)]` in every library crate. Diagram and the
"must never contain" table: [`ARCHITECTURE.md`](../ARCHITECTURE.md).

Supporting: `scripts/` (42 Python/shell helpers), `tests/` (`verify_phase1.py`,
`verify_phase2.py` — static-evidence consistency checks, not app tests),
`assets/` (empty), `vendor/` (git-ignored: the untrusted original binary and
analysis dumps — not redistribution material).

## 2. CLI binary (built on this host)

| field | value |
|---|---|
| path | `target/release/ffimzo` (`cargo build --locked --release -p ffimzo-cli`) |
| size | **2,165,304 bytes** |
| SHA-256 | `4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34` |
| proof | `docs/security/evidence/wo31/summary.json` → `release`; build log `cargo-build-release.txt` (earlier run: `docs/security/evidence/final/`) |

> **The size/hash above are the *pre-rename* build** (WO26/WO31), written when the
> path was `target/release/omziff`. The WO32b rename changes the crate name
> embedded in the binary (panic locations), so the same source now builds to
> `target/release/ffimzo` at **2,166,008 bytes**, SHA-256
> `af4e1994ce8474a13a3ff9ac2f2fbc1a4f8811ccd4c58206ec19e804c0d579a6`
> (`docs/security/evidence/wo32b/summary.json`) — a naming change, not a source
> change. Wherever this document and the phase logs cite a pre-rename hash, read
> it against the pre-rename path.

Eleven subcommands: `encrypt`, `decrypt`, `info`, `hash`, `genpass`,
`randbytes`, `shred`, `split`, `merge`, `append`, `decoy`. Exit-code contract:
1 structural/I-O, 2 authentication, 3 policy refusal. Exercised by 16 acceptance
checks + **33** CLI integration tests (`crates/ffimzo-cli/tests/cli.rs`; the count
is the `tests/cli.rs` target result in
`docs/security/evidence/wo31/cargo-test.txt` — an earlier draft of this document
said 30, which its own log contradicts. The WO32b rename adds one more,
`cli_default_output_extension_is_ffimzo_and_strips_both`, so the current tree has
34).

## 3. GUI

- Source: `crates/ffimzo-gui` (`eframe`/`egui` 0.32.3, glow/OpenGL-ES backend).
- Eight panes: Encrypt, Decrypt, Password, Hash, Shredder, Split/Merge,
  Utilities, Settings (`crates/ffimzo-gui/src/app.rs`, `Pane` enum).
- **Built and run on this host (Linux/Wayland)**; run for the captures. The
  debug binary is `target/debug/ffimzo-gui`. **No Linux release GUI binary is
  produced as a deliverable** (the release build in the proof run is CLI-only).
- Windows GUI: cross-compiled only — see §4. **Never executed.**

## 4. Windows artifacts (Phase 11 **incomplete**)

Three PE32+ x86-64 executables and one **portable ZIP** under `dist/`,
cross-compiled **on this aarch64 Linux host**, plus `dist/SHA256SUMS` (verified
with `sha256sum -c`), `dist/SHA256SUMS.zip` (the ZIP's own hash) and
`dist/README.md` (the mandatory labelling):

| file | size (B) | SHA-256 | subsystem | signed |
|---|---|---|---|---|
| `omziff-cli-x86_64-msvc.exe` | 1,662,464 | `70c5f7aa2a75ecec503f93599156026f7fd2876c88b8e1879db068e95e9c1f0d` | console (3) | no (`0/0`) |
| `omziff-gui-x86_64-msvc.exe` | 6,227,968 | `a2641eb97a8bb050b34101e51bd0c3273797212a66c0679e5f7bfd6a68f0ee00` | console (3) | no (`0/0`) |
| `omziff-cli-x86_64-gnu.exe` | 3,455,585 | `d98a63c92444e5eb1b29e29f4f580f7b8ee441ea6c242dd536a021831cd78348` | console (3) | no (`0/0`) |
| `omziff-0.1.0-x86_64-msvc-portable.zip` | 3,394,007 | `178e3c04fab6e2faa27d65a72e52f294caf246a2dca6353e691af9f73046d254` | — (archive) | n/a |

Two **Windows-side handoff artifacts** accompany the binaries, because the only
outstanding work needs a machine this one is not:

- `dist/verify-on-windows.ps1` — a PowerShell script a human runs on Windows to
  turn "an artifact exists" into "verified": hash vs `SHA256SUMS`, CLI startup,
  round trips on **both** ciphers, wrong-password and tamper rejection,
  `randbytes` (including the dangling-symlink case that was a real defect on
  Linux), the shredding rails in **`--dry-run` only**, and a 10-second GUI launch.
  It writes only under `%TEMP%` and prints a paste-back block. It has **not been
  run anywhere** — it is unexecuted too, and the tree says so.
- `dist/WINDOWS-HANDOFF.md` — the two jobs, separated: **Job A** verify our
  binaries; **Job B** generate legacy test vectors by running the *original*
  Omziff in a disposable offline VM (record cipher, exact password, file hashes;
  encrypt twice with identical inputs to expose any random IV/salt; capture
  boundary sizes). Job B is the only route to the seven Phase 4 unknowns, and it
  is the one step this project has never been able to take.

**Never executed, unsigned, console subsystem** (including the GUI), **no
installer**. The portable ZIP (WO31 refresh; first produced in WO29) holds the two MSVC executables plus
`README-PORTABLE.txt`, `LICENCE-NOTICE.txt` and a `SHA256SUMS`; it is an
**archive, not an installer**, and it is **not** a compatibility claim — the
executables inside it are the same never-executed bytes. Packaging was verified
by extraction (`sha256sum -c` + `pe_signature_check.py` on the extracted copies,
`docs/security/evidence/wo31/`). Per-file PE parse: `docs/security/evidence/wo31/pe-*.json`
(earlier: `final/pe-check-*.txt`, `wo25b/pe-check-*.json`). All three images now
carry `randbytes` (static string check); none has been executed on Windows. The existence of these bytes is **not** a Windows
compatibility claim — `dist/README.md`, `COMPARISON.md` row 13, `TASKS.md` →
"Phase 11".

## 5. Evidence directories

| directory | contents |
|---|---|
| `docs/reverse_engineering/` (1.6 MB) | Phase 1/2 static analysis: acquisition, PE/header/section/import/strings dumps, DFM recovery, crypto identification, formats/features, and 67 numbered raw-evidence files under `evidence/` (numbered `01..67`, no gaps); plus independent verification notes (`03`,`04`,`08`). |
| `docs/security/` | policies and specs: legal/clean-room (`01`), dependency decisions (`02`), file-format v1 (`03`), phase-5 reviews (`04`–`07`), fuzzing approach (`08`), phase-6 review (`09`), split/merge format (`10`), GUI/split-merge review (`10_gui…`), WO23 recovery (`11`), advisory triage (`12`), append format (`13`), decoy generator (`14`). |
| `docs/security/evidence/` (1.1 MB) | committed gate output per work order: `audit/`, `fuzz/` (+ `asan-unavailable/`), `phase6/`, `phase9/`, `phase10/`, `phase12/`, `wo23/`, `wo24/`, `wo25b/`, `wo28/` (`perf-final.txt`, the `VmHWM` re-measurement cited by `COMPARISON.md` row 16), and the **final proof run** `final/` (+ `final/fuzz/`). |
| `docs/evidence/gui/` (1.7 MB) | **17** `grim` PNG captures of the real GUI (dark + light), a README explaining each, re-scored 17/17 in `final/gui-shots.txt`. |
| `fuzz/` (513 MB build; 704 KB corpus) | a separate workspace with four libFuzzer targets (`fuzz_header`, `fuzz_manifest`, `fuzz_append`, `fuzz_legacy_stub`) and a committed corpus under `fuzz/corpus/`. |

## 6. Documentation index (one line each)

| file | purpose |
|---|---|
| `README.md` | what this is / what it is not, build + verification instructions. |
| `PROJECT_BRIEF.md` | the assignment (input, not our output). |
| `docs/DEFINITION_OF_DONE.md` | the brief's twelve completion items checked against evidence. |
| `docs/DELIVERABLES.md` | this inventory. |
| `ARCHITECTURE.md` | crate layout, dependency direction, invariants, build/toolchain. |
| `SECURITY.md` | threat model, guarantees and non-guarantees, phase security status. |
| `docs/COMPARISON.md` | Phase 12 original-vs-modern comparison, per-cell sourced. |
| `docs/feature_matrix.md` | 33-row feature inventory with A–E classification. |
| `FEATURE_MATRIX.md` | pointer to the canonical matrix. |
| `TASKS.md` | per-phase task status, including the Phase 4 unknowns list. |
| `PROGRESS.md` | chronological phase log with raw gate output per phase. |
| `docs/security/01_legal_and_clean_room.md` | the clean-room boundary and licence constraints. |
| `docs/security/02_dependency_decisions.md` | pinned crypto deps, MSRV, audit outcome. |
| `docs/security/03_file_format_v1.md` | normative OMZIFF v1 container spec. |
| `docs/security/10_split_merge_format.md` | normative `omsf` v1 spec. |
| `docs/security/13_append_format.md` | normative `oapx` v1 spec. |
| `docs/security/14_decoy_generator.md` | decoy guarantees and non-guarantees. |
| `docs/security/08_fuzzing_approach.md` | fuzzing coverage, commands, sanitizer gap. |
| `docs/security/12_advisory_triage.md` | the two quick-xml advisories and the five warnings. |
| `dist/README.md` | mandatory labelling of the cross-compiled Windows PEs. |
| `dist/README-PORTABLE.txt` | the same labelling for the end user, shipped inside the portable ZIP. |
| `dist/LICENCE-NOTICE.txt` | clean-room notice: original code, no Omziff code/assets/UI text; where the legacy files must not be redistributed. |
| `docs/evidence/gui/README.md` | what each GUI capture shows and how it was verified. |
| `docs/reverse_engineering/{01..08}*.md` | static-analysis and RE write-ups. |
| `docs/security/{04..07,09,10_gui…,11,12_final_reverification}*.md` | independent review records. |
| `docs/security/11_final_verification.md` | the **WO27 final independent verification** (reviewer fable-bot): the twelve DoD items re-checked, findings **D1–D6**, and the residual-risk statement. Its findings are addressed in the WO28 section of `PROGRESS.md`/`TASKS.md`. *(Note: two files now share the `11_` prefix — this report and `11_wo23_recovery.md`; the glob above matches both. The collision is the reviewer's own note in that report's header.)* |
| `docs/security/12_final_reverification.md` | the **WO30 re-verification** (reviewer fable-bot): D1–D6 re-checked and closed, and the three new findings this work order fixes — **N1** (non-atomic `randbytes` clobber guard), **N2** (stale pre-`randbytes` ZIP binaries), **N3** (helper count). Its own header flags the `12_` filename collision with `12_advisory_triage.md`. |

## 7. Build and verify on this host

WO31 fixes the re-review's N1–N3. The input report is
`docs/security/12_final_reverification.md` (distinct from
`12_advisory_triage.md`, despite the shared numeric prefix). Current raw gates,
regressions, build logs and static PE/ZIP checks live in
`docs/security/evidence/wo31/`; earlier evidence directories remain historical.

Toolchain path requirement: the workspace needs **Rust ≥ 1.89**; on this host
that is the rustup `stable` toolchain. Select its `bin` directory explicitly (no
system-default change) and clear the old Debian clippy wrapper:

```sh
export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
cargo build --locked --release -p ffimzo-cli -p ffimzo-gui   # binaries
```

Exact commands to reproduce the verification set (raw output already committed
under `docs/security/evidence/final/`):

```sh
# All Linux gates + release build + both-cipher interop + cargo audit +
# GUI-shot check + PE re-verification, into evidence/final/:
env -u PYTHONPATH .venv/bin/python scripts/wo26_final_gates.py

# Individually:
cargo test --workspace
cargo test --workspace -- --ignored --test-threads=1
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
bash scripts/cli_acceptance.sh
env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py <container> <plaintext> <password-file>
CARGO_HOME="$PWD/target/wo23-cargo" PATH="$PWD/target/wo23-tools/bin:$PATH" \
  cargo audit --db "$PWD/target/wo23-advisory-db" --no-fetch --file Cargo.lock

# Bounded coverage-guided fuzz run (nightly + cargo-fuzz), into evidence/final/fuzz/:
SANITIZER=none bash scripts/wo26_fuzz.sh 60
```

The interop check takes three arguments (container, expected plaintext,
password-file); the runner builds disposable fixtures under the git-ignored
`target/`. `scripts/wo26_final_gates.py` re-uses the git-ignored WO24 Cargo home
(`target/wo24-cargo`) so the build is incremental, and pins `TMPDIR` under
`target/`. `cargo audit` uses the pinned RustSec database clone at
`target/wo23-advisory-db` (revision `965bf9ad083b58e6340d65829d85217b18be9290`)
and the `cargo-audit 0.22.2` binary installed at `target/wo23-tools/bin`.

**Reproducibility note (final-review D6).** The release-binary SHA-256 recorded
above is bit-reproducible **only** under the pinned
`CARGO_HOME=target/wo24-cargo` that `scripts/wo26_final_gates.py` uses (and that
the WO28 refresh re-ran). A bare `cargo build --locked --release -p ffimzo-cli`
with the default `~/.cargo` embeds a *different* registry source path and
therefore produces a **different** hash for the same source — roughly a 48-byte
size delta from the embedded path length. It is not tampering and not a build
reproducibility guarantee: verify on the documented path before comparing hashes.
