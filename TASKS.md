# Tasks

## Phase 1 (done)
- [x] Read brief and confirm static-only work order.
- [x] Acquire original-format Omziff 3.3 ZIP and LiberKey repack; verify identical EXE/readme and record qualified provenance.
- [x] Inspect packed PE headers, resources, strings, crypto indicators and safety limitations.
- [x] Search source and licensing; produce 33-row, 10-column evidence-limited feature matrix.
- [x] Verify deliverables: 8 static consistency tests passed; 57 numbered evidence files (evidence/57_verification.txt).
- [x] Commit milestone: `chore: phase 1 acquisition + static baseline`.

## Phase 2 (done)
- [x] Static ASPack unpacking via Unicorn emulation of the packer stub (no Windows execution); recover OEP `0x4e8abc`, imports, DFM forms, crypto tables.
- [x] Dump the unpacked image (`Omziff.unpacked.mem` / `.pe`) and argue legitimacy (entropy collapse, recovered dynamically resolved API name-string inventory, exact DFM parse, cipher tables).
- [x] Identify the compiled-in algorithm set (7 DCPcrypt ciphers + 3 hashes) from the DFM, PACKAGEINFO and error strings; record table VAs, confidence and negatives.
- [x] Recover the `.oss`/`.omf` split-join format (writer and reader), the config INI, and the feature-string inventory.
- [x] Write `docs/reverse_engineering/05_unpacking.md`, `06_crypto_identification.md`, `07_formats_and_features.md`.
- [x] Update `docs/feature_matrix.md` with evidenced cells; keep the placeholder elsewhere; assign A–E where justified.
- [x] Write `tests/verify_phase2.py` (raw-image + evidence + document invariants) and make it pass.
- [x] Update `SECURITY.md`, `PROGRESS.md`, `TASKS.md`.
- [x] Commit milestone: `chore: phase 2 unpack + crypto identification`.

## Phase 3 (done)
- [x] Phase 2 corrective actions: reframe the "import table / recovered imports / IAT" wording as a *dynamically resolved API surface* (no valid `IMAGE_IMPORT_DESCRIPTOR` array) across docs, evidence and the matrix; fix D3 (evidence 60 basis), D4 (`LoadLibraryA` never invoked) and D5/D6 wording.
- [x] Harden `tests/verify_phase2.py`: recompute section entropy for the packed/unpacked images from raw bytes and assert the collapse; assert the stub epilogue bytes and the aPLib block-table offsets.
- [x] Complete the feature inventory in `docs/feature_matrix.md`: fill every cell the evidence supports, rename the placeholder convention (`unknown — requires execution/Phase 4` / `unestablished — no evidence`), and classify all 33 rows A–E with per-row justification.
- [x] Add a Phase 3 summary (A/B/C/D/E counts + the most consequential decisions) and the modern-equivalent targets for the security rows (published specs).
- [x] Verify: `tests/verify_phase1.py` and `tests/verify_phase2.py` both pass; commit `docs: phase 3 classification + phase 2 corrective actions`.

## Outstanding / blocked
- Second DFM blob at file offset `0xe95c8` (VA `0x4e95c8`): signature-only (empty top-level class), not recoverable as a form.
- **No execution** and no runtime observations: no Windows/Wine/x86 emulation of the target; no known-answer or compatibility vectors.
- No mode / IV / padding / salt / KDF / passphrase-encoding / RNG evidence; not to be inferred.
- `.oss` part payload and any per-part metadata beyond the `.omf` lines unestablished.
- Packer version unidentified (ASPack-family only).
- No local AV engine; public hash lookup pages yielded no actual verdict. Sample remains untrusted.
- No Omziff source or explicit application-code/asset redistribution grant recovered; legal/clean-room scope unresolved (Phase 4/5 gate).

## Phase 4 — legacy decryption (BLOCKED, precisely on what)

Implemented: nothing. Claimed: nothing. `ffimzo-legacy` is a boundary crate
(`legacy_read_supported() == false`, explicit `NotImplemented` /
`BlockedPendingWindowsVectors`).

**Evidenced** about the legacy cryptography
(`docs/reverse_engineering/06_crypto_identification.md`,
`07_formats_and_features.md`): the compiled-in cipher set (seven DCPcrypt cipher
classes — Blowfish, CAST-128, GOST, IDEA, Misty1, Rijndael/AES, Twofish) from the
DFM component list, the `PACKAGEINFO` units and the cipher error strings; that the
passphrase is **optional** in the UI (`CPassphraseBox` caption, evidence
`64_dfm_main_form.txt`); that the file-hash feature offers SHA-1, HAVAL and
RIPEMD-160 (`66_packageinfo_units.txt`); that the `.omf` split manifest is a
5-line text file with a 16-byte marker; and that **no integrity/authentication
step is evidenced**.

**Not evidenced — seven independent unknowns, any one of which blocks a correct
implementation:**

1. **Cipher mode.** No call site binds a `TDCP_*` instance to CBC, CFB, OFB, ECB
   or CTR, and the units ship all of them (`06_crypto_identification.md` §3
   negative results; §4 "Modes / IV / KDF / RNG — unestablished"). Ciphertext is
   uninterpretable without it.
2. **IV: derivation and storage.** Whether the IV is drawn from the RNG, derived
   from the passphrase, or fixed; and whether it is written into the output file,
   and where. No IV buffer, offset or `WriteBuffer` call was recovered.
3. **Padding.** PKCS#7, zero padding or none; and whether a non-block-multiple
   plaintext is refused. This also decides whether a wrong passphrase is
   *detectable* at all.
4. **Passphrase → key.** DCPcrypt's `InitStr`-style conversion hashes the
   passphrase with one specific hash instance; **which** hash class feeds the key
   is unestablished — the SHA-1/HAVAL/RIPEMD-160 set that *is* evidenced belongs
   to the separate file-hash feature. No iteration count, no salt and no
   passphrase encoding (ANSI vs UTF-16LE vs UTF-8) was recovered.
5. **Salt handling.** Whether a salt is generated and stored, or none exists.
6. **Encrypted-file layout.** Nothing is recovered about the ciphertext container
   at all: header or none, stored algorithm id or none, stored name/length or
   none. The only format whose bytes were recovered is the split/join one, and
   `07_formats_and_features.md` §1.4 states that `.omf`/`.oss` "is **not** the
   encrypted-file format and says nothing about ciphertext structure, IVs or
   keys".
7. **Integrity verification.** No MAC, tag or ciphertext digest is evidenced; the
   only related artefact is the `Incorrect passphrase` string
   (`63_feature_strings.txt`, `0x4e5e94`), whose trigger (padding check?
   exception?) is unestablished — so "wrong passphrase" behaviour cannot be
   reproduced faithfully either.

**The one thing that resolves all seven:** execute the original under Windows,
once, in an authorised disposable sandbox, and capture **known-plaintext
vectors** — for each of the seven ciphers, a fixed passphrase and fixed plaintext
giving the exact output bytes (pins container layout, mode, IV and padding by
differential against DCPcrypt's own implementations); the same plaintext with a
second passphrase (pins the KDF and whether the key/IV depend on it); an empty file
and a 15-byte file (pins padding and any length field); and two runs of the same
input (pins whether the IV is random). Static reading, decompiling the packed stub
and inferring from the DCPcrypt lineage are all explicitly ruled out by the
project's rule that **no mode, IV, padding, salt, KDF or RNG claim may be
inferred** (`SECURITY.md`).

- [x] `ffimzo-legacy` exists only as a boundary crate (`legacy_read_supported() == false`, explicit `NotImplemented`/`BlockedPendingWindowsVectors` errors) so the dependency direction is recorded without an unbuildable stub.

## Phase 5 — modern crypto core + versioned format (done)
- [x] Fix the hanging test `tampered_header_kdf_params_fail` (tamper the `t_cost` low byte at offset 14, not byte 16; assert authentication; embed the header offset table).
- [x] `cargo test --workspace` green with no skips — 51 passed / 0 failed / 1 ignored; run the ignored large-file test explicitly and confirm it passes.
- [x] `cargo fmt --check` and `cargo clippy -- -D warnings` clean (installed `rustfmt`/`rust-clippy` 1.85.1 from Debian since neither was present).
- [x] `cargo-audit`: record the install/version situation and the MSRV pins; see `docs/security/02_dependency_decisions.md`.
- [x] Write `docs/security/03_file_format_v1.md` (normative spec: offset table, nonce/AAD/final-tag, public vs authenticated, "does not protect against").
- [x] Write `docs/security/02_dependency_decisions.md` (per-dependency version/licence/why, MSRV pins, "no custom primitives").
- [x] Add `scripts/cli_acceptance.sh` (nine black-box checks, PASS/FAIL, non-zero on failure) and reference it from `SECURITY.md` and the format doc.
- [x] Update `SECURITY.md`, `ARCHITECTURE.md`, `PROGRESS.md`, `TASKS.md` (format version, threat model, assumptions, SSD/S 800-88 caveat, crate direction, honest phase status).
- [x] Extend `scripts/interop_check_python.py` to cover XChaCha20-Poly1305 as well as AES-256-GCM; both INTEROP PASS.
- [x] Commit `feat: phase 5 modern crypto core + versioned format` with `Cargo.lock` included.

## Outstanding / not started
- **Phase 6 (logical deletion / best-effort overwrite):** shared core and Linux execution implemented/tested; all requested host gates pass. The Windows deletion backend is **unimplemented** — the `cfg(windows)` shred guards are unbuilt and never run — and non-Linux destructive execution is intentionally disabled pending a handle-relative safety implementation. No physical sanitisation claim.
- **Phase 7 (extra features):** the subset that maps to existing cores — background/async operations, cancellation with no partial output, progress, detailed errors, keyboard shortcuts and a secret-free recent-operations list — is delivered in the Phase 9 GUI (see below). The two remaining brief features (append, decoy) are implemented by WO24 as our own utilities (see the WO24 section below) — no legacy compatibility is claimed for either.
- **Phase 9 (GUI):** done — `crates/ffimzo-gui`, verified rendering on the live Wayland session (`docs/evidence/gui/`).
- **Phase 11 (Windows packaging): in progress — a cross-compiled artifact *and* a portable ZIP exist, the phase is not complete.** Three PE executables and one portable ZIP are packaged under `dist/` (see `dist/README.md`), but they are **never executed**, **not code-signed** (PE security data directory index 4 = `0/0`), **console subsystem** (including the GUI binary), with **Windows GUI behaviour unverified** and **no installer**. The ZIP (WO29) is a plain archive of the executables — not an installer — and its existence changes nothing about execution. Existence of the bytes is not a Windows build/test/run claim: the targets (`x86_64-pc-windows-msvc`, `x86_64-pc-windows-gnu`) were produced by **cross-compilation on the aarch64 Linux host**, never executed, and every Windows-only (`cfg(windows)`) code path is unbuilt and never run here. Gates and packaging are recorded in the WO25/WO25b and WO29 sections below.
- **Toolchain:** workspace requires Rust ≥ 1.89; WO23 verifies with rustup 1.99.1 without changing the system default. Debian 1.85 is unsupported.

## Phase 5 follow-up — independent review findings F1–F6 (done)

Closes `docs/security/05_phase5_review.md` (an independent review of commit
`894c8fa`). **No wire-format change:** the header layout, nonce derivation, AAD
construction and final tag are untouched, and interop is re-verified below.

- [x] **F1/F2 (KDF cost policy, `ffimzo-core/src/policy.rs`).** Documented reader-side maxima for `m_cost` (1 GiB), `t_cost` (64), `p_cost` (64) and combined work (`m_cost × t_cost` ≤ 2 GiB-passes, ≈4.5 s worst case) applied **before** `derive_key`, with `--max-kdf-memory` / `--max-kdf-iterations` / `--max-kdf-parallelism` and the `--allow-kdf-cost` opt-out; policy refusals exit 3 and name the field, value, limit and override. `info` reports hostile values and flags them without running the KDF. Tool defaults (64 MiB / 3 / 4) accepted with headroom; documented as a **reader policy, not part of the wire format** (spec §10.1, `SECURITY.md`).
- [x] **F1 free pre-check.** `decrypt_file_with` rejects a declared `plaintext_len` that cannot fit in the file, and any container size that disagrees with the header's own formula, before any KDF work.
- [x] **F3 (temp-file exposure, `ffimzo-files/src/tempout.rs`).** The temp file is created with `O_TMPFILE` and linked to the target name with `linkat(AT_EMPTY_PATH)` only after authentication, so it has no directory entry at all before then (mode 0600). Fallback for filesystems without `O_TMPFILE`: named temp in a private per-run `0700` directory, removed on error, on `SIGINT`/`SIGTERM`/`SIGHUP` (`ffimzo-cli/src/signals.rs`) and swept when the owning pid is gone. §8 of the spec and `ARCHITECTURE.md` now state the guarantees and the fallback/zeroization caveats precisely.
- [x] **F4 (`info` overflow).** `checked_add`/`saturating_add` throughout the size formula plus an explicit "declared plaintext_len cannot fit in this file" verdict; tested with `u64::MAX` and a value just above the file size.
- [x] **F5 (`genpass` mask).** `alphabet.len().next_power_of_two() - 1`; unit test over alphabet sizes 2..=256 asserting every index is reachable, plus a public-path test for the `2^k + 1` sizes; module docstring corrected.
- [x] **F6 (documentation truth).** Quoted byte counts replaced with the reproducible figures the committed script prints (300 031 plaintext / 300 191 AES container / 300 203 XChaCha container), and the orchestrator verification record annotated.
- [x] **Regression check in `scripts/cli_acceptance.sh`:** check 10 `SIGKILL`s a decrypt mid-stream (timed from `/proc/<pid>/io`, not a sleep) and asserts the destination directory gains no entry at all.
- [x] Verify: `cargo test --workspace` (82 passed / 0 failed / 2 ignored), `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `scripts/cli_acceptance.sh` (10/10), `scripts/interop_check_python.py` **both ciphers INTEROP PASS** on containers written by the fixed binary.

## Phase 5 follow-up 2 — re-review defects D1–D5 (done)

Answers `docs/security/06_phase5_review_followup.md` (the independent re-review of
`fdc59b1`, which raised D1–D5) and is itself re-reviewed in
`docs/security/07_phase5_review_followup2.md`. **No wire-format change** — the header
layout, nonce derivation, AAD construction and final tag are untouched, and interop is
re-verified below.

- [x] **D1 (non-regular inputs, `ffimzo-files/src/container.rs`).** The two container-size
  pre-checks now run only when the input is a **regular file** (`meta.is_file()`); a pipe,
  FIFO, character device or `/dev/stdin` is decrypted as a stream and `ffimzo decrypt`
  prints the caveat that the size pre-checks are unavailable. The KDF cost policy and the
  destination free-space policy still apply to streams. Acceptance checks 11 (pipe) and 12
  (FIFO) are the regressions.
- [x] **D2 (documentation truth).** §8 of the format spec is restructured into §8.1 (the
  per-path guarantee) and §8.2 (its limits: the fallback kill window, the `--force` and
  denied-`linkat` staging windows, "nothing here zeroizes blocks", the raw writer API);
  `SECURITY.md` and `ARCHITECTURE.md` are per-path ("this is a per-path guarantee, not an
  unconditional one"), and `lib.rs`'s module doc says so too.
- [x] **D3 (exit-code contract + §9).** The exit-code contract (1 structural/I/O, 2
  authentication, 3 reader policy) is reproduced per input class and now printed by
  `ffimzo --help`. The one overbroad §9 sentence was replaced by a **measured**
  per-input-class table (field, container kind, exit code, what caught it) — format spec §9.
- [x] **D4 (`--max-kdf-memory` help).** The help now states that the combined work budget
  (`--max-kdf-work`) also applies, so raising memory alone cannot admit an over-budget
  header; §10.1 documents the interaction. Behaviour matches the text.
- [x] **D5 (denied `linkat`).** `link_into_place` links straight to the target, stages a
  random `.ffimzo-new-<hex>` name on `EEXIST` (reachable only with `--force`) and
  `rename(2)`s it into place; on **any other** `linkat(AT_EMPTY_PATH)` error it retries once
  and then copies the already-authenticated bytes into a staged name and `rename(2)`s that
  into place — so a denied syscall no longer discards a paid-for decryption. Covered by
  injected-error unit tests (a real denial is not inducible on this host).
- [x] **Disk-amplification decision (Task 5).** A destination free-space policy
  (`statvfs` `f_bavail` vs the header's declared `plaintext_len`,
  `FileError::OutputAboveFreeSpace`, `--allow-low-disk` opt-out) refuses a container that
  cannot fit before the temp file is created, on both the file and stream APIs. The
  residual (a container that *does* fit is still written in full before the tag rejects it)
  is disclosed in `SECURITY.md` and §10.
- [x] Verify: `cargo test --workspace` (**95 passed / 0 failed / 2 ignored**),
  `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `scripts/cli_acceptance.sh` (**12/12**, debug and release), and
  `scripts/interop_check_python.py` (**both ciphers INTEROP PASS** on containers written by
  the release binary).

### Phase 5 follow-up 2 — raw `cargo test --workspace` per-target summary

```
ffimzo (bin)          7 passed; 0 failed; 0 ignored
cli.rs               20 passed; 0 failed; 0 ignored
ffimzo_core (lib)    16 passed; 0 failed; 0 ignored
ffimzo_crypto (lib)   5 passed; 0 failed; 0 ignored
kat.rs                4 passed; 0 failed; 0 ignored
ffimzo_files (lib)   15 passed; 0 failed; 0 ignored
hash_kat.rs           2 passed; 0 failed; 0 ignored
kdf_policy.rs         7 passed; 0 failed; 1 ignored
robustness.rs        12 passed; 0 failed; 0 ignored
roundtrip.rs          6 passed; 0 failed; 1 ignored
ffimzo_legacy (lib)   1 passed; 0 failed; 0 ignored
=> 95 passed, 0 failed, 2 ignored
```

## Phase 6 — modern file deletion
- [x] Separate module/CLI; explicit root, confirmation, default-library dry-run.
- [x] Linux descriptor-relative no-link/no-mount traversal and hard-link refusal.
- [x] One random pass default, sync, optional read-back and truncate, JSONL.
- [x] Regression suite and all work-order gates: 119 passed / 0 failed / 2 ignored by default; both ignored tests also explicitly passed; acceptance 13/13; both interop ciphers PASS. Raw evidence: `docs/security/evidence/phase6/`.
- [x] Document exact safety policy, NIST SP 800-88 Rev. 2/media limits, residual races and verified/unverified platforms in SECURITY.md and CLI help.
- [x] Commit milestone `feat: phase 6 secure deletion core` (this commit; no Windows completion claim).
- [ ] Windows handle-relative deletion backend/build/run (not available here). A cross-compiled CLI/GUI PE exists under `dist/` but is **never executed**, so this stays open.

## Phase 10 (part) — work order 17
- [x] Stable property tests (`quickcheck =1.0.3`, dev-dep only): header invariants, arbitrary/structured bytes, invalid full decrypt with a full-tree snapshot, both-cipher round trips at chunk boundaries, whole/sampled truncations, a genuine `Read`-fault sweep, and the legacy stub. `crates/ffimzo-files/tests/adversarial.rs` (9 tests).
- [x] Header mutation sweep with exact CLI exit classifications and watchdogs — 560 cases, 0 misbehaving, independent exit-code oracle; `scripts/adversarial_parsers.py` + `crates/ffimzo-cli/tests/adversarial.rs`.
- [x] Hostile resource refusals measured against an `info` baseline; allocation bounded by child `RLIMIT_AS` (32 MiB); the in-process limit is stated. Plus a library ratio test.
- [x] `docs/security/08_fuzzing_approach.md` + `SECURITY.md` section: coverage, `cargo-fuzz` delta, exact slow-sweep commands, honest limits. Raw gates/interop in `docs/security/evidence/phase10/`.
- [x] Gates: `cargo test --workspace` 129 passed / 0 failed / 3 ignored (ignored all pass); fmt + clippy clean; acceptance 13/13; both ciphers INTEROP PASS.
- [ ] Commit `test: phase 10 adversarial parser testing (property + mutation sweeps)`.

## Phase 9 — work order 19 (desktop GUI + the Phase 7 items it covers)
- [x] `crates/ffimzo-gui` added to the workspace: `eframe`/`egui = "=0.32.3"`, glow (OpenGL ES) backend. Logic (`logic.rs`, `genpass.rs`) is egui-free so the test suite stays headless; `app.rs` is rendering only.
- [x] Encrypt/Decrypt panes wired to `ffimzo_files::encrypt_reader_to_path` / `decrypt_reader_to_path_with`, with the CLI's overwrite guard, size pre-checks, `--allow-kdf-cost` and `--allow-low-disk` policies.
- [x] Password generator: CSPRNG (F5-correct mask), length/charset controls, strength estimate, visibility toggle, copy.
- [x] Hash pane: SHA-256 / SHA-512 / BLAKE3 over a chosen file, digest copy.
- [x] Shredder pane calls the Phase 6 `shred::run` and mirrors its rails (dry-run default, explicit confirmation, mandatory allowed root, visible deny list, SSD/NIST caveat in the UI). Built-in deny list read from the newly exposed `shred::PROTECTED_PREFIXES`/`PROTECTED_EXACT`.
- [x] Settings: dark/light/system theme; system-theme detection shown with its real detected value, not asserted.
- [x] Phase 7 items: background worker threads, `CancelReader` cancellation (no partial output), byte progress, real error text, `Ctrl+1..6`/`Ctrl+Enter`/`Ctrl+T` shortcuts, secret-free recent-operations list.
- [x] Screenshot evidence: 13 `grim` captures + `docs/evidence/gui/README.md`; reproducible via `scripts/gui_capture.sh`.
- [x] Fixed the Phase 6 review's stale-count finding F1 (`SECURITY.md` 95 → 146) and grepped the docs for other stale counts (only dated per-phase records remain, each correct for its commit).
- [x] Gates: `cargo test --workspace` 146 passed / 0 failed / 3 ignored (GUI adds 17); `cargo fmt --all -- --check` clean; clippy clean; acceptance 13/13; both ciphers INTEROP PASS. Toolchain rustc/cargo 1.85.1.
- [x] Commit `feat: phase 9 desktop GUI + phase 7 core features`.
- [x] Split/merge panes (work order 20 — see below). Windows packaging (Phase 11) and Phase 4 legacy work remain out of scope.

## Phase 12 — work order 20 (split/merge core + GUI pane + final comparison)
- [x] `ffimzo split` / `ffimzo merge` core (`crates/ffimzo-files/src/split.rs`): a plain-text **`omsf` v1** manifest (`name`, `size`, `part-size`, `part-count`, `whole-sha256`, per-`part` index/length/SHA-256) + `.partNNN` parts; atomic temp+rename per file with the manifest written **last**; overwrite refused without `--force`; 64-byte part-size floor. **Our own format — not Omziff's `.oss`/`.omf`** (`docs/security/10_split_merge_format.md`); the only legacy input reused is the *measured fact* that a text manifest listing parts is workable, within the clean-room boundary.
- [x] Merge verifies every part hash **and** the whole-file hash before publishing; a missing, extra, duplicate, reordered or tampered part, or a tampered manifest, fails naming the part with **no output file** (`SplitMissingPart`/`SplitExtraPart`/`SplitDuplicatePart`/`SplitPartHashMismatch`/`SplitPartLengthMismatch`/`SplitWholeHashMismatch`/`SplitManifest`).
- [x] Tests (`crates/ffimzo-files/tests/split.rs`, 14): round-trip at 0/1 byte/exactly one part/one part ±1/many parts; part-size floor; tampered/missing/extra/duplicate/reordered parts; manifest tampering; unicode + awkward names; cancellation; no output on any failure. Plus 4 unit tests, 4 CLI tests, and acceptance check 14.
- [x] GUI **Split / Merge** pane wired to the core with byte progress and cancellation (`crates/ffimzo-gui/src/logic.rs` `spawn_split`/`spawn_merge`, `app.rs` pane; 3 headless logic tests).
- [x] **Phase 12 final comparison** `docs/COMPARISON.md`: one row per brief axis, every original cell cited, every modern cell pointing at a file/test, an explicit "not reproduced / not verified" section, and only host-labelled measured performance numbers.
- [x] `README.md` (what this is / is not, build instructions, docs pointer).
- [x] Gates — see the Phase 12 section of `PROGRESS.md` for raw output: `cargo test --workspace` **171/0/3**, `cargo fmt --all -- --check`, clippy **clean** (via `RUSTC_WORKSPACE_WRAPPER=/usr/bin/clippy-driver` — the Debian `cargo-clippy` shim now resolves the rustup 1.99 driver), `scripts/cli_acceptance.sh` **14/14**, both ciphers **INTEROP PASS**.
- [x] Commit `feat: split/merge core + phase 12 comparison`.

## WO23 — recover WO22
- [x] Reconstruct partial changes and identify missing evidence (PROGRESS.md).
- [x] **F3** — both render paths and both worker bodies refuse an empty password, matching the CLI; new headless test `logic::tests::empty_password_is_refused_like_the_cli` **fails on the pre-fix implementation** (`be0860c`, exit 101): `docs/security/evidence/wo23/f3-pre-fix.txt`.
- [x] **F2** — the sampler measures the child (`fork`+`execve` + post-exec `/proc/<pid>/status` `VmHWM`), a parent-allocation control proves it ignores the harness, a child failure or missing sample is an error rather than 0 MiB; the old harness-floor RSS figures were withdrawn from `PROGRESS.md` and the `phase12/perf.txt` evidence. **Correction (WO28):** the original claim here also named `COMPARISON.md` — it was **false for that file**, which still published the withdrawn ≈10 MiB/≈67 MiB peaks in row 16 until WO28 fixed it (final-review finding D2; see the WO28 section below).
- [x] **F1** — `dark_splitmerge.png` + `light_splitmerge.png` captured from the real 7-pane binary. **Correction (WO24):** the two files were *not* actually present in the tree when WO24 started; they were re-captured from the real 8-pane binary in WO24 and are now committed (17 verified images). `COMPARISON.md` row 11 cites them.
- [x] **F4/F7** — the README's hash-shot figures match the committed image, and `app.rs` states that the protections are ON and the checkboxes are the `--allow-*` overrides.
- [x] **F5** — raw spin-edit `MinValue`/`MaxValue` properties re-extracted from the unpacked image (`scripts/dfm_ranges.py`, source hash + offset + reproduction command); rows 3/4 cite that evidence instead of the control-name list.
- [x] **F6** — `gui_capture.sh` verifies each grab with `gui_shot_check.py` or fails loudly with no publication; real-desktop negative test and 13-image positive control recorded.
- [x] Toolchain settled: `rust-version = "1.89"`, documented explicit rustup `bin` path, Debian 1.85 unsupported; stale resolver/comment/doc claims corrected.
- [x] `cargo audit` installed and run (1.99.1, unmodified system default); two high vulnerabilities in the shipped GUI dependency tree found and **fixed** (removed `quick-xml`), five informational unmaintained warnings disclosed. Raw reports committed.
- [x] Re-run all gates and both-cipher interop on the frozen tree; record raw output; final commit. Done by WO24 as `8627111` (the WO23 work was left uncommitted on top of `be0860c`); that commit also fixes the 18 `cloned_ref_to_slice_refs` lints that made `cargo clippy -- -D warnings` fail outright on 1.99.1.

## WO24 — Phase 7 gap closure: append + decoy utilities, precise Phase 4 blocker

Closes the two remaining brief features that were still documented as not
implemented (brief items 10 "Decoy-file generation" and 11 "File appending"),
as **our own** utilities under the brief's "do not silently remove legacy
functionality" rule — implemented, labelled honestly, and *not* claimed as
legacy-compatible.

- [x] `ffimzo append` (`crates/ffimzo-files/src/append.rs`, `crates/ffimzo-cli/src/append.rs`): **`oapx` v1** — the original payload is untouched at offset 0; each append writes one payload plus a fixed **424-byte trailer** (payload length + SHA-256, source name, *original payload* length + SHA-256, chain id, contiguous-offset rules, trailer self-digest, end magic). `--list` verifies the whole chain and reports per-record offsets/digests; `--extract --original|--index N|--all` publishes bytes only after the recorded digest matches. Atomic (anonymous temp + `fsync` + rename, target mode preserved, inode/size/mtime re-check); refuses a target it cannot parse (damaged chain, trailing-magic-corrupt tail, symlink, hard link, read-only, non-regular). Integrity only — unkeyed digests, no confidentiality — stated in `--help`.
- [x] `ffimzo decoy` (`crates/ffimzo-files/src/decoy.rs`, `crates/ffimzo-cli/src/decoy.rs`): CSPRNG names/sizes/contents derived from **nothing else** (so no seed material can leak, asserted by a test), whole-plan collision pre-check plus `O_EXCL` creation (never overwrites), dry run by default with `--yes` to write and the **core** refusing without confirmation, caps (10 000 files / 64 MiB each / 1 GiB), manifest with per-file size + SHA-256 written last and defaulting **outside** the directory (a manifest inside is warned about), `--remove` bounded to the manifest's own directory. **Obfuscation, not encryption and not a security control**, in `--help`, the GUI and the docs; the legacy "throwing others off the trail" framing is not repeated.
- [x] GUI: a new **Utilities** pane (the brief's own "Decoy / Append Utilities" section, and the original's `TabUtils`) with append + verify + extract and decoy preview + confirmed create; `Ctrl+7` (Settings moved to `Ctrl+8`); both themes captured on the live Wayland session (`dark_utilities.png`, `light_utilities.png`) and verified by the surface check.
- [x] Tests: `crates/ffimzo-files/tests/append.rs` (14 — round-trip, chain growth, tampered payload, truncated chain, corrupted trailer, **exhaustive single-bit flip over all 424 trailer bytes**, unicode/space names, empty payload/new target, read-only/hard-link/dir refusals, mode preservation, cancellation, overwrite guard), `crates/ffimzo-files/tests/decoy.rs` (9), 5 new unit tests, 3 GUI headless tests, 3 CLI tests, acceptance checks **15** and **16**.
- [x] Specs: `docs/security/13_append_format.md` (normative bytes + failure taxonomy + the documented "no trailer survives" limitation) and `docs/security/14_decoy_generator.md` (guarantees / non-guarantees).
- [x] **Phase 4 blocker sharpened** in `TASKS.md`, `PROGRESS.md`, `docs/COMPARISON.md` and `SECURITY.md`: seven named unknowns (cipher mode, IV derivation/storage, padding, passphrase→key, salt, encrypted-file layout, integrity), each with the evidence file that records it as unknown, and the single resolver (known-plaintext vectors from an executing Windows sandbox). Replaces the vague "blocked on Windows" wording.
- [x] Gates + both-cipher interop + commit: `feat: append + decoy utilities; precise phase 4 blocker`.

## WO25 / WO25b — Windows cross-compile, coverage-guided fuzzing, packaging + docs

WO25 built the Windows artifacts and ran coverage-guided fuzzing; WO25b packaged
them, re-ran the full Linux gate set on the final tree, updated the docs and
committed.

- [x] **Cross-compiled Windows artifacts** (WO25): three PE executables built on
  this aarch64 Linux host with `rustc`/`cargo` 1.99.1 — CLI + GUI for
  `x86_64-pc-windows-msvc` (via `cargo xwin`) and CLI for
  `x86_64-pc-windows-gnu` (mingw-w64). Packaged under `dist/` in WO25b.
- [x] **`signals.rs` `cfg(unix)` gate** (WO25): the POSIX
  `SIGINT`/`SIGTERM`/`SIGHUP` handlers and their `unlink`/`rmdir` fallback-temp
  cleanup are `#[cfg(unix)]`; on non-POSIX targets `clear`/`install`/`watch`
  compile to **no-ops**, so the CLI still compiles. Residual, stated in the
  module doc: on Windows a *signal* during a fallback-temp run is not intercepted
  (the normal-return `Drop` still removes the temp). **Correction carried into the
  docs:** these binaries are the **console** subsystem
  (`IMAGE_SUBSYSTEM_WINDOWS_CUI`), *including the GUI*, because no
  `#![windows_subsystem = "windows"]` is set anywhere — the GUI binary must **not**
  be described as a GUI-subsystem executable.
- [x] **Coverage-guided fuzzing** (WO25): nightly `rustc 1.101.0-nightly
  (708c94ef0 2026-11-03)`, `cargo-fuzz 0.13.2`, four targets in a separate `fuzz/`
  workspace (`fuzz_header`, `fuzz_manifest`, `fuzz_append`, `fuzz_legacy_stub`),
  120 s each — **95,959,556 (~96 M) executions, 0 crashes**; corpus committed under
  `fuzz/corpus/`. **The sanitizer half is unavailable here and is stated as such:**
  `-Zsanitizer=address` cannot initialise because this kernel exposes a **39-bit**
  user VA while ASan's aarch64 layout assumes 48 bits
  (`docs/security/evidence/fuzz/asan-unavailable/` keeps the exact error). So
  fuzzing detects panics/aborts/hangs/OOM but has **no memory-error detector**.
  Full write-up in `docs/security/08_fuzzing_approach.md`.
- [x] **`dist/` packaging** (WO25b): the three PEs, a `SHA256SUMS` (verified with
  `sha256sum -c`), and a `dist/README.md` carrying the mandatory labelling —
  cross-compiled on aarch64 Linux; **never executed**; **not code-signed** (PE
  security data directory index 4 parsed = `0/0`, no embedded Authenticode);
  **console subsystem**; Windows GUI behaviour unverified; no installer; no ZIP.
  *(State at WO25b: no archive existed. WO29 added the portable ZIP; see below.)*
  `.gitignore` gained `!dist/*.exe` while keeping the blanket `*.exe` for stray
  build output.
- [x] **Static PE verification**: `scripts/pe_signature_check.py` parses the PE
  headers, the security data directory (index 4) and the optional-header
  `Subsystem` **from the bytes**; it is what establishes the "unsigned / console"
  facts, not `file(1)` and not inference. Per-file JSON in
  `docs/security/evidence/wo25b/pe-check-*.json`.
- [x] **Audit outcome** recorded in `docs/security/02_dependency_decisions.md`:
  the scan runs and **exits 0**, the two `quick-xml` high advisories are resolved
  by the `zbus_xml 5.2.1` update, and **five unmaintained-crate warnings remain**
  (e.g. `RUSTSEC-2026-0372` on `zvariant_derive`) in the GUI dependency stack —
  **warnings, not vulnerabilities**, **accepted-and-disclosed**.
- [x] **Linux gates re-run on the final tree** (WO25b) — the step skipped after the
  `signals.rs` edit: `cargo test --workspace` (+ `--ignored`), `cargo fmt --all --
  --check`, clippy `-D warnings`, `bash scripts/cli_acceptance.sh`, and
  `scripts/interop_check_python.py` for **both ciphers**. Raw output in
  `docs/security/evidence/wo25b/`. **Both-cipher interop passes**, which is what
  proves the `cfg(unix)` change did not touch the wire format.
- [x] **Phase 4 unchanged.** Cross-compiling provides no execution, so the seven
  unknowns and the "needs an executing Windows sandbox" wording stay exactly as
  WO24 wrote them.
- [x] Commit `build: package cross-compiled windows artifacts + fuzzing evidence`.

## WO26 — final consolidation (this work order)

- [x] `docs/DEFINITION_OF_DONE.md` — the brief's twelve DoD items, one section
  each, with a status (`met`/`partially met`/`blocked`), the artefact that settles
  it, and for the unmet ones the reason and what would change it. Ten `met`,
  **item 6 (GUI on Windows) `blocked`**, items 10 (portable executable) and 12
  (all deliverables present) `partially met` — the single missing ingredient is a
  Windows host.
- [x] `docs/DELIVERABLES.md` — source tree + crate layout, the host-built CLI
  binary (path/size/SHA-256), the GUI, the cross-compiled Windows PEs, the
  evidence directories, a one-line purpose per doc, the one-line build
  instructions and the exact verification commands.
- [x] Headline docs refreshed to final truth: `README.md` (test count, toolchain,
  limitations, links to the two new docs), `docs/COMPARISON.md` (row 15 executable
  size → the current 1.99.1 build; evidence pointer → `evidence/final/`),
  `SECURITY.md` (verification section now cites the final proof run + release
  hash), `ARCHITECTURE.md` (stale `rust-version = "1.85"`/Debian 1.85.1 →
  1.89/1.99.1), `crates/ffimzo-files/Cargo.toml` (stale "1.85-compatible"
  comment), plus this file and `PROGRESS.md`.
- [x] **Full verification sweep re-run as committed evidence** under
  `docs/security/evidence/final/` (`scripts/wo26_final_gates.py`) and
  `docs/security/evidence/final/fuzz/` (`scripts/wo26_fuzz.sh`). Raw numbers on
  the frozen tree: `cargo test --workspace` **206/0/3** (ignored all pass: 30.5 s,
  17.2 s, 28.4 s); `cargo fmt --all -- --check` and `cargo clippy --workspace
  --all-targets -- -D warnings` clean; `scripts/cli_acceptance.sh` **16/16**;
  both-cipher interop **INTEROP PASS**; `cargo audit` **exit 0** (460 crates, 0
  vulnerabilities, 5 unmaintained warnings, DB revision
  `965bf9ad083b58e6340d65829d85217b18be9290`); GUI-shot check **17/17**; three PE
  parses exit 0; release CLI **2,156,456 B**, SHA-256
  `e5a1d0ac1216437136b452c5cf439c141b7ebc0f075ec87dfe0d915f59003a1e`. Bounded
  coverage-guided fuzz run (60 s/target, sanitizer `none`) — **53,453,253 (~53.5 M)
  executions, 0 crashes, 0 artifacts**.
- [x] Honesty pass — tree-wide grep for overreach; nothing was moved from `met`
  to a weaker status (the DoD statuses came from measurement in the first place).
  See "Honesty pass" in the WO26 section of `PROGRESS.md` for the exact edits.
- [x] Final phase status unchanged: **Phase 4 blocked** (seven named unknowns),
  **Phase 11 incomplete** (cross-compiled PEs never executed; no installer),
  **Phase 6 Windows deletion backend unbuilt**. No new capability was claimed.
  *(No ZIP existed at WO26 either; the ZIP was added by WO29.)*
- [x] Commit `docs: final consolidation, DoD evidence and deliverables`.

## WO28 — close the WO27 final-review findings (D1–D6)

- [x] **D1**: implement `ffimzo randbytes` + GUI *Random bytes* section — the
  brief-named feature is delivered rather than documented away — and enumerate the
  dropped class-C behaviours (raw `cmd.exe` launcher, save-passphrase-to-file,
  original icon) under "Unsupported legacy behaviour" in `docs/COMPARISON.md`.
- [x] **D2**: replace the withdrawn harness RSS figures in `COMPARISON.md` row 16
  with a real `VmHWM` measurement (`docs/security/evidence/wo28/perf-final.txt`);
  correct the false closure claim at `TASKS.md:239`.
- [x] **D5**: disclose superseded-binary provenance on the performance rows.
- [x] **D3 / D4 / D6**: theme counts 9 dark / 8 light; evidence-file count 68 → 67
  plus the WO27 report in the inventory; reproducibility note for the release hash.
- [x] DoD tally recounted from the twelve-row table (**9 met / 1 blocked /
  2 partially met**) and written into `docs/DEFINITION_OF_DONE.md`.
- [x] Gates green on this tree (224/0/3, acceptance 16/16, both-cipher interop PASS,
  audit exit 0); commit `feat: randbytes utility; address final review D1-D6`.
- [ ] **Still open, all pinned to the same missing ingredient — a Windows host:**
  Phase 4 legacy decryption (seven named unknowns; needs an *executing* sandbox),
  Phase 11 (cross-compiled PEs never executed, unsigned, no installer — WO29
  added a portable ZIP, but it is still never executed and is not a compatibility
  claim), Phase 6 Windows deletion backend unbuilt, and every Windows-behaviour
  claim (including the GUI's). Nothing else is outstanding.

## WO29 — portable Windows ZIP and final packaging check

- [x] **Phase 11 packaging gap closed honestly:** `dist/omziff-0.1.0-x86_64-msvc-portable.zip`
  (3,374,942 B, SHA-256 `b7b9a872…41bf`) holds the two `x86_64-pc-windows-msvc`
  executables (CLI + GUI), `README-PORTABLE.txt`, `LICENCE-NOTICE.txt` and a
  `SHA256SUMS` over the two executables. The GNU target binary is **not** in it.
  It is an **archive, not an installer** and **not a compatibility claim**.
- [x] **Labelling parity:** `dist/README-PORTABLE.txt` (inside the ZIP) carries the
  same six mandatory labels as `dist/README.md`: cross-compiled on aarch64 Linux;
  **never executed on Windows**; **not code-signed**; **console subsystem**
  (including the GUI); **no installer**; Windows behaviour unverified. The README
  also states the PE import fact that the MSVC images need `VCRUNTIME140.dll` /
  the Universal CRT — i.e. "portable" means *no install step*, not *static*.
- [x] **Self-verified packaging:** `unzip -t` no errors; extracted to a disposable
  dir under git-ignored `target/`; `sha256sum -c SHA256SUMS` **OK** there; the
  extracted executables' hashes equal the `dist/` originals; and the full
  `scripts/pe_signature_check.py` parse of each extracted file is **identical** to
  the committed parse of the original (`docs/security/evidence/wo29/`). Packaging
  did not alter the binaries.
- [x] **ZIP hash pinned** in `dist/SHA256SUMS.zip` (`sha256sum -c` passes) and in
  `docs/DELIVERABLES.md`; the ZIP is in the `dist/` inventory with its size.
  `.gitignore` gained `!dist/*.zip` so the archive is tracked like the PEs.
- [x] **Final self-check re-run on the committed tree** (raw output in
  `docs/security/evidence/wo29/`): `cargo test --workspace` **224 passed / 0
  failed / 3 ignored**; `cargo fmt --all -- --check` clean; `cargo clippy
  --workspace --all-targets -- -D warnings` clean; `scripts/cli_acceptance.sh`
  **16/16**; both-cipher interop **PASS**; `git status --porcelain` clean after
  commit. **No disagreement with the orchestrator's WO28 numbers.**
- [x] **Not changed:** crypto, formats, wire layout. **Not claimed:** Windows
  execution, code-signing, or GUI-on-Windows behaviour.

## WO31 — re-review N1–N3

- [x] N1: atomic no-replace commit; lstat preflight in core/CLI/GUI; explicit
  force/symlink semantics. Two regressions fail before and pass after; fallback
  and live/dangling force tests pass (`docs/security/evidence/wo31/`).
- [x] N2: all three Windows PEs rebuilt from the fixed sources (`--frozen`,
  reused installed cargo-xwin/mingw toolchains and cached crates); `randbytes`
  present in every image (5/6/23 string hits) and re-parsed (machine `0x8664`,
  PE32+ `0x20b`, subsystem 3, security directory `0/0`); ZIP repackaged
  deterministically; `dist/SHA256SUMS`, `SHA256SUMS.zip`, `dist/README.md`,
  `dist/README-PORTABLE.txt` and `docs/DELIVERABLES.md` updated; every mandatory
  label kept. Windows runtime behaviour stays explicitly unverified.
- [x] N3: `docs/DELIVERABLES.md` helper count corrected 41 → **42** (verified).
- [x] Full final gates, both-cipher interop and extracted-ZIP verification on the
  fixed tree (`docs/security/evidence/wo31/`): 228/0/3, fmt/clippy clean,
  acceptance 16/16, both interop PASS, ZIP identity PASS. The re-review report
  and all fixes are committed together; `git status --porcelain` is clean.
