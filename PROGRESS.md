# Progress

## Phase 1 start
Read PROJECT_BRIEF.md and applied work-order restriction to static analysis only.
Initial commands: `git status --short` (clean), `git log -3 --oneline` (25b5da1 scaffold), `uname -a`, `free -h`, `df -h .`, `objdump --info`.
Observed aarch64 Linux, 3.7 GiB RAM, 1.8 GiB available, 62 GiB free disk; installed objdump has no i386 PE target. No clamscan, clamdscan or osslsigncode found on PATH. No target executed.

## Acquisition and baseline completed
- Original developer HTML recovered through Wayback; direct domain DNS and archived ZIP failed. Softpedia/PortableFreeware direct requests returned 403. Every attempted fetch is recorded in docs/reverse_engineering/evidence/55_fetch_inventory.txt with detailed individual HTTP records.
- Acquired LiberKey Omziff_3.3.lks (444924 bytes) and a historical-comment-linked MediaFire ffimzo.zip (417130 bytes). unzip -t passed; cmp EXE/readme against repack returned 0 for both. Primary EXE is 424960 bytes, SHA-256 780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7 (38_cross_mirror.txt). No publisher signature/hash recovered; authenticity is qualified, not guaranteed.
- Installed only pefile==2024.8.26 in project .venv (pip 25.1.1 bootstrap). No system packages or emulators installed. Native objdump rejection recorded; pefile/manual parsing completed the metadata baseline.
- Identified PE32/i386 GUI, ASPack-family indicators, Delphi/VCL metadata, no embedded Authenticode table. 100 resource leaves with 44 not raw-backed; no invented unpacked captions or runtime imports. Crypto implementation/modes/KDF/RNG remain unknown (27-34,47-49 evidence).
- Recovered packaged readme/licence. No Omziff source recovered. Related DCPcrypt mirror and MIT-covered core unit are evidenced separately with Git blob checks; this does not relicense Omziff-specific code or assets.
- Public SHA-256 search and VirusTotal/MetaDefender web page attempts yielded no usable scan verdict. No AV exists in the available workflow and no Windows execution is allowed. Sample remains untrusted.
- Produced acquisition/static/source reports, security screening, artifact manifest, and 33-row / 10-column feature skeleton. All classifications and unevidenced behavior remain explicitly unknown.
- Verification: `.venv/bin/python tests/verify_phase1.py` exit 0, 8 tests passed, 57 numbered evidence files (57_verification.txt). These tests check artifact/document consistency only, not target behavior or cryptographic security.

## Operational failures and corrections
Unattended policy blocked execute_code and a Python -c helper; neither ran. Saved project-local scripts worked. Initial static parser used unsupported encoding label utf16le; corrected to utf-16le and reran successfully. No Hermes/profile settings changed. Details are recorded in 50_search_log.txt.

## Git milestone
The initial commit attempt failed with `Author identity unknown`; no commit was created by that attempt. Retried successfully using command-scoped `-c user.name=astra-bot -c user.email=astra-bot@localhost`, without changing global or profile configuration. Commit message: `chore: phase 1 acquisition + static baseline`. Staged report/script/manifest whitespace checks passed; raw downloaded evidence was intentionally preserved rather than whitespace-normalized. Task closure is included by amending this same milestone; use `git log -1` for its final identity.

## Phase 2 handoff
Settle rights/clean-room scope; select isolated static ASPack unpacking and x86 tooling, recover original imports/forms/entry point, and investigate actual crypto/file-format code. Separate disposable Windows host is required for observation/test vectors. No Rust written and no application compatibility/security claims made.

## Phase 2 — static unpacking and identification (closeout)
- **Unpacked** the ASPack-packed EXE with Unicorn x86-32 emulation of the packer stub (`scripts/unpack_aspack.py`); emulation stops the moment the stub transfers control to the OEP, so no recovered Omziff code runs. Recovered **OEP VA 0x4e8abc** (RVA 0xe8abc). Dumps: `vendor/omziff/analysis/Omziff.unpacked.mem` (1224704 bytes, sha256 `bfaae4811cb1056a96a5ec60f62a35c340ba6e718844db7661e052a467b16354`) and `Omziff.unpacked.pe` (1212416 bytes, sha256 `452aeb2c8f2304c784e3b9df07f8c9694465a2f5374684dd68cc59c9151ff33c`). Legitimacy argued from section-entropy collapse, a recovered 10-module/473-name dynamically resolved API surface (name strings in `.idata` + synthetic-thunk IAT; **no parseable import table**), an exact-length DFM parse and full published cipher tables — `docs/reverse_engineering/05_unpacking.md`.
- **Crypto identification**: the binary's algorithm set is the 7 DCPcrypt ciphers + 3 hashes evidenced by the DFM component list, `PACKAGEINFO` units and cipher error strings — **not** the readme's v0.0.8.5 `ALGORITHMS` table. Table VAs, match lengths and confidence in `docs/reverse_engineering/06_crypto_identification.md`; negatives (MD5/SHA-256/RC5 etc.) recorded. No mode/IV/KDF/RNG claim is made (unestablished).
- **Formats/features**: the `.oss`/`.omf` split-join format is a 5-line **text** `.omf` (marker `Omziff Main File` / checked against `OMZIFF MAIN FILE` at VA `0x4e7a18`) plus `.oss` parts; **both the writer and the reader were recovered** (the work order's "writer unrecovered" was corrected) — `docs/reverse_engineering/07_formats_and_features.md`. The config INI `[settings]` matches the `TPJWdwState` component and form geometry. Feature-string inventory recovered.
- **Corrected raw evidence**: `scripts/gen_evidence_phase2.py` used an off-by-`0x1000` raw base, so evidence 59 rendered the embedded manifest instead of the stub and a garbage block table; the base is now derived from the `.aspack` section header, 59 was regenerated (only 59 changed) and its entropy/module/function figures were aligned with evidence 60/61.
- **Binary-internal v3.3 evidence**: build path `…\APROJECTS\Dev\Omziff\Omziff v3.3\Unit1.pas` at VA `0x4e7bd8`, build user `kenny` (consistent with the Phase 1 licence holder) — Phase 1 could not confirm a version from the binary.
- **Feature matrix**: filled the cells Phase 2 evidences; kept a placeholder everywhere else; assigned A–E only where justified (justification in each cell). The Phase 1 matrix test was relaxed to accept justified A–E letters.
- **Verification**: `.venv/bin/python tests/verify_phase2.py` (raw-image + evidence + document invariants) and `.venv/bin/python tests/verify_phase1.py` both pass. The small analysis JSONs are tracked for reproducibility; the large `.mem`/`.pe` dumps stay under the ignored `vendor/` path.

## Phase 3 — corrective actions + feature inventory and classification (closeout)
- **Phase 2 corrective actions (from the independent review, docs/reverse_engineering/08_phase2_review.md):** the "import table / recovered imports / IAT" wording was retired in `05_unpacking.md` (new §4.1), `06_crypto_identification.md`, `01_static_analysis.md`, evidence 59/61 and the matrix — the unpacked image has **no valid `IMAGE_IMPORT_DESCRIPTOR` array**; the module/function list is a *dynamically resolved API name-string inventory* (10 modules / 473 names, DLL names referenced by `push imm32` in CODE), and the `.pe` is not loadable (synthetic `0x7000xxxx` thunk VAs). D3 (evidence 60 basis), D4 (`LoadLibraryA` never invoked) and D5/D6 wording were fixed; `04_orchestrator_verification.md` was left as the orchestrator's record (it already carries the corrected `.omf`-writer paragraph — see review D2).
- **Verifier hardening:** `tests/verify_phase2.py` now **recomputes** packed/unpacked section entropy from raw bytes and asserts the collapse (CODE 7.9994 → 6.5643 within tolerance; >1.0 bit/byte drop for the high-entropy sections), and asserts the stub epilogue bytes (`b8bc8a0e00`, `68`/`c3`) and the aPLib block table at VA 0x52857C.
- **Feature matrix (`docs/feature_matrix.md`):** Phase 3 filled every cell static evidence supports, renamed the placeholder convention to `unknown — requires execution/Phase 4` / `unestablished — no evidence` (the retired literal is gone), and classified **all 33 rows** A–E (A=7, B=12, C=8, D=6, E=0) with per-row justification; modern equivalents for the security rows cite published specs (NIST SP 800-38D/800-88r2/800-63B, RFC 8439/9106, FIPS 180-4, BLAKE3), not Omziff code.
- **Verification**: `tests/verify_phase1.py` and `tests/verify_phase2.py` both pass; working tree clean.

## Outstanding / blocked (Phase 2)
- Second DFM blob at file offset `0xE95C8` (VA `0x4E95C8`): signature-only (empty top-level class) — not recoverable as a form.
- **No execution**: no runtime observations and no known-answer/test vectors (needs an authorised disposable Windows sandbox).
- No mode / IV / padding / salt / KDF / passphrase-encoding / RNG evidence.
- `.oss` part payload and any per-part metadata beyond the `.omf` lines are unestablished.
- Packer version unidentified (ASPack-family only).

## Phase 4 — status: BLOCKED (seven named unknowns; see TASKS.md for the full list)

Legacy Omziff decryption is **not implemented and not started**; no
legacy-compatibility claim is made. `ffimzo-legacy` is a boundary crate:
`legacy_read_supported() == false`, no legacy code.

The block is **not** a vague "needs Windows". Seven independent unknowns each
block a correct implementation, and each is recorded as unknown by the evidence:

1. **Cipher mode** (CBC/CFB/OFB/ECB/CTR) — no call site binds a `TDCP_*` instance;
   the DCPcrypt units ship all modes (`docs/reverse_engineering/06_crypto_identification.md`
   §3, §4).
2. **IV derivation and storage** — RNG-drawn, passphrase-derived or fixed, and
   where (if anywhere) it is written. No IV buffer, offset or write call recovered.
3. **Padding** — PKCS#7 / zero / none, and whether a non-block-multiple plaintext
   is refused; this also decides whether a wrong passphrase is detectable.
4. **Passphrase → key** — which hash instance `InitStr`-style conversion uses (the
   evidenced SHA-1/HAVAL/RIPEMD-160 set belongs to the *file-hash* feature), plus
   iteration count, salt and passphrase encoding.
5. **Salt handling** — generated-and-stored, or none.
6. **Encrypted-file layout** — header, stored algorithm id, stored name/length:
   nothing recovered. `07_formats_and_features.md` §1.4 states that `.omf`/`.oss`
   "is **not** the encrypted-file format and says nothing about ciphertext
   structure, IVs or keys".
7. **Integrity verification** — no MAC/tag evidenced; the `Incorrect passphrase`
   string (`63_feature_strings.txt`, `0x4e5e94`) does not say what triggers it.

**The one thing that would resolve them:** executing the original once under
Windows in an authorised disposable sandbox to capture known-plaintext vectors —
per cipher, a fixed passphrase + fixed plaintext (pins layout/mode/IV/padding by
differential), a second passphrase (pins the KDF), an empty and a 15-byte file
(pins padding), and two runs of one input (pins IV randomness). No mode/IV/
padding/salt/KDF/RNG claim may be *inferred* from the DCPcrypt lineage.

## Phase 5 — modern crypto core + versioned format (closeout)

- **Workspace:** five crates (`ffimzo-core`, `ffimzo-crypto`, `ffimzo-files`,
  `ffimzo-cli`, `ffimzo-legacy`) with a strict one-way dependency direction —
  see [ARCHITECTURE.md](ARCHITECTURE.md). No cryptographic primitive is
  implemented in-tree (see [docs/security/02_dependency_decisions.md](docs/security/02_dependency_decisions.md)).
- **Format:** **OMZIFF v1**, now specified normatively in
  [docs/security/03_file_format_v1.md](docs/security/03_file_format_v1.md)
  (offset table, Argon2id parameter semantics, per-chunk nonce derivation, chunk
  and final AAD, final tag over SHA-256 of the chunk ciphertexts, atomic
  completion, public-vs-authenticated, and a "does not protect against" section).
- **Fixed the previously hanging test.**
  `crates/ffimzo-files/tests/robustness.rs::tampered_header_kdf_params_fail`
  used to write byte 16 — inside `t_cost` (offset 14..18) — producing
  `t_cost = 0x00050001` = 327 681 Argon2id passes, a KDF runaway rather than a
  deadlock. It now tampers offset **14** (the low byte of `t_cost`) with a valid
  alternative value (`t_cost = 5`), asserts the byte actually changed, and
  asserts the failure is `FileError::Authentication`. A header offset table is
  embedded in the test so the next person does not pick a multi-byte cost field
  by accident.
- **Tests (green, honestly reported):** `cargo test --workspace` →
  **51 passed, 0 failed, 1 ignored**; the ignored large-file streaming test
  (`large_file_roundtrip_8mib`) passes when run with `--ignored` (28.8 s). Raw
  per-target lines are below.
- **Lint/format:** `cargo fmt --all -- --check` clean after `cargo fmt --all`;
  `cargo clippy --workspace --all-targets -- -D warnings` clean after fixing one
  `clippy::wrong_self_convention` (`&self` → `self` on a `Copy` type in
  `ffimzo-crypto/src/kdf.rs`; no crypto or assertion change). `rustfmt` and
  `rust-clippy` were not installed on this host and were added from Debian
  trixie at the exact toolchain version (`1.85.1+dfsg1-1+deb13u1`).
- **Advisory scanning:** `cargo-audit` is not packaged in Debian; the default
  `cargo install cargo-audit` requires rustc 1.88, so the 1.85-compatible
  `0.22.1` was installed instead. Outcome and the standing MSRV gap are recorded
  in [docs/security/02_dependency_decisions.md](docs/security/02_dependency_decisions.md).
- **Black-box acceptance:** `scripts/cli_acceptance.sh` reproduces the
  orchestrator's nine checks as a repo artifact and prints PASS/FAIL per check;
  **9/9 PASS** on the current build.
- **Cross-implementation interop:** `scripts/interop_check_python.py` was
  extended to cover **both** ciphers (AES-256-GCM via OpenSSL `AESGCM`;
  XChaCha20-Poly1305 via OpenSSL `ChaCha20Poly1305` with an inline HChaCha20
  self-checked against draft-irtf-cfrg-xchacha-03 Appendix A.2). Both paths
  report **INTEROP PASS**, consuming the container exactly.
- **Docs:** `SECURITY.md` (format version, threat model, assumptions, the
  standing SSD/NIST SP 800-88 deletion caveat), `ARCHITECTURE.md` (crate
  dependency direction), `docs/security/02_dependency_decisions.md` and
  `docs/security/03_file_format_v1.md` written; `TASKS.md` updated.

### Phase 5 — raw `cargo test --workspace` per-target summary

```
ffimzo (bin)         4 passed; 0 failed; 0 ignored
cli.rs               7 passed; 0 failed; 0 ignored
ffimzo_core (lib)   10 passed; 0 failed; 0 ignored
ffimzo_crypto (lib)  5 passed; 0 failed; 0 ignored
kat.rs               4 passed; 0 failed; 0 ignored
ffimzo_files (lib)   0 passed; 0 failed; 0 ignored
hash_kat.rs          2 passed; 0 failed; 0 ignored
robustness.rs       12 passed; 0 failed; 0 ignored
roundtrip.rs         6 passed; 0 failed; 1 ignored
ffimzo_legacy (lib)  1 passed; 0 failed; 0 ignored
doc-tests (4 crates) 0 passed; 0 failed; 0 ignored
```

## Phase 5 follow-up — independent review findings F1–F6 (closeout)

An independent adversarial review of commit `894c8fa`
([docs/security/05_phase5_review.md](docs/security/05_phase5_review.md))
confirmed the cryptographic construction and the format document, and raised two
high, one medium and three low findings. All six are closed **without touching the
v1 wire format** (interop re-verified below):

- **F1/F2 (high) — decryption cost chosen by the attacker.** A new reader-side
  policy (`crates/ffimzo-core/src/policy.rs`) caps `m_cost` (1 GiB), `t_cost`
  (64), `p_cost` (64 lanes) and the combined work (`m_cost × t_cost` ≤ 2
  GiB-passes, ≈4.5 s worst case), applied before `derive_key`; the CLI exposes
  `--max-kdf-memory` / `--max-kdf-iterations` / `--max-kdf-parallelism` and the
  explicit `--allow-kdf-cost` opt-out, and a refusal exits 3 with the offending
  field, value, limit and flag named. `ffimzo info` reports hostile values and
  flags them without deriving a key. `decrypt_file_with` also performs the free
  pre-check: a declared `plaintext_len` that cannot fit in the file (or any size
  that disagrees with the header's own formula) is refused before any KDF work.
  Documented as a reader policy, **not** part of the wire format (spec §10.1,
  `SECURITY.md`).
- **F3 (medium) — unauthenticated plaintext left in the destination directory.**
  The output temp file is now created with `O_TMPFILE` and receives its target
  name via `linkat(AT_EMPTY_PATH)` only after the final tag verifies, so it has no
  directory entry at all before then; mode 0600 is enforced at creation
  (`crates/ffimzo-files/src/tempout.rs`). Where a filesystem lacks `O_TMPFILE`
  the fallback is a named temp inside a private per-run `0700` directory, removed
  on error, on `SIGINT`/`SIGTERM`/`SIGHUP` (`crates/ffimzo-cli/src/signals.rs`)
  and swept when its owning pid is gone. Spec §8 and `ARCHITECTURE.md` were
  rewritten to state exactly what is and is not guaranteed (the fallback's hard
  kill exposure, and that no naming scheme zeroizes blocks).
- **F4 (low/medium) — `info` overflow.** The size formula now uses
  `checked_add`/`saturating_add`, with an explicit "declared plaintext_len cannot
  fit in this file" verdict; tested with `u64::MAX` and a value just above the
  file size (debug build, overflow checks on).
- **F5 (low) — `genpass` mask.** `alphabet.len().next_power_of_two() - 1`; a unit
  test over alphabet sizes 2..=256 asserts every index is reachable, and the
  module docstring's fairness claim was corrected.
- **F6 (low) — documentation truth.** Quoted byte counts are now the figures the
  committed script prints (300 031 plaintext / 300 191 AES / 300 203 XChaCha) and
  the orchestrator verification record is annotated rather than silently
  rewritten.
- **Regression evidence.** `scripts/cli_acceptance.sh` gained a tenth check that
  `SIGKILL`s a decrypt mid-stream (timed from `/proc/<pid>/io`) and asserts the
  destination directory gains no entry at all.

### Phase 5 follow-up — raw `cargo test --workspace` per-target summary

```
ffimzo (bin)          7 passed; 0 failed; 0 ignored
cli.rs               14 passed; 0 failed; 0 ignored
ffimzo_core (lib)    16 passed; 0 failed; 0 ignored
ffimzo_crypto (lib)   5 passed; 0 failed; 0 ignored
kat.rs                4 passed; 0 failed; 0 ignored
ffimzo_files (lib)    9 passed; 0 failed; 0 ignored
hash_kat.rs           2 passed; 0 failed; 0 ignored
kdf_policy.rs         6 passed; 0 failed; 1 ignored
robustness.rs        12 passed; 0 failed; 0 ignored
roundtrip.rs          6 passed; 0 failed; 1 ignored
ffimzo_legacy (lib)   1 passed; 0 failed; 0 ignored
doc-tests (4 crates)  0 passed; 0 failed; 0 ignored
```

`scripts/cli_acceptance.sh` **10/10 PASS**; `scripts/interop_check_python.py`
**INTEROP PASS** on both ciphers, run against containers written by the fixed
binary with the tool's own default Argon2id parameters.

## Phase 5 follow-up 2 — re-review defects D1–D5 (closeout)

A second independent, adversarial re-review
([docs/security/06_phase5_review_followup.md](docs/security/06_phase5_review_followup.md),
of `fdc59b1`) raised five defects plus a disk-amplification decision. All are
addressed below **without touching the v1 wire format** (interop re-verified);
the fix set was then re-reviewed independently in
[docs/security/07_phase5_review_followup2.md](docs/security/07_phase5_review_followup2.md).

- **D1 (non-regular inputs, low) — a pipe/FIFO was refused.** The free
  container-size pre-checks now run **only for a regular file**
  (`meta.is_file()`, `crates/ffimzo-files/src/container.rs`); a pipe, FIFO,
  character device or `/dev/stdin` is decrypted as a stream and the CLI prints
  that the size pre-checks are unavailable for it. The KDF cost policy and the
  destination free-space policy still apply to streams. `scripts/cli_acceptance.sh`
  checks 11 (pipe) and 12 (FIFO) are the regressions.
- **D2 (documentation truth) — the atomic guarantee was stated unconditionally.**
  Format spec §8 is now §8.1 (the per-path guarantee) plus §8.2 (its limits: the
  fallback kill window, the `--force` and denied-`linkat` staging windows,
  "nothing here zeroizes blocks", and the raw writer API). `SECURITY.md` and
  `ARCHITECTURE.md` carry the per-path wording ("this is a per-path guarantee,
  not an unconditional one") and `lib.rs`'s module doc says so too.
- **D3 (exit-code contract + §9).** The exit-code contract (1 structural/I/O, 2
  authentication, 3 reader policy) is reproduced per input class and now printed
  by `ffimzo --help`. The one overbroad §9 sentence was replaced by a
  **measured** per-input-class table — field, container kind, exit code, and the
  check that caught it — see format spec §9.
- **D4 (`--max-kdf-memory` help).** The help now states that the combined work
  budget (`--max-kdf-work`) also applies, so raising memory alone cannot admit an
  over-budget header; §10.1 documents the interaction. Behaviour matches the text.
- **D5 (denied `linkat` discarded a paid-for decryption).**
  `crates/ffimzo-files/src/tempout.rs::link_into_place` links straight to the
  target; on `EEXIST` (reachable only with `--force`) it stages a random
  `.ffimzo-new-<hex>` name and `rename(2)`s it into place; on **any other**
  `linkat(AT_EMPTY_PATH)` error it retries once and then copies the
  already-authenticated bytes into a staged name and `rename(2)`s that into
  place. Covered by injected-error unit tests (a real denial is not inducible on
  this host).
- **Disk amplification (Task 5) — bounded by the reader.** A destination
  free-space policy (`statvfs` `f_bavail` vs the header's declared
  `plaintext_len`, `FileError::OutputAboveFreeSpace`, `--allow-low-disk` opt-out)
  refuses a container that cannot fit **before** the temp file is created, on
  both the file and the stream APIs. The residual (a container whose declaration
  *does* fit is still written in full before the tag can reject it) is disclosed
  in `SECURITY.md` and spec §10; bounding it would need a ciphertext-length
  commitment, i.e. a wire-format change.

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

`scripts/cli_acceptance.sh` **12/12 PASS** (debug and release);
`scripts/interop_check_python.py` **INTEROP PASS** on both ciphers, run against
containers written by the **release** binary with the tool's own default
Argon2id parameters.

## Phase status

| phase | state |
|---|---|
| 1 acquisition + static baseline | done |
| 2 static unpacking + identification | done |
| 3 feature inventory + classification | done |
| **4 legacy compatibility** | **blocked — needs an authorised disposable Windows sandbox** |
| **5 modern crypto core + format** | **done (this phase)** |
| 6 logical deletion / best-effort overwrite | shared core + Linux done/tested; Windows guards unverified, destructive backend disabled |
| 7 extra features | done for the items that map to existing cores (background jobs, cancellation, progress, detailed errors, keyboard shortcuts, recent-operations list) — delivered in the Phase 9 GUI; **file split/merge** delivered as `omsf` v1 in Phase 12 (work order 20); no other Phase 7 item is claimed |
| 9 GUI | done — `crates/ffimzo-gui` over the existing cores; rendering verified on this host's live Wayland session (`docs/evidence/gui/`); **Split / Merge pane** added in Phase 12 |
| 10 fuzzing / adversarial testing | parsers covered by stable-toolchain property tests + mutation sweep; **coverage-guided fuzzing now runs** (nightly 1.101 + cargo-fuzz 0.13.2, four targets, ~96 M executions, 0 crashes) **except the sanitizer layer**, which is unavailable on this 39-bit-VA kernel (ASan assumes 48 bits) — both halves stated in `docs/security/08_fuzzing_approach.md` |
| **12 final comparison** | **done** — `docs/COMPARISON.md` + `README.md` (work order 20) |
| 11 Windows packaging | **in progress — a cross-compiled Windows PE *and* a portable ZIP exist under `dist/`, but Phase 11 is not complete** (never executed, unsigned, console subsystem, GUI behaviour unverified, no installer) |

A cross-compiled Windows artifact now exists (`dist/`), but it is **never
executed**, unsigned and unverified — so this is **not** Windows compatibility and
no Windows build/test/run is claimed.

## Phase 6 — implementation in progress

Read SECURITY.md and the v1 format specification before changes. Initial tree
was clean on master. Host probe: rustc 1.85.1, 55 GiB disk available, 2.1 GiB
available memory. No new dependencies. Added shared deletion policy, JSONL and
random overwrite/read-back engine, Linux openat2 descriptor-relative backend,
and CLI. First targeted run: `cargo test -p ffimzo-files --lib shred` — 4 passed.
Windows reparse/system guards are written but unbuilt/untested; non-Linux
destructive execution intentionally fails closed pending a validated backend.
This is narrower than a working Windows deletion feature; none is claimed.
All execution temporaries are under `target/phase6-tmp` via TMPDIR.

## Phase 6 — Linux/shared-core closeout; Windows execution still unfinished

- **Artifact:** `ffimzo shred`; shared core in `crates/ffimzo-files/src/shred.rs`,
  Linux backend `shred_linux.rs`, non-Linux fail-closed guard `shred_portable.rs`,
  CLI `crates/ffimzo-cli/src/shred.rs`. No new dependencies or Cargo.lock change;
  crypto/container implementation and v1 wire format unchanged.
- **Safety:** explicit allowed root; `--yes` required for destruction; library
  default dry-run; `--dry-run` dominates yes; built-in system denies plus extra
  `--deny` subtrees; canonical-parent equality; no symlinks, special files or
  regular-file hard links; root-relative `openat2` no-link/no-mount resolution,
  descriptor-relative enumeration/unlink. Whole-subtree preflight; disjoint batch
  selections continue independently after errors. Linux directory `O_NOATIME`
  preserves dry-run timestamps (tested); read/open access and advisory locks
  preflighted. Full policy and concurrency boundaries are in SECURITY.md.
- **Overwrite:** explicit opt-in, one OS-random pass by default, 1..=32 cap,
  bounded buffers, sync before optional whole-file BLAKE3 read-back comparison,
  optional truncate+sync then unlink, parent sync. Neither a verified logical
  read-back nor multiple passes proves physical erasure. NIST SP 800-88 Rev. 2
  guidance replaces the old Rev. 1 aspiration; no crypto-erasure or drive
  sanitise command is implemented. v1 has no independently revocable file key.
- **Media/logging:** sysfs rotational hint via device ID/partition parent;
  actual host sample is `ext2/ext3/ext4`, **non-rotational**. JSONL records carry
  the caveat and media class, action, size, requested/completed passes, verify,
  truncate, unlink state, timestamps and errors; human summary on stderr.
  Contents, keys and passwords are not logged. The old interop script's key
  prefix print was removed (no algorithm change), so evidence contains no key.
- **Link proof:**
  `crates/ffimzo-files/tests/shred.rs::no_link_is_followed_outside_selected_tree_canary_survives`
  runs confirmed overwrite on a mixed tree with an outside-directory symlink;
  the whole selection refuses, the inside file and outside canary both survive.
  `parent_symlink_swap_after_preflight_cannot_reach_outside_canary` swaps a
  parent after preflight using a log-flush hook; the outside canary survives.
  These are concrete tests, **not** an unconditional hostile-concurrency proof.
- **Gates, final rerun:** `env -u PYTHONPATH .venv/bin/python scripts/phase6_gates.py`
  exited **0**. Raw per-command output with exact arguments and exit statuses is
  committed under `docs/security/evidence/phase6/`; `summary.json` aggregates
  counts programmatically and records the tested debug binary SHA-256.

  ```text
  cargo test --workspace                              EXIT_CODE=0
    total: 119 passed, 0 failed, 2 ignored
  cargo test --workspace -- --ignored --test-threads=1 EXIT_CODE=0
    tool_default_parameters_are_accepted_and_round_trip ... ok
    large_file_roundtrip_8mib ... ok
  cargo fmt --all -- --check                          EXIT_CODE=0
  cargo clippy --workspace --all-targets -- -D warnings EXIT_CODE=0
  cargo build -p ffimzo-cli                           EXIT_CODE=0
  bash scripts/cli_acceptance.sh                      EXIT_CODE=0
    checks: 13 passed, 0 failed; ACCEPTANCE PASS
  env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py ...
    AES-256-GCM:        300194/300194 consumed; plaintext 300034 bytes matches
    XChaCha20-Poly1305: 300206/300206 consumed; plaintext 300034 bytes matches
    both VERDICT: INTEROP PASS; both EXIT_CODE=0
  ```

  Interop used the rebuilt debug binary, five chunks, production default KDF
  m=65536 KiB/t=3/p=4. New acceptance check 13 is non-destructive: seven-file
  dry-run, parsed exact JSON schema/escaping, unchanged metadata, no-confirmation
  refusal and an outside-link canary. Confirmed deletion tests use only disposable
  temporary trees. No release build or Windows run is part of this phase's evidence.
- **Failures corrected during implementation:** the first Linux integration run
  hit `EINVAL` because `openat2(O_PATH|O_NONBLOCK)` is invalid; O_PATH probes now
  exclude NONBLOCK, and all fifteen deletion integration tests pass. Clippy
  caught a needless `Ok(...?)` and non-octal permission literal; both fixed.
  No failure remains in the requested host gates.
- **Unfinished/unverified:** Windows-specific reparse/system/UNC guards are
  written behind cfg(windows), unbuilt/untested. A working Windows (or other
  non-Linux) deletion backend is **not implemented**: it refuses rather than
  guessing hard-link/mount/handle safety. This deliberately narrows the
  cross-platform claim to the shared policy/overwrite/logging core. Real
  network/FUSE/CoW mounts and bind mounts were not created; filesystem policy is
  unit-tested by injected type codes, and a read-only /proc probe exercises a
  real mount crossing. No media sanitisation experiment or snapshot destruction.
  Next action: independent review of this Linux milestone, then implement and
  verify a Windows handle-relative backend on an authorised Windows host.

## Phase 10 (part) — adversarial parser testing (implementation complete)

Work order 17: stable Rust property tests and a deterministic mutation sweep,
not cargo-fuzz/nightly (rustc 1.85.1 stable; **no nightly installed**). One new
dev-dependency, `quickcheck = "=1.0.3"` (Unlicense/MIT, `default-features =
false`; verified with `cargo info`). Isolated Cargo cache and TMPDIR under
`target/phase10-*`; all writes stay inside the workdir. No production code and
no wire-format byte changed.

- **Artifacts:** `crates/ffimzo-files/tests/adversarial.rs` (9 property tests),
  `crates/ffimzo-cli/tests/adversarial.rs` (real-binary sweep, 1 run + 1
  `#[ignore]`), `scripts/adversarial_parsers.py` (the sweep + resource probes,
  stdlib only), `docs/security/08_fuzzing_approach.md`, a
  `SECURITY.md` section, and raw evidence in
  `docs/security/evidence/phase10/`.
- **Mutation sweep:** every header byte flipped one at a time, on a regular file
  **and a real pipe**, in both temp modes → **560 cases, 0 misbehaving**, with an
  **independent exit-code oracle** (not the binary under test). Fast-sweep exit
  distribution 1/2/3 = 184/316/60; default-policy sweep = 184/332/44. Each child
  under `RLIMIT_AS=256 MiB`, `RLIMIT_CORE=0`, 10 s timeout; destination and a
  sibling canary must be byte-for-byte unchanged.
- **Resource probes:** 34 cases under `RLIMIT_AS=32 MiB`, each within
  `max(0.5 s, 20 × info median)`; measured decrypt ≈ 8–14 ms vs. ≈ 7.5 ms for
  `info`. The allocation bound is the child `RLIMIT_AS`; an in-process bound is
  not claimed.
- **Honest residuals (tested, not hidden):** the raw `decrypt_reader_to_writer`
  API hands over authenticated chunks before the final tag is checked (pinned by
  `final_tag_failure_does_not_publish_but_raw_writer_exposes_plaintext`); the
  path API publishes nothing. `ffimzo-legacy` is exercised only as a
  non-panicking stub. A finite suite is a regression gate, not a proof.
- **Gates (all EXIT 0):** `cargo test --workspace` **129 passed / 0 failed / 3
  ignored** (was 119/0/2); `-- --ignored --test-threads=1` runs all three
  (`default_policy_header_mutations` 33 s, `tool_default_parameters…` 19 s,
  `large_file_roundtrip_8mib` 30 s); `cargo fmt --all -- --check`;
  `cargo clippy --workspace --all-targets -- -D warnings`;
  `scripts/cli_acceptance.sh` **13/13**; `scripts/interop_check_python.py`
  **both ciphers INTEROP PASS** on debug-binary containers with default KDF.

## Phase 9 — desktop GUI (implementation complete) + the Phase 7 items it covers

Work order 19. A real `eframe`/`egui` desktop front end over the *existing*
cores — not a mockup and not a design document — built and rendered on this
host's live Wayland session, with `grim` screenshot evidence.

- **Artifact:** `crates/ffimzo-gui` added to the workspace. Toolkit pinned
  `eframe`/`egui = "=0.32.3"` (newest release whose MSRV 1.85 matches the
  workspace `rust-version`), **glow (OpenGL ES)** backend — eframe's default
  feature set. The workspace `resolver` moved to `"3"` (MSRV-aware) so a fresh
  `cargo update` cannot pull a transitive crate needing a newer rustc. Structure:
  `logic.rs` + `genpass.rs` carry all tunable/security-relevant behaviour with
  **no egui types** (so the test suite stays headless); `app.rs` is rendering
  only; the crypto/container/hash/deletion cores are called **unchanged**.
- **Panes wired to real cores:**
  encrypt → `ffimzo_files::encrypt_reader_to_path`; decrypt →
  `ffimzo_files::decrypt_reader_to_path_with` (with the same size pre-checks and
  the `KdfCostLimits`/free-space policies as `decrypt_file`); hash →
  `ffimzo_files::hash_reader` (SHA-256/SHA-512/BLAKE3); shredder →
  `ffimzo_files::shred::run` with the Phase 6 `Options`; password →
  `genpass::generate`/`entropy_bits` (CSPRNG, strength estimate, visibility
  toggle, copy); settings → theme + system-theme detection.
- **Rails preserved:** the GUI cannot bypass a CLI rail. Encrypt/decrypt refuse an
  existing output unless "overwrite" is ticked (CLI `--force`); decrypt exposes
  the `--allow-kdf-cost`/`--allow-low-disk` policies, default off; the shredder
  defaults to **dry-run**, requires the allowed root (never inferred) plus an
  explicit confirmation for destructive runs, and shows the built-in deny list —
  now read from `ffimzo_files::shred::PROTECTED_PREFIXES`/`PROTECTED_EXACT`
  (newly exposed so the GUI displays the real list instead of a drifting copy) —
  and the SSD/NIST SP 800-88 caveat in the UI itself.
- **Phase 7 features:** operations run on a worker thread (the UI never
  freezes); **cancellation** is a shared flag observed by a `CancelReader` that
  wraps the input, so the core's atomic-write path drops the temp file — a cancel
  leaves **no partial output** (unit-tested). Progress is byte-based and shown as
  a bar; errors are the core's real messages (e.g. `authentication failed: wrong
  password or corrupted/tampered file`); `Ctrl+1..6` / `Ctrl+Enter` / `Ctrl+T`
  shortcuts; a recent-operations list storing paths and non-secret summaries only
  (no password, no key material).
- **Evidence:** 13 `grim` captures in `docs/evidence/gui/` with
  `docs/evidence/gui/README.md` naming each; reproduced by
  `scripts/gui_capture.sh`. Includes the app running, **both themes**, a pane
  **mid-operation** (real SHA-256 at 16%, `27983872 / 168504712 bytes`), a real
  completed operation in the recent-ops list, and a real authentication error.
- **System-theme detection shown, not asserted:** the Settings pane prints both
  `eframe/winit ctx.system_theme()` and the `gsettings … color-scheme` probe with
  their actual values (`None` / `'default'` here), so `System` honestly falls back
  to dark on this host.
- **Gates:** `cargo test --workspace` **146 passed / 0 failed / 3 ignored** (was
  129/0/3; the GUI adds 17); `cargo fmt --all -- --check` clean;
  `cargo clippy --workspace --all-targets -- -D warnings` clean;
  `scripts/cli_acceptance.sh` **13/13**; `scripts/interop_check_python.py`
  **both ciphers INTEROP PASS**. Toolchain: rustc/cargo 1.85.1 (`/usr/bin`).
- **A real bug found and fixed:** `Read::read_exact` retries on
  `ErrorKind::Interrupted`, so the first cancellation sentinel made the GUI's
  cancel path spin forever instead of stopping; the sentinel is now
  `ErrorKind::Other` (pinned by `logic::tests::cancel_leaves_no_output` and
  `cancel_reader_counts_bytes_and_stops_on_cancel`).
- **Honesty:** the GUI has only been run/verified on **Linux/Wayland**; no
  Windows build or test is claimed, and Windows-only items stay `cfg(windows)`.
  The Encrypt pane is wired and covered by the headless round-trip test, but no
  screenshot of a *completed* GUI encrypt is included (no password CLI plumbing);
  stated in the GUI README. This adds no cryptographic code and changes no
  wire-format byte.

## Phase 12 — split/merge core + GUI pane + final comparison (work order 20)

The last unimplemented Phase 7 core feature, plus the Phase 12 comparison
document and a README. No existing wire format changed; no new dependency.

- **Split / merge core** (`crates/ffimzo-files/src/split.rs`, format **`omsf`
  v1**): `ffimzo split <file> [--part-size 1M] [--output m.omsf] [--force]` writes
  a plain-text manifest (`name`/`size`/`part-size`/`part-count`/`whole-sha256`
  and one `part <index> <len> <sha256>` line per part) plus `.partNNN` files;
  `ffimzo merge <m.omsf> [-o out] [--force]` reassembles. Each output is written
  to a temp file and named only on success (reusing the container layer's
  `tempout`), the **manifest is written last**, an existing output refuses
  without `--force`, and a part size below **64 bytes** is refused. Merge verifies
  **every part hash and the whole-file hash before the output is named**; missing,
  extra, duplicate, reordered or tampered parts and a tampered manifest each fail
  with the part named and **no output file**. This is **our own format, not
  Omziff's `.oss`/`.omf`** — stated in `docs/security/10_split_merge_format.md`,
  which also records the one measured legacy fact reused (a text manifest listing
  parts is workable) against the clean-room boundary.
- **GUI pane** `Split / Merge` wired to the core (`crates/ffimzo-gui/src/logic.rs`
  `spawn_split`/`spawn_merge`; `app.rs`; `Ctrl+6`), with a byte progress bar and a
  **Cancel** that leaves no output (the core's temp-file path), plus 3 headless
  logic tests (round-trip, cancellation, `parse_part_size`).
- **Tests:** `crates/ffimzo-files/tests/split.rs` (14) covers round-trips at 0,
  1 byte, exactly one part, one part ± 1 and many parts; the part-size floor; a
  tampered part; a missing part; an extra part (index 99 and the reserved 0); a
  duplicate index (`.part1` vs `.part001`); reordered parts (contents swapped);
  manifest tampering (whole hash / part hash / geometry / unknown field); unicode
  and newline-containing names; cancellation; and "no output on any failure".
  4 split unit tests, 4 CLI tests (round-trip through the real binary, missing
  part, tampered part, floor + overwrite guard) and acceptance check 14.
- **`docs/COMPARISON.md`** — the Phase 12 comparison, one row per brief axis.
  Every original cell cites the readme / DFM / strings / code read, or says
  `unknown — not recovered`; the readme's v0.0.8.5 `ALGORITHMS` table is flagged
  as wrong for this binary and is not used as the algorithm list. Every modern
  cell points at a file or a test. It carries an explicit **not reproduced / not
  verified** section (decoy generation, appending, legacy decryption, Windows
  execution, and everything else with no execution evidence) and states no
  Omziff interoperability. Performance is only quoted from a run on **this** host
  (`docs/security/evidence/phase12/perf.txt`, `scripts/measure_perf.py`).
- **`README.md`** — "what this is / what it is not", build/run/verify
  instructions for this host, and a docs index.

### Phase 12 — gates (raw)

```text
$ cargo test --workspace
  ffimzo (bin)                     7 passed; 0 failed; 0 ignored
  tests/adversarial.rs (cli)       1 passed; 0 failed; 1 ignored
  cli.rs (cli)                    24 passed; 0 failed; 0 ignored      (was 20; +4)
  tests/shred.rs (cli)             4 passed; 0 failed; 0 ignored
  ffimzo_core (lib)               16 passed; 0 failed; 0 ignored
  ffimzo_crypto (lib)              5 passed; 0 failed; 0 ignored
  tests/kat.rs                     4 passed; 0 failed; 0 ignored
  ffimzo_files (lib)              24 passed; 0 failed; 0 ignored      (+4 split unit)
  tests/adversarial.rs (files)     9 passed; 0 failed; 0 ignored
  tests/hash_kat.rs                2 passed; 0 failed; 0 ignored
  tests/kdf_policy.rs              7 passed; 0 failed; 1 ignored
  tests/robustness.rs             12 passed; 0 failed; 0 ignored
  tests/roundtrip.rs               6 passed; 0 failed; 1 ignored
  tests/shred.rs (files)          15 passed; 0 failed; 0 ignored
  tests/split.rs                  14 passed; 0 failed; 0 ignored      (new)
  ffimzo_gui (lib)                20 passed; 0 failed; 0 ignored      (was 17; +3)
  ffimzo_legacy (lib)              1 passed; 0 failed; 0 ignored
  doc-tests (5 crates)             0 passed; 0 failed; 0 ignored
  => 171 passed, 0 failed, 3 ignored   (EXIT 0)

$ cargo fmt --all -- --check                          EXIT 0 (clean)
$ RUSTC_WORKSPACE_WRAPPER=/usr/bin/clippy-driver \
    RUSTFLAGS="-D warnings" cargo check --workspace --all-targets
                                                      EXIT 0 (clean)
    # `cargo clippy` alone now resolves the rustup 1.99 driver against the
    # Debian 1.85 rustc (E0514); the workspace wrapper pins the 1.85 driver.
    # Two real `manual_div_ceil` lints in split.rs were fixed.
$ bash scripts/cli_acceptance.sh
  checks: 14 passed, 0 failed; ACCEPTANCE PASS          EXIT 0
    PASS 14 split/merge: 74 parts round-trip byte-exact; a tampered part fails
           naming the part with no output
$ scripts/interop_check_python.py  (both ciphers, debug binary)
    AES-256-GCM:        300160/300160 consumed; plaintext matches  INTEROP PASS
    XChaCha20-Poly1305: 300172/300172 consumed; plaintext matches  INTEROP PASS
```

Toolchain: rustc/cargo **1.85.1** (`/usr/bin`); clippy-driver **0.1.85**
(`/usr/bin/clippy-driver`). No window/format byte changed.

### Phase 12 — measured performance (this host only)

`docs/security/evidence/phase12/perf.txt` (Raspberry Pi, aarch64, 4 cores, 3.7 GiB
RAM, microSD root, `target/release/ffimzo` 2,108,032 bytes):

```text
hash sha256: 1.76 s   145.26 MiB/s   (256 MiB file)
hash sha512: 1.17 s   219.33 MiB/s
hash blake3: 0.74 s   347.87 MiB/s
encrypt:    13.94 s     4.59 MiB/s   (64 MiB, default Argon2id)
decrypt:     6.76 s     9.47 MiB/s
split:      20.02 s    12.78 MiB/s   (256 MiB, 8 MiB parts)
merge:      20.08 s    12.75 MiB/s
```

Encrypt/decrypt are dominated by the default Argon2id KDF (64 MiB, t=3, p=4), not
the cipher; split/merge are I/O-bound on the microSD. These are the only
historical throughput figures. The original RSS column is withdrawn: review F2
proved it included the Python harness's resident set, not the tool's peak.

## WO23 — recovery in progress

Reconstructed the ten modified tracked files and new `gui_shot_check.py` left by
WO22. No screenshot or new performance/audit evidence had been produced. F3's
render/worker guards and headless regression were present but unverified; F7 text
was corrected; F4 README numbers corrected; F5 citations qualified but still
missing a raw property dump. F1's claimed screenshots did not exist. F2's new
sampler was present but row 16 and this log still repeated invalid RSS figures.
F6's heuristic was untested and ignored PNG-conversion failure. Toolchain metadata
was raised to 1.89, but README/security docs remained on Debian 1.85.

Kept the lifted crypto pins. Installing cargo-audit using the explicit rustup
1.99.1 bin directory, isolated Cargo cache/install/build/TMPDIR under `target/`;
system default and other profiles unchanged. Initial resources: 47 GiB free disk,
1.9 GiB available RAM. Heavy jobs run serially, install uses two build jobs.

Recovery checks completed while cargo-audit compiles: `dfm_ranges.py` re-parsed
the actual 48197-byte DFM resource and emitted both raw MinValue/MaxValue pairs
(3/20 and 2/25); `measure_perf.py --self-check` exited 0; the capture negative
integration test replayed a real desktop grab while a real GUI process lived,
returned capture exit 1 / `CAPTURE FAIL`, and published no PNG. Raw outputs:
`docs/security/evidence/wo23/{dfm-ranges,rss-self-check,capture-negative}.txt`.


## WO24 — append + decoy utilities, and a precise Phase 4 blocker

The brief's last two unimplemented features (item 11 **file appending**, item 10
**decoy-file generation**) are now implemented as **our own** utilities, under the
brief's "do not silently remove legacy functionality" rule and with the same
honesty standard as the rest of the project: nothing is claimed as
legacy-compatible, and each utility states what it is not.

### 1. Append — `oapx` v1 (`crates/ffimzo-files/src/append.rs`)

Layout: `[original payload][payload 1][trailer 1][payload 2][trailer 2]…`. The
original payload is never moved; `TRAILER_LEN = 424` and the trailer records
`prev_len`, `payload_len`, the payload's SHA-256, the **original payload's**
SHA-256, a CSPRNG `chain_id`, `chain_base`, a length-prefixed name, a digest over
its own first 360 bytes, and a 32-byte magic at the end. Reading walks backwards
from EOF, checking that each `prev_len` equals the offset where its payload starts
and that the chain reaches `chain_base` and (for an intact file) ends exactly at
EOF.

Evidence that the design holds, not just the happy path:

* `crates/ffimzo-files/tests/append.rs` (14 tests) includes an **exhaustive
  single-bit flip over all 424 trailer bytes** — every edit must either make the
  chain read as damaged or leave the edited record untrusted; none may pass as an
  intact record.
* Truncation of the tail is reported with the surviving record and the offset where
  the chain stops, and `append` then refuses (`AppendDamagedTail`) with the target
  byte-for-byte unchanged.
* A truncation that removes **every** trailer leaves nothing of ours to detect; it
  is honestly reported as an append-free file and pinned by a test
  (`truncating_every_trailer_is_reported_as_a_plain_file_not_as_intact_records`),
  and documented in the spec §6. No recovery is claimed for that case.
* Atomicity: the rewrite goes through the same anonymous-temp/`linkat` machinery as
  the container writer, the target's mode is copied onto the temp file before the
  rename, and the inode/size/mtime are re-checked after writing — a concurrent
  change aborts with nothing written. Symlinks, hard links, read-only and
  non-regular targets are refused (replacing the inode would silently break the
  link).

Bugs found by those tests and fixed (all real, none cosmetic): the predecessor
arithmetic omitted the trailer length; the discovery scan treated the magic offset
as the trailer start; the copy plan copied payloads but **not** the trailer bytes,
silently truncating a second append; listing returned an error on a digest
mismatch instead of reporting it; and truncation inside a lone trailer was read as
"no records".

### 2. Decoy — `ffimzo decoy` (`crates/ffimzo-files/src/decoy.rs`)

Planning and writing are separate functions, so "dry run" is a property of the
core and not a flag the CLI remembers. Names (8–16 chars, 36-symbol alphabet with
rejection sampling, six binary-looking extensions), sizes and contents come from
the OS CSPRNG **and nothing else** — no input is hashed, derived or embedded — so
the filler cannot leak the target by construction; the test asserts the generated
bytes contain neither a planted sentinel from the target's contents, nor its name,
nor the directory path. Every file is created with `O_EXCL` after a whole-plan
collision pre-check, so nothing is ever overwritten; the manifest (name, size,
per-file SHA-256) is written last and defaults to a sibling *outside* the
directory, and it deliberately does not name the target.

The help text, the GUI pane, the spec and `SECURITY.md` all say the same thing:
**obfuscation, not encryption, not a security control**, and the legacy
"throwing others off the trail" framing is not repeated.

### 3. GUI — a new **Utilities** pane

The original's `TabUtils` and the brief's own "Decoy / Append Utilities" section
map cleanly onto one pane: append target + sources, `Append`, `List / verify`,
`Extract original + records`, and decoy directory/count/sizes with `Preview plan`
plus a `Create filler files` button that stays **disabled** until its confirmation
box is ticked. `Ctrl+7` selects it (`Ctrl+8` is now Settings). Single-record
extraction by index is CLI-only and the pane says so. Both themes were captured
from the real binary on the live Wayland session and verified by
`scripts/gui_shot_check.py` before publication
(`docs/evidence/gui/{dark,light}_utilities.png`).

### 4. Phase 4 blocker — precise, in four places

`TASKS.md`, the Phase 4 section here, `docs/COMPARISON.md` and `SECURITY.md` now
state seven **independent** unknowns instead of "blocked on Windows": cipher mode;
IV derivation and storage; padding; passphrase→key (which hash, iterations, salt,
encoding); salt handling; the encrypted-file layout (header/algorithm id/length
fields); and integrity verification. Each cites the evidence file that records it
as unknown (`06_crypto_identification.md` §3–§4, `07_formats_and_features.md`
§1.4, `63_feature_strings.txt` `0x4e5e94`), and each names what would settle it.
The one thing that resolves all seven is stated plainly: executing the original
once under Windows in an authorised disposable sandbox to capture
**known-plaintext vectors** (fixed passphrase/plaintext per cipher, a second
passphrase, an empty and a 15-byte file, two runs of one input). Static reading
and inference from the DCPcrypt lineage are explicitly ruled out.

### 5. Gates and interop (raw output in `docs/security/evidence/wo24/`)

```
$ rustc --version        rustc 1.99.1 (58cf8f9c3 2026-10-13)     EXIT 0
$ cargo --version        cargo 1.99.1 (5f94df478 2026-08-27)     EXIT 0
$ cargo clippy --version clippy 0.1.99 (58cf8f9c35 2026-10-13)   EXIT 0
$ cargo test --workspace
    => 206 passed; 0 failed; 3 ignored   (25 targets)            EXIT 0
$ cargo test --workspace -- --ignored --test-threads=1           EXIT 0
$ cargo fmt --all -- --check                                     EXIT 0
$ cargo clippy --workspace --all-targets -- -D warnings          EXIT 0
$ cargo build --locked --workspace                               EXIT 0
$ bash scripts/cli_acceptance.sh
    checks: 16 passed, 0 failed; ACCEPTANCE PASS                 EXIT 0
$ scripts/interop_check_python.py (both ciphers, fixtures built by this binary)
    AES-256-GCM:        300160/300160 consumed; plaintext matches  INTEROP PASS
    XChaCha20-Poly1305: 300172/300172 consumed; plaintext matches  INTEROP PASS
```

The new acceptance checks are 15 (append: list/verify, byte-exact original and
record extraction, tamper refused with no output, truncated chain refused with the
target unchanged) and 16 (decoy: dry run wrote nothing, `--yes` wrote 4 fillers +
manifest, a re-run refused and added nothing, no seed material in the filler,
`--remove` deleted exactly the set).

### 6. Correction to the work order

WO23 was **not** committed when this work order arrived: `be0860c` was the tip and
WO23's 17 modified + 13 untracked files were sitting in the tree with its final
task unchecked. Those files were verified on 1.99.1 and committed as `8627111`
before any WO24 work, which also fixes the **18** `cloned_ref_to_slice_refs` lints
in `crates/ffimzo-files/tests/shred.rs` without which `cargo clippy -- -D warnings`
cannot pass at all on the pinned toolchain (the WO23 gate run had died there with
exit 101).

### 7. Evidence gap found while capturing the new pane

WO23's task list recorded that `dark_splitmerge.png` and `light_splitmerge.png`
had been "captured from the real 7-pane binary and committed" — **they were not in
the tree** (`docs/evidence/gui/` held 13 images, none of them split/merge, while
`COMPARISON.md` row 11 and `docs/evidence/gui/README.md` cited them). WO24
re-captured both from the real 8-pane binary through the same guard
(`SHOTS="dark_splitmerge light_splitmerge" bash scripts/gui_capture.sh`, both
`PASS` + surface-check), and inspected them visually (8-entry sidebar, Split and
Merge sections). The tree now holds **17** verified captures;
`scripts/check_committed_shots.py` passes on all of them, and the WO23 claim is
corrected in `TASKS.md` rather than quietly left standing.

## WO25 / WO25b — Windows cross-compile, coverage-guided fuzzing, packaging + docs

WO25 built the Windows artifacts and ran coverage-guided fuzzing. WO25b — this
section — packaged them, re-ran the **full Linux gate set on the final tree**
(the step skipped after the `signals.rs` `cfg(unix)` edit), updated the docs and
committed. Nothing below is a Windows *runtime* claim: the Windows binaries are
cross-compiled and **never executed**.

### 1. Cross-compiled Windows artifacts and the `signals.rs` gate

Three PE executables were cross-compiled **on this aarch64 Linux host** with
`rustc`/`cargo` 1.99.1 — `ffimzo-cli` and `ffimzo-gui` for
`x86_64-pc-windows-msvc` (via `cargo xwin`) and `ffimzo-cli` for
`x86_64-pc-windows-gnu` (mingw-w64). To make the CLI compile for a non-POSIX
target, the signal-handler module (`crates/ffimzo-cli/src/signals.rs`) is gated:
the POSIX `SIGINT`/`SIGTERM`/`SIGHUP` handlers and their `unlink`/`rmdir`
fallback-temp cleanup are `#[cfg(unix)]`, and on other targets `clear`/`install`/
`watch` compile to **no-ops**. The residual is stated in the module doc: on
Windows a *signal* during a fallback-temp run is not intercepted (the
normal-return `Drop` still removes the temp). **The wire format is not touched by
this change** — proven below by the interop run.

### 2. Coverage-guided fuzzing — and the sanitizer that is unavailable here

A nightly toolchain (`rustc 1.101.0-nightly (708c94ef0 2026-11-03)`) and
`cargo-fuzz 0.13.2` now drive four libFuzzer targets in a **separate** `fuzz/`
workspace (so the stable gates never build nightly code), 120 s each:

| target | executions | new corpus units | result |
|---|---|---|---|
| `fuzz_header` | 29,359,517 | 68 | no crash |
| `fuzz_legacy_stub` | 66,479,694 | 3 | no crash |
| `fuzz_manifest` | 58,891 | 492 | no crash |
| `fuzz_append` | 61,454 | 130 | no crash |
| **total** | **95,959,556 (~96 M)** | 693 | **0 crashes / 0 hangs / 0 OOM** |

The corpus is committed under `fuzz/corpus/`; no crash artifact was produced.

**The sanitizer half is unavailable and is stated as such.** `-Zsanitizer=address`
cannot initialise on this host because the kernel exposes a **39-bit** user virtual
address space (`max user virtual address 7fffffffff`) while ASan's aarch64 shadow
layout assumes 48 bits; the runtime aborts before the first input. The failed
attempt and its exact error are kept under
`docs/security/evidence/fuzz/asan-unavailable/`. Consequence: fuzzing detects
panics, aborts, hangs and OOM, but there is **no memory-error detector** — a silent
out-of-bounds/use-after-free that does not fault would not be caught. Full
write-up: `docs/security/08_fuzzing_approach.md`.

### 3. `dist/` packaging and the mandatory labelling

`dist/` holds the three PEs, a verified `SHA256SUMS`, and a `README.md` carrying
the mandatory labelling. `.gitignore` gained `!dist/*.exe` (the blanket `*.exe`
stays for stray build output) so the PEs are actually tracked. The static parse
(`scripts/pe_signature_check.py`, read-only — it never loads or runs the image)
establishes every labelled fact from the bytes:

| file | size | SHA-256 | kind | subsystem | security dir (index 4) |
|---|---|---|---|---|---|
| `omziff-cli-x86_64-msvc.exe` | 1,624,576 | `56e8b59a…b876` | PE32+ x86-64 | `3` (console/CUI) | `0/0` — unsigned |
| `omziff-gui-x86_64-msvc.exe` | 6,184,960 | `b4158df3…4f3a` | PE32+ x86-64 | `3` (console/CUI) | `0/0` — unsigned |
| `omziff-cli-x86_64-gnu.exe` | 3,397,150 | `2a5bd380…17c9` | PE32+ x86-64 | `3` (console/CUI) | `0/0` — unsigned |

Labelling as written: **cross-compiled on aarch64 Linux; never executed; not
code-signed** (security data directory index 4 parsed = `0/0` → no embedded
Authenticode certificate); **console subsystem** — *including the GUI*, because no
`#![windows_subsystem = "windows"]` is set anywhere; **Windows GUI behaviour
unverified**; **no installer; no ZIP** *(as of WO25b — WO29 added a portable ZIP
afterwards; see the WO29 section below)*. *Correction carried into the docs:* the GUI
binary is **not** a GUI-subsystem executable.

### 4. Audit outcome

Recorded in `docs/security/02_dependency_decisions.md`: `cargo audit` **runs and
exits 0**; the two `quick-xml` high advisories (`RUSTSEC-2026-0194`,
`RUSTSEC-2026-0195`) were resolved by the `zbus_xml 5.2.1` update, which removed
`quick-xml` from the runtime graph; **five unmaintained-crate warnings remain**
(`paste`, `ttf-parser`, `zbus_names`, `zvariant`, `zvariant_derive` — e.g.
`RUSTSEC-2026-0372` on `zvariant_derive`) in the GUI dependency stack. They are
**warnings, not vulnerabilities**, and they are **accepted-and-disclosed**, not
silenced with `--ignore`.

### 5. Final Linux gates (raw output in `docs/security/evidence/wo25b/`)

```
$ rustc --version        rustc 1.99.1 (58cf8f9c3 2026-10-13)     EXIT 0
$ cargo --version        cargo 1.99.1 (5f94df478 2026-08-27)     EXIT 0
$ cargo clippy --version clippy 0.1.99 (58cf8f9c35 2026-10-13)   EXIT 0
$ cargo test --workspace
    => 206 passed; 0 failed; 3 ignored   (25 targets)            EXIT 0
$ cargo test --workspace -- --ignored --test-threads=1
    => the 3 ignored tests all pass (30.6 s / 17.3 s / 28.2 s)   EXIT 0
$ cargo fmt --all -- --check                                     EXIT 0
$ cargo clippy --workspace --all-targets -- -D warnings          EXIT 0
$ cargo build --locked --workspace                               EXIT 0
$ bash scripts/cli_acceptance.sh
    checks: 16 passed, 0 failed; ACCEPTANCE PASS                 EXIT 0
$ scripts/interop_check_python.py (both ciphers, fixtures built by this binary)
    AES-256-GCM:        VERDICT: INTEROP PASS                    EXIT 0
    XChaCha20-Poly1305: VERDICT: INTEROP PASS                    EXIT 0
```

**Both-cipher interop passes on the final tree**, which is what proves the
`signals.rs` `cfg(unix)` change did not touch the wire format — until that passed,
the docs did not assert it (per the work order). The gate runner is
`scripts/wo25b_gates.py`; it re-uses the git-ignored WO24 Cargo home
(`target/wo24-cargo`) so the build is incremental, sets `TMPDIR` under the
git-ignored `target/`, and does not change the system toolchain default.

### 6. Phase 4 is unchanged

Cross-compiling provides **no execution**, so the seven named unknowns and the
"needs an executing Windows sandbox" wording are left exactly as WO24 wrote them —
in `TASKS.md`, this file, `docs/COMPARISON.md` and `SECURITY.md`.

### 7. Committed

`build: package cross-compiled windows artifacts + fuzzing evidence` — the `fuzz/`
tree (targets, seeds, corpus), the new scripts (`pe_signature_check.py`,
`wo25_fuzz.sh`, `wo25_gates.py`, `wo25b_gates.py`), the evidence
(`docs/security/evidence/fuzz/`, `docs/security/evidence/wo25b/`) and the doc
updates. Tree clean afterwards (`git status --porcelain` empty).

## WO26 — final consolidation

The brief's Definition-of-Done is now checkable without trusting any summary:
`docs/DEFINITION_OF_DONE.md` (twelve items, each citing a test/command
output/committed artifact) and `docs/DELIVERABLES.md` (concrete inventory +
reproduce commands). The headline docs were refreshed, the whole verification set
was re-run as committed evidence, and an honesty pass qualified stale claims.

### The final proof run — `docs/security/evidence/final/`

Runner `scripts/wo26_final_gates.py`; host in `final/host.txt` (Raspberry Pi,
aarch64, 4 cores, `MemTotal 3.9 GB`, kernel `6.18.33+rpt-rpi-v8`, microSD root,
`rustc`/`cargo` **1.99.1**). Every step `EXIT 0`:

```
$ cargo test --workspace                      206 passed; 0 failed; 3 ignored
$ cargo test --workspace -- --ignored         3/3 pass (30.5 s / 17.2 s / 28.4 s)
$ cargo fmt --all -- --check                  EXIT 0
$ cargo clippy --workspace --all-targets -- -D warnings   EXIT 0
$ cargo build --locked --release -p ffimzo-cli            EXIT 0
$ bash scripts/cli_acceptance.sh              checks: 16 passed, 0 failed
$ interop AES-256-GCM / XChaCha20-Poly1305    both VERDICT: INTEROP PASS
$ cargo audit (pinned DB 965bf9ad…)           exit 0 — 460 crates, 0 vulns, 5 warnings
$ scripts/check_committed_shots.py            17/17 GUI captures PASS
$ scripts/pe_signature_check.py (3 PEs)       exit 0 — unsigned, console subsystem
```

Release CLI binary: `target/release/ffimzo`, **2,156,456 bytes**, SHA-256
`e5a1d0ac1216437136b452c5cf439c141b7ebc0f075ec87dfe0d915f59003a1e`
(`final/summary.json`).

### Bounded fuzz re-run — `docs/security/evidence/final/fuzz/`

`scripts/wo26_fuzz.sh 60`, nightly `rustc 1.101.0-nightly (708c94ef0 2026-11-03)`,
`cargo-fuzz 0.13.2`, sanitizer **`none`** (ASan cannot initialise on this 39-bit-VA
kernel). Four targets, **60 s each** (bounded — not an unlimited run), **0
crashes, 0 artifacts**:

| target | executions (60 s) |
|---|---|
| `fuzz_header` | 16,757,151 |
| `fuzz_manifest` | 38,185 |
| `fuzz_append` | 38,807 |
| `fuzz_legacy_stub` | 36,619,110 |
| **total** | **53,453,253 (~53.5 M)** |

This is a fresh bounded run on the frozen tree; the longer committed WO25 run
(120 s/target, ~96 M) remains under `docs/security/evidence/fuzz/`.

### Honesty pass — what was checked, what changed

A tree-wide grep for overreach (`works on Windows`, `guaranteed`, `sanitis`,
`Omziff-compatible`, `fuzzed`, unmeasured performance, pass counts). Edits:

1. `ARCHITECTURE.md` — the "Build and toolchain" bullet still said
   `rust-version = "1.85"` and "Debian's rustc/cargo 1.85.1" (a stale
   *current-fact* claim) → corrected to 1.89 / rustup 1.99.1 and the new runner.
2. `docs/COMPARISON.md` row 15 — the executable-size cell quoted the **old**
   1.85.1 build (2,108,032 bytes) → corrected to the current 2,156,456 bytes +
   SHA-256; the evidence-pointer paragraph now cites `evidence/final/`.
3. `crates/ffimzo-files/Cargo.toml` — a comment calling the `quickcheck` dev-dep
   "Stable 1.85-compatible" → "Stable-toolchain test only".
4. `README.md` — the tests bullet now states the real counts (206/0/3, 16/16,
   both interop PASS, audit exit 0); the verification section points at
   `scripts/wo26_final_gates.py`.
5. `SECURITY.md` — the "How this is verified" section now cites the final proof
   run and the current release-binary hash (was wo25b-only).
6. `TASKS.md` / `PROGRESS.md` — the WO26 sections (this one included).

**Nothing moved from `met` to a weaker status**: the DoD statuses were derived
from the measurements in the first place, and the three weaker items (6 blocked,
10 and 12 partially met) were already the honest reading. Claims examined and
**left unchanged because they were already correctly scoped**: every use of
"guarantee" is a *per-path* guarantee or an explicit *non-guarantee*; there is no
"works on Windows"/"Windows compatible" claim; "fuzzing" is always described as
bounded and sanitizer-less; "sanitise" always appears negated ("not a
media-sanitiser", "not certified media sanitisation"); "compatible" appears only
as "not file-format compatible". No pass count was found that did not correspond
to a real run (the lower counts in `TASKS.md`/`PROGRESS.md` are historical,
labelled by phase).

### Final phase status

Unchanged and honest: **Phase 4 blocked** (seven named unknowns), **Phase 11
incomplete** (three cross-compiled PEs, never executed, unsigned, console
subsystem, no installer — WO29 later added a portable ZIP, still never
executed), **Phase 6 Windows deletion backend unbuilt**. The only thing that
would lift Phase 4/6/11 is a Windows host; no further Linux work changes them.

### Committed

`docs: final consolidation, DoD evidence and deliverables` — the two new docs
(`DEFINITION_OF_DONE.md`, `DELIVERABLES.md`), the refreshed headline docs, the two
WO26 runners (`scripts/wo26_final_gates.py`, `scripts/wo26_fuzz.sh`), the
`docs/security/evidence/final/` proof set (Linux gates + bounded fuzz logs) and the
fuzz-corpus units those bounded runs added. Tree clean afterwards
(`git status --porcelain` empty).

## WO28 — `randbytes`, and the WO27 review findings D1–D6

- **D1 closed by implementing the feature, not by documenting it away.** The brief
  names `9. Random-number generation`; there was no user-facing implementation.
  `ffimzo randbytes` (11th subcommand) now exists, plus a *Random bytes* section in
  the GUI **Utilities** pane. CSPRNG only (`getrandom`); `raw`/`hex`/`base64`;
  `--count` with indexed outputs (`out.bin` → `out.001.bin`); atomic writes
  (temp + `fsync` + rename, mode 0600, temp removed on failure); refuse-to-clobber
  without `--force`; caps 16 MiB per output / 256 outputs / 1 GiB total. `--help`
  states plainly that it is a **byte generator, not a key-derivation function**.
  Tests: 11 unit + 6 CLI integration + 1 GUI logic (including RFC-4648 base64
  vectors and a chi-square check labelled *sanity, not proof*).
- The other deliberately-dropped class-C behaviours are now **enumerated** under
  "Unsupported legacy behaviour" (raw `cmd.exe` launcher, save-passphrase-to-file,
  the original icon) instead of being implied away.
- **D2**: `docs/COMPARISON.md` row 16 no longer quotes the withdrawn harness
  `ru_maxrss` figures. It cites a genuine re-measurement (`VmHWM`): ≈2.7 MiB hash,
  ≈2.8–2.9 MiB split/merge, ≈66.7 MiB encrypt/decrypt
  (`docs/security/evidence/wo28/perf-final.txt`). The withdrawn figures are labelled
  withdrawn, and the false closure claim at `TASKS.md:239` is corrected.
- **D5**: the performance rows disclose that the older numbers came from the
  pre-WO23 binary. **D3**: DoD §7 corrected to 9 dark / 8 light. **D4**: evidence-file
  count 68 → 67 and the WO27 report added to the inventory. **D6**: reproducibility
  note — the release hash reproduces only under `CARGO_HOME=target/wo24-cargo`.
- Gates on this tree: **224 passed / 0 failed / 3 ignored**; ignored suite 3 pass;
  `fmt` + `clippy -D warnings` clean; acceptance **16/16**;
  both-cipher interop **PASS**; `cargo audit` exit 0 (460 crates, 0 vulnerabilities,
  5 warnings); gui-shots 17/17; 3 PE parses exit 0. Release binary 2,164,336 B,
  SHA-256 `cfe69c7f42fa0a5a7b21d39752d1ac0fcdb3d898fe260b77ea9d965efe9f4671`.
- **DoD tally, recounted from the twelve-row table: 9 met / 1 blocked / 2 partially
  met.** Item 3 stays `met` because the feature now exists and the removals are
  enumerated; the earlier "10 met … (=13)" wording was a miscount against a 12-row
  table.
- Commit: `feat: randbytes utility; address final review D1-D6`.

## WO29 — portable Windows ZIP; final packaging check

**What changed:** the Phase 11 *packaging* gap (brief item "ZIP distribution") is
closed with a portable archive. Nothing about crypto, formats or the wire layout
changed, and nothing was executed on Windows.

- `dist/omziff-0.1.0-x86_64-msvc-portable.zip` — **3,374,942 bytes**, SHA-256
  `b7b9a872f3810ca12c955a4808745b61c68d72b424359fe7dc765fb2dd7841bf`. Built with
  `zip -X -9` over fixed mtimes (`touch -t 202611040000.00`) so it rebuilds
  byte-identically. Members (one top-level directory):
  `omziff-0.1.0-x86_64-msvc-portable/` containing
  `omziff-cli-x86_64-msvc.exe` (1,624,576 B), `omziff-gui-x86_64-msvc.exe`
  (6,184,960 B), `README-PORTABLE.txt`, `LICENCE-NOTICE.txt`, `SHA256SUMS`.
  The GNU-target binary is **not** in the ZIP (the name says `-msvc-`).
- `dist/README-PORTABLE.txt` (also shipped inside the ZIP) repeats the six
  mandatory labels from `dist/README.md`: cross-compiled on aarch64 Linux;
  **never executed on Windows**; **not code-signed**; **console subsystem**
  (including the GUI); **no installer**; Windows behaviour unverified. It adds the
  PE-import fact that the MSVC images import `VCRUNTIME140.dll` and the Universal
  CRT — so "portable" here means *no install step*, **not** *statically linked*.
  This is a packaging artifact, not a compatibility claim.
- `dist/LICENCE-NOTICE.txt`: clean-room statement — original code, **no Omziff
  code, assets or UI text**; enumerates what must never be redistributed (the
  original `Omziff.exe`, `ffimzo.zip`, the LiberKey `.lks`, its readme/icon,
  extracted resources and DFM layouts, decompiled code, and the `vendor/omziff/`
  analysis dumps); notes the third-party Rust crates and that the notice is not a
  complete licence bundle.
- `dist/SHA256SUMS.zip` pins the ZIP's own hash (`cd dist && sha256sum -c
  SHA256SUMS.zip` → OK). `.gitignore` gained `!dist/*.zip` so the archive is
  tracked like the PEs.
- **Packaging did not alter the binaries.** Verified by extraction to a
  disposable dir (`target/wo29-tmp/portable-extract`): `unzip -t` reports no
  errors; `sha256sum -c SHA256SUMS` passes there; the extracted executables'
  hashes equal the `dist/` originals; and the full
  `scripts/pe_signature_check.py` parse of each extracted file is **identical**
  (field-for-field, `a == b`) to the committed parse of the original. Raw output:
  `docs/security/evidence/wo29/`.

### Final self-check on the committed tree (re-run; agrees with WO28)

Runner: `scripts/wo29_final_check.sh` → `docs/security/evidence/wo29/`
(cargo 1.99.1, `CARGO_HOME=target/wo24-cargo`, `TMPDIR` under `target/`).

```
$ rustc --version                                        EXIT_CODE=0   (1.99.1)
$ cargo test --workspace                                 EXIT_CODE=0   224 passed / 0 failed / 3 ignored (25 targets)
$ cargo test --workspace -- --ignored --test-threads=1   EXIT_CODE=0   3 passed / 0 failed
$ cargo fmt --all -- --check                             EXIT_CODE=0
$ cargo clippy --workspace --all-targets -- -D warnings  EXIT_CODE=0
$ cargo build --locked --release -p ffimzo-cli           EXIT_CODE=0
$ bash scripts/cli_acceptance.sh                         EXIT_CODE=0   checks: 16 passed, 0 failed
$ target/release/ffimzo encrypt ... --cipher aes256gcm   EXIT_CODE=0
$ scripts/interop_check_python.py ...                    EXIT_CODE=0   VERDICT: INTEROP PASS
$ target/release/ffimzo encrypt ... --cipher xchacha20poly1305  EXIT_CODE=0
$ scripts/interop_check_python.py ...                    EXIT_CODE=0   VERDICT: INTEROP PASS
```

- Release binary reproduces the documented hash: **2,164,336 B**, SHA-256
  `cfe69c7f42fa0a5a7b21d39752d1ac0fcdb3d898fe260b77ea9d965efe9f4671`.
- **No disagreement with the orchestrator's WO28 numbers** (224 / 0 / 3, ignored
  3 pass, acceptance 16/16, both-cipher interop PASS).
- Two bugs in my *own new* runner were found and fixed during this run (evidence
  files were appended rather than truncated across re-runs; the interop fixture
  directory was reused so a regenerated plaintext no longer matched the older
  container and the CLI's refuse-to-clobber tripped). Neither touched product
  code; the clean run above is the post-fix one, and `ALL GATES PASS` is printed
  by the script itself.

### Phase status after WO29

Still **Phase 11 incomplete**: the packaging deliverable (a ZIP) now exists and
is verified *as an archive*, but the executables inside it remain **never
executed, unsigned, console-subsystem, Windows GUI behaviour unverified**, and
the MSVC pair additionally needs the VC++ runtime present. DoD item 10 stays
**partially met** (a packaged binary is not a demonstrated portable executable
until it runs on Windows); item 12's missing list drops the ZIP and keeps the
optional installer + end-user manual.

## WO31 — re-review N1–N3 (in progress)

- N1 reproduced with two deterministic unit regressions before the fix:
  `docs/security/evidence/wo31/n1-before.txt` — 0 passed, 2 failed, cargo exit
  101. The old rename was only extracted into a commit helper (no behavioural
  change); the competing creator wins after staging/fsync and before that helper.
  The dangling-link test calls the public `write_atomic` API.
- Fixed publication with Linux `renameat2(RENAME_NOREPLACE)` through rustix,
  otherwise hard-link + unlink (the existing `tempout` publication pattern).
  No fallback ever uses a replacing rename without force; unsupported hard links
  fail closed. CLI and GUI preflights use lstat (`symlink_metadata`). Force
  replaces the final directory entry, never its symlink referent. Trusted parent
  directories, best-effort cleanup and per-file/not-per-batch atomicity are explicit.
- All 15 randbytes unit tests now pass (`n1-after.txt`), including both original
  regressions, direct hard-link fallback and force/live/dangling-symlink tests.
- Resource preflight: 37 GiB disk free, 2.0 GiB RAM available. Windows builds use
  two jobs, sequential targets, cached Cargo crates and a workdir-local copy of
  the installed SDK (no toolchain installation). First xwin attempt pointed one
  level too deep at the cache, tried downloading and timed out at 420 seconds;
  no compiler survived. Corrected `XWIN_CACHE_DIR` to the copied cache root;
  `build-windows.sh` records the successful-path commands and their exit codes.
- N3 recount: exactly 42 `scripts/*.py` + `scripts/*.sh` (also 42 tracked
  helpers). New work-order runners live with the evidence, not in `scripts/`.
- N2: all three PEs rebuilt from the fixed sources in target order (MSVC CLI+GUI,
  then GNU CLI; each target's dependency chain was recompiled because rustc
  commits its build records there). The GUI build took about 11 minutes; the
  release build after it was instant. `grep -c randbytes` is 5 / 6 / 23 in the
  MSVC CLI / MSVC GUI / GNU CLI images. Both `cargo-xwin` and `cargo build` ran
  with `--frozen` and two parallel jobs. The PEs are about 22 KB larger.
- N2 packaging: `package.py` rewrote `dist/SHA256SUMS`, `SHA256SUMS.zip` and the
  ZIP with sorted entries and fixed 2026-11-04 metadata; two runs produced the
  identical ZIP hash, which is a determinism check, not a cross-build claim.
  `dist/README-PORTABLE.txt` now states the refresh, the 11-subcommand CLI, the
  still-unverified Windows runtime, and that its `SHA256SUMS` covers the newly
  built executables. No mandatory label was removed or weakened.
- Final gates, all in `docs/security/evidence/wo31/`: `cargo test --workspace`
  **228 passed / 0 failed / 3 ignored** (25 targets; the four new N1 unit tests
  are the delta from WO30's 224); ignored run 3 pass in 31.58 / 17.99 / 28.59 s;
  `fmt` and `clippy -D warnings` exit 0; `cli_acceptance.sh` 16/16; both ciphers
  **INTEROP PASS**, consuming 300161/300161 and 300173/300173 bytes exactly;
  `unzip -t` clean over 5 entries; all three `dist` hashes and the extracted-tree
  hashes verify; the extracted MSVC PEs are byte-identical to `dist/` and parse
  identically (machine `0x8664`, PE32+ `0x20b`, subsystem 3 console, security
  directory 0/0); release CLI 2,165,304 B, SHA-256
  `4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34`.
  `n1_acceptance.py` re-runs the WO30 reproduction against that binary: the
  dangling link and the concurrent canary both now exit 1 with the canary intact.
- N1 fix that the unit tests and these acceptance scripts together establish:
  `renameat2(RENAME_NOREPLACE)` is the Linux commit primitive, `hard_link` +
  `unlink` is the portable fallback, and a failed commit is `OutputExists`, never
  a replacing rename, unless `--force`; the CLI and GUI preflights use `lstat`.
