# Definition of Done — the brief's twelve items, checked against evidence

The brief (`PROJECT_BRIEF.md`, "DEFINITION OF DONE") states the project is complete
when twelve conditions hold. This file checks each one against an artefact that
exists in the tree — a test, a command output kept on disk, or a committed
binary — never against a document asserting success. Where a status rests on an
earlier independent review, that review file is cited.

**Status vocabulary.** `met` = a directly checkable artefact settles it.
`partially met` = the substance is present but a stated part of the item is not
done. `blocked` = not done, with a named external dependency.

**The proof run.** Every command below was re-executed on the frozen tree at
commit `7145963f5825bee77469b99b73176c425a6387b3` (`docs: final consolidation,
DoD evidence and deliverables` — the WO26 proof run), **not** at `HEAD`, which
has moved on since, and its raw output is
kept under [`docs/security/evidence/final/`](security/evidence/final/)
(`summary.json`, `host.txt`, `runner.log`, `cargo-test.txt`,
`cargo-test-ignored.txt`, `cargo-fmt.txt`, `cargo-clippy.txt`,
`cli-acceptance.txt`, `interop-*.txt`, `cargo-audit.txt`, `gui-shots.txt`,
`pe-check-*.txt`, `fuzz/`). Host: Raspberry Pi, aarch64, 4 cores, 3.7 GiB RAM,
kernel `6.18.33+rpt-rpi-v8`, `rustc`/`cargo` **1.99.1** — see `host.txt`. The
runner is `scripts/wo26_final_gates.py`; the fuzz runner is
`scripts/wo26_fuzz.sh`.

*(WO31 update: the numbers below describing the proof run are the WO26 snapshot.
The current post-review figures — 228 tests, the rebuilt Windows PEs and the
rebuilt ZIP — are in `docs/security/evidence/wo31/` and the sections that
consume them below.)*

**Headline numbers (this run):** `cargo test --workspace` **228 passed, 0
failed, 3 ignored**; the 3 ignored tests all pass under `--ignored`;
`cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D
warnings` clean; `scripts/cli_acceptance.sh` **16/16**; both-cipher
`scripts/interop_check_python.py` **INTEROP PASS**; `cargo audit` **exit 0** (460
crates, 0 vulnerabilities, 5 informational unmaintained warnings); `gui-shots`
**17/17 PASS**; 3 cross-compiled PE parses exit 0.

---

## 1. "Omziff has been analyzed sufficiently to document its major functionality." — **met**

Evidence: the recovered 7-tab main form (`docs/reverse_engineering/evidence/64_dfm_main_form.txt`,
48197/48197 bytes), the cipher-identification write-up
(`docs/reverse_engineering/06_crypto_identification.md`), the formats/features
write-up (`docs/reverse_engineering/07_formats_and_features.md`, including the
recovered `.oss`/`.omf` split/join **writer and reader** in
`evidence/65_split_join_code.txt`), and the 33-row feature inventory
(`docs/feature_matrix.md`) built from those artefacts. Independent verification
of the Phase 1/2 tables: `docs/reverse_engineering/03_phase1_verification.md`,
`04_orchestrator_verification.md`, `08_phase2_review.md`.

Explicit scope limit, not hidden: the **encrypted-file** internals (cipher mode,
IV, salt, padding, KDF, on-disk layout, integrity) were **not** recovered and are
recorded as `unknown — not recovered` throughout; the binary was never executed
(no Windows/Wine on this host — `docs/COMPARISON.md`, "The original binary was
never executed"). The item asks for "major functionality", which the inventory
documents; the crypto internals' absence is item 3/11 territory and is stated.

## 2. "A functional Rust implementation exists." — **met**

Evidence: a six-crate Cargo workspace (`crates/ffimzo-{core,crypto,files,cli,gui,legacy}`,
`Cargo.toml`, `ARCHITECTURE.md`). The CLI and GUI are real binaries that run:
`cargo build --locked --release -p ffimzo-cli` exits 0
(`docs/security/evidence/final/cargo-build-release.txt`) and the CLI is driven
end-to-end by 16 black-box acceptance checks on the real binary
(`cli-acceptance.txt`) and by 30 CLI integration tests in the workspace suite.
The GUI was run on the live Wayland session to produce the committed captures
(`docs/evidence/gui/`, re-scored 17/17 in `gui-shots.txt`).

## 3. "The original feature set has been reproduced or clearly documented where reproduction is blocked." — **met** (one item reproduced-as-our-own; one blocked and documented)

Reproduced on modern primitives and covered by tests: file encryption/decryption
(AEAD, `crates/ffimzo-files/tests/roundtrip.rs`, `kat.rs`), password generation
(`crates/ffimzo-cli/src/genpass.rs`), **random-number generation**
(`ffimzo randbytes` + the GUI *Random bytes* control — `crates/ffimzo-files/src/randbytes.rs`;
unit tests there, 6 CLI tests and a headless GUI test), file hashing (`hash_kat.rs`),
file shredding (`crates/ffimzo-files/tests/shred.rs`), file splitting/merging
(`crates/ffimzo-files/tests/split.rs`). Decoy generation and file appending are
**implemented as our own, clearly-labelled utilities** (`crates/ffimzo-files/src/decoy.rs`,
`append.rs`; suites `decoy.rs` 9, `append.rs` 14) — the brief's option (e)/(b) with
**no legacy behavioural parity claimed** (`docs/security/14_decoy_generator.md`,
`13_append_format.md`). The remaining gaps are bounded and stated: reading Omziff's
encrypted files is **blocked** on seven named unknowns (item 6 below and
`TASKS.md` → "Phase 4"), and three class-C features were **deliberately dropped**
rather than replaced (the raw `cmd.exe` launcher; save-passphrase-to-file; the
original icon) and are **enumerated** under "Unsupported legacy behaviour" in
`docs/COMPARISON.md` — so nothing brief-named is silently absent.

## 4. "Modern authenticated encryption works correctly." — **met**

Evidence: both ciphers are selected per file and written into the header
(`crates/ffimzo-core/src/algorithm.rs`); known-answer tests pass
(`crates/ffimzo-crypto/tests/kat.rs`: NIST CAVP AES-256-GCM, XChaCha20 draft
vector, Argon2id RFC 9106 — all ok in `cargo-test.txt`); round-trip and
tamper/wrong-password/truncation tests pass (`roundtrip.rs`, `robustness.rs`);
and an **independent Python/OpenSSL re-implementation decrypts the container
byte-for-byte** for both ciphers — `interop-aes256gcm.txt` and
`interop-xchacha20poly1305.txt` both end `VERDICT: INTEROP PASS`. Argon2id is the
KDF; the header advertises the cost; the reader refuses a hostile cost before
deriving a key (`kdf_policy.rs`).

## 5. "File deletion limitations are accurately handled." — **met**

Evidence: the tool and GUI print the NIST SP 800-88 Rev. 2 / SSD caveat rather
than a guarantee (`SECURITY.md` §"Media limits"); there is no "guaranteed
erasure" claim anywhere (confirmed by the Phase 6 independent review,
`docs/security/09_phase6_review.md` finding 5 — "no guaranteed-erasure claim
found anywhere"); the default is one random pass, dry-run is the default, and
the accidental-system-file rails (mandatory allowed root, built-in deny list,
hard-link/symlink/mount refusal) are tested (`crates/ffimzo-files/tests/shred.rs`,
acceptance check 13). Tests run only on disposable temp trees.

## 6. "The GUI functions on Windows." — **blocked**

Evidence of the block: the GUI runs and renders **only on Linux/Wayland** here
(`docs/evidence/gui/README.md`; 17 captures re-scored PASS in `gui-shots.txt`,
all `1920x1080` from this host's session). A cross-compiled Windows GUI PE exists
(`dist/omziff-gui-x86_64-msvc.exe`) but is **never executed**, is **not
code-signed** (PE security directory index 4 parses to `0/0`), and is the
**console** subsystem, not the windowed subsystem — no `#![windows_subsystem =
"windows"]` is set anywhere (`docs/security/evidence/final/pe-check-omziff-gui-x86_64-msvc.exe.txt`).
There is no Windows host or Wine here, so Windows runtime behaviour is
unverified. **What would change it:** run the GUI on a Windows 11 x64 host (or a
disposable Windows VM), record the windowed-subsystem build and a smoke test of
each pane.

## 7. "Dark and light themes are implemented." — **met**

Evidence: `Theme::ALL` (System/Dark/Light) in `crates/ffimzo-gui/src/logic.rs`,
with `theme_resolution_and_fallback` and `system_theme_detection_never_panics_and_describes_itself`
passing (`cargo-test.txt`). Both themes are captured from the real binary and
re-scored: 9 `dark_*.png` (modal `(27,27,27)`) and 8 `light_*.png` (modal
`(248,248,248)`) all PASS in `gui-shots.txt`.

## 8. "The program builds successfully." — **met**

Evidence: `cargo build --locked --offline --release -p ffimzo-cli` exits 0
(`docs/security/evidence/wo31/cargo-build-release.txt`); `cargo build --locked
--workspace` (debug, incl. GUI) exits 0 in the same runner's build step; the
release CLI binary is **2,165,304 bytes**, SHA-256
`4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34`
(`wo31/summary.json` → `release`; the WO26 run recorded 2,164,336 /
`cfe69c7f…f4671` in `final/summary.json`). Toolchain requirement: **Rust ≥ 1.89**
(`rust-version` in `Cargo.toml`), exercised with 1.99.1; Debian's `/usr/bin`
1.85.1 cannot build the workspace (`SECURITY.md` §"Supported build toolchain").

## 9. "Automated tests pass." — **met**

Evidence: `cargo test --workspace` → **228 passed, 0 failed, 3 ignored**
(`docs/security/evidence/wo31/cargo-test.txt`, 25 test targets); the 3 ignored
(slow/large) tests all pass under `--ignored` (`cargo-test-ignored.txt`: 31.58 s,
17.99 s, 28.59 s);
`cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D
warnings` both exit 0; `scripts/cli_acceptance.sh` → **16/16 PASS**; both-cipher
interop PASS; `cargo audit` exit 0. Coverage-guided fuzzing is **bounded**
(60 s/target, sanitizer unavailable on this kernel) and its logs are under
`docs/security/evidence/final/fuzz/` — see `docs/security/08_fuzzing_approach.md`
for the sanitizer gap.

## 10. "A portable executable has been packaged." — **partially met**

What exists: a **Linux** release CLI binary (2,165,304 bytes — the **pre-rename**
WO26 build: the path and crate name were `target/release/omziff` then; the
renamed build is 2,166,008 bytes, see `docs/DELIVERABLES.md` §2 and the §2
SHA-256 above) and **three cross-compiled Windows PE executables plus a
portable ZIP** under `dist/` (`omziff-cli-x86_64-msvc.exe` 1,662,464 B,
`omziff-gui-x86_64-msvc.exe` 6,227,968 B, `omziff-cli-x86_64-gnu.exe` 3,455,585 B,
`omziff-0.1.0-x86_64-msvc-portable.zip` 3,394,007 B) with `SHA256SUMS` /
`SHA256SUMS.zip` (`sha256sum -c` passes) and `dist/README.md`. **The ZIP
distribution named by the brief now exists (WO29; rebuilt in WO31 from the fixed
sources)** — it is an archive of the two
MSVC executables plus `README-PORTABLE.txt`, `LICENCE-NOTICE.txt` and a
`SHA256SUMS`, verified by extraction (`docs/security/evidence/wo31/`); all three
images now carry `randbytes` (static string check only).
Why still **partially met** and not *met*: the item is about a *portable
executable*, and the Windows artefacts are **never executed, unsigned,
console-subsystem** — nothing here has run on Windows, so the artefact is a
packaged-and-labelled binary, not a demonstrated portable executable. There is
**no installer** either. The ZIP is a packaging artifact; producing it does not
verify the binaries, and it is **not** a Windows compatibility claim. **What
would change it:** run and smoke-test the PEs on Windows and either sign the
binaries or keep stating unsigned distribution explicitly (the latter is already
done).

## 11. "Documentation explains compatibility limitations." — **met**

Evidence: `README.md` ("What this is / what it is not" up front),
`docs/COMPARISON.md` (an explicit "Not reproduced / not verified" table and a
per-cell source legend), `SECURITY.md` ("Not claimed", the Phase 4 unknowns
table, the media-limits section), `docs/feature_matrix.md` (A–E classification
with documented unknowns), and the per-format specs
(`docs/security/{03,10,13,14}_*.md`). Clean-room/legal boundary:
`docs/security/01_legal_and_clean_room.md`. Every "not reproduced" claim is
paired with the reason and the resolver.

## 12. "All deliverables are present in the project folder." — **partially met**

Present (inventory: [`docs/DELIVERABLES.md`](DELIVERABLES.md)): source workspace,
CLI, GUI source + Linux captures, reverse-engineering evidence, security
evidence incl. audit and fuzz logs, feature comparison, README, architecture,
build instructions, and the cross-compiled Windows PEs.
Missing relative to the brief's Phase 11 list: an optional **installer** is
absent (the **ZIP distribution** is now present — WO29,
`dist/omziff-0.1.0-x86_64-msvc-portable.zip`), and there is no separate end-user
manual (README + `--help` + the GUI serve that role). The remaining gap is the
same as item 10: no verified Windows execution.

---

## Summary

| # | item | status |
|---|---|---|
| 1 | analysed enough to document major functionality | met |
| 2 | functional Rust implementation exists | met |
| 3 | feature set reproduced or blocked-and-documented | met |
| 4 | modern authenticated encryption works | met |
| 5 | deletion limitations accurately handled | met |
| 6 | GUI functions on Windows | **blocked** |
| 7 | dark and light themes | met |
| 8 | program builds successfully | met |
| 9 | automated tests pass | met |
| 10 | portable executable packaged | **partially met** |
| 11 | documentation explains compatibility limits | met |
| 12 | all deliverables present | **partially met** |

No item is marked `met` on the strength of a doc asserting it: each cites a test
name, a command output kept under `docs/security/evidence/final/`, or a
committed binary with a parsed header. Items 6, 10 and 12 are weaker by
measurement, not by preference — the only missing ingredient is a Windows host.

**Tally, recounted from the twelve-row table above: 9 `met`, 1 `blocked` (item 6),
2 `partially met` (items 10 and 12).** Item 3 is `met` on the strength of the WO28
`randbytes` implementation plus the enumerated removals, not on the earlier wording —
the previous "10 met / 1 blocked / 2 partially met" reported elsewhere summed to 13
against a 12-row table and was a miscount.
