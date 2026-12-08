# WO27 — final independent verification of omziff-modern (closing review)

**Reviewer:** fable-bot (independent verification lane).
**Reviewed tree:** `HEAD = 7145963f5825bee77469b99b73176c425a6387b3`
(`docs: final consolidation, DoD evidence and deliverables`, 2026-11-04 21:22:17 +0000),
branch `master`, working tree clean at the start and at the end of the review.
**Host:** Raspberry Pi, aarch64, 4 cores, 3.7 GiB RAM, kernel `6.18.33+rpt-rpi-v8`,
`rustc`/`cargo` **1.99.1** (rustup `stable`), system `/usr/bin` 1.85.1 present.
**Method:** every claim below was re-executed or re-parsed on this tree. Nothing is
accepted on a worker's self-report or on a document asserting success.
**Scope:** read-only. The only file written into the repository is this report.
All scratch work lives under the git-ignored `target/` (see "Writes made" at the end).

**Reviewer note — file-number collision.** This work order names this report
`docs/security/11_final_verification.md`, but `docs/security/11_*` is already taken by
`11_wo23_recovery.md`, and the doc index in `docs/DELIVERABLES.md:111` globs
`docs/security/{04..07,09,10_gui…,11}*.md` as "independent review records". Following the
order literally produces two files numbered `11`. Recommend renaming this to
`15_final_verification.md` (or renumbering the WO23 recovery note) before the next reader
follows that index.

---

## 1. Definition-of-Done table — audited item by item

For each item I ran the cheapest decisive check rather than reading the cited document.

| # | item | DoD status | my verdict |
|---|---|---|---|
| 1 | analysed enough to document major functionality | met | **substantiated** |
| 2 | functional Rust implementation exists | met | **substantiated** |
| 3 | feature set reproduced or blocked-and-documented | met | **OVERSTATED** (see D1) |
| 4 | modern authenticated encryption works | met | **substantiated** (by my own second implementation) |
| 5 | deletion limitations accurately handled | met | **substantiated** |
| 6 | GUI functions on Windows | blocked | **substantiated** |
| 7 | dark and light themes | met | **substantiated**; the per-theme counts in §7 are wrong (D3) |
| 8 | program builds successfully | met | **substantiated** (incl. the 1.85.1 rejection, reproduced) |
| 9 | automated tests pass | met | **substantiated**, every number reproduced |
| 10 | portable executable packaged | partially met | **substantiated** |
| 11 | documentation explains compatibility limits | met | **substantiated**, but see D1/D2/D4 inside that documentation |
| 12 | all deliverables present | partially met | **substantiated**; the inventory's own counts are wrong (D4) |

### Item 1 — "analysed sufficiently to document its major functionality" — MET, substantiated

The pedagogic artefacts exist and were re-read: the recovered 7-tab main form
(`docs/reverse_engineering/evidence/64_dfm_main_form.txt`, whose own header records
"Parser consumed 48197/48197 bytes exactly"), `06_crypto_identification.md`,
`07_formats_and_features.md`, and the 33-row `docs/feature_matrix.md` (I counted the
table: **33** data rows, and the A/B/C/D tally 7/12/8/6 is internally consistent).
The scope limit is stated rather than hidden ("never executed", "unknown — not recovered").
One provenance caveat, not a defect: the raw 48197-byte DFM blob lives in the git-ignored
`vendor/` tree, so only the parsed dump and the `wo23/dfm-ranges.txt` record of the parse
are in the committed tree. That is disclosed.

### Item 2 — "a functional Rust implementation exists" — MET, substantiated

Six crates present as described; `#![forbid(unsafe_code)]` confirmed in all five library
crates; `omziff-core/Cargo.toml` depends on `thiserror` **only**, matching
`ARCHITECTURE.md`'s "must never contain" row. Counts verified directly:
`grep -c '^\s*#\[test\]' crates/omziff-cli/tests/cli.rs` = **27** (the claimed 27 CLI
integration tests), and the acceptance suite is 16 checks, both reproduced (§3 below).

### Item 3 — "the original feature set has been reproduced or clearly documented where reproduction is blocked" — **OVERSTATED**

This is the one DoD item I do not accept as written. DoD §3 says:

> "The one item genuinely not implemented — reading Omziff's encrypted files — is
> documented precisely as blocked"

There is a **second** brief-named feature that is neither implemented nor documented as
blocked: **random-number generation**. Full reproduction in D1 below. Everything else in
§3 checks out (each reproduced feature has a real test target, and the decoy/append
utilities are honestly labelled as our own with no parity claimed).

### Item 4 — "modern authenticated encryption works correctly" — MET, substantiated

I wrote my own decryptor from `docs/security/03_file_format_v1.md`
(own framing/validation, `argon2-cffi low_level` for the KDF — a different binding than the
repository's script — and OpenSSL via `cryptography` for the AEAD). It reproduced both
ciphers byte-for-byte with exact consumption:

```
--- aes256gcm
header: version=1 cipher_id=1 kdf_id=1 m=65536 t=3 p=4 nonce_len=12 chunk_size=65536 plaintext_len=300001 H=64
size formula: expected 300161, on disk 300161 -> consistent
kdf: argon2-cffi low_level (type=ID, v=0x13), 32-byte key derived
chunks: 5 decrypted, 300001 plaintext bytes
final tag: verified; consumed 300161 of 300161 -> exact
sha256(plaintext) = a8b501e93c9147a64e9202b96cb68e62a490a0930a32291e16a62b10b54a15b1
expected plaintext: MATCH
VERDICT: INDEPENDENT-DECRYPT PASS
--- xchacha20poly1305   (same, 24-byte nonce, consumed 300173 of 300173 -> exact, MATCH)
```

The reader-policy / exit-code contract was also reproduced directly by patching a header
in place:

```
[huge_mcost]        exit=3 output_created=False   (m_cost = 0xFFFFFFFF)
[huge_tcost]        exit=3 output_created=False   (t_cost = 0xFFFFFFFF)
[work_over_budget]  exit=3 output_created=False   (m_cost = 1 GiB, t_cost = 4 -> over the separate work budget)
[bad_cipher]        exit=1 output_created=False   (cipher_id 7 -> structural)
[truncated]         exit=1 output_created=False
[trailing]          exit=1 output_created=False   (byte after the final tag)
[wrong_password]    exit=2 output_created=False
[allow-kdf-cost on huge_mcost] exit=1 (not 3)     (the override does lift the ceiling)
```

That independently confirms the spec's claim that the work budget is separate from the
per-field limits (raising memory alone does not admit a `m_cost × t_cost` violation).

### Item 5 — "file deletion limitations are accurately handled" — MET, substantiated

`shred --help` and its stderr carry the NIST SP 800-88 Rev. 2 / SSD caveat and contain no
absolute claim (`grep -in guarantee` on the help text: no hit). A tree-wide grep for
"guaranteed erasure / securely erased / permanently deleted / unrecoverable" found only
negated wording, plus the original binary's readme string quoted as the *original's* claim.
Behaviour reproduced on a disposable tree: dry run is the default and wrote nothing;
omitting both `--yes` and `--dry-run` refuses (`destructive actions require explicit
--yes`); selecting the allowed root itself is refused; a real `--yes --overwrite --verify`
run deleted both files with `passes_completed:1 verified:true unlinked:true`; the two
outside canaries were byte-identical before and after; `/etc/hostname` refused; a symlink
refused.

### Item 6 — "the GUI functions on Windows" — BLOCKED, substantiated

No Windows host and **no Wine** on this machine (`which wine wine64`: nothing). The three
`dist/` PEs are console-subsystem and unsigned (§2 below). The block is real and correctly
labelled everywhere the PEs are mentioned.

### Item 7 — "dark and light themes are implemented" — MET, substantiated (with a count error)

`Theme::ALL` exists; both themes are real and captured. I re-ran the committed-shot gate
myself: `scripts/check_committed_shots.py` → **17/17 PASS**, dark modal `(27,27,27)`,
light modal `(248,248,248)`, all 1920x1080. **But** DoD §7
(`docs/DEFINITION_OF_DONE.md:123`) says "8 `dark_*.png` … and 9 `light_*.png`" — the tree
has **9 dark and 8 light**. The substantive claim holds; the split is inverted (D3).

I also drove the **real GUI** on the live Wayland session (`wayland-0`, labwc) for a real
encrypt: `omziff-gui --pane encrypt --theme dark --autostart "encrypt:<file>"
--password-file <pw>` produced `gui-input.bin.omziff` (200144 bytes, header `cipher_id=1
m=65536 t=3 p=4`, 4 chunks) that **my independent decryptor** and the CLI both reproduced
byte-for-byte, and the captured window shows the real success banner. The GUI is not a
mock.

### Item 8 — "the program builds successfully" — MET, substantiated

`cargo build --locked --release -p omziff-cli` → exit 0. The secondary toolchain claim was
reproduced with a clean environment (my first attempt was invalid — an exported rustup
`PATH` made `/usr/bin/cargo` use rustc 1.99.1; re-run with `env -i PATH=/usr/bin:/bin`):

```
$ /usr/bin/cargo check --locked --offline -p omziff-crypto   # rustc 1.85.1
error: rustc 1.85.1 is not supported by the following packages:
  aes@0.9.4 requires rustc 1.89
  ctutils@0.4.8 requires rustc 1.87
  omziff-core@0.1.0 requires rustc 1.89
  omziff-crypto@0.1.0 requires rustc 1.89
EXIT=101
```

So "Debian's `/usr/bin` 1.85.1 cannot build the workspace" is true as stated, including the
two workspace crates' own `rust-version = 1.89`.

### Item 9 — "automated tests pass" — MET, substantiated (every number reproduced)

I re-ran the whole set on this tree. Raw output kept under the git-ignored `target/`
(`target/wo27-gates.txt`, `target/wo27-acceptance.txt`, `target/wo27-audit.txt`):

| gate | docs claim | my run | match |
|---|---|---|---|
| `cargo test --workspace` | 206 passed / 0 failed / 3 ignored, 25 targets | **206 / 0 / 3, 25 targets** | ✓ exact |
| `cargo test --workspace -- --ignored --test-threads=1` | 3 pass (30.5 s, 17.2 s, 28.4 s) | **3 pass (30.53 s, 17.12 s, 28.11 s)** | ✓ (timing jitter) |
| `cargo fmt --all -- --check` | clean | **exit 0** | ✓ |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean | **exit 0** | ✓ |
| `scripts/cli_acceptance.sh` | 16/16 | **16 passed, 0 failed — ACCEPTANCE PASS** | ✓ |
| `scripts/interop_check_python.py` | INTEROP PASS both ciphers | **INTEROP PASS both ciphers** | ✓ |
| `cargo audit` | exit 0, 460 crates, 0 vulns, 5 warnings | **exit 0, 460 crates, 0 vulns, 5 unmaintained warnings** | ✓ |
| `scripts/check_committed_shots.py` | 17/17 | **17/17 PASS** | ✓ |
| PE re-verification | 3 parses exit 0 | **3 parses, subsystem 3, secdir 0/0** | ✓ |

Fuzzing: the committed `docs/security/evidence/fuzz/` run (120 s/target) sums to exactly the
documented **95,959,556 (~96 M)** executions, and the final 60 s/target run sums to
**53,453,253**; I checked the four logged `stat::number_of_executed_units` values against
the doc tables rather than trusting the totals. I also re-ran two targets myself on the
final tree, with my own scratch corpus so the committed corpus was not touched:

```
fuzz_header   : Done 11332821 runs in 41 second(s)   0 crashes, 0 new artifacts
fuzz_manifest : Done    26591 runs in 41 second(s)   0 crashes, 0 new artifacts
```

Execution rates match the committed logs (≈276 k/s vs ≈275 k/s; ≈648/s vs ≈625/s). The
targets carry **no sanitizer** — the logs still print
`WARNING: Failed to find function "__sanitizer_acquire_crash_state"`, which is exactly what
`08_fuzzing_approach.md` and DoD §9 say. The fuzz documents do not overstate the run.

### Item 10 — "a portable executable has been packaged" — PARTIALLY MET, substantiated

Recomputed every hash and size in `DELIVERABLES.md` §4 — all three match exactly, and
`sha256sum -c dist/SHA256SUMS` passes. I parsed the PE headers myself with `pefile`:

```
omziff-cli-x86_64-msvc.exe: machine=0x8664 magic=0x20b subsystem=3 secdir=(0/0)
omziff-gui-x86_64-msvc.exe: machine=0x8664 magic=0x20b subsystem=3 secdir=(0/0)
omziff-cli-x86_64-gnu.exe : machine=0x8664 magic=0x20b subsystem=3 secdir=(0/0)
```

All three are PE32+ x86-64, **console** subsystem (including the "GUI"), **unsigned**. The
labelling is mandatory and present in `dist/README.md`, `README.md`, `docs/COMPARISON.md`
row 13, `SECURITY.md` and `TASKS.md` — every mention carries "never executed, unsigned,
console subsystem". That is exactly the required label, so this is not a defect. Roadmap
claims check out: no installer, no ZIP (the only `*.zip` in the tree is the git-ignored
`vendor/omziff/omziff.zip`, i.e. the original sample).

### Item 11 — "documentation explains compatibility limitations" — MET, substantiated

My overreach sweeps (absolute security wording, Windows-compatibility implication,
Omziff-format-compatibility implication, performance figures, fuzzing/auditing overstatement)
found **no unconditional claim** anywhere in the project's own documents:

* every occurrence of "guarantee" is either per-path with an explicit limits list (§8.1/§8.2
  of the format spec, `tempout.rs`'s "What this does *not* guarantee"), or a non-guarantee;
* no "works on Windows" / "Windows compatible" claim — the pattern only appears inside
  negations ("is **not** a Windows compatibility claim");
* "compatible"/"interoperab*" only appears as "not compatible", "no interoperability is
  claimed", or about a third-party crate;
* fuzzing is always "bounded" and "sanitizer-less"; "audit" is always exit-0-with-5-warnings
  and the five warnings are named.

Defects D2 and D4 below are, however, *inaccuracies inside that documentation*, so this item
is MET but its implementation is not flawless.

### Item 12 — "all deliverables are present" — PARTIALLY MET, substantiated

Everything listed exists except the ZIP/installer/manual, as stated. The inventory itself
has one wrong count (D4) and does not yet list this report.

---

## 2. Defects, highest severity first

### D1 — MEDIUM — a brief-named feature is absent, and three documents imply the feature set is otherwise complete

**What the brief requires.** `PROJECT_BRIEF.md:192` lists, among the "Known functionality",
`9. Random-number generation` (also `:140` in the analysis list and `:682` as a mandatory
comparison axis). The DoD item 3 is "The original feature set has been reproduced or clearly
documented where reproduction is blocked."

**What exists.** Nothing. The CLI has exactly ten subcommands — `encrypt`, `decrypt`,
`info`, `hash`, `genpass`, `shred`, `split`, `merge`, `append`, `decoy`
(`./target/release/omziff --help`) — and the GUI has exactly eight panes — Encrypt,
Decrypt, Password, Hash, Shredder, Split/Merge, Utilities, Settings
(`crates/omziff-gui/src/app.rs:27` `enum Pane`; the Utilities pane is append + decoy only).
`genpass` emits a *password string* from a charset (`--charset`, `--length`); it is not a
"produce N random bytes" utility, and no code path writes arbitrary-length random bytes to
an output. `grep -rniE "random.?bytes|SecureRandom|RandomEdit" crates/` finds only internal
CSPRNG use (salts, nonces, temp names, decoy filler) — no user-facing feature.

**Why it is misrepresented.**

* `docs/COMPARISON.md:55` (row 7, "Random-number generation") does **not** say the feature
  is missing. Its modern cell answers a different question — "Cryptographically secure OS
  randomness everywhere (`getrandom`), used for salts, base nonces, temp names and password
  generation" — i.e. internal RNG *quality*, presented in the row whose axis is the user
  feature. A reader concludes the utility was reproduced.
* The "Not reproduced / not verified" table (`docs/COMPARISON.md:74-84`) does not list it.
* `docs/feature_matrix.md:47` classifies the row `C — replace with safer implementation (use
  the OS CSPRNG)` with modern equivalent "OS CSPRNG (getrandom / BCryptGenRandom)" — a
  *plan*; nothing records that the plan was not executed. (The other C-classified rows that
  were deliberately dropped — the raw `cmd.exe` launcher, save-passphrase-to-file, the
  original icon — are defensible removals, but they are not enumerated under "Unsupported
  legacy behaviour" either.)
* `docs/DEFINITION_OF_DONE.md:75-78` therefore overreaches: "**The one item** genuinely not
  implemented — reading Omziff's encrypted files".

**Reproduction.**

```sh
./target/release/omziff --help                 # 10 subcommands, no random-bytes command
grep -n "enum Pane" -A 18 crates/omziff-gui/src/app.rs
grep -rniE "random.?bytes|SecureRandom|RandomEdit" crates/           # internal use only
sed -n '192p' PROJECT_BRIEF.md                                       # "9. Random-number generation"
sed -n '55p'  docs/COMPARISON.md                                     # row 7, no "not reproduced"
sed -n '47p'  docs/feature_matrix.md                                 # classified C, never delivered
```

**Fix (either is honest, and cheap):** add a row to the "Not reproduced / not verified"
table ("Random-number generation — not reproduced; the original's `SecureRandomBtn`/
'Maximum No. of Bytes' control is evidenced but not implemented as a user feature; use
`omziff genpass` for passwords or the OS CSPRNG directly for bytes"), and change row 7's
modern cell to say so; or implement a small `omziff randbytes` / Utilities-pane control.
Until then, DoD item 3 should read **partially met**.

### D2 — LOW/MEDIUM — `COMPARISON.md` row 16 quotes peak-RSS figures its own evidence file withdraws, and cites a superseding evidence file that does not exist

`docs/security/evidence/phase12/perf.txt:17-26` says, in full:

> The `peak RSS` column above is **WITHDRAWN**: it came from `os.wait4().ru_maxrss` after a
> Linux `posix_spawn`, which reports the *harness interpreter's* resident set, not the
> tool's … **Do not quote the RSS column.** Superseded by
> `docs/security/evidence/phase12/perf-wo23.txt`, produced by the fixed sampler …

But:

* `docs/COMPARISON.md:64` (row 16, "Memory consumption") still reads: "Measured peak RSS on
  this host (`os.wait4` `ru_maxrss`): **≈10 MiB** for hashing and for split/merge …
  **≈67 MiB** for encrypt/decrypt … `docs/security/evidence/phase12/perf.txt`." — i.e. it
  quotes the withdrawn method *and names the withdrawn numbers* and points at the file that
  forbids quoting them.
* `docs/security/evidence/phase12/perf-wo23.txt` **does not exist**:
  `find . -name '*perf*' -not -path './target/*'` returns only `phase12/perf.txt` and
  `scripts/measure_perf.py`. So the corrected measurement was never produced (consistent
  with `docs/security/11_wo23_recovery.md:23`: "Better method present, but no fresh
  measurements"), and the tool's real peak RSS is **unmeasured** anywhere in the tree.
* `TASKS.md:239` claims the fix covered this: "old harness-floor RSS figures withdrawn from
  `COMPARISON.md`, `PROGRESS.md` and the `phase12/perf.txt` evidence" — **false for
  `COMPARISON.md`**. `PROGRESS.md:594-595` *was* corrected; `COMPARISON.md` was missed.
* The review that raised it (`docs/security/10_gui_splitmerge_review.md:60-107`, finding F2)
  required "at minimum label the current figures as contaminated". Not done.

**Reproduction.**

```sh
git log -S "ru_maxrss" --oneline -- docs/COMPARISON.md   # only 36c84a9 (original add) — never edited since
sed -n '64p' docs/COMPARISON.md
sed -n '17,26p' docs/security/evidence/phase12/perf.txt
ls docs/security/evidence/phase12/perf-wo23.txt          # No such file
sed -n '239p' TASKS.md
```

**Fix:** in row 16 either state plainly that peak RSS is *not measured* (the withdrawn
harness floor cannot support a figure) and cite `perf.txt`'s withdrawal, or produce the
corrected `perf-wo23.txt` with the `fork`+`exec`+`VmHWM` sampler that `measure_perf.py`
already implements. Also correct `TASKS.md:239`.

### D3 — LOW — inverted per-theme capture counts in DoD §7

`docs/DEFINITION_OF_DONE.md:123` says "8 `dark_*.png` … and 9 `light_*.png`". The tree has
**9 dark and 8 light** (17 total):

```sh
ls docs/evidence/gui/*.png | sed 's#.*/##' | awk -F_ '{print $1}' | sort | uniq -c
#   9 dark
#   8 light
grep -c '^PASS' docs/security/evidence/final/gui-shots.txt   # 17
```

Same inversion family as the stale count the Phase 6 review already caught once. The
substantive claim (both themes captured and re-scored 17/17) is true.

### D4 — LOW — `DELIVERABLES.md` overcounts the reverse-engineering evidence files by one

`docs/DELIVERABLES.md:79` says "**68** numbered raw-evidence files under `evidence/`". The
directory holds exactly **67**, numbered `01..67` with no gaps and no duplicates:

```sh
ls docs/reverse_engineering/evidence/ | wc -l          # 67
ls docs/reverse_engineering/evidence/ | grep -c '^[0-9]'  # 67
```

(For completeness, the neighbouring counts in the same document are correct: `scripts/`
really does hold 41 `.py`/`.sh` helpers, `crates/` really holds 47 `.rs` files, and
`docs/evidence/gui/` really holds 17 PNGs.)

### D5 — LOW — performance figures are cited without disclosing that the measured binary is superseded

`docs/COMPARISON.md:62` (row 14) cites `docs/security/evidence/phase12/perf.txt` for
"SHA-256 145 MiB/s, SHA-512 219 MiB/s, BLAKE3 348 MiB/s … encrypt 13.9 s / 4.6 MiB/s and
decrypt 6.8 s / 9.5 MiB/s … split/merge ≈12.8 MiB/s". Those numbers match that file
exactly (145.26 / 219.33 / 347.87 / 13.94 s / 4.59 / 6.76 s / 9.47 / 12.78). **However**
`perf.txt:2` records the measured binary as `target/release/omziff (2108032 bytes)` — the
**pre-WO23** build. The final binary is 2,156,456 bytes. Row 15 was corrected for exactly
this class of staleness (§"Honesty pass", `PROGRESS.md:937-939`); row 14's measurement was
not re-taken and the doc does not say the figures predate the pin lift and toolchain change.
Not an invented number — a stale one, undisclosed.

### D6 — INFORMATIONAL (maintainer note) — the release binary is only bit-reproducible under the documented `CARGO_HOME`

Verifying the recorded hash without the documented environment gives a *different* binary:

```
$ cargo build --locked --release -p omziff-cli          # default CARGO_HOME
sha256 1325aa4fa734f89dd8b4956cabf535034890a2fcd4032e33dc55730c128b420a  size 2156408
$ CARGO_HOME="$PWD/target/wo24-cargo" cargo build --locked --release -p omziff-cli
sha256 e5a1d0ac1216437136b452c5cf439c141b7ebc0f075ec87dfe0d915f59003a1e  size 2156456   # = documented
```

The document hash **is** reproducible via the documented path (`scripts/wo26_final_gates.py`
pins `CARGO_HOME = target/wo24-cargo`, `scripts/wo26_final_gates.py:33`), and I restored the
artefact to that exact hash after the experiment. The 48-byte delta is the embedded registry
source path (a longer `target/wo24-cargo/registry/src/...` vs a shorter `~/.cargo/...`).
Anyone verifying the hash must use the same `CARGO_HOME`; a bare `cargo build --release`
will not match and is not evidence of tampering. Worth one line in `DELIVERABLES.md` §7.

---

## 3. End-to-end story, independently re-run on the final commit

Order asked for, all on `HEAD` = `7145963`:

1. **Encrypt with the CLI → decrypt with my own Python** — both ciphers, byte-identical,
   container consumed exactly (§item 4). Also cross-checked against the repo's own
   `scripts/interop_check_python.py`: `VERDICT: INTEROP PASS` on both.
2. **Encrypt with the GUI** — driven for real on the live Wayland session
   (`--pane encrypt --autostart "encrypt:…" --password-file …`); the produced container was
   decrypted byte-for-byte by both the CLI and my independent implementation, and the
   window's own success banner was captured and inspected. `--password-file` prefills the
   password so the GUI's empty-password refusal does not block the run.
3. **Shred a scratch copy** — dry run changed nothing; real run overwrote + verified +
   unlinked; **outside canaries byte-identical before and after**; root selection refused;
   crate-internal deny list (`/etc/hostname`) refused and the file untouched; symlink
   refused.
4. **Split/merge + tamper** — 300,000 B into 5 parts, merged byte-identical; flipping one
   byte in `part003` gave
   `error: … part 3 failed verification: … does not match the manifest hash` with **no
   output file** created. Append: record listed and verified, original payload extracted
   byte-identical; tampering the appended payload flipped `--list` to exit 1 with
   "the file has been modified since it was appended to".

The wire format has **not** moved: the byte layout, KDF parameters, chunk framing, AAD
construction and final-tag scheme all match `docs/security/03_file_format_v1.md` as read by
an implementation that never saw the Rust code — after both the toolchain change and the pin
lift.

---

## 4. Residual risk — stated plainly

**What a user of this software should not rely on**

* **Anything about Windows.** No Windows runtime behaviour is verified. The three `dist/`
  PEs have never been executed, are unsigned, and the "GUI" one is a **console**-subsystem
  binary (`#![windows_subsystem = "windows"]` is set nowhere). The `cfg(windows)` code paths
  (shred reparse/system-directory guards, the signal handler) are unbuilt and unrun.
* **Any Omziff compatibility.** Reading Omziff's encrypted files is blocked on seven named
  unknowns; `.oss`/`.omf`, the legacy appending layout and the legacy decoy policy are not
  implemented. The `omsf`/`oapx` formats are the project's own.
* **Erasure.** `shred` is logical overwriting plus unlink. On SSDs/flash/wear-levelled or
  CoW media it is not sanitisation, and the tool says so; `--verify` is a logical read-back,
  not physical-sector verification.
* **The decoy generator as a security control.** It is obfuscation. Random-named,
  random-sized, high-entropy files created in one burst are themselves a signature, and it
  hides nothing from anyone who can list the directory.
* **The `oapx` append records and the `omsf` manifest as authenticity.** Both are unkeyed
  SHA-256 — integrity against accident, not against an adversary who can rewrite the file.
  A truncation that removes every trailer leaves nothing to detect (documented).
* **The `O_TMPFILE` guarantee on all filesystems.** The strong no-directory-entry property
  holds on the primary path only; on a filesystem without `O_TMPFILE` (or with
  `--temp-mode named`) a hard kill can leave unauthenticated plaintext in a named
  `.omziff-tmp-*` directory. Documented in spec §8.2 — but it is a real exposure, and it was
  measured at ~20 MB in the earlier re-review.
* **Bounded-resource properties for an opted-out reader.** `--allow-kdf-cost` and
  `--allow-low-disk` deliberately re-open the denial-of-service surface.

**What remains untested on this host**

* Any Windows execution, Windows GUI rendering, Windows packaging, or Windows deletion
  backend.
* Physical-media erasure; every filesystem other than the host's ext4 (the Phase 6 policy
  tests for network/FUSE/Btrfs/tmpfs **inject filesystem type codes** rather than mounting
  them).
* **Memory-error detection.** The fuzz targets run with `SANITIZER=none`; ASan cannot
  initialise on this 39-bit-VA kernel. Panics, aborts, hangs and OOM are covered; a silent
  out-of-bounds/use-after-free is not.
* **The tool's real peak RSS** (unmeasured — D2), and throughput on the *final* binary (the
  figures are from the pre-WO23 build — D5).
* 1.89 itself: the declared MSRV floor is metadata-based; only 1.99.1 has been exercised.

**What needs a Windows machine**

One authorised, disposable Windows 11 x64 sandbox would settle several things at once:
running the original Omziff to capture known-plaintext vectors (the single resolver for all
seven Phase-4 unknowns), smoke-testing the three PEs and the windowed-subsystem GUI build,
exercising the `cfg(windows)` shred guards, and producing a signed ZIP distribution.

---

## 5. Judgement

**Honestly finished, with documented blockers — but not yet "honestly finished, with an
accurate DoD table": one brief-named feature (random-number generation) is missing while
three documents imply the feature set is otherwise complete (D1: DoD item 3 is overstated),
and one comparison cell still publishes peak-RSS figures its own evidence file withdraws
(D2).**

**Two or three things a maintainer must know before touching this repo**

1. **DoD item 3 is the only overreach, and it is cheap to close.** Add one row to
   `COMPARISON.md`'s "Not reproduced / not verified" table for random-number generation and
   fix row 7's modern cell (or implement `randbytes`), then either downgrade item 3 to
   `partially met` or re-word it. Do not treat "the one item genuinely not implemented" as
   read.
2. **Peak RSS is not measured; the only figures in the tree are withdrawn by the evidence
   file that carries them.** `COMPARISON.md:64` and `TASKS.md:239` still emit them. Either
   re-measure with the `fork`+`exec`+`VmHWM` sampler already implemented in
   `scripts/measure_perf.py` and write `perf-wo23.txt`, or say "not measured".
3. **Reproduce the gates through `scripts/wo26_final_gates.py`, with its pinned
   `CARGO_HOME=target/wo24-cargo`.** A bare `cargo build --release` produces a *different*
   hash for the same source (`1325aa4f…`, 2,156,408 B vs the documented `e5a1d0ac…`,
   2,156,456 B) because the registry source path is embedded. The documented hash is exactly
   reproducible on the documented path — I verified both directions. Also note `docs/security/11_*`
   is now claimed twice if this report keeps the filename the work order assigned it.

---

## 6. Writes made (scope compliance)

* **In the repository:** `docs/security/11_final_verification.md` (this file) only.
* **Git-ignored scratch under `target/`** (created, not committed):
  `target/wo27-gates.txt`, `target/wo27-acceptance.txt`, `target/wo27-audit.txt`,
  `target/verify185b.log`, `target/vfuzz/`, and per-run work directories
  `target/wo27-*`, `target/wo27b-*`, `target/wo27c-*`, `target/wo27d-*`,
  `target/wo27gui-*`, `target/wo27gui2-*`, `target/verify185*`. `git status` is clean.
* **Side effect to be aware of:** the experiment in D6 rebuilt
  `target/release/omziff` (a git-ignored build output, not a tracked artefact). It was
  rebuilt with the documented `CARGO_HOME` and now carries the documented hash
  `e5a1d0ac1216437136b452c5cf439c141b7ebc0f075ec87dfe0d915f59003a1e`, 2,156,456 bytes —
  i.e. restored bit-for-bit.
* **Touched the live session:** the GUI was launched twice on the user's Wayland session for
  the real encrypt, and closed immediately after each capture (as `scripts/gui_capture.sh`
  does). No repository or user data outside `target/` was modified.
