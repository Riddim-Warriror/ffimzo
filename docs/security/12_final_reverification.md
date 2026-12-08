# WO30 — re-verification of the D1–D6 fixes, and the final verdict

**Reviewer:** fable-bot (independent verification lane).
**Reviewed tree:** `HEAD = 7f3fe45c4fb9e73fd53d69bed2fb93babce9d97f`
(`build: portable windows zip; final packaging check`, 2026-11-04 23:21:30 +0000),
branch `master`. Working tree clean at the start and at the end of this review
(`git status --short` empty; every review fixture lives in the git-ignored
`target/wo30-review/`).
**Host:** Raspberry Pi, aarch64, 4 cores, kernel `6.18.33+rpt-rpi-v8`, rustup
`rustc`/`cargo` **1.99.1**. **No Windows host and no Wine** (`command -v wine
wine64` → nothing).
**Method:** every claim below was re-executed or re-parsed on this tree. Nothing
is accepted from a worker's self-report, from a changelog entry, or from a
document asserting success.
**Scope:** read-only. The only file written into the repository is this report.

**Note on the assigned scratch path.** The work order named
`<home>/bots/runs/scratch/` as the writable scratch location. My standing
rule is to stay inside the reviewed workdir, so all scratch work went to the
git-ignored `target/wo30-review/` instead. If the orchestrator wants the scratch
under `<home>/bots/runs/scratch/` in future orders, that has to be an
explicit grant, not a default.

**Note on the assigned report filename.** This work order named this report
`docs/security/12_final_reverification.md`, and `12_*` is **already taken** by
`12_advisory_triage.md` (a document `docs/DELIVERABLES.md:114` indexes by name).
So the same class of collision my predecessor flagged for `11_*` now exists for
`12_*` as well, and `docs/DELIVERABLES.md:120`'s glob
(`docs/security/{04..07,09,10_gui…,11}*.md` as "independent review records")
matches neither of the two new review reports. This is a naming/bookkeeping
issue, not an inventory error: D4 below is closed, and the doc index itself
discloses the `11_*` collision at `:121`. Recommend a single renumbering pass
(assign the review reports a prefix that is not shared with a spec, e.g. `15_*`
and `16_*`) before the next reader follows that index. I have kept the filename
the work order assigned so this report is where it was asked to be.

---

## 1. Priority 1 — the six fixes, checked one by one

### D1 — was MEDIUM — **CLOSED (the fix is real), with a new issue found in the fix**

D1 asked for either a `randbytes`-style implementation or an honest "not
reproduced" entry. The project implemented it. I drove it myself:

| check | command | observed |
|---|---|---|
| raw length | `omziff randbytes --bytes 37 -o f` | file 37 bytes |
| hex length/charset | `--bytes 37 --hex -o f` | 74 bytes, lowercase hex |
| base64 length/padding | `--bytes 37 --base64 -o f` | 52 bytes, decodes under `b64decode(validate=True)` to 37 |
| stdout path | `--bytes 37` | 37 bytes on stdout, exit 0 |
| `--count` stdout | `--bytes 37 --hex --count 3` | 3 newline-separated records, 225 bytes |
| `--count` indexed files | `--bytes 32 --count 3 -o indexed.bin` | `indexed.001.bin`, `.002`, `.003`, 32 B each |
| two runs differ | `--bytes 32` twice | different outputs |
| refuse to clobber | `-o existing` | exit 1, `output … already exists (use --force to overwrite)`, **existing file byte-identical (sha256 unchanged)** |
| `--force` replaces | `-o existing --force` | exit 0, 32 bytes |
| caps enforced | `--bytes 0`, `--count 0`, `--bytes 16777217`, `--count 257`, `--bytes 16M --count 65` | all exit 1, nothing written, each names the field, value and limit |
| cap boundaries accepted | `--bytes 16M`; `--bytes 1 --count 256` | 16 777 216 B and 256 B, exit 0 |

Documentation claims checked against the code, not against the docs:

* **CSPRNG-only** — `crates/omziff-files/src/randbytes.rs:144-149` fills the
  buffer with `getrandom::fill` and nothing else; there is no userspace PRNG, no
  seed, no derivation. The module doc's "One entropy source" bullet is accurate.
* **Caps** — `MAX_BYTES = 16 MiB`, `MAX_COUNT = 256`, `MAX_TOTAL_BYTES = 1 GiB`
  (`randbytes.rs:89-94`), enforced by `validate()` before anything is drawn or
  written, and echoed identically in the `--help` text, `docs/COMPARISON.md`
  row 7, `docs/feature_matrix.md` and the GUI pane caption.
* **"byte generator, not a key-derivation function"** — present verbatim in the
  CLI help (`crates/omziff-cli/src/randbytes.rs:13`), the module doc
  (`randbytes.rs:13-18`), the GUI pane (`crates/omziff-gui/src/app.rs:1843-1846`),
  `COMPARISON.md` row 7 and `feature_matrix.md`. It also carries the honest extra
  step ("if you need a key, feed them to Argon2id").
* **`COMPARISON.md` row 7 now describes the feature**, not internal RNG quality,
  and it explicitly re-points the internal-RNG question at rows 2/3. That was
  D1's exact complaint and it is fixed.
* **The dropped class-C behaviours are genuinely enumerated** — the raw
  `cmd.exe`/`Launch File` launcher, save-passphrase-to-file and the original icon
  are named in `docs/COMPARISON.md` under "Unsupported legacy behaviour"
  (`:101-112`), and `docs/feature_matrix.md:96-104` records the classification
  staying C with no parity claimed.

**DoD item 3 is now honestly `met`.** Its wording (`"one item reproduced-as-our-own;
one blocked and documented"`) matches the tree: the only brief-named item still
absent is legacy encrypted-file reading, which is blocked on the seven named
unknowns and documented as such. I no longer disagree with item 3.

**But the fix introduced a data-loss defect (new finding N1 below): the
no-`--force` clobber guard is check-then-write, not atomic, so `randbytes` can
destroy a file that appears after the check.** D1 is closed as a *documentation
honesty* finding; N1 is a separate product defect carried by the same code.

### D2 — was LOW/MEDIUM — **CLOSED**

* `docs/COMPARISON.md` row 16 no longer quotes the withdrawn `ru_maxrss` peaks.
  It now states "sampled peak RSS ≈2.7 MiB … ≈2.8–2.9 MiB … ≈66.7 MiB", cites
  `docs/security/evidence/wo28/perf-final.txt`, and labels the old
  `phase12/perf.txt` column withdrawn with "**must not be quoted**".
* It no longer cites a superseding file that does not exist. The old note
  promised `phase12/perf-wo23.txt`; `phase12/perf.txt:23-30` now says plainly that
  "the perf-wo23.txt this note used to promise was never produced; the WO28 file
  is the real supersession". That is honest.
* **`perf-final.txt` is a real measurement of the tool, and the method measures
  the child's own high-water mark.** `scripts/measure_perf.py:62-102` uses
  `fork()` + `execve()` and reads `/proc/<pid>/status` `VmHWM` **only after**
  `/proc/<pid>/exe` resolves to the target binary; it never reads `wait4`'s
  `ru_maxrss` (the `posix_spawn` path survives only inside `harness_self_check`,
  deliberately, to show the contrast). Its own self-check, reproduced by me,
  shows the metric is stable as the parent grows while the legacy metric tracks
  the parent (`docs/security/evidence/wo28/perf-final.txt:5-11`).
* **I independently sanity-checked the method and the number.** I ran my own
  sampler (no `os.wait4`; `/proc/<pid>/status` `VmHWM` polled only after `exe`
  matched) on a 256 MiB `hash sha256`, **after allocating and touching a 128 MiB
  buffer in the parent**, and read **VmHWM 2736 KiB = 2.67 MiB** over 4108
  post-exec samples — within 2 % of the file's 2.7 MiB, and unaffected by the
  parent's 128 MiB. `/usr/bin/time` is **not available on this host** (`which
  /usr/bin/time` → nothing), so the independent route used was the `/proc` one;
  that is a real second measurement, not a re-read of the same file.
* **`TASKS.md:239` is corrected**: the false claim that `COMPARISON.md` had been
  fixed is now explicitly labelled false-for-that-file, with the WO28 correction
  recorded in the same line.
* **No other document still quotes the withdrawn figures as live values.** A
  tree-wide sweep of every tracked `*.md`/`*.txt` for `ru_maxrss`, `perf-wo23`,
  `≈10 MiB`/`≈67 MiB`, `10.1 MiB`, `66.6 MiB` returns only: the withdrawal text
  itself (`phase12/perf.txt`), the WO27 report quoting the old text as the defect
  (`11_final_verification.md`), the Phase-12 review that raised it
  (`10_gui_splitmerge_review.md`), and the corrected rows. `PROGRESS.md:583-589`
  still carries the old wall-clock block from Phase 12, but it is a *historical
  phase log* entry and the withdrawal is recorded at `PROGRESS.md:594-598`; it
  publishes no RSS figure.

One residual, stated rather than hidden: **throughput is not reproducible on this
host to within a few percent.** My re-run of the same script on the same binary
measured `hash sha256` at **19.70 MiB/s** where `perf-final.txt` records
**143.25 MiB/s** (that single sample was disturbed; the other five figures moved
by ≤15 %). `COMPARISON.md` row 14 already says "host- and load-sensitive; these
are single runs, not an average", which is the correct disclosure — but a reader
should not treat 143 MiB/s as a stable property of the build. Not a defect; a
caveat worth keeping.

### D3 — was LOW — **CLOSED**

`docs/DEFINITION_OF_DONE.md:127-128` now reads "9 `dark_*.png` … and 8
`light_*.png`". The tree holds exactly **9 dark and 8 light** (17 total), and
`scripts/check_committed_shots.py` re-ran **17/17 PASS** on my own execution
(dark modal `(27,27,27)`, light modal `(248,248,248)`, all 1920x1080).

### D4 — was LOW — **CLOSED**

`docs/DELIVERABLES.md:86` now says "**67** numbered raw-evidence files … numbered
`01..67`, no gaps". The directory holds exactly **67** numbered files, `01..67`,
no gaps and no duplicates. The neighbouring counts are also correct on this read:
`crates/` holds **49** `.rs` files, `docs/evidence/gui/` holds **17** PNGs.

### D5 — was LOW — **CLOSED**

`docs/COMPARISON.md` row 14 now discloses that the earlier figures "were measured
on the **pre-WO23** binary (2,108,032 bytes) and are **superseded** by this run —
they do not describe the shipped build", and row 15 cites the current
2,164,336-byte hash. Rows 14/16/17 all point at
`docs/security/evidence/wo28/perf-final.txt`, and `wo28/perf-final.txt:2` records
`binary: target/release/omziff (2164336 bytes)` — the shipped size. The
superseded-binary provenance is now disclosed where the figures are quoted.

### D6 — was INFORMATIONAL — **CLOSED**

`docs/DELIVERABLES.md` §7 now carries the "Reproducibility note (final-review
D6)": the release hash is bit-reproducible only under the pinned
`CARGO_HOME=target/wo24-cargo`, a bare build embeds a different registry path and
yields a different hash, and that is "not a build reproducibility guarantee".
I reproduced the documented path exactly: `CARGO_HOME=$PWD/target/wo24-cargo
cargo build --locked --release -p omziff-cli` → **2,164,336 bytes, SHA-256
`cfe69c7f42fa0a5a7b21d39752d1ac0fcdb3d898fe260b77ea9d965efe9f4671`**, identical
to `DELIVERABLES.md` §2, `SECURITY.md`, `COMPARISON.md` rows 13-15 and
`summary.json`.

### The DoD tally — **recounted from the table myself; the recorded numbers are right**

I parsed the twelve-row table at `docs/DEFINITION_OF_DONE.md:201-214`
programmatically: **12 rows — 9 `met`, 1 `blocked` (item 6), 2 `partially met`
(items 10 and 12).** That matches the prose tally at `:221-225` exactly, and the
doc's own annotation that the previous "10 met / 1 blocked / 2 partially met"
summed to 13 against a 12-row table is a correct description of the miscount.

### The new packaging — **CLOSED as a packaging item; one stale-content defect (N2)**

* All `dist/` hashes in `DELIVERABLES.md` §4 are correct: `sha256sum -c
  SHA256SUMS` and `SHA256SUMS.zip` both pass, and the ZIP's own hash is
  `b7b9a872f3810ca12c955a4808745b61c68d72b424359fe7dc765fb2dd7841bf` (3,374,942 B).
* ZIP content is exactly as documented: one top-level directory
  `omziff-0.1.0-x86_64-msvc-portable/` holding the two MSVC executables,
  `SHA256SUMS`, `LICENCE-NOTICE.txt`, `README-PORTABLE.txt`. No absolute paths, no
  `..` traversal, `testzip()` clean. The GNU PE is not in it.
* Extraction: `sha256sum -c` inside the extracted tree passes, and **both
  extracted PEs are byte-identical to the loose `dist/` originals**; re-parsing
  them with `scripts/pe_signature_check.py` reproduces the committed parses
  (machine `0x8664`, PE32+ `0x20b`, subsystem **3 console**, security directory
  **0/0 unsigned**).
* **In-ZIP README labelling: every required label is present.** I read the
  extracted `README-PORTABLE.txt` in full and confirmed, as separate labelled
  items: cross-compiled on aarch64 Linux (§1), never executed on Windows /
  no Wine / no emulator (§2), not code-signed with the `0/0` security-directory
  fact (§3), console subsystem including the GUI with the
  `#![windows_subsystem]` reason (§4), no installer (§5), Windows behaviour
  unverified including the `cfg(windows)` paths (§6). It also adds the
  `VCRUNTIME140.dll`/UCRT import fact. **No label is missing.**
* **N2 (new, LOW):** the ZIP ships the **pre-`randbytes` binaries**. The three
  PEs and the ZIP were produced at `476b206` (20:54) while `randbytes` landed in
  `40afeb8` (later), so `git show 476b206:dist/*.exe` is byte-identical to the
  shipped files for all three, and the string `randbytes` does not appear in any
  of them. The ZIP's own README nevertheless describes
  `omziff-cli-x86_64-msvc.exe` as "the command-line tool (**11 subcommands**)"
  (`dist/README-PORTABLE.txt:96`), which the shipped binary does not have (it has
  10). This is exactly the class of staleness D5 was about: an accurate-at-the-time
  label that a later commit invalidated. It is not a Windows-compatibility claim
  and it is not a missing mandatory label, so it does not change the packaging
  verdict — but the archive's contents and the README disagree, and either the
  PEs need a rebuild or the README needs to say which revision they came from.

---

## 2. Priority 2 — no new overreach

I swept every tracked `*.md`/`*.txt` outside `docs/**/evidence/` (and the `dist/`
READMEs) for the five overreach classes. Result: **no new overreach**, with the
one stale-content instance N2 above and the throughput caveat in D2.

* **Unconditional security claims** — none. Every occurrence of "guarantee" is
  either per-path with an explicit limits list (format spec §8.1/§8.2,
  `SECURITY.md:55-69`, `ARCHITECTURE.md:53`, `tempout.rs`'s "What this does *not*
  guarantee", `13_append_format.md:140`, `14_decoy_generator.md:45/73/99`) or an
  explicit non-guarantee (`SECURITY.md:428` "No unconditional guarantee against
  those adversarial concurrent operations"; `SECURITY.md:503`).
* **Windows-compatibility implications** — none. Every mention is inside a
  negation or a scope statement. I also re-confirmed the block is real on this
  host: no Windows, no Wine.
* **Omziff-format-compatibility implications** — none. "compatible" appears only
  as "not compatible" / "no interoperability is claimed" or about a third-party
  `readme`'s CP1252 decoding.
* **Unmeasured performance figures** — every published figure now cites
  `wo28/perf-final.txt`, names the measured binary size, and carries the
  "single runs, not an average" caveat. The withdrawn column is labelled
  withdrawn everywhere it appears.
* **"fuzzed"/"audited" overstatement** — the documents correctly scope both.
  I re-read the fuzz logs: all four carry
  `WARNING: Failed to find function "__sanitizer_acquire_crash_state"` and
  `run-header.txt` says `fuzz: sanitizer : none`, which is exactly what
  `08_fuzzing_approach.md` and DoD §9 say. The claimed totals are the real sums
  of the logged `stat::number_of_executed_units`: **95,959,556** for the WO25
  120 s/target run and **53,453,253** for the WO26 60 s/target run — I recomputed
  both from the four per-target logs rather than trusting the tables. `cargo
  audit` re-ran to **exit 0**, 460 crates, 0 vulnerabilities, and exactly **five**
  unmaintained-crate warnings (`paste`, `ttf-parser`, `zbus_names`, `zvariant`,
  `zvariant_derive`), against the pinned DB revision
  `965bf9ad083b58e6340d65829d85217b18be9290` that `DELIVERABLES.md:162` names —
  matching the documented triple.

### The verification set, re-run on the final commit

| gate | documented | my run on `7f3fe45` |
|---|---|---|
| `cargo test --workspace` | 224 / 0 / 3, 25 targets | **224 / 0 / 3, 25 targets, all `ok`** |
| `cargo test --workspace -- --ignored --test-threads=1` | 3 pass | **3 pass (32.5 s, 18.2 s, 28.0 s)** |
| `cargo fmt --all -- --check` | clean | **exit 0** |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean | **exit 0** |
| `cargo build --locked --release -p omziff-cli` | 2,164,336 B | **exit 0, 2,164,336 B, documented SHA-256** |
| `scripts/cli_acceptance.sh` | 16/16 | **16 passed, 0 failed — ACCEPTANCE PASS** |
| both-cipher interop | INTEROP PASS | **AES-256-GCM: 5 chunks, 300161/300161 exact; XChaCha20-Poly1305: 5 chunks, 300173/300173 exact; both MATCH** |
| `scripts/check_committed_shots.py` | 17/17 | **17/17 PASS** |
| PE parses | 3, exit 0 | **3 parsed; extracted copies identical; subsystem 3, secdir 0/0** |
| `cargo audit` | exit 0, 5 warnings | **exit 0, 460 crates, 0 vulns, 5 warnings** |

My interop run used a fresh 300,001-byte plaintext and the repo's own script;
byte consumption is exact on both ciphers, which is the property that matters
(the wire format has not moved).

**Residual I confirmed by reproduction (not a new defect).** The documented
named-fallback residual is real: forcing `--temp-mode named` on a 64 MiB decrypt
and `SIGKILL`ing the child while it was mid-write left
`.omziff-tmp-797229-1445c9f06ae957a2/payload` holding **1 048 576 bytes of
plaintext** (`matches plaintext prefix True`), with the target absent. That is
precisely what format spec §8.2 and `SECURITY.md:62-68` state. Documented, not
hidden.

---

## 3. New defects, highest severity first

### N1 — MEDIUM — `randbytes` can destroy a file it never saw, despite the no-`--force` guard

**Where:** `crates/omziff-files/src/randbytes.rs:212-232` (`write_atomic`) and its
callers `crates/omziff-cli/src/randbytes.rs:90-98` /
`crates/omziff-gui/src/logic.rs:1448-1458`.

**What is wrong.** The clobber guard is `if path.exists() && !force { … }` — a
check **before** the write, with no link-time guarantee. The write then goes
through `create_new` on a temp name and a plain `fs::rename(temp, path)`
(`write_atomic` → `write_temp_and_rename`), and `rename` replaces whatever is at
the target. So the file that actually gets replaced is not necessarily the file
that was checked. Two concrete consequences:

1. **A target created during the write is silently overwritten without
   `--force`.** The window is wide: the bytes are generated first (16 MiB is the
   cap, and the default `--bytes 16M` at `--hex` means a 32 MiB buffer), then
   written and `fsync`ed, then renamed. Anything that appears at that path in
   that window is destroyed.
2. **An existing **dangling symlink** is silently replaced without `--force`.**
   `Path::exists()` follows symlinks, so it is `false` for a broken link; the
   guard passes and the rename replaces the link itself. The other `--force`
   guards in this project refuse symlinks (the append utility explicitly refuses
   "a target it cannot parse (damaged chain, **symlink**, hard link, read-only)").

Contrast with the rest of the codebase, which is careful here: the decoy
generator uses `O_EXCL` per file plus a whole-plan pre-check precisely so
"never overwrite" is atomic (`docs/security/14_decoy_generator.md:99`), and the
append rewrite re-checks the target's inode/size/mtime before committing
(`SECURITY.md:272-275`). `randbytes` is the one write path where the guard is
not atomic and the target is not re-checked. It also has no documented
limitation for this — `randbytes.rs`'s "Never clobbers silently" **Guarantees**
bullet (`:31-32`) and the `--help` text both present the guard as a guarantee.

**Reproduction** (repeatable, confined to the git-ignored tree; script kept at
`target/wo30-review/clobber_repro.py`, output `target/wo30-review/clobber.log`):

```sh
python3 target/wo30-review/clobber_repro.py
# existing dangling symlink: …/existing-link exit 0 symlink_preserved False
# concurrent target: …/concurrent.bin exit 0
#   before_sha256 69386590…2288e  after_sha256 15900e4b…09c59  bytes 33554432
# no-force canary preserved: False
# BOTH NO-FORCE CLOBBER DEFECTS REPRODUCED
```

The script starts `omziff randbytes --bytes 16M --hex -o concurrent.bin`, waits
for the private temp name to appear, `SIGSTOP`s the child, creates a file at the
target path, `SIGCONT`s, and shows the child reporting success (exit 0) with the
canary replaced by 33,554,432 random bytes — with no `--force` anywhere.

**Fix.** Make the guard atomic, the same way the decoy generator does: either
(a) drop `write_atomic`'s rename-over for the no-force case and `linkat` the
temp into place with a hard-fail on `EEXIST` (this also fixes the symlink case,
since `linkat` fails on an existing name), or (b) keep the rename but re-verify
at commit time (`fstatat` on the target: refuse if it is a symlink, or if its
inode/size/mtime differ from what the pre-check saw — the append path's rule).
Add a test that reproduces the `SIGSTOP` window, and either fix the dangling
symlink case or document it in the "Non-guarantees" list as an explicit
limitation instead of leaving it inside a "Guarantees" bullet.

**Why MEDIUM and not LOW.** It is silent data loss in a brand-new user-facing
write path, it contradicts a stated guarantee in the tool's own help text, and
it is reachable without any adversary — a download, a build, an editor autosave
or a second `omziff` process landing on the name is enough. It is not HIGH
because the default invocation is stdout, `--bytes 32` is the natural usage, the
window needs a concurrent writer, and no privilege boundary is crossed.

### N2 — LOW — the portable ZIP's README describes a CLI the shipped PEs do not have

`dist/README-PORTABLE.txt:96` labels `omziff-cli-x86_64-msvc.exe` as "the
command-line tool (**11 subcommands**)". The PEs in the archive were built at
`476b206`, before `randbytes` was added, so the shipped CLI has ten
subcommands and no `randbytes` (I confirmed by byte-identity with the pre-fix
blob and by absence of the string in all three images). Nothing else in the
archive is inconsistent with the binaries, and every mandatory label is present
and correct, so this is a content-staleness nit, not a labelling or compliance
defect. Fix by rebuilding the PEs at the current commit, or by having the README
say which revision the archive carries and which subcommands that revision has.

### N3 — INFORMATIONAL — `DELIVERABLES.md` undercounts the helper scripts

`docs/DELIVERABLES.md:28` says "`scripts/` (41 Python/shell helpers)". The tree
holds **42**: `ls scripts/*.py scripts/*.sh | wc -l` = 42 (`git ls-files scripts`
= 42 as well; the extra directory entries are `__pycache__/` and `vendor`-free).
The WO28 commit updated the neighbouring counts (47→49 Rust files, 68→67 evidence
files) but missed this one, so the inventory is now off by one in the other
direction from D4. One-line fix.

---

## 4. Judgement

**Verdict per finding**

* **D1 — CLOSED.** `omziff randbytes` is real, driven end to end, correctly
  capped, correctly labelled as a byte generator and not a KDF, CSPRNG-only, and
  its caps and refusal semantics match the docs verbatim. DoD item 3 is honestly
  `met`. **Carries new defect N1.**
* **D2 — CLOSED.** Withdrawn figures are gone from row 16, the file that forbids
  quoting them forbids it explicitly, the superseding measurement exists, is a
  real child-level `VmHWM` measurement, and my independent sampler reproduced
  2.67 MiB against the file's 2.7 MiB while the parent held 128 MiB. `TASKS.md:239`
  is corrected and no live doc still publishes the withdrawn numbers.
* **D3 — CLOSED.** 9 dark / 8 light, 17/17 shots re-scored.
* **D4 — CLOSED.** 67 numbered evidence files, `01..67`, no gaps.
* **D5 — CLOSED.** Superseded-binary provenance disclosed on the performance
  rows.
* **D6 — CLOSED.** Reproducibility note present and reproduced by me exactly.
* **DoD tally — CONFIRMED.** 12 rows, 9 met / 1 blocked / 2 partially met, and
  the doc's note about the predecessor's 13-entry miscount is accurate.
* **Packaging — CLOSED** as a packaging deliverable (hashes, identity, PE
  parses, all mandatory labels present), **with N2** (the archive's own README
  describes a revision newer than the binaries it ships).

**Residual risk a user must not rely on**

* **Anything about Windows.** The PEs have never run, are unsigned,
  console-subsystem, and the `cfg(windows)` paths are unbuilt. The **Windows host
  gap remains**: Phase 4 (legacy decryption, seven named unknowns), Phase 6
  (Windows deletion backend) and Phase 11 (Windows execution/signing) all need
  one authorised disposable Windows 11 x64 sandbox, and nothing done on Linux
  changes any of them.
* **`randbytes`'s no-`--force` guard** (N1) — until fixed, do not treat it as
  "will not overwrite"; it will not overwrite *what it saw at check time*, and
  nothing else.
* **Erasure.** `shred` is logical overwrite + unlink; on SSD/flash/CoW/snapshots
  it is not sanitisation. The named-fallback window can leave unauthenticated
  plaintext on a hard kill (reproduced here: 1 MiB of plaintext left behind under
  `--temp-mode named`). `--verify` is a logical read-back.
* **Omziff compatibility.** None, in any direction. The `omsf`/`oapx` formats
  are the project's own and their integrity is unkeyed SHA-256.
* **Memory-error detection.** Fuzzing ran with `--sanitizer none`; ASan cannot
  initialise on this 39-bit-VA kernel. Panics/aborts/hangs/OOM are covered; a
  silent out-of-bounds or use-after-free is not.
* **Throughput figures.** Single runs on a microSD-rooted Pi with visible load
  sensitivity (my sha256 re-run: 19.70 MiB/s vs the recorded 143.25 MiB/s). Use
  them as order-of-magnitude only.

**One-line verdict**

**The project is honestly complete within its documented limits** — D1 is
genuinely closed by a real implementation, D2–D6 are all fixed and independently
reproduced, the DoD tally is now accurate at 9 met / 1 blocked / 2 partially met,
and the verification set reproduces exactly on the final commit; the remaining
work is one MEDIUM defect in the new `randbytes` no-`--force` guard (N1, silent
clobber of a target created after the check), one stale label inside the portable
ZIP (N2), and the unchanged, correctly-declared Windows host gap that blocks
legacy decryption, the Windows deletion backend and Windows packaging.

---

## 5. Writes made (scope compliance)

* **In the repository:** `docs/security/12_final_reverification.md` (this file) only.
* **Git-ignored scratch under `target/wo30-review/`** (created, not committed):
  `tests.log`, `ignored.log`, `fmt.log`, `clippy.log`, `build.log`,
  `acceptance.log`, `audit.log`, `shots.log`, `probe.py`/`probe.log`,
  `remaining.py`/`remaining.log`, `final_checks.py`/`final-checks.log`,
  `clobber_repro.py`/`clobber.log`, `named_kill.py`/`named-kill.log`,
  `doc-sweep.log`, `pe-cli.log`, `pe-gui.log`, `randbytes-help.txt`,
  `extract/`, `perf/`, `named-kill/`, `clobber-*/`, `tmp/`.
  `git status --short` is clean at the end of the review.
* **Side effect:** the `randbytes` and clobber experiments created fixtures under
  the git-ignored `target/` only. Nothing outside the repository was written and
  no user data was touched. The release binary was rebuilt through the documented
  `CARGO_HOME` path and carries the documented hash.
