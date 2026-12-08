# Independent review — Phase 9 GUI, `omsf` split/merge, and `docs/COMPARISON.md`

**Reviewer:** fable-bot (independent verification lane) · **Work order:** 21
**Workdir:** `<repo>` · **Reviewed tree:** `36c84a9` (`git status` clean at review start and end)
**Host:** Raspberry Pi 4 Model B Rev 1.4, aarch64, 4 cores, 3.7 GiB RAM, ext4 microSD root
(`/tmp` is tmpfs), rustc/cargo 1.85.1, live Wayland session `wayland-0` on a headless
wlroots output (1920x1080), unprivileged user.

Everything below was re-run on this host from the artifacts. Where a claim could not be
settled here it is marked **UNVERIFIABLE**, with the reason. My own captures and scripts are
referenced by absolute path; nothing in the repository was modified except this file.

---

## Findings — highest severity first

### F1 — MEDIUM — `COMPARISON.md` row 11 points at screenshots that show a *different* (6-pane) build

**Claim:** `docs/COMPARISON.md:56` — "A modern `eframe`/`egui` … desktop app with a navigation
sidebar and **7 panes**: Encrypt, Decrypt, Password, Hash, Shredder, **Split / Merge**,
Settings… rendered and screenshotted on this host's live Wayland session — 13 captures in
`docs/evidence/gui/`".

**Evidence that refutes the citation:** every committed screenshot shows **six** sidebar
entries and **no `Split / Merge`**. Zoom of the sidebar region `[0,55,200,400]` of
`docs/evidence/gui/dark_encrypt.png` and `dark_settings.png` (read directly, both):

```
(6 entries, top to bottom)
Encrypt   <- selected
Decrypt
Password
Hash
Shredder
Settings
--- theme ---
System / Dark / Light
```

This is corroborated by git: the PNGs were added in `c94747d` (Phase 9) and **never modified
since** (`git log --name-status -- docs/evidence/gui/`), and at that commit the GUI had no
Split/Merge pane (`git show c94747d:crates/omziff-gui/src/app.rs` → `Pane::ALL: [(…); 6]`,
no `Pane::SplitMerge` variant). The `Split / Merge` pane landed in `36c84a9` (Phase 12).

**Consequence:** the Phase 12 deliverable (a new GUI pane) has **no committed screenshot**, and
row 11's evidence pointer silently overstates what the committed evidence shows — the same
"doc cites evidence that does not support it" pattern this project has been bitten by twice.
It is not a fabrication (the pane is real; I captured it: see below), it is a bad citation.

**Reproduction / replacement evidence:**
`<home>/.hermes/profiles/fable-bot/cache/scratch/shots/fb_dark_splitmerge.png` — my own
`grim` capture of the Phase 12 binary with `--pane splitmerge --theme dark`, showing the
Split / Merge pane and a 7-entry sidebar.

**Fix:** re-run `scripts/gui_capture.sh` against the Phase 12 binary, commit a `dark_splitmerge`
(and optionally `light_splitmerge`) capture, and update the evidence README and row 11.

---

### F2 — MEDIUM — the peak-RSS figures in `perf.txt` / `COMPARISON.md` row 16 are a measurement artifact

**Claim:** `docs/COMPARISON.md:61` (row 16) — "Measured peak RSS on this host (`os.wait4`
`ru_maxrss`): **≈10 MiB** for hashing and for split/merge … **≈67 MiB** for encrypt/decrypt".
The harness asserts its own validity: `scripts/measure_perf.py:4-7` — "*Peak RSS comes from
`os.wait4()`'s `ru_maxrss` … for the specific child, so it is the process's own high-water
mark, not an accumulation*".

**Defect.** `measure_perf.py:22-35` uses `os.posix_spawn` + `os.wait4`. On Linux
`posix_spawn` is `clone(CLONE_VM|CLONE_VFORK)` + `exec`, so the child *shares the parent's
address space until exec*; `ru_maxrss` is a high-water mark for the whole child lifetime, so
the Python interpreter's resident set at spawn is baked into every number. The docstring's
claim is false as implemented.

**Reproduction (control test, `<home>/.hermes/profiles/fable-bot/cache/scratch/rss_control.py`):**

```
parent RSS before any allocation : 7912 KiB
child /bin/true                  : ru_maxrss=8464 KiB exit=0
parent RSS after 256 MiB alloc   : 270460 KiB
child /bin/true (after alloc)    : ru_maxrss=270636 KiB exit=0
child sha256sum p256.bin         : ru_maxrss=270636 KiB exit=0   <-- ~5 MiB streaming process
```

A child that cannot possibly use 266 MiB reports 266 MiB. Running the repository's own script
unchanged on this host (`scripts/measure_perf.py target/release/omziff <scratch>`) reports
**`peak RSS 266.0 MiB` for all seven measurements**, including `hash sha256`:

```
hash sha256: 6.84 s    37.41 MiB/s  peak RSS 266.0 MiB  exit 0
hash sha512: 1.27 s   200.90 MiB/s  peak RSS 266.0 MiB  exit 0
encrypt:     6.36 s    10.06 MiB/s  peak RSS 266.0 MiB  exit 0
split:      22.47 s    11.40 MiB/s  peak RSS 266.0 MiB  exit 0
```

**Consequence.** In the committed run the test files already existed, so the parent never
allocated its 256 MiB buffer and the reported floor (10.1–10.6 MiB) is essentially the Python
interpreter's own RSS — i.e. **indistinguishable from measuring nothing**. The encrypt figure
(66.6 MiB) is a floor plus the Argon2id working set, not a high-water mark of the tool.
Row 16's numbers, and the `PROGRESS.md` "Phase 12 — measured performance" block that repeats
them, cannot be supported by this harness.

**Scope note:** wall-clock throughput is *not* affected (`time.monotonic` is correct); only the
RSS column is. See "Confirmed" C9 for the throughput reproduction.

**Fix:** measure peak RSS with a real `fork`+`exec` (or `/usr/bin/time -v`, or poll
`/proc/<pid>/status` `VmHWM`), then re-state row 16; at minimum label the current figures as
contaminated.

---

### F3 — MEDIUM — the GUI encrypts with an **empty password**, which the CLI refuses

**Claim (implicit):** `COMPARISON.md:56` — "Every control is wired to a real core function";
`TASKS.md` Phase 9 lists the Encrypt pane as mirroring "the CLI's overwrite guard, size
pre-checks, `--allow-kdf-cost` and `--allow-low-disk` policies". The CLI's password policy is
*not* mirrored.

**Evidence.**
* The CLI refuses an empty password in both paths: `crates/omziff-cli/src/password.rs:31-32`
  (`"password file … is empty"`) and `:61-62` (`"password must not be empty"`); observed live:
  `omziff encrypt --password-file <empty file> …` → `error: password file … is empty`, rc=1.
* The GUI takes the password straight from a text field with no emptiness check:
  `crates/omziff-gui/src/app.rs:317` (`Zeroizing::new(self.enc_pw.clone().into_bytes())`) →
  `crates/omziff-gui/src/logic.rs:491` `spawn_encrypt` (no validation).
* Observed: launching the GUI's own Encrypt pane —
  `omziff-gui --pane encrypt --autostart encrypt:/tmp/fb-gui-e2e/src.bin` — wrote a real
  container `src.bin.omziff` (300160 bytes, `m=65536 t=3 p=4`), which I then decrypted with an
  independent OpenSSL/Python implementation using the **empty** password: `INTEROP PASS`.
  (Script: `…/scratch/gui_e2e.sh`.)

**Severity rationale.** This is not a bypass of an authentication guarantee (the container is a
proper AEAD container; the weakness is the user's password choice), but it *is* a divergence
from the CLI's model in the one pane that handles the highest-value secret, and it is a
silently weak default reachable by pressing one button.

**Fix:** mirror the CLI guard in the Encrypt pane (refuse an empty password, as the CLI does),
or make the divergence explicit in `COMPARISON.md` and the pane text.

---

### F4 — LOW — `docs/evidence/gui/README.md` misquotes its own screenshot

`docs/evidence/gui/README.md:53` says the mid-operation hash shot proves "progress bar at
**17%**, **29097804** / 168504712 bytes". The committed image reads **16%** and
**27983872** / 168504712 bytes (read from a pixel crop of the status bar of
`docs/evidence/gui/dark_hash_progress.png` at `[180,1035,800,1078]`). The rest of that row
(file, algorithm, Cancel button, in-flight state) is accurate — the file really is
`/usr/lib/firefox/libxul.so`, whose size I confirmed is exactly 168,504,712 bytes.

**Fix:** correct the two numbers, or regenerate and re-read the shot.

---

### F5 — LOW — two numeric ranges in `COMPARISON.md` are attributed to the DFM but are not in the DFM evidence

Rows 3 and 4 (`docs/COMPARISON.md:48`, `:49`) state "length `SpinEdit1` 3–20" and
"`SpinEdit2` 2–25 'Number of Shreds:'", citing `[DFM][strings]`.
`docs/reverse_engineering/evidence/64_dfm_main_form.txt` records only
`<indent><class>: <name> [caption]` — it contains `TSpinEdit: SpinEdit1` / `SpinEdit2` with no
`MinValue`/`MaxValue`, and `grep -ri 'minvalue\|maxvalue' docs/reverse_engineering/evidence/`
returns nothing (the only `MinValue` occurrences in the tree are raw binary strings in the
ignored `vendor/omziff/analysis/strings.txt`). The values actually live in
`docs/reverse_engineering/07_formats_and_features.md:148-149`, which cites no evidence file of
its own for the properties.

The 3–20 range is independently corroborated by the bundled readme ("between 3 and 20
characters in length"); the 2–25 range is corroborated by nothing I can reach.

**Fix:** commit the raw DFM property dump as an evidence file (or cite RE-07 §4 explicitly and
record the extraction command), so the two numbers have a trail.

---

### F6 — LOW — `scripts/gui_capture.sh` can publish a screenshot of the **wrong surface** and still print PASS

`gui_capture.sh:75-91` checks only that the GUI process is alive, then `grim` grabs the whole
1920x1080 output. There is no assertion that the captured pixels are the omziff window.

**Observation (once; not reproduced on repeat).** In my first clean re-run of the committed
script (same binary, same args, output redirected out of the repo) the *first* shot raced and
captured the user's desktop — an Obsidian window and wallpaper — while the script printed
`PASS dark_encrypt`. I confirmed it by eye at the time (sidebar/pane absent, wallpaper and
another application visible), and the pixel comparison against the committed image showed only
3.32 % identical pixels with 83.96 % differing by >8 levels, versus 99.8 % for every other file
in the same run. The run immediately before it had just written a 300 MiB container with the
CLI, so the compositor had not yet mapped the window when `WAIT=3.5 s` expired. Two further
full runs (including the final one recorded in C3) **did not reproduce it**: all 13 shots were
99.4–99.85 % identical to the committed ones. The bad artifact was therefore overwritten and is
no longer on disk; the finding rests on the live inspection above, not on a retained file.

**Consequence:** the harness cannot distinguish a good capture from a bad one. The committed set
is *not* affected (C3), but a future regeneration could silently commit a desktop screenshot.

**Fix:** after the grab, assert the omziff window is mapped/foreground (or that the grab
contains the expected title bar) before declaring `PASS`; retry or fail otherwise. A cheap check
is to compare a known pixel region or to require the window title from the compositor.

---

### F7 — LOW (observation, no action required) — the Decrypt pane's policy sentence reads as the inverse of its checkboxes

`crates/omziff-gui/src/app.rs:986-992` prints "Both policies default **ON**, exactly as in the
CLI", immediately above two checkboxes that default **unchecked** and *disable* the policies
(`logic.rs:702-712`: `KDF_COST_LIMITS::DEFAULT` when `allow_kdf_cost == false`;
`enforce_free_space: !allow_low_disk`). The behaviour is correct and matches the CLI (the
protections are on by default; the checkbox is the `--allow-*` override), and the evidence
README describes them correctly as "checkboxes, defaulting off" — only the sentence invites
misreading.

---

## Confirmed — independent reproductions of the claims that hold up

**C1 — The GUI is real and renders.** I launched `target/debug/omziff-gui` on the live
`wayland-0` session and took my own captures (never reusing the committed ones):
`…/scratch/shots/fb_dark_settings.png`, `fb_light_settings.png`, `fb_dark_shredder.png`,
`fb_dark_splitmerge.png`, `fb_light_encrypt.png`, `fb_system_theme.png`. Real window
("omziff — modern file encryption"), sidebar + pane + status bar, non-blank, no error surface.
`--pane` / `--theme` / `--autostart` behave as documented in `crates/omziff-gui/src/main.rs`.

**C2 — Pane wiring is real, not decoration.** Three-plus panes driven end-to-end:
* *Encrypt*: the GUI's own worker (`--autostart encrypt:…`, empty password) produced
  `src.bin.omziff`; `scripts/interop_check_python.py` (OpenSSL Argon2id + OpenSSL AEAD, not
  RustCrypto) decrypted all 5 chunks, consumed 300160/300160 bytes exactly, and matched the
  plaintext → `VERDICT: INTEROP PASS`.
* *Decrypt*: the GUI recovered that container to a file byte-identical to the original
  (`sha256 7c083179c84d695109f940afd6e79834bf4a0e6fd51c6f94370f594da64c1d86`, `cmp` clean).
* *Hash*: the GUI's digest `bdfe0c04480ea93210514925b9b05268e8b38fba91f7f95c3bf3e9bc825fecd6`
  for a 123456-byte file equals `sha256sum` on the same file, character for character
  (`…/scratch/shots/fb_hash.png`).
* *Password*: 24 chars from the "alnum + symbols" set, strength "very strong", "≈ 155.0 bits
  (88-symbol set)" — consistent with `build_alphabet(AlnumSymbols)` = 62 + 26 = 88 symbols and
  24·log2(88) = 155.03 (`…/scratch/shots/fb_genpass.png`).

**C3 — The committed screenshots are consistent with what I see.** I re-ran the committed
generator (`scripts/gui_capture.sh`, `OUT` redirected out of the repo) three times → 13/13
`PASS` → `CAPTURE PASS` each time; the final set is in `…/scratch/capture_out/`, and the
comparison output is saved at `…/scratch/capture_out/comparison.txt`. Pixel comparison against
the committed images (`…/scratch/cmp_shots.py`): **all 13 are 99.4–99.85 % pixel-identical**,
the differences being the title-bar clock and small state changes. Same layout, same theme set,
same 1920x1080 output. (A mid-flight hash shot is inherently variable: in my first run
`light_hash_progress` matched at 96.7 % because the progress bar and byte counters had advanced
to a different value; the same shot matched at 99.8 % in the final run.) This also confirms F1:
the committed sidebar is identical to my 7-entry capture *except* for the one-row band, which is
why the files still match at >99 %.

**C4 — Themes are real and system detection reads something live.** Dark and Light render as
genuinely different egui themes (captures above), and `detect_system_theme()` really executes
`gsettings get org.gnome.desktop.interface color-scheme` and prints the raw value. Proof it is
not hard-coded: with a shim `gsettings` on `PATH` that returns `'prefer-light'`
(`…/scratch/theme_probe.sh`), the Settings pane reports
`• system preference: light — gsettings org.gnome.desktop.interface color-scheme = 'prefer-light'`,
`Effective theme: light`, and the window renders light
(`…/scratch/shots/fb_system_theme_shim.png`); with the real `gsettings`
(`'default'`) it reports "not reported" and falls back to dark — matching
`docs/evidence/gui/README.md:59-72` exactly.

**C5 — The shredder preserves the Phase 6 rails, and the GUI adds no bypass.**
The core rails all bite when driven through the CLI the GUI calls
(`…/scratch/shred_rails.sh`; JSONL `"outcome":"refused"`, rc=1 in every refusal):

| attempt | result |
|---|---|
| target outside the allowed root (`../`) | refused |
| protected target `/etc/passwd` | refused |
| symlink inside the root → outside canary | refused; canary intact |
| symlink inside the root → `/etc/passwd` | refused; `/etc/passwd` intact |
| destructive without `--yes` | refused ("destructive actions require explicit --yes") |
| deny-listed target | refused |
| directory without `--recursive` | refused |
| the allowed root itself as a target | refused |
| allowed root `/` | refused ("allowed root is protected or contains a link/alias") |
| legitimate `--yes` delete inside a private temp root | deleted; canary, `keep.txt` and `/etc/passwd` untouched |

The GUI reaches the same policy through `omziff_files::shred::run`
(`crates/omziff-gui/src/logic.rs:802-858`) with `Options` built field-for-field from the UI, and
`app.rs:405-450` pre-enforces the mandatory allowed root, dry-run default and the destructive
confirmation; `shred.rs:163-165` rejects `!dry_run && !confirmed` in the core as well. The
built-in deny list is read from `shred::PROTECTED_PREFIXES`/`PROTECTED_EXACT` rather than copied
(`app.rs:1189-1197`), so it cannot drift. **No rail is dropped.** Caveat: this is
code-and-shared-core verification, not a driven-click verification (see UNVERIFIABLE).

**C6 — No secret reaches disk; "recent operations" is memory-only.** `RecentOp`
(`logic.rs:366-378`) has fields `when_unix_ms, op, target, summary, ok` only — no place for a
password or key; the genpass target is `—`. The GUI crate performs **no** filesystem writes
outside its unit tests (`grep` for `File::create|OpenOptions|fs::write` in
`crates/omziff-gui/src/` matches only `#[cfg(test)]` code), it has no serde/persistence
dependency, and running it created **no** state under `~/.local/share`, `~/.config` or
`~/.cache` (checked before/after). There is nothing on disk to inspect because nothing is
persisted.

**C7 — Cancellation leaves no output (mechanism confirmed; button not clickable here).**
* `logic::tests::cancel_leaves_no_output` and `logic::tests::cancelled_merge_leaves_no_output`
  pass in my own `cargo test` run; the Cancel button calls exactly `job.cancel()` →
  `JobControl::cancel()` → `CancelReader` returning `ErrorKind::Other` (deliberately not
  `Interrupted`, `logic.rs:245-262`), which propagates out of the core's atomic write path.
* Process-level: `SIGKILL` mid-encrypt (268 MiB input, killed at 4 s, well inside the write
  phase) left **no** container at the output path and **no** leftover temp file in the directory
  (`…/scratch/perf_kill.sh`) — the `TempMode::Auto` `O_TMPFILE` path behaved as documented.
* The UI reports cancellation honestly rather than as success: `JobOutcome::cancelled` →
  "… cancelled — no output was written", and `RecentOps::record` stores the summary
  `"cancelled"` with `ok: false` (`logic.rs:352-361`, `:406-412`).

**C8 — Split/merge correctness: every case the work order named.** Independent CLI-driven
matrix (`…/scratch/split_matrix.sh`, 22/22 pass):
* Round-trip at boundaries: 0, 1, 63, 64, 65, 127, 128, 129, 4096, 1048576, 1048577 bytes with
  a 64-byte part size, all byte-exact (0-byte input → manifest with 0 parts → empty file back).
* Every tamper case fails rc=1 with **no output file** and names the offending part:
  tampered part (`part 3 failed verification`), missing part (`missing part 3`), extra part
  (`unexpected extra part 99`), duplicate index `.part1` + `.part001` (`duplicate part 1`),
  reordered parts (`part 1 failed verification`), manifest `whole-sha256` zeroed, manifest
  `size` 5000→4999, manifest `part-count` 5→4, a `part` digest replaced, an appended unknown
  field, and a part one byte too long (`part 1 length mismatch: manifest says 1024, file has 1025`).
* **Checks run before publishing:** in `merge_file_with` (`crates/omziff-files/src/split.rs:482-555`)
  the output goes to `TempOutput` and is only `commit`ted after the whole-file digest matches;
  an early return drops the temp file. Confirmed by observation (no output file exists after any
  failure) and by reading the control flow. The `omsf` doc's §3 statement is accurate.

**C9 — The gates and evidence numbers reproduce.**
* `cargo test --workspace` (my own run): **171 passed, 0 failed, 3 ignored**, exit 0 — exactly
  the number `COMPARISON.md:35` claims; `tests/split.rs` = 14, `omziff_gui` lib = 20.
* Interop: I ran `scripts/interop_check_python.py` myself against fresh containers for **both**
  ciphers → `INTEROP PASS` twice (AES-256-GCM and XChaCha20-Poly1305), consuming
  100124/100124 and 100124/100124 bytes exactly.
* Sizes: `target/release/omziff` = **2,108,032 bytes** (row 15 claim exact);
  `vendor/omziff/original/Omziff.exe` = **424,960 bytes** with SHA-256
  `780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7` (row 15 claim exact).
* Throughput (row 14): with a warm page cache I measure **sha256 142.98 / sha512 216.26 /
  blake3 344.44 MiB/s** vs the documented **145.26 / 219.33 / 347.87** — reproduced within ~2 %
  (`…/scratch/throughput.sh`). The numbers are strongly page-cache sensitive: the first
  cold/dirty pass gave 96 MiB/s (sha256) and, in my first scripted run, 37 MiB/s. That is a
  property of the measurement, not a documentation error — but it means these figures should
  always be quoted with the cache state, or repeated and reported as a range.

**C10 — The docs do not claim `.oss`/`.omf` compatibility, and the clean-room reuse is
disclosed consistently.** Checked every place the legacy split format appears:
`docs/COMPARISON.md:50` ("**This is our own format — it is not compatible with `.oss`/`.omf`**"),
`:55` (row 10, no legacy compatibility claimed), `:76` (not-reproduced table),
`docs/security/10_split_merge_format.md:7-26` (its own format; *nothing* of the legacy bytes,
strings or layout reused; the only legacy input is the measured fact that a plain-text manifest
naming the parts is a workable design — consistent with
`docs/security/01_legal_and_clean_room.md:8`, which permits "measured behavior/format facts"),
`README.md` ("not file-format compatible with it"), and
`docs/feature_matrix.md:81-88`, whose Phase 12 note explicitly records that the legacy
read-compatibility half of its row-44/45 "B" classification **is not implemented and is not
claimed**. No interoperability claim survives anywhere.

**C11 — The comparison's "original Omziff" column mostly does cite real evidence.** I resolved
the cited sources and spot-checked the tokens, not just the file existence:
`vendor/omziff/original/readme.txt` (ALGORITHMS table labelled "implemented in omziff
v0.0.8.5", speeds "on a P200MMX running under the Delphi4 IDE", DoD 5220.22-M shred claim,
"between 3 and 20 characters", "only been tested on Windows XP", `.oss`/`.omf` + "Do not modify
or delete it!"), `evidence/64_dfm_main_form.txt` (`CPassphraseBox` caption
"Enter Passphrase/Password (optional)", `ListView1`, `SpinEdit2`, `Button1 '&Shred!'`,
`StatusBar1`, `DecoyEdit`/`BtnDecoy`, `JvFilenameEdit1/2`/`Button3`, `SecureRandomBtn`
'&Create' with the "Maximum No. of Bytes" label, the 7 `TTabSheet`s, the ten `TDCP_*`
components incl. `TDCP_sha1`/`TDCP_haval`/`TDCP_rmd160`), `evidence/63_feature_strings.txt`,
and `docs/reverse_engineering/07_formats_and_features.md` §1 (5-line `.omf`, marker, line
indices 3/4, `FileSegmentSize_KB × 1024`, `.oss` naming). Marketing is reported as the readme's
claim, never as observed behaviour.

**C12 — The v0.0.8.5 readme table is handled correctly.** `COMPARISON.md:46` flags the readme's
`ALGORITHMS` table as explicitly v0.0.8.5 and wrong for this v3.3 binary, and it is *not* used
as the algorithm list; the linked-cipher list is taken from the DFM/PACKAGEINFO set, with
"medium confidence" stated for the combo contents. Verified against the readme text.

**C13 — The "not reproduced / not verified" section is genuine and covers all four required
items** (`COMPARISON.md:71-81`): decoy generation, file appending, legacy decryption (blocked),
legacy `.oss`/`.omf` interoperability, Windows execution/packaging, the original's cipher
selection/mode/IV/KDF/RNG/padding, the DoD overwrite claim, and Omziff's performance/memory. No
Omziff interoperability is asserted anywhere in the document.

**C14 — The CLI exit-code contract is real** (`--help`: 1 structural/IO, 2 authentication, 3
reader-policy refusal); observed rc=1 for structural/IO refusals throughout my matrix, and the
committed acceptance log records rc=2 for wrong-password and tampered-ciphertext with no output.

---

## Verdicts

| deliverable | verdict | single most important fix |
|---|---|---|
| **Phase 9 desktop GUI** (`crates/omziff-gui`) | **sound-with-caveats** | Enforce the CLI's non-empty-password rule in the Encrypt pane (F3) — it is the only place the GUI is a *weaker* path than the CLI. |
| **GUI screenshot evidence** (`docs/evidence/gui/`, `scripts/gui_capture.sh`) | **sound-with-caveats** | Add a committed Split / Merge capture and refresh the README so the evidence matches the shipped 7-pane build (F1); harden the harness against wrong-surface grabs (F6). |
| **`omsf` v1 split/merge core + format doc** | **sound** | None required. Optional: commit the raw DFM property dump so the two `SpinEdit` ranges cited by the comparison have a trail (F5). |
| **`docs/COMPARISON.md`** | **overstated (in two cells)** | Replace or re-measure the row-16 peak-RSS figures — the current numbers are a harness artifact, and repeating them in `PROGRESS.md` doubles the exposure (F2). |

No deliverable is **unsafe**: the shredder rails hold, decryption is atomic, and the merge path
verifies before publishing.

---

## What I could not test (stated plainly)

* **Windows — nothing.** No Windows, no Wine, no x86 execution environment on this host. Rows
  13 and 11's Explorer/reparse-point items, all `cfg(windows)` code paths, and the Phase 11
  packaging claims are **UNVERIFIABLE** here. I did not attempt them and I do not pass them.
* **No root.** Unprivileged user only. Shred behaviour that depends on privilege (mount
  crossings, `O_NOATIME`-owned enumeration failing closed, deletion inside `/var`, `/run`, etc.)
  is untested; I tested the refusal paths, which are the ones the work order asked about.
* **I could not drive the GUI with synthetic input.** `xdotool`, `wtype`, `ydotool` and Python
  `Xlib` are all absent, and the `computer_use` driver cannot reach this session
  (`list_windows` → empty; `capture` → "neither $DISPLAY … nor $WAYLAND_DISPLAY is set" inside
  the driver process). Consequences: the **Cancel button** was verified through the identical
  code path it triggers plus process-level kill tests, not by clicking; the **Ctrl+1..7 /
  Ctrl+Enter / Ctrl+T** shortcuts are code-read only; typing into the path fields, the
  **GUI Shredder pane** and the **GUI Split / Merge pane** were verified by reading their
  handlers and the crate's headless `logic` tests, not by driving the widgets. The GUI's own
  `--autostart` and `--pane` options were used extensively (all of C1/C2/C4).
* **GUI timing races** are inherent: a mid-operation screenshot can land before the window
  maps (F6 is exactly that). The committed mid-flight shots are genuine but not deterministic.
* **`b3sum` is not installed**, so BLAKE3 has no independent cross-check here; I compared
  against the crate's own known-answer tests only.
* **Page-cache control.** I cannot drop caches without root, so all throughput figures above
  are described with their cache state; treat single-shot numbers on this host as ±2–4×.
* **Read-only.** I did not modify any implementation artifact; the repository is clean apart
  from this file. Temporary work lives under
  `<home>/.hermes/profiles/fable-bot/cache/scratch/` (see the artifact index below).

---

## Artifact index (my own evidence)

| path | what it is |
|---|---|
| `…/scratch/shots/fb_*.png` | my `grim` captures: dark/light settings, dark shredder, **dark split-merge**, light encrypt, hash, genpass, system-theme, and the fake-`gsettings` light render |
| `…/scratch/capture_out/*.png`, `comparison.txt` | my clean re-run of the committed `scripts/gui_capture.sh` (13 shots, `CAPTURE PASS`) and the committed-vs-fresh pixel diff |
| `…/scratch/gui_e2e.sh` | GUI-encrypt → independent interop check → GUI-decrypt round trip |
| `…/scratch/split_matrix.sh` | 11 boundary round-trips + 11 tamper cases |
| `…/scratch/shred_rails.sh` | the 11-case shredder rail matrix |
| `…/scratch/perf_kill.sh` | SIGKILL-mid-encrypt "no partial output" test |
| `…/scratch/throughput.sh`, `…/scratch/perf/` | warm/cold throughput repeats |
| `…/scratch/rss_control.py` | proves `measure_perf.py`'s RSS metric is baseline-contaminated (F2) |
| `…/scratch/theme_probe.sh`, `cmp_shots.py`, `png_meta.py` | live system-theme probe; committed-vs-fresh pixel diff; PNG metadata check |
| `/tmp/fb-cargo-test.txt` | my own `cargo test --workspace` output (171/0/3) |
