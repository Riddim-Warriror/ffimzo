# Phase 12 — Omziff (original) vs ffimzo

A comparison along every axis the brief lists. **This is not a claim of
interoperability or of parity.** Two rules govern every cell:

* **Original column:** every value cites where it came from — the bundled
  `readme.txt`, the recovered DFM form, `strings`, a `PACKAGEINFO`/code read, or
  the literal `unknown — not recovered`. The readme's marketing is reported *as
  the readme's claim*, never as observed behaviour, and its `ALGORITHMS` table
  (labelled **v0.0.8.5**) is **wrong for this v3.3 binary** and is not used as
  the algorithm list.
* **Modern column:** every value is something this repository actually does and
  can point at a file or a test for.

The original binary was **never executed**: this host has no Windows, Wine or
x86 execution environment, and execution is out of scope for the static phases
(see `TASKS.md`, `docs/security/01_legal_and_clean_room.md`). There are therefore
**no runtime observations** of Omziff, and everything that needs one is marked
`unknown — not recovered`.

### Source legend

| token | source |
|---|---|
| `[readme]` | `vendor/omziff/original/readme.txt` (also `docs/reverse_engineering/evidence/25_readme.txt`) |
| `[DFM]` | `docs/reverse_engineering/evidence/64_dfm_main_form.txt` (recovered main-form DFM) |
| `[DFM-ranges]` | `docs/security/evidence/wo23/dfm-ranges.txt` (raw spin-edit properties; reproduce with `env -u PYTHONPATH .venv/bin/python scripts/dfm_ranges.py`) |
| `[strings]` | `docs/reverse_engineering/evidence/63_feature_strings.txt` |
| `[code]` | `docs/reverse_engineering/evidence/65_split_join_code.txt` (recovered split/join code) |
| `[RE-06]` | `docs/reverse_engineering/06_crypto_identification.md` |
| `[RE-07]` | `docs/reverse_engineering/07_formats_and_features.md` |
| `[matrix]` | `docs/feature_matrix.md` |
| `[P1]` | `docs/reverse_engineering/01_static_analysis.md` |
| `[hashes]` | `docs/reverse_engineering/evidence/35_hashes.txt`, `38_cross_mirror.txt` |

Modern-side evidence is exercised by `cargo test --workspace` (**228 passed, 0
failed, 3 ignored**), `scripts/cli_acceptance.sh` (**16/16**),
`scripts/interop_check_python.py` (both ciphers **INTEROP PASS**), and the
performance run in `docs/security/evidence/phase12/perf.txt`; the counts are
re-measured on the final tree in `docs/security/evidence/final/` (and previously
in `docs/security/evidence/wo25b/`).

---

## The comparison

| # | Axis | Original Omziff 3.3 | ffimzo |
|---|---|---|---|
| 1 | **Encryption algorithms** | The **linked** cipher set is 7 DCPcrypt block ciphers (Blowfish, CAST-128, GOST, IDEA, Misty1, Rijndael/AES, Twofish) + 3 hashes (SHA-1, HAVAL, RIPEMD-160), evidenced by the DFM component list, the `PACKAGEINFO` units and the cipher error strings `[DFM][RE-06]`. The combo box contents are **not** recovered (medium confidence). The readme `[readme]` lists **different** ciphers (incl. CAST256, MARS, RC2, RC5, RC6) — but that table is explicitly **v0.0.8.5** and is wrong for this binary `[RE-06] §0`. Which cipher runs, and the mode, is `unknown — not recovered`. | Two authenticated ciphers, selected per file: **AES-256-GCM** (NIST SP 800-38D) and **XChaCha20-Poly1305** (draft-irtf-cfrg-xchacha-03). Selected with `--cipher`/the GUI; written into the header. `crates/ffimzo-crypto/src/aead.rs`, `crates/ffimzo-core/src/algorithm.rs`; tested end-to-end in `crates/ffimzo-files/tests/roundtrip.rs`, `kat.rs`, and interop-checked against OpenSSL. |
| 2 | **Cryptographic security** | Unauthenticated legacy block ciphers. **No integrity/authentication, mode, IV, padding, salt or KDF is evidenced** `[RE-06] §4`; the passphrase is optional in the UI `[DFM]` (TabEncrypt `CPassphraseBox` "optional"). A wrong passphrase yields "Incorrect passphrase" `[strings]`, implying a check but no authenticated ciphertext. | Always-authenticated AEAD with an **Argon2id** KDF (RFC 9106; unique random salt+nonce per file), a per-chunk tag and a **whole-file final tag** binding the ciphertext stream (truncation/reordering fail). Decryption is **atomic**: no partial or unauthenticated plaintext is ever published. Reader-side policies bound an untrusted header's KDF cost and the output size before any key is derived. Normative spec: `docs/security/03_file_format_v1.md`; threat model: `SECURITY.md`; tests: `robustness.rs`, `adversarial.rs`, `kdf_policy.rs`. |
| 3 | **Password generation** | A generator tab: `SpinEdit1` with length range **3–20** `[DFM-ranges][RE-07] §4`, presets "Numbers && Letters / Only Numbers / Only Letters", a "Reverse" button and Save/Copy `[DFM]`. The range comes from the raw `MinValue`/`MaxValue` property dump, **not** the `[DFM]` control-name list. The bundled readme corroborates "between 3 and 20 characters in length". Readme `[readme]`: "random numbers with irreproduceable patterns" (marketing). **The RNG is not evidenced** `[RE-06] §4`. | OS-CSPRNG generation (uniform sampling, no modulo bias; the F5 mask defect fixed), charset presets incl. symbols, ambiguous-character exclusion, a Shannon entropy estimate (NIST SP 800-63B framing) and a visibility toggle + copy. Lengths are not capped at 20. `crates/ffimzo-cli/src/genpass.rs`, `crates/ffimzo-gui/src/genpass.rs`; tests in both (`every_index_is_reachable_for_alphabet_sizes_2_to_256`). |
| 4 | **File shredding** | A shred tab: `ListView1` (multiple files), `SpinEdit2` with "Number of Shreds:" range **2–25** `[DFM-ranges][RE-07] §4` (raw properties, not the `[DFM]` control list), `Button1 '&Shred!'`, a confirmation string, and a `StatusBar1` `[DFM][strings]`. Readme `[readme]` claims deletion "in correspondence with Department Of Defense Standard number 5220.22-M". **No overwrite or verification evidence** was recovered, and the DoD claim is unvalidated `[matrix]`. | `ffimzo shred`: Linux descriptor-relative, no-link/no-mount traversal; hard-link/special-file refusal; explicit allowed root; dry-run default; `--yes` for destruction; one random pass by default (1..=32 cap); optional synced read-back verify and truncate; JSONL log. States the **NIST SP 800-88 Rev. 2 / SSD caveat in the tool and the GUI** — not a sanitisation guarantee. `crates/ffimzo-files/src/shred*.rs`, `crates/ffimzo-cli/src/shred.rs`; tests `crates/ffimzo-files/tests/shred.rs`, acceptance check 13. |
| 5 | **File splitting** | `.oss` part files + a `.omf` "main file". The **writer and reader were both recovered**: the `.omf` is a 5-line text file (marker `Omziff Main File`; two warning lines; original file name; part count), parts are raw byte slices of `FileSegmentSize_KB × 1024` bytes named by base + 1-based index + `.oss` `[code][RE-07] §1`. No checksum/length metadata was recovered beyond the `.omf` lines `[RE-07] §1.4`. | `ffimzo split`: a plain-text **`omsf` v1** manifest + `.partNNN` files. The manifest records the original name (escaped), size, part size, part count, a **whole-file SHA-256** and a **per-part SHA-256**. Atomic writes; manifest written last; overwrite refused without `--force`; 64-byte part-size floor. **This is our own format — it is not compatible with `.oss`/`.omf`** (see `docs/security/10_split_merge_format.md`). `crates/ffimzo-files/src/split.rs`; tests `crates/ffimzo-files/tests/split.rs` (14), CLI tests, acceptance check 14. |
| 6 | **File hashing** | The DFM hash tab offers the **compiled-in** digests SHA-1, HAVAL (256), RIPEMD-160 `[DFM][RE-06]`; output encoding is `unknown — not recovered` (a `Base64` unit is linked). All three are obsolete/weak by modern standards `[matrix]`. | SHA-256 and SHA-512 (FIPS 180-4) and BLAKE3, streamed (no size limit). `crates/ffimzo-files/src/hash.rs`; known-answer tests `crates/ffimzo-files/tests/hash_kat.rs` + `crates/ffimzo-cli/tests/cli.rs` (`sha256("abc")` constant). |
| 7 | **Random-number generation** | A utils tab with a "Maximum No. of Bytes" field and a button labelled `SecureRandomBtn '&Create'` `[DFM]`. The word "secure" is a **UI string only**; no CSPRNG is evidenced `[RE-06] §4`. Representation/encoding `unknown — not recovered`. | **Delivered** as `ffimzo randbytes` and the GUI Utilities pane's *Random bytes* control: `--bytes N` drawn **only** from the OS CSPRNG (`getrandom`), written to stdout (so it pipes) or to a file **atomically** (temp + `fsync` + no-replace commit; replacing rename only with force), encoded `--hex` / `--base64` / raw, `--count` for several outputs, capped (16 MiB per output, 256 outputs, 1 GiB total), and refusing to clobber without `--force`, including dangling symlinks and concurrent creations (WO31 N1). Force replaces the final directory entry, not its symlink referent; parent directories must be trusted and batches are not transactional. It is a **byte generator, not a key-derivation function** — the `--help` text says so. Sources: `crates/ffimzo-files/src/randbytes.rs`, `crates/ffimzo-cli/src/randbytes.rs`, `crates/ffimzo-gui/src/logic.rs`. (The separate question of the tool's **internal** RNG quality — salts, base nonces, temp names and password generation — is answered in rows 2/3 and by the CSPRNG helpers in `crates/ffimzo-crypto`, not here.) |
| 8 | **Decoy generation** | A utils tab: `DecoyEdit` + `BtnDecoy '&Create!'`, label "Make Decoy Files"; the readme describes creating "a directory full of useless files to obfuscate a hidden, sensitive file" `[DFM][readme]`. Count/name/size policy, content, manifest and any on-disk artifact `unknown — not recovered`. | **Implemented as our own utility** (`ffimzo decoy`, GUI Utilities pane): CSPRNG names/sizes/contents, nothing derived from the target, `O_EXCL` creation so nothing is ever overwritten, whole-plan dry run by default and explicit confirmation to write, bounded (10k files / 64 MiB each / 1 GiB), and a manifest recording every name, size and SHA-256 — written *outside* the directory by default. Stated as **obfuscation, not encryption and not a security control** in `--help`, the GUI pane, `docs/security/14_decoy_generator.md` and the tests; the legacy "throwing others off the trail" framing is not repeated. Source: `crates/ffimzo-files/src/decoy.rs`, `crates/ffimzo-cli/src/decoy.rs`, `crates/ffimzo-files/tests/decoy.rs`. |
| 9 | **File appending** | A utils tab: `JvFilenameEdit1/2` + `Button3 '&Go!'`, label "File Append"; readme: append one file to the end of another. Whether any marker/separator/length is written is `unknown — not recovered` `[matrix]`. | **Implemented as our own format** (`oapx` v1; `ffimzo append`, GUI Utilities pane) — **not** compatibility: the legacy layout was never recovered, and `--help` says so. Original payload untouched at offset 0; one record per append with a 424-byte trailer holding payload length + SHA-256, source name, original-payload length + SHA-256, chain id, contiguous-offset rules and a self-digest, so `--list` verifies the whole chain and `--extract` recovers the original payload or any record after its digest matches. Atomic (anonymous temp + rename, mode preserved); refuses a target it cannot parse (damaged chain, symlink, hard link, read-only). Integrity only — unkeyed SHA-256, no confidentiality. Spec: `docs/security/13_append_format.md`; tests: `crates/ffimzo-files/tests/append.rs` (14). |
| 10 | **Legacy compatibility** | n/a — this is the original. Its encrypted-file format (header/IV/salt/padding/mode/KDF) is **entirely unrecovered**; only the split/join text manifest was recovered, and the RE notes state that `.omf`/`.oss` "is **not** the encrypted-file format and says nothing about ciphertext structure, IVs or keys" `[RE-07] §1.4`, `[matrix]`. | **No legacy compatibility is claimed and none is implemented.** `ffimzo-legacy` is a boundary crate only: `legacy_read_supported() == false`, explicit `NotImplemented`/`BlockedPendingWindowsVectors`. Phase 4 is blocked on **seven named unknowns** (mode, IV derivation/storage, padding, passphrase→key, salt, encrypted-file layout, integrity), each recorded as unknown in `[RE-06] §3–§4` / `[RE-07] §1.4`; the single resolver is known-plaintext vectors from an authorised disposable Windows sandbox. Full list: `TASKS.md` → "Phase 4". |
| 11 | **GUI** | A 7-tab VCL main form (`TabEncrypt/Generator/Shred/Help/Utils/Split/Hash`) with `TDCP_*` components, standard dialogs and frame glyphs `[DFM]`. Layout verified as a recovered DFM (48197/48197 bytes) but **never rendered/executed**. | A modern `eframe`/`egui` (glow/OpenGL-ES) desktop app with a navigation sidebar and **8 panes**: Encrypt, Decrypt, Password, Hash, Shredder, **Split / Merge**, **Utilities** (append records + decoy filler + **random bytes**, the original's `TabUtils`), Settings. Every control is wired to a real core function (no placeholders; the decoy Create button is *disabled* until its confirmation box is ticked, which is the honest default state). `crates/ffimzo-gui`; rendered and screenshotted on this host's live Wayland session — **17 captures** in `docs/evidence/gui/`, including the **Split / Merge** pane in **both themes** (`dark_splitmerge.png` / `light_splitmerge.png`, review finding F1) and the **Utilities** pane in both themes (`dark_utilities.png` / `light_utilities.png`, WO24). The Split / Merge pair was **re-captured in WO24** because WO23's claimed commits of those two files were absent from the tree; all 17 images are re-checked by `scripts/check_committed_shots.py`. Each grab is verified as the app's own surface before it is published (`scripts/gui_capture.sh` + `scripts/gui_shot_check.py`, review finding F6). |
| 12 | **Themes** | VCL controls themed only through the XP common-controls manifest `[DFM][P1]`; dark/light not a feature. | **Dark, Light and System** themes (`Theme::ALL`), with real *detected* system-theme value shown (not asserted) and `Ctrl+T` cycling. `crates/ffimzo-gui/src/logic.rs`, `app.rs`; both themes captured in `docs/evidence/gui/`. |
| 13 | **Windows compatibility** | A native Win32 PE32/i386 Delphi/VCL application, packed (ASPack-family); readme says tested only on Windows XP `[readme][P1]`. | **A cross-compiled Windows artifact now *exists*, but Phase 11 is *not* complete.** Three PE32+ x86-64 executables are packaged under `dist/` (CLI + GUI for `x86_64-pc-windows-msvc`; CLI for `x86_64-pc-windows-gnu`), built on this aarch64 Linux host, plus a **portable ZIP** of the two MSVC executables (WO29). They are **never executed**, **not code-signed** (PE security data directory index 4 parsed = `0/0`), **console subsystem** (including the GUI — no `#![windows_subsystem = "windows"]`), with **Windows GUI behaviour unverified** and **no installer** (the ZIP is a plain archive, not an installer). The Windows-only code paths are **unimplemented and never run** here: the
`cfg(windows)` shred reparse/system-directory guards (the Windows deletion
backend) and any Explorer integration are unbuilt, so only the Linux deletion
backend is built and exercised, and the GUI has only been run on Linux/Wayland —
so this is **not** a Windows compatibility claim. The cross-compiled targets were
`x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`, both produced by
cross-compilation on the aarch64 Linux host; **cross-compiling is not execution**.
See `dist/README.md` and `TASKS.md` → "Phase 11". |
| 14 | **Performance** | Speeds quoted in the readme (`[readme]` `ALGORITHMS`) are for **v0.0.8.5 on a P200MMX under the Delphi 4 IDE** — not this binary, not this hardware, and not measured by us. No benchmark of the v3.3 binary was possible (no execution). | Measured on **this** host (Raspberry Pi, aarch64, 4 cores, Debian 6.18 kernel, microSD root) with `scripts/measure_perf.py` — raw output in `docs/security/evidence/wo28/perf-final.txt`, a fresh run on the **final** build (binary `target/release/ffimzo`, 2,164,336 bytes): SHA-256 **143 MiB/s**, SHA-512 **204 MiB/s**, BLAKE3 **299 MiB/s** on a 256 MiB file; a 64 MiB AES-256-GCM encrypt **7.5 s / 8.6 MiB/s** and decrypt **7.5 s / 8.6 MiB/s** (dominated by the default Argon2id 64 MiB/t=3/p=4 KDF, not the cipher); 256 MiB split/merge **≈11 / ≈10 MiB/s** (I/O-bound on the microSD). **Disclosure:** the earlier `docs/security/evidence/phase12/perf.txt` figures (145/219/348 MiB/s, 13.9 s/6.8 s, 12.8 MiB/s) were measured on the **pre-WO23** binary (2,108,032 bytes) and are **superseded** by this run — they do not describe the shipped build. Throughput is host- and load-sensitive; these are single runs, not an average. |
| 15 | **Executable size** | `Omziff.exe` **424,960 bytes**, SHA-256 `780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7` `[hashes]` — a single packed PE (portable, no installer). | The release CLI binary `ffimzo` is **2,165,304 bytes**, SHA-256 `4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34` (`target/release/ffimzo`, `cargo build --locked --release -p ffimzo-cli`, rustc 1.99.1; `docs/security/evidence/wo31/summary.json`; the earlier WO26 values 2,164,336 / `cfe69c7f…f4671` are in `evidence/final/summary.json`). Both are bit-reproducible only under the pinned `CARGO_HOME` described in `docs/DELIVERABLES.md` §7. These are the **pre-rename** build's figures (path `target/release/omziff` at the time); the WO32b rename changes the name embedded in the binary, so the renamed build is 2,166,008 bytes / SHA-256 `af4e1994…79a6` (`docs/security/evidence/wo32b/summary.json`) — naming only, not a source change. A separate `ffimzo-gui` binary adds the eframe/egui stack (built and run in debug on Linux here; no Linux release GUI binary is delivered). Larger than the original, and expected to be: modern ciphers/KDF (RustCrypto) and a native GUI toolkit are linked in, and the binary is not packed. |
| 16 | **Memory consumption** | `unknown — not recovered` (no execution; no memory evidence exists). | Measured on the **final** build with the fixed sampler (`fork`+`execve`, then the child's own `/proc/<pid>/status` `VmHWM`) — raw output in `docs/security/evidence/wo28/perf-final.txt`: sampled peak RSS **≈2.7 MiB** for hashing and **≈2.8–2.9 MiB** for split/merge (streaming, bounded buffers); **≈66.7 MiB** for encrypt/decrypt — the Argon2id working set (default `m_cost` 64 MiB), as designed. The `phase12/perf.txt` RSS column (**≈10 MiB** / **≈67 MiB**) is **withdrawn**: it measured the Python harness's resident set, not the tool's, and *must not be quoted*. Peak RSS on any other host or build is not established here; the sampler's self-check (a parent-allocation control) is in `docs/security/evidence/wo23/rss-self-check.txt`. |
| 17 | **Portability** | Single standalone EXE, "USB compatible", no dependencies `[readme]`; the original ZIP is EXE + readme only `[RE-07] §2`; author deliberately shipped no shell extension `[matrix]`. Windows-only. | A Cargo workspace with no Python/Electron/browser runtime; the CLI is a single static-ish binary. **Verified on Linux (aarch64)**; the code is portable but only Linux is built/run here. A **portable ZIP of the MSVC executables now exists** (WO29, `dist/omziff-0.1.0-x86_64-msvc-portable.zip`) but it is an archive of never-executed bytes, not a Windows claim — and "portable" means *no install step*, not *statically linked* (the MSVC images import `VCRUNTIME140.dll`). Packing (ASPack-style) is deliberately **not** reproduced. |
| 18 | **Additional features** | Feature set per the recovered DFM/strings (see `[matrix]`): encrypt/decrypt, generator, shred, split/join, hashing, random bytes, decoy, append, in-app popup menus. No progress/cancellation model was recovered. | Beyond the reproduced cores: **chunked streaming** AEAD with real byte progress and **cancellation with no partial output**; **detailed, real error messages** and a documented exit-code contract (1/2/3); a **secret-free recent-operations list**; **keyboard shortcuts** (`Ctrl+1..8`, `Ctrl+Enter`, `Ctrl+T`); `ffimzo info` (header inspection without a password); reader-side **KDF-cost / free-space policies**; cross-implementation **interop checks**. Sources: `crates/ffimzo-cli`, `crates/ffimzo-gui`, `SECURITY.md`, `docs/security/03_file_format_v1.md`. |

---

## Not reproduced / not verified

These are **genuinely missing or unverified**; none is faked.

| item | status | reason |
|---|---|---|
| **Decoy-file generation — the original's behaviour** | not reproduced | The original's count/name/size policy, content and on-disk artifact are `unknown — not recovered`; only the controls and marketing copy exist in evidence. Our implementation is deliberately our own (see row 8) and claims no behavioural parity. |
| **File appending — the original's layout** | not reproduced | Whether the original wrote a marker, separator or length at all is `unknown — not recovered`. Our `oapx` v1 is a different, documented format; no interoperability is claimed in either direction. |
| **Legacy decryption / legacy encrypted-file reading** | **blocked, not attempted** | Seven named unknowns (mode, IV derivation/storage, padding, passphrase→key, salt, encrypted-file layout, integrity), each recorded as unknown by the evidence `[RE-06] §3–§4`, `[RE-07] §1.4`; the one resolver is known-plaintext vectors from an authorised **disposable Windows sandbox**. Precise list: `TASKS.md` → "Phase 4". |
| **Legacy `.oss`/`.omf` interoperability** | **not claimed** | The `omsf` split format is deliberately our own and incompatible; no `.oss`/`.omf` reader/writer is implemented. |
| **Windows execution / Windows packaging** | packaging present (PEs + portable ZIP), execution not done | A cross-compiled PE for the CLI (MSVC + GNU) and the GUI exists under `dist/`, plus a **portable ZIP** of the MSVC pair (WO29), but none of it is **ever executed** — unsigned, console-subsystem and unverified; there is no installer. Phase 11 is **not complete** and no Windows runtime behaviour is claimed. The Windows deletion backend — the `cfg(windows)` shred guards — is **unimplemented** (unbuilt and never run); only the Linux backend is built and exercised. |
| **Omziff's original cipher *selection* and mode/IV/KDF/RNG/padding** | `unknown — not recovered` | Needs execution; no call site, mode constant or vector is recovered `[RE-06] §4`. |
| **Omziff's overwrite effectiveness (DoD 5220.22-M claim)** | unverified | The readme claim could not be tested (no execution); modern media caveats apply regardless `[matrix]`. |
| **Omziff performance / memory** | not measured | The binary was never executed; the readme's speeds are for a different version and machine. |
| **Reverse-engineering of the app in general** | static only | The binary remains partially recovered (ASPack-family packer unidentified; second DFM blob is a signature-only stub) `[RE-07] §3`. |

## Reproduced vs improved vs new vs unsupported

* **Reproduced (existing cores):** file encryption/decryption, password
  generation, file hashing, file shredding, file splitting/merging — each
  reimplemented from scratch on modern primitives, not by porting Omziff code.
* **Improved:** encryption is authenticated (AEAD + Argon2id) instead of
  unauthenticated legacy ciphers; hashing offers SHA-256/SHA-512/BLAKE3 instead
  of SHA-1/HAVAL/RIPEMD-160; the password generator is a real CSPRNG with an
  entropy estimate; shredding states the SSD/NIST limits instead of an
  unvalidated DoD guarantee; splitting gains per-part + whole-file integrity and
  atomic completion.
* **Newly added:** the desktop GUI (8 panes, dark/light/system themes), progress
  and cancellation with no partial output, a documented exit-code contract,
  `info`, secret-free recent operations, keyboard shortcuts, reader-side
  resource policies, and cross-implementation interop checks.
* **Unsupported legacy behaviour:** reading Omziff's encrypted files and its
  `.oss`/`.omf` split format; decoy generation; file appending — see the table
  above. In addition, the following **class-C features were deliberately
  *dropped rather than replaced*** and are not implemented in any form: the raw
  `cmd.exe`/`Launch File` launcher from the in-app popup menu (replaced by
  nothing — no raw shell is offered); saving a generated passphrase to a
  plaintext `.txt` file (`SaveBtn`; deliberately removed, a plaintext credential
  on disk is a confidentiality risk — use a credential store or the copy-only
  workflow); and the **original application icon** (its art is not licensed for
  reuse under the clean-room boundary — the build ships no replacement art
  rather than reusing the original). Each was a reasoned removal, not an
  oversight.
* **Remaining technical limitations:** no Windows *execution* or packaging (a
  cross-compiled PE exists but is unrun/unsigned/unverified; Phase 11 incomplete);
  no physical-erasure claim for `shred`; the `omsf` manifest is unauthenticated
  (SHA-256 only — wrap it in a container if it must be trusted); SHA-256-only
  integrity for splits; Phase 4 blocked.
* **Potential future improvements:** a Windows handle-relative deletion backend and
  packaging (Phases 6/11); a **memory-error sanitizer** for the coverage-guided
  fuzzing (ASan cannot initialise on this 39-bit-VA kernel — see
  `docs/security/08_fuzzing_approach.md`).
