# Independent review of the Phase 2 package (WORK ORDER 06)

**Author:** fable-bot (independent review lane) — *not* the worker lane, *not* the orchestrator.
**Scope:** read-only. This is the only file written. All numbers below were reproduced from the
raw image `<repo>/vendor/omziff/analysis/Omziff.unpacked.mem` (and
`.pe`), the packed `vendor/omziff/original/Omziff.exe`, and the on-disk docs/evidence — not from
the worker's narrative.
**Tree reviewed:** `97d416e chore: phase 2 unpack + crypto identification`; `git status` clean.

The orchestrator's byte-level crypto-*table* verification (`04_orchestrator_verification.md`,
`scripts/verify_phase2_tables_orchestrator.py`) is taken as given and **not** re-run; nothing below
leans on it, and it is not treated as covering any of the seven areas.

---

## Verdicts by area

### 1. Dump legitimacy — mostly CONFIRMED, with one unstated structural gap

| claim | verdict | evidence I reproduced |
| --- | --- | --- |
| packed EP is inside `.aspack` | **confirmed** | `Omziff.exe` PE: EP RVA `0x128001` → VA `0x528001`, section `.aspack` (rawptr `0x65c00`). |
| unpacked EP lands in real code, outside `.aspack` | **confirmed** | `Omziff.unpacked.pe` `AddressOfEntryPoint=0xE8ABC`, section `CODE`; `.aspack`/`.adata` are absent from the unpacked image. |
| static OEP proof | **confirmed** | packed file @offset `0x65F9A` = `b8bc8a0e00` (`mov eax,0xe8abc`); @`0x65FBA` = `68 00000000 c3` (`push imm32; ret`); aPLib block table @VA `0x52857C` = `dest 0x1000 size 0xe7c00 / 0xe9000 0xb800 / 0xf9000 0x2c00 / 0x10f9d4 0x1822c` — exactly as documented. |
| recovered imports resolve to plausible real names | **confirmed** | `kernel32/user32/advapi32/oleaut32/version/gdi32/ole32/comctl32/shell32/comdlg32` all present in `.idata`; `GetProcAddress`, `CreateFileA`, `WritePrivateProfileStringA`, `GetSaveFileNameA`, `ShellExecuteExA` present. Counts reconcile: `imports.json` = 10 modules / **473** name strings (`141+187+6+18+3+81+4+24+7+2`). |
| entropy genuinely normalises packed → unpacked | **confirmed** | reproduced **exactly**: packed column = entropy of the packed file over the *packed* raw size; unpacked = entropy of the image over the section *VirtualSize*. CODE 7.9994→6.5643, DATA 7.9804→6.5750, `.idata` 7.7413→4.5917, `.rdata` 0.2069→0.0340, `.rsrc` 7.3592→4.7053. |
| section count/sizes consistent with a loaded image, not a file-offset copy | **confirmed** | unpacked `.pe` has 8 sections (the 2 packer sections dropped); every section `PointerToRawData == VirtualAddress` and `SizeOfRawData == VirtualSize` (the documented normalisation). |
| `495` thunk calls, `475` `GetProcAddress`, `432` distinct names | **confirmed** | `unpack_report.json` `api_calls`: 495 total = 475 `GetProcAddress` + 20 `GetModuleHandleA`; 432 distinct names. |

**Could NOT verify without executing:** that this image equals what ASPack would actually produce on a
real Windows host. The dump is an *emulation* product, and two artefacts prove the emulator (not a
real loader) populated it:
* the `.idata` IAT is filled with **synthetic thunk addresses `0x7000xxxx`**, not real module
  addresses — so the image's IAT is an emulation artefact and cannot be read as resolved addresses;
* there is **no `IMAGE_IMPORT_DESCRIPTOR` array** in the image (see defect D1).

Neither is a *false* statement in the docs, but both mean the dump is "the bytes the emulated stub
wrote", not a byte-exact reproduction of a Windows-loaded process. The docs are honest that this is
a static Unicorn dump (`SECURITY.md`, `05_unpacking.md` §1), so this is a scope caveat, not a
fabrication.

### 2. The cipher-set argument — CONFIRMED; the level gap is handled well

`06_crypto_identification.md` is, on the whole, unusually careful:
* §1 explicitly defines three evidentiary levels (**unit compiled in / table present / code path
  exercised**) and states that **none** reached level 3. The "table present ⇒ cipher used for file
  encryption" gap is therefore named and not crossed.
* The threadbare IDEA hit is reported as **low** and called out as an incidental
  ascending-powers-of-two pattern (`01 00 02 00 04 00 …`), not a real IDEA table. Honest.
* GOST "none located" and Misty1 "none searched/known" are labelled as compiled-in-only, not as
  table evidence. Honest.
* Negatives reported honestly and **reproducible from raw bytes**: I confirmed `0x9E3779B9`
  (RC5/MARS) and SHA-256 seed `0x6A09E667` are **absent**; the MD5/SHA-1 IV words are present only
  as isolated 4-byte immediates (e.g. `0x67452301` first at file `0xA9359` = VA `0x4A9359`, matching
  evidence 62). Single-word `CODE` hits are explicitly **distinguished** from full-table matches
  (§3 table). This is exactly the distinction the work order asked to see.

Mild overstatements (not conclusions, wording):
* §0 "corroborated by **three independent sources** that agree exactly" — the DFM component list,
  the `PACKAGEINFO` units and the cipher error strings are three *encodings within the same binary*,
  i.e. three separate in-binary artefacts, not three independent observations. See D5.
* The feature matrix presents the "7 DCPcrypt ciphers" as the combo-box set; the combo item list is
  not recovered. See D6.

### 3. `.omf` / `.oss` and the config INI — CONFIRMED, and a doc-vs-doc inconsistency

* 16-byte marker: **confirmed** — `mem[0x4e7a18:0x4e7a28] == b"OMZIFF MAIN FILE"` (exactly 16
  bytes), immediately followed by `b"File corrupted."` at `0x4e7a34`.
* The "3-byte and 4-byte reads": **confirmed that the doc is right and the work order was wrong.**
  The bytes are line **indices**, not byte counts:
  `0x4e7673 ba03000000` (`mov edx,3`) and `0x4e76a9 ba04000000` (`mov edx,4`), each feeding the
  `TStringList` accessor `call [vtable+0xc]`; the reader's `Count >= 5` guard is
  `0x4e7614 83f805 / 7c27`.
* Writer path: **confirmed present** in evidence 65. At VA `0x4e7525` the code creates a
  `TStringList` (class ref `0x419e44`), calls `Clear` (vtable `+0x44`), issues five `Add`
  (vtable `+0x38`) with `Omziff Main File` (`0x4e7964`), the two warning lines, the file name and
  the part count, then `SaveToFile(<input>.omf)` (vtable `+0x74`) with `.omf` (`0x4e79f4`). The
  doc's correction of the work order is justified. The writer's exact on-disk bytes and the
  separator format stay **medium/unverified**, and §1.4 lists what remains unknown (no checksum /
  length / per-part metadata recovered) — so the layout is **not** presented as solved.
* Bonus finding strengthening the doc: the marker compare is case-insensitive **by construction**,
  not just "almost certainly". The reader upper-cases line 0 with the ASCII `toupper` helper
  `0x408a5c` (`cmp al,0x61 … sub al,0x20`) before the case-sensitive compare at `0x404b84` against
  `OMZIFF MAIN FILE`. The doc rates this "medium"; it can be raised to high.
* Config INI: the high/medium confidence split in §2 is honest (the repack INI's `[settings]`
  geometry matches the DFM, but no execution proves the app reads *this* file).

But: `04_orchestrator_verification.md` §"What this does NOT establish" still says *"The `.omf`
writer path remains unrecovered: the marker is referenced once, on the rejoin read path."* That is
**refuted** by evidence 65 and contradicts `07_formats_and_features.md` §1.1. See defect D2.

### 4. Placeholder / classification discipline — CONFIRMED (no D1 recurrence)

Programmatic audit of `docs/feature_matrix.md`:
* 33 data rows × 10 cells; every cell non-empty.
* **141** cells carry the **exact** literal `unknown — needs Phase 2 RE`; no variant placeholder
  (no stray "TBD"/"N/A"/bare "unknown") anywhere in a cell.
* **12** rows carry an A–E classification; every one has a **non-placeholder evidence cell with a
  real citation** (`.txt`/`.md`/`.json`/VA), and every A–E cell states its justification inline.
* No row has A–E with an empty/placeholder evidence cell. This is precisely the Phase 1 defect D1
  failure mode, and it has **not** recurred.

### 5. Evidence integrity — CONFIRMED (all 10 sampled)

All of `58`–`67` exist and each contains what its citing document claims. I read every file, not a
sample:
* 58 (unpack run: OEP `0x4e8abc`, `.mem` sha, 495 thunks); 59 (OEP proof, `0x65F9A`, block table) —
  the doc's "correction to raw evidence" (off-by-`0x1000` base) is real and 59 now shows the stub.
* 60 (entropy — reproduced); 61 (imports, `modules=10 functions=473`); 62 (table hits + `NO HIT`);
  63 (`OMZIFF MAIN FILE`, `omziff v3.3`); 64 (`Parser consumed 48197/48197`, `TForm1`);
  65 (split/join code, marker VA); 66 (`DCPcrypt`, `Unit1`); 67 (`[settings]`).
* Every citing claim in 05/06/07 resolves to an existing evidence file with no missing confidence
  label.

No doc claim was found with **no** evidence file or confidence label, with one nuance: the
`475 / 432` breakdown has no dedicated number file — it lives in the tracked `unpack_report.json`
(fine) — see D4 for a related wording slip.

### 6. The verifier — runs green; tests raw bytes, not the JSON; one high-value check missing

Raw output of `.venv/bin/python tests/verify_phase2.py` (exit 0):

```
numbered_phase2_evidence_files=10
test_crypto_hits_json_consistency ... ok
test_crypto_negative_scans_from_raw_bytes ... ok
test_crypto_tables_from_raw_bytes ... ok
test_evidence_files_present_and_anchored ... ok
test_feature_matrix_invariants ... ok
test_oep_landing ... ok
test_security_and_progress_notes ... ok
test_unpacked_image_hashes ... ok
Ran 8 tests in 0.661s — OK
```

Judgement: **it tests raw bytes, not the JSON it is meant to check.** The load-bearing checks read
the image directly — OEP via `pefile` + packed-stub bytes, tables compared against
`crypto_constants.py` (which *derives* them from mathematics: π by Machin's formula, AES S-box from
GF(2⁸), MD5 from `sin`, SHA-256 from cube roots — I read the file), negatives via
`img.find(...) = -1`. `crypto_hits.json` is used **only** as a drift guard (`test_crypto_hits_json_consistency`),
never as the source of truth. That is the right shape.

Weak spots, in priority order:
1. **The entropy-normalisation claim is only text-grepped** (`test_evidence_files_present_and_anchored`
   asserts the strings `6.5643`/`4.7053` appear in evidence 60). The dump-legitimacy argument leans
   on this collapse, yet nothing recomputes it.
2. The OEP "is real code" check is only `img[OEP_VA - IB] != 0x00` — a single non-zero byte.
3. The import evidence is only text-anchored (`modules=10 functions=473` string grep); no raw-byte
   check that those name strings are actually in `.idata`.

**Single highest-value missing check:** recompute section entropy from the two raw images
(packed file over packed raw sizes; image over VirtualSize) and assert the collapse, e.g.
`packed_entropy(CODE) - unpacked_entropy(CODE) > 1.0` and the four spot values. It converts the
single most load-bearing legitimacy assertion from a document grep into a raw-byte test and would
catch any regenerated dump whose entropy no longer collapses.

### 7. Fabrication sweep — CONFIRMED clean

* **No execution of the target** — no runtime trace, no Windows/Wine; the only emulation is of the
  packer stub and it is stopped before the OEP. `docs` and evidence agree.
* **No compatibility / test-vector claim** — none found; `TASKS.md` and `SECURITY.md` state it
  explicitly.
* **No "solved format" claim** — the `.oss`/`.omf` writer is claimed *recovered from disassembly*
  (justified, §3 above) but the doc enumerates residual unknowns and keeps payload/metadata
  medium/unestablished. The second `TPF0` blob (`0xE95C8`) is correctly kept as a
  signature-only stub, not a solved form.
* **No crypto weakness claim without mode/IV/KDF evidence** — `06` §4 and `SECURITY.md` explicitly
  declare mode/IV/padding/salt/KDF/RNG **unestablished** and forbid inference; the matrix weakness
  cells are hedged ("no … evidenced (unestablished)").
* **Tree state and commit accurate** — `git status` clean; HEAD `97d416e` matches the work order;
  the large `.mem`/`.pe` stay under the ignored `vendor/omziff/` while the small analysis JSONs are
  force-tracked for reproducibility, as `PROGRESS.md` claims.

---

## Defects, ordered by severity

**D1 — MEDIUM — "a real import table appears" is unsupported for the *structure*; the image has no
`IMAGE_IMPORT_DESCRIPTOR` array.**
`05_unpacking.md` §4 bullet 2 ("A real import table appears … a recovered import name table appears
at RVA `0xF9000`") and the `.pe`/in-memory headers (both `IMPORT` and `IAT` directory = RVA
`0xF9000`, size `0x2c00`) imply a parseable import table. The bytes say otherwise:
* `mem[0xF9000:…]` is a **4-byte IAT thunk array** (values `0x7000xxxx`) with `0x00000000`
  separators; it is **not** a descriptor array.
* The DLL/function name strings only start at VA `0x4F9940` (`kernel32.dll`) and run as a
  null-separated block — no 2-byte hint / `IMAGE_IMPORT_BY_NAME` structure.
* **No dword anywhere in the image equals any DLL-name VA** (whole-image search for
  `0x4F9940` / `0x4F9C76` / `0x4F9CFC` returned `[]`), so nothing references the DLL names.
* Consequently `pefile` cannot enumerate imports from `Omziff.unpacked.pe` (no
  `DIRECTORY_ENTRY_IMPORT`), i.e. the shipped `.pe` is **not loadable** as-is.
The 10-module / 473-function figures are *name-string* counts (with duplicates, e.g. kernel32 = 141;
`GetModuleHandleA`/`LocalAlloc` appear twice) reconstructed in `imports.json`. The **names** are
solid and plausible; the **table** is not present. Fix the wording ("recovered import *name
strings* + the IAT (synthetic thunks)"), and note the `.pe` import directory is non-standard.

**D2 — LOW — stale cross-document contradiction about the `.omf` writer.**
`04_orchestrator_verification.md` §"What this does NOT establish" still says the `.omf` writer path
"remains unrecovered", while `07_formats_and_features.md` §1.1 refutes this from evidence 65. 07
warns the reader, but 04 is left stale. Update 04.

**D3 — LOW — evidence 60's `raw_size` column is the *packed* size while the unpacked entropy uses
VirtualSize; the two ranges are not stated.**
Column values `353792/29184/4096/512/28160` are the packed file's raw sizes (`0x56600/0x7200/0x1000/0x200/0x6e00`),
not the unpacked section sizes (`0xE8000/0xC000/0x3000/0x1000/0x1A000`). The entropy numbers are
correct and reproducible, but the "section's raw bytes" phrasing hides that the two columns use
different bases. Label the column and state both ranges.

**D4 — LOW — method wording: `LoadLibraryA` is never called.**
`05_unpacking.md` §1/§2 describe rebuilding imports "through `GetModuleHandleA` / `LoadLibraryA` +
`GetProcAddress`". The driver trace (`unpack_report.json`) shows only 20 `GetModuleHandleA` + 475
`GetProcAddress`. `LoadLibraryA` is in the stub's own 3-slot IAT but is not invoked.

**D5 — NIT — "three independent sources".**
`06` §0: the DFM, `PACKAGEINFO` and error strings are three encodings in the same binary, not
independent observations. Say "three separate in-binary artefacts".

**D6 — NIT — combo-box item list is inferred, not recovered.**
The feature matrix's "Multiple encryption algorithms" row states the app offers the 7 ciphers; the
`CAlgorithmCBx.Items` list is not recovered, so the 7-set is inferred from the ten `TDCP_*` component
instances + names (medium confidence). Worth wording as an inference.

---

## Highest-value corrections (do these first)

1. **D1** — restate the import evidence as *name strings + IAT*, drop "a real import table", and
   note that `Omziff.unpacked.pe`'s import directory is non-descriptor (so `.pe` is analysis input,
   not a loadable image).
2. **Verifier (§6)** — add the raw-byte **entropy recomputation** to `tests/verify_phase2.py`; it is
   the one legitimacy claim still resting on a document grep.
3. **D2** — correct the stale `.omf`-writer sentence in `04_orchestrator_verification.md` so 04 and
   07 agree.
4. **D3** — relabel evidence 60's `raw_size`/range basis.

---

## One-line judgement

* **(a) Feature-matrix classifications: YES.** They rest on static evidence (DFM forms, units,
  strings, tables) that I reproduced from raw bytes, the placeholder discipline is intact (no D1
  recurrence), and no A–E letter was assigned without a cited evidence cell — subject to wording
  fixes D6 and the caveat that no cell may be read as behavioural truth.
* **(b) Phase 4/5 planning: YES only as static input.** The image/OEP/tables/DFM/cipher-set/
  `.oss`-`.omf` evidence is sound enough to plan from, but it carries **zero** behavioural,
  compatibility or mode/IV/KDF truth; before Phase 4 legacy-compatibility work, cipher selection,
  key/IV derivation and the `.oss`/`.omf` round-trip must be confirmed by executing an authorised
  Windows sandbox, and the import-table wording (D1) must be corrected so Phase 4 does not plan
  against a "loadable PE" that is not one.
