# Unpacking Omziff 3.3 — method, OEP and dump legitimacy (Phase 2)

**Scope.** Static recovery of the original image from the ASPack-packed `Omziff.exe`.
No Windows environment exists on this host and the target was never executed: the
packer stub was replayed under an emulator and emulation was **stopped at the moment
the stub hands control to the original entry point**, before any recovered Omziff
instruction runs. Legal boundary: [../security/01_legal_and_clean_room.md](../security/01_legal_and_clean_room.md).

Evidence: [58_unpack_run.txt](evidence/58_unpack_run.txt), [59_oep_proof.txt](evidence/59_oep_proof.txt),
[60_sections_entropy.txt](evidence/60_sections_entropy.txt), [61_imports_recovered.txt](evidence/61_imports_recovered.txt).

## 1. Method

Tooling (project `.venv`): `unicorn==2.1.4`, `capstone==5.0.6`, `pefile==2024.8.26`.
Driver: [`scripts/unpack_aspack.py`](../../scripts/unpack_aspack.py).

* A synthetic 32-bit address space is built from the PE headers and raw sections
  (image base `0x400000`), plus a private heap page, a stack page and a fake-API page.
* The packer stub's **own 3-slot kernel32 IAT** (`GetModuleHandleA` / `GetProcAddress` /
  `LoadLibraryA`) is overwritten with synthetic thunk addresses, and those thunks are
  hooked. No real Windows DLL is loaded and no real API is called; the thunks log the
  call and return a synthetic handle/address.
* The stub decompresses its aPLib blocks, applies its compressed relocation table,
  resolves the original API addresses **dynamically** through `GetModuleHandleA` +
  `GetProcAddress` (never `LoadLibraryA`, which sits in the stub's own 3-slot IAT but is
  never invoked), and finally patches the immediate of its own `push imm32; ret`
  with `ImageBase + 0xE8ABC`.
* A write hook on that immediate (`VA 0x5283BB`) captures the OEP and stops emulation
  **before** the transfer, so the recovered image is dumped with the original code
  present but never executed.

## 2. ASPack stub behaviour observed

| item | value |
| --- | --- |
| packed entry point | VA `0x528001` (RVA `0x128001`, inside `.aspack`) |
| stub aPLib block table | VA `0x52857C`, 4 live entries |
| block 0 → | RVA `0x1000` (`CODE`), uncompressed `0xE7C00` bytes |
| block 1 → | RVA `0xE9000` (`DATA`), uncompressed `0xB800` bytes |
| block 2 → | RVA `0xF9000` (`.idata`), uncompressed `0x2C00` bytes |
| block 3 → | RVA `0x10F9D4` (`.rsrc`), uncompressed `0x1822C` bytes |
| `VirtualAlloc` calls (synthetic heap) | 5 (`0x60000000`, `0x60002000`, `0x600EA000`, `0x600F6000`, `0x600F9000`) |
| API calls serviced by synthetic thunks | 495 (of which 475 are `GetProcAddress`, resolving 432 distinct names) |
| instructions emulated | ≈52,000,000 (52 × 1,000,000-instruction chunks) |

The stub also uses an anti-trace trick (`mov byte[dest],0xC3; call dest`) which the
driver explicitly skips; those two addresses are not treated as the OEP.

## 3. Recovered original entry point (OEP)

| item | value |
| --- | --- |
| OEP VA | `0x4e8abc` |
| OEP RVA | `0xe8abc` |
| OEP file offset (unpacked image; offset == RVA) | `0xe8abc` |
| detection | control transferred to recovered `CODE` at `0x4e8abc` |

**Static proof.** The stub's epilogue at VA `0x52839A` (file offset `0x65F9A` in the
packed file) loads the OEP RVA and hands it to its own `push imm32; ret`:

```
0052839a  b8bc8a0e00      mov eax, 0xe8abc      ; OEP RVA
0052839f  50              push eax
005283a0  038522040000    add eax, [ebp+0x422]  ; + ImageBase -> 0x4e8abc
005283a6  59              pop ecx
005283a7  0bc9            or ecx, ecx
005283a9  8985a8030000    mov [ebp+0x3a8], eax
005283af  61              popal
005283b0  7508            jne 0x5283ba
005283b2  b801000000      mov eax, 1
005283b7  c20c00          ret 0xc
005283ba  6800000000      push 0                ; imm32 operand at VA 0x5283BB
005283bf  c3              ret                   ; -> OEP
```

In the packed file the imm32 is still the `0x00000000` placeholder; the stub patches
it to `0x4e8abc` at run time. The static proof is therefore the `mov eax, 0xe8abc`
plus the `push imm32; ret` pair, and the dynamic hook fired at exactly `0x4E8ABC`.

> **Correction to the raw evidence.** The first version of
> [59_oep_proof.txt](evidence/59_oep_proof.txt) rendered bytes from file offset
> `0x66F9A` (an off-by-`0x1000` base in the evidence generator) and consequently showed
> the embedded application manifest, not the stub; its aPLib block table was read at the
> same wrong base and printed garbage. Both offsets are fixed in
> [`scripts/gen_evidence_phase2.py`](../../scripts/gen_evidence_phase2.py) (the base is now
> derived from the `.aspack` section header) and 59 now shows the real stub bytes and the
> correct block table. The conclusion (OEP `0x4e8abc`) was unaffected.

## 4. How the dump's legitimacy was proven

The dump is accepted as the real image because several independent signals change exactly
as a correctly unpacked image should ([60](evidence/60_sections_entropy.txt),
[61](evidence/61_imports_recovered.txt), [64](evidence/64_dfm_main_form.txt),
[62](evidence/62_crypto_identification.txt)):

* **Entropy collapses.** Shannon bits/byte over stored section bytes fall from packed to
  unpacked — `CODE` 7.9994 → 6.5643, `DATA` 7.9804 → 6.5750, `.idata` 7.7413 → 4.5917,
  `.rsrc` 7.3592 → 4.7053 — i.e. from near-random packed data to ordinary code/data. (The
  packed column is computed over the **packed** section's on-disk raw size and the unpacked
  column over the recovered section's **VirtualSize**: the two bases differ, which is stated
  explicitly in evidence [60](evidence/60_sections_entropy.txt).)
* **A dynamically resolved API surface appears.** The packer's own 3-name stub IAT
  disappears and a recovered block of DLL + function **name strings** appears in `.idata`
  (name strings at RVA `0xF9248–0xFBA4C`): **10 modules / 473 name strings**,
  cross-checked against the 475 `GetProcAddress` calls the stub made while resolving API
  addresses dynamically ([61](evidence/61_imports_recovered.txt)). The modules are the
  expected Win32/VCL set: `kernel32, user32, advapi32, oleaut32, version, gdi32, ole32,
  comctl32, shell32, comdlg32`. This is a *name-string inventory*, not a parsed import
  table — see §4.1.
* **Meaningful, structured content appears.** The Delphi DFM main-form resource parses to
  its **exact** declared length (`48197/48197` bytes) ([64](evidence/64_dfm_main_form.txt));
  the `PACKAGEINFO` unit list resolves to real Delphi unit names including the DCPcrypt
  ciphers ([66](evidence/66_packageinfo_units.txt)); and full published cipher tables
  appear in `DATA` ([62](evidence/62_crypto_identification.txt)).

These are properties of a genuine unpacked Delphi image; none of them can be produced by
the still-packed bytes.

### 4.1 Why the API surface is name strings + synthetic thunks, not an import table

The packer resolves the original module/function references **dynamically**: the DLL-name
strings are referenced by `68 <va>` (`push imm32`, opcode `0x68`) instructions inside
**CODE**, not by an `IMAGE_IMPORT_DESCRIPTOR.Name` field (orchestrator finding,
[04](04_orchestrator_verification.md)). The unpacked image contains **no valid
`IMAGE_IMPORT_DESCRIPTOR` array**: both the import (IMPORT) and IAT data directories point
at `.idata` (`RVA 0xF9000`, size `0x2C00`), but the bytes there are a 4-byte thunk array of
**synthetic emulation addresses** (`0x7000xxxx`) separated by `0x00000000`, not 20-byte
descriptors with valid `Name` pointers; `pefile` therefore reports no
`DIRECTORY_ENTRY_IMPORT`.

Two consequences matter for later phases:

1. Read the 10-module / 473-name list as a **dynamically referenced name-string**
   inventory recovered from `.idata`, not as a parsed import table.
2. The shipped `Omziff.unpacked.pe` is **not a loadable image** for tools that parse
   imports (there is no descriptor array, and the `.idata` thunk VAs are emulator
   artefacts). It is analysis input, not a runnable binary; dumping an image whose IAT is
   synthetic is exactly why "imports recovered" must stay qualified.

## 5. Dump artifacts

| artifact | bytes | SHA-256 |
| --- | --- | --- |
| `vendor/omziff/analysis/Omziff.unpacked.mem` (raw in-memory image, offset == RVA) | 1224704 | `bfaae4811cb1056a96a5ec60f62a35c340ba6e718844db7661e052a467b16354` |
| `vendor/omziff/analysis/Omziff.unpacked.pe` (normalised on-disk PE, `PointerToRawData` == RVA) | 1212416 | `452aeb2c8f2304c784e3b9df07f8c9694465a2f5374684dd68cc59c9151ff33c` |
| source packed EXE `vendor/omziff/original/Omziff.exe` | 424960 | `780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7` |

Both dumps are under the git-ignored `vendor/` tree (large binaries) and are regenerable.

## 6. What remained inaccessible

* **The second DFM blob at file offset `0xE95C8`.** A second `TPF0` (Delphi binary-DFM)
  signature exists at RVA `0xE95C8` in `DATA` (VA `0x4E95C8`). Unlike the resource DFM at
  RVA `0x11BC78`, its top-level class name is empty (the byte after `TPF0` is `0x00`), so
  no form object is recoverable from it — it is a signature-only stub (a template
  placeholder, or non-form data that merely begins with `TPF0`). See
  [07_formats_and_features.md](07_formats_and_features.md) §4.
* **No original-application execution.** Only the packer stub was emulated. No Omziff
  instruction beyond the OEP was ever run; there are no runtime observations, no
  known-answer vectors and no API-call trace of the real program.
* **No mode / IV / KDF / RNG evidence.** The cipher tables and unit list are recovered, but
  which cipher is *selected*, and how keys/IVs/salts are derived, is unestablished
  ([06_crypto_identification.md](06_crypto_identification.md)).
* **Packer version unknown.** ASPack-family is certain (`.aspack`/`.adata`, entry point in
  `.aspack`), but the exact ASPack release is not identified.
* **Normalisation losses.** In the on-disk `.pe` the `.aspack`/`.adata` sections are removed
  and the TLS, base-relocation and (original) resource directory entries are zeroed; use
  the `.mem` image if a byte-exact in-memory layout is needed.
* **The `.oss` part-file semantics beyond the recovered fields** (see
  [07_formats_and_features.md](07_formats_and_features.md)).

## 7. Reproduce

Run from the project root with the project venv (`.venv/bin/python`):

```
.venv/bin/python scripts/unpack_aspack.py                 # -> analysis/Omziff.unpacked.mem, .pe, unpack_report.json
.venv/bin/python scripts/analyze_unpacked.py              # -> strings.txt, resources.json, imports.json, dfm_main.json, findings.json
.venv/bin/python scripts/scan_crypto_constants.py         # -> crypto_hits.json
.venv/bin/python scripts/gen_evidence_phase2.py           # -> docs/reverse_engineering/evidence/58..67_*.txt
.venv/bin/python tests/verify_phase2.py                   # independent re-checks (see tests/verify_phase2.py)
```

`scripts/unpack_aspack.py` accepts optional `[exe] [dump.mem] [dump.pe] [jsonlog]`
arguments; the defaults are the paths above.
