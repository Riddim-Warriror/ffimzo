# Orchestrator verification — Phase 2 crypto-table claims

**Author:** orchestrator (Hermes `default` profile) — *not* the worker lane
**Purpose:** independent confirmation of the Phase 2 crypto identification before its raw evidence is promoted into narrative deliverables.

## Why this exists

Phase 2 (`astra-bot`) reported crypto tables found in the unpacked image and stopped before writing its narrative documents. Rather than accept the summary, the orchestrator re-derived the key claims from the image. Phase 1 already produced one case of documentary attribution drifting into implementation confidence (see [03_phase1_verification.md](03_phase1_verification.md) defect D1), so every crypto claim gets checked at the byte level.

## Method (deliberately not the worker's method)

Reproducible script: `scripts/verify_phase2_tables_orchestrator.py` (run with the project venv). It does **not** consume the worker's JSON or scripts:

- The AES forward S-box is **derived from GF(2⁸) inversion plus the affine transform**, from first principles, at verification time — not copied from a published hex dump, and not read from the worker's output.
- The inverse S-box is derived by back-substitution of that derived forward box.
- Blowfish and CAST-128 expectations are the published constants.
- VAs are mapped to file offsets independently through `pefile` section headers (image base `0x400000`; sections CODE / DATA / BSS / .idata / .tls / .rdata / .reloc / .rsrc).

## Result — all checks passed

`.venv/bin/python scripts/verify_phase2_tables_orchestrator.py` → exit 0:

- AES/Rijndael forward S-box at VA `0x4edad0` — 256/256 bytes match (derived, independent).
- AES/Rijndael inverse S-box at VA `0x4efbd0` — 256/256 bytes match (derived).
- Blowfish P-array at VA `0x4f27c8` — matches `0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0`.
- Blowfish S-box 0 at VA `0x4f2810` — matches `0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7`.
- CAST-128 S-box 1 at VA `0x4ebad0` — matches `0x30fb40d4, 0x9fa0ff0b, 0x6beccd2f, 0x3f258c7a`.
- `.omf` rejoin marker `OMZIFF MAIN FILE` at VA `0x4e7a18`, immediately followed by the error string `File corrupted.`.

## Additional finding made during this verification

The unpacked image contains the Delphi build path at VA `0x4e7bd8`:

```
C:\Documents and Settings\kenny\My Documents\APROJECTS\Dev\Omziff\Omziff v3.3\Unit1.pas
```

This is **binary-internal** evidence of version 3.3 — which Phase 1 explicitly recorded as *not independently confirmable* (no RT_VERSION resource; version attribution rested on the readme and catalogue). It also names the build user `kenny`, consistent with the licence holder "Kenny Heimbuch" recorded in Phase 1. Treat as high confidence for a v3.3 build path, medium for exact released-build identity.

## What this does NOT establish

- Which algorithms are actually *selected* at runtime, and no mode/IV/padding/KDF/salt/RNG-source evidence exists yet.
- Any differential or compatibility behaviour — the binary has still never been executed (no Windows/Wine on this host).
- That the unpacked image is a faithful dump of the original in-memory image; that argument rests on the worker's OEP and import-recovery proof (evidence 59/61) and is flagged for independent review.
- The `.omf` **writer** path is now recovered (corrected 2026-11-03 after review): evidence 65 shows the splitter building a `TStringList` of 5 lines and calling `SaveToFile(<input>.omf)`. What is referenced exactly once is the *upper-case* marker constant at `0x4e7a18` on the rejoin read path; the writer emits the title-case literal at `0x4e7964`. See [07_formats_and_features.md](07_formats_and_features.md) and the correction in [08_phase2_review.md](08_phase2_review.md).

### Import-table correction (orchestrator finding, contradicts part of review D1)

The unpacked image has **no valid `IMAGE_IMPORT_DESCRIPTOR` array**: the import data directory points at `.idata` (`RVA 0xf9000`), but the bytes there are thunk-like VAs, not 20-byte descriptors with valid `Name` pointers, and `pefile` therefore reports no `DIRECTORY_ENTRY_IMPORT`. Review D1 is right about that, and its consequence stands: **treat "imports recovered" as needing qualification, not as a parsed import table.**

Where D1 overreaches: the DLL-name strings *are* referenced — `kernel32.dll` (VA `0x405de8`), `user32.dll` (`0x430bb0`) and `comctl32.dll` (`0x42feec`) each appear as exactly one little-endian dword reference. Those references are instructions, not descriptor fields: the bytes preceding each are `68 <va>` (`push imm32`, opcode `0x68`), inside CODE. So the binary resolves modules/functions **dynamically** (pushing name addresses rather than importing through a table), which is why no loadable import directory exists. Any list of "imports" in evidence 61 should therefore be read as *dynamically referenced* module/function names, not as an IAT.

Claim status: dump OEP/entropy legitimacy — holds (independently reproduced, including the stub epilogue bytes and entropy collapse). Import-table structure — overstated; corrected here.

Claims the worker correctly marked *unknown* are left unknown here.
