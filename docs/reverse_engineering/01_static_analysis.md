# Phase 1 static analysis baseline

## Scope and confidence

Target: `vendor/omziff/original/Omziff.exe`, SHA-256 `780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7` ([38](evidence/38_cross_mirror.txt)). All examination is of the on-disk packed PE, never execution, emulation or decompilation. `scripts/inspect_static.py` and `scripts/summarize_evidence.py` reproduce the baseline using project-local `pefile==2024.8.26` ([21](evidence/21_python_setup.txt), [48](evidence/48_static_run.txt), [49](evidence/49_static_summary.txt)).

Confidence labels: high = directly observed bytes/metadata or an accurately attributed document claim; medium = corroborated attribution/inference; low = a lead not established as actual target behavior. Documentary claims do not constitute runtime validation.

## Identification and headers — confidence: high

`file` reports `PE32 executable for MS Windows 4.00 (GUI), Intel i386, 10 sections` ([38](evidence/38_cross_mirror.txt)). Full PE dump: [27](evidence/27_pe_headers.txt); independently decoded certificate-table fields: [33](evidence/33_manual_signature.txt).

- Machine `0x14c` (i386), optional-header magic `0x10b` (PE32).
- Image base `0x400000`; entry-point RVA `0x128001`, VA `0x528001`, physical file offset `0x65c01`, inside `.aspack` ([49](evidence/49_static_summary.txt)). This is a packer entry point, not a recovered original entry point (confidence: high for location, medium for role).
- File characteristics `0x818e`: executable, 32-bit, line numbers/local symbols stripped, plus BYTES_REVERSED_LO/HI bits. These are stored flags, not evidence of actual big-endian execution.
- Subsystem `2` = Windows GUI; subsystem version 4.0; DLL characteristics `0`. No DYNAMIC_BASE or NX_COMPAT opt-in bits in this header; this does not determine effective host mitigation policy.
- Linker fields `2.25`; COFF timestamp `0x2a425e19`, `1992-06-19T22:22:17Z`. Do not treat this as the real compilation date: it conflicts with packaged 2009 dates. A legacy toolchain/default timestamp is an inference (confidence: medium), not a recovered build date.
- Embedded Authenticode certificate directory has offset=0,size=0; no embedded signature. External catalog signing was not assessed. No overlay and no Rich header detected by pefile ([33](evidence/33_manual_signature.txt)).

## Sections and packing

Values below are direct output from [28](evidence/28_sections.txt); entropy is Shannon bits/byte over section raw data, not virtual zero-fill. A zero-sized raw section is reported as entropy 0 by pefile, not evidence of zero-valued runtime contents.

| Section | RVA | Virtual bytes | Raw offset | Raw bytes | Entropy |
|---|---:|---:|---:|---:|---:|
| CODE | 0x1000 | 950272 | 0x400 | 353792 | 7.999366 |
| DATA | 0xe9000 | 49152 | 0x56a00 | 29184 | 7.980443 |
| BSS | 0xf5000 | 16384 | 0x5dc00 | 0 | 0 |
| .idata | 0xf9000 | 12288 | 0x5dc00 | 4096 | 7.741324 |
| .tls | 0xfc000 | 4096 | 0x5ec00 | 0 | 0 |
| .rdata | 0xfd000 | 4096 | 0x5ec00 | 512 | 0.206920 |
| .reloc | 0xfe000 | 65536 | 0x5ee00 | 0 | 0 |
| .rsrc | 0x10e000 | 106496 | 0x5ee00 | 28160 | 7.359192 |
| .aspack | 0x128000 | 8192 | 0x65c00 | 8192 | 5.530014 |
| .adata | 0x12a000 | 4096 | 0x67c00 | 0 | 0 |

All ten section headers store `0xc0000040` (initialized-data/read/write, without MEM_EXECUTE). Preserve these unusual packed-header characteristics; do not silently repair them or infer runtime protection behavior ([27](evidence/27_pe_headers.txt)).

Packed assessment: ASPack-family packing is strongly indicated (confidence: high) by `.aspack`/`.adata`, entry point inside `.aspack`, near-maximal CODE/DATA entropy, reduced raw sizes, and pefile's `Imported symbols contain entries typical of packed executables.` warning. Exact ASPack version is unknown. No `UPX!` signature was found ([34](evidence/34_constant_scan.txt)); do not label this UPX. No unpacking attempted: deeper unpacking belongs to Phase 2. Packing is not itself a malware verdict.

## Imports and exports — confidence: high, packed view only

[29](evidence/29_imports_exports.txt) records each symbol and IAT VA. There are 15 import descriptors, 17 import symbol entries, and 10 distinct DLL names; duplicate DLL descriptors are retained in raw output ([49](evidence/49_static_summary.txt)). Aggregated by DLL:

| DLL | Visible imported symbols |
|---|---|
| kernel32.dll | GetProcAddress, GetModuleHandleA, LoadLibraryA |
| user32.dll | GetKeyboardType, CreateWindowExA |
| advapi32.dll | RegQueryValueExA (two descriptor occurrences) |
| oleaut32.dll | SysFreeString, SafeArrayPtrOfIndex, GetErrorInfo |
| version.dll | VerQueryValueA |
| gdi32.dll | UnrealizeObject |
| ole32.dll | CoTaskMemAlloc |
| comctl32.dll | ImageList_SetIconSize |
| shell32.dll | ShellExecuteExA, SHGetSpecialFolderLocation |
| comdlg32.dll | GetSaveFileNameA |

No parsed exports or delayed-import descriptors. This is not the complete original dependency/API inventory: loader APIs and packing can hide runtime imports. `RegQueryValueExA` is a registry-read API, not a registry-persistence write. `ShellExecuteExA` is a launching capability; its target and use are unknown. Neither establishes malicious behavior.

Note (Phase 2): the table above is the **packed** file's own import directory — the ASPack stub's IAT. The unpacked image has **no parseable import table**: it resolves modules/functions dynamically (the DLL-name strings are referenced by `push imm32` in CODE), and the `.idata` import data directory holds synthetic thunk VAs, so `pefile` reports no `DIRECTORY_ENTRY_IMPORT`. The recovered 10-module / 473-name list is therefore a *dynamically referenced name-string inventory*, not a parsed import table — see [05_unpacking.md](05_unpacking.md) §4.1.

## Resources, compiler and version

[32](evidence/32_resources.txt) records all directory leaves, declared sizes, RVAs, calculated offsets, raw-backing checks and returned bytes. [49](evidence/49_static_summary.txt) verifies 100 leaves: 9 cursors, 44 bitmaps, 1 icon, 1 dialog, 31 string-table blocks, 3 RCDATA entries, 9 cursor groups, 1 icon group, 1 manifest. No RT_VERSION or RT_MENU directory entries observed (confidence: high for this file's directory).

Important: 44 declared leaves extend outside their section's stored raw bytes. Their calculated offsets are NOT usable file locations, even when they numerically overlap `.aspack` bytes. Empty returned hashes in the raw report hash the empty parser result, NOT an empty original dialog/form. Even in-bounds `.rsrc` bytes can be compressed and should not be interpreted as original payloads. No false extraction of resource captions or form controls is claimed.

Notable directory records (confidence: high for names/RVAs, not recovered behavior):

- `10/TFORM1/0`, RVA `0x11bc78`, declared 48197 bytes: main-form candidate, not raw-backed. Caption/menu event wiring unknown.
- `10/DVCLAL/0`, RVA `0x11b4d0`; `10/PACKAGEINFO/0`, RVA `0x11b4e0`: Delphi/VCL-related resource-name evidence.
- `5/DLGTEMPLATE/0`, RVA `0x115254`, declared 82 bytes: not raw-backed; no dialog text recovered.
- `3/1/1033`, RVA `0x129570`, raw offset `0x67170`, 2216 bytes: icon payload with BITMAPINFOHEADER dimensions 32x64 (icon image + mask representation). `14/MAINICON/1033`, RVA `0x12955c`, offset `0x6715c`: group entry. Assets retained for evidence only, not reused.
- `24/1/0`, RVA `0x129314`, raw offset `0x66f14`: readable application manifest, saved in [47](evidence/47_embedded_manifest.txt). `name="DelphiApplication"`, `version="1.0.0.0"` are manifest assembly metadata, NOT a verified Omziff release version.
- Bitmap names include BBHELP, BBOK, BBCANCEL, JVFILENAMEEDITGLYPH, JVDIRECTORYEDITGLYPH, JVXPCHECKBOXCHECKBOX and XP toolbar glyphs. These suggest bundled UI framework assets (confidence: medium), not proof every associated action exists in the application's menus.

Delphi/VCL lineage: confidence high from manifest and resource names, additionally supported by packaged readme's DCPcrypt attribution. Exact Delphi release, compiler build, debug symbols and original source paths are not recovered. The readme's Delphi4 speed benchmark describes historical algorithm measurements and is not compiler identification ([25](evidence/25_readme.txt)).

## Strings survey

[30](evidence/30_strings.txt) enumerates printable ASCII and ASCII-range UTF-16LE runs of length at least 4, with file offsets, RVAs and VAs; this is not a full Unicode string decoder. [31](evidence/31_relevant_strings.txt) filters crypto/error/compiler/network terms. Most raw runs are incidental fragments of packed data.

Meaningful visible examples (confidence: high):

- `LOADER ERROR` at file `0x6607b`, RVA `0x12847b`, VA `0x52847b`.
- `GetErrorInfo` at file `0x66eab`, RVA `0x1292ab`, VA `0x5292ab`.
- `name="DelphiApplication"` line at file `0x66fc0`, RVA `0x1293c0`, VA `0x5293c0`.

The matching fragments `OEfiV`, `IV[de`, `oIv"` are not IV-handling evidence. No readable target key derivation, mode, padding, IV, salt, encrypted-file magic, password dialog caption, algorithm selection string or application error text was recovered. This is a packed-view limitation, not evidence that these features are absent.

The packaged readme, not the EXE strings, documents `.oss` split parts and `.omf` rejoin metadata; it does not establish encrypted-file magic/layout. It documents 3–20-character generated passwords, optional text-file saving, hide/show password, appending, decoys and a claimed CSPRNG ([25](evidence/25_readme.txt)). Feature coverage remains documentary; see [feature matrix](../feature_matrix.md).

## Crypto reconnaissance: evidence versus inference

| Claim / candidate | Evidence | Confidence and limitation |
|---|---|---|
| Blowfish, CAST128, GOST, IDEA, MISTY1, AES/Rijndael, Twofish are advertised choices | Packaged readme ABOUT; archived developer page [05](evidence/05_wayback.txt) | High for documentary claim; medium for their presence in this particular packed executable; no call sites recovered |
| DCPcrypt routines/demo by David Barton underlie Omziff | Readme BACKGROUND, [25](evidence/25_readme.txt) | High for attribution text; medium for exact implementation lineage, unknown version/local modifications |
| HAVAL hash functionality candidate | Readme v3.1 changelog: `Fixed file hash Haval bug` | High for historical statement; medium for v3.3 availability; size/pass count unknown |
| CAST256, MARS, RC2, RC5, RC6 additional candidates | Readme ALGORITHMS table explicitly refers to v0.0.8.5 | Low for v3.3 availability. Do not promote historical table to current supported-feature list |
| CryptEncrypt / CryptDecrypt / CryptGenRandom / CryptAcquireContext / CryptDeriveKey / CryptHashData | None in visible imports or exact case-insensitive ASCII/UTF-16LE scans [49](evidence/49_static_summary.txt) | High for negative packed-file observation; runtime use unknown |
| BCrypt*, RtlGenRandom/SystemFunction036 | No matching prefix/name in visible imports/byte scans [49](evidence/49_static_summary.txt) | High for scan result; runtime RNG source unknown |
| AES/Blowfish/Twofish tables | Exact AES forward/inverse S-box prefixes, Blowfish Pi P-array prefix, Twofish q0 prefix searched [34](evidence/34_constant_scan.txt); no hits | High for the limited byte-pattern test, no algorithm exclusion; no candidate table address or call site recovered |
| MD5/SHA implementations | MD5 IV/sine constants, SHA1 IV and SHA256 K prefixes scanned with no hits [34](evidence/34_constant_scan.txt); no MD5/SHA strings [49](evidence/49_static_summary.txt) | High for scan result, actual usage unknown; MD5 IV is not unique even if found |
| RC4/3DES | No visible names/imports [49](evidence/49_static_summary.txt), no recovered table/call-site evidence | Low/unestablished as supported algorithms. No exhaustive DES/3DES table detector was used; RC4 need not have a static table |
| Password-to-key hash/KDF, modes, padding, salt/IV storage, RNG quality, authentication | Not recoverable from current packed view | Unknown; do not infer from DCPcrypt defaults or marketing |

Related DCPcrypt sources are available under MIT terms ([02_source_and_license.md](02_source_and_license.md)), but no upstream code path has been matched to this binary. In particular, this baseline does NOT assert MD5-based derivation, CBC mode, fixed IVs, authenticated encryption, secure random generation, or legacy file compatibility.

## Deferred / blocked

No runtime execution, AV scan, unpacked import reconstruction, decrypted code/resource inspection, function mapping, generated test vectors or compatibility tests occurred. Host has no permitted Windows/Wine/x86-emulation environment ([01](evidence/01_host.txt), work order). Native objdump rejected the PE ([20](evidence/20_file_objdump.txt)); pefile successfully supplied the static baseline instead. No JDK, Ghidra, REA, Wine, QEMU or Rust code was installed/written in this phase.

Phase 2 priority: legally reviewed, isolated static ASPack unpacking on a suitable analysis setup; recover the dynamically resolved API surface, the DFM form and the original entry point; then trace crypto/file-format functions and compare only as hypotheses with the licensed DCPcrypt demo. Dynamic known-answer generation needs a separate disposable Windows host.
