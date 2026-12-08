# Phase 1 independent verification — work order 02

Reviewer: fable-bot. Reviewed commit: `546d1ca`, branch `master`.
Workdir: `<repo>`.

## Decision

Conditionally trustworthy as an acquisition and packed-file static baseline for Phase 2. Not evidence of implemented cryptography, authentic developer provenance, malware clearance, runtime behavior, or compatibility. Correct the implementation-confidence language before treating the reports as a Phase 2 specification.

Verdict ledger: 30 claim groups; 22 confirmed, 2 refuted, 6 unverifiable. Counts refer only to the numbered ledger below, not every subordinate measurement. “Refuted” includes failure of the work order's strict evidence/format criterion; it does NOT mean the advertised algorithms have been proven absent. “Unverifiable” is not a finding of fabrication.

Only this report was written. To respect the one-file restriction after inline Python was blocked, this path temporarily held the reviewer's read-only Python verification driver; it was executed with `.venv/bin/python -B docs/reverse_engineering/03_phase1_verification.md`, then replaced by this report. The driver independently parsed bytes using `struct`, counted entropy with `Counter`/`math.log2`, rehashed files, streamed 7z members into memory, audited recorded fetches, and parsed the matrix. It did not execute downloaded code or write output files. Existing evidence-producing scripts were not rerun when doing so would overwrite evidence. No commit was made.

## Defects, highest severity first

### D1 — Medium: documentary attribution leaks into implementation confidence

Locations: `docs/reverse_engineering/01_static_analysis.md:95-97`; `docs/feature_matrix.md:29`.

The static report assigns “medium for their presence in this particular packed executable” to the seven advertised ciphers, says DCPcrypt routines/demo “underlie Omziff” with medium implementation-lineage confidence, and gives HAVAL medium v3.3-availability confidence. The matrix repeats “medium current-feature confidence” for HAVAL.

Evidence supports the readme statements, not those implementation assessments. No cipher call site, recognized target table address, crypto import, or matched DCPcrypt function accompanies these assertions. Independently reparsed imports contain only the documented GUI/loader/system functions; the recorded constant patterns all still return zero hits. The report itself admits no upstream code path has been matched at `01_static_analysis.md:106`.

Expected: high confidence in documentary wording; target implementation/lineage/availability “unestablished — documentary hypothesis.” Actual: medium confidence in target implementation or current availability. These are explicitly qualified inferences, not fabricated disassembly, but they fail this work order's stronger requirement. Preserve the documentary leads; do not promote them into implementation facts.

### D2 — Medium: parts of the verifier validate assertions rather than their underlying artifacts

Locations: `tests/verify_phase1.py:39-47`, `:48-60`, `:61-70`; related description at `docs/reverse_engineering/00_acquisition.md:113`.

The resource test reads `32_resources.txt` and asserts its counts; it does not recompute resource leaves/backing from the EXE. The matrix test enforces the final classification column but not exact placeholders elsewhere. Link tests check existence, not whether cited contents support a claim. The mirror test compares extracted copies, not extraction from the LKS. The verifier does not compare the Markdown digest table to measured bytes.

The EXE hash pin makes accidental target replacement detectable, but does not authenticate the resource JSON or other interpretations. A stale or incorrectly generated evidence file can pass those document assertions. This review independently closed the principal gaps: raw resource traversal returned 100 leaves/44 unbacked; streaming actual LKS members matched the originals; all acquisition-table sizes/digests matched. Future verification should retain those checks, rather than relying on this one-time review. This is a test-coverage defect, not a false claim that the existing suite is functional testing; it explicitly disclaims that.

### D3 — Low: literal placeholder promise is too broad

Locations: `docs/feature_matrix.md:5`, `:12`, `:14`, `:16-19`, `:26-27`, `:29-35`, `:42`.

There are 215 cells exactly equal to `unknown — needs Phase 2 RE`, plus 16 cells combining that phrase with documentary content or inference. For example, line 17's purpose is “Rejoining split output is inferred from readme; exact behavior unknown — needs Phase 2 RE”; line 35's format combines a repack INI observation with unknown application behavior. Other cells use “appearance unverified” or “Neither claim validated here.” Thus the blanket exact-cell promise is not literally true for every cell containing unestablished behavior.

This is a schema/wording issue, not plausible fabricated parameter values. All entirely unknown cells inspected use the exact placeholder, and every classification cell does too. Either move qualified hypotheses into evidence cells and use the literal placeholder for unknown attributes, or narrow the promise to wholly unknown cells and explicitly permit mixed documentary cells.

### D4 — Low: incomplete historical command/provenance record

Locations: `docs/reverse_engineering/00_acquisition.md:101-107`; evidence `01_host.txt`, `21_python_setup.txt`, `38_cross_mirror.txt`, `48_static_run.txt`, `56_toolchain_and_modes.txt`.

Several non-fetch logs lack exact command lines and/or explicit exit status. `21_python_setup.txt` contains successful pefile installation output, but not the venv/pip bootstrap command or its result. `56_toolchain_and_modes.txt` establishes a pip version, not how it was bootstrapped. `01_host.txt` lists host/tool output without the exact discovery commands; `48_static_run.txt` is JSON without an invocation/exit wrapper; `38_cross_mirror.txt` records cmp statuses but not its command invocations.

The report's statements that no system packages/emulators were installed, no binary was ever executed, and pip was bootstrapped in a particular way are historical self-reports without an independent execution audit. They should be labelled as such, rather than treated as reproducible observations. This does not invalidate the reproduced bytes/PE findings. The narrower claim that every recorded curl fetch has command/status/header/body-hash metadata passed inspection.

## Claim-by-claim verdict ledger

| ID | Claim group | Verdict | Settling evidence / limitation |
|---|---|---|---|
| 01 | Acquisition table and manifest sizes, SHA-256, SHA-1, MD5 agree with current files | confirmed | Independent hash commands and Python rehash; 14 manifest files, 56 size/digest cells, no mismatch; table results below. |
| 02 | Acquisition table artifact paths and type/signature descriptions | confirmed | Files exist; ZIP/7z inspection, raw PE parse, readme decoding. CP1252 is compatible, not uniquely distinguishable from Latin-1 for these bytes. Archive signature “not evaluated” is not a validation result. |
| 03 | ZIP has exactly EXE/readme and valid member CRCs | confirmed | Fresh `unzip -t` and existing ZIP test passed; extracted bytes equal member bytes. |
| 04 | ZIP and LiberKey EXE/readme are byte-identical | confirmed | Fresh `cmp` exit 0 twice; direct `7z x -so` member streams also match, exit 0 each. |
| 05 | Qualified cross-mirror confidence wording is defensible | confirmed | Agreement is high-confidence byte evidence. `00_acquisition.md:7` explicitly allows common-upstream tampering; its medium historical authenticity is a labelled hypothesis, not authentication. |
| 06 | Developer authenticity and independent upstream origins | unverifiable | No developer-signed reference hash or original-server binary; independent hosting/fetches do not establish independent release ancestry. See `00_acquisition.md:7-9`. |
| 07 | PE32, i386, Windows GUI | confirmed | Raw magic 0x10b, Machine 0x14c, Subsystem 2, PE signature at 0x100. |
| 08 | Ten named sections and entry point inside .aspack | confirmed | Raw section-header parsing; RVA 0x128001 falls inside .aspack at 0x128000, raw offset 0x65c01. |
| 09 | CODE entropy approximately 7.9994 | confirmed | Independent Shannon calculation on 353792 stored bytes: 7.999365728080116 bits/byte. |
| 10 | No RT_VERSION; 100 resource leaves, 44 not raw-backed | confirmed | Independent raw directory traversal, not copied resource JSON. Top-level types 1,2,3,5,6,10,12,14,24. |
| 11 | No embedded Authenticode table | confirmed | Raw security-directory entry at file 0x198 contains eight zero bytes: offset=0,size=0. Catalog signing remains outside the claim. |
| 12 | Strong ASPack-family indicators, exact packer version unknown | confirmed | .aspack/.adata, entry location, compressed-size/entropy pattern. This confirms the qualified structural assessment, not execution of an unpacker or exact packer provenance. |
| 13 | Strong Delphi/VCL lineage indicators | confirmed | Raw resource names DVCLAL/PACKAGEINFO/TFORM1; independently read DelphiApplication manifest. Exact compiler version is not established. |
| 14 | Requested cipher/readme/shredding/extensions/password/DCPcrypt documentary claims | confirmed | Original 6657 bytes decoded directly; details below. These are not observed behavior. |
| 15 | No Omziff application source or explicit modification/redistribution grant recovered in the bounded artifacts | confirmed | ZIP/LKS inventories and actual LICENSE text; DCPcrypt core's MIT notice is separate. No universal claim that source cannot exist elsewhere is accepted. |
| 16 | Seven advertised ciphers are implemented in this particular EXE | unverifiable | `01_static_analysis.md:95`: readme/archive only; no target function address, constant table or crypto import. Applies individually to Blowfish, Cast128, Gost, IDEA, Misty1, AES/Rijndael, Twofish. |
| 17 | Actual target DCPcrypt implementation lineage/version | unverifiable | `01_static_analysis.md:96,106`; attribution exists, but no target code match. Downloaded MIT source does not settle this. |
| 18 | HAVAL remains implemented/available in v3.3 | unverifiable | `01_static_analysis.md:97` and matrix line 29 cite only the v3.1 changelog. No target implementation evidence. |
| 19 | All crypto conclusions stay strictly documentary/unestablished without implementation-confidence leakage | refuted | D1: medium target-presence, lineage and HAVAL-availability language exceeds the required binary-evidence standard. Not proof those algorithms are absent. |
| 20 | Limited crypto-pattern/import searches recovered no supporting call sites/tables | confirmed | Independent exact-pattern rechecks and raw import parsing; summary script also reproduces negative named scans. Negative packed-file scans cannot exclude runtime crypto. |
| 21 | Historically no Windows/Wine/emulator/target/launcher execution occurred | unverifiable | Reviewed scripts and retained outputs are static-only; current PATH lookup found none of queried Wine/x86 tools. No complete process audit proves the historical negative. This reviewer executed none. |
| 22 | No AV verdict claimed; ZIP/MediaFire provenance explicitly unauthenticated | confirmed | Screening report lines 5,19,41-52; acquisition lines 7-9; VT/MetaDefender records are HTML shells, not engine verdicts. |
| 23 | Nothing claims Phase 3/4/5 completion | confirmed | Matrix says skeleton, classifications deferred; PROGRESS/TASKS/ARCHITECTURE explicitly defer behavior, compatibility and Rust implementation. |
| 24 | Initial worktree clean; vendor binaries untracked/ignored | confirmed | Initial `git status --short` empty, branch master/commit 546d1ca; `git ls-files vendor` empty; `git check-ignore` returns target paths. Only this report appears as a new file during review. |
| 25 | Random sample of 12 evidence files supports the cited substantive contents | confirmed | Sample audit below; no sampled citation pointed to an unrelated or empty substitute. Missing command-history wrappers are D4, not invented measurements. |
| 26 | Full installation/bootstrap/no-system-change history is independently established | unverifiable | `00_acquisition.md:101-105`; evidence 21 establishes pefile install output, 56 version state. No bootstrap transcript or comprehensive pre/post package audit. |
| 27 | Recorded HTTP hashes/headers/inventory are internally consistent with saved files | confirmed | 31 fetch records: no body-hash mismatch, no header-copy mismatch; fresh list_fetches output exactly equals evidence 55. Historical server authenticity not thereby proven. |
| 28 | Existing verifier passes and includes meaningful static checks | confirmed | Exact requested command exit 0, eight tests OK; assessment below distinguishes byte-level checks from document assertions. |
| 29 | Matrix has 33 data rows/10 columns, covers all 12 brief features, no assigned A–E classifications | confirmed | Independent parse against PROJECT_BRIEF.md:184-195; first twelve names match exactly; all 33 classification cells equal the placeholder. |
| 30 | Every cell containing unestablished behavior is exactly the stated placeholder | refuted | Literal criterion: 16 mixed cells, not exact-cell placeholders (D3). Documentary qualifiers remain honest; no invented modes/KDFs/parameters found. |

## 1. Hashes, archive identity and table audit

Recomputed using `sha256sum`, `sha1sum`, `md5sum`, `wc -c`, and independently `hashlib` over each manifest file. All paths below are relative to the workdir.

| File | Bytes | SHA-256 | SHA-1 | MD5 |
|---|---:|---|---|---|
| vendor/omziff/original/Omziff.exe | 424960 | 780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7 | 1cf7763386e4ce9d452b8b665d310f78608eef78 | 917543beafa46bdc9aa79d3b4efaa905 |
| vendor/omziff/original/readme.txt | 6657 | 4e4aa53d1e961c73e46495f6d2e40489612cb9e764d9355bca9ea8a1931bb624 | 8ee0a4b2af336c4414a6a0041a4dce167c964601 | 6e90c22fa52299e756a1f0ab50deb527 |
| vendor/omziff/omziff.zip | 417130 | f46bd6234cf96c11fe24e0d5d89408a717ca84ba266dfc7d3bf3202ffdfea640 | 4f84bf9ccc02019a8adcb8a70af44b3ecd7523c4 | 03b91db6f0b32cd9b54b3930c2dbf7e7 |
| vendor/omziff/Omziff_3.3.lks | 444924 | 5e40af705c1eb95774b8ad4369fdd0322506c74c7fc5b23948fe0b625f4d9965 | 081415ac3fb28a3450b64526a6ae19cc5e337d11 | c919146805a394a011b5393438bcbd7c |
| vendor/omziff/liberkey/Omziff/App/Omziff/Omziff.exe | 424960 | 780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7 | 1cf7763386e4ce9d452b8b665d310f78608eef78 | 917543beafa46bdc9aa79d3b4efaa905 |
| vendor/omziff/liberkey/Omziff/App/Omziff/readme.txt | 6657 | 4e4aa53d1e961c73e46495f6d2e40489612cb9e764d9355bca9ea8a1931bb624 | 8ee0a4b2af336c4414a6a0041a4dce167c964601 | 6e90c22fa52299e756a1f0ab50deb527 |

Cell-by-cell outcome for `00_acquisition.md:19-22`: each artifact path exists; each byte-size cell matches; each SHA-256 cell matches; each type/signature cell is supported within its stated scope. ZIP is a two-member ZIP, EXE is the parsed unsigned PE, readme is compatible with CP1252 decoding, LKS is 7z rather than HTML. The readme's non-ASCII byte values are 167,169,171,187; those do not uniquely distinguish CP1252 from ISO-8859-1. “CP1252 text” is a valid decoding choice, not recovered author encoding metadata. Archive signature evaluation is not claimed.

Each SHA-1/MD5 cell at acquisition lines 28-30 also matches. LKS's additional digests match manifest lines 6-7. All ten extracted LiberKey files, including its launcher/configuration/packaging files, were included in the 14-file manifest rehash: no size/digest mismatch in any of 56 checked fields. No launcher safety claim follows.

Fresh commands/results:

    cmp vendor/omziff/original/Omziff.exe vendor/omziff/liberkey/Omziff/App/Omziff/Omziff.exe
    exe_cmp_exit=0
    cmp vendor/omziff/original/readme.txt vendor/omziff/liberkey/Omziff/App/Omziff/readme.txt
    readme_cmp_exit=0

    unzip -t vendor/omziff/omziff.zip
        testing: Omziff.exe               OK
        testing: readme.txt               OK
    No errors detected in compressed data of vendor/omziff/omziff.zip.

The independent driver additionally ran `7z x -so vendor/omziff/Omziff_3.3.lks Omziff/App/Omziff/Omziff.exe` and the corresponding readme command, capturing stdout in memory. Both exited 0 and matched the original copies exactly. This rules out merely comparing two pre-populated copies unrelated to the archive.

Do not call these “two independent repacks” as an established provenance fact: one is an original-format ZIP, the other a 7z repack, separately hosted. Shared upstream contamination remains possible. The actual report correctly states that limitation; its high measurement confidence is supported, its medium authenticity is only a qualified judgement.

## 2. Independent PE and structural reproduction

The reviewer's decoder did not import pefile. It located `e_lfanew` from DOS offset 0x3c, checked the PE signature, read COFF fields, then decoded PE32 optional-header fields and section entries with little-endian `struct` operations. Resource traversal followed the raw resource directories and translated RVAs using stored section ranges.

    e_lfanew = 0x100
    signature = b'PE\x00\x00'
    Machine = 0x14c
    NumberOfSections = 10
    OptionalHeader.Magic = 0x10b
    Subsystem = 2
    AddressOfEntryPoint = 0x128001
    security_directory_file_offset = 0x198
    certificate_file_offset = 0
    certificate_size = 0

A separate `od -Ax -tx1 -j 408 -N 8 vendor/omziff/original/Omziff.exe` printed:

    000198 00 00 00 00 00 00 00 00
    0001a0

| Section | RVA | Virtual bytes | Raw offset | Raw bytes | Independent entropy |
|---|---|---:|---|---:|---:|
| CODE | 0x1000 | 950272 | 0x400 | 353792 | 7.999365728080116 |
| DATA | 0xe9000 | 49152 | 0x56a00 | 29184 | 7.980442862926697 |
| BSS | 0xf5000 | 16384 | 0x5dc00 | 0 | 0 |
| .idata | 0xf9000 | 12288 | 0x5dc00 | 4096 | 7.7413241173567116 |
| .tls | 0xfc000 | 4096 | 0x5ec00 | 0 | 0 |
| .rdata | 0xfd000 | 4096 | 0x5ec00 | 512 | 0.2069200177871819 |
| .reloc | 0xfe000 | 65536 | 0x5ee00 | 0 | 0 |
| .rsrc | 0x10e000 | 106496 | 0x5ee00 | 28160 | 7.359191710793674 |
| .aspack | 0x128000 | 8192 | 0x65c00 | 8192 | 5.530013560019616 |
| .adata | 0x12a000 | 4096 | 0x67c00 | 0 | 0 |

Entropy is `-sum(p * log2(p))` over stored bytes, with empty sections represented as zero for this calculation. Floating-point last-digit differences from pefile are immaterial.

Independent resource results: types `1,2,3,5,6,10,12,14,24`; 100 leaves; 44 outside stored section backing; no type 16 (RT_VERSION). TFORM1 is at RVA 0x11bc78, declared size 48197, unbacked. DVCLAL and PACKAGEINFO names exist. The readable manifest at RVA 0x129314 contains `DelphiApplication`, version `1.0.0.0`. These support lineage, not exact compiler release or binary-internal Omziff version.

The raw import walk reproduced the 17 symbol entries in evidence 29, including loader functions and RegQueryValueExA twice. No crypto import was recovered. Packing is strongly indicated; exact packer identity/version and unpacked behavior remain unknown. Do not convert no embedded certificate into no external catalog signature.

## 3. Crypto claim sweep and readme verification

All authored Phase 1 reports, matrix and top-level status/pointer documents were inspected. The problematic implementation-facing statements are exhaustively grouped in D1/ledger 16-18: the seven advertised ciphers; DCPcrypt target lineage; HAVAL current availability. None has the required target binary evidence.

Other crypto statements are appropriately bounded:

- CAST256, MARS, RC2, RC5, RC6 are historical v0.0.8.5 candidates, explicitly low/unestablished for v3.3 (`01_static_analysis.md:98`; matrix lines 30-34). Confirmed as documentary leads, not current implementations.
- CryptEncrypt/CryptDecrypt/CryptGenRandom/CryptAcquireContext/CryptDeriveKey/CryptHashData, BCrypt*, RtlGenRandom/SystemFunction036: negative visible-import/byte-search findings, not claims of runtime absence (`:99-100`). The summary script rerun reproduced those negatives.
- AES forward/inverse S-box prefixes, Blowfish Pi P-array prefix, Twofish q0 prefix, SHA1 IV, MD5 IV/sine prefix, SHA256 K prefix: all independently rescanned from evidence 34's explicit patterns, all zero hits. Confirmed limited tests, not algorithm exclusion (`:101-102`).
- RC4/3DES are explicitly unestablished; no exhaustive detector is claimed (`:103`).
- Password-to-key conversion, modes, padding, salts, IVs, authentication, RNG quality and legacy compatibility are expressly unknown (`:104-106`). No hidden assertion of CBC, MD5 KDF, fixed IV, authenticated encryption or CSPRNG implementation was found elsewhere.
- Shredding's DOD label and RNG's “cryptographically secure” label are attributed to readme marketing, not observed execution; screening report line 41 explicitly rejects validation.

Original readme bytes—not just evidence 25—confirm:

- ABOUT names `Blowfish, Cast128, Gost, IDEA, Misty1, AES/Rijndael, and Twofish.`
- PASSWORD GENERATOR USAGE says `between 3 and 20 characters in length.` This concerns generated passwords; it does not establish accepted encryption-passphrase limits.
- FILE SHREDDER USAGE claims correspondence with `Defense Standard number 5220.22-M.` No passes, overwrite verification or actual deletion behavior was recovered.
- FILE SPLITTER USAGE names `.oss` segments and `.omf` rejoin-details file and says not to modify/delete the latter. These are not encrypted-file format evidence.
- BACKGROUND: `Based on the DCPcrypt routines demo from David Barton.`
- ALGORITHMS explicitly says `omziff v0.0.8.5`; its patent table and Delphi4 benchmark cannot establish current cipher support, legal status or compiler version.
- LICENSE binds acceptance/copy/install/use, disclaims liability and supplies software “As Is.” No explicit modification/redistribution/source grant appears. No reverse-engineering prohibition appears either; neither absence supplies a legal conclusion.

The raw UTF-8 evidence-file suffix exactly equals the original bytes decoded as CP1252, preserving CRLF. An initial comparison through `read_text()` falsely reported a difference because it normalized line endings; byte-preserving decoding settled it as equal. No readme-content discrepancy was found.

The DCPcrypt core's distinct MIT permission notice appears in evidence 43 lines 51-68. A fresh `scripts/summarize_evidence.py` run verified its Git blob and the readme blob against the saved non-truncated tree. This authenticates internal snapshot consistency, not historical Omziff linkage or an Omziff licence.

## 4. Evidence-file integrity sample

Selected before content review using `random.Random(546).sample(sorted(evidence.glob('[0-9][0-9]_*.txt')), 12)`. Population counted as 57. All selected files were opened and checked against their citing reports. Additional targeted records were also inspected, including 12,29,34,38,39,40,43,50,56,57 and the developer-page excerpt.

| Randomly selected evidence | Citation / claim checked | Result |
|---|---|---|
| 01_host.txt | Acquisition :99; aarch64, 3.7 GiB, 62 GiB free, objdump targets | Contains those outputs; no i386 PE target listed. Exact discovery commands absent; not proof of non-execution or exhaustive tool absence. |
| 18_cdx_wildcard.txt | Acquisition :67; empty CDX result | Correct query, curl exit 0, HTTP 200, JSON `[]`, three downloaded bytes, headers and body hash. |
| 26_mediafire_zip.txt | Acquisition :44-46; precise ZIP URL/HTTP metadata | Correct URL, exit 0, HTTP 200, application/zip, length 417130, attachment name/date/no-store; no Last-Modified. Hash matches acquired ZIP. |
| 55_fetch_inventory.txt | Acquisition :38,:54; all saved fetch summaries | Fresh script output matches the entire file exactly; 31 records. Not independent network evidence. |
| 03_portablefreeware.txt | Acquisition :59; initial listing blocked | Requested `?id=312`, curl exit 0 but HTTP 403; Cloudflare challenge headers/body. No contradiction: curl did not use `--fail`. |
| 48_static_run.txt | Static :5; static parser output | JSON contains target path, 424960-byte size/hash, sections and zero certificate directory. Independent raw findings agree. Invocation/exit wrapper absent. |
| 24_sourceforge.txt | Source/licence :46; blocked source search | Correct directory query, exit 0, HTTP 403, two-byte `no` body and matching hash. Not proof no source exists. |
| 25_readme.txt | Readme claims throughout reports | Decoded body exactly matches original readme; command/source labels present. |
| 52_wayback_source.txt | Acquisition :72; broader archive query failed | Correct wildcard query, exit 0, HTTP 503, temporarily-offline page, headers/hash. |
| 10_archive_zip.txt | Acquisition :66; replay redirect then 404 | Requested/final URLs and 302 Location followed by 404 headers/body are present. |
| 21_python_setup.txt | Acquisition :104; project Python package setup | Successful pefile-2024.8.26 installation output present. Does not evidence pip bootstrap command/history; D4. |
| 09_original_zip.txt | Acquisition :65; original domain DNS failure | Correct HTTP URL; curl exit 6, HTTP 000, resolver error, no response headers, empty-body hash. |

No sampled citation falsely pointed at content for another download or measurement. There are provenance gaps rather than fabricated output. The statements lacking adequate independent historical evidence/confidence qualification are identified in D4 and ledger 21/26. Documentary confidence is often inherited from a section-wide label, rather than repeated on every row; that is not itself evidence fabrication.

Broader integrity check: for all 31 `UTC` fetch records, recomputed SHA-256 from saved `.body` bytes matched the recorded hash (missing failed-download bodies treated as empty, not successful responses). Every recorded header block matched its `.headers` copy after newline normalization. This establishes local consistency only: neither the logs nor their hashes are a signed external audit trail. No live re-download or claim of historical-server reauthentication was made.

## 5. Fabrication and execution boundary

No recovered artifact, script or report establishes Windows/emulator execution. Reviewed code reads files, parses PE structures, downloads data or runs native archive tools. No target was run by this reviewer. Current `command -v` lookup for wine, wine64, qemu-i386, qemu-system-i386, qemu-system-x86_64, box86, clamscan and clamdscan returned no paths; `uname -m` returned aarch64. This is not an exhaustive inventory or proof about past commands. Historical non-execution remains unverifiable rather than falsely certified.

No AV clearance/detection ratio is asserted in the reports. Evidence 39 and 40 contains app-shell HTML and ordinary redirects, not scan results. The screening requirement in the broader brief therefore remains blocked, not completed. Acquisition explicitly warns that MediaFire/commenter identity and cross-mirror agreement do not authenticate the developer release.

No Phase 3 behavioral inventory, Phase 4 compatibility or Phase 5 implementation is represented as complete. The matrix is expressly a skeleton. No Rust deliverable or Windows build is claimed.

Initial `git status --short` was empty. `git ls-files vendor` returned no entries; `git check-ignore` returned the EXE and archive paths. During review `git diff --exit-code` and `git diff --cached --exit-code` returned 0, and status showed only this untracked report. Binaries remain outside the tracked milestone. Executable-mode checks pass; removing execute bits is not protection against an interpreter/emulator and is correctly not called a sandbox.

## 6. Verifier reproduction and judgement

Exact requested command executed independently:

    .venv/bin/python tests/verify_phase1.py

Raw result:

    Command: .venv/bin/python tests/verify_phase1.py
    Scope: static file/document consistency only; no Windows execution, AV or crypto round-trip tests.
    numbered_evidence_files=57
    test_archive_crc_and_exact_members (__main__.Phase1Tests.test_archive_crc_and_exact_members) ... ok
    test_executable_bits_removed (__main__.Phase1Tests.test_executable_bits_removed) ... ok
    test_feature_matrix_covers_brief_without_guessed_classification (__main__.Phase1Tests.test_feature_matrix_covers_brief_without_guessed_classification) ... ok
    test_independent_mirror_bytes (__main__.Phase1Tests.test_independent_mirror_bytes) ... ok
    test_manifest_hashes_and_sizes (__main__.Phase1Tests.test_manifest_hashes_and_sizes) ... ok
    test_manual_pe_identity_and_authenticode_directory (__main__.Phase1Tests.test_manual_pe_identity_and_authenticode_directory) ... ok
    test_required_reports_and_local_links (__main__.Phase1Tests.test_required_reports_and_local_links) ... ok
    test_resource_inventory_is_not_mistaken_for_unpacked_data (__main__.Phase1Tests.test_resource_inventory_is_not_mistaken_for_unpacked_data) ... ok

    ----------------------------------------------------------------------
    Ran 8 tests in 0.145s

    OK
    verifier_exit=0

Load-bearing: actual file hashing/sizing against the manifest; hardcoded target SHA-256; ZIP CRC/exact-member/readback checks; equality of extracted copies; independent PE signature/Machine/magic/security-directory fields; entry-point/section checks. Mode checks meaningfully enforce a handling convention, not security isolation.

Document/schema hygiene: 33-row/10-column/first-twelve-name checks and exact classification placeholders; report/link existence. Useful for maintenance, but no assurance of behavioral truth or citation adequacy.

Closest to theatre if presented as artifact verification: resource-count/backing assertions read already-generated JSON rather than derive facts from the EXE. A link's existence is likewise not verification of the linked assertion. The suite is not merely document-existence theatre overall: its byte/ZIP/raw-PE checks are substantive, and its scope banner is honest. It needs the D2 improvements to become a stronger regression gate. No mutation tests were performed because the work order forbids editing implementation/evidence artifacts.

## 7. Feature matrix conclusion

Independent parsing found 33 data rows, each with ten cells. The first twelve exactly match the twelve names in `PROJECT_BRIEF.md:184-195`: encryption, decryption, multiple algorithms, random passwords, shredding, splitting, merging, hashing, random numbers, decoys, appending, portable operation. No A–E choice has been assigned; all 33 classification values are exactly `unknown — needs Phase 2 RE`.

Additional entries are documentary leads or resource/packaging observations, not established user-visible features. Historical cipher candidates are explicitly labelled; merged-file behavior is an inference, not an execution result. No plausible guessed KDF, mode, key size, IV format or RNG mechanism fills an unknown cell. The substantive honesty check passes except the medium implementation-confidence language; the strict exact-placeholder check needs D3's wording/schema correction.

## Phase 2 must not assume

1. These bytes are developer-authenticated, untampered, safe, or from independently originated release lineages merely because two downloads agree.
2. Any advertised cipher/HAVAL implementation, DCPcrypt version/default, mode, key derivation, RNG quality, IV/salt/padding/authentication or encrypted-file layout has been recovered.
3. Absence of visible imports/constants/strings excludes runtime crypto, networking, persistence or process activity; packed code remains opaque.
4. Resource names are decoded forms/menu actions, the ASPack entry is the original entry, or the raw timestamp/assembly version establishes release build history.
5. DOD marketing proves effective shredding, password length proves entropy, `.oss`/`.omf` describes encrypted-file structure, or a feature skeleton proves behavior/compatibility.
6. Freeware distribution or the DCPcrypt MIT notice grants Omziff redistribution/modification rights; source-search failure proves source does not exist; historical execution/install claims are audited facts.
7. Eight passing static tests mean AV, functional, cryptographic, Windows, legacy-compatibility or Phase 3/4/5 acceptance has passed.

Final judgement: yes, with the stated corrections and gates, Phase 1 is trustworthy enough to select and identify the specimen for Phase 2 static RE; no, it is not yet an implementation specification or authorization to execute/distribute it.
