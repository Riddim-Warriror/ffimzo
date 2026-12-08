# Acquisition report — Omziff 3.3, Phase 1

## Result and authenticity boundary

Acquired a plausible original-format Omziff 3.3 ZIP and a separately hosted LiberKey 3.3 package. Their `Omziff.exe` and `readme.txt` are byte-identical (`cmp` exit 0 for both; [38_cross_mirror.txt](evidence/38_cross_mirror.txt)). The ZIP contains only those two files and passes `unzip -t` ([36_zip_listing.txt](evidence/36_zip_listing.txt)).

Confidence: high for measured bytes, cross-mirror agreement and the bundled version claim; medium for authenticity as the historical developer release. No developer-signed reference hash or original-server binary was recovered. Cross-mirror agreement does not cryptographically prove developer provenance or exclude common upstream tampering. This is not a signed/authenticated or malware-cleared release.

The original developer distribution was preferred but unavailable directly. The archived developer product page was recovered; it links `http://www.xtort.net/apps/omziff.zip` and advertises version 3.3 ([05_wayback.txt](evidence/05_wayback.txt)). The current domain failed DNS, and the archived download replay ended at HTTP 404. LiberKey's established software catalogue provided a repack. A PortableFreeware indexed historical comment then led to a MediaFire ZIP, used as the primary analysis archive only after byte-for-byte cross-check against LiberKey. The commenter/upload identity is not author authentication ([50_search_log.txt](evidence/50_search_log.txt)). No unrelated tool's binary was substituted.

No Windows binary or bundled launcher was executed. Scope is static inspection only.

## Artifacts and hashes

All paths are relative to `<repo>`. Binary/archive content is ignored by git; the complete measured inventory is tracked in [artifact_manifest.json](artifact_manifest.json) and [35_hashes.txt](evidence/35_hashes.txt).

| Artifact | Byte size | SHA-256 | Type / signature |
|---|---:|---|---|
| `vendor/omziff/omziff.zip` | 417130 | `f46bd6234cf96c11fe24e0d5d89408a717ca84ba266dfc7d3bf3202ffdfea640` | ZIP, two members; Authenticode not applicable to archive |
| `vendor/omziff/original/Omziff.exe` | 424960 | `780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7` | PE32 Intel i386 Windows GUI; no embedded Authenticode certificate |
| `vendor/omziff/original/readme.txt` | 6657 | `4e4aa53d1e961c73e46495f6d2e40489612cb9e764d9355bca9ea8a1931bb624` | CP1252 text; licence/readme, no signature check applicable |
| `vendor/omziff/Omziff_3.3.lks` | 444924 | `5e40af705c1eb95774b8ad4369fdd0322506c74c7fc5b23948fe0b625f4d9965` | 7z repack despite .lks suffix; archive signature not evaluated |

Additional required digest values, computed with `sha1sum` and `md5sum` ([38](evidence/38_cross_mirror.txt)):

| File | SHA-1 | MD5 |
|---|---|---|
| omziff.zip | `4f84bf9ccc02019a8adcb8a70af44b3ecd7523c4` | `03b91db6f0b32cd9b54b3930c2dbf7e7` |
| Omziff.exe | `1cf7763386e4ce9d452b8b665d310f78608eef78` | `917543beafa46bdc9aa79d3b4efaa905` |
| readme.txt | `8ee0a4b2af336c4414a6a0041a4dce167c964601` | `6e90c22fa52299e756a1f0ab50deb527` |

SHA-1/MD5 of the LKS and every extracted additional file are in the tracked manifest. These legacy hashes are identifiers, not signature/integrity trust mechanisms.

The matching LiberKey EXE is at `vendor/omziff/liberkey/Omziff/App/Omziff/Omziff.exe`. Extra LiberKey-specific files include `OmziffLKL.exe` (36579 bytes), launcher data, INI files, licence pointer files, app_logo.bmp and package.lbk ([16_liberkey_listing.txt](evidence/16_liberkey_listing.txt)). The launcher was never executed and its architecture/signature/behavior was not individually assessed; it is not the target binary. No such launcher/configuration file exists in the original-format ZIP.

## Exact download provenance and HTTP metadata

Acquisition occurred on 2026-11-03 UTC; each fetch records its own UTC timestamp, exact curl arguments, exit code, requested/final URL, response headers, body hash and text response where applicable. Full attempted-URL inventory: [55_fetch_inventory.txt](evidence/55_fetch_inventory.txt). Bodies and header copies are additionally preserved under ignored `vendor/omziff/research/`.

### Primary ZIP

Discovery page: `https://www.mediafire.com/file/m0ln0jma3iq/omziff.zip` (HTTP 200; [22_mediafire.txt](evidence/22_mediafire.txt)). Exact fetched link:

`https://download1348.mediafire.com/om88jke6q5vgw6d1pUYzr5pNu7ZKJjL9521toy8yD0kCrbJkhbD6cbyDkZAj4cV62PQr7s74DnWGtMDCBYmhBdVVCqkbW4to8pD6qbLOV9PHKT8yEx5FhNDxMqlG0WIa4maFzHF0gxiH1lAYu4TttzV9TzMd6LbJsMKAmSfdEMhk/m0ln0jma3iq/omziff.zip`

[26_mediafire_zip.txt](evidence/26_mediafire_zip.txt) records curl exit 0 / HTTP 200, no download redirect, `content-type: application/zip`, `content-length: 417130`, `content-disposition: attachment; filename="omziff.zip"`, `date: Tue, 03 Nov 2026 22:38:54 GMT`, `cache-control: no-store`. No Last-Modified header was supplied. The tokenized CDN URL may expire; retain the stable discovery URL and hashes.

### Independent comparison repack

Catalogue: `https://www.liberkey.com/en/catalog/security/encryption/omziff.html` ([08](evidence/08_liberkey.txt)). Requested package `https://update.liberkey.com/packages/Omziff_3.3.lks`; HTTP 302 to `https://update.liberkey.com/packages/data/Omziff_3.3.lks`, then HTTP 200, curl exit 0. Headers include `content-length: 444924`, `last-modified: Tue, 15 Sep 2009 08:53:53 GMT`, `etag: "6c9fc-47399ebf90a40"` ([12_liberkey_package.txt](evidence/12_liberkey_package.txt)). Curl reported a text/html content type inherited across the chain, but `file`/`7z` identify actual 7z bytes; MIME/suffix are not relied on for file identity.

## Acquisition attempts, including failures

Full URLs, redirect chains and failure diagnostics live in the cited files and [55](evidence/55_fetch_inventory.txt). HTTP status 000 means no HTTP response, not a server status.

| Source / purpose | Result | Evidence |
|---|---|---|
| Softpedia specified starting URL | HTTP 403 challenge | [02](evidence/02_softpedia.txt) |
| PortableFreeware specified `?id=312` | HTTP 403 challenge | [03](evidence/03_portablefreeware.txt) |
| Current developer product page | curl 6, DNS resolution failed | [04](evidence/04_xtort.txt) |
| Wayback developer product snapshot 20190408170932 | HTTP 200; original download link and FAQ recovered | [05](evidence/05_wayback.txt) |
| SnapFiles product page | HTTP 200, says Omziff currently unavailable | [06](evidence/06_snapfiles.txt) |
| Download3K | HTTP 200; offers developer link, not an acquired independent binary | [07](evidence/07_download3k.txt) |
| LiberKey catalogue/package | HTTP 200 catalogue; 302 → 200 package acquired | [08](evidence/08_liberkey.txt), [12](evidence/12_liberkey_package.txt) |
| Original `http://www.xtort.net/apps/omziff.zip` | curl 6, DNS failure | [09](evidence/09_original_zip.txt) |
| Wayback original download | Redirected replay to `20161205062849id_/http://xtort.net/apps/omziff.zip`, HTTP 404 | [10](evidence/10_archive_zip.txt) |
| Wayback ZIP CDX variants | HTTP 200, empty JSON arrays | [11](evidence/11_cdx.txt), [17](evidence/17_cdx_www.txt), [18](evidence/18_cdx_wildcard.txt) |
| PortableFreeware forum / alternate listing | HTTP 403 each; indexed extracts used as leads only | [13](evidence/13_forum.txt), [44](evidence/44_portable_alt.txt), [50](evidence/50_search_log.txt) |
| MajorGeeks `mg/search.php?search=omziff` | HTTP 200 with zero-byte body; no artifact obtained | [14](evidence/14_majorgeeks.txt) |
| VETUSWARE historical 3.3 page | curl 60, TLS certificate verification failure; did not bypass | [15](evidence/15_vetusware.txt) |
| MediaFire page/CDN link | HTTP 200 / 200, ZIP acquired and cross-checked | [22](evidence/22_mediafire.txt), [26](evidence/26_mediafire_zip.txt), [38](evidence/38_cross_mirror.txt) |
| Broader Wayback source/path query | HTTP 503 | [52](evidence/52_wayback_source.txt) |

Additional source/licence/security retrieval attempts and outcomes are recorded in [02_source_and_license.md](02_source_and_license.md) and [binary screening](../security/00_binary_screening.md), including GitHub, SourceForge, DCPcrypt, VirusTotal, MetaDefender, Debian challenge and a blocked TechRepublic page. Search-only leads are distinguished from fetched pages/artifacts in [50](evidence/50_search_log.txt).

## Version and original timestamps

- Claimed version: developer snapshot and LiberKey catalogue say 3.3 ([05](evidence/05_wayback.txt), [08](evidence/08_liberkey.txt)).
- Observed package version: bundled readme begins `xtort.net © Omziff v3.3`, dated `1/12/2009` ([25](evidence/25_readme.txt)); preserve that ambiguous date string rather than interpreting its locale.
- Binary does not expose an RT_VERSION resource in the parsed directory. Embedded manifest says `DelphiApplication`, assembly version `1.0.0.0`, which is not an Omziff product version ([47](evidence/47_embedded_manifest.txt), [49](evidence/49_static_summary.txt)). Thus binary-internal v3.3 is not independently confirmed; attribution is from the matched package/readme.
- ZIP stored DOS dates: Omziff.exe `2009-01-11 17:12:20`, readme.txt `2009-01-11 17:17:58`, no ZIP extra timestamp fields ([36](evidence/36_zip_listing.txt)). These have no timezone and are not trustworthy build-time proof.
- LiberKey 7z member dates printed by 7z: EXE `2009-01-11 16:12:20.0000000`, readme `2009-01-11 16:17:58.0000000` ([16](evidence/16_liberkey_listing.txt)). They differ by one displayed hour despite identical contents; timezone/repack handling is a possible explanation (confidence: low / inferred), not established history.
- PE timestamp raw `708992537` / `0x2a425e19`, interpreted UTC `1992-06-19T22:22:17+00:00`; this conflicts with release/package metadata and must not be claimed as the real build time ([33](evidence/33_manual_signature.txt)).

## PE/compiler/signature findings

`file`: `PE32 executable for MS Windows 4.00 (GUI), Intel i386, 10 sections` ([38](evidence/38_cross_mirror.txt)). PE linker fields are 2.25, Windows GUI subsystem=2, PE32 magic=0x10b, machine=0x14c; entry point is in `.aspack`. Delphi/VCL lineage is supported by embedded manifest/resource names and readme's DCPcrypt attribution; exact compiler release is not recovered. ASPack-family packing is strongly indicated, not UPX ([01_static_analysis.md](01_static_analysis.md), raw [27](evidence/27_pe_headers.txt)–[34](evidence/34_constant_scan.txt)).

Manual Authenticode check: Python `struct` locates e_lfanew=0x100, PE32 optional header, data-directory entry 4 at file offset 0x198, and reads certificate file offset=0,size=0. Thus no embedded WIN_CERTIFICATE/Authenticode signature exists. This independently checks the raw fields, not just `file` output. No osslsigncode was installed; certificate-chain validation is inapplicable to a missing embedded certificate. External catalog signatures were not searched ([33](evidence/33_manual_signature.txt)).

## Licence / redistribution result

The bundled readme contains an actual LICENSE section, not just a mirror label: copyright attribution to Xtort/xtort.net and liability text naming Kenny Heimbuch, terms binding use/copy/install, warranty and liability disclaimers. No explicit application-source, modification or redistribution grant was recovered ([25](evidence/25_readme.txt)). Freeware ≠ open source. Keep binaries/Omziff assets out of new-product redistribution pending rights review.

No source recovered for Omziff itself. Separately recovered DCPcrypt component source carries a David Barton MIT permission notice; it does not license Omziff-specific application code. Independent clean-room reimplementation is not affirmatively licensed by the recovered Omziff text; interoperability/RE legality requires jurisdiction/context review. Full search scope, exact terms and reuse constraints: [02_source_and_license.md](02_source_and_license.md).

## Host, packages and handling

Host evidence [01_host.txt](evidence/01_host.txt): aarch64 Linux, 3.7 GiB RAM, 62 GiB free disk at initial check. `objdump --info` lacked i386 PE targets and `objdump -x` rejected the sample ([20](evidence/20_file_objdump.txt)). This limitation was worked around for headers/imports/resources using pefile, not by installing emulators.

Packages installed in this work order:

- System/APT packages: none. No binutils-multiarch/radare2/osslsigncode needed for this bounded baseline.
- Project `.venv`: `pefile==2024.8.26`; venv bootstrapped pip 25.1.1 using Python 3.13.5 ([21](evidence/21_python_setup.txt), [56](evidence/56_toolchain_and_modes.txt)).
- No JDK/Ghidra, REA, Wine, QEMU, Windows or Rust dependencies installed. No builds or large downloads performed.

Existing `curl`, `file`, `unzip`, `7z` and Python were used. Archives were listed before extraction; members in these listings have no path traversal names. Extracted EXE execute bits were removed; current modes recorded in [56](evidence/56_toolchain_and_modes.txt) and checked in the verifier. Binaries, extra repack files and untrusted HTTP bodies stay under ignored `vendor/omziff/`; no uploads or credentials were used.

## Verification and deliverables

Reproduce static baseline with `.venv/bin/python scripts/inspect_static.py vendor/omziff/original/Omziff.exe`, then `scripts/summarize_evidence.py` via the same interpreter. Generate feature skeleton with `scripts/build_feature_matrix.py`; list recorded fetches with `scripts/list_fetches.py`. No target loading/execution is involved.

Verification command: `.venv/bin/python tests/verify_phase1.py`. Its raw result is [57_verification.txt](evidence/57_verification.txt); checks cover recorded hashes/sizes, archive CRC/members, mirror equality, independent PE/certificate fields, resource-backing limitations, all twelve required feature rows plus additional leads, report links and non-executable file modes. These are static/document tests, NOT functional, AV or cryptographic tests.

Deliverables: this acquisition report; [static analysis](01_static_analysis.md); [source/licence investigation](02_source_and_license.md); [binary screening](../security/00_binary_screening.md); [33-row, 10-column feature skeleton](../feature_matrix.md) (count from [54](evidence/54_feature_matrix_build.txt)); artifact manifest; reproducible scripts/tests; project progress/task/security/architecture pointers. Raw evidence remains in `docs/reverse_engineering/evidence/`; its final numbered-file count is printed by the verifier.

## Explicit blockers and next phase

1. No authorized Windows/Wine/x86 emulator on this host: execution, test vectors, runtime feature verification and behavioral malware screening blocked.
2. No local AV engine; public multi-engine web requests returned app shells without verdicts. No clean bill of health ([binary screening](../security/00_binary_screening.md)).
3. ASPack-packed code/imports/resources obstruct crypto call sites, full dialogs and file-format recovery. No target CryptoAPI/CNG/RNG/mode/KDF use established. Phase 2 unpacking/deeper RE required.
4. Native objdump cannot handle this x86 PE; pefile baseline works, but x86 disassembly tooling remains a separate decision if needed later.
5. No Omziff source or affirmative application-code/asset redistribution grant recovered. Some source/archival endpoints were blocked, empty or unavailable; not proof no source exists elsewhere.
6. Developer-authenticated original hash/signature and exact original compile date remain unavailable.

If authorized for Phase 2: first settle legal/clean-room boundaries, then select proportionate static ASPack unpacking and x86 analysis tooling, recover original imports/DFM resources/entry point, map crypto/file operations and compare with the separately licensed DCPcrypt demo as a hypothesis. Arrange a separate disposable Windows sandbox for actual observations/vectors. Do not claim compatibility or secure cryptography before that evidence exists.
