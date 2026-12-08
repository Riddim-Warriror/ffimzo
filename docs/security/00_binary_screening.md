# Binary screening — Phase 1 static-only entry

## Disposition

UNTRUSTED / NOT CLEARED FOR EXECUTION. No local AV engine exists in the available host workflow; no AV scan was performed. PATH/package discovery found no ClamAV engine or the queried vendor packages ([01_host.txt](../reverse_engineering/evidence/01_host.txt)). This is not an exhaustive census of every file on the machine, but no usable local AV is available. The work order prohibits executing the Windows target or installing Windows/Wine/x86 emulation. No target or bundled launcher was executed.

Screened target: `vendor/omziff/original/Omziff.exe`, 424960 bytes, SHA-256 `780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7` ([38](../reverse_engineering/evidence/38_cross_mirror.txt)). The same EXE and readme occur byte-for-byte in the independently fetched LiberKey package (`cmp` exit 0 for both). Cross-mirror agreement is provenance corroboration, not proof of safety or developer-authenticated originality.

## Public hash lookup pass

No binary upload, account sign-in or authenticated API query was performed. Only the public hash and ordinary web requests were sent.

| Lookup | Actual result | Interpretation |
|---|---|---|
| Exact SHA-256 web search | Returned empty web-result array; query recorded in [50](../reverse_engineering/evidence/50_search_log.txt) | No indexed result recovered. This does not imply a clean or unknown-to-scanners file. |
| `https://www.virustotal.com/gui/file/780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7` | HTTP 200, HTML application shell; full headers/body [39](../reverse_engineering/evidence/39_vt.txt) | No actual engine result/report retrieved; verdict unavailable. |
| `https://metadefender.opswat.com/results/file/780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7/hash/overview` | Redirect to `https://metadefender.com/results/hash/780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7`, HTTP 200 HTML app shell; [40](../reverse_engineering/evidence/40_metadefender.txt) | No actual multi-engine verdict retrieved. |

HTTP 200 on a JavaScript shell is NOT a successful scan lookup. No detection ratio, last-analysis date or malware label is asserted. The lookup pass is complete as an attempted pass; the malware-verdict requirement remains blocked.

## Static suspicious-behavior triage

Confidence labels refer to the described observation, not to safety. Raw imports: [29](../reverse_engineering/evidence/29_imports_exports.txt); full ASCII/UTF-16LE strings: [30](../reverse_engineering/evidence/30_strings.txt); filtered strings: [31](../reverse_engineering/evidence/31_relevant_strings.txt); explicit search terms/hits: [49](../reverse_engineering/evidence/49_static_summary.txt).

| Category | Observation | Assessment |
|---|---|---|
| Dynamic API resolution | GetProcAddress, LoadLibraryA, GetModuleHandleA imported | High-confidence capability. Original imported behavior may be hidden by unpacking/dynamic resolution. Not malicious by itself. |
| Registry / persistence | RegQueryValueExA imported twice; no visible RegSetValue/RegCreateKey/RunOnce/CurrentVersion\\Run strings in tested encodings | High-confidence visible observations. Query is a read; no persistence write established. Packing prevents exclusion of persistence. |
| Networking | No visible WinInet/InternetOpen/WinHttp/WS2_32/URLDownloadToFile/connect hits and no network DLL in visible import list | High-confidence negative result over the packed bytes, not proof of offline-only behavior. |
| Process/shell invocation | ShellExecuteExA imported | High-confidence capability; target/arguments unknown. Could serve benign UI helpers, but purpose not traced. |
| Ransomware indicators | No visible ransom/bitcoin/vssadmin/powershell string hits | High-confidence limited scan result; no behavioral conclusion. Encryption and shredding are intentionally advertised features and are not alone malware evidence. |
| Loader error | `LOADER ERROR` at file 0x6607b / VA 0x52847b | High-confidence string; consistent with loader stub, not target crypto error recovery. |
| Packing | `.aspack`, `.adata`, near-8-bit CODE/DATA entropy, entry point in `.aspack` | High-confidence ASPack-family indicator; full runtime imports/control flow/resources obscured. Packing is not a verdict. |
| Signature | Manual PE security directory offset=0,size=0 | High-confidence absence of embedded Authenticode certificate ([33](../reverse_engineering/evidence/33_manual_signature.txt)). No publisher-authenticated hash chain; catalog signature not checked. |
| Mitigation flags | DLL characteristics 0 in stored PE header | High-confidence metadata ([27](../reverse_engineering/evidence/27_pe_headers.txt)); actual runtime mitigation policy not evaluated. |

The archived developer FAQ says no shell extension was added to preserve portability ([05](../reverse_engineering/evidence/05_wayback.txt)). That is a documentary statement, not proof the application never accesses the registry; the visible registry query import illustrates the distinction.

## Cryptographic and destructive-operation cautions

The readme advertises a CSPRNG and DOD 5220.22-M shredding, but neither implementation nor security properties have been validated ([25](../reverse_engineering/evidence/25_readme.txt)). No local plaintext/ciphertext test vectors were generated. Modes, KDF, IV/nonce/salt generation, authentication and password encoding remain unknown. Related DCPcrypt source does not establish target defaults. Password generation is documented as 3–20 characters, but distribution, alphabet and entropy are not recovered. These are unresolved risks, not newly proven vulnerabilities.

No filesystem shredding, encryption, deletion test, registry operation or process launch from the sample was attempted. The downloaded artifacts remain under the gitignored `vendor/omziff/`; execute bits were removed from extracted EXEs. This is a handling measure, NOT a sandbox guarantee. The LiberKey launcher is an extra untrusted PE and was not individually screened; do not launch it.

## Required before execution / distribution

Project recommendations:

1. Obtain a real hash-matched multi-engine result or local AV scan on an appropriately isolated analysis host; preserve scanner versions, dates and raw results. A clean result alone would still not prove safety.
2. Review source/licensing and unpacking constraints; restore packed imports/resources in Phase 2 before claiming absence of network/persistence activity.
3. If authorized later, use an isolated disposable Windows VM on another host, no personal files/credentials/shared writable folders, controlled networking, snapshots and disposable test inputs. Do not install an emulator on this Pi to evade the work-order restriction.
4. Never present this Phase 1 baseline as a malware clearance, cryptographic audit, secure-deletion validation or legacy-compatibility certification.
