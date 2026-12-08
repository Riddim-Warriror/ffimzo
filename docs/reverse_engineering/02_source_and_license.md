# Source-code and licence investigation

## Conclusion

No source recovered for the Omziff application. Freeware ≠ open source.

Related component source IS available: DCPcrypt, which the bundled Omziff readme explicitly credits. This is a useful Phase 2 lead, not the recovered Omziff source tree and not proof of its algorithms, defaults or file format. No licence recovered grants permission to copy, translate, modify or redistribute Omziff-specific code/assets. An independently written interoperable Rust replacement may be feasible, but the Omziff licence does not itself authorize that project; legality of reverse engineering/interoperability exceptions must be reviewed for the relevant jurisdiction and distribution context. These are conservative project constraints, not a legal opinion.

## Evidence hierarchy

1. The acquired ZIP contains exactly `Omziff.exe` and `readme.txt`; neither archive carries Omziff source. The LiberKey repack adds packaging/launcher/configuration files, not Omziff source ([16](evidence/16_liberkey_listing.txt), [36](evidence/36_zip_listing.txt)). Its English licence pointer directs to `\App\Omziff\readme.txt`; file hash is retained in [35](evidence/35_hashes.txt).
2. The packaged readme identifies `xtort.net © Omziff v3.3`, `By xtort.net © 2003/2009`, date `1/12/2009`, and names Xtort/xtort.net/Kenny Heimbuch in its liability terms. It attributes the base implementation: `Based on the DCPcrypt routines demo from David Barton.` ([25](evidence/25_readme.txt)). Confidence: high for these statements, not for independently verified authorship/history.
3. The developer's archived product page advertises freeware v3.3 and links the original ZIP, but no Omziff source link or open-source grant was recovered there ([05](evidence/05_wayback.txt)). Its mention of an open-source program refers to PINS, not Omziff. The archived software index distinguishes another product, Protopad, as having source available; that is not permission for Omziff ([45](evidence/45_wayback_software.txt)).
4. Mirror metadata calls it Freeware ([07](evidence/07_download3k.txt), [08](evidence/08_liberkey.txt)); that label is not a licence to modify or redistribute.

## Actual Omziff terms found

The complete decoded licence is preserved in [25_readme.txt](evidence/25_readme.txt), LICENSE section (original bytes remain in the ignored artifact directory; hashes in [38](evidence/38_cross_mirror.txt)). Key provisions, quoted/closely summarized:

- Terms apply if the user clicks Accept or copies, installs or uses this copy; if not accepted, it says not to use the software.
- Xtort, xtort.net, Kenny Heimbuch and contributors disclaim liability for special/incidental/indirect/consequential losses.
- Software is provided `As Is`, without warranty; risk remains with the user.
- `By Installing And Using The Software You Are Agreeing To The Above Terms.`

Confidence: high for the text. No explicit grant to modify, distribute modified copies, sublicense, reuse assets or obtain source appears in the recovered licence. No explicit reverse-engineering prohibition appears in that text either. Absence of a prohibition is NOT affirmative permission; the acceptance/copying wording and applicable law require review. Keep the original binary out of a public release until redistribution rights are clarified. Public mirror availability does not establish a redistribution licence.

The readme's algorithm table marks various patents and non-commercial-use exceptions, but it explicitly describes v0.0.8.5 and is historical. It is not an up-to-date patent analysis or commercial licence for the complete program. Do not carry its patent claims forward as current facts ([25](evidence/25_readme.txt)).

## Searches actually performed

Queries and selected returned fields are logged in [50_search_log.txt](evidence/50_search_log.txt). Full direct-fetch HTTP responses are in the individually numbered evidence files.

| Search / source | Result and limits |
|---|---|
| `Omziff 3.3 download source code xtort` | Developer/mirror descriptions and WineHQ listing; no application source surfaced. |
| `Omziff source code licence xtort author` | PortableFreeware forum, FileForum, VETUSWARE and winPenPack descriptions; no source release recovered. |
| `"Omziff" "source" "code"` | PortableFreeware indexed comment yielded MediaFire ZIP; historical SAC v3.0.9 listing surfaced; no source. |
| `"Omziff" site:github.com` | Search returned empty web array. Direct GitHub repository search HTTP 200 returned `total_count: 0` ([23](evidence/23_github_search.txt)). Repository-name/metadata search is not exhaustive code search. |
| `"Omziff" "license" "copyright"` | Freeware descriptions and unrelated wordlists; no permissive application licence. |
| `"Omziff" "Kenny Heimbuch" source` | User discussions/software descriptions; no recovered author source release or explicit reuse permission. Do not attribute an unrelated namesake obituary to this author. |
| Original xtort product page/download | DNS failure now ([04](evidence/04_xtort.txt), [09](evidence/09_original_zip.txt)); developer HTML recovered via Wayback ([05](evidence/05_wayback.txt), [45](evidence/45_wayback_software.txt)). |
| Wayback original ZIP/CDX | Replay followed archived redirect to 404 ([10](evidence/10_archive_zip.txt)); ZIP CDX requests returned empty arrays ([11](evidence/11_cdx.txt), [17](evidence/17_cdx_www.txt), [18](evidence/18_cdx_wildcard.txt)). Broader source/path query returned 503 ([52](evidence/52_wayback_source.txt)). Not proof no other snapshots exist. |
| PortableFreeware listing/forum | Direct requests 403 ([03](evidence/03_portablefreeware.txt), [13](evidence/13_forum.txt), [44](evidence/44_portable_alt.txt)); indexed excerpts available in [50](evidence/50_search_log.txt). |
| Softpedia / SnapFiles / MajorGeeks | 403 / available page says application unavailable / empty 200 search page ([02](evidence/02_softpedia.txt), [06](evidence/06_snapfiles.txt), [14](evidence/14_majorgeeks.txt)). |
| VETUSWARE historical release | Indexed 3.3 entry found; direct fetch failed TLS certificate verification, curl exit 60 ([15](evidence/15_vetusware.txt)). No credentials used and verification was not bypassed. |
| SourceForge directory `q=omziff` | HTTP 403 ([24](evidence/24_sourceforge.txt)); cannot conclude no SourceForge project exists. |
| `"DCPcrypt" "David Barton" license source` | Several public mirrors and Debian documentation surfaced; CHERTS mirror fetched and independently inspected. |

No emails sent, author contacted, account used, or source licence inferred from the absence of a repository. No paid/private source archives searched. Confidence: high that no Omziff source was recovered in this bounded investigation; low for any claim that none exists anywhere.

## Recovered related component source and licence

Repository: https://github.com/CHERTS/DCPcrypt

Fetched tree: `d0d893a334da860beb01141df6126ce8f369b4ff`, non-truncated API response ([41](evidence/41_dcp_tree.txt)). The saved readme and core unit were fetched from master; their Git blob IDs were computed locally and matched that pinned tree ([49](evidence/49_static_summary.txt)):

- `Readme.txt` blob `6473b75faa84d6467221a1d57d73d8abb7bfae57`, fetched body in [42](evidence/42_dcp_readme.txt).
- `DCPcrypt2.pas` blob `a0a544225ba0ae0306b77b07f0344ddb76d20ee5`, fetched body in [43](evidence/43_dcp_core.txt).
- FileEncrypt demo is present in the tree: `Demos/FileEncrypt/uMain.pas`, blob `05f41bc5eeac009a1b76e2be7cfe84d1bea0a275`; its source body has NOT been analyzed here.
- `Docs/MIT_license.txt` fetched at the pinned tree revision ([51](evidence/51_dcp_mit.txt)). That file is a generic MIT template with copyright placeholders, so the actual attributed permission is taken from the core unit, not the template alone.

The core unit carries `Copyright (c) 1999-2003 David Barton` and the MIT grant allowing use/copy/modification/merge/publication/distribution/sublicensing/sale subject to retaining the copyright and permission notices. Confidence: high for this fetched file's licence. Review each additional source/demo file before reuse; a repository-level description does not override per-file notices. Modern mirror revisions need not equal the historical library embedded in Omziff. The core source was fetched as licence evidence, not translated or matched to target code.

Debian documentation search independently described DCPcrypt as MIT; its direct endpoint yielded a challenge page, so it is corroborating search metadata only, not a fetched authoritative licence ([46](evidence/46_debian_dcp.txt), [50](evidence/50_search_log.txt)).

## Consequences for a clean-room Rust replacement

Project decisions / recommendations, not assertions of legal entitlement:

- May investigate observable behavior and document interoperability requirements where lawful, keeping packed-binary RE evidence separate from implementation. Obtain jurisdiction-specific review before deeper circumvention/unpacking or distributing a compatible product.
- Do not reuse Omziff-specific code, decompiler output, icon artwork, branding or copied UI text without adequate rights. Do not assume binary redistribution is allowed merely because use is free.
- A genuinely clean-room implementation team should consume a reviewed behavioral/file-format specification and independently obtained test vectors, not copy proprietary recovered code. This worker has inspected binary metadata and licensed DCPcrypt source; that history should be disclosed when defining personnel separation.
- Independently sourced MIT-covered DCPcrypt portions can be evaluated under their actual per-file licence, preserving notices. That grant does not relicense Xtort's modifications/application. Prefer audited maintained Rust primitives rather than transliterating old Pascal.
- Do not assume the broad historical cipher table, DCPcrypt key derivation defaults or demo file format prove Omziff compatibility. Match the actual release's behavior and validate with known plaintext/ciphertext vectors on an authorized Windows sandbox before claiming compatibility.
- No reimplementation or application-source licence decision is marked complete. Next legal action: clarify redistribution and clean-room scope; next technical action: recover the packed program's actual functional evidence under Phase 2 authorization.
