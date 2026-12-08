# Crypto identification — what is actually evidenced in this binary (Phase 2)

Evidence: [62_crypto_identification.txt](evidence/62_crypto_identification.txt) (raw scan output),
[64_dfm_main_form.txt](evidence/64_dfm_main_form.txt) (DFM component list),
[66_packageinfo_units.txt](evidence/66_packageinfo_units.txt) (linked Delphi units),
[63_feature_strings.txt](evidence/63_feature_strings.txt) (cipher error/name strings).
Raw inputs: `vendor/omziff/analysis/crypto_hits.json`, `dfm_main.json`, `findings.json`.
Reproduce: `.venv/bin/python scripts/scan_crypto_constants.py` (tables generated from their
mathematical definitions by `scripts/crypto_constants.py`, not transcribed by hand).

## 0. Read this first — the readme's ALGORITHMS table is wrong for this binary

The bundled `readme.txt` `ALGORITHMS` table is explicitly labelled **v0.0.8.5** (Phase 1,
[25_readme.txt](evidence/25_readme.txt)). It lists ciphers this v3.3 binary does not
contain (CAST256, MARS, RC2, RC5, RC6 …). **Do not use it as the algorithm list.**

The algorithm set actually evidenced for **this** binary is **7 block ciphers + 3 hashes**,
corroborated by three separate in-binary artefacts that agree exactly:

1. **DFM component list** — the main form `TForm1` instantiates ten `TDCP_*` components:
   `TDCP_blowfish, TDCP_cast128, TDCP_gost, TDCP_idea, TDCP_misty1, TDCP_rijndael,
   TDCP_twofish` (ciphers) and `TDCP_sha1, TDCP_haval, TDCP_rmd160` (hashes).
2. **`PACKAGEINFO` linked units** — `DCPcrypt`, `Blowfish`, `Cast128`, `Gost`, `IDEA`,
   `Misty1`, `Rijndael`, `Twofish`, `SHA1`, `Haval`, `RMD160`, `Base64`.
3. **Cipher error strings** — `Blowfish/Cast128/Gost/IDEA/Misty1/Rijndael/Twofish:
   Invalid key size - %d` and `…: Not initialized`, plus `SHA1: Not initialized`,
   `Haval: Not initialized`, `RipeMD-160`.

Those three artefacts are three *encodings within the same binary* (DFM component list,
`PACKAGEINFO` unit list, embedded error strings) — not three independent observations. They
establish which cipher/hash units are **linked into** the image. The `CAlgorithmCBx.Items`
combo list itself is **not recovered**, so "the 7-cipher set" is the linked `TDCP_*` /
`PACKAGEINFO` set that the combo box presents — an inference (medium confidence), not a
recovered UI item list.

This matches the readme's **ABOUT** prose (`Blowfish, Cast128, Gost, IDEA, Misty1,
Rijndael (also known as AES/Rijndael), and Twofish`) but contradicts the readme's
v0.0.8.5 `ALGORITHMS` table.

## 1. Three distinct evidentiary levels — keep them apart

* **Unit compiled in** — a DCPcrypt unit name is in `PACKAGEINFO` and/or a `TDCP_*`
  component instance exists on the DFM. Proves the code is *linked*; proves nothing about
  runtime selection.
* **Table present** — the published constant table is physically present at a VA, matched
  unit-for-unit against a table generated from its mathematical definition. Proves the
  *key-schedule/round table* is embedded; still does not prove the cipher runs.
* **Code path exercised** — the cipher is actually selected and executed. **None is
  established**: the binary has never been run (no Windows/Wine on this host), so there is
  no call site, no differential and no known-answer vector. Every "table present" row below
  is at level 2, not level 3.

## 2. Candidate table — one row per candidate

`match` = consecutive units matching the generated table, out of the table's total units.
All table hits are in section `DATA`.

| candidate | level 1 — compiled in | level 2 — table @ VA (match) | confidence | what would falsify it |
| --- | --- | --- | --- | --- |
| **Blowfish** | `TDCP_blowfish` on DFM; `Blowfish` unit; `Blowfish: Invalid key size - %d` | P-array `@0x4f27c8` (18/18) and full P-array + 4 S-boxes `@0x4f27c8` (1042/1042); S-box 0 `@0x4f2810` (256/256) | **high** (table present + compiled in) | a construction that embeds the exact 1042 pi-digit words without being Blowfish |
| **AES / Rijndael** | `TDCP_rijndael` on DFM (`BlockSize=128, MaxKeySize=256`); `Rijndael` unit; `Rijndael: Invalid key size - %d` | forward S-box `@0x4edad0` (256/256); inverse S-box `@0x4efbd0` (256/256) | **high** | a 256-byte permutation equal to the AES S-box but not used as AES |
| **Twofish** | `TDCP_twofish` on DFM; `Twofish` unit; `Twofish: Invalid key size - %d` | q0 permutation `@0x4f25c8` (256/256); q1 permutation `@0x4f26c8` (256/256) | **high** for the q permutations | the Twofish MDS matrix is *not* found as a byte table (it is usually computed); no falsification of q0/q1 |
| **CAST-128** | `TDCP_cast128` on DFM; `Cast128` unit; `Cast128: Invalid key size - %d` | S-box 1 **prefix** `@0x4ebad0` (6/6 published words) | **medium** (prefix only) | S-box 1 diverging from the published table beyond word 6 |
| **GOST 28147** | `TDCP_gost` on DFM; `Gost` unit; `Gost: Invalid key size - %d` | none located — the standard test S-box set was searched and **not found** | **medium** (compiled in; GOST S-boxes are frequently supplied/parameterised at run time) | the compiled GOST code being unreachable, or a non-standard S-box set |
| **IDEA** | `TDCP_idea` on DFM; `IDEA` unit; `IDEA: Invalid key size - %d` | "multiplication table" hits `@0x4e99b0, 0x4e99c5, 0x4e99e6, 0x4eb1b4, 0x4eb1d5, 0x4eb234, 0x4eb255, 0x4f0cd0, 0x4f3ec0` (10/10 each) — **weak** | **low** for the "table" (the match is just the ascending powers-of-two pattern `01 00 02 00 04 00 …`, which occurs incidentally) | the hits being unrelated data; IDEA's real tables are not recovered |
| **Misty1** | `TDCP_misty1` on DFM; `Misty1` unit; `Misty1: Invalid key size - %d` | none searched/known | **medium** (compiled in only) | the unit being linked but never instantiated |
| **SHA-1** | `TDCP_sha1` on DFM; `SHA1` unit; `SHA1: Not initialized` | no bulk table exists for SHA-1; the IV is not present as a contiguous block (see §3) | **high** (compiled in) | — |
| **HAVAL** | `TDCP_haval` on DFM (`Algorithm=Haval, HashSize=256`); `Haval`/`TDCP_havald` units; `Haval: Not initialized` | none needed (HAVAL has no fixed bulk table); the pi-word init state is **not** found | **high** (compiled in) | — |
| **RIPEMD-160** | `TDCP_rmd160` on DFM; `RMD160` unit; `RipeMD-160` | none needed; IV not found as a contiguous block | **high** (compiled in) | — |
| **Base64** | `Base64` unit linked | n/a — encoding, not a cipher | **high** (compiled in) | — |

**Compiled-in, but a table is *not* expected:** the three hashes (SHA-1/HAVAL/RIPEMD-160)
have no large constant table in the way Blowfish/AES/CAST/Twofish do; "no table" is not
evidence against them.

## 3. Negative results (recorded honestly)

Full-table searches that returned **no hit** ([62](evidence/62_crypto_identification.txt)):

* MD5 sine table `T` — no hit.
* SHA-256 `K` constants — no hit.
* MD5 initial state, SHA-1 initial state, RIPEMD-160 initial state — no hit.
* HAVAL/SHA-256 pi-word initial state — no hit.
* GOST 28147 standard test S-box set — no hit.
* RC5/RC6 P-constant chain — no hit.

**Single-word hits in `CODE` are NOT equivalent to a full table match.** These constants
appear as isolated 4-byte immediates, not as a table:

| constant | occurrences | where (VA / section) |
| --- | --- | --- |
| MD5/SHA-1 seeds `0x67452301`, `0xEFCDAB89`, `0x98BADCFE`, `0x10325476` | 2 each | `CODE` (`0x4a9359`/`0x4b1061` …) |
| SHA-1 seed `0xC3D2E1F0` | 2 | `CODE` (`0x4a9375`, `0x4b107d`) |
| SHA-1 round consts `0x5A827999`, `0x6ED9EBA1`, `0x8F1BBCDC` | 17 each | `CODE` |
| SHA-1 round const `0xCA62C1D6` | 1 | `CODE` (`0x4a92af`) |
| SHA-256 seeds `0x6A09E667`, `0x5BE0CD19` | 0 | — |
| Blowfish pi word `0x243F6A88` | 2 | `CODE 0x4ad275` **and** `DATA 0x4f27c8` (the table) |
| Blowfish S0 word `0xD1310BA6` | 2 | `CODE 0x4abf06` **and** `DATA 0x4f2810` |
| CAST-128 S1 word `0x30FB40D4` | 1 | `DATA 0x4ebad0` |
| IDEA `0x00010001` | 34 | `CODE`/`DATA`/`.rsrc` — generic |
| RC5/MARS/TEA delta `0x9E3779B9` | 0 | — |

Interpretation (medium confidence, *inference*): the `0x67452301 … 0xC3D2E1F0` immediates
near the SHA-1 code region are consistent with SHA-1 (and possibly RIPEMD-160) IV
initialisation inlined as immediates, and the SHA-1 round constants with inlined round
maths. This is **not** a table match and is **not** proof that SHA-256 is absent (it only
shows the SHA-256 IV words are not present as immediates).

Structural extras ([62](evidence/62_crypto_identification.txt)): three 256-byte bijective
permutations (`@0x4edad0` and `@0x4efbd0` are the AES S-box/inverse; `@0x4eb2b0` is
**unidentified**); the Twofish MDS byte matrix was not found; seven 4 KiB blocks of
1024 pairwise-distinct dwords sit in the `DATA` table region `0x4ec000–0x4f2000`
(consistent with the Blowfish/CAST/Twofish S-box region).

## 4. Modes / IV / KDF / RNG — unestablished

**No mode, IV, padding, salt, key-derivation, passphrase-encoding or RNG claim is made.**
None is evidenced by a call site, a mode constant or a differential. In particular:

* Which cipher is *selected* at run time is unestablished (the combo box is `Sorted`, so the
  UI order is alphabetical, but that says nothing about default selection).
* Passphrase-to-key conversion, IV generation/storage, padding, and any integrity/
  authentication step are **unestablished**.
* The "secure random" button label (DFM `SecureRandomBtn '&Create'`) is a UI string, **not**
  evidence of a CSPRNG.

These remain Phase 3/4 questions requiring an authorised Windows sandbox.

## 5. What the orchestrator independently re-derived

[04_orchestrator_verification.md](04_orchestrator_verification.md) re-derived the AES
S-box from GF(2⁸) algebra and matched it 256/256 against the image, and matched the
Blowfish and CAST-128 tables, independently of this worker's JSON. Those VAs
(`0x4edad0`, `0x4efbd0`, `0x4f27c8`, `0x4f2810`, `0x4ebad0`) and the `.omf` marker
(`0x4e7a18`) are re-checked again from raw bytes in `tests/verify_phase2.py`.
