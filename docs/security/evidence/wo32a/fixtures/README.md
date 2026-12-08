# WO32a compatibility-oracle fixtures

Every file here is frozen evidence: the pre-rename binary (`target/release/omziff`,
size `2165304`, SHA-256
`4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34`) produced it,
and `../fixtures.sha256` records each one's SHA-256. Verify with:

```sh
cd <repo root> && sha256sum -c docs/security/evidence/wo32a/fixtures.sha256
```

All 33 payload files were regenerated in one run of `../generate-fixtures.sh`
(command-by-command transcript: `../fixture-generation.log`). The script is
committed so the set can be *recreated*, but note that the encrypted containers
are **not** byte-reproducible — a container embeds a fresh random 128-bit salt
and 96-/192-bit base nonce by design — so the committed bytes, not the script,
are the reference an ffimzo build must reproduce or read.

**The password is not a secret.** `pw.txt` contains the fixed test passphrase
`wo32a-compat-oracle`; it exists so a downstream run can decrypt the frozen
containers. These are disposable fixtures.

## What each fixture proves

### `plain/` — the plaintexts (deterministic, long-period LCG byte stream)

| file | bytes | edge case it pins |
|---|---|---|
| `empty.bin` | 0 | zero-length input: header + final tag, no chunks |
| `one-byte.bin` | 1 | the smallest non-empty chunk |
| `chunk-65536.bin` | 65536 | **exactly one chunk** (the default 64 KiB chunk size) |
| `chunk-plus-1.bin` | 65537 | one chunk + a 1-byte tail — off-by-one at a chunk boundary |
| `multi-chunk.bin` | 262151 | 4 full chunks + a 7-byte tail — several chunks and a partial final chunk |

`empty.bin`'s SHA-256 is `e3b0c442…b855`, the published SHA-256 of the empty
input — a free sanity check that the generator wrote what it claims.

The byte pattern is a 32-bit LCG (`state = 1103515245·state + 12345 mod 2^31`,
byte = bits 16–23) with period 2^31, chosen so **no two 64 KiB blocks repeat**.
A naive 256-periodic pattern would make every full chunk identical and could hide
a chunk-boundary or chunk-ordering defect; this one cannot.

### `containers/<cipher>/<case>.omziff` — the wire-format oracle

Both ciphers × all five sizes, encrypted with the CLI's **production defaults**
(Argon2id m=65536 KiB, t=3, p=4; 64 KiB chunks; no flags):

* `aes256gcm/{empty,one-byte,chunk-65536,chunk-plus-1,multi-chunk}.omziff`
* `xchacha20poly1305/{empty,one-byte,chunk-65536,chunk-plus-1,multi-chunk}.omziff`

Every one was decrypted back and compared byte-for-byte to its plaintext
(`../fixture-generation.log` → `PASS decrypt round-trip …`, 10/10). Together they
are the **pre-rename oracle**: after the rename, an ffimzo build must decrypt all
ten to the exact bytes in `plain/`, and the wire-constant ledger in
`../wire-constants.md` must still match. A rename that changes any of those
strings turns these ten files into "wrong password".

### `negatives/` — the cases that must FAIL

| file | what it is | expected |
|---|---|---|
| `aes256gcm-multi-chunk.tampered.omziff` | AES container with **one bit flipped** in the first ciphertext byte (offset 64) | `decrypt` exits **2**, writes no output |
| `xchacha20poly1305-multi-chunk.tampered.omziff` | same, XChaCha20-Poly1305 (offset 76) | `decrypt` exits **2**, writes no output |

The wrong-password case needs no artifact: decrypting any container above with any
other passphrase must exit **2** and publish nothing. All four negative runs are
recorded with their exit codes in `../fixture-generation.log`
(`EXIT_CODE=2`, `no output written`). This is what proves the fixtures are a
*format* oracle and not just "the tool prints something": tampering and a wrong
key are both rejected.

### `split/` — `omsf` v1

* `split-in.bin` — 100000 bytes, deterministic.
* `split-in.bin.omsf` — the manifest (`omziff-modern split manifest v1` marker,
  whole-file SHA-256, one line per part).
* `split-in.bin.omsf.part001…part004` — 4 parts of 32768 bytes.

Proves the manifest marker, the field layout, the `.omsf`/`.part` naming and the
per-part digests survive the rename. `generate-fixtures.sh` also merged the set
back and compared byte-for-byte (`PASS merge round-trip (omsf)`).

### `append/` — `oapx` v1

* `carrier.bin` — a 26-byte original payload with two appended records and their
  424-byte trailers (the 32-byte `OMZIFFMOD-APPEND-TRAILER-v1` magic appears
  twice; see `../wire-constants-ondisk.txt`).
* `list.txt` — the real `append --list` output: chain id, both record digests and
  `status: intact`.
* `one.txt`, `two.bin` — the two appended payloads (13 and 4096 bytes), kept so
  `--extract` can be re-checked.

Proves the trailer magic, the offset/length/digest layout and the chain walk.
Extraction of the original payload and of record 1 was compared byte-exact
(`PASS append extract original + record 1 byte-exact`).

### `decoy/`

* `decoys.decoy-manifest` — the real manifest (`omziff-modern decoy manifest v1`
  marker, one line per generated file with its size and digest).
* `decoys/<4 random-named files>` — the filler, 1–2 KiB each.

Proves the decoy manifest marker and suffix survive the rename and that
`decoy --remove` can still parse the manifest. **The filler is obfuscation, not
protection** and is not a security control (`SECURITY.md`); it is here as a
format artifact only.
