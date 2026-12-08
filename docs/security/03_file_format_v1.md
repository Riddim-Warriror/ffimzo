# OMZIFF v1 container format — specification

**Status:** normative for format version `1`. This document defines the on-disk
byte layout and the cryptographic construction. If this document and the code
ever disagree, **this document is normative and the code is the bug** (stated
also at the top of `crates/ffimzo-core/src/format.rs`).

**Normative implementation:**

| Concern | Source of truth |
|---|---|
| Header layout, parse and validation | `crates/ffimzo-core/src/format.rs` |
| Algorithm / KDF identifiers, wire values | `crates/ffimzo-core/src/algorithm.rs` |
| Key derivation (Argon2id) | `crates/ffimzo-crypto/src/kdf.rs` |
| AEAD sealing, per-chunk nonce derivation | `crates/ffimzo-crypto/src/aead.rs` |
| Chunk framing, AAD, final tag, atomic output | `crates/ffimzo-files/src/container.rs` |
| Temp-file placement for atomic output | `crates/ffimzo-files/src/tempout.rs` |
| Decryption cost policy (a **reader** policy, not the format — §10.1) | `crates/ffimzo-core/src/policy.rs` |

**Independent implementations of this document:**

* `scripts/interop_check_python.py` — a second, from-scratch implementation in
  Python over OpenSSL (`cryptography`) that parses a container produced by the
  Rust CLI, re-derives the key with a *different* Argon2id implementation,
  decrypts every chunk, validates the final tag and compares the plaintext byte
  for byte. It covers **both** ciphers: `cipher_id == 1` through OpenSSL
  `AESGCM`, and `cipher_id == 2` through OpenSSL `ChaCha20Poly1305` with the
  XChaCha nonce extension (HChaCha20) implemented inline and self-checked
  against draft-irtf-cfrg-xchacha-03 Appendix A.2 on every run. Both paths
  report **INTEROP PASS** and consume the container exactly, reproducing
  **300 031** plaintext bytes from a five-chunk container (300 191 bytes for
  AES-256-GCM, 300 203 for XChaCha20-Poly1305; measured on this host against
  containers written with the tool's own default parameters, `m=65536, t=3,
  p=4`). (The orchestrator's original run covered the default AES-256-GCM path;
  see `docs/security/04_phase5_orchestrator_verification.md` §3.) This is the
  proof that the format below is achievable by a third party.
* `scripts/cli_acceptance.sh` — a black-box acceptance run of the CLI (twelve crypto
  checks: round-trip, wrong password, tampered byte, truncation, canary absence,
  distinct containers, `info` without password, temp hygiene, framing size, a
  `SIGKILL` mid-stream that must leave no directory entry at all, a container read
  from a **pipe** on `/dev/stdin`, and the same through a **FIFO** — the last two
  being the regression for re-review defect D1). Phase 6 adds a thirteenth,
  non-destructive deletion-safety check; it does not change this format.

## 1. Conventions

* All multi-byte integers are **little-endian** unless a field explicitly says
  otherwise (the per-chunk nonce counter is the one exception: big-endian).
* "AEAD" means the sealed output of an AEAD cipher: `ciphertext || tag`, with the
  tag appended (postfix), which is what the RustCrypto `Aead` trait produces.
* The *authentication tag* is 16 bytes (128 bits) for both supported ciphers.
* `H` denotes the total header length; it is `52 + nonce_len` bytes.

## 2. Header layout (offset table)

Fixed prefix (40 bytes), a variable-length nonce, then a fixed 12-byte suffix:

```
offset    size            field                    notes
--------  --------------  -----------------------  ------------------------------------------
0         6               magic                    exactly "OMZIFF" (0x4F 0x4D 0x5A 0x49 0x46 0x46)
6         2               format_version (u16)     = 1; any other value is rejected
8         1               cipher_id (u8)           1 = AES-256-GCM, 2 = XChaCha20-Poly1305
9         1               kdf_id (u8)              1 = Argon2id
10        4               m_cost (u32)             Argon2id memory cost, KiB
14        4               t_cost (u32)             Argon2id iterations (passes)
18        4               p_cost (u32)             Argon2id lanes (parallelism)
22        1               salt_len (u8)            = 16 (fixed)
23        16              salt                     128-bit salt, random per encryption
39        1               nonce_len (u8)           12 for AES-256-GCM, 24 for XChaCha20-Poly1305
40        nonce_len       base_nonce               random per encryption
40+nonce_len  4          chunk_size (u32)         plaintext bytes per data chunk
44+nonce_len  8          plaintext_len (u64)      total plaintext length in bytes
```

`H = 52 + nonce_len` — i.e. **64 bytes** for AES-256-GCM (nonce_len 12) and
**76 bytes** for XChaCha20-Poly1305 (nonce_len 24).

### 2.1 Parse-time validation (before any key exists)

The header is validated structurally, in this order, and a container that fails
any rule is rejected *before* key derivation:

1. at least 40 bytes present, else `TruncatedHeader`;
2. bytes `0..6` equal `OMZIFF`, else `BadMagic`;
3. `format_version == 1`, else `UnsupportedVersion(v)`;
4. `cipher_id ∈ {1,2}`, else `UnknownCipher(id)`;
5. `kdf_id == 1`, else `UnknownKdf(id)`;
6. `m_cost >= 8 * p_cost` (saturating), `p_cost != 0`, `t_cost != 0`, else `BadKdfParams`;
7. `salt_len == 16`, else `BadSaltLength`;
8. `nonce_len == cipher.nonce_len()`, else `BadNonceLength`;
9. all `H` header bytes present, else `TruncatedHeader`;
10. `1024 <= chunk_size <= 67108864` (1 KiB … 64 MiB), else `BadChunkSize`.

These are **structural and range** rules only; they are the same for every reader
of the format, and they are the complete list. In particular there is **no upper
bound on `m_cost` or `t_cost` here** — deliberately, because the format must
accept a legitimate high-cost container. A *reader* applies its own cost policy on
top of these rules before deriving a key; that policy is **not** part of the wire
format and is specified separately in §10.1.

### 2.2 Identifier registry (append-only)

Identifier values are part of the wire format and are **never renumbered**.

* `cipher_id`: `1` = AES-256-GCM (NIST SP 800-38D; 96-bit nonce, 128-bit tag;
  256-bit key); `2` = XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03; 192-bit
  nonce, 128-bit tag; 256-bit key).
* `kdf_id`: `1` = Argon2id (RFC 9106), Argon2 version `0x13` (19).

## 3. Key derivation

```
key = Argon2id(
    password      = <the passphrase bytes>,
    salt          = header.salt (16 bytes),
    memory_cost   = header.m_cost (KiB),
    iterations    = header.t_cost,
    parallelism   = header.p_cost,
    output_length = 32,           # 256-bit key
    version       = 0x13,
    secret        = "",           # empty
    associated_data = ""          # empty
)
```

The three cost parameters are carried in the header and are **used as stored**,
so a file written with non-default costs is decrypted with its own costs. The
defaults used by this build are `m_cost = 65536` (64 MiB), `t_cost = 3`,
`p_cost = 4`.

The derived key is zeroised after use.

## 4. Body framing

The body is `chunk_count` data chunks followed by exactly one 16-byte final tag,
with no padding, no alignment and no trailing bytes.

```
chunk_count = ceil(plaintext_len / chunk_size)      # 0 when plaintext_len == 0
```

Chunk `i` (0-based) holds `n_i = min(chunk_size, plaintext_len - i*chunk_size)`
plaintext bytes. Only the last chunk may be short; its length is implied by
`chunk_size` and the authenticated `plaintext_len`.

For each chunk, in order:

```
nonce_i   = base_nonce with its last 8 bytes replaced by i as a big-endian u64
chunk_aad = "omziff/v1/chunk" || header_bytes           # 16 ASCII bytes + the H header bytes
ct_i      = AEAD_Seal(cipher, key, nonce_i, chunk_aad, plaintext_i)   # n_i bytes || 16-byte tag
```

`header_bytes` is the **exact serialised header**, not a re-serialisation: a
parser must feed back the bytes it read.

### 4.1 Per-chunk nonce derivation

The nonce for counter `c` is formed by copying `base_nonce` and overwriting its
**final 8 bytes** with `c` encoded as a **big-endian** `u64`; the leading
`nonce_len - 8` bytes are the random prefix from the header.

* Data chunks use counters `0, 1, 2, …, chunk_count-1`.
* The final tag uses the reserved counter `0xFFFFFFFFFFFFFFFF` (`u64::MAX`),
  which can never collide with a data chunk because a container would need
  `2^64 - 1` chunks to reach it.

Uniqueness is by construction: within one file every counter is distinct, and
across files the (key, nonce) pair is fresh because both the 16-byte salt and the
base nonce are independently random per encryption.

## 5. Final tag

```
digest      = SHA-256( ct_0 || ct_1 || … || ct_{chunk_count-1} )
              # over each chunk's full sealed output (ciphertext AND its 16-byte tag)
final_nonce = base_nonce with its last 8 bytes replaced by u64::MAX (big-endian)
final_aad   = "omziff/v1/final" || header_bytes || digest     # 16 ASCII bytes + H + 32
final_tag   = AEAD_Seal(cipher, key, final_nonce, final_aad, "")   # empty plaintext -> 16-byte tag
```

The final tag is written immediately after the last chunk. It binds the entire
ciphertext stream (through the SHA-256 digest) and the header, so **truncation**
and any reordering/duplication of chunks (also caught by the position-dependent
nonce) fail authentication. When `chunk_count == 0` the digest is the SHA-256 of
the empty string and the container is `header_bytes || final_tag`.

## 6. Container size

```
container_size = H + plaintext_len + 16 * chunk_count + 16
```

Framing overhead is therefore `H + 16*(chunk_count + 1)` bytes — `160` bytes for
a five-chunk AES-256-GCM file. `ffimzo info` reports this expected size and
whether the on-disk size matches (`size consistent`).

## 7. Decryption procedure

1. Parse and validate the header (§2.1); this yields `header_bytes` and the
   parameters.
2. **Free pre-checks (reader policy, no key needed)** — before spending anything,
   and before a single byte is written:
   * *Container size (regular files only).* Reject a header whose declared
     `plaintext_len` cannot fit in a file of that size, and reject any container
     whose size disagrees with the header's own size formula (§6). Both are
     arithmetic on public, unauthenticated data. A **stream** — a pipe, a FIFO, a
     character device, `/dev/stdin` — has no length (`st_size` is 0), so these two
     checks cannot run for one and are skipped rather than applied to a
     meaningless zero; `ffimzo decrypt` states this on stderr. Reading a container
     from a pipe is a supported input class (re-review defect D1).
   * *Destination capacity (every input, streams included).* Reject a header whose
     declared `plaintext_len` exceeds the free space on the destination
     filesystem. The number of plaintext bytes a container makes the reader write
     is exactly its declared length (§4), so this is an exact bound on the disk
     amplification a hostile container can buy; see §10.1.
3. **Decryption cost policy (§10.1)** — also before any key exists: refuse a
   header whose declared `m_cost`, `t_cost` or `p_cost` exceeds the reader's
   policy. This is a *reader* decision, not a format rule: the container may be
   perfectly valid.
4. Derive the key with the *stored* parameters (§3).
5. For `i in 0 .. chunk_count`: read `n_i + 16` bytes, derive `nonce_i`, call
   `AEAD_Open(cipher, key, nonce_i, chunk_aad, ct_i)`. Any failure is an
   authentication failure. Update the SHA-256 hasher with the raw `ct_i` bytes.
6. Read 16 bytes, derive the final nonce and `final_aad`, and verify the final
   tag. Failure is an authentication failure.
7. Assert the input is exhausted: **any byte after the final tag is rejected**
   (`TrailingData`).

Steps 2 and 3 are what stop an untrusted container from choosing how much CPU,
RAM and *disk* the reader spends before it can reject the file; steps 4–7 are the
format itself and are unchanged from version 1.

## 8. Atomic completion (write semantics)

Encryption and decryption to a path (`encrypt_file`, `decrypt_file`, and the
`*_reader_to_path` functions) write into a temporary file **in the destination
directory** (so the final step never crosses a filesystem), flush and `fsync` it,
and only then give it the target name. On any error — a short read, an I/O
failure, a failed tag — the temporary file is removed and the target is never
created or modified.

There are **two mechanisms for that temporary file, and the strongest guarantee
holds only on the first**:

| mechanism | when it is used | what the temporary file is |
|---|---|---|
| `O_TMPFILE` (primary) | Linux, whenever the destination filesystem supports it — the normal case | an unnamed inode: **no directory entry anywhere** |
| named fallback | the filesystem does not support `O_TMPFILE`, or `--temp-mode named` | `<dest>/.ffimzo-tmp-<pid>-<random>/payload` (directory mode `0700`, file mode `0600`) |

A private directory written by a **pre-rename** build (`.omziff-tmp-<pid>-<hex>`,
WO32b) is still recognised by the stale sweeper and reclaimed once its `pid` is
gone; the current prefix is `.ffimzo-tmp-`.

On the primary path the file is created with `openat(dir, ".", O_TMPFILE | O_RDWR
| O_CLOEXEC, 0600)`: an unnamed inode reachable only through its descriptor. It
is given the target name with `linkat(AT_EMPTY_PATH)` after the final tag has
verified — or, when the target already exists (reachable only with `--force`),
staged under a random name and `rename(2)`d over it. Mode `0600` is enforced at
creation on both paths, independently of the umask.

### 8.1 What is guaranteed, and on which path

**On the `O_TMPFILE` path** (the normal case):

* **No plaintext is reachable by any path before authentication completes** —
  neither the target nor a sibling temp file. While the bytes are unauthenticated
  they exist only as an unnamed inode, so a kill (`SIGKILL`, an OOM kill, power
  loss) at any moment before the link leaves no path in the destination
  directory. `scripts/cli_acceptance.sh` check 10 is the regression test for
  exactly this property.
* **No target file exists on failure**: wrong password, bad tag, truncation,
  trailer, size mismatch or any I/O error.

**On both paths**, the target receives its name only *after* the final tag has
verified. Every error this build can return is therefore graceful, and leaves no
target file and no plaintext reachable through the target.

### 8.2 Limits of this guarantee

The sentences above are qualified by this list — read it as part of the guarantee.

* **The named fallback cannot be made kill-proof.** On a filesystem without
  `O_TMPFILE` — and whenever `--temp-mode named` is used — the temp file is
  *named*, inside a private per-run directory. The implementation falls back to it
  only when it must. It is removed on the normal path, on any error, on a policy
  refusal and on the catchable signals `SIGINT`/`SIGTERM`/`SIGHUP`; directories
  left by runs whose process is gone are swept when a fallback run starts. But a
  **`SIGKILL` or power loss during a fallback run leaves that private directory
  behind, holding unauthenticated plaintext**: a *named* file cannot be made
  kill-proof, and the fallback exists precisely because the filesystem offered no
  anonymous file. (Measured independently in the re-review: a killed fallback run
  left 20 185 088 bytes of unauthenticated plaintext at
  `.ffimzo-tmp-<pid>-<hex>/payload`.) The primary path is unaffected, because
  nothing was ever named. The fallback can be forced for testing with
  `ffimzo decrypt --temp-mode named`.
* **The `--force` staging window holds authenticated bytes only.** When the
  target already exists the replacement is a `rename(2)` over a staged
  `.ffimzo-new-<hex>` name, i.e. atomic. A kill inside that microsecond window can
  leave the staged name behind with a **fully authenticated** copy in it — the
  final tag has already verified — so it is untidiness, not a disclosure.
* **The denied-`linkat` staging window holds authenticated bytes only.** If
  `linkat(AT_EMPTY_PATH)` is refused for any reason other than `EEXIST` (an LSM
  policy, an unusual filesystem), the link is retried once and the authenticated
  bytes are then *copied* into a staged `.ffimzo-new-<hex>` name and `rename(2)`d
  into place, rather than discarding an already-paid-for decryption. Same window,
  same authenticated-only content.
* **Nothing here zeroizes blocks.** Removing a name frees the storage; the old
  contents may survive on the medium until the space is reused. That is a
  media-sanitisation question (NIST SP 800-88; Phase 6), not a naming one.
* **The lower-level writer API carries none of this.**
  `decrypt_reader_to_writer` streams plaintext to the caller as chunks verify and
  therefore *can* hand out earlier chunks before a later chunk fails; callers that
  need the guarantee must use the path-based API. The `ffimzo` CLI uses the
  path-based API.

## 9. What is public, what is authenticated

**Public (cleartext, never secret):** the entire header — magic, version, cipher
id, KDF id, all three Argon2id cost parameters, salt, nonce length, base nonce,
chunk size and the exact plaintext length — plus the container's total size.
The salt and base nonce are random but are *not* secrets; they exist to make keys
and nonces unique.

**Authenticated (any change is detected):**

* the exact header bytes, supplied as associated data to every chunk and to the
  final tag — so a flipped cost parameter, salt or nonce fails authentication;
* every chunk's plaintext and its position in the stream (via the counter-based
  nonce and the chunk AAD);
* the whole ciphertext stream and its length (via the final tag over the
  SHA-256 digest and the authenticated `plaintext_len`), which rejects
  truncation, chunk reordering, duplication and any byte appended after the
  final tag.

**Rejected earlier instead, with a different error class.** A flipped `cipher_id`,
`kdf_id` or `version` is a *structural* error at parse time
(`UnknownCipher` / `UnknownKdf` / `UnsupportedVersion`, §2.1). The two
length-like fields, `chunk_size` and `plaintext_len`, are **not** caught by one
mechanism: which check rejects a flip depends on the value written *and* on
whether the reader knows the container's length, so a single categorical
sentence would be false for part of its domain. The table below gives the
per-input-class behaviour instead.

The rows are **measured** on the release binary (a 4096-byte plaintext encrypted
with `chunk_size = 65536`, so `chunk_count = 1`, AES-256-GCM; each row patches
one header field in place and decrypts the result once as a **regular file** and
once as a **stream** on `/dev/stdin`; every row fails closed with no output file
created):

| flipped field | container kind | exit | what caught it |
|---|---|---|---|
| `chunk_size` → outside `1024 ..= 67108864` (e.g. 512, `0xFFFFFFFF`) | regular file | 1 | parse-time `BadChunkSize` (§2.1 rule 10) |
| `chunk_size` → outside range | stream | 1 | parse-time `BadChunkSize` |
| `chunk_size` 64 KiB → 1 KiB (`chunk_count` 1 → 4) | regular file | 1 | size pre-check — `SizeMismatch` |
| `chunk_size` 64 KiB → 1 KiB | stream | 2 | chunk tag (authentication) |
| `chunk_size` 64 KiB → 128 KiB (`chunk_count` 1 → 1) | regular file | 2 | chunk tag (authentication) |
| `chunk_size` 64 KiB → 128 KiB | stream | 2 | chunk tag (authentication) |
| `chunk_size` 64 KiB → 32 KiB (`chunk_count` 1 → 1) | regular file | 2 | chunk tag (authentication) |
| `chunk_size` 64 KiB → 32 KiB | stream | 2 | chunk tag (authentication) |
| `plaintext_len` 4096 → 8192 | regular file | 1 | size pre-check — `PlaintextTooLarge` |
| `plaintext_len` 4096 → 8192 | stream | 1 | framing — `Truncated` |
| `plaintext_len` 4096 → 1024 | regular file | 1 | size pre-check — `SizeMismatch` |
| `plaintext_len` 4096 → 1024 | stream | 2 | chunk tag (authentication) |

The rules behind the rows: an out-of-range `chunk_size` is a *parse-time*
`BadChunkSize`; an in-range `chunk_size` flip that **changes `chunk_count`** is
caught on a regular file by the size pre-check (`SizeMismatch`); and an in-range
`chunk_size` flip that **preserves `chunk_count`** is caught by a **chunk tag**,
because both `chunk_size` and `plaintext_len` are part of the header bytes fed to
every chunk as associated data (§4) — so changing either invalidates the chunk
tags whether or not the reader knows the length. On the **stream** path the size
pre-check cannot run (§7 step 2), so a `plaintext_len` flip that *extends* the
declared output ends early as `Truncated` (exit 1) rather than at a tag, while a
flip that *shrinks* it still reaches the first chunk tag (exit 2).

The exit codes are uniform across this document, `ffimzo --help` and the test
suite: **1** structural or I/O, **2** authentication, **3** a reader policy
refusal (the KDF cost policy or the destination free-space policy).

**Confidential (encrypted):** the file contents only. The header is deliberately
*not* encrypted so that `info` can describe a container without the password.

## 10. What this format does not protect against

* **Metadata disclosure.** The header is cleartext, so an observer learns the
  cipher, the exact Argon2id costs, the salt, the base nonce, the chunk size and
  the exact plaintext length. Container size leaks the plaintext length.
* **Password-guessing.** Confidentiality reduces to the passphrase and the
  Argon2id cost. A weak passphrase is offline-brute-forceable, and the header
  advertises the exact cost an attacker must pay, so there is no guessing-cost
  ambiguity. This format provides no key stretching beyond Argon2id and no
  forward secrecy: passphrase + container ⇒ plaintext, whenever that is computed.
* **Cost-based denial of service, within the reader's policy.** `m_cost` and
  `t_cost` are attacker-chosen in the header and are not bounded above by the
  *format* (only `t_cost != 0`, `p_cost != 0` and `m_cost >= 8*p_cost` are
  enforced at parse time). A hostile container can therefore declare an enormous
  cost, and that cost is paid *before* any tag can be checked — so the defence is
  a **reader policy applied before key derivation**, specified in §10.1. With the
  default policy a hostile container is refused in microseconds instead of
  costing the reader minutes to decades; with `--allow-kdf-cost` the reader
  re-opens that surface deliberately, for a container it trusts.
* **Destination-disk amplification — bounded by the reader, not by the format.**
  A container of size *N* makes the reader write plaintext to the destination
  before the final tag can reject it: a ciphertext cannot be authenticated before
  it has been read, so no *format* rule can prevent this. The *reader* bounds it
  instead, exactly rather than heuristically, because the number of plaintext
  bytes a container makes the reader write is exactly its declared
  `plaintext_len` (§4). A declared length larger than the destination
  filesystem's free space is refused before any key is derived and before a byte
  is written (policy §10.1; CLI `--allow-low-disk`). **What remains, and is
  accepted:** a container whose declaration *does* fit the free space is still
  written out in full before the tag can reject it, so a hostile container can
  occupy up to the free space that was available when the check ran (transiently,
  with the target never appearing); and on the named fallback path a hard kill
  during that window leaves those bytes named (§8.2). Bounding *that* would need
  a streaming commitment to the ciphertext length, which is a wire-format change
  and therefore out of scope for version 1.
* **Key commitment.** AES-256-GCM and XChaCha20-Poly1305 are standard AEADs that
  are not *key-committing*; this format adds no commitment layer. In the
  multi-key scenarios where that matters, a ciphertext could in principle be
  crafted to decrypt under more than one key.
* **Replay / rollback.** An older container of the same file (e.g. from a
  backup) remains valid; the format carries no freshness, version counter or
  anti-rollback state.
* **Filename and file-system metadata.** Nothing outside the container bytes is
  authenticated. A container can be renamed, copied or re-dated freely, and the
  format says nothing about the original file name, permissions or timestamps.
* **Compression / traffic analysis of the plaintext.** Chunk boundaries are
  fixed by `chunk_size`, so this format leaks only the plaintext length; it makes
  no claim about any structure inside the plaintext itself.
* **Tamperer with the passphrase.** Anything that knows the passphrase can
  produce a validly authenticated replacement container. There is no signature
  or author authentication.

### 10.1 Decryption cost policy (a reader policy — **not part of the wire format**)

The format deliberately permits any Argon2id cost. A reader therefore applies a
documented ceiling of its own, **before deriving any key**, and refuses an
over-cost container as a *policy* decision rather than treating it as corruption.
Nothing in this section adds, removes or reinterprets a byte of a container:
containers above these limits are still valid per this specification, and every
other conforming implementation must still be able to read them.

| limit | default | rationale |
|---|---|---|
| `m_cost` | `1 048 576` KiB (1 GiB) | 16x the tool's own default of 64 MiB: room for a deliberate high-cost file, while a hostile header can no longer ask a 3.7 GB host for the 4 TiB the field allows. |
| `t_cost` | `64` passes | 21x the tool's own default of 3; bounds the multiplier an attacker can put on the memory cost. |
| `p_cost` | `64` lanes | Sanity bound only — lanes partition memory rather than parallelising here (the vendored Argon2 crate is built without its `parallel` feature). |
| total work `m_cost * t_cost` | `2 097 152` KiB-passes (2 GiB-passes, ≈4.5 s on the reference host) | The bound that matters for time: one 64 MiB pass costs ~0.14 s here, so the worst case a hostile header can buy is seconds. Bounding memory and iterations *separately* would still allow 64 GiB-passes (~2.5 min). |

The tool's own defaults (65 536 KiB / 3 / 4 = 196 608 KiB-passes) sit well inside
every limit: 16x headroom on memory, 21x on iterations, ~10.7x on total work.

* **CLI:** `--max-kdf-memory <KIB>`, `--max-kdf-iterations <N>`,
  `--max-kdf-parallelism <N>` and `--max-kdf-work <KIB_PASSES>` (each defaulting
  to the table above) *tighten* the ceiling; `--allow-kdf-cost` lifts it entirely
  for a container the user trusts and prints a warning. A refusal exits with
  status **3**, distinct from 1 (I/O/structural) and 2 (authentication), and the
  message names the offending field, its value, the limit and the override.
* **The work budget is the bound that caps time, and it is separate.** The three
  per-field flags cannot raise the `m_cost × t_cost` budget, so raising
  `--max-kdf-memory` alone does **not** admit a header that is over it — an
  `m_cost = 4 GiB, t_cost = 1` header is still refused (naming
  `m_cost * t_cost`), and `--max-kdf-work` is the flag that raises that bound.
  The flag help says so; `cli.rs` asserts it.
* **Destination capacity (a second reader policy, on the disk axis of the same
  defect).** Before any key is derived and before a byte is written, a container
  whose declared `plaintext_len` exceeds the free space on the destination
  filesystem is refused (`FileError::OutputAboveFreeSpace`, exit **3**,
  `--allow-low-disk` to opt out and a warning when it is used). This applies to
  **streams too**, where the container-size pre-checks above cannot run and it is
  the only bound left. The free space is read with `statvfs(2)`'s `f_bavail` for
  the destination directory; if it cannot be read the check is *skipped* (it must
  never be the reason a legitimate decryption fails). See §10 for what this does
  and does not bound.
* **Library:** `DecryptOptions::kdf_limits`, defaulting to
  `KdfCostLimits::DEFAULT`; `KdfCostLimits::UNLIMITED` is the opt-out. The
  remaining parameters are still used exactly as stored (§3) — the policy only
  decides whether to start.
* **`ffimzo info` never applies the policy and never runs the KDF.** It prints the
  declared values and adds a `kdf cost policy:` line that flags a header above the
  default limits, so a cautious user can inspect a suspect container safely.
* **Free pre-checks come first:** a header whose declared `plaintext_len` cannot
  fit in the file (or whose implied container size disagrees with the file) is
  rejected before the policy is even consulted (§7 step 2). A hostile container
  that lies about its length therefore costs no KDF work at all.
* **This section replaces earlier aspirational advice.** The format document used
  to say that callers "should impose their own time or cost limit"; this tool now
  does, by default. See the Phase 5 independent review
  (`docs/security/05_phase5_review.md`, findings F1/F2).

## 11. Versioning rules

* The `format_version` field is bumped for any change to the header layout, the
  AAD construction, the nonce scheme or the final-tag scheme. All four are
  frozen for version `1` and are covered by the interop evidence above.
* New cipher or KDF identifiers are appended; existing values never change.
* A build that does not understand a container's `format_version` rejects it
  with `UnsupportedVersion` rather than guessing.
