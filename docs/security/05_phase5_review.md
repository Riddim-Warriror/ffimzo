# Independent security review — Phase 5 crypto core and OMZIFF v1 container

**Author:** fable-bot (review/verification lane) — independent of the implementing lane
**Subject:** `crates/` (omziff-core / -crypto / -files / -cli / -legacy) at commit `894c8fa`
**Method:** adversarial read of the code plus reproduction on the real built binaries (debug and release). The happy path was *not* re-run for its own sake; every finding below has a minimal reproduction or an exact code citation.
**Host:** aarch64 Raspberry Pi, 3.7 GB RAM, 2 GB swap (1.1 GB already in use), 4 cores; `rustc/cargo 1.85.1`.
**Scope:** read-only. Only this file was written. Nothing outside the reviewed workdir was touched.

---

## 0. Bottom line

The **cryptographic construction is sound** and the **format/documentation is honest** — the
nonce scheme, the AAD binding, the final tag, the KDF parameter semantics and the interop
claim all survive adversarial checking. What does not survive is the **decryption-side
resource policy** and one **cleanup guarantee**: an untrusted container chooses how much CPU
and RAM the defender spends *before* any tag can be checked, and an abruptly-terminated
decrypt leaves unauthenticated plaintext in the destination directory.

Highest-severity first: **F1**, **F2** (resource exhaustion before authentication — real,
reproduced, bounded); **F3** (temp file, incl. full plaintext, survives abrupt termination);
then **F4**–**F6** (lower). Verdicts per area are in §3.

Judgement (one line): **safe to build Phases 6–8 on as a *format* and *crypto core*; not yet
safe to expose as a decryptor of untrusted files.** Fix F1+F2 (a decryption cost policy) and
F3 (abrupt-termination cleanup) first. Neither is hard, and neither requires changing the
frozen v1 wire format.

---

## 1. Findings (exploitable / behavioural first)

### F1 — HIGH — Unbounded `t_cost` in an untrusted header: CPU-exhaustion DoS before authentication

**Where:** `crates/omziff-core/src/format.rs:147` is the *only* bound applied to the Argon2id
parameters:

```rust
if m_cost < p_cost.saturating_mul(8) || p_cost == 0 || t_cost == 0 {
    return Err(FormatError::BadKdfParams { m_cost, t_cost, p_cost });
}
```

There is no upper bound on `t_cost`. `crates/omziff-files/src/container.rs:229-231` then
derives the key *immediately after* the header is parsed and *before* the body is read, the
file size is checked, or any tag is verified:

```rust
let params = Argon2Params::new(header.m_cost, header.t_cost, header.p_cost);
let key = derive_key(header.kdf, password, &header.salt, params)...;
```

The header is only authenticated *as AAD*, so the attacker picks the defender's KDF cost and
the defender cannot detect the tamper until after paying it.

**Reproduction (bounded).** Patch the 4-byte `t_cost` field (offset 14, LE) of a real
container to `0xFFFFFFFF`, then attempt decryption:

```
$ python3 mkheader.py good.omziff hostile_cpu.omziff m_cost=64 t_cost=0xFFFFFFFF p_cost=1
wrote hostile_cpu.omziff: 4240 bytes; m_cost=64 t_cost=4294967295 p_cost=1 ...
$ timeout 20 omziff decrypt hostile_cpu.omziff -o cpu.out --password-file pw.txt
exit=124 elapsed=20s          # still deriving after 20 s; killed only by the timeout
output file created? no
```

The container is 4 240 bytes and never even reaches its (1-chunk-worth-of) body.

**Magnitude, measured on this host** (release build, best of 3, marginal cost per pass):

| header `m_cost` | per-pass | × `t_cost` = 2^32−1 | projected |
|---|---|---|---|
| 8 KiB (minimum legal) | ≈ 11.5 µs | 4 294 967 295 | ≈ 13.7 hours |
| 65 536 KiB (default) | ≈ 141 ms | 4 294 967 295 | ≈ 19 years |

So even the *cheapest* hostile container (8 KiB of memory) pins a core for ~14 hours, and a
container that copies the tool's own default memory cost pins it for decades. Host-specific
throughput differs, but the pass count is fixed by the attacker at 2^32−1.

**Severity:** high for any deployment where the CLI is handed a file the attacker controls
(shared drive, sync folder, "decrypt this for me"). It is a pure availability issue, not a
confidentiality/integrity break.

**Fix.** Keep the *format* permissive — a legitimate sender may deliberately want a high
cost, and the wire format must not reject that. Constrain the *reader*:
1. Add an explicit, documented decryption policy: `--max-kdf-memory <KiB>` and
   `--max-kdf-iterations <n>` (with generous defaults, e.g. memory ≤ 1 GiB, iterations ≤ 64,
   or a "total KDF work ≤ N seconds" budget computed from `m_cost × t_cost`), and refuse
   before calling `derive_key`, with an override flag (`--allow-expensive-kdf`) for a file the
   user trusts. Refuse = "this container requires an Argon2id cost above the configured limit;
   re-run with --allow-expensive-kdf if you trust it".
2. Cheap pre-checks that need no policy at all: before deriving the key, compare
   `header.plaintext_len` against the actual file size (via `ContainerInfo::expected_size`),
   and reject a container whose declared size cannot match the file. This rejects the common
   truncated/hostile cases for free.
3. Note in `SECURITY.md`/spec that the CLI now enforces a default ceiling, so the existing
   "callers should impose their own limit" advice is no longer aspirational.

### F2 — HIGH — Unbounded `m_cost` in an untrusted header: memory-exhaustion / OOM-kill DoS

**Where:** same `format.rs:147` (no upper bound on `m_cost`), passed straight through by
`crates/omziff-crypto/src/kdf.rs:52-63` (`to_params` → `ParamsBuilder`), into the vendored
Argon2 crate whose only ceiling is a full `u32`:

```
argon2-0.6.0/src/params.rs:55   pub const MAX_M_COST: u32 = u32::MAX;   // = 4 TiB in KiB
argon2-0.6.0/src/lib.rs     hash_password_into -> Blocks::new(blocks_len).ok_or(Error::OutOfMemory)?
```

`m_cost` is a `u32` of **kibibytes**, so a hostile header may declare up to 4 TiB.

**Reproduction (bounded — the machine was never OOMed).**

1. Allocation tracks the header exactly. Peak RSS of the child, measured from
   `/proc/<pid>/status VmHWM`:

   | header `m_cost` | observed peak RSS |
   |---|---|
   | 65 536 KiB (64 MiB) | 67.9 MiB |
   | 300 000 KiB (293 MiB) | 296.9 MiB |
   | 1 500 000 KiB (1.43 GiB) | 1468.1 MiB |

2. No pre-check clamps it. With the address space bounded by `ulimit -v`:
   `m_cost = 300000` (`~293 MiB`) fails with `key derivation failed: out of memory` under
   `ulimit -v 250000`, and *succeeds* to the KDF (then fails authentication normally) under
   `ulimit -v 1500000`. The size the process asks for is the size the header declares.

3. The extreme value appears "safe" only by accident of the kernel's overcommit heuristic:
   `m_cost = 0xFFFFFFFF` (4 TiB) returns `error: ... key derivation failed: out of memory`
   in 0 s, because `overcommit_memory = 0` refuses an obviously impossible mapping. On a host
   whose free RAM is merely *smaller than* `m_cost` (e.g. `m_cost = 2 500 000` KiB = 2.4 GiB
   here, where only 2.2 GiB is free), the allocation succeeds and the kernel resolves it with
   the OOM killer — killing the decryptor, and possibly an unrelated process.

**Severity:** high. Same deployment conditions as F1. Note that it **compounds with F3**: an
OOM-kill is an abrupt termination, so the temp file (F3) is left behind.

**Fix:** the same decryption memory ceiling as F1. Also consider a `try_reserve`-style
pre-check, or simply refuse any `m_cost` that a documented default policy disallows.

### F3 — MEDIUM — Abrupt termination leaves an unauthenticated temp file (including full plaintext) in the destination directory

**Where:** `crates/omziff-files/src/container.rs:296-315` (`atomic_write`) relies on
`NamedTempFile`'s `Drop` for cleanup, and `:340-346`
(`decrypt_reader_to_path`) writes **plaintext** into that temp file as chunks verify. `Drop`
does not run on `SIGTERM`, `SIGKILL`, OOM-kill or power loss.

**Reproduction.**

```
# 120 MiB container, then SIGKILL the decrypt mid-stream:
LEFTOVER .tmpp3Jp8H: 125829120 bytes (120.0 MiB);
        equals prefix of the ORIGINAL PLAINTEXT: True
target mid2.out created? False
```

A 0-byte `.tmpXXXXXX` is also left when the process is killed during the KDF (`SIGTERM` and
`SIGKILL` both reproduced). Graceful failures are fine — strace shows the temp is correctly
unlinked:

```
openat(AT_FDCWD, "..././.tmp0rDrzd", O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC, 0600) = 4
unlinkat(AT_FDCWD, "..././.tmp0rDrzd", 0) = 0      # on wrong password
```

**Why it matters:** the spec (`03_file_format_v1.md` §8) and `ARCHITECTURE.md` claim the
stronger property "an unauthenticated or interrupted decrypt leaves no output". That is
literally true of the *target path* but not of the destination directory: authenticating
plaintext lands on disk in a sibling file, in the clear, and stays there. An attacker who can
cause a kill (including via F2) can also cause plaintext to persist. The temp bytes are
**unlinked, never zeroized**, so the blocks may also survive on the medium.

**Fix (any one, ideally the first):** use `O_TMPFILE` + `linkat()` so the file has no
directory entry until success; or create the temp inside a private per-run subdirectory and
unlink that on startup; or install a signal handler for the terminating signals that unlinks
the temp and re-raises. Then correct the §8 / ARCHITECTURE wording, and extend
`cli_acceptance.sh` check 9 to cover a killed run rather than only graceful errors.

### F4 — LOW/MEDIUM — `info` panics on a crafted header (integer overflow); reports wrong numbers in release

**Where:** `crates/omziff-files/src/info.rs:25-29`:

```rust
self.header.header_len() as u64 + self.header.plaintext_len + tags + tag_len
```

`plaintext_len` is unauthenticated **and unbounded** at parse time (`format.rs:190-199`
reads it as a raw `u64` with no check), so a crafted header overflows this sum.

**Reproduction.** Patch only `plaintext_len` in a valid container's header:

```
$ omziff info info_huge.omziff          # DEBUG build (overflow checks on)
plaintext length: 18446744073709551615 bytes
file size:        4240 bytes

thread 'main' panicked at crates/omziff-files/src/info.rs:28:9:
attempt to add with overflow
exit=101
```

The release build does not panic — it **wraps silently** and prints
`expected size: 288230376151711823 bytes; size consistent: false` (exit 0). Note that
`overhead_bytes()` (`info.rs:39-42`) uses `saturating_sub` while `expected_size()` does not —
inconsistent.

**Severity:** low — `info` needs no password, produces no output file and exposes no secret.
But a panic (debug) or a wrong "expected size" (release) from a 64-byte attacker-controlled
file is a defect, and `info` is exactly the tool a cautious user runs on a suspect file.

**Fix:** use `checked_add`/`saturating_add` throughout `ContainerInfo`, and add a
"declared plaintext_len cannot fit in this file" verdict (this also gives F1's cheap
pre-check for free).

### F5 — LOW — `genpass` mask formula never emits the last symbol for alphabet sizes of the form 2^k+1

**Where:** `crates/omziff-cli/src/genpass.rs:85`:

```rust
let mask = (alphabet.len() - 1).next_power_of_two() - 1;
```

For `alphabet.len() == N`, the mask must be the smallest `2^k − 1 ≥ N−1`. When `N−1` is itself
a power of two the expression returns one bit too few, so symbol index `N−1` is **never
produced**; `N == 2` degenerates to mask 0 (always symbol 0). Affected: `N ∈ {2, 3, 5, 9, 17,
33, 65, 129}`. The correct expression is `(alphabet.len()).next_power_of_two() - 1`.

**Not reachable through the CLI today.** I enumerated every `charset × exclude_ambiguous`
combination — effective sizes are 8, 10, 14, 16, 24, 25, 26, 49, 52, 57, 62, 71, 73, 88, 94 —
none of which is 2^k+1, and a 12 000-sample sweep through the real binary never missed a
symbol. So this is a **latent** defect in a `pub fn`, not a live vulnerability; but the module
docstring asserts "every character is equally likely (no modulo bias)" and for those sizes
that is false.

**Fix:** `let mask = alphabet.len().next_power_of_two() - 1;` and add a unit test over
alphabet sizes 2..=256 asserting every index is reachable.

### F6 — LOW (documentation truth) — quoted evidence byte counts are stale and mutually inconsistent

The committed script `scripts/cli_acceptance.sh:58` uses a 31-character canary, so a run
produces **300 031** plaintext bytes and a **300 191**-byte container (verified: my run of
the script reports exactly that). The docs quote two *different* older numbers:

| source | plaintext | container |
|---|---|---|
| `docs/security/03_file_format_v1.md:28` | 300 021 | — |
| `docs/security/04_phase5_orchestrator_verification.md:19,23,39` | 300 027 | 300 187 |
| **committed `cli_acceptance.sh` today** | **300 031** | **300 191** |

No conclusion changes (the script does report INTEROP PASS / ACCEPTANCE PASS), but the
numbers cannot be reproduced from the repo and the two docs disagree with each other.
**Fix:** quote the script's own output, or say "≈300 KB" and let the script print the exact
figure.

---

## 2. Item-by-item answers to the work order

### Priority 1 — resource exhaustion before authentication

**1. Bounds at parse time, with constants.** Only these exist (`format.rs`):

| field | bound enforced at parse | constant / cite |
|---|---|---|
| `m_cost` | `m_cost >= 8 * p_cost` (saturating), **no upper bound** | `format.rs:147` |
| `t_cost` | `!= 0`, **no upper bound** | `format.rs:147` |
| `p_cost` | `!= 0`, no upper bound here; the Argon2 crate rejects `> 0xFFFFFF` | `format.rs:147`; vendor `params.rs:73` |
| `chunk_size` | `1024 <= cs <= 67108864` | `format.rs:185-187`; `MIN_CHUNK_SIZE`/`MAX_CHUNK_SIZE` `format.rs:47,51` |
| `plaintext_len` | **none** — raw `u64` | `format.rs:190-199` |
| `salt_len` / `nonce_len` | fixed 16 / must equal the cipher's nonce length | `format.rs:156,163` |

`chunk_size` is the *only* field with a documented sanity ceiling, and the comment at
`format.rs:49-51` says so explicitly ("a parse-time sanity bound so a tampered header cannot
force an unbounded allocation"). No equivalent was applied to `m_cost`.

**2. Can a crafted header cause memory exhaustion / a multi-hour KDF / an unbounded
allocation?** Yes, for the first two — see **F1** (CPU: 13.7 h at the minimum legal memory
cost, ~19 years at the default; reproduced as a non-terminating decrypt) and **F2** (memory:
peak RSS tracks the header's `m_cost` exactly; 1.43 GiB allocated from a 64-byte header; the
OOM-kill case argued rather than executed to protect this 3.7 GB host). Unbounded allocation
via `chunk_size` is **not** possible — the 64 MiB ceiling holds, and the per-chunk read buffer
is `min(remaining, chunk_size) + 16` (`container.rs:243-244`), so it is capped. An absurd
`plaintext_len` cannot cause an unbounded allocation either, but it *can* panic `info` (F4).

**3. Is there a sane policy available?** Not today: no clamp, no documented maximum, no
`--max-kdf-cost`, and nothing in the CLI consults a limit. The *format* doc is honest about it
(§10 "Cost-based denial of service"), and `SECURITY.md:59-60` restates it:

> **Denial of service** — a hostile container may declare enormous Argon2id costs
> (the format does not bound `t_cost`/`m_cost` above; see the spec §10).

So this is a **known, documented, unimplemented mitigation**, not a blind spot. The necessary
distinction — *the format must allow high values; our tool must refuse absurd ones* — is
exactly right, and §1 F1 proposes the split (permissive format, bounded reader with an
override flag). Nothing here breaks a legitimate file written with high costs: it only
changes what the *reader* accepts by default.

**4. Does `info` expose the same DoS surface?** **No** — `info` calls only `read_header`
(`info.rs:50-55`); it never derives a key, so the KDF DoS does not apply and should not. It
does expose the much smaller F4 overflow surface. Printing an attacker's declared
`m_cost`/`t_cost` is *desirable* — it is how a user inspects a suspicious container safely.
Keep `info` password-free and KDF-free.

### Priority 2 — format and crypto correctness

**5. Nonce handling — CONFIRMED correct.** `aead.rs:37-43` replaces the **last 8 bytes** of
the base nonce with the counter big-endian; `FINAL_COUNTER = u64::MAX` (`aead.rs:26`).
Arithmetic, from the format's own rules (`format.rs:113-117`, `chunk_count = ceil(len/cs)`):

* largest possible `chunk_count`, at the minimum `chunk_size` of 1024, is
  `ceil((2^64−1)/1024) = 2^54`; the highest data counter is therefore `2^54 − 1`;
* `FINAL_COUNTER = 2^64 − 1` is **1024× larger** — unreachable. To reach it a container would
  need `plaintext_len = (2^64−1) × 1024 = 16384 EiB`, which exceeds `u64::MAX`, i.e. cannot
  even be *declared*;
* no overlap or reuse is possible within a file.

Base nonce freshness and the underlying invariant (not just the observable symptom):
`container.rs:145-146` draws a fresh 16-byte salt **and** a fresh base nonce per encryption
from the OS CSPRNG. The key is `Argon2id(password, salt, …)`, so two files share a key only on
a 2^−128 salt collision — and because the per-chunk counter occupies the last 8 bytes, even a
colliding base nonce would not repeat a `(key, nonce)` pair unless the key also collided.
Uniqueness does not depend on the random *prefix* bytes at all. This is the correct invariant,
confirmed from the code path and reproduced by the crate's own
`nonce_and_salt_unique_across_many_encryptions` (128 encryptions, no collision in bases, salts
or chunk nonces).

**6. AAD / binding — CONFIRMED.** `chunk_aad = "omziff/v1/chunk" || header_bytes`
(`container.rs:167-169`); `final_aad = "omziff/v1/final" || header_bytes || SHA-256(all chunk
ciphertexts incl. their tags)` (`container.rs:196-203`). The header bytes fed to the AAD are
the exact bytes read (`read_header` returns `buf`, `container.rs:106-126`) — not a
re-serialisation — so there is no canonicalisation gap. Empirically, every structurally valid
field swap I could make failed authentication with no output:

| tamper (all on a real container) | result |
|---|---|
| `chunk_size` 1024 → 2048 (legal range) | exit 2, no output |
| `plaintext_len` 4096 → 8192 | exit 2, no output |
| salt bit flip | exit 2, no output |
| base nonce bit flip | exit 2, no output |
| `m_cost` 64 → 65537 | exit 2, no output |
| `cipher_id` 1 → 2 | exit 1, structural (`BadNonceLength`) — before the KDF |

Truncation, chunk reordering/duplication and appended bytes are already covered by the repo's
`robustness.rs` and by `cli_acceptance.sh` checks 5–6, which I re-ran (see §3). I found **no
field that is parsed but not authenticated** (all `H` bytes are in both AADs) and **no field
authenticated but unused**.

**7. Output safety — CONFIRMED for graceful paths, REFUTED for abrupt termination (F3).**
From `strace` of the real binary: the temp file is created **in the destination directory**
(`NamedTempFile::new_in(dir)`, `container.rs:300-301` — same filesystem, so the rename is
atomic), with `O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC, 0600` and a random 6-character name
(`.tmpH6euL9`, `.tmp9NofVV`, …) — unpredictable and not attacker-pre-creatable. On success:
`renameat(...) = 0`. On failure: `unlinkat(...) = 0`, and no output file exists. On a
mid-stream failure the temp file is unlinked but **not zeroized** — a plaintext residue on the
medium is possible until the blocks are reused. On abrupt termination the temp file is not
even unlinked (F3), and it can hold the full plaintext (reproduced: 125 829 120 bytes).

**8. Secret handling — CONFIRMED, with minor notes.** The password is `Zeroizing<Vec<u8>>`
throughout (`password.rs:25,44-64`) and the derived key is `Zeroizing<[u8; KEY_LEN]>`
(`kdf.rs:107-113`); both AEAD crates and the Argon2 crate are built with their `zeroize`
feature. I searched every `Debug`/`Display`/`format!` site in the four crates: none can render
key, password or plaintext bytes — errors carry only lengths, field values (which are public),
file paths and algorithm-level strings. `anyhow` context chains add only
`args.input.display()` (`main.rs:224,264,269`). The CLI has **no** `--password` argument
(asserted by `cli_has_no_password_argument` and true in `main.rs`), reads interactively via
`rpassword::prompt_password` (no echo) or from `--password-file`, and compares the
confirmation with `subtle` constant-time equality (`password.rs:57`).
`genpass` does use rejection sampling from `getrandom` (`genpass.rs:90-96`) — but the mask is
wrong for some alphabet sizes (**F5**); the *mechanism* is unbiased, the *mask* is not always
wide enough.

**9. KDF and parameter semantics — CONFIRMED.** Argon2id version `0x13` (`kdf.rs:89`
`Version::V0x13`); salt is 16 bytes from the OS CSPRNG (`container.rs:145`); output length is
32 (`KEY_LEN`, `kdf.rs:14`, applied via `to_params(out.len())`); the three stored parameters
are used exactly as stored (`argon2id_into` → `ParamsBuilder`), matching §3 of the spec; both
documented defaults and both bounds behave as advertised (I round-tripped a container written
with the minimum legal parameters `m=8,t=1,p=1`, and confirmed `p_cost = 0` is a structural
reject while `p_cost = 0x1000000` fails cleanly with `too many threads`). **No
unauthenticated downgrade path:** there are exactly two ciphers, both 256-bit/128-bit-tag, and
swapping `cipher_id` either fails structurally (nonce-length mismatch) or fails authentication
(the header is AAD); `kdf_id` has exactly one legal value, so there is no weaker variant to
downgrade to.

### Priority 3 — documentation truth

**10. Does `docs/security/03_file_format_v1.md` match the code?** **Yes, on every normative
point** — I checked the offset table, `H = 52 + nonce_len`, the parse-validation list and
*its order* (the code follows steps 1–10 exactly, `format.rs:127-199`), the nonce derivation,
the AAD construction, the final tag and its `SHA-256` domain separation, the container-size
formula, the decryption procedure (including the `TrailingData` rule) and the atomic-write
description. Two caveats, both already listed: the quoted evidence byte counts are stale
(**F6**), and §8's "never surfaces plaintext at a path" needs the temp-file qualification
(**F3**) — here the *document's intent* is right and the *implementation* is incomplete for
the abrupt-termination case; the doc's own §10 is the more accurate statement.

**11. Interop and acceptance — reproduced independently.** I built the release binary, produced
fresh containers with the CLI and ran the scripts exactly as the work order specifies:

```
$ env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py iop_aes.omziff iop_pt.bin iop_pw.txt
cipher path: AES-256-GCM (OpenSSL AESGCM)
chunks decrypted: 5
bytes consumed: 300185 of 300185 -> exact
plaintext match: True (300025 bytes)
VERDICT: INTEROP PASS                                    exit=0

$ env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py iop_xch.omziff iop_pt.bin iop_pw.txt
cipher path: XChaCha20-Poly1305 (HChaCha20 inline, AEAD = OpenSSL ChaCha20Poly1305)
bytes consumed: 300197 of 300197 -> exact
VERDICT: INTEROP PASS                                    exit=0
```

and `scripts/cli_acceptance.sh` with the release binary: **9/9 PASS, ACCEPTANCE PASS, exit 0**
(encrypt size, canary absence, round-trip byte-identical, wrong password, tampered byte,
truncation, `info` without password, distinct containers, temp hygiene).

As a sanity check on the repo state I also ran `cargo test --workspace` (**51 passed, 0 failed,
1 ignored** — matching `TASKS.md`, and the previously hanging
`tampered_header_kdf_params_fail` now passes), `cargo fmt --check` (clean) and
`cargo clippy --workspace --all-targets -- -D warnings` (clean). Those three claims in
`TASKS.md` are therefore confirmed, not merely asserted.

**12. Phase status honesty — CONFIRMED.** `TASKS.md` records Phases 1/2/3/5 as done, **Phase 4
BLOCKED** ("Legacy decryption and **any** Omziff interoperability claim are blocked pending an
authorised, disposable Windows sandbox … Not started, no claim made"), and Phases 6/7/9 and
11 as not started ("**Phase 11 (Windows packaging):** not started. No Windows build exists and
none is claimed"). `omziff-legacy` carries a `BlockedPendingWindowsVectors` error and
"no compatibility claims yet". `SECURITY.md`, `PROGRESS.md`, `FEATURE_MATRIX.md` and
`ARCHITECTURE.md` are consistent with that. I found **no** claim of Windows support, Omziff
interoperability, or completion of Phases 4/6/7/9/11 anywhere in the tree.

---

## 3. Verdict table

| # | Area | Verdict |
|---|---|---|
| 1 | Parse-time bounds on KDF/chunk/length parameters | **confirmed** — only `m>=8p, p!=0, t!=0`; `chunk_size` bounded; `plaintext_len` unbounded |
| 2 | Crafted header → memory/CPU exhaustion before auth | **confirmed** (F1, F2), reproduced under bounds |
| 3 | Sane policy / documented range | **refuted for the tool, confirmed for the doc** — no clamp/flag; the spec + SECURITY.md document the hole honestly |
| 4 | `info` DoS surface | **refuted for the KDF** (no key derivation — correct); **confirmed** for the overflow panic (F4) |
| 5 | Nonce derivation, collision/reset invariant | **confirmed** correct, incl. unreachability of `u64::MAX` |
| 6 | AAD binding of header + whole stream | **confirmed**; no unauthenticated or unused field found |
| 7 | Output safety (temp naming/placement/rename/unlink) | **confirmed** for graceful paths; **refuted on abrupt termination** (F3) |
| 8 | Secret handling / zeroization / no argv echo | **confirmed**; minor notes (§4); F5 mask bug |
| 9 | KDF params, salt, output length, downgrade | **confirmed** — no downgrade path |
| 10 | Doc ↔ code agreement | **confirmed** on all normative points; stale evidence numbers (F6) |
| 11 | Interop + acceptance scripts | **confirmed** — INTEROP PASS both ciphers, ACCEPTANCE PASS 9/9 |
| 12 | Phase-status honesty | **confirmed** — no Windows/interop/completion overclaim |

---

## 4. Minor observations (no severity assigned)

* **`secrecy` is declared but never used.** `Cargo.toml:41` lists `secrecy = "=0.10.3"` among
  the "secret/zeroisation/constant-time" dependencies, but no crate imports it. Either use it
  for the password newtype or drop it so the dependency list reflects reality.
* **Output files are always mode 0600.** Because the temp file comes from `NamedTempFile`
  and the rename preserves it, both the encrypted container and the decrypted plaintext are
  created 0600 regardless of umask (verified: outputs 600, ordinary files 664 here). Good for
  decrypted secrets; surprising for an encrypted container meant to be copied or shared, and
  worth one line in the docs.
* **Argon2 working memory is freed without zeroization.** The vendored crate zeroizes
  `initial_hash` and its block hashes (`argon2-0.6.0/src/lib.rs:389,570-573`) but `Blocks::drop`
  only `dealloc`s the (password-derived) memory matrix
  (`argon2-0.6.0/src/block.rs:190-205`). Upstream behaviour, inherited rather than introduced;
  matters only for a memory-disclosure adversary on the same host.
* **`p_cost` does not actually parallelise.** The `parallel` feature of the Argon2 crate is not
  enabled, so `p_cost` (lanes) only partitions memory; it does not buy speed. Fine, but the
  CLI help text ("Argon2id parallelism (lanes)") could mislead.
* **`expected_size` vs `overhead_bytes` disagree on overflow policy** (`+` versus
  `saturating_sub`, `info.rs:25-42`) — part of F4's fix.
* **A one-line doc nit:** `03_file_format_v1.md` §2.1 step 6 states `m_cost >= 8*p_cost` while
  the code uses `saturating_mul` (`format.rs:147`). Equivalent for all reachable values (the
  Argon2 crate rejects `p_cost > 0xFFFFFF` anyway), so no behavioural gap — but "saturating"
  is the accurate description.

---

## 5. Not verifiable on this host (flagged, not passed)

* **Windows anything** — no Windows build, no Wine/x86 execution, no legacy Omziff vectors.
  Phase 4 remains unverifiable here, and the repo correctly claims nothing about it.
* **No dependency advisory scan.** `cargo-audit` and `cargo-deny` are **not installed** on this
  host, so I could not independently confirm current-advisory status; the MSRV pins
  (`aes 0.9.2`, `ctutils 0.4.2`, `sha2 0.11.0`) are patch-level behind the versions that need
  `rustc >= 1.87–1.89`, as `docs/security/02_dependency_decisions.md` records. This is a real
  residual risk that neither I nor the orchestrator has measured.
* **True OOM behaviour** — deliberately not executed. The memory-exhaustion case (F2) is
  argued from code plus bounded experiments (RLIMIT_AS, measured peak RSS); actually driving
  the box to the OOM killer to observe the victim selection was out of the question on a 3.7 GB
  host with the agent running on it.
* **Multi-hour KDF duration** — measured per-pass cost and projected, never run to completion
  (a 20 s timeout proves non-termination; the projected figures are arithmetic from the
  measured rate).
* **Physical media behaviour** — nothing about block-level erasure after `unlink` can be
  verified from user space; relevant to F3's "unlinked, not zeroized" note and to the
  already-documented Phase 6 caveats.

---

## 6. Recommended gate before Phases 6–8

1. **F1 + F2 (must fix):** implement a default decryption cost policy (`--max-kdf-memory`,
   `--max-kdf-iterations`, or an equivalent work budget) enforced *before* `derive_key`, with
   an explicit opt-out flag; document that the format still permits arbitrarily high costs.
   Add the free `expected_size` vs file-size pre-check. Handle `Error::OutOfMemory` with a
   clear message (it already surfaces cleanly — keep it that way).
2. **F3 (should fix):** remove the temp file from the destination namespace
   (`O_TMPFILE`/private subdir) or unlink it on the terminating signals; then correct the
   "leaves no output" wording in `03_file_format_v1.md` §8 and `ARCHITECTURE.md`, and add a
   killed-run case to `cli_acceptance.sh`.
3. **F4 (should fix, cheap):** `checked_add`/`saturating_add` in `ContainerInfo`.
4. **F5, F6 (nice to fix):** one-line mask fix with a unit test; refresh or soften the quoted
   byte counts.
5. **Residual:** install `cargo-audit` (or record an explicit, reasoned skip) so the pinned
   MSRV-era dependency versions are covered by an advisory scan.

Everything else in this review — the nonce scheme, the AAD/final-tag binding, the KDF
semantics, the atomic-rename design, the secret handling and the phase-status honesty —
came through adversarial checking intact.
