# Re-verification of the Phase 5 review findings (F1–F6) — independent follow-up

**Author:** fable-bot (review/verification lane) — independent of the implementing lane
**Subject:** commit `fdc59b1` ("fix: close phase 5 review findings…"), which answers
[`05_phase5_review.md`](05_phase5_review.md) (my adversarial review of `894c8fa`)
**Method:** every verdict below is a *reproduction* on the real binaries rebuilt from
`fdc59b1` (`cargo build --release` and `cargo build`, both from a clean tree —
`git status` clean, binaries re-hashed). The implementation lane's summary was **not**
used as evidence for anything.
**Host:** aarch64 Raspberry Pi, 3.795 GB RAM (≈2.0 GB available, 1.09 GB of swap in use),
ext4 root, `rustc/cargo 1.85.1`. `strace` and `inotifywait` available; `cargo-audit`/
`cargo-deny` not installed.
**Scope:** read-only except this file. All probes and crafted containers live under the
agent scratch directory, not in the repo.

---

## 0. Bottom line

**F1 closed. F2 closed. F3 closed on the supported path (the declared fallback limit
remains, and is declared). F4 closed in both build profiles. F5 closed. F6 closed.**
The fixes work, they are the right shape (permissive format / bounded reader), and no
regression was found in the crypto core: the nonce scheme, AAD/final-tag binding,
no-plaintext-on-graceful-failure and the phase-status honesty all still hold, and the
*wire format is byte-for-byte unchanged* — the pre-existing, unmodified
`scripts/interop_check_python.py` still consumes containers from the fixed binary
exactly and reproduces the plaintext.

Two things the fixes introduced or left:

* **New (low) — D1:** decryption from a **non-regular input** (`/dev/stdin`, a FIFO,
  any character device) now fails, because the new free size pre-check treats the
  stream's `st_size == 0` as an impossible container. I built the pre-fix commit and ran
  the same input through both binaries: `894c8fa` decrypts the piped container cleanly
  (exit 0, correct 4 096-byte output); `fdc59b1` refuses it (exit 1).
* **Still open (documentation):** format spec §8's two strongest guarantee sentences and
  SECURITY.md's "leaves nothing reachable in the destination directory" are still stated
  *unconditionally*, while the fallback path (which I exercised) does create a path with
  unauthenticated plaintext. §8 also omits the `--force` staging window. Details in §4 —
  this is exactly the wording pattern that hid the original F3 defect.

**One-line judgement:** *Yes — this is now safe to hand untrusted containers to on the
resource axes that F1/F2 raised* (an attacker-chosen KDF cost is refused in ~3 ms before
any Argon2id work, with no output and no directory entry), **but the next-most-important
unfixed issue is the same class of defect on the disk axis: nothing bounds how much
plaintext the reader writes to the destination filesystem before the final tag can
reject it** — a hostile container of size N still makes the decryptor write ≈N bytes to
the destination before failing (SECURITY.md acknowledges this as "not addressed here").

---

## 1. F1/F2 — the attacker no longer chooses the reader's KDF cost

### Verdict: **CLOSED** (both), including the override and the policy boundaries

**Reproductions of my original hostile headers, against the fixed binary.** The header is
patched in place (a `t_cost`/`m_cost` field change only; the container stays otherwise
valid, 4 240 bytes, 4 096-byte plaintext):

```
$ omziff decrypt hostile_tcost.omziff -o out1 --password-file pw.txt
error: decryption refused by the KDF cost policy: Argon2id t_cost 4294967295 passes exceeds the 64 passes limit
hint: the container is not necessarily corrupt or wrong-password — its header … declares an Argon2id cost above this tool's decryption policy.
hint: re-run with --allow-kdf-cost if you trust the file, or tighten/relax the ceiling with --max-kdf-memory / --max-kdf-iterations / --max-kdf-parallelism.
exit=3   elapsed=0.006 s        # was: still deriving after 20 s, killed only by timeout (my original F1)

$ omziff decrypt hostile_mcost.omziff -o out2 --password-file pw.txt
error: decryption refused by the KDF cost policy: Argon2id m_cost 4294967295 KiB exceeds the 1048576 KiB limit
exit=3   elapsed=0.006 s        # was: 1.43 GiB allocated from a 64-byte header, OOM-kill risk (my original F2)
```

The refusal **names the field, the value, the limit and the override flag**, and exits 3
(distinct from 1 = I/O/structural, 2 = authentication). No output file is created in any
refused case (`exists=False` for every refusal in the probe set).

**A/B against the pre-fix commit** (I built `894c8fa` in a scratch clone, 2 m 40 s, and ran
the same inputs through both binaries):

| input | pre-fix `894c8fa` | fixed `fdc59b1` |
|---|---|---|
| `t_cost=0xFFFFFFFF`, 20 s cap | **exit 124 — still deriving when killed**, no output | **exit 3 in ~3 ms**, policy message |
| `m_cost=0xFFFFFFFF`, 20 s cap | exit 1 `key derivation failed: out of memory` (fast only by the kernel's overcommit heuristic, exactly as my original review noted — not by any policy) | **exit 3**, policy message naming `m_cost` and the 1 GiB limit |
| container piped via `/dev/stdin` | **exit 0, decrypted 4 096 bytes** | **exit 1**, refused (see D1) |

**Measured: the refusal costs no KDF work at all.** 25 runs each, release build, wall
time including process spawn:

| run | median | min | exit |
|---|---|---|---|
| `info` — parses the header, **no KDF** | **2.83 ms** | 2.73 ms | 0 |
| decrypt `t_cost=0xFFFFFFFF` → policy refusal | **3.00 ms** | 2.94 ms | 3 |
| decrypt `m_cost=0xFFFFFFFF` → policy refusal | **3.00 ms** | 2.94 ms | 3 |
| decrypt with the *cheapest legal* KDF (m=64 KiB, t=3, p=1) | 14.36 ms | 11.29 ms | 0 |

A refusal costs **+0.18 ms over a pure header parse**, whereas even the minimum legal
Argon2id costs **+11.5 ms** — i.e. the cost is not paid. This is the decisive measurement
for "refusal happens before meaningful KDF work": the pre-check and the policy check both
run before `derive_key` (`container.rs:294` policy → `:296` derive; and for the file API
the size pre-check at `:499` runs even earlier). The CLI always uses the file API
(`main.rs:330`), so both gates are always in play for the CLI.

**The override works, for a legitimately expensive file.** A container written with
`t_cost=100` (above the 64-pass ceiling, cheap to derive at 64 KiB):

| run | result |
|---|---|
| default policy | exit 3 — `Argon2id t_cost 100 passes exceeds the 64 passes limit` |
| `--allow-kdf-cost` | **exit 0**, decrypted, round-trip **byte-identical** (sha256 match), warning printed to stderr |

And on the genuinely hostile file the same flag restores the hazard, as documented:
`--allow-kdf-cost` on `t_cost=0xFFFFFFFF` printed the warning and was **still deriving
after 10 s** (killed by my timeout). So the opt-out is real, explicit, and warned about.

**Policy boundaries (exactly at the limit / one above).** Tested by tightening the policy
to the crafted value so that the *comparison* is under test, plus the two true default
boundaries under `RLIMIT_AS` so nothing on this host is at risk:

| probe | header | policy in force | result |
|---|---|---|---|
| memory ceiling | `m_cost=64` | `--max-kdf-memory 64` | accepted → decrypt succeeded |
| memory ceiling +1 | `m_cost=65` | `--max-kdf-memory 64` | **exit 3** `Argon2id m_cost 65 KiB exceeds the 64 KiB limit` |
| iterations ceiling | `t_cost=3` | `--max-kdf-iterations 3` | accepted |
| iterations ceiling +1 | `t_cost=4` | `--max-kdf-iterations 3` | **exit 3** `t_cost 4 passes exceeds the 3 passes limit` |
| lanes ceiling | `p_cost=64`, `m=512` | default | accepted (reached authentication) |
| lanes ceiling +1 | `p_cost=65`, `m=520` | default | **exit 3** `p_cost 65 lanes exceeds the 64 lanes limit` |
| default memory limit | `m_cost=1048576` (1 GiB) | default | **allowed** by the policy → proceeded to `derive_key`, which then failed `key derivation failed: out of memory` under `RLIMIT_AS=400 MB` (exit 1) — proof the refusal did *not* come from the policy |
| default memory limit +1 | `m_cost=1048577` | default | **exit 3**, instantly, naming `m_cost 1048577 KiB` |
| work budget, exactly | `m=1048576, t=2` (= 2 097 152 KiB-passes) | default | **allowed** → same RLIMIT_AS OOM path |
| work budget, above | `m=1048576, t=3` | default | **exit 3** `m_cost * t_cost 3145728 KiB-passes exceeds the 2097152 KiB-passes limit` |
| both fields hostile at once | `m_cost = t_cost = 0xFFFFFFFF` | default | **exit 3**, instantly; the memory bound is reported first (`m_cost 4294967295 KiB exceeds the 1048576 KiB limit`); `info` on the same file prints both values and flags the same bound |

**No bypass found.** Specifically for the bypasses the work order asks about:

* **Zero-length claim.** A *self-consistent* 80-byte container (header 64 + 0 chunks +
  final tag 16) with `plaintext_len = 0` **passes** the free size pre-check
  (`expected size: 80 bytes`, `size consistent: true`, `declared len fits: yes`) *and is
  then still refused by the policy* — `exit 3, m_cost 4294967295 KiB exceeds the
  1048576 KiB limit` (and likewise for a hostile `t_cost`). So the zero-length claim does
  not get behind the policy. (Patching an *existing* 4 240-byte container's length to 0
  instead trips the size pre-check — `container size mismatch: the header implies 80 bytes
  but the file is 4240 bytes`, exit 1, also before any KDF.)
* **`p_cost` × `m_cost` interaction.** The format rule still requires
  `m_cost >= 8·p_cost` (saturating), and the policy checks `m_cost`, then `t_cost`, then
  `p_cost`, then `m_cost·t_cost` — all before `derive_key`. Raising the lane ceiling is
  possible (`--max-kdf-parallelism 128` admits a `p_cost=128` header, which then reaches
  authentication); the default refuses it. I also confirmed from the vendored Argon2
  source that lanes cannot be used to escape the **memory** ceiling: the crate's
  allocation is `block_count() = segment_length()·lanes·SYNC_POINTS`, i.e. `m_cost`
  rounded *down* to a multiple of `4·lanes` (`argon2-0.6.0/src/params.rs:239-260`,
  `lib.rs:286-287`) — so allocation ≤ `m_cost`, and the 1 GiB memory ceiling is honest.
* **Pre-check skipped anywhere?** Only in the stream API (`decrypt_reader_to_path_with`),
  which has no known length — documented in §7 step 2. The CLI never uses it. This is the
  origin of D1 below.
* **`info` on a hostile header.** No panic, no KDF, sensible verdict, in **both** build
  profiles: `info` on `m_cost=0xFFFFFFFF` exits 0 in ~5 ms, prints the declared values and
  adds `kdf cost policy: EXCEEDS the default limits — Argon2id m_cost
  4294967295 KiB exceeds the 1048576 KiB limit (decryption would refuse it; see
  --allow-kdf-cost)`. It stays password-free and KDF-free, as it must.

**Realism of the ceiling.** The worst case the policy admits (2 097 152 KiB-passes) is not
a paper bound: the 120 MiB / `m=65536 t=32` container used for the F3 kill tests hit that
budget exactly, and every mid-stream kill only succeeded after that derivation had
completed — several full ≈4.5 s derivations ran here.

---

## 2. F3 — abrupt termination and the destination directory

### Verdict: **CLOSED** on the primary (O_TMPFILE) path; the fallback limitation is real, unavoidable by naming, and now declared

**The `O_TMPFILE` path is genuinely taken** (`strace` of the real binary, `sdest/` as the
destination directory):

```
openat(AT_FDCWD, "sdest", O_RDONLY|O_CLOEXEC)                                = 4
openat(4, ".", O_RDWR|O_LARGEFILE|O_CLOEXEC|O_TMPFILE, 0600)               = 5     <-- unnamed inode
linkat(5, "", 4, "ok.out", AT_EMPTY_PATH)                                  = 0     <-- the FIRST name, after auth
```

`AT_EMPTY_PATH` links successfully as an unprivileged user here (no
`CAP_DAC_READ_SEARCH` needed for an `O_TMPFILE` inode), so the strong path is real and
not silently degrading. On a wrong password the trace contains **only** the `O_TMPFILE`
open — no `linkat`, no `unlink`, and the destination directory is unchanged.

**SIGKILL / SIGTERM / SIGINT at the KDF stage and mid-stream on a 120 MiB container.**
Each case ran with `inotifywait -m -e create,moved_to,moved_from,delete` watching the
destination directory for the child's whole lifetime (a positive control confirms the
watcher sees the real completion event: `CREATE target.bin`), plus a `find -mindepth 1`
sweep at the end:

| case | stage reached | entries before kill | entries after kill | inotify events during the run | `find` result |
|---|---|---|---|---|---|
| `SIGKILL` at the **KDF** stage | after header read, in derivation | *(none)* | *(none)* | *(none)* | empty |
| `SIGKILL` **mid-stream** | body (`rchar > 20 MB`) | *(none)* | *(none)* | *(none)* | empty |
| `SIGTERM` mid-stream | body | *(none)* | *(none)* | *(none)* | empty |
| `SIGINT` mid-stream | body | *(none)* | *(none)* | *(none)* | empty |

`child alive at kill = yes`, exit 137/143/130 respectively — i.e. the kill landed while
the process was live and working, and **no new directory entry existed in the destination
directory at any point**, at any depth. The extras confirm it:

* output mode is `0600` even under `umask 000`, on both paths — the spec's "enforced at
  creation, independently of the umask" is accurate;
* the rewritten write path did not damage large-file streaming: a 120 MiB container
  (1 966 chunks at 64 KiB) decrypts byte-identically on the `O_TMPFILE` path **and** under
  `--temp-mode named` (decrypted 125 829 120-byte output, sha256
  `22d7990fbb0424b4…` = the original plaintext);
* `O_TMPFILE` is supported on every filesystem I could reach here (ext4 root, tmpfs
  `/tmp`, tmpfs `/dev/shm`), so the fallback is **not** reachable on this host except by
  the explicit `--temp-mode named` switch;
* the committed `scripts/cli_acceptance.sh` check 10 (added by the fix) passes on both
  profiles — `SIGKILL mid-stream (4001072-byte container, child alive at kill) left the
  destination directory empty`.

**The fallback path — exercised deliberately with `--temp-mode named`** (it is the
*automatic* path on any filesystem without `O_TMPFILE`): the private directory
`.omziff-tmp-<pid>-<8 random bytes>` appears with mode `0700` containing `payload` mode
`0600`. `SIGTERM` and `SIGINT` remove it (inotify: `CREATE,ISDIR … | DELETE,ISDIR …`), a
policy refusal also cleans it up (same CREATE/DELETE pair), and a later fallback run
sweeps directories whose recorded pid is gone. `SIGKILL` leaves it — with **20 185 088
bytes of unauthenticated plaintext**, byte-identical to the first 20 185 088 bytes of the
original plaintext (verified). That is exactly the limitation the docs now state, and it
is not fixable by naming: a named file cannot be made kill-proof.

**Documentation.** §8 of `03_file_format_v1.md` and `ARCHITECTURE.md` were rewritten: the
mechanism (`O_TMPFILE` + `linkat(AT_EMPTY_PATH)`, `rename(2)` when replacing), the 0600
mode, the fallback and its hard-kill exposure, the pid sweep, and "nothing zeroizes
blocks" are all present, and `SECURITY.md`'s DoS bullet is honest about the opt-out
re-opening the surface. The residual overstatement is narrower and listed in §4 (D2).

---

## 3. F4 / F5 / F6

### F4 — CLOSED (debug **and** release)

`info` on a container whose `plaintext_len` is patched to `u64::MAX`, and on one patched
to just above the file size (4 241 in a 4 240-byte file):

| build | `plaintext_len = u64::MAX` | `plaintext_len = 4241` |
|---|---|---|
| **debug** (overflow checks on) | exit 0, **no panic**; `declared len fits: no — declared plaintext_len cannot fit in this file`; `expected size: 18446744073709551615`; `size consistent: false` | exit 0; `expected size: 4401`; `fits: no`; `size consistent: false` |
| **release** | byte-identical output to debug | byte-identical output to debug |

No panic, no silent wrap, a correct "cannot fit" verdict, and the same numbers in both
profiles. `info` also never runs the KDF (4-7 ms, and the hostile-cost container is
*reported and flagged*, not applied).

### F5 — CLOSED (verified by independent arithmetic, not by their test)

The old formula `(len-1).next_power_of_two()-1` is one bit short exactly when `len-1` is a
power of two. Re-implementing the sampler's mask/rejection arithmetic independently:

| alphabet size | old mask → symbols reachable | new mask → symbols reachable |
|---|---|---|
| 2 | mask 0 → **1/2** (constant password) | mask 1 → 2/2 |
| 3 | 1 → 2/3 | 3 → 3/3 |
| 5 | 3 → 4/5 | 7 → 5/5 |
| 9 | 7 → 8/9 | 15 → 9/9 |
| 17 | 15 → 16/17 | 31 → 17/17 |
| 33 | 31 → 32/33 | 63 → 33/33 |
| 65 | 63 → 64/65 | 127 → 65/65 |
| 129 | 127 → 128/129 | 255 → 129/129 |

All eight sizes the work order names are reachable under the shipped formula
(`genpass.rs:108`, `alphabet.len().next_power_of_two() - 1`), and a 20 000-character live
sweep through the real binary for every charset × `--exclude-ambiguous` combination
produced **every** symbol of every effective alphabet (15 distinct sizes: 8, 10, 14, 16,
24, 25, 26, 49, 52, 57, 62, 71, 73, 88, 94). The fix's own unit test
(`every_index_is_reachable_for_alphabet_sizes_2_to_256`, plus a public-path test over
exactly the `2^k+1` sizes) also passes. **The CLI still cannot reach a `2^k+1` alphabet**
(the reachable set above is unchanged) — so the bug remains latent in the CLI UX, as
before; it is fixed in the function and covered by a test.

### F6 — CLOSED

The docs now quote numbers that the committed artifacts actually print, and I reproduced
them: `scripts/cli_acceptance.sh` reports **`container 300191 bytes (plaintext 300031 +
64B header + 5x16B chunk tags + 16B final tag)`**, and `interop_check_python.py` reports
`bytes consumed: 300191 of 300191 -> exact` (AES) and `300203 of 300203 -> exact`
(XChaCha) with `plaintext match: True (300031 bytes)`. The orchestrator verification record
was *annotated* (it explains the older 300 027/300 187 hand-run and the 27-character
canary) rather than silently rewritten — which is the honest way to do it.

---

## 4. Regression checks on what I previously accepted, and new defects

### Still holding (all re-run against the fixed binary)

* **Nonce scheme and counter arithmetic — confirmed unchanged.** `aead.rs` is
  **byte-identical** between `894c8fa` and `fdc59b1` (`git diff` empty): last 8 nonce bytes
  replaced by the big-endian counter, `FINAL_COUNTER = u64::MAX`. The unreachability
  argument is untouched (max data counter `2^54−1` at the minimum 1 KiB chunk).
* **AAD / final-tag binding — confirmed.** Tamper matrix on a real container:
  salt bit flip → exit 2; base-nonce bit flip → exit 2; `m_cost` flip → exit 2; ciphertext
  byte flip → exit 2; `cipher_id` flip → exit 1 (structural, `BadNonceLength`);
  `kdf_id` flip → exit 1; version flip → exit 1; magic corruption → exit 1. **No case
  produced an output file.**
* **No plaintext on graceful failure — confirmed** for wrong password, tampered byte,
  truncation, trailer, size mismatch and every policy refusal (`output_exists=no` in
  every row), and the acceptance checks 4/5/6 pass.
* **Phase-status honesty — confirmed, unchanged.** Phase 4 is still `BLOCKED` ("Not
  started, no claim made"), Phase 11 "not started. No Windows build exists and none is
  claimed", `omziff-legacy` is still a boundary crate. The fix commit introduced no new
  capability claim.
* **`#![forbid(unsafe_code)]`** still holds in all four library crates; the only `unsafe`
  in the workspace is the ~20 lines of async-signal-safe `unlink`/`rmdir`/`signal`/`raise`
  in the CLI's `signals.rs`, which the architecture note allows (CLI only).
* **No wire-format change — confirmed independently.** `git diff --stat 894c8fa fdc59b1 --
  crates/omziff-crypto/ crates/omziff-core/src/format.rs` shows **only** `format.rs`,
  **85 insertions, 0 deletions** (all new helper methods and tests); `serialize()`/`parse()`
  are untouched, `aead.rs` untouched, and `container.rs`'s only wire-relevant change is a
  cosmetic `&header_bytes` → `header_bytes`. The strongest evidence is that the
  **pre-existing, unmodified** interop script still consumes containers from the fixed
  binary exactly (below).

### New defects introduced by the fixes

**D1 — LOW (behavioural regression, not documented anywhere). Non-regular inputs now
fail.** With the fix, a container fed through a pipe is rejected by the new free size
pre-check, because a pipe's `st_size` is 0:

```
$ cat good.omziff | omziff decrypt /dev/stdin -o stdin.out --password-file pw.txt
error: decrypting /dev/stdin: declared plaintext length 4096 bytes cannot fit in this 0-byte file
exit=1   output exists=no

$ mkfifo p.fifo; ( cat good.omziff > p.fifo ) & omziff decrypt p.fifo -o fifo.out …
error: decrypting p.fifo: declared plaintext length 4096 bytes cannot fit in this 0-byte file
exit=1   output exists=no
```

The pre-fix `decrypt_file` (`894c8fa:crates/omziff-files/src/container.rs:371-378`) had no
length check at all — it opened the path and streamed it into `decrypt_reader_to_path` —
and the A/B confirms that it **worked**: the pre-fix binary decrypted the same container
piped through `/dev/stdin` and exited 0 with the correct 4 096-byte output, while the
fixed binary refuses it (exit 1). The error message is also misleading for a stream
("this 0-byte file"). *Suggested fix:* apply the size pre-checks
only when `metadata.is_file()` (the policy check, which is the security-relevant gate,
still runs), or reject non-regular inputs explicitly with `FileError::NotAFile` and a
message that says so. Impact is low — the CLI is a file tool and no doc ever promised
pipe support — but it is a real behaviour change and it is undocumented.

**D2 — documentation (the original F3 defect's own wording pattern, narrowed).** Format
spec §8 still states, unconditionally:

> **The temporary file has no directory entry anywhere until the write has succeeded.**
> … **No plaintext is reachable by any path before authentication completes** — neither
> the target nor a sibling temp file. … A kill (`SIGKILL`, an OOM kill, power loss) at any
> moment before the link leaves no path in the destination directory.

On the fallback path this is **false** — I reproduced the path existing with
unauthenticated plaintext in it — and the qualifier only arrives 15 lines later under
"What it does *not* guarantee". `SECURITY.md` has the same shape ("…leaves nothing
reachable in the destination directory"), though its fallback caveat sits in the same
bullet, which is better. Two smaller omissions in the same section: §8 says the `--force`
replacement "is a `rename(2)` over a staged name, i.e. atomic" without mentioning that a
`SIGKILL` inside that microsecond window leaves a **fully authenticated** copy under
`.omziff-new-<hex>` in the destination directory (`tempout.rs` documents this; §8 and
SECURITY.md do not) — not a disclosure of unauthenticated data, and I could not hit the
window on demand, but the spec should say it. *Suggested fix:* qualify the two bold
sentences with "on the `O_TMPFILE` path (§ below)", and add one sentence for the staging
window. This matters because the *original* defect survived review precisely by being
hidden behind an unconditional claim.

**D3 — documentation nit, normative section.** §9 still reads "a flipped cost parameter,
cipher id, salt, nonce, **chunk size** or **declared length** all fail authentication".
After the fix, a flipped `chunk_size` (1024→2048) and a flipped `plaintext_len`
(4096→8192) do **not** reach authentication — they are refused earlier by the free size
pre-check, with a different error class and exit 1 (verified: `container size mismatch:
the header implies 4208 bytes but the file is 4240`; `declared plaintext length 8192 bytes
cannot fit in this 4240-byte file`). The parenthetical below it acknowledges this for
"a flipped declared length or an impossible size", which contradicts the main clause for
`chunk_size`. Related: `TrailingData` (§7 step 7) is now unreachable through the path API
(appended bytes → `SizeMismatch`, exit 1); the stream API still reaches it, and exit codes
are unchanged (both were 1).

**D4 — documentation/UX nit.** `--max-kdf-memory` cannot *raise* the effective ceiling,
because the `m_cost × t_cost ≤ 2 GiB-passes` budget is not settable: an `m=4 GiB, t=1`
header is still refused with `--max-kdf-memory 4194304` (`m_cost * t_cost 4194304
KiB-passes exceeds the 2097152 KiB-passes limit`). Fail-closed, so not a security issue,
but the flag help ("Refuse a container whose Argon2id memory cost exceeds this many KiB
(default 1048576)") and §10.1's description do not convey that only `--allow-kdf-cost`
lifts the work budget. Consider documenting the interaction or adding `--max-kdf-work`.

**D5 — LOW, argued from code, not reproduced.** In `tempout.rs:287-315`, the staged-link
path is used **only** on `EEXIST`. If `linkat(AT_EMPTY_PATH)` fails for any other reason
on a filesystem that accepted `O_TMPFILE` (e.g. an LSM/module denial), `commit` fails and
the whole, already-paid decryption is discarded with an I/O error; there is no retry
through the named fallback. Linking succeeds unprivileged on this host, so I could not
produce a denial to test. Low impact, but a silent single-point dependency on one syscall.

**Cosmetic.** `ARCHITECTURE.md:49` still calls the completion "temp-file-then-rename …
guarantees no partial plaintext" — it is now `O_TMPFILE` + `linkat(AT_EMPTY_PATH)` (rename
only under `--force`), and the fallback caveat applies; the prose 15 lines below is
correct. The declared-but-unused `secrecy` dependency is now at least recorded as such in
`docs/security/02_dependency_decisions.md`.

---

## 5. Gates re-run (raw results)

```
$ cargo test --workspace
  omziff (bin)          7 passed; 0 failed; 0 ignored
  cli.rs               14 passed; 0 failed; 0 ignored
  omziff_core (lib)    16 passed; 0 failed; 0 ignored
  omziff_crypto (lib)   5 passed; 0 failed; 0 ignored
  kat.rs                4 passed; 0 failed; 0 ignored
  omziff_files (lib)    9 passed; 0 failed; 0 ignored
  hash_kat.rs           2 passed; 0 failed; 0 ignored
  kdf_policy.rs         6 passed; 0 failed; 1 ignored
  robustness.rs        12 passed; 0 failed; 0 ignored
  roundtrip.rs          6 passed; 0 failed; 1 ignored
  omziff_legacy (lib)   1 passed; 0 failed; 0 ignored
  => 82 passed, 0 failed, 2 ignored        # matches the claim exactly

$ cargo test --workspace -- --ignored
  tool_default_parameters_are_accepted_and_round_trip ... ok   (18.51 s)
  large_file_roundtrip_8mib ... ok                             (29.47 s)

$ cargo fmt --all -- --check                                exit 0 (clean)
$ cargo clippy --workspace --all-targets -- -D warnings      exit 0 (clean)

$ scripts/cli_acceptance.sh                       (debug binary)   10 passed, 0 failed, ACCEPTANCE PASS
$ scripts/cli_acceptance.sh target/release/omziff (release binary) 10 passed, 0 failed, ACCEPTANCE PASS
  PASS  1 encrypt: exit 0, container 300191 bytes (plaintext 300031 + 64B header + 5x16B chunk tags + 16B final tag)
  PASS 10 killed decrypt: SIGKILL mid-stream (4001072-byte container, child alive at kill) left the destination directory empty

$ env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py iop_aes.omziff iop_pt.bin iop_pw.txt
  cipher path: AES-256-GCM (OpenSSL AESGCM)
  chunks decrypted: 5
  bytes consumed: 300191 of 300191 -> exact
  plaintext match: True (300031 bytes)
  VERDICT: INTEROP PASS                                    exit=0

$ env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py iop_xch.omziff iop_pt.bin iop_pw.txt
  cipher path: XChaCha20-Poly1305 (HChaCha20 inline, AEAD = OpenSSL ChaCha20Poly1305)
  bytes consumed: 300203 of 300203 -> exact
  plaintext match: True (300031 bytes)
  VERDICT: INTEROP PASS                                    exit=0
```

(Containers were written by the **fixed** release binary with the tool's own default
Argon2id parameters, `m=65536 t=3 p=4`, over a 300 031-byte plaintext.)

**Dependency advisory scan — STILL OPEN.** `cargo-audit` and `cargo-deny` are not
installed here; there is **no `cargo audit` report anywhere in the tree or in this run**.
The lane did not run it either, and now says so explicitly:
`docs/security/02_dependency_decisions.md` §"cargo-audit run" records the two bounded
attempts (`cargo install cargo-audit --locked` → exit 101, needs rustc 1.88;
`--version 0.22.1` → exit 124, killed at the 1200 s cap) and carries a **"Known gap"**
paragraph ("no `cargo audit` advisory report for this workspace … an open gap, not a clean
bill of health"). I verified the cheap parts of that record: `apt-cache policy cargo-audit`
returns nothing, and the toolchain is `rustc 1.85.1`. I did not re-attempt the install
(a 20-minute-plus build that the lane already showed does not fit this host). **The
MSRV-pinned dependency graph is still unscanned**, exactly as my first review flagged.

---

## 6. Not verifiable on this host (flagged, not passed)

* **`cargo audit` / advisory status** — no report exists; see above.
* **Windows / Phase 4 legacy vectors** — nothing changed; still no Windows build, no Wine,
  no legacy ciphertext. The repo still claims nothing about it.
* **True OOM-kill behaviour** — I never drove this 3.8 GB host to the OOM killer. The
  policy-allowed-and-then-failed cases used `RLIMIT_AS` to make the allocation fail
  cleanly, which distinguishes "the policy admitted it" from "the allocator refused it"
  but does not observe victim selection.
* **Filesystems without `O_TMPFILE`** — none available here (ext4 and tmpfs both support
  it), so the *automatic* fallback could only be exercised through the explicit
  `--temp-mode named` switch; the automatic-fallback behaviour on, say, NFS is unverified.
* **The `--force` staging kill window** — microseconds wide; I verified the staged
  `linkat` + `rename` sequence with `strace` but could not land a kill inside it, so D2's
  staging remark is code-level, not reproduced.
* **`linkat(AT_EMPTY_PATH)` denials** (D5) — could not be induced.
* **Physical media behaviour** — nothing about block-level erasure after `unlink` is
  observable from user space.

---

## 7. Judgement and the next gate

**Safe to hand untrusted containers to?** On the axes the review raised — attacker-chosen
CPU and RAM spend before authentication — **yes**. A hostile header is refused in ~3 ms
with the value, the limit and the override named, before any key exists; the override is
explicit, warned, and re-opens the hazard only for a file the user says they trust; the
policy's memory claim matches the underlying crate's allocation exactly; `info` reports
hostile headers without touching the KDF; and on the primary path nothing — no plaintext,
no directory entry of any kind — is reachable by path at any moment before authentication,
including under `SIGKILL` at the KDF stage and mid-stream on a 120 MiB container.

**What I would fix next, in order:**

1. **Bound the output written before authentication (disk).** This is the same defect
   class as F1/F2 on the storage axis and is still open: a hostile container of size N
   makes the reader write ≈N bytes of plaintext into the destination directory before the
   final tag can reject it (and on the fallback path a kill leaves them). SECURITY.md
   admits it ("disk exhaustion while streaming a large container … not addressed here"),
   but it is a real availability surface, and there is no `--max-output-bytes`-style knob.
2. **Close the dependency-advisory gap** — get a `cargo audit` report onto a faster host or
   a `rustup` toolchain ≥ 1.89 and commit it (the MSRV pins are cryptographic crates; this
   is the one residual risk neither lane has measured).
3. **D1 — decide and document the non-regular-input behaviour** (skip the size pre-check
   for non-regular files, or reject them explicitly), so a working input class does not
   silently start failing.
4. **D2/D3/D4 — tighten the wording**: qualify §8's and SECURITY.md's unconditional
   "leaves no path in the destination directory" for the `O_TMPFILE` path, document the
   `--force` staging window, and fix §9's "chunk size … fail authentication" clause.
