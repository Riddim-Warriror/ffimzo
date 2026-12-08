# Re-review #2 of the Phase 5 defect set (D1–D5) — independent follow-up

**Author:** fable-bot (review/verification lane) — independent of the implementing lane
**Subject:** the working-tree changes (uncommitted, 11 files) that answer
[`06_phase5_review_followup.md`](06_phase5_review_followup.md) (my adversarial re-review of
`fdc59b1`), which raised D1/D2/D3/D4/D5 and the disk-amplification item
**Method:** every verdict below is a **reproduction** on the real binary rebuilt from the
current tree (`cargo build --release`, release binary re-hashed). The implementation lane's
summary was **not** used as evidence for anything. All crafted containers, probes and logs
live under `$TMPDIR` (the agent scratch dir), not in the repo.
**Host:** aarch64 Raspberry Pi, 3.795 GB RAM (≈2.2 GB available, ~1 GB swap in use), ext4
root (`/` = `/dev/mmcblk0p2`, 56 G free), tmpfs on `/tmp` and `/dev/shm`, `rustc/cargo
1.85.1`. `strace` and `inotifywait` available; `cargo-audit`/`cargo-deny` **not** installed.
**Tree state:** uncommitted working tree on top of `81b4c11` (HEAD unchanged). Line numbers
below are against this working tree.

---

## 0. Bottom line

**D1 CLOSED · D4 CLOSED · D5 CLOSED (inspection + unit test + EEXIST path reproduced; a
real `linkat` denial is not inducible here) · Task 5 guard ADDED and verified · D2 CLOSED
with one residual §9 sentence · D3 PARTIALLY CLOSED (exit-code contract correct, but the
rewritten §9 sentence is still overbroad).**

No new *security* defect and no regression was found: hostile headers are still refused
before any KDF work on **both** regular files and streams, interop still passes on both
ciphers, the wire format is byte-for-byte unchanged, the acceptance suite is 12/12 in both
build profiles, and a `SIGKILL` mid-stream still leaves no directory entry.

**One-line judgement:** *Phase 5 is complete enough to build Phases 6–8 on* — the resource
axes (CPU, RAM, and now disk) are bounded before authentication, the atomic-completion
guarantee is correctly documented per path, and the write path no longer throws away a
paid-for decryption on a single denied syscall. **The single most important remaining item
is the dependency-advisory gap** (`cargo audit` has never run here — see §4), which needs a
**host with a newer toolchain**, not a Windows host. The one doc defect left (a §9 sentence)
is documentation-only, and the *only* Windows-host-gated item is Phase 4, which is still
BLOCKED and still claims nothing.

---

## 1. D1 — non-regular inputs — **CLOSED**

### 1.1 It now decrypts from a pipe and a FIFO, byte-identically

```
$ cat good.omziff | omziff decrypt /dev/stdin -o pipe.out --password-file pw.txt
note: /dev/stdin is not a regular file — the container-size pre-checks are unavailable
      for a stream; the KDF cost policy and the destination free-space policy still apply
Decrypted /dev/stdin -> pipe.out (4096 bytes, AES-256-GCM)
exit=0            # cmp pt.bin pipe.out -> BYTE-IDENTICAL: yes

$ mkfifo in.fifo; ( cat good.omziff > in.fifo ) &  omziff decrypt in.fifo -o fifo.out …
note: in.fifo is not a regular file — the container-size pre-checks are unavailable …
Decrypted in.fifo -> fifo.out (4096 bytes, AES-256-GCM)
exit=0            # cmp pt.bin fifo.out -> BYTE-IDENTICAL: yes
```

The fix is the `meta.is_file()` gate at `container.rs:538` (`decrypt_file_with`): the two
container-size checks run only for a regular file; a non-regular input is decrypted as a
stream and the CLI states the caveat (`main.rs`, the `!meta.is_file()` note). This is the
A/B I asked for — the pre-fix binary refused the piped container with exit 1.

**Character device.** `/dev/zero` is treated as a non-regular stream (same note printed),
then fails structurally — `bad magic`, exit 1, no output — i.e. the same code path
(`is_file() == false`). I **could not carry a real container through a character device**:
`mknod` is `EPERM` for an unprivileged user here (`mknod cdevdir/fake c 1 3 → Operation not
permitted`), and I have no driver that serves container bytes. So the char-device *class* is
covered only to the extent that it shares the `is_file()==false` decision with pipes/FIFOs;
the "a valid container arrives via a char device" case is **unverified on this host** and
flagged, not passed.

### 1.2 F1/F2 not reopened — the policy applies to streams too, and costs no KDF work

Hostile headers (a single `t_cost`/`m_cost` field patched in place; container otherwise
valid):

| input class | header | result |
|---|---|---|
| regular file | `t_cost = 0xFFFFFFFF` | **exit 3**, `Argon2id t_cost 4294967295 passes exceeds the 64 passes limit` |
| regular file | `m_cost = 0xFFFFFFFF` | **exit 3**, `m_cost 4294967295 KiB exceeds the 1048576 KiB limit` |
| regular file | both hostile | **exit 3** (memory reported first) |
| **pipe** (`/dev/stdin`) | `t_cost = 0xFFFFFFFF` | **exit 3** — policy applied even though the size pre-check cannot run |
| **pipe** (`/dev/stdin`) | `m_cost = 0xFFFFFFFF` | **exit 3** |

No output file was created in any refusal (`r1..r4.out`, `s1..s2.out` all absent).

**The refusal pays no KDF work** — median of several runs, wall time incl. process spawn,
release build:

| run | median ms |
|---|---|
| `info good.omziff` (header parse, **no KDF**) | 3.11 |
| decrypt `t_cost=0xFFFFFFFF` → policy refusal | **3.33** |
| decrypt `m_cost=0xFFFFFFFF` → policy refusal | 3.28 |
| decrypt with the tool's **default** legal KDF (m=64 MiB, t=3) | **522.00** |
| decrypt a legal **512 MiB** KDF container | **1779.73** |

A refusal costs **+0.22 ms over a pure header parse**, while even the default legal KDF
costs **+519 ms**. The cost is not paid. This matches the code order: policy check before
`derive_key` (`container.rs:317` → `:320`), and the size/free-space pre-checks before the
temp file is even created (`:537-541`).

**Zero-length-claim bypass — still refused.** A *self-consistent* 80-byte container (header
64 + 0 chunks + final tag 16) with `plaintext_len = 0` passes the (regular-file) size
pre-check (`size consistent: true`) **and is still refused by the policy** after patching
`m_cost` — `exit 3, m_cost 4294967295 KiB exceeds the 1048576 KiB limit`. The zero-length
claim does not get behind the policy.

### 1.3 Input classes where a hostile header *does* get its cost paid

Only the two documented ones — **no unintended bypass was found**:

1. **`--allow-kdf-cost`** (the explicit, warned opt-out): `t_cost = 0xFFFFFFFF` with the flag
   printed the warning and was **still deriving at an 8 s `timeout`** (exit 124 = killed =
   cost was paid). Documented, and the doc says so.
2. **Raising the budget deliberately** (`--max-kdf-work` and `--max-kdf-memory` together):
   an `m = 4 GiB, t = 3` header gets past the policy and then dies in `derive_key`
   (`key derivation failed: out of memory`, exit 1 under `RLIMIT_AS`). This is the intended
   meaning of "raise the reader policy".

No other input class reaches `derive_key` on an over-cost header: the CLI always uses the
file API, which runs the size pre-check, the free-space pre-check and the cost policy before
any key exists; the raw `decrypt_reader_to_writer` API carries no guarantee and is not used
by the CLI.

---

## 2. D5 — a denied `linkat` must not discard an authenticated decryption — **CLOSED**

**Inspection (the code path is the claim).** `tempout.rs:311-360` (`link_into_place`) now:
(1) links straight to the target; (2) on `EEXIST` — reachable only with `--force` — stages
the authenticated inode under `.omziff-new-<hex>` and `rename(2)`s it over the target;
(3) on **any other** `linkat(AT_EMPTY_PATH)` error, **retries once**, then takes the staged
route; (4) if the inode still cannot be linked, **copies its already-authenticated bytes**
into a staged name and `rename(2)`s that into place (`commit_via_stage` / `copy_to_stage`,
`:363-419`). So a non-`EEXIST` denial no longer collapses to a bare I/O error — it degrades
to a byte copy, post-authentication. This is the D5 fix, and it is the right shape.

**Reproduced by unit test** (an unprivileged process cannot make `linkat` fail on a
filesystem that accepted `O_TMPFILE`, so the denial is injected through `commit_via_stage`'s
link parameter — the real anonymous inode, the real copy and the real `rename(2)` run):

```
test tempout::tests::a_denied_linkat_falls_back_to_a_staged_copy_of_authenticated_bytes ... ok
test tempout::tests::every_route_failing_reports_both_causes ... ok
```

**Reproduced end-to-end for the `EEXIST` route** (`strace` of the release binary, `--force`
over an existing target):

```
openat(4, ".", O_RDWR|O_LARGEFILE|O_CLOEXEC|O_TMPFILE, 0600) = 5
linkat(5, "", 4, "target.bin", AT_EMPTY_PATH)               = -1 EEXIST (File exists)
linkat(5, "", 4, ".omziff-new-e86f06636511ddc9", AT_EMPTY_PATH) = 0
renameat(AT_FDCWD, "d5dir/.omziff-new-e86f…", AT_FDCWD, "d5dir/target.bin") = 0
# target == plaintext: yes ; no .omziff-* leftover anywhere
```

**Explicitly inspection + unit-test only for the denied-`linkat` case.** I could **not**
induce a real `linkat(AT_EMPTY_PATH)` denial on this host: there is no LSM policy denying it,
`O_TMPFILE` and `linkat(AT_EMPTY_PATH)` both succeed unprivileged on ext4 and tmpfs, and both
need the same directory write permission, so permissions cannot separate them. The route-4
behaviour is therefore verified by inspection and by the injected-error unit test — **not by
a real denial**, and I do not claim otherwise.

---

## 3. D2 — documentation truth — **CLOSED, with one residual §9 sentence (see D3)**

### 3.1 §8 is now genuinely conditional and path-specific

`03_file_format_v1.md` §8 is restructured into a two-row mechanism table, **§8.1 "What is
guaranteed, and on which path"**, and **§8.2 "Limits of this guarantee"** — a bulleted list
(the fallback kill window, the `--force` staging window, the denied-`linkat` staging window,
"nothing here zeroizes blocks", and the raw writer API). The strongest sentence is now
scoped by its own heading:

> **On the `O_TMPFILE` path** (the normal case): **No plaintext is reachable by any path
> before authentication completes** — … While the bytes are unauthenticated they exist only
> as an unnamed inode, so a kill (`SIGKILL`, an OOM kill, power loss) at any moment before
> the link leaves no path in the destination directory.

and §8.2 opens with *"The sentences above are qualified by this list — read it as part of the
guarantee."* The fallback's unauthenticated-plaintext exposure is stated with the measured
figure (`.omziff-tmp-<pid>-<hex>/payload`), and both staging windows are now documented as
**authenticated-only** (they were the two omissions in D2).

### 3.2 SECURITY.md is now explicitly per-path

The bullet was retitled **"No partial output at a path, where that is achievable"** and
carries, verbatim: **"This is a per-path guarantee, not an unconditional one."** The fallback
caveat sits in the same bullet, and both staging windows and the no-zeroize caveat are
included. `ARCHITECTURE.md`'s bullet was likewise rewritten ("see format spec §8 for the
per-path guarantees and their limits", plus the three stated limits), and `lib.rs`'s module
doc now says "a *per-path* guarantee".

**Quoted unconditional sentences still standing:** none left in §8/§8.1/§8.2, SECURITY.md's
"We defend" list, or ARCHITECTURE.md's guarantee bullet. `grep` for absolute phrasings
("leaves nothing reachable", "no path", "does not guarantee") returns only the now-scoped
sentences. **The one remaining overbroad normative claim is in §9** and is reported under D3
below — it is the same *defect class* (an unqualified normative sentence), so I am not
letting it pass.

---

## 4. D3 / D4 — exit codes and the `--max-kdf-memory` help

### D3 — **PARTIALLY CLOSED**

**The exit-code contract is correct and reproduced.** Each class triggered on the release
binary:

| class | trigger | exit |
|---|---|---|
| structural | flipped `cipher_id` (1→3) | **1** `unknown cipher identifier 3` |
| structural | flipped `version` (1→2) | **1** `unsupported container format version 2` |
| structural | out-of-range `chunk_size` (→512 / →0xFFFFFFFF) | **1** `chunk size … outside the accepted range` (`BadChunkSize`, parse time) |
| I/O | nonexistent input / unwritable destination | **1** `I/O error: No such file …` |
| authentication | wrong password | **2** |
| authentication | flipped ciphertext byte / salt / nonce / **within-policy `m_cost`** | **2** |
| policy | hostile `t_cost`/`m_cost` | **3** |
| policy | destination below free space | **3** |

So the §9 sentence "**1** structural or I/O, **2** authentication, **3** a reader policy
refusal" is accurate, and `omziff --help` now prints the same contract (`after_help`).

**But the rewritten §9 paragraph is still overbroad — it contains a categorical claim that is
false for some inputs.** Verbatim:

> a flipped `chunk_size` or `plaintext_len` in a container whose size **is** known is caught
> by the free size pre-check of §7 step 2 (`BadChunkSize`, `SizeMismatch`, `PlaintextTooLarge`)
> — **not by a tag**. Through the **stream** API, where no length is known, those two fields
> do reach authentication.

Both halves are wrong for part of their domain (container: `plaintext_len = 4096`,
`chunk_size = 65536` → `chunk_count = 1`):

| probe | path | result | vs the claim |
|---|---|---|---|
| `chunk_size` 64K→1K (`chunk_count` 1→4) | regular file | exit **1** `container size mismatch` | ok (pre-check) |
| **`chunk_size` 64K→128K (`chunk_count` 1→1)** | regular file | **exit 2** (authentication) | **REFUTES "not by a tag"** |
| **`chunk_size` 64K→32K (`chunk_count` 1→1)** | regular file | **exit 2** (authentication) | **REFUTES "not by a tag"** |
| `plaintext_len` 4096→8192 | regular file | exit 1 `PlaintextTooLarge` | ok |
| `plaintext_len` 4096→1024 | regular file | exit 1 `SizeMismatch` | ok |
| `chunk_size` 64K→128K | **stream** | exit 2 (auth) | ok |
| **`plaintext_len` 4096→8192** | **stream** | **exit 1** `Truncated` | **REFUTES "reach authentication"** |
| `plaintext_len` 4096→1024 | stream | exit 2 (auth) | ok |

A `chunk_size` flip inside `[MIN,MAX]` and preserving `chunk_count` is **not** caught by any
parse-time or size pre-check — `BadChunkSize` is only raised for an out-of-range value
(`format.rs:242`) — so it reaches a chunk tag; and an *upward* `plaintext_len` flip through
the stream API ends in `Truncated` (exit 1), not a tag. Both still fail closed with no output,
so this is **documentation-only (LOW)**; but §9 is normative and the D3 question was about
exactly this clause, so it is **not** closed — the categorical sentence needs the same
conditional treatment the rest of the fix applied ("…when the flip changes `chunk_count`" /
"…for a downward `plaintext_len` flip").

### D4 — **CLOSED**

The help text is no longer misleading and the behaviour matches it:

```
$ omziff decrypt --help | grep -A2 max-kdf-memory
      --max-kdf-memory <KIB>   … Note that the combined work budget (`--max-kdf-work`)
      also applies, so raising this alone cannot admit a header whose
      `m_cost * t_cost` is over that budget
      --max-kdf-work <KIB_PASSES>  … This is the bound that caps wall-clock time:
      `--max-kdf-memory` alone cannot raise it

$ omziff decrypt wide.omziff …                                  # m=4 GiB, t=3
  default                                    → exit 3  `m_cost 4194304 KiB exceeds the 1048576 KiB limit`
  --max-kdf-memory 8388608                   → exit 3  `m_cost * t_cost 12582912 KiB-passes
                                                        exceeds the 2097152 KiB-passes limit`
  --max-kdf-memory 8388608 --max-kdf-work …  → exit 1  `key derivation failed: out of memory`
```

Raising memory alone does **not** admit an over-budget header, the refusal names the product,
and `--max-kdf-work` is the flag that lifts it (with both raised the policy lets it through,
so the budget really is the bound). §10.1 documents the interaction.

---

## 5. Task 5 — the disk-amplification decision

**They added a guard (a destination free-space policy), not a `--max-output-bytes` knob.**
There is **no** `--max-output-bytes` flag; the bound is `statvfs(2)`'s `f_bavail` for the
destination directory vs the header's declared `plaintext_len` (`container.rs:601-640`,
`FileError::OutputAboveFreeSpace`), with `--allow-low-disk` as the opt-out. It runs before the
temp file is created and applies to **both** the file and the stream APIs.

**It refuses, correctly and for free:**

```
$ omziff decrypt good.omziff -o /proc/self/nope.out --password-file pw.txt   # procfs: 0 free
error: decryption refused by the output-size policy: the container declares 4096 plaintext
       bytes but only 0 bytes are free on the destination filesystem /proc/self
exit=3        # message names the policy, the free space and --allow-low-disk; nothing created
```

**…and does not break a legitimate large decrypt:** a 30 000 000-byte container decrypts to
a 56 G-free ext4 dir **byte-identically** (exit 0), and a 30 MB decrypt to `/tmp` (tmpfs)
also round-trips. The boundary is `>` not `>=`: a declared `plaintext_len = 0` on a 0-free
filesystem is *not* refused by the policy (it then fails on the write itself) — the same
comparison the crate pins on procfs (`free_space_guard_boundary_is_exact_on_a_zero_free_filesystem`).
The exact **non-zero** boundary is covered only by the crate's own procfs unit test
(a live filesystem's free space moves under a test); my host-level reproductions used a
0-free (procfs) refusal and a comfortably-large (56 G) acceptance.

**The residual is disclosed, not fixed — and the wording is accurate.** `SECURITY.md` and
§10 both state the accepted residual: a container whose declaration *does* fit is still
written out in full before the tag can reject it, so a hostile container can **transiently
occupy up to the free space that existed when the check ran** (the target never appears), and
on the named fallback a hard kill in that window leaves those bytes named. That is an
availability surface on a large destination, not a plaintext disclosure, and it is now
**disclosed** rather than silently present. What is *not* fixed (and is correctly said to
need a wire-format change): there is no cap on how much disk a *fitting* hostile container
can touch, because version 1 carries no ciphertext-length commitment. On this host, on a
destination with 56 G free, an attacker can still transiently write a multi-GB
plaintext from a forged length — refused only if the declaration exceeds free space. The
docs say exactly that; the limitation is disclosed, not resolved.

---

## 6. Regression sweep (previously accepted items, re-confirmed)

* **Interop on both ciphers — PASS** (containers from the fixed release binary, the
  **unmodified** Python/OpenSSL second implementation):
  ```
  AES-256-GCM:           bytes consumed 300191 of 300191 -> exact ; plaintext match True ; INTEROP PASS
  XChaCha20-Poly1305:    bytes consumed 300203 of 300203 -> exact ; plaintext match True ; INTEROP PASS
  ```
* **`cli_acceptance.sh` — 12 passed, 0 failed, ACCEPTANCE PASS**, on both `target/debug/omziff`
  and `target/release/omziff` (new checks 11 = pipe, 12 = FIFO both PASS; check 10 killed-decrypt PASS:
  "SIGKILL mid-stream (4001072-byte container, child alive at kill) left the destination directory empty").
* **No plaintext on graceful failure — confirmed**: wrong password → exit 2, tamper → exit 2,
  hostile cost → exit 3, all with `output_exists=no` and no leftover temp entries.
* **No directory entry on `SIGKILL` — confirmed independently** (`inotifywait -m` watching
  the destination directory for the child's whole lifetime + a `find` sweep): a SIGKILL at
  the mid-stream stage produced **zero inotify events and an empty destination directory**.
* **Wire format unchanged — confirmed.** `git diff HEAD -- crates/omziff-crypto/
  crates/omziff-core/` is **empty**; `aead.rs` sha256 is identical to `HEAD`
  (`eb301c6d…`). The strongest evidence is the interop result above: the pre-existing,
  unmodified script still consumes the fixed binary's containers exactly.
* **Phase-status honesty — unchanged.** Phase 4 `BLOCKED` ("Not started, no claim made"),
  Phase 11 "not started. No Windows build exists and none is claimed." The fix commit added no
  new capability claim.

---

## 7. Gates — raw results

```
$ cargo test --workspace
  omziff (bin)          7 passed; 0 failed; 0 ignored
  cli.rs               20 passed; 0 failed; 0 ignored     (was 14; +6 re-review tests)
  omziff_core (lib)    16 passed; 0 failed; 0 ignored
  omziff_crypto (lib)   5 passed; 0 failed; 0 ignored
  kat.rs                4 passed; 0 failed; 0 ignored
  omziff_files (lib)   15 passed; 0 failed; 0 ignored     (was 9; +6 free-space/staging tests)
  hash_kat.rs           2 passed; 0 failed; 0 ignored
  kdf_policy.rs         7 passed; 0 failed; 1 ignored     (was 6)
  robustness.rs        12 passed; 0 failed; 0 ignored
  roundtrip.rs          6 passed; 0 failed; 1 ignored
  omziff_legacy (lib)   1 passed; 0 failed; 0 ignored
  => 95 passed, 0 failed, 2 ignored

$ cargo fmt --all -- --check                                  exit 0 (clean)
$ cargo clippy --workspace --all-targets -- -D warnings       exit 0 (clean)
```

The new tests that ran and passed include the D1, D4, disk-guard and D5 regressions:
`cli_decrypts_a_container_from_a_pipe/_fifo`, `cli_piped_input_still_refuses_a_wrong_password_a_tamper_and_a_hostile_cost`,
`cli_refuses_an_output_the_destination_cannot_hold`, `cli_work_budget_bounds_what_max_kdf_memory_alone_cannot_raise`,
`free_space_guard_{refuses_what_cannot_fit,boundary_is_exact_on_a_zero_free_filesystem,unknown_free_space_skips_the_guard}`,
`declared_output_beyond_the_destination_free_space_is_refused`,
`anonymous_commit_over_an_existing_target_uses_a_staged_rename`,
`a_denied_linkat_falls_back_to_a_staged_copy_of_authenticated_bytes`, `every_route_failing_reports_both_causes`.

**Dependency advisory scan — STILL OPEN, and it has not been run anywhere.**
`cargo-audit` and `cargo-deny` are **not installed** on this host (`which cargo-audit` →
nothing), and there is **no `cargo audit` report anywhere in the tree or in this run**
(`grep -ril` finds only prose *about* the gap). `docs/security/02_dependency_decisions.md`
still carries the honest **"Known gap"** paragraph: *"There is **no `cargo audit` advisory
report** for this workspace … this is an open gap, not a clean bill of health"*, with the two
bounded install attempts recorded (exit 101, needs rustc 1.88; exit 124, killed at 1200 s). I
verified the cheap parts of that record (`cargo-audit` is not packaged; the toolchain is
`rustc 1.85.1`) and did not re-attempt the 20-minute-plus build. **The MSRV-pinned
cryptographic dependency graph remains unscanned.**

---

## 8. New defects / regressions

**None of security severity. One documentation defect (the §9 sentence above, LOW).** No
functional regression was found in the crypto core, the atomic-write path, the new guards, or
the CLI. Specifically checked and clean: `-o /dev/null` still fails with the pre-existing
"output already exists" refusal (not the new guard), tmpfs destinations (`/tmp`, `/dev/shm`)
decrypt normally, and the free-space guard did not introduce a spurious failure on any
legitimate decrypt I ran.

---

## 9. Not verifiable on this host (flagged, not passed)

* **A valid container carried through a character device** — `mknod` is `EPERM` unprivileged;
  no driver serves container bytes. The char-device *class* shares the pipe/FIFO code path,
  but the end-to-end case is unverified.
* **A real `linkat(AT_EMPTY_PATH)` denial (D5 route 4)** — not inducible; verified by
  inspection and by injected-error unit tests only (stated as such).
* **`cargo audit` / advisory status** — no report exists; see §7.
* **The exact non-zero free-space boundary** — pinned by the crate's procfs unit test only.
* **Windows / Phase 4 legacy vectors** — unchanged; no Windows build, no Wine, no legacy
  ciphertext, and the repo still claims nothing.
* **`--force` / denied-`linkat` kill windows** — microseconds wide; I verified the syscall
  sequence with `strace` but could not land a kill inside either window.
* **Filesystems without `O_TMPFILE`** — none available here (ext4 and tmpfs both support it),
  so the *automatic* fallback was exercised only via `--temp-mode named`.

---

## 10. Judgement and the next gate

**Is Phase 5 complete enough to build Phases 6–8 on? Yes.** On every resource axis the review
raised — CPU, RAM, and now disk — an untrusted container is bounded *before* authentication:
the KDF cost policy and the destination free-space policy both refuse for free (≈3 ms, no
key derived, no byte written, no directory entry), on regular files and streams alike; the
atomic-completion guarantee is now documented per path with an explicit limits list; a denied
`linkat` no longer throws away an authenticated decryption; and the wire format is provably
unchanged (interop passes on both ciphers). Gates are green (95/0/2, fmt, clippy) and the
acceptance suite is 12/12 in both profiles.

**Single most important remaining issue:** the **unscanned dependency-advisory gap** — the
MSRV-pinned cryptographic crates have never had a `cargo audit` run. It is honestly recorded
but unmeasured, and it is the one residual risk neither lane has closed. **It needs a host
with a newer Rust toolchain (≥1.89), not a Windows host** — a `cargo audit` report committed
from any faster/newer machine would close it.

**Also outstanding, in order:**
1. **§9 D3 residual** — qualify the categorical `chunk_size`/`plaintext_len` sentence
   (documentation-only; the exit-code contract itself is correct).
2. **D1 char-device + D5 real-denial** — record in the docs that these two are covered by
   the shared code path / injected tests, so the coverage boundary is explicit.
3. **The disk residual** — already disclosed; keep it disclosed (it is an accepted
   limitation of version 1, not a fixed issue, and the wording says so).
