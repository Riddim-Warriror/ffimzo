# Phase 10 (part) — adversarial parser fuzzing approach

The container parser consumes attacker-controlled bytes before any
authentication, so it is the highest-value input surface in the project. This
document records what is covered on this host, what a `cargo-fuzz` host would
add, and the exact commands to reproduce and to run the slow sweeps.

This is the brief's Phase 10 fuzzing requirement. Both halves are now present,
and each half's status is stated rather than assumed:

* a **stable-toolchain regression gate** that is part of the default
  `cargo test --workspace` — the **property-based tests** (quickcheck) and the
  **deterministic header-mutation sweep** described below; and
* **coverage-guided fuzzing** (libFuzzer via `cargo-fuzz`) on a **nightly**
  toolchain, with four targets and a committed corpus — see
  [Coverage-guided fuzzing](#coverage-guided-fuzzing--now-run-nightly-with-a-stated-sanitizer-gap).

The one piece that is **not** available on this host is the **sanitizer** half of
the nightly plan (`-Zsanitizer=address`): AddressSanitizer cannot initialise here
because this kernel exposes a **39-bit** user virtual address space while ASan's
aarch64 shadow layout assumes 48 bits. That failure and its exact error text are
kept, and the consequence is stated, in the coverage-guided section below.
**No coverage beyond what was actually run is claimed.**

## What a proof would need, and why testing cannot give it

The properties below ("never panics", "never hangs", "never writes plaintext",
"never writes outside the destination") are **universal** statements over an
infinite input space. A finite test suite — however large — is a *regression
gate*, not a proof. What is honestly established is:

* a large, deterministic corpus of inputs produces no panic, no hang and no
  unexpected output, and the outcomes match an **independently written oracle**;
* the resource refusals are measured and bounded;
* the one residual (transient plaintext before the final tag is checked) is
  pinned by a test rather than claimed away.

It is **not** established that the property holds for every possible input.
Only a sound verifier or a proof assistant could establish that.

## Covered now (stable Rust, part of the default `cargo test` suite)

### 1. Property tests — `crates/ffimzo-files/tests/adversarial.rs`

`quickcheck 1.0.3` (dev-dependency, Unlicense/MIT, `default-features = false`
so no `log`/`env_logger`/`regex`). Properties are run with a fixed-size
generator, so they are deterministic and fast enough for the default suite.
A bare `()`-returning property cannot fail, so all of these return `bool`
(`true`) and fail by `assert!`, which is what actually exercises the code.

| test | property |
|---|---|
| `arbitrary_header_bytes_do_not_panic` | arbitrary bytes (and the same bytes behind a forced `OMZIFF` magic) fed to `ContainerHeader::parse`: never panics; on `Ok`, every documented invariant holds — version, kdf, salt length and value, **nonce length matches the cipher (and the declared byte)**, `chunk_size` in `1024..=67108864`, `p_cost != 0`, `t_cost != 0`, `m_cost >= 8*p_cost`, each cost field re-read from the exact offsets, consumed length `52 + nonce_len`, and `serialize()`/`read_header()` round-trip. |
| `structured_headers_preserve_invariants_and_size_arithmetic` | headers built directly (so **extremely large `u64` lengths and `u32` costs are actually exercised**, not just random ones), then random single-byte mutations across every header region; plus explicit edge families (`len ∈ {0,1,u64::MAX/2,u64::MAX-1,u64::MAX}` × `chunk ∈ {MIN,MAX}`). The size oracle is an independent `u128` computation, compared against both `expected_container_size` (`None` when not representable) and `expected_container_size_saturating` (`u64::MAX` when not) — the F4 regression. |
| `arbitrary_unauthenticated_bytes_leave_destination_unchanged` | arbitrary bytes, and structured-but-unauthenticated containers (real magic/cipher/nonce, zero body), through the full decrypt path on the **file** and **stream** APIs, in both `TempMode::Auto` (`O_TMPFILE`) and `TempMode::Named` (fallback). Asserts a full recursive snapshot of the whole work tree (names, directory-ness, **and byte contents**, including a sibling `outside-canary`) is unchanged, not merely that the output path does not exist. |
| `arbitrary_plaintext_roundtrips_both_ciphers_and_chunk_boundaries` | arbitrary plaintext of lengths `0, 1, chunk-1, chunk, chunk+1, 3*chunk+17`, the generated length, and arbitrary lengths, for **both** ciphers: `encrypt→decrypt` is identity, the path API publishes byte-identical output, and the sibling canary is untouched. |
| `every_small_truncation_and_sampled_multichunk_truncations_leave_no_output` | **every** offset of a small valid container, and **sampled** offsets (header boundaries, chunk boundaries, tail) of a multi-chunk container, for both ciphers and both temp modes: clean error, unchanged destination. |
| `reader_io_faults_at_sampled_positions_leave_no_output` | a `Read` that returns a genuine `io::Error` (not EOF) at sampled positions — the fault path the pure-byte properties cannot reach. |
| `parsed_cost_refusal_costs_the_same_order_as_a_header_parse` | task 3 at the library level: a header the *format* accepts but the *policy* refuses (`m_cost = u32::MAX` = 4 TiB) is refused at roughly the cost of a bare header parse (ratio to a 1000-run parse calibration), so no KDF, no allocation. |
| `final_tag_failure_does_not_publish_but_raw_writer_exposes_plaintext` | **pins the residual**: `decrypt_reader_to_writer` (the raw streaming API) *does* hand the caller plaintext before the final tag fails — its own doc says so — while the path API publishes nothing. This is the honest limit of "never write plaintext": the path-based CLI/library API is safe; the low-level writer API is not, by design. |
| `legacy_boundary_is_only_a_nonpanicking_stub` | `ffimzo-legacy` is a boundary crate (`legacy_read_supported() == false`, `decrypt_legacy` → `NotImplemented`): feeding it arbitrary bytes/passphrases cannot panic. **It is not exercised as an implementation because it is not one.** |

### 2. Deterministic mutation sweep — `scripts/adversarial_parsers.py`

Driven against the **real binary** (so exit codes and process behaviour are
tested, not just library return values) by
`crates/ffimzo-cli/tests/adversarial.rs`.

* Builds a real container with the debug binary and flips **each header byte
  XOR 1, one at a time** (`offset` and `xor` are recorded).
* Each case is run for **both** input classes (regular file and a real pipe on
  `/dev/stdin`) and **both** temp modes — the D1 regression path.
* Before each case the whole work tree is snapshotted and re-checked after, and
  the output path must not exist.
* **Expected exit codes come from an independently written oracle**
  (`expected_mutation`) transcribed from format spec §2.1/§9 and the exit-code
  contract — not learned from the binary under test. Any disagreement fails the
  test with the exact offset, input class and temp mode.
* Every child runs under `RLIMIT_AS = 256 MiB`, `RLIMIT_CORE = 0`, with a 10 s
  timeout; a signal death, exit 101, a `panicked at` message, a timeout, or any
  change to the snapshot is a failure.
* Positive controls (a valid container on both a file path and a pipe) must
  exit 0 and reproduce the plaintext, so an always-error binary cannot pass.

Observed on this host (debug binary): **560 mutation cases** (2 ciphers ×
header bytes × 2 input classes × 2 temp modes), plus **4 positive controls**,
**0 misbehaving inputs**. Distribution in the fast (test-ceiling) sweep:
exit 1 = 184, exit 2 = 316, exit 3 = 60.

### 3. Resource assertions — `scripts/adversarial_parsers.py` + property test

Hostile headers (`m_cost = u32::MAX`, `t_cost = u32::MAX`, `m_cost & p_cost =
u32::MAX`, `m_cost = 1048576 & t_cost = 3` (over the total-work budget only),
`plaintext_len = u64::MAX`, `chunk_size = u32::MAX`, all fields huge, and a
`size_before_kdf` case whose 64 MiB KDF is inside the policy so only the size
pre-check can stop it):

* Each decrypt runs three times under **`RLIMIT_AS = 32 MiB`** — so a large
  allocation fails by construction, not by luck — with a 3 s timeout, and must
  exit with the contract code (3 for a policy refusal, 1 for a structural one)
  **and** complete within `20 ×` the median of a bare `info` run on the same
  file (floor 0.5 s). Measured decrypt ≈ 8–13 ms vs. ≈ 7.5 ms for `info`.
* **The allocation bound is the `RLIMIT_AS`, not an in-process counter.** Rust
  gives a test no supported way to bound allocator usage in-process; the
  library property test therefore only proves the refusal is parse-order fast,
  and the CLI sweep's `RLIMIT_AS` is the actual allocation bound. If a future
  change made the reader allocate before the policy check, the child would die
  with an allocation failure under 32 MiB and the sweep would fail — but only
  for the sizes that path would request, which is a bound, not a proof.

## Coverage-guided fuzzing — now run (nightly), with a stated sanitizer gap

WO25 installed a **nightly** toolchain and **`cargo-fuzz`** and ran four libFuzzer
targets over the parser surfaces above, each bounded to **120 s** with
`-rss_limit_mb=1536`. The fuzz crate lives in its own workspace (`fuzz/`) so the
stable-only gates (`cargo test/fmt/clippy --workspace`) never try to build nightly
code. Raw run logs: `docs/security/evidence/fuzz/`; the corpus is committed under
`fuzz/corpus/`.

Toolchain for this run: `rustc 1.101.0-nightly (708c94ef0 2026-11-03)`,
`cargo-fuzz 0.13.2`, sanitizer **`none`** (see below), on
`6.18.33+rpt-rpi-v8 (aarch64)`.

| target | surface exercised | executions (120 s) | new corpus units | result |
|---|---|---|---|---|
| `fuzz_header` | `ContainerHeader::parse` over arbitrary bytes (invariants asserted on success: consumed length, `serialize()` round-trip, re-parse equality, size arithmetic) **and** `ffimzo_files::read_header` on a stream that ends anywhere, including mid-header | 29,359,517 | 68 | no crash |
| `fuzz_legacy_stub` | the `ffimzo-legacy` boundary: `decrypt_legacy(file, passphrase)` must always be `Err(NotImplemented)` and `legacy_read_supported()` false | 66,479,694 | 3 | no crash |
| `fuzz_manifest` | arbitrary bytes written as an `omsf` v1 manifest and driven through the public `merge_file` (manifest parse + part planning) | 58,891 | 492 | no crash |
| `fuzz_append` | arbitrary bytes written as an `oapx` v1 chain and driven through `list_append` (the backwards walk plus the magic scan-and-link path) | 61,454 | 130 | no crash |
| **total** | | **95,959,556 (~96 M)** | 693 | **0 crashes, 0 hangs, 0 OOM, 0 sanitizer reports** |

`fuzz_legacy_stub` is **not** evidence about any legacy format — the crate is a
stub, so the target only confirms it cannot be driven to panic. Crash/hang inputs
would be written to `fuzz/artifacts/<target>/`; **none were produced**. Note the
throughput spread is expected: the header and stub targets are tiny pure functions
(~0.24 M and ~0.55 M exec/s), while `fuzz_manifest` and `fuzz_append` do real
filesystem I/O per iteration (~0.5 k exec/s).

### The sanitizer half is unavailable on this host, for a stated reason

**No sanitizer was used.** `-Zsanitizer=address` (and MSan/UBSan) cannot
initialise here: AddressSanitizer's aarch64 shadow layout assumes a **48-bit** user
virtual address space, but this kernel exposes only **39 bits**
(`max user virtual address 7fffffffff`). The runtime aborts before the first input:

```text
==588994==Error: heap size 40000002000 exceeds max user virtual address 7fffffffff
==588994==Try using a kernel that allows a larger virtual address space
==ERROR: AddressSanitizer: out of memory: failed to allocate 0x2000 (8192) bytes
         of memory at address 0x040000000000 (error code: 12)
```

That failed attempt and its exact error text are kept under
`docs/security/evidence/fuzz/asan-unavailable/`.

**Consequence, stated plainly.** Coverage-guided fuzzing here detects **panics,
aborts, hangs and OOM** (libFuzzer's own checks), and it explores far deeper parser
states than random bytes — but it has **no memory-error detector**. A silent
out-of-bounds read/write or use-after-free that does not immediately fault would
not be caught by AddressSanitizer's shadow-memory checks. That specific layer of
the Phase 10 plan remains unavailable on this host; nothing here claims it ran.

Fuzzing also does **not** by itself bound wall-clock KDF cost or disk
amplification, which remain the reader-policy problems of the format spec §10.1
and the free-space policy — those are asserted by the stable sweeps above, not by
fuzzing.

## Exact commands

Default suite (includes the property tests and the fast mutation + resource
sweep; this is what `cargo test --workspace` runs):

```text
cargo test --workspace
```

The slow, explicitly-gated sweeps:

```text
# Header mutation sweep with the *default* reader policy (slower; not the test
# ceilings) — about 33 s here.
cargo test -p ffimzo-cli --test adversarial -- --ignored default_policy

# The same sweep without cargo, for raw per-offset evidence:
python3 scripts/adversarial_parsers.py target/debug/ffimzo --default-policy

# Fast sweep only / resource probes only:
python3 scripts/adversarial_parsers.py target/debug/ffimzo --mutations-only
python3 scripts/adversarial_parsers.py target/debug/ffimzo --resources-only
```

Coverage-guided fuzzing (nightly + `cargo-fuzz`; 120 s per target by default):

```text
# SANITIZER defaults to `none` — `address` cannot initialise on this host (see
# the sanitizer section above). Writes logs to docs/security/evidence/fuzz/.
SANITIZER=none scripts/wo25_fuzz.sh 120

# Or a single target directly:
cargo +nightly fuzz run fuzz_header -- -max_total_time=120 -print_final_stats=1 -rss_limit_mb=1536
```

Raw gate output for the stable phase is committed under
`docs/security/evidence/phase10/`; the coverage-guided run logs (and the failed
ASan attempt) are under `docs/security/evidence/fuzz/`.

## Known limits stated rather than hidden

* **Finite, not proven.** Deterministic properties and a fixed-size generator
  are a regression gate; they cannot prove the absence of a panic for an
  unvisited input.
* **Transient plaintext.** The path API publishes nothing on failure, but the
  raw `decrypt_reader_to_writer` API hands over authenticated chunks before the
  final tag is checked (pinned by a test). The format cannot authenticate a
  chunk before reading it, so this is inherent; the mitigation is the path API
  and the disclosed residual in SECURITY.md and format spec §10.
* **Allocation** is bounded by `RLIMIT_AS` on the child, not by an in-process
  assertion (see §3).
* **Namespace/races** are outside this phase: the sweep checks the destination
  and one sibling canary, not a hostile concurrent actor (that is the Phase 6
  deletion concurrency boundary, documented separately).
* **`ffimzo-legacy`** is a stub; the test confirms it cannot be driven to panic
  and does not claim it parses legacy formats.
* **No sanitizer.** Coverage-guided fuzzing ran **without** `-Zsanitizer=address`
  because ASan cannot initialise on this 39-bit-VA kernel (see the sanitizer
  section). Panics/aborts/hangs/OOM are detected; silent memory errors are not.
* **Windows is not built or run here.** There is now a cross-compiled Windows PE
  under `dist/` (console subsystem, unsigned, **never executed**), but every
  fuzzing and sweep result on this page is **Linux-only** and nothing is claimed
  about Windows runtime behaviour.
