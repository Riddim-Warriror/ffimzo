# WO32a — pre-rename compatibility baseline, toolchain rail, WO31 manifest defect

Work order 32a, branch `master`, base commit
`815f76494d76d9a609db2cbb6a33e2a9dad347c8` (working tree clean at start and at
commit time). **This order renamed nothing.** It freezes the *pre*-rename
baseline that the rename (32b) has to be measured against:

1. which compiler actually builds this workspace, recorded with the commands run;
2. the WO31 build-input manifest defect, reproduced and characterised;
3. a corrected input manifest for the current tree (`build-inputs.sha256`);
4. a frozen on-disk compatibility oracle — fixtures (`fixtures/`,
   `fixtures.sha256`) and an immutable wire-constant ledger (`wire-constants.md`);
5. the untouched-tree gate set (`cargo-test.txt`, `cargo-fmt.txt`, …).

Nothing here is a Windows claim. There is no Windows, no Wine and no emulator on
this host, so no step below establishes any Windows behaviour. The three Windows
PEs under `dist/` are still only bytes that exist; §2 shows they can no longer be
tied to a source revision by the WO31 manifest.

---

## 1. The toolchain rail — which compiler actually builds this workspace

The rails contradicted each other (orchestration said system 1.85.1, `Cargo.toml`
says 1.89, the WO31 evidence says 1.99.1). Both ends were tested.

**The system compiler cannot build it.** Verbatim, exit 101
(`system-compiler-build.txt`):

```
$ /usr/bin/cargo build --workspace --locked
# system compiler:
cargo 1.85.1 (d73d2caf9 2024-12-31)
rustc 1.85.1 (4eb161250 2025-03-15) (built from a source tarball)

error: rustc 1.85.1 is not supported by the following packages:
  aes@0.9.4 requires rustc 1.89
  ctutils@0.4.8 requires rustc 1.87
  omziff-cli@0.1.0 requires rustc 1.89
  omziff-core@0.1.0 requires rustc 1.89
  omziff-crypto@0.1.0 requires rustc 1.89
  omziff-files@0.1.0 requires rustc 1.89
  omziff-gui@0.1.0 requires rustc 1.89
  omziff-gui@0.1.0 requires rustc 1.89
  omziff-legacy@0.1.0 requires rustc 1.89
  sha2@0.11.1 requires rustc 1.88
  zbus_names@4.3.5 requires rustc 1.87
  … (zbus_xml, zcheapstr, zvariant, zvariant_derive, zvariant_utils)

EXIT_CODE=101
```

This is a real `cargo build --workspace`, not a metadata query: cargo resolves the
graph and rejects it before compiling. `cargo metadata` on this tree is *not*
evidence of buildability and is not reported as one anywhere here.

**The exercised compiler is 1.99.1**, selected explicitly, never by changing the
system default (`toolchain.txt`):

```sh
export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
# cargo 1.99.1 (5f94df478 2026-08-27)
# rustc 1.99.1 (58cf8f9c3 2026-10-13)
# clippy 0.1.99 (58cf8f9c35 2026-10-13)
# sysroot: <home>/.rustup/toolchains/stable-aarch64-unknown-linux-gnu
CARGO_HOME="$PWD/target/wo24-cargo" cargo build --locked --offline --release -p omziff-cli
```

No global PATH was edited (the `export` is per-invocation), no `rust-toolchain.toml`
was added, and no dependency pin was relaxed or re-pinned. This matches
`SECURITY.md` §"Supported build toolchain" (1.89 is a metadata floor; **1.99.1 is
what is exercised**) and `README.md` §"Build and run".

**Which compiler the §4 gates ran under: `rustc`/`cargo` 1.99.1** — recorded once
in `toolchain.txt` and machine-readably in `summary.json.toolchain`. Every gate
file in this directory was produced by commands run under that toolchain.

### One reproduction nuance, recorded because it cost a rebuild

The release binary is byte-reproducible from this tree **only with the same
`CARGO_HOME`**. Rebuilding with the identical command but the default `~/.cargo`
produced a *different* binary of a *different* size:

| `CARGO_HOME` | size | SHA-256 |
|---|---|---|
| `target/wo24-cargo` (as WO31 built it) | `2165304` | `4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34` |
| default `~/.cargo` | `2165208` | `34771dd0159d4064da94a14c65dc2f3de89ef09e4edae1cd535f81bf483dd6cb` |

The WO31-recorded hash is the first row, and it reproduces exactly — so the
release binary *does* correspond to the committed tree (this matters in §2). The
second row is not a source difference: the registry source directory path is
embedded in the binary (panic locations), so changing `CARGO_HOME` changes the
path strings and therefore the bytes. Same source, different `CARGO_HOME`,
different hash.

---

## 2. The WO31 build-input manifest defect (reproduced, characterised, corrected)

Reproduced first, verbatim (`wo31-manifest-defect.txt` §1):

```
$ sha256sum -c docs/security/evidence/wo31/build-inputs.sha256
crates/omziff-files/src/randbytes.rs: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
EXIT_CODE=1   (56 OK, 1 FAILED)
```

**The WO31 manifest is defective.** Its row for
`crates/omziff-files/src/randbytes.rs` records
`1d8b22f9…16506c1a6`, which matches **no committed revision**:

| revision | SHA-256 of `crates/omziff-files/src/randbytes.rs` |
|---|---|
| `40afeb8` (first committed) | `49a061ee4225e67a0d83167314485ee16695ce87167256647fa2c69d6bdc2da3` |
| `b382792` (= `HEAD`) | `6a809f64547854cfac94e9d840894633f0798d0bdf0faef58fd3e0aa389f68c4` |
| WO31 manifest row | `1d8b22f99d4fc5ba551d1cb5f4f4800ff837a770f2f5970902fa0cc16506c1a6` |

### Cause, as far as it can be established

* **When.** The manifest was written at `2026-11-05 00:04:41`, i.e. *after* the
  Windows PE builds (`build-msvc-current.txt` 00:03:04, `build-gnu.txt` 00:04:37)
  and *before* the final `randbytes.rs` was committed (`b382792`, `00:16:58`) and
  before the Linux release build (`cargo-build-release.txt` 00:09:52). The only
  two commits that ever touched the file are `40afeb8` (Nov 4 22:42:23) and
  `b382792` (Nov 5 00:16:58). So the row was captured **mid-edit**: it records a
  working-tree state of the file that existed between the two commits and was
  superseded before commit.
* **Supporting.** No generator for `build-inputs.sha256` is committed — the WO31
  `gates.py` does not write it — so it is the output of an ad-hoc command run in
  the session's working tree, which is where an uncommitted intermediate state
  would come from.
* **It is not recoverable.** Tested three ways (`wo31-manifest-defect.txt` §3,
  `reconstruct-wo31-randbytes.py`): (a) the blob is not in the object database
  (`git cat-file -t` → "Not a valid object name"; only 4 `randbytes.rs` blobs
  exist, two revisions × two crates); (b) applying every one of the 2^5 = 32
  subsets of the five `40afeb8`→`b382792` diff hunks to the old blob never
  reproduces the hash (`found: None`); (c) no stash entry holds it. So the
  intermediate *content* cannot be reconstructed from the repository.
* **No other row has the problem.** Exactly one of 57 rows is stale; the other 56
  match the current tree byte-for-byte, and the corrected manifest below verifies
  57/57.

**What remains unknown.** The exact contents of the intermediate
`randbytes.rs`. Because the release binary built at 00:09:52 *is* byte-identical
to a rebuild of `HEAD` (§1, first row), the intermediate state was codegen-
equivalent to the committed file — consistent with a doc-comment-level
intermediate — but that is an inference from the binary hash, not a recovered
file, and the source text itself is gone.

### Consequence

The WO31 manifest does not describe any committed revision, so the three Windows
PEs under `dist/` — cross-compiled at 00:03–00:04 from that mid-edit tree —
**cannot be tied to a source revision**. Their hashes still verify against
`dist/SHA256SUMS` (that only proves the files are unchanged since 00:04), and
nothing here rebuilds or executes them. What *is* tied to the tree is the Linux
release binary, which reproduces exactly from `HEAD` (§1).

### Correction (this order, old evidence untouched)

`build-inputs.sha256` in this directory is a corrected input manifest for the
**current** tree, same 57 paths as WO31, current hashes. It verifies:

```
$ sha256sum -c docs/security/evidence/wo32a/build-inputs.sha256
… all 57 rows OK
EXIT_CODE=0        (transcript: host-verify-build-inputs.txt)
```

`docs/security/evidence/wo31/build-inputs.sha256` is **not** modified — the
historical record keeps its stale hash. The correction adds a new directory; it
does not "fix" the old hash in place.

---

## 3. The frozen pre-rename compatibility oracle

**Binary frozen:** `target/release/omziff`, size `2165304`, SHA-256
`4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34` (built with the
1.99.1 toolchain and `CARGO_HOME=target/wo24-cargo`; identical to the WO31
recorded binary). It produced every fixture here.

**Fixtures** — `fixtures.sha256` (34 rows, verifies, `fixtures.sha256.verify.txt`)
plus `fixtures/README.md`, which explains what each one pins:

* `encrypt` for **both** ciphers at empty / 1 byte / exactly one 64 KiB chunk /
  one chunk + 1 byte / several chunks (4 chunks + a 7-byte tail), with production
  Argon2id defaults — 10 containers, each proven to decrypt back byte-for-byte;
* `split` (`omsf`, manifest + 4 parts), `append` (`oapx`, 2 records + the real
  `append --list` output) and `decoy` (4 fillers + manifest), each with the
  utility's own manifest/listing;
* **negatives that must fail**: a wrong-password decrypt and a one-bit-tampered
  container for both ciphers — all four exit **2** and publish nothing
  (`fixture-generation.log`).

`info-samples.txt` records `omziff info` on the frozen containers (header fields,
`magic: OMZIFF`, `format version: 1`), which needs no password.

The containers are **not** byte-reproducible — a container embeds a fresh random
salt and base nonce — so the committed bytes, not the script, are the reference.

**Wire-constant ledger** — `wire-constants.md` lists every on-disk string the
rename must leave alone, each with `file:line`, and states what breaks if it
changes: the `OMZIFF` magic, the `omziff/v1/chunk` and `omziff/v1/final` AAD
domain separators, the `omziff-modern split manifest v1` marker, the
`OMZIFFMOD-APPEND-TRAILER-v1` trailer magic, the decoy manifest marker, and the
`.omsf` / `.part` / `.decoy-manifest` / `.omziff` names. `verify-wire-constants.sh`
proves each by grep (13/13 exactly one match, `--check` exits 0;
`grep-wire-constants.txt`), and `wire-constants-ondisk.txt` shows the literals in
the frozen fixtures themselves.

**One requested entry does not exist.** The order lists "the `.omsf` / `.oapx`
extensions". `.omsf` is real (`split.rs:66`); **`.oapx` is not** — no source file
defines an `.oapx` extension and nothing appends or strips one (grep for the
quoted literal: 0 hits). Appended output is written *into* an existing carrier
that keeps its own name; the real append wire constant is the 32-byte trailer
magic. That is recorded as a correction rather than inventing an extension.

---

## 4. Gates on the untouched tree (all under 1.99.1, run sequentially)

| file | command | result |
|---|---|---|
| `cargo-test.txt` | `cargo test --workspace` | **228 passed, 0 failed, 3 ignored, 25 test targets** |
| `cargo-test-ignored.txt` | `cargo test --workspace -- --ignored --test-threads=1` | the 3 ignored (two production-Argon2id, one 8 MiB round-trip) all pass, exit 0 |
| `cargo-fmt.txt` | `cargo fmt --all -- --check` | clean, exit 0 |
| `cargo-clippy.txt` | `cargo clippy --workspace --all-targets -- -D warnings` | clean, exit 0 |
| `cargo-build-release.txt` | `cargo build --locked --offline --release -p omziff-cli` | exit 0; artifact `2165304` / `4ce749e6…` |
| `cargo-build-debug.txt` | `cargo build --locked --offline -p omziff-cli` | exit 0 (binary used by `cli_acceptance.sh`) |
| `cli-acceptance.txt` | `bash scripts/cli_acceptance.sh` | **16/16 PASS** (debug binary) |
| `cli-acceptance-release.txt` | `bash scripts/cli_acceptance.sh target/release/omziff` | **16/16 PASS** (frozen release binary) |
| `interop-aes256gcm.txt` | `interop_check_python.py` on the frozen AES container | **INTEROP PASS** (262311/262311 bytes consumed) |
| `interop-xchacha20poly1305.txt` | same, XChaCha20-Poly1305 | **INTEROP PASS** (262323/262323 bytes consumed) |

Test counts are identical to WO31 (228/0/3 across 25 targets) and no test was
deleted, skipped or relaxed to reach green. The interop runs deliberately use the
**committed fixtures** rather than fresh ones, so the independent Python/OpenSSL
implementation is checking the same bytes the rename will have to keep reading.
`summary.json` rolls all of this up. `host.txt` records the platform (Raspberry
Pi 4 Model B Rev 1.4, 4 GB, aarch64, 4 cores, ~1.7 GiB available) and the exact
base commit.

---

## 5. Limits — what this directory does not establish

* **No Windows anything.** No PE was built, executed, signed or verified in this
  order. Nothing here says a Windows build works.
* The `dist/` PEs are unchanged and remain unbuildable-to-source (§2).
* The fixtures prove the *format* is readable and stable; they do not prove the
  renamed binary will read them — that is 32b's job, and this is its yardstick.
* The containers' bytes are not reproducible; the fixture *set* is.
* `interop`, `cli_acceptance` and the test suite are a regression gate on this
  host only, not a proof over all inputs.
* `shred` is still best-effort overwriting, the `omsf`/`oapx` digests are still
  unkeyed, and no memory-error sanitizer was used — those limits are unchanged
  and are `SECURITY.md`'s to state.

## 6. Reproduce this directory

```sh
export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
CARGO_HOME="$PWD/target/wo24-cargo" cargo build --locked --offline --release -p omziff-cli

bash docs/security/evidence/wo32a/generate-fixtures.sh        # rebuilds fixtures/
bash docs/security/evidence/wo32a/reproduce-wo31-defect.sh    # wo31-manifest-defect.txt
bash docs/security/evidence/wo32a/verify-wire-constants.sh --check
bash docs/security/evidence/wo32a/run-gates.sh                # all §4 gates + summary.json
```

(`reproduce-wo31-defect.sh` and `verify-wire-constants.sh` are read-only except for
the two transcripts they write here; `generate-fixtures.sh` rewrites `fixtures/`
and its manifest must then be regenerated as documented in `fixtures/README.md`.)
