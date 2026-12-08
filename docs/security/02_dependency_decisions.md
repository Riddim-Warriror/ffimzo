# Dependency decisions — crypto core and WO23 toolchain migration

**Scope:** the crypto/core choices below; the full workspace graph (including
GUI and platform-specific crates) is resolved in the committed `Cargo.lock` and
scanned by cargo-audit. The table is not an exhaustive GUI dependency inventory.

## Current toolchain requirement

**Rust >= 1.89 required**, inherited by all six crates from `[workspace.package]`.
WO23 uses **rustc/cargo 1.99.1** from the installed rustup toolchain without changing
the system default. Debian `/usr/bin/rustc` 1.85.1 is now **unsupported**.
The minimum 1.89 is declared from dependency metadata, not tested on this host;
1.99.1 is the verified build. Select the binaries explicitly, including clippy:

```sh
export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
cargo build --locked --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

The old Debian clippy-driver workaround must not be used with this build.
WO23 keeps the compatibility-pin lift: `aes` 0.9.4 (MSRV 1.89), `ctutils` 0.4.8
(1.87), `sha2` 0.11.1 (1.88). Exact direct version pins and Cargo.lock remain;
only the obsolete MSRV compatibility versions are retired. Resolver 3 prefers
MSRV-compatible dependencies; it is not a substitute for testing the locked graph.
Raw final gates and independent OpenSSL/Python interop for both ciphers live in
`docs/security/evidence/wo23/`. No container-format change is intended.

## Headline: no custom cryptography

**`ffimzo` implements no cryptographic primitive of its own.** There is no
hand-written AES round function, GHASH, Poly1305, Argon2 core, SHA-2 compression
function or RNG. Every primitive is taken from a maintained, published
implementation:

* the AEADs come from **RustCrypto** (`aes-gcm`, `chacha20poly1305`) through the
  shared `aead` trait;
* the password KDF is **RustCrypto `argon2`** (RFC 9106, version `0x13`);
* randomness is the **operating-system CSPRNG** via `getrandom` — there is no
  userspace PRNG anywhere in the tree;
* the SHA-256 digest used by the container's final tag is **RustCrypto `sha2`**.

`ffimzo-crypto` and `ffimzo-files` add only *composition*: which parameters, what
AAD, which nonce, in what order — all specified byte-for-byte in
`docs/security/03_file_format_v1.md` and independently reproduced by
`scripts/interop_check_python.py`.

Licensing: every crate in the resolved graph is offered under a permissive
licence (dual `MIT OR Apache-2.0` for nearly all of them, `BSD-3-Clause` for
`subtle`, `Apache-2.0` for `rpassword`, `CC0-1.0 OR Apache-2.0` for `blake3`).
No copyleft licence is pulled into the Linux build.

## Direct dependencies

Versions are pinned with `=` in `Cargo.toml`, so an unrelated `cargo update`
cannot move a cryptographic dependency.

| crate | version | licence | why chosen | caveat |
|---|---|---|---|---|
| `aes-gcm` | 0.11.1 | Apache-2.0 OR MIT | AES-256-GCM (NIST SP 800-38D), the interoperable default cipher; RustCrypto, widely reviewed | via `aes` 0.9.4, see MSRV above |
| `chacha20poly1305` | 0.11.0 | Apache-2.0 OR MIT | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03): 192-bit nonce, well suited to a random per-file nonce | none |
| `aead` | 0.6.1 | MIT OR Apache-2.0 | shared `Aead`/`KeyInit` trait so both ciphers go through one code path in `aead.rs` | trait-only |
| `argon2` | 0.6.0 | MIT OR Apache-2.0 | Argon2id (RFC 9106), memory-hard KDF, version `0x13`; RustCrypto | supports the RFC 9106 secret/AD inputs used by the KAT |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 | OS CSPRNG for salt, base nonce and generated passwords; no userspace RNG | none |
| `zeroize` | 1.9.1 | Apache-2.0 OR MIT | wipes the derived key and password buffers on drop (`Zeroizing`) | best-effort; not a defence against a swapped-out/hibernated host |
| `subtle` | 2.6.1 | BSD-3-Clause | constant-time equality for the encryption password-confirmation compare | used only for the confirmation check |
| `sha2` | 0.11.1 | MIT OR Apache-2.0 | SHA-256 for the final-tag digest over the ciphertext stream; SHA-512 for `ffimzo hash` | old MSRV pin lifted |
| `blake3` | 1.8.7 | CC0-1.0 OR Apache-2.0 | BLAKE3 for `ffimzo hash` and the large-file test's cheap comparison | official BLAKE3-team crate |
| `anyhow` | 1.0.104 | MIT OR Apache-2.0 | ergonomic error context in the CLI binary only | CLI-only |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 | derive `Error` for the library error enums | none |
| `clap` | 4.6.7 | MIT OR Apache-2.0 | the CLI argument parser (derive) | none |
| `rpassword` | 7.5.4 | Apache-2.0 | reads a password from the terminal **without echo** | used only when `--password-file` is absent |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 | destination-directory temp files in **tests** only since the F3 fix | still declared as a normal dependency by `ffimzo-files`, but referenced only from `#[cfg(test)]` code; the shipping atomic-output path is `rustix` + `O_TMPFILE` |
| `rustix` | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | the container layer's syscall interface: `openat(… O_TMPFILE …)` + `linkat(AT_EMPTY_PATH)`, so the output temp file has no directory entry before authentication (review finding F3). Already present transitively via `tempfile`; pinning it adds no new third-party code, and its API is safe (the library crate still sets `#![forbid(unsafe_code)]`) | used only in `ffimzo-files/src/tempout.rs` |
| `libc` | 0.2.191 | MIT OR Apache-2.0 | the CLI's signal handlers for the F3 fallback path (`SIGINT`/`SIGTERM`/`SIGHUP` unlink a named fallback temp and re-raise) | CLI binary only (`ffimzo-cli/src/signals.rs`), ~12 lines of `unlink`/`rmdir`/`signal`/`raise`; no library crate uses it |
| `hex` | 0.4.3 | MIT OR Apache-2.0 | hex display of digests/salts/nonces | display only, never key material |
| `secrecy` | 0.10.3 | MIT OR Apache-2.0 | **declared in `[workspace.dependencies]` but referenced by no crate** — a version pin with no effect on the build or the lock | not in `Cargo.lock`; kept only as a placeholder, safe to drop |

## Load-bearing transitive lock entries

These are not declared directly; the **committed `Cargo.lock`** records the
verified graph. Review and re-test intentional updates rather than dropping it.

| crate | version | licence | pulled in by | caveat |
|---|---|---|---|---|
| `aes` | 0.9.4 | MIT OR Apache-2.0 | `aes-gcm` 0.11.1 | requires rustc 1.89 |
| `ctutils` | 0.4.8 | Apache-2.0 OR MIT | RustCrypto internals | requires rustc 1.87 |
| `polyval` | 0.7.3 | Apache-2.0 OR MIT | `ghash` / `aes-gcm` | note `0.7.0` was yanked; the resolver picked 0.7.3 |
| `ghash`, `cipher`, `digest`, `crypto-common`, `hybrid-array`, `cmov` | 0.6.0 / 0.5.2 / 0.11.3 / 0.2.2 / 0.4.15 / 0.5.4 | MIT OR Apache-2.0 | RustCrypto internals | locked and re-verified on 1.99.1 |

Windows/UEFI-only crates in the lock (`windows-sys`, `windows-link`,
`anstyle-wincon`, `r-efi`) are not compiled on this Linux target. `rustix` and
`linux-raw-sys` **are** Linux dependencies. (`r-efi` lists an `LGPL-2.1-or-later` option, but it is a UEFI
target crate and is not part of the Linux build; no copyleft code is linked.)

## Historical Phase 5 MSRV decision — superseded by WO23 above

**The Phase 5 toolchain was `rustc 1.85.1 (4eb161250 2025-03-15)` / `cargo
1.85.1`, installed from Debian trixie.** The RustCrypto releases had
moved past that. A scratch probe with the newer versions, on exactly this
toolchain, produces (reproduced verbatim):

```
$ cargo check          # deps: aes = "=0.9.4", ctutils = "=0.4.8", sha2 = "=0.11.1"
      Adding aes v0.9.4 (requires Rust 1.89)
      Adding ctutils v0.4.8 (requires Rust 1.87)
      Adding sha2 v0.11.1 (requires Rust 1.88)
error: rustc 1.85.1 is not supported by the following packages:
  aes@0.9.4 requires rustc 1.89
  ctutils@0.4.8 requires rustc 1.87
  sha2@0.11.1 requires rustc 1.88
Either upgrade rustc or select compatible dependency versions with
`cargo update <name>@<current-ver> --precise <compatible-ver>`
where `<compatible-ver>` is the latest version supporting rustc 1.85.1
```

`crates.io` `rust_version` metadata (via `scripts/check_dep_msrv.py`) confirms
the newer releases are the ones that raised the floor:

```
aes        0.9.4   rust_version=1.89   aes        0.9.0  rust_version=1.85 (yanked)
ctutils    0.4.8   rust_version=1.87   ctutils    0.4.0  rust_version=1.85
sha2       0.11.1  rust_version=1.88
```

**Historical decision (retired).** Pin `sha2` at `=0.11.0` in `Cargo.toml` and hold `aes` at `0.9.2`
and `ctutils` at `0.4.2` in the committed `Cargo.lock`. The pins are
**patch-level behind current, not stale majors** — the cryptographic API surface
and the on-disk format are unchanged by them. This is why the lock file is
committed as a load-bearing artifact rather than git-ignored.

**Historical recommendation (now completed in WO23).** Move to a `rustup`-managed
toolchain **≥ 1.89**. That would let the `aes`/`ctutils`/`sha2` pins be lifted,
let `cargo update` track current cryptographic releases, and let `cargo audit`
see advisories for the newest versions. It is a toolchain change (and therefore a
re-verification of the build), deliberately out of scope for this work order.

## Historical advisory-scanner installation attempts (Phase 5)

`cargo-audit` is **not packaged in Debian** (`apt-cache policy cargo-audit`
returns nothing), so it must be built from source with `cargo install`.

* First attempt (default version, bounded by `timeout 900`):

  ```
  error: cannot install package `cargo-audit 0.22.2`, it requires rustc 1.88 or
  newer, while the currently active rustc version is 1.85.1
  `cargo-audit 0.22.1` supports rustc 1.85
  ```

* Second attempt used the version Cargo itself named as 1.85-compatible,
  `cargo install cargo-audit --locked --version 0.22.1`, bounded by
  `timeout 1200`.

**Outcome:** neither attempt completed on this host; the full record is in
§"cargo-audit run" below.

### cargo-audit run

Both attempts were bounded by `timeout`. **Neither produced an advisory report.**

| attempt | command | outcome |
|---|---|---|
| 1 | `timeout 900 cargo install cargo-audit --locked` | exit **101** after ~71 s — `cargo-audit 0.22.2` requires rustc 1.88; Cargo itself named `0.22.1` as the 1.85-compatible release |
| 2 | `timeout 1200 cargo install cargo-audit --locked --version 0.22.1` | exit **124** — killed by `timeout` at the 1200 s cap while still compiling the dependency graph (`rustsec 0.32.0`, `abscissa_core 0.9.0` were the last crates in flight) |

Installation is feasible in principle — it is simply a very large dependency
tree (it pulls `gix`, `aws-lc-sys`, `reqwest`, `rustsec`) that does not fit a
1200 s build window on this Raspberry Pi host. The blocker is build **time**,
not a version incompatibility (unlike attempt 1).

**Gap at Phase 5 close.** There was **no `cargo audit` advisory report** for this workspace.
To close it: (a) run the same install on a faster host or with a longer cap and
commit the report here, or (b) move to a `rustup` toolchain ≥ 1.89 and install
the current `cargo-audit` (which would also let the `aes`/`ctutils`/`sha2` pins
be lifted). Until then, dependency advisories for the pinned graph have **not**
been checked mechanically on this host — this is an open gap, not a clean bill
of health.

## Advisory scan — closed (WO23/WO24); outcome reported here for WO25b

The Phase 5 gap above is **closed**. `cargo-audit 0.22.2` was installed against
the rustup 1.99.1 toolchain into this host's git-ignored `target/wo23-tools/`
(no system default or profile state changed), and the scan **now runs and exits 0**.
Raw reports: `docs/security/evidence/audit/cargo-audit-before.{txt,json}` (pre-fix)
and `cargo-audit.{txt,json}` (final, exit 0); full triage in
[12_advisory_triage.md](12_advisory_triage.md).

* **The two `quick-xml` high advisories are resolved.** The pre-fix scan reported
  two **high** (CVSS 7.5, availability-only) advisories in `quick-xml 0.38.4` —
  `RUSTSEC-2026-0194` (quadratic duplicate-attribute checking) and
  `RUSTSEC-2026-0195` (unbounded `xmlns` allocation) — reached **only** through
  the desktop GUI accessibility stack (`ffimzo-gui` → `eframe`/`egui` →
  `accesskit_unix` → `zbus_xml 5.1.0` → `quick-xml`), never the CLI. The fix was
  `cargo update -p zbus_xml --precise 5.2.1`, which removed `quick-xml` from the
  runtime graph entirely (bumping `zbus_names` to 4.3.5 and
  `zvariant`/`zvariant_derive` to 5.15.1). **The wire format is unchanged** — no
  crypto/hash/container
  dependency moved, and both-cipher interop still passes.
* **Five unmaintained-crate warnings remain, disclosed not silenced.** The final
  scan prints `warning: 5 allowed warnings found` and exits **0**: `paste 1.0.15`
  (`RUSTSEC-2024-0436`), `ttf-parser 0.25.1` (`RUSTSEC-2026-0192`),
  `zbus_names 4.3.5` (`RUSTSEC-2026-0371`), `zvariant 5.15.1`
  (`RUSTSEC-2026-0370`) and `zvariant_derive 5.15.1` (`RUSTSEC-2026-0372`) — all
  transitive **GUI/font** crates pinned by `eframe`/`egui 0.32.3`, none a crypto
  dependency. They are **unmaintained-crate warnings, not vulnerabilities**: no
  patched release exists inside the pinned `eframe 0.32.3` tree, so the decision is
  **accepted and disclosed** (moving off them is a GUI-toolkit upgrade, out of
  scope here) rather than hidden by `--ignore`.
* **Scope of the claim.** The scan covers the crate graph resolved in the committed
  `Cargo.lock` (460 crates) against the named RustSec database revision. It does
  **not** cover non-Rust data, this repository's own syscall usage, `cfg(windows)`
  code that is not compiled here, or advisories published after that revision.

