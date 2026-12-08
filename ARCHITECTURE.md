# Architecture

## Phase 5 — workspace layout and dependency direction

A Cargo workspace with six crates. Dependencies point in **one direction only**
(UI → business logic → crypto → format vocabulary); no crate depends on a crate
that sits above it, and no crate below the crypto layer implements a primitive.

```
            +---------------------------+      +---------------------+
            |        ffimzo-cli         |      |     ffimzo-gui      |
            |  encrypt/decrypt/info/    |      |  eframe/egui panes  |
            |  hash/genpass/shred/      |      |  over the same      |
            |  split/merge/append/decoy |      |  cores (logic is    |
            |  (clap, rpassword, zeroize)|     |  egui-free; app.rs  |
            +------------+--------------+      |  is rendering only) |
                         | depends on         +----------+----------+
                         v                               | depends on
            +---------------------------+                 |
            |        ffimzo-files       |<----------------+
            |  container framing,       |      +---------------------+
            |  streaming chunked AEAD,  |      |    ffimzo-legacy    |
            |  atomic temp-file output, |      |  boundary crate:    |
            |  file hashing,            |      |  no legacy code,    |
            |  omsf split/merge,        |      |  no compatibility   |
            |  oapx append, decoy filler|      |  claim (Phase 4,    |
            +------------+--------------+      |  claim (Phase 4,    |
                         | depends on          |  blocked)           |
                         v                     +---------------------+
            +---------------------------+      (depends on nothing)
            |       ffimzo-crypto       |
            |  Argon2id KDF, AEAD seal/ |
            |  open, nonce derivation,  |
            |  OS-CSPRNG helpers        |
            +------------+--------------+
                         | depends on
                         v
            +---------------------------+
            |        ffimzo-core        |
            |  format vocabulary ONLY:  |
            |  algorithm/KDF ids, the   |
            |  header type + parse rules|
            |  (no crypto, no I/O)      |
            +---------------------------+
```

### Crate responsibilities

| crate | owns | must never contain |
|---|---|---|
| `ffimzo-core` | the wire-format vocabulary: `CipherId`, `KdfId`, `ContainerHeader` (serialise/parse/validate), `FormatError`. The single Rust source of truth for `docs/security/03_file_format_v1.md`. | any cryptography, any I/O, any dependency beyond `thiserror` |
| `ffimzo-crypto` | the **only** place primitives are called: Argon2id (`kdf.rs`), AEAD seal/open and the deterministic per-chunk nonce derivation (`aead.rs`), OS-CSPRNG helpers. No primitive is implemented here either — it composes RustCrypto. | file I/O, format framing, CLI concerns |
| `ffimzo-files` | container framing: chunk loop, chunk AAD, the SHA-256 final tag, `read_header`, file hashing (SHA-256/SHA-512/BLAKE3), the password-free `info`, and the **`omsf` v1 split/merge** (manifest + numbered parts with per-part and whole-file SHA-256, verified before publishing), the **`oapx` v1 append records** (untouched original payload + a per-append trailer with lengths, SHA-256 digests, chain id and self-digest; `--list`/`--extract` verify before publishing) and the **decoy generator** (CSPRNG filler + manifest, dry-run default, never overwrites), plus the **atomic** completion (an unnamed `O_TMPFILE` inode, linked into place with `linkat(AT_EMPTY_PATH)` after authentication; `rename(2)` when a target is replaced) that gives no partial plaintext a path before the tag verifies — see format spec §8 for the per-path guarantees and their limits. | any primitive, any header layout (it asks `ffimzo-core`) |
| `ffimzo-cli` | the `ffimzo` binary: argument parsing, password acquisition (never on `argv`), user-facing messages and exit codes. | any crypto or format decision |
| `ffimzo-gui` | the `eframe`/`egui` desktop front end. `logic.rs`/`genpass.rs` hold all tunable, security-relevant behaviour **with no egui types** (so the test suite stays headless); `app.rs` is rendering only. Every pane calls the same cores the CLI does. | any cryptographic primitive, any rail the CLI enforces |
| `ffimzo-legacy` | a **boundary** only: the `LegacyError` type and an explicit "not implemented / blocked" entry point, so the intended dependency direction is recorded without an unbuildable or claim-making stub. | any legacy decryption code, any DCPcrypt port, any compatibility claim |

### Key invariants encoded in the layout

* **The format has one owner.** `ffimzo-core::ContainerHeader` is the only
  header serialiser/parser; `ffimzo-files` and any future independent
  implementation derive from the same normative document.
* **The non-negotiable rule lives in `ffimzo-files`.** Decryption streams to a
  temp file in the destination directory that, on Linux, is created with
  `O_TMPFILE` and therefore has **no directory entry at all** until the write has
  succeeded; it is given the target name (`linkat(AT_EMPTY_PATH)`, or a staged
  `rename(2)` when replacing) only after *every* chunk tag and the final tag
  verify (`container::decrypt_reader_to_path`, `tempout.rs`). On that
  (`O_TMPFILE`) path a `SIGKILL`, OOM kill or power loss before that instant
  leaves nothing reachable in the destination directory. Three limits are stated
  rather than papered over: on a filesystem without `O_TMPFILE` the named fallback
  can be left behind by a hard kill (the CLI removes it on
  `SIGINT`/`SIGTERM`/`SIGHUP` and sweeps dead runs); the `--force` and
  denied-`linkat` staging windows can leave a `.ffimzo-new-*` name holding
  authenticated bytes; and removing a name never zeroizes the blocks. The raw
  `*_to_writer` API deliberately streams and carries no such guarantee — callers
  that need it use the path API. Exact wording: format spec §8.1 and §8.2.
* **An untrusted container cannot choose what the reader spends.** Three reader
  policies run before the key exists: the KDF cost ceiling
  (`ffimzo-core/src/policy.rs`), the container-size pre-checks (regular files
  only — a stream has no length), and the destination free-space check
  (`ffimzo-files/src/container.rs`). A policy refusal exits 3, distinct from 1
  (structural/I-O) and 2 (authentication).
* **`#![forbid(unsafe_code)]`** in every library crate.
* **The split manifest is integrity-only, and says so.** `omsf` v1 hashes every
  part and the whole file with SHA-256, and merge validates the set *and* the
  content *and* the order before naming the output — but the manifest is
  unauthenticated (no key, no signature). A consistent rewrite of both the
  manifest and the parts still verifies; a trusted manifest belongs inside an
  OMZIFF v1 container. See `docs/security/10_split_merge_format.md`.
* **Secrets are contained.** Key material is `zeroize::Zeroizing`; no error type
  formats key, password or plaintext bytes.

### Build and toolchain

* Workspace `rust-version = "1.89"`; the host toolchain is the rustup `stable`
  **`rustc/cargo 1.99.1`** (Debian's `/usr/bin` 1.85.1 can no longer build the
  workspace). Cryptographic dependency versions are pinned and the `Cargo.lock`
  is committed — the pins are load-bearing (see
  [docs/security/02_dependency_decisions.md](docs/security/02_dependency_decisions.md)).
* Verification entry points: `cargo test --workspace`,
  `scripts/cli_acceptance.sh`, `scripts/interop_check_python.py`, and the
  consolidated proof run `scripts/wo26_final_gates.py`
  (evidence: `docs/security/evidence/final/`).

---

## Phase 1 — evidence pipeline (historical)

The reverse-engineering pipeline that produced the Phase 1/2/3 evidence still
exists and is unrelated to the Rust workspace above:

1. `scripts/fetch_evidence.py`: bounded curl downloads; original bodies/headers in ignored vendor tree; HTTP text evidence in docs.
2. External archive extraction (unzip / 7z), never executable loading.
3. `scripts/inspect_static.py`: pefile headers/imports/resources, strings, manual certificate-table check, limited constant signatures, artifact manifest.
4. `scripts/summarize_evidence.py`: counted observations and related-source Git blob verification.
5. `scripts/build_feature_matrix.py`: documentary feature skeleton with explicit unknowns.
6. `scripts/list_fetches.py`: HTTP-attempt inventory.
7. `tests/verify_phase1.py` / `tests/verify_phase2.py`: static artifact/document consistency checks, not application tests.

Observed target: i386 GUI PE, Delphi/VCL indicators, ASPack-family packed view. Evidence and limits: [static baseline](docs/reverse_engineering/01_static_analysis.md).
