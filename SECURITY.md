# Security status

## Supported build toolchain (WO23)

The workspace now requires **Rust >= 1.89**; all six packages inherit that
`rust-version`. The verified toolchain is **rustc/cargo 1.99.1**. Debian's
`/usr/bin` Rust 1.85.1 is **unsupported** after lifting the old `aes`/`ctutils`/
`sha2` MSRV compatibility pins. The system default has not been changed. On
this host select `~/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin`
explicitly on PATH, and unset the old `RUSTC_WORKSPACE_WRAPPER` Debian clippy
workaround (see README.md). The declared 1.89 floor is metadata-based; only
1.99.1 is exercised here. Exact crate pins and the committed Cargo.lock remain.
The v1 wire format is frozen; both-cipher independent interop is a migration gate.

## Phase 5 — modern crypto core (implemented, tested, independently verified)

The original-first-feature set of ffimzo exists as a Rust workspace. It is
a **clean-room** implementation (see [legal and clean-room](docs/security/01_legal_and_clean_room.md));
it contains **no** legacy Omziff code and makes **no** legacy-compatibility claim
(that is Phase 4, and it is blocked). Phase status is in PROGRESS.md.

* **Container format:** **OMZIFF v1**. Normative specification:
  [docs/security/03_file_format_v1.md](docs/security/03_file_format_v1.md)
  (offset table, per-chunk nonce derivation, AAD construction, final tag,
  atomic completion, and a "what this format does not protect against" section).
* **Ciphers / KDF:** AES-256-GCM and XChaCha20-Poly1305 (both 256-bit key,
  128-bit tag); Argon2id (RFC 9106, version `0x13`) for key derivation. No
  custom primitives are implemented — see
  [docs/security/02_dependency_decisions.md](docs/security/02_dependency_decisions.md).
* **Independent verification:** the container was exercised from outside the
  implementation —
  [docs/security/04_phase5_orchestrator_verification.md](docs/security/04_phase5_orchestrator_verification.md)
  records a nine-point black-box run on the real CLI plus a *second
  implementation* of the format (`scripts/interop_check_python.py`, Python over
  OpenSSL) that decrypts the container and reproduces the plaintext byte for
  byte. Both crypto paths (AES-256-GCM and XChaCha20-Poly1305) report
  **INTEROP PASS**.

### Threat model

**Adversary.** An attacker who can **read** the container file and also **modify**
it (an offline attacker: a stolen disk, a synced backup, a hostile mirror), and
who may hand crafted containers to our decryption code. We do not assume the
adversary is passive.

**We defend:**

* **Confidentiality** of the file contents against an attacker without the
  passphrase, under the strength of the passphrase and the recorded Argon2id
  cost.
* **Integrity / authenticity**: any modification to the header, any chunk, the
  chunk ordering, or the total length is detected and rejected.
* **Truncation and appended data**: a container cut short or extended after the
  final tag is rejected.
* **No partial output at a path, where that is achievable**: an unauthenticated
  or interrupted decryption never surfaces plaintext at the output path. On Linux
  the temporary file is created with `O_TMPFILE`, so while the bytes are
  unauthenticated they have **no directory entry at all** — a `SIGKILL`, an OOM
  kill or power loss leaves nothing reachable in the destination directory, and
  the target name appears only after the final tag verifies (the `ffimzo` CLI uses
  the path-based API). **This is a per-path guarantee, not an unconditional one.**
  On a filesystem without `O_TMPFILE` (or with `--temp-mode named`) the fallback
  is a named temp in a private per-run directory, removed on error and on
  `SIGINT`/`SIGTERM`/`SIGHUP`; a hard kill during a *fallback* run can still leave
  that directory behind, with unauthenticated plaintext in it. The `--force` and
  denied-`linkat` staging windows can leave a `.ffimzo-new-*` name holding
  **authenticated** bytes (published after the final tag verified). Nothing here
  zeroizes blocks — removing a name frees storage, it does not erase the medium.
  Exact guarantees per path, and the limits of each: format spec §8.1 and §8.2.
* **Bounded decryption cost by default**: the CLI and the library refuse, *before*
  deriving any key, a container whose header declares an Argon2id cost above a
  documented ceiling (`m_cost` ≤ 1 GiB, `t_cost` ≤ 64, `p_cost` ≤ 64 lanes,
  `m_cost × t_cost` ≤ 2 GiB-passes). This is a **reader policy, not part of the
  wire format** — the format still permits any cost, and a trusted file can be
  accepted with `--allow-kdf-cost`. See format spec §10.1 and review findings
  F1/F2.
* **Secret hygiene on a warm process**: the derived key and password buffers are
  zeroised on drop, the password is never a command-line argument, and error
  messages never contain key, password or plaintext bytes.

**We do not defend (out of scope, by design):**

* A **compromised endpoint** — malware, a keylogger, a hostile OS, or anyone who
  can read process memory while the key is live.
* **Coercion** or any "rubber-hose" scenario (no duress/deniability feature).
* **Weak passphrases** — offline guessing is bounded only by the Argon2id cost,
  which the header advertises.
* **Metadata privacy** — the header is cleartext and the container size reveals
  the exact plaintext length.
* **Denial of service against a reader that opts out or exceeds its own
  configuration** — the default policy bounds the KDF work a hostile header can
  buy to seconds (see the bullet above and spec §10.1), but `--allow-kdf-cost`
  deliberately re-opens the surface, and a header is only *refused*, not
  authenticated, when the policy rejects it.
* **Destination-disk amplification — bounded, with a stated residual.** A
  container makes the reader write plaintext before the final tag can reject it.
  That is unavoidable in the format (a ciphertext cannot be authenticated before
  it has been read), so the **reader** bounds it: the number of plaintext bytes
  written is exactly the header's declared `plaintext_len`, and a declaration
  larger than the destination filesystem's free space (`statvfs`'s `f_bavail`) is
  refused before any key is derived and before a byte is written — exit 3,
  `--allow-low-disk` to opt out. It applies to streams too, where it is the only
  bound left. **The accepted residual, stated rather than implied:** a container
  whose declaration does fit is still written in full before the tag can reject
  it, so a hostile container can transiently occupy up to the free space that
  existed when the check ran (the target never appears), and on the named fallback
  a hard kill in that window leaves those bytes named. Bounding that needs a
  commitment to the ciphertext length in the wire format, which is out of scope
  for version 1. See format spec §10 and §10.1.
* **Rollback / replay** — an older valid container of the same file is accepted.
* **Side channels** on the host (cache/timing at the SSH, power, or shared-CPU
  level) beyond the constant-time properties the underlying crates provide.

### Security assumptions

1. The **operating-system CSPRNG** (`getrandom`) is sound; all salts, base
   nonces and generated passwords come from it and from nothing else.
2. The **cryptographic primitives are correct as published** — RustCrypto
   `aes-gcm`, `chacha20poly1305`, `argon2`, `sha2`; no primitive is
   hand-written or forked.
3. **Salt and base nonce are unique per encryption.** They are 128-bit/96-bit
   (or 192-bit) random values; the per-chunk nonce is derived uniquely from the
   base nonce and the chunk counter (see spec §4.1).
4. The **passphrase** carries the entropy the user gives it; Argon2id only sets
   the cost of an offline guess.
5. The **host and toolchain are not compromised** while encrypting/decrypting,
   and the password channel (`rpassword` terminal prompt, or a password file) is
   not being observed.
6. **Argon2id version `0x13`** and the crate versions in the committed
   `Cargo.lock` are the ones used (the lock is committed deliberately; see
   `docs/security/02_dependency_decisions.md`).

### How this is verified (evidence, not assertion)

* `cargo test --workspace` — **228 passed, 0 failed, 3 ignored** (25 test targets;
  the three ignored tests are the slow/large ones — two derive with the production
  Argon2id cost and one is an 8 MiB round-trip — and all three pass when run with
  `--ignored`). Re-measured on the frozen tree in the final proof run
  (`docs/security/evidence/final/cargo-test.txt`; earlier on the WO25b tree,
  `docs/security/evidence/wo25b/cargo-test.txt`). The count grew honestly with
  each phase and review: **51/0/1** at Phase 5 close, **82/0/2** after the first
  review follow-up (F1–F6), **95/0/2** after the re-review follow-up (D1–D5),
  **129/0/3** at the Phase 6 review, **146/0/3** after Phase 9, **171/0/3** after
  the split/merge core + Phase 12, **206/0/3** after the WO24 append/decoy
  utilities (the `oapx` append suite adds 14 integration tests, the decoy suite
  adds 9, plus 5 unit, 3 GUI-logic and 3 CLI tests), **224/0/3** after the
  WO28 `randbytes` feature (11 unit + 6 CLI + 1 GUI-logic test), and **228/0/3**
  after WO31 (the four new no-replace/symlink guard tests). *(The `95` here
  was first corrected per the Phase 6 review's finding F1; the `171` that stood
  for the Phase 12 close was stale for the WO24 tree and is corrected to `206`
  `224`, and then `228` here.)*
* **Phase 9 desktop GUI** — `crates/ffimzo-gui` (eframe/egui, glow backend) over
  the same crypto/container/hash/deletion/split cores. Rendering is proven on
  this host's live Wayland session; the `grim` captures and their explanation are
  in [docs/evidence/gui/README.md](docs/evidence/gui/README.md), reproduced by
  `scripts/gui_capture.sh`. The GUI routes every destructive action through the
  Phase 6 `shred` core and mirrors the CLI's rails (overwrite guard, KDF-cost and
  free-space policies, allowed-root/dry-run/confirmation), so it cannot bypass a
  rail the CLI enforces. Windows-only items remain `cfg(windows)` and unclaimed.
* **Split / merge (`omsf` v1)** — `ffimzo split` / `ffimzo merge`
  (`crates/ffimzo-files/src/split.rs`). This is **our own format**, not Omziff's
  `.oss`/`.omf` (see [docs/security/10_split_merge_format.md](docs/security/10_split_merge_format.md)).
  Merge verifies every part's SHA-256 and a whole-file SHA-256 **before the
  output is named**, and a missing/extra/duplicate/reordered/tampered part or a
  tampered manifest fails with the offending part named and **no output file**.
  The manifest is **unauthenticated** (integrity only, no key): rewrite both the
  manifest and the parts consistently and it still verifies — if the manifest
  must be trusted, wrap the set in an OMZIFF v1 container. Splitting is not a
  confidentiality control.
* `cargo fmt --all -- --check` — clean; `cargo clippy --workspace --all-targets
  -- -D warnings` — clean.
* **Final proof run (WO26).** `scripts/wo26_final_gates.py` re-executed the whole
  set on the frozen tree; raw output is committed under
  `docs/security/evidence/final/` (`summary.json`, `host.txt`, per-command files).
  Every step exited 0 on this aarch64 host with `rustc`/`cargo` **1.99.1**: the
  workspace tests (**224/0/3** at WO26; **228/0/3** at WO31, ignored all pass),
  fmt, clippy, the release build (**2,165,304 bytes**, SHA-256
  `4ce749e6f2aa6653a87e263a6ab550e5966ec9dd8a5a7e7c686d472ab2021d34` in
  `docs/security/evidence/wo31/summary.json`; the WO26 run recorded 2,164,336 /
  `cfe69c7f…f4671`); those figures are the **pre-rename** build at
  `target/release/omziff` — the WO32b rename changes the embedded crate name, so
  the same source now builds to `target/release/ffimzo` 2,166,008 bytes / SHA-256
  `af4e1994…79a6` (`docs/security/evidence/wo32b/summary.json`) — the 16
  acceptance checks, both-cipher interop, `cargo audit` (exit 0, 460 crates, 0
  vulnerabilities), the GUI-shot check (17/17) and the PE re-verification.
* `scripts/cli_acceptance.sh` — sixteen black-box checks on the real binary
  (round-trip hash, wrong password, tampered byte, truncation, canary absence,
  distinct containers, `info` without a password, temp hygiene, framing size, a
  `SIGKILL` mid-stream that must leave no directory entry, a container read from
  a **pipe** on `/dev/stdin`, the same through a **FIFO**, the non-destructive
  deletion checks, a **split → merge round-trip with a tampered-part refusal**,
  the **`oapx` append** checks, and the **decoy** checks); **16/16 PASS** on the
  debug build (`docs/security/evidence/final/cli-acceptance.txt`; earlier WO25b:
  `docs/security/evidence/wo25b/cli-acceptance.txt`).
* `scripts/interop_check_python.py` — second implementation, **INTEROP PASS** on
  both ciphers, on containers written by the fixed binary with the tool's own
  default Argon2id parameters.
* **Post-review fix run (WO31).** After the WO30 re-review's N1 (a
  check-then-write clobber guard in `randbytes`), `write_atomic` now publishes
  through `renameat2(RENAME_NOREPLACE)` where available and a hard-link + unlink
  pair otherwise, so the no-`--force` guarantee is enforced by the filesystem and
  a dangling symlink counts as existing; `--force` replaces the final directory
  entry and never follows a symlink. The full Linux gate set, both-cipher interop,
  the PE parses and an extract-and-hash verification of the repackaged portable
  ZIP are in `docs/security/evidence/wo31/`. Windows execution remains unclaimed.

### Independent review of the Phase 5 crypto core (findings F1–F6)

[docs/security/05_phase5_review.md](docs/security/05_phase5_review.md) is an
independent, adversarial review of commit `894c8fa`. It confirmed the
cryptographic construction, the nonce/AAD/final-tag binding and the phase-status
honesty, and raised six findings, all now closed with tests (see `TASKS.md`,
"Phase 5 follow-up"):

* **F1/F2 (high)** — an untrusted header chose the Argon2id cost the *reader*
  paid before any tag check. Now a documented reader-side ceiling (§10.1) applied
  before key derivation, with a free size pre-check and an explicit
  `--allow-kdf-cost` opt-out. The format is unchanged.
* **F3 (medium)** — an abruptly terminated decrypt left a sibling temp file with
  unauthenticated plaintext. The temp file now has no directory entry at all
  until authentication succeeds (`O_TMPFILE` + `linkat`), asserted by acceptance
  check 10; the fallback path and its remaining limits are documented (§8).
* **F4/F5/F6 (low)** — an `info` integer overflow, an unreachable final symbol in
  `genpass` for `2^k + 1` alphabets, and stale quoted byte counts. All fixed and
  tested.

### Independent re-reviews of the fixes (defects D1–D5)

Two further independent, adversarial reviews followed, each a fresh
*reproduction* on the rebuilt release binary rather than a re-read of the
implementation summary:

* [docs/security/06_phase5_review_followup.md](docs/security/06_phase5_review_followup.md)
  — re-review of `fdc59b1`, which raised defects **D1–D5**: a non-regular input
  such as `/dev/stdin` or a FIFO was refused because the new size pre-check read
  a pipe's `st_size == 0` as an impossible container (D1); an atomic-completion
  guarantee was stated unconditionally (D2); a §9 sentence needed pinning (D3);
  the `--max-kdf-memory` help was misleading (D4); and a denied `linkat`
  discarded an already-paid-for decryption (D5) — plus the disk-amplification
  decision.
* [docs/security/07_phase5_review_followup2.md](docs/security/07_phase5_review_followup2.md)
  — the re-review of the D1–D5 fix set. Verdict: **D1, D4 and D5 closed; D2
  closed with one residual §9 sentence; D3 partially closed** — the exit-code
  contract was correct, but one normative §9 sentence was overbroad for part of
  its domain. That sentence is now a **measured** per-input-class table (format
  spec §9). No new security defect and no regression were found; the wire format
  is byte-for-byte unchanged (interop passes on both ciphers). The dependency
  advisory gap that was open here is now **closed**: `cargo audit` **runs and
  exits 0** — the two `quick-xml` high advisories were resolved by the
  `zbus_xml 5.2.1` update, and **five unmaintained-crate warnings remain**
  (accepted-and-disclosed, not vulnerabilities). See
  `docs/security/02_dependency_decisions.md` and
  `docs/security/12_advisory_triage.md`.

### Not claimed

No Windows **execution, code-signing, installer or verified Windows GUI**. A
cross-compiled Windows PE now exists under `dist/` (console subsystem, unsigned —
the PE security data directory, index 4, parses to `0/0` — **never executed**, GUI
behaviour unverified, no installer); the *existence* of those bytes is **not** a
Windows compatibility claim. Also not claimed: legacy `.omf`/`.oss` or appending
compatibility, verified physical media erasure, or a memory-error sanitizer for
the fuzzing. The Linux GUI is implemented; Phase 6 implements logical deletion
below. See PROGRESS.md for the phase status.

## Utilities — append records (`oapx` v1) and decoy filler

Both are the original tool's utility-tab features rebuilt as clearly-labelled
utilities of our own. Their threat models are deliberately small, and the
boundaries are stated in the help text, the GUI and their specs
([13_append_format.md](docs/security/13_append_format.md),
[14_decoy_generator.md](docs/security/14_decoy_generator.md)).

**Append.**

* *Provides:* detection of truncation, corruption and accidental edits, and
  recovery of the untouched original payload and of each appended payload, with
  the recorded SHA-256 verified before any byte is published.
* *Does not provide:* confidentiality, or tamper-*resistance*. The digests are
  unkeyed: an adversary who can rewrite the file can recompute every digest and
  produce a chain that verifies. Appended payloads are readable by anyone who can
  read the file — exactly as the legacy feature's "hide it at the end of another
  file" never actually protected anything.
* *Rails:* the target must be a regular, singly-linked, writable file; symlinks and
  hard links are refused (replacing them would silently break the link); a target
  whose chain does not parse is refused rather than appended to; the rewrite is
  atomic (anonymous temp + `fsync` + rename) and re-checks the target's
  inode/size/mtime before committing, so a concurrent modification aborts with
  nothing written.
* *Known limitation:* a truncation that removes **every** trailer leaves nothing of
  ours to detect, so the file reads as append-free. Pinned by a test and documented
  in the spec §6 — no recovery claim is made for it.
* *Cost:* O(file size) per append (the whole target is rewritten), stated in
  `--help`.

**Decoy.**

* *Provides:* CSPRNG filler files whose names, sizes and contents are derived from
  nothing but the OS CSPRNG, so they cannot leak seed material; a manifest of what
  was generated; and a hard "never overwrite" rail (whole-plan pre-check plus
  `O_EXCL`).
* *Does not provide:* any protection whatsoever. It hides no file's existence, and
  random-named, random-sized, high-entropy files created in one burst are, if
  anything, a signature. It is not encryption; it is not plausible-looking content;
  it does not stop anyone who can list the directory or read directory metadata,
  snapshots or backups. The legacy marketing claim ("might do a good job at
  throwing others off the trail") is not repeated as a security property.
* *Rails:* dry run is the default and the core refuses without explicit
  confirmation; caps (10 000 files, 64 MiB each, 1 GiB total) bound a typo; the
  manifest records nothing about the target and defaults to a path *outside* the
  directory (a manifest inside it is warned about); `--remove` only deletes names
  that stay inside the manifest's directory and match the recorded size.

---

## Phase 6 — logical deletion and best-effort overwrite

**Implemented and tested on Linux, not certified media sanitisation.** Shared
policy, streaming overwrite/read-back and JSONL code is platform-independent
Rust, exercised on this Linux host only. Linux has the working descriptor-relative
execution backend. Windows reparse/system-directory guards are written behind
`cfg(windows)` but **unbuilt and untested**. Non-Linux planning/execution fails
closed because handle-relative traversal, mount and hard-link checks are not yet
implemented/validated there. This is **not** a working Windows deletion claim.
(A cross-compiled Windows PE now exists under `dist/`, but it is **never
executed** — so nothing here changes: the Windows deletion backend is still
unbuilt and unrun.)

### Media limits — NIST SP 800-88 Rev. 2 framing

[NIST SP 800-88 Rev. 2 (September 2025)](https://csrc.nist.gov/pubs/sp/800/88/r2/final)
supersedes Rev. 1. Sanitisation is a risk-based process that renders access to
target data infeasible for a specified effort; Clear, Purge and Destroy are
not interchangeable labels for an application's successful `unlink` call.
The tool issues no sanitisation certificate and claims none of those outcomes.

* Normal deletion removes a directory entry, **not the stored bytes**.
* An overwrite replaces the current logical file bytes. On an HDD with ordinary
  in-place allocation it can reduce recoverability of those bytes, but cannot
  reach remapped/bad sectors, journals, slack, prior copies, snapshots, backups,
  reflinks, RAID/controller caches or other retained versions. XFS can have
  reflinks; even an accepted filesystem is not evidence of in-place storage.
* SSD/flash wear levelling, remapping and over-provisioning break the assumption
  that writing the same logical address rewrites the same physical cells. TRIM
  is neither issued nor treated as verified erasure. **No SSD erasure guarantee.**
* The default overwrite is **one random pass**. Multiple passes are not a
  security property on modern media and do not solve any of the above. The
  configurable 1..=32 cap is a resource bound, not a "DoD" rating.
* Prefer **full-disk encryption from the outset**, with a sound key lifecycle.
  Cryptographic erasure depends on destroying **every recoverable copy** of the
  relevant key, including escrow/backups, and on encryption having protected the
  data before exposure. Encrypting after plaintext existed does not erase it.
  Use a device-appropriate, supported and validated sanitisation process
  (e.g. vendor-supported ATA/NVMe Sanitize), or physical destruction when required
  by the threat model. These are operator/device-level processes, **not commands
  implemented here**; consult Rev. 2 and the applicable device standards/vendor.
* OMZIFF v1 derives its key from the passphrase and public header. It has **no
  independently revocable wrapped file key**. Removing a password file or one
  container is not cryptographic erasure of copies still decryptable with a
  known passphrase. The former aspirational key-erasure wording did not describe
  this format and has been removed.

### Explicit safety policy

`ffimzo shred --allowed-root DIR --dry-run TARGET...` reports the plan; replace
`--dry-run` with **`--yes`** to perform it. No interactive prompt, no implied yes.
Normal deletion is the default mode. `--overwrite` explicitly opts into random
overwrite; `--verify`, `--passes N`, `--truncate` configure it. Directories need
`--recursive`. The library's `Options::new` defaults to dry-run; CLI omission of
both flags refuses. Dry-run wins if both `--yes` and `--dry-run` are present.

1. The root is mandatory, canonical, link-free and is never itself deleted.
   Every selected path must be **strictly below** it; `..` is rejected, not
   normalised. `/`, `/home`, `/mnt`, `/media` themselves are forbidden, as are
   **all descendants** of `/dev`, `/proc`, `/sys`, `/boot`, `/etc`, `/usr`, `/bin`,
   `/sbin`, `/lib`, `/lib64`, `/root`, `/run`, `/var`. These conservative built-ins
   cannot be disabled. Narrow/relocate the allowed root, or add repeatable
   `--deny PATH` subtree exclusions. Do not select valuable user files merely
   because a broad allowed root makes them eligible.
2. Canonical parent must equal the requested parent. Symlinks (including dangling
   links) are refused, never unlinked or traversed. Regular files with `nlink != 1`
   are refused in **both** modes: writing a hard link affects all other names,
   and removing one name does not remove the others. Devices, sockets and FIFOs
   are refused. Directory link counts have their usual filesystem meaning and
   are not interpreted as regular-file hard links.
3. Linux requires `openat2` (kernel 5.6+; policy/LSM denial fails closed). The
   root is opened with no symlink/magic-link resolution. Subsequent opens use
   `RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV` and `O_NOFOLLOW`,
   directory enumeration is descriptor-relative, and removal uses `unlinkat`
   on a pinned parent. **Mount crossings, including bind mounts, are refused**;
   the allowed root may be a mount, but no selected descendant may cross one.
   Filesystem `fstatfs` allow-list: ext2/3/4 and XFS permit both modes; Btrfs and
   tmpfs permit **normal deletion only**. Network/FUSE/overlay and all unknown
   filesystem types are refused, without an unsafe override.
4. A selected subtree is fully inspected before any changes to it. One unsafe
   child refuses that entire selection, naming the child in the error. Batch
   selections are independent; an error does not prevent other disjoint
   selections from proceeding. Duplicate/overlapping selections are refused.
   Recursion is capped at depth 128 and the plan at roughly 100000 entries.
5. Permissions and nonblocking exclusive advisory `flock` are checked during
   preflight and again on execution; no chmod, privilege escalation, force-unlock
   or retries that bypass a safety check. Normal deletion conservatively also
   requires reading/opening the file. Linux locks are **advisory**, not a claim
   to detect every process with an open file or every POSIX record lock.
6. Dry-run never writes/truncates/unlinks selected objects or reads file contents.
   Directory handles use `O_NOATIME`; lack of ownership/CAP_FOWNER fails closed
   instead of changing their access times. It does read metadata, sysfs and
   directory entries, and briefly acquire/release advisory locks. Filesystem
   access auditing outside the selected files is not suppressed. A plan reports
   intended actions and current checks, not a prediction of future I/O success.

### Overwrite and verification semantics

At most 64 KiB is generated per write using the existing OS `getrandom` CSPRNG.
Each pass covers the inspected logical length and uses fresh random bytes,
then `sync_all` runs **before** any read-back or unlink. `--verify` seeks to the
start and compares a BLAKE3 digest of a complete logical read-back with the
digest of bytes written, on **each pass**; short reads, length changes and
mismatches are errors and prevent unlink. This may read the OS cache: it is
**not physical-sector verification**, not a scan for all former plaintext and
not proof of storage-controller honesty. Empty files still sync and verify.
`--truncate` then sets length to zero and syncs again before unlink. File
identity/type/link count are rechecked, and the parent directory is synced after
unlink. Directories are removed bottom-up with `rmdir` semantics, never
`remove_dir_all` and never following a child link.

There is **no rollback**: an error/power loss can leave partially overwritten
files, completed deletions, or a truncated-but-still-named file. Runtime error
stops the rest of that subtree; unprocessed descendants may have only the
subtree failure record, not individual skipped records. A post-unlink parent
sync failure is an error with `unlinked:true`, not a claim that the name survived.

### Concurrency boundary — not a hostile namespace defence

Use only on a quiescent tree controlled by the caller, not one writable by an
untrusted concurrent actor. Descriptors and identity rechecks reject many races,
including the tested parent-to-symlink substitution. However Linux offers no
atomic "unlink this name only if still this inode" operation: a rename after
the last identity check can remove a replacement name. A pinned directory can
be moved outside the selected root; new hard links, mount changes, or writes
by a process ignoring advisory locks can invalidate the selection/overwrite
assumptions. No unconditional guarantee against those adversarial concurrent
operations is made. Static links are never followed into unselected directories.

### Device hints and operation log

Linux maps `st_dev` through `/sys/dev/block/major:minor`, resolves partitions to
their containing disk and reads the `queue/rotational` property corresponding
to `/sys/block/<dev>/queue/rotational`. `1` means rotational **hint**, `0`
non-rotational; unavailable properties and virtual/stacked devices are unknown.
The latter two classifications never imply effective physical erasure. Every
record carries the media hint and sanitisation warning, including on HDDs;
stderr always prints the caveat. No snapshot absence is inferred from sysfs.

Stdout is **schema-1 JSONL**, stderr is human summary/errors. Redirect stdout to
a private log **outside the allowed root**; the program creates no log file.
It logs path (UTF-8 lossy for non-UTF-8 OS names), kind, initial logical size,
action, requested/completed passes, requested/completed verification/truncation,
unlink state, dry-run, outcome, start/end Unix milliseconds, filesystem/media,
warning and errors. Filenames can be sensitive; contents, passwords, keys and
overwrite bytes/digests are never logged. JSON strings escape newlines/control
characters. `started` is flushed before each destructive action; outcome is
flushed after. Log failure stops further actions, but is not transactional with
the filesystem and flush is **not fsync of the log**. A kill may leave only a
`started` record. Early invalid configuration/confirmation errors go to stderr
before any operation exists. Exit 1 means any deletion refusal/error (Clap
argument-syntax errors use its usual exit 2).

### Evidence and remaining limits

Tests use disposable temp trees only for destruction. They cover normal/batch/
recursive deletion, default dry-run preserving bytes/names/timestamps, explicit
confirmation, deny lists, permissions, advisory locks, links/hard links/FIFO,
outside canary survival, parent symlink substitution after preflight, random
logical-byte replacement, read-back mismatch/short-read detection and successful
verification/truncation. A read-only `/proc` mount-boundary probe exercises real
`NO_XDEV`; network/FUSE/Btrfs/tmpfs policy tests inject filesystem type codes,
not real network/CoW mounts. No physical media sanitisation, drive-level command,
snapshot destruction, adversarial race proof or Windows build/run is claimed.
Raw gate evidence and the exact verified platform are in
`docs/security/evidence/phase6/` and `PROGRESS.md`.

---

## Phase 10 (part) — adversarial parser testing

The container parser reads attacker-controlled bytes before any
authentication, so it is the highest-value input surface. Phase 10 covers it two
ways: a **stable-toolchain regression gate** (property-based tests plus a
deterministic header-mutation sweep, part of `cargo test --workspace`) and
**coverage-guided fuzzing** with `cargo-fuzz` on a nightly toolchain.
Full approach, coverage and limits: [docs/security/08_fuzzing_approach.md](docs/security/08_fuzzing_approach.md).

**Coverage-guided fuzzing now runs.** Nightly `rustc 1.101.0-nightly` and
`cargo-fuzz 0.13.2` drive four libFuzzer targets (`fuzz_header`, `fuzz_manifest`,
`fuzz_append`, and the `ffimzo-legacy` stub) — **~96 M executions over 120 s each,
0 crashes** — and the corpus is committed under `fuzz/`. **The sanitizer half of
the plan is unavailable on this host and is stated as such:**
`-Zsanitizer=address` cannot initialise because this kernel exposes a **39-bit**
user virtual address space while ASan's aarch64 shadow layout assumes 48 bits (the
exact error is kept under `docs/security/evidence/fuzz/asan-unavailable/`). So
fuzzing detects panics, aborts, hangs and OOM, but has **no memory-error
detector** — a silent out-of-bounds/use-after-free that does not immediately
fault would not be caught.

The stable sweep remains the deterministic regression gate: it flips each header
byte one at a time, on both a regular file and a real pipe, in both temp modes, and
requires the outcome to match an **independently written exit-code oracle** with the
destination left byte-for-byte unchanged (a signal death, exit 101, a `panic`, a
timeout or any filesystem change fails the test).

What this honestly establishes: a large deterministic corpus and a bounded
coverage-guided run produce no panic, no hang and no unexpected output, resource
refusals are measured (RLIMIT_AS-bounded), and the transient-plaintext residual of
the raw streaming API is pinned by a test rather than claimed away. It is **not** a
proof over all inputs — a finite suite plus a time-bounded fuzz run is a regression
gate, not a universal guarantee. The `ffimzo-legacy` crate is a stub and is tested
only for "cannot be driven to panic".

---

## Legacy target (Phase 2 — static screening)

The legacy target remains untrusted. No execution, local AV scan, cryptographic
validation, secure-deletion test or legacy-compatibility test has occurred.

### Evidenced weaknesses (Phase 2, static)

* **Unauthenticated legacy ciphers.** The compiled-in cryptography is the legacy DCPcrypt block-cipher set (Blowfish, CAST-128, GOST, IDEA, Misty1, Rijndael/AES, Twofish — [06_crypto_identification.md](docs/reverse_engineering/06_crypto_identification.md)). No integrity/authentication step is evidenced, and the passphrase is **optional** at the UI ([64_dfm_main_form.txt](docs/reverse_engineering/evidence/64_dfm_main_form.txt)).
* **Weak hash set.** File hashing offers only SHA-1, HAVAL and RIPEMD-160 — all obsolete by modern standards ([66_packageinfo_units.txt](docs/reverse_engineering/evidence/66_packageinfo_units.txt)).
* **Unproven shredding.** The shredder claims DoD 5220.22-M, but no overwrite count, verification or effectiveness evidence was recovered; the claim is unverified.
* **Process-launch surface.** The app can launch external programs (e.g. `cmd.exe`, VA `0x4e8084`) from its popup menu (`CommandPrompt1 '&Command Prompt'`), which is attack surface.
* **Old bundled components.** The third-party Delphi components (JVCL/JCL, `PJWdwState`) are 2009-era; their own vulnerabilities are outside this analysis.

### No weakness claim is made where there is no evidence

**No mode, IV, padding, salt, key-derivation, passphrase-encoding or RNG weakness is claimed, because no such evidence exists.** These properties are **unestablished**: the binary was never executed and no call site, mode constant or differential was recovered. Do not infer CBC/ECB, a fixed IV, an MD5 KDF or a weak RNG from the DCPcrypt lineage or from readme marketing — none of that is evidenced here. Where a document or the feature matrix says `unestablished — no evidence` (or `unknown — requires execution/Phase 4`), no security conclusion should be drawn in either direction. This honesty is required, not optional.

### Phase 4 — exactly what is missing to implement legacy decryption

`ffimzo-legacy` implements nothing (`legacy_read_supported() == false`). The block
is seven independent unknowns, not one vague "needs Windows"; each is recorded as
unknown by the evidence, with the file that establishes it:

| # | unknown | what would settle it | why it is still open |
| --- | --- | --- | --- |
| 1 | **Cipher mode** (CBC/CFB/OFB/ECB/CTR) | a ciphertext vector that matches exactly one DCPcrypt mode | no call site binds a `TDCP_*` instance to a mode, and the units ship all of them — [06_crypto_identification.md](docs/reverse_engineering/06_crypto_identification.md) §3 (negative results), §4 |
| 2 | **IV derivation + storage** | two encryptions of the same plaintext: identical IV ⇒ fixed/derived, different ⇒ random, plus where it sits in the output | no IV buffer, offset or write call recovered; §4 above |
| 3 | **Padding** (PKCS#7 / zero / none) | ciphertext of an empty file and of a 15-byte file | block-multiple handling never observed; §4 above |
| 4 | **Passphrase → key** | the same plaintext under two passphrases, matched against candidate hash instances | `InitStr`-style conversion hashes with *some* instance; the evidenced SHA-1/HAVAL/RIPEMD-160 set belongs to the file-hash feature, not provably the KDF; encoding (ANSI/UTF-16LE/UTF-8) and any iteration count unknown — §4 above |
| 5 | **Salt** (stored or none) | byte-for-byte comparison of two encryptions with the same passphrase | no salt field or RNG call site recovered; §4 above |
| 6 | **Encrypted-file layout** | one ciphertext file's bytes: header, algorithm id, name/length fields | nothing is recovered about the ciphertext container; the recovered format is the split/join one, which [07_formats_and_features.md](docs/reverse_engineering/07_formats_and_features.md) §1.4 states "is **not** the encrypted-file format and says nothing about ciphertext structure, IVs or keys" |
| 7 | **Integrity verification** | a wrong-passphrase run: clean error vs padding garbage, and whether any tag exists | no MAC/tag/digest evidenced; the `Incorrect passphrase` string (`evidence/63_feature_strings.txt`, `0x4e5e94`) does not say what triggers it |

**The single thing that resolves all seven:** executing the original under Windows
once, in an authorised, disposable sandbox, and capturing **known-plaintext
vectors** (fixed passphrase + fixed plaintext per cipher; a second passphrase; an
empty and a 15-byte file; two runs of one input). Nothing else does: static
reading cannot invent a mode, and this project forbids inferring one.
The same statement, with the full list, is in `TASKS.md` → "Phase 4".

### Unpacking and provenance consequences

* The recovered image in the git-ignored `vendor/omziff/analysis/` is a **static** Unicorn dump of the packer's output, not an execution trace. It proves the code/table **bytes**, not behaviour.
* Unpacking does not improve trust: the packed EXE was already unauthenticated (no embedded Authenticode certificate; no publisher-authenticated hash). The sample stays untrusted.
* The legal/clean-room boundary is unchanged ([legal and clean-room](docs/security/01_legal_and_clean_room.md)); analysis dumps stay in the ignored `vendor/` tree and are not redistribution material.

See [binary screening](docs/security/00_binary_screening.md), [licence constraints](docs/reverse_engineering/02_source_and_license.md), [static analysis](docs/reverse_engineering/01_static_analysis.md) and [unpacking](docs/reverse_engineering/05_unpacking.md).

Downloaded binaries and related research bodies stay in gitignored `vendor/omziff/`; do not redistribute them without reviewing rights. Only original analysis scripts, reports, textual evidence and an artifact hash manifest are intended for this milestone. Some textual evidence quotes third-party documentation for provenance and must retain attribution.
