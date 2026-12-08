# Independent review — Phase 6 (deletion) and the Phase 10 parser-test claims

Reviewer: fable-bot (independent verification lane). Work order 18.
Reviewed commits: `afd406a` (Phase 6 secure deletion core), `5b47eda` (Phase 10
adversarial parser testing). Read-only review; all destructive experiments were
run only inside disposable trees created under the reviewer's own scratch
directory. One file was written: this report.

## Host and method

* Host: Raspberry Pi, Linux 6.18.33 aarch64, `rustc 1.85.1` stable.
  Root filesystem `/dev/mmcblk0p2` = **ext4 on an SD card**, `queue/rotational = 0`
  (non-rotational). `/` is mounted `rw,noatime`.
* Binary under test: `cargo build --release -p omziff-cli` (release, 23 s).
  The committed Phase 6/10 evidence used the *debug* binary; I re-ran the suites
  myself (debug, per the evidence) and additionally exercised the release binary
  destructively.
* Everything below is reproduced from the artifacts, not from the lanes'
  summaries. Raw command output is quoted or paraphrased with exit codes.

---

## Verdict summary

| # | Claim under test | Verdict |
|---|---|---|
| 1 | Destructive run without `--yes` refuses; `--dry-run` touches nothing | **Confirmed** |
| 2 | Deny-list / root confinement refuses `/`, `/home`, `/dev`, `/proc`, `/sys`, mounts, outside-root, `..`, symlinked parent | **Confirmed** |
| 3 | Symlink / hard-link / symlinked-parent sabotage cannot reach an outside canary | **Confirmed** (no reachable TOCTOU to outside) |
| 4 | Traversal: no dir-symlink follow, no mount crossing, directory changed mid-walk handled | **Confirmed** |
| 5 | Overwrite honesty: single-pass justified, SSD warning actually emitted, no guaranteed-erasure claim | **Confirmed** |
| 6 | Windows code gated, unbuilt, and not claimed as working | **Confirmed** |
| 7 | Failure behaviour fails cleanly and never misreports half-work as success | **Confirmed** |
| 8 | Phase 10 property tests / mutation sweep assert what they claim | **Confirmed** (plus a doc-staleness nit, F1) |
| 9 | Independent hostile inputs cause no panic/hang/write/false-success | **Confirmed** |
| 10 | `cargo-fuzz`/nightly gap stated as a gap, not papered over | **Confirmed** |

**No safety defect in Phase 6's rails was found.** The rails held under every
attempt I made. The only findings are lower-severity documentation / reachability
notes (F1–F3 below).

---

## Priority 1 — deletion safety

### 1. Confirmation and dry-run — CONFIRMED

* Destructive run with neither `--yes` nor `--dry-run`:
  `omziff shred --allowed-root <root> <root>/keep.txt` → `exit 1`,
  `error: destructive actions require explicit --yes; use --dry-run to inspect`,
  file intact. Enforced at `crates/omziff-files/src/shred.rs:157-159`
  (`if !opts.dry_run && !opts.confirmed { bail!(...) }`). There is no interactive
  prompt at all, so a non-dry-run invocation must carry `--yes`.
* `--dry-run --recursive --overwrite --verify` on a tree: full recursive snapshot
  (path, inode, size, mtime, and per-file sha256) **identical** before/after; no
  file truncated or unlinked; every plan line is `"outcome":"would_delete"`.
  The dry-run short-circuit is `shred.rs:230-232`.
* `--yes --dry-run` together → dry-run wins (still `would_delete`, nothing
  deleted), matching SECURITY.md §"Explicit safety policy".
* **atime specifically.** The host root is `noatime`, so a plain metadata diff
  cannot prove the `O_NOATIME` directory-enumeration claim. I re-ran the test on a
  private **strictatime tmpfs** (created inside `unshare -rm`): a plain `ls -a`
  of the aged directory bumped its atime (`1000000000 → 1793766072`), but
  `shred --dry-run --recursive` left both the directory and file atime unchanged
  (`1000000000`). The `O_NOATIME` claim (`shred_linux.rs:32-36,104-106`) is a
  real, exercised property, not just an assertion.

### 2. Deny-list and root confinement — CONFIRMED

Each target below, with `--allowed-root <disposable root>`, returned exactly one
`refused` record and `exit 1`, with the reason:

```
/                 protected/denied target
/home             protected/denied target
/dev              protected/denied target
/proc             protected/denied target
/sys              protected/denied target
/boot             protected/denied target
/boot/firmware    protected/denied target   (a real vfat mount point)
/etc              protected/denied target
/mnt /media /var /usr /root /run   protected/denied target
<scratch>/canaries/outside-canary.txt   target must be strictly inside the explicitly allowed root
```

* Escape via `..`: `<root>/../canaries/outside-canary.txt` and
  `<root>/sub/../../canaries/outside-canary.txt` → `exit 1`,
  `error: parent traversal (..) is refused` (rejected up-front by `absolute()`,
  `shred.rs:79-93`; not normalised).
* Destructive confinement on the **destructive** path (not just dry-run):
  `--yes` against the outside canary → `exit 1`,
  `target must be strictly inside the explicitly allowed root`; canary survived.
* Symlinked parent inside root: `<root>/evil` → outside dir; targeting
  `<root>/evil/<file>` → `error: canonical parent differs from requested parent
  (link/alias refused)` (`check_path`, `shred.rs:118-121`); `<root>/evil` itself →
  `symlink refused; never followed`. `--allowed-root <rootlink>` (root given as a
  symlink) → `error: allowed root is protected or contains a link/alias`.
* `--deny <root>/keepdir` with the child selected → `refused`, child survived.

**No path got through.**

### 3. Links — CONFIRMED (the work order's demanded proof)

Constructed tree `<root>/tree/` with `a-regular` (inside) and `z-link` → an
outside directory holding a canary, run with `--yes --recursive --overwrite`:

* (a) **Symlink to outside** → the whole selection `refused` with
  `inspecting .../z-link: symlink refused; never followed`; `deleted = 0`
  (whole-subtree preflight, not partial); outside canary **inode, sha256 and
  content unchanged**; the inside regular file also survived.
* (b) **Hard link to a canary outside the tree** (`nlink = 2`) → `refused`,
  `hard link refused: overwriting one name affects other names and does not erase
  them`; canary content and `nlink = 2` unchanged. Refused in both normal and
  `--overwrite` modes.
* (c) **Symlinked parent directory** → see §2; the canonical-parent check refuses
  it.

Additional link cases, all `refused` with `symlink refused; never followed`:
dangling symlink, symlink to a file *inside* the root, symlink to a directory
inside the root. A plain regular file in the same tree deletes normally (control).

**Preventing code path (file:line).** `open_relative` opens every object relative
to the pinned root fd with `RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS |
NO_XDEV` and `O_NOFOLLOW` (`crates/omziff-files/src/shred_linux.rs:43-58`);
`inspect` additionally rejects `FileType::Symlink` and `st_nlink != 1`
(`shred_linux.rs:65-73`); `check_path` requires `canonicalize(parent) == parent`
(`shred.rs:118-121`). `Root::open` itself refuses a link/alias root
(`shred_linux.rs:14-27`, `shred.rs:176-178`).

**TOCTOU.** `delete` re-checks identity after opening and again by
`statat(parent,name,SYMLINK_NOFOLLOW)` immediately before `unlinkat`
(`shred_linux.rs:149-158`, `159`, `170-183`). The residual window is
`statat → unlinkat` (microseconds). It is **not reachable to an outside object**:
`unlinkat` never follows a link, and the parent fd is pinned with
`BENEATH | NO_XDEV`, so removal can only affect a name inside the selected
directory. The in-tree test
`parent_symlink_swap_after_preflight_cannot_reach_outside_canary`
(`crates/omziff-files/tests/shred.rs:389-415`) exercises exactly this swap via a
log-flush hook and shows the outside canary survives — I read it and it matches
the code. This residual (and "a pinned directory can be moved outside the root")
is disclosed in SECURITY.md §"Concurrency boundary". Disclosed residual, not a
new defect.

### 4. Directory traversal — CONFIRMED

* **Directory symlink**: refused (see §3(a)); recursion refuses the *entire*
  selection rather than deleting around it.
* **Mount crossing**: with a real tmpfs mounted *below* the allowed root (private
  mount namespace), both the recursive and single-file attempts failed with
  `safe open refused ...: Invalid cross-device link (os error 18)` (`EXDEV` from
  `NO_XDEV`); the file on the mount survived. Targeting a file on a real **FUSE**
  mount (Obsidian AppImage) from an ext4 root likewise gave `EXDEV`.
* **Directory changed during the walk**: I raced a file into a to-be-`rmdir`'d
  subdirectory after preflight completed but before the delete loop reached it
  (measured preflight 0.353 s; injector fired at preflight + 0.10 s). Result:
  `rmdir` failed with `Directory not empty (os error 39)`, logged as a per-entry
  `error`, `exit 1`; the foreign file survived and the rest of the tree was
  already reported accurately. A file injected *during* preflight is simply
  included in the plan (deleted), which is still "delete what is there", not
  over-deletion.
* Depth/entry caps: a 141-level tree → `refused` with
  `tree exceeds safety limit (depth 128 / 100000 entries)`, deepest leaf intact;
  a 100-level tree plans normally (`102 would_delete`). Caps at `shred.rs:132-134`.

### 5. Honesty of overwrite claims — CONFIRMED

* `--help` and SECURITY.md both state: normal deletion is the default; the
  overwrite default is **one random pass**; "multiple passes are not a security
  property on modern media"; verification is **logical read-back, NOT physical
  erasure**; prefer full-disk encryption / cryptographic erasure / NIST SP 800-88
  Rev. 2 device sanitisation. The configurable `1..=32` cap is described as a
  *resource* bound, not a "DoD" rating. The old aspirational key-erasure wording
  is explicitly recorded as removed (SECURITY.md:231-235).
* **The SSD/non-rotational warning is actually emitted.** Every JSONL record on
  this host carries
  `"media":"non-rotational (SSD/flash: overwrite is NOT sanitisation)"`, matching
  the observably non-rotational SD-card root (`/sys/block/mmcblk0/queue/rotational
  = 0`). `detect_media` (`shred_linux.rs:223-250`) resolves the partition to its
  containing disk and reads the sysfs `rotational` property; virtual/stacked
  devices return `unknown`.
* **No guaranteed-erasure claim found anywhere.** stderr always prints the caveat;
  `CAVEAT` (`shred.rs:21`) disclaims physical erasure.
* Filesystem gating is real: `--overwrite` on a **tmpfs** root →
  `overwrite refused on tmpfs (memory/swap); normal deletion remains available`
  (`exit 1`); normal deletion on the same tmpfs succeeded. `filesystem_policy`
  (`shred_linux.rs:207-221`) is a narrow allow-list (ext2/3/4, XFS) with
  Btrfs/tmpfs allowed for unlink only.

### 6. Windows-only code — CONFIRMED

* The only Windows-specific code is `windows_guard` and its call site, both under
  `#[cfg(windows)]` / `#[cfg(not(target_os = "linux"))]`
  (`crates/omziff-files/src/shred_portable.rs:34-71`). On Linux it is not
  compiled; the non-Linux backend (`shred_portable.rs:14-26`) **fails closed**
  (`inspect`/`delete`/`children` all `bail!`).
* No source file or doc claims Windows deletion works. Grep of SECURITY.md,
  PROGRESS.md, ARCHITECTURE.md, docs/security/*.md finds only explicit
  disclaimers: "This is **not** a working Windows deletion claim" (SECURITY.md:201),
  "no Windows build/run is claimed" (SECURITY.md:353), "none is claimed"
  (PROGRESS.md:281). Nothing misleading.

### 7. Failure behaviour — CONFIRMED

| Case | Result |
|---|---|
| missing file | `refused`, `... No such file or directory (os error 2)`, `exit 1` |
| read-only file `0400` + `--overwrite` | `refused`, `Permission denied`, file intact |
| read-only dir `0000` + `--recursive` | `refused`, `Permission denied`, inner file intact |
| file held under exclusive `flock` (normal and `--overwrite`) | `refused`, `file/directory is locked (advisory flock)`, intact |
| file merely open elsewhere, **no** lock (normal unlink) | `deleted`; the still-open fd keeps reading the old bytes — the documented advisory-lock limit |
| mode-`000` file, normal unlink | `refused`, `Permission denied` (see F3) |
| empty directory + `--recursive` | `rmdir` → `deleted`, directory gone |
| batch of 5 real + 1 missing | 4 `deleted`, 1 `refused`, `exit 1`; the missing selection did not block the others; leftover is the missing-name's *sibling* `f3` |
| 2000-file batch | all planned/deleted correctly |

No half-deleted state was misreported as success: the mid-walk race (§4) and the
post-unlink parent-sync path both surface as `exit 1` with an explicit
`error` record ("completed actions are not rolled back" on stderr).

---

## Priority 2 — are the Phase 10 test claims real?

### 8. Suites re-run and claims checked

Re-ran on this host (debug binary):

* `cargo test --workspace` → **129 passed, 0 failed, 3 ignored**, `exit 0`
  (per-target lines: cli main 7, cli/adversarial 1 (+1 ignored), cli/cli 20,
  cli/shred 4, core 16, crypto 5, crypto/kat 4, files/lib 20, files/adversarial 9,
  files/hash_kat 2, files/kdf_policy 7 (+1 ignored), files/robustness 12,
  files/roundtrip 6 (+1 ignored), files/shred 15, legacy 1).
* `cargo test --workspace -- --ignored --test-threads=1` → **exit 0**;
  `default_policy_header_mutations` ok (33.6 s), `tool_default_parameters_...` ok
  (18.7 s), `large_file_roundtrip_8mib` ok (29.4 s).
* These match the committed `docs/security/evidence/phase10/summary.json`
  (`129 / 0 / 3`; before Phase 10, `119 / 0 / 2`).

Claim-by-claim:

* **Do the property tests assert no output is written (directory listing) or only
  the return value?** They assert the **full tree**: `snapshot()`
  (`crates/omziff-files/tests/adversarial.rs:140-158`) records every path, its
  directory-ness and its **bytes**, including a sibling `outside-canary`;
  `Sandbox::rejects` asserts `snapshot(before) == snapshot(after)` on both the
  file and stream APIs in both temp modes (`adversarial.rs:196-206`). This is a
  listing+content assertion, not `!out.exists()`.
* **Does the mutation sweep cover the header region it claims?** Yes. The sweep
  loops `for offset in range(h)` with `h = 52 + valid[39]` (i.e. the full header:
  magic, version, cipher, KDF, `m/t/p` costs, salt length, salt, nonce length,
  nonce, chunk size, plaintext length) for each cipher, XOR-ing each byte by 1
  one at a time (`scripts/adversarial_parsers.py:143-159`). Re-ran directly:
  `mutation_cases = 560`, `positive_controls = 4`, exit distribution
  `{1: 184, 2: 316, 3: 60}`, `misbehaving_inputs = []` — **identical** to the
  committed `mutation-sweep-fast.txt`.
* **Is the "KDF cost not paid" assertion measured or vibe?** Measured.
  Library level: a timing ratio against a 1000-run parse calibration with a
  generous ceiling (`adversarial.rs:351-383`). CLI level: the child runs under
  `RLIMIT_AS = 32 MiB`, so a large allocation fails *by construction*
  (`scripts/adversarial_parsers.py:31-47,196-198`). Resource sweep re-run:
  `resource_cases = 34`, `resource_processes = 102`, all within budget
  (decrypt ≈ 8–13 ms vs info ≈ 7.5 ms). The library-level ratio is a heuristic
  (the real allocation bound is the child `RLIMIT_AS`); the docs say so
  (`08_fuzzing_approach.md:93-99`).
* Oracle independence: the sweep's expected exit codes come from
  `expected_mutation` (`adversarial_parsers.py:50-78`), transcribed from the spec,
  not learned from the binary.

### 9. Independent hostile inputs — no panic/hang/write/false-success

I built inputs the single-byte sweep cannot generate and ran the **release**
binary under `RLIMIT_AS = 256 MiB`, 12 s timeout, checking exit code, panic,
hang, and output-file creation:

| Input | Result |
|---|---|
| A. **multi-field self-consistent** rewrite (cipher id *and* nonce length *and* nonce layout changed together to a valid XChaCha header with a real body) | `exit 2`, no output — reaches and fails the auth path |
| B. self-consistent **1,000,000-byte declared length** with the full body present (977 chunks) | `exit 2`, no output |
| C. declared `plaintext_len = 2^64-100` with MIN chunk (so `len + 16*ceil(len/chunk)` overflows u64) | `exit 1`, no output |
| D. declared `plaintext_len = 2^40` with MAX chunk | `exit 1`, no output |
| E. cipher = XChaCha but 12-byte nonce/length byte | `exit 1`, no output |
| F. zero-length plaintext, self-consistent, garbage tag | `exit 2`, no output |

None panicked, hung, wrote output or succeeded when it should not. Positive
control (real container, right password) → `exit 0`, output byte-identical.

### 10. cargo-fuzz / nightly gap — stated as a gap

`docs/security/08_fuzzing_approach.md:11-13` and SECURITY.md:367-368 state plainly
that `cargo-fuzz` needs nightly, that **no nightly toolchain was installed**, and
that "**no coverage beyond what was actually run is claimed**". The doc lists
what a nightly host would add (coverage-guided exploration, sanitizers) without
claiming it was done, and SECURITY.md:379-380 repeats "not a proof over all
inputs — a finite suite is a regression gate". Nothing is papered over.

---

## Findings (highest severity first)

No high/medium safety findings. The following are low/informational.

**F1 — low (documentation staleness).** SECURITY.md §"How this is verified"
states `cargo test --workspace — 95 passed, 0 failed, 2 ignored`
(`SECURITY.md:123-127`). The current workspace produces **129 passed / 0 failed /
3 ignored** (my run). The 95/82/51 progression is framed as Phase-5 history, but
the line presents a *workspace-wide* command's result that no longer describes the
workspace (Phase 6 added shred tests, Phase 10 added adversarial tests).
Reproduction: `cargo test --workspace 2>&1 | grep -c 'test result: ok'` and the
per-target totals above. Severity low — a reader could mis-state the current
suite size, but nothing security-relevant is claimed.

**F2 — informational.** The `filesystem_policy` FUSE/network refusal branch
(`shred_linux.rs:215`) could not be reached via a *real* FUSE mount used as the
allowed root: `Root::open` applies `O_NOATIME`, which fails closed with
`Operation not permitted (os error 1)` on a mount the user does not own before the
policy check runs. I reached the non-ext4 path instead by mount-crossing
(`EXDEV`). SECURITY.md already discloses that the FUSE/CoW policy tests inject
`fstatfs` type codes rather than using real mounts (SECURITY.md:350-352), so this
is consistent, not a defect — recorded because the work order asked for the
non-ext4 path.

**F3 — informational.** Normal (non-overwrite) deletion of a regular file the
caller owns but has chmod'd `000` is `refused` with `Permission denied`, because
preflight opens the file read-only (`shred_linux.rs:92-99`). This is *stricter*
than a bare `unlink` (which needs only write on the parent) and is documented as
deliberate ("Normal deletion conservatively also requires reading/opening the
file", SECURITY.md:276-277). Behaviour, not a bug; noted so operators are not
surprised.

---

## Per-deliverable verdict

* **Phase 6 (secure deletion) — SOUND (with disclosed residuals).** Every rail
  the work order targeted held: confirmation required, dry-run genuinely inert
  (including atime on strictatime media), deny-list/root confinement, no reachable
  symlink/hard-link/parent-symlink path to an outside canary, no dir-symlink
  follow, no mount crossing, clean and accurate failure reporting. The residual
  post-check rename race is real but cannot reach outside the pinned directory and
  is documented.
  **Single most important thing to fix:** correct the stale
  `cargo test --workspace` figure in SECURITY.md (F1). No code change is warranted
  by this review.

* **Phase 10 (parser testing) — SOUND.** The property tests assert full-tree
  (listing + bytes) invariance, the mutation sweep covers the whole header region
  and reproduces exactly, the KDF-cost refusal is measured (timing + `RLIMIT_AS`),
  independent multi-field hostile inputs found nothing, and the `cargo-fuzz`
  gap is stated as a gap.
  **Single most important thing to fix:** none required; optionally note in
  `08_fuzzing_approach.md` that the `expected_mutation` oracle models only
  single-byte mutations, so multi-field self-consistent inputs (e.g. a coherent
  cipher+nonce rewrite) are outside the sweep's coverage.

---

## What I could not test on this host

* **No Windows.** The `cfg(windows)` reparse/system-directory guards are unbuilt
  and unrunnable here; I could only confirm they are gated and that docs disclaim
  Windows support.
* **Not root; no LSM to force denials.** I could not test behaviour under SELinux
  / AppArmor or other LSM denial, nor exercise privileged paths. Permission-denial
  tests relied on ordinary unix mode bits.
* **No real Btrfs/XFS/network filesystem.** The `filesystem_policy` branches for
  Btrfs and network/FUSE were exercised only by injected type codes (in-tree unit
  tests) — I could not mount a real Btrfs or NFS/CIFS target. tmpfs *was* tested
  for real (mount in a private namespace) and behaved as documented.
* **No user-namespace blocks for the FUSE case** (see F2): the FUSE allow-list
  branch is unreachable behind the `O_NOATIME` root-open on a mount I do not own.
* **Physical media erasure** is untestable by construction (SD card, no drive
  control); nothing here bears on the physical-sanitisation disclaimer.

I did not modify any implementation artifact; this report is the only file written.
