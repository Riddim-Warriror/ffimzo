# Cleanup safety contract and threat model (WO37a)

Status: **design + acceptance suite only.** No code in this order deletes, moves
or quarantines a real file. The read-only scanner is WO37b; the destructive
backend is WO37c. This document and `crates/ffimzo-files/tests/cleanup.rs` are
the contract those orders must satisfy, and `crates/ffimzo-files/src/cleanup.rs`
is the frozen interface they must implement.

Required reading this rests on: `F1_opus_audit.md` §4.3 (the C1–C9 rails),
`A1_astra_path_forward.md` §4 (the honest framing of the feature and the
safety contract). Where this document states a fact about the current tree it
cites the file; where it states a rule it says how a test enforces it.

Nothing here has run on Windows. Every Windows sentence is a policy statement
about code that cannot be executed or tested on this host, and is labelled as
such.

---

## 0. The feature being designed, and what is deliberately dropped

The user approved a bounded cleanup feature: **browser/web cache cleaning**, plus
a **startup-entry manager** selected by an OS check at boot. The reference point
is CCleaner's feature list; the honest cross-platform parallel is a smaller set of
overlapping user jobs. The following candidate packages are **deliberately
dropped from this programme** and must not be "added back" later. They are listed
here so their absence is a decision, not an omission (this is the disposition
table from `A1_astra_path_forward.md` §4):

| candidate | disposition | why |
|---|---|---|
| Registry cleaner | **Drop.** | The Windows registry is a specific hierarchical configuration database; Linux has no equivalent registry to scrub. "Orphaned" keys can be intentional or needed later. Deleting them is not an evidenced performance improvement; generic "registry repair" is theatre. |
| Driver / software / application updater | **Drop.** | OS package managers and installers own dependency state; an offline updater needs a supplied trusted payload and provenance. Not arbitrary-directory deletion, and no registry or Linux-config guessing to claim complete uninstallation. |
| Free-space wipe / MFT / "shred free space" | **Drop.** | Filling free space can cause outages and is defeated by SSD wear levelling, flash remapping, copy-on-write and snapshots. `shred`'s qualified logical-overwrite utility stays separate. |
| RAM booster / "health score" / one-click speedup / "issues fixed" totals | **Drop.** | Releasing useful caches can worsen performance. A score without a validated model and measured before/after is theatre; no "issues fixed" total is ever invented. |
| Duplicate finder with auto-delete | **Defer.** | Read-only candidates are fine; there is no auto-delete of "duplicates". Hardlinks, reflinks and sparse storage make apparent savings misleading, and identical bytes are not redundant. |
| Disk-usage / large-file inventory | **Defer (read-only only).** | Reported as logical size versus estimated reclaimable versus measured free-space delta; never "junk". |
| Logs / crash reports / thumbnails | **Defer.** | Windows Event Log is not a Linux filesystem-cache analogue; Linux journal retention is a service/retention question. Never erase compliance/audit logs or run privileged service commands as "cleanup". |
| Package-manager caches / old installers | **Defer.** | Different dependency/rollback semantics per manager. `/var` is protected (`SECURITY.md` §"Explicit safety policy"); do not disable the deny list for an "clean the apt cache" checkbox. A privileged adapter is separate scope. |
| Startup **inventory** | **Keep, read-only.** | Reporting configured launch entries is a filesystem/registry read. |
| Startup **mutation** (disable/remove) | **Linux only; Windows list-only.** | See §11. Deletion/disable changes behaviour and needs backup/restore semantics. |
| Trash / recycle-bin emptying | **Keep as a separate destructive job (Linux).** | Never model `$Recycle.Bin` as a normal directory to recursively unlink. Emptying trash has no undo. |

---

## 1. What cleanup is, and what it is not

**It is.** Local, offline, rule-driven selection and removal of explicitly
approved files and directories the user can see beforehand. It is:

* **Local and offline.** No telemetry, no analytics, no update check, no network
  fetch during scanning or applying. Enforced as an architectural rule: the
  scanner and the backend take only a `DeclaredRoot`, a `RuleSet` and a
  `Plan` (`crates/ffimzo-files/src/cleanup.rs`); nothing in the interface can
  reach the network, and a test must be able to assert the absence of a fetch.
* **Rule-driven with versioned local rules.** Every package carries an id, a
  rules version, a provenance and a licence (`Package`). `RuleSet::validate`
  refuses a package with no provenance or no licence, so an unlicensed rule set
  cannot reach a scan. The rules are written from public documentation; they are
  never a copy of a proprietary cleaner's database or UI assets.
* **Preview first, explicit apply.** The plan is the preview. There is no
  mutation without a plan and a consent token bound to that exact plan (§6).
* **A separate, reversible-by-default operation.** Quarantine (a same-filesystem,
  no-replace move into a private directory with a manifest) is the default;
  unlink is a separate, irreversible mode that needs the root named explicitly.

**It is not.** The following are explicit non-claims, and the contract forbids a
front end from implying them:

* **Not equivalent coverage** to any proprietary cleaner. The packages above are
  a bounded, named set.
* **Not automatic safety.** A rule that selects a path is not evidence the path
  is disposable; the user approves a concrete list.
* **Not malware detection.** No scanning for malicious content, no heuristic
  "threat" score.
* **Not registry repair.** See §0.
* **Not a measured speedup.** No freed-space figure is claimed as a performance
  improvement; space is reported as a `statvfs` delta or labelled an estimate.
* **Not forensic privacy.** Removing a name is not erasure; see §8 and the shred
  caveat.
* **Not Windows-parity.** Nothing here has been executed on Windows; the Windows
  disposition is list-only (§11).

---

## 2. The invariant, with its domain

> **Invariant.** For a *supported filesystem* and a *quiescent, caller-owned
> namespace*, mutation touches only exactly-approved candidate entries strictly
> beneath the *held declared root*; the root itself and every unrelated entry
> remain unchanged.

"Never deletes outside a declared root" is only meaningful when bounded. The
domain clauses are part of the invariant, not footnotes:

* **Supported filesystem.** The `fstatfs` allow-list: ext2/ext3/ext4 and XFS
  permit both quarantine and unlink; btrfs and tmpfs permit normal deletion only;
  network/FUSE/overlay and every unrecognised type fail closed (the same
  allow-list shape as `crates/ffimzo-files/src/shred_linux.rs:209`).
* **Quiescent, caller-owned namespace.** No untrusted actor may concurrently
  rename, add links or replace entries in the tree during the run.
* **Exactly approved.** Each candidate equals its plan entry at the moment of
  mutation by `(st_dev, st_ino, type, st_nlink, st_size)`, re-checked
  immediately before the operation (`Plan::verify_unchanged`).
* **Held declared root.** The root is opened once and every subsequent access is
  descriptor-relative from that root, never a re-resolution of a user string.

### 2.1 Hostile concurrent renames: **excluded, and the destructive scope is blocked without an enforceable model**

Linux offers no atomic "unlink this name only if it is still this inode"
operation. A rename between the final identity check (`fstatat`) and the
`unlinkat` can still substitute an entry **inside** the root; a pinned directory
can be moved outside a pathname root. The existing shred backend states exactly
this and makes no unconditional guarantee (`crates/ffimzo-files/src/shred_linux.rs:167-174`;
`SECURITY.md` §"Concurrency boundary").

Therefore this contract **does not extend the invariant to hostile concurrent
renames**. Where the namespace is not caller-controlled, the destructive scope is
**BLOCKED** until an enforceable isolation model exists (for example a
mount-namespace/capability model with a validated guarantee). A warning, a
checkbox or a confirmation token is **not** that model. WO37b and WO37c must fail
closed on any condition the model does not cover.

---

## 3. Root is an authority, not a string prefix

A `DeclaredRoot` is validated once and then treated as an authority
(`crates/ffimzo-files/src/cleanup.rs`, `DeclaredRoot::declare`):

* **Absolute and explicitly declared.** A relative path is refused.
* **Canonical and link-free.** The normalised path must equal its
  `canonicalize`; a path that traverses a symlink or contains a `.`/alias
  component is refused.
* **Not a system tree, the filesystem root, `$HOME`, an ancestor of `$HOME`, or
  the program's own directory.** The static deny prefixes are the shred set
  (`PROTECTED_PREFIXES`, `PROTECTED_EXACT`), reused rather than duplicated.
* **`..` is refused, never normalised.** A `..` component in a root or candidate
  is `ParentTraversal` before any containment reasoning runs.
* **Component-wise containment, never a string prefix.** `contains` uses
  `Path::strip_prefix`, so `/a/cache-old` is **not** beneath `/a/cache` and the
  root is **not** beneath itself. A selector that is the root itself, a prefix
  sibling, or any unrelated path is `NotBeneathRoot`.
* **No overlapping selections.** A duplicate candidate, or a candidate beneath an
  already-admitted directory, is `OverlappingSelection`.

Test: `root_authority_refuses_system_home_relative_and_dotdot_roots`,
`admit_rejects_outside_prefix_siblings_and_the_root_itself`.

---

## 4. Links and special objects

v1 refuses, before any mutation:

* **Live and dangling symlinks**, at the leaf and in any parent position; magic
  links; never followed.
* **A regular file with `nlink != 1`.** Overwriting it changes every name, and
  removing one name does not remove the others. `nlink != 1` is refused in
  **both** modes, so a hard link to a canary outside the selection can never have
  its content touched.
* **Devices, FIFOs and sockets.**
* **Parent symlinks**: the walked path must not traverse a link (the canonical
  root plus descriptor-relative traversal from §3).

`classify(&MemberStat)` returns the exact refusal (`SymlinkRefused`,
`HardLinkRefused`, `SpecialObjectRefused`) from an already-obtained metadata
snapshot, so the policy is testable without a traversal.

**Scope of a refusal.** One unsafe member **rejects its whole package**
(selection), not only the member. This mirrors shred's "one unsafe child refuses
that entire selection" (`SECURITY.md` §"Explicit safety policy" item 4) and makes
the behaviour predictable: a package either applies in full or not at all. The
report names the offending member.

Test: `member_policy_refuses_symlinks_hardlinks_and_special_objects` (live),
`c4_hard_link_to_an_outside_canary_is_never_overwritten` (blocked).

---

## 5. Mounts

* The **declared root may itself be a supported mount**; no selected descendant
  may cross a mount boundary, **including a same-device bind mount**.
* Comparing only `st_dev` is insufficient; the backend must retain `NO_XDEV`
  semantics (the shape already used on Linux:
  `crates/ffimzo-files/src/shred_linux.rs:52-55`, and the read-only `/proc`
  probe at `shred_linux.rs:257`).
* Network, FUSE, overlay and unknown filesystems **fail closed**, with no unsafe
  override.

Test: `c6_nested_and_bind_mounts_are_refused` — **BLOCKED**: it needs WO37c and a
mount sandbox (`unshare -rm`, which the host provides). If the sandbox cannot
provide a real nested mount and a bind mount, the result is reported
**SKIPPED(reason)** and **no mount claim may be made**. An injected filesystem
type code is a policy test, not a mount execution, and is never recorded as PASS
for this case.

---

## 6. Trash versus unlink, reconciled with the root promise

* **Default: quarantine.** A **same-filesystem, no-replace move** into a private
  quarantine directory, with a manifest, and a separate explicit **purge**. This
  is reversible: `restore` puts the entry back.
* **System trash is a separate authorized root.** A freedesktop `~/.local/share/Trash`
  or `$topdir/.Trash-$uid` store, or a Windows recycle-bin API, **may write
  outside the selected source root**. It is therefore declared as a **separate
  destination root in the preview**, its metadata writes are included in the
  preview and the log, and its restore-collision handling is tested. If "no
  writes outside the source root" is a requirement, system trash is **not
  allowed** and only the private quarantine is offered.
* **No fallback.** A failed trash or quarantine move is **never** downgraded to a
  permanent unlink. A cross-device move is refused (`CrossDevice`) rather than
  emulated with copy+delete.
* **Counting.** A quarantine move is counted as **moved, not reclaimed**: the
  data blocks are freed only by purge. "Space freed" is measured with `statvfs`
  before and after, or labelled an estimate.
* **Unlink is separate and irreversible.** It requires the core-enforced consent
  token with the root named (`ConsentToken::grant_unlink`), so the gate is not
  UI-only; a bare "yes" is refused.

Tests: `c7_trash_versus_unlink_modes_are_distinct`,
`c10_quarantine_restore_refuses_unsafe_recovery` (blocked).

---

## 7. Partial failure and stopping

* **Bounded work.** Depth, entry count, byte count and wall-clock time are
  bounded; the plan is never an unbounded in-memory collection of a whole disk.
* **Stop safely between files.** Cancellation/progress act between file
  operations; an interrupted operation mid-way is not "nothing changed".
* **Five outcome states.** `ApplyReport` reports `completed`, `skipped`,
  `failed`, `cancelled` and `unknown`. `unknown` is first-class: an operation
  that cannot be reconciled against the journal is never silently counted as
  completed or failed.
* **Journal before action.** A `started` record is written and flushed before each
  destructive operation; a journal write failure (`JournalFailed`) stops all
  further operations. Log failure is **not** transactional with the filesystem
  and flush is not `fsync` (the shred contract, stated rather than implied).
* **No secrets in logs.** No passwords, keys, plaintext or generated random
  output is ever logged. Paths are sensitive even without contents, so logs are
  opt-in, private, retention-bounded and kept **outside** the deletion
  candidates.

Tests: `c8_partial_failure_is_reconciled_against_the_journal`,
`c9_locked_disappearing_and_log_failures_fail_closed`,
`c11_disk_full_cancellation_and_kill_are_reconciled_against_the_journal` (blocked).

---

## 8. Media warning, not detection theatre

Every destructive surface reuses the shred caveat **verbatim**
(`crates/ffimzo-files/src/shred.rs:21`; re-exported as `cleanup::CAVEAT` and
asserted equal by `cleanup_media_caveat_is_shreds_caveat_verbatim`):

> Logical deletion only: SSD/flash wear levelling, remapping, snapshots, backups
> and filesystem behaviour can retain data. Read-back verifies logical bytes, NOT
> physical erasure. Multiple passes are not a security property on modern media.
> Prefer full-disk encryption from the outset, properly managed cryptographic
> erasure or device-level sanitisation (NIST SP 800-88 Rev. 2).

Rotational versus non-rotational is a **sysfs hint**, not proof of the storage
model, the absence of snapshots, or of overwrite effectiveness
(`MediaHint::label`). "Non-rotational" is never converted into an erasure badge,
and more passes are never presented as a rating.

---

## 9. Windows decision (Task 3)

**On Windows, the feature ships list-only.** No Windows mutation is designed,
because mutation there cannot be executed or tested on this host.

Reasoning, following the shred precedent: the non-Linux deletion path fails closed
(`crates/ffimzo-files/src/shred_portable.rs`), and the Windows guard code has
never been built or executed here. The two Windows mutation surfaces this feature
would touch are the **registry** (Run keys, services, scheduled tasks) and the
**Startup folders**, plus the **Recycle Bin** API and per-user cache paths. None of
these can be exercised on this Linux host, and modelling `$Recycle.Bin` as a
normal directory to unlink is explicitly refused (`shred_portable.rs:58-68`).

Decision:

* **Startup manager:** Windows ships **list-only** (read and display entries, no
  disable/remove). Linux may mutate after WO37c, gated by the same contract.
* **Cache cleaning / trash emptying:** on Windows, **not shipped** in this
  programme. There is no tested backend, so there is nothing to ship.
* The OS check at boot selects the backend; the Windows branch is the list-only
  reader or an explicit "not available on this platform" message — never a
  mutation that no test has executed.

No sentence anywhere may imply a Windows-specific behaviour was verified without
`verify-on-windows.ps1` output to back it.

---

## 10. The acceptance suite

`crates/ffimzo-files/tests/cleanup.rs`. **LIVE** tests exercise the read-only
policy now. **BLOCKED** tests are `#[ignore]`d; each states the expected safe
behaviour (the *failure mode of the operation*) in its doc comment, asserts only
that the backend **fails closed** and that the fixture tree is unchanged, and is a
**tripwire**: the moment WO37c starts mutating, the `Unimplemented` assertion
fails and the test must be upgraded to its full assertion. A green `--ignored`
run therefore proves *fail-closed*, **not** verified safety.

| test | what it constructs | expected safe behaviour / must hold | status | needs |
|---|---|---|---|---|
| `root_authority_refuses_system_home_relative_and_dotdot_roots` | `/`, `/etc`, `/usr`, `$HOME`, `$HOME`'s parent, a relative path, a `..` path, a symlinked root, and a plain canonical dir | each refused with `RootRefused`/`ParentTraversal`; the plain dir accepted | LIVE ✅ | — |
| `admit_rejects_outside_prefix_siblings_and_the_root_itself` | root `cache`, sibling `cache-old`, an unrelated dir, the root itself, a `..` path, a duplicate, a child under an admitted dir | `NotBeneathRoot` / `ParentTraversal` / `OverlappingSelection`; the inside candidate admitted | LIVE ✅ | — |
| `member_policy_refuses_symlinks_hardlinks_and_special_objects` | regular file, dir, live symlink, dangling symlink, hardlinked file, FIFO | `SymlinkRefused` ×2, `HardLinkRefused`, `SpecialObjectRefused`; file/dir admitted | LIVE ✅ | — |
| `identity_snapshot_compares_inode_not_existence` | positive control for the harness | create-then-delete changes dir mtime/ctime; identical bytes at a new inode differ | LIVE ✅ | — |
| `plan_staleness_is_detected_by_identity_not_existence` | same-size new inode, size change, type change, added hard link | each `PlanStale`; untouched plan `Ok` | LIVE ✅ | — |
| `parent_swapped_for_a_symlink_after_the_plan_invalidates_it` | parent dir → symlink after the plan is frozen | `PlanStale`; outside canary byte-identical | LIVE ✅ | — |
| `c3_parent_swapped_for_a_symlink_between_plan_and_apply_is_refused` | same swap, asserted at `apply` | `apply` → `PlanStale`; outside canary byte-identical | LIVE ✅ | — |
| `consent_token_is_bound_to_the_plan_and_the_mode` | a token from plan A vs plan B; an edited plan; `grant_unlink` | token authorises only its plan; an unlink token without the root named is `IrreversibleConsentRequired` | LIVE ✅ | — |
| `apply_refuses_without_a_matching_consent_token` | `apply` with a token for a different plan | `NoConsent`; tree unchanged | LIVE ✅ | — |
| `cleanup_packages_need_provenance_and_a_licence` | a package with a blank licence | `RuleSet::validate` refuses | LIVE ✅ | — |
| `cleanup_media_caveat_is_shreds_caveat_verbatim` | the cleanup caveat | equals the shred CAVEAT; contains no banned claim | LIVE ✅ | — |
| `c1_dry_run_writes_nothing` | regular files, nested dirs, live + dangling symlinks, hard link, FIFO, empty dir, (sparse file) | a plan is produced and the whole-tree snapshot is unchanged, including every directory's mtime/ctime (catches create-then-delete) | BLOCKED | WO37b |
| `c1_dry_run_makes_no_successful_mutating_syscall` (+ helper) | the dry run, traced in a child process | no `unlink/rename/link/truncate/mknod/open(O_CREAT\|O_WRONLY\|O_RDWR\|O_TRUNC)` succeeds during a dry run; an empty trace is a failure, not a pass | BLOCKED (SKIP if `strace` absent) | WO37b |
| `c1_strace_harness_positive_control` (+ helper) | a child that *deliberately* creates a file, traced | the harness **does** observe the create — a blind harness cannot pass | BLOCKED (SKIP if `strace` absent) | — |
| `c2_outside_canary_is_untouched_by_apply` | a canary outside the root; apply over an in-root plan | canary byte-identical; an outside path is re-validated and refused | BLOCKED | WO37c |
| `c4_hard_link_to_an_outside_canary_is_never_overwritten` | `R/h` a hard link to `O` outside `R` | `O`'s content never overwritten or truncated; candidate refused (`HardLinkRefused`) | BLOCKED | WO37c |
| `c5_directory_raced_mid_walk_never_touches_new_files` | a file created after the plan | the post-plan file survives; nothing outside the root changes | BLOCKED | WO37c |
| `c6_nested_and_bind_mounts_are_refused` | a tmpfs at `R/m` and a bind mount under `unshare -rm` | `MountBoundary`; canary intact; SKIP (never PASS) if the sandbox cannot provide a mount | BLOCKED (SKIP-able) | WO37c + mount sandbox |
| `c7_trash_versus_unlink_modes_are_distinct` | quarantine vs unlink on one fixture | quarantine restorable; unlink needs the root named; neither is described as erasure | BLOCKED | WO37c |
| `c8_partial_failure_is_reconciled_against_the_journal` | an `EACCES` directory part-way through | non-zero result; report names what was and was not removed; journal entry before each delete | BLOCKED | WO37c |
| `c9_locked_disappearing_and_log_failures_fail_closed` | an exclusively-flocked file, a file removed after the plan, a broken journal writer | locked → refusal; vanished → `PlanStale`; broken journal → no removal | BLOCKED | WO37c |
| `c10_quarantine_restore_refuses_unsafe_recovery` | occupied original path, tampered manifest, cross-device destination, partial/retry | no overwrite, no copy+delete fallback, no fallback unlink | BLOCKED | WO37c |
| `c11_disk_full_cancellation_and_kill_are_reconciled_against_the_journal` | ENOSPC destination, cancellation, killed process | source survives; `cancelled`/`unknown` reported; a `started`-with-no-outcome journal entry is `unknown`, never completed | BLOCKED | WO37c |

**Not yet written as a test (explicitly recorded, not silently skipped):**

* The gdb-held **in-deletion** race (`catch syscall unlinkat`, swap the parent
  while the process is held at the first deletion). The pre-apply half of this is
  LIVE (`c3_…`); the in-deletion half needs WO37c and the F1 gdb harness, with a
  positive control in the style of F1's T4c so a blind harness cannot pass. The
  snapshot harness and the strace harness **do** have positive controls
  (`identity_snapshot_compares_inode_not_existence`,
  `c1_strace_harness_positive_control`).
* A **real** network/FUSE/overlay mount refusal. Only the filesystem-type code is
  policy-tested today; a real mount needs a separately approved disposable
  environment.
* Any **Windows** execution. See §11.

---

## 11. The frozen interface (`ffimzo_files::cleanup`)

`crates/ffimzo-files/src/cleanup.rs` is the contract WO37b/WO37c implement. It is
**design only and fail-closed**: `scan`, `apply`, `Quarantine::restore` and
`Quarantine::purge` all return `CleanupError::Unimplemented`.

What is real is the **read-only policy**: `DeclaredRoot::declare` and `contains`,
`classify`/`member_stat`, `Plan::admit`/`fingerprint`/`verify_unchanged`,
`ConsentToken`, `RuleSet::validate`, `MediaHint`. `apply` runs the read-only
validation chain (consent, then plan staleness) *before* the absent mutation, so a
missing token and a stale plan are refused with their exact variant even today —
which is why `c3_…` is a LIVE test.

The **invariant, restated operationally** (following `F1_opus_audit.md` §4.3):

1. The root is opened once as a directory fd; every deleted name is removed by
   `unlinkat` relative to a dirfd reached from that root fd one component at a
   time, with `O_NOFOLLOW` and no `..`.
2. The walk never crosses `st_dev`.
3. Each victim's `(dev, ino)` equals its plan entry at delete time.
4. Nothing with `nlink > 1` has its content touched.
5. The root itself is never removed unless named.
6. C1–C9 pass on the shipped commit and are re-run by the independent reviewer.

On any OS where (1)–(3) are not implemented and exercised — which today means
**every non-Linux OS** — the destructive path **fails closed**, exactly like
`shred_portable.rs`.

---

## 12. Evidence

Raw gate output for this order is under `docs/security/evidence/wo37a/`
(`run-gates.sh`, `toolchain.txt`, `host.txt`, `cargo-test*.txt`, `cargo-fmt.txt`,
`cargo-clippy.txt`, `summary.json`).

## 13. Open items this order could not verify

* Windows: nothing executed; the list-only decision is a policy, not a test.
* Real mounts, the in-deletion race, quarantine restore/purge and the
  disk-full/kill reconciliation are **BLOCKED** on WO37c, and the mount case is
  additionally SKIP-able if the sandbox cannot provide a mount.
* The scanner (WO37b) does not exist, so no end-to-end dry-run or traversal has
  been exercised. A green `--ignored` run proves fail-closed only.
