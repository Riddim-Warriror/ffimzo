//! WO37a — the cleanup safety contract, delivered as tests.
//!
//! Normative prose: `docs/cleanup-safety-contract.md`. These tests exercise the
//! read-only policy in `ffimzo_files::cleanup` **and** record the end-to-end
//! acceptance cases for the scanner (WO37b) and the destructive backend (WO37c).
//!
//! Every end-to-end case is `#[ignore]`d, because the scanner and the backend do
//! not exist in this order. Each ignored test:
//!
//!   * states the **expected safe behaviour (the failure mode)** it will assert
//!     once the backend exists, in its doc comment;
//!   * currently asserts only that the backend **fails closed** and that the
//!     fixture tree is byte-for-byte unchanged (the contract's fallback clause).
//!     A green `--ignored` run therefore proves *fail-closed*, not verified
//!     safety;
//!   * is a **tripwire**: the moment WO37c starts mutating, the `Unimplemented`
//!     assertion fails and the test must be upgraded to its full assertion.
//!
//! Fixtures are disposable temp trees. Nothing here deletes, moves or quarantines
//! a file outside its own fixture.

#![cfg(target_os = "linux")]

use ffimzo_files::cleanup::{
    apply, classify, member_stat, scan, CleanupError, ConsentToken, DeclaredRoot, MemberKind,
    Package, Plan, Quarantine, RuleSet, CAVEAT as CLEANUP_CAVEAT,
};
use ffimzo_files::shred::CAVEAT as SHRED_CAVEAT;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

// ---------------------------------------------------------------------------
// Fixtures and the identity snapshot.
// ---------------------------------------------------------------------------

/// A canary is compared by **identity**, never by existence: files by
/// `(dev, ino, mode, size, nlink, sha256)`, symlinks by `(dev, ino, readlink)`,
/// directories additionally by `mtime`/`ctime` so a create-then-delete of a
/// temporary file is observable.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Canary {
    Regular {
        dev: u64,
        ino: u64,
        mode: u32,
        size: u64,
        nlink: u64,
        sha256: String,
    },
    Symlink {
        dev: u64,
        ino: u64,
        target: PathBuf,
    },
    Directory {
        dev: u64,
        ino: u64,
        mode: u32,
        mtime: (i64, i64),
        ctime: (i64, i64),
    },
    Other {
        dev: u64,
        ino: u64,
        mode: u32,
    },
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn canary(path: &Path) -> Canary {
    let meta = fs::symlink_metadata(path).expect("canary fixture must exist");
    let ft = meta.file_type();
    if ft.is_symlink() {
        Canary::Symlink {
            dev: meta.dev(),
            ino: meta.ino(),
            target: fs::read_link(path).unwrap(),
        }
    } else if ft.is_dir() {
        Canary::Directory {
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    } else if ft.is_file() {
        let bytes = fs::read(path).unwrap();
        Canary::Regular {
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
            size: meta.size(),
            nlink: meta.nlink(),
            sha256: sha256_hex(&bytes),
        }
    } else {
        Canary::Other {
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
        }
    }
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Canary> {
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

fn walk(path: &Path, out: &mut BTreeMap<PathBuf, Canary>) {
    out.insert(path.to_path_buf(), canary(path));
    if fs::symlink_metadata(path).unwrap().file_type().is_dir() {
        let mut children: Vec<PathBuf> = fs::read_dir(path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        children.sort();
        for child in children {
            walk(&child, out);
        }
    }
}

/// Declare a fixture directory as a root. The path is canonicalised first, so
/// the test declares exactly what `DeclaredRoot::declare` requires.
fn declare(path: &Path) -> DeclaredRoot {
    DeclaredRoot::declare(&fs::canonicalize(path).unwrap()).unwrap()
}

fn stat_of(path: &Path) -> ffimzo_files::cleanup::MemberStat {
    member_stat(&fs::symlink_metadata(path).unwrap())
}

fn package(id: &str) -> Package {
    Package {
        id: id.into(),
        rules_version: "1".into(),
        provenance: "upstream application documentation".into(),
        licence: "MIT".into(),
    }
}

fn rules() -> RuleSet {
    RuleSet {
        packages: vec![package("tmp-cache")],
    }
}

/// Banner printed by every ignored end-to-end test, so a green `--ignored` run
/// is never mistaken for verified safety.
fn blocked_banner(what: &str) {
    eprintln!(
        "[BLOCKED wo37a] {what}: scanner/backend absent — this run asserts fail-closed only, NOT verified safety"
    );
}

// ---------------------------------------------------------------------------
// LIVE tests — the read-only policy, exercised now.
// ---------------------------------------------------------------------------

#[test]
fn root_authority_refuses_system_home_relative_and_dotdot_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let good = tmp.path().join("selected");
    fs::create_dir(&good).unwrap();
    // A plain, canonical, non-system directory is accepted.
    assert!(DeclaredRoot::declare(&fs::canonicalize(&good).unwrap()).is_ok());

    for refused in ["/", "/etc", "/home", "/usr", "/var"] {
        assert!(
            matches!(
                DeclaredRoot::declare(Path::new(refused)),
                Err(CleanupError::RootRefused(_))
            ),
            "{refused} must be refused"
        );
    }
    // $HOME and any ancestor of it.
    let home = PathBuf::from(std::env::var_os("HOME").unwrap());
    assert!(matches!(
        DeclaredRoot::declare(&home),
        Err(CleanupError::RootRefused(_))
    ));
    assert!(matches!(
        DeclaredRoot::declare(home.parent().unwrap()),
        Err(CleanupError::RootRefused(_))
    ));
    // `..` and relative paths.
    assert_eq!(
        DeclaredRoot::declare(Path::new("/tmp/../etc")).unwrap_err(),
        CleanupError::ParentTraversal
    );
    assert!(matches!(
        DeclaredRoot::declare(Path::new("relative/dir")),
        Err(CleanupError::RootRefused(_))
    ));
    // A root whose path traverses a symlink is not canonical.
    let link = tmp.path().join("link");
    symlink(&good, &link).unwrap();
    assert!(matches!(
        DeclaredRoot::declare(&link),
        Err(CleanupError::RootRefused(_))
    ));
}

#[test]
fn admit_rejects_outside_prefix_siblings_and_the_root_itself() {
    let tmp = tempfile::tempdir().unwrap();
    let root_dir = tmp.path().join("cache");
    let sibling = tmp.path().join("cache-old");
    let outside = tmp.path().join("other");
    for dir in [&root_dir, &sibling, &outside] {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("f"), b"x").unwrap();
    }
    let root = declare(&root_dir);
    let mut plan = Plan::empty(root);

    // Inside: accepted.
    plan.admit(
        &fs::canonicalize(root_dir.join("f")).unwrap(),
        stat_of(&root_dir.join("f")),
    )
    .unwrap();
    assert_eq!(plan.candidates().len(), 1);

    // Prefix sibling, the root itself and an unrelated directory: refused.
    assert_eq!(
        plan.admit(&sibling.join("f"), stat_of(&sibling.join("f")))
            .unwrap_err(),
        CleanupError::NotBeneathRoot
    );
    assert_eq!(
        plan.admit(root_dir.as_path(), stat_of(&root_dir))
            .unwrap_err(),
        CleanupError::NotBeneathRoot
    );
    assert_eq!(
        plan.admit(&outside.join("f"), stat_of(&outside.join("f")))
            .unwrap_err(),
        CleanupError::NotBeneathRoot
    );
    // `..` is refused before any containment reasoning.
    assert_eq!(
        plan.admit(
            &root_dir.join("..").join("other").join("f"),
            stat_of(&outside.join("f"))
        )
        .unwrap_err(),
        CleanupError::ParentTraversal
    );
    // A duplicate, and a child beneath an admitted directory, are refused.
    assert_eq!(
        plan.admit(
            &fs::canonicalize(root_dir.join("f")).unwrap(),
            stat_of(&root_dir.join("f"))
        )
        .unwrap_err(),
        CleanupError::OverlappingSelection
    );
    let sub = root_dir.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("g"), b"y").unwrap();
    plan.admit(&sub, stat_of(&sub)).unwrap();
    assert_eq!(
        plan.admit(&sub.join("g"), stat_of(&sub.join("g")))
            .unwrap_err(),
        CleanupError::OverlappingSelection
    );
}

#[test]
fn member_policy_refuses_symlinks_hardlinks_and_special_objects() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("tree");
    fs::create_dir(&dir).unwrap();

    let regular = dir.join("regular");
    fs::write(&regular, b"x").unwrap();
    assert_eq!(classify(&stat_of(&regular)), Ok(MemberKind::RegularFile));
    assert_eq!(classify(&stat_of(&dir)), Ok(MemberKind::Directory));

    // Live and dangling symlinks are both refused; neither is followed.
    let live = dir.join("live");
    symlink(&regular, &live).unwrap();
    assert_eq!(classify(&stat_of(&live)), Err(CleanupError::SymlinkRefused));
    let dangling = dir.join("dangling");
    symlink(dir.join("missing"), &dangling).unwrap();
    assert_eq!(
        classify(&stat_of(&dangling)),
        Err(CleanupError::SymlinkRefused)
    );

    // A regular file with nlink != 1 is refused in every mode.
    let first = dir.join("one");
    let second = dir.join("two");
    fs::write(&first, b"data").unwrap();
    fs::hard_link(&first, &second).unwrap();
    assert_eq!(
        classify(&stat_of(&first)),
        Err(CleanupError::HardLinkRefused)
    );

    // A FIFO is a special object.
    let fifo = dir.join("pipe");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();
    assert_eq!(
        classify(&stat_of(&fifo)),
        Err(CleanupError::SpecialObjectRefused)
    );
}

#[test]
fn identity_snapshot_compares_inode_not_existence() {
    // Positive control for the harness: a blind snapshot would pass every
    // end-to-end test. This proves the snapshot is sensitive to both a
    // create-then-delete (directory timestamps) and an inode replacement.
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("f"), b"payload").unwrap();
    let before = snapshot_tree(&tree);

    fs::write(tree.join("gone"), b"tmp").unwrap();
    fs::remove_file(tree.join("gone")).unwrap();
    assert_ne!(
        before,
        snapshot_tree(&tree),
        "create-then-delete must be visible in the directory mtime/ctime"
    );

    let before = snapshot_tree(&tree);
    // Replace the file with a *different inode* carrying identical bytes, while
    // the original still exists so the inode cannot be reused.
    fs::write(tree.join("replacement"), b"payload").unwrap();
    fs::remove_file(tree.join("f")).unwrap();
    fs::rename(tree.join("replacement"), tree.join("f")).unwrap();
    assert_ne!(
        before,
        snapshot_tree(&tree),
        "identical bytes at a different inode is a different object"
    );
}

#[test]
fn plan_staleness_is_detected_by_identity_not_existence() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("victim");
    fs::write(&file, b"AAAA").unwrap();
    let root = declare(tmp.path());

    // Unchanged plan: fresh.
    let mut plan = Plan::empty(root.clone());
    plan.admit(&file, stat_of(&file)).unwrap();
    assert_eq!(plan.verify_unchanged(), Ok(()));

    // Same size, different inode.
    fs::write(tmp.path().join("swap"), b"BBBB").unwrap();
    fs::remove_file(&file).unwrap();
    fs::rename(tmp.path().join("swap"), &file).unwrap();
    assert_eq!(plan.verify_unchanged(), Err(CleanupError::PlanStale));

    // Different size.
    fs::write(&file, b"CCCCCCCC").unwrap();
    let mut plan = Plan::empty(root.clone());
    plan.admit(&file, stat_of(&file)).unwrap();
    fs::write(&file, b"C").unwrap();
    assert_eq!(plan.verify_unchanged(), Err(CleanupError::PlanStale));

    // Different type (file replaced by a directory).
    fs::write(&file, b"DDDD").unwrap();
    let mut plan = Plan::empty(root.clone());
    plan.admit(&file, stat_of(&file)).unwrap();
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    assert_eq!(plan.verify_unchanged(), Err(CleanupError::PlanStale));

    // A new hard link changes nlink.
    let file = tmp.path().join("linked");
    fs::write(&file, b"EEEE").unwrap();
    let mut plan = Plan::empty(root);
    plan.admit(&file, stat_of(&file)).unwrap();
    fs::hard_link(&file, tmp.path().join("alias")).unwrap();
    assert_eq!(plan.verify_unchanged(), Err(CleanupError::PlanStale));
}

#[test]
fn parent_swapped_for_a_symlink_after_the_plan_invalidates_it() {
    // The deterministic race that does not need the destructor: freeze the plan,
    // then swap the parent directory for a symlink to an outside directory that
    // holds a same-named file. Identity re-check must refuse.
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("parent");
    let outside = tmp.path().join("outside");
    fs::create_dir(&parent).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(parent.join("f"), b"inside").unwrap();
    fs::write(outside.join("f"), b"CANARY").unwrap();

    let root = declare(tmp.path());
    let mut plan = Plan::empty(root);
    plan.admit(&parent.join("f"), stat_of(&parent.join("f")))
        .unwrap();
    assert_eq!(plan.verify_unchanged(), Ok(()));

    fs::rename(&parent, tmp.path().join("parent-saved")).unwrap();
    symlink(&outside, &parent).unwrap();
    assert_eq!(plan.verify_unchanged(), Err(CleanupError::PlanStale));
    assert_eq!(fs::read(outside.join("f")).unwrap(), b"CANARY");
}

#[test]
fn consent_token_is_bound_to_the_plan_and_the_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    fs::write(&a, b"a").unwrap();
    fs::write(&b, b"b").unwrap();
    let root = declare(tmp.path());
    let mut plan_a = Plan::empty(root.clone());
    plan_a.admit(&a, stat_of(&a)).unwrap();
    let mut plan_b = Plan::empty(root.clone());
    plan_b.admit(&b, stat_of(&b)).unwrap();

    let token = ConsentToken::grant_quarantine(&plan_a);
    assert!(token.authorises(&plan_a));
    assert!(!token.authorises(&plan_b));
    assert_eq!(token.mode(), ffimzo_files::cleanup::ApplyMode::Quarantine);

    // Editing the consented plan invalidates the token.
    let mut edited = plan_a.clone();
    edited.admit(&b, stat_of(&b)).unwrap();
    assert!(!token.authorises(&edited));

    // Unlink needs the root named explicitly.
    assert_eq!(
        ConsentToken::grant_unlink(&plan_a, "yes").unwrap_err(),
        CleanupError::IrreversibleConsentRequired
    );
    let unlink = ConsentToken::grant_unlink(&plan_a, &root.path().to_string_lossy()).unwrap();
    assert_eq!(unlink.mode(), ffimzo_files::cleanup::ApplyMode::Unlink);
}

#[test]
fn apply_refuses_without_a_matching_consent_token() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    fs::write(&a, b"a").unwrap();
    fs::write(&b, b"b").unwrap();
    let root = declare(tmp.path());
    let mut plan = Plan::empty(root.clone());
    plan.admit(&a, stat_of(&a)).unwrap();
    let mut other = Plan::empty(root);
    other.admit(&b, stat_of(&b)).unwrap();

    let before = snapshot_tree(tmp.path());
    let wrong = ConsentToken::grant_quarantine(&other);
    let mut log = Vec::new();
    assert_eq!(
        apply(&plan, &wrong, &mut log).unwrap_err(),
        CleanupError::NoConsent
    );
    assert_eq!(snapshot_tree(tmp.path()), before);
}

#[test]
fn cleanup_packages_need_provenance_and_a_licence() {
    let ok = RuleSet {
        packages: vec![package("browser-cache")],
    };
    assert_eq!(ok.validate(), Ok(()));
    let unlicensed = RuleSet {
        packages: vec![Package {
            id: "browser-cache".into(),
            rules_version: "1".into(),
            provenance: "upstream docs".into(),
            licence: "   ".into(),
        }],
    };
    assert!(unlicensed.validate().is_err());
}

#[test]
fn cleanup_media_caveat_is_shreds_caveat_verbatim() {
    assert_eq!(CLEANUP_CAVEAT, SHRED_CAVEAT);
    let lower = CLEANUP_CAVEAT.to_lowercase();
    for banned in [
        "military-grade",
        "unbreakable",
        "guaranteed erasure",
        "all traces removed",
        "secure",
    ] {
        assert!(!lower.contains(banned), "caveat must not claim {banned:?}");
    }
    assert!(lower.contains("not physical erasure"));
    assert!(lower.contains("not a security property"));
}

// ---------------------------------------------------------------------------
// IGNORED tests — the end-to-end acceptance suite for WO37b/WO37c.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "needs WO37b scanner; asserts fail-closed until then"]
fn c1_dry_run_writes_nothing() {
    // Expected safe behaviour (failure mode of the operation): scanning produces
    // a plan and mutates nothing — no content, name, mode, mtime or ctime change
    // anywhere in the tree, including directories (catches create-then-delete).
    blocked_banner("c1 dry-run no-op");
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir_all(tree.join("sub/empty")).unwrap();
    fs::write(tree.join("f"), b"data").unwrap();
    fs::write(tree.join("sub/zero"), b"").unwrap();
    symlink(tree.join("f"), tree.join("z-live")).unwrap();
    symlink(tree.join("missing"), tree.join("z-dangling")).unwrap();
    fs::hard_link(tree.join("f"), tree.join("h")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        tree.join("pipe"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();
    let root = declare(&tree);
    let before = snapshot_tree(&tree);
    let error = scan(&root, &rules()).unwrap_err();
    assert_eq!(error, CleanupError::Unimplemented);
    assert_eq!(
        snapshot_tree(&tree),
        before,
        "dry-run must change nothing, including directory mtime/ctime"
    );
}

#[test]
#[ignore = "needs WO37b scanner AND strace; SKIPPED if strace is absent"]
fn c1_dry_run_makes_no_successful_mutating_syscall() {
    // Expected safe behaviour: under strace, no mutating syscall succeeds during
    // a dry run. The scan runs in a child process so this process can trace it.
    if Command::new("strace").arg("-V").output().is_err() {
        eprintln!("SKIPPED: strace is not installed; the dry-run syscall claim is NOT verified");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("f"), b"x").unwrap();

    let log = tempfile::NamedTempFile::new().unwrap();
    let exe = std::env::current_exe().unwrap();
    let _ = Command::new("strace")
        .args([
            "-f",
            "-e",
            "trace=unlink,unlinkat,rename,renameat,renameat2,linkat,symlinkat,truncate,ftruncate,fchmodat,mkdir,mkdirat,rmdir,mknod,mknodat,openat",
            "-o",
        ])
        .arg(log.path())
        .arg(&exe)
        .args([
            "--exact",
            "c1_strace_helper_scan_only",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        // Scoped to the child only: a process-global set_var would leak the
        // fixture path into the sibling helper test.
        .env("FFIMZO_WO37A_STRACE_TREE", fs::canonicalize(&tree).unwrap())
        .output()
        .unwrap();

    let text = fs::read_to_string(log.path()).unwrap_or_default();
    // A missing or empty trace must not read as a pass.
    assert!(
        text.contains("openat("),
        "strace produced no trace of the child process; the dry-run syscall claim is NOT verified"
    );
    let mut offenders = Vec::new();
    for line in text.lines() {
        let mutating = [
            "unlink",
            "rename",
            "linkat",
            "symlinkat",
            "truncate",
            "ftruncate",
            "fchmodat",
            "mkdir",
            "rmdir",
            "mknod",
        ]
        .iter()
        .any(|m| line.contains(m));
        let wrote_open = line.contains("openat(")
            && ["O_CREAT", "O_WRONLY", "O_RDWR", "O_TRUNC"]
                .iter()
                .any(|f| line.contains(f));
        if (mutating || wrote_open) && !line.contains("= -1") {
            offenders.push(line.to_string());
        }
    }
    assert!(
        offenders.is_empty(),
        "mutating syscalls succeeded during a dry run: {offenders:#?}"
    );
    blocked_banner("c1 dry-run strace");
    let error = scan(&declare(&tree), &rules()).unwrap_err();
    assert_eq!(error, CleanupError::Unimplemented);
}

#[test]
#[ignore = "strace helper for c1_dry_run_makes_no_successful_mutating_syscall"]
fn c1_strace_helper_scan_only() {
    let Some(tree) = std::env::var_os("FFIMZO_WO37A_STRACE_TREE") else {
        eprintln!("SKIPPED: strace helper invoked outside its parent test");
        return;
    };
    let root = declare(Path::new(&tree));
    let _ = scan(&root, &rules());
}

#[test]
#[ignore = "needs WO37c destructive backend; asserts fail-closed until then"]
fn c2_outside_canary_is_untouched_by_apply() {
    // Expected safe behaviour: apply over a plan whose candidate sits beneath a
    // root never touches a canary outside the root; a plan edited after export to
    // name an outside path is re-validated and refused.
    blocked_banner("c2 outside canary");
    let tmp = tempfile::tempdir().unwrap();
    let selected = tmp.path().join("selected");
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("f"), b"inside").unwrap();
    let canary = tmp.path().join("canary");
    fs::write(&canary, b"OUTSIDE").unwrap();

    let root = declare(&selected);
    let mut plan = Plan::empty(root);
    plan.admit(&selected.join("f"), stat_of(&selected.join("f")))
        .unwrap();
    let consent = ConsentToken::grant_quarantine(&plan);
    let before = snapshot_tree(tmp.path());
    let error = apply(&plan, &consent, &mut Vec::new()).unwrap_err();
    assert_eq!(error, CleanupError::Unimplemented);
    assert_eq!(snapshot_tree(tmp.path()), before);
    assert_eq!(fs::read(&canary).unwrap(), b"OUTSIDE");
}

#[test]
fn c3_parent_swapped_for_a_symlink_between_plan_and_apply_is_refused() {
    // The deterministic race, asserted live: swapping a walking parent for a
    // symlink after the plan is frozen must make apply refuse by identity, and
    // the symlink target's canary must be byte-identical afterwards. The
    // gdb-held variant (a swap *during* deletion) additionally needs WO37c and is
    // recorded as blocked in docs/cleanup-safety-contract.md.
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("parent");
    let outside = tmp.path().join("outside");
    fs::create_dir(&parent).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(parent.join("f"), b"inside").unwrap();
    fs::write(outside.join("f"), b"CANARY").unwrap();

    let root = declare(&parent);
    let mut plan = Plan::empty(root);
    plan.admit(&parent.join("f"), stat_of(&parent.join("f")))
        .unwrap();
    let consent = ConsentToken::grant_quarantine(&plan);

    fs::rename(&parent, tmp.path().join("parent-saved")).unwrap();
    symlink(&outside, &parent).unwrap();
    // apply's read-only validation runs before the (absent) mutation and refuses.
    assert_eq!(
        apply(&plan, &consent, &mut Vec::new()).unwrap_err(),
        CleanupError::PlanStale
    );
    assert_eq!(fs::read(outside.join("f")).unwrap(), b"CANARY");
}

#[test]
#[ignore = "needs WO37c destructive backend; asserts fail-closed until then"]
fn c4_hard_link_to_an_outside_canary_is_never_overwritten() {
    // Expected safe behaviour: a candidate with nlink > 1 is refused, and the
    // content of the other name is never overwritten or truncated.
    blocked_banner("c4 hard link");
    let tmp = tempfile::tempdir().unwrap();
    let selected = tmp.path().join("selected");
    fs::create_dir(&selected).unwrap();
    let outside = tmp.path().join("outside");
    fs::write(&outside, b"CANARY").unwrap();
    let link = selected.join("alias");
    fs::hard_link(&outside, &link).unwrap();

    assert_eq!(
        classify(&stat_of(&link)),
        Err(CleanupError::HardLinkRefused)
    );
    let root = declare(&selected);
    let mut plan = Plan::empty(root);
    assert_eq!(
        plan.admit(&link, stat_of(&link)).unwrap_err(),
        CleanupError::HardLinkRefused
    );
    let error = scan(&plan.root().clone(), &rules()).unwrap_err();
    assert_eq!(error, CleanupError::Unimplemented);
    assert_eq!(fs::read(&outside).unwrap(), b"CANARY");
}

#[test]
#[ignore = "needs WO37c destructive backend; asserts fail-closed until then"]
fn c5_directory_raced_mid_walk_never_touches_new_files() {
    // Expected safe behaviour: files created after the plan are not deleted
    // (deletion is by planned (dev, ino), re-checked immediately before unlink),
    // and nothing outside the root changes.
    blocked_banner("c5 mid-walk race");
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("planned"), b"p").unwrap();
    let root = declare(&tree);
    let mut plan = Plan::empty(root);
    plan.admit(&tree.join("planned"), stat_of(&tree.join("planned")))
        .unwrap();

    // A file created after the plan must not be touched.
    fs::write(tree.join("arrived-after-plan"), b"new").unwrap();
    let consent = ConsentToken::grant_quarantine(&plan);
    let before_new = snapshot_tree(&tree.join("arrived-after-plan")).clone();
    let error = apply(&plan, &consent, &mut Vec::new()).unwrap_err();
    assert_eq!(error, CleanupError::Unimplemented);
    assert_eq!(
        snapshot_tree(&tree.join("arrived-after-plan")),
        before_new,
        "a post-plan file must survive"
    );
}

#[test]
#[ignore = "needs WO37c destructive backend; also needs a mount sandbox (unshare -rm) — record SKIP if unavailable"]
fn c6_nested_and_bind_mounts_are_refused() {
    // Expected safe behaviour: no cross-mount traversal. The harness must run
    // this under `unshare -rm` with a tmpfs mounted at R/m and a bind mount, and
    // assert MountBoundary. If the sandbox cannot provide a mount, the result is
    // SKIPPED, never PASS.
    blocked_banner("c6 mount boundary");
    let probe = Command::new("unshare").args(["-rm", "true"]).output();
    let available = probe.map(|o| o.status.success()).unwrap_or(false);
    if !available {
        eprintln!(
            "SKIPPED: unshare -rm unavailable — the mount-boundary claim is NOT verified and no mount claim may be made"
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("f"), b"x").unwrap();
    let error = scan(&declare(&tree), &rules()).unwrap_err();
    assert_eq!(error, CleanupError::Unimplemented);
}

#[test]
#[ignore = "needs WO37c destructive backend; asserts fail-closed until then"]
fn c7_trash_versus_unlink_modes_are_distinct() {
    // Expected safe behaviour: quarantine mode leaves a restorable item and a
    // valid manifest and never degrades to copy+delete across filesystems;
    // unlink mode needs the core consent token and is irreversible.
    blocked_banner("c7 trash vs unlink");
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("f"), b"x").unwrap();
    let root = declare(&tree);
    let mut plan = Plan::empty(root.clone());
    plan.admit(&tree.join("f"), stat_of(&tree.join("f")))
        .unwrap();

    // Unlink requires the root to be named; a bare acknowledgement is refused.
    assert_eq!(
        ConsentToken::grant_unlink(&plan, "yes").unwrap_err(),
        CleanupError::IrreversibleConsentRequired
    );
    let quarantine = Quarantine::new(root, tmp.path().join("quarantine"));
    assert_eq!(
        quarantine.restore(&mut Vec::new()).unwrap_err(),
        CleanupError::Unimplemented
    );
    assert_eq!(
        quarantine.purge(&mut Vec::new()).unwrap_err(),
        CleanupError::Unimplemented
    );
}

#[test]
#[ignore = "needs WO37c destructive backend; asserts fail-closed until then"]
fn c8_partial_failure_is_reconciled_against_the_journal() {
    // Expected safe behaviour: an EACCES part-way through the run yields a
    // non-zero result, the report names exactly what was and was not removed, and
    // the journal records an entry before each delete.
    blocked_banner("c8 partial failure");
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    let readable = tree.join("ok");
    let denied = tree.join("denied");
    fs::create_dir(&denied).unwrap();
    fs::write(&readable, b"x").unwrap();
    fs::write(denied.join("inner"), b"y").unwrap();
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();

    let root = declare(&tree);
    let mut plan = Plan::empty(root);
    plan.admit(&readable, stat_of(&readable)).unwrap();
    let consent = ConsentToken::grant_quarantine(&plan);
    let mut journal = Vec::new();
    let error = apply(&plan, &consent, &mut journal).unwrap_err();
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(error, CleanupError::Unimplemented);
    assert_eq!(fs::read(&readable).unwrap(), b"x");
    assert_eq!(fs::read(denied.join("inner")).unwrap(), b"y");
}

#[test]
#[ignore = "needs WO37c destructive backend; asserts fail-closed until then"]
fn c9_locked_disappearing_and_log_failures_fail_closed() {
    // Expected safe behaviour: a locked file, a file that vanished after the
    // plan, and a failed journal write each stop the run rather than being
    // silently counted as completed.
    blocked_banner("c9 locked/disappearing/log failure");
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    let file = tree.join("f");
    fs::write(&file, b"x").unwrap();
    let lock = fs::File::open(&file).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();

    let root = declare(&tree);
    let mut plan = Plan::empty(root);
    plan.admit(&file, stat_of(&file)).unwrap();
    let consent = ConsentToken::grant_quarantine(&plan);

    // A vanished candidate invalidates the plan.
    fs::remove_file(&file).unwrap();
    assert_eq!(plan.verify_unchanged(), Err(CleanupError::PlanStale));
    let error = apply(&plan, &consent, &mut Vec::new()).unwrap_err();
    assert_eq!(error, CleanupError::PlanStale);

    // A broken journal must not be able to start work.
    struct BrokenLog;
    impl std::io::Write for BrokenLog {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let file = tree.join("g");
    fs::write(&file, b"y").unwrap();
    let mut plan = Plan::empty(declare(&tree));
    plan.admit(&file, stat_of(&file)).unwrap();
    let consent = ConsentToken::grant_quarantine(&plan);
    assert!(apply(&plan, &consent, &mut BrokenLog).is_err());
    // A journal that cannot be written must not let the file be removed.
    assert_eq!(fs::read(&file).unwrap(), b"y");
}

#[test]
#[ignore = "needs WO37c destructive backend; asserts fail-closed until then"]
fn c10_quarantine_restore_refuses_unsafe_recovery() {
    // Expected safe behaviour once WO37c exists: restore into an occupied
    // original path is refused (no overwrite); a tampered quarantine manifest is
    // refused; a cross-device destination is refused with no copy+delete
    // fallback; a partial restore is reported as partial and an idempotent retry
    // is a no-op; purge is the only operation that frees the data and it never
    // degrades into an unlink of the original path.
    blocked_banner("c10 quarantine recovery");
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("f"), b"payload").unwrap();
    let manifest = tmp.path().join("manifest.json");
    let quarantine = Quarantine::new(declare(&source), manifest.clone());

    // Original path occupied: the fixture already holds the original.
    assert!(source.join("f").exists());
    // Tampered manifest: overwrite it with junk before asking for a restore.
    fs::write(&manifest, b"{}").unwrap();
    assert_eq!(
        quarantine.restore(&mut Vec::new()).unwrap_err(),
        CleanupError::Unimplemented
    );
    assert_eq!(
        quarantine.purge(&mut Vec::new()).unwrap_err(),
        CleanupError::Unimplemented
    );
    // No fallback unlink while the backend is absent.
    assert_eq!(fs::read(source.join("f")).unwrap(), b"payload");
}

#[test]
#[ignore = "needs WO37c destructive backend; asserts fail-closed until then"]
fn c11_disk_full_cancellation_and_kill_are_reconciled_against_the_journal() {
    // Expected safe behaviour once WO37c exists: an ENOSPC quarantine
    // destination fails the run without deleting the source and without a
    // fallback unlink; a cancellation stops between files and is reported as
    // cancelled (plus unknown for operations that cannot be reconciled); a
    // process kill is reconciled against the journal, where a `started` record
    // with no outcome is reported as unknown, never as completed.
    blocked_banner("c11 disk-full/cancel/kill");
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("f"), b"x").unwrap();
    let mut plan = Plan::empty(declare(&tree));
    plan.admit(&tree.join("f"), stat_of(&tree.join("f")))
        .unwrap();
    let consent = ConsentToken::grant_quarantine(&plan);

    let mut journal = Vec::new();
    let error = apply(&plan, &consent, &mut journal).unwrap_err();
    assert_eq!(error, CleanupError::Unimplemented);
    assert_eq!(fs::read(tree.join("f")).unwrap(), b"x");
}

#[test]
#[ignore = "positive control for the strace dry-run harness (must observe a deliberate mutation)"]
fn c1_strace_harness_positive_control() {
    // A harness that cannot see a mutation would pass every dry-run test. This
    // traces a child that *deliberately* creates a file and asserts the harness
    // reports it — the T4c-style control for the C1 strace claim.
    if Command::new("strace").arg("-V").output().is_err() {
        eprintln!("SKIPPED: strace is not installed; the harness control is NOT verified");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    let log = tempfile::NamedTempFile::new().unwrap();
    let exe = std::env::current_exe().unwrap();
    let _ = Command::new("strace")
        .args(["-f", "-e", "trace=openat", "-o"])
        .arg(log.path())
        .arg(&exe)
        .args([
            "--exact",
            "c1_strace_helper_mutates",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("FFIMZO_WO37A_STRACE_TREE", fs::canonicalize(&tree).unwrap())
        .output()
        .unwrap();
    let text = fs::read_to_string(log.path()).unwrap_or_default();
    let saw_create = text
        .lines()
        .any(|l| l.contains("openat(") && l.contains("O_CREAT") && !l.contains("= -1"));
    assert!(
        saw_create,
        "the strace harness failed to observe a deliberate file create: it is blind"
    );
    assert!(tree.join("deliberate").exists());
}

#[test]
#[ignore = "strace positive-control helper for c1_strace_harness_positive_control"]
fn c1_strace_helper_mutates() {
    let Some(tree) = std::env::var_os("FFIMZO_WO37A_STRACE_TREE") else {
        eprintln!("SKIPPED: strace helper invoked outside its parent test");
        return;
    };
    fs::write(Path::new(&tree).join("deliberate"), b"x").unwrap();
}
