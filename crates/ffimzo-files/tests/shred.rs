//! Destructive opt-ins are confined to disposable temp directories. All Options
//! start in dry-run. Logical-byte tests are NOT media-sanitisation experiments.
#![cfg(target_os = "linux")]

use ffimzo_files::shred::{run, Options, Summary};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn execute(paths: &[PathBuf], opts: &Options) -> (Summary, String) {
    let mut log = Vec::new();
    let summary = run(paths, opts, &mut log).unwrap();
    (summary, String::from_utf8(log).unwrap())
}

fn destructive(opts: &mut Options) {
    opts.dry_run = false;
    opts.confirmed = true;
}

#[test]
fn dry_run_preserves_content_names_and_metadata_even_with_yes() {
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    let path = tree.join("file");
    fs::write(&path, b"canary").unwrap();
    // Force old atime so an accidental read_dir without NOATIME is observable.
    File::open(&tree)
        .unwrap()
        .set_times(fs::FileTimes::new().set_accessed(std::time::UNIX_EPOCH))
        .unwrap();
    let before_dir = fs::metadata(&tree).unwrap();
    let before = fs::metadata(&path).unwrap();
    let mut opts = Options::new(tmp.path().into());
    assert!(opts.dry_run);
    assert_eq!(opts.passes, 1);
    opts.confirmed = true;
    opts.recursive = true;
    opts.overwrite = true;
    opts.verify = true;
    opts.truncate = true;
    let (summary, log) = execute(std::slice::from_ref(&tree), &opts);
    assert_eq!(summary.planned, 2);
    assert_eq!(summary.deleted, 0);
    assert_eq!(summary.failed, 0);
    let after = fs::metadata(&path).unwrap();
    let after_dir = fs::metadata(&tree).unwrap();
    for (a, b) in [(before, after), (before_dir, after_dir)] {
        assert_eq!(
            (a.ino(), a.len(), a.mode(), a.nlink()),
            (b.ino(), b.len(), b.mode(), b.nlink())
        );
        assert_eq!(
            (
                a.atime(),
                a.atime_nsec(),
                a.mtime(),
                a.mtime_nsec(),
                a.ctime(),
                a.ctime_nsec()
            ),
            (
                b.atime(),
                b.atime_nsec(),
                b.mtime(),
                b.mtime_nsec(),
                b.ctime(),
                b.ctime_nsec()
            )
        );
    }
    assert_eq!(fs::read(&path).unwrap(), b"canary");
    assert_eq!(log.matches("\"outcome\":\"would_delete\"").count(), 2);
    assert!(log.contains("\"passes_requested\":1"));
    assert!(log.contains("\"media\":"));
}

#[test]
fn confirmation_is_required_by_library() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("file");
    fs::write(&path, b"keep").unwrap();
    let mut opts = Options::new(tmp.path().into());
    opts.dry_run = false;
    let err = run(std::slice::from_ref(&path), &opts, &mut Vec::new()).unwrap_err();
    assert!(err.to_string().contains("--yes"));
    assert_eq!(fs::read(path).unwrap(), b"keep");
}

#[test]
fn deny_list_root_boundary_and_custom_denies() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = Options::new(tmp.path().into());
    for target in [
        "/",
        "/home",
        "/dev",
        "/proc",
        "/sys",
        "/boot",
        "/etc/passwd",
        "/usr",
        "/dev/null",
    ] {
        let (summary, log) = execute(&[target.into()], &opts);
        assert_eq!(summary.failed, 1, "{target}");
        assert!(log.contains("protected/denied"));
    }
    let (summary, _) = execute(&[tmp.path().into()], &opts);
    assert_eq!(summary.failed, 1);
    let outside = tempfile::tempdir().unwrap();
    let canary = outside.path().join("canary");
    fs::write(&canary, b"keep").unwrap();
    let (summary, _) = execute(std::slice::from_ref(&canary), &opts);
    assert_eq!(summary.failed, 1);
    assert_eq!(fs::read(canary).unwrap(), b"keep");
    let mut opts = opts;
    let deny = tmp.path().join("private");
    fs::create_dir(&deny).unwrap();
    let child = deny.join("child");
    fs::write(&child, b"keep").unwrap();
    opts.deny.push(deny);
    destructive(&mut opts);
    assert_eq!(execute(std::slice::from_ref(&child), &opts).0.failed, 1);
    assert!(child.exists());
}

#[test]
fn symlink_and_canonical_parent_alias_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    fs::create_dir(&real).unwrap();
    let child = real.join("child");
    fs::write(&child, b"keep").unwrap();
    let alias = tmp.path().join("alias");
    symlink(&real, &alias).unwrap();
    let mut opts = Options::new(tmp.path().into());
    destructive(&mut opts);
    let (summary, log) = execute(std::slice::from_ref(&alias), &opts);
    assert_eq!(summary.failed, 1);
    assert!(log.contains("symlink refused"));
    let (summary, log) = execute(&[alias.join("child")], &opts);
    assert_eq!(summary.failed, 1);
    assert!(log.contains("canonical parent differs"));
    assert_eq!(fs::read(child).unwrap(), b"keep");
    opts.allowed_root = alias;
    assert!(run(&[real.join("child")], &opts, &mut Vec::new()).is_err());
}

#[test]
fn hard_link_refused_in_normal_and_overwrite_modes() {
    let tmp = tempfile::tempdir().unwrap();
    let first = tmp.path().join("one");
    let second = tmp.path().join("two");
    fs::write(&first, b"keep").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let mut opts = Options::new(tmp.path().into());
    destructive(&mut opts);
    for overwrite in [false, true] {
        opts.overwrite = overwrite;
        let (summary, log) = execute(std::slice::from_ref(&first), &opts);
        assert_eq!(summary.failed, 1);
        assert!(log.contains("hard link refused"));
        assert_eq!(fs::read(&first).unwrap(), b"keep");
        assert_eq!(fs::read(&second).unwrap(), b"keep");
    }
}

#[test]
fn no_link_is_followed_outside_selected_tree_canary_survives() {
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("selected");
    let outside = tmp.path().join("unselected");
    fs::create_dir(&tree).unwrap();
    fs::create_dir(&outside).unwrap();
    let canary = outside.join("canary");
    fs::write(&canary, b"OUTSIDE-CANARY").unwrap();
    let safe = tree.join("a-regular");
    fs::write(&safe, b"inside").unwrap();
    symlink(&outside, tree.join("z-link")).unwrap();
    let mut opts = Options::new(tmp.path().into());
    opts.recursive = true;
    opts.overwrite = true;
    destructive(&mut opts);
    let (summary, log) = execute(std::slice::from_ref(&tree), &opts);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.deleted, 0); // whole subtree preflight, not partial deletion
    assert!(log.contains("z-link"));
    assert_eq!(fs::read(&canary).unwrap(), b"OUTSIDE-CANARY");
    assert_eq!(fs::read(&safe).unwrap(), b"inside");
    assert!(tree.join("z-link").is_symlink());
}

#[test]
fn batch_of_seven_files_normal_deletion_and_independent_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let mut files = Vec::new();
    for i in 0..7 {
        let file = tmp.path().join(format!("file-{i}"));
        fs::write(&file, b"data").unwrap();
        files.push(file);
    }
    let opts = Options::new(tmp.path().into());
    let (summary, _) = execute(&files, &opts);
    assert_eq!(summary.planned, 7);
    assert!(files.iter().all(|f| f.exists()));
    let mut opts = opts;
    destructive(&mut opts);
    files.insert(0, tmp.path().join("missing"));
    let (summary, log) = execute(&files, &opts);
    assert_eq!(summary.deleted, 7);
    assert_eq!(summary.failed, 1);
    assert_eq!(log.matches("\"outcome\":\"deleted\"").count(), 7);
    assert!(files.iter().all(|f| !f.exists()));
}

#[test]
fn recursive_clean_tree_and_directory_opt_in() {
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir_all(tree.join("sub/empty")).unwrap();
    fs::write(tree.join("file"), b"data").unwrap();
    fs::write(tree.join("sub/zero"), b"").unwrap();
    let mut opts = Options::new(tmp.path().into());
    assert_eq!(execute(std::slice::from_ref(&tree), &opts).0.failed, 1);
    opts.recursive = true;
    assert_eq!(execute(std::slice::from_ref(&tree), &opts).0.planned, 5);
    destructive(&mut opts);
    opts.overwrite = true;
    opts.verify = true;
    let (summary, log) = execute(std::slice::from_ref(&tree), &opts);
    assert_eq!(summary.deleted, 5, "{log}");
    assert_eq!(summary.failed, 0);
    assert!(!tree.exists());
}

#[test]
fn overwrite_verify_truncate_logs_actual_progress() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("known");
    fs::write(&path, b"plaintext".repeat(20000)).unwrap();
    let observer = File::open(&path).unwrap();
    let mut opts = Options::new(tmp.path().into());
    destructive(&mut opts);
    opts.overwrite = true;
    opts.verify = true;
    opts.truncate = true;
    opts.passes = 2;
    let (summary, log) = execute(std::slice::from_ref(&path), &opts);
    assert_eq!(summary.deleted, 1, "{log}");
    assert!(log.contains("\"passes_completed\":2"));
    assert!(log.contains("\"verified\":true"));
    assert!(log.contains("\"truncated\":true"));
    assert!(log.contains("\"unlinked\":true"));
    assert_eq!(observer.metadata().unwrap().len(), 0);
    assert!(!path.exists());
}

#[test]
fn permission_denied_reports_error_without_unlink() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("readonly");
    fs::write(&path, b"keep").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    // This suite is intentionally run as an ordinary user, not root.
    assert!(
        fs::OpenOptions::new().write(true).open(&path).is_err(),
        "permission test requires unprivileged runner"
    );
    let mut opts = Options::new(tmp.path().into());
    destructive(&mut opts);
    opts.overwrite = true;
    let (summary, log) = execute(std::slice::from_ref(&path), &opts);
    assert_eq!(summary.failed, 1);
    assert!(
        log.contains("Permission denied") || log.contains("permission denied"),
        "{log}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"keep");
    let dir = tmp.path().join("inaccessible");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("file"), b"keep").unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    opts.recursive = true;
    let result = execute(std::slice::from_ref(&dir), &opts);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(result.0.failed, 1);
    assert_eq!(fs::read(dir.join("file")).unwrap(), b"keep");
}

#[test]
fn locked_file_reports_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("locked");
    fs::write(&path, b"keep").unwrap();
    let lock = File::open(&path).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let mut opts = Options::new(tmp.path().into());
    destructive(&mut opts);
    let (summary, log) = execute(std::slice::from_ref(&path), &opts);
    assert_eq!(summary.failed, 1);
    assert!(log.contains("advisory flock"), "{log}");
    assert_eq!(fs::read(path).unwrap(), b"keep");
}

#[test]
fn special_fifo_refused_without_blocking_or_deleting_siblings() {
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("file"), b"keep").unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        tree.join("pipe"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();
    let mut opts = Options::new(tmp.path().into());
    opts.recursive = true;
    destructive(&mut opts);
    let (summary, log) = execute(std::slice::from_ref(&tree), &opts);
    assert_eq!(summary.failed, 1);
    assert!(log.contains("special file/device/socket/FIFO"));
    assert_eq!(fs::read(tree.join("file")).unwrap(), b"keep");
}

#[test]
fn overlapping_selections_and_bad_options_never_start() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("file");
    fs::write(&path, b"keep").unwrap();
    let mut opts = Options::new(tmp.path().into());
    assert!(run(&[path.clone(), path.clone()], &opts, &mut Vec::new()).is_err());
    assert!(run(&[tmp.path().into(), path.clone()], &opts, &mut Vec::new()).is_err());
    for passes in [0, 33] {
        opts.passes = passes;
        assert!(run(std::slice::from_ref(&path), &opts, &mut Vec::new()).is_err());
    }
    opts.passes = 1;
    opts.verify = true;
    assert!(run(std::slice::from_ref(&path), &opts, &mut Vec::new()).is_err());
    assert_eq!(fs::read(path).unwrap(), b"keep");
}

struct BrokenLog;
impl Write for BrokenLog {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn log_failure_prevents_destructive_action() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("file");
    fs::write(&path, b"keep").unwrap();
    let mut opts = Options::new(tmp.path().into());
    destructive(&mut opts);
    assert!(run(std::slice::from_ref(&path), &opts, &mut BrokenLog).is_err());
    assert_eq!(fs::read(path).unwrap(), b"keep");
}

struct SwapParentOnFlush<'a> {
    parent: &'a Path,
    outside: &'a Path,
    swapped: bool,
}
impl Write for SwapParentOnFlush<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if !self.swapped {
            fs::rename(self.parent, self.parent.with_extension("saved"))?;
            symlink(self.outside, self.parent)?;
            self.swapped = true;
        }
        Ok(())
    }
}

#[test]
fn parent_symlink_swap_after_preflight_cannot_reach_outside_canary() {
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("selected");
    let outside = tmp.path().join("outside");
    fs::create_dir(&tree).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(tree.join("file"), b"inside").unwrap();
    fs::write(outside.join("file"), b"CANARY").unwrap();
    let mut opts = Options::new(tmp.path().into());
    destructive(&mut opts);
    opts.overwrite = true;
    let mut hook = SwapParentOnFlush {
        parent: &tree,
        outside: &outside,
        swapped: false,
    };
    let summary = run(&[tree.join("file")], &opts, &mut hook).unwrap();
    assert!(hook.swapped);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.deleted, 0);
    assert_eq!(fs::read(outside.join("file")).unwrap(), b"CANARY");
    assert_eq!(
        fs::read(tree.with_extension("saved").join("file")).unwrap(),
        b"inside"
    );
}
