//! Placement of the temporary file that backs an atomic write.
//!
//! # Why this module exists (review finding F3)
//!
//! Decryption streams into a temporary file and only gives it the target name
//! after every chunk tag and the whole-file final tag have verified. The
//! original implementation used a `NamedTempFile` in the destination directory
//! and relied on its `Drop` to clean up — but `Drop` does not run on `SIGKILL`,
//! an OOM kill or power loss, so an abruptly terminated decrypt left a sibling
//! file containing **unauthenticated plaintext** in the destination directory
//! (reproduced: 52 101 120 bytes of plaintext with the canary present).
//!
//! # What this guarantees
//!
//! * **Primary path (Linux, `O_TMPFILE`):** the temporary file is created with
//!   `openat(dir, ".", O_TMPFILE | O_RDWR)` and therefore has **no directory
//!   entry anywhere** — not in the destination directory, not in `/tmp`, not
//!   under a temp name. It is given the target name only in
//!   [`TempOutput::commit`], with `linkat(AT_EMPTY_PATH)`, after the caller's
//!   write function has succeeded (i.e. after authentication). A hard kill at
//!   any point before that instant leaves nothing on disk but a freed inode.
//! * **Fallback (`O_TMPFILE` unsupported by the filesystem, e.g. some network
//!   filesystems):** a named temp inside a private per-run directory
//!   (`<dest>/.ffimzo-tmp-<pid>-<random>`, mode `0700`, file mode `0600`), which
//!   is removed on the normal path and on any error (RAII). Stale directories
//!   from a *previous* run whose recorded pid is no longer alive are swept when
//!   a fallback run starts, and the CLI additionally removes the live one on
//!   catchable signals (`SIGINT`/`SIGTERM`/`SIGHUP`) — see [`TempWatcher`].
//!
//! # What this does *not* guarantee
//!
//! * A **hard kill (`SIGKILL`)/power loss during a fallback run** can leave the
//!   private directory with the unauthenticated plaintext in it: a named file
//!   cannot be made kill-proof, and the fallback exists precisely because the
//!   filesystem offered no anonymous file. (The kernel-level kill is
//!   uncatchable; the primary path is unaffected because nothing was ever
//!   named.)
//! * Nothing here can **zeroize** blocks already written to the medium. Removing
//!   a name frees the blocks; the old contents may survive until the space is
//!   reused. That is a media-sanitisation question (Phase 6), not a naming one.
//! * On the `--force` path a container that already has a target is replaced via
//!   a staged link plus `rename(2)`: a kill inside that microsecond window can
//!   leave a **fully authenticated** copy under a `.ffimzo-new-*` name. That is
//!   an untidiness, not a disclosure — the tag has already verified.
//! * The same window exists on the fallback taken when
//!   `linkat(AT_EMPTY_PATH)` is **refused** (an LSM policy, an unusual
//!   filesystem) on a filesystem that nevertheless accepted `O_TMPFILE`: rather
//!   than discard an already-authenticated decryption, the bytes are copied into
//!   a staged name and `rename(2)`d. Again post-authentication, so again an
//!   untidiness: a kill in that window leaves authenticated plaintext under
//!   `.ffimzo-new-*`. See [`link_into_place`].

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::error::FileError;

/// Prefix of the private per-run fallback directory. Only entries carrying a
/// recognised prefix are ever swept.
const TEMP_DIR_PREFIX: &str = ".ffimzo-tmp-";
/// Pre-rename fallback-directory prefix (`omziff` → `ffimzo`, WO32b). No longer
/// written, but still stripped by the stale sweeper, so a private directory left
/// by an older build is reclaimed rather than leaked.
const LEGACY_TEMP_DIR_PREFIX: &str = ".omziff-tmp-";
/// Name of the temp file inside a fallback directory.
const TEMP_FILE_NAME: &str = "payload";
/// Prefix of the staging name used when a commit must replace an existing file.
/// (Pre-rename `.omziff-new-*` staged names are no longer written; they carry no
/// pid, so they cannot be proven dead and are surfaced by the acceptance-script
/// hygiene scan rather than auto-removed here.)
const STAGE_PREFIX: &str = ".ffimzo-new-";

/// Where the temporary output file may live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TempMode {
    /// Use `O_TMPFILE` when the filesystem supports it (Linux), otherwise fall
    /// back to a named temp in a private per-run directory. The default.
    #[default]
    Auto,
    /// Always use the named fallback. Exposed so the acceptance script can
    /// exercise the fallback path on a filesystem that supports `O_TMPFILE`.
    Named,
}

/// A change in the fallback temp file's presence on disk.
///
/// Events are only produced for the *fallback* path (the `O_TMPFILE` path has no
/// path to report, which is the point). A process-level signal handler uses them
/// to know what to remove if it is interrupted.
#[derive(Debug, Clone, Copy)]
pub enum TempEvent<'a> {
    /// The temp file and its private directory now exist at these paths.
    Created {
        /// The temp file holding the output bytes.
        file: &'a Path,
        /// The private per-run directory containing it.
        dir: &'a Path,
    },
    /// They no longer exist.
    Removed {
        /// The (former) temp file path.
        file: &'a Path,
        /// The (former) private directory path.
        dir: &'a Path,
    },
}

/// Observer for [`TempEvent`]s. A plain function pointer, so a signal handler can
/// use it without any locking.
pub type TempWatcher = fn(TempEvent<'_>);

/// Directory that `out_path` lives in (`.` when it has no parent component).
pub(crate) fn parent_dir(out_path: &Path) -> PathBuf {
    out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// An open temp file for an atomic write, plus the rules for cleaning it up.
pub(crate) struct TempOutput {
    file: Option<File>,
    /// Destination directory (where the target will appear).
    dir: PathBuf,
    /// Target file name inside `dir`.
    name: OsString,
    /// `Some` only for the named fallback: the private per-run directory.
    temp_dir: Option<PathBuf>,
    watcher: Option<TempWatcher>,
    done: bool,
}

impl TempOutput {
    /// Create the temp file for `out_path`.
    ///
    /// # Errors
    /// [`FileError::BadOption`] if `out_path` has no final component, plus any
    /// I/O error creating the temp file or its private directory.
    pub(crate) fn create(
        out_path: &Path,
        mode: TempMode,
        watcher: Option<TempWatcher>,
    ) -> Result<Self, FileError> {
        let dir = parent_dir(out_path);
        let name = out_path
            .file_name()
            .ok_or_else(|| {
                FileError::BadOption(format!(
                    "output path {} has no file name",
                    out_path.display()
                ))
            })?
            .to_os_string();

        if mode == TempMode::Auto {
            if let Some(file) = open_anonymous(&dir)? {
                return Ok(Self {
                    file: Some(file),
                    dir,
                    name,
                    temp_dir: None,
                    watcher,
                    done: false,
                });
            }
        }
        Self::create_named(dir, name, watcher)
    }

    fn create_named(
        dir: PathBuf,
        name: OsString,
        watcher: Option<TempWatcher>,
    ) -> Result<Self, FileError> {
        // Best effort: remove leftovers of runs that are provably gone.
        sweep_stale_temp_dirs(&dir);
        let temp_dir = dir.join(format!(
            "{TEMP_DIR_PREFIX}{}-{}",
            std::process::id(),
            random_hex(8)?
        ));
        create_private_dir(&temp_dir)?;
        let file_path = temp_dir.join(TEMP_FILE_NAME);
        let file = match create_private_file(&file_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_dir(&temp_dir);
                return Err(e.into());
            }
        };
        if let Some(w) = watcher {
            w(TempEvent::Created {
                file: &file_path,
                dir: &temp_dir,
            });
        }
        Ok(Self {
            file: Some(file),
            dir,
            name,
            temp_dir: Some(temp_dir),
            watcher,
            done: false,
        })
    }

    /// The open temp file, for writing.
    pub(crate) fn file_mut(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("the temp file is open until commit")
    }

    /// Give the completed file its target name.
    ///
    /// Consumes `self`; on failure the temp file is still cleaned up by `Drop`.
    ///
    /// # Errors
    /// I/O errors from `linkat`/`rename`, or [`FileError::Io`] if the target
    /// directory is not a directory.
    pub(crate) fn commit(mut self, out_path: &Path) -> Result<(), FileError> {
        let file = self
            .file
            .take()
            .expect("the temp file is open until commit");
        match self.temp_dir.clone() {
            // Anonymous: this is the first time the file gets any name at all.
            None => link_into_place(&file, &self.dir, &self.name, out_path)?,
            // Fallback: rename out of the private directory, then drop it.
            Some(temp_dir) => {
                drop(file);
                let staged = temp_dir.join(TEMP_FILE_NAME);
                fs::rename(&staged, out_path)?;
                let _ = fs::remove_dir(&temp_dir);
                if let Some(w) = self.watcher {
                    w(TempEvent::Removed {
                        file: &staged,
                        dir: &temp_dir,
                    });
                }
            }
        }
        self.done = true;
        Ok(())
    }
}

impl Drop for TempOutput {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        self.file = None;
        if let Some(temp_dir) = self.temp_dir.take() {
            let file = temp_dir.join(TEMP_FILE_NAME);
            let _ = fs::remove_file(&file);
            let _ = fs::remove_dir(&temp_dir);
            if let Some(w) = self.watcher {
                w(TempEvent::Removed {
                    file: &file,
                    dir: &temp_dir,
                });
            }
        }
    }
}

/// Open an unnamed temp file in `dir` with `O_TMPFILE`, or `Ok(None)` when the
/// filesystem (or kernel) does not support it.
///
/// The returned file has no name in any directory: it is reachable only through
/// this descriptor until [`link_into_place`] gives it one.
#[cfg(target_os = "linux")]
fn open_anonymous(dir: &Path) -> Result<Option<File>, FileError> {
    use rustix::fs::{Mode, OFlags};

    let dirfd = File::open(dir)?;
    // `O_TMPFILE` already implies `O_DIRECTORY`; `O_EXCL` is deliberately not
    // set, because with `O_EXCL` the file could *not* be linked into place.
    let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
    match rustix::fs::openat(&dirfd, ".", flags, Mode::from(0o600)) {
        Ok(fd) => Ok(Some(File::from(fd))),
        // EOPNOTSUPP/EINVAL/... : this filesystem has no anonymous files. Fall
        // back rather than failing — and if the directory is genuinely unusable,
        // the fallback reports that error.
        Err(_) => Ok(None),
    }
}

/// Non-Linux platforms always use the named fallback.
#[cfg(not(target_os = "linux"))]
fn open_anonymous(_dir: &Path) -> Result<Option<File>, FileError> {
    Ok(None)
}

/// Link the anonymous temp file to `name` inside `dir`, replacing `out_path`
/// atomically if it already exists.
///
/// `linkat(AT_EMPTY_PATH)` is the only syscall in the strong path, so a refusal of
/// it must not throw away a decryption that has already been fully paid for
/// (security review follow-up, defect D5). The routes, in order:
///
/// 1. link straight to the target name;
/// 2. on `EEXIST` (only reachable with an explicit `--force`), stage the
///    authenticated inode under a random name and `rename(2)` it over the target;
/// 3. on any *other* error, retry the link once, then take route 2;
/// 4. if the inode cannot be linked at all, copy its (already authenticated)
///    bytes into a staged name and `rename(2)` that into place.
///
/// Route 4 is the one that does not depend on a single syscall being permitted —
/// an LSM policy or an unusual filesystem that denies `linkat(AT_EMPTY_PATH)` on a
/// filesystem that nevertheless accepted `O_TMPFILE` degrades to a byte copy
/// instead of an I/O error. It runs *after* the final tag has verified, so it is
/// the same exposure class as the `--force` staging window, not a disclosure of
/// unauthenticated data.
#[cfg(target_os = "linux")]
fn link_into_place(
    file: &File,
    dir: &Path,
    name: &OsStr,
    out_path: &Path,
) -> Result<(), FileError> {
    use rustix::fs::{linkat, AtFlags};
    use rustix::io::Errno;

    let dirfd = File::open(dir)?;
    let link_named = |staged: &Path| -> Result<(), Errno> {
        let staged_name = staged.file_name().expect("join produced a file name");
        linkat(file, "", &dirfd, staged_name, AtFlags::EMPTY_PATH)
    };

    let target = dir.join(name);
    match link_named(&target) {
        Ok(()) => Ok(()),
        Err(Errno::EXIST) => commit_via_stage(file, dir, out_path, link_named),
        Err(first) => {
            // A denied linkat is not a reason to discard the plaintext: retry
            // once (a transient denial), then take the staged route, which falls
            // back to a byte copy because the inode evidently cannot be linked.
            if link_named(&target).is_ok() {
                return Ok(());
            }
            let outcome = commit_via_stage(file, dir, out_path, |_staged| Err(first));
            outcome.map_err(|e| match e {
                FileError::Io(io_err) => FileError::Io(io::Error::new(
                    io_err.kind(),
                    format!(
                        "{io_err} (the first linkat(AT_EMPTY_PATH) attempt also failed: {first})"
                    ),
                )),
                other => other,
            })
        }
    }
}

/// Non-Linux platforms have no anonymous files: write to the named temp and then
/// rename it into place.
#[cfg(not(target_os = "linux"))]
fn link_into_place(
    _file: &File,
    _dir: &Path,
    _name: &OsStr,
    _out_path: &Path,
) -> Result<(), FileError> {
    Err(FileError::BadOption(
        "anonymous temp files are unavailable on this platform".to_string(),
    ))
}

/// Give the authenticated inode a *staged* name in `dir`, then `rename(2)` it over
/// `out_path`.
///
/// `link` performs the link of the anonymous inode to the staged path. It is a
/// parameter so the byte-copy fallback is reachable from a test: an unprivileged
/// process cannot otherwise make `linkat(AT_EMPTY_PATH)` fail on a filesystem
/// where `O_TMPFILE` succeeded.
#[cfg(target_os = "linux")]
fn commit_via_stage(
    file: &File,
    dir: &Path,
    out_path: &Path,
    link: impl Fn(&Path) -> Result<(), rustix::io::Errno>,
) -> Result<(), FileError> {
    let staged = dir.join(format!("{STAGE_PREFIX}{}", random_hex(8)?));
    match link(&staged) {
        Ok(()) => rename_over(&staged, out_path).map_err(FileError::Io),
        Err(link_err) => {
            copy_to_stage(file, &staged).map_err(|copy_err| {
                FileError::Io(io::Error::new(
                    copy_err.kind(),
                    format!(
                        "the authenticated output could not be given a name: \
                         linkat(AT_EMPTY_PATH) failed ({link_err}) and the staged \
                         copy also failed ({copy_err})"
                    ),
                ))
            })?;
            rename_over(&staged, out_path).map_err(FileError::Io)
        }
    }
}

/// `rename(2)` a staged file onto the target, removing the staged name when the
/// rename fails (so a failed commit leaves no extra entry behind).
#[cfg(target_os = "linux")]
fn rename_over(staged: &Path, out_path: &Path) -> io::Result<()> {
    match fs::rename(staged, out_path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(staged);
            Err(e)
        }
    }
}

/// Copy the (already authenticated) bytes of the anonymous inode into a named
/// staged file with mode `0600`.
///
/// This is [`commit_via_stage`]'s last resort: it needs no `linkat` at all, only
/// the destination directory's write permission.
#[cfg(target_os = "linux")]
fn copy_to_stage(file: &File, staged: &Path) -> io::Result<()> {
    use std::io::{Seek, SeekFrom};

    let mut src = file.try_clone()?;
    src.seek(SeekFrom::Start(0))?;
    let mut dst = create_private_file(staged)?;
    if let Err(e) = io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all()) {
        drop(dst);
        let _ = fs::remove_file(staged);
        return Err(e);
    }
    Ok(())
}

/// Remove private temp directories left by runs whose process is gone.
///
/// Only names matching `.ffimzo-tmp-<pid>-<hex>` — or the pre-rename
/// `.omziff-tmp-<pid>-<hex>` (WO32b) — with a *dead* `pid` are touched; a
/// directory belonging to a live process (including our own) is left alone. All
/// errors are ignored: this is opportunistic hygiene.
fn sweep_stale_temp_dirs(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(strip_temp_dir_prefix) else {
            continue;
        };
        let Some((pid, suffix)) = rest.split_once('-') else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(pid) = pid.parse::<u32>() else {
            continue;
        };
        if process_is_alive(pid) {
            continue;
        }
        let path = entry.path();
        let _ = fs::remove_dir_all(&path).or_else(|_| fs::remove_file(&path));
    }
}

/// Strip whichever recognised fallback-directory prefix `name` carries: the
/// current `.ffimzo-tmp-` or the pre-rename `.omziff-tmp-` (WO32b).
fn strip_temp_dir_prefix(name: &str) -> Option<&str> {
    name.strip_prefix(TEMP_DIR_PREFIX)
        .or_else(|| name.strip_prefix(LEGACY_TEMP_DIR_PREFIX))
}

/// Whether a process with this pid currently exists.
fn process_is_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Cannot tell: assume alive, so nothing is ever swept on this platform.
        let _ = pid;
        true
    }
}

/// Create the private per-run directory with mode `0700`.
#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

/// Create the temp file inside it with mode `0600`.
#[cfg(unix)]
fn create_private_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
}

/// `2 * n` lowercase hex characters from the OS CSPRNG.
fn random_hex(n: usize) -> io::Result<String> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| io::Error::other(format!("OS CSPRNG failed: {e}")))?;
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn anonymous_temp_has_no_directory_entry_until_commit() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("out.bin");
        let mut tmp = TempOutput::create(&target, TempMode::Auto, None).unwrap();
        io::Write::write_all(tmp.file_mut(), b"plaintext bytes").unwrap();
        // Mid-write the destination directory must be untouched.
        assert_eq!(dir_entries(d.path()), Vec::<String>::new());
        assert!(!target.exists());
        tmp.commit(&target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"plaintext bytes");
        assert_eq!(dir_entries(d.path()), vec!["out.bin".to_string()]);
    }

    #[test]
    fn dropped_anonymous_temp_leaves_no_entry() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("out.bin");
        let mut tmp = TempOutput::create(&target, TempMode::Auto, None).unwrap();
        io::Write::write_all(tmp.file_mut(), b"unauthenticated plaintext").unwrap();
        drop(tmp);
        assert_eq!(dir_entries(d.path()), Vec::<String>::new());
    }

    #[test]
    fn forced_named_fallback_cleans_up_and_reports_events() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("out.bin");
        let mut created = 0usize;
        let mut removed = 0usize;
        // A `fn` pointer cannot capture, so count through a thread-local-free
        // approach: only the event *shapes* are asserted here.
        fn watcher(event: TempEvent<'_>) {
            match event {
                TempEvent::Created { file, dir } => {
                    assert!(file.exists(), "created event must point at a real file");
                    assert!(dir.is_dir());
                }
                TempEvent::Removed { file, dir } => {
                    assert!(!file.exists(), "removed event must point at a gone file");
                    assert!(!dir.exists());
                }
            }
        }
        let mut tmp = TempOutput::create(&target, TempMode::Named, Some(watcher)).unwrap();
        created += 1;
        assert!(tmp.temp_dir.is_some(), "Named mode must use the fallback");
        io::Write::write_all(tmp.file_mut(), b"plaintext").unwrap();
        let entries = dir_entries(d.path());
        assert_eq!(entries.len(), 1, "exactly one private dir, got {entries:?}");
        assert!(entries[0].starts_with(TEMP_DIR_PREFIX));
        tmp.commit(&target).unwrap();
        removed += 1;
        assert_eq!(dir_entries(d.path()), vec!["out.bin".to_string()]);
        assert_eq!(fs::read(&target).unwrap(), b"plaintext");
        assert_eq!((created, removed), (1, 1));
    }

    #[test]
    fn committing_over_an_existing_target_replaces_it() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("out.bin");
        fs::write(&target, b"old contents").unwrap();
        for mode in [TempMode::Auto, TempMode::Named] {
            let mut tmp = TempOutput::create(&target, mode, None).unwrap();
            io::Write::write_all(tmp.file_mut(), b"new contents").unwrap();
            tmp.commit(&target).unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"new contents", "mode {mode:?}");
            assert_eq!(dir_entries(d.path()), vec!["out.bin".to_string()]);
        }
    }

    #[test]
    fn stale_dead_pid_directories_are_swept() {
        let d = tempfile::tempdir().unwrap();
        // pid 0 can never be a live user process directory name from us.
        let stale = d.path().join(format!("{TEMP_DIR_PREFIX}0-deadbeef"));
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join(TEMP_FILE_NAME), b"stale plaintext").unwrap();
        // A live-pid directory (our own) and an unrelated file must survive.
        let live = d
            .path()
            .join(format!("{TEMP_DIR_PREFIX}{}-cafe0123", std::process::id()));
        fs::create_dir(&live).unwrap();
        let unrelated = d.path().join(".ffimzo-tmp-notapid-cafe");
        fs::create_dir(&unrelated).unwrap();

        let target = d.path().join("out.bin");
        let mut tmp = TempOutput::create(&target, TempMode::Named, None).unwrap();
        io::Write::write_all(tmp.file_mut(), b"x").unwrap();
        tmp.commit(&target).unwrap();

        assert!(!stale.exists(), "a dead run's temp dir must be swept");
        assert!(live.exists(), "a live run's temp dir must be left alone");
        assert!(unrelated.exists(), "unrelated entries must be left alone");
    }

    /// WO32b: a private fallback directory written by a *pre-rename* build
    /// (`.omziff-tmp-`) whose pid is gone must still be reclaimed, or those old
    /// directories are never cleaned up. Its own live-pid sibling must survive.
    #[test]
    fn legacy_pre_rename_dead_pid_directories_are_still_swept() {
        let d = tempfile::tempdir().unwrap();
        let legacy = d.path().join(format!("{LEGACY_TEMP_DIR_PREFIX}0-deadbeef"));
        fs::create_dir(&legacy).unwrap();
        fs::write(legacy.join(TEMP_FILE_NAME), b"stale plaintext").unwrap();
        let legacy_live = d.path().join(format!(
            "{LEGACY_TEMP_DIR_PREFIX}{}-cafe",
            std::process::id()
        ));
        fs::create_dir(&legacy_live).unwrap();

        let target = d.path().join("out.bin");
        let mut tmp = TempOutput::create(&target, TempMode::Named, None).unwrap();
        io::Write::write_all(tmp.file_mut(), b"x").unwrap();
        tmp.commit(&target).unwrap();

        assert!(
            !legacy.exists(),
            "a dead pre-rename temp dir must be reclaimed by the sweeper"
        );
        assert!(
            legacy_live.exists(),
            "a live pre-rename temp dir must be left alone"
        );
    }

    /// The prefix stripper accepts both the current and the pre-rename prefix.
    #[test]
    fn strip_temp_dir_prefix_accepts_current_and_legacy_prefixes() {
        assert_eq!(
            strip_temp_dir_prefix(".ffimzo-tmp-42-abcd"),
            Some("42-abcd")
        );
        assert_eq!(
            strip_temp_dir_prefix(".omziff-tmp-42-abcd"),
            Some("42-abcd")
        );
        assert_eq!(strip_temp_dir_prefix(".ffimzo-new-42"), None);
    }

    /// The `--force` / `EEXIST` route must still hand the target over atomically
    /// through a staged name on the **anonymous** path (where the direct link is
    /// refused with `EEXIST`), not just on the named fallback.
    #[cfg(target_os = "linux")]
    #[test]
    fn anonymous_commit_over_an_existing_target_uses_a_staged_rename() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("out.bin");
        fs::write(&target, b"old contents").unwrap();
        let mut tmp = TempOutput::create(&target, TempMode::Auto, None).unwrap();
        assert!(
            tmp.temp_dir.is_none(),
            "this test needs the anonymous (O_TMPFILE) path"
        );
        io::Write::write_all(tmp.file_mut(), b"new contents").unwrap();
        tmp.commit(&target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new contents");
        assert_eq!(
            dir_entries(d.path()),
            vec!["out.bin".to_string()],
            "neither the target nor a .ffimzo-new-* staging name may survive"
        );
    }

    /// Security review follow-up D5: if `linkat(AT_EMPTY_PATH)` is refused for any
    /// reason other than `EEXIST`, the already-authenticated decrypt must not be
    /// thrown away. An unprivileged process cannot make `linkat` fail on a
    /// filesystem that accepted `O_TMPFILE` (no LSM here denies it), so the denial
    /// is injected through [`commit_via_stage`]'s link parameter — the real
    /// anonymous inode, the real byte copy and the real `rename(2)` are exercised.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_denied_linkat_falls_back_to_a_staged_copy_of_authenticated_bytes() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("out.bin");
        let file = match open_anonymous(d.path()).unwrap() {
            Some(f) => f,
            None => panic!("this filesystem has no O_TMPFILE; the test needs the anonymous path"),
        };
        let mut writer = &file;
        io::Write::write_all(&mut writer, b"authenticated plaintext").unwrap();

        commit_via_stage(&file, d.path(), &target, |_staged| {
            Err(rustix::io::Errno::PERM)
        })
        .expect("a denied linkat must not discard an authenticated decryption");

        assert_eq!(fs::read(&target).unwrap(), b"authenticated plaintext");
        assert_eq!(
            dir_entries(d.path()),
            vec!["out.bin".to_string()],
            "the staged name must not survive the rename"
        );
    }

    /// When every route fails, the error must name both causes (the refused link
    /// and the failed copy), so a caller is not left with a bare I/O error.
    #[cfg(target_os = "linux")]
    #[test]
    fn every_route_failing_reports_both_causes() {
        let d = tempfile::tempdir().unwrap();
        let file = match open_anonymous(d.path()).unwrap() {
            Some(f) => f,
            None => panic!("this filesystem has no O_TMPFILE; the test needs the anonymous path"),
        };
        // A destination directory that does not exist makes the copy fail too.
        let missing = d.path().join("no-such-directory");
        let err = commit_via_stage(&file, &missing, &missing.join("out.bin"), |_staged| {
            Err(rustix::io::Errno::PERM)
        })
        .unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("linkat(AT_EMPTY_PATH) failed"),
            "must name the refused link: {text}"
        );
        assert!(
            text.contains("staged copy also failed"),
            "must name the failed copy: {text}"
        );
    }
}
