//! Best-effort removal of a fallback temp file on catchable signals.
//!
//! Review finding F3: the decryptor streams plaintext into a temporary file and
//! only gives it the target name after the final tag verifies. On Linux the temp
//! file is created with `O_TMPFILE` and therefore has **no name to leak** — a
//! hard kill leaves nothing but a freed inode. Where the filesystem does not
//! support `O_TMPFILE`, the container layer falls back to a named temp inside a
//! private per-run directory and reports it through
//! [`ffimzo_files::TempWatcher`]; this module turns those reports into signal
//! handlers for `SIGINT`, `SIGTERM` and `SIGHUP`.
//!
//! `SIGKILL` cannot be caught, so a hard kill during a *fallback* run can still
//! leave the private directory behind. That limitation is stated in
//! `docs/security/03_file_format_v1.md` §8 and `SECURITY.md` rather than papered
//! over.
//!
//! # Why the pointers are leaked
//!
//! A signal handler may run at any instant, on any thread, so it must not take a
//! lock or free memory. The recorded paths are therefore leaked `CString`s whose
//! bytes never move, published through two atomics: the handler only ever does an
//! atomic swap plus `unlink(2)`/`rmdir(2)`, both of which are async-signal-safe.
//!
//! # Non-POSIX platforms
//!
//! `unlink(2)`/`rmdir(2)` and `std::os::unix` are POSIX-only. On a non-POSIX
//! target (Windows) the three entry points below are compiled as **no-ops** so
//! the CLI compiles unchanged; the container layer's fallback temp file is still
//! removed by its `Drop` when the process returns normally, but a *signal* during
//! a fallback run on Windows is not intercepted. That is a Windows-only residual
//! and is stated in the deliverable notes rather than hidden.

#[cfg(unix)]
use std::ffi::{c_char, CString};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::ptr;
#[cfg(unix)]
use std::sync::atomic::{AtomicPtr, Ordering};

#[cfg(unix)]
use ffimzo_files::TempEvent;

/// Fallback temp file to remove, or null when nothing is live.
#[cfg(unix)]
static TEMP_FILE: AtomicPtr<c_char> = AtomicPtr::new(ptr::null_mut());
/// The private per-run directory containing it, or null.
#[cfg(unix)]
static TEMP_DIR: AtomicPtr<c_char> = AtomicPtr::new(ptr::null_mut());

/// Forget both recorded paths.
#[cfg(unix)]
pub fn clear() {
    TEMP_FILE.store(ptr::null_mut(), Ordering::SeqCst);
    TEMP_DIR.store(ptr::null_mut(), Ordering::SeqCst);
}

/// Leak `path` as a NUL-terminated C string (never freed — see the module docs).
#[cfg(unix)]
fn leak_path(path: &Path) -> *mut c_char {
    use std::os::unix::ffi::OsStrExt;
    match CString::new(path.as_os_str().as_bytes()) {
        Ok(s) => s.into_raw(),
        // A path containing a NUL byte cannot be handed to unlink(2); refusing to
        // record it disables cleanup for this run rather than doing it wrongly.
        Err(_) => ptr::null_mut(),
    }
}

/// `ffimzo_files::TempWatcher` implementation: remember the fallback temp path
/// while it exists, forget it once it is gone.
#[cfg(unix)]
pub fn watch(event: TempEvent<'_>) {
    match event {
        TempEvent::Created { file, dir } => {
            TEMP_FILE.store(leak_path(file), Ordering::SeqCst);
            TEMP_DIR.store(leak_path(dir), Ordering::SeqCst);
        }
        TempEvent::Removed { .. } => clear(),
    }
}

/// Signal handler: remove a live fallback temp file/directory, then die of the
/// same signal with the default disposition restored.
#[cfg(unix)]
extern "C" fn handler(signal: libc::c_int) {
    // SAFETY: both loads are lock-free atomic swaps, `unlink(2)`/`rmdir(2)` are
    // async-signal-safe, and the pointed-to strings are never freed, so reading
    // them here cannot race with a free.
    unsafe {
        let file = TEMP_FILE.swap(ptr::null_mut(), Ordering::SeqCst);
        if !file.is_null() {
            libc::unlink(file);
        }
        let dir = TEMP_DIR.swap(ptr::null_mut(), Ordering::SeqCst);
        if !dir.is_null() {
            libc::rmdir(dir);
        }
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

/// Install the handlers. Idempotent, and cheap enough to call once per command.
#[cfg(unix)]
pub fn install() {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: `handler` has the C `sighandler_t` signature and does nothing
        // that is unsafe to do inside a signal handler.
        unsafe {
            libc::signal(signal, handler as *const () as libc::sighandler_t);
        }
    }
}

/// Non-POSIX no-op: see the module doc's "Non-POSIX platforms" section.
#[cfg(not(unix))]
pub fn clear() {}

/// Non-POSIX no-op: see the module doc's "Non-POSIX platforms" section.
#[cfg(not(unix))]
pub fn install() {}

/// Non-POSIX no-op: see the module doc's "Non-POSIX platforms" section.
#[cfg(not(unix))]
pub fn watch(_event: ffimzo_files::TempEvent<'_>) {}
