//! UI-independent logic for the ffimzo desktop GUI.
//!
//! Everything in this module is deliberately **free of any egui/eframe type**, so
//! the tunable, security-relevant parts (theme selection and system-theme
//! detection, cooperative cancellation, progress accounting, the background job
//! runners that drive the real cores, and the recent-operations store) can be
//! unit-tested headlessly by the default `cargo test`. The rendering code in
//! [`crate::app`] only reads this state.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ffimzo_core::{CipherId, KdfCostLimits, KdfId, DEFAULT_CHUNK_SIZE};
use ffimzo_crypto::Argon2Params;
use ffimzo_files::randbytes::{self as rb, OutputEncoding};
use ffimzo_files::{
    encrypt_reader_to_path, hash_reader, info, DecryptOptions, EncryptOptions, FileError,
    HashAlgorithm, TempMode,
};
use ffimzo_pgp::{decrypt_text, describe_public_key, encrypt_text, Headers, KeyInfo, PgpError};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Theme selection and system-theme detection
// ---------------------------------------------------------------------------

/// The user's theme choice.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum Theme {
    /// Follow the detected system preference (falling back to dark).
    #[default]
    System,
    /// Force dark.
    Dark,
    /// Force light.
    Light,
}

impl Theme {
    /// All variants, in menu order.
    pub const ALL: [Theme; 3] = [Theme::System, Theme::Dark, Theme::Light];

    /// Menu label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Theme::System => "System",
            Theme::Dark => "Dark",
            Theme::Light => "Light",
        }
    }

    /// The concrete theme to render, given the detected system preference.
    ///
    /// `System` falls back to dark when the platform reports nothing, which is
    /// the sensible default for a security tool.
    #[must_use]
    pub fn resolve(self, system: Option<Resolved>) -> Resolved {
        match self {
            Theme::Dark => Resolved::Dark,
            Theme::Light => Resolved::Light,
            Theme::System => system.unwrap_or(Resolved::Dark),
        }
    }
}

/// A concrete, resolved theme.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Resolved {
    /// Dark theme.
    Dark,
    /// Light theme.
    Light,
}

impl Resolved {
    /// Label for the UI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Resolved::Dark => "dark",
            Resolved::Light => "light",
        }
    }
}

/// The outcome of probing the desktop for its colour-scheme preference, plus the
/// mechanism that produced it — so the UI can *show* the detected value instead
/// of merely asserting that detection works.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemTheme {
    /// The detected preference, if the desktop reports one.
    pub value: Option<Resolved>,
    /// Human-readable description of the mechanism and the raw value it read.
    pub source: String,
}

impl SystemTheme {
    /// One-line description for the Settings pane.
    #[must_use]
    pub fn describe(&self) -> String {
        match self.value {
            Some(r) => format!("system preference: {} — {}", r.label(), self.source),
            None => format!("system preference: not reported — {}", self.source),
        }
    }
}

/// Detect the desktop colour-scheme preference via the freedesktop/GTK
/// convention: `gsettings get org.gnome.desktop.interface color-scheme`.
///
/// The raw value is reported verbatim in [`SystemTheme::source`]. `prefer-dark`
/// and `prefer-light` are honoured; anything else (`'default'`, a missing
/// `gsettings`, a missing schema) is reported as "no preference". This never
/// panics and never blocks: a missing tool simply yields `value: None`.
#[must_use]
pub fn detect_system_theme() -> SystemTheme {
    let out = Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "color-scheme"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let raw = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let value = if raw.contains("prefer-dark") {
                Some(Resolved::Dark)
            } else if raw.contains("prefer-light") {
                Some(Resolved::Light)
            } else {
                None
            };
            SystemTheme {
                value,
                source: format!("gsettings org.gnome.desktop.interface color-scheme = {raw}"),
            }
        }
        Ok(o) => SystemTheme {
            value: None,
            source: format!(
                "gsettings exited with {} (no colour-scheme preference available)",
                o.status
            ),
        },
        Err(e) => SystemTheme {
            value: None,
            source: format!("gsettings unavailable ({e}); using the built-in default"),
        },
    }
}

// ---------------------------------------------------------------------------
// Cooperative cancellation and progress
// ---------------------------------------------------------------------------

/// Shared cancellation flag and byte-progress counters.
///
/// Cloning is cheap and shares the same underlying state; the UI holds one clone
/// and the worker thread the other.
#[derive(Clone, Default)]
pub struct JobControl {
    inner: Arc<JobState>,
}

#[derive(Default)]
struct JobState {
    cancelled: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
}

impl JobControl {
    /// A fresh, un-cancelled control with no known total.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation. A worker's [`CancelReader`] observes this on its
    /// next read and returns a non-`Interrupted` I/O error (see [`CancelReader`]).
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Set the total number of bytes the operation will process (0 = unknown).
    pub fn set_total(&self, total: u64) {
        self.inner.total.store(total, Ordering::SeqCst);
    }

    /// Record `n` more bytes processed.
    pub fn add_done(&self, n: u64) {
        self.inner.done.fetch_add(n, Ordering::SeqCst);
    }

    /// Bytes processed so far.
    #[must_use]
    pub fn done(&self) -> u64 {
        self.inner.done.load(Ordering::SeqCst)
    }

    /// Total bytes, or 0 when unknown.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.inner.total.load(Ordering::SeqCst)
    }

    /// Progress as a fraction in `0.0..=1.0`, or `None` when the total is unknown.
    #[must_use]
    pub fn fraction(&self) -> Option<f32> {
        let total = self.total();
        if total == 0 {
            return None;
        }
        let done = self.done().min(total);
        Some(done as f32 / total as f32)
    }

    /// Wrap a reader so reads are counted and cancellation is honoured between
    /// read calls. This is the mechanism by which a cancel actually stops work:
    /// it makes the underlying core call return an I/O error, which the atomic
    /// write path turns into a dropped temp file and **no output at all**.
    pub fn reader<R>(&self, inner: R) -> CancelReader<R> {
        CancelReader {
            inner,
            ctl: self.clone(),
        }
    }
}

/// A [`Read`] adapter that counts bytes and checks a [`JobControl`] before each
/// read.
pub struct CancelReader<R> {
    inner: R,
    ctl: JobControl,
}

impl<R: Read> Read for CancelReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ctl.is_cancelled() {
            // NOTE: this must NOT be `ErrorKind::Interrupted`. `Read::read_exact`
            // (and `read_to_end`) explicitly *retry* on `Interrupted`, so a
            // cancelled operation using `read_exact` would spin forever instead of
            // stopping. `Other` propagates out of `read_exact` and reaches the
            // core's atomic-write path, which drops the temp file.
            // `io::Error::other` is exactly `ErrorKind::Other`, written the way
            // clippy (1.99) asks for; the kind is what matters to the check below.
            return Err(io::Error::other("ffimzo: operation cancelled by the user"));
        }
        let n = self.inner.read(buf)?;
        self.ctl.add_done(n as u64);
        Ok(n)
    }
}

// ---------------------------------------------------------------------------
// Operations, outcomes, recent-operations store
// ---------------------------------------------------------------------------

/// The kinds of operation the GUI runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Encrypt a file.
    Encrypt,
    /// Decrypt a container.
    Decrypt,
    /// Hash a file.
    Hash,
    /// Generate a password.
    Genpass,
    /// Shred (dry-run or destructive).
    Shred,
    /// Split a file into a manifest + parts.
    Split,
    /// Merge a manifest + parts back into a file.
    Merge,
    /// Append files to a target, verify the chain, or extract from it.
    Append,
    /// Generate decoy filler files (obfuscation only).
    Decoy,
    /// Generate random bytes from the OS CSPRNG (the CLI's `randbytes`).
    Randbytes,
    /// Encrypt pasted plaintext to an ASCII-armored public key (the PGP pane).
    PgpEncrypt,
    /// Decrypt an armored PGP message with a secret key (the PGP pane).
    PgpDecrypt,
}

/// The CLI's stance on an empty password, verbatim
/// (`crates/ffimzo-cli/src/password.rs`: `"password must not be empty"`). The CLI
/// refuses an empty password on **both** the encrypt and the decrypt path; the
/// GUI enforces the same rule (see [`empty_password_outcome`]) so it can never be
/// used to produce a container the CLI would refuse to create.
pub const EMPTY_PASSWORD_ERROR: &str = "password must not be empty";

/// `Some(error outcome)` when `password` is empty, `None` otherwise.
///
/// Shared by the worker bodies ([`do_encrypt`]/[`do_decrypt`]) and the render
/// layer, so the render layer can refuse to *start* a job and the worker bodies
/// still refuse if one is ever driven directly (headless tests, future callers).
#[must_use]
pub fn empty_password_outcome(op: Operation, password: &[u8]) -> Option<JobOutcome> {
    password.is_empty().then(|| {
        JobOutcome::notice(
            op,
            OutcomeClass::InvalidInput,
            EMPTY_PASSWORD_ERROR,
            "type a non-empty passphrase; the CLI refuses an empty one on both the encrypt and the decrypt path too",
        )
    })
}

impl Operation {
    /// Short label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Operation::Encrypt => "encrypt",
            Operation::Decrypt => "decrypt",
            Operation::Hash => "hash",
            Operation::Genpass => "genpass",
            Operation::Shred => "shred",
            Operation::Split => "split",
            Operation::Merge => "merge",
            Operation::Append => "append",
            Operation::Decoy => "decoy",
            Operation::Randbytes => "randbytes",
            Operation::PgpEncrypt => "pgp-encrypt",
            Operation::PgpDecrypt => "pgp-decrypt",
        }
    }
}

/// The typed classification of a finished job.
///
/// This replaces "parse the message string to decide how to show it". The render
/// layer asks the class, never the text: [`OutcomeClass::is_real_failure`] is the
/// **only** thing that earns the red error surface. Missing input, an ambiguous
/// result, an expected refusal and a cancel are *neutral notices* with detail,
/// which is the Hermes-desktop rule ("red is reserved for real failures").
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OutcomeClass {
    /// The operation completed.
    Ok,
    /// The operation was stopped by a cancel request (or a stop-boundary).
    Cancelled,
    /// An input path/field was missing. A neutral notice, not a failure.
    MissingInput,
    /// An input was present but not usable (wrong kind, not a regular file, a
    /// part size below the floor, a malformed field). A neutral notice.
    InvalidInput,
    /// A destination already exists and the overwrite flag is off. Neutral.
    DestinationExists,
    /// AEAD authentication failed: wrong password, or a corrupted/tampered file.
    /// A real failure (the CLI exits 2 here).
    AuthenticationFailure,
    /// A reader *policy* refused the work before doing it (KDF cost, free space).
    /// A neutral notice: the container may be valid; the policy is the reason.
    PolicyRefusal,
    /// The underlying I/O failed (a stat/open/write/rename error). A real failure.
    IoFailure,
    /// The tool deliberately refused to act (a protected shred target, a
    /// non-regular-file input, an unsupported destination). A neutral notice:
    /// there is nothing wrong with the environment, the request was declined.
    Refused,
    /// An internal invariant failed (a bug, not a user error). A real failure.
    Internal,
}

impl OutcomeClass {
    /// Whether this class earns the red error surface.
    ///
    /// Red is for a genuine failure of the machine or of the data — never for a
    /// missing input, an ambiguous result or an expected non-zero refusal.
    #[must_use]
    pub const fn is_real_failure(self) -> bool {
        matches!(
            self,
            Self::AuthenticationFailure | Self::IoFailure | Self::Internal
        )
    }

    /// Whether this class is a neutral notice with details (Hermes rule 6).
    #[must_use]
    pub const fn is_notice(self) -> bool {
        matches!(
            self,
            Self::MissingInput
                | Self::InvalidInput
                | Self::DestinationExists
                | Self::PolicyRefusal
                | Self::Refused
        )
    }

    /// Whether the operation completed.
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }
}

/// What state an operation's output destination is in after it finished.
///
/// This exists because "cancelled" is not the same as "nothing was written" for
/// every operation: a destructive batch can have processed some entries and not
/// others, and the honest report says which.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum DestinationState {
    /// Nothing was created at the destination (the atomic single-output path).
    #[default]
    NotCreated,
    /// The destination was created and is complete.
    Created,
    /// Some outputs exist and some do not (a multi-file batch that stopped).
    Partial,
    /// The destination was left byte-for-byte as it was found.
    Unchanged,
    /// The state could not be determined from here.
    Unknown,
}

impl DestinationState {
    /// One-line, non-secret description for the outcome detail.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotCreated => "no output was created",
            Self::Created => "the output was written",
            Self::Partial => "only some outputs were written",
            Self::Unchanged => "the destination is unchanged",
            Self::Unknown => "the destination state could not be confirmed",
        }
    }
}

/// The honest partial report for a batch that stopped: what was processed, what
/// was not, and the state of the destination. Never carries file contents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartialReport {
    /// Entries the operation actually processed (paths).
    pub processed: Vec<String>,
    /// Entries it did not reach (paths, when they are knowable).
    pub not_processed: Vec<String>,
    /// The state of the destination after the stop.
    pub destination: DestinationState,
}

/// The result of a finished job, ready to render and to store.
///
/// Carries **no secret**: no password, no key, no plaintext — only paths,
/// non-secret header fields and (for hashing) a digest.
#[derive(Clone, Debug)]
pub struct JobOutcome {
    /// Which operation produced this.
    pub op: Operation,
    /// `true` on success (this is `class == OutcomeClass::Ok`).
    pub ok: bool,
    /// `true` when the operation was stopped by a cancel request.
    pub cancelled: bool,
    /// The typed classification — the render layer reads this, never the text.
    pub class: OutcomeClass,
    /// One-line summary.
    pub headline: String,
    /// Additional non-secret detail lines.
    pub detail: Vec<String>,
    /// The exact remedy and safety consequence for a non-ok outcome. Empty when
    /// there is nothing actionable to say (a plain success).
    pub remedy: String,
    /// The honest partial report when a batch stopped (item 4), if any.
    pub partial: Option<PartialReport>,
    /// A digest, for the hash pane (never a secret).
    pub digest: Option<String>,
}

impl JobOutcome {
    /// A success outcome.
    #[must_use]
    pub fn ok(op: Operation, headline: impl Into<String>, detail: Vec<String>) -> Self {
        Self {
            op,
            ok: true,
            cancelled: false,
            class: OutcomeClass::Ok,
            headline: headline.into(),
            detail,
            remedy: String::new(),
            partial: None,
            digest: None,
        }
    }

    /// A neutral notice (missing/ambiguous input, an expected refusal). Not red.
    /// `remedy` is what the user can do about it, in one sentence.
    #[must_use]
    pub fn notice(
        op: Operation,
        class: OutcomeClass,
        headline: impl Into<String>,
        remedy: impl Into<String>,
    ) -> Self {
        debug_assert!(class.is_notice(), "notice() takes a notice class");
        Self {
            op,
            ok: false,
            cancelled: false,
            class,
            headline: headline.into(),
            detail: Vec::new(),
            remedy: remedy.into(),
            partial: None,
            digest: None,
        }
    }

    /// A real failure with a stated remedy and safety consequence.
    #[must_use]
    pub fn failure(
        op: Operation,
        class: OutcomeClass,
        headline: impl Into<String>,
        remedy: impl Into<String>,
    ) -> Self {
        debug_assert!(class.is_real_failure(), "failure() takes a failure class");
        Self {
            op,
            ok: false,
            cancelled: false,
            class,
            headline: headline.into(),
            detail: Vec::new(),
            remedy: remedy.into(),
            partial: None,
            digest: None,
        }
    }

    /// A generic error outcome carrying the *real* error text.
    ///
    /// Kept for call sites whose class is genuinely an I/O failure; prefer
    /// [`JobOutcome::notice`]/[`JobOutcome::failure`] where the class is known.
    #[must_use]
    pub fn error(op: Operation, headline: impl Into<String>) -> Self {
        Self {
            op,
            ok: false,
            cancelled: false,
            class: OutcomeClass::IoFailure,
            headline: headline.into(),
            detail: Vec::new(),
            remedy: String::new(),
            partial: None,
            digest: None,
        }
    }

    /// A cancelled outcome for an operation whose atomic write path guarantees
    /// **no output** (encrypt, decrypt, split, merge, append, extract, hash).
    ///
    /// Destructive/side-effecting batches must use [`JobOutcome::stopped`]
    /// instead: for those, "no output was written" is a claim that must be
    /// checked against the disk, not asserted.
    #[must_use]
    pub fn cancelled(op: Operation) -> Self {
        Self {
            op,
            ok: false,
            cancelled: true,
            class: OutcomeClass::Cancelled,
            headline: format!("{} cancelled — no output was written", op.label()),
            detail: Vec::new(),
            remedy: String::new(),
            partial: None,
            digest: None,
        }
    }

    /// A stopped batch with an honest partial report (item 4). `headline` states
    /// what was and was not done; `partial` names the entries and the destination
    /// state. The operation is `cancelled = true` unless `failed > 0` is folded in
    /// by the caller.
    #[must_use]
    pub fn stopped(
        op: Operation,
        headline: impl Into<String>,
        partial: PartialReport,
        real_failure: bool,
    ) -> Self {
        Self {
            op,
            ok: false,
            cancelled: !real_failure,
            class: if real_failure {
                OutcomeClass::IoFailure
            } else {
                OutcomeClass::Cancelled
            },
            headline: headline.into(),
            detail: Vec::new(),
            remedy: if real_failure {
                "see the operation log; completed actions are not rolled back".to_string()
            } else {
                String::new()
            },
            partial: Some(partial),
            digest: None,
        }
    }

    /// Attach one extra non-secret detail line.
    #[must_use]
    pub fn with_detail(mut self, line: impl Into<String>) -> Self {
        self.detail.push(line.into());
        self
    }

    /// The one-line destination-state description, when a partial report exists.
    #[must_use]
    pub fn destination_label(&self) -> Option<&'static str> {
        self.partial.as_ref().map(|p| p.destination.label())
    }
}

/// One entry in the recent-operations list. Stores **no secret** — a path, a
/// short non-secret summary and a timestamp only.
#[derive(Clone, Debug)]
pub struct RecentOp {
    /// Wall-clock time, milliseconds since the Unix epoch.
    pub when_unix_ms: u128,
    /// The operation kind.
    pub op: Operation,
    /// The target (a path, or `—` for the password generator). Never a secret.
    pub target: String,
    /// Short, non-secret summary.
    pub summary: String,
    /// Whether it succeeded.
    pub ok: bool,
}

/// A bounded, newest-first list of recent operations.
#[derive(Debug)]
pub struct RecentOps {
    items: VecDeque<RecentOp>,
    cap: usize,
}

impl Default for RecentOps {
    fn default() -> Self {
        Self::new(50)
    }
}

impl RecentOps {
    /// A store bounded to `cap` entries.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            items: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    /// Record an outcome. `target` must be non-secret; the caller is responsible
    /// for never passing a password or key here.
    pub fn record(&mut self, op: Operation, target: impl Into<String>, outcome: &JobOutcome) {
        let summary = if outcome.cancelled {
            "cancelled".to_string()
        } else if outcome.ok {
            outcome.headline.clone()
        } else {
            format!("error: {}", outcome.headline)
        };
        self.items.push_front(RecentOp {
            when_unix_ms: now_ms(),
            op,
            target: target.into(),
            summary,
            ok: outcome.ok,
        });
        while self.items.len() > self.cap {
            self.items.pop_back();
        }
    }

    /// Newest-first entries.
    pub fn iter(&self) -> impl Iterator<Item = &RecentOp> {
        self.items.iter()
    }

    /// Number of stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Drop all entries.
    pub fn clear(&mut self) {
        self.items.clear();
    }
}

/// Milliseconds since the Unix epoch (0 if the clock is before it).
fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Background jobs
// ---------------------------------------------------------------------------

/// A running background job: its identity, shared control and result channel.
pub struct JobHandle {
    /// Which operation is running.
    pub op: Operation,
    /// A human label for the job.
    pub label: String,
    /// The (non-secret) target path/description.
    pub target: String,
    /// Shared cancellation + progress state.
    pub ctl: JobControl,
    /// Whether a cancel request can actually stop this job.
    pub cancellable: bool,
    rx: Receiver<JobOutcome>,
}

impl JobHandle {
    /// Non-blocking poll for the job's outcome.
    #[must_use]
    pub fn try_recv(&self) -> Option<JobOutcome> {
        self.rx.try_recv().ok()
    }

    /// Request cancellation (only meaningful when [`JobHandle::cancellable`]).
    pub fn cancel(&self) {
        self.ctl.cancel();
    }
}

/// Spawn an encrypt job over the real core. The output is written atomically by
/// `ffimzo_files`, so a cancel or error leaves **no partial output**.
#[must_use]
pub fn spawn_encrypt(
    input: PathBuf,
    output: PathBuf,
    password: Zeroizing<Vec<u8>>,
    cipher: CipherId,
    params: Argon2Params,
    force: bool,
) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("encrypt {}", input.display());
    let target = input.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_encrypt(
            &input,
            &output,
            &password,
            cipher,
            params,
            force,
            &worker_ctl,
        );
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Encrypt,
        label,
        target,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The encrypt worker body (also the unit-test entry point).
pub fn do_encrypt(
    input: &Path,
    output: &Path,
    password: &[u8],
    cipher: CipherId,
    params: Argon2Params,
    force: bool,
    ctl: &JobControl,
) -> JobOutcome {
    // Mirror the CLI's non-empty-password rule first: an empty passphrase must
    // never reach the KDF, on either the render path or a direct call.
    if let Some(o) = empty_password_outcome(Operation::Encrypt, password) {
        return o;
    }
    if !force && output.exists() {
        return JobOutcome::notice(
            Operation::Encrypt,
            OutcomeClass::DestinationExists,
            format!("output {} already exists", output.display()),
            "enable \"overwrite output\" to replace it, or choose another output path",
        );
    }
    let meta = match std::fs::metadata(input) {
        Ok(m) => m,
        Err(e) => {
            return JobOutcome::error(
                Operation::Encrypt,
                format!("cannot stat {}: {e}", input.display()),
            )
        }
    };
    if !meta.is_file() {
        return JobOutcome::notice(
            Operation::Encrypt,
            OutcomeClass::InvalidInput,
            format!("{} is not a regular file", input.display()),
            "choose a regular file as the input",
        );
    }
    ctl.set_total(meta.len());
    let file = match std::fs::File::open(input) {
        Ok(f) => f,
        Err(e) => {
            return JobOutcome::error(
                Operation::Encrypt,
                format!("cannot open {}: {e}", input.display()),
            )
        }
    };
    let mut reader = ctl.reader(std::io::BufReader::new(file));
    let opts = EncryptOptions {
        cipher,
        kdf: KdfId::Argon2id,
        kdf_params: params,
        chunk_size: DEFAULT_CHUNK_SIZE,
    };
    match encrypt_reader_to_path(&mut reader, meta.len(), output, password, &opts) {
        Ok(h) => JobOutcome::ok(
            Operation::Encrypt,
            format!(
                "Encrypted {} \u{2192} {}",
                input.display(),
                output.display()
            ),
            vec![
                format!("cipher: {}", h.cipher),
                format!(
                    "kdf: {} (m={} KiB, t={}, p={})",
                    h.kdf, h.m_cost, h.t_cost, h.p_cost
                ),
                format!("plaintext: {} bytes", h.plaintext_len),
            ],
        ),
        Err(e) => cancelled_or_error(Operation::Encrypt, e, ctl),
    }
}

/// Decryption policy toggles mirrored from the CLI's reader-policy flags.
#[derive(Copy, Clone, Debug, Default)]
pub struct DecryptPolicy {
    /// Overwrite an existing output file.
    pub force: bool,
    /// `--allow-kdf-cost`: lift the header Argon2id-cost ceiling.
    pub allow_kdf_cost: bool,
    /// `--allow-low-disk`: skip the destination free-space refusal.
    pub allow_low_disk: bool,
}

/// Spawn a decrypt job. Uses the atomic-write path, so a cancel or a failed tag
/// leaves no plaintext at the output path.
#[must_use]
pub fn spawn_decrypt(
    input: PathBuf,
    output: PathBuf,
    password: Zeroizing<Vec<u8>>,
    policy: DecryptPolicy,
) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("decrypt {}", input.display());
    let target = input.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_decrypt(&input, &output, &password, policy, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Decrypt,
        label,
        target,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The decrypt worker body (also the unit-test entry point).
pub fn do_decrypt(
    input: &Path,
    output: &Path,
    password: &[u8],
    policy: DecryptPolicy,
    ctl: &JobControl,
) -> JobOutcome {
    // The CLI refuses an empty password on the decrypt path too
    // (`password.rs::obtain_password`); mirror it so the GUI cannot be a weaker
    // reader than the CLI either.
    if let Some(o) = empty_password_outcome(Operation::Decrypt, password) {
        return o;
    }
    if !policy.force && output.exists() {
        return JobOutcome::notice(
            Operation::Decrypt,
            OutcomeClass::DestinationExists,
            format!("output {} already exists", output.display()),
            "enable \"overwrite output\" to replace it, or choose another output path",
        );
    }
    // Mirror `decrypt_file`'s free pre-checks: they are arithmetic on public
    // data, so they run before any key is derived and before a byte is written.
    let info = match info(input) {
        Ok(i) => i,
        Err(e) => {
            return JobOutcome::notice(
                Operation::Decrypt,
                OutcomeClass::Refused,
                format!(
                    "{} is not a readable OMZIFF container: {e}",
                    input.display()
                ),
                "check that this is an OMZIFF v1 container; a parse refusal is not a wrong-password verdict and derives no key",
            )
        }
    };
    if let Ok(meta) = std::fs::metadata(input) {
        if meta.is_file() {
            if !info.declared_plaintext_fits() {
                return JobOutcome::error(
                    Operation::Decrypt,
                    format!(
                        "declared plaintext length {} bytes cannot fit in this {}-byte file",
                        info.header.plaintext_len, info.file_size
                    ),
                );
            }
            if !info.size_consistent() {
                return JobOutcome::error(
                    Operation::Decrypt,
                    format!(
                        "container size mismatch: the header implies {} bytes but the file is {} bytes",
                        info.expected_size(),
                        info.file_size
                    ),
                );
            }
        }
    }
    ctl.set_total(info.file_size);
    let file = match std::fs::File::open(input) {
        Ok(f) => f,
        Err(e) => {
            return JobOutcome::error(
                Operation::Decrypt,
                format!("cannot open {}: {e}", input.display()),
            )
        }
    };
    let mut reader = ctl.reader(std::io::BufReader::new(file));
    let limits = if policy.allow_kdf_cost {
        KdfCostLimits::UNLIMITED
    } else {
        KdfCostLimits::DEFAULT
    };
    let opts = DecryptOptions {
        kdf_limits: limits,
        temp_mode: TempMode::Auto,
        watch_temp: None,
        enforce_free_space: !policy.allow_low_disk,
    };
    match ffimzo_files::decrypt_reader_to_path_with(&mut reader, output, password, &opts) {
        Ok(h) => JobOutcome::ok(
            Operation::Decrypt,
            format!(
                "Decrypted {} \u{2192} {}",
                input.display(),
                output.display()
            ),
            vec![
                format!("cipher: {}", h.cipher),
                format!("plaintext: {} bytes", h.plaintext_len),
            ],
        ),
        Err(e) => cancelled_or_error(Operation::Decrypt, e, ctl),
    }
}

/// Spawn a hash job over the real core.
#[must_use]
pub fn spawn_hash(path: PathBuf, alg: HashAlgorithm) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("{} {}", alg.name(), path.display());
    let target = path.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_hash(&path, alg, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Hash,
        label,
        target,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The hash worker body (also the unit-test entry point).
pub fn do_hash(path: &Path, alg: HashAlgorithm, ctl: &JobControl) -> JobOutcome {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            return JobOutcome::error(
                Operation::Hash,
                format!("cannot stat {}: {e}", path.display()),
            )
        }
    };
    if !meta.is_file() {
        return JobOutcome::notice(
            Operation::Hash,
            OutcomeClass::InvalidInput,
            format!("{} is not a regular file", path.display()),
            "choose a regular file to hash",
        );
    }
    ctl.set_total(meta.len());
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return JobOutcome::error(
                Operation::Hash,
                format!("cannot open {}: {e}", path.display()),
            )
        }
    };
    let mut reader = ctl.reader(std::io::BufReader::new(file));
    match hash_reader(&mut reader, alg) {
        Ok(digest) => {
            let mut o = JobOutcome::ok(
                Operation::Hash,
                format!("{} {}", alg.name(), path.display()),
                vec![format!("digest: {digest}")],
            );
            o.digest = Some(digest);
            o
        }
        Err(e) => cancelled_or_error(Operation::Hash, e, ctl),
    }
}

/// Spawn a shred job over the Phase 6 core.
///
/// `cancellable` is **true**, because the core now offers a real stop boundary
/// ([`ffimzo_files::shred::run_with`]): a stop takes effect *between files* —
/// after the current file completes and before the next is touched — never
/// part-way through an overwrite of one file. The job runs off the UI thread, so
/// the window never freezes. The full safety model — dry-run default, explicit
/// confirmation, allowed root, deny list — is still enforced by `shred::run_with`.
#[must_use]
pub fn spawn_shred(targets: Vec<PathBuf>, opts: ffimzo_files::shred::Options) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = if opts.dry_run {
        "shred (dry-run)".to_string()
    } else {
        "shred (destroy)".to_string()
    };
    let target = format!("{} target(s)", targets.len());
    std::thread::spawn(move || {
        let outcome = do_shred(&targets, &opts, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Shred,
        label,
        target,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The shred worker body (also the unit-test entry point).
///
/// Two honesty rules live here:
///
/// * **A batch with failures is not a success.** The CLI fails when
///   `summary.failed != 0` (`crates/ffimzo-cli/src/shred.rs`); the GUI must not
///   report `ok` for the same batch. Before this order it did, by turning every
///   returned summary into `JobOutcome::ok`.
/// * **A stop is reported against the disk, not asserted.** The partial report
///   says how many files were deleted and how many planned entries were not
///   reached, and the destination state says which.
pub fn do_shred(
    targets: &[PathBuf],
    opts: &ffimzo_files::shred::Options,
    ctl: &JobControl,
) -> JobOutcome {
    do_shred_with(targets, opts, || !ctl.is_cancelled())
}

/// [`do_shred`] with an injectable stop predicate, consulted between files.
///
/// This is the seam the "stop before the first file" and "stop after N files"
/// tests drive, and it is the same predicate the UI's Cancel button supplies
/// ([`JobControl::is_cancelled`]). A stop is only ever taken at a file boundary.
pub fn do_shred_with(
    targets: &[PathBuf],
    opts: &ffimzo_files::shred::Options,
    should_continue: impl FnMut() -> bool,
) -> JobOutcome {
    let mut log = Vec::new();
    let result = ffimzo_files::shred::run_with(targets, opts, &mut log, should_continue);
    let summary =
        match result {
            Ok(summary) => summary,
            Err(e) => return JobOutcome::failure(
                Operation::Shred,
                OutcomeClass::IoFailure,
                format!("{e:#}"),
                "check the allowed root and the target selection; a refused run deletes nothing",
            ),
        };
    let refused = log
        .split(|b| *b == b'\n')
        .filter(|line| {
            std::str::from_utf8(line)
                .map(|s| s.contains("refused"))
                .unwrap_or(false)
        })
        .count();
    let mode = if opts.dry_run {
        "dry-run (nothing changed)"
    } else {
        "destructive"
    };
    // The verdict (failed / stopped / ok) is decided by the pure mapping below.
    shred_summary_outcome(
        &summary,
        opts,
        vec![
            format!("allowed root: {}", opts.allowed_root.display()),
            format!("mode: {mode}"),
            format!("refused entries seen: {refused}"),
        ],
    )
}

/// Map a completed shred [`ffimzo_files::shred::Summary`] onto a [`JobOutcome`].
///
/// This is the pure half of [`do_shred`], split out so the semantics can be
/// tested without a filesystem: **a summary with failures is never `ok`** (the CLI
/// bails on `summary.failed != 0`), and a stop is reported from the counts.
#[must_use]
fn shred_summary_outcome(
    summary: &ffimzo_files::shred::Summary,
    opts: &ffimzo_files::shred::Options,
    mut detail: Vec<String>,
) -> JobOutcome {
    let summary_line = format!(
        "planned={} deleted={} failed={}{}",
        summary.planned,
        summary.deleted,
        summary.failed,
        if opts.dry_run { " (dry-run)" } else { "" }
    );
    if summary.failed != 0 {
        detail.push(format!(
            "{}/{} deletions failed; completed actions are not rolled back",
            summary.failed, summary.planned
        ));
        let mut o = JobOutcome::failure(
            Operation::Shred,
            OutcomeClass::IoFailure,
            format!("shred: {summary_line}"),
            "some files could not be deleted; completed deletions are not rolled back — inspect the operation log and retry what remains",
        );
        o.detail = detail;
        o.partial = Some(PartialReport {
            processed: vec![format!("{} file(s) deleted", summary.deleted)],
            not_processed: vec![format!(
                "{} planned entry(ies) failed or were skipped",
                summary.planned.saturating_sub(summary.deleted)
            )],
            destination: DestinationState::Partial,
        });
        return o;
    }
    if summary.stopped {
        let remaining = summary.planned.saturating_sub(summary.deleted);
        detail.push(format!(
            "stopped between files: {remaining} planned entry(ies) were not reached"
        ));
        let mut o = JobOutcome::stopped(
            Operation::Shred,
            format!(
                "shred stopped between files — {} file(s) already deleted, the rest were not touched",
                summary.deleted
            ),
            PartialReport {
                processed: vec![format!("{} file(s) deleted", summary.deleted)],
                not_processed: vec![format!("{remaining} planned entry(ies) not reached")],
                destination: if summary.deleted == 0 {
                    DestinationState::Unchanged
                } else {
                    DestinationState::Partial
                },
            },
            false,
        );
        o.detail = detail;
        return o;
    }
    let mut o = JobOutcome::ok(Operation::Shred, format!("shred: {summary_line}"), detail);
    o.partial = Some(PartialReport {
        processed: if opts.dry_run {
            vec![format!("{} entry(ies) would be deleted", summary.planned)]
        } else {
            vec![format!("{} file(s) deleted", summary.deleted)]
        },
        not_processed: Vec::new(),
        destination: if opts.dry_run {
            DestinationState::Unchanged
        } else {
            DestinationState::Created
        },
    });
    o
}

/// Policy for a split from the GUI.
#[derive(Copy, Clone, Debug, Default)]
pub struct SplitPolicy {
    /// Bytes per part.
    pub part_size: u64,
    /// Overwrite an existing manifest / parts.
    pub force: bool,
}

/// Bytes-per-part floor, mirrored from the core so the GUI can warn early.
pub use ffimzo_files::split::MIN_PART_SIZE;

/// Parse a part-size string with an optional binary suffix (`512`, `64K`, `1M`).
#[must_use]
pub fn parse_part_size(s: &str) -> Option<u64> {
    let t = s.trim();
    let (digits, mult) = match t.as_bytes().last().copied() {
        Some(b'K' | b'k') => (&t[..t.len() - 1], 1024u64),
        Some(b'M' | b'm') => (&t[..t.len() - 1], 1024 * 1024),
        Some(b'G' | b'g') => (&t[..t.len() - 1], 1024 * 1024 * 1024),
        _ => (t, 1),
    };
    digits.trim().parse::<u64>().ok()?.checked_mul(mult)
}

/// Spawn a split job over the real core. It reads the input through a cancel
/// wrapper, so it is cancellable and reports byte progress; the core writes each
/// part and the manifest atomically, so a cancel or error leaves no manifest.
#[must_use]
pub fn spawn_split(input: PathBuf, manifest: PathBuf, policy: SplitPolicy) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("split {}", input.display());
    let target = input.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_split(&input, &manifest, policy, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Split,
        label,
        target,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The split worker body (also the unit-test entry point).
pub fn do_split(
    input: &Path,
    manifest: &Path,
    policy: SplitPolicy,
    ctl: &JobControl,
) -> JobOutcome {
    let meta = match std::fs::metadata(input) {
        Ok(m) => m,
        Err(e) => {
            return JobOutcome::error(
                Operation::Split,
                format!("cannot stat {}: {e}", input.display()),
            )
        }
    };
    if !meta.is_file() {
        return JobOutcome::notice(
            Operation::Split,
            OutcomeClass::InvalidInput,
            format!("{} is not a regular file", input.display()),
            "choose a regular file to split",
        );
    }
    ctl.set_total(meta.len());
    let file = match std::fs::File::open(input) {
        Ok(f) => f,
        Err(e) => {
            return JobOutcome::error(
                Operation::Split,
                format!("cannot open {}: {e}", input.display()),
            )
        }
    };
    let mut reader = ctl.reader(std::io::BufReader::new(file));
    let opts = ffimzo_files::SplitOptions {
        part_size: policy.part_size,
        force: policy.force,
    };
    match ffimzo_files::split::split_reader_to_path(&mut reader, meta.len(), manifest, &opts) {
        Ok(r) => JobOutcome::ok(
            Operation::Split,
            format!(
                "Split {} \u{2192} {} ({} parts)",
                input.display(),
                r.manifest_path.display(),
                r.part_count
            ),
            vec![
                format!("part size: {} bytes", r.part_size),
                format!("original: {} bytes", r.original_size),
                format!("whole-file sha256: {}", r.whole_sha256),
            ],
        ),
        Err(e) => cancelled_or_error(Operation::Split, e, ctl),
    }
}

/// Spawn a merge job over the real core. The core verifies every part hash and
/// the whole-file hash before publishing, and its progress/cancel callback drives
/// the GUI, so a cancel leaves no output file.
#[must_use]
pub fn spawn_merge(manifest: PathBuf, output: PathBuf, force: bool) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("merge {}", manifest.display());
    let target = manifest.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_merge(&manifest, &output, force, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Merge,
        label,
        target,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The merge worker body (also the unit-test entry point).
pub fn do_merge(manifest: &Path, output: &Path, force: bool, ctl: &JobControl) -> JobOutcome {
    // Best-effort total for the progress bar: the original size the manifest
    // records. A missing/unreadable total just leaves the bar indeterminate.
    if let Ok(text) = std::fs::read_to_string(manifest) {
        if let Some(size) = text
            .lines()
            .find_map(|l| l.strip_prefix("size "))
            .and_then(|v| v.trim().parse::<u64>().ok())
        {
            ctl.set_total(size);
        }
    }
    let result = ffimzo_files::merge_file_with(manifest, output, force, |n| {
        ctl.add_done(n);
        !ctl.is_cancelled()
    });
    match result {
        Ok(r) => JobOutcome::ok(
            Operation::Merge,
            format!(
                "Merged {} \u{2192} {} ({} parts)",
                manifest.display(),
                output.display(),
                r.part_count
            ),
            vec![
                format!("original: {}", r.original_name),
                format!("bytes verified: {}", r.bytes),
                format!("whole-file sha256: {}", r.whole_sha256),
            ],
        ),
        Err(e) => cancelled_or_error(Operation::Merge, e, ctl),
    }
}

/// Map a core error into a cancelled outcome when it was caused by a cancel,
/// otherwise into a typed notice/failure that preserves the **real** error text
/// and carries the exact remedy (item 5).
fn cancelled_or_error(op: Operation, err: FileError, ctl: &JobControl) -> JobOutcome {
    let is_cancel = matches!(&err, FileError::Cancelled)
        || (ctl.is_cancelled()
            && matches!(&err, FileError::Io(io) if io.kind() == io::ErrorKind::Other));
    if is_cancel {
        return JobOutcome::cancelled(op);
    }
    let class = classify_file_error(&err);
    let headline = format!("{err}");
    let remedy = remedy_for(class, &err);
    if class.is_real_failure() {
        JobOutcome::failure(op, class, headline, remedy)
    } else {
        JobOutcome::notice(op, class, headline, remedy)
    }
}

/// The typed class for a core [`FileError`] — never inferred from the message text.
#[must_use]
fn classify_file_error(err: &FileError) -> OutcomeClass {
    match err {
        FileError::Authentication => OutcomeClass::AuthenticationFailure,
        FileError::KdfCostPolicy(_) | FileError::OutputAboveFreeSpace { .. } => {
            OutcomeClass::PolicyRefusal
        }
        FileError::OutputExists(_) => OutcomeClass::DestinationExists,
        FileError::NotAFile(_)
        | FileError::SourceLengthMismatch
        | FileError::BadOption(_)
        | FileError::PartSizeTooSmall { .. }
        | FileError::AppendRecordOutOfRange { .. }
        | FileError::AppendNoRecords(_) => OutcomeClass::InvalidInput,
        FileError::Io(_) | FileError::Crypto(_) => OutcomeClass::IoFailure,
        FileError::Cancelled => OutcomeClass::Cancelled,
        // Structural refusals: the file is not what it claims to be, or the
        // destination is unsupported. A neutral notice — the environment is fine.
        FileError::Format(_)
        | FileError::Truncated
        | FileError::TrailingData
        | FileError::PlaintextTooLarge { .. }
        | FileError::SizeMismatch { .. }
        | FileError::SplitManifest(_)
        | FileError::SplitMissingPart { .. }
        | FileError::SplitExtraPart { .. }
        | FileError::SplitDuplicatePart { .. }
        | FileError::SplitPartHashMismatch { .. }
        | FileError::SplitPartLengthMismatch { .. }
        | FileError::SplitWholeHashMismatch { .. }
        | FileError::AppendDamagedTail { .. }
        | FileError::AppendPayloadHashMismatch { .. }
        | FileError::AppendTargetUnsupported { .. }
        | FileError::AppendTargetChanged(_)
        | FileError::DecoyRootNotDirectory(_)
        | FileError::DecoyLimit { .. }
        | FileError::DecoyNotConfirmed
        | FileError::DecoyExists(_)
        | FileError::DecoyManifest(_)
        | FileError::RandLimit { .. } => OutcomeClass::Refused,
    }
}

/// The exact remedy and safety consequence for an error class (item 5). Every
/// error carries one: no blind "try --force".
#[must_use]
fn remedy_for(class: OutcomeClass, err: &FileError) -> String {
    match class {
        OutcomeClass::AuthenticationFailure => {
            "re-check the passphrase; if it is right, the file was modified or corrupted — a \
             tampered container cannot be recovered, and there is no rollback for a partially \
             written plaintext because none is written"
                .to_string()
        }
        OutcomeClass::PolicyRefusal => {
            "the container's declared cost or length exceeds this reader's policy; the pane's \
             allow-overrides (CLI --allow-kdf-cost / --allow-low-disk) lift that check, so only \
             use them on a file whose origin you trust"
                .to_string()
        }
        OutcomeClass::DestinationExists => {
            "enable the pane's overwrite option (CLI --force) only if losing the existing file is \
             acceptable; the old file is replaced, not kept"
                .to_string()
        }
        OutcomeClass::InvalidInput => match err {
            FileError::PartSizeTooSmall { .. } => {
                "raise the part size to at least the stated minimum (default 1M)".to_string()
            }
            FileError::NotAFile(_) => {
                "choose a regular file; directories, devices and pipes are not valid here"
                    .to_string()
            }
            _ => "correct the named input; nothing was written".to_string(),
        },
        OutcomeClass::IoFailure => {
            "check that the path exists, that you can read it and write next to it, and that the \
             destination filesystem has free space; nothing was written by the atomic path"
                .to_string()
        }
        OutcomeClass::Refused => match err {
            FileError::DecoyNotConfirmed => {
                "tick the confirmation box; decoy generation writes files".to_string()
            }
            FileError::AppendTargetChanged(_) => {
                "the target changed while it was read; nothing was written — re-run when it is not \
                 being modified"
                    .to_string()
            }
            _ => "the request was declined; nothing was changed".to_string(),
        },
        OutcomeClass::MissingInput => "provide the missing input".to_string(),
        OutcomeClass::Cancelled | OutcomeClass::Ok | OutcomeClass::Internal => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Append (oapx v1) and decoy generation: the WO24 utilities
// ---------------------------------------------------------------------------

/// Spawn an append job over the real core. The core rewrites the target through
/// an anonymous temp file and renames it only after verifying every digest, so a
/// cancel or an error leaves the target unchanged.
#[must_use]
pub fn spawn_append(target: PathBuf, sources: Vec<PathBuf>) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("append -> {}", target.display());
    let target_label = target.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_append(&target, &sources, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Append,
        label,
        target: target_label,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The append worker body (also the unit-test entry point).
#[must_use]
pub fn do_append(target: &Path, sources: &[PathBuf], ctl: &JobControl) -> JobOutcome {
    if sources.is_empty() {
        return JobOutcome::error(Operation::Append, "choose at least one file to append");
    }
    let mut total = 0u64;
    for source in sources {
        match std::fs::metadata(source) {
            Ok(meta) => total = total.saturating_add(meta.len()),
            Err(e) => {
                return JobOutcome::error(
                    Operation::Append,
                    format!("cannot stat {}: {e}", source.display()),
                )
            }
        }
    }
    ctl.set_total(total);
    match ffimzo_files::append::append_files_with(target, sources, |n| {
        ctl.add_done(n);
        !ctl.is_cancelled()
    }) {
        Ok(report) => {
            let mut detail = Vec::with_capacity(report.appended.len() + 2);
            for record in &report.appended {
                detail.push(format!(
                    "#{} {} — {} bytes at offset {} — sha256 {}",
                    record.index, record.name, record.len, record.offset, record.sha256
                ));
            }
            detail.push(format!(
                "original payload: {} bytes at offset 0 (unchanged)",
                report.base_len
            ));
            detail.push(format!("chain: {}", report.chain_id));
            JobOutcome::ok(
                Operation::Append,
                format!(
                    "Appended {} file(s) to {} ({} bytes now)",
                    report.appended.len(),
                    target.display(),
                    report.total_len
                ),
                detail,
            )
        }
        Err(e) => cancelled_or_error(Operation::Append, e, ctl),
    }
}

/// Spawn a chain-verification job (`--list` in the CLI).
#[must_use]
pub fn spawn_append_list(target: PathBuf) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("verify append chain of {}", target.display());
    let target_label = target.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_append_list(&target, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Append,
        label,
        target: target_label,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The chain-verification worker body (also the unit-test entry point).
#[must_use]
pub fn do_append_list(target: &Path, ctl: &JobControl) -> JobOutcome {
    if let Ok(meta) = std::fs::metadata(target) {
        ctl.set_total(meta.len());
    }
    match ffimzo_files::append::list_append_with(target, |n| {
        ctl.add_done(n);
        !ctl.is_cancelled()
    }) {
        Ok(report) => {
            let mut detail = Vec::with_capacity(report.records.len() + 3);
            detail.push(format!(
                "original payload: {} bytes at offset 0 — sha256 {}",
                report.base_len, report.base_sha256
            ));
            for record in &report.records {
                detail.push(format!(
                    "#{} {} — {} bytes at offset {} — {}{}",
                    record.index,
                    record.name,
                    record.len,
                    record.offset,
                    record.sha256,
                    if record.verified {
                        ""
                    } else {
                        "  <-- MISMATCH"
                    }
                ));
            }
            let (headline, ok) = match &report.state {
                ffimzo_files::append::ChainState::Intact => (
                    format!(
                        "Chain intact: {} record(s), every digest verified",
                        report.records.len()
                    ),
                    true,
                ),
                ffimzo_files::append::ChainState::DigestMismatch => (
                    format!(
                        "Chain read but {} record(s) fail their digest — the target was modified",
                        report.records.iter().filter(|r| !r.verified).count()
                    ),
                    false,
                ),
                ffimzo_files::append::ChainState::Damaged { detail: why } => {
                    (format!("Chain damaged: {why}"), false)
                }
            };
            if ok {
                JobOutcome::ok(Operation::Append, headline, detail)
            } else {
                let mut outcome = JobOutcome::error(Operation::Append, headline);
                outcome.detail = detail;
                outcome
            }
        }
        Err(e) => cancelled_or_error(Operation::Append, e, ctl),
    }
}

/// Spawn an `extract --all` job: the original payload plus every record.
#[must_use]
pub fn spawn_extract_all(target: PathBuf, dir: PathBuf, force: bool) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("extract {} -> {}", target.display(), dir.display());
    let target_label = target.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_extract_all(&target, &dir, force, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Append,
        label,
        target: target_label,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The extraction worker body (also the unit-test entry point).
#[must_use]
pub fn do_extract_all(target: &Path, dir: &Path, force: bool, ctl: &JobControl) -> JobOutcome {
    if let Ok(meta) = std::fs::metadata(target) {
        ctl.set_total(meta.len());
    }
    match ffimzo_files::append::extract_all_with(target, dir, force, |n| {
        ctl.add_done(n);
        !ctl.is_cancelled()
    }) {
        Ok(created) => {
            let detail = created
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>();
            JobOutcome::ok(
                Operation::Append,
                format!(
                    "Extracted {} file(s) into {} — every digest verified",
                    created.len(),
                    dir.display()
                ),
                detail,
            )
        }
        Err(e) => cancelled_or_error(Operation::Append, e, ctl),
    }
}

/// Plan a decoy set without writing anything (synchronous: planning only stats
/// the directory and draws from the CSPRNG).
#[must_use]
pub fn plan_decoys(root: &Path, opts: &ffimzo_files::decoy::DecoyOptions) -> JobOutcome {
    match ffimzo_files::decoy::plan_decoy(root, opts) {
        Ok(plan) => {
            let mut detail = Vec::with_capacity(plan.files.len().min(200) + 2);
            for file in plan.files.iter().take(200) {
                detail.push(format!("{} — {} bytes", file.name, file.size));
            }
            if plan.files.len() > 200 {
                detail.push(format!("... {} more planned", plan.files.len() - 200));
            }
            detail.push(format!("manifest: {}", plan.manifest_path.display()));
            JobOutcome::ok(
                Operation::Decoy,
                format!(
                    "Plan only — nothing written: {} file(s), {} bytes in {}",
                    plan.files.len(),
                    plan.total_bytes,
                    root.display()
                ),
                detail,
            )
        }
        Err(e) => JobOutcome::error(Operation::Decoy, format!("{e}")),
    }
}

/// Spawn a decoy write. `confirmed` is the GUI's explicit confirmation checkbox;
/// the core refuses without it.
#[must_use]
pub fn spawn_decoy_write(
    root: PathBuf,
    opts: ffimzo_files::decoy::DecoyOptions,
    confirmed: bool,
) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("write decoys into {}", root.display());
    let target_label = root.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_decoy_write(&root, &opts, confirmed, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Decoy,
        label,
        target: target_label,
        ctl,
        cancellable: false,
        rx,
    }
}

/// The decoy-write worker body (also the unit-test entry point).
#[must_use]
pub fn do_decoy_write(
    root: &Path,
    opts: &ffimzo_files::decoy::DecoyOptions,
    confirmed: bool,
    _ctl: &JobControl,
) -> JobOutcome {
    if !confirmed {
        return JobOutcome::error(
            Operation::Decoy,
            "decoy generation writes files: tick the confirmation box first",
        );
    }
    let plan = match ffimzo_files::decoy::plan_decoy(root, opts) {
        Ok(plan) => plan,
        Err(e) => return JobOutcome::error(Operation::Decoy, format!("{e}")),
    };
    match ffimzo_files::decoy::write_decoy(&plan, true) {
        Ok(report) => {
            let mut detail = vec![format!(
                "manifest: {} ({} digests)",
                report.plan.manifest_path.display(),
                report.digests.len()
            )];
            detail.extend(report.warnings.iter().cloned());
            JobOutcome::ok(
                Operation::Decoy,
                format!(
                    "Wrote {} filler file(s), {} bytes into {}",
                    report.plan.files.len(),
                    report.plan.total_bytes,
                    root.display()
                ),
                detail,
            )
        }
        Err(e) => JobOutcome::error(Operation::Decoy, format!("{e}")),
    }
}

// ---------------------------------------------------------------------------
// Random bytes: the CLI's `randbytes`, wired to the same core
// ---------------------------------------------------------------------------

/// A validated GUI request for random bytes.
#[derive(Clone, Debug)]
pub struct RandbytesRequest {
    /// Bytes per output.
    pub bytes: u64,
    /// Number of outputs.
    pub count: u32,
    /// Output encoding.
    pub encoding: OutputEncoding,
    /// Destination file (with `count > 1`, the index is inserted by the core).
    pub output: PathBuf,
    /// Overwrite an existing file.
    pub force: bool,
}

/// Parse the GUI's bytes field (bytes, or K/M/G), mirroring the CLI's parser.
#[must_use]
pub fn parse_randbytes_bytes(s: &str) -> Option<u64> {
    parse_part_size(s)
}

/// Spawn a random-bytes job.
///
/// `cancellable` is **true** with an honest granularity: the worker stops between
/// output files, so a multi-file request can be stopped after the current file is
/// written, never part-way through one. (The core writes each file atomically, so
/// the stop boundary is exactly a file boundary.)
#[must_use]
pub fn spawn_randbytes(req: RandbytesRequest) -> JobHandle {
    let ctl = JobControl::new();
    let worker_ctl = ctl.clone();
    let (tx, rx) = mpsc::channel();
    let label = format!("randbytes -> {}", req.output.display());
    let target = req.output.display().to_string();
    std::thread::spawn(move || {
        let outcome = do_randbytes(&req, &worker_ctl);
        let _ = tx.send(outcome);
    });
    JobHandle {
        op: Operation::Randbytes,
        label,
        target,
        ctl,
        cancellable: true,
        rx,
    }
}

/// The random-bytes worker body (also the unit-test entry point).
///
/// Mirrors the CLI's discipline: the request is validated against the caps
/// **before** anything is drawn or written, and an existing target is refused
/// unless `force`. Each output is written atomically by `ffimzo_files`. A stop is
/// honoured between files and reported as a partial result naming the files that
/// were written and those that were not.
#[must_use]
pub fn do_randbytes(req: &RandbytesRequest, ctl: &JobControl) -> JobOutcome {
    do_randbytes_with(req, |_written| !ctl.is_cancelled())
}

/// [`do_randbytes`] with an injectable stop predicate, consulted between output
/// files and given the number of files already written. Never stops mid-file.
#[must_use]
pub fn do_randbytes_with(
    req: &RandbytesRequest,
    mut should_continue: impl FnMut(usize) -> bool,
) -> JobOutcome {
    if let Err(e) = rb::validate(req.bytes, req.count) {
        return JobOutcome::notice(
            Operation::Randbytes,
            OutcomeClass::InvalidInput,
            format!("{e}"),
            "reduce the byte count or the number of outputs to within the caps shown in the pane",
        );
    }
    let paths: Vec<PathBuf> = (1..=req.count)
        .map(|i| rb::indexed_output(&req.output, i, req.count))
        .collect();
    if !req.force {
        if let Some(existing) = paths.iter().find(|p| p.symlink_metadata().is_ok()) {
            return JobOutcome::notice(
                Operation::Randbytes,
                OutcomeClass::DestinationExists,
                format!("output {} already exists", existing.display()),
                "tick \"overwrite\" to replace it, or choose a different output path",
            );
        }
    }
    let mut detail = Vec::with_capacity(paths.len() + 1);
    let mut preview = None;
    let mut written: Vec<String> = Vec::new();
    let total = paths.len();
    for path in &paths {
        // Stop between files: the file below is either written whole or not at all.
        if !should_continue(written.len()) {
            let not_written: Vec<String> = paths
                .iter()
                .skip(written.len())
                .map(|p| p.display().to_string())
                .collect();
            let mut o = JobOutcome::stopped(
                Operation::Randbytes,
                format!(
                    "randbytes stopped between files — {} of {total} output(s) written, the rest were not created",
                    written.len()
                ),
                PartialReport {
                    processed: written,
                    not_processed: not_written,
                    destination: DestinationState::Partial,
                },
                false,
            );
            o.detail = detail;
            return o;
        }
        let data = match rb::generate(req.encoding, req.bytes) {
            Ok(d) => d,
            Err(e) => return JobOutcome::error(Operation::Randbytes, format!("{e}")),
        };
        if preview.is_none() && req.encoding != OutputEncoding::Raw {
            let text = String::from_utf8_lossy(&data).into_owned();
            let shown: String = text.chars().take(128).collect();
            preview = Some(if text.len() > shown.len() {
                format!("{shown}…")
            } else {
                shown
            });
        }
        if let Err(e) = rb::write_atomic(path, req.force, &data) {
            detail.push(format!("writing {} failed: {e}", path.display()));
            let mut o = JobOutcome::failure(
                Operation::Randbytes,
                OutcomeClass::IoFailure,
                format!("writing {}: {e}", path.display()),
                "the earlier outputs were already written; check the destination directory's permissions and free space, then re-run",
            );
            o.detail = detail;
            o.partial = Some(PartialReport {
                processed: written,
                not_processed: vec![path.display().to_string()],
                destination: DestinationState::Partial,
            });
            return o;
        }
        detail.push(format!(
            "{} — {} bytes ({})",
            path.display(),
            data.len(),
            req.encoding.name()
        ));
        written.push(path.display().to_string());
    }
    if let Some(text) = preview {
        detail.push(format!("first record: {text}"));
    }
    let mut o = JobOutcome::ok(
        Operation::Randbytes,
        format!(
            "Wrote {} random-bytes output(s) of {} bytes",
            paths.len(),
            req.bytes
        ),
        detail,
    );
    o.partial = Some(PartialReport {
        processed: written,
        not_processed: Vec::new(),
        destination: DestinationState::Created,
    });
    o
}

// ---------------------------------------------------------------------------
// The PGP paste tool (WO40 / WO40-R): the pane's worker bodies
// ---------------------------------------------------------------------------

/// What a PGP worker body produced: the text the pane should show (empty on
/// failure) and the outcome to record and render.
///
/// The two are kept together because the output is the *armor* or the *plaintext*
/// — display state, not a file — while the outcome is the non-secret record. The
/// armor and the plaintext are never put into the recent-operations log.
#[derive(Clone, Debug)]
pub struct PgpOutcome {
    /// The armor (encrypt) or the plaintext (decrypt); empty on failure.
    pub output: String,
    /// The typed outcome to render and record.
    pub outcome: JobOutcome,
}

/// Encrypt `plaintext` to every certificate in `recipient_box`.
///
/// This is the worker body the `gui:Pgp/PgpEncrypt` contract row names; it calls
/// the same `ffimzo_pgp::encrypt_text` the CLI does. The reader never sees the
/// plaintext leave this process, and no network call is made.
#[must_use]
pub fn do_pgp_encrypt(plaintext: &str, recipient_box: &str) -> PgpOutcome {
    if recipient_box.trim().is_empty() {
        return PgpOutcome {
            output: String::new(),
            outcome: JobOutcome::notice(
                Operation::PgpEncrypt,
                OutcomeClass::MissingInput,
                "no recipient public key",
                "paste at least one ASCII-armored public key (you can list your own key too, to \
                 keep a readable copy)",
            ),
        };
    }
    if plaintext.is_empty() {
        return PgpOutcome {
            output: String::new(),
            outcome: JobOutcome::notice(
                Operation::PgpEncrypt,
                OutcomeClass::MissingInput,
                "nothing to encrypt: the plaintext box is empty",
                "paste the message text into the plaintext box",
            ),
        };
    }
    match encrypt_text(plaintext, &[recipient_box], &Headers::none()) {
        Ok(armor) => {
            let readout = describe_public_key(recipient_box).ok();
            let mut detail = vec![format!(
                "armor: {} bytes | plaintext: {} bytes (line endings preserved)",
                armor.len(),
                plaintext.len()
            )];
            if let Some(info) = &readout {
                detail.push(recipient_line(info));
            }
            PgpOutcome {
                outcome: JobOutcome::ok(
                    Operation::PgpEncrypt,
                    format!(
                        "encrypted {} byte(s) for the key(s) in the box",
                        plaintext.len()
                    ),
                    detail,
                ),
                output: armor,
            }
        }
        Err(err) => PgpOutcome {
            output: String::new(),
            outcome: pgp_refusal(Operation::PgpEncrypt, err),
        },
    }
}

/// Decrypt `armored` with the secret key in `secret_box`.
///
/// An empty `passphrase` means "the key is not protected" (`None`); a protected
/// key with an empty passphrase fails with `KeyDidNotUnlock`, which the pane
/// reports rather than guessing.
#[must_use]
pub fn do_pgp_decrypt(armored: &str, secret_box: &str, passphrase: &str) -> PgpOutcome {
    if armored.trim().is_empty() {
        return PgpOutcome {
            output: String::new(),
            outcome: JobOutcome::notice(
                Operation::PgpDecrypt,
                OutcomeClass::MissingInput,
                "no armored message",
                "paste the whole `-----BEGIN PGP MESSAGE-----` block, including the BEGIN line",
            ),
        };
    }
    if secret_box.trim().is_empty() {
        return PgpOutcome {
            output: String::new(),
            outcome: JobOutcome::notice(
                Operation::PgpDecrypt,
                OutcomeClass::MissingInput,
                "no secret key",
                "paste the ASCII-armored secret key (`-----BEGIN PGP PRIVATE KEY BLOCK-----`)",
            ),
        };
    }
    let pass = if passphrase.is_empty() {
        None
    } else {
        Some(passphrase)
    };
    match decrypt_text(armored, secret_box, pass) {
        Ok(decrypted) => {
            let detail = vec![
                format!("key: {}", decrypted.key_fingerprint),
                format!(
                    "user ID: {}",
                    decrypted
                        .key_user_id
                        .as_deref()
                        .unwrap_or("not present in the key")
                ),
                "the fingerprint is read out of the key itself: compare it out of band, because \
                 this tool cannot tell you the key belongs to the person you think it does"
                    .to_string(),
            ];
            PgpOutcome {
                outcome: JobOutcome::ok(
                    Operation::PgpDecrypt,
                    format!("decrypted {} byte(s)", decrypted.text.len()),
                    detail,
                ),
                output: decrypted.text,
            }
        }
        Err(err) => PgpOutcome {
            output: String::new(),
            outcome: pgp_refusal(Operation::PgpDecrypt, err),
        },
    }
}

/// The recipient readout for the encrypt tab, or a plain refusal sentence.
///
/// # Errors
/// The `PgpError`'s own message when the box does not hold a usable certificate.
pub fn pgp_recipient_readout(recipient_box: &str) -> Result<KeyInfo, PgpError> {
    describe_public_key(recipient_box)
}

/// One non-secret line naming a certificate's identity.
fn recipient_line(info: &KeyInfo) -> String {
    format!(
        "recipient: {} | {} | {}",
        info.fingerprint,
        info.user_id.as_deref().unwrap_or("no user ID"),
        if info.can_encrypt {
            "can encrypt"
        } else {
            "cannot encrypt"
        }
    )
}

/// Map a structured PGP refusal onto a typed, actionable outcome.
///
/// Red (a real failure) is reserved for an authentication verdict and for an
/// unclassified internal error; a missing input, a wrong-kind block and a
/// refusal are neutral notices, which is the Hermes-desktop rule.
fn pgp_refusal(op: Operation, err: PgpError) -> JobOutcome {
    let remedy = match &err {
        PgpError::NoRecipientKeys => "paste at least one ASCII-armored public key",
        PgpError::NotArmored | PgpError::TruncatedArmor => {
            "copy the whole block, including the `-----BEGIN` and `-----END` lines"
        }
        PgpError::ArmorChecksumMismatch { .. } | PgpError::MalformedArmor { .. } => {
            "re-copy the block: a character in it is wrong, so it does not decode"
        }
        PgpError::NotASecretKey { .. } => {
            "paste the ASCII-armored secret key (`-----BEGIN PGP PRIVATE KEY BLOCK-----`)"
        }
        PgpError::WrongKey => "check that the secret key matches the recipient fingerprint",
        PgpError::KeyDidNotUnlock { .. } => {
            "the passphrase is wrong, or the secret-key block is damaged"
        }
        PgpError::AuthenticationFailed => {
            "the ciphertext was modified or truncated; nothing was decrypted"
        }
        PgpError::NotPublicKeyEncrypted => "this block is not a message encrypted to a public key",
        PgpError::NoEncryptionKey => "that certificate has no encryption-capable subkey",
        PgpError::UnsupportedAlgorithm { .. } => {
            "use a key on RSA, ECDH (Curve25519 or the NIST curves) or X25519"
        }
        PgpError::MalformedKey { .. } => {
            "the certificate does not parse, or its own self-signatures do not verify"
        }
        PgpError::NotUtf8 => "the payload decoded, but it is binary, and this is a text tool",
        PgpError::PlaintextTooLarge { .. } | PgpError::InputTooLarge { .. } => {
            "shorten the message, or use a shorter key"
        }
        PgpError::Other { .. } => "see the detail below",
    };
    let class = match &err {
        PgpError::WrongKey | PgpError::KeyDidNotUnlock { .. } | PgpError::AuthenticationFailed => {
            OutcomeClass::AuthenticationFailure
        }
        PgpError::NoRecipientKeys | PgpError::NotASecretKey { .. } => OutcomeClass::MissingInput,
        PgpError::Other { .. } => OutcomeClass::IoFailure,
        _ => OutcomeClass::InvalidInput,
    };
    let headline = err.to_string();
    let mut outcome = if class.is_real_failure() {
        JobOutcome::failure(op, class, headline, remedy)
    } else {
        JobOutcome::notice(op, class, headline, remedy)
    };
    outcome.detail.push(format!("reason: {}", err.kind()));
    outcome
}

// ---------------------------------------------------------------------------
// Item 1 — path fields: purpose, validation, lossy display, output preview
// ---------------------------------------------------------------------------

/// What a picker/field is *for*. The three purposes behave differently, which is
/// the whole point of item 1: a directory target must be selectable as a
/// directory, and a not-yet-existing output must be typeable and creatable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PickPurpose {
    /// The field expects an existing regular file (input, container, manifest).
    ExistingFile,
    /// The field expects an existing directory (shred root, decoy root, output dir).
    Directory,
    /// The field expects a path that need not exist and will be created (output,
    /// save-as, manifest destination).
    SavePath,
}

impl PickPurpose {
    /// The window/section title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::ExistingFile => "Choose an existing file",
            Self::Directory => "Choose a directory",
            Self::SavePath => "Choose a save path",
        }
    }

    /// The action verb shown on the primary button of the picker.
    #[must_use]
    pub const fn verb(self) -> &'static str {
        match self {
            Self::ExistingFile => "Use this file",
            Self::Directory => "Use this folder",
            Self::SavePath => "Save here",
        }
    }

    /// Whether `path` is a legal selection for this purpose.
    ///
    /// Existence is the *only* difference between the purposes for a filesystem
    /// object: `ExistingFile` needs a regular file, `Directory` needs a directory,
    /// and `SavePath` accepts either an existing object or a not-yet-existing name.
    #[must_use]
    pub fn accepts(self, path: &Path) -> bool {
        match self {
            Self::ExistingFile => path.is_file(),
            Self::Directory => path.is_dir(),
            Self::SavePath => {
                let meta = path.symlink_metadata();
                match meta {
                    Ok(m) => !m.is_dir(),
                    Err(_) => !path.as_os_str().is_empty(),
                }
            }
        }
    }

    /// Why `path` was refused, for the picker's error line.
    #[must_use]
    pub fn refusal(self, path: &Path) -> String {
        match self {
            Self::ExistingFile => format!("{} is not an existing file", display_path(path)),
            Self::Directory => format!("{} is not a directory", display_path(path)),
            Self::SavePath => format!("{} is a directory, not a save path", display_path(path)),
        }
    }
}

/// Why a typed path field was refused. Each variant explains itself and carries a
/// remedy; nothing is silently trimmed or split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathInputError {
    /// The field is empty.
    Empty,
    /// The text contains more than one line (a paste, most likely).
    Multiline {
        /// How many non-empty lines were found.
        lines: usize,
    },
    /// The text contains a control character (including a stray `\n`, `\r` or `\t`).
    Control {
        /// The offending character.
        ch: char,
    },
    /// The text has leading or trailing whitespace, which makes the intended path
    /// ambiguous (a filename may legally contain spaces, so this is refused rather
    /// than guessed).
    SurroundingWhitespace,
}

impl PathInputError {
    /// The typed outcome class this refusal maps to.
    #[must_use]
    pub const fn class(&self) -> OutcomeClass {
        match self {
            Self::Empty => OutcomeClass::MissingInput,
            Self::Multiline { .. } | Self::Control { .. } | Self::SurroundingWhitespace => {
                OutcomeClass::InvalidInput
            }
        }
    }

    /// A one-line explanation for the pane.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Empty => "this path field is empty".to_string(),
            Self::Multiline { lines } => format!(
                "a path field accepts exactly one path; this looks like {lines} lines pasted at once"
            ),
            Self::Control { ch } => format!(
                "the path contains a control character (U+{:04X}); control characters are not allowed in a path field",
                *ch as u32
            ),
            Self::SurroundingWhitespace => {
                "the path has leading or trailing whitespace, so the intended path is ambiguous"
                    .to_string()
            }
        }
    }

    /// The exact remedy (item 5).
    #[must_use]
    pub const fn remedy(&self) -> &'static str {
        match self {
            Self::Empty => "choose a path with the picker, or type one",
            Self::Multiline { .. } => "paste one path at a time, one per field",
            Self::Control { .. } => "remove the control character; a path is a single line of text",
            Self::SurroundingWhitespace => {
                "remove the surrounding spaces; spaces inside a name are fine"
            }
        }
    }
}

/// Validate a typed path field, refusing ambiguous input **with an explanation**
/// instead of trimming it.
///
/// This is the one function the panes call to turn typed text into a `PathBuf`.
/// A value that came from the picker is never round-tripped through its display
/// string — see [`display_path`].
pub fn clean_path_input(raw: &str) -> Result<PathBuf, PathInputError> {
    if raw.is_empty() {
        return Err(PathInputError::Empty);
    }
    if raw.contains('\n') || raw.contains('\r') {
        let lines = raw.lines().filter(|l| !l.trim().is_empty()).count().max(2);
        return Err(PathInputError::Multiline { lines });
    }
    if let Some(ch) = raw.chars().find(|c| c.is_control()) {
        return Err(PathInputError::Control { ch });
    }
    if raw.trim() != raw {
        return Err(PathInputError::SurroundingWhitespace);
    }
    Ok(PathBuf::from(raw))
}

/// A **lossy, escaped** rendering of a path for on-screen display only.
///
/// It is deliberately not invertible: a control character becomes a visible
/// `\u{XXXX}` escape, so two different paths can render the same. That is exactly
/// why a displayed path must never be parsed back into a `PathBuf` — the
/// authoritative `PathBuf` is kept separately in the app state.
#[must_use]
pub fn display_path(path: &Path) -> String {
    let mut out = String::new();
    for ch in path.to_string_lossy().chars() {
        if ch.is_control() {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// What is already at an output destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExistingTarget {
    /// Nothing exists there yet.
    Nothing,
    /// A regular file of `bytes` bytes exists there.
    File {
        /// Its size in bytes.
        bytes: u64,
    },
    /// A directory is there (never a valid output for these operations).
    Directory,
    /// A symlink is there (never followed).
    Symlink,
    /// Some other object (a device, FIFO or socket).
    Other,
}

/// The pre-run preview of an operation's output (item 1): the exact destination
/// and what would happen to anything already at that path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputPreview {
    /// The destination, as a lossy display string.
    pub destination: String,
    /// What is at the destination now.
    pub existing: ExistingTarget,
    /// One line: what the run will do with the destination.
    pub action: String,
    /// Whether running would destroy existing bytes (the confirmation trigger).
    pub destructive_overwrite: bool,
}

impl OutputPreview {
    /// The full "destination — action" line for the pane.
    #[must_use]
    pub fn headline(&self) -> String {
        format!("destination: {} — {}", self.destination, self.action)
    }

    /// Whether this destination holds a valuable existing output (a non-empty
    /// file that would be replaced). This is one of the three confirmation
    /// triggers; the other two are irreversible deletion and a root-wide purge.
    #[must_use]
    pub fn has_valuable_existing_output(&self) -> bool {
        matches!(self.existing, ExistingTarget::File { bytes } if bytes > 0)
    }
}

/// Compute the output preview for a destination and an overwrite flag.
#[must_use]
pub fn preview_output(dest: &Path, force: bool) -> OutputPreview {
    let existing = match dest.symlink_metadata() {
        Ok(m) if m.file_type().is_symlink() => ExistingTarget::Symlink,
        Ok(m) if m.is_dir() => ExistingTarget::Directory,
        Ok(m) if m.is_file() => ExistingTarget::File { bytes: m.len() },
        Ok(_) => ExistingTarget::Other,
        Err(_) => ExistingTarget::Nothing,
    };
    let (action, destructive_overwrite) = match &existing {
        ExistingTarget::Nothing => ("does not exist yet — it will be created".to_string(), false),
        ExistingTarget::File { bytes } => {
            if force {
                (
                    format!(
                        "an existing file of {bytes} bytes will be REPLACED; the old contents are lost and are not kept"
                    ),
                    true,
                )
            } else {
                (
                    format!(
                        "an existing file of {bytes} bytes is there and will NOT be replaced: the run refuses until overwrite is enabled"
                    ),
                    false,
                )
            }
        }
        ExistingTarget::Directory => (
            "a directory is there, which is not a valid output — the run will be refused"
                .to_string(),
            false,
        ),
        ExistingTarget::Symlink => (
            "a symlink is there; it is never followed and the run will be refused".to_string(),
            false,
        ),
        ExistingTarget::Other => (
            "a non-regular object is there — the run will be refused".to_string(),
            false,
        ),
    };
    OutputPreview {
        destination: display_path(dest),
        existing,
        action,
        destructive_overwrite,
    }
}

// ---------------------------------------------------------------------------
// Item 3 — keyboard ownership, primary dispatch and the focus contract
// ---------------------------------------------------------------------------

/// The panes, as a pure enum that the store and the dispatch table can use
/// without pulling in `egui`. [`crate::app::Pane`] maps onto this one-for-one.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum PaneId {
    /// Encrypt a file.
    #[default]
    Encrypt,
    /// Decrypt a container.
    Decrypt,
    /// Generate a password.
    Password,
    /// Hash a file.
    Hash,
    /// Shred files/directories.
    Shredder,
    /// Split a file / merge parts.
    SplitMerge,
    /// Append records + decoy filler + random bytes.
    Utilities,
    /// The manual PGP paste tool (encrypt/decrypt pasted text).
    Pgp,
    /// Settings and recent operations.
    Settings,
}

impl PaneId {
    /// All panes, in rail order.
    pub const ALL: [PaneId; 9] = [
        PaneId::Encrypt,
        PaneId::Decrypt,
        PaneId::Pgp,
        PaneId::Password,
        PaneId::Hash,
        PaneId::Shredder,
        PaneId::SplitMerge,
        PaneId::Utilities,
        PaneId::Settings,
    ];

    /// The rail label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            PaneId::Encrypt => "Encrypt",
            PaneId::Decrypt => "Decrypt",
            PaneId::Pgp => "PGP",
            PaneId::Password => "Password",
            PaneId::Hash => "Hash",
            PaneId::Shredder => "Shredder",
            PaneId::SplitMerge => "Split / Merge",
            PaneId::Utilities => "Utilities",
            PaneId::Settings => "Settings",
        }
    }

    /// The stable, lowercase name written to the settings file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            PaneId::Encrypt => "encrypt",
            PaneId::Decrypt => "decrypt",
            PaneId::Pgp => "pgp",
            PaneId::Password => "password",
            PaneId::Hash => "hash",
            PaneId::Shredder => "shredder",
            PaneId::SplitMerge => "split-merge",
            PaneId::Utilities => "utilities",
            PaneId::Settings => "settings",
        }
    }

    /// Parse the name written by [`PaneId::name`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<PaneId> {
        PaneId::ALL.into_iter().find(|p| p.name() == name)
    }
}

/// Which half of the Split / Merge pane is active.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum SplitMergeTask {
    /// Split a file into parts.
    #[default]
    Split,
    /// Merge parts back into a file.
    Merge,
}

/// Which sub-task of the Utilities pane is active.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum UtilitiesTask {
    /// Append source files to a target.
    #[default]
    Append,
    /// Walk and verify the append chain.
    ListVerify,
    /// Extract the original payload and every record.
    Extract,
    /// Preview / create decoy filler files.
    Decoy,
    /// Generate random bytes.
    Randbytes,
}

/// Which half of the PGP pane is active.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum PgpTask {
    /// Encrypt pasted plaintext to a public key.
    #[default]
    Encrypt,
    /// Decrypt an armored message with a secret key.
    Decrypt,
}

/// The concrete primary action for the current pane and sub-task. This is what
/// `Ctrl+Enter` and the pane's primary button both dispatch to, so the two can
/// never disagree — and it is why the old "always split / always append" bug
/// cannot come back.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PrimaryTarget {
    /// Encrypt.
    Encrypt,
    /// Decrypt.
    Decrypt,
    /// Generate a password.
    Genpass,
    /// Hash.
    Hash,
    /// Shred (dry-run or destructive, per the pane's own control).
    Shred,
    /// Split.
    Split,
    /// Merge.
    Merge,
    /// Append.
    Append,
    /// List / verify the append chain.
    AppendList,
    /// Extract original + records.
    Extract,
    /// Decoy preview / create.
    Decoy,
    /// Random bytes.
    Randbytes,
    /// Encrypt pasted text with the PGP paste tool.
    PgpEncrypt,
    /// Decrypt an armored message with the PGP paste tool.
    PgpDecrypt,
    /// The pane has no primary action (Settings).
    None,
}

/// The primary target for a pane and its active sub-task.
#[must_use]
pub const fn primary_target(
    pane: PaneId,
    split_merge: SplitMergeTask,
    utilities: UtilitiesTask,
    pgp: PgpTask,
) -> PrimaryTarget {
    match pane {
        PaneId::Encrypt => PrimaryTarget::Encrypt,
        PaneId::Decrypt => PrimaryTarget::Decrypt,
        PaneId::Pgp => match pgp {
            PgpTask::Encrypt => PrimaryTarget::PgpEncrypt,
            PgpTask::Decrypt => PrimaryTarget::PgpDecrypt,
        },
        PaneId::Password => PrimaryTarget::Genpass,
        PaneId::Hash => PrimaryTarget::Hash,
        PaneId::Shredder => PrimaryTarget::Shred,
        PaneId::SplitMerge => match split_merge {
            SplitMergeTask::Split => PrimaryTarget::Split,
            SplitMergeTask::Merge => PrimaryTarget::Merge,
        },
        PaneId::Utilities => match utilities {
            UtilitiesTask::Append => PrimaryTarget::Append,
            UtilitiesTask::ListVerify => PrimaryTarget::AppendList,
            UtilitiesTask::Extract => PrimaryTarget::Extract,
            UtilitiesTask::Decoy => PrimaryTarget::Decoy,
            UtilitiesTask::Randbytes => PrimaryTarget::Randbytes,
        },
        PaneId::Settings => PrimaryTarget::None,
    }
}

/// What currently owns the keyboard. Rule 1: "the focused surface wins its keys".
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FocusContext {
    /// A modal (the picker, a confirmation) is open.
    pub modal_open: bool,
    /// A text field has keyboard focus this frame.
    pub text_edit_focused: bool,
}

/// A global (application-level) shortcut that survived the focus policy.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlobalShortcut {
    /// Switch to the pane at this index (`Ctrl+1`..`Ctrl+8`).
    SwitchPane(usize),
    /// Run the active pane's primary action (`Ctrl+Enter`).
    RunPrimary,
    /// Cycle the theme (`Ctrl+T`).
    CycleTheme,
}

/// Decide whether a global shortcut fires, given what owns the keyboard.
///
/// The policy, as a function so it can be tested headlessly:
///
/// * **A modal blocks every global shortcut.** While the picker or a confirmation
///   is open, `Ctrl+Enter` — and every other global chord — is swallowed, so it
///   cannot reach the pane underneath and launch an unintended destructive action.
/// * **A focused text field keeps its own keys.** `Ctrl+Enter` (Run) is suppressed
///   while a text field is focused, because Enter is a text-editing key; pane
///   switching and the theme cycle do not conflict with text editing and still work.
#[must_use]
pub fn route_global_shortcut(
    pane_index: Option<usize>,
    ctrl_enter: bool,
    ctrl_t: bool,
    focus: FocusContext,
) -> Option<GlobalShortcut> {
    if focus.modal_open {
        return None;
    }
    if ctrl_enter && !focus.text_edit_focused {
        return Some(GlobalShortcut::RunPrimary);
    }
    if ctrl_t {
        return Some(GlobalShortcut::CycleTheme);
    }
    pane_index.map(GlobalShortcut::SwitchPane)
}

// ---------------------------------------------------------------------------
// Item 4 — the per-operation cancellability contract
// ---------------------------------------------------------------------------

/// One row of the cancellability contract: whether an operation can be stopped,
/// at what boundary, and what the honest outcome says when it is.
#[derive(Clone, Copy, Debug)]
pub struct Cancellability {
    /// The operation.
    pub operation: Operation,
    /// Whether a stop request can actually stop this operation.
    pub cancellable: bool,
    /// The boundary at which a stop takes effect.
    pub boundary: &'static str,
    /// What the outcome reports after a stop.
    pub outcome: &'static str,
}

/// The contract table for every operation. `gui:Shredder`, `gui:Utilities/Decoy`
/// and the randbytes row in `docs/ACTION-CONTRACTS.md` are kept consistent with it.
pub const CANCELLABILITY: [Cancellability; 12] = [
    Cancellability {
        operation: Operation::Encrypt,
        cancellable: true,
        boundary: "between reads of the input",
        outcome: "no output: the container is written through a temp file that is dropped",
    },
    Cancellability {
        operation: Operation::Decrypt,
        cancellable: true,
        boundary: "between reads of the container",
        outcome: "no output: the plaintext is written through a temp file that is dropped",
    },
    Cancellability {
        operation: Operation::Hash,
        cancellable: true,
        boundary: "between reads of the input",
        outcome: "no digest: nothing is written at all",
    },
    Cancellability {
        operation: Operation::Genpass,
        cancellable: false,
        boundary: "n/a — synchronous and effectively instantaneous",
        outcome: "not applicable; the generator does not run off the UI thread",
    },
    Cancellability {
        operation: Operation::Shred,
        cancellable: true,
        boundary: "between files — after the current file completes, never mid-file",
        outcome: "how many files were deleted and how many planned entries were not reached",
    },
    Cancellability {
        operation: Operation::Split,
        cancellable: true,
        boundary: "between reads of the input",
        outcome: "no manifest: the manifest is written last and only after every part",
    },
    Cancellability {
        operation: Operation::Merge,
        cancellable: true,
        boundary: "between part reads (the core's progress callback)",
        outcome: "no output: nothing is published until every part verifies",
    },
    Cancellability {
        operation: Operation::Append,
        cancellable: true,
        boundary: "between records",
        outcome: "the target is left byte-for-byte unchanged",
    },
    Cancellability {
        operation: Operation::Decoy,
        cancellable: false,
        boundary: "n/a — the core writes the whole planned set in one call",
        outcome: "not applicable; the write is not interruptible between files",
    },
    Cancellability {
        operation: Operation::Randbytes,
        cancellable: true,
        boundary: "between output files — never mid-file",
        outcome: "which output files were written and which were not created",
    },
    Cancellability {
        operation: Operation::PgpEncrypt,
        cancellable: false,
        boundary: "n/a — bounded (4 MiB of plaintext) and run on the UI thread",
        outcome: "not applicable; the operation is synchronous and bounded",
    },
    Cancellability {
        operation: Operation::PgpDecrypt,
        cancellable: false,
        boundary: "n/a — bounded (8 MiB of armor) and run on the UI thread",
        outcome: "not applicable; the operation is synchronous and bounded",
    },
];

/// The cancellability row for an operation.
#[must_use]
pub fn cancellability(op: Operation) -> &'static Cancellability {
    CANCELLABILITY
        .iter()
        .find(|row| row.operation == op)
        .expect("every Operation has a cancellability row")
}

// ---------------------------------------------------------------------------
// Item 5 — confirmation bound to the plan it will run
// ---------------------------------------------------------------------------

/// A confirmation request: the wording, the plan lines and a fingerprint of those
/// lines. The app stores one of these together with the fingerprint it was
/// *granted* for, so a plan that changes while the dialog is open (a path edited,
/// a count changed) no longer matches and the confirmation is invalidated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmPlan {
    /// The dialog title.
    pub title: String,
    /// The plan: what will happen, in plain lines (paths, counts, irreversibility).
    pub lines: Vec<String>,
    /// A stable fingerprint of [`ConfirmPlan::lines`].
    pub fingerprint: u64,
}

impl ConfirmPlan {
    /// Build a plan and fingerprint its lines.
    #[must_use]
    pub fn new(title: impl Into<String>, lines: Vec<String>) -> Self {
        let fingerprint = plan_fingerprint(&lines);
        Self {
            title: title.into(),
            lines,
            fingerprint,
        }
    }

    /// Whether this plan is the same plan a confirmation was granted for.
    #[must_use]
    pub fn matches(&self, granted_fingerprint: u64) -> bool {
        self.fingerprint == granted_fingerprint
    }
}

/// An FNV-1a 64-bit fingerprint of a plan's lines. Deterministic and cheap; it is
/// a change detector, not a security primitive.
#[must_use]
pub fn plan_fingerprint(lines: &[String]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for line in lines {
        for byte in line.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= b'\n' as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn theme_resolution_and_fallback() {
        assert_eq!(Theme::Dark.resolve(None), Resolved::Dark);
        assert_eq!(Theme::Light.resolve(Some(Resolved::Dark)), Resolved::Light);
        assert_eq!(
            Theme::System.resolve(Some(Resolved::Light)),
            Resolved::Light
        );
        // No system preference falls back to dark.
        assert_eq!(Theme::System.resolve(None), Resolved::Dark);
    }

    #[test]
    fn system_theme_detection_never_panics_and_describes_itself() {
        let detected = detect_system_theme();
        assert!(
            !detected.source.is_empty(),
            "the source string must always describe the mechanism"
        );
        let text = detected.describe();
        assert!(text.contains("system preference:"), "{text}");
    }

    #[test]
    fn progress_fraction_is_none_until_a_total_is_known() {
        let ctl = JobControl::new();
        assert_eq!(ctl.fraction(), None);
        ctl.set_total(100);
        assert_eq!(ctl.fraction(), Some(0.0));
        ctl.add_done(25);
        assert_eq!(ctl.fraction(), Some(0.25));
        ctl.add_done(1_000);
        assert_eq!(ctl.fraction(), Some(1.0), "fraction clamps at 1.0");
    }

    #[test]
    fn cancel_reader_counts_bytes_and_stops_on_cancel() {
        let ctl = JobControl::new();
        let mut r = ctl.reader(Cursor::new(vec![7u8; 10]));
        let mut buf = [0u8; 4];
        assert_eq!(r.read(&mut buf).unwrap(), 4);
        assert_eq!(ctl.done(), 4);
        ctl.cancel();
        let err = r.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn recent_ops_are_newest_first_bounded_and_secret_free() {
        let mut recent = RecentOps::new(3);
        let ok = JobOutcome::ok(Operation::Encrypt, "Encrypted a", vec![]);
        for i in 0..5 {
            let outcome = JobOutcome::ok(Operation::Hash, format!("h{i}"), vec![]);
            recent.record(Operation::Hash, "target", &outcome);
        }
        recent.record(Operation::Encrypt, "a.txt", &ok);
        assert_eq!(recent.len(), 3, "bounded to cap");
        let first = recent.iter().next().unwrap();
        assert_eq!(first.op, Operation::Encrypt);
        assert_eq!(first.target, "a.txt");
        // A stored entry is only a path + summary + timestamp; there is no field
        // that could hold a password or key, and the summary is the outcome's
        // non-secret headline.
        assert!(first.summary.contains("Encrypted a"));
    }

    #[test]
    fn cancelled_outcome_is_recorded_as_cancelled() {
        let mut recent = RecentOps::new(4);
        let outcome = JobOutcome::cancelled(Operation::Decrypt);
        recent.record(Operation::Decrypt, "c.ffimzo", &outcome);
        let e = recent.iter().next().unwrap();
        assert_eq!(e.summary, "cancelled");
        assert!(!e.ok);
    }

    fn fast_params() -> Argon2Params {
        // Tiny cost so the round-trip test is quick; the *format* is identical to
        // production, only the KDF work is lower.
        Argon2Params::new(64, 1, 1)
    }

    #[test]
    fn encrypt_then_decrypt_round_trips_through_the_worker_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("secret.txt");
        let container = dir.path().join("secret.txt.ffimzo");
        let recovered = dir.path().join("recovered.txt");
        let payload = b"ffimzo-gui round-trip canary \x00\x01\x02".repeat(200);
        std::fs::write(&plain, &payload).unwrap();

        let ctl = JobControl::new();
        let enc = do_encrypt(
            &plain,
            &container,
            b"hunter2",
            CipherId::XChaCha20Poly1305,
            fast_params(),
            false,
            &ctl,
        );
        assert!(enc.ok, "encrypt failed: {}", enc.headline);
        assert!(container.exists());

        let dec = do_decrypt(
            &container,
            &recovered,
            b"hunter2",
            DecryptPolicy::default(),
            &JobControl::new(),
        );
        assert!(dec.ok, "decrypt failed: {}", dec.headline);
        assert_eq!(std::fs::read(&recovered).unwrap(), payload);
    }

    #[test]
    fn wrong_password_reports_the_real_error_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("p.bin");
        let container = dir.path().join("p.bin.ffimzo");
        let out = dir.path().join("out.bin");
        std::fs::write(&plain, b"data".repeat(1000)).unwrap();
        let enc = do_encrypt(
            &plain,
            &container,
            b"right",
            CipherId::Aes256Gcm,
            fast_params(),
            false,
            &JobControl::new(),
        );
        assert!(enc.ok);
        let dec = do_decrypt(
            &container,
            &out,
            b"wrong",
            DecryptPolicy::default(),
            &JobControl::new(),
        );
        assert!(!dec.ok);
        assert!(
            dec.headline.contains("authentication failed"),
            "the real error must be surfaced: {}",
            dec.headline
        );
        assert!(!out.exists(), "no plaintext must be written");
    }

    #[test]
    fn empty_password_is_refused_like_the_cli() {
        // The CLI refuses an empty password on both paths
        // (`crates/ffimzo-cli/src/password.rs`). The GUI must not be the weaker
        // path: an empty passphrase must not reach the KDF, and no container must
        // be produced that the CLI itself would have refused to create.
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("secret.txt");
        let container = dir.path().join("secret.txt.ffimzo");
        let recovered = dir.path().join("recovered.txt");
        std::fs::write(&plain, b"an empty password must never encrypt this").unwrap();

        let enc = do_encrypt(
            &plain,
            &container,
            b"",
            CipherId::Aes256Gcm,
            fast_params(),
            false,
            &JobControl::new(),
        );
        assert!(!enc.ok, "an empty password must be refused: {enc:?}");
        assert_eq!(enc.headline, EMPTY_PASSWORD_ERROR);
        assert!(
            !container.exists(),
            "no container may be written for an empty password"
        );

        // The same rule applies on the decrypt path.
        let dec = do_decrypt(
            &container,
            &recovered,
            b"",
            DecryptPolicy::default(),
            &JobControl::new(),
        );
        assert!(
            !dec.ok,
            "an empty password must be refused on decrypt: {dec:?}"
        );
        assert_eq!(dec.headline, EMPTY_PASSWORD_ERROR);
        assert!(
            !recovered.exists(),
            "no plaintext may be written for an empty password"
        );

        // A non-empty password is unaffected (the round-trip test above covers
        // the happy path in full).
        let ok = do_encrypt(
            &plain,
            &container,
            b"non-empty",
            CipherId::Aes256Gcm,
            fast_params(),
            false,
            &JobControl::new(),
        );
        assert!(ok.ok, "a non-empty password must still encrypt: {ok:?}");
        assert!(container.exists());
    }

    #[test]
    fn cancel_leaves_no_output() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("big.bin");
        let out = dir.path().join("big.bin.ffimzo");
        std::fs::write(&plain, vec![0xABu8; 1 << 20]).unwrap();
        // Pre-cancel: the very first read must stop the operation.
        let ctl = JobControl::new();
        ctl.cancel();
        let enc = do_encrypt(
            &plain,
            &out,
            b"pw",
            CipherId::Aes256Gcm,
            fast_params(),
            false,
            &ctl,
        );
        assert!(enc.cancelled, "expected a cancelled outcome, got {:?}", enc);
        assert!(!out.exists(), "a cancelled encrypt must leave no output");
    }

    #[test]
    fn hash_matches_the_core_and_reports_a_digest() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f.bin");
        std::fs::write(&f, b"abc").unwrap();
        let outcome = do_hash(&f, HashAlgorithm::Sha256, &JobControl::new());
        assert!(outcome.ok);
        let digest = outcome.digest.expect("a digest");
        // sha256("abc") is a well-known constant.
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parse_part_size_understands_binary_suffixes() {
        assert_eq!(parse_part_size("512"), Some(512));
        assert_eq!(parse_part_size("64K"), Some(64 * 1024));
        assert_eq!(parse_part_size("1M"), Some(1024 * 1024));
        assert_eq!(parse_part_size("2G"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_part_size(""), None);
        assert_eq!(parse_part_size("notanumber"), None);
    }

    #[test]
    fn split_then_merge_round_trips_through_the_worker_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("payload.bin");
        let manifest = dir.path().join("payload.bin.omsf");
        let out = dir.path().join("recovered.bin");
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&input, &payload).unwrap();

        let sp = do_split(
            &input,
            &manifest,
            SplitPolicy {
                part_size: 1024,
                force: false,
            },
            &JobControl::new(),
        );
        assert!(sp.ok, "split failed: {}", sp.headline);
        assert!(manifest.exists());

        let mg = do_merge(&manifest, &out, false, &JobControl::new());
        assert!(mg.ok, "merge failed: {}", mg.headline);
        assert_eq!(std::fs::read(&out).unwrap(), payload);
    }

    #[test]
    fn cancelled_merge_leaves_no_output() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("payload.bin");
        let manifest = dir.path().join("payload.bin.omsf");
        let out = dir.path().join("recovered.bin");
        std::fs::write(&input, vec![0x5Au8; 200_000]).unwrap();
        do_split(
            &input,
            &manifest,
            SplitPolicy {
                part_size: 4096,
                force: false,
            },
            &JobControl::new(),
        );
        let ctl = JobControl::new();
        ctl.cancel();
        let mg = do_merge(&manifest, &out, false, &ctl);
        assert!(mg.cancelled, "expected a cancelled outcome, got {mg:?}");
        assert!(!out.exists(), "a cancelled merge leaves no output");
    }

    #[test]
    fn append_verify_and_extract_through_the_worker_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let carrier = dir.path().join("carrier.bin");
        let source = dir.path().join("appended.bin");
        let payload = b"gui append worker payload".to_vec();
        std::fs::write(&carrier, b"carrier").unwrap();
        std::fs::write(&source, &payload).unwrap();

        let ap = do_append(&carrier, &[source], &JobControl::new());
        assert!(ap.ok, "append failed: {}", ap.headline);
        assert!(
            ap.headline.contains("Appended 1 file(s)"),
            "{}",
            ap.headline
        );

        let listed = do_append_list(&carrier, &JobControl::new());
        assert!(listed.ok, "verify failed: {}", listed.headline);
        assert!(
            listed.headline.contains("Chain intact"),
            "{}",
            listed.headline
        );

        let out_dir = dir.path().join("recovered");
        std::fs::create_dir(&out_dir).unwrap();
        let ex = do_extract_all(&carrier, &out_dir, false, &JobControl::new());
        assert!(ex.ok, "extract failed: {}", ex.headline);
        assert_eq!(std::fs::read(out_dir.join("original")).unwrap(), b"carrier");
        let record = std::fs::read(out_dir.join("001-appended.bin")).unwrap();
        assert_eq!(record, payload);
    }

    #[test]
    fn cancelled_append_leaves_the_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let carrier = dir.path().join("carrier.bin");
        let source = dir.path().join("big.bin");
        std::fs::write(&carrier, b"unchanged").unwrap();
        std::fs::write(&source, vec![1u8; 100_000]).unwrap();
        let ctl = JobControl::new();
        ctl.cancel();
        let ap = do_append(&carrier, &[source], &ctl);
        assert!(ap.cancelled, "expected a cancelled outcome, got {ap:?}");
        assert_eq!(std::fs::read(&carrier).unwrap(), b"unchanged");
    }

    #[test]
    fn decoy_write_refuses_without_the_confirmation_box() {
        let dir = tempfile::tempdir().unwrap();
        let opts = ffimzo_files::decoy::DecoyOptions {
            count: 2,
            ..ffimzo_files::decoy::DecoyOptions::default()
        };
        let refused = do_decoy_write(dir.path(), &opts, false, &JobControl::new());
        assert!(!refused.ok);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        // The preview never writes either.
        let plan = plan_decoys(dir.path(), &opts);
        assert!(plan.ok && plan.headline.contains("Plan only"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        let written = do_decoy_write(dir.path(), &opts, true, &JobControl::new());
        assert!(written.ok, "decoy write failed: {}", written.headline);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn randbytes_writes_the_encoded_length_and_refuses_to_clobber() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("noise.hex");
        let req = RandbytesRequest {
            bytes: 32,
            count: 1,
            encoding: OutputEncoding::Hex,
            output: out.clone(),
            force: false,
        };
        let ok = do_randbytes(&req, &JobControl::new());
        assert!(ok.ok, "randbytes failed: {}", ok.headline);
        // 32 bytes -> 64 hex characters.
        assert_eq!(std::fs::read(&out).unwrap().len(), 64);

        // A second run without force is refused and leaves the file unchanged.
        let before = std::fs::read(&out).unwrap();
        let refused = do_randbytes(&req, &JobControl::new());
        assert!(!refused.ok, "an existing target must be refused");
        assert!(refused.headline.contains("already exists"));
        assert_eq!(std::fs::read(&out).unwrap(), before);

        // The caps are enforced before any byte is written.
        let over = RandbytesRequest {
            bytes: rb::MAX_BYTES + 1,
            ..req.clone()
        };
        let capped = do_randbytes(&over, &JobControl::new());
        assert!(!capped.ok && capped.headline.contains("exceeds the limit"));
        // The parse helper accepts the same K/M/G suffixes as the CLI.
        assert_eq!(parse_randbytes_bytes("4K"), Some(4096));
        assert_eq!(parse_randbytes_bytes("nope"), None);
    }

    // -----------------------------------------------------------------------
    // WO36a item 1 — picking, path handling and the output preview
    // -----------------------------------------------------------------------

    #[test]
    fn pick_purpose_accepts_only_its_kind() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        std::fs::write(&file, b"x").unwrap();
        let missing = dir.path().join("nope.txt");

        assert!(PickPurpose::ExistingFile.accepts(&file));
        assert!(!PickPurpose::ExistingFile.accepts(dir.path()));
        assert!(!PickPurpose::ExistingFile.accepts(&missing));

        assert!(PickPurpose::Directory.accepts(dir.path()));
        assert!(!PickPurpose::Directory.accepts(&file));
        assert!(PickPurpose::Directory
            .refusal(&file)
            .contains("not a directory"));

        // A save path may or may not exist — but never a directory.
        assert!(PickPurpose::SavePath.accepts(&missing));
        assert!(PickPurpose::SavePath.accepts(&file));
        assert!(!PickPurpose::SavePath.accepts(dir.path()));
    }

    #[test]
    fn path_input_refuses_multiline_and_control_characters_with_an_explanation() {
        assert_eq!(clean_path_input(""), Err(PathInputError::Empty));
        match clean_path_input("/a/b\n/c/d") {
            Err(PathInputError::Multiline { lines }) => assert!(lines >= 2),
            other => panic!("a multi-line paste must be refused: {other:?}"),
        }
        match clean_path_input("a\tb") {
            Err(e) => {
                assert_eq!(e, PathInputError::Control { ch: '\t' });
                assert!(e.message().contains("U+0009"), "{}", e.message());
                assert!(!e.remedy().is_empty());
                assert_eq!(e.class(), OutcomeClass::InvalidInput);
            }
            other => panic!("a control character must be refused: {other:?}"),
        }
        assert_eq!(
            clean_path_input("  /a/b  "),
            Err(PathInputError::SurroundingWhitespace)
        );
        // A space *inside* a name is legal and is not touched.
        assert_eq!(clean_path_input("/a/b c"), Ok(PathBuf::from("/a/b c")));
        assert_eq!(PathInputError::Empty.class(), OutcomeClass::MissingInput);
    }

    #[test]
    fn display_path_is_lossy_and_is_never_parsed_back() {
        let raw = "a\tb";
        let disp = display_path(Path::new(raw));
        assert!(disp.contains("\\u{0009}"), "{disp}");
        assert_ne!(disp, raw, "the display escapes the control character");
        // Parsing the *display* text would yield a different path...
        assert_ne!(clean_path_input(&disp).unwrap(), PathBuf::from(raw));
        // ...and the raw control character is refused, so no path is ever
        // reconstructed by parsing a rendered string.
        assert!(clean_path_input(raw).is_err());
    }

    #[test]
    fn output_preview_states_the_destination_and_the_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("out.bin");
        let p = preview_output(&missing, false);
        assert_eq!(p.existing, ExistingTarget::Nothing);
        assert!(p.headline().contains("does not exist"));
        assert!(!p.destructive_overwrite && !p.has_valuable_existing_output());

        let existing = dir.path().join("old.bin");
        std::fs::write(&existing, vec![0u8; 10]).unwrap();
        let p = preview_output(&existing, false);
        assert_eq!(p.existing, ExistingTarget::File { bytes: 10 });
        assert!(p.has_valuable_existing_output());
        assert!(!p.destructive_overwrite);
        assert!(p.headline().contains("will NOT be replaced"));
        assert!(p.headline().contains("10 bytes"));

        let p = preview_output(&existing, true);
        assert!(p.destructive_overwrite);
        assert!(p.headline().contains("REPLACED"));

        let p = preview_output(dir.path(), true);
        assert_eq!(p.existing, ExistingTarget::Directory);
        assert!(p.headline().contains("not a valid output"));
    }

    // -----------------------------------------------------------------------
    // WO36a item 3 — keyboard ownership and the primary dispatch
    // -----------------------------------------------------------------------

    #[test]
    fn primary_target_covers_every_pane_and_follows_the_sub_task() {
        for pane in PaneId::ALL {
            let t = primary_target(
                pane,
                SplitMergeTask::Split,
                UtilitiesTask::Append,
                PgpTask::Encrypt,
            );
            assert!(
                t != PrimaryTarget::None || pane == PaneId::Settings,
                "{pane:?} must have a primary action"
            );
        }
        // The old bug: the Split / Merge pane always chose Split.
        assert_eq!(
            primary_target(
                PaneId::SplitMerge,
                SplitMergeTask::Merge,
                UtilitiesTask::Append,
                PgpTask::Encrypt
            ),
            PrimaryTarget::Merge
        );
        assert_eq!(
            primary_target(
                PaneId::SplitMerge,
                SplitMergeTask::Split,
                UtilitiesTask::Append,
                PgpTask::Encrypt
            ),
            PrimaryTarget::Split
        );
        // And the Utilities pane follows its own sub-task.
        for (task, expected) in [
            (UtilitiesTask::Append, PrimaryTarget::Append),
            (UtilitiesTask::ListVerify, PrimaryTarget::AppendList),
            (UtilitiesTask::Extract, PrimaryTarget::Extract),
            (UtilitiesTask::Decoy, PrimaryTarget::Decoy),
            (UtilitiesTask::Randbytes, PrimaryTarget::Randbytes),
        ] {
            assert_eq!(
                primary_target(
                    PaneId::Utilities,
                    SplitMergeTask::Split,
                    task,
                    PgpTask::Encrypt
                ),
                expected
            );
        }
        // The PGP pane follows its own tab.
        for (task, expected) in [
            (PgpTask::Encrypt, PrimaryTarget::PgpEncrypt),
            (PgpTask::Decrypt, PrimaryTarget::PgpDecrypt),
        ] {
            assert_eq!(
                primary_target(
                    PaneId::Pgp,
                    SplitMergeTask::Split,
                    UtilitiesTask::Append,
                    task
                ),
                expected
            );
        }
        assert_eq!(
            primary_target(
                PaneId::Password,
                SplitMergeTask::Split,
                UtilitiesTask::Append,
                PgpTask::Encrypt
            ),
            PrimaryTarget::Genpass
        );
    }

    #[test]
    fn global_shortcuts_follow_focus() {
        let open = FocusContext {
            modal_open: true,
            text_edit_focused: false,
        };
        // A modal blocks every global chord, including the destructive run.
        assert_eq!(route_global_shortcut(None, true, false, open), None);
        assert_eq!(route_global_shortcut(Some(4), false, false, open), None);
        assert_eq!(route_global_shortcut(None, false, true, open), None);

        // A focused text field keeps Enter, but not the non-conflicting chords.
        let text = FocusContext {
            modal_open: false,
            text_edit_focused: true,
        };
        assert_eq!(route_global_shortcut(None, true, false, text), None);
        assert_eq!(
            route_global_shortcut(None, false, true, text),
            Some(GlobalShortcut::CycleTheme)
        );
        assert_eq!(
            route_global_shortcut(Some(2), false, false, text),
            Some(GlobalShortcut::SwitchPane(2))
        );

        let free = FocusContext::default();
        assert_eq!(
            route_global_shortcut(None, true, false, free),
            Some(GlobalShortcut::RunPrimary)
        );
    }

    // -----------------------------------------------------------------------
    // WO36a item 4 — cancellability and honest partial outcomes
    // -----------------------------------------------------------------------

    #[test]
    fn every_operation_has_a_cancellability_row_and_a_stated_boundary() {
        for op in [
            Operation::Encrypt,
            Operation::Decrypt,
            Operation::Hash,
            Operation::Genpass,
            Operation::Shred,
            Operation::Split,
            Operation::Merge,
            Operation::Append,
            Operation::Decoy,
            Operation::Randbytes,
            Operation::PgpEncrypt,
            Operation::PgpDecrypt,
        ] {
            let row = cancellability(op);
            assert_eq!(row.operation, op);
            assert!(!row.boundary.is_empty() && !row.outcome.is_empty());
            if !row.cancellable {
                assert!(
                    row.boundary.contains("n/a"),
                    "{op:?} must say why it is not stoppable"
                );
            }
        }
        assert!(cancellability(Operation::Shred)
            .boundary
            .contains("between files"));
        assert!(!cancellability(Operation::Decoy).cancellable);
        assert!(cancellability(Operation::Randbytes).cancellable);
    }

    #[test]
    fn a_batch_with_failures_is_not_ok_and_a_stop_is_reported_from_the_counts() {
        let opts = ffimzo_files::shred::Options::new(PathBuf::from("/tmp/sandbox"));

        let failed = ffimzo_files::shred::Summary {
            planned: 4,
            deleted: 3,
            failed: 1,
            stopped: false,
        };
        let o = shred_summary_outcome(&failed, &opts, vec![]);
        assert!(!o.ok, "a summary with failures must never be ok");
        assert!(o.class.is_real_failure());
        assert!(o.headline.contains("failed=1"), "{}", o.headline);
        assert!(!o.remedy.is_empty(), "a failure carries a remedy");
        assert_eq!(
            o.partial.as_ref().unwrap().destination,
            DestinationState::Partial
        );

        let stopped = ffimzo_files::shred::Summary {
            planned: 5,
            deleted: 2,
            failed: 0,
            stopped: true,
        };
        let o = shred_summary_outcome(&stopped, &opts, vec![]);
        assert!(o.cancelled && !o.ok);
        assert!(
            o.headline.contains("stopped between files"),
            "{}",
            o.headline
        );
        assert!(!o.headline.contains("no output was written"));
        let partial = o.partial.unwrap();
        assert_eq!(partial.processed, vec!["2 file(s) deleted".to_string()]);
        assert!(partial.not_processed[0].contains('3'));
        assert_eq!(partial.destination, DestinationState::Partial);

        let clean = ffimzo_files::shred::Summary {
            planned: 2,
            deleted: 2,
            failed: 0,
            stopped: false,
        };
        assert!(shred_summary_outcome(&clean, &opts, vec![]).ok);
    }

    #[test]
    fn cancelled_outcomes_only_claim_no_output_for_the_atomic_operations() {
        assert!(JobOutcome::cancelled(Operation::Encrypt)
            .headline
            .contains("no output was written"));
        for op in [Operation::Shred, Operation::Randbytes] {
            let o = JobOutcome::stopped(
                op,
                "stopped between files — 1 written, 2 not",
                PartialReport {
                    processed: vec!["1".into()],
                    not_processed: vec!["2".into()],
                    destination: DestinationState::Partial,
                },
                false,
            );
            assert!(!o.headline.contains("no output was written"), "{op:?}");
            assert!(o.partial.is_some());
        }
    }

    /// Real filesystem evidence: stop before the first file and stop after a
    /// known number of files, with the report checked against what is on disk.
    #[test]
    fn shred_stops_between_files_and_reports_what_is_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for i in 0..5 {
            std::fs::write(root.join(format!("f{i}.bin")), vec![7u8; 64]).unwrap();
        }
        let targets: Vec<PathBuf> = (0..5).map(|i| root.join(format!("f{i}.bin"))).collect();
        let mut opts = ffimzo_files::shred::Options::new(root.clone());
        opts.dry_run = false;
        opts.confirmed = true;
        opts.recursive = true;

        // Stop before the first file.
        let before = std::fs::read_dir(&root).unwrap().count();
        let o = do_shred_with(&targets, &opts, || false);
        assert!(o.cancelled, "{o:?}");
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            before,
            "a stop before the first file deletes nothing"
        );
        assert_eq!(o.partial.unwrap().destination, DestinationState::Unchanged);

        // Stop after a known number of files. The predicate is consulted once for
        // the target subtree and once before each entry.
        let mut calls = 0;
        let o = do_shred_with(&targets, &opts, || {
            calls += 1;
            calls <= 3
        });
        assert!(o.cancelled, "{o:?}");
        assert!(
            o.headline.contains("stopped between files"),
            "{}",
            o.headline
        );
        let partial = o.partial.unwrap();
        let deleted: usize = partial.processed[0]
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            (1..5).contains(&deleted),
            "the batch stopped part-way: {deleted} deleted"
        );
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            5 - deleted,
            "the reported count matches what is on disk"
        );
    }

    #[test]
    fn randbytes_stops_between_files_and_names_what_was_written() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("noise.bin");
        let req = RandbytesRequest {
            bytes: 8,
            count: 3,
            encoding: OutputEncoding::Raw,
            output: out.clone(),
            force: false,
        };
        let o = do_randbytes_with(&req, |written| written < 2);
        assert!(o.cancelled, "{o:?}");
        let present: Vec<PathBuf> = (1..=3u32)
            .map(|i| rb::indexed_output(&out, i, 3))
            .filter(|p| p.exists())
            .collect();
        assert_eq!(present.len(), 2, "stops after the second file completes");
        let partial = o.partial.unwrap();
        assert_eq!(partial.processed.len(), 2);
        assert_eq!(partial.not_processed.len(), 1);
        assert!(
            !o.headline.contains("no output was written"),
            "{}",
            o.headline
        );
    }

    // -----------------------------------------------------------------------
    // WO36a item 5 — typed outcomes, remedies and the plan-bound confirmation
    // -----------------------------------------------------------------------

    #[test]
    fn outcome_classes_route_red_only_to_real_failures() {
        for c in [
            OutcomeClass::AuthenticationFailure,
            OutcomeClass::IoFailure,
            OutcomeClass::Internal,
        ] {
            assert!(c.is_real_failure(), "{c:?}");
        }
        for c in [
            OutcomeClass::MissingInput,
            OutcomeClass::InvalidInput,
            OutcomeClass::DestinationExists,
            OutcomeClass::PolicyRefusal,
            OutcomeClass::Refused,
        ] {
            assert!(c.is_notice() && !c.is_real_failure(), "{c:?}");
        }
        assert!(!OutcomeClass::Ok.is_real_failure() && !OutcomeClass::Cancelled.is_real_failure());

        // Both a failure and a notice carry a remedy.
        let f = JobOutcome::failure(
            Operation::Decrypt,
            OutcomeClass::AuthenticationFailure,
            "authentication failed",
            "re-check the passphrase",
        );
        assert!(!f.remedy.is_empty() && f.class.is_real_failure() && !f.ok);
        let n = JobOutcome::notice(
            Operation::Hash,
            OutcomeClass::MissingInput,
            "choose a file",
            "pick a file with the picker",
        );
        assert!(!n.remedy.is_empty() && n.class.is_notice() && !n.ok);
        // A real core error is classified by variant, never by its text.
        assert_eq!(
            classify_file_error(&FileError::Authentication),
            OutcomeClass::AuthenticationFailure
        );
    }

    #[test]
    fn confirm_plan_fingerprint_tracks_the_plan() {
        let a = ConfirmPlan::new("t", vec!["delete 3 files".into()]);
        let b = ConfirmPlan::new("t", vec!["delete 4 files".into()]);
        assert!(
            !a.matches(b.fingerprint),
            "a changed plan is a different plan"
        );
        assert!(a.matches(a.fingerprint));
        assert_eq!(
            plan_fingerprint(&["x".to_string()]),
            plan_fingerprint(&["x".to_string()])
        );
    }

    // -----------------------------------------------------------------------
    // WO40 — PGP paste-tool worker bodies
    // -----------------------------------------------------------------------

    fn pgp_fixture(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../ffimzo-pgp/tests/fixtures")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()))
    }

    #[test]
    fn pgp_encrypt_then_decrypt_round_trips_through_the_worker_bodies() {
        let pub_key = pgp_fixture("recipient.pub.asc");
        let sec_key = pgp_fixture("recipient.sec.asc");
        let plain = "hello from ffimzo-gui\r\nsecond line\n";

        let enc = do_pgp_encrypt(plain, &pub_key);
        assert!(enc.outcome.ok, "{:?}", enc.outcome);
        assert_eq!(enc.outcome.op, Operation::PgpEncrypt);
        assert!(enc.output.starts_with("-----BEGIN PGP MESSAGE-----"));

        let dec = do_pgp_decrypt(&enc.output, &sec_key, "");
        assert!(dec.outcome.ok, "{:?}", dec.outcome);
        assert_eq!(dec.outcome.op, Operation::PgpDecrypt);
        assert_eq!(dec.output, plain);

        // Protected key round-trip with passphrase.
        let prot_pub = pgp_fixture("protected.pub.asc");
        let prot_sec = pgp_fixture("protected.sec.asc");
        let enc_p = do_pgp_encrypt("protected body\n", &prot_pub);
        assert!(enc_p.outcome.ok, "{:?}", enc_p.outcome);
        let dec_p = do_pgp_decrypt(&enc_p.output, &prot_sec, "ffimzo-test-passphrase");
        assert!(dec_p.outcome.ok, "{:?}", dec_p.outcome);
        assert_eq!(dec_p.output, "protected body\n");
    }

    #[test]
    fn pgp_decrypt_refuses_wrong_passphrase_and_bad_input() {
        let prot_pub = pgp_fixture("protected.pub.asc");
        let prot_sec = pgp_fixture("protected.sec.asc");
        let enc = do_pgp_encrypt("secret text", &prot_pub);
        assert!(enc.outcome.ok, "{:?}", enc.outcome);

        let wrong_pw = do_pgp_decrypt(&enc.output, &prot_sec, "not-the-passphrase");
        assert!(!wrong_pw.outcome.ok);
        assert!(wrong_pw.output.is_empty());
        assert!(!wrong_pw.outcome.remedy.is_empty());

        let bad_armor = do_pgp_decrypt("not a pgp message", &prot_sec, "ffimzo-test-passphrase");
        assert!(!bad_armor.outcome.ok);
        assert!(bad_armor.output.is_empty());
        assert!(!bad_armor.outcome.remedy.is_empty());

        let empty_enc = do_pgp_encrypt("", &prot_pub);
        assert!(!empty_enc.outcome.ok);
        assert_eq!(empty_enc.outcome.class, OutcomeClass::MissingInput);
        assert!(empty_enc.output.is_empty());
    }

    #[test]
    fn pgp_recipient_readout_describes_valid_and_refuses_bad_keys() {
        let pub_key = pgp_fixture("recipient.pub.asc");
        let info = pgp_recipient_readout(&pub_key).expect("valid recipient key");
        assert!(info.can_encrypt);
        assert!(info.fingerprint.replace(' ', "").contains("8375AB6E"));
        assert!(info.user_id.is_some());

        let signonly = pgp_fixture("signonly.pub.asc");
        let so_info = pgp_recipient_readout(&signonly).expect("parses signing-only cert");
        assert!(!so_info.can_encrypt);

        assert!(pgp_recipient_readout("not a public key").is_err());
    }
}
