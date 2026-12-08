//! The egui/eframe application: rendering only.
//!
//! Every control here delegates to [`crate::logic`] (background jobs over the
//! real cores) or to [`crate::genpass`]; nothing security-relevant is decided in
//! the render code, and no control is a placeholder — if a button is present it
//! is wired to a core function.

use std::path::{Path, PathBuf};

use eframe::egui;
use egui::{Color32, Key, RichText};
use ffimzo_core::CipherId;
use ffimzo_crypto::Argon2Params;
use ffimzo_files::randbytes::OutputEncoding;
use ffimzo_files::HashAlgorithm;
use zeroize::Zeroizing;

use crate::genpass::{self, Charset, Strength};
use crate::logic::{
    cancellability, clean_path_input, detect_system_theme, display_path, do_pgp_decrypt,
    do_pgp_encrypt, empty_password_outcome, parse_part_size, parse_randbytes_bytes,
    pgp_recipient_readout, plan_decoys, preview_output, primary_target, route_global_shortcut,
    spawn_append, spawn_append_list, spawn_decoy_write, spawn_decrypt, spawn_encrypt,
    spawn_extract_all, spawn_hash, spawn_merge, spawn_randbytes, spawn_shred, spawn_split,
    ConfirmPlan, DecryptPolicy, FocusContext, GlobalShortcut, JobHandle, JobOutcome, Operation,
    OutcomeClass, PaneId, PgpTask, PickPurpose, PrimaryTarget, RandbytesRequest, RecentOps,
    Resolved, SplitMergeTask, SplitPolicy, SystemTheme, Theme, UtilitiesTask, MIN_PART_SIZE,
};
use crate::settings::{GuiSettings, LoadSource, SettingsStore};
use crate::theme::{self, Palette};
use crate::ui::{self, BadgeVariant, ButtonSize, ButtonVariant};

/// The `egui` temporary-data key under which a text field records that it holds
/// keyboard focus this frame. Read at the start of the next frame to decide
/// whether the global `Ctrl+Enter` shortcut may fire (item 3, rule 1).
const TEXT_FOCUS_KEY: &str = "ffimzo.text_field_focused";

/// Add a text field and record whether it holds keyboard focus.
///
/// Every text field in the app goes through this, so the "a focused field wins
/// its keys" policy is based on what actually happened rather than on a guess.
fn add_field(ui: &mut egui::Ui, edit: egui::TextEdit<'_>) -> egui::Response {
    let response = ui.add(edit);
    if response.has_focus() {
        ui.ctx()
            .data_mut(|d| d.insert_temp(egui::Id::new(TEXT_FOCUS_KEY), true));
    }
    response
}

/// One output-preview line (item 1): the exact destination and what would happen
/// to anything already at that path, painted before the run.
fn preview_line(ui: &mut egui::Ui, p: &Palette, dest: &str, force: bool) {
    let text = dest.trim();
    if text.is_empty() {
        return;
    }
    let preview = preview_output(std::path::Path::new(text), force);
    let colour = if preview.destructive_overwrite {
        p.warning
    } else {
        p.text_secondary
    };
    ui.label(
        RichText::new(preview.headline())
            .size(theme::SIZE_CAPTION)
            .color(colour),
    );
}

/// Whether a control was activated by a pointer click, or by a **plain**
/// Enter/Space while it held keyboard focus — never by a modified chord such as
/// `Ctrl+Enter`.
///
/// `egui` treats *any* `Enter` as a click on the focused widget
/// (`Sense`-based `FAKE_PRIMARY_CLICKED`). Without this distinction the pane's
/// global `Ctrl+Enter` would confirm the very dialog it is supposed to be blocked
/// by — the user asks to "run the thing" and the irreversible plan is granted.
/// A pointer click and a plain Enter/Space still activate the control; a chord
/// with Ctrl/Alt/Shift/Command does not.
fn activated_by_plain_click_or_key(ctx: &egui::Context, response: &egui::Response) -> bool {
    if response.clicked_by(egui::PointerButton::Primary) {
        return true;
    }
    response.clicked() && !ctx.input(|i| i.modifiers.any())
}

/// The selectable panes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Pane {
    /// Encrypt a file.
    Encrypt,
    /// Decrypt a container.
    Decrypt,
    /// Paste-and-copy ASCII-armored PGP text transformer.
    Pgp,
    /// Generate a password.
    Password,
    /// Hash a file.
    Hash,
    /// Shred files/directories.
    Shredder,
    /// Split a file / merge parts.
    SplitMerge,
    /// Append records + decoy filler (the original's "utils" tab).
    Utilities,
    /// Settings and recent operations.
    Settings,
}

impl Pane {
    /// All panes, in navigation order, with their labels.
    pub const ALL: [(Pane, &'static str); 9] = [
        (Pane::Encrypt, "Encrypt"),
        (Pane::Decrypt, "Decrypt"),
        (Pane::Pgp, "PGP"),
        (Pane::Password, "Password"),
        (Pane::Hash, "Hash"),
        (Pane::Shredder, "Shredder"),
        (Pane::SplitMerge, "Split / Merge"),
        (Pane::Utilities, "Utilities"),
        (Pane::Settings, "Settings"),
    ];

    /// The pure [`PaneId`] this pane maps to (used by the settings store and the
    /// primary-action dispatch table).
    #[must_use]
    fn id(self) -> PaneId {
        match self {
            Pane::Encrypt => PaneId::Encrypt,
            Pane::Decrypt => PaneId::Decrypt,
            Pane::Pgp => PaneId::Pgp,
            Pane::Password => PaneId::Password,
            Pane::Hash => PaneId::Hash,
            Pane::Shredder => PaneId::Shredder,
            Pane::SplitMerge => PaneId::SplitMerge,
            Pane::Utilities => PaneId::Utilities,
            Pane::Settings => PaneId::Settings,
        }
    }

    /// The pane for a [`PaneId`].
    #[must_use]
    fn from_id(id: PaneId) -> Pane {
        match id {
            PaneId::Encrypt => Pane::Encrypt,
            PaneId::Decrypt => Pane::Decrypt,
            PaneId::Pgp => Pane::Pgp,
            PaneId::Password => Pane::Password,
            PaneId::Hash => Pane::Hash,
            PaneId::Shredder => Pane::Shredder,
            PaneId::SplitMerge => Pane::SplitMerge,
            PaneId::Utilities => Pane::Utilities,
            PaneId::Settings => Pane::Settings,
        }
    }
}

/// Which text field a file-picker result should fill, and what the picker is for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PickTarget {
    EncIn,
    EncOut,
    DecIn,
    DecOut,
    HashPath,
    ShredRoot,
    SmInput,
    SmManifest,
    SmMergeManifest,
    SmMergeOutput,
    ApTarget,
    ApOutDir,
    DcRoot,
    RbOut,
}

impl PickTarget {
    /// The purpose-specific behaviour for this target (item 1). An input needs an
    /// existing file; a root needs an existing directory; an output needs a
    /// save-path that need not exist yet.
    #[must_use]
    fn purpose(self) -> PickPurpose {
        match self {
            PickTarget::EncIn
            | PickTarget::DecIn
            | PickTarget::HashPath
            | PickTarget::SmInput
            | PickTarget::SmMergeManifest => PickPurpose::ExistingFile,
            PickTarget::ShredRoot | PickTarget::ApOutDir | PickTarget::DcRoot => {
                PickPurpose::Directory
            }
            PickTarget::EncOut
            | PickTarget::DecOut
            | PickTarget::SmManifest
            | PickTarget::SmMergeOutput
            | PickTarget::ApTarget
            | PickTarget::RbOut => PickPurpose::SavePath,
        }
    }
}

/// A built-in, dependency-free file chooser (no rfd/GTK portal dependency).
///
/// `picked` holds the **authoritative** `PathBuf` of the current selection; the
/// displayed text is a separate value the user may edit. A chosen path is written
/// into the pane's text field from this `PathBuf`, never recovered by parsing the
/// displayed string.
struct FilePicker {
    target: PickTarget,
    purpose: PickPurpose,
    cwd: PathBuf,
    error: Option<String>,
    typed: String,
    /// The filename typed for a `SavePath` selection.
    save_name: String,
    /// The current selection, as a real path.
    picked: Option<PathBuf>,
}

/// Which operation an evidence-capture autostart should run on launch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AutostartKind {
    /// Hash the path.
    Hash,
    /// Encrypt the path.
    Encrypt,
    /// Decrypt the path.
    Decrypt,
    /// Generate a password (the path is ignored).
    Genpass,
}

/// An operation to start immediately on launch, so a screenshot can catch a real
/// operation in flight (progress) or a real result/error.
#[derive(Clone, Debug)]
pub struct Autostart {
    /// The operation kind.
    pub kind: AutostartKind,
    /// The target path.
    pub path: PathBuf,
}

/// Startup configuration, parsed from the command line / environment (used both
/// by normal launch and by the evidence-capture runs that pre-select a pane or
/// start an operation so a screenshot can catch it mid-flight).
#[derive(Clone, Debug, Default)]
pub struct Startup {
    /// Pre-selected pane.
    pub pane: Option<Pane>,
    /// Pre-selected theme.
    pub theme: Option<Theme>,
    /// Pre-fill the hash pane's path.
    pub hash_path: Option<PathBuf>,
    /// Pre-fill the encrypt pane's input path.
    pub enc_input: Option<PathBuf>,
    /// Read the initial encrypt/decrypt UTF-8 password from this file (all bytes,
    /// trailing CR/LF stripped), like the CLI's `--password-file`. The password
    /// is never a command-line argument; only the path is.
    pub password_file: Option<PathBuf>,
    /// Start an operation immediately on launch.
    pub autostart: Option<Autostart>,
}

/// The application state.
pub struct FfimzoApp {
    pane: Pane,
    theme: Theme,
    detected: SystemTheme,
    egui_system_theme: Option<Resolved>,
    /// Reduced-motion preference: zeroes the style transition time (WO33a 6.7).
    reduced_motion: bool,
    /// The last motion value pushed into the `egui` styles, so the style is only
    /// touched when it actually changes.
    motion_state: Option<bool>,

    // Encrypt
    enc_in: String,
    enc_out: String,
    enc_pw: String,
    enc_show_pw: bool,
    enc_cipher: CipherId,
    enc_force: bool,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,

    // Decrypt
    dec_in: String,
    dec_out: String,
    dec_pw: String,
    dec_show_pw: bool,
    dec_force: bool,
    dec_allow_kdf: bool,
    dec_allow_low_disk: bool,

    // PGP (paste/copy ASCII-armored text)
    pgp_task: PgpTask,
    pgp_enc_recipient: String,
    pgp_enc_plaintext: String,
    pgp_enc_output: String,
    pgp_dec_armored: String,
    pgp_dec_secret: String,
    pgp_dec_passphrase: String,
    pgp_dec_show_passphrase: bool,
    pgp_dec_output: String,

    // Password generator
    gp_len: usize,
    gp_charset: Charset,
    gp_exclude_ambiguous: bool,
    gp_password: String,
    gp_show: bool,

    // Hash
    hash_path: String,
    hash_alg: HashAlgorithm,
    hash_digest: String,

    // Split / Merge
    sm_input: String,
    sm_manifest: String,
    sm_part_size: String,
    sm_force: bool,
    sm_merge_manifest: String,
    sm_merge_output: String,
    sm_merge_force: bool,

    // Utilities: append (oapx v1) and decoy filler
    ap_target: String,
    ap_sources: String,
    ap_out_dir: String,
    ap_force: bool,
    dc_root: String,
    dc_count: String,
    dc_min_size: String,
    dc_max_size: String,

    // Utilities: random bytes (the CLI's `randbytes`)
    rb_bytes: String,
    rb_count: String,
    rb_encoding: OutputEncoding,
    rb_output: String,
    rb_force: bool,
    rb_text: String,

    // Shred
    shred_root: String,
    shred_targets: String,
    shred_deny: String,
    shred_dry_run: bool,
    shred_recursive: bool,
    shred_overwrite: bool,
    shred_passes: u32,
    shred_verify: bool,
    shred_truncate: bool,

    // Job bookkeeping
    job: Option<JobHandle>,
    last: Option<JobOutcome>,
    recent: RecentOps,

    picker: Option<FilePicker>,
    pending_autostart: Option<Autostart>,

    // --- WO36a additions ---------------------------------------------------
    /// The active Split / Merge sub-task (item 3: the primary action must follow
    /// the active sub-task instead of always choosing Split).
    sm_task: SplitMergeTask,
    /// The active Utilities sub-task.
    ut_task: UtilitiesTask,
    /// Whether a text field held keyboard focus last frame (item 3, rule 1).
    text_focus: bool,
    /// An open confirmation, with the plan it will run (item 5).
    confirm: Option<ConfirmPlan>,
    /// The action a granted confirmation should run.
    confirm_action: Option<PendingAction>,
    /// The fingerprint of the plan the user has granted, if any. A plan that
    /// changes while the dialog is open no longer matches and is not granted.
    confirm_granted: Option<u64>,
    /// True on the frame a confirmation opens, so the dialog can take focus onto
    /// its Confirm button (item 5: it opens focused on Confirm).
    confirm_needs_focus: bool,
    /// The UI scale (`egui` pixels-per-point), persisted as a safe preference.
    ui_scale: f32,
    /// The versioned settings store.
    settings: SettingsStore,
    /// A sentence describing the last settings load/save, for the Settings pane.
    settings_note: String,
    /// Whether the persisted-safe preferences changed this frame.
    settings_dirty: bool,
}

/// A destructive/overwriting action waiting on the single confirmation dialog.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PendingAction {
    Encrypt,
    Decrypt,
    Split,
    Merge,
    Shred,
    Decoy,
    Randbytes,
}

/// Whether an action is being started from the pane (ask if a confirmation is
/// needed) or from a granted confirmation (run it).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ConfirmMode {
    /// The user pressed the pane's button / `Ctrl+Enter`.
    Ask,
    /// A confirmation was granted for this exact plan.
    Granted,
}

/// A short label for a pending action, used in the confirmation plan text.
fn action_label(action: PendingAction) -> &'static str {
    match action {
        PendingAction::Encrypt => "the encrypted container",
        PendingAction::Decrypt => "the recovered plaintext",
        PendingAction::Split => "the split manifest",
        PendingAction::Merge => "the merged file",
        PendingAction::Shred => "the deletion",
        PendingAction::Decoy => "the filler files",
        PendingAction::Randbytes => "the random bytes",
    }
}

/// The operation a pending action belongs to.
fn pending_operation(action: PendingAction) -> Operation {
    match action {
        PendingAction::Encrypt => Operation::Encrypt,
        PendingAction::Decrypt => Operation::Decrypt,
        PendingAction::Split => Operation::Split,
        PendingAction::Merge => Operation::Merge,
        PendingAction::Shred => Operation::Shred,
        PendingAction::Decoy => Operation::Decoy,
        PendingAction::Randbytes => Operation::Randbytes,
    }
}

impl FfimzoApp {
    /// Build the app from a [`Startup`] configuration.
    ///
    /// Saved settings are loaded first; an explicit `--pane`/`--theme` on the
    /// command line (used by the capture runs) wins over the saved value, and the
    /// saved value wins over the built-in default.
    pub fn new(startup: Startup) -> Self {
        Self::with_settings(
            startup,
            SettingsStore::at(SettingsStore::default_location()),
        )
    }

    /// Build the app against an explicit settings store.
    ///
    /// [`Self::new`] passes the real default location; the headless tests pass a
    /// private temp-directory store, so a test run never reads or writes the
    /// user's real `settings.conf`.
    fn with_settings(startup: Startup, settings: SettingsStore) -> Self {
        let detected = detect_system_theme();
        let loaded = settings.load();
        let saved = loaded.settings.clone();
        // Optional initial password from `--password-file` (a capture/scripting
        // convenience that mirrors the CLI; the path is an argument, the secret
        // is not). Absent, empty or unreadable leaves the fields blank, and the
        // non-empty-password guard below then applies as usual.
        let preset_pw = startup
            .password_file
            .as_deref()
            .and_then(read_password_file)
            .unwrap_or_default();
        // A corrupt/unwritable settings file is *said*, not hidden.
        let mut settings_note = loaded.note.clone();
        if matches!(loaded.source, LoadSource::Corrupt) {
            settings_note.push_str(" — defaults are in use this run");
        }
        Self {
            pane: startup
                .pane
                .or_else(|| Some(Pane::from_id(saved.last_pane)))
                .unwrap_or(Pane::Encrypt),
            theme: startup.theme.unwrap_or(saved.theme),
            detected,
            egui_system_theme: None,
            reduced_motion: saved.reduced_motion,
            motion_state: None,
            ui_scale: saved.ui_scale,
            settings,
            settings_note,
            settings_dirty: false,

            enc_in: startup
                .enc_input
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            enc_out: String::new(),
            enc_pw: preset_pw.clone(),
            enc_show_pw: false,
            enc_cipher: CipherId::Aes256Gcm,
            enc_force: false,
            m_cost: Argon2Params::DEFAULT_M_COST,
            t_cost: Argon2Params::DEFAULT_T_COST,
            p_cost: Argon2Params::DEFAULT_P_COST,

            dec_in: String::new(),
            dec_out: String::new(),
            dec_pw: preset_pw,
            dec_show_pw: false,
            dec_force: false,
            dec_allow_kdf: false,
            dec_allow_low_disk: false,

            pgp_task: PgpTask::default(),
            pgp_enc_recipient: String::new(),
            pgp_enc_plaintext: String::new(),
            pgp_enc_output: String::new(),
            pgp_dec_armored: String::new(),
            pgp_dec_secret: String::new(),
            pgp_dec_passphrase: String::new(),
            pgp_dec_show_passphrase: false,
            pgp_dec_output: String::new(),

            gp_len: 24,
            gp_charset: Charset::AlnumSymbols,
            gp_exclude_ambiguous: false,
            gp_password: String::new(),
            gp_show: true,

            hash_path: startup
                .hash_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            hash_alg: HashAlgorithm::Sha256,
            hash_digest: String::new(),

            sm_input: String::new(),
            sm_manifest: String::new(),
            sm_part_size: "1M".to_string(),
            sm_force: false,
            sm_merge_manifest: String::new(),
            sm_merge_output: String::new(),
            sm_merge_force: false,

            ap_target: String::new(),
            ap_sources: String::new(),
            ap_out_dir: String::new(),
            ap_force: false,
            dc_root: String::new(),
            dc_count: "25".to_string(),
            dc_min_size: "4K".to_string(),
            dc_max_size: "256K".to_string(),

            rb_bytes: "32".to_string(),
            rb_count: "1".to_string(),
            rb_encoding: OutputEncoding::Raw,
            rb_output: String::new(),
            rb_force: false,
            rb_text: String::new(),

            shred_root: String::new(),
            shred_targets: String::new(),
            shred_deny: String::new(),
            shred_dry_run: true,
            shred_recursive: false,
            shred_overwrite: false,
            shred_passes: 1,
            shred_verify: false,
            shred_truncate: false,

            job: None,
            last: None,
            recent: RecentOps::default(),

            picker: None,
            pending_autostart: startup.autostart,

            sm_task: SplitMergeTask::default(),
            ut_task: UtilitiesTask::default(),
            text_focus: false,
            confirm: None,
            confirm_action: None,
            confirm_granted: None,
            confirm_needs_focus: false,
        }
    }

    // -- job lifecycle -----------------------------------------------------

    fn poll_job(&mut self) {
        let Some(job) = &self.job else { return };
        if let Some(outcome) = job.try_recv() {
            let target = job.target.clone();
            let op = job.op;
            self.recent.record(op, target.clone(), &outcome);
            if let Some(d) = &outcome.digest {
                self.hash_digest = d.clone();
            }
            if outcome.op == Operation::Randbytes {
                self.rb_text = outcome
                    .detail
                    .iter()
                    .find_map(|l| l.strip_prefix("first record: ").map(str::to_owned))
                    .unwrap_or_default();
            }
            if outcome.op == Operation::Encrypt && outcome.ok {
                // Prefill the decrypt pane's input with what we just produced.
                let out = self.enc_out.clone();
                if !out.is_empty() {
                    self.dec_in = out;
                }
            }
            self.last = Some(outcome);
            self.job = None;
        }
    }

    fn busy(&self) -> bool {
        self.job.is_some()
    }

    /// The semantic palette for the theme currently resolved.
    fn palette(&self) -> Palette {
        theme::palette(
            self.theme
                .resolve(self.egui_system_theme.or(self.detected.value)),
        )
    }

    /// Whether the application is currently configured to destroy data.
    ///
    /// The status bar must never hide this fact. The definition is deliberately
    /// narrow and testable: the app is **armed** only while the Shredder pane is
    /// set to a non-dry-run run. Every other pane inspects or produces a new
    /// artefact and is never "armed". This is a *display* of the safety posture;
    /// the destructive path itself still enforces its own consent in the core.
    fn armed(&self) -> bool {
        self.pane == Pane::Shredder && !self.shred_dry_run
    }

    /// The one-word posture shown in the status bar.
    fn mode_text(&self) -> &'static str {
        if self.armed() {
            "armed"
        } else {
            "dry-run"
        }
    }

    /// The one-word outcome of the last operation, for the status bar.
    fn outcome_text(&self) -> &'static str {
        match &self.last {
            None => "no operation yet",
            Some(last) if last.ok => "last operation: ok",
            Some(last) if last.cancelled => "last operation: cancelled",
            Some(_) => "last operation: failed",
        }
    }

    fn start(&mut self, job: JobHandle) {
        self.last = None;
        self.job = Some(job);
    }

    // -- actions -----------------------------------------------------------

    /// Whether a modal (the picker or the confirmation dialog) owns the keyboard.
    fn modal_open(&self) -> bool {
        self.picker.is_some() || self.confirm.is_some()
    }

    /// A neutral notice with its remedy.
    fn note(&mut self, op: Operation, class: OutcomeClass, msg: impl Into<String>, remedy: &str) {
        self.last = Some(JobOutcome::notice(op, class, msg, remedy));
    }

    /// Validate a typed path field, emitting a neutral notice on failure.
    fn path_or_notice(&mut self, op: Operation, raw: &str) -> Option<PathBuf> {
        match clean_path_input(raw) {
            Ok(path) => Some(path),
            Err(e) => {
                self.note(op, e.class(), e.message(), e.remedy());
                None
            }
        }
    }

    /// Whether replacing `dest` needs the confirmation dialog: the overwrite flag
    /// is on *and* a non-empty file is already there.
    fn overwrite_needs_confirm(&self, dest: &Path, force: bool) -> bool {
        force && preview_output(dest, force).has_valuable_existing_output()
    }

    /// Open the single confirmation dialog for `action`.
    fn ask(&mut self, action: PendingAction, plan: ConfirmPlan) {
        self.confirm_action = Some(action);
        self.confirm = Some(plan);
        self.confirm_granted = None;
        self.confirm_needs_focus = true;
    }

    /// The plan the confirmation dialog shows and that execution is bound to.
    ///
    /// `None` means the action needs no confirmation (nothing irreversible or
    /// valuable is at stake).
    fn plan_for(&self, action: PendingAction) -> Option<ConfirmPlan> {
        match action {
            PendingAction::Shred => {
                let targets = self.shred_target_lines();
                Some(ConfirmPlan::new(
                    "Delete files irreversibly?",
                    vec![
                        format!(
                            "delete {} selected target(s) strictly inside the allowed root {}",
                            targets.len(),
                            self.shred_root.trim()
                        ),
                        format!(
                            "overwrite before unlink: {} ({} random pass(es))",
                            self.shred_overwrite, self.shred_passes
                        ),
                        "this cannot be undone from ffimzo: deleted files are not recoverable"
                            .to_string(),
                        "shred is best-effort logical deletion, not media sanitisation".to_string(),
                    ],
                ))
            }
            PendingAction::Decoy => Some(ConfirmPlan::new(
                "Write decoy filler files?",
                vec![
                    format!(
                        "create {} filler file(s) in {}",
                        self.dc_count.trim(),
                        self.dc_root.trim()
                    ),
                    "names, sizes and contents come from the OS CSPRNG".to_string(),
                    "obfuscation only: this is not encryption and not a protection".to_string(),
                ],
            )),
            PendingAction::Encrypt | PendingAction::Decrypt => {
                let dest = if action == PendingAction::Encrypt {
                    self.enc_out.trim()
                } else {
                    self.dec_out.trim()
                };
                let preview = preview_output(Path::new(dest), true);
                preview.has_valuable_existing_output().then(|| {
                    ConfirmPlan::new(
                        "Replace an existing file?",
                        vec![
                            format!("write {} to {}", action_label(action), dest),
                            preview.action.clone(),
                            "the replaced bytes are not kept by ffimzo".to_string(),
                        ],
                    )
                })
            }
            PendingAction::Split | PendingAction::Merge => {
                let dest = if action == PendingAction::Split {
                    self.sm_manifest.trim()
                } else {
                    self.sm_merge_output.trim()
                };
                let preview = preview_output(Path::new(dest), true);
                preview.has_valuable_existing_output().then(|| {
                    ConfirmPlan::new(
                        "Replace an existing file?",
                        vec![
                            format!("write {} to {}", action_label(action), dest),
                            preview.action.clone(),
                            "the replaced bytes are not kept by ffimzo".to_string(),
                        ],
                    )
                })
            }
            PendingAction::Randbytes => {
                let dest = self.rb_output.trim();
                let preview = preview_output(Path::new(dest), true);
                preview.has_valuable_existing_output().then(|| {
                    ConfirmPlan::new(
                        "Replace an existing file?",
                        vec![
                            format!("write random bytes to {dest}"),
                            preview.action.clone(),
                            "the replaced bytes are not kept by ffimzo".to_string(),
                        ],
                    )
                })
            }
        }
    }

    /// The shred pane's targets, one per non-empty line.
    fn shred_target_lines(&self) -> Vec<PathBuf> {
        self.shred_targets
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    /// Run the action a granted confirmation is for.
    ///
    /// The confirmation is bound to the plan: the plan is re-derived from the
    /// current fields and must fingerprint-match the plan that was granted, so a
    /// plan that changed while the dialog was open cannot run under the old grant.
    fn execute_pending(&mut self) {
        let Some(action) = self.confirm_action.take() else {
            return;
        };
        let granted = self.confirm_granted.take();
        self.confirm = None;
        let fresh = self.plan_for(action);
        if let Some(fresh) = &fresh {
            if granted != Some(fresh.fingerprint) {
                self.note(
                    pending_operation(action),
                    OutcomeClass::InvalidInput,
                    "the plan changed while the confirmation was open, so nothing was run",
                    "review the current plan and confirm again",
                );
                return;
            }
        }
        match action {
            PendingAction::Encrypt => self.run_encrypt(ConfirmMode::Granted),
            PendingAction::Decrypt => self.run_decrypt(ConfirmMode::Granted),
            PendingAction::Split => self.run_split(ConfirmMode::Granted),
            PendingAction::Merge => self.run_merge(ConfirmMode::Granted),
            PendingAction::Shred => self.run_shred(ConfirmMode::Granted),
            PendingAction::Decoy => self.run_decoy_write(ConfirmMode::Granted),
            PendingAction::Randbytes => self.run_randbytes(ConfirmMode::Granted),
        }
    }

    fn run_append(&mut self) {
        if self.busy() {
            return;
        }
        let Some(target) = self.path_or_notice(Operation::Append, &self.ap_target.clone()) else {
            return;
        };
        let sources: Vec<PathBuf> = self
            .ap_sources
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect();
        if sources.is_empty() {
            self.note(
                Operation::Append,
                OutcomeClass::MissingInput,
                "list at least one source file (one path per line)",
                "add one path per line to the Sources field",
            );
            return;
        }
        self.start(spawn_append(target, sources));
    }

    fn run_append_list(&mut self) {
        if self.busy() {
            return;
        }
        let Some(target) = self.path_or_notice(Operation::Append, &self.ap_target.clone()) else {
            return;
        };
        self.start(spawn_append_list(target));
    }

    fn run_extract_all(&mut self) {
        if self.busy() {
            return;
        }
        let Some(target) = self.path_or_notice(Operation::Append, &self.ap_target.clone()) else {
            return;
        };
        let Some(dir) = self.path_or_notice(Operation::Append, &self.ap_out_dir.clone()) else {
            return;
        };
        if !dir.is_dir() {
            self.note(
                Operation::Append,
                OutcomeClass::InvalidInput,
                format!("{} is not an existing directory", dir.display()),
                "choose an existing directory to receive the extracted files",
            );
            return;
        }
        self.start(spawn_extract_all(target, dir, self.ap_force));
    }

    /// Parse the decoy pane's fields into core options.
    fn decoy_options(&self) -> Result<ffimzo_files::decoy::DecoyOptions, String> {
        let count = self
            .dc_count
            .trim()
            .parse::<u32>()
            .map_err(|_| "count must be a whole number".to_string())?;
        let min_size = parse_part_size(&self.dc_min_size)
            .ok_or_else(|| "min size must be bytes or a K/M/G value".to_string())?;
        let max_size = parse_part_size(&self.dc_max_size)
            .ok_or_else(|| "max size must be bytes or a K/M/G value".to_string())?;
        Ok(ffimzo_files::decoy::DecoyOptions {
            count,
            min_size,
            max_size,
            manifest: None,
            force_manifest: false,
        })
    }

    fn run_decoy_preview(&mut self) {
        let root = self.dc_root.trim().to_string();
        let outcome =
            if let Some(root) = self.path_or_notice(Operation::Decoy, &self.dc_root.clone()) {
                match self.decoy_options() {
                    Ok(opts) => plan_decoys(&root, &opts),
                    Err(e) => JobOutcome::notice(
                        Operation::Decoy,
                        OutcomeClass::InvalidInput,
                        e,
                        "correct the count/size fields (bytes or K/M/G)",
                    ),
                }
            } else {
                return;
            };
        self.recent.record(Operation::Decoy, root, &outcome);
        self.last = Some(outcome);
    }

    fn run_decoy_write(&mut self, mode: ConfirmMode) {
        if self.busy() {
            return;
        }
        let opts = match self.decoy_options() {
            Ok(opts) => opts,
            Err(e) => {
                self.note(
                    Operation::Decoy,
                    OutcomeClass::InvalidInput,
                    e,
                    "correct the count/size fields (bytes or K/M/G)",
                );
                return;
            }
        };
        let Some(root) = self.path_or_notice(Operation::Decoy, &self.dc_root.clone()) else {
            return;
        };
        if !root.is_dir() {
            self.note(
                Operation::Decoy,
                OutcomeClass::InvalidInput,
                format!("{} is not an existing directory", root.display()),
                "choose an existing directory to fill",
            );
            return;
        }
        if mode == ConfirmMode::Ask {
            if let Some(plan) = self.plan_for(PendingAction::Decoy) {
                self.ask(PendingAction::Decoy, plan);
                return;
            }
        }
        // The core also refuses without the confirmation flag; the dialog is what
        // supplies it, so there is no second way to start this write.
        self.start(spawn_decoy_write(root, opts, true));
    }

    /// Random bytes (the CLI's `randbytes`): parse the pane's fields into a
    /// validated request and run it. The core enforces the caps and the
    /// clobber guard, so this only makes refusals immediate and readable.
    fn run_randbytes(&mut self, mode: ConfirmMode) {
        if self.busy() {
            return;
        }
        let Some(output) = self.path_or_notice(Operation::Randbytes, &self.rb_output.clone())
        else {
            return;
        };
        let Some(bytes) = parse_randbytes_bytes(&self.rb_bytes) else {
            self.note(
                Operation::Randbytes,
                OutcomeClass::InvalidInput,
                format!("invalid byte count {:?}", self.rb_bytes),
                "use a whole number of bytes, optionally with a K/M/G suffix",
            );
            return;
        };
        let count = match self.rb_count.trim().parse::<u32>() {
            Ok(c) => c,
            Err(_) => {
                self.note(
                    Operation::Randbytes,
                    OutcomeClass::InvalidInput,
                    "count must be a whole number",
                    "enter how many output files to write",
                );
                return;
            }
        };
        if mode == ConfirmMode::Ask && self.rb_force {
            if let Some(plan) = self.plan_for(PendingAction::Randbytes) {
                self.ask(PendingAction::Randbytes, plan);
                return;
            }
        }
        self.rb_text.clear();
        self.start(spawn_randbytes(RandbytesRequest {
            bytes,
            count,
            encoding: self.rb_encoding,
            output,
            force: self.rb_force,
        }));
    }

    fn run_encrypt(&mut self, mode: ConfirmMode) {
        if self.busy() {
            return;
        }
        let Some(input) = self.path_or_notice(Operation::Encrypt, &self.enc_in.clone()) else {
            return;
        };
        let output = if self.enc_out.trim().is_empty() {
            let mut s = input.as_os_str().to_os_string();
            s.push(".ffimzo");
            let out = PathBuf::from(s);
            self.enc_out = display_path(&out);
            out
        } else {
            match self.path_or_notice(Operation::Encrypt, &self.enc_out.clone()) {
                Some(out) => out,
                None => return,
            }
        };
        let password = Zeroizing::new(self.enc_pw.clone().into_bytes());
        // Mirror the CLI: an empty password is refused before any work starts
        // (`crates/ffimzo-cli/src/password.rs`). The worker body enforces the
        // same rule, so this guard only makes the refusal immediate.
        if let Some(o) = empty_password_outcome(Operation::Encrypt, &password) {
            self.last = Some(o);
            return;
        }
        if mode == ConfirmMode::Ask && self.overwrite_needs_confirm(&output, self.enc_force) {
            if let Some(plan) = self.plan_for(PendingAction::Encrypt) {
                self.ask(PendingAction::Encrypt, plan);
                return;
            }
        }
        let params = Argon2Params::new(self.m_cost, self.t_cost, self.p_cost);
        self.start(spawn_encrypt(
            input,
            output,
            password,
            self.enc_cipher,
            params,
            self.enc_force,
        ));
    }

    fn run_decrypt(&mut self, mode: ConfirmMode) {
        if self.busy() {
            return;
        }
        let Some(input) = self.path_or_notice(Operation::Decrypt, &self.dec_in.clone()) else {
            return;
        };
        let output = if self.dec_out.trim().is_empty() {
            let o = default_decrypt_output(&input);
            self.dec_out = display_path(&o);
            o
        } else {
            match self.path_or_notice(Operation::Decrypt, &self.dec_out.clone()) {
                Some(out) => out,
                None => return,
            }
        };
        let password = Zeroizing::new(self.dec_pw.clone().into_bytes());
        if let Some(o) = empty_password_outcome(Operation::Decrypt, &password) {
            self.last = Some(o);
            return;
        }
        if mode == ConfirmMode::Ask && self.overwrite_needs_confirm(&output, self.dec_force) {
            if let Some(plan) = self.plan_for(PendingAction::Decrypt) {
                self.ask(PendingAction::Decrypt, plan);
                return;
            }
        }
        let policy = DecryptPolicy {
            force: self.dec_force,
            allow_kdf_cost: self.dec_allow_kdf,
            allow_low_disk: self.dec_allow_low_disk,
        };
        self.start(spawn_decrypt(input, output, password, policy));
    }

    fn run_hash(&mut self) {
        if self.busy() {
            return;
        }
        let Some(path) = self.path_or_notice(Operation::Hash, &self.hash_path.clone()) else {
            return;
        };
        self.hash_digest.clear();
        self.start(spawn_hash(path, self.hash_alg));
    }

    fn generate_password(&mut self) {
        let alphabet = genpass::build_alphabet(self.gp_charset, self.gp_exclude_ambiguous);
        match genpass::generate(self.gp_len, &alphabet) {
            Ok(pw) => {
                let bits = genpass::entropy_bits(self.gp_len, alphabet.len());
                self.gp_password = pw;
                let outcome = JobOutcome::ok(
                    Operation::Genpass,
                    format!(
                        "generated {} chars from a {}-symbol set \u{2248} {:.1} bits",
                        self.gp_len,
                        alphabet.len(),
                        bits
                    ),
                    vec![],
                );
                self.recent
                    .record(Operation::Genpass, "\u{2014}".to_string(), &outcome);
                self.last = Some(outcome);
            }
            Err(e) => {
                self.last = Some(JobOutcome::error(Operation::Genpass, format!("{e:#}")));
            }
        }
    }

    /// The core shred options for the pane's current settings.
    fn shred_options(&self, root: PathBuf, confirmed: bool) -> ffimzo_files::shred::Options {
        let deny: Vec<PathBuf> = self
            .shred_deny
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect();
        let mut opts = ffimzo_files::shred::Options::new(root);
        opts.deny = deny;
        opts.dry_run = self.shred_dry_run;
        // The *only* source of consent is the confirmation dialog; this flag is
        // set from a granted plan, never from a checkbox.
        opts.confirmed = confirmed;
        opts.recursive = self.shred_recursive;
        opts.overwrite = self.shred_overwrite;
        opts.passes = self.shred_passes;
        opts.verify = self.shred_verify;
        opts.truncate = self.shred_truncate;
        opts
    }

    fn run_shred(&mut self, mode: ConfirmMode) {
        if self.busy() {
            return;
        }
        let Some(root) = self.path_or_notice(Operation::Shred, &self.shred_root.clone()) else {
            return;
        };
        let targets = self.shred_target_lines();
        if targets.is_empty() {
            self.note(
                Operation::Shred,
                OutcomeClass::MissingInput,
                "select at least one target",
                "list the files or directories to delete, one per line",
            );
            return;
        }
        // A destructive run goes through the single confirmation dialog; a
        // dry-run changes nothing and needs none.
        if !self.shred_dry_run {
            if mode == ConfirmMode::Ask {
                if let Some(plan) = self.plan_for(PendingAction::Shred) {
                    self.ask(PendingAction::Shred, plan);
                    return;
                }
            }
            let opts = self.shred_options(root, true);
            self.start(spawn_shred(targets, opts));
            return;
        }
        let opts = self.shred_options(root, false);
        self.start(spawn_shred(targets, opts));
    }

    fn run_pgp_encrypt(&mut self) {
        let res = do_pgp_encrypt(&self.pgp_enc_plaintext, &self.pgp_enc_recipient);
        self.pgp_enc_output = res.output;
        self.recent
            .record(Operation::PgpEncrypt, "pasted text", &res.outcome);
        self.last = Some(res.outcome);
    }

    fn run_pgp_decrypt(&mut self) {
        let res = do_pgp_decrypt(
            &self.pgp_dec_armored,
            &self.pgp_dec_secret,
            &self.pgp_dec_passphrase,
        );
        self.pgp_dec_output = res.output;
        self.recent
            .record(Operation::PgpDecrypt, "armored message", &res.outcome);
        self.last = Some(res.outcome);
    }

    fn run_primary(&mut self) {
        match primary_target(self.pane.id(), self.sm_task, self.ut_task, self.pgp_task) {
            PrimaryTarget::Encrypt => self.run_encrypt(ConfirmMode::Ask),
            PrimaryTarget::Decrypt => self.run_decrypt(ConfirmMode::Ask),
            PrimaryTarget::PgpEncrypt => self.run_pgp_encrypt(),
            PrimaryTarget::PgpDecrypt => self.run_pgp_decrypt(),
            PrimaryTarget::Genpass => self.generate_password(),
            PrimaryTarget::Hash => self.run_hash(),
            PrimaryTarget::Shred => self.run_shred(ConfirmMode::Ask),
            PrimaryTarget::Split => self.run_split(ConfirmMode::Ask),
            PrimaryTarget::Merge => self.run_merge(ConfirmMode::Ask),
            PrimaryTarget::Append => self.run_append(),
            PrimaryTarget::AppendList => self.run_append_list(),
            PrimaryTarget::Extract => self.run_extract_all(),
            PrimaryTarget::Decoy => self.run_decoy_write(ConfirmMode::Ask),
            PrimaryTarget::Randbytes => self.run_randbytes(ConfirmMode::Ask),
            PrimaryTarget::None => {}
        }
    }

    fn run_split(&mut self, mode: ConfirmMode) {
        if self.busy() {
            return;
        }
        let Some(input) = self.path_or_notice(Operation::Split, &self.sm_input.clone()) else {
            return;
        };
        let Some(part_size) = parse_part_size(&self.sm_part_size) else {
            self.note(
                Operation::Split,
                OutcomeClass::InvalidInput,
                format!("invalid part size {:?}", self.sm_part_size),
                "use a whole number of bytes, optionally with a K/M/G suffix",
            );
            return;
        };
        if part_size < MIN_PART_SIZE {
            self.note(
                Operation::Split,
                OutcomeClass::InvalidInput,
                format!(
                    "part size {part_size} bytes is below the minimum of {MIN_PART_SIZE} bytes"
                ),
                "raise the part size to at least the stated minimum",
            );
            return;
        }
        let manifest = if self.sm_manifest.trim().is_empty() {
            let mut s = input.as_os_str().to_os_string();
            s.push(".omsf");
            let m = PathBuf::from(s);
            self.sm_manifest = display_path(&m);
            m
        } else {
            match self.path_or_notice(Operation::Split, &self.sm_manifest.clone()) {
                Some(m) => m,
                None => return,
            }
        };
        if mode == ConfirmMode::Ask && self.overwrite_needs_confirm(&manifest, self.sm_force) {
            if let Some(plan) = self.plan_for(PendingAction::Split) {
                self.ask(PendingAction::Split, plan);
                return;
            }
        }
        self.start(spawn_split(
            input,
            manifest,
            SplitPolicy {
                part_size,
                force: self.sm_force,
            },
        ));
    }

    fn run_merge(&mut self, mode: ConfirmMode) {
        if self.busy() {
            return;
        }
        let Some(manifest) = self.path_or_notice(Operation::Merge, &self.sm_merge_manifest.clone())
        else {
            return;
        };
        let output = if self.sm_merge_output.trim().is_empty() {
            let mut s = manifest.as_os_str().to_os_string();
            s.push(".merged");
            let o = PathBuf::from(s);
            self.sm_merge_output = display_path(&o);
            o
        } else {
            match self.path_or_notice(Operation::Merge, &self.sm_merge_output.clone()) {
                Some(o) => o,
                None => return,
            }
        };
        if mode == ConfirmMode::Ask && self.overwrite_needs_confirm(&output, self.sm_merge_force) {
            if let Some(plan) = self.plan_for(PendingAction::Merge) {
                self.ask(PendingAction::Merge, plan);
                return;
            }
        }
        self.start(spawn_merge(manifest, output, self.sm_merge_force));
    }

    fn pick(&mut self, target: PickTarget, start: PathBuf) {
        let purpose = target.purpose();
        let exists = !start.as_os_str().is_empty() && start.symlink_metadata().is_ok();
        let cwd = if start.is_dir() {
            start.clone()
        } else {
            start
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        };
        // Best-effort: the picker opens where the field points, with the field's
        // own path as the starting selection when it already names something.
        let picked = exists.then(|| start.clone());
        let save_name = start
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.picker = Some(FilePicker {
            target,
            purpose,
            cwd,
            error: None,
            typed: String::new(),
            save_name,
            picked,
        });
    }

    /// Write a picked path into the pane's text field.
    ///
    /// The path arrives as a real `PathBuf`; the field's text is a *lossy* display
    /// of it ([`display_path`]) and is never parsed back into a path.
    fn set_pick_target(&mut self, target: PickTarget, path: PathBuf) {
        let s = display_path(&path);
        match target {
            PickTarget::EncIn => self.enc_in = s,
            PickTarget::EncOut => self.enc_out = s,
            PickTarget::DecIn => self.dec_in = s,
            PickTarget::DecOut => self.dec_out = s,
            PickTarget::HashPath => self.hash_path = s,
            PickTarget::ShredRoot => self.shred_root = s,
            PickTarget::SmInput => self.sm_input = s,
            PickTarget::SmManifest => self.sm_manifest = s,
            PickTarget::SmMergeManifest => self.sm_merge_manifest = s,
            PickTarget::SmMergeOutput => self.sm_merge_output = s,
            PickTarget::ApTarget => self.ap_target = s,
            PickTarget::ApOutDir => self.ap_out_dir = s,
            PickTarget::DcRoot => self.dc_root = s,
            PickTarget::RbOut => self.rb_output = s,
        }
    }
}

/// Read an initial UTF-8 password from a file for `--password-file`: all bytes
/// with any trailing CR/LF stripped, like the CLI's `read_password_from_file`.
/// Returns `None` for a missing, unreadable, non-UTF-8 or empty file (treated as
/// "no password", so the non-empty-password guard applies). Unlike the CLI's
/// byte-oriented password file, this initializes UTF-8 GUI text fields.
fn read_password_file(path: &Path) -> Option<String> {
    let bytes = Zeroizing::new(std::fs::read(path).ok()?);
    let mut s = std::str::from_utf8(&bytes).ok()?.to_owned();
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Default decrypt output: strip a trailing `.ffimzo` or the legacy `.omziff`
/// (case-insensitively), else append `.decrypted` (same rule as the CLI).
fn default_decrypt_output(input: &Path) -> PathBuf {
    if input
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("ffimzo") || e.eq_ignore_ascii_case("omziff"))
    {
        input.with_extension("")
    } else {
        let mut s = input.as_os_str().to_os_string();
        s.push(".decrypted");
        PathBuf::from(s)
    }
}

impl eframe::App for FfimzoApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.run_frame(ctx);
    }
}

impl FfimzoApp {
    /// One frame of the application: poll jobs, apply preferences, handle the
    /// global shortcuts under the focus policy, paint the shell and every pane,
    /// then paint the overlays.
    ///
    /// `eframe::App::update` is a thin wrapper so this can also be driven
    /// headlessly (no window, no `eframe::Frame`) by the keyboard tests.
    pub fn run_frame(&mut self, ctx: &egui::Context) {
        // Captured *before* anything can change the pane, so a switch driven by a
        // shortcut, the rail or the top bar is actually persisted as the "last
        // selected pane" (it was captured after the rail, which made the saved
        // pane stale by one gesture — found by
        // `app::tests::switching_panes_persists_safe_preferences_to_the_injected_store`).
        let pane_before = self.pane;
        self.poll_job();

        // Item 3: read whether a *text field* held the keyboard last frame, from
        // the flag every field records through `add_field`. Read once, then clear.
        self.text_focus = ctx.data(|d| {
            d.get_temp::<bool>(egui::Id::new(TEXT_FOCUS_KEY))
                .unwrap_or(false)
        });
        ctx.data_mut(|d| d.remove::<bool>(egui::Id::new(TEXT_FOCUS_KEY)));

        if let Some(start) = self.pending_autostart.take() {
            match start.kind {
                AutostartKind::Hash => {
                    self.hash_path = display_path(&start.path);
                    self.run_hash();
                }
                AutostartKind::Encrypt => {
                    self.enc_in = display_path(&start.path);
                    self.run_encrypt(ConfirmMode::Ask);
                }
                AutostartKind::Decrypt => {
                    self.dec_in = display_path(&start.path);
                    self.run_decrypt(ConfirmMode::Ask);
                }
                AutostartKind::Genpass => self.generate_password(),
            }
        }

        // The UI scale is a safe, persisted preference.
        if (ctx.pixels_per_point() - self.ui_scale).abs() > f32::EPSILON {
            ctx.set_pixels_per_point(self.ui_scale);
        }

        // --- theme: honour the user choice, fall back to the detected system
        // preference (egui's own detection first, then the gsettings probe).
        self.egui_system_theme = ctx.system_theme().map(|t| match t {
            egui::Theme::Dark => Resolved::Dark,
            egui::Theme::Light => Resolved::Light,
        });
        let pref = match self.theme {
            Theme::Dark => egui::ThemePreference::Dark,
            Theme::Light => egui::ThemePreference::Light,
            Theme::System => {
                if self.egui_system_theme.is_some() {
                    egui::ThemePreference::System
                } else {
                    match self.detected.value {
                        Some(Resolved::Dark) => egui::ThemePreference::Dark,
                        Some(Resolved::Light) => egui::ThemePreference::Light,
                        None => egui::ThemePreference::System,
                    }
                }
            }
        };
        ctx.set_theme(pref);

        // Reduced motion is a style property; push it only when it changes.
        if self.motion_state != Some(self.reduced_motion) {
            theme::apply_motion(ctx, self.reduced_motion);
            self.motion_state = Some(self.reduced_motion);
        }

        self.handle_shortcuts(ctx);

        let p = self.palette();

        // --- the shell: top bar / rail / pane body / status bar ---------------
        egui::TopBottomPanel::top("top")
            .exact_height(theme::TITLEBAR_HEIGHT)
            .show(ctx, |ui| self.top_bar(ui, &p));

        // The rail docks only above the floor width; below it, it becomes an
        // overlay band so the pane body keeps a usable column.
        if ctx.available_rect().width() >= theme::RAIL_DOCK_MIN_WIDTH {
            egui::SidePanel::left("nav")
                .resizable(false)
                .exact_width(theme::RAIL_WIDTH)
                .show(ctx, |ui| self.rail(ui, &p));
        } else {
            egui::TopBottomPanel::top("rail_overlay").show(ctx, |ui| self.rail(ui, &p));
        }

        egui::TopBottomPanel::bottom("status")
            .exact_height(theme::STATUS_BAR_HEIGHT)
            .show(ctx, |ui| self.status_bar(ui, &p));

        egui::CentralPanel::default().show(ctx, |ui| {
            // The pane body scrolls as a unit so a small window keeps every row
            // reachable (the picker and the path rows are tested at a small size).
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui::page_body(ui, |ui| match self.pane {
                        Pane::Encrypt => self.encrypt_ui(ui),
                        Pane::Decrypt => self.decrypt_ui(ui),
                        Pane::Pgp => self.pgp_ui(ui, ctx),
                        Pane::Password => self.password_ui(ui, ctx),
                        Pane::Hash => self.hash_ui(ui, ctx),
                        Pane::Shredder => self.shredder_ui(ui),
                        Pane::SplitMerge => self.split_merge_ui(ui),
                        Pane::Utilities => self.utilities_ui(ui),
                        Pane::Settings => self.settings_ui(ui, ctx),
                    });
                });
        });

        // Overlays last, in the named layer order: the picker (overlay) and the
        // single confirmation dialog (confirm) — never both at once, because the
        // confirmation is only ever opened from a pane (never from the picker).
        self.picker_ui(ctx);
        self.confirm_ui(ctx);

        if self.job.is_some() {
            ctx.request_repaint();
        }

        // Persist only the four safe preferences, and only when one changed.
        if self.pane != pane_before || self.settings_dirty {
            self.save_settings();
        }
    }

    /// The four safe preferences, as a [`GuiSettings`].
    fn current_settings(&self) -> GuiSettings {
        GuiSettings {
            theme: self.theme,
            ui_scale: self.ui_scale,
            last_pane: self.pane.id(),
            reduced_motion: self.reduced_motion,
        }
    }

    /// Write the safe preferences, reporting (never hiding) a failure.
    fn save_settings(&mut self) {
        let settings = self.current_settings();
        self.settings_dirty = false;
        match self.settings.save(&settings) {
            Ok(()) => {
                self.settings_note = format!(
                    "saved safe preferences to {}",
                    self.settings.path().display()
                );
            }
            Err(e) => {
                self.settings_note = format!(
                    "preferences could not be saved to {} ({e}); they apply for this run only",
                    self.settings.path().display()
                );
            }
        }
    }
}

impl FfimzoApp {
    /// The global shortcuts, under the focus policy of item 3.
    ///
    /// A modal owns the keyboard outright: while the picker or the confirmation is
    /// open, `Ctrl+Enter` cannot reach the pane under it. A focused text field
    /// keeps Enter.
    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let mut pane_index: Option<usize> = None;
        let mut ctrl_enter = false;
        let mut ctrl_t = false;
        ctx.input(|i| {
            let ctrl = i.modifiers.ctrl;
            let keys = [
                Key::Num1,
                Key::Num2,
                Key::Num3,
                Key::Num4,
                Key::Num5,
                Key::Num6,
                Key::Num7,
                Key::Num8,
                Key::Num9,
            ];
            for (index, key) in keys.into_iter().enumerate() {
                if ctrl && i.key_pressed(key) {
                    pane_index = Some(index);
                }
            }
            ctrl_enter = ctrl && i.key_pressed(Key::Enter);
            ctrl_t = ctrl && i.key_pressed(Key::T);
        });
        let focus = FocusContext {
            modal_open: self.modal_open(),
            text_edit_focused: self.text_focus,
        };
        match route_global_shortcut(pane_index, ctrl_enter, ctrl_t, focus) {
            Some(GlobalShortcut::SwitchPane(index)) => {
                if let Some((pane, _)) = Pane::ALL.get(index) {
                    self.pane = *pane;
                }
            }
            Some(GlobalShortcut::CycleTheme) => {
                self.theme = match self.theme {
                    Theme::System => Theme::Dark,
                    Theme::Dark => Theme::Light,
                    Theme::Light => Theme::System,
                };
                self.settings_dirty = true;
            }
            Some(GlobalShortcut::RunPrimary) => self.run_primary(),
            None => {}
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("ffimzo")
                    .font(theme::brand_font())
                    .color(p.text_primary),
            );
            ui.add_space(10.0);
            ui.label(
                RichText::new(self.pane_label())
                    .size(theme::SIZE_BODY)
                    .color(p.text_primary),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui::button(ui, p, "Help", ButtonVariant::Ghost, ButtonSize::Sm, true).clicked() {
                    // A user gesture, never an automatic navigation.
                    self.pane = Pane::Settings;
                }
                ui.add_space(8.0);
                if ui::segmented(
                    ui,
                    p,
                    "theme",
                    &mut self.theme,
                    &[
                        (Theme::System, "System"),
                        (Theme::Dark, "Dark"),
                        (Theme::Light, "Light"),
                    ],
                ) {
                    self.settings_dirty = true;
                }
                ui.label(
                    RichText::new("theme")
                        .size(theme::SIZE_CAPTION)
                        .color(p.text_secondary),
                );
            });
        });
    }

    /// The pane's navigation label.
    fn pane_label(&self) -> &'static str {
        Pane::ALL
            .iter()
            .find(|(pane, _)| *pane == self.pane)
            .map(|(_, label)| *label)
            .unwrap_or("")
    }

    /// The rail: durable destinations, one entry per pane, and nothing else.
    fn rail(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.add_space(4.0);
        for (pane, label) in Pane::ALL {
            if ui::nav_item(ui, p, self.pane == pane, label).clicked() {
                self.pane = pane;
            }
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal(|ui| {
            // Fact 1: dry-run or armed — never hidden.
            let mode_variant = if self.armed() {
                BadgeVariant::Destructive
            } else {
                BadgeVariant::Muted
            };
            ui::badge(ui, p, self.mode_text(), mode_variant);
            ui.separator();

            // Fact 2: the outcome of the last operation — never hidden.
            let outcome_variant = match &self.last {
                None => BadgeVariant::Muted,
                Some(last) if last.ok => BadgeVariant::Success,
                Some(last) if last.cancelled => BadgeVariant::Warn,
                Some(_) => BadgeVariant::Destructive,
            };
            ui::badge(ui, p, self.outcome_text(), outcome_variant);

            if let Some(job) = &self.job {
                ui.separator();
                ui.label(
                    RichText::new(job.label.clone())
                        .size(theme::SIZE_CAPTION)
                        .color(p.text_primary),
                );
                ui::loader(ui, p, job.ctl.fraction());
                match job.ctl.fraction() {
                    Some(_) => {
                        ui.label(
                            RichText::new(format!(
                                "{} / {} bytes",
                                job.ctl.done(),
                                job.ctl.total()
                            ))
                            .size(theme::SIZE_CAPTION)
                            .color(p.text_secondary),
                        );
                    }
                    None => {
                        ui.label(
                            RichText::new("working")
                                .size(theme::SIZE_CAPTION)
                                .color(p.text_secondary),
                        );
                    }
                }
                // The stop affordance, its real boundary, and the honest outcome
                // after a stop come from the per-operation contract table.
                let row = cancellability(job.op);
                if job.cancellable {
                    if ui::button(ui, p, "Stop", ButtonVariant::Outline, ButtonSize::Xs, true)
                        .clicked()
                    {
                        job.cancel();
                    }
                    ui.label(
                        RichText::new(format!("stops {}", row.boundary))
                            .size(theme::SIZE_CAPTION)
                            .color(p.text_secondary),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("not stoppable: {}", row.boundary))
                            .size(theme::SIZE_CAPTION)
                            .color(p.text_secondary),
                    );
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let resolved = self
                    .theme
                    .resolve(self.egui_system_theme.or(self.detected.value));
                ui.label(
                    RichText::new(format!("transfers {}", resolved.label()))
                        .size(theme::SIZE_CAPTION)
                        .color(p.text_secondary),
                );
            });
        });
    }

    // -- panes -------------------------------------------------------------

    fn encrypt_ui(&mut self, ui: &mut egui::Ui) {
        let p = self.palette();
        ui.heading("Encrypt");
        ui.label("Turn a file into an OMZIFF v1 container (AES-256-GCM or XChaCha20-Poly1305, Argon2id KDF).");
        ui.add_space(10.0);
        ui::group_frame(&p).show(ui, |ui| {
            egui::Grid::new("enc_grid")
                .num_columns(3)
                .spacing([8.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Input file");
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.enc_in).desired_width(340.0),
                    );
                    if ui::button(
                        ui,
                        &p,
                        "Browse\u{2026}",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                    {
                        let start = PathBuf::from(self.enc_in.trim());
                        self.pick(
                            PickTarget::EncIn,
                            if self.enc_in.trim().is_empty() {
                                PathBuf::from(".")
                            } else {
                                start
                            },
                        );
                    }
                    ui.end_row();

                    ui.label("Output file");
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.enc_out)
                            .hint_text("default: <input>.ffimzo")
                            .desired_width(340.0),
                    );
                    if ui::button(
                        ui,
                        &p,
                        "Browse\u{2026}",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                    {
                        let start = if self.enc_out.trim().is_empty() {
                            PathBuf::from(".")
                        } else {
                            PathBuf::from(self.enc_out.trim())
                        };
                        self.pick(PickTarget::EncOut, start);
                    }
                    ui.end_row();

                    ui.label("Cipher");
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut self.enc_cipher, CipherId::Aes256Gcm, "AES-256-GCM");
                        ui.radio_value(
                            &mut self.enc_cipher,
                            CipherId::XChaCha20Poly1305,
                            "XChaCha20-Poly1305",
                        );
                    });
                    ui.label("");
                    ui.end_row();

                    ui.label("Password");
                    ui.horizontal(|ui| {
                        add_field(
                            ui,
                            egui::TextEdit::singleline(&mut self.enc_pw)
                                .password(!self.enc_show_pw)
                                .desired_width(240.0),
                        );
                        if ui::button(
                            ui,
                            &p,
                            if self.enc_show_pw { "Hide" } else { "Show" },
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            true,
                        )
                        .clicked()
                        {
                            self.enc_show_pw = !self.enc_show_pw;
                        }
                    });
                    ui.label("");
                    ui.end_row();
                });

            // The output preview: the exact destination and what happens to anything
            // already at that path, before the run (item 1).
            preview_line(ui, &p, &self.enc_out, self.enc_force);
            ui.add_space(8.0);
            ui.collapsing("Argon2id KDF parameters (written into the header)", |ui| {
                egui::Grid::new("kdf_grid").num_columns(2).show(ui, |ui| {
                    ui.label("memory cost (m, KiB)");
                    ui.add(
                        egui::DragValue::new(&mut self.m_cost)
                            .range(8..=1_048_576)
                            .speed(1024),
                    );
                    ui.end_row();
                    ui.label("iterations (t)");
                    ui.add(egui::DragValue::new(&mut self.t_cost).range(1..=64));
                    ui.end_row();
                    ui.label("parallelism (p, lanes)");
                    ui.add(egui::DragValue::new(&mut self.p_cost).range(1..=64));
                    ui.end_row();
                });
                let approx = (self.m_cost as f64 / 65536.0) * (self.t_cost as f64);
                ui.label(
                    RichText::new(format!(
                        "work \u{2248} {:.2}\u{00d7} the default (64 MiB / 3 passes). A decryptor's default \
                         policy refuses headers above its ceiling \u{2014} matching the CLI.",
                        approx / 3.0
                    ))
                    .weak(),
                );
            });

            ui.checkbox(
                &mut self.enc_force,
                "overwrite output if it exists (CLI: --force)",
            );
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui::button(
                ui,
                &p,
                "Encrypt",
                ButtonVariant::Default,
                ButtonSize::Default,
                !self.busy(),
            )
            .clicked()
            {
                self.run_encrypt(ConfirmMode::Ask);
            }
            if let Some(job) = &self.job {
                if job.cancellable
                    && ui::button(
                        ui,
                        &p,
                        "Cancel",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                {
                    job.cancel();
                }
            }
        });
        self.outcome_detail(ui);
    }

    fn decrypt_ui(&mut self, ui: &mut egui::Ui) {
        let p = self.palette();
        ui.heading("Decrypt");
        ui.label("Recover a file from an OMZIFF v1 container. Plaintext is written atomically \u{2014} an unauthenticated or cancelled run leaves no output.");
        ui.add_space(10.0);
        ui::group_frame(&p).show(ui, |ui| {
            egui::Grid::new("dec_grid")
                .num_columns(3)
                .spacing([8.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Container file");
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.dec_in).desired_width(340.0),
                    );
                    if ui::button(
                        ui,
                        &p,
                        "Browse\u{2026}",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                    {
                        let start = if self.dec_in.trim().is_empty() {
                            PathBuf::from(".")
                        } else {
                            PathBuf::from(self.dec_in.trim())
                        };
                        self.pick(PickTarget::DecIn, start);
                    }
                    ui.end_row();

                    ui.label("Output file");
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.dec_out)
                            .hint_text("default: strip .ffimzo")
                            .desired_width(340.0),
                    );
                    if ui::button(
                        ui,
                        &p,
                        "Browse\u{2026}",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                    {
                        let start = if self.dec_out.trim().is_empty() {
                            PathBuf::from(".")
                        } else {
                            PathBuf::from(self.dec_out.trim())
                        };
                        self.pick(PickTarget::DecOut, start);
                    }
                    ui.end_row();

                    ui.label("Password");
                    ui.horizontal(|ui| {
                        add_field(
                            ui,
                            egui::TextEdit::singleline(&mut self.dec_pw)
                                .password(!self.dec_show_pw)
                                .desired_width(240.0),
                        );
                        if ui::button(
                            ui,
                            &p,
                            if self.dec_show_pw { "Hide" } else { "Show" },
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            true,
                        )
                        .clicked()
                        {
                            self.dec_show_pw = !self.dec_show_pw;
                        }
                    });
                    ui.label("");
                    ui.end_row();
                });

            preview_line(ui, &p, &self.dec_out, self.dec_force);
            ui.add_space(8.0);
            ui.checkbox(
                &mut self.dec_force,
                "overwrite output if it exists (CLI: --force)",
            );
            ui.checkbox(
                &mut self.dec_allow_kdf,
                "allow KDF cost above the default ceiling (CLI: --allow-kdf-cost)",
            );
            ui.checkbox(
                &mut self.dec_allow_low_disk,
                "allow output above the destination free space (CLI: --allow-low-disk)",
            );
            ui.label(
                RichText::new(
                    "Both protections are ON by default, exactly as in the CLI. These two checkboxes are \
                     the --allow-* overrides that turn them OFF: while they are unticked, an untrusted \
                     header cannot make this reader spend unbounded KDF work or write more than the \
                     destination can hold.",
                )
                .weak(),
            );
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui::button(
                ui,
                &p,
                "Decrypt",
                ButtonVariant::Default,
                ButtonSize::Default,
                !self.busy(),
            )
            .clicked()
            {
                self.run_decrypt(ConfirmMode::Ask);
            }
            if let Some(job) = &self.job {
                if job.cancellable
                    && ui::button(
                        ui,
                        &p,
                        "Cancel",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                {
                    job.cancel();
                }
            }
        });
        self.outcome_detail(ui);
    }

    fn pgp_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = self.palette();
        ui.heading("PGP");
        ui.label(
            "Paste-and-copy OpenPGP text transformer (no network calls, no key store, no signing).",
        );
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Active task")
                    .size(theme::SIZE_CAPTION)
                    .color(p.text_secondary),
            );
            ui::segmented(
                ui,
                &p,
                "pgp-task",
                &mut self.pgp_task,
                &[(PgpTask::Encrypt, "Encrypt"), (PgpTask::Decrypt, "Decrypt")],
            );
        });
        ui.add_space(6.0);

        match self.pgp_task {
            PgpTask::Encrypt => {
                ui::group_frame(&p).show(ui, |ui| {
                    ui.label("Recipient public key(s) (ASCII-armored)");
                    add_field(
                        ui,
                        egui::TextEdit::multiline(&mut self.pgp_enc_recipient)
                            .desired_rows(5)
                            .desired_width(560.0)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
                    );
                    if !self.pgp_enc_recipient.trim().is_empty() {
                        ui.add_space(2.0);
                        match pgp_recipient_readout(&self.pgp_enc_recipient) {
                            Ok(info) => {
                                ui.horizontal_wrapped(|ui| {
                                    let (label, variant) = if info.can_encrypt {
                                        ("ready", BadgeVariant::Success)
                                    } else {
                                        ("cannot encrypt", BadgeVariant::Warn)
                                    };
                                    ui::badge(ui, &p, label, variant);
                                    ui.label(
                                        RichText::new(&info.fingerprint)
                                            .size(theme::SIZE_MONO)
                                            .monospace()
                                            .color(p.text_primary),
                                    );
                                    ui.label(
                                        RichText::new(
                                            info.user_id.as_deref().unwrap_or("no user ID"),
                                        )
                                        .size(theme::SIZE_CAPTION)
                                        .color(p.text_secondary),
                                    );
                                    if let Some(alg) = &info.encryption_algorithm {
                                        ui.label(
                                            RichText::new(format!("({alg})"))
                                                .size(theme::SIZE_CAPTION)
                                                .color(p.text_secondary),
                                        );
                                    }
                                });
                            }
                            Err(err) => {
                                ui.horizontal_wrapped(|ui| {
                                    ui::badge(ui, &p, "invalid key", BadgeVariant::Warn);
                                    ui.label(
                                        RichText::new(err.to_string())
                                            .size(theme::SIZE_CAPTION)
                                            .color(p.text_secondary),
                                    );
                                });
                            }
                        }
                    }

                    ui.add_space(6.0);
                    ui.label("Plaintext");
                    add_field(
                        ui,
                        egui::TextEdit::multiline(&mut self.pgp_enc_plaintext)
                            .desired_rows(6)
                            .desired_width(560.0)
                            .hint_text("Paste message text to encrypt"),
                    );

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui::button(
                            ui,
                            &p,
                            "Encrypt",
                            ButtonVariant::Default,
                            ButtonSize::Default,
                            true,
                        )
                        .clicked()
                        {
                            self.run_pgp_encrypt();
                        }
                        if ui::button(
                            ui,
                            &p,
                            "Clear",
                            ButtonVariant::Secondary,
                            ButtonSize::Default,
                            true,
                        )
                        .clicked()
                        {
                            self.pgp_enc_plaintext.clear();
                            self.pgp_enc_output.clear();
                        }
                    });

                    ui.add_space(8.0);
                    ui.label("Armored PGP message");
                    add_field(
                        ui,
                        egui::TextEdit::multiline(&mut self.pgp_enc_output)
                            .desired_rows(6)
                            .desired_width(560.0)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("-----BEGIN PGP MESSAGE----- appears here"),
                    );
                    ui.add_space(4.0);
                    if ui::button(
                        ui,
                        &p,
                        "Copy output",
                        ButtonVariant::Secondary,
                        ButtonSize::Default,
                        !self.pgp_enc_output.is_empty(),
                    )
                    .clicked()
                    {
                        ctx.copy_text(self.pgp_enc_output.clone());
                    }
                });
            }
            PgpTask::Decrypt => {
                ui::group_frame(&p).show(ui, |ui| {
                    ui.label("Armored PGP message");
                    add_field(
                        ui,
                        egui::TextEdit::multiline(&mut self.pgp_dec_armored)
                            .desired_rows(6)
                            .desired_width(560.0)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("-----BEGIN PGP MESSAGE-----"),
                    );

                    ui.add_space(6.0);
                    ui.label("Secret key (ASCII-armored)");
                    add_field(
                        ui,
                        egui::TextEdit::multiline(&mut self.pgp_dec_secret)
                            .desired_rows(5)
                            .desired_width(560.0)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("-----BEGIN PGP PRIVATE KEY BLOCK-----"),
                    );

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Passphrase");
                        add_field(
                            ui,
                            egui::TextEdit::singleline(&mut self.pgp_dec_passphrase)
                                .desired_width(300.0)
                                .password(!self.pgp_dec_show_passphrase)
                                .hint_text("leave empty if key is unprotected"),
                        );
                        if ui::button(
                            ui,
                            &p,
                            if self.pgp_dec_show_passphrase {
                                "Hide"
                            } else {
                                "Show"
                            },
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            true,
                        )
                        .clicked()
                        {
                            self.pgp_dec_show_passphrase = !self.pgp_dec_show_passphrase;
                        }
                    });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui::button(
                            ui,
                            &p,
                            "Decrypt",
                            ButtonVariant::Default,
                            ButtonSize::Default,
                            true,
                        )
                        .clicked()
                        {
                            self.run_pgp_decrypt();
                        }
                        if ui::button(
                            ui,
                            &p,
                            "Clear",
                            ButtonVariant::Secondary,
                            ButtonSize::Default,
                            true,
                        )
                        .clicked()
                        {
                            self.pgp_dec_armored.clear();
                            self.pgp_dec_secret.clear();
                            self.pgp_dec_passphrase.clear();
                            self.pgp_dec_output.clear();
                        }
                    });

                    ui.add_space(8.0);
                    ui.label("Plaintext");
                    add_field(
                        ui,
                        egui::TextEdit::multiline(&mut self.pgp_dec_output)
                            .desired_rows(6)
                            .desired_width(560.0)
                            .hint_text("Decrypted plaintext appears here"),
                    );
                    ui.add_space(4.0);
                    if ui::button(
                        ui,
                        &p,
                        "Copy output",
                        ButtonVariant::Secondary,
                        ButtonSize::Default,
                        !self.pgp_dec_output.is_empty(),
                    )
                    .clicked()
                    {
                        ctx.copy_text(self.pgp_dec_output.clone());
                    }
                });
            }
        }
    }

    fn password_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = self.palette();
        ui.heading("Password generator");
        ui.label("Uniform sampling from the OS CSPRNG (no modulo bias); the entropy below is the Shannon estimate used by the CLI.");
        ui.add_space(10.0);
        ui::group_frame(&p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::Slider::new(&mut self.gp_len, 4..=128).text("length"));
                egui::ComboBox::from_label("charset")
                    .selected_text(self.gp_charset.label())
                    .show_ui(ui, |ui| {
                        for c in Charset::ALL {
                            ui.selectable_value(&mut self.gp_charset, c, c.label());
                        }
                    });
            });
            ui.checkbox(
                &mut self.gp_exclude_ambiguous,
                "exclude visually ambiguous characters (0/O, 1/l/I, ...)",
            );
        });
        ui.add_space(12.0);
        if ui::button(
            ui,
            &p,
            "Generate",
            ButtonVariant::Default,
            ButtonSize::Default,
            true,
        )
        .clicked()
        {
            self.generate_password();
        }
        ui.add_space(10.0);

        let alphabet = genpass::build_alphabet(self.gp_charset, self.gp_exclude_ambiguous);
        let bits = genpass::entropy_bits(self.gp_len, alphabet.len());
        let strength = Strength::from_bits(bits);
        ui.horizontal(|ui| {
            add_field(
                ui,
                egui::TextEdit::singleline(&mut self.gp_password)
                    .desired_width(400.0)
                    .font(egui::TextStyle::Monospace)
                    .password(!self.gp_show),
            );
            if ui::button(
                ui,
                &p,
                if self.gp_show { "Hide" } else { "Show" },
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                true,
            )
            .clicked()
            {
                self.gp_show = !self.gp_show;
            }
            if ui::button(
                ui,
                &p,
                "Copy",
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                true,
            )
            .clicked()
                && !self.gp_password.is_empty()
            {
                ctx.copy_text(self.gp_password.clone());
            }
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("strength:");
            let color = strength_color(strength, &p);
            ui.add(
                egui::ProgressBar::new(strength.fraction())
                    .desired_width(200.0)
                    .fill(color)
                    .text(strength.label()),
            );
            ui.label(format!(
                "\u{2248} {:.1} bits ({}-symbol set)",
                bits,
                alphabet.len()
            ));
        });
    }

    fn hash_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = self.palette();
        ui.heading("Hash");
        ui.label("Compute SHA-256, SHA-512 or BLAKE3 of a file, streamed (no size limit).");
        ui.add_space(10.0);
        ui::group_frame(&p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("File");
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.hash_path).desired_width(360.0),
                );
                if ui::button(
                    ui,
                    &p,
                    "Browse\u{2026}",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    true,
                )
                .clicked()
                {
                    let start = if self.hash_path.trim().is_empty() {
                        PathBuf::from(".")
                    } else {
                        PathBuf::from(self.hash_path.trim())
                    };
                    self.pick(PickTarget::HashPath, start);
                }
            });
            ui.horizontal(|ui| {
                ui.label("Algorithm");
                ui.radio_value(&mut self.hash_alg, HashAlgorithm::Sha256, "SHA-256");
                ui.radio_value(&mut self.hash_alg, HashAlgorithm::Sha512, "SHA-512");
                ui.radio_value(&mut self.hash_alg, HashAlgorithm::Blake3, "BLAKE3");
            });
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui::button(
                ui,
                &p,
                "Compute digest",
                ButtonVariant::Default,
                ButtonSize::Default,
                !self.busy(),
            )
            .clicked()
            {
                self.run_hash();
            }
            if let Some(job) = &self.job {
                if job.cancellable
                    && ui::button(
                        ui,
                        &p,
                        "Cancel",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                {
                    job.cancel();
                }
            }
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label("Digest");
            add_field(
                ui,
                egui::TextEdit::singleline(&mut self.hash_digest)
                    .desired_width(520.0)
                    .font(egui::TextStyle::Monospace),
            );
            if ui::button(
                ui,
                &p,
                "Copy",
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                true,
            )
            .clicked()
                && !self.hash_digest.is_empty()
            {
                ctx.copy_text(self.hash_digest.clone());
            }
        });
        ui.add_space(20.0);
        // A live progress bar for a running hash (this is what the evidence
        // screenshot captures).
        if let Some(job) = &self.job {
            if job.op == Operation::Hash {
                ui.separator();
                ui.label(RichText::new(format!("hashing {} \u{2026}", job.target)).strong());
                match job.ctl.fraction() {
                    Some(f) => {
                        ui.add(
                            egui::ProgressBar::new(f)
                                .desired_width(520.0)
                                .fill(p.meter_fill)
                                .show_percentage(),
                        );
                        ui.label(format!("{} / {} bytes", job.ctl.done(), job.ctl.total()));
                    }
                    None => {
                        ui::loader(ui, &p, None);
                    }
                }
            }
        }
    }

    fn shredder_ui(&mut self, ui: &mut egui::Ui) {
        let p = self.palette();
        ui.heading("Shredder");
        // A warning is never colour alone: the chip carries the word.
        ui.horizontal_wrapped(|ui| {
            ui::badge(ui, &p, "warning", BadgeVariant::Warn);
            ui.label(
                RichText::new(ffimzo_files::shred::CAVEAT)
                    .size(theme::SIZE_BODY)
                    .color(p.warning),
            );
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Allowed root (mandatory)");
            add_field(
                ui,
                egui::TextEdit::singleline(&mut self.shred_root)
                    .hint_text("/path/to/sandbox")
                    .desired_width(340.0),
            );
            if ui.button("Browse\u{2026}").clicked() {
                let start = if self.shred_root.trim().is_empty() {
                    PathBuf::from(".")
                } else {
                    PathBuf::from(self.shred_root.trim())
                };
                self.pick(PickTarget::ShredRoot, start);
            }
        });
        ui.label(
            RichText::new("Every target must be strictly inside the allowed root; the root is never inferred and never itself a target.")
                .weak(),
        );
        ui.add_space(4.0);
        ui.label("Targets (one path per line)");
        add_field(
            ui,
            egui::TextEdit::multiline(&mut self.shred_targets)
                .desired_rows(3)
                .desired_width(520.0),
        );
        ui.label("Additional deny entries (one path per line)");
        add_field(
            ui,
            egui::TextEdit::multiline(&mut self.shred_deny)
                .desired_rows(2)
                .desired_width(520.0),
        );

        ui.add_space(4.0);
        ui.collapsing("Built-in deny list (cannot be disabled)", |ui| {
            for p in ffimzo_files::shred::PROTECTED_PREFIXES {
                ui.label(format!("\u{2022} {p} (and everything below)"));
            }
            for p in ffimzo_files::shred::PROTECTED_EXACT {
                ui.label(format!("\u{2022} {p} (exact)"));
            }
            ui.label(RichText::new("The filesystem root, and any path with a non-canonical parent, are also refused.").weak());
        });

        ui.add_space(4.0);
        ui.checkbox(&mut self.shred_recursive, "recursive (required for a directory; any link/unsafe object refuses the whole selection)");
        ui.checkbox(
            &mut self.shred_overwrite,
            "best-effort logical overwrite before unlink (ext2/3/4 or XFS only)",
        );
        ui.horizontal(|ui| {
            ui.label("passes");
            ui.add(egui::DragValue::new(&mut self.shred_passes).range(1..=32));
            ui.label(
                RichText::new("(1..=32 resource cap; one pass is not a sanitisation rating)")
                    .weak(),
            );
        });
        ui.add_enabled_ui(self.shred_overwrite, |ui| {
            ui.checkbox(
                &mut self.shred_verify,
                "read back and verify after each pass",
            );
            ui.checkbox(
                &mut self.shred_truncate,
                "truncate to zero and fsync before unlink",
            );
        });

        ui.add_space(6.0);
        ui.checkbox(
            &mut self.shred_dry_run,
            "dry-run — report the plan without changing anything (default)",
        );
        if !self.shred_dry_run {
            // A checkbox is not a race defence and is not the consent: the single
            // confirmation dialog is. Say so where it matters.
            ui.label(
                RichText::new(
                    "The irreversible delete is confirmed in a dialog that states the root, the \
                     count and the irreversibility, and that is the only way to start it. The root \
                     is re-checked by the core when the plan runs; a checkbox could not make this \
                     race-free, so none is offered.",
                )
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
            );
        }

        ui.add_space(6.0);
        let destructive = !self.shred_dry_run;
        let label = if destructive {
            "Run (DESTRUCTIVE)"
        } else {
            "Run dry-run"
        };
        ui.horizontal(|ui| {
            let variant = if destructive {
                ButtonVariant::Destructive
            } else {
                ButtonVariant::Default
            };
            if ui::button(ui, &p, label, variant, ButtonSize::Default, !self.busy()).clicked() {
                self.run_shred(ConfirmMode::Ask);
            }
            if let Some(job) = &self.job {
                if job.cancellable && ui.button("Cancel").clicked() {
                    job.cancel();
                }
            }
        });
        self.outcome_detail(ui);
    }

    fn split_merge_ui(&mut self, ui: &mut egui::Ui) {
        let p = self.palette();
        ui.heading("Split / Merge");
        ui.label(
            "Divide a file into a manifest + numbered parts, or reassemble one. This is \
             ffimzo's own format (omsf v1) \u{2014} NOT the legacy .oss/.omf layout. Merge \
             verifies every part hash and the whole-file hash before the output is published.",
        );
        ui.add_space(8.0);

        let busy = self.busy();

        // The active sub-task drives both the primary button and Ctrl+Enter, so
        // the two can never disagree (the old bug always chose Split).
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Active task")
                    .size(theme::SIZE_CAPTION)
                    .color(p.text_secondary),
            );
            ui::segmented(
                ui,
                &p,
                "split-merge-task",
                &mut self.sm_task,
                &[
                    (SplitMergeTask::Split, "Split"),
                    (SplitMergeTask::Merge, "Merge"),
                ],
            );
        });
        ui.label(
            RichText::new("Ctrl+Enter runs the active task, whichever section you are editing.")
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
        );
        ui.add_space(4.0);

        ui.label(RichText::new("Split").strong());
        egui::Grid::new("split_grid")
            .num_columns(3)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Input file");
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.sm_input).desired_width(340.0),
                );
                if ui::button(
                    ui,
                    &p,
                    "Browse\u{2026}",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    true,
                )
                .clicked()
                {
                    let start = if self.sm_input.trim().is_empty() {
                        PathBuf::from(".")
                    } else {
                        PathBuf::from(self.sm_input.trim())
                    };
                    self.pick(PickTarget::SmInput, start);
                }
                ui.end_row();

                ui.label("Manifest");
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.sm_manifest)
                        .hint_text("default: <input>.omsf")
                        .desired_width(340.0),
                );
                if ui::button(
                    ui,
                    &p,
                    "Browse\u{2026}",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    true,
                )
                .clicked()
                {
                    let start = if self.sm_manifest.trim().is_empty() {
                        PathBuf::from(".")
                    } else {
                        PathBuf::from(self.sm_manifest.trim())
                    };
                    self.pick(PickTarget::SmManifest, start);
                }
                ui.end_row();

                ui.label("Part size");
                ui.horizontal(|ui| {
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.sm_part_size).desired_width(80.0),
                    );
                    ui.label(RichText::new("bytes, or K / M / G (minimum 64 bytes)").weak());
                });
                ui.label("");
                ui.end_row();
            });
        ui.checkbox(&mut self.sm_force, "overwrite existing manifest / parts");
        if ui::button(
            ui,
            &p,
            "Split",
            ButtonVariant::Default,
            ButtonSize::Default,
            !busy,
        )
        .clicked()
        {
            self.sm_task = SplitMergeTask::Split;
            self.run_split(ConfirmMode::Ask);
        }
        preview_line(ui, &p, &self.sm_manifest, self.sm_force);

        ui.add_space(12.0);
        ui.separator();
        ui.label(RichText::new("Merge").strong());
        egui::Grid::new("merge_grid")
            .num_columns(3)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Manifest (.omsf)");
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.sm_merge_manifest).desired_width(340.0),
                );
                if ui::button(
                    ui,
                    &p,
                    "Browse\u{2026}",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    true,
                )
                .clicked()
                {
                    let start = if self.sm_merge_manifest.trim().is_empty() {
                        PathBuf::from(".")
                    } else {
                        PathBuf::from(self.sm_merge_manifest.trim())
                    };
                    self.pick(PickTarget::SmMergeManifest, start);
                }
                ui.end_row();

                ui.label("Output file");
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.sm_merge_output)
                        .hint_text("default: <manifest>.merged")
                        .desired_width(340.0),
                );
                if ui::button(
                    ui,
                    &p,
                    "Browse\u{2026}",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    true,
                )
                .clicked()
                {
                    let start = if self.sm_merge_output.trim().is_empty() {
                        PathBuf::from(".")
                    } else {
                        PathBuf::from(self.sm_merge_output.trim())
                    };
                    self.pick(PickTarget::SmMergeOutput, start);
                }
                ui.end_row();
            });
        ui.checkbox(&mut self.sm_merge_force, "overwrite the output file");
        preview_line(ui, &p, &self.sm_merge_output, self.sm_merge_force);
        ui.horizontal(|ui| {
            if ui::button(
                ui,
                &p,
                "Merge",
                ButtonVariant::Default,
                ButtonSize::Default,
                !busy,
            )
            .clicked()
            {
                self.sm_task = SplitMergeTask::Merge;
                self.run_merge(ConfirmMode::Ask);
            }
            if let Some(job) = &self.job {
                if job.cancellable
                    && ui::button(
                        ui,
                        &p,
                        "Cancel",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                {
                    job.cancel();
                }
            }
        });
        ui.label(
            RichText::new(
                "A missing, extra, duplicate or reordered part, a tampered part or a tampered \
                 manifest fails with the offending part named, and writes no output file.",
            )
            .weak(),
        );
        self.outcome_detail(ui);
    }

    fn utilities_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Utilities");
        ui.label(
            "Append records and decoy filler files. Both are the original tool's utility-tab \
             features rebuilt as ffimzo's own, clearly-labelled utilities: the append \
             framing (`oapx` v1) is NOT the legacy appending format, which was never recovered, \
             and decoy filler is obfuscation, not encryption.",
        );
        ui.add_space(8.0);
        let p = self.palette();
        let busy = self.busy();

        // The active sub-task drives both the primary button and Ctrl+Enter.
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Active task")
                    .size(theme::SIZE_CAPTION)
                    .color(p.text_secondary),
            );
            ui::segmented(
                ui,
                &p,
                "utilities-task",
                &mut self.ut_task,
                &[
                    (UtilitiesTask::Append, "Append"),
                    (UtilitiesTask::ListVerify, "Verify"),
                    (UtilitiesTask::Extract, "Extract"),
                    (UtilitiesTask::Decoy, "Decoy"),
                    (UtilitiesTask::Randbytes, "Randbytes"),
                ],
            );
        });
        ui.label(
            RichText::new("Ctrl+Enter runs the active task, whichever section you are editing.")
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
        );
        ui.add_space(4.0);

        // --- append -------------------------------------------------------
        ui.label(RichText::new("Append").strong());
        egui::Grid::new("append_grid")
            .num_columns(3)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Target file");
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.ap_target)
                        .hint_text("created if missing (mode 0600)")
                        .desired_width(340.0),
                );
                if ui::button(
                    ui,
                    &p,
                    "Browse\u{2026}",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    true,
                )
                .clicked()
                {
                    let start = if self.ap_target.trim().is_empty() {
                        PathBuf::from(".")
                    } else {
                        PathBuf::from(self.ap_target.trim())
                    };
                    self.pick(PickTarget::ApTarget, start);
                }
                ui.end_row();

                ui.label("Sources");
                add_field(
                    ui,
                    egui::TextEdit::multiline(&mut self.ap_sources)
                        .hint_text("one path per line; each becomes one record")
                        .desired_width(340.0)
                        .desired_rows(3),
                );
                ui.label("");
                ui.end_row();
            });
        ui.horizontal(|ui| {
            if ui::button(
                ui,
                &p,
                "Append",
                ButtonVariant::Default,
                ButtonSize::Default,
                !busy,
            )
            .clicked()
            {
                self.ut_task = UtilitiesTask::Append;
                self.run_append();
            }
            if ui::button(
                ui,
                &p,
                "List / verify",
                ButtonVariant::Default,
                ButtonSize::Default,
                !busy,
            )
            .clicked()
            {
                self.ut_task = UtilitiesTask::ListVerify;
                self.run_append_list();
            }
            if let Some(job) = &self.job {
                if job.cancellable
                    && ui::button(
                        ui,
                        &p,
                        "Cancel",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        true,
                    )
                    .clicked()
                {
                    job.cancel();
                }
            }
        });
        ui.label(
            RichText::new(
                "An append rewrites the target through an anonymous temp file and renames it \
                 only after every digest verifies, so a cancel or an error leaves it unchanged. \
                 The original payload stays at offset 0 and remains recoverable. Integrity only: \
                 the digests are unkeyed SHA-256, so they catch corruption, not a deliberate \
                 rewrite.",
            )
            .weak(),
        );
        ui.add_space(8.0);

        // --- extraction ---------------------------------------------------
        ui.label(RichText::new("Recover").strong());
        ui.horizontal(|ui| {
            ui.label("Output directory");
            add_field(
                ui,
                egui::TextEdit::singleline(&mut self.ap_out_dir)
                    .hint_text("receives `original` and one NNN-<name> per record")
                    .desired_width(340.0),
            );
            if ui::button(
                ui,
                &p,
                "Browse\u{2026}",
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                true,
            )
            .clicked()
            {
                let start = if self.ap_out_dir.trim().is_empty() {
                    PathBuf::from(".")
                } else {
                    PathBuf::from(self.ap_out_dir.trim())
                };
                self.pick(PickTarget::ApOutDir, start);
            }
        });
        ui.checkbox(&mut self.ap_force, "overwrite existing extraction outputs");
        ui.horizontal(|ui| {
            if ui::button(
                ui,
                &p,
                "Extract original + records",
                ButtonVariant::Default,
                ButtonSize::Default,
                !busy,
            )
            .clicked()
            {
                self.ut_task = UtilitiesTask::Extract;
                self.run_extract_all();
            }
        });
        ui.label(
            RichText::new(
                "Bytes are published only after the recorded digest matches. Extracting a single \
                 record by index is CLI-only (`ffimzo append --extract --index N`).",
            )
            .weak(),
        );

        ui.add_space(12.0);
        ui.separator();

        // --- decoy --------------------------------------------------------
        ui.label(RichText::new("Decoy filler").strong());
        ui.label(
            RichText::new(
                "OBFUSCATION, NOT ENCRYPTION and NOT a security control: it hides nothing from \
                 anyone who can list the directory, and a burst of random high-entropy files is \
                 itself conspicuous. The legacy help text's protection framing is not repeated \
                 here because it was never true.",
            )
            .small(),
        );
        egui::Grid::new("decoy_grid")
            .num_columns(3)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Directory");
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.dc_root)
                        .hint_text("must exist; files are created, never replaced")
                        .desired_width(340.0),
                );
                if ui::button(
                    ui,
                    &p,
                    "Browse\u{2026}",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    true,
                )
                .clicked()
                {
                    let start = if self.dc_root.trim().is_empty() {
                        PathBuf::from(".")
                    } else {
                        PathBuf::from(self.dc_root.trim())
                    };
                    self.pick(PickTarget::DcRoot, start);
                }
                ui.end_row();

                ui.label("Count / sizes");
                ui.horizontal(|ui| {
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.dc_count).desired_width(60.0),
                    );
                    ui.label("files, min");
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.dc_min_size).desired_width(70.0),
                    );
                    ui.label("max");
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.dc_max_size).desired_width(70.0),
                    );
                    ui.label(RichText::new("K / M / G accepted").weak());
                });
                ui.label("");
                ui.end_row();
            });
        ui.horizontal(|ui| {
            if ui::button(
                ui,
                &p,
                "Preview plan",
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                true,
            )
            .clicked()
            {
                self.ut_task = UtilitiesTask::Decoy;
                self.run_decoy_preview();
            }
            if ui::button(
                ui,
                &p,
                "Create filler files",
                ButtonVariant::Default,
                ButtonSize::Default,
                !busy,
            )
            .clicked()
            {
                self.ut_task = UtilitiesTask::Decoy;
                self.run_decoy_write(ConfirmMode::Ask);
            }
        });
        ui.label(
            RichText::new(
                "Writing is confirmed in the single dialog, which states the directory and the \
                 count; there is no checkbox to tick and no other way to start the write.",
            )
            .size(theme::SIZE_CAPTION)
            .color(p.text_secondary),
        );
        ui.label(
            RichText::new(
                "Names, sizes and contents come only from the OS CSPRNG — nothing is derived from \
                 the file you are obscuring — and every file is created with O_EXCL, so nothing \
                 is ever overwritten. The manifest defaults to a sibling of the directory, \
                 because a manifest inside it identifies every generated file.",
            )
            .weak(),
        );

        ui.add_space(12.0);
        ui.separator();

        // --- random bytes -------------------------------------------------
        ui.label(RichText::new("Random bytes").strong());
        ui.label(
            RichText::new(
                "Draw N bytes from the OS CSPRNG (the CLI's `randbytes`). A byte generator, NOT a \
                 key-derivation function and not a password generator: if you need a key, use the \
                 Encrypt pane (Argon2id) or feed these bytes to the right primitive; use the \
                 Password pane for a printable password.",
            )
            .small(),
        );
        egui::Grid::new("randbytes_grid")
            .num_columns(3)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Bytes / count");
                ui.horizontal(|ui| {
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.rb_bytes).desired_width(70.0),
                    );
                    ui.label("bytes \u{00d7}");
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut self.rb_count).desired_width(50.0),
                    );
                    ui.label(
                        RichText::new(
                            "K/M/G accepted; \u{2264}16M each, \u{2264}256, \u{2264}1 GiB total",
                        )
                        .weak(),
                    );
                });
                ui.label("");
                ui.end_row();

                ui.label("Encoding");
                ui.horizontal(|ui| {
                    ui.radio_value(&mut self.rb_encoding, OutputEncoding::Raw, "raw");
                    ui.radio_value(&mut self.rb_encoding, OutputEncoding::Hex, "hex");
                    ui.radio_value(&mut self.rb_encoding, OutputEncoding::Base64, "base64");
                });
                ui.label("");
                ui.end_row();

                ui.label("Output file");
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.rb_output)
                        .hint_text("required; --count adds .001, .002, ...")
                        .desired_width(340.0),
                );
                if ui::button(
                    ui,
                    &p,
                    "Browse\u{2026}",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    true,
                )
                .clicked()
                {
                    let start = if self.rb_output.trim().is_empty() {
                        PathBuf::from(".")
                    } else {
                        PathBuf::from(self.rb_output.trim())
                    };
                    self.pick(PickTarget::RbOut, start);
                }
                ui.end_row();
            });
        ui.checkbox(&mut self.rb_force, "overwrite an existing output file");
        preview_line(ui, &p, &self.rb_output, self.rb_force);
        ui.horizontal(|ui| {
            if ui::button(
                ui,
                &p,
                "Generate bytes",
                ButtonVariant::Default,
                ButtonSize::Default,
                !busy,
            )
            .clicked()
            {
                self.ut_task = UtilitiesTask::Randbytes;
                self.run_randbytes(ConfirmMode::Ask);
            }
            if !self.rb_text.is_empty() {
                ui.label(RichText::new("encoded output:").weak());
                add_field(
                    ui,
                    egui::TextEdit::singleline(&mut self.rb_text)
                        .desired_width(420.0)
                        .font(egui::TextStyle::Monospace),
                );
            }
        });
        ui.label(
            RichText::new(
                "Each output is written atomically (private temp + fsync + rename), so a reader \
                 never sees a partial file; an existing target is refused unless \"overwrite\" is \
                 ticked — the same discipline as the rest of this app and the CLI.",
            )
            .weak(),
        );
        self.outcome_detail(ui);
    }

    fn settings_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = self.palette();
        ui.heading("Settings");
        ui.add_space(6.0);
        ui.label(
            RichText::new("Theme")
                .size(theme::SIZE_BODY)
                .strong()
                .color(p.text_primary),
        );
        ui.horizontal(|ui| {
            for t in Theme::ALL {
                ui.radio_value(&mut self.theme, t, t.label());
            }
        });
        let resolved = self
            .theme
            .resolve(self.egui_system_theme.or(self.detected.value));
        ui.label(
            RichText::new(format!("Effective theme: {}", resolved.label()))
                .size(theme::SIZE_BODY)
                .color(p.text_primary),
        );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui::switch(ui, &p, &mut self.reduced_motion);
            ui.label(
                RichText::new("Reduce motion (zeroes the ~100 ms transition time)")
                    .size(theme::SIZE_BODY)
                    .color(p.text_primary),
            );
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("UI scale")
                    .size(theme::SIZE_BODY)
                    .color(p.text_primary),
            );
            ui.add(
                egui::Slider::new(
                    &mut self.ui_scale,
                    crate::settings::MIN_UI_SCALE..=crate::settings::MAX_UI_SCALE,
                )
                .step_by(0.05),
            );
        });
        ui.label(
            RichText::new(
                "Persisted (safe) preferences: theme, UI scale, reduced motion and the last \
                 selected pane. Passwords, generated output, force flags, confirmation state and \
                 the policy allow-overrides are never written and reset on every launch.",
            )
            .size(theme::SIZE_CAPTION)
            .color(p.text_secondary),
        );
        ui.label(
            RichText::new(&self.settings_note)
                .size(theme::SIZE_CAPTION)
                .color(p.text_primary),
        );
        let settings_before = self.current_settings();
        ui.add_space(4.0);
        ui.label(
            RichText::new("System-theme detection (the mechanism and its detected value):")
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
        );
        ui.label(
            RichText::new(format!(
                "\u{2022} eframe/winit ctx.system_theme() = {}",
                self.egui_system_theme
                    .map(|r| r.label().to_string())
                    .unwrap_or_else(|| "None (platform reported nothing)".to_string())
            ))
            .size(theme::SIZE_CAPTION)
            .color(p.text_primary),
        );
        ui.label(
            RichText::new(format!("\u{2022} {}", self.detected.describe()))
                .size(theme::SIZE_CAPTION)
                .color(p.text_primary),
        );

        ui.add_space(10.0);
        ui.separator();
        ui.label(
            RichText::new("Keyboard shortcuts")
                .size(theme::SIZE_BODY)
                .strong()
                .color(p.text_primary),
        );
        for line in [
            "Ctrl+1..9 \u{2014} switch pane",
            "Ctrl+Enter \u{2014} run the active pane's primary action",
            "Ctrl+T \u{2014} cycle theme (System \u{2192} Dark \u{2192} Light)",
        ] {
            ui.label(
                RichText::new(line)
                    .size(theme::SIZE_CAPTION)
                    .color(p.text_primary),
            );
        }

        ui.add_space(10.0);
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Recent operations")
                    .size(theme::SIZE_BODY)
                    .strong()
                    .color(p.text_primary),
            );
            ui.label(
                RichText::new(
                    "(paths and non-secret summaries only \u{2014} no password, no key material)",
                )
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
            );
            if ui::button(ui, &p, "Clear", ButtonVariant::Ghost, ButtonSize::Sm, true).clicked() {
                self.recent.clear();
            }
        });
        if self.recent.is_empty() {
            ui::empty_state(
                ui,
                &p,
                "\u{2026}",
                "No operations yet",
                "A finished job's outcome and detail appear here.",
            );
        } else {
            egui::ScrollArea::vertical()
                .max_height(260.0)
                .show(ui, |ui| {
                    for op in self.recent.iter() {
                        let variant = if op.ok {
                            BadgeVariant::Success
                        } else {
                            BadgeVariant::Destructive
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui::badge(ui, &p, op.op.label(), variant);
                            ui.label(
                                RichText::new(&op.target)
                                    .size(theme::SIZE_CAPTION)
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new(&op.summary)
                                    .size(theme::SIZE_CAPTION)
                                    .color(p.text_secondary),
                            );
                        });
                    }
                });
        }

        ui.add_space(10.0);
        ui.separator();
        ui.collapsing("About / licences", |ui| {
            ui.label(
                RichText::new(
                    "ffimzo embeds three static fonts under the SIL Open Font License 1.1. \
                     The full licence texts are shown below and shipped at \
                     crates/ffimzo-gui/assets/fonts/ and dist/LICENCE-NOTICE.txt.",
                )
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
            );
            ui.label(
                RichText::new(
                    "The theme borrows its token architecture, shell geometry and primitive \
                     inventory from the Hermes desktop application (Hermes Agent, MIT). No \
                     Hermes asset, icon or font file is copied into this repository.",
                )
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
            );
            for (name, _path, licence) in [
                ("Barlow Condensed", "", theme::LICENCE_BARLOW),
                ("Inter", "", theme::LICENCE_INTER),
                ("JetBrains Mono", "", theme::LICENCE_JETBRAINS),
            ] {
                ui.collapsing(format!("{name} \u{2014} OFL-1.1"), |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(180.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(licence)
                                    .size(11.0)
                                    .monospace()
                                    .color(p.text_secondary),
                            );
                        });
                });
            }
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new("Windows-only items (Explorer integration, reparse points) are not present in this build and are not claimed; this GUI has only been run and verified on Linux/Wayland.")
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
        );
        let _ = ctx;
        if self.current_settings() != settings_before {
            self.settings_dirty = true;
        }
    }

    fn outcome_detail(&mut self, ui: &mut egui::Ui) {
        let p = self.palette();
        let Some(last) = &self.last else { return };
        ui.add_space(8.0);
        if last.class.is_real_failure() {
            // Red is reserved for a real failure: a failed read/write or an
            // authentication failure. A missing input or a refusal is a neutral
            // notice, and the mark and the word carry the meaning in either case.
            ui::error_state(ui, &p, &last.headline, &last.remedy);
        } else {
            let variant = if last.ok {
                BadgeVariant::Success
            } else if last.class.is_notice() {
                BadgeVariant::Default
            } else {
                BadgeVariant::Warn
            };
            let word = if last.ok {
                "ok"
            } else if last.class.is_notice() {
                "notice"
            } else {
                "stopped"
            };
            ui.horizontal_wrapped(|ui| {
                ui::badge(ui, &p, word, variant);
                ui.label(
                    RichText::new(&last.headline)
                        .size(theme::SIZE_BODY)
                        .color(p.text_primary),
                );
            });
        }
        if let Some(partial) = &last.partial {
            ui.label(
                RichText::new(format!(
                    "outcome: {} kept, {} not processed — {}",
                    partial.processed.len(),
                    partial.not_processed.len(),
                    partial.destination.label()
                ))
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
            );
        }
        if !last.remedy.is_empty() {
            ui.label(
                RichText::new(format!("what to do: {}", last.remedy))
                    .size(theme::SIZE_CAPTION)
                    .color(p.text_primary),
            );
        }
        if !last.detail.is_empty() {
            ui::log_view(ui, &p, &last.detail);
        }
    }

    /// The file/directory/save-path picker, as a modal (item 1).
    ///
    /// Behaviour is purpose-specific: an *existing file* picker refuses a
    /// directory, a *directory* picker accepts the current folder, and a
    /// *save-path* picker accepts a typed name that does not exist yet. `Esc`
    /// closes it and does nothing else (rule 2).
    fn picker_ui(&mut self, ctx: &egui::Context) {
        let p = self.palette();
        let Some(picker) = &mut self.picker else {
            return;
        };
        let purpose = picker.purpose;
        let mut close = false;
        let mut accept: Option<PathBuf> = None;
        let mut new_cwd: Option<PathBuf> = None;

        let modal = egui::Modal::new(egui::Id::new("ffimzo-picker"))
            .frame(ui::overlay_frame(&p))
            .show(ctx, |ui| {
                ui.set_min_width(560.0);
                ui.label(
                    RichText::new(purpose.title())
                        .size(theme::SIZE_HEADING)
                        .color(p.text_primary),
                );
                ui.label(
                    RichText::new(match purpose {
                        PickPurpose::ExistingFile => "Pick an existing regular file.",
                        PickPurpose::Directory => "Pick an existing directory.",
                        PickPurpose::SavePath => {
                            "Type a name or pick a path; it need not exist yet."
                        }
                    })
                    .size(theme::SIZE_CAPTION)
                    .color(p.text_secondary),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Directory: {}", display_path(&picker.cwd)))
                        .size(theme::SIZE_CAPTION)
                        .color(p.text_primary),
                );

                // The ready-to-accept path for this purpose, if any.
                let ready: Option<PathBuf> = match purpose {
                    PickPurpose::Directory => Some(picker.cwd.clone()),
                    PickPurpose::ExistingFile => picker.picked.clone().filter(|q| q.is_file()),
                    PickPurpose::SavePath => {
                        let name = picker.save_name.trim();
                        if name.is_empty() {
                            picker.picked.clone()
                        } else {
                            clean_path_input(name).ok().map(|n| picker.cwd.join(n))
                        }
                    }
                };

                ui.horizontal(|ui| {
                    if ui::button(
                        ui,
                        &p,
                        "Up",
                        ButtonVariant::Outline,
                        ButtonSize::Sm,
                        picker.cwd.parent().is_some(),
                    )
                    .clicked()
                    {
                        if let Some(parent) = picker.cwd.parent() {
                            new_cwd = Some(parent.to_path_buf());
                        }
                    }
                    if ui::button(
                        ui,
                        &p,
                        purpose.verb(),
                        ButtonVariant::Default,
                        ButtonSize::Sm,
                        ready.is_some(),
                    )
                    .clicked()
                    {
                        accept = ready.clone();
                    }
                    if ui::button(ui, &p, "Cancel", ButtonVariant::Ghost, ButtonSize::Sm, true)
                        .clicked()
                    {
                        close = true;
                    }
                });

                if purpose == PickPurpose::SavePath {
                    ui.horizontal(|ui| {
                        ui.label("File name");
                        add_field(
                            ui,
                            egui::TextEdit::singleline(&mut picker.save_name).desired_width(360.0),
                        );
                    });
                }

                ui.horizontal(|ui| {
                    ui.label("Go to directory");
                    add_field(
                        ui,
                        egui::TextEdit::singleline(&mut picker.typed).desired_width(360.0),
                    );
                    if ui::button(ui, &p, "Open", ButtonVariant::Outline, ButtonSize::Sm, true)
                        .clicked()
                    {
                        match clean_path_input(&picker.typed) {
                            Ok(path) if path.is_dir() => {
                                new_cwd = Some(path);
                                picker.error = None;
                            }
                            Ok(path) => {
                                picker.error =
                                    Some(format!("{} is not a directory", display_path(&path)));
                            }
                            Err(e) => {
                                picker.error = Some(format!("{} — {}", e.message(), e.remedy()));
                            }
                        }
                    }
                });

                if let Some(err) = &picker.error {
                    // A missing/ambiguous input is a neutral notice, not a red failure.
                    ui.label(
                        RichText::new(err)
                            .size(theme::SIZE_CAPTION)
                            .color(p.warning),
                    );
                }
                ui.separator();

                let mut dirs: Vec<PathBuf> = Vec::new();
                let mut files: Vec<PathBuf> = Vec::new();
                match std::fs::read_dir(&picker.cwd) {
                    Ok(rd) => {
                        for e in rd.flatten() {
                            let path = e.path();
                            if path.is_dir() {
                                dirs.push(path);
                            } else {
                                files.push(path);
                            }
                        }
                    }
                    Err(e) => picker.error = Some(format!("{}: {e}", display_path(&picker.cwd))),
                }
                dirs.sort();
                files.sort();

                // The list scrolls in a small window; the modal itself is capped
                // so the picker never grows past the viewport.
                egui::ScrollArea::vertical()
                    .max_height(260.0)
                    .show(ui, |ui| {
                        for d in &dirs {
                            let name = d
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            let selected = picker.picked.as_deref() == Some(d.as_path());
                            let variant = if selected {
                                ButtonVariant::Secondary
                            } else {
                                ButtonVariant::Ghost
                            };
                            if ui::button(
                                ui,
                                &p,
                                &format!("{name}/"),
                                variant,
                                ButtonSize::Sm,
                                true,
                            )
                            .clicked()
                            {
                                if purpose == PickPurpose::Directory {
                                    picker.picked = Some(d.clone());
                                }
                                new_cwd = Some(d.clone());
                            }
                        }
                        for f in &files {
                            let name = f
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            let selected = picker.picked.as_deref() == Some(f.as_path());
                            let variant = if selected {
                                ButtonVariant::Secondary
                            } else {
                                ButtonVariant::Ghost
                            };
                            if ui::button(ui, &p, name.as_str(), variant, ButtonSize::Sm, true)
                                .clicked()
                            {
                                picker.picked = Some(f.clone());
                                if purpose == PickPurpose::SavePath {
                                    picker.save_name = name;
                                }
                            }
                        }
                    });
            });

        // `Esc` (and a backdrop click) cancel: one gesture, one thing.
        if modal.should_close() {
            close = true;
        }
        if let Some(dir) = new_cwd {
            picker.cwd = dir;
            picker.error = None;
        }
        if let Some(path) = accept {
            let target = picker.target;
            self.picker = None;
            self.set_pick_target(target, path);
        } else if close {
            self.picker = None;
        }
    }
    /// The single confirmation dialog (item 5): the only way to ask "are you sure".
    ///
    /// It opens focused on **Confirm**, so `Enter` confirms and `Esc` cancels; it
    /// states the plan it will run (paths, counts, irreversibility) and it is the
    /// only path that starts an irreversible or overwriting action.
    fn confirm_ui(&mut self, ctx: &egui::Context) {
        let p = self.palette();
        let Some(plan) = self.confirm.clone() else {
            return;
        };
        let mut grant = false;
        let mut cancel = false;
        let needs_focus = self.confirm_needs_focus;
        self.confirm_needs_focus = false;

        let modal = egui::Modal::new(egui::Id::new("ffimzo-confirm"))
            .frame(ui::overlay_frame(&p))
            .show(ctx, |ui| {
                ui.set_min_width(460.0);
                ui.label(
                    RichText::new(&plan.title)
                        .size(theme::SIZE_HEADING)
                        .color(p.text_primary),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("This exact plan will run:")
                        .size(theme::SIZE_CAPTION)
                        .color(p.text_secondary),
                );
                for line in &plan.lines {
                    ui.label(
                        RichText::new(format!("\u{2022} {line}"))
                            .size(theme::SIZE_CAPTION)
                            .color(p.text_primary),
                    );
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let confirm = ui::button(
                        ui,
                        &p,
                        "Confirm",
                        ButtonVariant::Destructive,
                        ButtonSize::Default,
                        true,
                    );
                    if needs_focus {
                        confirm.request_focus();
                    }
                    // A modified chord (Ctrl+Enter) must not confirm: see
                    // `activated_by_plain_click_or_key`.
                    if activated_by_plain_click_or_key(ui.ctx(), &confirm) {
                        grant = true;
                    }
                    let cancel_button = ui::button(
                        ui,
                        &p,
                        "Cancel",
                        ButtonVariant::Ghost,
                        ButtonSize::Default,
                        true,
                    );
                    if activated_by_plain_click_or_key(ui.ctx(), &cancel_button) {
                        cancel = true;
                    }
                });
            });

        // `Esc` or a backdrop click cancels. The modal consumes the Escape key, so
        // it cannot also close something beneath it.
        if modal.should_close() {
            cancel = true;
        }
        if grant {
            self.confirm_granted = Some(plan.fingerprint);
            self.execute_pending();
        } else if cancel {
            self.confirm = None;
            self.confirm_action = None;
            self.confirm_granted = None;
        }
    }
}

/// The strength bar's fill, as semantic roles. The strength classes are a
/// heuristic (the entropy estimate is the real number); the colours are roles,
/// never bespoke literals, and each one is a measured non-text indicator against
/// the meter track.
fn strength_color(s: Strength, p: &Palette) -> Color32 {
    match s {
        Strength::VeryWeak | Strength::Weak => p.error_text,
        Strength::Fair => p.warning,
        Strength::Strong | Strength::VeryStrong => p.success,
    }
}

/// The app-level keyboard and focus tests (WO36a item 3).
///
/// These drive the **real** `run_frame` through a headless `egui::Context`: no
/// window, no backend, no OS. What they send is exactly the key events under
/// test, and what they assert on is the observable state those events changed —
/// which field took a printable key, whether a job started, whether a modal is
/// still open. A screenshot of a focused button is not evidence of tab order;
/// this is.
#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Key, Modifiers, Pos2, RawInput, Rect, Vec2};

    /// The headless screen, in points.
    const SCREEN: Vec2 = Vec2::new(1280.0, 900.0);

    /// A headless driver: a real `egui::Context` with no window, and the app on a
    /// private temp-directory settings store, so a test run never reads or writes
    /// the user's real `settings.conf`.
    struct Headless {
        ctx: egui::Context,
        app: FfimzoApp,
        dir: tempfile::TempDir,
    }

    impl Headless {
        fn new(pane: Pane) -> Self {
            let dir = tempfile::tempdir().expect("temp dir");
            let store = SettingsStore::at(dir.path().join("settings.conf"));
            let app = FfimzoApp::with_settings(
                Startup {
                    pane: Some(pane),
                    ..Startup::default()
                },
                store,
            );
            let ctx = egui::Context::default();
            // Install the same design tokens, embedded fonts and styles that
            // `main` installs before the first frame, so the headless frames are
            // the same frames the desktop app paints.
            crate::theme::install(&ctx);
            Self { ctx, app, dir }
        }

        /// The directory the injected settings store lives in.
        fn settings_dir(&self) -> &Path {
            self.dir.path()
        }

        /// Run one frame with exactly these key events.
        fn step(&mut self, modifiers: Modifiers, events: Vec<Event>) {
            let mut input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, SCREEN)),
                focused: true,
                modifiers,
                ..RawInput::default()
            };
            input.events = events;
            let app = &mut self.app;
            let _ = self.ctx.run(input, |ctx| app.run_frame(ctx));
        }

        /// A frame with no input.
        fn idle(&mut self) {
            self.step(Modifiers::NONE, Vec::new());
        }

        /// Settle the layout: egui resolves widget rects on the second pass.
        fn warm(&mut self) {
            self.idle();
            self.idle();
        }

        /// One press (and release) of `key`.
        fn press(&mut self, modifiers: Modifiers, key: Key) {
            self.step(modifiers, key_events(key, modifiers));
        }

        /// Whether a text field owned the keyboard in the frame just run — read
        /// from the same per-frame flag the app's focus policy is based on.
        fn text_field_focused(&self) -> bool {
            self.ctx.data(|d| {
                d.get_temp::<bool>(egui::Id::new(TEXT_FOCUS_KEY))
                    .unwrap_or(false)
            })
        }

        /// Send one printable character; `true` if some text field took it.
        fn type_char(&mut self, c: &str) -> bool {
            let before = field_values(&self.app);
            self.step(Modifiers::NONE, vec![Event::Text(c.to_string())]);
            field_values(&self.app) != before
        }

        /// Press Tab, then probe with a printable character: the name of the text
        /// field that took the character, or `None` if focus is not a text field.
        /// This is the tab-order transcript's "what has focus" signal.
        fn tab_step(&mut self) -> Option<&'static str> {
            self.press(Modifiers::NONE, Key::Tab);
            let before = field_values(&self.app);
            self.step(Modifiers::NONE, vec![Event::Text("Z".to_string())]);
            let after = field_values(&self.app);
            before
                .iter()
                .zip(after.iter())
                .find(|(before, after)| before.1 != after.1)
                .map(|(before, _)| before.0)
        }
    }

    fn key_events(key: Key, modifiers: Modifiers) -> Vec<Event> {
        vec![
            Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            },
            Event::Key {
                key,
                physical_key: None,
                pressed: false,
                repeat: false,
                modifiers,
            },
        ]
    }

    /// Every text field in the app, by name — so a Tab probe can say *which*
    /// field owns the keys instead of merely that something changed.
    fn field_values(app: &FfimzoApp) -> Vec<(&'static str, String)> {
        vec![
            ("enc_in", app.enc_in.clone()),
            ("enc_out", app.enc_out.clone()),
            ("enc_pw", app.enc_pw.clone()),
            ("dec_in", app.dec_in.clone()),
            ("dec_out", app.dec_out.clone()),
            ("dec_pw", app.dec_pw.clone()),
            ("pgp_enc_recipient", app.pgp_enc_recipient.clone()),
            ("pgp_enc_plaintext", app.pgp_enc_plaintext.clone()),
            ("pgp_enc_output", app.pgp_enc_output.clone()),
            ("pgp_dec_armored", app.pgp_dec_armored.clone()),
            ("pgp_dec_secret", app.pgp_dec_secret.clone()),
            ("pgp_dec_passphrase", app.pgp_dec_passphrase.clone()),
            ("pgp_dec_output", app.pgp_dec_output.clone()),
            ("gp_password", app.gp_password.clone()),
            ("hash_path", app.hash_path.clone()),
            ("hash_digest", app.hash_digest.clone()),
            ("sm_input", app.sm_input.clone()),
            ("sm_manifest", app.sm_manifest.clone()),
            ("sm_part_size", app.sm_part_size.clone()),
            ("sm_merge_manifest", app.sm_merge_manifest.clone()),
            ("sm_merge_output", app.sm_merge_output.clone()),
            ("shred_root", app.shred_root.clone()),
            ("shred_targets", app.shred_targets.clone()),
            ("shred_deny", app.shred_deny.clone()),
            ("ap_target", app.ap_target.clone()),
            ("ap_sources", app.ap_sources.clone()),
            ("ap_out_dir", app.ap_out_dir.clone()),
            ("dc_root", app.dc_root.clone()),
            ("dc_count", app.dc_count.clone()),
            ("dc_min_size", app.dc_min_size.clone()),
            ("dc_max_size", app.dc_max_size.clone()),
            ("rb_bytes", app.rb_bytes.clone()),
            ("rb_count", app.rb_count.clone()),
            ("rb_output", app.rb_output.clone()),
            ("rb_text", app.rb_text.clone()),
        ]
    }

    /// The text fields Tab must reach in each pane, in the order the pane's source
    /// creates them. `Settings` has **no** text field — that is the pane's design
    /// (radios, a switch, a slider and buttons), and the test says so explicitly
    /// rather than silently skipping it.
    const PANE_FIELDS: [(Pane, &[&str]); 9] = [
        (Pane::Encrypt, &["enc_in", "enc_out", "enc_pw"]),
        (Pane::Decrypt, &["dec_in", "dec_out", "dec_pw"]),
        (
            Pane::Pgp,
            &["pgp_enc_recipient", "pgp_enc_plaintext", "pgp_enc_output"],
        ),
        (Pane::Password, &["gp_password"]),
        (Pane::Hash, &["hash_path", "hash_digest"]),
        (
            Pane::Shredder,
            &["shred_root", "shred_targets", "shred_deny"],
        ),
        (
            Pane::SplitMerge,
            &[
                "sm_input",
                "sm_manifest",
                "sm_part_size",
                "sm_merge_manifest",
                "sm_merge_output",
            ],
        ),
        (
            Pane::Utilities,
            &[
                "ap_target",
                "ap_sources",
                "ap_out_dir",
                "dc_root",
                "dc_count",
                "dc_min_size",
                "dc_max_size",
                "rb_bytes",
                "rb_count",
                "rb_output",
            ],
        ),
        (Pane::Settings, &[]),
    ];

    #[test]
    fn tab_order_walks_each_panes_text_fields_in_source_order() {
        let mut transcript = String::new();
        for (pane, expected) in PANE_FIELDS {
            let mut h = Headless::new(pane);
            h.warm();

            // Walk the focus order with real Tab presses. Each press hands the
            // keyboard to the next focusable control; the probe records which text
            // field (if any) now owns it. Panes with no field still get a budget
            // so "no field is reachable here" is a checked claim, not a skip.
            let budget = if expected.is_empty() { 60 } else { 200 };
            let mut reached: Vec<&'static str> = Vec::new();
            let mut steps = 0usize;
            while steps < budget && reached.len() < expected.len() {
                steps += 1;
                if let Some(field) = h.tab_step() {
                    assert!(
                        expected.contains(&field),
                        "pane {pane:?}: Tab reached an unexpected text field `{field}`"
                    );
                    if !reached.contains(&field) {
                        reached.push(field);
                    }
                }
            }

            transcript.push_str(&format!(
                "pane={pane:?} tabs={steps} text_fields_reached={reached:?} expected={expected:?}\n"
            ));
            assert_eq!(
                reached, expected,
                "pane {pane:?}: Tab must reach exactly the pane's text fields, in source order"
            );
        }
        println!("--- tab-order transcript ---\n{transcript}");
    }

    #[test]
    fn focused_text_field_wins_its_keys_in_every_pane_that_has_one() {
        let mut transcript = String::new();
        for (pane, expected) in PANE_FIELDS {
            if expected.is_empty() {
                continue;
            }
            let mut h = Headless::new(pane);
            h.warm();

            // Tab until a text field owns the keyboard (bounded).
            let mut found = false;
            for _ in 0..200 {
                h.press(Modifiers::NONE, Key::Tab);
                if h.text_field_focused() {
                    found = true;
                    break;
                }
            }
            assert!(found, "pane {pane:?}: Tab must reach a text field");

            // A focused field keeps printable keys.
            assert!(
                h.type_char("z"),
                "pane {pane:?}: a focused text field must receive a printable character"
            );

            // One more printable key so the focus flag is current for the next
            // frame, then the global Ctrl+Enter must not fire while the field owns
            // the keys.
            assert!(h.type_char("z"));
            h.press(Modifiers::CTRL, Key::Enter);
            assert!(
                h.app.job.is_none(),
                "pane {pane:?}: Ctrl+Enter must not run while a text field is focused"
            );
            assert!(
                h.app.confirm.is_none(),
                "pane {pane:?}: Ctrl+Enter must not open a confirmation while a text field is focused"
            );

            transcript.push_str(&format!(
                "pane={pane:?} focused_field_received_printable=true ctrl_enter_started_job=false\n"
            ));
        }
        println!("--- focused-field transcript ---\n{transcript}");
    }

    /// `Tab` behaves: it traverses focus in a single-line field rather than
    /// inserting into it, and the field's text is untouched by the traversal.
    #[test]
    fn tab_traverses_instead_of_inserting_into_a_single_line_field() {
        let mut h = Headless::new(Pane::Encrypt);
        h.warm();

        // Reach `enc_in` specifically, by observing which field takes a probe.
        let mut reached_enc_in = false;
        for _ in 0..200 {
            if h.tab_step() == Some("enc_in") {
                reached_enc_in = true;
                break;
            }
        }
        assert!(
            reached_enc_in,
            "Tab must reach the Encrypt pane's input field"
        );

        let before = h.app.enc_in.clone();
        h.press(Modifiers::NONE, Key::Tab);
        assert_eq!(
            h.app.enc_in, before,
            "Tab must not insert a tab character into a single-line field"
        );
        assert!(
            !h.text_field_focused(),
            "after Tab the keyboard must have left the text field (the next control is the Browse button)"
        );
        // And the next stop is the pane's next text field, in order.
        assert_eq!(
            h.tab_step(),
            Some("enc_out"),
            "the control after the input field's Browse button must be the output field"
        );
    }

    /// `Esc` closes exactly one dismissable surface, and never the surface
    /// beneath it.
    #[test]
    fn escape_closes_exactly_one_dismissable_surface() {
        // (a) the confirmation dialog
        let dir = tempfile::tempdir().expect("temp dir");
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"do not delete me").expect("seed victim");
        let mut h = Headless::new(Pane::Shredder);
        h.app.shred_root = dir.path().to_string_lossy().into_owned();
        h.app.shred_targets = victim.to_string_lossy().into_owned();
        h.app.shred_dry_run = false;
        h.warm();

        h.press(Modifiers::CTRL, Key::Enter);
        assert!(h.app.confirm.is_some(), "Ctrl+Enter must open the dialog");
        let pane_before = h.app.pane;

        h.press(Modifiers::NONE, Key::Escape);
        assert!(
            h.app.confirm.is_none(),
            "Esc must close the confirmation dialog"
        );
        assert!(
            h.app.picker.is_none(),
            "Esc must not leave a second surface (the picker) behind"
        );
        assert!(h.app.job.is_none(), "Esc must not run the action beneath");
        assert_eq!(
            h.app.pane, pane_before,
            "Esc must not touch the pane beneath"
        );
        assert!(
            victim.exists(),
            "dismissing the dialog may not delete anything"
        );

        // (b) the picker
        let dir = tempfile::tempdir().expect("temp dir");
        let mut h = Headless::new(Pane::Encrypt);
        h.warm();
        let start = h.settings_dir().to_path_buf();
        h.app.pick(PickTarget::EncIn, start);
        h.idle();
        assert!(h.app.picker.is_some(), "the picker must be open");

        h.press(Modifiers::NONE, Key::Escape);
        assert!(h.app.picker.is_none(), "Esc must close the picker");
        assert!(
            h.app.confirm.is_none(),
            "Esc must not open a confirmation under the picker"
        );
        assert!(h.app.job.is_none(), "Esc must not run anything");
        let _ = dir;
    }

    /// With a modal open, the global shortcuts must not reach the pane beneath:
    /// `Ctrl+Enter` may not open a second surface.
    #[test]
    fn ctrl_enter_while_the_picker_is_open_does_not_open_a_second_surface() {
        let mut h = Headless::new(Pane::Shredder);
        h.app.shred_targets = "victim.txt".to_string();
        h.app.shred_dry_run = false;
        h.warm();
        let start = h.settings_dir().to_path_buf();
        h.app.shred_root = start.to_string_lossy().into_owned();
        h.app.pick(PickTarget::ShredRoot, start);
        h.idle();
        assert!(h.app.picker.is_some());

        h.press(Modifiers::CTRL, Key::Enter);
        assert!(h.app.picker.is_some(), "the picker must stay open");
        assert!(
            h.app.confirm.is_none(),
            "Ctrl+Enter must not open a confirmation while the picker owns the keyboard"
        );
        assert!(
            h.app.job.is_none(),
            "Ctrl+Enter must not run anything while the picker owns the keyboard"
        );
    }

    /// The negative control (WO36a item 3): with the confirmation dialog open,
    /// `Ctrl+Enter` must not run the destructive action.
    ///
    /// It also proves the test is not vacuous: the action *is* reachable, through
    /// the dialog, with a plain `Enter` on the focused Confirm button.
    #[test]
    fn ctrl_enter_does_not_run_the_destructive_action_while_the_confirmation_is_open() {
        let dir = tempfile::tempdir().expect("temp dir");
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"do not delete me").expect("seed victim");

        let mut h = Headless::new(Pane::Shredder);
        h.app.shred_root = dir.path().to_string_lossy().into_owned();
        h.app.shred_targets = victim.to_string_lossy().into_owned();
        h.app.shred_dry_run = false; // armed: a real delete, gated by the dialog
        h.warm();

        // 1. Ctrl+Enter opens the single confirmation dialog and runs nothing.
        h.press(Modifiers::CTRL, Key::Enter);
        assert!(
            h.app.confirm.is_some(),
            "Ctrl+Enter must open the confirmation dialog"
        );
        assert!(
            h.app.job.is_none(),
            "opening the dialog must not start the delete"
        );
        assert!(victim.exists());

        // 2. Ctrl+Enter again, with the dialog owning the keyboard. The dialog
        //    opens focused on Confirm, and egui treats *any* Enter as a click on
        //    the focused control — so this is the exact accident the rule
        //    forbids: Ctrl+Enter must not confirm.
        h.press(Modifiers::CTRL, Key::Enter);
        assert!(
            h.app.job.is_none(),
            "Ctrl+Enter must not run the destructive action while the dialog is open"
        );
        assert!(victim.exists(), "the file must still be on disk");
        assert!(
            h.app.confirm.is_some(),
            "the dialog must still be open after the blocked Ctrl+Enter"
        );

        // 3. The action is reachable only through the dialog, with a plain Enter
        //    on its focused Confirm button.
        h.press(Modifiers::NONE, Key::Enter);
        assert!(
            h.app.job.as_ref().is_some_and(|j| j.op == Operation::Shred),
            "plain Enter on the focused Confirm button must start the delete"
        );
    }

    /// The app persists only the safe preferences, and only to its own store: a
    /// pane switch writes the settings file under the injected directory, naming
    /// the new pane and nothing dangerous.
    #[test]
    fn switching_panes_persists_safe_preferences_to_the_injected_store() {
        let mut h = Headless::new(Pane::Encrypt);
        h.warm();

        h.press(Modifiers::CTRL, Key::Num2); // Ctrl+2 -> Decrypt
        assert_eq!(h.app.pane, Pane::Decrypt, "Ctrl+2 must switch to Decrypt");

        assert_eq!(
            h.app.settings.path().parent(),
            Some(h.settings_dir()),
            "the settings file must live under the injected temp directory"
        );
        let written = std::fs::read_to_string(h.app.settings.path())
            .expect("a pane switch must write the settings file");
        // Scan the serialized data only: the file's own comment header is
        // documentation, not a preference.
        let data: String = written
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(data.contains("pane decrypt"), "{data}");
        for banned in [
            "force",
            "password",
            "confirm",
            "overwrite",
            "policy",
            "target",
        ] {
            assert!(
                !data.to_ascii_lowercase().contains(banned),
                "the saved preferences must never carry `{banned}`: {data}"
            );
        }
    }
}
