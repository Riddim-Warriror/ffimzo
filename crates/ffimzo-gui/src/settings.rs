//! Versioned, **non-secret** GUI preferences (WO36a item 2).
//!
//! # What is persisted, and what is deliberately not
//!
//! This store writes exactly four things — the theme choice, the UI scale, the
//! last selected pane and the reduced-motion preference. Those are the *safe*
//! preferences: none of them can cause a destructive action on the next launch.
//!
//! It is emphatically **not** a serialization of the application struct. The
//! application holds passwords, generated output and destructive overrides, and
//! none of those may survive a restart: a persisted "yes, delete without asking"
//! would be a defect, not a preference. Force flags, confirmation state and the
//! policy allow-overrides are reset on every launch and have no representation
//! here. `settings_text_never_carries_a_dangerous_preference` is the test that
//! keeps it that way.
//!
//! # Format and durability
//!
//! A tiny line-oriented `key value` text format with a `version` line — no new
//! dependency (the pins stay as they are). Writes are atomic: a private temp file
//! in the same directory, `fsync`, then a rename over the target. A missing file
//! is first-run defaults. A corrupt, oversized or wrong-version file is detected,
//! **preserved** as `<name>.corrupt` (so no bytes are destroyed), and replaced
//! with defaults, and the caller is told which of those happened. An unwritable
//! location degrades to in-memory defaults: the app keeps working and says so.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::logic::{PaneId, Theme};

/// The settings schema version this build reads and writes.
pub const SCHEMA_VERSION: u32 = 1;

/// A settings file larger than this is treated as corrupt (it cannot be ours).
pub const MAX_BYTES: u64 = 64 * 1024;

/// The lowest accepted UI scale.
pub const MIN_UI_SCALE: f32 = 0.75;
/// The highest accepted UI scale.
pub const MAX_UI_SCALE: f32 = 2.5;

/// The safe, persisted preferences.
#[derive(Clone, Debug, PartialEq)]
pub struct GuiSettings {
    /// The theme choice (System / Dark / Light).
    pub theme: Theme,
    /// The UI scale factor (`egui` pixels-per-point).
    pub ui_scale: f32,
    /// The last selected pane.
    pub last_pane: PaneId,
    /// Whether the reduced-motion preference is on.
    pub reduced_motion: bool,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            theme: Theme::System,
            ui_scale: 1.0,
            last_pane: PaneId::Encrypt,
            reduced_motion: false,
        }
    }
}

/// Why a settings file could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsError {
    /// The file has no `version` line.
    MissingVersion,
    /// The file's version is not the one this build writes.
    BadVersion(u32),
    /// A known key carried an unusable value.
    BadValue {
        /// The key.
        key: String,
        /// The offending value.
        value: String,
    },
    /// A line is not in this format at all (not `key value`): a stray sentence, a
    /// control character, or a value that is not a single token. This is how a
    /// file that is not ours is refused rather than half-read.
    Malformed {
        /// The offending line, as read.
        line: String,
    },
}

impl SettingsError {
    /// A one-line explanation for the Settings pane.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::MissingVersion => "the settings file has no version line".to_string(),
            Self::BadVersion(v) => {
                format!("the settings file is version {v}, not {SCHEMA_VERSION}")
            }
            Self::BadValue { key, value } => {
                format!("the settings key `{key}` has an unusable value `{value}`")
            }
            Self::Malformed { line } => format!(
                "the line {line:?} is not a `key value` setting, so this is not an ffimzo \
                 settings file"
            ),
        }
    }
}

/// Whether a key token is shaped like one of ours: an ASCII identifier.
///
/// The keys are a closed, lowercase set; a token that is not identifier-shaped
/// cannot be a key, so the line is not ours. Unknown-but-well-formed keys are
/// still *ignored* (forward compatibility) — see [`GuiSettings::from_text`].
fn key_is_wellformed(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether a value token is shaped like one of ours: a single, non-empty,
/// printable token with no whitespace or control characters.
///
/// Every value this build writes is one such token (`light`, `1.25`, `shredder`,
/// `true`). A value that is a whole sentence, or that carries control bytes
/// (which a text-format file never should), means the file is not ours — a
/// garbage line must be refused, not silently ignored as an unknown key.
fn value_is_wellformed(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn theme_name(t: Theme) -> &'static str {
    match t {
        Theme::System => "system",
        Theme::Dark => "dark",
        Theme::Light => "light",
    }
}

fn theme_from_name(s: &str) -> Option<Theme> {
    match s {
        "system" => Some(Theme::System),
        "dark" => Some(Theme::Dark),
        "light" => Some(Theme::Light),
        _ => None,
    }
}

impl GuiSettings {
    /// The serialized text. Keys are a closed set; the file cannot grow a field
    /// this code does not know about.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "# ffimzo settings — non-secret preferences only.\n\
             # No password, no output path, no destructive override is ever written here;\n\
             # those reset on every launch by design.\n\
             version {SCHEMA_VERSION}\n\
             theme {}\n\
             ui_scale {:.2}\n\
             pane {}\n\
             reduced_motion {}\n",
            theme_name(self.theme),
            self.ui_scale,
            self.last_pane.name(),
            self.reduced_motion
        )
    }

    /// Parse the serialized text.
    ///
    /// A line that is not `key value` with a well-formed key and a single
    /// printable value token is **corruption**, not something to skip: this is
    /// what refuses a file that is not ours (a stray sentence, a control byte)
    /// instead of half-reading it. An *unknown* key that is well-formed is
    /// ignored (forward compatibility); an unknown *value* for a known key is an
    /// error.
    pub fn from_text(text: &str) -> Result<Self, SettingsError> {
        let mut out = GuiSettings::default();
        let mut version: Option<u32> = None;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once(char::is_whitespace) else {
                return Err(SettingsError::Malformed {
                    line: line.to_string(),
                });
            };
            let value = value.trim();
            if !key_is_wellformed(key) || !value_is_wellformed(value) {
                return Err(SettingsError::Malformed {
                    line: line.to_string(),
                });
            }
            match key {
                "version" => {
                    version = Some(value.parse::<u32>().map_err(|_| SettingsError::BadValue {
                        key: key.to_string(),
                        value: value.to_string(),
                    })?);
                }
                "theme" => {
                    out.theme = theme_from_name(value).ok_or_else(|| SettingsError::BadValue {
                        key: key.to_string(),
                        value: value.to_string(),
                    })?;
                }
                "ui_scale" => {
                    let scale = value.parse::<f32>().map_err(|_| SettingsError::BadValue {
                        key: key.to_string(),
                        value: value.to_string(),
                    })?;
                    if !(MIN_UI_SCALE..=MAX_UI_SCALE).contains(&scale) {
                        return Err(SettingsError::BadValue {
                            key: key.to_string(),
                            value: value.to_string(),
                        });
                    }
                    out.ui_scale = scale;
                }
                "pane" => {
                    out.last_pane =
                        PaneId::from_name(value).ok_or_else(|| SettingsError::BadValue {
                            key: key.to_string(),
                            value: value.to_string(),
                        })?;
                }
                "reduced_motion" => {
                    out.reduced_motion =
                        value.parse::<bool>().map_err(|_| SettingsError::BadValue {
                            key: key.to_string(),
                            value: value.to_string(),
                        })?;
                }
                // A key this build does not know: ignore it rather than refuse the
                // whole file (a newer build may have written it).
                _ => {}
            }
        }
        match version {
            None => Err(SettingsError::MissingVersion),
            Some(v) if v != SCHEMA_VERSION => Err(SettingsError::BadVersion(v)),
            Some(_) => Ok(out),
        }
    }
}

/// Where the loaded settings came from — reported so the app can *say* what it did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoadSource {
    /// No settings file existed; built-in defaults are in use.
    Defaults,
    /// The file was read and parsed.
    File,
    /// The file was corrupt/wrong-version; defaults are in use and the file was
    /// preserved as `<name>.corrupt`.
    Corrupt,
    /// The settings location could not be read; defaults are in use in memory only.
    Unwritable,
}

/// The result of a load: the settings, where they came from, and a plain sentence.
#[derive(Clone, Debug)]
pub struct Loaded {
    /// The settings actually in use.
    pub settings: GuiSettings,
    /// Where they came from.
    pub source: LoadSource,
    /// A non-secret, human sentence for the Settings pane.
    pub note: String,
}

/// A versioned settings store at a fixed path.
#[derive(Clone, Debug)]
pub struct SettingsStore {
    path: PathBuf,
}

impl SettingsStore {
    /// A store at an explicit path (used by tests and by the env override).
    #[must_use]
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// The default location: `$FFIMZO_GUI_SETTINGS`, else
    /// `$XDG_CONFIG_HOME/ffimzo/settings.conf`, else `$HOME/.config/ffimzo/settings.conf`.
    /// If none of those resolves, a relative fallback keeps the app working.
    #[must_use]
    pub fn default_location() -> PathBuf {
        if let Some(explicit) = std::env::var_os("FFIMZO_GUI_SETTINGS") {
            return PathBuf::from(explicit);
        }
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("ffimzo").join("settings.conf")
    }

    /// The file this store reads and writes.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path of the preserved copy of a corrupt file.
    #[must_use]
    pub fn corrupt_path(&self) -> PathBuf {
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(".corrupt");
        self.path.with_file_name(name)
    }

    /// Load the settings, falling back to defaults on any problem and saying which.
    #[must_use]
    pub fn load(&self) -> Loaded {
        let meta = std::fs::metadata(&self.path);
        match meta {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Loaded {
                settings: GuiSettings::default(),
                source: LoadSource::Defaults,
                note: format!("no settings file yet at {}", self.path.display()),
            },
            Err(e) => Loaded {
                settings: GuiSettings::default(),
                source: LoadSource::Unwritable,
                note: format!(
                    "settings location {} is not readable ({e}); defaults are in use in memory only",
                    self.path.display()
                ),
            },
            Ok(m) if m.len() > MAX_BYTES => self.corrupt(format!(
                "settings file is {} bytes, larger than the {MAX_BYTES}-byte limit",
                m.len()
            )),
            Ok(_) => {
                let text = match std::fs::read_to_string(&self.path) {
                    Ok(t) => t,
                    Err(e) => {
                        return Loaded {
                            settings: GuiSettings::default(),
                            source: LoadSource::Unwritable,
                            note: format!(
                                "settings file {} could not be read ({e}); defaults are in use",
                                self.path.display()
                            ),
                        }
                    }
                };
                match GuiSettings::from_text(&text) {
                    Ok(settings) => Loaded {
                        settings,
                        source: LoadSource::File,
                        note: format!("loaded settings from {}", self.path.display()),
                    },
                    Err(err) => self.corrupt(err.message()),
                }
            }
        }
    }

    /// Preserve the unreadable file, replace it with defaults, and report both.
    fn corrupt(&self, why: String) -> Loaded {
        let preserved = self.corrupt_path();
        let kept = std::fs::rename(&self.path, &preserved).is_ok();
        // Best-effort: replace the file with defaults. If even that fails, the
        // in-memory defaults still apply for this run.
        let defaults = GuiSettings::default();
        let _ = self.save(&defaults);
        let note = if kept {
            format!(
                "{why}; the unreadable file was preserved as {} and defaults are in use",
                preserved.display()
            )
        } else {
            format!("{why}; defaults are in use (the unreadable file could not be preserved)")
        };
        Loaded {
            settings: defaults,
            source: LoadSource::Corrupt,
            note,
        }
    }

    /// Write the settings atomically.
    ///
    /// `Ok(())` means the bytes are on disk: temp file, `fsync`, rename. Any
    /// failure (a read-only directory, a missing parent that cannot be created)
    /// is returned as an error and leaves the app running on its in-memory values.
    pub fn save(&self, settings: &GuiSettings) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut tmp_name = self.path.file_name().unwrap_or_default().to_os_string();
        tmp_name.push(format!(".tmp.{}", std::process::id()));
        let tmp = self.path.with_file_name(tmp_name);
        {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(settings.to_text().as_bytes())?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path).inspect_err(|_e| {
            let _ = std::fs::remove_file(&tmp);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded_settings() -> GuiSettings {
        GuiSettings {
            theme: Theme::Light,
            ui_scale: 1.25,
            last_pane: PaneId::Shredder,
            reduced_motion: true,
        }
    }

    /// Launch → change → save → relaunch restores (the item-2 acceptance).
    #[test]
    fn settings_round_trip_through_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::at(dir.path().join("ffimzo").join("settings.conf"));

        // First load: nothing there → defaults, and it says so.
        let first = store.load();
        assert_eq!(first.source, LoadSource::Defaults);
        assert_eq!(first.settings, GuiSettings::default());
        assert!(first.note.contains("no settings file"));

        // Change and save.
        let changed = loaded_settings();
        store.save(&changed).expect("save into a fresh temp dir");

        // Relaunch: the same values come back from the file.
        let reloaded = store.load();
        assert_eq!(reloaded.source, LoadSource::File);
        assert_eq!(reloaded.settings, changed);

        // The text is a stable, versioned representation.
        let text = std::fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("version 1"), "{text}");
        assert!(text.contains("pane shredder"), "{text}");
        assert!(text.contains("theme light"), "{text}");
    }

    /// The persisted file never carries a destructive consent or a secret.
    ///
    /// The scan runs over the serialized **data** lines only: the file's own
    /// explanatory comment header is documentation, not a preference, and is
    /// excluded rather than allowed to mask a real leak. What must never appear
    /// is a persisted destructive consent (force/confirm/overwrite, a policy
    /// opt-out) or any secret.
    #[test]
    fn settings_text_never_carries_a_dangerous_preference() {
        let text = loaded_settings().to_text();
        let data: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for banned in [
            "password",
            "pw",
            "secret",
            "key",
            "force",
            "confirm",
            "overwrite",
            "allow_kdf",
            "allow_low_disk",
            "shred_root",
            "target",
            "decoy",
            "policy",
            "opt_out",
        ] {
            assert!(
                !data.to_ascii_lowercase().contains(banned),
                "the settings file must never carry `{banned}`: {data}"
            );
        }
        // And the allowed keys are exactly the safe ones.
        for line in data.lines() {
            let key = line.split_whitespace().next().unwrap_or("");
            assert!(
                ["version", "theme", "ui_scale", "pane", "reduced_motion"].contains(&key),
                "unexpected settings key: {line}"
            );
        }
    }

    /// A corrupt file is detected, preserved byte-for-byte, and replaced with
    /// defaults — with no data loss.
    #[test]
    fn corrupt_settings_file_is_preserved_and_replaced_without_data_loss() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.conf");
        let garbage = b"version 1\nthis is not a settings file \x01\x02\n";
        std::fs::write(&path, garbage).unwrap();
        let store = SettingsStore::at(path.clone());

        let loaded = store.load();
        assert_eq!(loaded.source, LoadSource::Corrupt, "{}", loaded.note);
        assert_eq!(loaded.settings, GuiSettings::default());

        // The original bytes are preserved in `<name>.corrupt` — nothing destroyed.
        let preserved = std::fs::read(store.corrupt_path()).expect("corrupt copy kept");
        assert_eq!(preserved, garbage);

        // And a good file can now be written and read back.
        store.save(&loaded_settings()).unwrap();
        assert_eq!(store.load().settings, loaded_settings());
    }

    /// A wrong schema version is treated as corrupt, not as a partial read.
    #[test]
    fn wrong_version_is_detected() {
        let err = GuiSettings::from_text("version 99\ntheme dark\n").unwrap_err();
        assert_eq!(err, SettingsError::BadVersion(99));
        assert!(GuiSettings::from_text("theme dark\n").is_err());
        assert_eq!(
            GuiSettings::from_text("version 1\ntheme purple\n").unwrap_err(),
            SettingsError::BadValue {
                key: "theme".into(),
                value: "purple".into()
            }
        );
        // An out-of-range scale is refused rather than silently clamped.
        assert!(GuiSettings::from_text("version 1\nui_scale 99\n").is_err());
        // An unknown key from a newer build is ignored, not fatal.
        let ok = GuiSettings::from_text("version 1\nfuture_key 7\ntheme dark\n").unwrap();
        assert_eq!(ok.theme, Theme::Dark);
    }

    /// A line that is not `key value` — a stray sentence, or a value carrying a
    /// control byte — is corruption, not an unknown key to skip. This is the
    /// parser half of the corrupt-file test: without it a garbage file would be
    /// accepted as `LoadSource::File`.
    #[test]
    fn malformed_line_is_rejected_as_corruption() {
        for garbage in [
            "version 1\nthis is not a settings file\n",
            "version 1\nthis is not a settings file \x01\x02\n",
            "version 1\nnot-a-key!\n",
            "version 1\njustoneword\n",
        ] {
            assert!(
                matches!(
                    GuiSettings::from_text(garbage),
                    Err(SettingsError::Malformed { .. })
                ),
                "must be refused as malformed: {garbage:?}"
            );
        }
        // The real, serialized text of this build is never malformed to itself.
        assert!(GuiSettings::from_text(&GuiSettings::default().to_text()).is_ok());
    }

    /// An unwritable location degrades to in-memory defaults: no panic, a clear
    /// note, and the save failure is returned rather than swallowed.
    #[test]
    fn unwritable_settings_location_degrades_gracefully() {
        let dir = tempfile::tempdir().unwrap();
        // A regular *file* where a directory would have to be: create_dir_all fails.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let store = SettingsStore::at(blocker.join("settings.conf"));

        let loaded = store.load();
        assert!(
            matches!(loaded.source, LoadSource::Unwritable | LoadSource::Defaults),
            "an unwritable location must not claim a file load: {:?}",
            loaded.source
        );
        assert_eq!(loaded.settings, GuiSettings::default());

        // Saving reports the failure and does not panic.
        let err = store.save(&loaded_settings());
        assert!(err.is_err(), "saving under a non-directory must fail");
    }
}
