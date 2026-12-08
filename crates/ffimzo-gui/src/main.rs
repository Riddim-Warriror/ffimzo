//! `ffimzo-gui` — launch the desktop GUI.
//!
//! Optional flags (also usable for the evidence-capture runs) select the initial
//! pane/theme and, for a screenshot mid-operation, start a real hash of a file on
//! launch:
//!
//! ```text
//! ffimzo-gui [--pane <encrypt|decrypt|pgp|password|hash|shredder|splitmerge|utilities|settings>]
//!            [--theme <system|dark|light>]
//!            [--hash <path>] [--encrypt <path>] [--autostart <spec>]
//!            [--password-file <path>]
//! ```
//!
//! The same values are read from `FFIMZO_GUI_PANE`, `FFIMZO_GUI_THEME`,
//! `FFIMZO_GUI_AUTOSTART` and `FFIMZO_GUI_PASSWORD_FILE`. The pre-rename
//! `OMZIFF_GUI_*` names are still accepted as deprecated aliases (WO32b), so an
//! existing invocation keeps working. `--autostart` starts a
//! real operation immediately so a screenshot can catch the progress bar
//! mid-flight or a real result/error; it is a capture aid, not a mode that
//! changes any core behaviour. `--password-file` pre-fills the password fields,
//! like the CLI's flag of the same name: only the *path* is an argument, never
//! the secret.

use std::path::PathBuf;

use eframe::egui;
use ffimzo_gui::logic::Theme;
use ffimzo_gui::{Autostart, AutostartKind, FfimzoApp, Pane, Startup};

fn pane_from_str(s: &str) -> Option<Pane> {
    match s.to_ascii_lowercase().as_str() {
        "encrypt" => Some(Pane::Encrypt),
        "decrypt" => Some(Pane::Decrypt),
        "pgp" => Some(Pane::Pgp),
        "password" | "genpass" => Some(Pane::Password),
        "hash" => Some(Pane::Hash),
        "shredder" | "shred" => Some(Pane::Shredder),
        "split" | "merge" | "splitmerge" | "split-merge" => Some(Pane::SplitMerge),
        "utilities" | "utility" | "append" | "decoy" => Some(Pane::Utilities),
        "settings" => Some(Pane::Settings),
        _ => None,
    }
}

fn theme_from_str(s: &str) -> Option<Theme> {
    match s.to_ascii_lowercase().as_str() {
        "system" => Some(Theme::System),
        "dark" => Some(Theme::Dark),
        "light" => Some(Theme::Light),
        _ => None,
    }
}

/// Parse `hash:<path>`, `encrypt:<path>`, `decrypt:<path>` or `genpass:`.
fn autostart_from_str(s: &str) -> Option<Autostart> {
    let (kind, path) = s.split_once(':').unwrap_or((s, ""));
    let kind = match kind.to_ascii_lowercase().as_str() {
        "hash" => AutostartKind::Hash,
        "encrypt" => AutostartKind::Encrypt,
        "decrypt" => AutostartKind::Decrypt,
        "genpass" => AutostartKind::Genpass,
        _ => return None,
    };
    Some(Autostart {
        kind,
        path: PathBuf::from(path),
    })
}

/// Read an environment variable by its current `FFIMZO_*` name, falling back to
/// the pre-rename `OMZIFF_*` alias (WO32b) so an existing invocation still works.
fn env_var(current: &str, legacy: &str) -> Option<String> {
    std::env::var(current)
        .ok()
        .or_else(|| std::env::var(legacy).ok())
}

fn parse_startup() -> Startup {
    let mut startup = Startup {
        pane: env_var("FFIMZO_GUI_PANE", "OMZIFF_GUI_PANE")
            .as_deref()
            .and_then(pane_from_str),
        theme: env_var("FFIMZO_GUI_THEME", "OMZIFF_GUI_THEME")
            .as_deref()
            .and_then(theme_from_str),
        autostart: env_var("FFIMZO_GUI_AUTOSTART", "OMZIFF_GUI_AUTOSTART")
            .as_deref()
            .and_then(autostart_from_str),
        password_file: env_var("FFIMZO_GUI_PASSWORD_FILE", "OMZIFF_GUI_PASSWORD_FILE")
            .map(PathBuf::from),
        ..Startup::default()
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let take = |i: &mut usize| -> Option<String> {
            *i += 1;
            args.get(*i).cloned()
        };
        match args[i].as_str() {
            "--pane" => startup.pane = take(&mut i).as_deref().and_then(pane_from_str),
            "--theme" => startup.theme = take(&mut i).as_deref().and_then(theme_from_str),
            "--hash" => startup.hash_path = take(&mut i).map(PathBuf::from),
            "--encrypt" => startup.enc_input = take(&mut i).map(PathBuf::from),
            "--password-file" => startup.password_file = take(&mut i).map(PathBuf::from),
            "--autostart" => {
                startup.autostart = take(&mut i).as_deref().and_then(autostart_from_str)
            }
            "--autostart-hash" => {
                startup.autostart = take(&mut i).map(|p| Autostart {
                    kind: AutostartKind::Hash,
                    path: PathBuf::from(p),
                })
            }
            _ => {}
        }
        i += 1;
    }
    startup
}

fn main() -> eframe::Result {
    let startup = parse_startup();
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 820.0])
            .with_min_inner_size([820.0, 560.0])
            .with_maximized(true)
            .with_title("ffimzo \u{2014} modern file encryption"),
        ..Default::default()
    };
    eframe::run_native(
        "ffimzo",
        native_options,
        Box::new(move |cc| {
            // Install the design tokens, the embedded fonts and both styles once,
            // before the first frame; Context::set_theme then selects between the
            // two installed styles (System/Dark/Light still works as before).
            ffimzo_gui::theme::install(&cc.egui_ctx);
            Ok(Box::new(FfimzoApp::new(startup)))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::env_var;

    /// WO32b: the environment interface is renamed, but the pre-rename
    /// `OMZIFF_GUI_*` names are still accepted as aliases, and the current name
    /// wins when both are set.
    #[test]
    fn env_var_prefers_current_and_falls_back_to_legacy() {
        let (cur, legacy) = ("FFIMZO_GUI_TESTVAR", "OMZIFF_GUI_TESTVAR");
        std::env::remove_var(cur);
        std::env::remove_var(legacy);
        assert_eq!(env_var(cur, legacy), None, "neither set -> None");

        std::env::set_var(legacy, "legacy");
        assert_eq!(env_var(cur, legacy).as_deref(), Some("legacy"));

        std::env::set_var(cur, "current");
        assert_eq!(env_var(cur, legacy).as_deref(), Some("current"));

        std::env::remove_var(cur);
        std::env::remove_var(legacy);
    }
}
