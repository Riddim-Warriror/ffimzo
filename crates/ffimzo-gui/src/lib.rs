//! ffimzo-gui — the desktop GUI for ffimzo.
//!
//! The crate is split so the test suite stays headless:
//!
//! * [`logic`] and [`genpass`] contain **no egui/eframe types** and hold all the
//!   tunable, security-relevant behaviour (theme selection, system-theme
//!   detection, cancellation, progress, the background job runners over the real
//!   cores, and the recent-operations store). Their tests run under a plain
//!   `cargo test` with no display.
//! * [`app`] is the egui rendering layer. It only reads [`logic`] state.
//!
//! Nothing here makes a cryptography decision; the crypto, container, hashing and
//! deletion cores live in `ffimzo-crypto` / `ffimzo-files` and are called
//! unchanged.

#![forbid(unsafe_code)]

pub mod app;
pub mod genpass;
pub mod logic;
pub mod settings;
pub mod theme;
pub mod ui;

pub use app::{Autostart, AutostartKind, FfimzoApp, Pane, Startup};
pub use settings::{GuiSettings, LoadSource, SettingsStore};
