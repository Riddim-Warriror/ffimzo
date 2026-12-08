//! ffimzo design tokens, the semantic role layer, and the two `egui` styles.
//!
//! **This module is the single source of colour truth for the application.** Every
//! colour below is a literal hex triplet written here; nothing is fetched, mixed
//! or scraped at build time or at run time. `app.rs`, `logic.rs` and `ui.rs` ask
//! the semantic layer for a *role* and never for a hue — a test
//! (`tests/theme_gate.rs`, `no_raw_colour_outside_the_token_module`) fails the
//! build if `Color32::from_rgb` /`from_rgba_unmultiplied` or a `"#rrggbb"` string
//! reappears in `app.rs` or `logic.rs`.
//!
//! # Provenance
//!
//! The brand core is the Nous Research palette captured from the live site on
//! 2026-11-07 (`design/nous/nous-design-language.md`, §2) and independently
//! reviewed on 2026-11-07 (`reviews/A1_astra_path_forward.md` §5.2–5.3,
//! `reviews/F1_opus_audit.md` §4.4). The capture is *provenance for humans*: the
//! raw dump (`nous-tokens-raw.json`) is never read by this module or by the
//! build. The tone scales (the `blue-dark-N` / paper ladders) were computed at
//! authoring time with an sRGB 8-bit mix and are pinned here as literals.
//!
//! # What this module does not claim
//!
//! * It is **not** an accessibility certification. The contrast gate
//!   (`tests/theme_gate.rs`) checks the pairings the application actually uses in
//!   both themes against WCAG 2.x ratios (4.5:1 normal text, 3.0:1 large text and
//!   essential non-text). Passing it is a property of this palette, not a
//!   conformance statement.
//! * The palette is **not** AAA. Three brand hues are AA-only for normal text on
//!   the blue ground: green 6.12, cyan 6.57, neon 6.36. The 60 % secondary-text
//!   token from the capture (3.30:1) is **not used** for ordinary text.
//! * Red does not carry ordinary text on blue. `error_fill` is a *fill* that
//!   carries paper text (8.51:1) and a printed label, and is never the sole
//!   carrier of the error meaning.
//! * No Windows behaviour is claimed or exercised. This is a Linux-targeted
//!   theme; the fonts and colours are platform-independent data.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle,
};

use crate::logic::Resolved;

// ---------------------------------------------------------------------------
// 0. Literal construction helper (the only place `from_rgb` is used)
// ---------------------------------------------------------------------------

/// Build a colour from the captured literals. `const` so every token below is a
/// compile-time value with no run-time conversion.
const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

// ---------------------------------------------------------------------------
// 1. Raw tokens — the brand core and the tone ladders (literals only)
// ---------------------------------------------------------------------------

/// The brand core, verbatim from the capture (`nous-design-language.md` §2).
pub const BLUE: Color32 = rgb(0x00, 0x00, 0xf2); // --background-base / --hermes-color-blue
/// Paper.
pub const PAPER: Color32 = rgb(0xf2, 0xf2, 0xf2); // --midground / --hermes-paper
/// Accent / selection.
pub const ACCENT: Color32 = rgb(0xf2, 0xf2, 0x00); // --hermes-accent
/// Text on the accent fill.
pub const ON_ACCENT: Color32 = rgb(0x00, 0x00, 0xf2); // --text-on-accent

/// Blue mixed toward black at authoring time (`N` = per-cent of black).
pub const BLUE_DARK_2: Color32 = rgb(0x00, 0x00, 0xed);
/// See [`BLUE_DARK_2`].
pub const BLUE_DARK_5: Color32 = rgb(0x00, 0x00, 0xe6);
/// See [`BLUE_DARK_2`].
pub const BLUE_DARK_10: Color32 = rgb(0x00, 0x00, 0xda);
/// See [`BLUE_DARK_2`].
pub const BLUE_DARK_20: Color32 = rgb(0x00, 0x00, 0xc2);
/// See [`BLUE_DARK_2`].
pub const BLUE_DARK_40: Color32 = rgb(0x00, 0x00, 0x91);
/// See [`BLUE_DARK_2`].
pub const BLUE_DARK_60: Color32 = rgb(0x00, 0x00, 0x61);

/// Paper mixed toward black at authoring time (`N` = per-cent of black).
pub const PAPER_DARK_1: Color32 = rgb(0xf0, 0xf0, 0xf0);
/// See [`PAPER_DARK_1`].
pub const PAPER_DARK_2: Color32 = rgb(0xed, 0xed, 0xed);
/// See [`PAPER_DARK_1`].
pub const PAPER_DARK_5: Color32 = rgb(0xe6, 0xe6, 0xe6);
/// Pure white: the light theme's raised/input surface.
pub const WHITE: Color32 = rgb(0xff, 0xff, 0xff);

/// Paper mixed toward blue (dark-theme text ladder), `N` = per-cent paper.
pub const PAPER_80_ON_BLUE: Color32 = rgb(0xc2, 0xc2, 0xf2);
/// See [`PAPER_80_ON_BLUE`].
pub const PAPER_75_ON_BLUE: Color32 = rgb(0xb6, 0xb6, 0xf2);
/// See [`PAPER_80_ON_BLUE`].
pub const PAPER_60_ON_BLUE: Color32 = rgb(0x91, 0x91, 0xf2);
/// See [`PAPER_80_ON_BLUE`]. Not a text token — a decorative hairline.
pub const PAPER_40_ON_BLUE: Color32 = rgb(0x61, 0x61, 0xf2);
/// See [`PAPER_80_ON_BLUE`]. WCAG-exempt disabled foreground.
pub const PAPER_50_ON_BLUE: Color32 = rgb(0x79, 0x79, 0xf2);

/// Blue mixed toward paper (light-theme text ladder), `N` = per-cent blue.
pub const BLUE_75_ON_PAPER: Color32 = rgb(0x3c, 0x3c, 0xf2);
/// See [`BLUE_75_ON_PAPER`].
pub const BLUE_67_ON_PAPER: Color32 = rgb(0x4f, 0x4f, 0xf2);
/// See [`BLUE_75_ON_PAPER`].
pub const BLUE_65_ON_PAPER: Color32 = rgb(0x55, 0x55, 0xf2);
/// See [`BLUE_75_ON_PAPER`].
pub const BLUE_45_ON_PAPER: Color32 = rgb(0x75, 0x75, 0xf2);
/// See [`BLUE_75_ON_PAPER`]. Not a text token — a decorative hairline.
pub const BLUE_30_ON_PAPER: Color32 = rgb(0xb0, 0xb0, 0xf2);

/// Darkened red used as an error *fill* (red mixed 40 % toward black).
pub const RED_DARK_40: Color32 = rgb(0x91, 0x00, 0x00);
/// Darkened red used as error text in the light theme (red 20 % toward black).
pub const RED_DARK_20: Color32 = rgb(0xc2, 0x00, 0x00);
/// Dark green: the light theme's success text (green 60 % toward black).
pub const GREEN_DARK_60: Color32 = rgb(0x00, 0x61, 0x30);
/// Dark amber: the light theme's warning text (orange 60 % toward black).
pub const AMBER_DARK_60: Color32 = rgb(0x91, 0x49, 0x00);
/// Bright green: the dark theme's success text (the capture's `--hermes-color-green`).
pub const GREEN: Color32 = rgb(0x00, 0xf2, 0x79);

/// The captured hue ramp, recorded for provenance. Only the members used as
/// semantic roles may appear in the UI: magenta, pink, neutral and indigo fail
/// every threshold on the blue ground (1.36–2.65:1) and are **decorative only** —
/// they are never the sole carrier of an essential icon, state or focus boundary.
pub mod hues {
    /// Cyan.
    pub const CYAN: super::Color32 = super::rgb(0x00, 0xf2, 0xf2);
    /// Magenta — decorative only (2.65:1 on blue).
    pub const MAGENTA: super::Color32 = super::rgb(0xf2, 0x00, 0xf2);
    /// Pink — decorative only (2.21:1 on blue).
    pub const PINK: super::Color32 = super::rgb(0xf2, 0x00, 0x79);
    /// Neutral — decorative only (1.59:1 on blue).
    pub const NEUTRAL: super::Color32 = super::rgb(0x61, 0x61, 0x91);
    /// Indigo — decorative only (1.36:1 on blue).
    pub const INDIGO: super::Color32 = super::rgb(0x79, 0x00, 0xf2);
}

// ---------------------------------------------------------------------------
// 2. The semantic role layer — every widget asks for a role, never a hue
// ---------------------------------------------------------------------------

/// A semantic colour role set for one theme.
///
/// The order's requested names map onto the fields as:
/// `surface` → [`Palette::surface_editor`], `surface_raised` → [`Palette::surface_card`],
/// `text` → [`Palette::text_primary`], `text_muted` → [`Palette::text_secondary`],
/// and the remaining names are fields of the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    // -- surfaces (seed → derived: the blue/paper seed, then a named ladder) --
    /// Window chrome: the top bar and the status bar.
    pub surface_chrome: Color32,
    /// The navigation rail / sidebar.
    pub surface_sidebar: Color32,
    /// The pane body — the brand blue (dark) / paper (light) ground.
    pub surface_editor: Color32,
    /// Floating panels (windows, menus, popups).
    pub surface_elevated: Color32,
    /// Cards and inset groups on the body.
    pub surface_card: Color32,
    /// Text-field and progress-track surfaces (the deepest inset).
    pub surface_input: Color32,

    // -- text ladder --
    /// Primary text: the ground colour's counterpart.
    pub text_primary: Color32,
    /// Secondary text (measured, opaque — not the capture's 60 % token).
    pub text_secondary: Color32,
    /// Tertiary text. Still ≥4.5:1; the hierarchy is carried by size/weight.
    pub text_tertiary: Color32,

    // -- accent / selection --
    /// Text drawn on [`Palette::accent`].
    pub text_on_accent: Color32,
    /// The accent hue, used as a fill and as accent text on the dark ground.
    pub accent: Color32,
    /// `egui`'s selection fill (text selection and selectable labels).
    pub selection_fill: Color32,
    /// `egui`'s selection stroke / selected-label text colour.
    pub selection_text: Color32,
    /// An app-owned selected-state indicator fill (rail, segmented control) that
    /// is an *essential* non-text boundary (≥3:1).
    pub indicator_fill: Color32,
    /// Text on [`Palette::indicator_fill`].
    pub indicator_text: Color32,
    /// Progress / strength meter fill, drawn on [`Palette::surface_input`].
    pub meter_fill: Color32,
    /// Hyperlink text (a measured hue that works on this ground).
    pub link: Color32,

    // -- semantic status --
    /// Success text.
    pub success: Color32,
    /// Warning text (always accompanied by the word, never colour alone).
    pub warning: Color32,
    /// Error text.
    pub error_text: Color32,
    /// Error banner fill (carries [`Palette::text_on_error_fill`] + a label).
    pub error_fill: Color32,
    /// Text on [`Palette::error_fill`].
    pub text_on_error_fill: Color32,
    /// Focus ring (≥3:1 against the surface it is drawn on).
    pub focus_ring: Color32,
    /// Disabled foreground. WCAG exempts inactive controls; the gate lists this
    /// as exempt *with a reason*, it does not silently pass it.
    pub disabled: Color32,

    // -- stroke ladder: tertiary is the single default in-panel divider --
    /// Strong boundary (≥3:1).
    pub stroke_primary: Color32,
    /// Medium boundary (≥3:1).
    pub stroke_secondary: Color32,
    /// The default in-panel divider (≥3:1, so a control boundary is never guessed).
    pub stroke_tertiary: Color32,
    /// Decorative hairline only (documented as non-essential).
    pub stroke_quaternary: Color32,
}

/// The dark theme: the electric ultramarine ground with paper text.
///
/// Measured at authoring time and re-measured by the gate:
/// paper on blue 8.220, accent on blue 7.658, text-on-accent 7.658.
pub const DARK: Palette = Palette {
    surface_chrome: BLUE_DARK_10,
    surface_sidebar: BLUE_DARK_20,
    surface_editor: BLUE,
    surface_elevated: BLUE_DARK_20,
    surface_card: BLUE_DARK_5,
    surface_input: BLUE_DARK_20,

    text_primary: PAPER,
    text_secondary: PAPER_80_ON_BLUE,
    text_tertiary: PAPER_75_ON_BLUE,

    text_on_accent: ON_ACCENT,
    accent: ACCENT,
    selection_fill: BLUE_DARK_60,
    selection_text: PAPER,
    indicator_fill: ACCENT,
    indicator_text: ON_ACCENT,
    meter_fill: ACCENT,
    link: hues::CYAN,

    success: GREEN,
    warning: ACCENT,
    error_text: PAPER,
    error_fill: RED_DARK_40,
    text_on_error_fill: PAPER,
    focus_ring: ACCENT,
    disabled: PAPER_50_ON_BLUE,

    stroke_primary: PAPER,
    stroke_secondary: PAPER_80_ON_BLUE,
    stroke_tertiary: PAPER_60_ON_BLUE,
    stroke_quaternary: PAPER_40_ON_BLUE,
};

/// The light theme: the paper ground with blue text.
///
/// No capture hue works as text on paper (green 1.34, cyan 1.25, yellow 1.07), so
/// the status colours are dark mixes measured in this order's evidence.
pub const LIGHT: Palette = Palette {
    surface_chrome: PAPER_DARK_2,
    surface_sidebar: PAPER_DARK_2,
    surface_editor: PAPER,
    surface_elevated: WHITE,
    surface_card: PAPER_DARK_2,
    surface_input: WHITE,

    text_primary: BLUE,
    text_secondary: BLUE_75_ON_PAPER,
    text_tertiary: BLUE_67_ON_PAPER,

    text_on_accent: ON_ACCENT,
    accent: ACCENT,
    selection_fill: ACCENT,
    selection_text: ON_ACCENT,
    indicator_fill: BLUE,
    indicator_text: PAPER,
    meter_fill: BLUE,
    link: hues::INDIGO,

    success: GREEN_DARK_60,
    warning: AMBER_DARK_60,
    error_text: RED_DARK_20,
    error_fill: RED_DARK_20,
    text_on_error_fill: PAPER,
    focus_ring: BLUE,
    disabled: PAPER_50_ON_BLUE,

    stroke_primary: BLUE,
    stroke_secondary: BLUE_65_ON_PAPER,
    stroke_tertiary: BLUE_45_ON_PAPER,
    stroke_quaternary: BLUE_30_ON_PAPER,
};

/// The palette for a resolved theme.
#[must_use]
pub const fn palette(resolved: Resolved) -> Palette {
    match resolved {
        Resolved::Dark => DARK,
        Resolved::Light => LIGHT,
    }
}

// ---------------------------------------------------------------------------
// 3. Radii — 2 / 4 / 6 / 8 / 12 px, nothing pill-shaped
// ---------------------------------------------------------------------------

/// Extra-small radius (2 px) — token `--radius-xs`.
pub const RADIUS_XS: u8 = 2;
/// Small radius (4 px) — token `--radius-sm`; the widget default.
pub const RADIUS_SM: u8 = 4;
/// Medium radius (6 px) — token `--radius-md`; windows and menus.
pub const RADIUS_MD: u8 = 6;
/// Large radius (8 px) — token `--radius-lg`.
pub const RADIUS_LG: u8 = 8;
/// Extra-large radius (12 px) — token `--radius-xl`.
pub const RADIUS_XL: u8 = 12;

/// The single stroke width used everywhere (1 px).
pub const STROKE_WIDTH: f32 = 1.0;

/// Widget / control corner radius (`WidgetVisuals::corner_radius`).
pub const RADIUS_WIDGET: u8 = RADIUS_SM;
/// Window / popup corner radius (`Visuals::window_corner_radius`).
pub const RADIUS_WINDOW: u8 = RADIUS_MD;
/// Menu corner radius.
pub const RADIUS_MENU: u8 = RADIUS_SM;

/// The corner radius for a role, as an `egui` value.
#[must_use]
pub const fn corner(radius: u8) -> CornerRadius {
    CornerRadius::same(radius)
}

// ---------------------------------------------------------------------------
// 4. The type ramp
// ---------------------------------------------------------------------------

/// One step of the captured type ramp.
#[derive(Clone, Copy, Debug)]
pub struct TypeStep {
    /// The captured token name.
    pub token: &'static str,
    /// Size in logical points.
    pub size_px: f32,
    /// Line height as a multiple of the size.
    pub line_height: f32,
    /// Letter spacing in `em` (only `h1` is non-zero in the capture).
    pub tracking_em: f32,
    /// Font weight in the captured 300–800 range.
    pub weight: u16,
    /// Whether the application actually renders at this step today.
    pub used: bool,
}

/// The captured ramp (`nous-design-language.md` §2). The website hero sizes
/// (h1/h2), and the smallest metadata steps, are **deferred**, not dropped: they
/// are constants here so a later order can adopt them, and the gate asserts the
/// ones marked `used` are the ones the styles actually install.
pub const TYPE_RAMP: [TypeStep; 9] = [
    TypeStep {
        token: "h1",
        size_px: 80.0,
        line_height: 1.0,
        tracking_em: -0.02,
        weight: 800,
        used: false,
    },
    TypeStep {
        token: "h2",
        size_px: 48.0,
        line_height: 1.1,
        tracking_em: 0.0,
        weight: 700,
        used: false,
    },
    TypeStep {
        token: "h3",
        size_px: 36.0,
        line_height: 0.9,
        tracking_em: 0.0,
        weight: 700,
        used: true,
    },
    TypeStep {
        token: "h4",
        size_px: 20.0,
        line_height: 1.4,
        tracking_em: 0.0,
        weight: 600,
        used: true,
    },
    TypeStep {
        token: "body",
        size_px: 16.0,
        line_height: 1.6,
        tracking_em: 0.0,
        weight: 400,
        used: true,
    },
    TypeStep {
        token: "button",
        size_px: 14.0,
        line_height: 1.0,
        tracking_em: 0.0,
        weight: 500,
        used: true,
    },
    TypeStep {
        token: "caption",
        size_px: 13.0,
        line_height: 1.5,
        tracking_em: 0.0,
        weight: 400,
        used: true,
    },
    TypeStep {
        token: "meta",
        size_px: 12.0,
        line_height: 1.4,
        tracking_em: 0.0,
        weight: 400,
        used: false,
    },
    TypeStep {
        token: "legend",
        size_px: 9.0,
        line_height: 1.2,
        tracking_em: 0.0,
        weight: 400,
        used: false,
    },
];

/// The app brand size in the top bar (`h3`).
pub const SIZE_BRAND: f32 = 36.0;
/// Pane headings (`h4`).
pub const SIZE_HEADING: f32 = 20.0;
/// Body text.
pub const SIZE_BODY: f32 = 16.0;
/// Buttons.
pub const SIZE_BUTTON: f32 = 14.0;
/// Captions, hints and second-level detail.
pub const SIZE_CAPTION: f32 = 13.0;
/// Monospace readouts. The capture has no monospace tier, so this reuses the
/// ramp's `button` step (14 px) for the monospace family rather than inventing a
/// tenth size.
pub const SIZE_MONO: f32 = 14.0;

/// The named `egui` font family that carries the display face.
pub const DISPLAY_FAMILY: &str = "display";
/// The key of the embedded display font (Barlow Condensed).
pub const FONT_DISPLAY: &str = "ffimzo-barlow-condensed";
/// The key of the embedded UI font (Inter).
pub const FONT_UI: &str = "ffimzo-inter";
/// The key of the embedded monospace font (JetBrains Mono).
pub const FONT_MONO: &str = "ffimzo-jetbrains-mono";

/// The display family, as an `egui` value.
#[must_use]
pub fn display_family() -> FontFamily {
    FontFamily::Name(Arc::from(DISPLAY_FAMILY))
}

/// The text styles installed for both themes.
///
/// `egui`'s `FontId` has **no weight field**, so the captured 300–800 weight range
/// is recorded in [`TYPE_RAMP`] but is not selectable at render time: we ship one
/// static weight per family (Barlow Condensed SemiBold, Inter Regular, JetBrains
/// Mono Regular) and say so rather than implying a variable-weight port.
#[must_use]
pub fn text_styles() -> std::collections::BTreeMap<TextStyle, FontId> {
    use std::collections::BTreeMap;
    let mut styles = BTreeMap::new();
    styles.insert(
        TextStyle::Heading,
        FontId::new(SIZE_HEADING, display_family()),
    );
    styles.insert(
        TextStyle::Body,
        FontId::new(SIZE_BODY, FontFamily::Proportional),
    );
    styles.insert(
        TextStyle::Button,
        FontId::new(SIZE_BUTTON, FontFamily::Proportional),
    );
    styles.insert(
        TextStyle::Small,
        FontId::new(SIZE_CAPTION, FontFamily::Proportional),
    );
    styles.insert(
        TextStyle::Monospace,
        FontId::new(SIZE_MONO, FontFamily::Monospace),
    );
    styles
}

/// The font id for the top-bar app brand (`h3`, display face).
#[must_use]
pub fn brand_font() -> FontId {
    FontId::new(SIZE_BRAND, display_family())
}

// ---------------------------------------------------------------------------
// 5. Embedded fonts (static faces, OFL) and their licence texts
// ---------------------------------------------------------------------------

/// Barlow Condensed (display/headings) — OFL-1.1. Static face, no `fvar`.
pub const FONT_DISPLAY_BYTES: &[u8] =
    include_bytes!("../assets/fonts/BarlowCondensed-SemiBold.ttf");
/// Inter (body/UI) — OFL-1.1. Static face, no `fvar`.
pub const FONT_UI_BYTES: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");
/// JetBrains Mono (technical readouts) — OFL-1.1. Static face, no `fvar`.
pub const FONT_MONO_BYTES: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");

/// The OFL text for Barlow Condensed.
pub const LICENCE_BARLOW: &str = include_str!("../assets/fonts/OFL-BarlowCondensed.txt");
/// The OFL text for Inter.
pub const LICENCE_INTER: &str = include_str!("../assets/fonts/OFL-Inter.txt");
/// The OFL text for JetBrains Mono.
pub const LICENCE_JETBRAINS: &str = include_str!("../assets/fonts/OFL-JetBrainsMono.txt");

/// The three embedded fonts, with the names the licence notice uses.
pub const EMBEDDED_FONTS: [(&str, &str, &str); 3] = [
    (
        "Barlow Condensed",
        "crates/ffimzo-gui/assets/fonts/BarlowCondensed-SemiBold.ttf",
        "crates/ffimzo-gui/assets/fonts/OFL-BarlowCondensed.txt",
    ),
    (
        "Inter",
        "crates/ffimzo-gui/assets/fonts/Inter-Regular.ttf",
        "crates/ffimzo-gui/assets/fonts/OFL-Inter.txt",
    ),
    (
        "JetBrains Mono",
        "crates/ffimzo-gui/assets/fonts/JetBrainsMono-Regular.ttf",
        "crates/ffimzo-gui/assets/fonts/OFL-JetBrainsMono.txt",
    ),
];

/// The notice that ships the font licences, as a repo-relative path.
pub const LICENCE_NOTICE_PATH: &str = "dist/LICENCE-NOTICE.txt";

/// The `egui` font definitions: the three static faces, mapped into the families
/// `egui` uses, with the toolkit's own emoji fallbacks retained behind them.
#[must_use]
pub fn font_definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        FONT_DISPLAY.to_owned(),
        Arc::new(FontData::from_static(FONT_DISPLAY_BYTES)),
    );
    fonts.font_data.insert(
        FONT_UI.to_owned(),
        Arc::new(FontData::from_static(FONT_UI_BYTES)),
    );
    fonts.font_data.insert(
        FONT_MONO.to_owned(),
        Arc::new(FontData::from_static(FONT_MONO_BYTES)),
    );

    // Proportional: Inter first, the toolkit's defaults (including the emoji
    // faces) retained as fallbacks so the picker's folder glyphs still resolve.
    let proportional = fonts.families.entry(FontFamily::Proportional).or_default();
    proportional.insert(0, FONT_UI.to_owned());

    let monospace = fonts.families.entry(FontFamily::Monospace).or_default();
    monospace.insert(0, FONT_MONO.to_owned());

    // Display: a named family used for the brand and headings.
    fonts.families.insert(
        display_family(),
        vec![FONT_DISPLAY.to_owned(), FONT_UI.to_owned()],
    );

    fonts
}

// ---------------------------------------------------------------------------
// 6. Geometry — named constants, not magic numbers
// ---------------------------------------------------------------------------

/// Page gutter: the desktop's `clamp(1.25rem, 4vw, 4rem)`, expressed as a
/// minimum, a ratio and a maximum. `1rem` is taken as 16 logical points.
pub const PAGE_GUTTER_VW: f32 = 0.04;
/// The gutter's lower clamp (1.25rem = 20 pt).
pub const PAGE_GUTTER_MIN: f32 = 20.0;
/// The gutter's upper clamp (4rem = 64 pt).
pub const PAGE_GUTTER_MAX: f32 = 64.0;

/// The page gutter for an available width.
#[must_use]
pub fn page_gutter(available_width: f32) -> f32 {
    (available_width * PAGE_GUTTER_VW).clamp(PAGE_GUTTER_MIN, PAGE_GUTTER_MAX)
}

/// The navigation rail's docked width.
pub const RAIL_WIDTH: f32 = 180.0;
/// Below this available width the rail stops being a side panel and becomes an
/// overlay (the desktop's 640 px dock floor).
pub const RAIL_DOCK_MIN_WIDTH: f32 = 640.0;
/// The status bar height.
pub const STATUS_BAR_HEIGHT: f32 = 26.0;
/// The title-bar band height (the top bar inside the client area).
pub const TITLEBAR_HEIGHT: f32 = 34.0;
/// The maximum width a centred overlay body may take (75rem = 1200 pt).
pub const OVERLAY_MAX_WIDTH: f32 = 1200.0;

// ---------------------------------------------------------------------------
// 7. Layers, motion and the single shadow token
// ---------------------------------------------------------------------------

/// Named layer ladder for overlays, confirms and notifications — no ad-hoc
/// ordering at the call site.
pub const LAYER_OVERLAY: egui::Order = egui::Order::Middle;
/// See [`LAYER_OVERLAY`].
pub const LAYER_CONFIRM: egui::Order = egui::Order::Foreground;
/// See [`LAYER_OVERLAY`].
pub const LAYER_NOTIFICATION: egui::Order = egui::Order::Tooltip;

/// The quick functional transition (~100 ms).
pub const MOTION_QUICK_SECS: f32 = 0.10;
/// The reduced-motion transition time.
pub const MOTION_REDUCED_SECS: f32 = 0.0;

/// The motion time for the current preference.
#[must_use]
pub fn motion_secs(reduced: bool) -> f32 {
    if reduced {
        MOTION_REDUCED_SECS
    } else {
        MOTION_QUICK_SECS
    }
}

/// The single shadow token, used on every floating surface.
pub const SHADOW_OFFSET: [i8; 2] = [0, 6];
/// See [`SHADOW_OFFSET`].
pub const SHADOW_BLUR: u8 = 24;
/// See [`SHADOW_OFFSET`].
pub const SHADOW_SPREAD: u8 = 0;
/// The shadow's colour (black at 55 %).
pub const SHADOW_ALPHA: u8 = 140;

/// The one shadow, as an `egui` value.
#[must_use]
pub const fn shadow() -> egui::Shadow {
    egui::Shadow {
        offset: SHADOW_OFFSET,
        blur: SHADOW_BLUR,
        spread: SHADOW_SPREAD,
        color: Color32::from_black_alpha(SHADOW_ALPHA),
    }
}

// ---------------------------------------------------------------------------
// 8. The two Visuals, built from the semantic layer
// ---------------------------------------------------------------------------

/// The `egui::Visuals` for a resolved theme.
#[must_use]
pub fn visuals(resolved: Resolved) -> egui::Visuals {
    let p = palette(resolved);
    let mut v = match resolved {
        Resolved::Dark => egui::Visuals::dark(),
        Resolved::Light => egui::Visuals::light(),
    };
    v.dark_mode = matches!(resolved, Resolved::Dark);

    // Text. `override_text_color` stays `None` so the contrasting selected-label
    // foreground is not defeated (F1 §4.4).
    v.override_text_color = None;
    v.weak_text_color = Some(p.text_secondary);
    v.weak_text_alpha = 1.0; // ignored while `weak_text_color` is set

    // Surfaces.
    v.panel_fill = p.surface_editor;
    v.window_fill = p.surface_elevated;
    v.extreme_bg_color = p.surface_input;
    v.text_edit_bg_color = Some(p.surface_input);
    v.faint_bg_color = p.surface_card;
    v.code_bg_color = p.surface_input;

    // Strokes: one width (1 px); tertiary is the default in-panel divider.
    v.window_stroke = Stroke::new(STROKE_WIDTH, p.stroke_tertiary);
    v.window_corner_radius = corner(RADIUS_WINDOW);
    v.menu_corner_radius = corner(RADIUS_MENU);
    v.window_shadow = shadow();
    v.popup_shadow = shadow();

    // Semantic status — the toolkit fields carry our measured colours.
    v.warn_fg_color = p.warning;
    v.error_fg_color = p.error_text;
    v.hyperlink_color = p.link;

    v.selection = egui::style::Selection {
        bg_fill: p.selection_fill,
        stroke: Stroke::new(STROKE_WIDTH, p.selection_text),
    };

    // Widget states. `active` also serves keyboard focus, so it carries the focus
    // ring as its boundary and the contrasting selected foreground.
    v.widgets.noninteractive = egui::style::WidgetVisuals {
        bg_fill: p.surface_card,
        weak_bg_fill: p.surface_card,
        bg_stroke: Stroke::new(STROKE_WIDTH, p.stroke_tertiary),
        corner_radius: corner(RADIUS_WIDGET),
        fg_stroke: Stroke::new(STROKE_WIDTH, p.text_primary),
        expansion: 0.0,
    };
    v.widgets.inactive = egui::style::WidgetVisuals {
        bg_fill: p.surface_input,
        weak_bg_fill: p.surface_input,
        bg_stroke: Stroke::new(STROKE_WIDTH, p.stroke_secondary),
        corner_radius: corner(RADIUS_WIDGET),
        fg_stroke: Stroke::new(STROKE_WIDTH, p.text_primary),
        expansion: 0.0,
    };
    v.widgets.hovered = egui::style::WidgetVisuals {
        bg_fill: p.surface_card,
        weak_bg_fill: p.surface_card,
        bg_stroke: Stroke::new(STROKE_WIDTH, p.stroke_primary),
        corner_radius: corner(RADIUS_WIDGET),
        fg_stroke: Stroke::new(STROKE_WIDTH, p.text_primary),
        expansion: 1.0,
    };
    v.widgets.active = egui::style::WidgetVisuals {
        bg_fill: p.selection_fill,
        weak_bg_fill: p.selection_fill,
        bg_stroke: Stroke::new(STROKE_WIDTH, p.focus_ring),
        corner_radius: corner(RADIUS_WIDGET),
        fg_stroke: Stroke::new(STROKE_WIDTH, p.selection_text),
        expansion: 1.0,
    };
    v.widgets.open = v.widgets.active;

    v
}

// ---------------------------------------------------------------------------
// 9. Style + install
// ---------------------------------------------------------------------------

/// Apply the theme's text styles, spacing and motion to an `egui::Style`.
///
/// Split out from [`install`] so the gate can assert the motion time and the
/// installed text styles on a plain `Style`, with no window.
pub fn configure_style(style: &mut egui::Style, resolved: Resolved, reduced_motion: bool) {
    style.text_styles = text_styles();
    style.animation_time = motion_secs(reduced_motion);
    style.visuals = visuals(resolved);
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(8.0, 4.0);
    style.spacing.window_margin = egui::Margin::same(8);
    style.interaction.tooltip_delay = 0.20; // the desktop's 200 ms first open
    style.interaction.tooltip_grace_time = 0.30; // ... and 300 ms warm reopen
}

/// Install the fonts, both styles and the reduced-motion default on a context.
///
/// Called once, from the `eframe::run_native` creation closure. `Context::set_theme`
/// then selects between the two installed styles, so System/Dark/Light keeps
/// working exactly as before.
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(font_definitions());
    for (egui_theme, resolved) in [
        (egui::Theme::Dark, Resolved::Dark),
        (egui::Theme::Light, Resolved::Light),
    ] {
        let mut style = (*ctx.style_of(egui_theme)).clone();
        configure_style(&mut style, resolved, false);
        ctx.set_style_of(egui_theme, style);
    }
}

/// Zero (or restore) the transition time for both themes — the reduced-motion path.
pub fn apply_motion(ctx: &egui::Context, reduced_motion: bool) {
    let secs = motion_secs(reduced_motion);
    for theme in [egui::Theme::Dark, egui::Theme::Light] {
        ctx.style_mut_of(theme, |style| style.animation_time = secs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radius_widget_is_the_small_step_and_nothing_is_pill_shaped() {
        assert_eq!(RADIUS_WIDGET, RADIUS_SM);
        for r in [RADIUS_XS, RADIUS_SM, RADIUS_MD, RADIUS_LG, RADIUS_XL] {
            assert!(r <= 12, "no radius above the captured ramp is allowed: {r}");
        }
    }

    #[test]
    fn page_gutter_clamps_like_the_desktop_clamp() {
        assert_eq!(page_gutter(100.0), PAGE_GUTTER_MIN);
        assert_eq!(page_gutter(10_000.0), PAGE_GUTTER_MAX);
        assert_eq!(page_gutter(1000.0), 40.0);
    }

    #[test]
    fn motion_quick_is_about_100ms_and_reduced_is_zero() {
        assert!((motion_secs(false) - 0.10).abs() < f32::EPSILON);
        assert_eq!(motion_secs(true), 0.0);
    }

    #[test]
    fn configure_style_installs_the_ramp_and_the_motion_time() {
        let mut style = egui::Style::default();
        configure_style(&mut style, Resolved::Dark, false);
        assert_eq!(style.animation_time, MOTION_QUICK_SECS);
        assert_eq!(
            style.text_styles.get(&TextStyle::Body).map(|f| f.size),
            Some(SIZE_BODY)
        );
        assert_eq!(
            style
                .text_styles
                .get(&TextStyle::Heading)
                .map(|f| f.family.clone()),
            Some(display_family())
        );
        configure_style(&mut style, Resolved::Dark, true);
        assert_eq!(style.animation_time, 0.0);
    }

    #[test]
    fn font_definitions_map_each_family_to_an_embedded_face() {
        let fonts = font_definitions();
        assert!(fonts.font_data.contains_key(FONT_DISPLAY));
        assert!(fonts.font_data.contains_key(FONT_UI));
        assert!(fonts.font_data.contains_key(FONT_MONO));
        assert_eq!(
            fonts
                .families
                .get(&FontFamily::Proportional)
                .map(|v| v.first().cloned()),
            Some(Some(FONT_UI.to_owned()))
        );
        assert_eq!(
            fonts
                .families
                .get(&FontFamily::Monospace)
                .map(|v| v.first().cloned()),
            Some(Some(FONT_MONO.to_owned()))
        );
        assert_eq!(
            fonts
                .families
                .get(&display_family())
                .map(|v| v.first().cloned()),
            Some(Some(FONT_DISPLAY.to_owned()))
        );
    }
}
