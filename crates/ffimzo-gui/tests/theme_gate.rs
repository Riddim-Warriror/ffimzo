//! WO33a gates: contrast, token discipline, fonts and licences.
//!
//! Everything here is derived from the *constructed* palette and `Visuals` — the
//! numbers in `theme.rs` are literals, and this file re-derives every ratio from
//! those literals with the WCAG 2.x arithmetic implemented once, below.
//!
//! What this gate is, and is not:
//!
//! * It is a property test of this palette: the pairings the application actually
//!   uses, in both themes, at the thresholds the order sets (4.5:1 normal text,
//!   3.0:1 large text and essential non-text).
//! * It is **not** a WCAG conformance claim, and it does **not** say the palette is
//!   AAA. Three brand hues are AA-only on the blue ground (green 6.12, cyan 6.57,
//!   neon 6.36). The rows below name their own kind so that "AA-only" stays
//!   visible instead of being averaged into "every pairing passes".

use std::path::{Path, PathBuf};

use eframe::egui::Color32;
use ffimzo_files::{hash_reader, HashAlgorithm};
use ffimzo_gui::logic::Resolved;
use ffimzo_gui::theme::{self, Palette, DARK, LIGHT};

// ---------------------------------------------------------------------------
// WCAG 2.x relative luminance and contrast — implemented once, for the gates
// ---------------------------------------------------------------------------

/// sRGB channel → linear.
fn lin(v: u8) -> f64 {
    let c = f64::from(v) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// WCAG relative luminance.
fn luminance(c: Color32) -> f64 {
    0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
}

/// WCAG contrast ratio.
fn contrast(a: Color32, b: Color32) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

// ---------------------------------------------------------------------------
// The table: (theme × role pair × threshold × where it is used)
// ---------------------------------------------------------------------------

/// What a row is asserting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Normal-size text: 4.5:1.
    Text,
    /// Large text or an essential non-text boundary (focus ring, control
    /// boundary, selected-state indicator): 3.0:1.
    NonText,
    /// A decorative pairing whose meaning is carried by a named text row.
    Decorative,
    /// A WCAG-exempt pairing (inactive/disabled control), listed with its reason.
    Exempt,
}

impl Kind {
    fn threshold(self) -> f64 {
        match self {
            Kind::Text => 4.5,
            Kind::NonText => 3.0,
            Kind::Decorative | Kind::Exempt => 0.0,
        }
    }

    const fn tag(self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::NonText => "non-text",
            Kind::Decorative => "decorative",
            Kind::Exempt => "exempt",
        }
    }
}

/// One asserted pairing.
struct Row {
    theme: &'static str,
    fg: &'static str,
    bg: &'static str,
    kind: Kind,
    /// Where in the application this pairing occurs.
    used: &'static str,
    /// For `Decorative`/`Exempt` rows: the reason (and the text row that carries
    /// the meaning, when the colour is not the sole carrier).
    because: &'static str,
}

/// The palette as named (role, colour) pairs, so a row can resolve a role and the
/// gate can prove every role has at least one row.
fn fields(p: &Palette) -> Vec<(&'static str, Color32)> {
    vec![
        ("surface_chrome", p.surface_chrome),
        ("surface_sidebar", p.surface_sidebar),
        ("surface_editor", p.surface_editor),
        ("surface_elevated", p.surface_elevated),
        ("surface_card", p.surface_card),
        ("surface_input", p.surface_input),
        ("text_primary", p.text_primary),
        ("text_secondary", p.text_secondary),
        ("text_tertiary", p.text_tertiary),
        ("text_on_accent", p.text_on_accent),
        ("accent", p.accent),
        ("selection_fill", p.selection_fill),
        ("selection_text", p.selection_text),
        ("indicator_fill", p.indicator_fill),
        ("indicator_text", p.indicator_text),
        ("meter_fill", p.meter_fill),
        ("link", p.link),
        ("success", p.success),
        ("warning", p.warning),
        ("error_text", p.error_text),
        ("error_fill", p.error_fill),
        ("text_on_error_fill", p.text_on_error_fill),
        ("focus_ring", p.focus_ring),
        ("disabled", p.disabled),
        ("stroke_primary", p.stroke_primary),
        ("stroke_secondary", p.stroke_secondary),
        ("stroke_tertiary", p.stroke_tertiary),
        ("stroke_quaternary", p.stroke_quaternary),
    ]
}

const SURFACES: [&str; 6] = [
    "surface_chrome",
    "surface_sidebar",
    "surface_editor",
    "surface_elevated",
    "surface_card",
    "surface_input",
];

/// The whole asserted table for one theme.
fn table(theme: &'static str, dark: bool) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();

    // The text ladder, on every surface the application paints text on.
    for text in ["text_primary", "text_secondary", "text_tertiary"] {
        for surface in SURFACES {
            rows.push(Row {
                theme,
                fg: text,
                bg: surface,
                kind: Kind::Text,
                used: "the text ladder on every surface the app paints text on",
                because: "",
            });
        }
    }

    // Semantic status, on the body and on a card (badges are drawn on cards).
    for role in ["success", "warning", "error_text"] {
        rows.push(Row {
            theme,
            fg: role,
            bg: "surface_editor",
            kind: Kind::Text,
            used: "status text on the pane body",
            because: "",
        });
        rows.push(Row {
            theme,
            fg: role,
            bg: "surface_card",
            kind: Kind::Text,
            used: "status text inside a status chip (badge) on a card",
            because: "",
        });
    }

    rows.push(Row {
        theme,
        fg: "text_on_error_fill",
        bg: "error_fill",
        kind: Kind::Text,
        used: "the error banner's label (also carries the mark and the word)",
        because: "",
    });
    rows.push(Row {
        theme,
        fg: "text_on_accent",
        bg: "accent",
        kind: Kind::Text,
        used: "text on the accent fill (segmented control, accent button)",
        because: "",
    });
    rows.push(Row {
        theme,
        fg: "selection_text",
        bg: "selection_fill",
        kind: Kind::Text,
        used: "selected label / selected text",
        because: "",
    });
    rows.push(Row {
        theme,
        fg: "selection_text",
        bg: "surface_editor",
        kind: Kind::Text,
        used: "strong_text_color (egui maps it to widgets.active.fg_stroke) on the body",
        because: "",
    });
    rows.push(Row {
        theme,
        fg: "indicator_text",
        bg: "indicator_fill",
        kind: Kind::Text,
        used: "the selected navigation rail item",
        because: "",
    });
    rows.push(Row {
        theme,
        fg: "link",
        bg: "surface_editor",
        kind: Kind::Text,
        used: "hyperlink text (token gated now; no link ships in 33a)",
        because: "",
    });

    // Accent as *text*: only asserted where it is actually text.
    if dark {
        rows.push(Row {
            theme,
            fg: "accent",
            bg: "surface_editor",
            kind: Kind::Text,
            used: "accent text on the blue body (dark theme only)",
            because: "",
        });
    } else {
        rows.push(Row {
            theme,
            fg: "accent",
            bg: "surface_input",
            kind: Kind::Decorative,
            used: "the accent fill used as the text-selection highlight in a field",
            because: "the highlight is not the sole carrier; selection_text (blue) \
                      is the glyph colour and is gated at 7.66:1 against it",
        });
    }

    // Essential non-text boundaries.
    for (fg, bg, used) in [
        ("focus_ring", "surface_editor", "focus ring on the body"),
        ("focus_ring", "surface_input", "focus ring inside a field"),
        (
            "indicator_fill",
            "surface_editor",
            "selected-state indicator on the body",
        ),
        (
            "indicator_fill",
            "surface_sidebar",
            "selected-state indicator in the rail",
        ),
        (
            "meter_fill",
            "surface_input",
            "progress / strength meter fill on its track",
        ),
        (
            "stroke_primary",
            "surface_editor",
            "strong control boundary",
        ),
        (
            "stroke_secondary",
            "surface_editor",
            "control boundary (widget bg_stroke)",
        ),
        (
            "stroke_tertiary",
            "surface_editor",
            "the single in-panel divider hairline",
        ),
    ] {
        rows.push(Row {
            theme,
            fg,
            bg,
            kind: Kind::NonText,
            used,
            because: "",
        });
    }

    // Decorative and exempt pairings, listed with their reason.
    rows.push(Row {
        theme,
        fg: "stroke_quaternary",
        bg: "surface_editor",
        kind: Kind::Decorative,
        used: "an optional decorative hairline only",
        because: "never a control boundary or divider; stroke_tertiary is the \
                  default divider and is gated at 3.0:1",
    });
    rows.push(Row {
        theme,
        fg: "error_fill",
        bg: "surface_editor",
        kind: Kind::Decorative,
        used: "the error banner fill",
        because: "the fill is not the sole carrier; the banner carries a paper \
                  hairline plus the mark and the word, and its label is gated at \
                  text_on_error_fill / error_fill",
    });
    rows.push(Row {
        theme,
        fg: "selection_fill",
        bg: "surface_editor",
        kind: Kind::Decorative,
        used: "the selected/selection fill against the body",
        because: "the meaning is carried by selection_text on selection_fill; \
                  the essential selected-state indicator is indicator_fill, gated \
                  at 3.0:1",
    });
    rows.push(Row {
        theme,
        fg: "disabled",
        bg: "surface_editor",
        kind: Kind::Exempt,
        used: "disabled / inactive control foreground",
        because: "WCAG 2.x exempts inactive user-interface components from the \
                  contrast minimum; this row exists so the exemption is explicit \
                  rather than silently passing",
    });

    rows
}

// ---------------------------------------------------------------------------
// The gates
// ---------------------------------------------------------------------------

fn resolve(p: &Palette, name: &str) -> Color32 {
    fields(p)
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, c)| c)
        .unwrap_or_else(|| panic!("no palette role named {name}"))
}

/// Every asserted pairing meets its threshold, in both themes.
#[test]
fn contrast_gate_meets_every_threshold_in_both_themes() {
    let mut failures = Vec::new();
    for (theme, palette, dark) in [("dark", DARK, true), ("light", LIGHT, false)] {
        for row in table(theme, dark) {
            let ratio = contrast(resolve(&palette, row.fg), resolve(&palette, row.bg));
            if ratio + 1e-9 < row.kind.threshold() {
                failures.push(format!(
                    "FAIL [{}] {} on {} = {ratio:.3} < {} ({}) — {}",
                    row.theme,
                    row.fg,
                    row.bg,
                    row.kind.threshold(),
                    row.kind.tag(),
                    row.used
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Adding a palette role without a row is a failure, not an omission.
#[test]
fn every_palette_role_has_at_least_one_row() {
    for (theme, palette, dark) in [("dark", DARK, true), ("light", LIGHT, false)] {
        let rows = table(theme, dark);
        let mut mentioned: Vec<&str> = Vec::new();
        for row in &rows {
            mentioned.push(row.fg);
            mentioned.push(row.bg);
        }
        let missing: Vec<&str> = fields(&palette)
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| !mentioned.contains(n))
            .collect();
        assert!(
            missing.is_empty(),
            "[{theme}] roles with no contrast row: {missing:?}"
        );
    }
}

/// Decorative/exempt rows must say why — and, where colour is not the sole
/// carrier, name the text row that is.
#[test]
fn decorative_and_exempt_rows_carry_a_reason() {
    for (theme, _palette, dark) in [("dark", DARK, true), ("light", LIGHT, false)] {
        for row in table(theme, dark) {
            if matches!(row.kind, Kind::Decorative | Kind::Exempt) {
                assert!(
                    row.because.len() > 20,
                    "[{theme}] {} on {} has no stated reason",
                    row.fg,
                    row.bg
                );
            }
        }
    }
}

/// The contrast gate reads the constructed `Visuals`, not a parallel table.
#[test]
fn constructed_visuals_carry_the_measured_pairings() {
    for (name, resolved, palette) in [
        ("dark", Resolved::Dark, DARK),
        ("light", Resolved::Light, LIGHT),
    ] {
        let v = theme::visuals(resolved);
        let check = |what: &str, fg: Color32, bg: Color32, min: f64| {
            let r = contrast(fg, bg);
            assert!(r + 1e-9 >= min, "[{name}] Visuals {what}: {r:.3} < {min}");
        };
        check(
            "label on panel",
            v.widgets.noninteractive.fg_stroke.color,
            v.panel_fill,
            4.5,
        );
        check(
            "weak text on panel",
            v.weak_text_color.unwrap_or(v.panel_fill),
            v.panel_fill,
            4.5,
        );
        check(
            "widget text on panel",
            v.widgets.inactive.fg_stroke.color,
            v.panel_fill,
            4.5,
        );
        check(
            "widget text on the field surface",
            v.widgets.inactive.fg_stroke.color,
            v.text_edit_bg_color(),
            4.5,
        );
        check(
            "hovered text on its fill",
            v.widgets.hovered.fg_stroke.color,
            v.widgets.hovered.bg_fill,
            4.5,
        );
        check(
            "active/focus text on its fill",
            v.widgets.active.fg_stroke.color,
            v.widgets.active.bg_fill,
            4.5,
        );
        check(
            "strong_text_color on the panel",
            v.strong_text_color(),
            v.panel_fill,
            4.5,
        );
        check(
            "selection text on the selection fill",
            v.selection.stroke.color,
            v.selection.bg_fill,
            4.5,
        );
        check(
            "error text on the panel",
            v.error_fg_color,
            v.panel_fill,
            4.5,
        );
        check(
            "warning text on the panel",
            v.warn_fg_color,
            v.panel_fill,
            4.5,
        );
        check(
            "focus ring on the panel",
            v.widgets.active.bg_stroke.color,
            v.panel_fill,
            3.0,
        );
        check(
            "control boundary on the panel",
            v.widgets.inactive.bg_stroke.color,
            v.panel_fill,
            3.0,
        );
        check(
            "window stroke on the window",
            v.window_stroke.color,
            v.window_fill,
            3.0,
        );
        assert_eq!(
            v.override_text_color, None,
            "[{name}] override_text_color must stay unset"
        );
        assert_eq!(v.widgets.open.bg_fill, v.widgets.active.bg_fill);
        // The palette is the source; the Visuals are its image.
        assert_eq!(v.panel_fill, palette.surface_editor);
        assert_eq!(v.selection.bg_fill, palette.selection_fill);
        assert_eq!(v.widgets.active.fg_stroke.color, palette.selection_text);
    }
}

/// Emit the machine-readable table (and assert each row's numbers once more).
///
/// The JSON block is written to `$FFIMZO_CONTRAST_TABLE` when that variable is
/// set, so the evidence run captures exactly what the gate computed.
#[test]
fn machine_readable_contrast_table() {
    let mut rows_json: Vec<String> = Vec::new();
    for (theme, palette, dark) in [("dark", DARK, true), ("light", LIGHT, false)] {
        for row in table(theme, dark) {
            let fg = resolve(&palette, row.fg);
            let bg = resolve(&palette, row.bg);
            let ratio = contrast(fg, bg);
            let threshold = row.kind.threshold();
            let pass = ratio + 1e-9 >= threshold;
            assert!(pass, "row {theme} {} on {} failed", row.fg, row.bg);
            rows_json.push(format!(
                "{{\"theme\":\"{theme}\",\"fg\":\"{}\",\"bg\":\"{}\",\"fg_hex\":\"#{:02x}{:02x}{:02x}\",\
\"bg_hex\":\"#{:02x}{:02x}{:02x}\",\"ratio\":{ratio:.4},\"min\":{threshold:.1},\
\"kind\":\"{}\",\"where\":\"{}\",\"reason\":\"{}\"}}",
                row.fg,
                row.bg,
                fg.r(),
                fg.g(),
                fg.b(),
                bg.r(),
                bg.g(),
                bg.b(),
                row.kind.tag(),
                row.used,
                row.because
            ));
        }
    }
    let json = format!("{{\"rows\":[{}]}}", rows_json.join(","));
    if let Ok(path) = std::env::var("FFIMZO_CONTRAST_TABLE") {
        std::fs::write(&path, &json).expect("write FFIMZO_CONTRAST_TABLE");
    }
    println!("CONTRAST_JSON_BEGIN");
    println!("{json}");
    println!("CONTRAST_JSON_END");
}

/// No raw colour escapes the token module.
///
/// The starting inventory was 17 `Color32::from_rgb` literals in `app.rs`
/// (`app.rs:1054–2115` before this order). This test fails if any reappears.
#[test]
fn no_raw_colour_outside_the_token_module() {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for file in ["src/app.rs", "src/logic.rs", "src/ui.rs"] {
        let path = crate_dir.join(file);
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        // Comments are prose, not code: a doc comment that *names* the banned
        // token (e.g. "this file contains no `Color32::from_rgb`") must not be
        // what trips the gate. Strip line comments first, string literals kept.
        let stripped = strip_comments(&source);
        let source = stripped.as_str();
        for banned in [
            "Color32::from_rgb",
            "Color32::from_rgba_unmultiplied",
            "Color32::from_rgba_premultiplied",
            "from_rgb(",
            "from_rgba",
        ] {
            assert!(
                !source.contains(banned),
                "{file} contains a raw colour constructor: {banned}"
            );
        }
        for (i, line) in source.lines().enumerate() {
            let trimmed = line.trim_start();
            // A `"#rrggbb"` string literal, but never a `#[attribute]`.
            if let Some(rest) = trimmed.split('"').nth(1) {
                if let Some(hex) = rest.strip_prefix('#') {
                    assert!(
                        !(hex.len() >= 3
                            && hex.len() <= 8
                            && hex.chars().all(|c| c.is_ascii_hexdigit())),
                        "{file}:{} contains a hex colour literal: {line}",
                        i + 1
                    );
                }
            }
        }
    }
}

/// The licence files exist where the notice claims they do.
#[test]
fn licence_files_exist_where_the_notice_claims() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("resolve repo root");
    let notice_path = root.join(theme::LICENCE_NOTICE_PATH);
    let notice = std::fs::read_to_string(&notice_path).expect("read dist/LICENCE-NOTICE.txt");

    // Every embedded font has a file and a licence text, both on disk.
    for (name, font_path, licence_path) in theme::EMBEDDED_FONTS {
        let font = root.join(font_path);
        let licence = root.join(licence_path);
        assert!(font.is_file(), "{name}: font file missing at {font_path}");
        assert!(
            licence.is_file(),
            "{name}: licence text missing at {licence_path}"
        );
        let text = std::fs::read_to_string(&licence).expect("read licence text");
        assert!(
            text.to_ascii_uppercase().contains("SIL OPEN FONT LICENSE"),
            "{name}: {licence_path} is not an OFL text"
        );
    }

    // Every path the notice names under the font assets must exist.
    let mut claimed = 0;
    for line in notice.lines() {
        for token in line.split_whitespace() {
            let token = token.trim_end_matches([',', '.']);
            if token.starts_with("crates/ffimzo-gui/assets/fonts/") {
                claimed += 1;
                assert!(
                    root.join(token).is_file(),
                    "the notice claims {token}, which does not exist"
                );
            }
        }
    }
    assert!(
        claimed >= 3,
        "the notice names no font licence paths (found {claimed})"
    );
}

/// The proprietary Nous faces are named only where the text explains that they
/// are not used, and their files are never embedded.
#[test]
fn proprietary_face_names_appear_only_in_explanatory_sentences() {
    const FORBIDDEN: [&str; 6] = [
        "Aeonik",
        "Rules Condensed",
        "Rules Gothic Compressed",
        "Rules Variable",
        "Rules Extended",
        "TRIAL",
    ];
    const MARKERS: [&str; 7] = [
        "not used",
        "not shipped",
        "never shipped",
        "proprietary",
        "substitut",
        "must not",
        "not embedded",
    ];

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("resolve repo root");

    // The token list above lives in this file, which the scan therefore skips.
    let self_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/theme_gate.rs");

    let mut offenders: Vec<String> = Vec::new();
    let mut seen_files = 0usize;
    walk(&root, &self_path, &mut |path, text| {
        seen_files += 1;
        for (i, line) in text.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            for token in FORBIDDEN {
                if line.contains(token) && !MARKERS.iter().any(|m| lower.contains(m)) {
                    offenders.push(format!(
                        "{}:{}: {:?} without an explanatory marker",
                        path.display(),
                        i + 1,
                        line.trim()
                    ));
                }
            }
        }
    });
    assert!(seen_files > 20, "the scan saw only {seen_files} files");
    assert!(offenders.is_empty(), "{}", offenders.join("\n"));
}

/// Only the three shipped static faces exist, and their bytes are the pinned
/// files (so a proprietary face could not have been dropped in unnoticed).
#[test]
fn only_the_three_embedded_fonts_are_present() {
    const EXPECTED: [(&str, &str); 3] = [
        (
            "crates/ffimzo-gui/assets/fonts/BarlowCondensed-SemiBold.ttf",
            "7b619d14bc2327509a9ef32b0890f709626f7ecc9ff61191c2a4314c5499d2d9",
        ),
        (
            "crates/ffimzo-gui/assets/fonts/Inter-Regular.ttf",
            "40d692fce188e4471e2b3cba937be967878f631ad3ebbbdcd587687c7ebe0c82",
        ),
        (
            "crates/ffimzo-gui/assets/fonts/JetBrainsMono-Regular.ttf",
            "a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f",
        ),
    ];
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("resolve repo root");

    // Font files are binary and larger than any source file, so they must be
    // collected by path, not through `walk` (which deliberately visits only
    // small UTF-8 source text and can therefore never see a .ttf).
    let mut found: Vec<String> = Vec::new();
    collect_font_files(&root.join("crates"), &mut found);
    let relative: Vec<String> = found
        .iter()
        .map(|p| {
            Path::new(p)
                .strip_prefix(&root)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| p.clone())
        })
        .collect();
    assert_eq!(relative.len(), 3, "unexpected font files: {relative:?}");

    for (path, sha) in EXPECTED {
        let bytes = std::fs::read(root.join(path)).expect("read embedded font");
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let got = hash_reader(&mut cursor, HashAlgorithm::Sha256).expect("sha256");
        assert_eq!(got, sha, "{path} is not the pinned file");
        // A static face, not a variable one: no `fvar`/`gvar` table tag.
        assert!(
            !contains_subslice(&bytes, b"fvar") && !contains_subslice(&bytes, b"gvar"),
            "{path} carries a variable-font axis table"
        );
    }
}

/// The flatness rule, as a checkable property of the source: `app.rs` builds no
/// bordered `Frame` of its own (there is exactly one group frame and one overlay
/// frame, both in `ui.rs`).
#[test]
fn app_rs_builds_no_bordered_frame() {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(crate_dir.join("src/app.rs")).expect("read app.rs");
    for banned in ["egui::Frame", "Frame::", "inner_margin", "outer_margin"] {
        assert!(
            !source.contains(banned),
            "app.rs constructs its own frame ({banned}); use ui::group_frame / ui::page_body"
        );
    }
}

/// The installed text styles are exactly the ramp steps marked `used`.
#[test]
fn installed_text_styles_follow_the_ramp_used_flags() {
    let styles = theme::text_styles();
    assert_eq!(
        styles.get(&eframe::egui::TextStyle::Body).map(|f| f.size),
        Some(theme::SIZE_BODY)
    );
    assert_eq!(
        styles
            .get(&eframe::egui::TextStyle::Heading)
            .map(|f| f.family.clone()),
        Some(theme::display_family())
    );
    for step in theme::TYPE_RAMP {
        let asserted = match step.token {
            "h3" => step.size_px == theme::SIZE_BRAND,
            "h4" => step.size_px == theme::SIZE_HEADING,
            "body" => step.size_px == theme::SIZE_BODY,
            "button" => step.size_px == theme::SIZE_BUTTON,
            "caption" => step.size_px == theme::SIZE_CAPTION,
            _ => !step.used,
        };
        assert!(
            asserted,
            "ramp step {} is inconsistent with its `used` flag",
            step.token
        );
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Remove `//` line comments while leaving string literals intact.
///
/// The gate looks for banned tokens in *code*. A doc comment that quotes a banned
/// token is documentation of the rule, not a violation of it.
fn strip_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        let mut in_string = false;
        let mut escaped = false;
        let mut cut = line.len();
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i] as char;
            if in_string {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_string = false;
                }
            } else if c == '"' {
                in_string = true;
            } else if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                cut = i;
                break;
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

/// Collect `.ttf` / `.otf` files by path alone — no UTF-8 decode, no size cap.
fn collect_font_files(dir: &Path, found: &mut Vec<String>) {
    const SKIP_DIRS: [&str; 4] = [".git", "target", ".venv", "vendor"];
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if path.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                collect_font_files(&path, found);
            }
        } else if name.ends_with(".ttf") || name.ends_with(".otf") {
            found.push(path.display().to_string());
        }
    }
}

/// Walk the repository, skipping build output, VCS state and binaries; call
/// `visit(path, text)` for every file that reads as UTF-8.
fn walk(root: &Path, skip: &Path, visit: &mut impl FnMut(&Path, &str)) {
    const SKIP_DIRS: [&str; 6] = [".git", "target", ".venv", "vendor", "__pycache__", ".cargo"];
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path == skip {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() > 1_500_000 {
                continue; // a font, an archive or a binary: never source text
            }
            if let Ok(text) = std::fs::read_to_string(&path) {
                visit(&path, &text);
            }
        }
    }
}
