//! The shared widget primitives — one implementation per concern.
//!
//! Rules this module owns (borrowed from the Hermes desktop design language and
//! recorded in `design/hermes-desktop/hermes-desktop-language.md`):
//!
//! * **Style lives in the primitive.** A call site passes a variant and a size, or
//!   a semantic role — never a padding or a colour of its own.
//! * **Flat, not boxed.** There is exactly one group frame ([`group_frame`]) and
//!   exactly one overlay frame ([`overlay_frame`]). A bordered frame is never
//!   nested inside another bordered frame, and there is at most one
//!   `stroke_tertiary` hairline per group.
//! * **No raw colour.** Every colour here comes from [`Palette`]; this file
//!   contains no `Color32::from_rgb` and no `"#rrggbb"` literal (the gate checks
//!   `app.rs` and `logic.rs`, and this file keeps the same discipline by design).
//! * **No "Loading…".** [`loader`] draws an indicator or a meter; it never ships
//!   that literal string.

use eframe::egui::{self, Color32, Response, RichText, Stroke, Ui, Vec2};

use crate::theme::{self, Palette};

/// The button variant vocabulary (Hermes desktop: `default`, `destructive`,
/// `secondary`, `outline`, `ghost`, `floating`, `link`, `text`, `textStrong`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonVariant {
    /// The primary action: the accent (dark) / inverted blue (light) fill.
    Default,
    /// A destructive action: the error fill, carrying its contrasting label.
    Destructive,
    /// A quieter action on a card surface.
    Secondary,
    /// A border-only action.
    Outline,
    /// A border-only, fill-less action for dense chrome.
    Ghost,
    /// A raised action on an overlay.
    Floating,
    /// Text that behaves like a link.
    Link,
    /// Plain text with an action.
    Text,
    /// Plain emphasised text with an action.
    TextStrong,
}

/// The button size vocabulary (Hermes desktop: `xs`, `sm`, `default`, `lg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonSize {
    /// 12 pt.
    Xs,
    /// 13 pt.
    Sm,
    /// 14 pt.
    Default,
    /// 16 pt.
    Lg,
}

impl ButtonSize {
    /// The label size in logical points.
    #[must_use]
    pub const fn size(self) -> f32 {
        match self {
            ButtonSize::Xs => 12.0,
            ButtonSize::Sm => theme::SIZE_CAPTION,
            ButtonSize::Default => theme::SIZE_BUTTON,
            ButtonSize::Lg => 16.0,
        }
    }
}

/// The fill / stroke / foreground for a variant, as semantic roles.
fn variant_roles(
    p: &Palette,
    variant: ButtonVariant,
) -> (Option<Color32>, Option<Color32>, Color32) {
    match variant {
        ButtonVariant::Default => (Some(p.indicator_fill), None, p.indicator_text),
        ButtonVariant::Destructive => (Some(p.error_fill), None, p.text_on_error_fill),
        ButtonVariant::Secondary => (
            Some(p.surface_card),
            Some(p.stroke_secondary),
            p.text_primary,
        ),
        ButtonVariant::Outline => (None, Some(p.stroke_primary), p.text_primary),
        ButtonVariant::Ghost => (None, None, p.text_primary),
        ButtonVariant::Floating => (
            Some(p.surface_elevated),
            Some(p.stroke_tertiary),
            p.text_primary,
        ),
        ButtonVariant::Link => (None, None, p.link),
        ButtonVariant::Text => (None, None, p.text_primary),
        ButtonVariant::TextStrong => (None, None, p.text_primary),
    }
}

/// One button, with a variant and a size — the only button primitive.
pub fn button(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    variant: ButtonVariant,
    size: ButtonSize,
    enabled: bool,
) -> Response {
    let (fill, stroke, fg) = variant_roles(p, variant);
    let mut text = RichText::new(label).size(size.size()).color(fg);
    if variant == ButtonVariant::TextStrong {
        text = text.strong();
    }
    let mut b = egui::Button::new(text);
    if let Some(fill) = fill {
        b = b.fill(fill);
    }
    if let Some(stroke) = stroke {
        b = b.stroke(Stroke::new(theme::STROKE_WIDTH, stroke));
    }
    if fill.is_none() {
        b = b.frame(false);
    }
    ui.add_enabled(enabled, b)
}

/// The badge / status-chip variant vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadgeVariant {
    /// Neutral chip.
    Default,
    /// Muted chip.
    Muted,
    /// A warning chip: the warning hue plus the word.
    Warn,
    /// A destructive chip: the error fill plus the word.
    Destructive,
    /// Success chip.
    Success,
    /// Outline-only chip.
    Outline,
    /// Accent/solid chip.
    Solid,
}

fn badge_roles(p: &Palette, variant: BadgeVariant) -> (Color32, Color32, Option<Color32>) {
    match variant {
        BadgeVariant::Default => (p.surface_card, p.text_primary, Some(p.stroke_tertiary)),
        BadgeVariant::Muted => (p.surface_card, p.text_secondary, None),
        BadgeVariant::Warn => (p.surface_card, p.warning, Some(p.warning)),
        BadgeVariant::Destructive => (p.error_fill, p.text_on_error_fill, None),
        BadgeVariant::Success => (p.surface_card, p.success, Some(p.success)),
        BadgeVariant::Outline => (Color32::TRANSPARENT, p.text_primary, Some(p.stroke_primary)),
        BadgeVariant::Solid => (p.indicator_fill, p.indicator_text, None),
    }
}

/// One status chip / badge — the only badge primitive.
pub fn badge(ui: &mut Ui, p: &Palette, text: &str, variant: BadgeVariant) -> Response {
    let (fill, fg, stroke) = badge_roles(p, variant);
    let mut frame = egui::Frame::NONE
        .fill(fill)
        .corner_radius(theme::corner(theme::RADIUS_XS))
        .inner_margin(egui::Margin::symmetric(6, 1));
    if let Some(stroke) = stroke {
        frame = frame.stroke(Stroke::new(theme::STROKE_WIDTH, stroke));
    }
    frame
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(theme::SIZE_CAPTION).color(fg));
        })
        .response
}

/// A segmented control for a small mutually-exclusive set (theme mode, format).
///
/// `id_salt` scopes each option's widget id to its call site. Each option is a
/// **real** focusable widget (`ui.interact` over the decorated frame's rect):
/// re-using the decorated `Frame`'s response as the clickable left keyboard focus
/// stuck on the first option — Tab could reach it but never leave it (found by
/// the headless tab-order tests in `app.rs`). A focused option is drawn with the
/// WO33 focus-ring token, not a hover colour.
///
/// Returns `true` when the selection changed.
pub fn segmented<T: PartialEq + Copy>(
    ui: &mut Ui,
    p: &Palette,
    id_salt: &str,
    current: &mut T,
    options: &[(T, &str)],
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (index, (value, label)) in options.iter().enumerate() {
            let selected = *current == *value;
            let bg = if selected {
                p.indicator_fill
            } else {
                p.surface_card
            };
            let fg = if selected {
                p.indicator_text
            } else {
                p.text_primary
            };
            let frame = egui::Frame::NONE
                .fill(bg)
                .stroke(Stroke::new(
                    theme::STROKE_WIDTH,
                    if selected {
                        p.focus_ring
                    } else {
                        p.stroke_tertiary
                    },
                ))
                .corner_radius(theme::corner(theme::RADIUS_SM))
                .inner_margin(egui::Margin::symmetric(8, 3));
            let rect = frame
                .show(ui, |ui| {
                    ui.label(RichText::new(*label).size(theme::SIZE_BUTTON).color(fg));
                })
                .response
                .rect;
            let response = ui.interact(rect, egui::Id::new((id_salt, index)), egui::Sense::click());
            if response.has_focus() && !selected {
                // Focus indication from the WO33 focus-ring token (never a hover
                // colour). Inside the rect so an adjacent option cannot overpaint
                // it when the item spacing is zero.
                ui.painter().rect_stroke(
                    rect,
                    theme::corner(theme::RADIUS_SM),
                    Stroke::new(theme::STROKE_WIDTH, p.focus_ring),
                    egui::StrokeKind::Inside,
                );
            }
            if response.clicked() && !selected {
                *current = *value;
                changed = true;
            }
        }
    });
    changed
}

/// A bare switch: a drawn track and knob with no bordered text wrapper.
pub fn switch(ui: &mut Ui, p: &Palette, on: &mut bool) -> Response {
    let size = Vec2::new(30.0, 16.0);
    let (rect, mut response) = ui.allocate_exact_size(size, egui::Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let track = if *on {
            p.indicator_fill
        } else {
            p.surface_input
        };
        let knob = if *on {
            p.indicator_text
        } else {
            p.text_secondary
        };
        ui.painter()
            .rect_filled(rect, theme::corner(theme::RADIUS_SM), track);
        ui.painter().rect_stroke(
            rect,
            theme::corner(theme::RADIUS_SM),
            Stroke::new(theme::STROKE_WIDTH, p.stroke_secondary),
            egui::StrokeKind::Inside,
        );
        let knob_size = 10.0;
        let cx = if *on {
            rect.max.x - knob_size / 2.0 - 2.0
        } else {
            rect.min.x + knob_size / 2.0 + 2.0
        };
        ui.painter().rect_filled(
            egui::Rect::from_center_size(egui::pos2(cx, rect.center().y), Vec2::splat(knob_size)),
            theme::corner(theme::RADIUS_XS),
            knob,
        );
    }
    response
}

/// A flat, flush-left settings row: a label, an optional description and an
/// optional trailing action. No divider between rows.
pub fn list_row(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    description: Option<&str>,
    action: Option<&str>,
) -> Option<Response> {
    let mut action_response = None;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new(label)
                    .size(theme::SIZE_BODY)
                    .color(p.text_primary),
            );
            if let Some(description) = description {
                ui.label(
                    RichText::new(description)
                        .size(theme::SIZE_CAPTION)
                        .color(p.text_secondary),
                );
            }
        });
        if let Some(action) = action {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                action_response = Some(button(
                    ui,
                    p,
                    action,
                    ButtonVariant::Ghost,
                    ButtonSize::Sm,
                    true,
                ));
            });
        }
    });
    action_response
}

/// A drawn busy / progress indicator. Never the literal text "Loading…".
///
/// `fraction == None` draws the toolkit's spinner (a drawn curve, no text);
/// `Some(f)` draws a 1 px-hairline meter filled with [`Palette::meter_fill`].
pub fn loader(ui: &mut Ui, p: &Palette, fraction: Option<f32>) -> Response {
    match fraction {
        None => ui.add(egui::Spinner::new().size(14.0)),
        Some(f) => {
            let (rect, response) =
                ui.allocate_exact_size(Vec2::new(160.0, 8.0), egui::Sense::hover());
            if ui.is_rect_visible(rect) {
                ui.painter()
                    .rect_filled(rect, theme::corner(theme::RADIUS_XS), p.surface_input);
                let filled = egui::Rect::from_min_size(
                    rect.min,
                    Vec2::new(rect.width() * f.clamp(0.0, 1.0), rect.height()),
                );
                ui.painter()
                    .rect_filled(filled, theme::corner(theme::RADIUS_XS), p.meter_fill);
                ui.painter().rect_stroke(
                    rect,
                    theme::corner(theme::RADIUS_XS),
                    Stroke::new(theme::STROKE_WIDTH, p.stroke_tertiary),
                    egui::StrokeKind::Inside,
                );
            }
            response
        }
    }
}

/// One error state, everywhere. The error *surface* keeps a measured fill and a
/// contrasting label; the meaning is carried by the mark and the word, not by red
/// alone.
pub fn error_state(ui: &mut Ui, p: &Palette, title: &str, detail: &str) {
    egui::Frame::NONE
        .fill(p.error_fill)
        .stroke(Stroke::new(theme::STROKE_WIDTH, p.stroke_primary))
        .corner_radius(theme::corner(theme::RADIUS_SM))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("\u{2716}")
                        .size(theme::SIZE_BODY)
                        .color(p.text_on_error_fill),
                );
                ui.label(
                    RichText::new(format!("Error: {title}"))
                        .size(theme::SIZE_BODY)
                        .color(p.text_on_error_fill),
                );
            });
            if !detail.is_empty() {
                ui.label(
                    RichText::new(detail)
                        .size(theme::SIZE_MONO)
                        .monospace()
                        .color(p.text_on_error_fill),
                );
            }
        });
}

/// One empty state: a glyph, a title and a hint — no hand-rolled variant.
pub fn empty_state(ui: &mut Ui, p: &Palette, glyph: &str, title: &str, hint: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(8.0);
        ui.label(RichText::new(glyph).size(24.0).color(p.text_tertiary));
        ui.label(
            RichText::new(title)
                .size(theme::SIZE_BODY)
                .color(p.text_primary),
        );
        ui.label(
            RichText::new(hint)
                .size(theme::SIZE_CAPTION)
                .color(p.text_secondary),
        );
        ui.add_space(8.0);
    });
}

/// One log view: no background, a 1 px hairline, tight padding, small mono.
pub fn log_view(ui: &mut Ui, p: &Palette, lines: &[String]) {
    egui::Frame::NONE
        .stroke(Stroke::new(theme::STROKE_WIDTH, p.stroke_tertiary))
        .corner_radius(theme::corner(theme::RADIUS_XS))
        .inner_margin(egui::Margin::same(4))
        .show(ui, |ui| {
            for line in lines {
                ui.label(
                    RichText::new(line)
                        .size(theme::SIZE_MONO)
                        .monospace()
                        .color(p.text_primary),
                );
            }
        });
}

/// A navigation rail item. The selected state is an essential indicator, so it
/// uses [`Palette::indicator_fill`] (≥3:1 against the editor and the sidebar).
pub fn nav_item(ui: &mut Ui, p: &Palette, selected: bool, label: &str) -> Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 24.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let (fill, fg) = if selected {
            (Some(p.indicator_fill), p.indicator_text)
        } else if response.hovered() {
            (Some(p.surface_card), p.text_primary)
        } else {
            (None, p.text_primary)
        };
        if let Some(fill) = fill {
            ui.painter()
                .rect_filled(rect, theme::corner(theme::RADIUS_SM), fill);
        }
        ui.painter().text(
            egui::pos2(rect.min.x + 8.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(theme::SIZE_BODY),
            fg,
        );
    }
    response
}

/// The status-bar hairline: one `stroke_tertiary` line, the single divider.
pub fn hairline(ui: &mut Ui, p: &Palette) {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0, p.stroke_tertiary);
}

/// The pane body, with the single page gutter applied. This is the only place a
/// pane's horizontal inset is decided (the desktop's `clamp(1.25rem, 4vw, 4rem)`).
pub fn page_body<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    let gutter = theme::page_gutter(ui.available_width()).min(f32::from(i8::MAX)) as i8;
    egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(gutter, 14))
        .show(ui, |ui| {
            ui.set_max_width(820.0);
            content(ui)
        })
        .inner
}

/// The one group frame: a transparent fill with a single tertiary hairline.
pub fn group_frame(p: &Palette) -> egui::Frame {
    egui::Frame::NONE
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(theme::STROKE_WIDTH, p.stroke_tertiary))
        .corner_radius(theme::corner(theme::RADIUS_SM))
        .inner_margin(egui::Margin::same(14))
}

/// The one overlay frame: borderless elevation via the single shadow token plus a
/// 1 px stroke.
pub fn overlay_frame(p: &Palette) -> egui::Frame {
    egui::Frame::NONE
        .fill(p.surface_elevated)
        .stroke(Stroke::new(theme::STROKE_WIDTH, p.stroke_tertiary))
        .corner_radius(theme::corner(theme::RADIUS_WINDOW))
        .shadow(theme::shadow())
        .inner_margin(egui::Margin::same(10))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{DARK, LIGHT};

    /// The flatness rule, as an assertable property of the two frames: a group
    /// frame carries no fill (so it cannot be a box inside a box) and exactly one
    /// tertiary hairline; an overlay frame uses the one shadow token.
    #[test]
    fn group_frame_is_flat_and_overlay_frame_uses_the_shadow_token() {
        for p in [DARK, LIGHT] {
            let group = group_frame(&p);
            assert_eq!(group.fill, Color32::TRANSPARENT);
            assert_eq!(group.stroke.color, p.stroke_tertiary);
            assert_eq!(group.stroke.width, 1.0);
            let overlay = overlay_frame(&p);
            assert_eq!(overlay.stroke.width, 1.0);
            assert_eq!(overlay.shadow, theme::shadow());
        }
    }

    #[test]
    fn every_button_and_badge_variant_uses_only_palette_roles() {
        // A smoke check that the role mapping is total and non-degenerate.
        for p in [DARK, LIGHT] {
            for v in [
                ButtonVariant::Default,
                ButtonVariant::Destructive,
                ButtonVariant::Secondary,
                ButtonVariant::Outline,
                ButtonVariant::Ghost,
                ButtonVariant::Floating,
                ButtonVariant::Link,
                ButtonVariant::Text,
                ButtonVariant::TextStrong,
            ] {
                let (fill, stroke, fg) = variant_roles(&p, v);
                assert_ne!(fg, Color32::TRANSPARENT, "foreground must be a real role");
                let _ = (fill, stroke);
            }
            for v in [
                BadgeVariant::Default,
                BadgeVariant::Muted,
                BadgeVariant::Warn,
                BadgeVariant::Destructive,
                BadgeVariant::Success,
                BadgeVariant::Outline,
                BadgeVariant::Solid,
            ] {
                let (fill, fg, stroke) = badge_roles(&p, v);
                let _ = (fill, fg, stroke);
            }
        }
    }
}
