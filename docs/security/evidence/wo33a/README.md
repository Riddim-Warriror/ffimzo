# WO33a evidence — theme foundation

Raw output of the gate run for the theme work: `scripts/wo33a_gates.sh`, run on
2026-11-09 on the aarch64 Debian host, under `cargo`/`rustc` **1.99.1** from
`<home>/.cargo/bin` (the rustup toolchain kept off the system PATH; no global
PATH change, no pin relaxed, `resolver = "3"` untouched).

## What was introduced

* `crates/ffimzo-gui/src/theme.rs` — literal tokens, the semantic layer, the dark
  and light `Visuals`, the type ramp, the embedded faces.
* `crates/ffimzo-gui/src/ui.rs` — the primitive inventory (one button, badge,
  segmented control, switch, list row, loader, error/empty state, log view).
* `crates/ffimzo-gui/tests/theme_gate.rs` — 11 gates: contrast per pairing and
  kind, role coverage, installed text styles against the ramp, no raw colour
  outside the token module, provenance for borrowed styling, three pinned font
  files with no variable axes, and licence texts where the notice claims.
* `crates/ffimzo-gui/assets/fonts/` — Inter, Barlow Condensed SemiBold,
  JetBrains Mono, each static, each with its OFL 1.1 text; `dist/LICENCE-NOTICE.txt`
  reproduces the three licences and the app shows them in Settings.

## Gate results

| gate | exit |
|---|---|
| `cargo fmt --all -- --check` | 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 |
| `cargo test --workspace` | 0 — 269 passed, 0 failed, 17 ignored |
| `cargo test --workspace -- --ignored` | 0 — 17 passed |
| `cargo build --locked --offline -p ffimzo-cli` | 0 |
| `cargo build --locked --offline --release -p ffimzo-cli` | 0 |
| `cargo build --locked --offline -p ffimzo-gui` | 0 |
| `cargo audit` | **127 — not installed; no scan was run** |

`cargo audit` is not installed on this host. The order did not change the crate
graph (three font files are data), but **no advisory scan was performed for
WO33a** and none is claimed. The earlier `cargo audit` evidence under
`docs/security/evidence/final/` still refers to the pre-rename graph.

## Contrast, machine-readable

`contrast-table.json` is emitted by the gate itself (`FFIMZO_CONTRAST_TABLE`), 86
rows, one per pairing per theme, each naming its kind and threshold. It is not a
WCAG conformance claim: three brand hues are AA-only on the blue ground (green
6.12, cyan 6.57, neon 6.36) and those rows say so on their own line.

## Negative control

`negative-control-prefix-evidence.txt` is the **real** output of this order's own
gate before the fix: 9 passed, 2 failed. Both failures were defects in the gate,
not the application:

1. `no_raw_colour_outside_the_token_module` tripped on a doc comment in `ui.rs`
   that *names* the banned token while explaining that it is absent.
2. `only_the_three_embedded_fonts_are_present` found 0 of 3 fonts, because the
   file walk visits only small UTF-8 files and therefore can never see a `.ttf`.

Fixed by `strip_comments()` (comments are prose, not code) and
`collect_font_files()` (a path-only scan with no size or encoding filter). The
gate now fails on a planted raw colour and on a planted fourth font; both helpers
are exercised by the suite in their fixed form.

## Captures

`capture-dark-window.png` and `capture-light-window.png` (uncropped originals
beside them) were taken on the headless wlroots output `NOOP-1` with `grim`,
launching `target/debug/ffimzo-gui` with `FFIMZO_GUI_THEME=dark` and `=light`.

Limits, stated plainly: the headless compositor has no input seat, so **no
interaction was driven** — these prove that both themes render and that text and
chrome are legible, not that navigation, focus or theme cycling work. The dark
capture shows the brand-blue ground with paper text; pane-to-pane surface
separation is minimal there, which the WO36a / 33b pass is expected to refine.

## Non-goals, as required by the order

No Windows work of any kind (nothing rebuilt, executed or claimed for Windows);
no Electron or second UI toolkit; no new user-facing features and no change to the
CLI, the crypto crates or the container format; no live fetch of any design value —
every token is a literal in `theme.rs`, pinned to the captured hex.
